package sensorlink

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"otsec.local/otsec/modules/security/linkkey"
	"otsec.local/otsec/modules/security/nodekey"
)

// The dialer's fixtures (dial.go). Desk only, on loopback: the sensor's end
// is a TLS listener on 127.0.0.1 with a key made in memory, and the node's
// link key is a lab-files key in a temporary directory, read through
// ReadLinkKey as the node reads it. No sensor and no device.

// dialKey is the node's link key.
func dialKey(t *testing.T) *LinkKey {
	t.Helper()
	const ref = "nodekey_link0001"
	dir := t.TempDir()
	k, err := nodekey.LabFiles{Dir: dir}.Create(nodekey.KeyName(ref, 1))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(pub)
	f := linkkey.File{Format: linkkey.Format, NodeID: string(testNode), Entries: []linkkey.Entry{{
		Ref: ref, Kind: linkkey.KindLinkKey, Version: 1, State: nodekey.StateActive, Provider: nodekey.ProviderLabFiles,
		PublicKey: pub, Fingerprint: hex.EncodeToString(h[:]), InstalledBy: "test-admin", InstalledAt: time.Now().UTC().Format(time.RFC3339)}}}
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "linkkey.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	lk := ReadLinkKey(func(p string, _ int64) ([]byte, error) { return os.ReadFile(p) }, path, string(testNode), ref,
		func(nodekey.Provider) (nodekey.Keys, error) { return nodekey.LabFiles{Dir: dir}, nil }, RegisterView{})
	if err := lk.Err(); err != nil {
		t.Fatal(err)
	}
	return lk
}

// selfSigned is a certificate and its key, made in memory.
func selfSigned(t *testing.T) tls.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<35, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
}

// sensorSide is the sensor's end: a loopback listener that accepts every
// connection and records what became of it.
type sensorSide struct {
	ln   net.Listener
	cert tls.Certificate
	pin  string
	cfg  *tls.Config
	// before runs after the TCP accept and before the server's handshake;
	// stall, when set, makes no handshake at all.
	before func()
	stall  bool

	mu       sync.Mutex
	accepted int
	shaken   int      // server handshakes that completed
	failed   []error  // server handshakes that failed
	client   []string // the pin of each client certificate seen
	resumed  []bool   // DidResume of each completed handshake
	open     []net.Conn
}

// newSensorSide listens on 127.0.0.1 with the link's server settings,
// which mod may change.
func newSensorSide(t *testing.T, mod func(*sensorSide)) *sensorSide {
	t.Helper()
	cert := selfSigned(t)
	s := &sensorSide{cert: cert, pin: PinOf(cert.Leaf)}
	s.cfg = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{ALPN}, ClientAuth: tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{cert}}
	if mod != nil {
		mod(s)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range s.open {
			_ = c.Close()
		}
	})
	go s.serve()
	return s
}

func (s *sensorSide) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.accepted++
		s.open = append(s.open, c)
		s.mu.Unlock()
		if s.stall {
			continue
		}
		go func() {
			if s.before != nil {
				s.before()
			}
			tc := tls.Server(c, s.cfg)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			err := tc.HandshakeContext(ctx)
			s.mu.Lock()
			defer s.mu.Unlock()
			if err != nil {
				s.failed = append(s.failed, err)
				_ = c.Close()
				return
			}
			s.shaken++
			cs := tc.ConnectionState()
			s.resumed = append(s.resumed, cs.DidResume)
			if len(cs.PeerCertificates) > 0 {
				s.client = append(s.client, PinOf(cs.PeerCertificates[0]))
			}
			go func() { _, _ = tc.Write([]byte{1}) }() // a byte for the node to read
		}()
	}
}

func (s *sensorSide) addr() netip.AddrPort { return netip.MustParseAddrPort(s.ln.Addr().String()) }

// counts is what the sensor's end saw.
func (s *sensorSide) counts() (accepted, shaken, failed int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepted, s.shaken, len(s.failed)
}

func (s *sensorSide) clients() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.client...)
}

// waitFailed waits until the sensor's end has seen n failed handshakes.
func (s *sensorSide) waitFailed(t *testing.T, n int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, _, f := s.counts(); f >= n {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the sensor's end saw fewer than %d failed handshakes", n)
		}
	}
}

// served counts the serve function's calls, and reads the sensor's byte on
// each, so a call is a connection that carried data both ways.
type served struct {
	n     atomic.Int32
	peers []Peer
	conns []interface{ ConnectionState() tls.ConnectionState }
	mu    sync.Mutex
	// end is returned by each call.
	end error
}

func (s *served) serve(_ context.Context, p Peer, conn io.ReadWriter) error {
	s.n.Add(1)
	s.mu.Lock()
	s.peers = append(s.peers, p)
	if c, ok := conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
		s.conns = append(s.conns, c)
	}
	end := s.end
	s.mu.Unlock()
	if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
		return err
	}
	return end
}

// dialFor makes a dialer for s's address and pin, serving with sv.
func dialFor(t *testing.T, s *sensorSide, sv *served, mod func(*DialConfig)) (*Dialer, *atomic.Pointer[DialTarget]) {
	t.Helper()
	var target atomic.Pointer[DialTarget]
	if s != nil {
		target.Store(&DialTarget{SensorID: testSensor, Generation: 2, Addr: s.addr(), Pin: s.pin})
	}
	cfg := DialConfig{Key: dialKey(t), Target: &target, BeforeDial: func(context.Context, DialTarget) error { return nil }}
	if sv != nil {
		cfg.Serve = sv.serve
	}
	if mod != nil {
		mod(&cfg)
	}
	d, err := NewDialer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d, &target
}

// reasonOf is a dial's dial_failures key, or "" when it was served or not
// made.
func reasonOf(err error) string {
	var de *DialError
	if errors.As(err, &de) {
		return de.Reason
	}
	return ""
}

// noSYN reports whether the listener has no connection queued before a
// probe of its own: the first connection accepted after the probe connects
// is the probe's. A dial made before the probe is queued first.
func noSYN(t *testing.T, ln net.Listener) bool {
	t.Helper()
	probe, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.RemoteAddr().String() == probe.LocalAddr().String()
}
