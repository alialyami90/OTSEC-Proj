package sensorlink

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"otsec.local/otsec/contracts/audit"
)

// The dialer (docs/phase4/D5-sensor-node.md section 1.1; C13 CH-1, CH-3,
// CH-4, CH-38; SL-2, SL-12, SL-20; P4-4-DE PR 6). The node dials its
// enrolled sensor; the sensor opens no connection to the node, and the node
// gains no inbound port (SL-18).
//
// Not wired (F-027's gate, D4-96): no product code sets DialConfig.Serve,
// and a dialer whose Serve is nil makes no dial (TestDialNilServeNoSYN).
// The manager's half of section 1.1, its "When it dials" conditions and
// SL-30's count in sensorrun.json (dialcount.go), is the node's
// (platform/node's sensordial.go), through DialConfig.Target and
// DialConfig.BeforeDial (P4-4-DE PR 6b).
//
// This is the one product file that sets tls.Config.InsecureSkipVerify
// (TestInsecureSkipVerifyOneFile; HR-15's review rule): the link has no CA
// (SL-2), so normal verification is off, and verifyConnection is the only
// check: the pin of the enrolment the dial began with, which must still be
// the one in force at the handshake (D3's B1 on #828).

// ALPN is the link's one protocol, the major only (CH-1; SL-19).
const ALPN = "otsec.netobs/0"

// The dialer's bounds (section 1.1; CH-4, CH-38). ConnectTimeout and the
// write deadline are the node's own; HandshakeTimeout is C13's.
const (
	ConnectTimeout    = 5 * time.Second
	HandshakeTimeout  = 10 * time.Second
	BackoffFirst      = time.Second
	BackoffMax        = 60 * time.Second
	BackoffJitter     = 0.2
	BackoffResetAfter = 60 * time.Second
	RedialFloor       = 10 * time.Second
)

// handshakeTimeout is HandshakeTimeout, which a test of this package
// shortens.
var handshakeTimeout = HandshakeTimeout

// The dial_failures keys (CH-1, CH-4): a closed set.
const (
	DialConnect          = "connect"
	DialHandshakeTimeout = "handshake-timeout"
	DialTLS              = "tls"
	DialPeerKey          = "peer-key"
	DialExpired          = "expired"
)

// DialTarget is the enrolment in force for one sensor, as the dialer reads
// it (section 1.3): its address, an IP literal and port that no resolver
// reads (SL-5; D3's N8 on #809), the sensor's pin, and not_after (SL-8).
// The manager replaces the pointer the dialer reads, or stores nil, before
// it closes the link for a revocation or a new enrolment.
type DialTarget struct {
	SensorID   string
	Generation uint64
	Addr       netip.AddrPort
	// Pin is "sha256:" and the hex SHA-256 of the sensor's DER
	// SubjectPublicKeyInfo.
	Pin string
	// NotAfter is the enrolment's not_after; zero is none.
	NotAfter time.Time
}

// Peer is a sensor the dialer has authenticated: made only by a finished
// handshake whose pin the enrolment in force accepted, with no exported
// constructor (D3's B4 on #809; TestPeerOnlyFromHandshake). Its zero value
// is no peer, and Valid reports false for it.
type Peer struct {
	ok         bool
	sensorID   string
	generation uint64
	pin        string
}

// Valid reports whether p came from a handshake.
func (p Peer) Valid() bool { return p.ok }

// SensorID is the enrolment's sensor_id.
func (p Peer) SensorID() string { return p.sensorID }

// Generation is the enrolment's generation.
func (p Peer) Generation() uint64 { return p.generation }

// Pin is the pin the handshake's key matched.
func (p Peer) Pin() string { return p.pin }

// ConnEnd is what a serve function may return to tell the dialer how its
// connection ended, for SL-20's back-off and CH-38's redial. Any other
// return, nil included, reads as neither: the back-off applies.
type ConnEnd struct {
	// HelloAccepted: the node accepted the sensor's hello on it.
	HelloAccepted bool
	// RunComplete: the node itself saw the run finished (CH-38).
	RunComplete bool
}

func (e *ConnEnd) Error() string {
	return fmt.Sprintf("sensorlink: connection ended (hello accepted %t, run complete %t)", e.HelloAccepted, e.RunComplete)
}

// DialError is a dial that did not reach the serve function, with its
// dial_failures key, or "" for a dial not made (no target, no serve
// function, or BeforeDial refused it).
type DialError struct {
	Reason string
	Err    error
}

func (e *DialError) Error() string {
	if e.Reason == "" {
		return "sensorlink: no dial: " + e.Err.Error()
	}
	return "sensorlink: dial failed (" + e.Reason + "): " + e.Err.Error()
}

func (e *DialError) Unwrap() error { return e.Err }

// DialConfig is one sensor's dialer.
type DialConfig struct {
	// Key is the node's link key. Its signer stays in the handle.
	Key *LinkKey
	// Target is the enrolment in force, read once at each dial's start for
	// the address, not_after, BeforeDial and the pin. The handshake is
	// accepted only while the enrolment in force is still that one (D3's B1
	// on #828). Nil or a nil value: no dial.
	Target *atomic.Pointer[DialTarget]
	// BeforeDial runs before each TCP connect, with the target the dial
	// will use: SL-30's save and sync, and the manager's conditions. An
	// error forbids the dial. Nil: no dial.
	BeforeDial func(ctx context.Context, t DialTarget) error
	// Serve serves one authenticated connection. Nil: no dial (D3's N7 on
	// #809). No product code sets it before the wiring (F-027).
	Serve func(ctx context.Context, p Peer, conn io.ReadWriter) error
	// Link, when set, writes the dialer's two refusal records, peer_key and
	// expired, under C8-5's cap (C8-4; refused.go).
	Link *Link
	// Now and Sleep are the clock; nil is the wall clock. Jitter returns a
	// value in [0, 1); nil is math/rand.
	Now    func() time.Time
	Sleep  func(ctx context.Context, d time.Duration) error
	Jitter func() float64
}

// DialStats are the dialer's counts: dials begun, and dial_failures by key.
type DialStats struct {
	Dials    uint64
	Failures map[string]uint64
}

// Dialer dials one sensor. At most one dial or connection of it is in
// progress at a time (CH-3), and at most one Run (D6's N4 on #828).
type Dialer struct {
	cfg  DialConfig
	cert tls.Certificate

	busy    atomic.Bool
	running atomic.Bool
	mu      sync.Mutex
	st      DialStats
}

// NewDialer makes a dialer, and the node's self-signed certificate for the
// link key in memory, never written to disk (section 1.1; NK-3). Its dates
// mean nothing: the node enforces not_after (SL-8).
func NewDialer(cfg DialConfig) (*Dialer, error) {
	if cfg.Key == nil || cfg.Key.Err() != nil {
		return nil, errors.New("sensorlink: the link key is not loaded")
	}
	signer := cfg.Key.key.Signer
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<35, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		return nil, fmt.Errorf("sensorlink: the link certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Sleep == nil {
		cfg.Sleep = sleep
	}
	if cfg.Jitter == nil {
		cfg.Jitter = mrand.Float64
	}
	return &Dialer{cfg: cfg, cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: signer, Leaf: leaf},
		st: DialStats{Failures: map[string]uint64{}}}, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stats returns a copy of the counts.
func (d *Dialer) Stats() DialStats {
	d.mu.Lock()
	defer d.mu.Unlock()
	return DialStats{Dials: d.st.Dials, Failures: clone(d.st.Failures)}
}

// errPeerKey is verifyConnection's refusal of a key that is not the
// enrolment's.
var errPeerKey = errors.New("sensorlink: the sensor's key is not the enrolment's")

// errTLS is verifyConnection's refusal of the connection's form.
var errTLS = errors.New("sensorlink: the handshake is not TLS 1.3 with the link's ALPN and no resumption")

// errTargetChanged is the refusal of a handshake during which the
// enrolment in force stopped being the one the dial began with: replaced,
// or set to nil by a revocation. It is counted tls and writes no record,
// since the key was not shown to be the wrong one (D3's B1 on #828).
var errTargetChanged = errors.New("sensorlink: the enrolment in force changed during the dial")

// connectDialer is the dial's TCP connect, bounded by ConnectTimeout (D6's
// B1 on #828).
func connectDialer() *net.Dialer {
	return &net.Dialer{Timeout: ConnectTimeout}
}

// sameEnrolment reports whether the enrolment in force now is still t.
func sameEnrolment(now, t *DialTarget) bool {
	return now != nil && t != nil && now.SensorID == t.SensorID && now.Generation == t.Generation &&
		now.Addr == t.Addr && now.Pin == t.Pin
}

// tlsConfig is the link's one client configuration (section 1.1), for a
// dial that began with the enrolment t.
func (d *Dialer) tlsConfig(t *DialTarget) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		NextProtos:             []string{ALPN},
		InsecureSkipVerify:     true,
		VerifyConnection:       func(cs tls.ConnectionState) error { return d.verifyConnection(cs, t) },
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &d.cert, nil
		},
	}
}

// verifyConnection is the only check of the sensor's end: TLS 1.3, no
// resumption, the link's ALPN, the enrolment in force, read through the
// pointer now, still t, and the leaf's pin equal to t's.
func (d *Dialer) verifyConnection(cs tls.ConnectionState, t *DialTarget) error {
	if cs.DidResume || cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != ALPN {
		return errTLS
	}
	if len(cs.PeerCertificates) == 0 {
		return errTLS
	}
	if !sameEnrolment(d.target(), t) {
		return errTargetChanged
	}
	if PinOf(cs.PeerCertificates[0]) != t.Pin {
		return errPeerKey
	}
	return nil
}

// PinOf is a certificate's pin: "sha256:" and the hex SHA-256 of its DER
// SubjectPublicKeyInfo.
func PinOf(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(h[:])
}

func (d *Dialer) target() *DialTarget {
	if d.cfg.Target == nil {
		return nil
	}
	return d.cfg.Target.Load()
}

// newPeer is the one constructor of a Peer, and Dial its one caller
// (TestPeerOnlyFromHandshake): from the state of a handshake that has
// returned nil, for the dial that began with t, with the enrolment in
// force checked again to be t and the pin again to be t's.
func (d *Dialer) newPeer(cs tls.ConnectionState, t *DialTarget) (Peer, error) {
	if !cs.HandshakeComplete || len(cs.PeerCertificates) == 0 {
		return Peer{}, errTLS
	}
	if !sameEnrolment(d.target(), t) {
		return Peer{}, errTargetChanged
	}
	pin := PinOf(cs.PeerCertificates[0])
	if pin != t.Pin {
		return Peer{}, errPeerKey
	}
	return Peer{ok: true, sensorID: t.SensorID, generation: t.Generation, pin: pin}, nil
}

func (d *Dialer) fail(reason string) {
	d.mu.Lock()
	d.st.Failures[reason]++
	d.mu.Unlock()
}

// refuse writes the dialer's refusal record, peer_key or expired, under the
// link's cap.
func (d *Dialer) refuse(ctx context.Context, code string, gen uint64) {
	if l := d.cfg.Link; l != nil {
		l.refusedCode(ctx, code, gen)
	}
}

// errNoDial: a dial not made.
var errNoDial = errors.New("sensorlink: no serve function, no BeforeDial or no enrolment in force")

// errBusy: a dial or connection of this sensor is in progress (CH-3).
var errBusy = errors.New("sensorlink: a dial of this sensor is in progress")

// Dial makes one dial: a TCP connect to the target's address within
// ConnectTimeout, the handshake within HandshakeTimeout, then Serve on the
// connection, which it closes. It returns Serve's error, or a *DialError.
func (d *Dialer) Dial(ctx context.Context) error {
	if !d.busy.CompareAndSwap(false, true) {
		return &DialError{Err: errBusy}
	}
	defer d.busy.Store(false)
	t := d.target()
	if d.cfg.Serve == nil || d.cfg.BeforeDial == nil || t == nil || !t.Addr.IsValid() {
		return &DialError{Err: errNoDial}
	}
	tt := *t // the enrolment this dial began with, for every check below
	if !tt.NotAfter.IsZero() && !d.cfg.Now().Before(tt.NotAfter) {
		d.fail(DialExpired)
		d.refuse(ctx, audit.RefusedExpired, tt.Generation)
		return &DialError{Reason: DialExpired, Err: errors.New("the enrolment's not_after has passed")}
	}
	if err := d.cfg.BeforeDial(ctx, tt); err != nil {
		return &DialError{Err: err}
	}
	d.mu.Lock()
	d.st.Dials++
	d.mu.Unlock()
	raw, err := connectDialer().DialContext(ctx, "tcp", tt.Addr.String())
	if err != nil {
		d.fail(DialConnect)
		return &DialError{Reason: DialConnect, Err: err}
	}
	if rawConnSeam != nil {
		raw = rawConnSeam(raw)
	}
	c := tls.Client(raw, d.tlsConfig(&tt))
	bc := &boundedConn{Conn: c, raw: raw}
	defer bc.Close()
	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	err = c.HandshakeContext(hctx)
	timedOut := hctx.Err() != nil && ctx.Err() == nil
	cancel()
	var p Peer
	if err == nil {
		p, err = d.newPeer(c.ConnectionState(), &tt)
	}
	switch {
	case err == nil:
	case timedOut:
		d.fail(DialHandshakeTimeout)
		return &DialError{Reason: DialHandshakeTimeout, Err: err}
	case errors.Is(err, errPeerKey):
		d.fail(DialPeerKey)
		d.refuse(ctx, audit.RefusedPeerKey, tt.Generation)
		return &DialError{Reason: DialPeerKey, Err: err}
	default: // errTargetChanged included, with no record
		d.fail(DialTLS)
		return &DialError{Reason: DialTLS, Err: err}
	}
	var conn io.ReadWriter = bc
	if dialServeBare {
		conn = c
	}
	return d.cfg.Serve(ctx, p, conn)
}

// CloseBound bounds the close of a dialled connection (D6's N6 on #828;
// D1's 7256749335 on #809): tls.Conn.Close sends close_notify under a 5 s
// write deadline of its own, which a sensor's end that has stopped reading
// holds for all of it once the send buffer is full. Past CloseBound the
// TCP connection is closed under it, so no close of the link holds a step,
// a dial or the node's stop for longer.
const CloseBound = time.Second

// dialCloseUnbounded is a test seam, false in the node: the close waits as
// tls.Conn.Close does. dialServeBare, false in the node too, hands Serve
// the TLS connection itself, whose close is not bounded.
var dialCloseUnbounded, dialServeBare bool

// rawConnSeam is a test seam, nil in the node: it wraps the TCP connection
// a dial made, so a test can hold its writes as a full send buffer does.
var rawConnSeam func(net.Conn) net.Conn

// boundedConn is the connection Serve is handed: the TLS connection, whose
// Close is bounded by CloseBound.
type boundedConn struct {
	*tls.Conn
	raw net.Conn
}

// Close closes the TLS connection, for at most CloseBound, then the TCP
// connection under it.
func (c *boundedConn) Close() error {
	if dialCloseUnbounded {
		return c.Conn.Close()
	}
	return closeBounded(c.Conn.Close, c.raw, CloseBound)
}

// closeBounded runs close, and closes raw once bound has passed without
// it returning, which ends a write close is blocked in.
func closeBounded(close func() error, raw io.Closer, bound time.Duration) error {
	done := make(chan error, 1)
	go func() { done <- close() }()
	t := time.NewTimer(bound)
	defer t.Stop()
	select {
	case err := <-done:
		return err
	case <-t.C:
		_ = raw.Close()
		return <-done
	}
}

// Run dials until ctx is done, with SL-20's back-off: 1 s, doubling to
// 60 s, with 20 % jitter either way, reset only after a connection whose hello was
// accepted and which lasted BackoffResetAfter. After a connection on which
// the node saw the run finished, it redials without back-off, at most once
// in RedialFloor (CH-38). A second Run of the same dialer while one runs
// returns errBusy at once and dials nothing, as does a Run while a dial is
// in progress. It returns nil at once when Serve is nil.
func (d *Dialer) Run(ctx context.Context) error {
	if d.cfg.Serve == nil {
		return nil
	}
	if !d.running.CompareAndSwap(false, true) {
		return &DialError{Err: errBusy}
	}
	defer d.running.Store(false)
	step := BackoffFirst
	var lastFast time.Time
	for ctx.Err() == nil {
		start := d.cfg.Now()
		err := d.Dial(ctx)
		var de *DialError
		if errors.As(err, &de) && errors.Is(de.Err, errBusy) {
			return err
		}
		var end *ConnEnd
		if errors.As(err, &end) {
			now := d.cfg.Now()
			if end.HelloAccepted && now.Sub(start) >= BackoffResetAfter {
				step = BackoffFirst
			}
			if end.RunComplete && (lastFast.IsZero() || now.Sub(lastFast) >= RedialFloor) {
				lastFast = now
				continue
			}
		}
		wait := time.Duration(float64(step) * (1 + BackoffJitter*(2*d.cfg.Jitter()-1)))
		step = min(2*step, BackoffMax)
		if err := d.cfg.Sleep(ctx, wait); err != nil {
			return nil
		}
	}
	return nil
}
