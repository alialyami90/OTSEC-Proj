// Package sensorlinktest is the sensor's end of one loopback link, for the
// tests of the packages that serve a sensor connection (platform/node,
// tests/security). A sensorlink.Peer has no exported constructor (D3's B4
// on #809), so a test gets one only as the node does: from a real TLS
// handshake through sensorlink.Dialer, to a listener on 127.0.0.1 that this
// package runs with a key it makes in memory (D3's N-a on #809, route (ii)).
//
// Neither binary may import it (TestBinariesDoNotReachSensorlinktest).
// It contacts nothing but the loopback listener it opens.
package sensorlinktest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"otsec.local/otsec/platform/sensorlink"
)

// Dial dials a loopback sensor once through a sensorlink.Dialer with the
// node's link key key, under an enrolment of sensorID at generation 1,
// with serve as the dialer's serve function. It returns the sensor's end
// of the connection once both handshakes are done, and a channel that
// carries the dial's result (serve's error, or a *sensorlink.DialError).
// The caller writes frames to the sensor's end and closes it.
func Dial(ctx context.Context, key *sensorlink.LinkKey, sensorID string,
	serve func(ctx context.Context, p sensorlink.Peer, conn io.ReadWriter) error) (net.Conn, <-chan error, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<35, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		return nil, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{sensorlink.ALPN}, ClientAuth: tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}}}
	accepted := make(chan net.Conn, 1)
	go func() {
		defer ln.Close()
		c, err := ln.Accept()
		if err != nil {
			close(accepted)
			return
		}
		tc := tls.Server(c, cfg)
		if tc.HandshakeContext(ctx) != nil {
			_ = tc.Close()
			close(accepted)
			return
		}
		accepted <- tc
	}()
	var target atomic.Pointer[sensorlink.DialTarget]
	target.Store(&sensorlink.DialTarget{SensorID: sensorID, Generation: 1,
		Addr: netip.MustParseAddrPort(ln.Addr().String()), Pin: sensorlink.PinOf(leaf)})
	d, err := sensorlink.NewDialer(sensorlink.DialConfig{Key: key, Target: &target,
		BeforeDial: func(context.Context, sensorlink.DialTarget) error { return nil }, Serve: serve})
	if err != nil {
		_ = ln.Close()
		return nil, nil, err
	}
	done := make(chan error, 1)
	go func() { done <- d.Dial(ctx) }()
	select {
	case c, ok := <-accepted:
		if !ok {
			return nil, nil, errors.Join(errors.New("sensorlinktest: the sensor's handshake failed"), <-done)
		}
		return c, done, nil
	case err := <-done:
		_ = ln.Close()
		if c, ok := <-accepted; ok {
			_ = c.Close()
		}
		if err == nil {
			err = errors.New("sensorlinktest: the dial ended before the sensor's handshake")
		}
		return nil, nil, err
	}
}

// Serve is Dial, with frames written from the sensor's end, which then
// closes: the node's read sees the end of the stream after them. It
// returns the dial's result.
func Serve(ctx context.Context, key *sensorlink.LinkKey, sensorID string, frames []byte,
	serve func(ctx context.Context, p sensorlink.Peer, conn io.ReadWriter) error) error {
	c, done, err := Dial(ctx, key, sensorID, serve)
	if err != nil {
		return err
	}
	go func() {
		_, _ = c.Write(frames) // fails only when the node closed first
		_ = c.Close()
	}()
	return <-done
}
