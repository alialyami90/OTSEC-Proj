package sensorlink

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"otsec.local/otsec/contracts/audit"
)

// The dialer's tests (docs/phase4/D5-sensor-node.md section 1.1; C13 CH-1,
// CH-3, CH-4, CH-38; M-6; D3's B4, N7, N8 and N9 on #809). Desk only, on
// loopback (dial_fixtures_test.go). Each control is a source mutant of
// dial.go, made, shown failing and restored by hand; the PR's body lists
// them.

// TestDialServed: the positive leg. A dial to the enrolled address and pin
// is served once, with a Peer of the enrolment, and the sensor's end sees
// the node's link key as the client certificate (M-6 leg 2's positive
// half).
func TestDialServed(t *testing.T) {
	s := newSensorSide(t, nil)
	sv := &served{}
	d, _ := dialFor(t, s, sv, nil)
	k := d.cfg.Key
	if err := d.Dial(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := sv.n.Load(); n != 1 {
		t.Fatalf("served %d times", n)
	}
	p := sv.peers[0]
	if !p.Valid() || p.SensorID() != testSensor || p.Generation() != 2 || p.Pin() != s.pin {
		t.Fatalf("peer %+v", p)
	}
	if got := s.clients(); len(got) != 1 || got[0] != k.Pin() {
		t.Fatalf("the sensor's end saw client keys %v, want the link key's %s", got, k.Pin())
	}
	if st := d.Stats(); st.Dials != 1 || len(st.Failures) != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// M-6 leg 1, TestDialRefusesTLS12: a sensor's end that offers at most TLS
// 1.2 is refused, counted tls, and never served; the configuration's floor
// and ceiling are 1.3, and verifyConnection refuses a 1.2 state on its own.
// Controls: MinVersion 1.2 (the floor check fails); verifyConnection
// without its version check (its own check fails); both, which serve the
// 1.2 connection.
func TestDialRefusesTLS12(t *testing.T) {
	s := newSensorSide(t, func(s *sensorSide) { s.cfg.MaxVersion = tls.VersionTLS12 })
	sv := &served{}
	d, _ := dialFor(t, s, sv, nil)
	if err := d.Dial(context.Background()); reasonOf(err) != DialTLS || sv.n.Load() != 0 {
		t.Fatalf("dial: %v, served %d", err, sv.n.Load())
	}
	if st := d.Stats(); st.Failures[DialTLS] != 1 {
		t.Fatalf("stats %+v", st)
	}
	if c := d.tlsConfig(d.target()); c.MinVersion != tls.VersionTLS13 || c.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("versions %x to %x", c.MinVersion, c.MaxVersion)
	}
	cs := tls.ConnectionState{Version: tls.VersionTLS12, NegotiatedProtocol: ALPN, PeerCertificates: []*x509.Certificate{s.cert.Leaf}}
	if err := d.verifyConnection(cs, d.target()); !errors.Is(err, errTLS) {
		t.Fatalf("a 1.2 state: %v", err)
	}
}

// M-6 leg 2: the dialer presents the link key's certificate, and a sensor's
// end that requires one refuses a dialer that offers none. Control: a
// dialer without GetClientCertificate, which the sensor's end refuses, so
// it sees no client key and is never served.
func TestDialOffersLinkKey(t *testing.T) {
	s := newSensorSide(t, nil)
	sv := &served{}
	d, _ := dialFor(t, s, sv, nil)
	if err := d.Dial(context.Background()); err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, _, f := s.counts(); f != 0 || len(s.clients()) != 1 || s.clients()[0] != d.cfg.Key.Pin() {
		t.Fatalf("the sensor's end: %d failed, client keys %v", f, s.clients())
	}
	if c := d.tlsConfig(d.target()); c.GetClientCertificate == nil || c.Certificates != nil {
		t.Fatal("the client certificate is not GetClientCertificate's alone")
	}
}

// M-6 leg 3, TestDialRefusesNoALPN: a sensor's end with no ALPN is refused
// (tls). Control: verifyConnection without its ALPN check, which serves it.
func TestDialRefusesNoALPN(t *testing.T) {
	s := newSensorSide(t, func(s *sensorSide) { s.cfg.NextProtos = nil })
	sv := &served{}
	d, _ := dialFor(t, s, sv, nil)
	if err := d.Dial(context.Background()); reasonOf(err) != DialTLS || sv.n.Load() != 0 {
		t.Fatalf("dial: %v, served %d", err, sv.n.Load())
	}
	if c := d.tlsConfig(d.target()); len(c.NextProtos) != 1 || c.NextProtos[0] != ALPN {
		t.Fatalf("ALPN offered %v", c.NextProtos)
	}
}

// M-6 leg 4: a sensor's end whose only protocol is otsec.netobs/0.2 is
// refused (tls): the dialer offers the major only (CH-1). Control: a minor
// accepted, the dialer offering otsec.netobs/0.2 too with verifyConnection
// taking any otsec.netobs/0 prefix, which serves it.
func TestDialRefusesMinorALPN(t *testing.T) {
	s := newSensorSide(t, func(s *sensorSide) { s.cfg.NextProtos = []string{"otsec.netobs/0.2"} })
	sv := &served{}
	d, _ := dialFor(t, s, sv, nil)
	if err := d.Dial(context.Background()); reasonOf(err) != DialTLS || sv.n.Load() != 0 {
		t.Fatalf("dial: %v, served %d", err, sv.n.Load())
	}
	cs := tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: "otsec.netobs/0.2", PeerCertificates: []*x509.Certificate{s.cert.Leaf}}
	if err := d.verifyConnection(cs, d.target()); !errors.Is(err, errTLS) {
		t.Fatalf("a 0.2 ALPN: %v", err)
	}
}

// M-6 leg 5, TestDialRefusesOtherPin: a sensor's end whose key is not the
// enrolment's is refused at the handshake (peer-key), the sensor's end sees
// the handshake fail, and one sensor.link_refused (peer_key) is written
// under C8-5's cap for two refusals. Controls: a verifyConnection that
// accepts any key, under which the sensor's end completes its handshake;
// and newPeer without its pin check as well, which serves it.
func TestDialRefusesOtherPin(t *testing.T) {
	w := &refusals{}
	r := newRig(t, func(o *Options) { o.Refused = w.write })
	s := newSensorSide(t, nil)
	sv := &served{}
	d, target := dialFor(t, s, sv, func(c *DialConfig) { c.Link = r.l })
	other := selfSigned(t)
	target.Store(&DialTarget{SensorID: testSensor, Generation: 2, Addr: s.addr(), Pin: PinOf(other.Leaf)})
	for i := range 2 {
		if err := d.Dial(context.Background()); reasonOf(err) != DialPeerKey || sv.n.Load() != 0 {
			t.Fatalf("dial %d: %v, served %d", i, err, sv.n.Load())
		}
	}
	s.waitFailed(t, 2)
	if _, shaken, _ := s.counts(); shaken != 0 {
		t.Fatalf("the sensor's end completed %d handshakes", shaken)
	}
	if st := d.Stats(); st.Failures[DialPeerKey] != 2 {
		t.Fatalf("stats %+v", st)
	}
	got := w.all()
	if len(got) != 1 || got[0].Reason != audit.RefusedPeerKey || got[0].Generation != 2 || got[0].SensorID != testSensor {
		t.Fatalf("records %+v, want one peer_key at generation 2", got)
	}
	if n := r.l.RefusalHeld(2, audit.RefusedPeerKey); n != 1 {
		t.Fatalf("the cap holds %d, want 1", n)
	}
}

// TestDialPinReadAtHandshake (D3's B1 and D6's N1 on #828): the handshake
// is bound to the enrolment the dial began with, and that enrolment must
// still be the one in force at the handshake. The enrolment is replaced
// after the TCP connect and before the handshake, in two legs:
//   - by one whose pin is the key the sensor's end shows, at another
//     address and generation: not served, since its address was never
//     dialled;
//   - the sensor's end showing the dial's pin, by one with another pin:
//     not served.
//
// In both, the sensor's end sees its handshake fail, which shows that
// verifyConnection itself reads the enrolment in force; the dial is
// counted tls; and no sensor.link_refused (peer_key) is written, since the
// key was not shown to be the wrong one. Controls: dial.go at 38c3e595,
// which reads only the enrolment in force at the handshake (the first leg
// is served at generation 3; the second writes a record that names
// generation 2); verifyConnection without its check of the enrolment in
// force (the sensor's end completes its handshake).
func TestDialPinReadAtHandshake(t *testing.T) {
	for _, leg := range []struct {
		name string
		// dialPin is the pin the dial begins with; next is the enrolment
		// stored before the handshake.
		dialPin func(s *sensorSide) string
		next    func(s *sensorSide, cur DialTarget) DialTarget
	}{
		{"replaced by the shown key's enrolment elsewhere",
			func(*sensorSide) string { return PinOf(selfSigned(t).Leaf) },
			func(s *sensorSide, _ DialTarget) DialTarget {
				return DialTarget{SensorID: testSensor, Generation: 3, Addr: netip.MustParseAddrPort("192.0.2.10:7443"), Pin: s.pin}
			}},
		{"replaced by another pin",
			func(s *sensorSide) string { return s.pin },
			func(_ *sensorSide, cur DialTarget) DialTarget {
				cur.Pin, cur.Generation = PinOf(selfSigned(t).Leaf), 3
				return cur
			}},
	} {
		w := &refusals{}
		r := newRig(t, func(o *Options) { o.Refused = w.write })
		var target *atomic.Pointer[DialTarget]
		var side *sensorSide
		ready := make(chan struct{})
		s := newSensorSide(t, func(s *sensorSide) {
			s.before = func() {
				<-ready
				next := leg.next(side, *target.Load())
				target.Store(&next)
			}
		})
		side = s
		sv := &served{}
		d, tp := dialFor(t, s, sv, func(c *DialConfig) { c.Link = r.l })
		target = tp
		first := *tp.Load()
		first.Pin = leg.dialPin(s)
		tp.Store(&first)
		close(ready)
		if err := d.Dial(context.Background()); reasonOf(err) != DialTLS || sv.n.Load() != 0 {
			t.Fatalf("%s: dial %v, served %d (peers %+v)", leg.name, err, sv.n.Load(), sv.peers)
		}
		s.waitFailed(t, 1)
		if _, shaken, _ := s.counts(); shaken != 0 {
			t.Fatalf("%s: the sensor's end completed %d handshakes", leg.name, shaken)
		}
		if st := d.Stats(); st.Failures[DialTLS] != 1 || st.Failures[DialPeerKey] != 0 {
			t.Fatalf("%s: stats %+v", leg.name, st)
		}
		if got := w.all(); len(got) != 0 {
			t.Fatalf("%s: records %+v, want none", leg.name, got)
		}
	}
}

// TestNewPeerChecks (D6's B2 (a) on #828): newPeer checks again what
// verifyConnection checked. Each leg calls it with a state that a
// verifyConnection mutant could let through. Controls: newPeer without its
// pin check; newPeer without its HandshakeComplete check; newPeer without
// its check of the enrolment in force.
func TestNewPeerChecks(t *testing.T) {
	mine, other := selfSigned(t), selfSigned(t)
	d, target := dialFor(t, nil, &served{}, nil)
	tt := DialTarget{SensorID: testSensor, Generation: 2, Addr: netip.MustParseAddrPort("127.0.0.1:7443"), Pin: PinOf(mine.Leaf)}
	target.Store(&tt)
	state := func(c tls.Certificate, done bool) tls.ConnectionState {
		return tls.ConnectionState{HandshakeComplete: done, Version: tls.VersionTLS13, NegotiatedProtocol: ALPN, PeerCertificates: []*x509.Certificate{c.Leaf}}
	}
	if p, err := d.newPeer(state(other, true), &tt); !errors.Is(err, errPeerKey) || p.Valid() {
		t.Fatalf("another key: %+v, %v", p, err)
	}
	if p, err := d.newPeer(state(mine, false), &tt); !errors.Is(err, errTLS) || p.Valid() {
		t.Fatalf("a handshake not complete: %+v, %v", p, err)
	}
	moved := tt
	moved.Generation = 3
	target.Store(&moved)
	if p, err := d.newPeer(state(mine, true), &tt); !errors.Is(err, errTargetChanged) || p.Valid() {
		t.Fatalf("the enrolment replaced: %+v, %v", p, err)
	}
	target.Store(nil)
	if p, err := d.newPeer(state(mine, true), &tt); !errors.Is(err, errTargetChanged) || p.Valid() {
		t.Fatalf("the enrolment revoked: %+v, %v", p, err)
	}
	target.Store(&tt)
	p, err := d.newPeer(state(mine, true), &tt)
	if err != nil || !p.Valid() || p.SensorID() != testSensor || p.Generation() != 2 || p.Pin() != tt.Pin {
		t.Fatalf("the enrolment's key: %+v, %v", p, err)
	}
}

// TestDialConnectTimeout (D6's B1 on #828): the TCP connect is bounded by
// ConnectTimeout, 5 s, the figure SL-30's residual stands on. Control: a
// connect with no timeout of its own (net.Dialer{}).
func TestDialConnectTimeout(t *testing.T) {
	if nd := connectDialer(); nd.Timeout != ConnectTimeout || ConnectTimeout != 5*time.Second {
		t.Fatalf("the connect's timeout is %s, want %s", nd.Timeout, 5*time.Second)
	}
}

// TestDialNoResumption: two dials to a sensor's end that issues session
// tickets are both full handshakes. Control: a client session cache, with
// tickets on, under which the second resumes and verifyConnection refuses
// it, so it is not served.
func TestDialNoResumption(t *testing.T) {
	s := newSensorSide(t, nil)
	sv := &served{}
	d, _ := dialFor(t, s, sv, nil)
	for i := range 2 {
		if err := d.Dial(context.Background()); err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
	}
	if n := sv.n.Load(); n != 2 {
		t.Fatalf("served %d", n)
	}
	for i, c := range sv.conns {
		if c.ConnectionState().DidResume {
			t.Fatalf("connection %d resumed", i)
		}
	}
	if c := d.tlsConfig(d.target()); !c.SessionTicketsDisabled || c.ClientSessionCache != nil {
		t.Fatal("session tickets or a client session cache")
	}
	cs := tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: ALPN, DidResume: true, PeerCertificates: []*x509.Certificate{s.cert.Leaf}}
	if err := d.verifyConnection(cs, d.target()); !errors.Is(err, errTLS) {
		t.Fatalf("a resumed state: %v", err)
	}
}

// TestDialHandshakeStall: a sensor's end that accepts the TCP connection
// and never answers the handshake is abandoned at the handshake timeout,
// counted handshake-timeout. Control: a handshake with no deadline of its
// own, which runs to the test's own bound and is counted tls.
func TestDialHandshakeStall(t *testing.T) {
	old := handshakeTimeout
	handshakeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { handshakeTimeout = old })
	s := newSensorSide(t, func(s *sensorSide) { s.stall = true })
	sv := &served{}
	d, _ := dialFor(t, s, sv, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	from := time.Now()
	if err := d.Dial(ctx); reasonOf(err) != DialHandshakeTimeout || sv.n.Load() != 0 {
		t.Fatalf("dial: %v, served %d", err, sv.n.Load())
	}
	if took := time.Since(from); took > 4*time.Second {
		t.Fatalf("abandoned after %s", took)
	}
	if HandshakeTimeout != 10*time.Second || ConnectTimeout != 5*time.Second {
		t.Fatalf("bounds %s and %s", HandshakeTimeout, ConnectTimeout)
	}
}

// TestOneConnectionPerSensor (CH-3): while one connection of the dialer is
// served, a second dial and a Run return at once with no SYN. Control: the
// busy check removed, under which the second dial connects.
func TestOneConnectionPerSensor(t *testing.T) {
	s := newSensorSide(t, nil)
	release := make(chan struct{})
	in := make(chan struct{})
	var calls atomic.Int32
	d, _ := dialFor(t, s, nil, func(c *DialConfig) {
		c.Serve = func(context.Context, Peer, io.ReadWriter) error {
			if calls.Add(1) == 1 { // the first connection is held open
				close(in)
				<-release
			}
			return nil
		}
	})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	first := make(chan error, 1)
	go func() { first <- d.Dial(context.Background()) }()
	<-in
	if err := d.Dial(context.Background()); !errors.Is(err, errBusy) {
		t.Fatalf("second dial: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second) // bounds a Run that dials
	defer cancel()
	if err := d.Run(ctx); !errors.Is(err, errBusy) {
		t.Fatalf("Run: %v", err)
	}
	if a, _, _ := s.counts(); a != 1 {
		t.Fatalf("the sensor's end accepted %d connections", a)
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
}

// TestOneRunPerDialer (D6's N4 on #828): while one Run of the dialer waits
// out its back-off, between dials, a second Run returns errBusy at once
// and dials nothing, so two loops never dial at twice SL-20's rate.
// Control: Run's guard removed, under which the second Run dials.
func TestOneRunPerDialer(t *testing.T) {
	s := newSensorSide(t, nil)
	asleep := make(chan struct{}, 1)
	d, _ := dialFor(t, s, &served{}, func(c *DialConfig) {
		c.Sleep = func(ctx context.Context, _ time.Duration) error {
			select {
			case asleep <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return ctx.Err()
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { first <- d.Run(ctx) }()
	<-asleep
	if n := d.Stats().Dials; n != 1 {
		t.Fatalf("the first Run made %d dials before its back-off", n)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second) // bounds a second Run that dials
	defer cancel2()
	if err := d.Run(ctx2); !errors.Is(err, errBusy) {
		t.Fatalf("second Run: %v", err)
	}
	if n := d.Stats().Dials; n != 1 {
		t.Fatalf("%d dials, want the first Run's one", n)
	}
	cancel()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	// The guard is released when Run returns.
	ctx3, cancel3 := context.WithCancel(context.Background())
	cancel3()
	if err := d.Run(ctx3); err != nil {
		t.Fatalf("a Run after the first returned: %v", err)
	}
}

// TestDialNilServeNoSYN (D3's N7 on #809): with no serve function, Dial and
// Run return at once and no SYN reaches the listener; nor with no
// BeforeDial, nor with no target. Control: a dialer that dials with no
// serve function, whose connection the listener has queued before the
// probe's.
func TestDialNilServeNoSYN(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	addr := netip.MustParseAddrPort(ln.Addr().String())
	for name, mod := range map[string]func(*DialConfig){
		"no serve function": func(c *DialConfig) { c.Serve = nil },
		"no BeforeDial":     func(c *DialConfig) { c.BeforeDial = nil },
		"no target":         func(c *DialConfig) { c.Target.Store(nil) },
	} {
		d, target := dialFor(t, nil, &served{}, mod)
		if name != "no target" {
			target.Store(&DialTarget{SensorID: testSensor, Generation: 2, Addr: addr, Pin: "sha256:00"})
		}
		mod(&d.cfg)
		if err := d.Dial(context.Background()); reasonOf(err) != "" || err == nil {
			t.Fatalf("%s: dial %v", name, err)
		}
		if name == "no serve function" {
			if err := d.Run(context.Background()); err != nil {
				t.Fatalf("%s: Run %v", name, err)
			}
		}
		if !noSYN(t, ln) {
			t.Fatalf("%s: a SYN reached the listener", name)
		}
		if st := d.Stats(); st.Dials != 0 {
			t.Fatalf("%s: %d dials", name, st.Dials)
		}
	}
}

// TestDialAddrPortOnly (D3's N8 on #809): the dial takes the enrolment's
// address as a netip.AddrPort, an IP literal and port, and no field of the
// target or the configuration carries an address as text a resolver could
// read. A target with no valid address makes no dial. Control: a target
// whose Addr is a string.
func TestDialAddrPortOnly(t *testing.T) {
	ty := reflect.TypeFor[DialTarget]()
	f, ok := ty.FieldByName("Addr")
	if !ok || f.Type != reflect.TypeFor[netip.AddrPort]() {
		t.Fatalf("DialTarget.Addr is %v", f.Type)
	}
	for i := range ty.NumField() {
		if g := ty.Field(i); g.Type.Kind() == reflect.String && g.Name != "SensorID" && g.Name != "Pin" {
			t.Fatalf("DialTarget.%s is text", g.Name)
		}
	}
	ct := reflect.TypeFor[DialConfig]()
	for i := range ct.NumField() {
		if g := ct.Field(i); g.Type.Kind() == reflect.String {
			t.Fatalf("DialConfig.%s is text", g.Name)
		}
	}
	d, target := dialFor(t, nil, &served{}, nil)
	target.Store(&DialTarget{SensorID: testSensor, Generation: 2, Pin: "sha256:00"})
	if err := d.Dial(context.Background()); reasonOf(err) != "" || err == nil || d.Stats().Dials != 0 {
		t.Fatalf("a zero address: %v, %d dials", err, d.Stats().Dials)
	}
}

// TestDialExpired (CH-1, SL-8): a dial due at or after not_after is not
// made: no SYN, no BeforeDial (SL-30's count in 6b; D6's N3 on #828),
// counted expired, and one sensor.link_refused (expired) under C8-5's cap
// for two. Controls: the expiry check removed, which dials; the expiry
// check after BeforeDial, which runs it.
func TestDialExpired(t *testing.T) {
	w := &refusals{}
	r := newRig(t, func(o *Options) { o.Refused = w.write })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	var before atomic.Int32
	d, target := dialFor(t, nil, &served{}, func(c *DialConfig) {
		c.Link = r.l
		c.Now = func() time.Time { return now }
		c.BeforeDial = func(context.Context, DialTarget) error { before.Add(1); return nil }
	})
	target.Store(&DialTarget{SensorID: testSensor, Generation: 2, Addr: netip.MustParseAddrPort(ln.Addr().String()), Pin: "sha256:00", NotAfter: now})
	for range 2 {
		if err := d.Dial(context.Background()); reasonOf(err) != DialExpired {
			t.Fatalf("dial: %v", err)
		}
	}
	if !noSYN(t, ln) {
		t.Fatal("a SYN reached the listener")
	}
	if st := d.Stats(); st.Dials != 0 || st.Failures[DialExpired] != 2 {
		t.Fatalf("stats %+v", st)
	}
	if n := before.Load(); n != 0 {
		t.Fatalf("BeforeDial ran %d times for an expired enrolment", n)
	}
	if got := w.all(); len(got) != 1 || got[0].Reason != audit.RefusedExpired || got[0].Generation != 2 {
		t.Fatalf("records %+v, want one expired", got)
	}
}

// TestDialBeforeDialForbids (SL-30's "a save that fails forbids the
// dial"): an error from BeforeDial makes no dial and no SYN. Control: the
// error ignored, which dials.
func TestDialBeforeDialForbids(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var seen []DialTarget
	d, target := dialFor(t, nil, &served{}, func(c *DialConfig) {
		c.BeforeDial = func(_ context.Context, dt DialTarget) error {
			seen = append(seen, dt)
			return errors.New("test: the run file was not saved")
		}
	})
	target.Store(&DialTarget{SensorID: testSensor, Generation: 2, Addr: netip.MustParseAddrPort(ln.Addr().String()), Pin: "sha256:00"})
	if err := d.Dial(context.Background()); err == nil || reasonOf(err) != "" {
		t.Fatalf("dial: %v", err)
	}
	if !noSYN(t, ln) || d.Stats().Dials != 0 || len(seen) != 1 || seen[0].Generation != 2 {
		t.Fatalf("dials %d, BeforeDial saw %+v", d.Stats().Dials, seen)
	}
}

// fakeClock is Run's clock: Sleep records each wait and moves Now by it.
type fakeClock struct {
	mu    sync.Mutex
	now   time.Time
	waits []time.Duration
	stop  int // cancel once this many waits are recorded
	done  context.CancelFunc
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) pass(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	c.mu.Lock()
	c.waits = append(c.waits, d)
	c.now = c.now.Add(d)
	n := len(c.waits)
	c.mu.Unlock()
	if n >= c.stop {
		c.done()
	}
	return ctx.Err()
}

// scripted is a serve function that returns each of its ends in turn, the
// clock moved by each one's length first.
type scripted struct {
	clk  *fakeClock
	ends []struct {
		last time.Duration
		end  error
	}
	n int
}

func (s *scripted) serve(context.Context, Peer, io.ReadWriter) error {
	e := s.ends[min(s.n, len(s.ends)-1)]
	s.n++
	s.clk.pass(e.last)
	return e.end
}

// runScript runs a dialer to s's end until stop waits are recorded.
func runScript(t *testing.T, ends []struct {
	last time.Duration
	end  error
}, stop int, jitter float64) ([]time.Duration, int) {
	t.Helper()
	s := newSensorSide(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clk := &fakeClock{now: time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC), stop: stop, done: cancel}
	sc := &scripted{clk: clk, ends: ends}
	d, _ := dialFor(t, s, nil, func(c *DialConfig) {
		c.Serve, c.Now, c.Sleep, c.Jitter = sc.serve, clk.Now, clk.Sleep, func() float64 { return jitter }
	})
	if err := d.Run(ctx); err != nil {
		t.Fatal(err)
	}
	return clk.waits, sc.n
}

type end = struct {
	last time.Duration
	end  error
}

// TestDialBackoff (SL-20): failed connections wait 1 s, doubling to 60 s,
// with 20 % jitter either way; a connection whose hello was accepted resets it only
// when it lasted 60 s. Controls: no doubling (the third wait is 1 s); a
// reset after any accepted hello (the wait after the 59 s connection is
// 1 s); a reset after any 60 s connection, hello or not (the wait after
// the 60 s connection with no hello is 1 s); no jitter (the jittered waits
// are the plain ones).
func TestDialBackoff(t *testing.T) {
	plain := errors.New("test: closed")
	ends := make([]end, 8)
	for i := range ends {
		ends[i] = end{0, plain}
	}
	waits, _ := runScript(t, ends, 8, 0.5)
	want := []time.Duration{1, 2, 4, 8, 16, 32, 60, 60}
	for i := range want {
		if waits[i] != want[i]*time.Second {
			t.Fatalf("waits %v, want %v (seconds)", waits, want)
		}
	}
	for _, j := range []struct {
		r    float64
		want time.Duration
	}{{0, 800 * time.Millisecond}, {0.99, 1196 * time.Millisecond}} {
		if w, _ := runScript(t, []end{{0, plain}}, 1, j.r); w[0] != j.want {
			t.Fatalf("jitter %v: %s, want %s", j.r, w[0], j.want)
		}
	}
	hello := &ConnEnd{HelloAccepted: true}
	waits, _ = runScript(t, []end{{0, plain}, {0, plain}, {0, plain}, {60 * time.Second, hello}, {59 * time.Second, hello}}, 5, 0.5)
	if want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, time.Second, 2 * time.Second}; !reflect.DeepEqual(waits, want) {
		t.Fatalf("waits %v, want %v", waits, want)
	}
	// A connection that lasted 60 s with no hello accepted keeps the
	// back-off doubling (D6's N2 on #828).
	waits, _ = runScript(t, []end{{0, plain}, {0, plain}, {60 * time.Second, &ConnEnd{}}, {0, plain}}, 4, 0.5)
	if want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}; !reflect.DeepEqual(waits, want) {
		t.Fatalf("no hello: waits %v, want %v", waits, want)
	}
}

// TestRedialAfterRunComplete (CH-38): after a connection on which the node
// saw the run finished, the dialer redials with no wait, at most once in
// RedialFloor; a clean close the node did not see as finished takes the
// back-off. Controls: a redial at once after any clean close (the nil end
// takes no wait); RedialFloor removed (the second run-complete within 10 s
// takes no wait).
func TestRedialAfterRunComplete(t *testing.T) {
	done := &ConnEnd{HelloAccepted: true, RunComplete: true}
	// run-complete: no wait; run-complete 0 s later: the back-off (1 s);
	// run-complete 10 s after the first fast redial: no wait; a clean close
	// the node did not see as finished: the back-off (2 s).
	waits, n := runScript(t, []end{{0, done}, {0, done}, {9 * time.Second, done}, {10 * time.Second, nil}, {0, nil}}, 2, 0.5)
	if want := []time.Duration{time.Second, 2 * time.Second}; !reflect.DeepEqual(waits, want) || n != 4 {
		t.Fatalf("waits %v after %d connections, want %v after 4", waits, n, want)
	}
	if RedialFloor != 10*time.Second {
		t.Fatalf("RedialFloor %s", RedialFloor)
	}
}

// TestPeerOnlyFromHandshake (D3's B4 on #809; D3's N1 and D6's B2 (b) on
// #828; D3's N2 and D6's N11 on #830): no exported function or method of
// this package, whatever the method's receiver, has a result that
// holds a Peer, read by holdsPeer, so a chan Peer or a func returning one
// is refused as a bare Peer is (D4-135 item 7.1.1; D3's N2 on #828, whose
// mutant, an unexported struct holding a chan Peer and an exported
// function returning that channel, is the control), and a Peer's zero value, the only one another package can make, is not
// valid. In the package's non-test files, the one Peer literal with fields
// is newPeer's, no statement writes a Peer's field, and newPeer is used
// once, called by Dial; and no package-level variable, exported or not,
// and no exported struct field other than DialConfig.Serve, has a type
// that holds a Peer. Controls: an exported constructor of a Peer; an
// exported variable holding a valid Peer; an exported function returning a
// map of them; one filling a Peer through a pointer argument; an exported
// struct with a Peer field, returned by an exported function; a method
// that sets a Peer's field; newPeer called from a second function; an
// exported variable set to the handshake's Peer in Dial (D6's N8); an
// exported struct field of a map of *Peer; an exported channel of Peer; an
// exported func-typed variable set in Dial to a closure that returns the
// handshake's Peer; the same in an unexported variable; an exported method
// returning a Peer on an unexported type that an exported function returns
// (D3's zzpbox on #830), and the same returning a chan Peer from a field
// (D6's d6box on #830).
//
// What this source check does not cover: a Peer passed out through an
// interface value (an any, an error or another interface type), through
// reflect, or through unsafe. The guard it backs is newPeer being called
// only by Dial, after a handshake that returned nil; the check reads the
// ways out it can name, and D1 records the rest as a risk (#828).
func TestPeerOnlyFromHandshake(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	funcs := 0
	for _, p := range pkgs {
		for _, f := range p.Files {
			for _, decl := range f.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || !fd.Name.IsExported() || fd.Type.Results == nil {
					continue
				}
				funcs++
			}
		}
	}
	if funcs < 20 {
		t.Fatalf("only %d exported functions read", funcs)
	}
	if (Peer{}).Valid() {
		t.Fatal("a zero Peer is valid")
	}
	lits, writes, uses, calls, exposed, results := peerRule(t, fset, pkgs)
	// Each exported function's or method's results are read by holdsPeer,
	// so a Peer inside a channel, a function type or a map is refused as a
	// bare one is (D4-135 item 7.1.1; D3's N2 on #828).
	if len(results) != 0 {
		t.Errorf("exported functions or methods whose results hold a Peer: %q, want none", results)
	}
	// DialConfig.Serve is the one sanctioned holder: the serve function the
	// dialer hands each handshake's Peer to.
	if !slices.Equal(exposed, []string{"DialConfig.Serve"}) {
		t.Errorf("package-level variables or exported fields that hold a Peer: %q, want DialConfig.Serve alone", exposed)
	}
	if !slices.Equal(lits, []string{"Dialer.newPeer"}) {
		t.Errorf("Peer literals with fields in %q, want in Dialer.newPeer alone", lits)
	}
	if len(writes) != 0 {
		t.Errorf("writes to a Peer's fields in %q, want none", writes)
	}
	if !slices.Equal(uses, []string{"Dialer.Dial"}) || !slices.Equal(calls, []string{"Dialer.Dial"}) {
		t.Errorf("newPeer used in %q and called in %q, want one call, in Dialer.Dial", uses, calls)
	}
}

// peerRule reads the package's non-test files with their types (D3's N1
// and D6's B2 (b) on #828), and returns, by the function each is in
// ("Type.method", or "" outside any): each Peer literal with fields, each
// write to a Peer's field (an assignment, ++ or --, or its address taken),
// and each use and each call of newPeer. A literal whose type is elided,
// as in a map's or a slice's, has the type Peer too. It also returns each
// package-level variable and each exported struct field whose type holds
// a Peer (D6's N8, D3's N1 and D1 on #828), so no handshake's Peer is kept
// where code outside Dial can reach it.
func peerRule(t *testing.T, fset *token.FileSet, pkgs map[string]*ast.Package) (lits, writes, uses, calls, exposed, results []string) {
	t.Helper()
	p, ok := pkgs["sensorlink"]
	if !ok || len(pkgs) != 1 {
		t.Fatalf("packages %v", slices.Collect(maps.Keys(pkgs)))
	}
	var files []*ast.File
	for _, name := range slices.Sorted(maps.Keys(p.Files)) {
		files = append(files, p.Files[name])
	}
	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
	conf := types.Config{Importer: importer.ForCompiler(fset, "source", nil)}
	pkg, err := conf.Check("otsec.local/otsec/platform/sensorlink", fset, files, info)
	if err != nil {
		t.Fatal(err)
	}
	peerT := pkg.Scope().Lookup("Peer").Type()
	dialerT := pkg.Scope().Lookup("Dialer").Type()
	np, _, _ := types.LookupFieldOrMethod(types.NewPointer(dialerT), true, pkg, "newPeer")
	if np == nil {
		t.Fatal("no Dialer.newPeer")
	}
	isPeer := func(ty types.Type) bool {
		if pt, ok := ty.(*types.Pointer); ok {
			ty = pt.Elem()
		}
		return types.Identical(ty, peerT)
	}
	for _, f := range files {
		for _, decl := range f.Decls {
			in := ""
			if fd, ok := decl.(*ast.FuncDecl); ok {
				in = fd.Name.Name
				if fd.Recv != nil {
					in = recvName(fd.Recv.List[0].Type) + "." + in
				}
				// Every exported method, whatever its receiver: one on an
				// unexported type is called through an exported function that
				// returns that type (D3's N2 and D6's N11 on #830).
				if fd.Name.IsExported() && fd.Type.Results != nil {
					for _, r := range fd.Type.Results.List {
						if holdsPeer(info.TypeOf(r.Type), peerT, map[types.Type]bool{}) {
							results = append(results, in)
						}
					}
				}
			}
			write := func(e ast.Expr) {
				if sel, ok := ast.Unparen(e).(*ast.SelectorExpr); ok {
					if s := info.Selections[sel]; s != nil && s.Kind() == types.FieldVal && isPeer(s.Recv()) {
						writes = append(writes, in)
					}
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CompositeLit:
					if isPeer(info.TypeOf(x)) && len(x.Elts) > 0 {
						lits = append(lits, in)
					}
				case *ast.AssignStmt:
					for _, l := range x.Lhs {
						write(l)
					}
				case *ast.IncDecStmt:
					write(x.X)
				case *ast.UnaryExpr:
					if x.Op == token.AND {
						write(x.X)
					}
				case *ast.CallExpr:
					if sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok && info.Uses[sel.Sel] == np {
						calls = append(calls, in)
					}
				case *ast.Ident:
					if info.Uses[x] == np {
						uses = append(uses, in)
					}
				}
				return true
			})
		}
	}
	sc := pkg.Scope()
	for _, name := range sc.Names() {
		switch o := sc.Lookup(name).(type) {
		case *types.Var:
			if holdsPeer(o.Type(), peerT, map[types.Type]bool{}) { // exported or not
				exposed = append(exposed, "var "+name)
			}
		case *types.TypeName:
			if st, ok := o.Type().Underlying().(*types.Struct); ok {
				for f := range st.Fields() {
					if f.Exported() && holdsPeer(f.Type(), peerT, map[types.Type]bool{}) {
						exposed = append(exposed, name+"."+f.Name())
					}
				}
			}
		}
	}
	return lits, writes, uses, calls, exposed, results
}

// holdsPeer reports whether a value of type ty holds a Peer: is one, or
// holds one through a pointer, a slice, an array, a map's key or value, a
// channel's element, a function type's parameter or result (a closure
// that hands one out, or takes one in; D3's N1 and D1 on #828), a named
// non-struct type's underlying type, or an unnamed struct's field. A named
// struct type's fields are read on their own.
func holdsPeer(ty, peerT types.Type, seen map[types.Type]bool) bool {
	if types.Identical(ty, peerT) {
		return true
	}
	if seen[ty] {
		return false
	}
	seen[ty] = true
	switch x := ty.(type) {
	case *types.Named:
		if _, ok := x.Underlying().(*types.Struct); ok {
			return false
		}
		return holdsPeer(x.Underlying(), peerT, seen)
	case *types.Pointer:
		return holdsPeer(x.Elem(), peerT, seen)
	case *types.Slice:
		return holdsPeer(x.Elem(), peerT, seen)
	case *types.Array:
		return holdsPeer(x.Elem(), peerT, seen)
	case *types.Map:
		return holdsPeer(x.Key(), peerT, seen) || holdsPeer(x.Elem(), peerT, seen)
	case *types.Chan:
		return holdsPeer(x.Elem(), peerT, seen)
	case *types.Signature:
		for _, tu := range []*types.Tuple{x.Params(), x.Results()} {
			for i := range tu.Len() {
				if holdsPeer(tu.At(i).Type(), peerT, seen) {
					return true
				}
			}
		}
	case *types.Struct:
		for f := range x.Fields() {
			if holdsPeer(f.Type(), peerT, seen) {
				return true
			}
		}
	}
	return false
}

func recvName(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.StarExpr:
		return recvName(x.X)
	case *ast.Ident:
		return x.Name
	case *ast.IndexExpr:
		return recvName(x.X)
	}
	return ""
}

// TestInsecureSkipVerifyOneFile (HR-15; D3's N9 on #809): every non-test Go
// file of the module is read, and InsecureSkipVerify is set in one only,
// this package's dial.go. Only a go.mod file closes a directory, as in
// TestOnlySensorlinkImports' walk. Control: a second file that sets it.
func TestInsecureSkipVerifyOneFile(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("no module root at %s: %v", root, err)
	}
	var setters []string
	read := 0
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root {
				if fi, err := os.Stat(filepath.Join(p, "go.mod")); err == nil && !fi.IsDir() {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		read++
		set := false
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.KeyValueExpr:
				if id, ok := x.Key.(*ast.Ident); ok && id.Name == "InsecureSkipVerify" {
					set = true
				}
			case *ast.SelectorExpr:
				if x.Sel.Name == "InsecureSkipVerify" {
					set = true
				}
			}
			return true
		})
		if set {
			rel, _ := filepath.Rel(root, p)
			setters = append(setters, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if read < 200 {
		t.Fatalf("only %d non-test Go files read", read)
	}
	if len(setters) != 1 || setters[0] != "platform/sensorlink/dial.go" {
		t.Fatalf("InsecureSkipVerify is set in %v, want platform/sensorlink/dial.go alone", setters)
	}
}
