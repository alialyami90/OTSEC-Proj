package sensorlink

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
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
	if c := d.tlsConfig(); c.MinVersion != tls.VersionTLS13 || c.MaxVersion != tls.VersionTLS13 {
		t.Fatalf("versions %x to %x", c.MinVersion, c.MaxVersion)
	}
	cs := tls.ConnectionState{Version: tls.VersionTLS12, NegotiatedProtocol: ALPN, PeerCertificates: []*x509.Certificate{s.cert.Leaf}}
	if err := d.verifyConnection(cs); !errors.Is(err, errTLS) {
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
	if c := d.tlsConfig(); c.GetClientCertificate == nil || c.Certificates != nil {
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
	if c := d.tlsConfig(); len(c.NextProtos) != 1 || c.NextProtos[0] != ALPN {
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
	if err := d.verifyConnection(cs); !errors.Is(err, errTLS) {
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

// TestDialPinReadAtHandshake: the pin is the one in force at the
// handshake, not at the dial's start. The enrolment is replaced after the
// TCP connect and before the handshake, and the old pin is refused
// (peer-key). Control: verifyConnection checking the pin the dial began
// with, which serves it.
func TestDialPinReadAtHandshake(t *testing.T) {
	other := selfSigned(t)
	var target *atomic.Pointer[DialTarget]
	ready := make(chan struct{})
	s := newSensorSide(t, func(s *sensorSide) {
		s.before = func() {
			<-ready
			next := *target.Load()
			next.Pin, next.Generation = PinOf(other.Leaf), 3
			target.Store(&next)
		}
	})
	sv := &served{}
	d, tp := dialFor(t, s, sv, nil)
	target = tp
	close(ready)
	if err := d.Dial(context.Background()); reasonOf(err) != DialPeerKey || sv.n.Load() != 0 {
		t.Fatalf("dial: %v, served %d", err, sv.n.Load())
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
	if c := d.tlsConfig(); !c.SessionTicketsDisabled || c.ClientSessionCache != nil {
		t.Fatal("session tickets or a client session cache")
	}
	cs := tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: ALPN, DidResume: true, PeerCertificates: []*x509.Certificate{s.cert.Leaf}}
	if err := d.verifyConnection(cs); !errors.Is(err, errTLS) {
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
// made: no SYN, counted expired, and one sensor.link_refused (expired)
// under C8-5's cap for two. Control: the expiry check removed, which dials.
func TestDialExpired(t *testing.T) {
	w := &refusals{}
	r := newRig(t, func(o *Options) { o.Refused = w.write })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	d, target := dialFor(t, nil, &served{}, func(c *DialConfig) {
		c.Link = r.l
		c.Now = func() time.Time { return now }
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
// 1 s); no jitter (the jittered waits are the plain ones).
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

// TestPeerOnlyFromHandshake (D3's B4 on #809): no exported function or
// method of this package returns a Peer, and a Peer's zero value, the only
// one another package can make, is not valid. Control: an exported
// constructor of a Peer added.
func TestPeerOnlyFromHandshake(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, 0)
	if err != nil {
		t.Fatal(err)
	}
	funcs := 0
	for _, p := range pkgs {
		for name, f := range p.Files {
			for _, decl := range f.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || !fd.Name.IsExported() || fd.Type.Results == nil {
					continue
				}
				if fd.Recv != nil && !ast.IsExported(recvName(fd.Recv.List[0].Type)) {
					continue
				}
				funcs++
				for _, r := range fd.Type.Results.List {
					if returnsPeer(r.Type) {
						t.Errorf("%s: %s returns a Peer", filepath.Base(name), fd.Name.Name)
					}
				}
			}
		}
	}
	if funcs < 20 {
		t.Fatalf("only %d exported functions read", funcs)
	}
	if (Peer{}).Valid() {
		t.Fatal("a zero Peer is valid")
	}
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

func returnsPeer(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.StarExpr:
		return returnsPeer(x.X)
	case *ast.Ident:
		return x.Name == "Peer"
	case *ast.ArrayType:
		return returnsPeer(x.Elt)
	}
	return false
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
