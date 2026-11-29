package node

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"otsec.local/otsec/contracts/asset"
	"otsec.local/otsec/contracts/authz"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/platform/node/nodeconfigtest"
	"otsec.local/otsec/platform/sensorlink"
	"otsec.local/otsec/platform/store"
)

// P4-4-DE PR 6b: the manager's half of the dial (sensordial.go). The dial
// is unwired (F-027's gate): the test sets the manager's slinks and sdials,
// which nothing in the product sets. The sensor's end is a TLS listener on
// 127.0.0.1 with a key made in memory; "no SYN" is read there, as its
// accept count, and as the dialer's target left nil, under which the
// dialer makes no connect (sensorlink's TestDialNilServeNoSYN). Desk only:
// no sensor and no device.

// dialEndHost is the sensor's end's loopback address: not 127.0.0.1, which the
// configuration's simulated relay declares, so the enrolment is no asset's
// (SL-9).
const dialEndHost = "127.0.0.2"

// dialEnd is the sensor's end: it accepts, counts, completes the TLS
// handshake, writes one byte and holds the connection, or with drop set
// closes each connection at once.
type dialEnd struct {
	ln   net.Listener
	pin  string
	cfg  *tls.Config
	drop bool
	n    atomic.Int32
	// onAccept, when set, runs at each accept.
	onAccept func()
	mu       sync.Mutex
	open     []net.Conn
}

func newDialEnd(t *testing.T, drop bool) *dialEnd {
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
	ln, err := net.Listen("tcp", dialEndHost+":0")
	if err != nil {
		t.Fatal(err)
	}
	s := &dialEnd{ln: ln, pin: sensorlink.PinOf(leaf), drop: drop,
		cfg: &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{sensorlink.ALPN}, ClientAuth: tls.RequireAnyClientCert,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}}}}
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range s.open {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.n.Add(1)
			if s.onAccept != nil {
				s.onAccept()
			}
			if s.drop {
				_ = c.Close()
				continue
			}
			s.mu.Lock()
			s.open = append(s.open, c)
			s.mu.Unlock()
			go func() {
				tc := tls.Server(c, s.cfg)
				if tc.Handshake() == nil {
					_, _ = tc.Write([]byte{1})
				}
			}()
		}
	}()
	return s
}

func (s *dialEnd) addr() netip.AddrPort { return netip.MustParseAddrPort(s.ln.Addr().String()) }

// dialLink is the sensor's link, run file and health that the manager
// dials with, kept across a node restart as the node's files are.
type dialLink struct {
	t     *testing.T
	e     *enrolNode
	s     *dialEnd
	cs    *memCursor
	pins  *memPinStore
	path  string
	sink  *linkHealth
	file  *sensorlink.RunFile
	l     *sensorlink.Link
	sd    *sensorDial
	peers atomic.Int32
	// entry, when set, is the configuration's entry in place of the
	// sensor's end's address and pin.
	entry *netip.AddrPort
}

func newDialLink(t *testing.T, e *enrolNode, s *dialEnd) *dialLink {
	d := &dialLink{t: t, e: e, s: s, cs: &memCursor{}, pins: &memPinStore{m: map[uint64]string{}},
		path: filepath.Join(e.dir, "sensorrun.json"), sink: &linkHealth{}}
	d.make()
	return d
}

// fastSleep is the dialer's back-off in a test: a millisecond.
func fastSleep(ctx context.Context, _ time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Millisecond):
		return nil
	}
}

// make makes the link, the run file and the dial over the node's current
// runtime, gives them to the manager, and applies the run file at the
// start, as the node will once wired.
func (d *dialLink) make() {
	d.t.Helper()
	r := d.e.r
	d.file = sensorlink.OpenRunFile(d.path)
	h := sensorlink.NewHealth(sensorlink.HealthConfig{SensorID: sensorID, Sink: d.sink, Monotonic: r.opt.Mono,
		Now: func() time.Time { return time.Now().UTC() }, Raise: func(string, string) {}, File: d.file})
	stream := NetObservationStream(sensorID)
	l, err := sensorlink.New(sensorlink.Config{NodeID: r.cfg.NodeID, SensorID: sensorID, EvidenceClass: asset.Simulated, OutageHours: 1,
		ObservationQuota: 64 << 20, Stream: stream}, sensorlink.Options{Assets: r.cfg.assets, Store: liveAppender{r, stream}, Monotonic: r.opt.Mono,
		Received: r.received, Now: func() time.Time { return time.Now().UTC() }, Cursor: d.cs, Pins: d.pins, Raise: func(string, string) {},
		Health: h, Timeouts: sensorlink.ConnTimeouts{Hello: 10 * time.Second, Idle: time.Hour}})
	if err != nil {
		d.t.Fatal(err)
	}
	if err := d.file.Start(bg, l); err != nil {
		d.t.Logf("the run file's start: %v", err)
	}
	d.l = l
	addr := d.s.addr()
	if d.entry != nil {
		addr = *d.entry
	}
	d.sd = &sensorDial{addr: addr, pin: d.s.pin, file: d.file, health: h, sleep: fastSleep, ctlKey: d.e.key,
		serve: func(_ context.Context, p sensorlink.Peer, conn io.ReadWriter) error {
			if p.SensorID() == sensorID {
				d.peers.Add(1)
			}
			_, err := io.ReadFull(conn, make([]byte, 1))
			return errors.Join(err, errors.New("test: served"))
		}}
	heldManager(r, func() {
		r.smgr.slinks = map[string]*sensorlink.Link{sensorID: l}
		r.smgr.sdials = map[string]*sensorDial{sensorID: d.sd}
	})
}

// enrol applies a new enrolment of the sensor's end's address and pin.
func (d *dialLink) enrol() {
	d.t.Helper()
	dec := enrolDecision(40, "1", d.s.pin, authz.SensorEnrolNew, d.e.pin)
	dec.Body.SensorAddress = d.s.addr().String()
	if p := d.e.decide(dec); p.state != partDone {
		d.t.Fatalf("the enrolment: %+v", p)
	}
}

// waitSYN waits until the sensor's end has accepted at least n, within a
// bound; it reports false when it has not.
func (d *dialLink) waitSYN(n int32) bool {
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if d.s.n.Load() >= n {
			return true
		}
	}
	return false
}

// noDial is the check of a "no dial" leg: after a step, the target is nil
// and the sensor's end has seen no SYN; under a control the target is set,
// and the SYN it gives is waited for and reported.
func (d *dialLink) noDial(what string) error {
	d.t.Helper()
	sensorStep(d.t, d.e.r)
	var tgt *sensorlink.DialTarget
	var why string
	heldManager(d.e.r, func() { tgt, why = d.sd.target.Load(), d.sd.why })
	if tgt != nil {
		if d.waitSYN(1) {
			return fmt.Errorf("%s: the target is set and the sensor's end saw %d SYNs", what, d.s.n.Load())
		}
		return fmt.Errorf("%s: the target is set", what)
	}
	if n := d.s.n.Load(); n != 0 {
		return fmt.Errorf("%s: %d SYNs", what, n)
	}
	if why == "" {
		return fmt.Errorf("%s: no reason recorded", what)
	}
	return nil
}

// TestSensorDialServed (section 1.1): an enrolment applied with the
// configuration's entry equal to it, and the manager dials the sensor at
// the next step, and serves the handshake's Peer, of the enrolment's
// sensor_id. The positive leg every "no dial" control below turns back on.
func TestSensorDialServed(t *testing.T) {
	e := newEnrolNode(t, nil)
	s := newDialEnd(t, false)
	d := newDialLink(t, e, s)
	d.enrol()
	sensorStep(t, e.r)
	if !d.waitSYN(1) {
		t.Fatal("the manager did not dial an enrolled sensor")
	}
	for deadline := time.Now().Add(10 * time.Second); d.peers.Load() == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no connection served with the enrolment's sensor_id")
		}
	}
	if n, listed, _ := d.file.Dials(s.addr(), s.pin); !listed || n < 1 {
		t.Fatalf("the pair's count: %d, listed %v", n, listed)
	}
}

// TestSensorUnparseableRecordDialsNothing's "no dial" half is
// TestSensorUnparseableRecordNoDial (C13's M-10 node leg; section 1.3): a
// record in the fold that cannot be parsed leaves the sensor state unknown,
// and the manager does not dial. Control: a manager that dials whatever
// the state (dialAnyState).
func TestSensorUnparseableRecordNoDial(t *testing.T) {
	withControl(t, "dialAnyState", &dialAnyState, func() error {
		e := newEnrolNode(t, nil)
		d := newDialLink(t, e, newDialEnd(t, false))
		d.enrol()
		revokedRecord(t, e.r, testPin("c"))
		faultFold(t, e.r, lastAudit(t, e.r))
		return d.noDial("an unparseable fold record")
	})
}

// TestLinkKeyFaultNoSYN and TestLinkKeyClashNoDial (F11's dial legs of
// TestLinkKeyFaultNodeStarts and TestLinkKeyClash; section 1.9 item 11,
// NK-5): with the link key faulty, or refused for a clash with the key
// register, the reader leaves the manager no key and the fault standing,
// and the manager makes no dialer and sets no target: no SYN. The faults
// are those tests' reader results, set here as the reader leaves them
// (linkKey nil, linkFault the reader's text), after an enrolment that needs
// the key. Control: a dial with the key faulty (dialNoKeyCheck, with the
// test's key).
func TestLinkKeyFaultNoSYN(t *testing.T) {
	linkKeyNoDial(t, "the link key file is missing")
}

func TestLinkKeyClashNoDial(t *testing.T) {
	linkKeyNoDial(t, "the link key's public key is also a key of the node key register")
}

func linkKeyNoDial(t *testing.T, fault string) {
	withControl(t, "dialNoKeyCheck", &dialNoKeyCheck, func() error {
		e := newEnrolNode(t, nil)
		d := newDialLink(t, e, newDialEnd(t, false))
		d.enrol()
		heldManager(e.r, func() { e.r.smgr.linkKey, e.r.smgr.linkFault = nil, fault })
		return d.noDial("link key: " + fault)
	})
}

// TestSensorAddressNotAssetAtDial (SL-9 "at each dial"; section 1.1): an
// enrolment held, then an asset whose ip_address is observed at the
// sensor's address added, and the node restarted: sensor-address-is-asset
// stands from the load, and each dial's own check refuses the dial: no
// SYN. Control: the check at each dial removed (dialAddrAtDialOff), which
// dials the address named only in an ip_address observation; the test's
// listener sees the SYN.
func TestSensorAddressNotAssetAtDial(t *testing.T) {
	withControl(t, "dialAddrAtDialOff", &dialAddrAtDialOff, func() error {
		e := newEnrolNode(t, nil)
		s := newDialEnd(t, false)
		d := newDialLink(t, e, s)
		d.enrol()
		e.assets = []asset.Asset{slAsset(t, "3c8e5f21-9d40-4b6c-8f32-8d5e1e7b9c24", "192.0.2.21", "192.0.2.21", s.addr().Addr().String())}
		e.restart(t)
		d.make()
		sensorStep(t, e.r)
		if n := countAlarms(e.st, AlarmSensorAddressIsAsset); n != 1 {
			return fmt.Errorf("%d %s alarms, want 1", n, AlarmSensorAddressIsAsset)
		}
		// The dialer has tried: its BeforeDial refusal is the check's.
		for deadline := time.Now().Add(10 * time.Second); d.sd.refused.Load() == 0; time.Sleep(5 * time.Millisecond) {
			if d.s.n.Load() > 0 {
				return fmt.Errorf("a SYN to an asset's address: %d", d.s.n.Load())
			}
			if time.Now().After(deadline) {
				return errors.New("the dialer made no attempt")
			}
		}
		if n := d.s.n.Load(); n != 0 {
			return fmt.Errorf("a SYN to an asset's address: %d", n)
		}
		return nil
	})
}

// TestSensorDialEntryEqualsEnrolment (SL-9; section 1.1, "When it
// dials"): a configuration entry whose address is not the live
// enrolment's, as an edited entry after a restart is, is not dialled.
// Control: a manager that does not compare the entry (dialEntryUnchecked).
// TestEditedEntryClosesShutdown's close of the old connection is not this
// leg.
func TestSensorDialEntryEqualsEnrolment(t *testing.T) {
	withControl(t, "dialEntryUnchecked", &dialEntryUnchecked, func() error {
		e := newEnrolNode(t, nil)
		s := newDialEnd(t, false)
		d := &dialLink{t: t, e: e, s: s, cs: &memCursor{}, pins: &memPinStore{m: map[uint64]string{}},
			path: filepath.Join(e.dir, "sensorrun.json"), sink: &linkHealth{}}
		other := netip.AddrPortFrom(s.addr().Addr(), s.addr().Port()+1)
		d.entry = &other
		d.make()
		d.enrol()
		return d.noDial("an entry that is not the enrolment")
	})
}

// TestNoDialWithoutPosition (section 1.1, "When it dials"; D4's B5 on
// #633), the intake leg: with the sensor's intake not started (its
// database not open), no SYN, and sensor-state-unread stands with cause
// position. Control: a node that dials with the position unread
// (dialPositionUnchecked). The cursor leg, a cursor whose read fails, is
// refused twice over, by the manager and by SL-30's BeforeDial, so it has
// no control of its own here; sensorlink's TestDialLimit holds SL-30's.
func TestNoDialWithoutPosition(t *testing.T) {
	failNet := func(ctx context.Context, env c5.StartupEnv, p c5.StartupPolicy) c5.Report {
		rep := c5.RunStartup(ctx, env, p)
		if db, ok := store.AsDB(rep.Store); ok {
			db.Close()
		}
		return rep
	}
	withControl(t, "dialPositionUnchecked", &dialPositionUnchecked, func() error {
		e := newEnrolNodeSeams(t, SensorSeams{})
		d := newDialLink(t, e, newDialEnd(t, false))
		d.enrol()
		e.seams = SensorSeams{Startup: failNet}
		e.restart(t)
		d.make()
		if err := d.noDial("the intake not started"); err != nil {
			return err
		}
		if un := unreadAlarms(e); len(un) == 0 || !strings.Contains(strings.Join(un, "\n"), "cause position") {
			return fmt.Errorf("sensor-state-unread alarms %q, want one with cause position", un)
		}
		return nil
	})
}

// TestSensorRevokeFastPathStopsDial (section 1.3, the fast path; D4-134
// item 3.1): a pending node.sensor_revoke file naming the live sensor
// holds it, and the manager's dialer target is cleared: no SYN. Control: a
// fast path and a dial step that leave the target set (dialHeldKept).
func TestSensorRevokeFastPathStopsDial(t *testing.T) {
	withControl(t, "dialHeldKept", &dialHeldKept, func() error {
		e, off := newEnrolNodeAdmin(t)
		d := newDialLink(t, e, newDialEnd(t, false))
		d.enrol()
		env := signAdmin(t, authz.KindNodeSensorRevoke, func(p *authz.AdminRequest) {
			p.NodeSensorRevoke = &authz.NodeSensorRevokeBody{SensorID: sensorID, Generation: "1", SensorSPKI: d.s.pin, Reason: authz.SensorRevokeLost}
		})
		writeAdminFile(t, e.nc, "admin-request-r1.json", authz.KindNodeSensorRevoke, env)
		off.Add(int64(RevokeFastPathEvery)) // the fast path's next read is due
		if err := d.noDial("a pending revocation file"); err != nil {
			return err
		}
		if n := countAlarms(e.st, AlarmSensorRevokePending); n != 1 {
			return fmt.Errorf("%d %s alarms, want 1", n, AlarmSensorRevokePending)
		}
		return nil
	})
}

// newEnrolNodeAdmin is newEnrolNode with admin_dir in the locked tls_dir,
// and the node's monotonic clock moved on by off, as
// TestSensorRevokeFastPath has them.
func newEnrolNodeAdmin(t *testing.T) (*enrolNode, *atomic.Int64) {
	t.Helper()
	nc, dir := enrolConfig(t, func(n *nodeconfigtest.Config) { n.AdminDir = n.TLSDir })
	if err := store.CreateDir(nc.TLSDir, ""); err != nil {
		t.Fatal(err)
	}
	lockTLS(t, nc)
	locked := *nc
	t.Cleanup(func() { locked.UnlockTLS() })
	off := &atomic.Int64{}
	base := time.Now()
	mono := func() time.Duration { return time.Since(base) + time.Duration(off.Load()) }
	e := &enrolNode{nc: nc, dir: dir, key: testLinkKey(t, nc.NodeID)}
	e.pin = e.key.Pin()
	st := NewStatus(filepath.Join(dir, "status.json"), nil, nil)
	r, err := Start(bg, parse(t, nc), RuntimeOptions{Status: st, Group: c5.GroupOptions{MaxEvents: 10, MaxWait: 5 * time.Millisecond},
		BusyTimeout: heldBusyTimeout, Mono: mono})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	waitSensor(t, r)
	e.r, e.st = r, st
	heldManager(r, func() { r.smgr.linkKey = e.key })
	sensorStep(t, r)
	return e, off
}

// TestSensorRearm (SL-30's re-arm; SL-T23 (l), in process; section 1.1,
// "The re-arm"): a pair that has not answered, three dials, then none, and
// sensor-dial-limit stands. A re-arm request naming the live address and
// pin grants three more, then none, and its sensor.redial-granted record,
// naming the request's hash and the person it claims, is written before the
// first of them. The same request put back grants nothing. Control: a
// manager that does not compare the request's address and pin with the
// live enrolment (rearmNoCompare), given a request naming another pin,
// which grants three dials.
func TestSensorRearm(t *testing.T) {
	e, _ := newEnrolNodeAdmin(t)
	s := newDialEnd(t, true)
	d := newDialLink(t, e, s)
	var grantedAt []int32 // the accept count when each record was written
	d.sink.onWrite = func(typ string) {
		if typ == sensorlink.EventRedialGranted {
			grantedAt = append(grantedAt, s.n.Load())
		}
	}
	granted := func() []int32 {
		d.sink.mu.Lock()
		defer d.sink.mu.Unlock()
		return append([]int32(nil), grantedAt...)
	}
	d.enrol()
	sensorStep(t, e.r)
	waitLimit := func(want int32) error {
		for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if d.sd.limit.Load() && s.n.Load() == want {
				return nil
			}
			if s.n.Load() > want {
				return fmt.Errorf("%d SYNs, want %d", s.n.Load(), want)
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("the limit did not stand at %d SYNs (%d)", want, s.n.Load())
			}
		}
	}
	if err := waitLimit(3); err != nil {
		t.Fatal(err)
	}
	// The dialer marks the stretch, then raises the alarm, on its own
	// goroutine (#830's ubuntu job 141477943874 read between the two).
	for deadline := time.Now().Add(10 * time.Second); countAlarms(e.st, sensorlink.AlarmDialLimit) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no %s alarm", sensorlink.AlarmDialLimit)
		}
	}
	if n := countAlarms(e.st, sensorlink.AlarmDialLimit); n != 1 {
		t.Fatalf("%d %s alarms", n, sensorlink.AlarmDialLimit)
	}
	req := func(pin string) []byte {
		b, err := json.Marshal(redialRequest{Schema: RedialRequestSchema, Address: s.addr().Addr().String(), Pin: pin,
			At: time.Now().UTC().Format(time.RFC3339Nano), By: "test-admin"})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	b := req(s.pin)
	writeAdminBytes(t, e.nc, "sensor-redial-1.json", b)
	sensorStep(t, e.r)
	if err := waitLimit(6); err != nil {
		t.Fatal(err)
	}
	if g := granted(); len(g) != 1 || g[0] != 3 {
		t.Fatalf("sensor.redial-granted written at accept counts %v, want once, before the fourth", g)
	}
	writeAdminBytes(t, e.nc, "sensor-redial-1.json", b) // the same act put back
	sensorStep(t, e.r)
	sensorStep(t, e.r)
	if n := s.n.Load(); n != 6 {
		t.Fatalf("the act put back: %d SYNs, want 6", n)
	}
	other := req(testPin("not the sensor's"))
	writeAdminBytes(t, e.nc, "sensor-redial-2.json", other)
	sensorStep(t, e.r)
	if n := s.n.Load(); n != 6 || len(granted()) != 1 {
		t.Fatalf("a request naming another pin: %d SYNs, %d records", n, len(granted()))
	}
	t.Run("control: rearmNoCompare", func(t *testing.T) {
		rearmNoCompare = true
		defer func() { rearmNoCompare = false }()
		sensorStep(t, e.r)
		if !d.waitSYN(7) {
			t.Fatal("the control granted nothing")
		}
	})
}

// TestSensorStopDialledBounded (D1's 7256749335 on #809; D6's N6 on #828):
// a dialled connection whose sensor end has stopped reading, with the send
// buffer full, holds no manager step, and the node's Close returns within
// sensorlink.CloseBound and a margin, well inside SensorStopTimeout. The
// close it bounds is the dialer's (sensorlink's boundedConn), whose control,
// a close that waits as tls.Conn.Close does, is sensorlink's
// TestDialCloseBounded: it takes close_notify's 5 s there.
func TestSensorStopDialledBounded(t *testing.T) {
	e := newEnrolNode(t, nil)
	d := newDialLink(t, e, newDialEnd(t, false))
	full := make(chan struct{})
	var once sync.Once
	d.sd.serve = func(ctx context.Context, _ sensorlink.Peer, conn io.ReadWriter) error {
		dl := conn.(interface{ SetWriteDeadline(time.Time) error })
		buf := make([]byte, 64<<10)
		for {
			_ = dl.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			if _, err := conn.Write(buf); err != nil {
				break
			}
		}
		_ = dl.SetWriteDeadline(time.Time{})
		once.Do(func() { close(full) })
		<-ctx.Done()
		return ctx.Err()
	}
	d.enrol()
	sensorStep(t, e.r)
	select {
	case <-full:
	case <-time.After(time.Minute):
		t.Fatal("the send buffer did not fill")
	}
	sensorStep(t, e.r) // a step is not held by the connection
	start := time.Now()
	e.r.Close()
	took := time.Since(start)
	if bound := sensorlink.CloseBound + 2*time.Second; took > bound {
		t.Fatalf("Close took %s with a dialled connection held, past %s", took, bound)
	}
	t.Logf("Close took %s", took)
}
