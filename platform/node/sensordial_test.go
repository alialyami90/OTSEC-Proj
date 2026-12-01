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
	// script, when set, runs on each connection after the handshake, with
	// its accept number from 1, in place of the one byte (P4-4-DE PR
	// 6c-2: the sensor's end of a hello). seen is the pin of the key the
	// node offered at the last handshake (NK-4). dropped, while set, closes
	// each connection at once, as drop does.
	script  func(n int32, c *tls.Conn)
	seen    atomic.Pointer[string]
	dropped atomic.Bool
	// seenDER is the certificate the node offered at the last handshake,
	// DER (NK-3's leg: it is made in memory and never stored).
	seenDER atomic.Pointer[[]byte]
}

// endCert makes a sensor's end's key and its certificate's TLS config.
func endCert(t *testing.T) (*tls.Config, string) {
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
	return &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{sensorlink.ALPN}, ClientAuth: tls.RequireAnyClientCert,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}}}, sensorlink.PinOf(leaf)
}

// rekey gives the sensor's end a new key at the same address, as a rekey's
// new host does, and returns its pin.
func (s *dialEnd) rekey(t *testing.T) string {
	cfg, pin := endCert(t)
	s.mu.Lock()
	s.cfg, s.pin = cfg, pin
	s.mu.Unlock()
	return pin
}

func newDialEnd(t *testing.T, drop bool) *dialEnd {
	t.Helper()
	cfg, pin := endCert(t)
	ln, err := net.Listen("tcp", dialEndHost+":0")
	if err != nil {
		t.Fatal(err)
	}
	s := &dialEnd{ln: ln, pin: pin, drop: drop, cfg: cfg}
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
			n := s.n.Add(1)
			if s.onAccept != nil {
				s.onAccept()
			}
			if s.drop || s.dropped.Load() {
				_ = c.Close()
				continue
			}
			s.mu.Lock()
			s.open = append(s.open, c)
			cfg := s.cfg
			s.mu.Unlock()
			go func() {
				tc := tls.Server(c, cfg)
				if tc.Handshake() != nil {
					return
				}
				if cs := tc.ConnectionState(); len(cs.PeerCertificates) > 0 {
					p, der := sensorlink.PinOf(cs.PeerCertificates[0]), cs.PeerCertificates[0].Raw
					s.seenDER.Store(&der)
					s.seen.Store(&p)
				}
				if s.script != nil {
					s.script(n, tc)
					return
				}
				_, _ = tc.Write([]byte{1})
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
	// entry and entryPin, when set, are the configuration's entry in place
	// of the sensor's end's address and pin.
	entry    *netip.AddrPort
	entryPin string
	// id is the sensor_id, sensorID when "". shared, when set, is another
	// sensor's dial whose run file this one uses, as one node's file
	// holds every sensor's; its start is that one's.
	id     string
	shared *dialLink
	// sleeps counts the dialer's back-off sleeps: each follows an attempt,
	// so a test waits on it for the dialer's progress, never on a time.
	sleeps atomic.Int64
	// en, closes and hellos are serveHellos' (sensordial6c2_test.go): the
	// enrolment its serve function hands the link, the close reasons, and
	// whether it is set.
	en     atomic.Pointer[sensorlink.Enrolment]
	closes chan string
	hellos bool
	// hsink, when set, is the health's sink in place of sink.
	hsink sensorlink.HealthSink
	// refused, when set, is the link's writer of sensor.link_refused
	// (sensorfork_test.go).
	refused func(context.Context, sensorlink.Refusal) error
}

func (d *dialLink) sid() string {
	if d.id == "" {
		return sensorID
	}
	return d.id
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
	id := d.sid()
	if d.shared != nil {
		d.file = d.shared.file
	} else {
		d.file = sensorlink.OpenRunFile(d.path)
	}
	var sink sensorlink.HealthSink = d.sink
	if d.hsink != nil {
		sink = d.hsink
	}
	h := sensorlink.NewHealth(sensorlink.HealthConfig{SensorID: id, Sink: sink, Monotonic: r.opt.Mono,
		Now: func() time.Time { return time.Now().UTC() }, Raise: func(string, string) {}, File: d.file})
	stream := NetObservationStream(id)
	l, err := sensorlink.New(sensorlink.Config{NodeID: r.cfg.NodeID, SensorID: id, EvidenceClass: asset.Simulated, OutageHours: 1,
		ObservationQuota: 64 << 20, Stream: stream}, sensorlink.Options{Assets: r.cfg.assets, Store: liveAppender{r, stream}, Monotonic: r.opt.Mono,
		Received: r.received, Now: func() time.Time { return time.Now().UTC() }, Cursor: d.cs, Pins: d.pins, Raise: func(string, string) {},
		Health: h, Timeouts: sensorlink.ConnTimeouts{Hello: 10 * time.Second, Idle: time.Hour}, Refused: d.refused})
	if err != nil {
		d.t.Fatal(err)
	}
	if d.shared == nil {
		if err := d.file.Start(bg, l); err != nil {
			d.t.Logf("the run file's start: %v", err)
		}
	}
	d.l = l
	addr, pin := d.s.addr(), d.s.pin
	if d.entry != nil {
		addr = *d.entry
	}
	if d.entryPin != "" {
		pin = d.entryPin
	}
	d.sd = &sensorDial{addr: addr, pin: pin, file: d.file, health: h, ctlKey: d.e.key,
		sleep: func(ctx context.Context, x time.Duration) error {
			d.sleeps.Add(1)
			return fastSleep(ctx, x)
		},
		serve: func(_ context.Context, p sensorlink.Peer, conn io.ReadWriter) error {
			if p.SensorID() == id {
				d.peers.Add(1)
			}
			_, err := io.ReadFull(conn, make([]byte, 1))
			return errors.Join(err, errors.New("test: served"))
		}}
	heldManager(r, func() {
		if r.smgr.slinks == nil || r.smgr.sdials == nil {
			r.smgr.slinks, r.smgr.sdials = map[string]*sensorlink.Link{}, map[string]*sensorDial{}
		}
		r.smgr.slinks[id] = l
		r.smgr.sdials[id] = d.sd
	})
}

// hold makes the serve function hold each connection it serves until
// release is called, or the dialer's context ends; served is closed at the
// first connection served.
func (d *dialLink) hold() (served <-chan struct{}, release func()) {
	s, rel := make(chan struct{}), make(chan struct{})
	var first, once sync.Once
	heldManager(d.e.r, func() {
		d.sd.serve = func(ctx context.Context, _ sensorlink.Peer, _ io.ReadWriter) error {
			first.Do(func() { close(s) })
			select {
			case <-rel:
			case <-ctx.Done():
			}
			return errors.New("test: served")
		}
	})
	return s, func() { once.Do(func() { close(rel) }) }
}

// waitServed waits, within a bound, for the first connection hold serves.
func waitServed(t *testing.T, served <-chan struct{}) {
	t.Helper()
	select {
	case <-served:
	case <-time.After(30 * time.Second):
		t.Fatal("no connection served")
	}
}

// afterRelease is the check after a held connection is released: the
// dialer has looked at its target three more times (three back-off
// sleeps, each after an attempt), and the sensor's end has seen no SYN
// past the first. A second SYN fails it at once.
func (d *dialLink) afterRelease(what string, release func()) error {
	from := d.sleeps.Load()
	release()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if n := d.s.n.Load(); n > 1 {
			return fmt.Errorf("%s: the sensor's end saw %d SYNs, want 1", what, n)
		}
		if d.sleeps.Load() >= from+3 {
			if n := d.s.n.Load(); n != 1 {
				return fmt.Errorf("%s: the sensor's end saw %d SYNs, want 1", what, n)
			}
			return nil
		}
	}
	return fmt.Errorf("%s: the dialer made no attempt after the release", what)
}

// enrol applies a new enrolment of the sensor's end's address and pin.
func (d *dialLink) enrol() {
	d.t.Helper()
	dec := enrolDecision(40, "1", d.s.pin, authz.SensorEnrolNew, d.e.pin)
	if d.id != "" {
		dec = enrolDecision(140, "1", d.s.pin, authz.SensorEnrolNew, d.e.pin)
		dec.Body.SensorID = d.id
	}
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
// Its second case, an entry whose pin is edited (D6's N2 on #830). Control:
// the address compared alone (dialEntryAddrOnly).
// TestEditedEntryClosesShutdown's close of the old connection is not this
// leg.
func TestSensorDialEntryEqualsEnrolment(t *testing.T) {
	run := func(edit func(d *dialLink)) func() error {
		return func() error {
			e := newEnrolNode(t, nil)
			s := newDialEnd(t, false)
			d := &dialLink{t: t, e: e, s: s, cs: &memCursor{}, pins: &memPinStore{m: map[uint64]string{}},
				path: filepath.Join(e.dir, "sensorrun.json"), sink: &linkHealth{}}
			edit(d)
			d.make()
			d.enrol()
			return d.noDial("an entry that is not the enrolment")
		}
	}
	withControl(t, "dialEntryUnchecked", &dialEntryUnchecked, run(func(d *dialLink) {
		other := netip.AddrPortFrom(d.s.addr().Addr(), d.s.addr().Port()+1)
		d.entry = &other
	}))
	withControl(t, "dialEntryAddrOnly", &dialEntryAddrOnly, run(func(d *dialLink) { d.entryPin = testPin("an edited pin") }))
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
// held sensor taken as live (dialHeldKept, read by dialLive: the dial
// step's check, and the re-arm's), under which the full step sets the
// target again after the fast path clears it. The fast path's own clear,
// and its control fastPathKeepsTarget, are TestSensorFastPathClearsTarget's.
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
// TestDialCloseBounded: it takes close_notify's 5 s there. When Close
// returns, the dialer has returned too, so no dialer is in BeforeDial, on
// the run file or the sensor's database, after the stores close (D6's N7
// on #830). The serve function, once its context ends, is held until the
// test releases it, so the dialer cannot return before Close has had the
// chance to: Close must not return while it is held. A writer blocked on
// the full TCP send buffer under the TLS connection holds its writes, so
// the dialer's close waits on close_notify's write: the dialer returns at
// least CloseBound, and within the bound and a margin, after serve
// returns, and Close returns after the dialer and within SensorStopTimeout
// (D6's B1 on #833). The two are timed apart and both logged, so a slow
// close is named as the dialer's or the rest of the node's (D1 on #859,
// after #862's Windows job 142288089432 took 4.0 s for the two together).
// The writer writes stuckChunk bytes at a time; once one write has not
// returned for 200 ms the buffer is called full, and a write counted after
// that, read once Close has returned, fails the leg as "premise not met",
// never as a pass, with the writer's progress (D5's 7294229891 on #851,
// after Windows job 142224293275; D6's N1 on #859). One write far larger than the buffers, as 7294229891
// proposed, does not hold the lock on Windows: there a send to a peer that
// never reads returns at once whatever its size, and only the next one
// blocks (desk, the owner's PC: 64 MiB returned in 8 to 14 ms). Controls:
// the dialer returns 5 s late (dialEndLate), which the dialer's own time
// names; and the manager ends without waiting for the dialers
// (endDialsNoWait), under which Close returns while the dialer is still
// held. That holds while such a Close returns within
// the one second the test waits after the cancel (7.9 ms in main's ci job
// 141589718371 at d1e8ce3e, where the old leg's control passed when the
// dialer happened to end first).
// stuckChunk is each write of TestSensorStopDialledBounded's writer.
const stuckChunk = 4 << 20

// writerEnd is how a write of that writer returned.
type writerEnd struct {
	n   int
	err error
	at  time.Time
}

func TestSensorStopDialledBounded(t *testing.T) {
	withControlsNode(t, func() error {
		e := newEnrolNode(t, nil)
		d := newDialLink(t, e, newDialEnd(t, false))
		full, cancelled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
		var once, relOnce sync.Once
		releaseServe := func() { relOnce.Do(func() { close(release) }) }
		defer releaseServe()
		var returned atomic.Int64 // when serve returned, in Unix nanoseconds
		// wrote counts the writer's writes that returned, atFull its count
		// when the buffer was called full, and writer how its last write
		// returned.
		var wrote, atFull atomic.Int64
		var writer atomic.Pointer[writerEnd]
		d.sd.serve = func(ctx context.Context, _ sensorlink.Peer, conn io.ReadWriter) error {
			// A writer on the TCP connection under the TLS one, with no
			// deadline, fills the send buffer and stays blocked on it: the
			// connection's writes are serialised, so close_notify's write
			// waits behind it until the dialer's bound closes the
			// connection, whatever room the kernel makes in the buffer.
			// A fill that stopped at a write deadline left that to the
			// kernel, and in CI close_notify found room (D6's B1 on #833:
			// 8 ms, 10.9 ms and 75 ms on Linux and Windows). A blocked TLS
			// write would not do: tls.Conn.Close skips close_notify while
			// a write is in flight.
			raw := conn.(interface{ NetConn() net.Conn }).NetConn()
			go func() {
				buf := make([]byte, stuckChunk)
				for {
					n, err := raw.Write(buf)
					w := writerEnd{n: n, err: err, at: time.Now()}
					writer.Store(&w)
					if err != nil {
						return
					}
					wrote.Add(1)
				}
			}()
			for last := int64(-1); ; time.Sleep(200 * time.Millisecond) {
				n := wrote.Load()
				if n == last {
					break // no write returned in 200 ms: the writer is blocked
				}
				last = n
			}
			atFull.Store(wrote.Load())
			once.Do(func() { close(full) })
			<-ctx.Done()
			close(cancelled)
			<-release
			returned.Store(time.Now().UnixNano())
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
		var done chan struct{}
		heldManager(e.r, func() { done = d.sd.done })
		dialerAt := make(chan time.Time, 1) // when the dialer returned
		go func() {
			<-done
			dialerAt <- time.Now()
		}()
		closed := make(chan struct{})
		go func() {
			e.r.Close()
			close(closed)
		}()
		select {
		case <-cancelled:
		case <-time.After(30 * time.Second):
			t.Fatal("Close did not cancel the dialer")
		}
		// The dialer is held in serve: a Close that waits for it cannot
		// return now; one that does not returns at once.
		select {
		case <-closed:
			releaseServe()
			<-done // so the control's dialer ends before the next run
			return errors.New("Close returned with the dialer still running")
		case <-time.After(time.Second):
		}
		releaseServe()
		select {
		case <-closed:
		case <-time.After(sensorlink.CloseBound + 30*time.Second):
			t.Fatal("Close did not return after the dialer's release")
		}
		closedAt := time.Now()
		// Read after Close: a write counted after the buffer was called
		// full means close_notify could have found room (D6's N1 on #859).
		// Once the bound closes the connection, the writer's write returns
		// an error and is not counted.
		if a, b := atFull.Load(), wrote.Load(); a != b {
			w := writer.Load()
			t.Fatalf("premise not met: the writer progressed: %d writes of %d bytes returned when the buffer was called full, %d after Close; the last returned %d, %v, %s after serve returned",
				a, stuckChunk, b, w.n, w.err, w.at.Sub(time.Unix(0, returned.Load())))
		}
		ret := time.Unix(0, returned.Load())
		if w := writer.Load(); w != nil {
			t.Logf("the writer: %d writes of %d bytes returned before the buffer was full; its last returned %d, %v, %s after serve returned", atFull.Load(), stuckChunk, w.n, w.err, w.at.Sub(ret))
		}
		// The dialer's own close, from serve's return to the dialer's, and
		// the rest of the node's Close after it, timed apart (D1 on #862's
		// Windows job 142288089432: 4.0 s for the two together).
		select {
		case <-done:
		default:
			return errors.New("Close returned before the dialer")
		}
		at := <-dialerAt
		dialTook, rest := at.Sub(ret), closedAt.Sub(at)
		t.Logf("the dialer returned %s after serve returned, and Close %s after the dialer", dialTook, rest)
		if bound := sensorlink.CloseBound + 2*time.Second; dialTook > bound {
			return fmt.Errorf("the dialer returned %s after serve returned, with a dialled connection held, past %s", dialTook, bound)
		}
		if dialTook < sensorlink.CloseBound {
			t.Fatalf("the dialer returned %s after serve returned, under %s: its close did not reach close_notify's wait", dialTook, sensorlink.CloseBound)
		}
		if took := closedAt.Sub(ret); took > SensorStopTimeout {
			t.Fatalf("Close took %s after serve returned, past the stop's bound %s", took, SensorStopTimeout)
		}
		t.Logf("Close took %s after serve returned", closedAt.Sub(ret))
		return nil
	}, map[string]*bool{"endDialsNoWait": &endDialsNoWait, "dialEndLate": &dialEndLate})
}
