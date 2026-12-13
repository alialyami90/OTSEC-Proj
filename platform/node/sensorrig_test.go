//go:build otsec_rig && !otsec_testclock

package node

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"otsec.local/otsec/contracts/asset"
	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/platform/sensorlink"
)

// The test-built node's serve path (sensorrig.go's rigServe; D3's S1 to S6
// and D6's V3 on #869), in the package, where the link's close counts are
// read. Each runs in the C5 step of ci.yml, with -race on Linux. Desk
// only: the sensor's end is the package's TLS agent on loopback, and no
// device is contacted. Every result is "test-built node (otsec_rig)",
// simulated, and closes nothing (G1).

// TestRigServeOnTheManagersLink (D3's S1 and S4): rigServe serves the
// dialled connection on the link in the manager's slinks, so the link the
// manager closes is the one that serves. On one dial: the connection is
// served by that link; a second connection to it is closed
// second-connection; an enrolment of generation 2 closes the open
// generation-1 connection with enrolment and writes no
// sensor.link_refused; the node then dials generation 2 (the
// configuration's entry edited to its pin, as at a rekey); and a revocation
// with that connection open closes it with enrolment by the time
// sensor.revoked is written. Controls: #869's first serve function,
// ServeSensor, which serves the intake's link, and rigServe on a link of
// its own, not the manager's; each fails it.
func TestRigServeOnTheManagersLink(t *testing.T) {
	run := func(serve string) error {
		e := newEnrolNode(t, nil)
		s := newDialEnd(t, false)
		a := &agent{}
		s.script = a.script
		d := &dialLink{t: t, e: e, s: s, cs: &memCursor{}, pins: &memPinStore{m: map[uint64]string{}},
			path: filepath.Join(e.dir, "sensorrun.json"), sink: &linkHealth{}, refused: e.r.writeLinkRefused}
		d.make()
		served := d.l
		if serve == "own" {
			served = rigOwnLink(t, e.r, &memCursor{})
		}
		heldManager(e.r, func() {
			d.sd.serve = e.r.rigServe(served)
			if serve == "ServeSensor" {
				d.sd.serve = e.r.ServeSensor
			}
		})
		d.enrol()
		sensorStep(t, e.r)
		if err := within("the hello accepted", func() bool { return a.acked.Load() == 1 }); err != nil {
			return err
		}
		if c := d.l.ConnStats(); c.Connected != 1 {
			return fmt.Errorf("the manager's link serves no connection (%+v)", c)
		}
		// A second connection, by a second dialer of the same link.
		d2, err := sensorlink.NewDialer(sensorlink.DialConfig{Key: e.key, Target: &d.sd.target, Serve: e.r.rigServe(served), Link: d.l,
			BeforeDial: func(context.Context, sensorlink.DialTarget) error { return nil }})
		if err != nil {
			t.Fatal(err)
		}
		if err := d2.Dial(bg); err == nil || !strings.Contains(err.Error(), netobs.CloseSecondConnection) {
			return fmt.Errorf("a second connection: %v, want closed %s", err, netobs.CloseSecondConnection)
		}
		if n := d.l.ConnStats().Closes[netobs.CloseSecondConnection]; n != 1 {
			return fmt.Errorf("the manager's link counts %d %s closes, want 1", n, netobs.CloseSecondConnection)
		}
		// Generation 2 supersedes the open generation-1 connection.
		pin2 := s.rekey(t)
		d.setEntryPin(pin2)
		d.decide(41, "2", pin2, authz.SensorEnrolReplace)
		if c := d.l.ConnStats(); c.Connected != 0 || c.Closes[netobs.CloseEnrolment] != 1 {
			return fmt.Errorf("after the enrolment of generation 2: %+v, want closed %s once", c, netobs.CloseEnrolment)
		}
		if n := len(e.recordsOf(t, audit.ActionSensorLinkRefused)); n != 0 {
			return fmt.Errorf("%d sensor.link_refused written at the enrolment's close, want none", n)
		}
		sensorStep(t, e.r)
		if err := within("generation 2's hello accepted", func() bool { return a.acked.Load() == 2 }); err != nil {
			return err
		}
		if nh := a.lastHello(); nh == nil || nh.Generation != "2" {
			return fmt.Errorf("the last node-hello %+v, want generation 2", nh)
		}
		// A revocation with generation 2's connection open.
		if p := e.revoke(revokeDec(42, "2", pin2)); p.state != partDone {
			return fmt.Errorf("the revocation: %+v", p)
		}
		if c := d.l.ConnStats(); c.Connected != 0 || c.Closes[netobs.CloseEnrolment] != 2 {
			return fmt.Errorf("after the revocation: %+v, want closed %s a second time", c, netobs.CloseEnrolment)
		}
		if n := len(e.recordsOf(t, audit.ActionSensorRevoked)); n != 1 {
			return fmt.Errorf("%d sensor.revoked, want 1", n)
		}
		if n := len(e.recordsOf(t, audit.ActionSensorLinkRefused)); n != 0 {
			return fmt.Errorf("%d sensor.link_refused, want none", n)
		}
		return nil
	}
	if err := run("rigServe"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"ServeSensor", "own"} {
		err := run(c)
		if err == nil {
			t.Fatalf("control %s: passed", c)
		}
		t.Logf("control %s fails: %v", c, err)
	}
}

// rigOwnLink is a link of the configured sensor, over cursor, that the
// manager does not hold: the controls'.
func rigOwnLink(t *testing.T, r *Runtime, cursor sensorlink.CursorStore) *sensorlink.Link {
	t.Helper()
	stream := NetObservationStream(sensorID)
	l, err := sensorlink.New(sensorlink.Config{NodeID: r.cfg.NodeID, SensorID: sensorID, EvidenceClass: asset.Simulated, OutageHours: 1,
		ObservationQuota: 64 << 20, Stream: stream}, sensorlink.Options{Assets: r.cfg.assets, Store: liveAppender{r, stream}, Monotonic: r.opt.Mono,
		Received: r.received, Now: func() time.Time { return time.Now().UTC() }, Cursor: cursor, Pins: &memPinStore{m: map[uint64]string{}},
		Raise: func(string, string) {}, Timeouts: sensorlink.ConnTimeouts{Hello: 10 * time.Second, Idle: time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// TestRigWireReadsTheNodesOptions (B2's start check on the node's own
// options; D1's ruling on #869 item 1): rigWire wires no dial while a field
// of the node's SensorSeams is set, and says so. Control: the same node
// with no seam set is wired.
func TestRigWireReadsTheNodesOptions(t *testing.T) {
	ctx := RigSensorContext(bg, netip.MustParseAddrPort("127.0.0.2:8443"), testPin("rig"))
	wired := func(seam bool) (bool, error) {
		e := newEnrolNode(t, nil)
		if seam {
			e.seams = SensorSeams{Observe: func() {}}
			e.restart(t)
		}
		var ok bool
		heldManager(e.r, func() {
			e.r.rigWire(ctx)
			ok = e.r.smgr.sdials[sensorID] != nil
		})
		if !ok && countAlarms(e.st, AlarmSensorNotDialled) != 1 {
			return ok, errors.New("not wired, and sensor-not-dialled not raised")
		}
		return ok, nil
	}
	if ok, err := wired(true); ok || err != nil {
		t.Fatalf("SensorSeams.Observe set: wired %t (%v)", ok, err)
	}
	if ok, err := wired(false); !ok || err != nil {
		t.Fatalf("control: no seam set: wired %t (%v)", ok, err)
	}
}

// rigStreamer is the sensor's end of a C13 0.3 connection: it reads
// node-hello, sends a new run's hello and n observations of the relay,
// reading the node's acks as they come; once more is closed it sends n
// more, then waits for the node to close the connection, and closes done.
type rigStreamer struct {
	e      *enrolNode
	n      int
	acked  atomic.Int32
	more   chan struct{}
	done   chan struct{}
	served atomic.Int32
}

func (s *rigStreamer) script(_ int32, c *tls.Conn) {
	defer c.Close()
	if s.served.Add(1) > 1 {
		return // one connection only: a redial after the close is not served
	}
	defer close(s.done)
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	f, err := netobs.ReadFrame(c)
	if err != nil {
		return
	}
	m, err := netobs.DecodeFromNode(f)
	if err != nil || m.Hello == nil {
		return
	}
	gen, _ := strconv.ParseUint(m.Hello.Generation, 10, 64)
	h := handHello(gen, 5, handRun5, 1, 0, true)
	h.Schema = netobs.Identifier03
	if !sendFrame(c, h) {
		return
	}
	if f, err = netobs.ReadFrame(c); err != nil {
		return
	}
	if m, err := netobs.DecodeFromNode(f); err != nil || m.Ack == nil {
		return
	}
	s.acked.Add(1)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for {
			if _, err := netobs.ReadFrame(c); err != nil {
				return
			}
		}
	}()
	for i := 1; i <= s.n; i++ {
		sendFrame(c, rigFlow03(s.e, i))
	}
	<-s.more
	for i := s.n + 1; i <= 2*s.n; i++ {
		if !sendFrame(c, rigFlow03(s.e, i)) {
			break
		}
	}
	<-ended
}

// rigFlow03 is a 0.3 flow start of handRun5 at seq, to the relay.
func rigFlow03(e *enrolNode, seq int) *netobs.Observation {
	o := revokeFlow(e, seq)
	o.Schema = netobs.Identifier03
	return o
}

// TestRigServeStreams (D6's V2 and V3 on #869): on the test-built node's
// own wiring (rigWire, with the configuration's entry on the context, and
// rigServe), a 0.3 sensor end streams over the real dialer: its hello is
// accepted, and its three observations are committed to the observation
// stream, under the dialled link's source cursor in the network database.
// Then a revocation lands with the connection open: sensor.revoked names
// an observation_through_seq, the sensor end's three further records
// commit nothing past it, and the node closes the connection. Controls:
// #869's first serve function, ServeSensor, which commits none; and
// rigServe on a link of its own over the same cursor, which streams but
// which the revocation does not close.
func TestRigServeStreams(t *testing.T) {
	run := func(serve string) error {
		e := newEnrolNode(t, nil)
		end := newDialEnd(t, false)
		s := &rigStreamer{e: e, n: 3, more: make(chan struct{}), done: make(chan struct{})}
		end.script = s.script
		release := sync.OnceFunc(func() { close(s.more) })
		t.Cleanup(release)
		heldManager(e.r, func() {
			e.r.rigWire(RigSensorContext(bg, end.addr(), end.pin))
			sd := e.r.smgr.sdials[sensorID]
			switch {
			case sd == nil:
			case serve == "ServeSensor":
				sd.serve = e.r.ServeSensor
			case serve == "own":
				sd.serve = e.r.rigServe(rigOwnLink(t, e.r, rigCursor{e.r, NetObservationStream(sensorID)}))
			}
		})
		dec := enrolDecision(40, "1", end.pin, authz.SensorEnrolNew, e.pin)
		dec.Body.SensorAddress = end.addr().String()
		if p := e.decide(dec); p.state != partDone {
			return fmt.Errorf("the enrolment: %+v", p)
		}
		sensorStep(t, e.r)
		stream := NetObservationStream(sensorID)
		observed := func() (n int, last uint64) {
			got, err := e.r.Store(stream).Read(bg, stream, 0, 1000)
			if err != nil {
				t.Fatal(err)
			}
			for _, st := range got {
				if strings.Contains(string(st.Event), handRun5) {
					n, last = n+1, uint64(st.Key.Seq)
				}
			}
			return n, last
		}
		if err := within("three observations committed", func() bool { n, _ := observed(); return n == s.n }); err != nil {
			return fmt.Errorf("%w (hellos acked %d)", err, s.acked.Load())
		}
		if b, err := e.r.Store(stream).SourceCursor(bg, stream); err != nil || len(b) == 0 {
			return fmt.Errorf("the dialled link's source cursor: %q (%v)", b, err)
		}
		if p := e.revoke(revokeDec(41, "1", end.pin)); p.state != partDone {
			return fmt.Errorf("the revocation: %+v", p)
		}
		var recs []*audit.Record
		if err := within("sensor.revoked written", func() bool {
			sensorStep(t, e.r)
			recs = e.recordsOf(t, audit.ActionSensorRevoked)
			return len(recs) > 0
		}); err != nil {
			return err
		}
		if len(recs) != 1 || recs[0].Sensor == nil || recs[0].Sensor.Streams == nil || recs[0].Sensor.Streams.ObservationThroughSeq == nil {
			return fmt.Errorf("sensor.revoked %+v, want one naming an observation_through_seq", recs)
		}
		through := *recs[0].Sensor.Streams.ObservationThroughSeq
		release()
		select {
		case <-s.done:
		case <-time.After(30 * time.Second):
			return errors.New("the node did not close the revoked connection")
		}
		if n, last := observed(); n != s.n || last > through {
			return fmt.Errorf("after the revocation: %d observations, the last at %d, past observation_through_seq %d", n, last, through)
		}
		return nil
	}
	if err := run("rigServe"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"ServeSensor", "own"} {
		err := run(c)
		if err == nil {
			t.Fatalf("control %s: passed", c)
		}
		t.Logf("control %s fails: %v", c, err)
	}
}

// TestRigServeRefusesASupersededPeer (D3's S2 and B3 on #869): a
// connection whose handshake was made for generation 1, and whose serve
// function then waits for the manager's step lock while the manager
// decides generation 2, closes unserved: rigEnrolment's live enrolment is
// generation 2, which is not the peer's, so no node-hello is sent and the
// link serves nothing. The test holds the step lock from the first
// connection's node-hello, so the redial's serve function waits in
// rigLock, which it reads from the goroutines' stacks. Control: D3's
// mutant, the comparison turned off, which serves the connection under
// generation 2 (shown on CI by a control head; no seam is added).
func TestRigServeRefusesASupersededPeer(t *testing.T) {
	e := newEnrolNode(t, nil)
	s := newDialEnd(t, false)
	a := &agent{}
	a.closeAfter.Store(true) // the first connection ends after its ack, so the dialer redials
	second := make(chan struct{})
	s.script = func(n int32, c *tls.Conn) {
		a.script(n, c)
		if n == 2 {
			close(second)
		}
	}
	d := &dialLink{t: t, e: e, s: s, cs: &memCursor{}, pins: &memPinStore{m: map[uint64]string{}},
		path: filepath.Join(e.dir, "sensorrun.json"), sink: &linkHealth{}, refused: e.r.writeLinkRefused}
	d.make()
	m := e.r.smgr
	heldManager(e.r, func() { d.sd.serve = e.r.rigServe(d.l) })
	locked := make(chan struct{})
	hold := func() {
		m.run.Lock()
		close(locked)
	}
	a.onHello.Store(&hold)
	d.enrol()
	sensorStep(t, e.r)
	select {
	case <-locked:
	case <-time.After(30 * time.Second):
		t.Fatal("the first connection's node-hello was not read")
	}
	unlocked := false
	unlock := func() {
		if !unlocked {
			unlocked = true
			m.run.Unlock()
		}
	}
	defer unlock()
	if err := within("the redial's serve function waiting in rigLock", func() bool {
		buf := make([]byte, 1<<20)
		return strings.Contains(string(buf[:runtime.Stack(buf, true)]), "rigLock.func1")
	}); err != nil {
		t.Fatal(err)
	}
	// Generation 2, decided while the redial waits (the step lock held).
	dec := enrolDecision(41, "2", testPin("generation 2"), authz.SensorEnrolReplace, e.pin)
	dec.Body.SensorAddress = s.addr().String()
	if p := e.r.decideEnrol(bg, dec); p.state != partDone {
		t.Fatalf("the enrolment of generation 2: %+v", p)
	}
	unlock()
	select {
	case <-second:
	case <-time.After(30 * time.Second):
		t.Fatal("the redial's connection did not end")
	}
	a.mu.Lock()
	hellos := len(a.nhs)
	a.mu.Unlock()
	if hellos != 1 || a.acked.Load() != 1 {
		t.Fatalf("the redial under generation 1 was served: %d node-hellos and %d acks, want 1 and 1 (the first connection's)", hellos, a.acked.Load())
	}
	if c := d.l.ConnStats(); c.Connected != 0 {
		t.Fatalf("the link serves a connection: %+v", c)
	}
}
