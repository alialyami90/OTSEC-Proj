package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/platform/sensorlink"
)

// #821's fix round (P4-4-DE PR 3): D6's B2, B3, B4 and N8, D3's N2 on
// 7252816944 and 7252696391. Desk only: a test source in place of the
// sensor, the in-memory pipe, no device. A control named "a source mutant"
// is shown failing in #821's body, not in the test's own run.

// newHandLinkWith is newHandLink whose link options opts changes.
func newHandLinkWith(t *testing.T, e *enrolNode, opts func(*sensorlink.Options)) *handLink {
	h := &handLink{t: t, e: e, cs: &memCursor{}, pins: &memPinStore{m: map[uint64]string{}}, opts: opts}
	h.make()
	return h
}

// linkHealth is a sensor's health stream in memory.
type linkHealth struct {
	mu sync.Mutex
	ev []map[string]string
	// onWrite, when set, runs at each write, under mu.
	onWrite func(typ string)
}

func (s *linkHealth) WriteHealth(_ context.Context, typ string, d map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.onWrite != nil {
		s.onWrite(typ)
	}
	c := maps.Clone(d)
	c["type"] = typ
	s.ev = append(s.ev, c)
	return nil
}

// gaps are the coverage-gap records of cause in state.
func (s *linkHealth) gaps(cause, state string) (out []map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.ev {
		if d["type"] == sensorlink.EventCoverageGap && d["cause"] == cause && d["state"] == state {
			out = append(out, d)
		}
	}
	return out
}

func (s *linkHealth) all() []map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]map[string]string(nil), s.ev...)
}

// withHealth gives the link a health stream, sink, as the wiring will.
func withHealth(e *enrolNode, sink *linkHealth) func(*sensorlink.Options) {
	return func(o *sensorlink.Options) {
		o.Health = sensorlink.NewHealth(sensorlink.HealthConfig{SensorID: sensorID, Sink: sink, Monotonic: e.r.opt.Mono,
			Now: func() time.Time { return time.Now().UTC() }, Raise: func(string, string) {}})
		o.Owed = nil
	}
}

// to02 is o in the 0.2 form of handRun5.
func to02(o *netobs.Observation) *netobs.Observation {
	o.Schema, o.RunID, o.MadeUTC = netobs.Identifier02, handRun5, "2026-11-07T10:00:00.200000Z"
	o.Citation.CaptureID = "ring:" + handRun5 + ":3"
	o.Coverage.ConfigDigest, o.Coverage.Settings.PRPWindowMS = handDigest, netobs.DefaultPRPWindowMS
	return o
}

// handBeat is a 0.2 heartbeat of handRun5 at seq, made now.
func handBeat(seq int, packets uint64) *netobs.Heartbeat {
	z := func() *uint64 { return new(uint64(0)) }
	h := sensorHeartbeat(seq)
	h.Schema, h.RunID, h.Coverage = netobs.Identifier02, handRun5, to02(sensorFlow(1, sensorID)).Coverage
	h.AtUTC = time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	h.Counters = netobs.Counters{Packets: packets, Bytes: packets * 90, DropsDriver: z(), DropsHolder: z(), FramesOverlong: z(),
		FramesOutgoing: z(), PRPMismatched: z(), PRPTableFull: z(), PRPTagDiffers: z(), PRPWrongLAN: z(), EngineLinesRefused: z()}
	h.RingOldestUTC = "2026-11-07T09:00:00.000000Z"
	h.Interfaces = []netobs.InterfaceCount{{Name: "eth1", Carrier: "up", Packets: packets}}
	h.Agent = &netobs.Agent{Closes: netobs.AgentCloses{Handshake: z(), NodeHello: z(), NodeHelloTimeout: z(), Binding: z(), Ack: z(),
		Type: z(), Idle: z(), FrameTooLarge: z(), Superseded: z(), RunComplete: z(), Shutdown: z()},
		TakenAhead: z(), SyncLate: z(), EntriesUnreadable: z()}
	h.EgressCheck = "ok"
	return h
}

// closeSignal is the node's end of a pipe that reports the first deadline
// set at or before now: a decision's close (CloseConn).
type closeSignal struct {
	net.Conn
	once  sync.Once
	asked chan struct{}
}

func (c *closeSignal) SetWriteDeadline(t time.Time) error {
	if !t.After(time.Now()) {
		c.once.Do(func() { close(c.asked) })
	}
	return c.Conn.SetWriteDeadline(t)
}

// openSignal is open with the node's end of the pipe a closeSignal, and
// the sensor's end reading the node's acks into acks.
func (h *handLink) openSignal(en sensorlink.Enrolment, hello *netobs.SensorHello) (c *handConn, sig *closeSignal, acks *ackLog) {
	h.t.Helper()
	a, b := net.Pipe()
	c, sig = &handConn{t: h.t, c: a, done: make(chan string, 1)}, &closeSignal{Conn: b, asked: make(chan struct{})}
	l := h.l
	go func() { c.done <- l.ServeConn(bg, sig, en) }()
	h.t.Cleanup(func() { a.Close() })
	c.send(h.t, hello)
	acks = &ackLog{}
	f, err := netobs.ReadFrame(a)
	if m, derr := netobs.DecodeFromNode(f); err != nil || derr != nil || m.Ack == nil {
		h.t.Fatalf("the hello was not acknowledged: %v %v", err, derr)
	}
	go acks.read(a)
	return c, sig, acks
}

// ackLog is the seqs of the acks the sensor read after the hello's.
type ackLog struct {
	mu   sync.Mutex
	seqs []uint64
}

func (k *ackLog) read(c net.Conn) {
	for {
		f, err := netobs.ReadFrame(c)
		if err != nil {
			return
		}
		m, err := netobs.DecodeFromNode(f)
		if err != nil || m.Ack == nil {
			return
		}
		n, _ := strconv.ParseUint(m.Ack.Seq, 10, 64)
		k.mu.Lock()
		k.seqs = append(k.seqs, n)
		k.mu.Unlock()
	}
}

func (k *ackLog) list() []uint64 {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]uint64(nil), k.seqs...)
}

// waitFor polls cond, a store's or the link's state, for up to a minute.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	end := time.Now().Add(time.Minute)
	for !cond() {
		if time.Now().After(end) {
			t.Fatalf("%s: not within a minute", what)
		}
		time.Sleep(5 * time.Millisecond) // a poll of the state, not an order
	}
}

// obsSeqs are the sensor seqs of the observations committed.
func obsSeqs(t *testing.T, e *enrolNode) []string {
	t.Helper()
	stream := NetObservationStream(sensorID)
	got, err := e.r.Store(stream).Read(bg, stream, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, st := range got {
		var o struct {
			Netobs struct {
				Seq string `json:"seq"`
			} `json:"netobs"`
		}
		if err := json.Unmarshal(st.Event, &o); err != nil {
			t.Fatal(err)
		}
		out = append(out, o.Netobs.Seq)
	}
	return out
}

// TestSensorRevokeHeldAtDecision (M-9's revocation leg, C13 0.2 section
// 15; D6's B3 on #821): at the decision a run holds the node's own flow
// (seq 1), a record (seq 2) is in commit, and a second record (seq 3) is
// written behind it. Then the second record is never committed, the sensor
// reads no ack of seq 2 or above, the held record commits only once the
// link is closed with enrolment, and every record is at or below
// observation_through_seq. Section 15's controls: records taken after the
// decision (revokeAuditFirst with the audit write failing, which commits
// seq 3), and the close after the commits (ReleaseAll before the close in
// decideRevoke, a source mutant, which commits the held record with the
// link open); revokeThroughAtClose is a third.
func TestSensorRevokeHeldAtDecision(t *testing.T) {
	run := func() error {
		gate, reached, armed := make(chan struct{}), make(chan struct{}, 1), make(chan struct{})
		var h *handLink
		var mu sync.Mutex
		var closesAt []int // the link's enrolment closes at each append after arming
		e := newEnrolNodeSeams(t, SensorSeams{Append: func(context.Context) {
			select {
			case <-armed:
			default:
				return
			}
			mu.Lock()
			closesAt = append(closesAt, int(h.l.ConnStats().Closes[netobs.CloseEnrolment]))
			first := len(closesAt) == 1
			mu.Unlock()
			if first {
				reached <- struct{}{}
				<-gate
			}
		}})
		h = newHandLinkWith(t, e, func(o *sensorlink.Options) {
			o.Hold = sensorlink.HoldConfig{NodeAddrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")}, TieGrace: 30 * time.Second,
				Now: func() time.Time { return time.Now().UTC() }}
		})
		if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
			t.Fatalf("the enrolment: %+v", p)
		}
		c, sig, acks := h.openSignal(e.enrolment(t), handHello(1, 5, handRun5, 1, 0, true))
		if err := h.l.Dispatch(bg, sensorlink.HoldRun{RequestID: "req-revoke", AssetID: relayID, Endpoint: netip.MustParseAddrPort("127.0.0.1:2323"), L4: "tcp"}); err != nil {
			t.Fatal(err)
		}
		held := revokeFlow(e, 1)
		held.IP.Src, held.IP.Dport = "192.0.2.10", new(2323)
		c.send(t, held)
		waitFor(t, "the node's own flow held", func() bool { return h.l.Stats().Hold.Held == 1 })
		close(armed)
		c.send(t, revokeFlow(e, 2))
		select {
		case <-reached:
		case <-time.After(time.Minute):
			t.Fatal("seq 2's commit never began")
		}
		wrote := make(chan struct{})
		go func() {
			defer close(wrote)
			b, _ := json.Marshal(revokeFlow(e, 3))
			_ = netobs.WriteFrame(c.c, b) // ends when the node reads it or closes
		}()
		on := auditOff(e.r)
		done := make(chan struct{})
		go func() {
			e.revoke(revokeDec(41, "1", testPin("a")))
			close(done)
		}()
		select {
		case <-sig.asked:
		case <-time.After(5 * time.Second): // under a control no close is asked while the commit waits
		}
		close(gate)
		for _, w := range []chan struct{}{done, wrote} {
			select {
			case <-w:
			case <-time.After(time.Minute):
				t.Fatal("the decision or the sensor's write did not end")
			}
		}
		on()
		e.steps(t, 3)
		c.wait()
		seqs := obsSeqs(t, e)
		mu.Lock()
		at := append([]int(nil), closesAt...)
		mu.Unlock()
		recs := e.recordsOf(t, audit.ActionSensorRevoked)
		last, _ := e.r.streamLast(bg, NetObservationStream(sensorID))
		switch {
		case len(seqs) != 2 || seqs[0] != "2" || seqs[1] != "1":
			return fmt.Errorf("observations committed %v: want seq 2, then the held seq 1, and never seq 3, taken after the decision", seqs)
		case len(at) < 2 || slicesMin(at[1:]) < 1:
			return fmt.Errorf("enrolment closes at each commit %v: want the held record committed only after the close", at)
		case len(recs) != 1 || recs[0].Sensor.Streams.ObservationThroughSeq == nil || *recs[0].Sensor.Streams.ObservationThroughSeq < last:
			return fmt.Errorf("records %+v: want observation_through_seq at or above %d", recs, last)
		}
		for _, n := range acks.list() {
			if n >= 2 {
				return fmt.Errorf("acks %v: the sensor read an ack of seq %d, after the decision", acks.list(), n)
			}
		}
		return nil
	}
	withControl(t, "revokeAuditFirst", &revokeAuditFirst, run)
	withControl(t, "revokeThroughAtClose", &revokeThroughAtClose, run)
}

func slicesMin(v []int) int {
	m := v[0]
	for _, x := range v[1:] {
		m = min(m, x)
	}
	return m
}

// TestSensorRevokeOpensRevokedGap (V-12 through the node; D6's B4 on #821):
// a revocation during an open connection, its run's heartbeats current,
// writes a revoked gap open from no later than the receipt of the last
// current heartbeat. Control: revokeNoGap, which opens none.
func TestSensorRevokeOpensRevokedGap(t *testing.T) {
	withControl(t, "revokeNoGap", &revokeNoGap, func() error {
		e := newEnrolNode(t, nil)
		sink := &linkHealth{}
		h := newHandLinkWith(t, e, withHealth(e, sink))
		if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
			t.Fatalf("the enrolment: %+v", p)
		}
		c, _, _ := h.openSignal(e.enrolment(t), handHello(1, 5, handRun5, 1, 0, true))
		for i := 1; i <= 3; i++ {
			c.send(t, handBeat(i, uint64(100*i)))
			waitFor(t, "the heartbeat taken", func() bool { return h.l.Stats().Heartbeats >= uint64(i) })
		}
		last := time.Now().UTC()
		e.revoke(revokeDec(41, "1", testPin("a")))
		open := sink.gaps(sensorlink.CauseRevoked, "open")
		if len(open) != 1 {
			return fmt.Errorf("health records %v: want one revoked gap open", sink.all())
		}
		if from, err := time.Parse(time.RFC3339Nano, open[0]["from_utc"]); err != nil || from.After(last) {
			return fmt.Errorf("revoked gap %v: want from_utc no later than %s", open[0], last)
		}
		return nil
	})
}

// TestSensorRevokeUnknownStateCloses (D6's N8 on #821): the fold meeting a
// gap at a later read makes the state unknown and sets the enrolments
// aside, and leaves the open connection up (D6's B1 on #813). A revocation
// then closes the sensor's connection whatever the link holds, and owes
// both through_seqs. Control: the unread-or-unknown branch of used
// removed, a source mutant, which leaves it open.
func TestSensorRevokeUnknownStateCloses(t *testing.T) {
	e := newEnrolNode(t, nil)
	h, _ := liveLink(t, e)
	heldManager(e.r, func() { e.r.smgr.sstate.markUnknown() })
	on := auditOff(e.r)
	e.revoke(revokeDec(41, "1", testPin("a")))
	on()
	if n := h.l.ConnStats().Closes[netobs.CloseEnrolment]; n != 1 {
		t.Fatalf("%d enrolment closes, want the connection closed with the state unknown", n)
	}
	if f := e.fileState(t); len(f.OwedRevoked) != 1 || !f.OwedRevoked[0].Ended {
		t.Fatalf("owed %+v: want the link ended", f.OwedRevoked)
	}
}

// TestSensorRevokeAlertsUnsent (D6's B2 on #821): an observation at or
// below the mark whose two alerts are raised and not committed, the
// detector's Through past it: sensor.revoked stays owed while they are
// unsent, and once they commit it is written with alert_through_seq at or
// above each. Control: judgedThrough on Through alone, a source mutant,
// which writes the record with alert_through_seq 0 below them.
func TestSensorRevokeAlertsUnsent(t *testing.T) {
	e := newEnrolNode(t, nil)
	_, c := liveLink(t, e)
	heldManager(e.r, func() { e.r.alertAppend = func([]c5.Record) error { return errors.New("test: refused") } })
	c.send(t, to02(spoofFlow(1, frameData(1), "")))
	waitFor(t, "observation 1 judged with its alerts unsent", func() bool {
		e.steps(t, 1)
		var ok bool
		heldManager(e.r, func() { ok = e.r.detector.d.Through() == 1 && len(e.r.detector.unsent) > 0 })
		return ok
	})
	e.revoke(revokeDec(41, "1", testPin("a")))
	e.steps(t, 3)
	if n := len(e.recordsOf(t, audit.ActionSensorRevoked)); n != 0 {
		t.Fatalf("%d sensor.revoked written while observation 1's alerts are unsent", n)
	}
	heldManager(e.r, func() { e.r.alertAppend = nil })
	e.steps(t, 3)
	recs, alerts := e.recordsOf(t, audit.ActionSensorRevoked), committedAlerts(t, e.r)
	if len(recs) != 1 || len(alerts) == 0 {
		t.Fatalf("records %+v, %d alerts: want one record once the alerts commit", recs, len(alerts))
	}
	for _, a := range alerts {
		if uint64(a.seq) > *recs[0].Sensor.Streams.AlertThroughSeq {
			t.Fatalf("alert at %d above alert_through_seq %d", a.seq, *recs[0].Sensor.Streams.AlertThroughSeq)
		}
	}
}

// TestSensorRevokeOwedWithNoLink (D3's N2 on #821): a node killed between
// the close and the observation through_seq, sensors.json owing the record
// with the link ended and nothing taken, then started holding no link for
// the sensor: nothing is written and the record stays owed, since the
// records the hold held cannot be committed first (SL-R3). Control: the
// through_seq taken with no link, a source mutant, which writes it.
func TestSensorRevokeOwedWithNoLink(t *testing.T) {
	e := newEnrolNode(t, nil)
	liveLink(t, e)
	on := auditOff(e.r)
	e.revoke(revokeDec(41, "1", testPin("a")))
	on()
	e.r.Close()
	f := e.fileState(t)
	if len(f.OwedRevoked) != 1 || !f.OwedRevoked[0].Ended {
		t.Fatalf("owed %+v", f.OwedRevoked)
	}
	f.OwedRevoked[0].Taken, f.OwedRevoked[0].ObsThrough = false, 0 // as a kill before the take leaves it
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.nc.Store.Dir, SensorsFileName), b, 0o600); err != nil {
		t.Fatal(err)
	}
	e.start(t) // no link: only the wiring sets one
	e.steps(t, 2)
	if n, owed := len(e.recordsOf(t, audit.ActionSensorRevoked)), e.fileState(t).OwedRevoked; n != 0 || len(owed) != 1 || owed[0].Taken {
		t.Fatalf("%d sensor.revoked, owed %+v: want none written and the record owed, nothing taken", n, owed)
	}
}
