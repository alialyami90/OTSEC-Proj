package sensorlink

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/netobs"
)

// P4-4-DE PR 3 (#809's split): sensor.link_refused's map and cap (C8-4,
// C8-5; C8 0.13's F1 and K1), and the held and revoked gaps (V-11, V-12).
// Desk only: the in-memory pipe, the rig's clocks and a test source in place
// of the sensor. Each control is a named mutant switched on inside the test,
// which must make the test's own check fail.

// refusals is a test writer of sensor.link_refused.
type refusals struct {
	mu   sync.Mutex
	got  []Refusal
	fail int // the next writes that fail
}

func (w *refusals) write(_ context.Context, f Refusal) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.fail > 0 {
		w.fail--
		return errors.New("test: the audit stream is down")
	}
	w.got = append(w.got, f)
	return nil
}

func (w *refusals) all() []Refusal {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.got)
}

// withControlOn runs check, then again with control on, which must fail it.
func withControlOn(t *testing.T, name string, control *bool, check func() error) {
	t.Helper()
	if err := check(); err != nil {
		t.Fatal(err)
	}
	*control = true
	err := check()
	*control = false
	if err == nil {
		t.Fatalf("control %s: the check passed", name)
	}
	t.Logf("control %s fails: %v", name, err)
}

// TestLinkRefusedReasonMap (C8 0.13's F1, D4-107 item 2): the map is keyed
// by typed verdicts and is total over netobs.NodeCloseReasons, each row a
// set of C8-4 codes or none, written out. The constants decide it: a hello's
// binding, run-regressed and run-forked closes, a tick under another
// sensor_id, and a record under another sensor_id with the connection open
// write their codes; a tick closed for any other reason, and every other
// close, writes none. Controls: a mapper keyed by CloseTick alone; one with
// the PlaceSensorID entry dropped; D3's ReplaceAll.
func TestLinkRefusedReasonMap(t *testing.T) {
	check := func() error {
		for _, reason := range netobs.NodeCloseReasons {
			if _, ok := refusalMap[reason]; !ok {
				return fmt.Errorf("close reason %q has no row", reason)
			}
		}
		if len(refusalMap) != len(netobs.NodeCloseReasons)+1 {
			return fmt.Errorf("%d rows, want %d and the open connection's", len(refusalMap), len(netobs.NodeCloseReasons))
		}
		want := map[[2]string]string{
			{string(verdictHello), netobs.CloseBinding}:          audit.RefusedBinding,
			{string(verdictHello), netobs.CloseRunRegressed}:     audit.RefusedRunRegressed,
			{string(verdictHello), netobs.CloseRunForked}:        audit.RefusedRunForked,
			{string(verdictTickSensorID), netobs.CloseTick}:      audit.RefusedSensorID,
			{string(verdictPlaceSensorID), ""}:                   audit.RefusedSensorID,
			{string(verdictHello), netobs.CloseHello}:            "",
			{"", netobs.CloseTick}:                               "", // a tick that does not decode, or out of order
			{string(verdictHello), netobs.CloseHelloTimeout}:     "",
			{"", netobs.CloseEnrolment}:                          "",
			{"", netobs.CloseStateUnread}:                        "",
			{"", netobs.CloseShutdown}:                           "",
			{string(verdictHello), netobs.ClosePositionNotSaved}: "",
		}
		for k, code := range want {
			if got := refusalCode(verdict(k[0]), k[1]); got != code {
				return fmt.Errorf("verdict %q at close %q writes %q, want %q", k[0], k[1], got, code)
			}
		}
		for reason, row := range refusalMap {
			for _, code := range row {
				if !slices.Contains(audit.LinkRefusedReasons, code) {
					return fmt.Errorf("close %q maps to %q, not a C8-4 code", reason, code)
				}
			}
		}
		return nil
	}
	for _, c := range []struct {
		name string
		on   *bool
	}{{"refusalByClose", &refusalByClose}, {"refusalNoPlace", &refusalNoPlace}, {"refusalReplaceAll", &refusalReplaceAll}} {
		withControlOn(t, c.name, c.on, check)
	}
}

// bindingHello is a hello whose generation is not the enrolment's (CH-13
// row 2): binding.
func bindingHello() *netobs.SensorHello {
	h := hello02()
	h.Generation = "3"
	return h
}

// refuseOnce dials and sends a binding hello; the node closes binding.
func refuseOnce(t *testing.T, r *rig) {
	t.Helper()
	p := r.dial(enrolment())
	p.send(bindingHello())
	if got := p.closed(); got != netobs.CloseBinding {
		t.Fatalf("closed %q, want binding", got)
	}
}

// TestLinkRefusedOncePerStretch (C8-5; section 1.9 item 6): a sensor
// refused binding again and again for two hours, with no hello accepted and
// no node restart, writes one record, its stretch never ending; with a node
// restart each hour, one record an hour; and a hello accepted ends the
// stretch, so the next refusal past the hour writes again. Control: the
// hour cap alone, which writes one an hour with no restart.
func TestLinkRefusedOncePerStretch(t *testing.T) {
	check := func() error {
		w := &refusals{}
		r := newRig(t, func(o *Options) { o.Refused = w.write })
		for range 9 {
			refuseOnce(t, r)
			r.pass(15 * time.Minute)
		}
		got := w.all()
		if len(got) != 1 || got[0].Reason != audit.RefusedBinding || got[0].Generation != 2 || got[0].Count != 1 {
			return fmt.Errorf("two hours, no restart: records %+v, want one binding record at generation 2, count 1", got)
		}
		if n := r.l.RefusalHeld(2, audit.RefusedBinding); n != 8 {
			return fmt.Errorf("the cap holds %d refusals, want 8", n)
		}
		w2 := &refusals{}
		r2 := newRig(t, func(o *Options) { o.Refused = w2.write })
		for range 3 {
			refuseOnce(t, r2)
			refuseOnce(t, r2)
			r2.pass(61 * time.Minute)
			r2.restart()
		}
		if n := len(w2.all()); n != 3 {
			return fmt.Errorf("a restart each hour: %d records, want 3", n)
		}
		return nil
	}
	withControlOn(t, "refusalHourOnly", &refusalHourOnly, check)
	// A hello accepted ends the stretch: past the hour, the next refusal
	// writes a record carrying what the cap held.
	w := &refusals{}
	r := newRig(t, func(o *Options) { o.Refused = w.write })
	refuseOnce(t, r)
	refuseOnce(t, r)
	r.pass(61 * time.Minute)
	r.accepted(hello02()).end()
	refuseOnce(t, r)
	if got := w.all(); len(got) != 2 || got[1].Count != 2 {
		t.Fatalf("after an accepted hello: records %+v, want a second record counting 2", got)
	}
}

// TestLinkRefusedCountKeptOnFailure (K1, D6's K1-b): a record whose write
// fails keeps its count, and the next record carries it; the count is
// cleared only once a record commits. Control: the count cleared before
// the commit.
func TestLinkRefusedCountKeptOnFailure(t *testing.T) {
	withControlOn(t, "refusalCountFirst", &refusalCountFirst, func() error {
		w := &refusals{fail: 1}
		r := newRig(t, func(o *Options) { o.Refused = w.write })
		refuseOnce(t, r)
		if n := r.l.RefusalHeld(2, audit.RefusedBinding); n != 1 {
			return fmt.Errorf("after a failed write the cap holds %d, want 1", n)
		}
		refuseOnce(t, r)
		got := w.all()
		if len(got) != 1 || got[0].Count != 2 {
			return fmt.Errorf("records %+v, want one counting 2", got)
		}
		if n := r.l.RefusalHeld(2, audit.RefusedBinding); n != 0 {
			return fmt.Errorf("after the commit the cap holds %d, want 0", n)
		}
		return nil
	})
}

// TestLinkRefusedCapAcrossStart (SL-T13 (d)'s two cap legs; C8-5): with
// sensorrun.json unreadable at a start, the start goes on and no
// sensor.link_refused is written within the first hour, and one is past it
// (control: a file read that fails the start); and with a last record time
// in the future, it is read as now, so that reason's next record is written
// one hour after the start (control: the future time taken as it stands,
// which silences the reason until then).
func TestLinkRefusedCapAcrossStart(t *testing.T) {
	start := func(r *healthRig, w *refusals) error {
		r.restartNoStart()
		r.l.opt.Refused = w.write
		return r.file.Start(bg, r.l)
	}
	t.Run("unreadable", func(t *testing.T) {
		withControlOn(t, "refusalFileFatal", &refusalFileFatal, func() error {
			r, w := newHealthRig(t), &refusals{}
			if err := os.WriteFile(r.path, []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := start(r, w); err != nil {
				return fmt.Errorf("the start failed: %v", err)
			}
			refuseOnce(t, r.rig)
			r.pass(59 * time.Minute)
			refuseOnce(t, r.rig)
			if n := len(w.all()); n != 0 {
				return fmt.Errorf("%d records within the first hour, want none", n)
			}
			r.pass(2 * time.Minute)
			refuseOnce(t, r.rig)
			if got := w.all(); len(got) != 1 || got[0].Count != 3 {
				return fmt.Errorf("past the hour: %+v, want one record counting 3", got)
			}
			return nil
		})
	})
	// An enrolment inside the first hour (D6's N4 on #821): the hold an
	// unusable run file put on the start no longer applies, so a refusal
	// under the new generation is written at once. Control: enrolledCap
	// without its c.hold = false, a source mutant (#821's body).
	t.Run("enrolled", func(t *testing.T) {
		r, w := newHealthRig(t), &refusals{}
		if err := os.WriteFile(r.path, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := start(r, w); err != nil {
			t.Fatal(err)
		}
		refuseOnce(t, r.rig)
		if n := len(w.all()); n != 0 {
			t.Fatalf("%d records within the first hour, want none", n)
		}
		r.pass(10 * time.Minute)
		en := Enrolment{SensorID: testSensor, Generation: 3, Began: 3, ConfigDigest: testDigest}
		r.l.Enrol(bg, en)
		p := r.dial(en)
		h := hello02()
		h.Generation = "4"
		p.send(h)
		if got := p.closed(); got != netobs.CloseBinding {
			t.Fatalf("closed %q, want binding", got)
		}
		if got := w.all(); len(got) != 1 || got[0].Generation != 3 || got[0].Count != 1 {
			t.Fatalf("after an enrolment inside the hour: %+v, want one record of generation 3 counting 1", got)
		}
	})
	t.Run("future", func(t *testing.T) {
		withControlOn(t, "refusalFutureKept", &refusalFutureKept, func() error {
			r, w := newHealthRig(t), &refusals{}
			r.accepted(hello02()).end() // a cursor, so the run file is comparable
			if err := start(r, w); err != nil {
				t.Fatal(err)
			}
			refuseOnce(t, r.rig)
			if len(w.all()) != 1 {
				t.Fatalf("the first life wrote %d records, want 1", len(w.all()))
			}
			// The saved time moved three hours ahead, as a clock stepped
			// back since the write leaves it.
			r.h.mu.Lock()
			r.h.refusedAt[refusalKey(2, audit.RefusedBinding)] = canonUTC(r.now().Add(3 * time.Hour))
			r.h.dirty = true
			_ = r.h.persist(bg, true)
			r.h.mu.Unlock()
			w2 := &refusals{}
			if err := start(r, w2); err != nil {
				t.Fatal(err)
			}
			refuseOnce(t, r.rig)
			r.pass(61 * time.Minute)
			refuseOnce(t, r.rig)
			if got := w2.all(); len(got) != 1 || got[0].Count != 2 {
				return fmt.Errorf("an hour after the start: %+v, want one record counting 2", got)
			}
			return nil
		})
	})
}

// TestLinkRefusedTickSensorID (T-5's audit leg; CH-8, C8-4): a tick under
// another sensor_id closes tick and writes sensor_id; a record under
// another sensor_id, with the connection left open, writes sensor_id too
// (SL-10); a tick that does not decode closes tick and writes nothing.
// Control: a node that writes no record for a tick under another
// sensor_id, the map's row dropped (refusalNoPlace covers the open
// connection's).
func TestLinkRefusedTickSensorID(t *testing.T) {
	withControlOn(t, "refusalNoPlace", &refusalNoPlace, func() error {
		w := &refusals{}
		r := newRig(t, func(o *Options) { o.Refused = w.write })
		p := r.accepted(hello02())
		o := obs02(1)
		o.SensorID = "9a1f0c3e-2b4d-4e6f-8a9b-0c1d2e3f4a5b"
		p.send(o)
		tk := tick02(1, 1, 0)
		tk.SensorID = o.SensorID
		p.send(tk)
		if got := p.closed(); got != netobs.CloseTick {
			t.Fatalf("closed %q, want tick", got)
		}
		got := w.all()
		if len(got) != 1 || got[0].Reason != audit.RefusedSensorID {
			return fmt.Errorf("records %+v, want one sensor_id (the cap holds the tick's, in the same stretch)", got)
		}
		if n := r.l.RefusalHeld(2, audit.RefusedSensorID); n != 1 {
			return fmt.Errorf("the cap holds %d, want the tick's 1", n)
		}
		w2 := &refusals{}
		r2 := newRig(t, func(o *Options) { o.Refused = w2.write })
		p2 := r2.accepted(hello02())
		p2.send([]byte(`{"type":"tick"}`))
		if got := p2.closed(); got != netobs.CloseTick || len(w2.all()) != 0 {
			t.Fatalf("a tick that does not decode: closed %q, records %+v; want tick and none", got, w2.all())
		}
		return nil
	})
	// The tick's own leg, alone: control refusalByClose would write for the
	// undecodable tick too.
	withControlOn(t, "refusalByClose", &refusalByClose, func() error {
		w := &refusals{}
		r := newRig(t, func(o *Options) { o.Refused = w.write })
		p := r.accepted(hello02())
		p.send([]byte(`{"type":"tick"}`))
		if got := p.closed(); got != netobs.CloseTick {
			t.Fatalf("closed %q, want tick", got)
		}
		if n := len(w.all()); n != 0 {
			return fmt.Errorf("a tick that does not decode wrote %d records", n)
		}
		return nil
	})
}

// forkHello is the highest counter under another run_id (CH-13 row 4).
func forkHello(g *gsrc) *netobs.SensorHello {
	h := g.hello(g.seq+1, false)
	h.RunID = "2c9e4c6d-1a2f-4e3b-8c7d-5f6a7b8c9d0e"
	return h
}

// newKeyRun is the run of an enrolment with a new key at gen: the link is
// handed it, and the source starts run 1 of it from seq 1.
func newKeyRun(t *testing.T, g *gsrc, gen uint64) Enrolment {
	t.Helper()
	en := Enrolment{SensorID: testSensor, Generation: gen, Began: gen, ConfigDigest: testDigest}
	g.r.l.Enrol(bg, en)
	g.restartSensor()
	g.counter = 1
	h := g.hello(1, true)
	h.Generation, h.RunCounter = fmt.Sprint(gen), "1"
	g.p = g.r.dial(en)
	g.send(h)
	return en
}

// openGap is the one open record of cause, from_utc's time, and whether
// the gap has a closed record after it.
func gapState(g *gsrc, cause string) (open map[string]string, closed map[string]string) {
	for _, d := range g.gaps() {
		if d["cause"] != cause {
			continue
		}
		switch d["state"] {
		case "open":
			open = d
		case "closed":
			closed = d
		}
	}
	return open, closed
}

// TestGapHeldOpen (V-11, C8-7's leg 11): a fork hold for ten minutes, then
// an enrolment with a new key. A held gap is written open at the hold, with
// cause held, and from_utc no later than the receipt of the last current
// heartbeat, though heartbeats were withheld for 20 s before the fork
// (the further case); the new key's run does not close it as covered: it
// closes at that run's first current heartbeat with covered false.
// Controls: the hold's close recorded as link; a node that opens the gap
// at its decision, 20 s late (#809's split). The leg with the dial limit
// spent is the dialer's (PR 6).
func TestGapHeldOpen(t *testing.T) {
	run := func() error {
		g := newGsrc(t)
		g.live(6, true)
		last := g.r.now()
		g.idle(20 * time.Second)
		g.cut()
		p := g.r.dial(enrolment())
		p.send(forkHello(g))
		if got := p.closed(); got != netobs.CloseRunForked {
			t.Fatalf("the fork closed %q, want run-forked", got)
		}
		open, _ := gapState(g, CauseHeld)
		if open == nil || fromOf(open).After(last) {
			return fmt.Errorf("records %v: want a held gap open from no later than %s", g.gaps(), last)
		}
		g.idle(10 * time.Minute)
		newKeyRun(t, g, 3)
		g.live(4, true)
		_, closed := gapState(g, CauseHeld)
		if closed == nil || closed["covered"] != "false" {
			return fmt.Errorf("records %v: want the held gap closed covered false", g.gaps())
		}
		return nil
	}
	for _, c := range []struct {
		name string
		on   *bool
	}{{"decisionAsLink", &decisionAsLink}, {"decisionAtDecision", &decisionAtDecision}} {
		withControlOn(t, c.name, c.on, run)
	}
}

// TestGapRevokedOpen (V-12, C8-7's leg 12): a revocation closes the link. A
// revoked gap is written open at once, from no later than the receipt of
// the last current heartbeat, though the revocation came 20 s after it (the
// further case); with no new enrolment it stays open. A reconnect under the
// revoked generation is closed with enrolment before its hello is read, and
// takes no frame (D3's B1 on #821). Then an enrolment with a new key: the
// gap closes at that key's first current heartbeat with covered false.
// Controls: the close recorded as link (nothing written at once); a node
// that opens the gap at its decision, 20 s late; a node that closes the gap
// as covered on the new key's run. The reconnect's control is a ServeConn
// without the refusal, a source mutant (#821's body).
func TestGapRevokedOpen(t *testing.T) {
	run := func() error {
		g := newGsrc(t)
		g.live(6, true)
		last := g.r.now()
		g.idle(20 * time.Second)
		if ended, err := g.r.l.CloseWait(bg, netobs.CloseEnrolment); !ended || err != nil {
			t.Fatalf("CloseWait: %v %v", ended, err)
		}
		if got := g.p.closed(); got != netobs.CloseEnrolment {
			t.Fatalf("closed %q, want enrolment", got)
		}
		g.r.l.Revoked(bg)
		open, _ := gapState(g, CauseRevoked)
		if open == nil || fromOf(open).After(last) {
			return fmt.Errorf("records %v: want a revoked gap open from no later than %s", g.gaps(), last)
		}
		g.idle(5 * time.Minute)
		frames := g.r.l.ConnStats().Frames
		if got := g.r.dial(enrolment()).closed(); got != netobs.CloseEnrolment || g.r.l.ConnStats().Frames != frames {
			t.Fatalf("a reconnect under the revoked generation closed %q, %d frames taken; want enrolment and none", got, g.r.l.ConnStats().Frames-frames)
		}
		if _, closed := gapState(g, CauseRevoked); closed != nil {
			return fmt.Errorf("closed with no new enrolment: %v", closed)
		}
		newKeyRun(t, g, 3)
		g.live(4, true)
		_, closed := gapState(g, CauseRevoked)
		if closed == nil || closed["covered"] != "false" {
			return fmt.Errorf("records %v: want the revoked gap closed covered false", g.gaps())
		}
		return nil
	}
	for _, c := range []struct {
		name string
		on   *bool
	}{{"decisionAsLink", &decisionAsLink}, {"decisionAtDecision", &decisionAtDecision}, {"revokedChainCloses", &revokedChainCloses}} {
		withControlOn(t, c.name, c.on, run)
	}
}

// TestRevokedOrReplacedRefused (D3's B1 on #821): a connection under a
// revoked or replaced enrolment is not served. (1) A connection served
// under the revoked generation after the revocation's close and before its
// mark is closed with enrolment by the mark (control: revokedServes, which
// leaves it open). (2) After an enrolment of generation 3 is applied
// (Superseded, closeForEnrolment's call), a connection under generation 2
// is closed with enrolment before its hello is read, and one under 3 is
// served (control: a ServeConn without the refusal, a source mutant).
func TestRevokedOrReplacedRefused(t *testing.T) {
	t.Run("since the close", func(t *testing.T) {
		withControlOn(t, "revokedServes", &revokedServes, func() error {
			g := newGsrc(t)
			g.live(3, true)
			if ended, err := g.r.l.CloseWait(bg, netobs.CloseEnrolment); !ended || err != nil {
				t.Fatalf("CloseWait: %v %v", ended, err)
			}
			g.p.closed()
			g.reconnect(false) // served: the mark is not yet made
			before := g.r.l.ConnStats().Closes[netobs.CloseEnrolment]
			g.r.l.Revoked(bg)
			if n := g.r.l.ConnStats().Closes[netobs.CloseEnrolment] - before; n != 1 {
				return fmt.Errorf("%d enrolment closes at the mark; want the connection served since the close closed", n)
			}
			return nil
		})
	})
	t.Run("replaced", func(t *testing.T) {
		g := newGsrc(t)
		g.live(3, true)
		if ended, err := g.r.l.Superseded(bg, 3); !ended || err != nil {
			t.Fatalf("Superseded: %v %v", ended, err)
		}
		if got := g.p.closed(); got != netobs.CloseEnrolment {
			t.Fatalf("closed %q, want enrolment", got)
		}
		frames := g.r.l.ConnStats().Frames
		if got := g.r.dial(enrolment()).closed(); got != netobs.CloseEnrolment || g.r.l.ConnStats().Frames != frames {
			t.Fatalf("a connection under generation 2 after generation 3 closed %q, %d frames taken; want enrolment and none", got, g.r.l.ConnStats().Frames-frames)
		}
		newKeyRun(t, g, 3)
		g.live(2, true)
	})
}

// TestDecisionCloseWritesNoRecord (C8-7's close leg): a close for a
// decision of the node's, enrolment or state-unread, writes no
// sensor.link_refused, and the writer is not called. Control: a close
// that writes one, D3's ReplaceAll mapper, which maps every close reason.
func TestDecisionCloseWritesNoRecord(t *testing.T) {
	withControlOn(t, "refusalReplaceAll", &refusalReplaceAll, func() error {
		for _, reason := range []string{netobs.CloseEnrolment, netobs.CloseStateUnread} {
			w := &refusals{}
			r := newRig(t, func(o *Options) { o.Refused = w.write })
			p := r.accepted(hello02())
			r.l.CloseConn(reason)
			if got := p.closed(); got != reason {
				t.Fatalf("closed %q, want %q", got, reason)
			}
			if got := w.all(); len(got) != 0 {
				return fmt.Errorf("a close for %s wrote %+v", reason, got)
			}
		}
		return nil
	})
}
