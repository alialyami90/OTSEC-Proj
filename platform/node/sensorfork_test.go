package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/platform/sensorlink"
)

// P4-4-DE PR 6c-2b: the node's fork hold (sensorfork.go), D6's table in
// 7267202050 on #809 with D1's rulings 7267209461 and 7267677077. The dial
// stays unwired (F-027's gate): the test fills sdials and slinks. The
// sensor's end is the agent of sensordial6c2_test.go, which closes after
// each accepted hello, so the node redials, and sends a second source's
// hello (run 5 under another run_id) on the connections forkIf names. The
// link's half, and section 1.4's higher copy, are sensorlink's
// fork_test.go. Desk only: no sensor and no device.

// forkWriter is the link's writer of sensor.link_refused: the node's
// writer (writeLinkRefused) over the runtime the link was made on, whose
// next fail writes fail (every write while fail is below 0). noGenCap is
// SL-T9 (l)'s control, emulated here because the cap is the link's: a
// run_forked record past the first is dropped, as a cap keyed by the sensor
// and the reason alone holds it back.
type forkWriter struct {
	d        *dialLink
	fail     atomic.Int32
	noGenCap bool
	mu       sync.Mutex
	wrote    int
}

func (w *forkWriter) write(ctx context.Context, f sensorlink.Refusal) error {
	if n := w.fail.Load(); n < 0 || n > 0 && w.fail.CompareAndSwap(n, n-1) {
		return errors.New("test: the audit stream is down")
	}
	forked := f.Reason == audit.RefusedRunForked
	w.mu.Lock()
	defer w.mu.Unlock()
	if forked && w.noGenCap && w.wrote > 0 {
		return nil
	}
	if err := w.d.e.r.writeLinkRefused(ctx, f); err != nil {
		return err
	}
	if forked {
		w.wrote++
	}
	return nil
}

// newForkLink is newAgentLink with the fork writer and the agent's forks.
func newForkLink(t *testing.T, e *enrolNode, forkIf func(n int32) bool) (*dialLink, *agent, *forkWriter) {
	t.Helper()
	s := newDialEnd(t, false)
	a := &agent{}
	a.closeAfter.Store(true)
	if forkIf != nil {
		a.forkIf.Store(&forkIf)
	}
	s.script = a.script
	w := &forkWriter{}
	d := &dialLink{t: t, e: e, s: s, cs: &memCursor{}, pins: &memPinStore{m: map[uint64]string{}},
		path: filepath.Join(e.dir, "sensorrun.json"), sink: &linkHealth{}, refused: w.write}
	w.d = d
	d.make()
	d.serveHellos()
	return d, a, w
}

// fromSecond forks every connection after the first.
func fromSecond(n int32) bool { return n >= 2 }

// waitForkClose waits for the next run-forked close the serve function
// reports.
func (d *dialLink) waitForkClose() {
	d.t.Helper()
	var seen []string
	if err := within("a run-forked close", func() bool {
		select {
		case r := <-d.closes:
			seen = append(seen, r)
			return r == netobs.CloseRunForked
		default:
			return false
		}
	}); err != nil {
		d.t.Fatalf("%v: closes %q", err, seen)
	}
}

// forkFirst enrols the sensor at generation 1, lets run 5 be accepted, and
// waits for the second source's hello to close run-forked.
func (d *dialLink) forkFirst(a *agent) {
	d.t.Helper()
	d.enrol()
	d.handEn()
	sensorStep(d.t, d.e.r)
	if err := within("run 5 accepted", func() bool { return a.acked.Load() >= 1 }); err != nil {
		d.t.Fatal(err)
	}
	d.waitForkClose()
}

// turns checks that the dialer makes k more attempts (back-off sleeps)
// with the sensor's end's accept count staying want.
func (d *dialLink) turns(what string, k int64, want int32) error {
	from := d.sleeps.Load()
	if err := within(what, func() bool { return d.sleeps.Load() >= from+k || d.s.n.Load() > want }); err != nil {
		return err
	}
	if n := d.s.n.Load(); n != want {
		return fmt.Errorf("%s: the sensor's end saw %d SYNs, want %d", what, n, want)
	}
	return nil
}

// dialled checks that a SYN follows from within twenty of the dialer's
// attempts.
func (d *dialLink) dialled(what string, from int32) error {
	start := d.sleeps.Load()
	if err := within(what, func() bool { return d.s.n.Load() > from || d.sleeps.Load() >= start+20 }); err != nil {
		return err
	}
	if d.s.n.Load() == from {
		return fmt.Errorf("%s: no SYN in twenty attempts", what)
	}
	return nil
}

// forkedRecords counts the chain's run_forked records of generation gen.
func forkedRecords(t *testing.T, e *enrolNode, gen uint64) int {
	t.Helper()
	n := 0
	for _, rec := range auditRecords(t, e.r) {
		if rec.Action == audit.ActionSensorLinkRefused && rec.ReasonCode == audit.RefusedRunForked && rec.Sensor.Generation == strconv.FormatUint(gen, 10) {
			n++
		}
	}
	return n
}

// heldIn reports an error unless f holds the sensor's enrolment fork-held
// at gen, and pin in ForkPins.
func heldIn(what string, f sensorsFile, gen uint64, pin string) error {
	en := f.Sensors[sensorID]
	if en == nil || en.State != sensorForkHeld || en.Generation != gen || !slices.Contains(f.ForkPins, pin) {
		return fmt.Errorf("%s: the enrolment %+v, fork pins %v; want generation %d fork-held and its pin held", what, en, f.ForkPins, gen)
	}
	return nil
}

// failSensorsFile makes each write of sensors.json fail, the file left
// readable, until the returned function is called.
func failSensorsFile() func() {
	sensorsFileFault = func() error { return errors.New("test: the disk is full") }
	return func() { sensorsFileFault = nil }
}

// TestForkHeldInRun is D6's in-run window (7267202050, the table's first
// row; D1's 7267209461 items 1 and 3): a fork on a dialled connection
// (SL-T9 (e)) whose record's write fails once, and no full step run. No SYN
// over ten of the dialer's attempts; then a stale live target stored, as a
// step racing the fork stores one (D6's item 2): still no SYN. Then the
// step: fork-held in sensors.json with the pin in ForkPins,
// sensor-not-dialled names it, and the record, tried again, is in the
// chain. Controls: the wrapper's clear alone, with no check at the dial
// (forkClearOnly), under which the stored target is dialled; and a step
// that tries no record again (forkNoRetry).
func TestForkHeldInRun(t *testing.T) {
	withControlsNode(t, func() error {
		e := newEnrolNode(t, nil)
		d, a, w := newForkLink(t, e, fromSecond)
		w.fail.Store(1)
		d.forkFirst(a)
		n := d.s.n.Load()
		if err := d.turns("after the fork, before any step", 10, n); err != nil {
			return err
		}
		d.sd.target.Store(&sensorlink.DialTarget{SensorID: sensorID, Generation: 1, Addr: d.s.addr(), Pin: d.s.pin})
		if err := d.turns("a stale live target stored", 10, n); err != nil {
			return err
		}
		sensorStep(t, e.r)
		var errs []error
		if err := heldIn("sensors.json after the step", e.fileState(t), 1, d.s.pin); err != nil {
			errs = append(errs, err)
		}
		if al := alarmDetails(e, AlarmSensorNotDialled); len(al) == 0 || !strings.Contains(al[len(al)-1], "fork-held") {
			errs = append(errs, fmt.Errorf("sensor-not-dialled alarms %q, want one naming fork-held", al))
		}
		if k := forkedRecords(t, e, 1); k != 1 {
			errs = append(errs, fmt.Errorf("%d run_forked records of generation 1 after the step, want 1", k))
		}
		if err := d.turns("after the step", 3, n); err != nil {
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	}, map[string]*bool{"forkClearOnly": &forkClearOnly, "forkNoRetry": &forkNoRetry})
}

// TestForkHoldFromSensorsFile is H-4's restart leg (D6's table, second
// row; D1's 7267209461 item 5): the fork's record never written (the
// node's writer fails for the whole run, retries included), the hold
// written to sensors.json, then a restart: the state holds the enrolment
// fork-held and no SYN follows, from sensors.json alone. Control: a mark
// kept in memory only (forkMarkMemOnly), under which the restarted node
// dials.
func TestForkHoldFromSensorsFile(t *testing.T) {
	withControlsNode(t, func() error {
		e := newEnrolNode(t, nil)
		d, a, w := newForkLink(t, e, fromSecond)
		w.fail.Store(-1)
		d.forkFirst(a)
		sensorStep(t, e.r)
		if k := forkedRecords(t, e, 1); k != 0 {
			t.Fatalf("%d run_forked records with the writer failing", k)
		}
		e.r.Close()
		n := d.s.n.Load()
		d.restartNode()
		sensorStep(t, e.r)
		return errors.Join(heldIn("after the restart", e.state(), 1, d.s.pin), d.turns("after the restart", 3, n))
	}, map[string]*bool{"forkMarkMemOnly": &forkMarkMemOnly})
}

// TestForkSecondRecordAfterRekey is SL-T9 (l) (C8-5; ruling 2 on #631): a
// fork of key A at generation 1, a rekey to key B at generation 2, then B
// forks inside the same hour with the write of sensors.json failing, and
// the node restarts: a second run_forked record, of generation 2, is in
// the chain, the fold holds B, and no SYN follows. Controls: a cap keyed
// without the generation (emulated by the writer, noGenCap), which writes
// no second record; and a fold that ignores sensor.link_refused
// (foldIgnoresForked, main's apply); under each the restarted node dials.
func TestForkSecondRecordAfterRekey(t *testing.T) {
	var noGenCap bool
	withControlsNode(t, func() error {
		e := newEnrolNode(t, nil)
		d, a, w := newForkLink(t, e, func(n int32) bool { return n == 2 || n >= 4 })
		w.noGenCap = noGenCap
		d.forkFirst(a)
		sensorStep(t, e.r)
		pinB := d.s.rekey(t)
		d.setEntryPin(pinB)
		d.decide(41, "2", pinB, authz.SensorEnrolRekey)
		sensorStep(t, e.r)
		if err := within("B's run 5 accepted", func() bool { return a.acked.Load() >= 2 }); err != nil {
			t.Fatal(err)
		}
		d.waitForkClose()
		restore := failSensorsFile()
		sensorStep(t, e.r)
		e.r.Close()
		restore()
		n := d.s.n.Load()
		d.restartNode()
		sensorStep(t, e.r)
		var errs []error
		if k := forkedRecords(t, e, 2); k != 1 {
			errs = append(errs, fmt.Errorf("%d run_forked records of generation 2, want 1", k))
		}
		if err := heldIn("after the restart", e.state(), 2, pinB); err != nil {
			errs = append(errs, err)
		}
		return errors.Join(append(errs, d.turns("after the restart", 3, n))...)
	}, map[string]*bool{"the cap keyed without the generation (emulated)": &noGenCap, "foldIgnoresForked": &foldIgnoresForked})
}

// TestForkHoldOwnGeneration is section 1.9 item 6's leg (ruling 6 on #633
// and #634; D6's B2 on #633), with its in-run half (D6's table), in the
// order of D6's rekey race (B3 on #837), so that the restart's fold reaches
// the span rule: a fork at generation 1 whose record's write fails once; a
// rekey to generation 2 with a new key, decided before any step; then, with
// the write of sensors.json failing, the step, whose retry writes the
// generation-1 record after the rekey's sensor.enrolled. Generation 2 is
// dialled in the same run, and after a node restart, whose fold reads the
// generation-1 record against generation 2's enrolment (Began 2). Controls,
// one site each: the fold holding on a fork of any generation (foldAnyGen),
// which holds generation 2 after the restart; the step's mark of the link's
// field doing so (markAnyGen), which holds it in the run; and a check at the
// dial keyed by the link's ForkHeld alone (forkDialByBool), which holds it
// in the run.
func TestForkHoldOwnGeneration(t *testing.T) {
	withControlsNode(t, func() error {
		e := newEnrolNode(t, nil)
		d, a, w := newForkLink(t, e, func(n int32) bool { return n == 2 })
		w.fail.Store(1)
		d.forkFirst(a)
		pinB := d.s.rekey(t)
		d.setEntryPin(pinB)
		d.decide(41, "2", pinB, authz.SensorEnrolRekey)
		restore := failSensorsFile()
		defer restore()
		n := d.s.n.Load()
		sensorStep(t, e.r)
		if k := forkedRecords(t, e, 1); k != 1 {
			t.Fatalf("%d run_forked records of generation 1, want 1", k)
		}
		if err := d.dialled("generation 2 in the run", n); err != nil {
			return err
		}
		e.r.Close()
		restore()
		n = d.s.n.Load()
		d.restartNode()
		sensorStep(t, e.r)
		return d.dialled("generation 2 after the restart", n)
	}, map[string]*bool{"foldAnyGen": &foldAnyGen, "markAnyGen": &markAnyGen, "forkDialByBool": &forkDialByBool})
}

// TestForkKeptPinAtStep is D3's B1 on #837 (D1's 7267209461 item 1, "at
// the hold the pin joins ForkPins"): a fork on key A at generation 1, a
// rekey to key B at generation 2 decided before the next step, the step,
// then a rekey back to A at generation 3, which is refused forked_key. The
// fold cannot learn A in the run (forkRecord), so A reaches ForkPins only
// from the pin the dial kept. Control: the step reading no kept pin
// (forkKeptPinsUnread), under which A is enrolled again.
func TestForkKeptPinAtStep(t *testing.T) {
	withControlsNode(t, func() error {
		e := newEnrolNode(t, nil)
		d, a, _ := newForkLink(t, e, func(n int32) bool { return n == 2 })
		pinA := d.s.pin
		d.forkFirst(a)
		pinB := d.s.rekey(t)
		d.setEntryPin(pinB)
		d.decide(41, "2", pinB, authz.SensorEnrolRekey)
		sensorStep(t, e.r)
		d.setEntryPin(pinA)
		dec := enrolDecision(42, "3", pinA, authz.SensorEnrolRekey, e.pin)
		dec.Body.SensorAddress = d.s.addr().String()
		p := e.decide(dec)
		if p.state == partDone || !strings.Contains(p.detail, audit.DeniedForkedKey) {
			return fmt.Errorf("the rekey back to A at generation 3: %+v, fork pins %v; want refused %s", p, e.state().ForkPins, audit.DeniedForkedKey)
		}
		return nil
	}, map[string]*bool{"forkKeptPinsUnread": &forkKeptPinsUnread})
}

// TestForkRenewRace is D6's renew race (the table's fifth row; D1's
// 7267209461 item 2; D3's condition 2): a fork at generation 1 whose
// record's write fails, then a same-pin renew to generation 2 decided
// before any step, so check (4) passes it; the step then writes the
// record, after the renew's in the chain. Generation 2 is held and not
// dialled in the run, nor after a restart with the write of sensors.json
// failing. Control: the fold keyed by the generation alone
// (foldOwnGenOnly), under which the restarted node dials generation 2. The
// step's mark is held in the run by the pin the dial kept, so its own
// generation's control is TestForkFoundAfterRenew's.
func TestForkRenewRace(t *testing.T) {
	withControlsNode(t, func() error {
		e := newEnrolNode(t, nil)
		d, a, w := newForkLink(t, e, fromSecond)
		w.fail.Store(1)
		d.forkFirst(a)
		d.decide(41, "2", d.s.pin, authz.SensorEnrolRenew)
		restore := failSensorsFile()
		defer restore()
		n := d.s.n.Load()
		sensorStep(t, e.r)
		var errs []error
		if k := forkedRecords(t, e, 1); k != 1 {
			errs = append(errs, fmt.Errorf("%d run_forked records of generation 1, want 1", k))
		}
		if err := heldIn("in the run", e.state(), 2, d.s.pin); err != nil {
			errs = append(errs, err)
		}
		if err := d.turns("in the run", 3, n); err != nil {
			return errors.Join(append(errs, err)...)
		}
		e.r.Close()
		n = d.s.n.Load()
		d.restartNode()
		sensorStep(t, e.r)
		return errors.Join(append(errs, heldIn("after the restart", e.state(), 2, d.s.pin), d.turns("after the restart", 3, n))...)
	}, map[string]*bool{"foldOwnGenOnly": &foldOwnGenOnly})
}

// TestForkPinsHonoured is D3's sequence for condition 3 (7267113233; D1's
// 7267209461 item 1), through the fold: A enrolled at generation 1 and
// forked there, a rekey to B at generation 2, then a rekey back to A at
// generation 3: A's enrolment is fork-held, since A is in ForkPins.
// Control: an enrol that ignores ForkPins (enrolIgnoresForkPins), which
// enrols A live again.
func TestForkPinsHonoured(t *testing.T) {
	pinA, pinB := testPin("a"), testPin("b")
	enrolled := func(gen, pin string, reason authz.SensorEnrolReason) *audit.Record {
		return &audit.Record{Action: audit.ActionSensorEnrolled, Outcome: audit.OutcomeSucceeded, Target: &audit.Target{SensorID: sensorID},
			Time: audit.Time{UTC: "2026-11-30T00:00:00Z"}, Sensor: &audit.Sensor{Generation: gen, SensorSPKI: pin, Reason: string(reason),
				SensorAddress: "192.0.2.50:8443", DecisionSeq: 40 + uint64(len(gen))}}
	}
	withControl(t, "enrolIgnoresForkPins", &enrolIgnoresForkPins, func() error {
		st := &sensorState{file: newSensorsFile()}
		st.apply(enrolled("1", pinA, authz.SensorEnrolNew))
		st.apply(&audit.Record{Action: audit.ActionSensorLinkRefused, Outcome: audit.OutcomeDenied, ReasonCode: audit.RefusedRunForked,
			Target: &audit.Target{SensorID: sensorID}, Sensor: &audit.Sensor{Generation: "1", Count: 1}})
		st.apply(enrolled("2", pinB, authz.SensorEnrolRekey))
		if en := st.file.Sensors[sensorID]; en == nil || en.State != sensorLive {
			t.Fatalf("B at generation 2: %+v, want live", en)
		}
		st.apply(enrolled("3", pinA, authz.SensorEnrolRekey))
		return heldIn("A at generation 3", st.file, 3, pinA)
	})
}

// TestForkBothLost is C8-5's stated limit (D6's table's sixth row; D1's
// 7267209461 item 6): the fork's record not written and the write of
// sensors.json failing, then a restart: the node dials once, and the
// second source's hello is refused run-forked again and held, with no
// further SYN (D6's N2 on #837). No control: the leg shows a stated limit.
func TestForkBothLost(t *testing.T) {
	e := newEnrolNode(t, nil)
	d, a, w := newForkLink(t, e, fromSecond)
	w.fail.Store(-1)
	restore := failSensorsFile()
	defer restore()
	d.forkFirst(a)
	sensorStep(t, e.r)
	e.r.Close()
	n := d.s.n.Load()
	d.restartNode()
	sensorStep(t, e.r)
	if err := d.dialled("after the restart, both copies lost", n); err != nil {
		t.Fatal(err)
	}
	d.waitForkClose()
	if err := d.turns("after the second fork: one SYN since the restart", 3, n+1); err != nil {
		t.Fatal(err)
	}
}

// setRunCopyID writes run_id into sensorrun.json's run copy for the
// sensor, as a database restored or rolled back leaves the file and the
// cursor apart.
func (d *dialLink) setRunCopyID(runID string) {
	d.t.Helper()
	b, err := os.ReadFile(d.path)
	if err != nil {
		d.t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		d.t.Fatal(err)
	}
	s, _ := doc["sensors"].(map[string]any)
	e, _ := s[sensorID].(map[string]any)
	run, _ := e["run"].(map[string]any)
	if run == nil {
		d.t.Fatalf("sensorrun.json holds no run copy: %s", b)
	}
	run["run_id"] = runID
	if b, err = json.Marshal(doc); err != nil {
		d.t.Fatal(err)
	}
	if err := os.WriteFile(d.path, b, 0o600); err != nil {
		d.t.Fatal(err)
	}
}

// TestForkFoundAtStart is (B), the node's half (D6's table's last row; D1's
// 7267677077 item 3): run 5 accepted, the node stopped, and the run file's
// copy put at run 5 under another run_id, the cursor kept. With the fork's
// record and the write of sensors.json failing, the restarted node holds
// the enrolment fork-held before any SYN; restarted again with the writer
// back, it still holds before any SYN, and the start writes the run_forked
// record. Control: a step that does not read the link's forked generations
// (forkFieldUnread), under which the restarted node dials. The link's half
// and D6's three controls are sensorlink's TestStartHigherCopy.
func TestForkFoundAtStart(t *testing.T) {
	withControlsNode(t, func() error {
		e := newEnrolNode(t, nil)
		d, a, w := newForkLink(t, e, nil)
		d.enrol()
		d.handEn()
		sensorStep(t, e.r)
		if err := within("run 5 accepted", func() bool { return a.acked.Load() >= 1 }); err != nil {
			t.Fatal(err)
		}
		e.r.Close()
		d.setRunCopyID(handRun6)
		w.fail.Store(-1)
		restore := failSensorsFile()
		defer restore()
		n := d.s.n.Load()
		d.restartNode()
		sensorStep(t, e.r)
		if err := errors.Join(heldIn("the first start", e.state(), 1, d.s.pin), d.turns("the first start", 3, n)); err != nil {
			return err
		}
		e.r.Close()
		w.fail.Store(0)
		d.restartNode()
		sensorStep(t, e.r)
		var errs []error
		if k := forkedRecords(t, e, 1); k != 1 {
			errs = append(errs, fmt.Errorf("%d run_forked records of generation 1 after the second start, want 1", k))
		}
		return errors.Join(append(errs, heldIn("the second start", e.state(), 1, d.s.pin), d.turns("the second start", 3, n))...)
	}, map[string]*bool{"forkFieldUnread": &forkFieldUnread})
}

// TestForkFoundAfterRenew is (B) after a renew (D6's B3 on #837; D1's
// 7267209461 item 2): run 5 accepted under generation 1, the dialer idled,
// a same-pin renew to generation 2 with no hello under it, the node
// stopped and the run file's copy put at run 5 under another run_id. With
// the fork's record and the write of sensors.json failing, the restarted
// node holds generation 2 fork-held with no SYN: the start names
// generation 1, which is in generation 2's span, and no Peer kept a pin.
// Control: the step's mark of the link's field by its own generation
// (markOwnGenOnly), under which the restarted node dials.
func TestForkFoundAfterRenew(t *testing.T) {
	withControlsNode(t, func() error {
		e := newEnrolNode(t, nil)
		d, a, w := newForkLink(t, e, nil)
		d.enrol()
		d.handEn()
		sensorStep(t, e.r)
		if err := within("run 5 accepted", func() bool { return a.acked.Load() >= 1 }); err != nil {
			t.Fatal(err)
		}
		from := d.sleeps.Load()
		d.sd.target.Store(nil)
		if err := within("the dialer idled", func() bool { return d.sleeps.Load() >= from+2 }); err != nil {
			t.Fatal(err)
		}
		if err := d.turns("the dialer idled", 3, d.s.n.Load()); err != nil {
			t.Fatal(err)
		}
		d.decide(41, "2", d.s.pin, authz.SensorEnrolRenew)
		e.r.Close()
		d.setRunCopyID(handRun6)
		w.fail.Store(-1)
		restore := failSensorsFile()
		defer restore()
		n := d.s.n.Load()
		d.restartNode()
		sensorStep(t, e.r)
		return errors.Join(heldIn("after the restart", e.state(), 2, d.s.pin), d.turns("after the restart", 3, n))
	}, map[string]*bool{"markOwnGenOnly": &markOwnGenOnly})
}
