package sensorlink

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/netobs"
)

// P4-4-DE PR 6c-4 (D1's 7290507679 items 3 and 4 on #809): run-forked's
// exemption from C8-5's start hold, the cap not loaded before the start,
// and the hold carried from a held start, as the legs of "Test of
// run-forked's exemption" in docs/phase4/D3-sensor-link.md (C8-5) set them.
// Legs 5 and 9 are TestRetryForked and platform/node's TestForkBothLost;
// legs 7 (b) and 8 are platform/node's. Each leg runs on the rigs' test
// clocks, and each control is a seam, false in the node, that the leg
// switches on and that must fail it. Desk only: no sensor and no device.

// capRig is a healthRig whose link writes its refusals to w, with run 5
// accepted under generation 2 (a cursor, and the run file's copy) before
// its first start, so that start is usable.
type capRig struct {
	*healthRig
	w *refusals
}

func newCapRig(t *testing.T) *capRig {
	t.Helper()
	r := &capRig{healthRig: newHealthRig(t), w: &refusals{}}
	r.accepted(hello02()).end()
	r.start()
	if c := r.cause(); c != "" {
		t.Fatalf("the first start's cause %q, want usable", c)
	}
	return r
}

// start is a node start over sensorrun.json as it is on disk.
func (r *capRig) start() {
	r.t.Helper()
	r.restartNoStart()
	r.l.opt.Refused = r.w.write
	if err := r.file.Start(bg, r.l); err != nil {
		r.t.Logf("the run file's start: %v", err)
	}
}

// unreadable makes sensorrun.json unreadable at the next start.
func (r *capRig) unreadable() {
	r.t.Helper()
	if err := os.WriteFile(r.path, []byte("{"), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// behind makes sensorrun.json behind the cursor at the next start: its
// write number below the one the cursor holds, its values kept.
func behindFile(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var d runFileDoc
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	d.WriteNo = 0
	if b, err = json.Marshal(&d); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// cause is the run file's cause at the last start, "" when usable.
func (r *capRig) cause() string {
	r.h.mu.Lock()
	defer r.h.mu.Unlock()
	return r.h.runFile
}

// forkHello is a second source's hello, run 5 under another run_id (CH-13
// row 4): closed run-forked.
func (r *capRig) forkHello() {
	r.t.Helper()
	h := hello02()
	h.RunID = testRun2
	p := r.dial(enrolment())
	p.send(h)
	if got := p.closed(); got != netobs.CloseRunForked {
		r.t.Fatalf("the second source's hello closed %q, want %s", got, netobs.CloseRunForked)
	}
}

// notDurable counts the sensor-state-not-durable alarms raised for
// sensor.link_refused in the link's life.
func notDurable(r *rig) int {
	r.al.mu.Lock()
	defer r.al.mu.Unlock()
	n := 0
	for _, a := range r.al.list {
		if strings.HasPrefix(a, AlarmStateNotDurable+":") && strings.Contains(a, "sensor.link_refused") {
			n++
		}
	}
	return n
}

// ofCode is the records of code written.
func ofCode(w *refusals, code string) []Refusal {
	var got []Refusal
	for _, f := range w.all() {
		if f.Reason == code {
			got = append(got, f)
		}
	}
	return got
}

// Leg 1, the exemption: the run file unreadable at the start, and a hello
// closed run-forked inside the first hour: one run_forked record at once,
// counting 1. Control: M1 (StartHoldForked), under which none is written.
func TestStartHoldForkedExempt(t *testing.T) {
	withControls(t, func(t *testing.T) error {
		r := newCapRig(t)
		r.unreadable()
		r.start()
		r.pass(10 * time.Minute)
		r.forkHello()
		if got := ofCode(r.w, audit.RefusedRunForked); len(got) != 1 || got[0].Count != 1 || got[0].Generation != 2 {
			return fmt.Errorf("records %+v, want one run_forked of generation 2 counting 1", r.w.all())
		}
		return nil
	}, control{"StartHoldForked (M1)", []*bool{&StartHoldForked}})
}

// theFive are the codes other than run_forked (C8-4).
var theFive = []string{audit.RefusedBinding, audit.RefusedRunRegressed, audit.RefusedSensorID, audit.RefusedPeerKey, audit.RefusedExpired}

// fiveHeld drives the five other codes through refusedCode and reports
// any written.
func (r *capRig) fiveHeld() error {
	for _, code := range theFive {
		r.l.refusedCode(bg, code, 2)
	}
	var wrote []string
	for _, f := range r.w.all() {
		if f.Reason != audit.RefusedRunForked {
			wrote = append(wrote, f.Reason)
		}
	}
	if len(wrote) != 0 {
		return fmt.Errorf("under the start hold, after a run_forked record, %v were written in the first hour; want none", wrote)
	}
	return nil
}

// Leg 2, the scope (D6's B3 and N1 on #840): after a committed run_forked
// record of the same generation, under the start hold, each of the five
// other codes goes through refusedCode and none is written in the first
// hour; with the run file unreadable, after leg 1's record, and with the
// file usable and the database lost (not-comparable), the record driven
// through refusedCode. Controls: the exemption widened to run_regressed;
// a commit that clears the hold; and, in the second run, the start hold
// dropped for not-comparable.
func TestStartHoldScope(t *testing.T) {
	t.Run("unreadable", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			r := newCapRig(t)
			r.unreadable()
			r.start()
			r.forkHello()
			if n := len(ofCode(r.w, audit.RefusedRunForked)); n != 1 {
				return fmt.Errorf("%d run_forked records, want leg 1's one", n)
			}
			return r.fiveHeld()
		}, control{"exemptRunRegressed", []*bool{&exemptRunRegressed}}, control{"commitClearsHold", []*bool{&commitClearsHold}})
	})
	t.Run("not-comparable", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			r := newCapRig(t)
			r.rig.s = openNet(t, 64<<20) // the sensor's database lost
			r.cs = &cursorStore{s: r.rig.s}
			r.start()
			if c := r.cause(); c != "not-comparable" {
				t.Fatalf("the start's cause %q, want not-comparable", c)
			}
			r.l.refusedCode(bg, audit.RefusedRunForked, 2)
			if n := len(ofCode(r.w, audit.RefusedRunForked)); n != 1 {
				return fmt.Errorf("%d run_forked records, want one at once", n)
			}
			return r.fiveHeld()
		}, control{"exemptRunRegressed", []*bool{&exemptRunRegressed}}, control{"commitClearsHold", []*bool{&commitClearsHold}},
			control{"holdSkipsNotComparable", []*bool{&holdSkipsNotComparable}})
	})
}

// Leg 3, the hour after the record (D6's B2 on #840): a committed
// run_forked record, an accepted hello that ends the stretch, then a second
// run_forked refusal of the same generation inside the hour: counted and
// not written; past the hour the next record carries it. With the run file
// unreadable at the start, and usable. Controls: the hour skipped for
// run-forked; and the hour skipped under the start hold only.
func TestStartHoldForkedHour(t *testing.T) {
	withControls(t, func(t *testing.T) error {
		var errs []error
		for _, held := range []bool{true, false} {
			r := newCapRig(t)
			if held {
				r.unreadable()
			}
			r.start()
			r.l.refusedCode(bg, audit.RefusedRunForked, 2)
			r.accepted(resume(1, 20)).end() // a hello accepted ends the stretch
			r.pass(10 * time.Minute)
			r.l.refusedCode(bg, audit.RefusedRunForked, 2)
			if got := ofCode(r.w, audit.RefusedRunForked); len(got) != 1 {
				errs = append(errs, fmt.Errorf("file unreadable %v: %d run_forked records inside the hour, want 1", held, len(got)))
				continue
			}
			r.pass(51 * time.Minute)
			r.l.refusedCode(bg, audit.RefusedRunForked, 2)
			if got := ofCode(r.w, audit.RefusedRunForked); len(got) != 2 || got[1].Count != 2 {
				errs = append(errs, fmt.Errorf("file unreadable %v: past the hour, records %+v; want a second counting 2", held, got))
			}
		}
		return errors.Join(errs...)
	}, control{"refusalHourSkipForked", []*bool{&refusalHourSkipForked}}, control{"refusalHourSkipForkedHeld", []*bool{&refusalHourSkipForkedHeld}})
}

// Leg 4, the retry under the start hold: the run file unreadable at the
// start, a hello's fork whose record's write fails; the next full step's
// retry writes it without waiting the hour, and sensor-state-not-durable is
// raised once. Control: the exemption for counted refusals only, under
// which the retry waits the hour.
func TestStartHoldForkedRetry(t *testing.T) {
	withControls(t, func(t *testing.T) error {
		r := newCapRig(t)
		r.unreadable()
		r.start()
		r.w.mu.Lock()
		r.w.fail = 1
		r.w.mu.Unlock()
		r.forkHello()
		if got := r.l.Forked(); !slices.Equal(got, []uint64{2}) || len(r.w.all()) != 0 {
			t.Fatalf("after the failed write: forked %v, records %+v", got, r.w.all())
		}
		r.l.RetryForked(bg)
		var errs []error
		if got := ofCode(r.w, audit.RefusedRunForked); len(got) != 1 || got[0].Count != 1 {
			errs = append(errs, fmt.Errorf("after the retry, records %+v; want one run_forked counting 1", r.w.all()))
		}
		if n := notDurable(r.rig); n != 1 {
			errs = append(errs, fmt.Errorf("sensor-state-not-durable raised %d times, want 1", n))
		}
		return errors.Join(errs...)
	}, control{"exemptCountedOnly", []*bool{&exemptCountedOnly}})
}

// Leg 6, a fork a start finds with the run file behind: the copy stands,
// the start names the fork, and its record is written at once. Control: M1.
func TestStartForkBehind(t *testing.T) {
	withControls(t, func(t *testing.T) error {
		lr, w := forkRig(t)
		lr.setCopy(runCopy{2, 5, testRun2})
		behindFile(t, lr.path)
		lr.restartNode()
		if c := lr.h.runFile; c != "behind" {
			t.Fatalf("the start's cause %q, want behind", c)
		}
		if got := lr.l.Forked(); !slices.Equal(got, []uint64{2}) {
			t.Fatalf("the start names %v as forked, want [2]", got)
		}
		if got := forkedOf(w); len(got) != 1 || got[0].Count != 1 {
			return fmt.Errorf("records %+v, want one run_forked counting 1 at the start", w.all())
		}
		return nil
	}, control{"StartHoldForked (M1)", []*bool{&StartHoldForked}})
}

// Leg 7 (a), the restart loop (D6's B1; D5's B1 on #840): three starts,
// each with the run file behind and every write of it failing: the start's
// fork writes at most one record at each. Then a start whose run-file
// write succeeds, then a start inside the hour, whose file is usable: no
// record. Control: the start's fork with the cap skipped, which writes one
// at that usable start.
func TestStartForkLoop(t *testing.T) {
	withControls(t, func(t *testing.T) error {
		lr, w := forkRig(t)
		lr.setCopy(runCopy{2, 5, testRun2})
		behindFile(t, lr.path)
		runFileFault = func() error { return errors.New("test: the disk is full") }
		defer func() { runFileFault = nil }()
		for i := range 3 {
			n := len(forkedOf(w))
			lr.restartNode()
			if c := lr.h.runFile; c != "behind" {
				t.Fatalf("start %d: the cause %q, want behind", i+1, c)
			}
			if k := len(forkedOf(w)) - n; k > 1 {
				return fmt.Errorf("start %d wrote %d run_forked records, want at most 1", i+1, k)
			}
		}
		runFileFault = nil
		lr.restartNode() // behind; its writes succeed
		n := len(forkedOf(w))
		lr.restartNode()
		if c := lr.h.runFile; c != "" {
			t.Fatalf("the last start's cause %q, want usable", c)
		}
		if k := len(forkedOf(w)) - n; k != 0 {
			return fmt.Errorf("a usable start inside the hour wrote %d run_forked records, want none", k)
		}
		return nil
	}, control{"startForkCapSkipped", []*bool{&startForkCapSkipped}})
}

// Leg 10, a read before the start (D6's B5; D5's N1 on #840): a committed
// binding record, then a restart whose status reads the cap before
// RunFile.Start, then a binding refusal inside the hour: no new record,
// with the file usable and with it unreadable. Control: the cap latched at
// the early read.
func TestCapReadBeforeStart(t *testing.T) {
	withControls(t, func(t *testing.T) error {
		var errs []error
		for _, unreadable := range []bool{false, true} {
			r := newCapRig(t)
			refuseOnce(t, r.rig)
			r.pass(5 * time.Minute)
			if unreadable {
				r.unreadable()
			}
			r.restartNoStart()
			r.l.opt.Refused = r.w.write
			_ = r.l.RefusalHeld(2, audit.RefusedBinding) // status, before the start
			if err := r.file.Start(bg, r.l); err != nil {
				t.Logf("the run file's start: %v", err)
			}
			r.pass(5 * time.Minute)
			refuseOnce(t, r.rig)
			if n := len(ofCode(r.w, audit.RefusedBinding)); n != 1 {
				errs = append(errs, fmt.Errorf("file unreadable %v: %d binding records, want the first only", unreadable, n))
			}
		}
		return errors.Join(errs...)
	}, control{"capLatchEarly", []*bool{&capLatchEarly}})
}

// Leg 11, an enrolment before the start (D5's N2 on #840; D5's N1 on
// fadcfb4d): the run file unreadable at the start, an enrolment handed
// through Link.Enrol before RunFile.Start, then a binding refusal under the
// new generation inside the hour: written, since the hold the enrolment
// cleared stays cleared. Control: the start's load putting the hold back.
func TestEnrolBeforeStartClearsHold(t *testing.T) {
	withControls(t, func(t *testing.T) error {
		r := newCapRig(t)
		r.unreadable()
		r.restartNoStart()
		r.l.opt.Refused = r.w.write
		en := Enrolment{SensorID: testSensor, Generation: 3, Began: 3, ConfigDigest: testDigest}
		r.l.Enrol(bg, en)
		if err := r.file.Start(bg, r.l); err != nil {
			t.Logf("the run file's start: %v", err)
		}
		if c := r.cause(); c != "unreadable" {
			t.Fatalf("the start's cause %q, want unreadable", c)
		}
		r.pass(10 * time.Minute)
		p := r.dial(en)
		h := hello02()
		h.Generation = "4"
		p.send(h)
		if got := p.closed(); got != netobs.CloseBinding {
			t.Fatalf("closed %q, want binding", got)
		}
		if got := r.w.all(); len(got) != 1 || got[0].Generation != 3 || got[0].Count != 1 {
			return fmt.Errorf("records %+v, want one binding record of generation 3 counting 1", got)
		}
		return nil
	}, control{"loadRestoresHold", []*bool{&loadRestoresHold}})
}

// Leg 12, a held start whose write succeeds (D6's N5 on #840; D6's B1 and
// N1 on fadcfb4d): a binding record commits, and the run file is then made
// behind, or unreadable. At that held start nothing is written, and its
// write of the file succeeds. At the next start, 15 minutes later, the file
// is usable, and a binding refusal is counted and not written until the
// held start's hour ends; past it, and inside the next start's own hour,
// the next binding refusal is written, counting 2. At such a next start, a
// hello's run_forked refusal is written at once. Controls: the hold not
// carried, as on main, which writes a second binding record minutes after
// the first; the carried hold restarted at the next start, which writes
// nothing past the held start's hour; and the carried hold applied to
// run-forked, which holds the run_forked refusal back.
func TestHeldStartHourCarried(t *testing.T) {
	withControls(t, func(t *testing.T) error {
		var errs []error
		for _, how := range []string{"behind", "unreadable"} {
			held := func() *capRig {
				r := newCapRig(t)
				refuseOnce(t, r.rig)
				r.pass(5 * time.Minute)
				if how == "behind" {
					behindFile(t, r.path)
				} else {
					r.unreadable()
				}
				r.start()
				if c := r.cause(); c != how {
					t.Fatalf("the held start's cause %q, want %s", c, how)
				}
				refuseOnce(t, r.rig)
				if n := len(r.w.all()); n != 1 {
					t.Fatalf("%s: the held start wrote %d records, want none past the first", how, n-1)
				}
				r.pass(15 * time.Minute)
				r.start()
				if c := r.cause(); c != "" {
					t.Fatalf("%s: the next start's cause %q, want usable", how, c)
				}
				return r
			}
			r := held()
			refuseOnce(t, r.rig)
			if n := len(r.w.all()); n != 1 {
				errs = append(errs, fmt.Errorf("%s: inside the held start's hour, %d binding records, want the first only", how, n))
			}
			r.pass(46 * time.Minute) // 61 minutes after the held start, 46 after the next
			refuseOnce(t, r.rig)
			if got := ofCode(r.w, audit.RefusedBinding); len(got) != 2 || got[1].Count != 2 {
				errs = append(errs, fmt.Errorf("%s: past the held start's hour, binding records %+v; want a second counting 2", how, got))
			}
			r = held()
			r.forkHello()
			if got := ofCode(r.w, audit.RefusedRunForked); len(got) != 1 || got[0].Count != 1 {
				errs = append(errs, fmt.Errorf("%s: a hello's fork inside the held start's hour wrote %+v, want one run_forked counting 1", how, got))
			}
		}
		return errors.Join(errs...)
	}, control{"holdNotCarried", []*bool{&holdNotCarried}}, control{"carriedHoldRestarts", []*bool{&carriedHoldRestarts}},
		control{"carriedHoldsForked", []*bool{&carriedHoldsForked}})
}

// editEntry applies edit to the sensor's entry in sensorrun.json, its
// write number kept, so the file stays usable at the next start.
func (r *capRig) editEntry(edit func(e *runFileSensor)) {
	r.t.Helper()
	b, err := os.ReadFile(r.path)
	if err != nil {
		r.t.Fatal(err)
	}
	var d runFileDoc
	if err := json.Unmarshal(b, &d); err != nil {
		r.t.Fatal(err)
	}
	e := d.Sensors[testSensor]
	if e == nil {
		r.t.Fatalf("sensorrun.json holds no entry for the sensor: %s", b)
	}
	edit(e)
	if b, err = json.Marshal(&d); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(r.path, b, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// fileEntry is the sensor's entry in sensorrun.json as it is on disk.
func (r *capRig) fileEntry() runFileSensor {
	r.t.Helper()
	b, err := os.ReadFile(r.path)
	if err != nil {
		r.t.Fatal(err)
	}
	var d runFileDoc
	if err := json.Unmarshal(b, &d); err != nil {
		r.t.Fatal(err)
	}
	if e := d.Sensors[testSensor]; e != nil {
		return *e
	}
	return runFileSensor{}
}

// Leg 12's variant for a carried hold whose time is wrong (D3's B1 on
// #843; D1's 7292801040 item 1). future: refused_hold 24 hours after the
// node's clock, as a clock fast at the held start and then stepped back
// leaves it; start A takes it as now and writes that back, and start B, 61
// minutes later, carries nothing, so an expired refusal is written there.
// Control: the future time kept, under which A writes it back and B holds
// again. malformed: a refused_hold that does not parse holds from this
// start, as a file that cannot be used does: a binding refusal 10 minutes
// later is not written. Control: such a value read as no hold.
func TestCarriedHoldClamped(t *testing.T) {
	t.Run("future", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			r := newCapRig(t)
			r.editEntry(func(e *runFileSensor) { e.RefusedHold = canonUTC(r.now().Add(24 * time.Hour)) })
			r.start()
			if c := r.cause(); c != "" {
				t.Fatalf("start A's cause %q, want usable", c)
			}
			var errs []error
			if got, want := r.fileEntry().RefusedHold, canonUTC(r.now()); got != want {
				errs = append(errs, fmt.Errorf("start A wrote refused_hold %q, want %q (now)", got, want))
			}
			r.pass(10 * time.Minute)
			r.l.refusedCode(bg, audit.RefusedExpired, 2)
			if n := len(r.w.all()); n != 0 {
				errs = append(errs, fmt.Errorf("start A's hour: %d records, want none", n))
			}
			r.pass(51 * time.Minute) // 61 minutes after A
			r.start()
			r.l.refusedCode(bg, audit.RefusedExpired, 2)
			if got := ofCode(r.w, audit.RefusedExpired); len(got) != 1 || got[0].Generation != 2 {
				errs = append(errs, fmt.Errorf("start B, 61 minutes after A: expired records %+v, want one of generation 2", got))
			}
			return errors.Join(errs...)
		}, control{"heldFutureKept", []*bool{&heldFutureKept}})
	})
	t.Run("malformed", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			r := newCapRig(t)
			r.editEntry(func(e *runFileSensor) { e.RefusedHold = "not a time" })
			r.start()
			if c := r.cause(); c != "" {
				t.Fatalf("the start's cause %q, want usable", c)
			}
			r.pass(10 * time.Minute)
			refuseOnce(t, r.rig)
			if n := len(r.w.all()); n != 0 {
				return fmt.Errorf("a refused_hold that does not parse: %d records 10 minutes after the start, want none", n)
			}
			return nil
		}, control{"heldMalformedIgnored", []*bool{&heldMalformedIgnored}})
	})
}

// A stored last record time after now (D3's N1 on #843; D1's 7292801040
// item 2): a binding record commits, then its time in sensorrun.json is
// moved three hours ahead, as a clock stepped back since the write leaves
// it. Start A takes it as now and writes that back; at start B, 61 minutes
// later, a binding refusal is written. Control: the clamp removed (the
// future time kept), under which A keeps the future time in the file and
// B holds the key for another hour.
func TestRefusedFutureWrittenBack(t *testing.T) {
	withControls(t, func(t *testing.T) error {
		r := newCapRig(t)
		refuseOnce(t, r.rig)
		if n := len(r.w.all()); n != 1 {
			t.Fatalf("%d records, want the first binding record", n)
		}
		k := refusalKey(2, audit.RefusedBinding)
		r.editEntry(func(e *runFileSensor) { e.Refused[k] = canonUTC(r.now().Add(3 * time.Hour)) })
		r.start()
		if c := r.cause(); c != "" {
			t.Fatalf("start A's cause %q, want usable", c)
		}
		var errs []error
		if got, want := r.fileEntry().Refused[k], canonUTC(r.now()); got != want {
			errs = append(errs, fmt.Errorf("start A wrote %q for %s, want %q (now)", got, k, want))
		}
		r.pass(61 * time.Minute)
		r.start()
		refuseOnce(t, r.rig)
		if n := len(ofCode(r.w, audit.RefusedBinding)); n != 2 {
			errs = append(errs, fmt.Errorf("start B, 61 minutes after A: %d binding records, want 2", n))
		}
		return errors.Join(errs...)
	}, control{"refusalFutureKept", []*bool{&refusalFutureKept}})
}

// An enrolment ends the carried hold (D6's N1 on #843; D1's 7292801040
// item 4). in-run: a held start (file unreadable), an enrolment to
// generation 3 handed with Link.Enrol in that run, then a binding record of
// generation 3, whose write carries the cleared hold; a start 15 minutes
// after the held start, its file usable, then an expired refusal of
// generation 3: written. Control: the enrolment leaving the carried hold's
// time in Health (MU-C). before-start: leg 11's setup (the enrolment
// before RunFile.Start of a held start), then the same start and refusal.
// Control: the hold the enrolment cleared cleared in the cap only (MU-K),
// so the start still writes refused_hold.
func TestEnrolEndsCarriedHold(t *testing.T) {
	en := Enrolment{SensorID: testSensor, Generation: 3, Began: 3, ConfigDigest: testDigest}
	next := func(r *capRig) error {
		r.pass(15 * time.Minute)
		r.start()
		if c := r.cause(); c != "" {
			r.t.Fatalf("the next start's cause %q, want usable", c)
		}
		r.l.refusedCode(bg, audit.RefusedExpired, 3)
		if got := ofCode(r.w, audit.RefusedExpired); len(got) != 1 || got[0].Generation != 3 {
			return fmt.Errorf("15 minutes after the held start, after the enrolment: expired records %+v, want one of generation 3", got)
		}
		return nil
	}
	t.Run("in-run", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			r := newCapRig(t)
			r.unreadable()
			r.start()
			if c := r.cause(); c != "unreadable" {
				t.Fatalf("the held start's cause %q, want unreadable", c)
			}
			r.l.Enrol(bg, en)
			r.l.refusedCode(bg, audit.RefusedBinding, 3)
			if n := len(ofCode(r.w, audit.RefusedBinding)); n != 1 {
				return fmt.Errorf("after the enrolment, %d binding records of generation 3, want 1", n)
			}
			return next(r)
		}, control{"enrolKeepsHeldAt (MU-C)", []*bool{&enrolKeepsHeldAt}})
	})
	t.Run("before-start", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			r := newCapRig(t)
			r.unreadable()
			r.restartNoStart()
			r.l.opt.Refused = r.w.write
			r.l.Enrol(bg, en)
			if err := r.file.Start(bg, r.l); err != nil {
				t.Logf("the run file's start: %v", err)
			}
			if c := r.cause(); c != "unreadable" {
				t.Fatalf("the held start's cause %q, want unreadable", c)
			}
			return next(r)
		}, control{"clearedCapOnly (MU-K)", []*bool{&clearedCapOnly}})
	})
}
