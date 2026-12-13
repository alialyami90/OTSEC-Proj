package sensorlink

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/netobs"
)

// P4-4-DE PR 6c-2b: the link's half of the node's fork hold (fork.go) and
// section 1.4's higher copy for a database that holds a position (D1's
// rulings 7267209461 and 7267677077 on #809; D3's N3 on #831; D6's table
// in 7267202050). The node's half is platform/node's sensorfork_test.go.
// Desk only: no sensor and no device.

// forkRig is a limitRig with run 5 accepted under generation 2 (the cursor
// and the run file's copy both run 5, testRun), whose link writes its
// refusals to w.
func forkRig(t *testing.T) (*limitRig, *refusals) {
	t.Helper()
	w := &refusals{}
	s := newSensorSide(t, nil)
	lr := newLimitRig(t, s)
	prev := lr.rig.opt
	lr.rig.opt = func(o *Options) {
		prev(o)
		o.Refused = w.write
	}
	lr.enrol(true)
	lr.helloAccepted(enrolment(), hello02())
	return lr, w
}

// setCopy puts c in sensorrun.json as the sensor's run copy, as a
// database restored or rolled back under a current file leaves the two.
func (lr *limitRig) setCopy(c runCopy) {
	lr.t.Helper()
	var d runFileDoc
	if err := json.Unmarshal(lr.fileNow(), &d); err != nil {
		lr.t.Fatal(err)
	}
	d.Sensors[testSensor].Run = &c
	b, err := json.Marshal(d)
	if err != nil {
		lr.t.Fatal(err)
	}
	lr.putFile(b)
}

// copyNow is sensorrun.json's run copy for the sensor.
func (lr *limitRig) copyNow() *runCopy {
	e := OpenRunFile(lr.path).doc.Sensors[testSensor]
	if e == nil {
		return nil
	}
	return e.Run
}

// heldGapOpen reports whether the link's open coverage gap holds the cause
// held: at a start the node-start gap is open and written, so the fork's
// hold joins its causes (decideLocked; CH-45, V-11).
func heldGapOpen(l *Link) bool {
	s := &l.skew
	s.mu.Lock()
	defer s.mu.Unlock()
	g := s.wt.open
	return g != nil && g.causes&gapCauseBit(CauseHeld) != 0
}

// forkedRecords counts the run_forked records of generation gen written.
func forkedRecords(w *refusals, gen uint64) int {
	n := 0
	for _, r := range w.all() {
		if r.Reason == audit.RefusedRunForked && r.Generation == gen {
			n++
		}
	}
	return n
}

// TestStartHigherCopy is section 1.4's rule at a start for a database that
// holds a position, at the link (D3's N3 on #831; D6's table's last row):
//   - the copy at the cursor's generation and counter under another
//     run_id: the start names generation 2 as forked, writes one run_forked
//     record under C8-5's cap (D1's 7267677077 item 3), holds it as a held
//     gap (D6's N1 on #837), and leaves the copy as it was, so a second
//     start finds the fork again. Controls: a start that compares the copy
//     only when the database holds no position, as main's (startForkOff),
//     which names nothing; a start that writes the cursor's run over the
//     copy (startCopyFromCursor), under which the second start finds
//     nothing; and a start fork with no hold (startForkNoHold);
//   - a higher copy (run 6) of the cursor's generation: node-hello names it
//     at seq 0, the cursor's run 5 replayed closes run-regressed, and the
//     copy's run resumes. Control: the cursor taken whatever the copy
//     (higherCopyOff), which accepts the replay;
//   - a copy of another generation (generation 1, the cursor's counter):
//     none, no fork named, and the cursor's run resumes;
//   - the copy forked at the generation the position began at, with the
//     enrolment handed before the start (Began 2): the fork is named, and a
//     higher copy there is the position node-hello names;
//   - the copy equal to the cursor, run 5 taken through seq 10: no fork is
//     named and no record written (D3's N2 on #837), and node-hello names
//     the cursor's seq 10, not the copy at seq 0. Control: a fork named
//     under the cursor's own run_id too (startForkAnyRunID);
//   - a higher copy of another generation, and copies over a cursor below
//     Began (D6's B2 on #837): below, at each subtest.
func TestStartHigherCopy(t *testing.T) {
	t.Run("the copy forked", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			lr, w := forkRig(t)
			lr.setCopy(runCopy{2, 5, testRun2})
			lr.restartNode()
			var errs []error
			if got := lr.l.Forked(); !slices.Equal(got, []uint64{2}) {
				errs = append(errs, fmt.Errorf("the first start names %v as forked, want [2]", got))
			}
			if n := forkedRecords(w, 2); n != 1 {
				errs = append(errs, fmt.Errorf("%d run_forked records of generation 2 after the first start, want 1", n))
			}
			if c := lr.copyNow(); c == nil || *c != (runCopy{2, 5, testRun2}) {
				errs = append(errs, fmt.Errorf("the copy after the first start %+v, want run 5 under testRun2", c))
			}
			if !heldGapOpen(lr.l) {
				errs = append(errs, errors.New("no gap open with the cause held after the first start"))
			}
			lr.restartNode()
			if got := lr.l.Forked(); !slices.Equal(got, []uint64{2}) {
				errs = append(errs, fmt.Errorf("the second start names %v as forked, want [2]", got))
			}
			if n := forkedRecords(w, 2); n != 1 {
				errs = append(errs, fmt.Errorf("%d run_forked records of generation 2 after the second start inside the hour, want 1 (the cap)", n))
			}
			return errors.Join(errs...)
		}, control{"startForkOff", []*bool{&startForkOff}}, control{"startCopyFromCursor", []*bool{&startCopyFromCursor}},
			control{"startForkNoHold", []*bool{&startForkNoHold}})
	})
	t.Run("a higher copy", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			lr, w := forkRig(t)
			lr.setCopy(runCopy{2, 6, testRun2})
			lr.restartNode()
			if got := lr.l.Forked(); len(got) != 0 || forkedRecords(w, 2) != 0 {
				return fmt.Errorf("a higher copy named %v as forked", got)
			}
			nh, err := lr.l.NodeHello(bg, enrolment())
			if err != nil {
				t.Fatal(err)
			}
			var errs []error
			if nh.Taken == nil || nh.Taken.RunID != testRun2 || nh.Taken.Seq != "0" || nh.Taken.RunCounter != "6" {
				errs = append(errs, fmt.Errorf("node-hello's taken %+v, want run 6 at seq 0", nh.Taken))
			}
			replay := agentRun{5, testRun, "4"}.hello(&netobs.NodeHello{Taken: &netobs.Taken{RunID: testRun}}, "2")
			if r := lr.outcome(enrolment(), replay); !strings.Contains(r, netobs.CloseRunRegressed) {
				return errors.Join(append(errs, fmt.Errorf("the cursor's run 5 replayed: %q, want %s", r, netobs.CloseRunRegressed))...)
			}
			if r := lr.outcome(enrolment(), agentRun{6, testRun2, "0"}.hello(nh, "2")); r != "" {
				errs = append(errs, fmt.Errorf("the copy's run 6 resumed: %s, want accepted", r))
			} else if c := cursorNow(t, lr.cs); c.RunCounter != 6 || c.RunID != testRun2 || c.Taken != 10 {
				errs = append(errs, fmt.Errorf("the cursor after run 6's resume: %+v", c))
			}
			return errors.Join(errs...)
		}, control{"higherCopyOff", []*bool{&higherCopyOff}})
	})
	t.Run("a copy of another generation", func(t *testing.T) {
		lr, w := forkRig(t)
		lr.setCopy(runCopy{1, 5, testRun2})
		lr.restartNode()
		if got := lr.l.Forked(); len(got) != 0 || forkedRecords(w, 1)+forkedRecords(w, 2) != 0 {
			t.Fatalf("a copy of generation 1 named %v as forked", got)
		}
		nh, err := lr.l.NodeHello(bg, enrolment())
		if err != nil {
			t.Fatal(err)
		}
		if r := lr.outcome(enrolment(), agentRun{5, testRun, "4"}.hello(nh, "2")); r != "" {
			t.Fatalf("the cursor's run 5 resumed: %s, want accepted", r)
		}
	})
	t.Run("the copy forked at Began", func(t *testing.T) {
		lr, _ := forkRig(t)
		lr.setCopy(runCopy{2, 5, testRun2})
		en := enrolment()
		en.Began = 2
		lr.openFile()
		lr.restart()
		lr.l.SetEnrolment(en) // handed before the start
		lr.start()
		if got := lr.l.Forked(); !slices.Equal(got, []uint64{2}) {
			t.Fatalf("a fork at Began named %v, want [2]", got)
		}
		lr.setCopy(runCopy{2, 6, testRun2})
		lr.openFile()
		lr.restart()
		lr.l.SetEnrolment(en)
		lr.start()
		nh, err := lr.l.NodeHello(bg, en)
		if err != nil {
			t.Fatal(err)
		}
		if nh.Taken == nil || nh.Taken.RunID != testRun2 || nh.Taken.Seq != "0" {
			t.Fatalf("a higher copy at Began: node-hello's taken %+v, want run 6 at seq 0", nh.Taken)
		}
	})
	t.Run("the copy equal to the cursor", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			lr, w := forkRig(t)
			taken := &netobs.NodeHello{Taken: &netobs.Taken{RunID: testRun}}
			if r := lr.outcome(enrolment(), agentRun{5, testRun, "4"}.hello(taken, "2")); r != "" {
				t.Fatalf("run 5 resumed through seq 10: %s", r)
			}
			lr.restartNode()
			var errs []error
			if got := lr.l.Forked(); len(got) != 0 || forkedRecords(w, 2) != 0 {
				errs = append(errs, fmt.Errorf("a copy equal to the cursor named %v as forked, %d run_forked records", got, forkedRecords(w, 2)))
			}
			nh, err := lr.l.NodeHello(bg, enrolment())
			if err != nil {
				t.Fatal(err)
			}
			if nh.Taken == nil || nh.Taken.RunID != testRun || nh.Taken.Seq != "10" {
				errs = append(errs, fmt.Errorf("node-hello's taken %+v, want the cursor's run 5 at seq 10", nh.Taken))
			}
			return errors.Join(errs...)
		}, control{"startForkAnyRunID", []*bool{&startForkAnyRunID}})
	})
	// D6's B2 on #837, probe (i): a copy of another generation whose
	// counter is above the cursor's, as a rekeyed sensor whose first copy
	// write of the new generation failed leaves it. It is not the
	// position: node-hello names the cursor's run 5. Control: higherCopy
	// taking a copy of any generation (higherCopyAnyGen, D6's ML3).
	t.Run("a higher copy of another generation", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			lr, w := forkRig(t)
			lr.setCopy(runCopy{1, 6, testRun2})
			lr.restartNode()
			if got := lr.l.Forked(); len(got) != 0 || forkedRecords(w, 1)+forkedRecords(w, 2) != 0 {
				return fmt.Errorf("a copy of generation 1 named %v as forked", got)
			}
			nh, err := lr.l.NodeHello(bg, enrolment())
			if err != nil {
				t.Fatal(err)
			}
			if nh.Taken == nil || nh.Taken.RunID != testRun || nh.Taken.RunCounter != "5" {
				return fmt.Errorf("node-hello's taken %+v, want the cursor's run 5", nh.Taken)
			}
			return nil
		}, control{"higherCopyAnyGen", []*bool{&higherCopyAnyGen}})
	})
	// D6's B2 on #837, probe (ii): an enrolment of generation 3, Began 3,
	// handed before the start, over the cursor of generation 2, below
	// Began. A fork-shaped copy (run 5 under another run_id) names nothing
	// and writes nothing; a higher copy (run 6) is not the position, and
	// node-hello takes nothing. Controls: startFork for a cursor below
	// Began (startForkBelowBegan, D6's ML1) and higherCopy for one
	// (higherCopyBelowBegan, D6's ML2).
	t.Run("copies over a cursor below Began", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			lr, w := forkRig(t)
			en := Enrolment{SensorID: testSensor, Generation: 3, Began: 3, ConfigDigest: testDigest}
			start := func(c runCopy) {
				lr.setCopy(c)
				lr.openFile()
				lr.restart()
				lr.l.SetEnrolment(en) // handed before the start
				lr.start()
			}
			start(runCopy{2, 5, testRun2})
			var errs []error
			if got := lr.l.Forked(); len(got) != 0 || forkedRecords(w, 2)+forkedRecords(w, 3) != 0 {
				errs = append(errs, fmt.Errorf("a fork-shaped copy below Began named %v as forked, %d records", got, len(w.all())))
			}
			start(runCopy{2, 6, testRun2})
			nh, err := lr.l.NodeHello(bg, en)
			if err != nil {
				t.Fatal(err)
			}
			if nh.Taken != nil {
				errs = append(errs, fmt.Errorf("a higher copy below Began: node-hello's taken %+v, want none", nh.Taken))
			}
			return errors.Join(errs...)
		}, control{"startForkBelowBegan", []*bool{&startForkBelowBegan}}, control{"higherCopyBelowBegan", []*bool{&higherCopyBelowBegan}})
	})
}

// TestRetryForked (D1's 7267209461 item 3; D1's 7279228398 item 2 on
// #837): the run_forked record's alarm is raised once for a count held,
// and never skipped.
//   - a hello closed run-forked whose record's write fails, and a retry
//     that fails too: sensor-state-not-durable is raised once, for the
//     refusal, not again for the retry; the next retry writes the record
//     once, with the count held, and a third writes nothing. Control: a
//     retry that raises again (retryRaisesAgain);
//   - a count the hour holds (D6's TestD6ProbeRetryByHour; D6's B4, D1's
//     7290507679 item 3 on #809; leg 5 of C8-5's exemption test, P4-4-DE
//     PR 6c-4), since the start hold no longer holds run_forked: a
//     committed record, a stretch end, a second refusal inside the hour,
//     held unwritten and unraised. A retry inside the hour writes nothing;
//     past it, a retry whose write fails raises once, since nothing was
//     raised for that count; the next retry writes one record counting 1.
//     Controls: the retry not under the cap (retryIgnoresCap), and a
//     retry's failure never raising (retryNeverRaises, the head of
//     318cc61d).
//
// The manager's half and its control are platform/node's TestForkHeldInRun.
func TestRetryForked(t *testing.T) {
	t.Run("a failed retry after a failed refusal", func(t *testing.T) {
		withControlOn(t, "retryRaisesAgain", &retryRaisesAgain, func() error { return retryForked(t) })
	})
	t.Run("a count the hour held", func(t *testing.T) {
		withControls(t, func(t *testing.T) error { return retryHeldByHour(t) },
			control{"retryIgnoresCap", []*bool{&retryIgnoresCap}}, control{"retryNeverRaises", []*bool{&retryNeverRaises}})
	})
}

// raisedNotDurable counts the sensor-state-not-durable alarms raised for
// sensor.link_refused.
func raisedNotDurable(lr *limitRig) int {
	n := 0
	lr.rig.al.mu.Lock()
	defer lr.rig.al.mu.Unlock()
	for _, a := range lr.rig.al.list {
		if strings.HasPrefix(a, AlarmStateNotDurable+":") && strings.Contains(a, "sensor.link_refused") {
			n++
		}
	}
	return n
}

func forkHelloRefused(t *testing.T, lr *limitRig) {
	t.Helper()
	fork := hello02()
	fork.RunID = testRun2 // the highest counter under another run_id (CH-13 row 4)
	if r := lr.outcome(enrolment(), fork); !strings.Contains(r, netobs.CloseRunForked) {
		t.Fatalf("the second source's hello: %q, want %s", r, netobs.CloseRunForked)
	}
}

func forkedOf(w *refusals) []Refusal {
	var got []Refusal
	for _, r := range w.all() {
		if r.Reason == audit.RefusedRunForked {
			got = append(got, r)
		}
	}
	return got
}

func retryForked(t *testing.T) error {
	lr, w := forkRig(t)
	lr.restartNode()
	w.mu.Lock()
	w.fail = 2
	w.mu.Unlock()
	forkHelloRefused(t, lr)
	if got := lr.l.Forked(); !slices.Equal(got, []uint64{2}) || forkedRecords(w, 2) != 0 {
		t.Fatalf("after the failed write: forked %v, %d records", got, forkedRecords(w, 2))
	}
	lr.l.RetryForked(bg)
	raised := raisedNotDurable(lr)
	lr.l.RetryForked(bg)
	lr.l.RetryForked(bg)
	if got := forkedOf(w); len(got) != 1 || got[0].Count != 1 || got[0].Generation != 2 {
		t.Fatalf("the records after three retries %+v, want one of generation 2, count 1", got)
	}
	if raised != 1 {
		return fmt.Errorf("sensor-state-not-durable raised %d times for the refusal and its failed retry, want 1", raised)
	}
	return nil
}

func retryHeldByHour(t *testing.T) error {
	lr, w := forkRig(t)
	lr.restartNode()
	forkHelloRefused(t, lr)
	if got := forkedOf(w); len(got) != 1 {
		t.Fatalf("the first fork wrote %+v, want one record", got)
	}
	lr.l.stretchEnd() // an accepted hello, as the renew race's
	lr.pass(10 * time.Minute)
	forkHelloRefused(t, lr)
	if n := raisedNotDurable(lr); n != 0 || len(forkedOf(w)) != 1 {
		t.Fatalf("a count the hour holds: %d raises, records %+v; want none past the first", n, forkedOf(w))
	}
	var errs []error
	lr.l.RetryForked(bg)
	if got := forkedOf(w); len(got) != 1 {
		errs = append(errs, fmt.Errorf("a retry inside the hour wrote %+v, want nothing past the first", got[1:]))
	}
	lr.pass(61 * time.Minute)
	w.mu.Lock()
	w.fail = 1
	w.mu.Unlock()
	lr.l.RetryForked(bg)
	if n := raisedNotDurable(lr); n != 1 {
		errs = append(errs, fmt.Errorf("a retry past the hour whose write failed raised sensor-state-not-durable %d times, want 1", n))
	}
	lr.l.RetryForked(bg)
	if got := forkedOf(w); len(got) != 2 || got[1].Count != 1 || got[1].Generation != 2 {
		errs = append(errs, fmt.Errorf("the records after the retries %+v, want a second of generation 2, count 1", got))
	}
	return errors.Join(errs...)
}
