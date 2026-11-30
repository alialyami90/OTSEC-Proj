package sensorlink

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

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
//     record under C8-5's cap (D1's 7267677077 item 3), and leaves the copy
//     as it was, so a second start finds the fork again. Controls: a start
//     that compares the copy only when the database holds no position, as
//     main's (startForkOff), which names nothing; and a start that writes
//     the cursor's run over the copy (startCopyFromCursor), under which the
//     second start finds nothing;
//   - a higher copy (run 6) of the cursor's generation: node-hello names it
//     at seq 0, the cursor's run 5 replayed closes run-regressed, and the
//     copy's run resumes. Control: the cursor taken whatever the copy
//     (higherCopyOff), which accepts the replay;
//   - a copy of another generation (generation 1, the cursor's counter):
//     none, no fork named, and the cursor's run resumes;
//   - the copy forked at the generation the position began at, with the
//     enrolment handed before the start (Began 2): the fork is named, and a
//     higher copy there is the position node-hello names;
//   - the copy equal to the cursor, run 5 taken through seq 10: node-hello
//     names the cursor's seq 10, not the copy at seq 0.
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
			lr.restartNode()
			if got := lr.l.Forked(); !slices.Equal(got, []uint64{2}) {
				errs = append(errs, fmt.Errorf("the second start names %v as forked, want [2]", got))
			}
			if n := forkedRecords(w, 2); n != 1 {
				errs = append(errs, fmt.Errorf("%d run_forked records of generation 2 after the second start inside the hour, want 1 (the cap)", n))
			}
			return errors.Join(errs...)
		}, control{"startForkOff", []*bool{&startForkOff}}, control{"startCopyFromCursor", []*bool{&startCopyFromCursor}})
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
		lr, _ := forkRig(t)
		taken := &netobs.NodeHello{Taken: &netobs.Taken{RunID: testRun}}
		if r := lr.outcome(enrolment(), agentRun{5, testRun, "4"}.hello(taken, "2")); r != "" {
			t.Fatalf("run 5 resumed through seq 10: %s", r)
		}
		lr.restartNode()
		nh, err := lr.l.NodeHello(bg, enrolment())
		if err != nil {
			t.Fatal(err)
		}
		if nh.Taken == nil || nh.Taken.RunID != testRun || nh.Taken.Seq != "10" {
			t.Fatalf("node-hello's taken %+v, want the cursor's run 5 at seq 10", nh.Taken)
		}
	})
}

// TestRetryForked (D1's 7267209461 item 3): a hello closed run-forked whose
// record's write fails, and a retry that fails too: sensor-state-not-durable
// is raised once, for the refusal, not again for the retry; the next retry
// writes the record once, with the count held, and a third writes nothing.
// Control: a retry that raises again (retryRaisesAgain). The manager's half
// and its control are platform/node's TestForkHeldInRun.
func TestRetryForked(t *testing.T) {
	withControlOn(t, "retryRaisesAgain", &retryRaisesAgain, func() error { return retryForked(t) })
}

func retryForked(t *testing.T) error {
	lr, w := forkRig(t)
	lr.restartNode()
	w.mu.Lock()
	w.fail = 2
	w.mu.Unlock()
	fork := hello02()
	fork.RunID = testRun2 // the highest counter under another run_id (CH-13 row 4)
	if r := lr.outcome(enrolment(), fork); !strings.Contains(r, netobs.CloseRunForked) {
		t.Fatalf("the second source's hello: %q, want %s", r, netobs.CloseRunForked)
	}
	if got := lr.l.Forked(); !slices.Equal(got, []uint64{2}) || forkedRecords(w, 2) != 0 {
		t.Fatalf("after the failed write: forked %v, %d records", got, forkedRecords(w, 2))
	}
	lr.l.RetryForked(bg)
	raised := 0
	lr.rig.al.mu.Lock()
	for _, a := range lr.rig.al.list {
		if strings.HasPrefix(a, AlarmStateNotDurable+":") && strings.Contains(a, "sensor.link_refused") {
			raised++
		}
	}
	lr.rig.al.mu.Unlock()
	lr.l.RetryForked(bg)
	lr.l.RetryForked(bg)
	var got []Refusal
	for _, r := range w.all() {
		if r.Reason == audit.RefusedRunForked {
			got = append(got, r)
		}
	}
	if len(got) != 1 || got[0].Count != 1 || got[0].Generation != 2 {
		t.Fatalf("the records after three retries %+v, want one of generation 2, count 1", got)
	}
	if raised != 1 {
		return fmt.Errorf("sensor-state-not-durable raised %d times for the refusal and its failed retry, want 1", raised)
	}
	return nil
}
