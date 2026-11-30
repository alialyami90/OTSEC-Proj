package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/platform/sensorlink"
)

// P4-4-DE PR 6c-4 (D1's 7290507679 items 3 and 4 on #809): the node's legs
// of the test of run-forked's exemption from C8-5's start hold
// (docs/phase4/D3-sensor-link.md, C8-5): 7 (b), 8, and 9's variant. The
// link's legs are sensorlink's refusedhold_test.go. The dial stays unwired
// (F-027's gate): the test fills sdials and slinks, as sensorfork_test.go
// does. Desk only: no sensor and no device.

// behindRunFile makes sensorrun.json behind the cursor at the next start:
// its write number below the one the cursor holds, its values kept.
func (d *dialLink) behindRunFile() {
	d.t.Helper()
	b, err := os.ReadFile(d.path)
	if err != nil {
		d.t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		d.t.Fatal(err)
	}
	doc["write_no"] = 0
	if b, err = json.Marshal(doc); err != nil {
		d.t.Fatal(err)
	}
	if err := os.WriteFile(d.path, b, 0o600); err != nil {
		d.t.Fatal(err)
	}
}

// runFileCause is the run file's cause at the link's start, "" when usable.
func (d *dialLink) runFileCause() string { return d.sd.health.Status().RunFile }

// TestForkHelloRestartLoop is leg 7 (b) (D6's B1 and N2; D5's B1 on #840):
// a hello's fork, then three node restarts, each with sensorrun.json behind
// and every write of sensors.json failing: one run_forked record, and no
// SYN after any restart. Every write of the run file cannot be made to
// fail from this package (its seam is sensorlink's), so the file is made
// behind again before each restart; a behind start takes none of the
// file's times, which is what an unwritable file leaves it. Control:
// foldIgnoresForked, under which the restarted node dials and the hello's
// fork adds a record.
func TestForkHelloRestartLoop(t *testing.T) {
	withControlsNode(t, func() error {
		e := newEnrolNode(t, nil)
		d, a, _ := newForkLink(t, e, fromSecond)
		d.forkFirst(a)
		restore := failSensorsFile()
		defer restore()
		sensorStep(t, e.r)
		if k := forkedRecords(t, e, 1); k != 1 {
			t.Fatalf("%d run_forked records of generation 1 after the fork, want 1", k)
		}
		var errs []error
		for i := range 3 {
			e.r.Close()
			d.behindRunFile()
			n := d.s.n.Load()
			d.restartNode()
			if c := d.runFileCause(); c != "behind" {
				t.Fatalf("restart %d: the run file's cause %q, want behind", i+1, c)
			}
			sensorStep(t, e.r)
			if err := d.turns(fmt.Sprintf("restart %d", i+1), 3, n); err != nil {
				errs = append(errs, err)
				d.waitForkClose() // the dialled hello's fork, closed before the next restart
				sensorStep(t, e.r)
			}
		}
		if k := forkedRecords(t, e, 1); k != 1 {
			errs = append(errs, fmt.Errorf("%d run_forked records of generation 1 after three restarts, want 1", k))
		}
		return errors.Join(errs...)
	}, map[string]*bool{"foldIgnoresForked": &foldIgnoresForked})
}

// heldRunFork is legs 8's and 9's order (D6's B1 on #843; D1's 7292801040
// item 3): run 5 accepted under generation 1, the dialer idled and the
// node stopped, then sensorrun.json made unreadable and the node
// restarted, so that the start hold stands and no enrolment is handed in
// the held run; the agent forks every connection from then on. before runs
// after the stop and before the restart. It returns the count of
// sensor.enrolled records at the held start.
func heldRunFork(t *testing.T, before func(w *forkWriter)) (*enrolNode, *dialLink, int) {
	t.Helper()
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
	e.r.Close()
	always := func(int32) bool { return true }
	a.forkIf.Store(&always)
	before(w)
	d.unreadableRunFile()
	d.restartNode()
	if c := d.runFileCause(); c != "unreadable" {
		t.Fatalf("the held start's cause %q, want unreadable", c)
	}
	return e, d, enrolledRecords(t, e)
}

// enrolledRecords counts the chain's sensor.enrolled records.
func enrolledRecords(t *testing.T, e *enrolNode) int {
	t.Helper()
	n := 0
	for _, rec := range auditRecords(t, e.r) {
		if rec.Action == audit.ActionSensorEnrolled {
			n++
		}
	}
	return n
}

// TestForkUnreadableRestart is leg 8 (D6's N2 on #840; D6's B1 on #843):
// in heldRunFork's held run, with every write of sensors.json failing, the
// dialled hello's fork is refused run-forked under the start hold, and its
// one run_forked record is in the chain before the restart, so the leg
// cannot pass on another hold; no sensor.enrolled record is written in
// the held run, so no enrolment cleared the hold; the run file is made
// unreadable again before the restart, which the start rewrote; and no
// SYN to the forked key follows the restart, counted at the sensor's
// listener. Control: M1, sensorlink's StartHoldForked, under which the
// record is held back and the restart dials.
func TestForkUnreadableRestart(t *testing.T) {
	withControlsNode(t, func() error {
		restore := failSensorsFile()
		defer restore()
		e, d, k0 := heldRunFork(t, func(*forkWriter) {})
		sensorStep(t, e.r)
		d.waitForkClose()
		sensorStep(t, e.r)
		var errs []error
		if k := forkedRecords(t, e, 1); k != 1 {
			errs = append(errs, fmt.Errorf("%d run_forked records of generation 1 before the restart, want 1", k))
		}
		if k := enrolledRecords(t, e); k != k0 {
			t.Fatalf("%d sensor.enrolled records in the held run, want none: an enrolment cleared the start hold", k-k0)
		}
		e.r.Close()
		d.unreadableRunFile()
		n := d.s.n.Load()
		d.restartNode()
		sensorStep(t, e.r)
		return errors.Join(append(errs, d.turns("after the restart", 3, n))...)
	}, map[string]*bool{"M1 (sensorlink.StartHoldForked)": &sensorlink.StartHoldForked})
}

// TestForkBothLostUnreadable is leg 9's variant (D6's N3 on #840; D6's B1
// on #843): heldRunFork's held run, with every audit write and every write
// of sensors.json failing: the node dials once after the restart, so the
// exemption claims no more than it does. No control: the leg shows a
// stated limit.
func TestForkBothLostUnreadable(t *testing.T) {
	restore := failSensorsFile()
	defer restore()
	e, d, k0 := heldRunFork(t, func(w *forkWriter) { w.fail.Store(-1) })
	sensorStep(t, e.r)
	d.waitForkClose()
	sensorStep(t, e.r)
	if k := enrolledRecords(t, e); k != k0 {
		t.Fatalf("%d sensor.enrolled records in the held run, want none: an enrolment cleared the start hold", k-k0)
	}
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
