package node

import (
	"context"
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

// heldForked is M1 at the node, emulated as noGenCap is (sensorfork_test.go),
// because the cap is the link's: the writer keeps every run_forked record
// out of the chain and reports it written, as the start hold kept it back
// under M1.
func heldForked(w *forkWriter) func(context.Context, sensorlink.Refusal) error {
	return func(ctx context.Context, f sensorlink.Refusal) error {
		if f.Reason == audit.RefusedRunForked {
			return nil
		}
		return w.write(ctx, f)
	}
}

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

// TestForkUnreadableRestart is leg 8 (D6's N2 on #840): sensorrun.json
// unreadable at the start, a hello's fork inside the first hour, and every
// write of sensors.json failing. The one run_forked record is in the chain
// before the restart, so the leg cannot pass on another hold; the run file
// is made unreadable again before the restart, which the start rewrote; and
// no SYN to the forked key follows the restart, counted at the sensor's
// listener. Control: M1, emulated (heldForked), under which the record is
// not in the chain and the restart dials.
func TestForkUnreadableRestart(t *testing.T) {
	var m1 bool
	withControlsNode(t, func() error {
		e := newEnrolNode(t, nil)
		d, a, w := newForkLink(t, e, fromSecond)
		if m1 {
			d.refused = heldForked(w)
		}
		e.r.Close()
		d.unreadableRunFile()
		d.restartNode()
		if c := d.runFileCause(); c != "unreadable" {
			t.Fatalf("the run file's cause %q, want unreadable", c)
		}
		d.forkFirst(a)
		restore := failSensorsFile()
		defer restore()
		sensorStep(t, e.r)
		var errs []error
		if k := forkedRecords(t, e, 1); k != 1 {
			errs = append(errs, fmt.Errorf("%d run_forked records of generation 1 before the restart, want 1", k))
		}
		e.r.Close()
		d.unreadableRunFile()
		n := d.s.n.Load()
		d.restartNode()
		sensorStep(t, e.r)
		return errors.Join(append(errs, d.turns("after the restart", 3, n))...)
	}, map[string]*bool{"M1 (emulated: heldForked)": &m1})
}

// TestForkBothLostUnreadable is leg 9's variant (D6's N3 on #840): as
// TestForkBothLost, with sensorrun.json unreadable at the start and every
// audit write failing: the node dials once after the restart, so the
// exemption claims no more than it does. No control: the leg shows a
// stated limit.
func TestForkBothLostUnreadable(t *testing.T) {
	e := newEnrolNode(t, nil)
	d, a, w := newForkLink(t, e, fromSecond)
	e.r.Close()
	d.unreadableRunFile()
	d.restartNode()
	if c := d.runFileCause(); c != "unreadable" {
		t.Fatalf("the run file's cause %q, want unreadable", c)
	}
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
