package node

import (
	"testing"
	"time"
)

// TestWaitSensorStepAfterTakenKick (D4-133 item 7.3; the cause of
// TestD6DetectorSessionBeforeClock's failure on main): Tick's kick taken by
// the manager and not yet counted as begun, then WaitSensorStep: it returns
// only once its own step has ended, the one after Tick's. Control: main's
// WaitSensorStep, which read begun+1 before its kick, so it waited for
// Tick's step and returned before its own ran (a source mutant, #821's
// body). Desk only.
func TestWaitSensorStepAfterTakenKick(t *testing.T) {
	e := newEnrolNode(t, nil)
	m := e.r.smgr
	var before, got uint64
	returned := make(chan struct{})
	heldManager(e.r, func() {
		m.stepMu.Lock()
		before = m.begun
		m.stepMu.Unlock()
		e.r.Tick(bg)
		// The manager takes Tick's kick, then waits for the run lock held
		// here, so the step is not yet begun.
		waitFor(t, "Tick's kick taken", func() bool { return len(m.kick) == 0 })
		go func() {
			defer close(returned)
			if err := e.r.WaitSensorStep(bg); err != nil {
				t.Error(err)
			}
			m.stepMu.Lock()
			got = m.settled
			m.stepMu.Unlock()
		}()
		waitFor(t, "WaitSensorStep's kick sent", func() bool { return len(m.kick) == 1 })
	})
	select {
	case <-returned:
	case <-time.After(time.Minute):
		t.Fatal("WaitSensorStep did not return")
	}
	if got < before+2 {
		t.Fatalf("WaitSensorStep returned with %d steps settled, begun %d before Tick: want its own step, the second, ended", got, before)
	}
}
