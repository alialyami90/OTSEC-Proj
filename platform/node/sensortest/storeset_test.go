package sensortest

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/platform/node"
	"otsec.local/otsec/platform/store"
)

// gate is a seam that blocks its first caller until released, and tells
// the test when that caller is in it.
type gate struct {
	in      chan struct{}
	release chan struct{}
	once    sync.Once
	calls   atomic.Int32
	// at is when the first caller entered, read once in is closed.
	at time.Time
}

func newGate() *gate { return &gate{in: make(chan struct{}), release: make(chan struct{})} }

// wait blocks the first call until release; later calls pass at once.
func (g *gate) wait() {
	if g.calls.Add(1) == 1 {
		g.at = time.Now()
		close(g.in)
		<-g.release
	}
}

func (g *gate) open() { g.once.Do(func() { close(g.release) }) }

// entered waits up to 10 s for the first caller.
func (g *gate) entered(t *testing.T, what string) {
	t.Helper()
	select {
	case <-g.in:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s was not reached within 10 s", what)
	}
}

// F5 (section 1.9 item 1): a sensor database held drain-only, whose Resume
// does not return, holds neither the state lock that every Log, Store and
// Mode call of the scheduler and the Syslog intake takes, nor Tick, nor
// the sensor database's own accessor. While it is held: Tick returns,
// appends to platform/health, the audit stream and the listener's stream
// commit within 2 s, the evidence database's mode reads, and the sensor's
// alert stream reads as not open at once. Released, the database resumes
// to collecting. Controls: the sensor database back in Runtime.dbs, where
// Tick resumes it under the state lock (main's Tick); and the manager's
// lock held across Resume.
func TestSensorDrainOnlyDoesNotStallSyslog(t *testing.T) {
	g := newRig(t)
	resume := newGate()
	r, _ := g.start(node.SensorSeams{Startup: drainOnly,
		Resume: func(ctx context.Context, env c5.StartupEnv, p c5.StartupPolicy, prev c5.Report) c5.Report {
			resume.wait()
			return c5.Resume(ctx, env, p, prev)
		}})
	// The gate opens before Close, so a control that holds Close behind it ends.
	t.Cleanup(func() { r.Close() })
	t.Cleanup(resume.open)
	if m := r.Mode(node.NetworkDB); m != c5.ModeDrainOnly {
		t.Fatalf("network database %s", m)
	}
	ticked := make(chan struct{})
	go func() { r.Tick(bg); close(ticked) }()
	resume.entered(t, "the sensor database's Resume")
	// Each check is told apart on a timeout as held behind the Resume or
	// slow (P4-NODE-WIN2S).
	const held = "the sensor database's Resume"
	if err := heldOrSlow(t.Logf, "Tick", resume, held, 2*time.Second, heldWindow, 2*time.Second, func() error { <-ticked; return nil }); err != nil {
		t.Fatalf("while a sensor database's Resume runs: %v", err)
	}
	collectingHeld(t, r, resume, held)
	if err := heldOrSlow(t.Logf, "the sensor's accessor", resume, held, 2*time.Second, heldWindow, 2*time.Second, func() error {
		if r.Store(node.NetAlertStream(sensorID)) != nil {
			return errorf("the alert stream's database reads as open while it resumes")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	resume.open()
	eventually(t, "the network database resumed", func() bool {
		return r.Mode(node.NetworkDB) == c5.ModeCollecting && r.Store(node.NetAlertStream(sensorID)) != nil
	})
}

// F6 (F-027's F6, section 1.9 item 1; closed by #663): a sensor database's prune that does not return
// holds no prune of the node's own databases. Runtime.Prune, which the
// scheduler's cannotKeep calls before it holds a run when adapter-evidence
// is near its limit, returns within 2 s, and so does Tick. The seam runs
// before the sensor database's prune passes, so no class needs to be
// over its target. Control: Prune over the sensor store set as well
// (main's Prune).
func TestCannotKeepPrunesEvidenceOnly(t *testing.T) {
	g := newRig(t)
	prune := newGate()
	// Not waited for: the manager's first step ends with the prune it holds.
	r, _ := g.startNoWait(node.SensorSeams{Prune: func(context.Context, c5.DatabaseID) error { prune.wait(); return nil }})
	// The gate opens before Close, so a control that holds Close behind it ends.
	t.Cleanup(func() { r.Close() })
	t.Cleanup(prune.open)
	// Each check, told apart on a timeout as held behind the prune or slow
	// (D6's N1 on #838; job 141950106730's failure; P4-NODE-WIN2S).
	const held = "the sensor database's prune"
	if err := heldOrSlow(t.Logf, "Tick", prune, held, 2*time.Second, heldWindow, 2*time.Second, func() error { r.Tick(bg); return nil }); err != nil {
		t.Fatal(err)
	}
	prune.entered(t, held)
	if err := heldOrSlow(t.Logf, "Runtime.Prune", prune, held, 2*time.Second, heldWindow, 2*time.Second, func() error { r.Prune(bg); return nil }); err != nil {
		t.Fatalf("while a sensor database's prune is held: %v", err)
	}
	collectingHeld(t, r, prune, held)
	prune.open()
}

// heldWindow is how long heldOrSlow and within wait, after the bound,
// before they read a call as held. It is above F-016's worst measured hold
// of a store call on the hosted Windows runner (37.9 s;
// docs/verification.md, F-016), so a call that is only slow returns inside
// it and reads as slow, not as held (D6's B1 on #839, D1's ruling item 1;
// P4-NODE-WIN2S). It costs time only when a call is past its bound.
const heldWindow = 60 * time.Second

// Controls of heldOrSlow, each false but in TestHeldOrSlowTellsApart:
// heldNoWindow releases the gate at the bound, with no window held;
// heldNoRelease never releases it; heldAnyAfterRelease reads any return
// after the release as held.
var heldNoWindow, heldNoRelease, heldAnyAfterRelease bool

// heldOrSlow runs f, and returns f's error if it returns within bound. If
// it has not, it tells the readings apart:
//   - f returns within window more, with g (named gname) still held: slow,
//     not held. It passes with f's error, and logs an "F-016 reading:"
//     line with the time (P4-NODE-WIN2S): a return while the gate is held
//     proves f was not waiting on it;
//   - else g is opened, and f returns within soon of the release: an
//     error, "held behind" the gate;
//   - else, whether f returns within window more or not: an error, "not
//     told apart".
func heldOrSlow(logf func(string, ...any), what string, g *gate, gname string, bound, window, soon time.Duration, f func() error) error {
	began := time.Now()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(bound):
	}
	if !heldNoWindow {
		select {
		case err := <-done:
			logf("F-016 reading: %s returned in %s, past its %s bound, with %s still held: slow, not held", what, time.Since(began).Round(time.Millisecond), bound, gname)
			return err
		case <-time.After(window):
		}
	}
	if !heldNoRelease {
		g.open()
	}
	opened := time.Now()
	select {
	case err := <-done:
		return fmt.Errorf("%s did not return within %s: held behind %s: it returned %s after %s was released, within %s, %s after it began (error %v)", what, bound, gname, time.Since(opened).Round(time.Millisecond), gname, soon, time.Since(began).Round(time.Millisecond), err)
	case <-time.After(soon):
	}
	select {
	case err := <-done:
		if heldAnyAfterRelease {
			return fmt.Errorf("%s did not return within %s: held behind %s: it returned %s after %s was released (error %v)", what, bound, gname, time.Since(opened).Round(time.Millisecond), gname, err)
		}
		return fmt.Errorf("%s did not return within %s: not told apart: it returned %s after %s was released, later than %s, %s after it began (error %v)", what, bound, time.Since(opened).Round(time.Millisecond), gname, soon, time.Since(began).Round(time.Millisecond), err)
	case <-time.After(window):
		return fmt.Errorf("%s did not return within %s: not told apart: it had not returned %s after it began, %s with %s held and %s after the release", what, bound, time.Since(began).Round(time.Millisecond), window, gname, soon+window)
	}
}

// TestHeldOrSlowTellsApart is heldOrSlow's leg: a call within the bound
// passes with no reading; a call that only sleeps past the bound passes
// and logs its F-016 reading; a call that waits for the gate's release
// reads as held; and a call that waits for the release and then sleeps
// past soon reads as not told apart. Each reading has its control, under
// which the call does not read so: the gate released at the bound
// (heldNoWindow) for the slow call, the gate never released
// (heldNoRelease) for the held one, and any return after the release read
// as held (heldAnyAfterRelease) for the last.
func TestHeldOrSlowTellsApart(t *testing.T) {
	const bound, window, soon = 200 * time.Millisecond, time.Second, 500 * time.Millisecond
	var logged []string
	logf := func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	if err := heldOrSlow(logf, "a call", newGate(), "the gate", bound, window, soon, func() error { return nil }); err != nil || len(logged) != 0 {
		t.Fatalf("a call within the bound: %v, logged %q", err, logged)
	}
	for _, c := range []struct {
		name, want string // want "" is a pass with an F-016 reading
		f          func(g *gate) error
		control    *bool
		cname      string
	}{
		{"a slow call", "", func(*gate) error { time.Sleep(600 * time.Millisecond); return nil }, &heldNoWindow, "heldNoWindow"},
		{"a held call", "held behind the gate", func(g *gate) error { <-g.release; return nil }, &heldNoRelease, "heldNoRelease"},
		{"a call held, then slow", "not told apart", func(g *gate) error { <-g.release; time.Sleep(1200 * time.Millisecond); return nil }, &heldAnyAfterRelease, "heldAnyAfterRelease"},
	} {
		run := func() error {
			g := newGate()
			defer g.open()
			logged = nil
			err := heldOrSlow(logf, c.name, g, "the gate", bound, window, soon, func() error { return c.f(g) })
			if c.want == "" {
				if err != nil || len(logged) != 1 || !strings.HasPrefix(logged[0], "F-016 reading: "+c.name+" returned in ") {
					return fmt.Errorf("%s: %v, logged %q, want a pass with an F-016 reading", c.name, err, logged)
				}
				t.Log(logged[0])
				return nil
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				return fmt.Errorf("%s: %v, want %q", c.name, err, c.want)
			}
			return nil
		}
		if err := run(); err != nil {
			t.Fatal(err)
		}
		err := func() error {
			*c.control = true
			defer func() { *c.control = false }()
			return run()
		}()
		if err == nil {
			t.Fatalf("control %s: the check passed", c.cname)
		}
		t.Logf("control %s fails: %v", c.cname, err)
	}
}

// TestWithinTellsApart is within's leg: a call within the bound passes
// with no reading; a call that returns at about 2.5 s, past the 2 s bound,
// passes and logs its F-016 reading; a call that never returns fails as
// held; and f's own error still fails. The held leg runs on a 200 ms bound
// and a 1 s window, so that it does not cost heldWindow. Controls:
// withinSlowFails for the slow call, withinHeldPasses for the held one.
func TestWithinTellsApart(t *testing.T) {
	var logged []string
	logf := func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	if err := withinErr(logf, 2*time.Second, heldWindow, "a call", func() error { return nil }); err != nil || len(logged) != 0 {
		t.Fatalf("a call within the bound: %v, logged %q", err, logged)
	}
	if err := withinErr(logf, 2*time.Second, heldWindow, "a failing call", func() error { return errorf("refused") }); err == nil {
		t.Fatal("a call's own error passed")
	}
	slow := func() error {
		logged = nil
		if err := withinErr(logf, 2*time.Second, heldWindow, "a slow call", func() error { time.Sleep(2500 * time.Millisecond); return nil }); err != nil {
			return err
		}
		if len(logged) != 1 || !strings.HasPrefix(logged[0], "F-016 reading: a slow call returned in ") {
			return fmt.Errorf("a slow call logged %q", logged)
		}
		t.Log(logged[0])
		return nil
	}
	held := func() error {
		never := make(chan struct{})
		defer close(never)
		err := withinErr(logf, 200*time.Millisecond, time.Second, "a held call", func() error { <-never; return nil })
		if err == nil || !strings.Contains(err.Error(), "held") {
			return fmt.Errorf("a held call: %v, want held", err)
		}
		t.Log(err)
		return nil
	}
	for _, c := range []struct {
		run     func() error
		control *bool
		cname   string
	}{{slow, &withinSlowFails, "withinSlowFails"}, {held, &withinHeldPasses, "withinHeldPasses"}} {
		if err := c.run(); err != nil {
			t.Fatal(err)
		}
		err := func() error {
			*c.control = true
			defer func() { *c.control = false }()
			return c.run()
		}()
		if err == nil {
			t.Fatalf("control %s: the check passed", c.cname)
		}
		t.Logf("control %s fails: %v", c.cname, err)
	}
}

// F7 (section 1.9 item 1): a network database that opens and then fails
// its first read does not fail the node's start. The node starts, raises
// sensor-store-not-open once, and collects; the database reads as not
// open. The manager tries again at each tick: a second failed try raises
// nothing more, and the third opens it. Controls: the sensor database back
// in Runtime.dbs (main's startDB, whose failure fails Start); the alarm
// raised at every try (D6's MUT-E).
func TestSensorStoreFailsOpenNodeStarts(t *testing.T) {
	g := newRig(t)
	var opens atomic.Int32
	r, st := g.start(node.SensorSeams{Startup: failReads(&opens, 2)})
	defer r.Close()
	if n := alarms(st, string(node.AlarmSensorStoreNotOpen)); n != 1 || r.Mode(node.NetworkDB) != c5.ModeFailed || r.Store(node.NetAlertStream(sensorID)) != nil {
		t.Fatalf("%d not-open alarms, mode %s", n, r.Mode(node.NetworkDB))
	}
	collecting(t, r, 1)
	r.Tick(bg)
	eventually(t, "the second try", func() bool { return opens.Load() == 2 })
	// The third try starts only once the second's step has ended.
	r.Tick(bg)
	eventually(t, "the network database opened at the third try", func() bool {
		return r.Mode(node.NetworkDB) == c5.ModeCollecting && r.Store(node.NetAlertStream(sensorID)) != nil
	})
	if n := alarms(st, string(node.AlarmSensorStoreNotOpen)); n != 1 || opens.Load() != 3 {
		t.Fatalf("%d not-open alarms, %d opens", n, opens.Load())
	}
}

// failFirstRead is failReads for the first startup only.
func failFirstRead(opens *atomic.Int32) func(context.Context, c5.StartupEnv, c5.StartupPolicy) c5.Report {
	return failReads(opens, 1)
}

// failReads is a Startup seam: the first n startups' stores are closed
// before the node reads them, so the node's first read of each fails;
// later startups are C5's.
func failReads(opens *atomic.Int32, n int32) func(context.Context, c5.StartupEnv, c5.StartupPolicy) c5.Report {
	return func(ctx context.Context, env c5.StartupEnv, p c5.StartupPolicy) c5.Report {
		rep := c5.RunStartup(ctx, env, p)
		if opens.Add(1) <= n {
			if db, ok := store.AsDB(rep.Store); ok {
				db.Close()
			}
		}
		return rep
	}
}

// F2 (section 1.9 item 2): the intake's start is retried by the manager.
// With the network database not open at start, the intake does not start:
// sensor-intake-not-started is raised once and the sensor is refused. At
// the next tick the manager opens the database and starts the intake,
// which runs loadIntake, Link.RecoverHold and repairIntake, and the sensor
// is served. Control: the intake started at Start only, with no retry.
func TestIntakeStartRetried(t *testing.T) {
	g := newRig(t)
	var opens atomic.Int32
	r, st := g.start(node.SensorSeams{Startup: failFirstRead(&opens)})
	defer r.Close()
	if n := alarms(st, node.AlarmSensorIntakeNotStarted); n != 1 {
		t.Fatalf("%d intake alarms", n)
	}
	if err := serveSensor(r, bytes.NewReader(nil)); err == nil {
		t.Fatal("the sensor was served with the intake not started")
	}
	r.Tick(bg)
	eventually(t, "the intake started at a later tick", func() bool { return serveSensor(r, bytes.NewReader(nil)) == nil })
	if n := alarms(st, node.AlarmSensorIntakeNotStarted); n != 1 {
		t.Fatalf("%d intake alarms after the retry", n)
	}
}

// F9 (section 1.9 item 1): a sensor database's mode changes write at most
// one store.mode_change record and one mode_changed health event an hour,
// on the node's monotonic clock; the next record says how many were not
// written. Six changes within the hour after the start's record write
// nothing; a seventh after the wall clock alone moves two hours writes
// nothing either; the first after the monotonic hour writes one, naming
// the eight before it. Controls: the cap removed; the cap on the wall
// clock (D6's MUT-F).
func TestSensorModeChangeCapped(t *testing.T) {
	g := newRig(t)
	// The database flaps between blocked, at each startup, and failed, at
	// each Resume; the manager starts a failed one again. ("drain-only"
	// is not used: C8's reason-code pattern refuses it, so main writes no
	// audit record for that mode at all.)
	r, st := g.start(node.SensorSeams{
		Startup: func(ctx context.Context, env c5.StartupEnv, p c5.StartupPolicy) c5.Report {
			rep := c5.RunStartup(ctx, env, p)
			if db, ok := store.AsDB(rep.Store); ok {
				db.Close()
			}
			return c5.Report{Mode: c5.ModeBlocked, Unlock: rep.Unlock}
		},
		Resume: func(ctx context.Context, env c5.StartupEnv, p c5.StartupPolicy, prev c5.Report) c5.Report {
			return c5.Report{Mode: c5.ModeFailed, Unlock: prev.Unlock}
		}})
	defer r.Close()
	flap := func() {
		t.Helper()
		was := r.Mode(node.NetworkDB)
		r.Tick(bg)
		eventually(t, "a mode change", func() bool { return r.Mode(node.NetworkDB) != was })
	}
	if recs, evs := modeChanges(t, r, node.NetworkDB); len(recs) != 1 || len(evs) != 1 {
		t.Fatalf("at start: %d records, %d events; %+v", len(recs), len(evs), st.Snapshot("x").Alarms)
	}
	for range 6 {
		g.advance(time.Minute)
		flap()
	}
	g.advanceWall(2 * time.Hour)
	flap()
	// A change is seen only once the manager has finished the step before
	// it, so every record the seven before could write is written by now.
	g.advance(time.Minute)
	flap()
	if recs, evs := modeChanges(t, r, node.NetworkDB); len(recs) != 1 || len(evs) != 1 {
		t.Fatalf("seven changes within the monotonic hour, one after a wall-clock step: %d records, %d events", len(recs), len(evs))
	}
	g.advanceMono(time.Hour)
	flap()
	eventually(t, "the record after the hour", func() bool {
		recs, evs := modeChanges(t, r, node.NetworkDB)
		return len(recs) >= 2 && len(evs) >= 2
	})
	recs, evs := modeChanges(t, r, node.NetworkDB)
	if len(recs) != 2 || len(evs) != 2 || !strings.Contains(recs[1].Detail, "8 earlier mode changes") || evs[1]["not_recorded"] != "8" {
		t.Fatalf("after the hour: %d records, %d events; last %+v, %v", len(recs), len(evs), recs[len(recs)-1], evs[len(evs)-1])
	}
}

// Section 1.9 item 10: a sensor database whose Resume never returns, not
// even on its context's end, does not hold the node's stop. Two checks,
// timed from one start taken just before Close is called (D1's ruling
// 7254786057 on #824, option (b)):
//
//  1. The stop gives up on time: the "did not stop within" sensor-failed
//     alarm is raised once, between SensorStopTimeout and SensorStopTimeout
//     + 1 s after the start, read through the status's OS log hook. It
//     depends on a timer, not on the disk. It is not fatal, so a Close that
//     never returns fails both checks in one run.
//  2. Close returns within closeBound, 2 × SensorStopTimeout. The store
//     work after the give-up is the store's (F-016, D4-22); a second wait of
//     SensorStopTimeout on the manager fails it. The bound stays below the
//     30 s WaitHint that platform/winsvc reports to the service manager.
//
// The node's own databases are closed and their locks released: a new
// start opens the evidence database collecting. Controls, scratch mutants
// of closeSensorStores, each shown failing on #824: no timer (both checks
// fail), the timer 2 s late, the timer at half, the alarm removed, the
// manager waited for inline after the alarm, and a second SensorStopTimeout
// wait after the alarm.
func TestCloseWithStuckSensorResume(t *testing.T) {
	const closeBound = 2 * node.SensorStopTimeout
	if closeBound >= 30*time.Second {
		t.Fatalf("Close's bound %s reaches the service's 30 s WaitHint", closeBound)
	}
	g := newRig(t)
	var (
		mu     sync.Mutex
		raised []time.Time
	)
	g.oslog = func(line string) {
		if strings.Contains(line, node.AlarmSensorFailed) && strings.Contains(line, "did not stop within") {
			mu.Lock()
			raised = append(raised, time.Now())
			mu.Unlock()
		}
	}
	stuck := newGate()
	t.Cleanup(stuck.open)
	r, _ := g.start(node.SensorSeams{Startup: drainOnly,
		Resume: func(ctx context.Context, env c5.StartupEnv, p c5.StartupPolicy, prev c5.Report) c5.Report {
			stuck.wait()
			return prev
		}})
	r.Tick(bg)
	stuck.entered(t, "the sensor database's Resume")
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- r.Close() }()
	var (
		err    error
		closed bool
	)
	select {
	case err = <-done:
		closed = true
	case <-time.After(closeBound):
	}
	took := time.Since(start)
	mu.Lock()
	at := slices.Clone(raised)
	mu.Unlock()
	switch {
	case len(at) == 0:
		t.Errorf("check 1: no \"did not stop within\" alarm (Close returned: %t, after %s)", closed, took)
	case len(at) > 1:
		t.Errorf("check 1: %d \"did not stop within\" alarms, want 1", len(at))
	default:
		if off := at[0].Sub(start); off < node.SensorStopTimeout || off > node.SensorStopTimeout+time.Second {
			t.Errorf("check 1: the alarm came %s after Close's start, want %s to %s (Close returned: %t, after %s)",
				off, node.SensorStopTimeout, node.SensorStopTimeout+time.Second, closed, took)
		}
	}
	if !closed {
		t.Fatalf("check 2: Close did not return within %s", closeBound)
	}
	if err != nil {
		t.Fatalf("Close: %v", err)
	}
	t.Logf("Close took %s", took)
	r2, _ := g.start(node.SensorSeams{})
	m := r2.Mode(node.EvidenceDB)
	r2.Close()
	if m != c5.ModeCollecting {
		t.Fatalf("evidence database after the stop: %s", m)
	}
	// Released, the manager stops and its database is closed then, so the
	// test's directory can be removed.
	stuck.open()
	eventually(t, "the sensor database closed once the manager stopped", func() bool { return r.Mode(node.NetworkDB) == "" })
}

// Section 1.9 item 9, in the manager: a panic on the manager's goroutine
// is recovered. sensor-failed is raised once, the sensor's work stops (the
// manager steps no more and the sensor is refused), and the node goes on:
// Tick returns and every collecting stream commits. Control: no recover,
// which ends the process. The detector drive's leg comes with F3, whose
// brief moves the drive onto the manager.
func TestSensorManagerPanicContained(t *testing.T) {
	g := newRig(t)
	var calls atomic.Int32
	r, st := g.start(node.SensorSeams{Startup: drainOnly,
		Resume: func(context.Context, c5.StartupEnv, c5.StartupPolicy, c5.Report) c5.Report {
			calls.Add(1)
			panic("sensortest: a fault in the sensor's work")
		}})
	defer r.Close()
	r.Tick(bg)
	eventually(t, "sensor-failed", func() bool { return alarms(st, node.AlarmSensorFailed) == 1 })
	within(t, 2*time.Second, "Tick after the panic", func() error { r.Tick(bg); return nil })
	collecting(t, r, 1)
	r.Tick(bg)
	if n := calls.Load(); n != 1 || alarms(st, node.AlarmSensorFailed) != 1 {
		t.Fatalf("%d calls into the seam, %d alarms", n, alarms(st, node.AlarmSensorFailed))
	}
	if err := serveSensor(r, bytes.NewReader(nil)); err == nil {
		t.Fatal("the sensor was served after its work failed")
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }

func errorf(s string) error { return errorString(s) }

// D3's B1 on #663: a held mode change is written once its hour has passed,
// even when no later change comes, naming the mode the database is in now.
// The database opens blocked (recorded), then fails within the hour (held),
// and stays failed; after the hour a tick writes one record and one event,
// to failed, with not_recorded 1, and nothing more. Control: the flush
// removed.
func TestSensorHeldModeChangeFlushed(t *testing.T) {
	g := newRig(t)
	var startups atomic.Int32
	r, _ := g.start(node.SensorSeams{
		Startup: func(ctx context.Context, env c5.StartupEnv, p c5.StartupPolicy) c5.Report {
			if startups.Add(1) > 1 {
				return c5.Report{Mode: c5.ModeFailed}
			}
			rep := c5.RunStartup(ctx, env, p)
			if db, ok := store.AsDB(rep.Store); ok {
				db.Close()
			}
			return c5.Report{Mode: c5.ModeBlocked, Unlock: rep.Unlock}
		},
		Resume: func(ctx context.Context, env c5.StartupEnv, p c5.StartupPolicy, prev c5.Report) c5.Report {
			return c5.Report{Mode: c5.ModeFailed, Unlock: prev.Unlock}
		}})
	defer r.Close()
	g.advance(10 * time.Minute)
	r.Tick(bg)
	eventually(t, "the database failed", func() bool { return r.Mode(node.NetworkDB) == c5.ModeFailed })
	r.Tick(bg) // a retry that stays failed: no change
	eventually(t, "the retry", func() bool { return startups.Load() == 2 })
	if recs, evs := modeChanges(t, r, node.NetworkDB); len(recs) != 1 || len(evs) != 1 {
		t.Fatalf("within the hour: %d records, %d events", len(recs), len(evs))
	}
	g.advance(time.Hour)
	r.Tick(bg)
	eventually(t, "the held change written", func() bool {
		recs, evs := modeChanges(t, r, node.NetworkDB)
		return len(recs) >= 2 && len(evs) >= 2
	})
	for range 3 {
		g.advance(time.Hour)
		n := startups.Load()
		r.Tick(bg)
		eventually(t, "a retry", func() bool { return startups.Load() > n })
	}
	recs, evs := modeChanges(t, r, node.NetworkDB)
	if len(recs) != 2 || len(evs) != 2 || recs[1].ReasonCode != string(c5.ModeFailed) || evs[1]["to"] != string(c5.ModeFailed) ||
		evs[1]["not_recorded"] != "1" || !strings.Contains(recs[1].Detail, "1 earlier mode changes") {
		t.Fatalf("after the hour: %d records, %d events; last %+v, %v", len(recs), len(evs), recs[len(recs)-1], evs[len(evs)-1])
	}
}

// D6's B1 on #663 (section 1.9 item 9): a panic in the sensor store set's
// prune, on the manager's goroutine, is recovered as the step's is.
// sensor-failed is raised once, naming the sensor, with its detail capped;
// the node goes on: Tick returns and every collecting stream commits
// within 2 s. Control: the prune outside the recover.
func TestSensorPrunePanicContained(t *testing.T) {
	g := newRig(t)
	r, st := g.start(node.SensorSeams{Prune: func(context.Context, c5.DatabaseID) error {
		panic("sensortest: a fault in the sensor database's prune")
	}})
	defer r.Close()
	eventually(t, "sensor-failed", func() bool { return alarms(st, node.AlarmSensorFailed) == 1 })
	within(t, 2*time.Second, "Tick after the panic", func() error { r.Tick(bg); return nil })
	collecting(t, r, 1)
	for _, a := range st.Snapshot("x").Alarms {
		if a.Code == node.AlarmSensorFailed && (!strings.Contains(a.Detail, sensorID) || len(a.Detail) > node.SensorFailedDetailBytes+512) {
			t.Fatalf("sensor-failed detail (%d bytes): %.200s", len(a.Detail), a.Detail)
		}
	}
	if n := alarms(st, node.AlarmSensorFailed); n != 1 {
		t.Fatalf("%d sensor-failed alarms", n)
	}
}

// D6's B4 on #663: a sensor database that C5 cannot open is retried at
// every tick, and its startup alarms are raised once, not at every try, so
// they never push another alarm out of status. With the database's file
// overwritten, 210 tries leave the collection alarm raised before them in
// status, and store-open-failed raised once. Control: the startup alarms
// raised at every try.
func TestSensorRetryAlarmsOnce(t *testing.T) {
	g := newRig(t)
	r, _ := g.start(node.SensorSeams{})
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(g.c.Store.Dir, string(node.NetworkDB)+".db"), bytes.Repeat([]byte("not a database "), 512), 0o600); err != nil {
		t.Fatal(err)
	}
	var tries atomic.Int32
	r, st := g.start(node.SensorSeams{Startup: func(ctx context.Context, env c5.StartupEnv, p c5.StartupPolicy) c5.Report {
		tries.Add(1)
		return c5.RunStartup(ctx, env, p)
	}})
	defer r.Close()
	if m := r.Mode(node.NetworkDB); m != c5.ModeFailed {
		t.Fatalf("network database %s", m)
	}
	st.Raise(relayID, "collection-unauthorized-line", "sensortest: a collection alarm raised before the retries")
	for range 210 {
		n := tries.Load()
		r.Tick(bg)
		eventually(t, "a retry", func() bool { return tries.Load() > n })
	}
	if n := alarms(st, "collection-unauthorized-line"); n != 1 {
		codes := map[string]int{}
		for _, a := range st.Snapshot("x").Alarms {
			codes[string(a.Database)+"/"+a.Code]++
		}
		t.Fatalf("the collection alarm is gone from status after the retries (%d); alarms %v", n, codes)
	}
	if n := alarms(st, string(c5.AlarmOpenFailed)); n != 1 {
		t.Fatalf("%d store-open-failed alarms", n)
	}
}

// D6's B3 on #663 (section 1.9 item 1, F7): a sensor database's startup
// that never returns does not hold the node's start. Start returns while
// the startup is still stuck, at most 2 s after the startup was entered,
// every collecting stream commits, and the manager's first step has not
// ended. Controls (P4-NODE-FLK): the first step back in Start, which fails
// as held; and Start waiting up to 5 s for the first step, which fails as
// a wait on the startup.
//
// The 2 s are counted from the startup's entry, not from Start's call
// (P4-NODE-FLK). The sensor databases open only after every other database
// has, so a Start that waits on the stuck startup goes on past its entry,
// and one that does not returns with no more than its status write left.
// The whole of Start, which a loaded runner slows, took 2.1 s and 4.8 s
// with no stuck startup on the hosted Windows runner (the control Start in
// jobs 133676712307 and 133698551724), over the 2 s this test counted from
// Start's call. A failure says which it was: held until the startup was
// let go; slow, only when the startup was never entered after 32 s; or
// returned more than 2 s after the startup was entered. Every cleanup is registered
// before the timed wait, so a failure in it still lets the startup go and
// closes the runtime.
func TestSensorStartupStuckDoesNotHoldStart(t *testing.T) {
	control := newRig(t)
	from := time.Now()
	cr, err := node.Start(bg, control.c, control.options(node.SensorSeams{}))
	plain := time.Since(from)
	if err != nil {
		t.Fatal(err)
	}
	cr.Close()

	g := newRig(t)
	stuck := newGate()
	type started struct {
		r    *node.Runtime
		err  error
		took time.Duration
		at   time.Time
	}
	done := make(chan started, 1)
	from = time.Now()
	go func() {
		r, err := node.Start(bg, g.c, g.options(node.SensorSeams{Startup: func(ctx context.Context, env c5.StartupEnv, p c5.StartupPolicy) c5.Report {
			stuck.wait()
			return c5.RunStartup(ctx, env, p)
		}}))
		done <- started{r, err, time.Since(from), time.Now()}
	}()
	// Cleanups run last first: the gate opens, then Start's return is
	// awaited and the runtime closed, so the manager stops within its bound.
	var s started
	got := false
	t.Cleanup(func() {
		if !got {
			s, got = <-done, true
		}
		if s.r != nil {
			s.r.Close()
		}
	})
	t.Cleanup(stuck.open)
	select {
	case s = <-done:
		got = true
	case <-time.After(32 * time.Second):
		entered, in := "had not been entered", false
		select {
		case <-stuck.in:
			entered, in = "was entered "+stuck.at.Sub(from).String()+" after Start began", true
		default:
		}
		stuck.open()
		released := time.Since(from)
		select {
		case s = <-done:
			got = true
		case <-time.After(30 * time.Second):
			got = true // nothing to close; the cleanup does not wait on
			t.Fatalf("Start did not return within 32 s with the startup stuck, nor within 30 s after it was let go; the startup %s; the control Start took %s", entered, plain)
		}
		// Slow only when the startup was never entered (D6's N1 on #728):
		// once it was, Start went on past its entry, so it was held, or
		// waited on it for a time and then had more to do.
		which := "slow"
		switch {
		case in && s.took-released < 2*time.Second:
			which = "held by the stuck startup"
		case in:
			which = "held by the stuck startup, or waiting on it, with more than 2 s of work after it was let go"
		}
		t.Fatalf("Start did not return within 32 s with the startup stuck: it was %s; it returned %s after the startup was let go; the startup %s; the control Start took %s", which, s.took-released, entered, plain)
	}
	if s.err != nil {
		t.Fatal(s.err)
	}
	r := s.r
	stuck.entered(t, "the sensor database's startup")
	after := s.at.Sub(stuck.at)
	t.Logf("Start took %s with the startup stuck, and returned %s after the startup was entered; the control Start took %s; %s", s.took, after, plain, r.StartLine())
	if after > 2*time.Second {
		t.Fatalf("Start returned %s after the stuck startup was entered, with the startup still stuck: it waited on the startup for a time; it took %s, and the control Start %s; %s", after, s.took, plain, r.StartLine())
	}
	collectingHeld(t, r, stuck, "the sensor database's startup")
	select {
	case <-r.SensorFirstStep():
		t.Fatal("the first step ended while its startup is held")
	default:
	}
}

// D6's C1 on #663: the sensor-unreachable timer counts from the node's
// start, however late the intake starts (D4-73; D1's ruling 6852845352).
// The network database fails its first open, so the intake starts at a
// tick 40 s after the node's start. 60 s after the start, and 20 s after
// the intake's, with no heartbeat, the alarm stands. Control: the origin
// moved to the intake's start (D6's probe and its mutant X1).
func TestSensorUnreachableFromNodeStart(t *testing.T) {
	g := newRig(t)
	var opens atomic.Int32
	r, st := g.start(node.SensorSeams{Startup: failFirstRead(&opens)})
	defer r.Close()
	if err := serveSensor(r, bytes.NewReader(nil)); err == nil {
		t.Fatal("the intake started at the first step")
	}
	g.advance(40 * time.Second)
	r.Tick(bg)
	eventually(t, "the intake started at the tick", func() bool { return serveSensor(r, bytes.NewReader(nil)) == nil })
	if n := alarms(st, node.AlarmSensorUnreachable); n != 0 {
		t.Fatalf("40 s after the start: %d sensor-unreachable alarms", n)
	}
	g.advance(20 * time.Second)
	r.Tick(bg)
	if err := r.WaitSensorStep(bg); err != nil { // Tick does not wait for the manager (F3)
		t.Fatal(err)
	}
	if n := alarms(st, node.AlarmSensorUnreachable); n != 1 {
		t.Fatalf("60 s after the start, 20 s after the intake's: %d sensor-unreachable alarms", n)
	}
}
