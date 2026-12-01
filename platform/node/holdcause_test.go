package node

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/platform/sensorlink"
)

// The node fills netdetect.Session's cause (P4-4-INT-D5b; G4 §6.2; C13
// 0.2 T-12 and CH-47 as C13 0.4 §4.5 reads them), desk only: the test
// source on the 0.1 path and the test clock; no sensor and no device.

// heldOutcome is what a run whose Result timed out shows once its session
// is judged and its flow has given way at its deadline.
type heldOutcome struct {
	details map[string]string
	unseen  []*netobs.Alert // own-session-unseen
	outside []*netobs.Alert // own-session-outside-record
	st      *Status
	r       *Runtime
}

// timedOut dispatches the schedule's run, has the sensor send its own
// flow, which the hold keeps, and calls the Result through fail, which
// makes it time out. The details returned are committed as the run's
// collection.run, a flow far past the session's end moves the detector's
// clock so that it judges the session, and the run's deadline releases
// its flow untied.
func timedOut(t *testing.T, seams SensorSeams, fail func(g *retentionRig, s *Scheduler, h *heldRun) map[string]string) heldOutcome {
	t.Helper()
	c, _ := holdConfig(t)
	g := &retentionRig{t: t, c: c, wall: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), mono: time.Minute}
	r, st := startClocked(t, g, seams)
	t.Cleanup(func() { _ = r.Close() })
	s := newScheduler(t, r, &fakeCollector{})
	h := s.dispatchHold(bg, c.Schedule[0], s.newID())
	if h == nil {
		t.Fatal("the hold doesn't watch the run")
	}
	if err := serveSensor(r, sensorChannel(t, ownFlow(1))); err != nil {
		t.Fatal(err)
	}
	d := fail(g, s, h)
	if d != nil && !s.health(bg, HealthCollectionRun, c.Schedule[0], h.run.RequestID, okInvocation, d) {
		t.Fatal("collection.run not stored")
	}
	s.recordedRun(bg, h)
	if err := serveSensor(r, sensorChannel(t, relayFlow(4))); err != nil {
		t.Fatalf("the sensor's work stopped: %v", err)
	}
	g.advance(sensorlink.HoldRunLimit + netobs.DefaultTieGraceS*time.Second + time.Second)
	tick(t, r)
	tick(t, r)
	out := heldOutcome{details: d, st: st, r: r}
	for _, a := range committedAlerts(t, r) {
		switch a.alert.Rule {
		case netobs.RuleOwnSessionUnseen:
			out.unseen = append(out.unseen, a.alert)
		case netobs.RuleOwnSessionOutsideRecord:
			out.outside = append(out.outside, a.alert)
		}
	}
	return out
}

// lockTimeout is a Result that does not have the link's lock within
// HoldLockWait: the read loop is held in a network commit (block).
func lockTimeout(block *atomic.Bool, entered <-chan struct{}, release func()) func(*retentionRig, *Scheduler, *heldRun) map[string]string {
	return func(g *retentionRig, s *Scheduler, h *heldRun) map[string]string {
		r := s.rt
		block.Store(true)
		served := make(chan error, 1)
		go func() { served <- serveSensor(r, sensorChannel(g.t, relayFlow(3))) }()
		<-entered
		go func() { time.Sleep(3 * sensorlink.HoldLockWait); release() }() // so a control ends
		d := s.resultHold(bg, h, okInvocation, ownSession)
		block.Store(false)
		release()
		if err := <-served; err != nil {
			g.t.Fatal(err)
		}
		return d
	}
}

// blockSeams are the seams of lockTimeout: an append that waits on gate
// while block is set.
func blockSeams() (SensorSeams, *atomic.Bool, <-chan struct{}, func()) {
	var block atomic.Bool
	gate, entered := make(chan struct{}), make(chan struct{})
	var once sync.Once
	release := sync.OnceFunc(func() { close(gate) })
	return SensorSeams{Append: func(context.Context) {
		if block.Load() {
			once.Do(func() { close(entered) })
			<-gate
		}
	}}, &block, entered, release
}

// keptUnderHoldTimeout checks the outcome of a timed-out run whose session
// is kept: collection.run carries hold: timeout, the session is judged
// under hold-timeout naming its asset, its flow keeps its own key, and
// result_timeouts and network-session-not-tied show it, with no
// sensor-failed.
func keptUnderHoldTimeout(t *testing.T, o heldOutcome) {
	t.Helper()
	if o.details["hold"] != "timeout" || o.details["after_seq"] == "" {
		t.Fatalf("collection.run's session %v; want it kept with hold: timeout", o.details)
	}
	if len(o.unseen) != 1 || o.unseen[0].AssetID != netobs.AggregateHoldTimeout || !slices.Contains(o.unseen[0].Assets, relayID) {
		t.Fatalf("own-session-unseen %+v; want one under hold-timeout naming %s", o.unseen, relayID)
	}
	if len(o.outside) != 1 || o.outside[0].AssetID != relayID {
		t.Fatalf("own-session-outside-record %+v; want the run's flow under its own key %s", o.outside, relayID)
	}
	sn := o.st.Snapshot("x").Sensor
	if sn == nil || sn.ResultTimeouts != 1 || countAlarms(o.st, AlarmNetworkSessionNotTied) != 1 ||
		countAlarms(o.st, AlarmSensorFailed) != 0 || o.r.sensorFailed.Load() {
		t.Fatalf("status %+v, %d not-tied, %d sensor-failed", sn, countAlarms(o.st, AlarmNetworkSessionNotTied), countAlarms(o.st, AlarmSensorFailed))
	}
}

// TestResultTimeoutKeepsSession (P4-4-F27's F4 row; section 1.9 item 4):
// a Result that does not have the link's lock within HoldLockWait keeps
// the session. collection.run carries its facts with hold: timeout, the
// detector judges it, and its own-session-unseen comes under hold-timeout
// naming the relay; the run's flow commits untied at its deadline and
// alerts under its own key. Control: a node that writes no session for
// the timed-out Result, as the first text had it, which raises no
// own-session-unseen.
func TestResultTimeoutKeepsSession(t *testing.T) {
	seams, block, entered, release := blockSeams()
	keptUnderHoldTimeout(t, timedOut(t, seams, lockTimeout(block, entered, release)))
	t.Run("control: the session dropped", func(t *testing.T) {
		timeoutDropsSession = true
		t.Cleanup(func() { timeoutDropsSession = false })
		seams, block, entered, release := blockSeams()
		if o := timedOut(t, seams, lockTimeout(block, entered, release)); o.details != nil || len(o.unseen) != 0 {
			t.Fatalf("the control kept the session: %v, %d own-session-unseen", o.details, len(o.unseen))
		}
	})
}

// TestSchedulerPanicTakenAsTimeout, C13's T-12 (section 1.9 item 9; D1's
// ruling 3 in 6840581561 on #645): a panic in the intake hold's save of
// the release, while the session's tie is made, is recovered and taken as
// a timeout. collection.run carries hold: timeout, the session is judged
// and its own-session-unseen comes under hold-timeout, its flow keeps its
// own key, result_timeouts rises and network-session-not-tied is raised;
// sensor-failed is not raised and the sensor's work goes on (a later
// connection is served). Control: a node that drops the session on a
// recovered panic, which raises no own-session-unseen.
func TestSchedulerPanicTakenAsTimeout(t *testing.T) {
	run := func(t *testing.T) heldOutcome {
		var boom atomic.Bool
		seams := SensorSeams{SaveIntake: func() {
			if boom.Load() {
				panic("node test: a fault in the release's save")
			}
		}}
		return timedOut(t, seams, func(_ *retentionRig, s *Scheduler, h *heldRun) map[string]string {
			boom.Store(true)
			defer boom.Store(false)
			return s.resultHold(bg, h, okInvocation, ownSession)
		})
	}
	keptUnderHoldTimeout(t, run(t))
	t.Run("control: the session dropped on a recovered panic", func(t *testing.T) {
		timeoutDropsSession = true
		t.Cleanup(func() { timeoutDropsSession = false })
		if o := run(t); len(o.unseen) != 0 {
			t.Fatalf("the control raised %d own-session-unseen", len(o.unseen))
		}
	})
}

// TestNodeFillsHoldTimeoutCause (D1's ruling item 1 on #719; G4 §6.2):
// the node reads the session's cause from its committed collection.run
// alone, in the order hold-timeout, then sensor-records-late, then
// clock-skew, and hands it to the detector. A collection.run with hold:
// timeout committed before a restart, and handed over after it, alerts
// under hold-timeout. Control: a node that takes the cause from its live
// state, which a restart empties and which a record committed by another
// path never filled, so the session alerts under its asset's own key.
func TestNodeFillsHoldTimeoutCause(t *testing.T) {
	t.Run("the order", func(t *testing.T) {
		for _, tc := range []struct {
			d    map[string]string
			want string
		}{
			{map[string]string{}, ""},
			{map[string]string{"skewed": "true"}, netobs.AggregateClockSkew},
			{map[string]string{"backlog": "true", "skewed": "true"}, netobs.AggregateRecordsLate},
			{map[string]string{"hold": "timeout", "backlog": "true", "skewed": "true"}, netobs.AggregateHoldTimeout},
			{map[string]string{"hold": "timeout"}, netobs.AggregateHoldTimeout},
			{map[string]string{"backlog": "false", "skewed": "false"}, ""},
		} {
			if got, err := sessionCause(tc.d); err != nil || got != tc.want {
				t.Errorf("%v: cause %q, %v; want %q", tc.d, got, err, tc.want)
			}
		}
		for _, d := range []map[string]string{{"hold": "late"}, {"hold": ""}, {"skewed": "yes"}, {"backlog": ""}} {
			if _, err := sessionCause(d); err == nil {
				t.Errorf("%v: a malformed mark was read", d)
			}
		}
	})
	run := func(t *testing.T) []*netobs.Alert {
		c, dir := holdConfig(t)
		r, _, _ := start(t, c, dir)
		s := newScheduler(t, r, &fakeCollector{})
		d := map[string]string{"endpoint": "127.0.0.1:2323", "l4": "tcp", "started_at": "2026-10-24T09:15:00Z",
			"ended_at": "2026-10-24T09:15:01.8Z", "connected": "true", "open_flow": "false", "after_seq": "0", "hold": "timeout"}
		if !s.health(bg, HealthCollectionRun, c.Schedule[0], "r-1", okInvocation, d) {
			t.Fatal("collection.run not stored")
		}
		r.Close() // between the commit and the hand-over
		r, _, _ = start(t, c, dir)
		defer r.Close()
		if err := serveSensor(r, sensorChannel(t, relayFlow(1))); err != nil {
			t.Fatal(err)
		}
		tick(t, r)
		tick(t, r)
		var out []*netobs.Alert
		for _, a := range committedAlerts(t, r) {
			if a.alert.Rule == netobs.RuleOwnSessionUnseen {
				out = append(out, a.alert)
			}
		}
		return out
	}
	if got := run(t); len(got) != 1 || got[0].AssetID != netobs.AggregateHoldTimeout || !slices.Contains(got[0].Assets, relayID) {
		t.Fatalf("own-session-unseen %+v; want one under hold-timeout naming %s", got, relayID)
	}
	t.Run("control: the cause from live state", func(t *testing.T) {
		causeFromLive = true
		t.Cleanup(func() { causeFromLive = false })
		if got := run(t); len(got) != 1 || got[0].AssetID != relayID {
			t.Fatalf("own-session-unseen %+v; the control should alert under %s", got, relayID)
		}
	})
}
