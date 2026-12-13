package node

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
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
	var head string
	o := timedOut(t, seams, func(g *retentionRig, s *Scheduler, h *heldRun) map[string]string {
		// A record committed first, so that the head is above 0.
		if err := serveSensor(s.rt, sensorChannel(t, relayFlow(2))); err != nil {
			t.Fatal(err)
		}
		head = headBefore(t, s)
		return lockTimeout(block, entered, release)(g, s, h)
	})
	keptUnderHoldTimeout(t, o)
	if o.details["after_seq"] != head || head == "0" {
		t.Fatalf("after_seq %s; want the head read before the call, %s, above 0 (D6's N9 on #887)", o.details["after_seq"], head)
	}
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
// timeout committed before a restart, and judged after it, alerts under
// hold-timeout. Control: a node that takes the cause from its live state,
// which a record committed by another path, as this one is, never filled,
// so the session alerts under its asset's own key. The restart is not what
// the control fails on: the detector may take the session at its commit,
// before the restart, and its checkpoint keeps the cause (D6's N3 on
// #887).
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
		r.Close() // after the commit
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

// handedOver commits d as run r-1's collection.run, lets the detector
// judge its session, and returns its own-session-unseen alerts.
func handedOver(t *testing.T, d map[string]string) []*netobs.Alert {
	t.Helper()
	c, dir := holdConfig(t)
	r, _, _ := start(t, c, dir)
	defer r.Close()
	s := newScheduler(t, r, &fakeCollector{})
	if !s.health(bg, HealthCollectionRun, c.Schedule[0], "r-1", okInvocation, d) {
		t.Fatal("collection.run not stored")
	}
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

// TestNodeSessionMarksCause, D6's B2 on #887: the marks sessionDetails
// writes from a Result's Released reach the detector as the session's
// cause. A run released skewed has collection.run skewed: true and its
// own-session-unseen under clock-skew; one released with the link broken
// has backlog: true and it under sensor-records-late; one released with
// neither has no mark, under the relay. The node's tests run the 0.1 link,
// on which no skew or break stands, so Released is given here; the link's
// half (Released.Skewed and Released.Backlog from a real Result) is
// sensorlink's TestBrokenAtResult and TestWouldTieCappedWindow. Control:
// sessionDetails without each mark, under which the alert comes under the
// relay's own key.
func TestNodeSessionMarksCause(t *testing.T) {
	st, _ := time.Parse(time.RFC3339Nano, ownSession.StartedAt)
	en, _ := time.Parse(time.RFC3339Nano, ownSession.EndedAt)
	details := func(rel sensorlink.Released) map[string]string {
		return sessionDetails(sensorlink.HoldRun{RequestID: "r-1", Endpoint: netip.MustParseAddrPort("127.0.0.1:2323"), L4: "tcp"},
			sensorlink.Session{InvocationID: okInvocation, StartedAt: st, EndedAt: en, Connected: true}, rel)
	}
	for _, tc := range []struct {
		mark, cause string
		rel         sensorlink.Released
	}{
		{"skewed", netobs.AggregateClockSkew, sensorlink.Released{Skewed: true}},
		{"backlog", netobs.AggregateRecordsLate, sensorlink.Released{Backlog: true}},
	} {
		t.Run(tc.mark, func(t *testing.T) {
			d := details(tc.rel)
			if d[tc.mark] != "true" {
				t.Fatalf("collection.run %v; want %s: true", d, tc.mark)
			}
			if got := handedOver(t, d); len(got) != 1 || got[0].AssetID != tc.cause || !slices.Contains(got[0].Assets, relayID) {
				t.Fatalf("own-session-unseen %+v; want one under %s naming %s", got, tc.cause, relayID)
			}
			t.Run("control: the mark not written", func(t *testing.T) {
				sessionDrop = tc.mark
				t.Cleanup(func() { sessionDrop = "" })
				if got := handedOver(t, details(tc.rel)); len(got) != 1 || got[0].AssetID != relayID {
					t.Fatalf("own-session-unseen %+v; the control should alert under %s", got, relayID)
				}
			})
		})
	}
	t.Run("neither", func(t *testing.T) {
		d := details(sensorlink.Released{})
		if _, ok := d["skewed"]; ok || d["backlog"] != "" {
			t.Fatalf("collection.run %v; want no mark", d)
		}
		if got := handedOver(t, d); len(got) != 1 || got[0].AssetID != relayID {
			t.Fatalf("own-session-unseen %+v; want one under %s", got, relayID)
		}
	})
}

// headBefore is the observation stream's head as resultHold reads it
// before the call.
func headBefore(t *testing.T, s *Scheduler) string {
	t.Helper()
	db := s.rt.Store(s.rt.sensor.Load().stream)
	seq, err := db.LastCommitted(bg, s.rt.sensor.Load().stream)
	if err != nil {
		t.Fatal(err)
	}
	return strconv.FormatUint(uint64(seq), 10)
}

// TestResultErrorWritesNoSession, D6's N9 on #887: only a Result that
// times out keeps the session. One that fails otherwise writes no session:
// collection.run carries none, runs_session_missing is 1 and no
// own-session-unseen is raised. Here the node reads the head, the Result
// waits for the link's lock behind a held network commit, and the call's
// context ends before it has the lock, well within HoldLockWait, so the
// link's own head read fails (head_unread). Control: a node that keeps the
// session on any error.
func TestResultErrorWritesNoSession(t *testing.T) {
	run := func(t *testing.T) heldOutcome {
		seams, block, entered, release := blockSeams()
		return timedOut(t, seams, func(g *retentionRig, s *Scheduler, h *heldRun) map[string]string {
			r := s.rt
			block.Store(true)
			served := make(chan error, 1)
			go func() { served <- serveSensor(r, sensorChannel(g.t, relayFlow(3))) }()
			<-entered
			ctx, cancel := context.WithCancel(bg)
			defer cancel()
			got := make(chan map[string]string, 1)
			go func() { got <- s.resultHold(ctx, h, okInvocation, ownSession) }()
			waitFor(t, "the node's head read", func() bool {
				r.intake.mu.Lock()
				defer r.intake.mu.Unlock()
				_, ok := r.intake.inflight[h.run.RequestID]
				return ok
			})
			cancel()
			block.Store(false)
			release()
			d := <-got
			if err := <-served; err != nil {
				g.t.Fatal(err)
			}
			return d
		})
	}
	o := run(t)
	if sn := o.st.Snapshot("x").Sensor; o.details != nil || len(o.unseen) != 0 || sn == nil || sn.SessionMissing != 1 || sn.ResultTimeouts != 0 || sn.Hold.HeadUnread != 1 {
		t.Fatalf("session %v, %d own-session-unseen, status %+v; want none, runs_session_missing 1 and no timeout", o.details, len(o.unseen), sn)
	}
	t.Run("control: the session kept on any error", func(t *testing.T) {
		sessionDrop = "timeoutOnly"
		t.Cleanup(func() { sessionDrop = "" })
		if o := run(t); o.details == nil {
			t.Fatal("the control wrote no session")
		}
	})
}

// TestResyncStatus, D6's N6 on #887: status shows the link's resync
// totals, bounds included, once a run has them, and none before. The
// node's tests run the 0.1 link, on which no resync record is stored, so
// the copy is pinned here and the counting in sensorlink's
// TestResyncStoredCountedTied.
func TestResyncStatus(t *testing.T) {
	if rs := resyncStatus(sensorlink.ResyncStats{}); rs != nil {
		t.Fatalf("before any resync record: %+v", rs)
	}
	in := sensorlink.ResyncStats{RunID: sensorRun, Stored: 3, Budget: 1, StoredBound: true, BudgetBound: true, Overflow: 2}
	if rs := resyncStatus(in); rs == nil || *rs != in {
		t.Fatalf("status %+v, want %+v", rs, in)
	}
}
