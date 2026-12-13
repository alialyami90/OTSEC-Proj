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
	"sync/atomic"
	"testing"
	"time"

	"otsec.local/otsec/contracts/asset"
	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/platform/node/nodeconfigtest"
	"otsec.local/otsec/platform/sensorlink"
)

// P4-4-DE PR 6d (D4-141): the drop counts' rate and their hold in
// sensorrun.json, the held events past the platform ceiling, and the
// poison record, on the node. Not wired (F-027's gate): the test hands the
// node the sensor's Health as SensorSeams.Health, which PR 8 replaces.
// Desk only: no sensor and no device.

// lateSink is the Health's sink before the node starts: it refuses, so
// what the run file holds waits, and once bound it is the node's.
type lateSink struct{ r atomic.Pointer[Runtime] }

func (s *lateSink) WriteHealth(ctx context.Context, typ string, d map[string]string) error {
	r := s.r.Load()
	if r == nil {
		return errors.New("test: the node has not started")
	}
	return r.SensorHealthSink().WriteHealth(ctx, typ, d)
}

// noAppender is the stub link's store: the link made here only applies the
// run file at the start, and never serves a connection.
type noAppender struct{}

var errNoAppend = errors.New("test: the stub link stores nothing")

func (noAppender) Append(context.Context, c5.Record) (c5.Receipt, error) { return nil, errNoAppend }
func (noAppender) AppendBatch(context.Context, []c5.Record) ([]c5.Receipt, error) {
	return nil, errNoAppend
}
func (noAppender) LastCommitted(context.Context) (uint64, error) { return 0, nil }

// heldFile is the sensor's sensorrun.json and the Health over it that a
// test hands the node, made again before each start and applied by
// RunFile.Start with a cursor kept in memory across starts, as PR 8's
// wiring will. noFile is the control "held in memory only": a Health with
// no run file.
type heldFile struct {
	t      *testing.T
	path   string
	cs     *memCursor
	pins   *memPinStore
	mono   func() time.Duration
	now    func() time.Time
	noFile bool
	sink   *lateSink
	h      *sensorlink.Health
}

func newHeldFile(t *testing.T, dir string, mono func() time.Duration, now func() time.Time) *heldFile {
	return &heldFile{t: t, path: filepath.Join(dir, "sensorrun.json"), cs: &memCursor{}, pins: &memPinStore{m: map[uint64]string{}}, mono: mono, now: now}
}

// realClocks are the node's clocks when a test gives it none.
func realClocks() (func() time.Duration, func() time.Time) {
	start := time.Now()
	return func() time.Duration { return time.Since(start) + time.Minute }, func() time.Time { return time.Now().UTC() }
}

// make makes the Health for the next start and applies its run file.
func (f *heldFile) make() *sensorlink.Health {
	f.t.Helper()
	var file *sensorlink.RunFile
	if !f.noFile {
		file = sensorlink.OpenRunFile(f.path)
	}
	f.sink = &lateSink{}
	f.h = sensorlink.NewHealth(sensorlink.HealthConfig{SensorID: sensorID, Sink: f.sink, Monotonic: f.mono, Now: f.now,
		Raise: func(string, string) {}, File: file})
	l, err := sensorlink.New(sensorlink.Config{NodeID: "site-a-node1", SensorID: sensorID, EvidenceClass: asset.Simulated, OutageHours: 1,
		ObservationQuota: 64 << 20, Stream: NetObservationStream(sensorID)}, sensorlink.Options{Store: noAppender{}, Monotonic: f.mono, Now: f.now,
		Received: func() event.Received {
			return event.Received{UTC: "2026-11-01T00:00:00.000001Z", ResolutionNS: 1000, Clock: event.Clock{Sync: event.SyncSynchronized}}
		},
		Cursor: f.cs, Pins: f.pins, Raise: func(string, string) {}, Health: f.h})
	if err != nil {
		f.t.Fatal(err)
	}
	if file != nil {
		if err := file.Start(bg, l); err != nil {
			f.t.Fatalf("the run file's start: %v", err)
		}
		// The sensor database's first cursor, as enrolment saves it, so
		// the next start can compare the file with it (section 1.1).
		if err := file.SaveFirstCursor(bg, l); err != nil {
			f.t.Fatal(err)
		}
	}
	return f.h
}

// bind gives the Health's sink the started node.
func (f *heldFile) bind(r *Runtime) { f.sink.r.Store(r) }

// TestSensorDropRate (section 1.9 item 5; D3's N5 on #847; D4-141): a
// sensor that drives drops of both classes in every minute of an hour, on
// the test clock, gets exactly 6 intake.drop-counted events for each class
// in it, 12 in all, the first at once. The alert class's drops are counted
// through the hook the detector calls, not by a store that refused alerts.
// Control: dropEveryMinute, the one-minute interval of main before this
// PR, which writes 60 of each.
func TestSensorDropRate(t *testing.T) {
	withControl(t, "dropEveryMinute", &dropEveryMinute, func() error {
		g := newRetentionRig(t)
		r, st := g.start()
		defer r.Close()
		seq, key := 0, string(netobs.RuleNodeAddressSpoofed)+"."+relayID
		for range 60 {
			// The unresolved budget refills by about three records a
			// minute, so six flows drop at least one.
			before := r.sensor.Load().link.Stats().Dropped[sensorlink.DropUnresolvedBudget]
			var recs []any
			for range 6 {
				seq++
				recs = append(recs, sensorFlow(seq, sensorID))
			}
			if err := serveSensor(r, sensorChannel(t, recs...)); err != nil {
				t.Fatal(err)
			}
			if r.sensor.Load().link.Stats().Dropped[sensorlink.DropUnresolvedBudget] == before {
				t.Fatal("no observation dropped in the minute")
			}
			r.alertDropped(sensorlink.DropClassFull, key)
			sensorStep(t, r)
			g.advance(time.Minute)
		}
		n := map[string]int{}
		for _, d := range dropEvents(t, r) {
			n[d["class"]]++
		}
		obs, alerts := n[string(c5.ClassNetworkObservation)], n[string(c5.ClassNetworkAlert)]
		if obs != 6 || alerts != 6 {
			return fmt.Errorf("in the hour: %d observation-class and %d alert-class events, want 6 each", obs, alerts)
		}
		if s := st.Snapshot("x").Sensor; s.AlertsDropped[sensorlink.DropClassFull] != 60 || s.Dropped[sensorlink.DropUnresolvedBudget] < 60 {
			t.Fatalf("status %+v: the drops were not driven", s)
		}
		return nil
	})
}

// TestSensorDropCountsHeldAcrossCrash (section 1.9 item 5; D4-141): with
// the sensor's run file, the drop counts of both classes are held in
// sensorrun.json once a minute between their events, so a crash loses at
// most the last minute: after a crash 90 s after the only event, the start
// shows the counts the file held at 60 s, above the event's. Control:
// heldDropsIgnored, the start taking the last event's counts only, which
// loses everything since it; and the counts held in memory only (a Health
// with no run file), which a crash loses.
func TestSensorDropCountsHeldAcrossCrash(t *testing.T) {
	var inMemory bool
	check := func() error {
		g := newRetentionRig(t)
		hf := newHeldFile(t, t.TempDir(), g.monoNow, g.now)
		hf.noFile = inMemory
		start := func() (*Runtime, *Status) {
			h := hf.make()
			r, st := startClocked(t, g, SensorSeams{Health: h})
			hf.bind(r)
			return r, st
		}
		r, st := start()
		seq, key := 0, string(netobs.RuleNodeAddressSpoofed)+"."+relayID
		drop := func(n int) {
			for range n {
				seq++
				if err := serveSensor(r, sensorChannel(t, sensorFlow(seq, sensorID))); err != nil {
					t.Fatal(err)
				}
				r.alertDropped(sensorlink.DropClassFull, key)
			}
			sensorStep(t, r)
		}
		drop(2) // written at once
		g.advance(time.Minute)
		drop(3) // within the interval: no event; the file's minute: held
		held := st.Snapshot("x").Sensor
		g.advance(30 * time.Second)
		drop(4) // inside the file's minute: in memory only
		if n := len(dropEvents(t, r)); n != 2 {
			t.Fatalf("%d drop-count events before the crash, want one for each class", n)
		}
		crash(r)
		r, st = start()
		defer r.Close()
		s := st.Snapshot("x").Sensor
		if s.Dropped[sensorlink.DropUnresolvedBudget] != held.Dropped[sensorlink.DropUnresolvedBudget] ||
			s.AlertsDropped[sensorlink.DropClassFull] != held.AlertsDropped[sensorlink.DropClassFull] || !s.DropsSince.Equal(held.DropsSince) {
			return fmt.Errorf("after the crash: observations %v, alerts %v, since %s; the file held %v, %v, since %s",
				s.Dropped, s.AlertsDropped, s.DropsSince, held.Dropped, held.AlertsDropped, held.DropsSince)
		}
		if s.AlertsDropped[sensorlink.DropClassFull] != 5 {
			t.Fatalf("alert drops %v, want the 5 of the first minute and a half", s.AlertsDropped)
		}
		return nil
	}
	withControl(t, "heldDropsIgnored", &heldDropsIgnored, check)
	withControl(t, "counts held in memory only", &inMemory, check)
}

// TestHeldEventsSurviveRestart (section 1.9 item 5; D3's N2 on #676; D5's
// N4 on #847): past the platform ceiling, the network database's store
// alarm and mode change, sensor.revocation-applied and time.node-stepped
// are held in sensorrun.json, not written; after a restart with room they
// are each written once, and a further restart writes none of them again.
// The events come from their own call sites: an owed revocation whose
// applied_at is an hour ahead (owedInFuture's), the network database's
// open at the start, and a quota warning through Tick's queue. Control:
// the Health with no run file, held in memory only, which loses them at
// the restart.
func TestHeldEventsSurviveRestart(t *testing.T) {
	check := func(noFile bool) error {
		e := newEnrolNode(t, nil)
		on := auditOff(e.r)
		e.revoke(revokeDec(41, "1", testPin("a")))
		on()
		used, err := e.r.Store(HealthStream).ClassBytes(bg, c5.ClassPlatform)
		if err != nil {
			t.Fatal(err)
		}
		col, _ := parse(t, e.nc).PlatformFloor()
		e.r.Close()
		path := filepath.Join(e.nc.Store.Dir, SensorsFileName)
		f := e.fileState(t)
		f.OwedRevoked[0].AppliedAt = time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05.000000Z")
		b, err := json.MarshalIndent(f, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		mono, now := realClocks()
		hf := newHeldFile(t, e.dir, mono, now)
		hf.noFile = noFile
		start := func() {
			e.seams.Health = hf.make()
			c := parse(t, e.nc)
			e.r, e.st = startSeams(t, c, e.dir, e.seams)
			hf.bind(e.r)
			heldManager(e.r, func() { e.r.smgr.linkKey = e.key })
			sensorStep(t, e.r)
			e.steps(t, 2)
		}
		modes := func() (n int) {
			for _, h := range healthOf(t, e.r, c5.HealthModeChanged) {
				if h.Details["database"] == string(NetworkDB) {
					m, err := strconv.Atoi(h.Details["merged"])
					if err != nil {
						m = 1
					}
					n += m
				}
			}
			return n
		}
		quota := e.nc.Store.Quotas["platform"]
		e.nc.Store.Quotas["platform"] = used + col + 1 // nothing of the sensor's fits beneath it
		start()
		base := modes() // the first life's, written without the Health
		e.r.storeAlarm(NetworkDB, c5.Alarm{Code: c5.AlarmQuotaWarning, Class: c5.ClassNetworkObservation})
		e.r.Tick(bg)
		types := []string{eventNodeStepped, sensorlink.EventRevocationApplied, c5.AlarmQuotaWarning.HealthType()}
		for _, typ := range types {
			if n := len(healthOf(t, e.r, typ)); n != 0 {
				t.Fatalf("%s written past the ceiling: %d", typ, n)
			}
		}
		if n := modes() - base; n != 0 {
			t.Fatalf("%d network mode changes written past the ceiling", n)
		}
		if recs := e.recordsOf(t, audit.ActionSensorRevoked); len(recs) != 1 {
			t.Fatalf("%d sensor.revoked records, want the owed one", len(recs))
		}
		e.r.Close()
		e.nc.Store.Quotas["platform"] = quota // room again
		start()
		for _, typ := range types {
			if n := len(healthOf(t, e.r, typ)); n != 1 {
				return fmt.Errorf("after the restart with room: %d %s, want 1", n, typ)
			}
		}
		if n := modes() - base; n != 2 {
			return fmt.Errorf("after the restart with room: %d network mode changes, want the held one and this start's", n)
		}
		e.r.Close()
		start()
		defer e.r.Close()
		for _, typ := range types {
			if n := len(healthOf(t, e.r, typ)); n != 1 {
				return fmt.Errorf("after a second restart: %d %s, want 1", n, typ)
			}
		}
		if n := modes() - base; n != 3 {
			return fmt.Errorf("after a second restart: %d network mode changes, want 3", n)
		}
		return nil
	}
	if err := check(false); err != nil {
		t.Fatal(err)
	}
	t.Run("control: held in memory only", func(t *testing.T) {
		if err := check(true); err == nil {
			t.Fatal("the control passed")
		} else {
			t.Logf("control held in memory only fails: %v", err)
		}
	})
}

// panicRestartLeg is TestSensorPanicContained's restart leg (section 1.9
// item 9): a detector step that panics on a stored observation writes its
// seq to the sensor's poison record; at the next start the detector counts
// that observation as refused and passes it, so the stored record cannot
// stop the sensor's work at every start. The seam panics on that
// observation in both node runs, as a stored record that crashes the step
// would. Control: poisonNotKept, under which the panic recurs.
func panicRestartLeg(t *testing.T) error {
	c, dir := schedConfig(t, func(nc *nodeconfigtest.Config) {
		sensorQuotas(nc)
		nc.NetworkSensor = sensorSection()
	})
	mono, now := realClocks()
	hf := newHeldFile(t, dir, mono, now)
	var cur atomic.Pointer[Runtime]
	var calls atomic.Int32
	var poisoned atomic.Uint64
	seams := SensorSeams{Observe: func() {
		// The first step can drive before Start returns: wait for it.
		r := cur.Load()
		for deadline := time.Now().Add(30 * time.Second); r == nil && time.Now().Before(deadline); r = cur.Load() {
			time.Sleep(time.Millisecond)
		}
		seq := r.smgr.observing.Load()
		if calls.Add(1) == 2 {
			poisoned.Store(seq)
		}
		if seq == poisoned.Load() {
			panic("node test: a fault in the detector's step on a stored observation")
		}
	}}
	start := func() (*Runtime, *Status) {
		seams.Health = hf.make()
		st := NewStatus(filepath.Join(dir, "status.json"), nil, nil)
		r, err := Start(bg, c, RuntimeOptions{Status: st, Group: c5.GroupOptions{MaxEvents: 10, MaxWait: 5 * time.Millisecond}, BusyTimeout: heldBusyTimeout, SensorSeams: seams})
		if err != nil {
			t.Fatal(err)
		}
		hf.bind(r)
		cur.Store(r)
		waitSensor(t, r)
		return r, st
	}
	r, st := start()
	if err := serveSensor(r, sensorChannel(t, relayFlow(1), relayFlow(2), relayFlow(3))); err != nil {
		t.Fatal(err)
	}
	select {
	case <-r.smgr.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the sensor manager did not stop within 10 s of the step's panic")
	}
	seq := poisoned.Load()
	if n := countAlarms(st, AlarmSensorFailed); n != 1 || seq == 0 {
		t.Fatalf("%d sensor-failed alarms, the panic at seq %d", n, seq)
	}
	// sensor-failed names the seq and what became of it (D3's N1 on #859).
	for _, a := range st.Snapshot("x").Alarms {
		if a.Code == AlarmSensorFailed && !strings.Contains(a.Detail, fmt.Sprintf("observation seq %d ", seq)) {
			t.Fatalf("sensor-failed does not name seq %d: %.300s", seq, a.Detail)
		}
	}
	r.Close()
	r, st = start()
	defer r.Close()
	var through uint64
	for deadline := time.Now().Add(30 * time.Second); ; {
		if n := countAlarms(st, AlarmSensorFailed); n != 0 {
			return fmt.Errorf("after the restart: %d sensor-failed alarms, the stored observation at seq %d taken again", n, seq)
		}
		heldManager(r, func() {
			if r.detector != nil {
				through = r.detector.d.Through()
			}
		})
		if through >= seq+1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the detector read to %d, not past seq %d, within 30 s", through, seq)
		}
		sensorStep(t, r)
	}
	sensorStep(t, r)
	d := st.Snapshot("x").Sensor.Detector
	if d == nil || d.RefusedBy[RefusedByDetector] != 1 || countAlarms(st, AlarmObservationRefused) != 1 {
		t.Fatalf("after the restart: detector status %+v, %d observation-refused alarms; want seq %d counted once as refused", d, countAlarms(st, AlarmObservationRefused), seq)
	}
	if p := hf.h.Poisoned(); !slices.Contains(p, seq) {
		t.Fatalf("the poison record %v, want %d", p, seq)
	}
	return nil
}

// TestRevocationOtherSensorKeepsID (D3's B2 and D6's B1 on #859): with the
// configured sensor's Health handed to the node, an owed revocation of
// another sensor (a lost sensor revoked after its replacement is
// configured) is applied, and its sensor.revocation-applied names that
// sensor and its pin, not the configured one. Control: otherSensorHeld,
// every event through the Health, which writes the configured sensor's ID
// over it.
func TestRevocationOtherSensorKeepsID(t *testing.T) {
	const other = "9a1f0c3e-2b4d-4e6f-8a9b-0c1d2e3f4a5b"
	withControl(t, "otherSensorHeld", &otherSensorHeld, func() error {
		nc, dir := enrolConfig(t, nil)
		e := &enrolNode{nc: nc, dir: dir, key: testLinkKey(t, nc.NodeID)}
		e.pin = e.key.Pin()
		mono, now := realClocks()
		hf := newHeldFile(t, dir, mono, now)
		e.seams.Health = hf.make()
		e.start(t)
		defer e.r.Close()
		hf.bind(e.r)
		d := revokeDec(41, "1", testPin("z"))
		d.Body.SensorID = other
		e.revoke(d)
		e.steps(t, 2)
		evs := healthOf(t, e.r, sensorlink.EventRevocationApplied)
		if len(evs) != 1 {
			t.Fatalf("%d sensor.revocation-applied events, want 1", len(evs))
		}
		if got := evs[0].Details["sensor_id"]; got != other || evs[0].Details["sensor_spki"] != testPin("z") {
			return fmt.Errorf("sensor.revocation-applied names sensor %s with pin %s; the revocation was of %s with pin %s",
				got, evs[0].Details["sensor_spki"], other, testPin("z"))
		}
		return nil
	})
}

// TestSensorDropCountsAfterCleanStop (D6's B2 on #859): a clean stop
// within the run file's minute writes the final intake.drop-counted events
// and leaves the file's older, lower counts; the next start shows the
// stop's counts, not the file's, so no drop leaves status and the next
// event does not count down. Control: heldDropsAnyTotal, the start taking
// the file's counts whatever their total (D6's M3: 5 and 3 where the
// event says 9 and 6).
func TestSensorDropCountsAfterCleanStop(t *testing.T) {
	withControl(t, "heldDropsAnyTotal", &heldDropsAnyTotal, func() error {
		g := newRetentionRig(t)
		hf := newHeldFile(t, t.TempDir(), g.monoNow, g.now)
		start := func() (*Runtime, *Status) {
			h := hf.make()
			r, st := startClocked(t, g, SensorSeams{Health: h})
			hf.bind(r)
			return r, st
		}
		r, st := start()
		seq, key := 0, string(netobs.RuleNodeAddressSpoofed)+"."+relayID
		drop := func(n int) {
			for range n {
				seq++
				if err := serveSensor(r, sensorChannel(t, sensorFlow(seq, sensorID))); err != nil {
					t.Fatal(err)
				}
				r.alertDropped(sensorlink.DropClassFull, key)
			}
			sensorStep(t, r)
		}
		drop(2) // written at once
		g.advance(time.Minute)
		drop(3) // the file's minute: held there
		g.advance(30 * time.Second)
		drop(4) // inside the file's minute: in memory, and the stop's event
		before := st.Snapshot("x").Sensor
		if before.AlertsDropped[sensorlink.DropClassFull] != 9 {
			t.Fatalf("alert drops %v before the stop, want 9", before.AlertsDropped)
		}
		r.Close()
		r, st = start()
		defer r.Close()
		s := st.Snapshot("x").Sensor
		if s.Dropped[sensorlink.DropUnresolvedBudget] != before.Dropped[sensorlink.DropUnresolvedBudget] ||
			s.AlertsDropped[sensorlink.DropClassFull] != before.AlertsDropped[sensorlink.DropClassFull] || !s.DropsSince.Equal(before.DropsSince) {
			return fmt.Errorf("after the clean stop: observations %v, alerts %v, since %s; the stop's event said %v, %v, since %s",
				s.Dropped, s.AlertsDropped, s.DropsSince, before.Dropped, before.AlertsDropped, before.DropsSince)
		}
		return nil
	})
}

// TestPoisonAlarmOwnKey (D3's N1 on #859): a poison skip after a detector
// refusal in the same run still raises observation-refused with the poison
// wording, since its once-key is its own; both are counted as
// detector-refused. Control: poisonSharesKey, detector-refused's key, under
// which the earlier refusal masks it.
func TestPoisonAlarmOwnKey(t *testing.T) {
	withControl(t, "poisonSharesKey", &poisonSharesKey, func() error {
		st := NewStatus(filepath.Join(t.TempDir(), "status.json"), nil, nil)
		r := &Runtime{opt: RuntimeOptions{Status: st, Now: time.Now, Mono: func() time.Duration { return time.Minute }}}
		nd := &netDetector{obs: NetObservationStream(sensorID), rc: refusedCounts{by: map[string]refusedReason{}},
			refusedRaised: map[string]bool{RefusedByDetector: true}} // a detector refusal raised earlier in the run
		r.refuseObservation(nd, 7, nil, errPoisoned)
		if c := nd.rc.by[RefusedByDetector].n; c != 1 {
			t.Fatalf("the skip counted %d times as %s, want 1", c, RefusedByDetector)
		}
		for _, a := range st.Snapshot("x").Alarms {
			if a.Code == AlarmObservationRefused && strings.Contains(a.Detail, "poison record") {
				return nil
			}
		}
		return errors.New("no observation-refused alarm names the poison record after an earlier detector refusal")
	})
}
