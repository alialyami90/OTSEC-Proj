package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"otsec.local/otsec/contracts/asset"
	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/platform/node/nodeconfigtest"
	"otsec.local/otsec/platform/sensorlink"
)

// slt13AuditQuota is SL-T13 (d)'s small audit class: room for the node's
// own records over the leg's four runs and the capped refusals (about 19
// KiB), and not for a refusal record at every refusal, which fills it in
// the third run (D6's B3 on #859: at 96 KiB the uncapped leg ended at
// 81,437 bytes and did not fill it).
const slt13AuditQuota = 48 << 10

// TestRefusedCapAuditLeg is SL-T13 (d)'s audit leg in process, on the test
// clock (D3-sensor-link.md section 12, SL-T13; D5-sensor-node.md section
// 1.9 items 6 and 8; P4-4-DE PR 6d, D4-141). A node with a small audit
// class, its link writing sensor.link_refused through the node's writer and
// its cap's times through sensorrun.json. Every 5 minutes for three hours,
// past the cap's hour, the sensor alternates refused and accepted hellos
// under each reason it can cause on the intake path: binding (a hello at
// another generation), run_regressed (a resume whose drops_channel falls),
// and sensor_id (a tick under another sensor_id, and a record under one
// with the connection left open); the node is restarted every 45 minutes,
// four runs. The records stay within C8-5's cap: for each generation and
// code, no two within the hour; the audit class never fills (the store
// raises no audit-store-full); and a scheduled run is sent and stores its
// SER rows in the last run. run_forked holds the link for its generation, so it
// cannot alternate; its cap is C8-5's legs' (P4-4-DE PR 6c-4). The dialer's
// peer_key and expired come from the handshake, not the intake, and are
// SL-T13 (d)'s leg over the real link, on PR 8's head (D3's N4 on #847).
// Control: the cap removed, emulated in the test by a writer that writes
// each refusal as it happens, over all four runs with the cap's hour not
// checked: the audit class fills in the third run (audit-store-full), and
// the last run's scheduled SER run is refused (collection-audit-unavailable).
func TestRefusedCapAuditLeg(t *testing.T) {
	if err := refusedCapLeg(t, false, false); err != nil {
		t.Fatal(err)
	}
	t.Run("control: the cap removed", func(t *testing.T) {
		err := refusedCapLeg(t, true, false)
		if !errors.Is(err, errAuditFull) || !errors.Is(err, errSERStopped) {
			t.Fatalf("the control did not fill the audit class and stop SER collection: %v", err)
		}
		t.Logf("control the cap removed fails: %v", err)
	})
	// Section 1.9 item 8's control (3), its second form: the time cap
	// started afresh at each start, emulated by removing the run file's
	// last record times before each start, so each start's first refusal
	// of a key writes at once.
	t.Run("control: the cap started afresh at each start", func(t *testing.T) {
		if err := refusedCapLeg(t, false, true); err == nil {
			t.Fatal("the control passed")
		} else {
			t.Logf("control the cap started afresh fails: %v", err)
		}
	})
}

func refusedCapLeg(t *testing.T, uncapped, afresh bool) error {
	const lives, rounds = 4, 9
	nc, dir := enrolConfig(t, func(n *nodeconfigtest.Config) { n.Store.Quotas["audit"] = slt13AuditQuota })
	key := testLinkKey(t, nc.NodeID)
	var off atomic.Int64
	base := time.Now()
	now := func() time.Time { return time.Now().UTC().Add(time.Duration(off.Load())) }
	mono := func() time.Duration { return time.Since(base) + time.Minute + time.Duration(off.Load()) }
	e := &enrolNode{nc: nc, dir: dir, key: key, pin: key.Pin()}
	cs, pins := &memCursor{}, &memPinStore{m: map[uint64]string{}}
	path := filepath.Join(dir, "sensorrun.json")
	stream := NetObservationStream(sensorID)
	var h *handLink
	var refused []string // each refusal made, in order
	start := func() {
		st := NewStatus(filepath.Join(dir, "status.json"), nil, now)
		r, err := Start(bg, parse(t, nc), RuntimeOptions{Status: st, Now: now, Mono: mono,
			Group: c5.GroupOptions{MaxEvents: 10, MaxWait: 5 * time.Millisecond}, BusyTimeout: heldBusyTimeout})
		if err != nil {
			t.Fatal(err)
		}
		waitSensor(t, r)
		e.r, e.st = r, st
		heldManager(r, func() { r.smgr.linkKey = key })
		sensorStep(t, r)
		if afresh {
			forgetRefusedTimes(t, path)
		}
		file := sensorlink.OpenRunFile(path)
		hl := sensorlink.NewHealth(sensorlink.HealthConfig{SensorID: sensorID, Sink: r.SensorHealthSink(), Monotonic: mono, Now: now,
			Raise: func(string, string) {}, File: file})
		write := r.writeLinkRefused
		if uncapped {
			write = nil // the cap holds every count; the test writes each refusal itself
		}
		l, err := sensorlink.New(sensorlink.Config{NodeID: r.cfg.NodeID, SensorID: sensorID, EvidenceClass: asset.Simulated, OutageHours: 1,
			ObservationQuota: 64 << 20, Stream: stream}, sensorlink.Options{Assets: r.cfg.assets, Store: liveAppender{r, stream}, Monotonic: mono,
			Received: r.received, Now: now, Cursor: cs, Pins: pins, Raise: func(string, string) {}, Health: hl,
			Timeouts: sensorlink.ConnTimeouts{Hello: 10 * time.Second, Idle: time.Hour}, Refused: write})
		if err != nil {
			t.Fatal(err)
		}
		if err := file.Start(bg, l); err != nil {
			t.Fatalf("the run file's start: %v", err)
		}
		heldManager(r, func() { r.smgr.slinks = map[string]*sensorlink.Link{sensorID: l} })
		h = &handLink{t: t, e: e, cs: cs, pins: pins, l: l}
	}
	// refuse records a refusal of code; with the cap removed it is
	// written now, count 1.
	refuse := func(code string) {
		refused = append(refused, code)
		if uncapped {
			_ = e.r.writeLinkRefused(bg, sensorlink.Refusal{SensorID: sensorID, Generation: 1, Reason: code, Count: 1})
		}
	}
	// sent is the records the sensor has sent: each refused record is
	// taken, so the next hello's newest_seq is at least it.
	sent := 0
	hello := func(gen uint64, drops string, prior bool) *netobs.SensorHello {
		x := handHello(gen, 5, handRun5, 1, uint64(sent), prior)
		x.DropsChannel, x.SensorUTC = drops, now().Format(time.RFC3339Nano)
		return x
	}
	other := "9a1f0c3e-2b4d-4e6f-8a9b-0c1d2e3f4a5b"
	var errs []error
	for life := range lives {
		start()
		if life == 0 {
			if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
				t.Fatalf("the enrolment: %+v", p)
			}
			if r := h.serve(e.enrolment(t), hello(1, "5", true)); r != "" {
				t.Fatalf("run 5's first hello closed %q", r)
			}
		}
		en := e.enrolment(t)
		for range rounds {
			if r := h.serve(en, hello(2, "5", false)); r != netobs.CloseBinding {
				t.Fatalf("a hello at generation 2 closed %q, want binding", r)
			}
			refuse(audit.RefusedBinding)
			if r := h.serve(en, hello(1, "5", false)); r != "" {
				t.Fatalf("the resume closed %q", r)
			}
			if r := h.serve(en, hello(1, "3", false)); r != netobs.CloseRunRegressed {
				t.Fatalf("a resume with a falling drops_channel closed %q, want run-regressed", r)
			}
			refuse(audit.RefusedRunRegressed)
			c, acked := h.open(en, hello(1, "5", false))
			if !acked {
				t.Fatal("the resume was not accepted")
			}
			c.send(t, &netobs.Tick{Schema: netobs.Identifier02, Type: netobs.TypeTick, SensorID: other, RunID: handRun5,
				SensorUTC: now().Format(time.RFC3339Nano), NewestSeq: "0", SentSeq: "0", DropsChannel: "5", Lost: []netobs.Span{},
				BufferedRecords: "0", BufferedBytes: "0"})
			if r := c.wait(); r != netobs.CloseTick {
				t.Fatalf("a tick under another sensor_id closed %q, want tick", r)
			}
			refuse(audit.RefusedSensorID)
			c, acked = h.open(en, hello(1, "5", false))
			if !acked {
				t.Fatal("the resume was not accepted")
			}
			sent++
			o := revokeFlow(e, sent)
			o.SensorID = other
			c.send(t, o)
			// The end closes without reading: the node's ack of the taken
			// record, written to the closed pipe, ends it as idle.
			if r := c.end(); r != "" && r != netobs.CloseIdle {
				t.Fatalf("the connection after a record under another sensor_id closed %q, want the sensor's own end", r)
			}
			refuse(audit.RefusedSensorID)
			off.Add(int64(5 * time.Minute))
		}
		// Under the cap removed, every check runs in every node run, and
		// the leg's failures are joined: the control shows the fill and
		// the SER run failing, and the cap's hour is not checked, so it
		// cannot be what fails it (D3's B1, D6's B3). The fill is the
		// store's audit-store-full alarm: the store refuses the append
		// that would pass the quota, so the class's bytes never reach it,
		// and the database stays collecting, so neither is checked.
		full := false
		for _, a := range e.st.Snapshot("n").Alarms {
			full = full || a.Code == string(c5.AlarmAuditFull)
		}
		if full {
			errs = append(errs, fmt.Errorf("%w: node run %d raised %s", errAuditFull, life+1, c5.AlarmAuditFull))
		}
		if life == lives-1 {
			if err := runSentErr(t, e.r); err != nil {
				errs = append(errs, fmt.Errorf("%w: node run %d: %v", errSERStopped, life+1, err))
			}
		}
		used, err := e.r.Store(AuditStream).ClassBytes(bg, c5.ClassAudit)
		if err != nil {
			t.Fatal(err)
		}
		recs := e.recordsOf(t, audit.ActionSensorLinkRefused)
		e.r.Close()
		t.Logf("node run %d: %d sensor.link_refused records, the audit class at %d of %d bytes", life+1, len(recs), used, slt13AuditQuota)
		if !uncapped {
			if err := withinCap(recs); err != nil {
				return fmt.Errorf("node run %d: %w", life+1, err)
			}
		}
		if len(errs) > 0 && !uncapped {
			return errors.Join(errs...)
		}
		if life == lives-1 {
			t.Logf("%d refusals over %s of test clock and %d node runs: %d sensor.link_refused records, the audit class at %d of %d bytes",
				len(refused), time.Duration(off.Load()), lives, len(recs), used, slt13AuditQuota)
			// Each code is written at least once an hour of the three.
			n := map[string]int{}
			for _, rec := range recs {
				n[rec.ReasonCode]++
			}
			for _, code := range []string{audit.RefusedBinding, audit.RefusedRunRegressed, audit.RefusedSensorID} {
				if n[code] < 3 {
					errs = append(errs, fmt.Errorf("%d %s records over three hours, want at least 3", n[code], code))
				}
			}
		}
	}
	return errors.Join(errs...)
}

// SL-T13 (d)'s failures that the cap-removed control must show: the
// audit class filled, and the scheduled SER run was not sent and stored.
var (
	errAuditFull  = errors.New("the audit class filled")
	errSERStopped = errors.New("SER collection stopped")
)

// forgetRefusedTimes removes every sensor's C8-5 last record times from
// the run file at path, if it exists, leaving the rest as it is.
func forgetRefusedTimes(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	} else if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if ss, ok := doc["sensors"].(map[string]any); ok {
		for _, e := range ss {
			if m, ok := e.(map[string]any); ok {
				delete(m, "refused")
			}
		}
	}
	if b, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// withinCap checks C8-5's hour on recs: for each generation and code, the
// records' times at least RefusalCapHour apart.
func withinCap(recs []*audit.Record) error {
	by := map[string][]time.Time{}
	for _, rec := range recs {
		at, err := time.Parse(time.RFC3339Nano, rec.Time.UTC)
		if err != nil {
			return err
		}
		k := rec.Sensor.Generation + " " + rec.ReasonCode
		by[k] = append(by[k], at)
	}
	for k, ts := range by {
		sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
		for i := 1; i < len(ts); i++ {
			if d := ts[i].Sub(ts[i-1]); d < sensorlink.RefusalCapHour {
				return fmt.Errorf("two %s records %s apart, within the cap's hour", k, d)
			}
		}
	}
	return nil
}
