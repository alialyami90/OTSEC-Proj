package sensorlink

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
)

// P4-4-DE PR 6d (D4-141): the held rows of section 1.9 items 5 and 9 that
// no earlier cut held, at the link level. Desk only: the in-memory pipe,
// the rig's clocks and an in-memory health stream. Each control is a named
// mutant switched on inside the test, which must make the test's own check
// fail.

// spendPool spends the pool's hour with PoolPerHour alarm events of six
// names, so that a seventh name's event waits.
func spendPool(t *testing.T, h *Health) {
	t.Helper()
	for i := range PoolPerHour {
		if err := h.Event(bg, poolAlarms[i/PoolPerName], map[string]string{"n": fmt.Sprint(i)}); err != nil {
			t.Fatal(err)
		}
	}
	last := poolAlarms[PoolPerHour/PoolPerName]
	if err := h.Event(bg, last, nil); err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	spent := h.pool.waiting(last, "") && h.pool.all.room(h.cfg.Monotonic(), PoolPerHour) == 0
	h.mu.Unlock()
	if !spent {
		t.Fatalf("the pool is not spent: waiting %v", h.Status().Waiting)
	}
}

// TestCoverageGapNotBehindPool (section 1.9 item 5): with the pool's hour
// spent by alarm events, a link gap still opens and its record is
// written, under the gaps' own budget. Control: gapInPool, one shared
// pool, under which the record waits behind the pool.
func TestCoverageGapNotBehindPool(t *testing.T) {
	check := func() error {
		g := newGsrc(t)
		g.live(6, true)
		spendPool(t, g.r.h)
		g.cut()
		g.idle(70 * time.Second) // 60 s plus one tick
		if g.linkOpen(testSensor) == nil {
			return fmt.Errorf("records %v, want the link gap open", g.gaps())
		}
		return nil
	}
	withControlOn(t, "gapInPool", &gapInPool, check)
}

// TestGapLostWrittenOnce (section 1.9 item 5; SL-16; D4's (a) on #645): a
// declared span admitted writes one sensor.coverage-gap record with cause
// lost, state closed, covered false and the span's times, and no open
// record. Control: lostOpenFirst, the first text's two records, open then
// closed.
func TestGapLostWrittenOnce(t *testing.T) {
	check := func() error {
		r := newHealthRig(t)
		h := hello02()
		h.DropsChannel, h.Lost = "1", []netobs.Span{lspan("09:30:00", "09:31:00")}
		r.accepted(h).end()
		var lost []map[string]string
		for _, d := range r.sink.of(EventCoverageGap) {
			if d["cause"] == "lost" {
				lost = append(lost, d)
			}
		}
		if len(lost) != 1 {
			return fmt.Errorf("%d lost gap records, want 1: %v", len(lost), lost)
		}
		d := lost[0]
		if d["state"] != "closed" || d["covered"] != "false" || d["from_utc"] != "2026-11-07T09:30:00Z" || d["to_utc"] != "2026-11-07T09:31:00Z" {
			return fmt.Errorf("lost gap record %v", d)
		}
		return nil
	}
	withControlOn(t, "lostOpenFirst", &lostOpenFirst, check)
}

// TestRunFileDropsAndPoisonKept (P4-4-DE PR 6d): the drop counts and the
// poison record are kept in sensorrun.json and read back at the next
// start; the counts are written at most once a minute, with the file's
// other changes, and the poison at once; the poison record holds at most
// MaxPoison seqs, the oldest dropped. Control: dropsPoisonNotKept, a file
// entry without them. A file that cannot be used gives neither, and status
// names both as possibly lost; control: dropsLostUnnamed.
func TestRunFileDropsAndPoisonKept(t *testing.T) {
	var r *healthRig
	check := func() error {
		r = newHealthRig(t)
		r.accepted(hello02()).end() // a cursor, so the run file is comparable
		r.restart()
		read := func() runFileSensor {
			t.Helper()
			b, err := os.ReadFile(r.path)
			if err != nil {
				t.Fatal(err)
			}
			var d runFileDoc
			if err := json.Unmarshal(b, &d); err != nil {
				t.Fatal(err)
			}
			if d.Schema != RunFileSchema {
				t.Fatalf("schema %q", d.Schema)
			}
			return *d.Sensors[testSensor]
		}
		d1 := HeldDrops{Since: "2026-11-07T08:00:00Z", Reason: map[string]uint64{"unresolved-budget": 2}, Asset: map[string]uint64{"asset-unresolved": 2}}
		r.pass(time.Minute)
		r.h.KeepDrops("network-observation", d1)
		if err := r.h.Flush(bg); err != nil { // the minute has passed: written
			t.Fatal(err)
		}
		if e := read(); e.Drops["network-observation"] == nil || e.Drops["network-observation"].Reason["unresolved-budget"] != 2 {
			return fmt.Errorf("drops %+v", e.Drops)
		}
		d2 := HeldDrops{Since: d1.Since, Reason: map[string]uint64{"unresolved-budget": 5}, Asset: map[string]uint64{"asset-unresolved": 5}}
		r.h.KeepDrops("network-observation", d2)
		if err := r.h.Flush(bg); err != nil {
			t.Fatal(err)
		}
		if e := read(); e.Drops["network-observation"].Reason["unresolved-budget"] != 2 {
			return fmt.Errorf("written again within the minute: %+v", e.Drops["network-observation"])
		}
		if err := r.h.KeepPoison(bg, 7); err != nil {
			t.Fatal(err)
		}
		if e := read(); !slices.Equal(e.Poison, []uint64{7}) || e.Drops["network-observation"].Reason["unresolved-budget"] != 5 {
			return fmt.Errorf("after the poison: poison %v, drops %+v", e.Poison, e.Drops)
		}
		r.restart()
		if got, ok := r.h.HeldDrops("network-observation"); !ok || got.Since != d1.Since || !maps.Equal(got.Reason, d2.Reason) || !maps.Equal(got.Asset, d2.Asset) {
			return fmt.Errorf("after the restart: %+v, %v", got, ok)
		}
		if p := r.h.Poisoned(); !slices.Equal(p, []uint64{7}) {
			return fmt.Errorf("poison after the restart %v", p)
		}
		for i := range MaxPoison + 1 {
			if err := r.h.KeepPoison(bg, uint64(100+i)); err != nil {
				t.Fatal(err)
			}
		}
		if p := r.h.Poisoned(); len(p) != MaxPoison || p[0] != 101 || p[MaxPoison-1] != uint64(100+MaxPoison) {
			return fmt.Errorf("poison past its bound %v", p)
		}
		return nil
	}
	withControlOn(t, "dropsPoisonNotKept", &dropsPoisonNotKept, check)
	if err := check(); err != nil {
		t.Fatal(err)
	}
	// Unreadable: neither is taken, and status names both.
	unreadable := func() error {
		if err := os.WriteFile(r.path, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		r.restart()
		if _, ok := r.h.HeldDrops("network-observation"); ok || len(r.h.Poisoned()) != 0 {
			return errors.New("an unreadable file gave drop counts or a poison record")
		}
		st := r.h.Status()
		if !slices.Contains(st.PossiblyLost, "intake.drop-counted counts since the last event") || !slices.Contains(st.PossiblyLost, "the poison record") {
			return fmt.Errorf("possibly lost %v", st.PossiblyLost)
		}
		return nil
	}
	withControlOn(t, "dropsLostUnnamed", &dropsLostUnnamed, unreadable)
}

// TestRunFile01Read (P4-4-DE PR 6d): a file of 0.1, the form before the
// drop counts and the poison record, is read, its held events kept, and
// written back as 0.2. Control: runFile01Refused, which reads it as
// unreadable and loses the held event.
func TestRunFile01Read(t *testing.T) {
	check := func() error {
		r := newHealthRig(t)
		r.accepted(hello02()).end()
		r.restart()
		b, err := os.ReadFile(r.path)
		if err != nil {
			t.Fatal(err)
		}
		var doc runFileDoc
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		doc.Schema = runFileSchema01
		doc.Sensors[testSensor].Held = []HeldEvent{{Name: EventRedialGranted, Merged: 1, Details: map[string]string{"generation": "2"}}}
		if b, err = json.Marshal(&doc); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(r.path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		r.restart()
		if st := r.h.Status(); st.RunFile != "" {
			return fmt.Errorf("a 0.1 file read as %q", st.RunFile)
		}
		if r.sink.count(EventRedialGranted) != 1 {
			return fmt.Errorf("%d sensor.redial-granted written from the 0.1 file, want 1", r.sink.count(EventRedialGranted))
		}
		if b, _ := os.ReadFile(r.path); !strings.Contains(string(b), `"schema":"`+RunFileSchema+`"`) {
			return fmt.Errorf("written back as %s", b)
		}
		return nil
	}
	withControlOn(t, "runFile01Refused", &runFile01Refused, check)
}

// TestHeldPoolEventWrittenOnce (section 1.9 item 5; the brief's risk "a
// held event written twice after a restart"): a pool event held past the
// ceiling in sensorrun.json is written once room returns, and a restart
// at once after that write does not write it again from the file.
// Control: heldWrittenLate, the file left to its minute, under which the
// restart writes it a second time.
func TestHeldPoolEventWrittenOnce(t *testing.T) {
	check := func() error {
		r := newHealthRig(t)
		r.accepted(hello02()).end()
		r.restart()
		r.sink.failing(errDown, EventRevocationApplied)
		if err := r.h.Event(bg, EventRevocationApplied, map[string]string{"generation": "2"}); err != nil {
			t.Fatal(err)
		}
		r.restart() // held in the file across a start
		if n := r.sink.count(EventRevocationApplied); n != 0 {
			t.Fatalf("written past the ceiling: %d", n)
		}
		r.sink.failing(nil)
		if err := r.h.Flush(bg); err != nil {
			t.Fatal(err)
		}
		r.restart() // within the run file's minute
		if err := r.h.Flush(bg); err != nil {
			t.Fatal(err)
		}
		if n := r.sink.count(EventRevocationApplied); n != 1 {
			return fmt.Errorf("%d sensor.revocation-applied written, want 1", n)
		}
		return nil
	}
	withControlOn(t, "heldWrittenLate", &heldWrittenLate, check)
}

// TestNodeSteppedFirstAtRoom (D3's B3 on #859): with the pool's hour spent
// by sensor alarms and seven other alarm names kept due every minute for
// the next hour, time.node-stepped, due with them, is the first event
// written when room returns. Control: time.node-stepped at rank 1, as at
// b1046469, where the alarm names, which sort before it, take every freed
// slot of the hour.
func TestNodeSteppedFirstAtRoom(t *testing.T) {
	run := func(p *Pool) []string {
		for i := range PoolPerHour {
			p.Due(HeldEvent{Name: poolAlarms[i/PoolPerName]})
			_ = p.Write(bg, time.Duration(i)*time.Minute, func(context.Context, *HeldEvent) error { return nil })
		}
		kept := poolAlarms[PoolPerHour/PoolPerName : PoolPerHour/PoolPerName+7]
		p.Due(HeldEvent{Name: EventNodeStepped})
		var got []string
		for m := range 60 {
			for _, n := range kept {
				p.Due(HeldEvent{Name: n})
			}
			_ = p.Write(bg, time.Hour+time.Duration(m)*time.Minute+30*time.Second, func(_ context.Context, e *HeldEvent) error {
				got = append(got, e.Name)
				return nil
			})
		}
		return got
	}
	check := func(p *Pool) error {
		got := run(p)
		if i := slices.Index(got, EventNodeStepped); i != 0 {
			return fmt.Errorf("%s at write %d of the %d in the next hour (-1: not written), want the first; the first was %s", EventNodeStepped, i, len(got), got[0])
		}
		return nil
	}
	if err := check(NewPool()); err != nil {
		t.Fatal(err)
	}
	t.Run("control: time.node-stepped at rank 1", func(t *testing.T) {
		p := NewPool()
		p.rankOf = func(n string) int {
			if n == EventNodeStepped {
				return 1
			}
			return rank(n)
		}
		err := check(p)
		if err == nil {
			t.Fatal("the control passed")
		}
		t.Logf("control time.node-stepped at rank 1 fails: %v", err)
	})
}
