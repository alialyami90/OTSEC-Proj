package sensorlink

import (
	"strings"
	"testing"

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
)

// Y-2 (docs/phase4/D4-c13-0.5-proposal.md section 9; CH-63, sections 2.2
// and 2.3 (A)), the node's side. Constructed 0.5 records, desk only: no
// sensor produced them and no device was contacted.

// hb05 is a 0.5 heartbeat of run with packets rising with seq and the
// three PRP counters status reads.
func hb05(seq int, run string, unchecked, tableFull, tagDiffers uint64) *netobs.Heartbeat {
	h := heartbeat04(seq, uint64(100*seq), 0)
	h.Schema, h.RunID = netobs.Identifier05, run
	h.Counters.PRPUnchecked, h.Counters.PRPTableFull, h.Counters.PRPTagDiffers = ptr(unchecked), ptr(tableFull), ptr(tagDiffers)
	return h
}

// at05 stamps a hello 0.5.
func at05(h *netobs.SensorHello) *netobs.SensorHello {
	h.Schema = netobs.Identifier05
	return h
}

// TestY2UnreliableCounts: each of prp_table_full, prp_tag_differs and
// prp_unchecked gives its own status line while the heartbeat carries it
// above 0, and none at 0, absent (a 0.4 heartbeat has no prp_unchecked),
// or with no heartbeat. Control: a status that omits any one of the three.
func TestY2UnreliableCounts(t *testing.T) {
	for _, c := range []struct {
		name string
		h    *netobs.Heartbeat
		want []string
	}{
		{"table_full", hb05(1, testRun, 0, 3, 0), []string{"prp_table_full 3:"}},
		{"tag_differs", hb05(1, testRun, 0, 0, 4), []string{"prp_tag_differs 4:"}},
		{"unchecked", hb05(1, testRun, 5, 0, 0), []string{"prp_unchecked 5:"}},
		{"all", hb05(1, testRun, 5, 3, 4), []string{"prp_table_full 3:", "prp_tag_differs 4:", "prp_unchecked 5:"}},
		{"zeros", hb05(1, testRun, 0, 0, 0), nil},
		{"0.4, no prp_unchecked", heartbeat04(1, 100, 0), nil},
		{"no heartbeat in the run", nil, nil},
	} {
		got := UnreliableCounts(c.h)
		if len(got) != len(c.want) {
			t.Fatalf("%s: lines %q, want the prefixes %q", c.name, got, c.want)
		}
		for i, w := range c.want {
			if !strings.HasPrefix(got[i], w) {
				t.Fatalf("%s: lines %q, want the prefixes %q", c.name, got, c.want)
			}
		}
	}
	// The line names frames passed unjudged, not duplicates (D2's N3).
	if l := UnreliableCounts(hb05(1, testRun, 5, 0, 0))[0]; !strings.Contains(l, "unjudged") || strings.Contains(l, "duplicates") {
		t.Fatalf("prp_unchecked's line %q", l)
	}
}

// TestY2UnreliableCountsRunScoped: the lines are read from the latest
// heartbeat taken in the sensor run (Stats.Heartbeat), so a new run's hello
// clears run 5's prp_unchecked, and run 6's heartbeat at 0 shows none.
// Control: a link whose new run keeps the earlier run's heartbeat
// (resetRun not clearing it), which shows run 5's value in run 6.
func TestY2UnreliableCountsRunScoped(t *testing.T) {
	r := newHealthRig(t)
	p := r.accepted(at05(hello02()))
	r.beat(p, hb05(1, testRun, 5, 0, 0))
	if got := UnreliableCounts(r.l.Stats().Heartbeat); len(got) != 1 || !strings.HasPrefix(got[0], "prp_unchecked 5:") {
		t.Fatalf("run 5: lines %q", got)
	}
	p.end()
	p = r.accepted(at05(run6()))
	if got := UnreliableCounts(r.l.Stats().Heartbeat); len(got) != 0 {
		t.Fatalf("run 6's hello taken: lines %q, a value from an earlier sensor run", got)
	}
	r.beat(p, hb05(1, testRun2, 0, 0, 0))
	if got := UnreliableCounts(r.l.Stats().Heartbeat); len(got) != 0 {
		t.Fatalf("run 6 at 0: lines %q", got)
	}
	p.end()
}

// TestY2PRPUncheckedCounters: a rise of prp_unchecked gives
// diff.prp_unchecked in the next sensor.counters, which C4 validates at
// event.Identifier, and capture_loss never names it. After a node restart,
// the next heartbeat at the same total gives diff.prp_unchecked equal to
// that total: its baseline is the previous heartbeat in memory, so the
// total is reported twice, never not at all (section 2.3 (A); D5's N4).
// Controls: a node that writes no diff.prp_unchecked; one that names it
// as a capture loss; one that writes nothing after the restart.
func TestY2PRPUncheckedCounters(t *testing.T) {
	r := newHealthRig(t)
	p := r.accepted(at05(hello02()))
	r.beat(p, hb05(1, testRun, 0, 0, 0), hb05(2, testRun, 4, 0, 0))
	r.pass(CountersSpacing) // the second sensor.counters waits its spacing in the pool
	r.settleFile()
	p.end()
	if n := r.sink.sum(EventCounters, "diff.prp_unchecked"); n != 4 {
		t.Fatalf("a rise of 4: diff.prp_unchecked sums to %d, want 4", n)
	}
	for _, d := range r.sink.of(EventCounters) {
		if strings.Contains(d[event.DetailCaptureLoss], "prp_unchecked") {
			t.Fatalf("capture_loss %q names prp_unchecked", d[event.DetailCaptureLoss])
		}
		e := &event.Event{Schema: event.Identifier, ID: event.EventID{NodeID: testNode, Stream: "platform/health", Seq: 1},
			Origin: event.OriginPlatform, Kind: event.KindHealth, Source: event.Source{OriginAuth: event.AuthPlatform},
			Received: received(), Health: &event.Health{Type: event.HealthSensorCounters, Details: d}}
		if err := e.Validate(); err != nil {
			t.Fatalf("the node's sensor.counters %v: %v", d, err)
		}
	}
	r.restart()
	p = r.dial(enrolment())
	p.send(at05(resume(3, 20)))
	p.ack(2)
	r.beat(p, hb05(3, testRun, 4, 0, 0))
	r.pass(CountersSpacing)
	r.settleFile()
	p.end()
	if n := r.sink.sum(EventCounters, "diff.prp_unchecked"); n != 8 {
		t.Fatalf("after the restart, the same total 4: diff.prp_unchecked sums to %d, want 8 (4 before and 4 after)", n)
	}
}
