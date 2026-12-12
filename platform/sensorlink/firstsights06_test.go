package sensorlink

import (
	"strings"
	"testing"

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
)

// C13 0.6's node side in sensorlink (docs/phase4/D4-c13-0.6-proposal.md
// sections 3.5, 4, 5 and 9; P4-4-C13-06-CODE, D5's legs): Z-37's hold
// half, the two first-sight status lines, and E8-3's diff after a rise and
// after a node restart. Constructed 0.6 records, desk only: no sensor
// produced them and no device was contacted.

// hb06 is a 0.6 heartbeat of run with packets rising with seq, and 0.6's
// two keys at deferred and evictions.
func hb06(seq int, run string, deferred, evictions uint64) *netobs.Heartbeat {
	h := hb05(seq, run, 0, 0, 0)
	h.Schema = netobs.Identifier06
	h.Counters.FirstSightsDeferred, h.Agent.FirstSightEvictions = ptr(deferred), ptr(evictions)
	return h
}

// at06 stamps a hello 0.6.
func at06(h *netobs.SensorHello) *netobs.SensorHello {
	h.Schema = netobs.Identifier06
	return h
}

// TestZ37HoldIgnoresFirstSightsDeferred, Z-37's hold half (section 4; D1's
// ruling 7652481074 item 1.4; D6's R1): over a 0.6 hello, the node's own
// flow is held, then a heartbeat, or another flow's record, arrives whose
// coverage.degraded holds only first-sights-deferred: the hold does not
// give way, so the held flow keeps waiting for its end. The mixed twin,
// drops-decoder beside first-sights-deferred, gives way: the held flow is
// marked end_lost. Controls, run as pushed commits that CI fails: degraded
// reacting to any value (main's rule), which gives way on the first legs;
// a reader that ignores any list containing first-sights-deferred, which
// does not give way on the twins.
func TestZ37HoldIgnoresFirstSightsDeferred(t *testing.T) {
	for _, c := range []struct {
		name     string
		degraded []string
		record   bool
		giveWay  bool
	}{
		{"heartbeat, first-sights-deferred only", []string{netobs.DegradedFirstSightsDeferred}, false, false},
		{"record, first-sights-deferred only", []string{netobs.DegradedFirstSightsDeferred}, true, false},
		{"heartbeat, the twin", []string{"drops-decoder", netobs.DegradedFirstSightsDeferred}, false, true},
		{"record, the twin", []string{"drops-decoder", netobs.DegradedFirstSightsDeferred}, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, hs := holdRig02(t)
			if err := r.l.Dispatch(bg, HoldRun{RequestID: "req-1", AssetID: relay, Endpoint: endpoint, L4: "tcp"}); err != nil {
				t.Fatal(err)
			}
			p := r.accepted(at06(r.agreeHello(live02())))
			f := nodeFlow02(1)
			f.Schema = netobs.Identifier06
			p.send(f)
			p.taken()
			if rec := hs.last(); rec.State != HoldHolding || len(rec.Flows) != 1 || rec.Flows[0].EndLost {
				t.Fatalf("not held: %+v", rec)
			}
			if c.record {
				o := obs02(2)
				o.Schema, o.Coverage.Degraded = netobs.Identifier06, c.degraded
				p.send(o)
			} else {
				h := hb06(2, testRun, 1, 0)
				h.Coverage.Degraded = c.degraded
				p.send(h)
			}
			p.taken()
			if st := r.l.Stats(); sumCounts(st.Refused)+sumCounts(st.Dropped) != 0 {
				t.Fatalf("a 0.6 frame was refused or dropped: %v, %v", st.Refused, st.Dropped)
			}
			if rec := hs.last(); rec.Flows[0].EndLost != c.giveWay {
				t.Fatalf("degraded %q: the held flow's end_lost %v, want %v (%+v)", c.degraded, rec.Flows[0].EndLost, c.giveWay, rec)
			}
			p.end()
		})
	}
}

func sumCounts(m map[string]uint64) (n uint64) {
	for _, v := range m {
		n += v
	}
	return n
}

// TestFirstSightLines: counters.first_sights_deferred and
// agent.first_sight_evictions each give their own line while the
// heartbeat carries them above 0, and none at 0, absent (a 0.5 heartbeat)
// or with no heartbeat; neither is one of UnreliableCounts' lines (D5's N3
// and N6 on #907). Control: a status that omits either line.
func TestFirstSightLines(t *testing.T) {
	for _, c := range []struct {
		name       string
		h          *netobs.Heartbeat
		dpre, epre string
	}{
		{"deferred", hb06(1, testRun, 7, 0), "first_sights_deferred 7:", ""},
		{"evictions", hb06(1, testRun, 0, 9), "", "first_sight_evictions 9:"},
		{"both", hb06(1, testRun, 7, 9), "first_sights_deferred 7:", "first_sight_evictions 9:"},
		{"zeros", hb06(1, testRun, 0, 0), "", ""},
		{"0.5, neither key", hb05(1, testRun, 0, 0, 0), "", ""},
		{"no heartbeat in the run", nil, "", ""},
	} {
		d, e := FirstSightLines(c.h)
		if (c.dpre == "") != (d == "") || !strings.HasPrefix(d, c.dpre) || (c.epre == "") != (e == "") || !strings.HasPrefix(e, c.epre) {
			t.Fatalf("%s: lines %q and %q, want the prefixes %q and %q", c.name, d, e, c.dpre, c.epre)
		}
		if u := UnreliableCounts(c.h); len(u) != 0 {
			t.Fatalf("%s: UnreliableCounts %q", c.name, u)
		}
	}
}

// TestFirstSightLinesRunScoped: the lines are read from the latest
// heartbeat taken in the sensor run, so a new run's hello clears run 5's,
// and run 6's heartbeat at 0 shows none.
func TestFirstSightLinesRunScoped(t *testing.T) {
	r := newHealthRig(t)
	p := r.accepted(at06(hello02()))
	r.beat(p, hb06(1, testRun, 7, 9))
	if d, e := FirstSightLines(r.l.Stats().Heartbeat); !strings.HasPrefix(d, "first_sights_deferred 7:") || !strings.HasPrefix(e, "first_sight_evictions 9:") {
		t.Fatalf("run 5: lines %q and %q", d, e)
	}
	p.end()
	p = r.accepted(at06(run6()))
	if d, e := FirstSightLines(r.l.Stats().Heartbeat); d != "" || e != "" {
		t.Fatalf("run 6's hello taken: lines %q and %q, from an earlier sensor run", d, e)
	}
	r.beat(p, hb06(1, testRun2, 0, 0))
	if d, e := FirstSightLines(r.l.Stats().Heartbeat); d != "" || e != "" {
		t.Fatalf("run 6 at 0: lines %q and %q", d, e)
	}
	p.end()
}

// TestE8FirstSightsDeferredCounters, E8-3's node half (section 5 (A)): a
// rise of first_sights_deferred gives diff.first_sights_deferred in the
// next sensor.counters, which C4 validates at event.Identifier (0.8), and
// capture_loss never names it; agent.first_sight_evictions, an agent
// count, never reaches the event. After a node restart, the next
// heartbeat at the same total gives diff.first_sights_deferred equal to
// that total: its baseline is the previous heartbeat in memory, so the
// total is reported twice, never not at all. Controls: a node that writes
// no diff.first_sights_deferred (counterValues or SensorCountersDetails
// without it); one that writes nothing after the restart.
func TestE8FirstSightsDeferredCounters(t *testing.T) {
	if event.Identifier != "otsec.event/0.8" {
		t.Fatalf("event.Identifier is %s", event.Identifier)
	}
	r := newHealthRig(t)
	p := r.accepted(at06(hello02()))
	r.beat(p, hb06(1, testRun, 0, 0), hb06(2, testRun, 7, 5))
	r.pass(CountersSpacing) // the second sensor.counters waits its spacing in the pool
	r.settleFile()
	p.end()
	if n := r.sink.sum(EventCounters, "diff.first_sights_deferred"); n != 7 {
		t.Fatalf("a rise of 7: diff.first_sights_deferred sums to %d, want 7", n)
	}
	for _, d := range r.sink.of(EventCounters) {
		if strings.Contains(d[event.DetailCaptureLoss], "first_sights_deferred") {
			t.Fatalf("capture_loss %q names first_sights_deferred", d[event.DetailCaptureLoss])
		}
		for k := range d {
			if strings.Contains(k, "first_sight_evictions") {
				t.Fatalf("sensor.counters carries the agent's count: %v", d)
			}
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
	p.send(at06(resume(3, 20)))
	p.ack(2)
	r.beat(p, hb06(3, testRun, 7, 5))
	r.pass(CountersSpacing)
	r.settleFile()
	p.end()
	if n := r.sink.sum(EventCounters, "diff.first_sights_deferred"); n != 14 {
		t.Fatalf("after the restart, the same total 7: diff.first_sights_deferred sums to %d, want 14 (7 before and 7 after)", n)
	}
}
