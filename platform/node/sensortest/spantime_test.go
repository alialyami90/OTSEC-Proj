package sensortest

import (
	"testing"

	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/platform/node"
	"otsec.local/otsec/platform/sensorlink"
)

// D3's N3 on #809 (D4-120 item 3.5, option (c); docs/phase4/D5-sensor-node.md
// section 1.4): a span wholly past the present, from the last instant of
// 9999, is cut to nothing at its receipt (CH-40) and its lost gap is
// written through the node's real health sink with the stated from_utc,
// after its cut end, and read back from the node's health stream.
// sensor-records-lost stands and spans_cut counts it; a restart and a
// resume that restates the span write no second gap. The expected values
// are D5's ground truth on #811 (7242806978), written before the run.
// Control: main's save at dc917f77, which refused a span time past 2262
// and closed the hello position-not-saved with no gap written. This
// package cannot set platform/sensorlink's seam, so the control is shown
// by switching spanNanoRange on in the source, red, then restored (#811).
func TestLostGapWhollyPastPresent(t *testing.T) {
	g := newRig(t)
	r, _ := g.start(node.SensorSeams{})
	defer r.Close()
	k := newLinkRig(t, g, r)
	far := netobs.Span{FromUTC: "9999-12-31T23:59:59.999999999Z", ToUTC: "9999-12-31T23:59:59.999999999Z"}
	c := k.dial()
	c.send(hello(far))
	c.ack(0)
	c.end()
	lost := func() []map[string]string {
		var out []map[string]string
		for _, e := range healthEvents(t, r, sensorlink.EventCoverageGap) {
			if d := e.Health.Details; d["cause"] == "lost" {
				out = append(out, d)
			}
		}
		return out
	}
	got := lost()
	if len(got) != 1 {
		t.Fatalf("%d lost gap events, want 1: %v", len(got), got)
	}
	if d := got[0]; d["from_utc"] != far.FromUTC || d["to_utc"] != "2026-11-13T10:00:00Z" || d["covered"] != "false" || d["run_id"] != runID {
		t.Fatalf("lost gap event %v", d)
	}
	if cs := k.l.ConnStats(); cs.SpansCut != 1 || cs.LostGaps != 1 || k.count(sensorlink.AlarmRecordsLost) == 0 {
		t.Fatalf("%+v, raises %v; want one span cut, one lost gap, sensor-records-lost", cs, k.raised)
	}
	k.restart()
	h := hello(far)
	h.Prior, h.FirstSeq = nil, "1"
	c = k.dial()
	c.send(h)
	c.ack(0)
	c.end()
	if n := len(lost()); n != 1 || k.l.ConnStats().LostGaps != 0 {
		t.Fatalf("after the restart: %d lost gap events, %+v; want the one before", n, k.l.ConnStats())
	}
}
