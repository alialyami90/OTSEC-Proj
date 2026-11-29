package sensorlink

import (
	"strconv"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
)

// Two legs D6's N3 on #820 asks for (7253024625; placed in #821 by D1):
// M1's, a never-watched gap opened through Enrol from an enrolled_at later
// than the wall clock, and M9's, a replace's tail after the prior's run
// loss of the same run in one process. Each control is a source mutant,
// shown failing in #821's body. Desk only: the in-memory pipe and the
// rig's clocks, no sensor and no device.

// TestGapNeverWatchedEnrolledLater (M1's leg; CH-45's link row): a sensor
// handed, through Enrol while the node runs, an enrolment whose
// enrolled_at is an hour after the node's wall clock: the never-watched gap
// is written open from the epoch, from_bound and marked clock_stepped, and
// time.node-stepped carries a step of about an hour. Control: M1,
// neverWatchedLocked taking enrolled_at as given, which opens it from the
// future, unmarked.
func TestGapNeverWatchedEnrolledLater(t *testing.T) {
	r := newHealthRig(t)
	g := &gsrc{t: t, r: r, run: testRun, counter: 5, carrier: "up"}
	en := enrolledAt(r.now().Add(time.Hour), 2, 2)
	r.l.Enrol(bg, en)
	r.en = &en
	g.idle(70 * time.Second)
	open := g.openRecord()
	if open == nil || !fromOf(open).Equal(time.Unix(0, 0).UTC()) || open["from_bound"] != "true" || open["clock_stepped"] != "true" {
		t.Fatalf("records %v: want the never-watched gap open from the epoch, from_bound, clock_stepped", g.gaps())
	}
	steps := r.sink.of("time.node-stepped")
	if len(steps) != 1 {
		t.Fatalf("%d time.node-stepped, want one", len(steps))
	}
	if ms, err := strconv.ParseInt(steps[0]["step_back_ms"], 10, 64); err != nil || ms < int64(59*time.Minute/time.Millisecond) {
		t.Fatalf("time.node-stepped %v: want a step of about an hour", steps[0])
	}
	// The copy of the earlier of W and R is not lowered to the epoch: the
	// stepped gap is not an enrolled_at's (D6's N3 on #820; control M10b,
	// copyLocked taking any never-watched gap's start, a source mutant).
	s := &r.l.skew
	s.mu.Lock()
	c, _ := s.copyLocked()
	s.mu.Unlock()
	if c.Equal(time.Unix(0, 0).UTC()) {
		t.Fatalf("the copy is the epoch %s; want it not lowered by the stepped gap", c)
	}
}

// TestReplaceTailAfterRunLoss (M9's leg; CH-12, CH-16): in one process, a
// run whose prior declares a loss writes its sensor.run-loss, then a
// replace counts the run's tail: both sensor.run-loss events of the run
// are written, the prior's without counted_by and the tail's counted by
// the node, under separate keys (Health.WriteOwed). Control: M9, tailKey
// returning run, so the tail's key is the run loss's, under which the tail
// is taken as written already and dropped.
func TestReplaceTailAfterRunLoss(t *testing.T) {
	r := newHealthRig(t)
	h := hello02()
	h.FirstSeq, h.NewestSeq = "101", "120"
	h.Prior.RecordsLost, h.Prior.Lost = "3", []netobs.Span{lspan("09:00:00", "09:01:00")}
	r.accepted(h).end()
	if err := r.l.ReplaceTail(bg, 3); err != nil {
		t.Fatal(err)
	}
	var prior, tail int
	for _, d := range r.sink.of(EventRunLoss) {
		switch {
		case d["run_id"] != testRun:
		case d["counted_by"] == "node" && d["records_lost"] == "20":
			tail++
		case d["counted_by"] == "":
			prior++
		}
	}
	if prior != 1 || tail != 1 {
		t.Fatalf("run 5's sensor.run-loss %v: want the prior's and the tail's, one each", r.sink.of(EventRunLoss))
	}
}
