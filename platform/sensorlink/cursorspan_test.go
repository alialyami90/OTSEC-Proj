package sensorlink

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
)

// D4-120 item 3.5, option (c) (D1's ruling 7242591601 on #809;
// docs/phase4/D5-sensor-node.md section 1.4): the cursor saves a span time
// as canonical UTC text, any year C13 admits. Desk only: the in-memory
// pipe and the rig's test clocks, a test source in place of the sensor.
// The expected values are D5's ground truth on #811 (7242806978), written
// before the run (D6's N2).

// spanLeg is one span and what the ground truth expects of it: its cut
// end, and whether it was cut.
type spanLeg struct {
	name     string
	span     netobs.Span
	cut      string
	cuts     uint64
	outRange bool // a time outside 1970 to 2262
}

var spanLegs = []spanLeg{
	{"to 2276", netobs.Span{FromUTC: "2026-11-07T09:00:00Z", ToUTC: "2276-01-01T00:00:00Z"}, "2026-11-07T10:00:00Z", 1, true},
	{"from year 0000", netobs.Span{FromUTC: "0000-01-01T00:00:00Z", ToUTC: "2026-11-07T09:00:00Z"}, "2026-11-07T09:00:00Z", 0, true},
	{"from year 0001", netobs.Span{FromUTC: "0001-01-01T00:00:00Z", ToUTC: "2026-11-07T09:00:00Z"}, "2026-11-07T09:00:00Z", 0, true},
	{"to the last instant of 9999", netobs.Span{FromUTC: "2026-11-07T09:00:00Z", ToUTC: "9999-12-31T23:59:59.999999999Z"}, "2026-11-07T10:00:00Z", 1, true},
	{"all three before 1970", netobs.Span{FromUTC: "0000-01-01T00:00:00Z", ToUTC: "1969-12-31T23:59:59Z"}, "1969-12-31T23:59:59Z", 0, true},
	{"a whole second to it plus 0.5", netobs.Span{FromUTC: "2026-11-07T09:00:00Z", ToUTC: "2026-11-07T09:00:00.5Z"}, "2026-11-07T09:00:00.5Z", 0, false},
	{"wholly past the present", netobs.Span{FromUTC: "9999-12-31T23:59:59.999999999Z", ToUTC: "9999-12-31T23:59:59.999999999Z"}, "2026-11-07T10:00:00Z", 1, true},
}

// spanFields is the cursor's span fields from i, the count and its 8
// slots, as saved now.
func spanFields(t *testing.T, r *rig, i int) []string {
	t.Helper()
	b, err := r.cs.SourceCursor(bg)
	if err != nil || b == nil {
		t.Fatalf("no cursor: %v", err)
	}
	return slices.Clone(strings.Split(string(b), " ")[i : i+1+netobs.MaxLostSpans*cursorSpanFields])
}

// owedSpans is every span the rig's owed writes have named, prior's or
// the run's as inPrior says.
func owedSpans(r *rig, inPrior bool) []HeldSpan {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []HeldSpan
	for _, o := range r.owed {
		switch {
		case !inPrior:
			out = append(out, o.Spans...)
		case o.Prior != nil:
			out = append(out, o.Prior.Spans...)
		}
	}
	return out
}

// restated runs one leg: a new run's hello states sp (in prior.lost when
// inPrior), a record is stored and acked, the link restarts from the
// saved cursor, and a resume restates sp with no drops_channel rise. A
// non-empty wantFirst or wantSecond is the close a control expects of
// that hello, and the leg stops there.
func restated(t *testing.T, leg spanLeg, inPrior bool, wantFirst, wantSecond string) {
	t.Helper()
	r := newRig(t, nil)
	h := hello02()
	if inPrior {
		h.Prior.RecordsLost, h.Prior.Lost = "1", []netobs.Span{leg.span}
	} else {
		h.DropsChannel, h.Lost = "1", []netobs.Span{leg.span}
	}
	p := r.dial(enrolment())
	p.send(h)
	if wantFirst != "" {
		if got := p.closed(); got != wantFirst {
			t.Fatalf("first hello closed %q, want %q", got, wantFirst)
		}
		if n := len(owedSpans(r, inPrior)); n != 0 {
			t.Fatalf("%d owed spans written with the hello refused", n)
		}
		return
	}
	p.ack(0)
	p.send(obs02(1))
	p.ack(1)
	p.end()
	field := 47
	if inPrior {
		field = 85
	}
	want := HeldSpan{FromUTC: leg.span.FromUTC, ToUTC: leg.span.ToUTC, CutUTC: leg.cut, Owed: true}
	if got := owedSpans(r, inPrior); len(got) != 1 || got[0] != want {
		t.Fatalf("owed spans %+v, want one, %+v", got, want)
	}
	if cs := r.l.ConnStats(); cs.LostGaps != 1 || cs.SpansCut != leg.cuts || r.al.count(AlarmRecordsLost) == 0 {
		t.Fatalf("first connection: %+v, raises %v; want one lost gap, %d cut, sensor-records-lost", cs, r.al.list, leg.cuts)
	}
	before := spanFields(t, r, field)
	r.restart()
	r.addWall(time.Hour)
	h2 := resume(2, 20)
	if !inPrior {
		h2.DropsChannel, h2.Lost = "1", []netobs.Span{leg.span}
	}
	p = r.dial(enrolment())
	p.send(h2)
	if wantSecond != "" {
		if got := p.closed(); got != wantSecond {
			t.Fatalf("restated hello closed %q, want %q", got, wantSecond)
		}
		return
	}
	p.ack(1)
	p.end()
	if cs := r.l.ConnStats(); cs.LostGaps != 0 || r.al.count(AlarmRecordsLost) != 0 {
		t.Fatalf("after the restart: %+v, raises %v; want no second gap", cs, r.al.list)
	}
	if got := owedSpans(r, inPrior); len(got) != 1 {
		t.Fatalf("owed spans after the restart %+v, want the one before", got)
	}
	if after := spanFields(t, r, field); !slices.Equal(after, before) {
		t.Fatalf("span fields\n%q after the restart,\n%q before", after, before)
	}
}

// TestCursorSpanAnyTimeC13Admits (option (c); D4's notes, D3's N1 to N3,
// D6's B5 on #809): a span at any time C13 admits is acked and saved, the
// link restarts from the saved cursor, the same span is restated with no
// drops_channel rise, and the resume is accepted with exactly one lost
// gap for the span and its fields the same bytes across the restart. The
// legs: a span to 2276; from year 0000; from year 0001 (Go's zero time);
// to the last instant of 9999; all three times before 1970; a whole
// second to that second plus 0.5; and a span wholly past the present,
// cut to nothing at the receipt (its node leg is sensortest's
// TestLostGapWhollyPastPresent). Controls: C1, main's save, which refuses
// a time outside 1970 to 2262 and closes the hello position-not-saved;
// C2, a clamp at the save, under which the restated hello closes hello;
// and the text comparison, which refuses the half-second span.
func TestCursorSpanAnyTimeC13Admits(t *testing.T) {
	for _, leg := range spanLegs {
		t.Run(leg.name, func(t *testing.T) {
			restated(t, leg, false, "", "")
			if !leg.outRange {
				return
			}
			t.Run("control C1: main's save", func(t *testing.T) {
				withSeam(t, &spanNanoRange)
				restated(t, leg, false, netobs.ClosePositionNotSaved, "")
			})
			t.Run("control C2: a clamp at the save", func(t *testing.T) {
				withSeam(t, &spanClamp)
				restated(t, leg, false, "", netobs.CloseHello)
			})
		})
	}
	t.Run("control: the text comparison", func(t *testing.T) {
		withSeam(t, &spanTextOrder)
		restated(t, spanLegs[5], false, netobs.ClosePositionNotSaved, "")
	})
}

// TestCursorPriorLostAnyTime (D6's B5 on #809): prior.lost takes the same
// path, at field 85. A new run's hello whose prior.lost states a span past
// 2262 is saved, the link restarts, and the resume is accepted with one
// lost gap for it and prior's fields the same bytes. Control: C1, which
// closes the hello position-not-saved.
func TestCursorPriorLostAnyTime(t *testing.T) {
	leg := spanLeg{"past 2262", netobs.Span{FromUTC: "2026-11-07T09:00:00Z", ToUTC: "2300-01-01T00:00:00Z"}, "2026-11-07T10:00:00Z", 1, true}
	restated(t, leg, true, "", "")
	t.Run("control C1: main's save", func(t *testing.T) {
		withSeam(t, &spanNanoRange)
		restated(t, leg, true, netobs.ClosePositionNotSaved, "")
	})
}

// jsonClone is clone as it was at dc917f77, a JSON round trip: the
// control of TestCursorCloneFarFloor.
func jsonClone(c *Cursor) *Cursor {
	b, _ := json.Marshal(c)
	var out Cursor
	_ = json.Unmarshal(b, &out)
	return &out
}

// TestCursorCloneFarFloor (found under this PR's legs to the end of 9999):
// a span stated to the last instant of 9999 raises the capture floor, and
// so M, past year 9999, which JSON cannot hold. clone copies such a
// cursor whole, shares no memory with it, and copies an ordinary cursor
// exactly as the JSON round trip did. Control: the JSON round trip, which
// gives an empty cursor, so every later save of the connection failed as
// "a cursor of run """.
func TestCursorCloneFarFloor(t *testing.T) {
	far := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC).Add(HeartbeatGapMax + MaxSkew)
	c := &Cursor{Generation: 2, RunCounter: 5, RunID: testRun, Taken: 1, Digest: testDigest, M: far,
		FramesOutgoing: ptr(uint64(1)), DropsHolder: ptr(uint64(2)), FramesOverlong: ptr(uint64(4)), DropsDriver: ptr(uint64(3)),
		Spans: []HeldSpan{{FromUTC: "2026-11-07T09:00:00Z", ToUTC: "9999-12-31T23:59:59.999999999Z", CutUTC: "2026-11-07T10:00:00Z"}},
		Prior: &HeldPrior{PreviousEnd: "clean", StartedBy: "agent", Spans: []HeldSpan{}},
		Held:  &HeldGap{From: t0, To: t0, Cause: CauseSilent, Causes: 1, Gaps: 1}, Ifaces: []IfaceMark{{Packets: 1, RiseUTC: t0}}}
	got := c.clone()
	if !reflect.DeepEqual(got, c) {
		t.Fatalf("clone %+v, want %+v", got, c)
	}
	got.Spans[0].Owed, got.Prior.RunsSkipped, got.Held.Gaps, got.Ifaces[0].Packets = true, 9, 9, 9
	*got.FramesOutgoing, *got.DropsHolder, *got.FramesOverlong, *got.DropsDriver = 9, 9, 9, 9
	if c.Spans[0].Owed || c.Prior.RunsSkipped != 0 || c.Held.Gaps != 1 || c.Ifaces[0].Packets != 1 ||
		*c.FramesOutgoing != 1 || *c.DropsHolder != 2 || *c.FramesOverlong != 4 || *c.DropsDriver != 3 {
		t.Fatalf("the clone shares memory with the original: %+v", c)
	}
	near := *c
	near.M, near.Spans = t0, []HeldSpan{}
	if got, want := near.clone(), jsonClone(&near); !reflect.DeepEqual(got, want) {
		t.Fatalf("an ordinary cursor: clone %+v, the JSON round trip %+v", got, want)
	}
	t.Run("control: the JSON round trip", func(t *testing.T) {
		if got := jsonClone(c); got.RunID != "" {
			t.Fatalf("the round trip kept the cursor: %+v", got)
		}
	})
}
