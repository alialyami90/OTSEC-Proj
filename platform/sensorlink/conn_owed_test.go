package sensorlink

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
)

// Option (a) for the cursor's bound (D1's ruling on #732, with D3's
// 6948579191 and D6's 6948584141): what a replaced cursor owes is written
// before row 6's save, and the cursor holds one run. The control for each
// test below is the reviewed code's carry (8e5528ea), which saves the new
// run with the old run's owed events carried and unwritten.

// run5Owing has run 5 accepted while the health stream is down, so its
// prior and its one lost span stay owed in the saved cursor.
func run5Owing(t *testing.T, r *rig) {
	t.Helper()
	r.owedE = errors.New("test: the health stream is down")
	h := hello02()
	h.DropsChannel, h.Lost = "1", []netobs.Span{lspan("09:30:00", "09:31:00")}
	h.Prior.RecordsLost, h.Prior.Lost = "3", []netobs.Span{lspan("09:00:00", "09:01:00")}
	r.accepted(h).end()
	if c := cursorNow(t, r.cs); !c.Prior.Owed || !c.Spans[0].Owed {
		t.Fatalf("run 5 owes nothing: %+v", c)
	}
}

// run6 is a new run after run 5.
func run6() *netobs.SensorHello {
	h := hello02()
	h.RunCounter, h.RunID, h.Prior.RunsSkipped = "6", testRun2, "0"
	return h
}

// raised reports whether a raise of name contains text.
func (r *rig) raised(name, text string) bool {
	r.al.mu.Lock()
	defer r.al.mu.Unlock()
	for _, a := range r.al.list {
		if strings.HasPrefix(a, name+":") && strings.Contains(a, text) {
			return true
		}
	}
	return false
}

func (r *rig) owedNow() []Owed {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Owed(nil), r.owed...)
}

// isRun5 reports whether o is run 5's owed events under run 5's identity.
func isRun5(o Owed) bool {
	return o.Generation == 2 && o.RunCounter == 5 && o.RunID == testRun && o.Prior != nil && len(o.Spans) == 1 &&
		o.Spans[0].FromUTC == "2026-11-07T09:30:00Z"
}

// D6's condition 2 and D3's condition 4 (D3 3 in D1's ruling): run 5's
// owed write fails at its hello, which raises and stays open. Run 6's
// hello then closes position-not-saved with the count of unwritten
// events, the saved cursor byte for byte run 5's, nothing written and no
// pin kept. Once the stream is back, the next hello writes run 5's events
// under run 5's identity, saves, is accepted, and then writes run 6's.
func TestRow6OwedWriteFails(t *testing.T) {
	r := newRig(t, nil)
	r.owedE = errors.New("test: the health stream is down")
	h := hello02()
	h.DropsChannel, h.Lost = "1", []netobs.Span{lspan("09:30:00", "09:31:00")}
	h.Prior.RecordsLost, h.Prior.Lost = "3", []netobs.Span{lspan("09:00:00", "09:01:00")}
	p := r.accepted(h)
	p.stillOpen()
	if n := r.al.count(AlarmPositionNotSaved); n != 1 || !r.raised(AlarmPositionNotSaved, "2 owed events of run "+testRun) {
		t.Fatalf("mid-run failure not raised: %v", r.al.list)
	}
	p.end()
	before := mustJSON(t, cursorNow(t, r.cs))

	en := enrolment()
	en.Generation, en.Began = 3, 1
	h6 := run6()
	h6.Generation = "3"
	p = r.dial(en)
	p.send(h6)
	if got := p.closed(); got != netobs.ClosePositionNotSaved {
		t.Fatalf("close %q", got)
	}
	if n := r.al.count(AlarmPositionNotSaved); n != 2 || !r.raised(AlarmPositionNotSaved, "2 owed events of run "+testRun+" were not written") {
		t.Fatalf("raises %v", r.al.list)
	}
	if after := mustJSON(t, cursorNow(t, r.cs)); string(after) != string(before) {
		t.Fatalf("the cursor changed:\n%s\n%s", before, after)
	}
	if v, _ := r.pins.PinnedBy(3); v != "" || len(r.owedNow()) != 0 {
		t.Fatalf("run 6 kept pin %q, owed %+v", v, r.owedNow())
	}

	r.mu.Lock()
	r.owedE = nil
	r.mu.Unlock()
	r.accepted6(en, h6)
	w := r.owedNow()
	if len(w) != 2 || !isRun5(w[0]) || w[1].RunCounter != 6 || w[1].Generation != 3 || w[1].RunID != testRun2 {
		t.Fatalf("owed %+v", w)
	}
	if c := cursorNow(t, r.cs); c.RunCounter != 6 || c.Prior.Owed {
		t.Fatalf("cursor %+v", c)
	}
}

// accepted6 dials under en and has h accepted (its ack of first_seq - 1).
func (r *rig) accepted6(en Enrolment, h *netobs.SensorHello) *peer {
	r.t.Helper()
	p := r.dial(en)
	p.send(h)
	p.ack(num(h.FirstSeq) - 1)
	p.end()
	return p
}

// D3's condition 1: owed events with no Options.Owed close
// position-not-saved at run 6's hello, the cursor unchanged: never a
// silent drop.
func TestRow6OwedNoWriter(t *testing.T) {
	r := newRig(t, func(o *Options) { o.Owed = nil })
	h := hello02()
	h.Prior.RecordsLost, h.Prior.Lost = "3", []netobs.Span{lspan("09:00:00", "09:01:00")}
	r.accepted(h).end()
	before := mustJSON(t, cursorNow(t, r.cs))
	p := r.dial(enrolment())
	p.send(run6())
	if got := p.closed(); got != netobs.ClosePositionNotSaved || r.al.count(AlarmPositionNotSaved) != 1 ||
		!r.raised(AlarmPositionNotSaved, "no writer") {
		t.Fatalf("close %q, raises %v", got, r.al.list)
	}
	if after := mustJSON(t, cursorNow(t, r.cs)); string(after) != string(before) {
		t.Fatalf("the cursor changed")
	}
}

// D6's condition 3 and D3's condition 2: the write succeeds and row 6's
// save fails, the kill's stand-in. The old cursor stays with its marks,
// and the next hello writes the same events again, with the same
// identity, and is accepted: twice, never not at all. Control: the marks
// cleared before the save (the second hello writes run 5 nothing).
func TestRow6SaveFailsWritesAgain(t *testing.T) {
	r := newRig(t, nil)
	run5Owing(t, r)
	r.mu.Lock()
	r.owedE = nil
	r.mu.Unlock()
	r.cs.failNext(1)
	p := r.dial(enrolment())
	p.send(run6())
	if got := p.closed(); got != netobs.ClosePositionNotSaved {
		t.Fatalf("close %q", got)
	}
	if w := r.owedNow(); len(w) != 1 || !isRun5(w[0]) {
		t.Fatalf("owed %+v", w)
	}
	if c := cursorNow(t, r.cs); c.RunCounter != 5 || !c.Prior.Owed {
		t.Fatalf("cursor %+v", c)
	}
	r.accepted(run6()).end()
	w := r.owedNow()
	if len(w) != 3 || !isRun5(w[1]) || w[2].RunID != testRun2 {
		t.Fatalf("owed %+v", w)
	}
	if string(mustJSON(t, w[0])) != string(mustJSON(t, w[1])) {
		t.Fatalf("the repeat's identity differs:\n%s\n%s", mustJSON(t, w[0]), mustJSON(t, w[1]))
	}
}

// D6's condition 4 (H-8's leg): a cursor that reads as none (its
// generation below Began) with owed marks set has them written under its
// own identity before the new run's save. Control: the old marks dropped.
func TestRow6PositionReadsAsNone(t *testing.T) {
	r := newRig(t, nil)
	run5Owing(t, r)
	r.mu.Lock()
	r.owedE = nil
	r.mu.Unlock()
	en := enrolment()
	en.Generation, en.Began = 3, 3
	h := hello02() // run 5 again: the position reads as none, so a new run
	h.Generation = "3"
	r.accepted6(en, h)
	w := r.owedNow()
	if len(w) != 2 || !isRun5(w[0]) || w[1].Generation != 3 {
		t.Fatalf("owed %+v", w)
	}
}

// owedKeys is each owed event's key as D4's N4 on #732 states it: for the
// run loss, the sensor, run_id and run_counter; for a lost gap, the
// sensor, run_id, from_utc, to_utc and the cut end. withGen adds the
// generation (the control).
func owedKeys(o Owed, withGen bool) []string {
	pre := testSensor + "|" + o.RunID
	if withGen {
		pre += "|" + strconv.FormatUint(o.Generation, 10)
	}
	var k []string
	if o.Prior != nil {
		k = append(k, "run-loss|"+pre+"|"+strconv.FormatUint(o.RunCounter, 10))
	}
	for _, s := range o.Spans {
		k = append(k, "gap|"+pre+"|"+s.FromUTC+"|"+s.ToUTC+"|"+s.CutUTC)
	}
	return k
}

// D4's N4 on #732, D4's probe: run 5 owing; the in-run write passes and
// the save that clears its marks fails; the run then resumes under a new
// generation (row 5b) and writes the same events again. The repeat
// differs only in generation, and is the same events under the stated
// key. Control: a key that includes generation (the repeat reads as new
// events).
func TestOwedRepeatAcrossRow5b(t *testing.T) {
	var r *rig
	var once atomic.Bool
	r = newRig(t, func(o *Options) {
		inner := o.Owed
		o.Owed = func(ctx context.Context, w Owed) error {
			err := inner(ctx, w)
			if err == nil && once.CompareAndSwap(false, true) {
				r.cs.failNext(1) // the save that clears the marks
			}
			return err
		}
	})
	run5Owing(t, r)
	r.mu.Lock()
	r.owedE = nil
	r.mu.Unlock()
	resume5 := func(gen string) *netobs.SensorHello {
		h := resume(1, 20)
		h.Generation, h.DropsChannel, h.Lost = gen, "1", []netobs.Span{lspan("09:30:00", "09:31:00")}
		return h
	}
	p := r.accepted(resume5("2"))
	p.stillOpen()
	if n := r.al.count(AlarmPositionNotSaved); n != 2 {
		t.Fatalf("the failed clearing save not raised: %v", r.al.list)
	}
	p.end()
	if c := cursorNow(t, r.cs); c.Generation != 2 || !c.Prior.Owed || !c.Spans[0].Owed {
		t.Fatalf("cursor %+v", c)
	}
	en := enrolment()
	en.Generation = 3
	r.accepted6(en, resume5("3"))
	w := r.owedNow()
	if len(w) != 2 || !isRun5(w[0]) || w[1].Generation != 3 {
		t.Fatalf("owed %+v", w)
	}
	same := w[1]
	same.Generation = w[0].Generation
	if a, b := mustJSON(t, w[0]), mustJSON(t, same); string(a) != string(b) {
		t.Fatalf("the repeat differs beyond generation:\n%s\n%s", a, mustJSON(t, w[1]))
	}
	if a, b := owedKeys(w[0], false), owedKeys(w[1], false); len(a) != 2 || !slices.Equal(a, b) {
		t.Fatalf("keys %v and %v", a, b)
	}
	if slices.Equal(owedKeys(w[0], true), owedKeys(w[1], true)) {
		t.Fatal("control: a key with generation reads the repeat as the same")
	}
	if c := cursorNow(t, r.cs); c.Generation != 3 || c.Prior.Owed || c.Spans[0].Owed {
		t.Fatalf("cursor %+v", c)
	}
}

// D6's condition 5: a hello that closes at rows 1 to 7 writes nothing of
// what the cursor owes. Control: the write before JudgeHello's verdict.
func TestOwedOnlyAfterAccept(t *testing.T) {
	r := newRig(t, nil)
	run5Owing(t, r)
	r.mu.Lock()
	r.owedE = nil
	r.mu.Unlock()
	bad := run6()
	bad.BufferBytes = "1024" // row 1
	binding := run6()
	binding.Generation = "1" // row 2
	regressed := run6()
	regressed.RunCounter = "4" // row 3
	forked := run6()
	forked.RunCounter = "5" // row 4
	noPrior := run6()
	noPrior.Prior = nil // row 6 without prior
	pin := run6()
	pin.PinnedBy = "console" // row 7
	for i, h := range []*netobs.SensorHello{bad, binding, regressed, forked, noPrior, pin} {
		p := r.dial(enrolment())
		p.send(h)
		if got := p.closed(); got == "" {
			t.Fatalf("hello %d not closed", i)
		}
		if w := r.owedNow(); len(w) != 0 {
			t.Fatalf("hello %d wrote %+v", i, w)
		}
	}
}

// D3's condition 4 (D1's "D3 3"): an owed write that fails mid-run, at a
// tick, raises and the connection stays open, the marks kept. Control: the
// error dropped, as the reviewed code did (nothing raised).
func TestOwedFailsInRunRaises(t *testing.T) {
	r := newRig(t, nil)
	p := r.accepted(hello02())
	r.mu.Lock()
	r.owedE = errors.New("test: the health stream is down")
	r.mu.Unlock()
	r.tickAfter(p, spanTick(1, lspan("09:00:00", "09:10:00")))
	p.send(obs02(1))
	p.ack(1)
	p.stillOpen()
	if r.al.count(AlarmPositionNotSaved) != 1 || !r.raised(AlarmPositionNotSaved, "1 owed events") {
		t.Fatalf("raises %v", r.al.list)
	}
	if c := cursorNow(t, r.cs); !c.Spans[0].Owed {
		t.Fatalf("mark cleared: %+v", c.Spans)
	}
}

// D6's condition 1, R-5's worst-case leg, on section 1.4's text form
// (D1's ruling 6948593988 on #732): the largest cursor the intake can
// hold, built through admit and markLost (8 spans and 8 prior spans, both
// marks set, unclean and enrolment, every number at 20 digits, write_no
// and the baselines of part 2b filled), committed
// with a record through Record.SourceCursor, has each of its 48 span time
// fields at 30 octets and is exactly the form's 2,068 bytes (section 1.4's
// table, restated by D1 on #811), under MaxLinkCursorBytes. Controls: the
// JSON form of part 1, which costs more than the form's bound for the
// same cursor; and spans stated with a short fraction (.5Z), which the
// 30-octet check refuses as not the worst case (D6's N1 on #809).
func TestCursorWorstCaseFits(t *testing.T) {
	b, got := worstCase(t, time.Date(2026, 11, 7, 0, 0, 0, 123456789, time.UTC))
	const formMax = 2068 // section 1.4's table; D1's restatement on #811
	if bad := shortSpanTimes(b); len(bad) != 0 {
		t.Fatalf("not the worst case: span time fields %v", bad)
	}
	t.Logf("worst-case cursor %d bytes (the form's bound %d, MaxLinkCursorBytes %d)", len(b), formMax, MaxLinkCursorBytes)
	if len(b) != formMax {
		t.Fatalf("%d bytes, want %d", len(b), formMax)
	}
	// The control: part 1's JSON form of the same cursor.
	if n := len(mustJSON(t, got)); n <= formMax {
		t.Fatalf("the JSON form is %d bytes, within the form's bound", n)
	} else {
		t.Logf("the JSON form (part 1) %d bytes", n)
	}
	t.Run("control: spans with a short fraction", func(t *testing.T) {
		b, _ := worstCase(t, time.Date(2026, 11, 7, 0, 0, 0, 500000000, time.UTC))
		if bad := shortSpanTimes(b); len(bad) != netobs.MaxLostSpans*2*3 {
			t.Fatalf("%d span time fields refused, want 48: %v", len(bad), bad)
		}
	})
}

// shortSpanTimes is each of b's span time fields not at 30 octets.
func shortSpanTimes(b []byte) []string {
	f := strings.Split(string(b), " ")
	var out []string
	for _, i := range spanTimeFields() {
		if len(f[i]) != 30 {
			out = append(out, fmt.Sprintf("%d %q", i, f[i]))
		}
	}
	return out
}

// worstCase builds R-5's worst-case cursor with the spans' times from
// base, and returns it as committed.
func worstCase(t *testing.T, base time.Time) ([]byte, *Cursor) {
	t.Helper()
	const top = uint64(18446744073709551615)
	f := canonUTC
	var spans []netobs.Span
	for i := range netobs.MaxLostSpans {
		a := base.Add(time.Duration(i) * time.Hour)
		spans = append(spans, netobs.Span{FromUTC: f(a), ToUTC: f(a.Add(30 * time.Minute))})
	}
	recv := base.Add(9 * time.Hour)
	var cut, opened uint64
	taken := top - 2
	tp := top
	c := &Cursor{Generation: top, RunCounter: top, RunID: testRun, Taken: taken, G: top, D: top,
		Refused: top, Dropped: top, Ds: top, NewestSeq: top, Digest: testDigest, WriteNo: top,
		FramesOutgoing: &tp, DropsHolder: &tp, FramesOverlong: &tp, DropsDriver: &tp, Egress: EgressCarried,
		Spans: admit(nil, spans, f(recv), recv, &cut, &opened),
		Prior: &HeldPrior{RunsSkipped: top, RecordsLost: top, PreviousEnd: "unclean", StartedBy: "enrolment", Owed: true,
			Spans: admit(nil, spans, f(recv), recv, &cut, &opened)}}
	r := newRig(t, nil)
	saveTestCursor(t, r, c)
	r.mu.Lock()
	r.owedE = errors.New("test: keep the owed marks")
	r.mu.Unlock()
	en := Enrolment{SensorID: testSensor, Generation: top, Began: 1, ConfigDigest: testDigest}
	h := resume(0, 0)
	h.Generation, h.RunCounter = strconv.FormatUint(top, 10), strconv.FormatUint(top, 10)
	h.FirstSeq, h.NewestSeq, h.DropsChannel = strconv.FormatUint(taken+1, 10), strconv.FormatUint(top, 10), strconv.FormatUint(top, 10)
	p := r.dial(en)
	p.send(h)
	p.ack(taken)
	// markLost writes at most 8 windows, prior's first: the second record
	// marks the run's own spans.
	for i := uint64(1); i <= 2; i++ {
		o := obs02(1)
		o.Seq = strconv.FormatUint(taken+i, 10)
		p.send(o)
		p.ack(taken + i)
	}
	p.end()
	b, err := r.cs.SourceCursor(bg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decodeCursor(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(storedObs(t, r.s)) != 2 || !got.Spans[7].Marked || !got.Prior.Spans[7].Marked || !got.Spans[0].Owed ||
		got.WriteNo != top || got.DropsDriver == nil || *got.DropsDriver != top {
		t.Fatalf("not the worst case: %s", b)
	}
	return b, got
}
