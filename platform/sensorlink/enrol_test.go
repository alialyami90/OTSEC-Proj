package sensorlink

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
)

// P4-4-DE PR 2 (enrol.go; #809's split 7242627907): the enrolment the node
// hands the link, and the gaps and the node-hello it decides. V-15, V-9's
// second case, D4-132 item 6.1's branch for enrolled_at, and option (A)'s
// TestNeverWatchedReEnrolPaired (D1's ruling 7242591601 item 5, D3's
// conditions and D6's N4), each with its control. Desk only: the in-memory
// pipe, the rig's test clocks and a test source in place of the sensor;
// no sensor produced the records and no device was contacted.

// enrolledAt is the enrolment in force at at, generation gen, the
// position begun at began.
func enrolledAt(at time.Time, gen, began uint64) Enrolment {
	en := enrolment()
	en.Generation, en.Began, en.EnrolledAt = gen, began, at
	return en
}

// newEnrolled is a source for a sensor enrolled now while the node runs:
// the link was made at the node's start with no enrolment, and is handed
// en; no connection yet.
func newEnrolled(t *testing.T, gen uint64) (*gsrc, Enrolment) {
	r := newHealthRig(t)
	g := &gsrc{t: t, r: r, run: testRun, counter: 5, carrier: "up"}
	en := enrolledAt(r.now(), gen, gen)
	r.l.Enrol(bg, en)
	r.en = &en
	return g, en
}

// connect accepts run 5 as new with nothing buffered.
func (g *gsrc) connect() { g.t.Helper(); g.p = g.r.accepted(live02()) }

// TestGapNeverWatchedFromEnrolment (V-15; CH-45's link row): a sensor
// enrolled while the node runs, its first connection accepted at once, its
// backlog 90 s of heartbeats older than late_bound_s: a link gap from
// enrolled_at, from_bound, is open in the health stream within 60 s plus
// one node tick, and closes with covered false at the first current
// heartbeat. The same with the first current heartbeat 5 s after the
// enrolment: one closed record, covered false, from enrolled_at. Control
// (section 15's): a node that opens a gap only when a connection ends or a
// dial fails, which writes nothing in either case. Second case, no R: the
// first run flat from its first heartbeat, every carrier up: the
// never-watched gap closes unwatched at that heartbeat, and the blind gap
// that follows starts no later than its to_utc. Control: a node that
// holds no R, since the run had no rise, which starts the blind gap at W,
// about blind_after_s late.
func TestGapNeverWatchedFromEnrolment(t *testing.T) {
	backlog := func(t *testing.T) (*gsrc, Enrolment, map[string]string) {
		g, en := newEnrolled(t, 2)
		g.connect()
		g.ahead = -5 * time.Minute // older than late_bound_s: backlog
		g.live(7, true)
		open := g.openRecord()
		g.live(2, true)
		g.ahead = 0
		g.live(1, true)
		return g, en, open
	}
	g, en, open := backlog(t)
	if open == nil || open["cause"] != CauseLink || !fromOf(open).Equal(en.EnrolledAt) || open["from_bound"] != "true" || open["generation"] != "2" {
		t.Fatalf("records %v, want a link gap open from enrolled_at %s, from_bound, generation 2, within 60 s plus a tick", g.gaps(), en.EnrolledAt)
	}
	if d := g.lastGap(); d == nil || d["state"] != "closed" || d["covered"] != "false" || !fromOf(d).Equal(en.EnrolledAt) {
		t.Fatalf("records %v, want it closed unwatched at the first current heartbeat", g.gaps())
	}
	soon := func(t *testing.T) (*gsrc, Enrolment) {
		g, en := newEnrolled(t, 2)
		g.connect()
		g.r.pass(5 * time.Second)
		g.send(g.mk(true))
		return g, en
	}
	if g, en := soon(t); len(g.gaps()) != 1 || g.gaps()[0]["state"] != "closed" || g.gaps()[0]["covered"] != "false" || !fromOf(g.gaps()[0]).Equal(en.EnrolledAt) {
		t.Fatalf("5 s: records %v, want one closed record, covered false, from %s", g.gaps(), en.EnrolledAt)
	}
	t.Run("control: a gap only at a connection's end or a failed dial", func(t *testing.T) {
		withSeam(t, &enrolNoGap)
		if g, _, _ := backlog(t); len(g.gaps()) != 0 {
			t.Fatalf("records %v: the control wrote a gap", g.gaps())
		}
		if g, _ := soon(t); len(g.gaps()) != 0 {
			t.Fatalf("5 s: records %v: the control wrote a gap", g.gaps())
		}
	})
	// Second case: no R.
	flat := func(t *testing.T) (*gsrc, map[string]string, map[string]string) {
		g, _ := newEnrolled(t, 2)
		g.connect()
		g.live(1, false)
		closed := g.lastGap()
		g.live(int(DefaultBlindAfter/(10*time.Second))+3, false)
		var blind map[string]string
		for _, d := range g.gaps() {
			if d["cause"] == CauseBlind && blind == nil {
				blind = d
			}
		}
		return g, closed, blind
	}
	t.Run("second case: no R", func(t *testing.T) {
		g, closed, blind := flat(t)
		if closed == nil || closed["cause"] != CauseLink || closed["state"] != "closed" || closed["covered"] != "false" {
			t.Fatalf("records %v, want the never-watched gap closed unwatched at the first heartbeat", g.gaps())
		}
		if blind == nil || fromOf(blind).After(parseUTC(closed["to_utc"])) {
			t.Fatalf("records %v, want a blind gap from no later than %s", g.gaps(), closed["to_utc"])
		}
		t.Run("control: no R held", func(t *testing.T) {
			withSeam(t, &closeNoR)
			g, closed, blind := flat(t)
			if closed == nil || blind == nil || !fromOf(blind).After(parseUTC(closed["to_utc"]).Add(DefaultBlindAfter-30*time.Second)) {
				t.Fatalf("records %v: the control did not start the blind gap about blind_after_s late", g.gaps())
			}
		})
	})
}

// TestStartGapEnrolledAt (D4-125 item 2.7 (7)'s replacement; D4-132 item
// 6.1's branch, applied to enrolled_at): with no W and no copy, enrolled_at
// at or before the start's wall clock is the node-start gap's from_utc and
// the copy the start writes; later than it, the gap is from the epoch,
// marked clock_stepped, and the epoch is the copy, as for a copy later
// than the wall clock. Control: enrolled_at taken whatever its value, a
// later bound, which opens the gap after the wall clock.
func TestStartGapEnrolledAt(t *testing.T) {
	at0 := time.Date(2026, 11, 7, 10, 0, 0, 0, time.UTC)
	epoch := time.Unix(0, 0).UTC()
	start := func(ea time.Time) *openGap {
		var s skew
		s.wt.en = enrolledAt(ea, 2, 2)
		s.startGapLocked(time.Time{}, at0, time.Hour, DefaultBlindAfter)
		return s.wt.open
	}
	if g := start(at0); !g.from.Equal(at0) || g.stepped || !g.bound || g.gen != 2 {
		t.Fatalf("enrolled_at at the wall clock: %+v", g)
	}
	if g := start(at0.Add(1)); !g.from.Equal(epoch) || !g.stepped || !g.bound {
		t.Fatalf("enrolled_at 1 ns after the wall clock: %+v", g)
	}
	// Through a start: the record and the copy.
	run := func(t *testing.T, offset time.Duration) (*gsrc, time.Time) {
		g := newGsrc(t)
		g.writeFile()
		g.down()
		g.away(6, false, false)
		ea := g.r.now().Add(offset)
		en := enrolledAt(ea, 2, 2)
		g.r.en = &en
		g.up()
		g.idle(70 * time.Second) // a gap from the wall clock is written open once it has stood 60 s
		return g, ea
	}
	check := func(t *testing.T, offset time.Duration) string {
		g, ea := run(t, offset)
		want, stepped := ea, ""
		if offset > 0 {
			want, stepped = epoch, "true"
		}
		r := g.startGaps()
		if len(r) != 1 || r[0]["state"] != "open" || !fromOf(r[0]).Equal(want) || r[0]["from_bound"] != "true" || r[0]["clock_stepped"] != stepped {
			return fmt.Sprintf("records %v, want one node-start record open from %s, from_bound, clock_stepped %q", g.gaps(), want, stepped)
		}
		if cp := runFileCopy(t, g.r.path); !parseUTC(cp).Equal(want) {
			return fmt.Sprintf("the copy %q, want %s", cp, want)
		}
		return ""
	}
	for _, c := range []struct {
		name   string
		offset time.Duration
	}{{"an hour before the wall clock", -time.Hour}, {"at the wall clock", 0}, {"an hour after the wall clock", time.Hour}} {
		t.Run(c.name, func(t *testing.T) {
			if why := check(t, c.offset); why != "" {
				t.Fatal(why)
			}
		})
	}
	t.Run("control: enrolled_at taken whatever its value", func(t *testing.T) {
		withSeam(t, &startEnrolledAny)
		if why := check(t, time.Hour); why == "" {
			t.Fatal("the control passed")
		} else {
			t.Logf("control fails: %s", why)
		}
	})
}

// TestGapLostDatabaseEnrolledAt (V-9's second case): the sensor database
// and the run file both deleted while the node and the sensor are stopped
// for ten minutes, the enrolment handed at the start: the start gap
// reaches back to enrolled_at, with from_bound, and the node-hello under
// that enrolment carries no taken. Control: main's epoch, enrolled_at
// ignored. The second case's "no source port until a re-arm" is the
// dialer's (PR 6).
func TestGapLostDatabaseEnrolledAt(t *testing.T) {
	run := func(t *testing.T) (*gsrc, Enrolment) {
		g := newGsrc(t)
		ea := g.r.now().Add(-time.Hour)
		en := enrolledAt(ea, 2, 1)
		g.r.en = &en
		g.live(6, true)
		g.writeFile()
		g.down()
		g.away(60, false, false)
		g.r.loseDatabase()
		if err := os.Remove(g.r.path); err != nil {
			t.Fatal(err)
		}
		g.up()
		return g, en
	}
	g, en := run(t)
	nh, err := g.r.l.NodeHello(bg, en)
	if err != nil || nh.Taken != nil {
		t.Fatalf("node-hello %+v (%v), want no taken", nh, err)
	}
	g.restartSensor()
	g.reconnect(true)
	g.live(2, true)
	if d := g.startClosed(); d == nil || !fromOf(d).Equal(en.EnrolledAt) || d["from_bound"] != "true" || d["covered"] != "false" {
		t.Fatalf("records %v, want the node-start gap from enrolled_at %s, from_bound, closed unwatched", g.gaps(), en.EnrolledAt)
	}
	t.Run("control: the epoch", func(t *testing.T) {
		withSeam(t, &startEnrolledEpoch)
		g, en := run(t)
		if r := g.startGaps(); len(r) == 0 || fromOf(r[0]).Equal(en.EnrolledAt) {
			t.Fatalf("records %v: the control started from enrolled_at", g.gaps())
		}
	})
}

// uncovered is the from_utc of each open record that no later closed
// record pairs, read as CH-45 reads it: still open, so uncovered from its
// from_utc. pairAny is the control's reader, which pairs an open record
// with any later closed record of the sensor, whatever its from_utc.
func uncovered(recs []map[string]string, pairAny bool) []string {
	var out []string
	if pairAny {
		var open []map[string]string
		for _, d := range recs {
			if d["state"] == "open" {
				open = append(open, d)
			} else {
				open = nil
			}
		}
		for _, d := range open {
			out = append(out, d["from_utc"])
		}
		return out
	}
	for _, d := range unpaired(recs, false) {
		out = append(out, d["from_utc"])
	}
	return out
}

// TestNeverWatchedReEnrolPaired (option (A); D1's ruling 7242591601 item 5
// on #809): a sensor never watched, enrolled again while its gap stands.
//   - A new, a restart, a rekey, a restart, then a current heartbeat: every
//     record has one from_utc, the first enrolment's enrolled_at, and one
//     closed record pairs every open one on sensor_id and from_utc, CH-45's
//     pairing fields. Each record carries the generation in force at its
//     gap's open (D3's N5), and causes names no enrolment (D4).
//   - The same with the re-enrolment while the node runs, no restart
//     between the two enrolments (D6's N4).
//   - The residual (D3's condition): the run file lost between the starts.
//     The first open records stay unpaired and read as uncovered from the
//     first enrolled_at, and sensor-state-unread stands with cause
//     run-file.
//
// Controls: a gap opened again at each enrolment, which leaves the first
// open record unpaired; for the restarts, the standing gap's start left
// out of the run file's copy (CH-18's item); for the residual, a reader
// that reads an unpaired open record as closed.
func TestNeverWatchedReEnrolPaired(t *testing.T) {
	restarts := func(t *testing.T, loseFile bool) (*gsrc, Enrolment, Enrolment) {
		g, en1 := newEnrolled(t, 1)
		g.connect()
		g.idle(70 * time.Second)
		g.writeFile()
		g.down()
		g.away(6, false, false)
		g.up()
		g.idle(10 * time.Second)
		g.r.pass(time.Minute)
		en2 := enrolledAt(g.r.now(), 2, 2)
		g.r.l.Enrol(bg, en2)
		g.r.en = &en2
		g.writeFile()
		g.away(6, false, false) // the node stops with no connection open
		if loseFile {
			if err := os.Remove(g.r.path); err != nil {
				t.Fatal(err)
			}
		}
		g.up()
		g.restartSensor()
		g.reconnect(true)
		g.live(2, true)
		return g, en1, en2
	}
	running := func(t *testing.T) (*gsrc, Enrolment, Enrolment) {
		g, en1 := newEnrolled(t, 1)
		g.connect()
		g.idle(70 * time.Second)
		en2 := enrolledAt(g.r.now(), 2, 2)
		g.r.l.Enrol(bg, en2)
		g.idle(70 * time.Second)
		g.live(2, true)
		return g, en1, en2
	}
	// paired is "" when every record is from en1's enrolled_at, the last
	// one closed and unwatched, none unpaired, each carrying gens[i], and
	// no enrolment named in causes.
	paired := func(g *gsrc, en1 Enrolment, gens []string) string {
		recs := g.gaps()
		if len(recs) != len(gens) {
			return fmt.Sprintf("records %v, want %d", recs, len(gens))
		}
		for i, d := range recs {
			if !fromOf(d).Equal(en1.EnrolledAt) || d["from_bound"] != "true" || d["generation"] != gens[i] || strings.Contains(d["causes"], "enrol") {
				return fmt.Sprintf("record %d %v: want from %s, from_bound, generation %s, no enrolment cause", i, d, en1.EnrolledAt, gens[i])
			}
		}
		if last := recs[len(recs)-1]; last["state"] != "closed" || last["covered"] != "false" {
			return fmt.Sprintf("last record %v, want closed unwatched", last)
		}
		if n := len(unpaired(recs, false)); n != 0 {
			return fmt.Sprintf("records %v: %d open records unpaired", recs, n)
		}
		return ""
	}
	t.Run("two restarts", func(t *testing.T) {
		g, en1, _ := restarts(t, false)
		if why := paired(g, en1, []string{"1", "1", "2", "2"}); why != "" {
			t.Fatal(why)
		}
		for _, c := range []struct {
			name string
			seam *bool
		}{{"a gap opened again at each enrolment", &enrolGapReopen}, {"the gap's start out of the copy", &copyNoBound}} {
			t.Run("control: "+c.name, func(t *testing.T) {
				withSeam(t, c.seam)
				g, en1, _ := restarts(t, false)
				if n := len(unpaired(g.gaps(), false)); n == 0 {
					t.Fatalf("records %v: the control left no open record unpaired", g.gaps())
				}
				_ = en1
			})
		}
	})
	t.Run("re-enrolled while the node runs", func(t *testing.T) {
		g, en1, _ := running(t)
		if why := paired(g, en1, []string{"1", "1"}); why != "" {
			t.Fatal(why)
		}
		t.Run("control: a gap opened again at each enrolment", func(t *testing.T) {
			withSeam(t, &enrolGapReopen)
			g, _, _ := running(t)
			if n := len(unpaired(g.gaps(), false)); n == 0 {
				t.Fatalf("records %v: the control left no open record unpaired", g.gaps())
			}
		})
	})
	t.Run("the residual: the run file lost between the starts", func(t *testing.T) {
		g, en1, en2 := restarts(t, true)
		first := canonUTC(en1.EnrolledAt)
		un := uncovered(g.gaps(), false)
		if len(un) == 0 || un[0] != first {
			t.Fatalf("records %v: uncovered from %v, want from %s", g.gaps(), un, first)
		}
		if d := g.startClosed(); d == nil || !fromOf(d).Equal(en2.EnrolledAt) {
			t.Fatalf("records %v: the last start's gap is not from the live enrolled_at %s", g.gaps(), en2.EnrolledAt)
		}
		if g.r.h.runFile != "lost" || g.r.al.count(AlarmStateUnread) == 0 {
			t.Fatalf("run file %q, raises %v: want sensor-state-unread, cause run-file", g.r.h.runFile, g.r.al.list)
		}
		t.Run("control: an unpaired open record read as closed", func(t *testing.T) {
			if un := uncovered(g.gaps(), true); len(un) != 0 && un[0] == first {
				t.Fatalf("the control read %s as uncovered", first)
			}
		})
	})
}

// TestReplaceTailAcrossRestart (C13's H-11; CH-12, CH-18): a run whose last
// hello states newest_seq 120 with T at 100; the node restarted; then a
// replace whose old host never connects again: ReplaceTail writes one
// sensor.run-loss of run 5 counting the tail as 20, counted by the node,
// from the cursor. Control: newest_seq kept in memory only, which after
// the restart counts nothing.
func TestReplaceTailAcrossRestart(t *testing.T) {
	run := func(t *testing.T) []map[string]string {
		r := newHealthRig(t)
		h := hello02()
		h.FirstSeq, h.NewestSeq = "101", "120"
		r.accepted(h).end()
		r.restart()
		if err := r.l.ReplaceTail(bg, 3); err != nil {
			t.Fatal(err)
		}
		var out []map[string]string
		for _, d := range r.sink.of(EventRunLoss) {
			if d["counted_by"] == "node" {
				out = append(out, d)
			}
		}
		return out
	}
	got := run(t)
	if len(got) != 1 || got[0]["records_lost"] != "20" || got[0]["run_id"] != testRun || got[0]["run_counter"] != "5" || got[0]["generation"] != "2" {
		t.Fatalf("the node's tail events %v, want one of 20 for run 5 under generation 2", got)
	}
	t.Run("control: newest_seq in memory only", func(t *testing.T) {
		withSeam(t, &tailMemOnly)
		if got := run(t); len(got) != 0 {
			t.Fatalf("the control wrote %v", got)
		}
	})
}

// TestCarryOverOwedMarks (H-8 (iii), TestCarryOverStartGeneration's second
// leg; section 1.3, "A position that reads as none ... does not drop what
// it still owes"): run 5 owes a lost gap and a prior's run loss, the
// health stream down; the enrolment handed after a rekey begins the
// position again, so run 5's cursor reads as none; the rekey's first
// hello, a new run, is killed between the writes and the save, then
// accepted. Run 5's events are written under run 5's identity while its
// cursor still stood, once before the kill and once after: twice, never
// not at all. Control: the cursor replaced before what it owes is written,
// which loses both.
func TestCarryOverOwedMarks(t *testing.T) {
	run := func(t *testing.T) (n int, why string) {
		var r *rig
		stood := true
		r = newRig(t, func(o *Options) {
			inner := o.Owed
			o.Owed = func(ctx context.Context, w Owed) error {
				if isRun5(w) {
					// The saved cursor is still run 5's, its marks set.
					b, _ := r.cs.SourceCursor(ctx)
					c, err := decodeCursor(b)
					stood = stood && err == nil && c.RunID == testRun && c.Generation == 2 && c.Prior != nil && c.Prior.Owed
				}
				return inner(ctx, w)
			}
		})
		run5Owing(t, r)
		r.mu.Lock()
		r.owedE, r.owed = nil, nil
		r.mu.Unlock()
		en := enrolment()
		en.Generation, en.Began = 3, 3
		h := hello02()
		h.Generation = "3"
		r.cs.failNext(1)
		p := r.dial(en)
		p.send(h)
		if got := p.closed(); got != netobs.ClosePositionNotSaved {
			return 0, fmt.Sprintf("the killed hello closed %q", got)
		}
		r.accepted6(en, h)
		for _, w := range r.owedNow() {
			if isRun5(w) {
				n++
			}
		}
		if !stood {
			return n, "run 5's events were written after its cursor was replaced"
		}
		return n, ""
	}
	if n, why := run(t); why != "" || n != 2 {
		t.Fatalf("run 5's owed writes %d (%s), want 2", n, why)
	}
	t.Run("control: the cursor replaced first", func(t *testing.T) {
		withSeam(t, &replacedDropped)
		if n, _ := run(t); n != 0 {
			t.Fatalf("the control wrote run 5's events %d times", n)
		}
	})
}
