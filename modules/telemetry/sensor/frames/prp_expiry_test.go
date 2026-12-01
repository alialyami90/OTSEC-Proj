package frames

import (
	"testing"
	"time"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The PRP discard's expiry clock, as D1 ruled on #884 (D4-145, option
// (a)): each copy is judged on its own time; entries expire on the lowest
// progress over the a and b interfaces, or the largest over all when there
// is none; a frame below that clock less the window is passed, inserts
// nothing, and counts in prp_unchecked; and the expiry order holds at most
// prp_table_entries slots after every frame. Evidence class: desk.

// rctFrame is a PRP frame of source src, numbered seq, on lan.
func rctFrame(src byte, seq uint16, lan uint8) []byte {
	f := ether(0x20, src, 0x0800, payload(46, byte(seq)))
	f[14], f[15] = byte(seq>>8), byte(seq)
	return withRCT(f, seq, lan)
}

// judgeAt advances interface i to ns, then judges f there.
func judgeAt(p *prp, i int, ns int64, f []byte, lan string) bool {
	p.advance(i, ns)
	return p.judge(f, ns, lan)
}

// live is the expiry order's live slots.
func live(p *prp) int { return len(p.order) - p.head }

// TestPRPOutcomes: D2's sum (7315049549). Every frame with an RCT lands in
// exactly one outcome: entered as a first copy, discarded, mismatched, a
// repeat (same LAN, a third copy, or more than the window from the first
// in its own time), table full, or unchecked. prp_wrong_lan is on top.
func TestPRPOutcomes(t *testing.T) {
	p := newPRP(400, 4, []bool{true, true})
	ns := t0.UnixNano()
	n := 0
	j := func(i int, at int64, f []byte, lan string) {
		n++
		judgeAt(p, i, at, f, lan)
	}
	j(1, ns-1, ether(1, 2, 0x0800, payload(46, 0)), "b") // no RCT: not judged
	n--
	j(0, ns, rctFrame(1, 1, lanA), "a")   // entered
	j(1, ns+1, rctFrame(1, 1, lanB), "b") // discarded
	j(1, ns+2, rctFrame(1, 1, lanB), "b") // a third copy: repeat
	j(0, ns+3, rctFrame(1, 2, lanA), "a") // entered
	j(0, ns+4, rctFrame(1, 2, lanA), "a") // same LAN: repeat
	j(0, ns+5, rctFrame(1, 3, lanA), "a") // entered
	altered := rctFrame(1, 3, lanB)
	altered[20] ^= 1
	j(1, ns+6, altered, "b")                        // mismatched
	j(0, ns+7, rctFrame(1, 4, lanA), "a")           // entered: the table is full
	j(0, ns+8, rctFrame(1, 5, lanA), "a")           // table full
	j(1, ns+300e6, rctFrame(1, 4, lanB), "b")       // within the window: discarded
	p.advance(0, ns+600e6)                          // both LANs past the window:
	p.advance(1, ns+600e6)                          // entries 1 to 4 expire
	j(0, ns+600e6, rctFrame(1, 6, lanA), "a")       // entered
	j(1, ns+600e6, rctFrame(1, 6, lanB), "b")       // discarded
	j(0, ns+700e6, rctFrame(1, 9, lanA), "b")       // entered, wrong LAN
	j(1, ns+700e6+500e6, rctFrame(1, 9, lanB), "b") // the live entry, 500 ms away in its own time: repeat
	j(0, ns, rctFrame(1, 7, lanA), "a")             // below the clock less the window: unchecked
	c := p.prpCounts
	sum := p.entered + c.Discards + c.Mismatched + p.repeats + c.TableFull + c.Unchecked
	if sum != uint64(n) {
		t.Errorf("outcomes sum to %d for %d RCT frames: entered %d, discards %d, mismatched %d, repeats %d, table full %d, unchecked %d",
			sum, n, p.entered, c.Discards, c.Mismatched, p.repeats, c.TableFull, c.Unchecked)
	}
	for name, v := range map[string]uint64{"entered": p.entered, "discards": c.Discards, "mismatched": c.Mismatched,
		"repeats": p.repeats, "table full": c.TableFull, "unchecked": c.Unchecked, "wrong lan": c.WrongLAN} {
		if v == 0 {
			t.Errorf("no frame was %s", name)
		}
	}
}

// TestPRPReadOutOfOrder: D6's P2 and D2's probe on #884. LAN A's copy and
// then many LAN A PRP frames over a second or two are read before LAN B's
// copy at +5 ms: the pair is still discarded, and nothing is unchecked.
// Control: the same frames read in time order. Mutant: expiry on the
// newest time read (the rule at 4fceb4c6), which passes LAN B's copy.
func TestPRPReadOutOfOrder(t *testing.T) {
	for _, c := range []struct {
		name      string
		n         int
		gap       time.Duration
		timeOrder bool
	}{
		{"D6's P2: ten frames over 1 s, LAN A read first", 10, 100 * time.Millisecond, false},
		{"D2's probe: 67 frames at 30 ms, LAN A read first", 67, 30 * time.Millisecond, false},
		{"control: D6's P2 read in time order", 10, 100 * time.Millisecond, true},
	} {
		s, _, a, _ := newTestStage(t, Config{Slots: []Slot{{1, "a"}, {2, "b"}}})
		pa, pb := newP1(1), newP1(2)
		ns := t0.UnixNano()
		pb.frame(ns-100e6, ether(0x20, 0x15, 0x0800, payload(46, 0))) // LAN B's progress before the pair
		mustRead(t, s, 2, pb.take())
		pa.frame(ns, rctFrame(1, 5, lanA))
		pb.frame(ns+5e6, rctFrame(1, 5, lanB))
		if c.timeOrder {
			mustRead(t, s, 1, pa.take())
			mustRead(t, s, 2, pb.take())
		}
		for i := range c.n {
			pa.frame(ns+int64(i+1)*c.gap.Nanoseconds(), rctFrame(1, uint16(100+i), lanA))
		}
		mustRead(t, s, 1, pa.take())
		mustRead(t, s, 2, pb.take())
		s.Finish()
		st, _ := a.last(t)
		if st.W[pipe3.SPRPDiscards] != 1 || st.W[pipe3.SPRPUnchecked] != 0 {
			t.Errorf("%s: discards %d (want 1), unchecked %d (want 0)", c.name, st.W[pipe3.SPRPDiscards], st.W[pipe3.SPRPUnchecked])
		}
	}
}

// TestPRPStepBack: D3's step probe (B3 on #884). 1,000 pairs at 1 ms,
// then the realtime clock steps back an hour and 200,000 pairs follow. The
// expiry clock holds still, so every frame after the step is below it
// less the window: each is passed and counted once in prp_unchecked, and
// none is inserted. The order holds at most prp_table_entries live slots
// after every frame. Mutants: the late frame inserted; not counted.
func TestPRPStepBack(t *testing.T) {
	const max = 65536
	p := newPRP(400, max, []bool{true, true})
	ns := t0.UnixNano()
	pair := func(at int64, seq uint16) {
		judgeAt(p, 0, at, rctFrame(1, seq, lanA), "a")
		judgeAt(p, 1, at+10_000, rctFrame(1, seq, lanB), "b")
		if live(p) > max {
			t.Fatalf("the order holds %d live slots, above %d", live(p), max)
		}
	}
	for i := range 1000 {
		pair(ns+int64(i)*1e6, uint16(i))
	}
	entered := p.entered
	back := ns - int64(time.Hour)
	for i := range 200_000 {
		pair(back+int64(i)*1e6, uint16(i))
	}
	if p.Discards != 1000 || p.Unchecked != 400_000 || p.entered != entered {
		t.Errorf("discards %d (want 1000), unchecked %d (want 400000), entered after the step %d (want 0)",
			p.Discards, p.Unchecked, p.entered-entered)
	}
}

// TestPRPLateInput: one input read more than the window behind the other
// (D3's B3 on #884): 2,000 pairs over 4 s, every LAN A copy read before
// any LAN B copy. LAN B's progress holds the expiry clock, so every pair
// is discarded and none is unchecked; the order bound holds after every
// frame.
func TestPRPLateInput(t *testing.T) {
	const max = 65536
	p := newPRP(400, max, []bool{true, true})
	ns := t0.UnixNano()
	p.advance(1, ns-1e6)
	for i := range 2000 {
		judgeAt(p, 0, ns+int64(i)*2e6, rctFrame(1, uint16(i), lanA), "a")
	}
	for i := range 2000 {
		judgeAt(p, 1, ns+int64(i)*2e6+5e6, rctFrame(1, uint16(i), lanB), "b")
		if live(p) > max {
			t.Fatalf("the order holds %d live slots, above %d", live(p), max)
		}
	}
	if p.Discards != 2000 || p.Unchecked != 0 {
		t.Errorf("discards %d (want 2000), unchecked %d (want 0)", p.Discards, p.Unchecked)
	}
}

// TestPRPOrderBoundHeldHead: an entry at the head that the expiry clock has
// not reached holds the order's head, while one key is seen again and
// again, each time more than the window from its entry in its own time.
// Each is a repeat, the entry is kept, and the order stays at two live
// slots. Mutant: the delete-and-reinsert of 4fceb4c6, which adds a slot
// each time and breaks the bound.
func TestPRPOrderBoundHeldHead(t *testing.T) {
	const max = 4
	p := newPRP(400, max, []bool{true, true})
	ns := t0.UnixNano()
	p.advance(1, ns)
	judgeAt(p, 0, ns+10e9, rctFrame(1, 1, lanA), "a") // the head, ahead of LAN B
	for i := range 10 {
		judgeAt(p, 1, ns+int64(i+1)*1e9, rctFrame(2, 7, lanB), "b")
		if live(p) > max {
			t.Fatalf("after %d copies the order holds %d live slots, above %d", i+1, live(p), max)
		}
	}
	if p.entered != 2 || p.repeats != 9 {
		t.Errorf("entered %d (want 2), repeats %d (want 9)", p.entered, p.repeats)
	}
}

// TestPRPFlood: D3's tests 2 and 3 (7315063712). Distinct keys at twice
// prp_table_entries a window: with both LANs moving, each window's
// overflow is counted exactly in prp_table_full; with LAN B's progress
// held (a stalled holder, or a watermark held still), the table fills
// once and every later frame counts. The bound holds after every frame.
func TestPRPFlood(t *testing.T) {
	const max, rounds = 64, 5
	for _, held := range []bool{false, true} {
		p := newPRP(400, max, []bool{true, true})
		ns := t0.UnixNano()
		seq := uint16(0)
		for r := range rounds {
			base := ns + int64(r)*500e6
			if !held {
				p.advance(1, base)
			}
			for i := range 2 * max {
				judgeAt(p, 0, base+int64(i), rctFrame(1, seq, lanA), "a")
				seq++
				if live(p) > max {
					t.Fatalf("held %v: the order holds %d live slots, above %d", held, live(p), max)
				}
			}
		}
		want := uint64(rounds * max)
		if held {
			want = uint64(rounds*2*max - max)
		}
		if p.TableFull != want || p.Unchecked != 0 {
			t.Errorf("held %v: table full %d (want %d), unchecked %d", held, p.TableFull, want, p.Unchecked)
		}
	}
}

// quietPRP runs 10 s with ten LAN A PRP frames a second on slot 1 and,
// per lanB, slot 2 quiet with the holder's cadence (an empty read, then a
// counters record), or stalled (nothing). It returns pipe 3's stage words.
func quietPRP(t *testing.T, slots []Slot, lanB string) [pipe3.Words]uint64 {
	t.Helper()
	s, _, a, clk := newTestStage(t, Config{PRPEntries: 64, Slots: slots})
	pa := newP1(1)
	var pb *p1
	if len(slots) > 1 {
		pb = newP1(2)
		pb.counters()
		mustRead(t, s, 2, pb.take())
	}
	seq := uint16(0)
	for range 10 {
		for i := range 10 {
			pa.frame(clk.t.Add(time.Duration(i)*100*time.Millisecond).UnixNano(), rctFrame(1, seq, lanA))
			seq++
		}
		mustRead(t, s, 1, pa.take())
		if lanB == "quiet" {
			s.Empty(2, clk.t)
		}
		clk.add(HolderTick)
		if lanB == "quiet" {
			pb.counters()
			mustRead(t, s, 2, pb.take())
		}
	}
	s.Finish()
	st, _ := a.last(t)
	return st.W
}

// TestPRPQuietLAN: D4's unit legs in 7314549187. A LAN B outage with B's
// watermark moving expires entries, so prp_table_full stays 0 (mutant:
// progress without the watermark). A stalled LAN B holds the expiry clock:
// the table fills and every frame past it counts (it fails open, and
// shows).
func TestPRPQuietLAN(t *testing.T) {
	w := quietPRP(t, []Slot{{1, "a"}, {2, "b"}}, "quiet")
	if w[pipe3.SPRPTableFull] != 0 || w[pipe3.SPRPUnchecked] != 0 {
		t.Errorf("LAN B quiet: table full %d, unchecked %d (want 0, 0)", w[pipe3.SPRPTableFull], w[pipe3.SPRPUnchecked])
	}
	w = quietPRP(t, []Slot{{1, "a"}, {2, "b"}}, "stalled")
	if w[pipe3.SPRPTableFull] != 100-64 {
		t.Errorf("LAN B stalled: table full %d (want %d)", w[pipe3.SPRPTableFull], 100-64)
	}
}

// TestPRPFallback: D2's condition 5. With no interface configured a or b,
// a single port that carries both LANs still sees RCTs; the expiry clock
// falls back to the largest progress, so entries expire and the table does
// not fill. Mutant: the fallback taken as the lowest over no interface.
func TestPRPFallback(t *testing.T) {
	w := quietPRP(t, []Slot{{1, "single"}}, "none")
	if w[pipe3.SPRPTableFull] != 0 || w[pipe3.SPRPUnchecked] != 0 {
		t.Errorf("one single interface: table full %d, unchecked %d (want 0, 0)", w[pipe3.SPRPTableFull], w[pipe3.SPRPUnchecked])
	}
}

// TestPRPUncheckedInPipe3: prp_unchecked reaches pipe 3's stage record
// (D4-145 item 4): after a step back of an hour, one LAN A frame is
// unchecked and counted there.
func TestPRPUncheckedInPipe3(t *testing.T) {
	s, e, a, _ := newTestStage(t, Config{Slots: []Slot{{1, "a"}, {2, "b"}}})
	pa, pb := newP1(1), newP1(2)
	ns := t0.UnixNano()
	pa.frame(ns, rctFrame(1, 1, lanA))
	pb.frame(ns, rctFrame(1, 2, lanB))
	mustRead(t, s, 2, pb.take())
	pa.frame(ns-int64(time.Hour), rctFrame(1, 3, lanA))
	mustRead(t, s, 1, pa.take())
	s.Finish()
	st, _ := a.last(t)
	if st.W[pipe3.SPRPUnchecked] != 1 || len(e.records(t)) != 3 {
		t.Errorf("unchecked %d (want 1), %d frames to the engine (want 3)", st.W[pipe3.SPRPUnchecked], len(e.records(t)))
	}
}

// TestPRPExpiryBound: an entry lives while the expiry clock is at most the
// window past it, the bound included: with both LANs at exactly the window
// past the first copy, the copy at the bound is discarded; one ns later
// the entry has expired and the copy is passed. Boundary mutant: <= read
// as < in expire.
func TestPRPExpiryBound(t *testing.T) {
	for _, c := range []struct {
		name    string
		extra   int64
		discard bool
	}{{"the clock at the bound", 0, true}, {"one ns past it", 1, false}} {
		p := newPRP(400, 16, []bool{true, true})
		ns := t0.UnixNano()
		judgeAt(p, 0, ns, rctFrame(1, 1, lanA), "a")
		p.advance(0, ns+400e6+c.extra)
		p.advance(1, ns+400e6+c.extra)
		if got := !p.judge(rctFrame(1, 1, lanB), ns+400e6, "b"); got != c.discard {
			t.Errorf("%s: discarded %v, want %v", c.name, got, c.discard)
		}
	}
}

// TestPRPBehindClockNoEntry: D3's N7 on #884. LAN A's copy at T; both
// interfaces reach T + 410 ms and a frame expires its entry; LAN B's copy
// at T + 20 ms is behind the expiry clock but within the window of its
// partner, whose entry is gone. It is passed and counted in prp_unchecked,
// and enters nothing. Control: with no a or b interface (the fallback),
// a frame behind the clock is routine lag, and is entered. Mutant: the
// count dropped, which passes the copy uncounted.
func TestPRPBehindClockNoEntry(t *testing.T) {
	ns := t0.UnixNano()
	for _, c := range []struct {
		name             string
		holds            []bool
		unchecked, enter uint64
	}{{"a and b", []bool{true, true}, 1, 0}, {"control: the fallback", []bool{false, false}, 0, 1}} {
		p := newPRP(400, 16, c.holds)
		judgeAt(p, 0, ns, rctFrame(1, 1, lanA), "a")
		p.advance(1, ns+410e6)
		judgeAt(p, 0, ns+410e6, rctFrame(1, 2, lanA), "a") // expires the entry of 1
		entered := p.entered
		pass := judgeAt(p, 1, ns+20e6, rctFrame(1, 1, lanB), "b")
		if !pass || p.Discards != 0 || p.Unchecked != c.unchecked || p.entered-entered != c.enter {
			t.Errorf("%s: passed %v, discards %d, unchecked %d (want %d), entered %d (want %d)",
				c.name, pass, p.Discards, p.Unchecked, c.unchecked, p.entered-entered, c.enter)
		}
	}
}
