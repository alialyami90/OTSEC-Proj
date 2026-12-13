package frames

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe1"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// TestStrictReader: every refusal ends the stream with ErrRefused, each
// beside an accepted twin.
func TestStrictReader(t *testing.T) {
	f := ether(1, 2, 0x0800, payload(46, 1))
	ns := t0.UnixNano()
	cases := []struct {
		name string
		b    func() []byte
		end  bool // call End after the octets
		want bool // refused
	}{
		{"a whole stream", func() []byte { p := newP1(1); p.frame(ns, f); p.counters(); return p.b }, true, false},
		{"start of another slot", func() []byte { p := newP1(2); return p.b }, false, true},
		{"not a pipe 1 stream", func() []byte { return bytes.Repeat([]byte{1}, 32) }, false, true},
		{"a second start record", func() []byte { p := newP1(1); p.frame(ns, f); return append(p.b, newP1(1).b...) }, false, true},
		{"a frame of another slot", func() []byte {
			p := newP1(1)
			p.slot = 2
			p.frame(ns, f)
			return p.b
		}, false, true},
		{"a holder count that falls", func() []byte {
			p := newP1(1)
			p.frame(ns, f)
			p.counters()
			p.recv--
			p.counters()
			return p.b
		}, false, true},
		{"end inside a record", func() []byte { p := newP1(1); p.frame(ns, f); return p.b[:len(p.b)-1] }, true, true},
		{"end before the start record", func() []byte { return newP1(1).b[:pipe1.StartLen-1] }, true, true},
		{"a tagged frame of 11 octets", func() []byte { p := newP1(1); p.frame(ns, f[:11], 10); return p.b }, false, true},
		{"control: a tagged frame of 12 octets", func() []byte { p := newP1(1); p.frame(ns, f[:12], 10); return p.b }, true, false},
		{"a time after 2106", func() []byte { p := newP1(1); p.frame(int64(1<<32)*1e9, f); return p.b }, false, true},
		{"control: a time in 2106", func() []byte { p := newP1(1); p.frame(int64(1<<32-1)*1e9, f); return p.b }, true, false},
		// D3's B1 on #884: a tagged frame whose wire length, OrigLen and the
		// tag, is more than a pcap record holds is refused before it counts.
		{"a tagged frame whose wire length is 2^32", func() []byte { p := newP1(1); hugeOrig(p, ns, f, 1<<32-TagLen); return p.b }, false, true},
		{"control: a tagged frame whose wire length is 2^32 - 1", func() []byte { p := newP1(1); hugeOrig(p, ns, f, 1<<32-1-TagLen); return p.b }, true, false},
		{"a continuation with no frame", func() []byte {
			p := newP1(1)
			p.rec(pipe1.Record{Kind: pipe1.KindCont, Offset: pipe1.MaxFirstChunk, Data: []byte{1}})
			return p.b
		}, false, true},
	}
	// The refusals of a stream's only frame, which must leave every count 0.
	alone := map[string]bool{"a tagged frame of 11 octets": true, "a time after 2106": true,
		"a tagged frame whose wire length is 2^32": true}
	for _, c := range cases {
		s, _, a, _ := newTestStage(t, Config{})
		b := c.b()
		// Fed in two parts, so a record split across reads is read whole.
		err := s.Read(1, b[:len(b)/2])
		if err == nil {
			err = s.Read(1, b[len(b)/2:])
		}
		if err == nil && c.end {
			err = s.End(1)
		}
		if got := errors.Is(err, ErrRefused); got != c.want {
			t.Errorf("%s: refused %v (%v), want %v", c.name, got, err, c.want)
		}
		if c.want && alone[c.name] {
			// A refused frame is in no count (D3's B1 on #884).
			s.Finish()
			if st, _ := a.last(t); st.W[pipe3.SPackets] != 0 || st.W[pipe3.SBytes] != 0 {
				t.Errorf("%s: refused, but packets %d and bytes %d", c.name, st.W[pipe3.SPackets], st.W[pipe3.SBytes])
			}
		}
	}
}

// hugeOrig appends a tagged frame of f's octets whose OrigLen is orig.
func hugeOrig(p *p1, ns int64, f []byte, orig uint32) {
	p.recv++
	p.rec(pipe1.Record{Kind: pipe1.KindFrame, Slot: p.slot, Flags: pipe1.FlagVLAN, VLANTCI: 10, OrigLen: orig,
		CapLen: uint32(len(f)), TimeNS: uint64(ns), Data: f})
}

// TestCounts: packets and bytes before the PRP discard, the stage's and
// each interface's, wire lengths with the tag put back, the holder's
// counts carried with FlagHolder, and pipe 3 in its stream's rules.
// Large frames cross in continuation records.
func TestCounts(t *testing.T) {
	s, e, a, _ := newTestStage(t, Config{Slots: []Slot{{1, "a"}, {2, "single"}}})
	p1, p2 := newP1(1), newP1(2)
	ns := t0.UnixNano()
	p1.frame(ns, ether(1, 2, 0x0800, payload(46, 1)), 10) // 60 + 4
	p1.frame(ns+1, ether(1, 2, 0x0800, payload(8986, 2))) // 9000: a frame and two continuations
	p1.counters()
	p2.frame(ns+2, ether(3, 4, 0x0800, payload(100, 3)))
	mustRead(t, s, 1, p1.take())
	mustRead(t, s, 2, p2.take())
	s.Finish()
	st, in := a.last(t)
	if st.W[pipe3.SPackets] != 3 || st.W[pipe3.SBytes] != 64+9000+114 || st.W[pipe3.SLastFrameNS] != uint64(ns+2) {
		t.Errorf("stage: %v", st.W[:12])
	}
	if r := in[1]; r.W[pipe3.IPackets] != 2 || r.W[pipe3.IBytes] != 9064 || r.Flags != pipe3.FlagHolder || r.W[pipe3.IReceived] != 2 {
		t.Errorf("slot 1: %+v", r)
	}
	if r := in[2]; r.W[pipe3.IPackets] != 1 || r.Flags != 0 {
		t.Errorf("slot 2, no holder counters yet: %+v", r)
	}
	recs := e.records(t)
	if len(recs) != 3 || len(recs[0].data) != 64 || recs[0].orig != 64 || len(recs[1].data) != 9000 {
		t.Fatalf("engine: %d records", len(recs))
	}
	if !bytes.Equal(recs[0].data, tagged(ether(1, 2, 0x0800, payload(46, 1)), 10, 0)) {
		t.Errorf("the tag was not put back")
	}
}

// TestDropsDecoder: W-1's unit form. With the engine's pipe full, each
// frame is dropped and counted in drops_decoder, and pipe 1 is still read;
// once there is room, frames are written again. Control: a stage that
// waited on the engine's pipe would not return from Read.
func TestDropsDecoder(t *testing.T) {
	s, e, a, _ := newTestStage(t, Config{})
	p := newP1(1)
	ns := t0.UnixNano()
	e.full = true
	for i := range 5 {
		p.frame(ns+int64(i), ether(1, 2, 0x0800, payload(46, byte(i))))
	}
	mustRead(t, s, 1, p.take())
	e.full = false
	p.frame(ns+9, ether(1, 2, 0x0800, payload(46, 9)))
	mustRead(t, s, 1, p.take())
	s.Finish()
	st, _ := a.last(t)
	if st.W[pipe3.SDropsDecoder] != 5 || st.W[pipe3.SPackets] != 6 || len(e.records(t)) != 1 {
		t.Errorf("drops_decoder %d, packets %d, written %d", st.W[pipe3.SDropsDecoder], st.W[pipe3.SPackets], len(e.records(t)))
	}
}

// quiet runs the holder's idle cadence on one pipe 1 for d: a read that
// finds the pipe empty, then a counters record a second later, as
// holder.Run writes them when its socket is quiet. It ticks the stage at
// each step.
func quiet(t *testing.T, s *Stage, clk *clock, p *p1, d time.Duration) {
	t.Helper()
	for end := clk.t.Add(d); clk.t.Before(end); {
		s.Empty(p.slot, clk.t)
		clk.add(HolderTick)
		p.counters()
		mustRead(t, s, p.slot, p.take())
		if _, err := s.Tick(clk.t); err != nil {
			t.Fatal(err)
		}
	}
}

// TestClockFrames: C13 0.4 section 2.4 and Q-16's legs (ii) and (iii) in unit
// form. After SensorTickInterval with no frame written, a clock frame is
// written, stamped with the watermark: for two counters records C1 and C2
// with the same Received, the time before the last empty read before C1,
// less StampMargin (D6's B1 on #884). It never steps back, and is in no frame count.
func TestClockFrames(t *testing.T) {
	s, e, a, clk := newTestStage(t, Config{ClockTick: SensorTickInterval})
	p := newP1(1)
	p.frame(t0.UnixNano(), ether(1, 2, 0x0800, payload(46, 1)))
	p.counters()
	mustRead(t, s, 1, p.take())
	quiet(t, s, clk, p, 30*time.Second)
	recs := e.records(t)
	var clocks []pcapRec
	for _, r := range recs[1:] {
		if !bytes.Equal(r.data, clockFrame) {
			t.Fatalf("a frame other than a clock frame")
		}
		clocks = append(clocks, r)
	}
	if len(clocks) != 3 {
		t.Fatalf("%d clock frames in 30 s, want 3", len(clocks))
	}
	prev := recs[0].ns
	for _, c := range clocks {
		if c.ns <= prev {
			t.Errorf("a clock frame at %d steps back from %d", c.ns, prev)
		}
		prev = c.ns
	}
	// The first: due 10 s after the frame was written, with C2 the counters
	// record at 10 s and C1 the one at 9 s, stamped with the empty read 1 s
	// before C1, less the margin. The tick falls exactly at the due time.
	// Boundary mutants: StampMargin dropped; the watermark taken at the
	// counters record's time; the empty read before C2 (1 s later); and the
	// due time read as After, a tick later.
	want := uint64(t0.Add(8*time.Second - StampMargin).UnixNano())
	if clocks[0].ns != want {
		t.Errorf("first clock frame at %d, want %d", clocks[0].ns, want)
	}
	s.Finish()
	st, in := a.last(t)
	if st.W[pipe3.SClockFrames] != 3 || st.W[pipe3.SPackets] != 1 || in[1].W[pipe3.IPackets] != 1 || st.W[pipe3.SBehindClock] != 0 {
		t.Errorf("leg (iii): clock frames %d (want 3), packets %d and %d (want 1), behind %d",
			st.W[pipe3.SClockFrames], st.W[pipe3.SPackets], in[1].W[pipe3.IPackets], st.W[pipe3.SBehindClock])
	}
}

// TestClockFrameNeedsAnUnchangedHolder: no watermark moves without a
// counters record that carries the previous one's Received after an empty
// read: a busy holder, a counters record read with no empty read before
// it, and a single counters record each give no clock frame.
func TestClockFrameNeedsAnUnchangedHolder(t *testing.T) {
	t.Run("busy holder", func(t *testing.T) {
		s, e, _, clk := newTestStage(t, Config{ClockTick: SensorTickInterval})
		p := newP1(1)
		p.frame(t0.UnixNano(), ether(1, 2, 0x0800, payload(46, 1)))
		mustRead(t, s, 1, p.take())
		for range 30 {
			s.Empty(1, clk.t)
			clk.add(HolderTick)
			p.recv++ // a frame taken and dropped by the holder (drops_holder)
			p.counters()
			mustRead(t, s, 1, p.take())
			s.Tick(clk.t)
		}
		if n := len(e.records(t)); n != 1 {
			t.Errorf("%d records; a clock frame from counters whose Received moved", n)
		}
	})
	t.Run("no empty read", func(t *testing.T) {
		s, e, _, clk := newTestStage(t, Config{ClockTick: SensorTickInterval})
		p := newP1(1)
		p.frame(t0.UnixNano(), ether(1, 2, 0x0800, payload(46, 1)))
		p.counters()
		mustRead(t, s, 1, p.take())
		for range 30 {
			clk.add(HolderTick)
			p.counters()
			mustRead(t, s, 1, p.take())
			s.Tick(clk.t)
		}
		if n := len(e.records(t)); n != 1 {
			t.Errorf("%d records; a clock frame with the pipe never seen empty", n)
		}
	})
	t.Run("control: the same with empty reads", func(t *testing.T) {
		s, e, _, clk := newTestStage(t, Config{ClockTick: SensorTickInterval})
		p := newP1(1)
		p.frame(t0.UnixNano(), ether(1, 2, 0x0800, payload(46, 1)))
		p.counters()
		mustRead(t, s, 1, p.take())
		quiet(t, s, clk, p, 30*time.Second)
		if n := len(e.records(t)); n == 1 {
			t.Errorf("no clock frame")
		}
	})
	t.Run("two interfaces: the lower watermark", func(t *testing.T) {
		s, e, _, clk := newTestStage(t, Config{ClockTick: SensorTickInterval, Slots: []Slot{{1, "a"}, {2, "b"}}})
		pa, pb := newP1(1), newP1(2)
		pa.frame(t0.UnixNano(), ether(1, 2, 0x0800, payload(46, 1)))
		pa.counters()
		pb.counters()
		mustRead(t, s, 1, pa.take())
		mustRead(t, s, 2, pb.take())
		for range 30 {
			s.Empty(1, clk.t)
			clk.add(HolderTick)
			pa.counters()
			mustRead(t, s, 1, pa.take()) // slot 2's holder writes nothing: stalled
			s.Tick(clk.t)
		}
		if n := len(e.records(t)); n != 1 {
			t.Errorf("%d records; a clock frame past a stalled interface", n)
		}
	})
}

// TestClockFrameD2: D2's N2 on #849 (D4-142 item 4.4). A frame the kernel
// stamped before the stage would write a clock frame, held in the
// holder's queue past SensorTickInterval, arrives later. The holder is
// stalled while it holds it, so it writes no counters record, and no
// clock frame is stamped past the held frame: every time written to the
// engine is in order, and BehindClock stays 0. The leg's own control
// shows the case is real: when the held frame arrives, the stage's clock
// is more than SensorTickInterval past its stamp, so a clock frame
// stamped with the clock now would have preceded it (Q-16 leg (i)'s
// control, "a clock frame stamped ahead of the capture clock", is the
// mutant of clock in d4-sensor-holder-replay.yml).
func TestClockFrameD2(t *testing.T) {
	s, e, a, clk := newTestStage(t, Config{ClockTick: SensorTickInterval})
	p := newP1(1)
	req := t0.UnixNano()
	p.frame(req, ether(1, 2, 0x0800, payload(46, 1)))
	p.counters()
	mustRead(t, s, 1, p.take())
	held := req + 1e9 // stamped 1 s after the request, then held 12 s by a stalled holder
	clk.add(time.Second)
	for range 12 {
		s.Empty(1, clk.t)
		clk.add(HolderTick) // the stalled holder writes nothing
		if _, err := s.Tick(clk.t); err != nil {
			t.Fatal(err)
		}
	}
	if late := clk.t.UnixNano() - held; late <= SensorTickInterval.Nanoseconds() {
		t.Fatalf("control: the held frame is only %d ns late", late)
	}
	p.frame(held, ether(1, 2, 0x0800, payload(46, 2)))
	p.counters()
	mustRead(t, s, 1, p.take())
	quiet(t, s, clk, p, 30*time.Second)
	recs := e.records(t)
	if len(recs) < 3 {
		t.Fatalf("%d records; want the two frames and clock frames after them", len(recs))
	}
	for i := 1; i < len(recs); i++ {
		if recs[i].ns < recs[i-1].ns {
			t.Errorf("record %d at %d is earlier than record %d at %d", i, recs[i].ns, i-1, recs[i-1].ns)
		}
	}
	if !bytes.Equal(recs[1].data, ether(1, 2, 0x0800, payload(46, 2))) {
		t.Errorf("a clock frame was written before the held frame")
	}
	s.Finish()
	if st, _ := a.last(t); st.W[pipe3.SBehindClock] != 0 {
		t.Errorf("BehindClock %d", st.W[pipe3.SBehindClock])
	}
	t.Run("P1: a frame queued between the holder's empty receive and C2", d6P1)
}

// d6P1 is D6's probe P1 on #884 (B1). The holder writes its counters
// records 145 ms into each second, each after an empty read 5 ms before it.
// Its receive after C1 (at 8.855 s) times out at T2 = 9.855 s; a frame F
// is queued 1 ms later; the holder is then descheduled, and C2, with
// Received unchanged, is written at T2 + 150 ms, after the stage found pipe
// 1 empty at T2 + 140 ms. F is written after C2. A watermark taken from the
// empty read before C2 would stamp a clock frame at T2 + 40 ms, after F;
// the one taken before C1 stamps it at 8.85 s - StampMargin, and F follows
// it in order with BehindClock 0.
func d6P1(t *testing.T) {
	s, e, a, clk := newTestStage(t, Config{ClockTick: SensorTickInterval})
	p := newP1(1)
	p.frame(t0.UnixNano(), ether(1, 2, 0x0800, payload(46, 1)))
	mustRead(t, s, 1, p.take())
	for k := 1; k <= 9; k++ {
		clk.t = t0.Add(time.Duration(k)*time.Second - 150*time.Millisecond)
		s.Empty(1, clk.t)
		clk.add(5 * time.Millisecond)
		p.counters()
		mustRead(t, s, 1, p.take())
		if _, err := s.Tick(clk.t); err != nil {
			t.Fatal(err)
		}
	}
	t2 := t0.Add(9*time.Second + 855*time.Millisecond)
	fns := t2.Add(time.Millisecond).UnixNano()
	clk.t = t2.Add(140 * time.Millisecond)
	s.Empty(1, clk.t)
	clk.t = t2.Add(150 * time.Millisecond)
	p.counters() // C2: F is queued and not yet taken
	mustRead(t, s, 1, p.take())
	if _, err := s.Tick(clk.t); err != nil {
		t.Fatal(err)
	}
	p.frame(fns, ether(1, 2, 0x0800, payload(46, 2)))
	p.counters()
	mustRead(t, s, 1, p.take())
	recs := e.records(t)
	if len(recs) != 3 || !bytes.Equal(recs[1].data, clockFrame) {
		t.Fatalf("%d records; want the frame, a clock frame and F", len(recs))
	}
	if want := uint64(t0.Add(8*time.Second + 850*time.Millisecond - StampMargin).UnixNano()); recs[1].ns != want {
		t.Errorf("the clock frame at %d, want %d", recs[1].ns, want)
	}
	if recs[2].ns < recs[1].ns {
		t.Errorf("F at %d is earlier than the clock frame at %d", recs[2].ns, recs[1].ns)
	}
	s.Finish()
	if st, _ := a.last(t); st.W[pipe3.SBehindClock] != 0 {
		t.Errorf("BehindClock %d", st.W[pipe3.SBehindClock])
	}
}

// TestLinkFrameLikeAClockFrame: Q-16 leg (ii). A link frame of the clock
// frame's exact bytes is an ordinary frame: it counts in packets and its
// interface's packets, reaches the engine, and is not a clock frame; and
// a PRP pair carrying its bytes enters the discard. Control: a stage that
// knew clock frames by their bytes would count none of it.
func TestLinkFrameLikeAClockFrame(t *testing.T) {
	s, e, a, _ := newTestStage(t, Config{Slots: []Slot{{1, "a"}, {2, "b"}}})
	pa, pb := newP1(1), newP1(2)
	ns := t0.UnixNano()
	pa.frame(ns, bytes.Clone(clockFrame))
	pa.frame(ns+1, withRCT(clockFrame, 3, lanA))
	pb.frame(ns+2, withRCT(clockFrame, 3, lanB))
	mustRead(t, s, 1, pa.take())
	mustRead(t, s, 2, pb.take())
	s.Finish()
	st, in := a.last(t)
	if st.W[pipe3.SPackets] != 3 || in[1].W[pipe3.IPackets] != 2 || in[2].W[pipe3.IPackets] != 1 ||
		st.W[pipe3.SClockFrames] != 0 || st.W[pipe3.SPRPDiscards] != 1 {
		t.Errorf("packets %d, slot 1 %d, slot 2 %d, clock frames %d, discards %d", st.W[pipe3.SPackets],
			in[1].W[pipe3.IPackets], in[2].W[pipe3.IPackets], st.W[pipe3.SClockFrames], st.W[pipe3.SPRPDiscards])
	}
	if recs := e.records(t); len(recs) != 2 || !bytes.Equal(recs[0].data, clockFrame) {
		t.Errorf("the engine has %d frames", len(recs))
	}
}

// TestConfig: C13's bounds, at each edge and one past it.
func TestConfig(t *testing.T) {
	ok := Config{Slots: []Slot{{1, "a"}}, PRPWindowMS: 400, PRPEntries: 4}
	for name, c := range map[string]func(*Config){
		"window 9":       func(c *Config) { c.PRPWindowMS = 9 },
		"window 2001":    func(c *Config) { c.PRPWindowMS = 2001 },
		"entries 3":      func(c *Config) { c.PRPEntries = 3 },
		"entries 2^20+1": func(c *Config) { c.PRPEntries = 1<<20 + 1 },
		"lan c":          func(c *Config) { c.Slots = []Slot{{1, "c"}} },
		"slot twice":     func(c *Config) { c.Slots = []Slot{{1, "a"}, {1, "b"}} },
		"no slot":        func(c *Config) { c.Slots = nil },
	} {
		cfg := ok
		c(&cfg)
		if cfg.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for name, c := range map[string]func(*Config){
		"window 10": func(c *Config) { c.PRPWindowMS = 10 }, "window 2000": func(c *Config) { c.PRPWindowMS = 2000 },
		"entries 2^20": func(c *Config) { c.PRPEntries = 1 << 20 },
	} {
		cfg := ok
		c(&cfg)
		if err := cfg.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// FuzzStageRead, the pipe 1 reader's fuzz target (AP-30; D3 section 4): any
// octets, in two reads and then an end, never panic the stage; whatever it
// writes to the engine is a well-formed pcap stream of frames no longer
// than pipe 1 carries with a tag, and its pipe 3 records keep their
// stream's rules. Its coverage condition (d4-sensor-holder-replay.yml) is
// that every refusal site of stage.go's reader is reached.
func FuzzStageRead(f *testing.F) {
	p := newP1(1)
	ns := t0.UnixNano()
	p.frame(ns, ether(1, 2, 0x0800, payload(46, 1)), 10)
	p.frame(ns+1, ether(1, 2, 0x0800, payload(5000, 2)))
	p.counters()
	p.frame(ns+2, withRCT(ether(1, 2, 0x0800, payload(46, 1)), 4, lanA))
	p.counters()
	f.Add(p.b, 20)
	f.Add(newP1(1).b, 3)
	// Seeds for the three refusals a mutation seldom reaches: a tagged
	// frame of 11 octets, a holder count that falls, and a time after 2106
	// (which run 46650376122's three minutes did not reach).
	q := newP1(1)
	q.frame(ns, ether(1, 2, 0x0800, nil)[:11], 10)
	f.Add(q.b, 0)
	q = newP1(1)
	q.recv = 2
	q.counters()
	q.recv = 1
	q.counters()
	f.Add(q.b, 0)
	q = newP1(1)
	q.frame(int64(1<<32)*1e9, ether(1, 2, 0x0800, payload(46, 1)))
	f.Add(q.b, 0)
	// D3's B1 on #884: a tagged frame whose wire length overflows a pcap
	// record's.
	q = newP1(1)
	hugeOrig(q, ns, ether(1, 2, 0x0800, payload(46, 1)), 1<<32-1)
	f.Add(q.b, 0)
	// Seeds for pipe1.go's continuation refusals, now under the condition
	// too (-coverpkg; D3's B2 and D6's B3 on #884): an offset below
	// MaxFirstChunk, a length past MaxRecord, and an offset the frame in
	// progress does not expect.
	cont := func(off uint32, n uint16, data ...byte) []byte {
		b := []byte{byte(pipe1.KindCont), 0, 0, 0, byte(off), byte(off >> 8), byte(off >> 16), byte(off >> 24), byte(n), byte(n >> 8), 0, 0}
		return append(b, data...)
	}
	f.Add(append(newP1(1).b, cont(0, 1, 1)...), 0)
	f.Add(append(newP1(1).b, cont(pipe1.MaxFirstChunk, 0xffff)...), 0)
	q = newP1(1)
	q.rec(pipe1.Record{Kind: pipe1.KindFrame, Slot: 1, OrigLen: 5000, CapLen: 5000, TimeNS: uint64(ns), Data: payload(pipe1.MaxFirstChunk, 1)})
	f.Add(append(q.b, cont(pipe1.MaxFirstChunk+1, 1, 1)...), 0)
	// A seed for each refusal site of stage.go and pipe1.go that the
	// seeds above do not reach, so the coverage condition does not rest on
	// what a campaign keeps (D6's R1 on #884). Each is a good stream with
	// one octet set, or cut.
	good := newP1(1)
	fr := good.frame(ns, ether(1, 2, 0x0800, payload(46, 1)))
	frAt := len(good.b) - len(fr)
	good.counters()
	ctAt := len(good.b) - pipe1.CountersLen
	mod := func(at int, v ...byte) []byte {
		b := bytes.Clone(good.b)
		copy(b[at:], v)
		return b
	}
	for _, b := range [][]byte{
		mod(7, 13),               // DecodeStart: not a pipe 1 stream
		mod(8, 2),                // the start record's version
		mod(11, 1),               // its reserved octet
		mod(12, 0, 0, 0, 0),      // MaxCap 0
		mod(10, 2),               // the start record of another slot
		mod(frAt+26, 1),          // a frame's reserved octet
		mod(frAt+8, 0, 0, 0, 0),  // a frame's CapLen 0
		mod(frAt+24, 0xff, 0x0f), // a frame past MaxRecord
		mod(frAt+3, 2),           // a frame of another slot (the Assembler)
		mod(ctAt+2, 1),           // a counters record's reserved octet
		mod(ctAt+1, 2),           // a counters record of another slot
		mod(frAt, 9),             // an unknown kind
		append(bytes.Clone(good.b[:16]), cont(pipe1.MaxFirstChunk, 1, 1)[:1]...), // end inside a record
		bytes.Clone(good.b[:5]), // end before the start record
	} {
		f.Add(b, 0)
	}
	f.Add(append(newP1(1).b, cont(pipe1.MaxFirstChunk, 1, 1)...)[:pipe1.StartLen+3], 0)
	q = newP1(1)
	q.rec(pipe1.Record{Kind: pipe1.KindCont, Offset: pipe1.MaxFirstChunk, Data: []byte{1}})
	q.b[pipe1.StartLen+1] = 1 // a continuation's reserved octet
	f.Add(q.b, 0)
	f.Fuzz(func(t *testing.T, b []byte, cut int) {
		s, e, a, _ := newTestStage(t, Config{ClockTick: SensorTickInterval})
		if cut < 0 || cut > len(b) {
			cut = len(b) / 2
		}
		err := s.Read(1, b[:cut])
		if err == nil {
			err = s.Read(1, b[cut:])
		}
		if err == nil {
			err = s.End(1)
		}
		if err != nil && !errors.Is(err, ErrRefused) {
			t.Fatalf("an error that is not a refusal: %v", err)
		}
		for _, r := range e.records(t) {
			if len(r.data) > pipe1.MaxCapLen+TagLen || uint32(len(r.data)) > r.orig {
				t.Fatalf("a record of %d octets, orig %d", len(r.data), r.orig)
			}
		}
		if err := s.Finish(); err != nil {
			t.Fatal(err)
		}
		a.last(t)
	})
}

// TestClockFrameNotAtLastTime: a clock frame is written only when its
// stamp is later than the last time written: a watermark equal to the last
// frame's time writes none, and one a nanosecond later writes one.
// Boundary mutant: <= read as <, which writes a clock frame at the last
// frame's own time.
func TestClockFrameNotAtLastTime(t *testing.T) {
	for _, c := range []struct {
		name  string
		extra time.Duration
		want  int
	}{{"at the last time", 0, 1}, {"one ns later", time.Nanosecond, 2}} {
		s, e, _, clk := newTestStage(t, Config{ClockTick: SensorTickInterval})
		p := newP1(1)
		p.frame(t0.UnixNano(), ether(1, 2, 0x0800, payload(46, 1)))
		mustRead(t, s, 1, p.take())
		s.Empty(1, t0.Add(StampMargin+c.extra)) // before C1
		p.counters()
		p.counters()
		mustRead(t, s, 1, p.take())
		clk.add(SensorTickInterval)
		if _, err := s.Tick(clk.t); err != nil {
			t.Fatal(err)
		}
		if n := len(e.records(t)); n != c.want {
			t.Errorf("%s: %d records, want %d", c.name, n, c.want)
		}
	}
}

// TestBehindClockCountsWrittenFrames: D6's N8 on #884. BehindClock counts
// frames written behind a clock frame, as pipe 3 says: a frame behind the
// clock frame that the engine's pipe has no room for is a drop, counted in
// drops_decoder only. Control: the same frame with room counts once.
func TestBehindClockCountsWrittenFrames(t *testing.T) {
	for _, c := range []struct {
		name         string
		full         bool
		behind, drop uint64
	}{{"no room", true, 0, 1}, {"control: room", false, 1, 0}} {
		s, e, a, clk := newTestStage(t, Config{ClockTick: SensorTickInterval})
		p := newP1(1)
		p.frame(t0.UnixNano(), ether(1, 2, 0x0800, payload(46, 1)))
		mustRead(t, s, 1, p.take())
		s.Empty(1, t0.Add(time.Second))
		p.counters()
		p.counters()
		mustRead(t, s, 1, p.take())
		clk.add(SensorTickInterval)
		if _, err := s.Tick(clk.t); err != nil {
			t.Fatal(err)
		}
		if n := len(e.records(t)); n != 2 {
			t.Fatalf("%s: %d records, want the frame and a clock frame", c.name, n)
		}
		e.full = c.full
		p.frame(t0.Add(time.Second-StampMargin-1).UnixNano(), ether(1, 2, 0x0800, payload(46, 2)))
		mustRead(t, s, 1, p.take())
		s.Finish()
		if st, _ := a.last(t); st.W[pipe3.SBehindClock] != c.behind || st.W[pipe3.SDropsDecoder] != c.drop {
			t.Errorf("%s: BehindClock %d (want %d), drops_decoder %d (want %d)", c.name,
				st.W[pipe3.SBehindClock], c.behind, st.W[pipe3.SDropsDecoder], c.drop)
		}
	}
}
