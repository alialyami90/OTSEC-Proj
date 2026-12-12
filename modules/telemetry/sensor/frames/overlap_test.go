package frames

import (
	"bytes"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The overlap records (CH-53; SL-3, "The frame stage's pipe to the link
// agent"), in the tests of the sensor's own programs. Each rule's control
// is a named mutant in d4-sensor-holder-replay.yml's mutant list for
// overlap.go and stage.go; the cases here are what kill each one.

const idleUS = 10_000_000 // flow_idle_s 10, ovlConfig's

func one(t *testing.T, rs []orec) orec {
	t.Helper()
	if len(rs) != 1 {
		t.Fatalf("%d records, want 1: %v", len(rs), rs)
	}
	return rs[0]
}

// TestOverlapCount: the count over built frames (N-10's count legs): an
// own run counts 0; a segment that starts at the highest end adds nothing
// and one an octet below adds 1; a one-octet segment at the highest end -
// 1 is a keep-alive, and a two-octet overlap adds 2; a sequence wrap
// across 2^32 in an own run adds nothing, and a 6-octet overlap across it
// adds 6; an overlap read past half the space moves the highest end more
// than 2^30 above the reference, so the wrap rule marks the record (CH-53,
// "The wrap rule"); after fin both ways a handshake on the key starts the
// count again, and its entry, which replaced the kept one, is marked; the
// device's direction is not counted. The record's start is the first SYN's
// time in microseconds.
func TestOverlapCount(t *testing.T) {
	type step func(o *ostage, k *conn, us int64) int64
	data := func(n int) step {
		return func(o *ostage, k *conn, us int64) int64 { o.send(us, k.toDev(n)); return us + 1000 }
	}
	below := func(back uint32, n int) step { // n octets starting back octets below the highest end
		return func(o *ostage, k *conn, us int64) int64 {
			o.send(us, k.at(k.cnx-back, n))
			if hi := k.cnx - back + uint32(n); int32(hi-k.cnx) > 0 {
				k.cnx = hi
			}
			return us + 1000
		}
	}
	reply := func(o *ostage, k *conn, us int64) int64 { o.send(us, k.fromDev(40)); return us + 1000 }
	cases := []struct {
		name  string
		cisn  uint32
		steps []step
		want  uint64
		inc   bool
	}{
		{"an own run", 1000, []step{data(5), reply, data(7), reply}, 0, false},
		{"a segment at the highest end", 1000, []step{data(5), below(0, 2)}, 0, false},
		{"a segment one octet below the highest end", 1000, []step{data(5), below(1, 2)}, 1, false},
		{"a one-octet segment at the highest end - 1", 1000, []step{data(5), below(1, 1)}, 0, false},
		{"a two-octet overlap", 1000, []step{data(5), below(2, 2)}, 2, false},
		{"a whole overlap of 7", 1000, []step{data(7), below(7, 7)}, 7, false},
		{"a one-octet segment two below", 1000, []step{data(5), below(2, 1)}, 1, false},
		{"the device's direction", 1000, []step{data(5), reply, reply}, 0, false},
		{"a wrap across 2^32 in an own run", 1<<32 - 4, []step{data(3), data(5), data(6)}, 0, false},
		{"a 6-octet overlap across 2^32", 1<<32 - 4, []step{data(6), below(6, 6)}, 6, false},
		{"an overlap far below, past half the space", 1000, []step{data(5), below(1<<31+5, 3)}, 0, true},
	}
	for _, c := range cases {
		o := newOStage(t, ovlConfig())
		k := newConn(nodePort, relay, c.cisn, 7000)
		us := k.handshake(o, 0)
		for _, s := range c.steps {
			us = s(o, k, us)
		}
		o.send(us, k.finC())
		o.send(us+1000, k.finS())
		r := one(t, overlaps(o.end()))
		if r.count != c.want || r.incomplete != c.inc || r.start != T0US || r.node != nodePort || r.ep != relay {
			t.Errorf("%s: %v, want count %d, incomplete %v, start %d", c.name, r, c.want, c.inc, T0US)
		}
	}

	// IPv4 options and an IPv6 Hop-by-Hop header (D6's B1 on #891): the
	// substitute's 7 octets behind the header, then the node's own 7 at the
	// same sequence number, count 7.
	for _, h := range []struct {
		name string
		v6   bool
		wrap func([]byte) []byte
	}{{"IPv4 options", false, withOptions}, {"an IPv6 Hop-by-Hop header", true, withHopByHop}} {
		o := newOStage(t, ovlConfig())
		k := newConn(nodePort, relay, 1000, 7000)
		if h.v6 {
			k = newConn(netip.AddrPortFrom(node6, 40000), netip.AddrPortFrom(relay6, 23), 1000, 7000)
		}
		us := k.handshake(o, 0)
		o.send(us, h.wrap(k.at(k.cnx, 7)))
		o.send(us+1000, k.toDev(7))
		o.send(us+2000, k.finC())
		o.send(us+3000, k.finS())
		if r := one(t, overlaps(o.end())); r.count != 7 || r.incomplete {
			t.Errorf("%s: %v, want count 7, complete", h.name, r)
		}
	}

	// The reset after fin (ovl-20's shape): an own run at ISN 1000, then a
	// new handshake on the key whose data sits below the old highest end.
	o := newOStage(t, ovlConfig())
	k := newConn(nodePort, relay, 1000, 7000)
	us := k.handshake(o, 0)
	o.send(us, k.toDev(50))
	o.send(us+1000, k.finC())
	o.send(us+2000, k.finS())
	k2 := newConn(nodePort, relay, 1010, 9000)
	us = k2.handshake(o, us+1_000_000)
	o.send(us, k2.toDev(4))
	o.send(us+1000, k2.finC())
	o.send(us+2000, k2.finS())
	rs := overlaps(o.end())
	if len(rs) != 3 || !rs[1].incomplete || rs[1].start != T0US+1_003_000 ||
		rs[2].count != 0 || !rs[2].incomplete || rs[2].start != T0US+1_003_000 {
		t.Errorf("the reset after fin: %v, want the flag and a record counting 0 from the new SYN, both incomplete", rs)
	}
}

// TestOverlapPayloadIndependence: design §3.3's metamorphic test, in
// process: every payload octet replaced at random gives the same records.
func TestOverlapPayloadIndependence(t *testing.T) {
	run := func(scramble bool) []orec {
		o := newOStage(t, ovlConfig())
		k := newConn(nodePort, relay, 1000, 7000)
		us := k.handshake(o, 0)
		fs := [][]byte{k.toDev(5), k.fromDev(9), k.at(k.cnx-3, 6), k.toDev(4), k.at(k.cnx-1, 1), k.finC(), k.finS()}
		rng := rand.New(rand.NewPCG(1, 2))
		for i, f := range fs {
			if scramble {
				f = bytes.Clone(f)
				for j := 14 + 40; j < len(f); j++ {
					f[j] = byte(rng.Uint32())
				}
			}
			o.send(us+int64(i)*1000, f)
		}
		return overlaps(o.end())
	}
	a, b := run(false), run(true)
	if !slices.Equal(a, b) || len(a) != 1 || a[0].count != 6 {
		t.Errorf("records %v and, payload replaced, %v; want one record counting 6, the same", a, b)
	}
}

// TestOverlapWriteOrder is SL-T25 (h): with the two outputs in one log,
// each portion's record is written before the frame that closes it is
// forwarded, for fin, rst, an idle cut (at another flow's frame) and the
// end of input; a counters record is written immediately before each
// overlap record, and carries the last frame's receive time.
func TestOverlapWriteOrder(t *testing.T) {
	check := func(name string, its []item, closer []byte) {
		t.Helper()
		for i, it := range its {
			if it.kind != "overlap" {
				continue
			}
			// The counters immediately before: the stage record, the
			// first-sight table's counts, then the interface record, then
			// this one.
			if i < 3 || its[i-3].kind != "stage" || its[i-2].kind != "l2counts" || its[i-1].kind != "interface" {
				t.Errorf("%s: overlap record %d not immediately after a counters record", name, i)
			}
			if closer == nil {
				if slices.ContainsFunc(its[i:], func(x item) bool { return x.kind == "frame" }) {
					t.Errorf("%s: a frame forwarded after the end-of-input record", name)
				}
				continue
			}
			j := slices.IndexFunc(its, func(x item) bool { return x.kind == "frame" && bytes.Equal(x.data, closer) })
			if j < 0 || j < i {
				t.Errorf("%s: the closing frame at %d, its record at %d: the record must come first", name, j, i)
			}
			if lf := its[i-2].rec.W[pipe3.SLastFrameNS]; int64(lf/1e3) != its[j].us {
				t.Errorf("%s: the counters before the record say the last frame was at %d us, want %d", name, lf/1e3, its[j].us)
			}
		}
		if len(overlaps(its)) != 1 {
			t.Errorf("%s: %d records, want 1", name, len(overlaps(its)))
		}
	}
	for _, leg := range []string{"fin", "rst", "idle", "end"} {
		o := newOStage(t, ovlConfig())
		k := newConn(nodePort, relay, 1000, 7000)
		us := k.handshake(o, 0)
		o.send(us, k.toDev(5))
		var closer []byte
		switch leg {
		case "fin":
			o.send(us+1000, k.finC())
			closer = k.finS()
			o.send(us+2000, closer)
		case "rst":
			closer = tcpSeg(k.c, k.s, k.cnx, 0, tcpRST, nil)
			o.send(us+1000, closer)
		case "idle":
			closer = other()
			o.send(us+idleUS, closer)
		}
		check(leg, o.end(), closer)
	}
}

// TestOverlapCountersCadence is SL-T25 (h)'s second half: counters at
// least once per SensorTickInterval on the test clock, with no tracked flow
// and with no frame at all, each carrying the last frame's receive time,
// not the clock's.
func TestOverlapCountersCadence(t *testing.T) {
	o := newOStage(t, ovlConfig())
	o.send(0, other())
	at := len(o.log.ev)
	for range 25 {
		if _, err := o.s.Tick(o.c.add(HolderTick)); err != nil {
			t.Fatal(err)
		}
	}
	var stages []item
	for _, it := range (&wlog{ev: o.log.ev[at:]}).itemsAfterStart(t) {
		if it.kind == "stage" {
			stages = append(stages, it)
		}
	}
	if len(stages) < 25/int(SensorTickInterval/HolderTick) {
		t.Errorf("%d counters records in 25 s, want at least one per %v", len(stages), SensorTickInterval)
	}
	for _, st := range stages {
		if got := int64(st.rec.W[pipe3.SLastFrameNS]); got != t0.UnixNano() {
			t.Errorf("a counters record in a stretch with no frame says %d, want the last frame's %d", got, t0.UnixNano())
		}
	}
}

// itemsAfterStart reads a log slice that starts after pipe 3's start
// record.
func (l *wlog) itemsAfterStart(t *testing.T) []item {
	t.Helper()
	start := make([]byte, pipe3.StartLen)
	pipe3.EncodeStart(start)
	return (&wlog{ev: append([]wev{{false, start}}, l.ev...)}).items(t)[1:]
}

// TestOverlapIdleBound is SL-T25 (s) and N-18 (4)'s frame-stage half: a
// frame on another flow at exactly the last frame's time plus flow_idle_s
// cuts the portion, 1 us before does not, 1 us after does; and the next
// frame on the key opens a portion at its own time.
func TestOverlapIdleBound(t *testing.T) {
	for _, c := range []struct {
		name string
		off  int64
		cut  bool
	}{{"exactly at the bound", 0, true}, {"1 us before", -1, false}, {"1 us after", 1, true}} {
		o := newOStage(t, ovlConfig())
		k := newConn(nodePort, relay, 1000, 7000)
		us := k.handshake(o, 0)
		o.send(us, k.toDev(5))
		last := us
		o.send(last+idleUS+c.off, other())
		if got := len(overlaps(o.log.items(t))); (got == 1) != c.cut {
			t.Errorf("%s: %d records after the other flow's frame, want cut %v", c.name, got, c.cut)
		}
		if !c.cut {
			continue
		}
		next := last + idleUS + 5_000
		o.send(next, k.toDev(3))
		o.send(next+1000, k.finC())
		o.send(next+2000, k.finS())
		rs := overlaps(o.end())
		if len(rs) != 2 || rs[0].start != T0US || rs[1].start != T0US+next {
			t.Errorf("%s: %v, want the first portion from the SYN and the second from the key's next frame", c.name, rs)
		}
	}
}

// TestOverlapIdleOnFrameTime is SL-T25 (n)'s second case: a frame on the
// key less than flow_idle_s after the previous one, read after more than
// flow_idle_s on the test's clocks, takes no cut.
func TestOverlapIdleOnFrameTime(t *testing.T) {
	o := newOStage(t, ovlConfig())
	k := newConn(nodePort, relay, 1000, 7000)
	us := k.handshake(o, 0)
	o.send(us, k.toDev(5))
	o.c.add(3 * idleUS * 1000) // the wall clock moves 30 s
	if _, err := o.s.Tick(o.c.t); err != nil {
		t.Fatal(err)
	}
	o.send(us+idleUS-1, k.toDev(5))
	o.send(us+idleUS, k.finC())
	o.send(us+idleUS+1, k.finS())
	r := one(t, overlaps(o.end()))
	if r.start != T0US || r.incomplete {
		t.Errorf("%v: want one record over both frames", r)
	}
}

// TestOverlapClockFrameCuts: a clock frame moves the engine's clock, so a
// cut due at its stamp is written before it.
func TestOverlapClockFrameCuts(t *testing.T) {
	l := &wlog{}
	c := &clock{t0}
	s, err := NewStage(Config{Slots: []Slot{{1, "single"}}, PRPWindowMS: DefaultPRPWindow, PRPEntries: DefaultPRPEntries,
		ClockTick: SensorTickInterval, Overlap: ovlConfig()}, c.now, logEngine{l}, logAgent{l})
	if err != nil {
		t.Fatal(err)
	}
	s.Begin()
	o := &ostage{t: t, s: s, log: l, p: newP1(1), c: c}
	k := newConn(nodePort, relay, 1000, 7000)
	us := k.handshake(o, 0)
	o.send(us, k.toDev(5))
	// Two counters records with one Received, after empty reads: the
	// watermark moves (doc.go), and clock frames follow on the test clock.
	for i := range 40 {
		at := c.add(HolderTick)
		s.Empty(1, at)
		mustRead(t, s, 1, o.p.counters())
		o.p.take()
		if _, err := s.Tick(at); err != nil {
			t.Fatal(err)
		}
		_ = i
	}
	its := l.items(t)
	ri := slices.IndexFunc(its, func(x item) bool { return x.kind == "overlap" })
	ci := slices.IndexFunc(its, func(x item) bool {
		return x.kind == "frame" && bytes.Equal(x.data, clockFrame) && x.us >= T0US+us+idleUS
	})
	if ri < 0 || ci < 0 || ri > ci {
		t.Fatalf("record at %d, the first clock frame past the bound at %d: the record must come first", ri, ci)
	}
}

// TestOverlapKept is SL-T25 (l) and N-10's kept-entry legs, in process:
// after a substitution, an rst as the node, an rst as the relay, and fins
// both ways, each followed by the collector's segment: the close's record
// (M), then a late record flagged incomplete (L), its start the late
// frame's time, M before L on the one pipe 3 (leg F's order). A normal
// close gives no late record. The kept wait is 2 x flow_idle_s of frame
// time from the last frame on the key: a late frame 1 us before it still
// writes the flagged record; at it the entry is gone.
func TestOverlapKept(t *testing.T) {
	type tc struct {
		name  string
		close func(k *conn) [][]byte
		lateU int64 // the late frame's offset after the last close frame
		want  int   // records
	}
	rstNode := func(k *conn) [][]byte { return [][]byte{tcpSeg(k.c, k.s, k.cnx, 0, tcpRST, nil)} }
	rstRelay := func(k *conn) [][]byte { return [][]byte{tcpSeg(k.s, k.c, k.snx+1_000_000, 0, tcpRST, nil)} }
	fins := func(k *conn) [][]byte { return [][]byte{k.finC(), k.finS()} }
	cases := []tc{
		{"rst as the node", rstNode, 2000, 2},
		{"rst as the relay", rstRelay, 2000, 2},
		{"fins both ways", fins, 2000, 2},
		{"fins, the late frame 1 us before 2 x flow_idle_s", fins, 2*idleUS - 1, 2},
		{"fins, the late frame at 2 x flow_idle_s", fins, 2 * idleUS, 1},
	}
	for _, c := range cases {
		o := newOStage(t, ovlConfig())
		k := newConn(nodePort, relay, 1000, 7000)
		us := k.handshake(o, 0)
		o.send(us, k.toDev(10))
		o.send(us+1000, k.at(k.cnx-10, 6)) // the substitute's overlap, 6
		us += 2000
		for _, f := range c.close(k) {
			o.send(us, f)
			us += 1000
		}
		last := us - 1000
		late := last + c.lateU
		o.send(late, k.toDev(4))
		rs := overlaps(o.end())
		if len(rs) != c.want {
			t.Errorf("%s: %v, want %d records", c.name, rs, c.want)
			continue
		}
		if rs[0].start != T0US || rs[0].count != 6 || rs[0].incomplete {
			t.Errorf("%s: M is %v, want the portion from the SYN, counting 6", c.name, rs[0])
		}
		if c.want == 2 && (!rs[1].incomplete || rs[1].start != T0US+late || rs[1].count != 0) {
			t.Errorf("%s: L is %v, want flagged, its start the late frame's", c.name, rs[1])
		}
	}
	// A normal close, FIN, FIN, ACK: no late record.
	o := newOStage(t, ovlConfig())
	k := newConn(nodePort, relay, 1000, 7000)
	us := k.handshake(o, 0)
	o.send(us, k.toDev(5))
	o.send(us+1000, k.finC())
	o.send(us+2000, k.finS())
	o.send(us+3000, k.ack())
	if r := one(t, overlaps(o.end())); r.incomplete {
		t.Errorf("a normal close: %v", r)
	}
}

// TestOverlapSYN is SL-T25 (j)'s and (t)'s frame-stage legs, and N-10's
// SYN legs: a SYN retransmitted keeps the first SYN's time; a SYN on a
// kept entry writes no record, does not replace it, and the collector's
// segment then writes the flagged record; a SYN of the connection's own ISN
// on a live entry writes no record and does not end it, and the record
// counts the command's overlapping octets; a handshake completed on a kept
// entry's key starts a new flow at the held SYN's time, after the flag at
// the replacement, and the new flow's record is marked (Y-27, Y-29).
func TestOverlapSYN(t *testing.T) {
	// A retransmitted SYN.
	o := newOStage(t, ovlConfig())
	k := newConn(nodePort, relay, 1000, 7000)
	o.send(0, k.syn())
	o.send(1_000_000, k.syn())
	o.send(1_001_000, k.synAck())
	o.send(1_002_000, k.ack())
	o.send(1_003_000, k.finC())
	o.send(1_004_000, k.finS())
	if r := one(t, overlaps(o.end())); r.start != T0US {
		t.Errorf("a retransmitted SYN: %v, want the first SYN's start", r)
	}

	// After an out-of-window RST as the node, a SYN of the own ISN: no
	// record at the SYN, then the command writes the flagged record.
	o = newOStage(t, ovlConfig())
	k = newConn(nodePort, relay, 1000, 7000)
	us := k.handshake(o, 0)
	o.send(us, k.toDev(10))
	o.send(us+1000, k.at(k.cnx-10, 6))
	o.send(us+2000, tcpSeg(k.c, k.s, k.cnx-100_000, 0, tcpRST, nil))
	n := len(overlaps(o.log.items(t)))
	o.send(us+3000, k.syn())
	if m := len(overlaps(o.log.items(t))); n != 1 || m != 1 {
		t.Errorf("the SYN on the kept entry: %d records before it and %d after, want 1 and 1", n, m)
	}
	o.send(us+4000, k.at(k.cnx-10, 10))
	rs := overlaps(o.end())
	if len(rs) != 2 || !rs[1].incomplete || rs[1].start != T0US+us+4000 {
		t.Errorf("the command after the SYN on the kept entry: %v, want a flagged second record", rs)
	}

	// On a live entry, with no RST: the SYN changes nothing.
	o = newOStage(t, ovlConfig())
	k = newConn(nodePort, relay, 1000, 7000)
	us = k.handshake(o, 0)
	o.send(us, k.toDev(10))
	o.send(us+1000, k.at(k.cnx-10, 6))
	o.send(us+2000, k.syn())
	o.send(us+3000, k.at(k.cnx-10, 10))
	o.send(us+4000, k.finC())
	o.send(us+5000, k.finS())
	if r := one(t, overlaps(o.end())); r.count != 16 || r.incomplete || r.start != T0US {
		t.Errorf("a SYN on a live entry: %v, want one record counting 6 + 10", r)
	}

	// A handshake completed on a kept entry's key: the new flow starts at
	// the held SYN, which a second SYN does not replace.
	o = newOStage(t, ovlConfig())
	k = newConn(nodePort, relay, 1000, 7000)
	us = k.handshake(o, 0)
	o.send(us, k.finC())
	o.send(us+1000, k.finS())
	k2 := newConn(nodePort, relay, 50_000, 9000)
	o.send(us+2_000_000, k2.syn())
	o.send(us+3_000_000, k2.syn())
	o.send(us+3_001_000, k2.synAck())
	o.send(us+3_002_000, k2.ack())
	o.send(us+3_003_000, k2.toDev(3))
	o.send(us+3_004_000, k2.finC())
	o.send(us+3_005_000, k2.finS())
	rs = overlaps(o.end())
	if len(rs) != 3 || rs[1].start != T0US+us+2_000_000 || !rs[1].incomplete ||
		rs[2].start != T0US+us+2_000_000 || !rs[2].incomplete || rs[2].count != 0 {
		t.Errorf("a handshake on a kept key: %v, want the flag and a marked record, both from the held SYN", rs)
	}
}

// TestOverlapConnectTimeout: a half-open entry, and a tracked one whose
// flow carried no payload, is freed with no record MaxConnectTimeoutUS
// after its first SYN, and not 1 us before.
func TestOverlapConnectTimeout(t *testing.T) {
	for _, off := range []int64{-1, 0} {
		c := ovlConfig()
		c.FlowIdleS = 60 // so that no idle rule falls inside the 30 s
		o := newOStage(t, c)
		k := newConn(nodePort, relay, 1000, 7000)
		us := k.handshake(o, 0)
		_ = us
		// Frames on another flow, each within flow_idle_s of the last,
		// until the timeout.
		for at := int64(5_000_000); at < MaxConnectTimeoutUS+off; at += 5_000_000 {
			o.send(at, other())
		}
		o.send(MaxConnectTimeoutUS+off, k.toDev(3))
		o.send(MaxConnectTimeoutUS+off+1, k.finC())
		o.send(MaxConnectTimeoutUS+off+2, k.finS())
		rs := overlaps(o.end())
		// Freed, the entry writes no record; kept, its one portion does.
		freed := off == 0
		if got := len(rs) == 0; got != freed {
			t.Errorf("at the timeout %+d us: %v, want freed %v", off, rs, freed)
		}
	}
}

// TestOverlapHalfOpenPayloadFreed is D3's B2 on #891: a half-open entry
// that has seen payload from the device is freed with no record
// MaxConnectTimeoutUS after its first SYN, and not 1 us before (CH-53, "The
// MaxConnectTimeoutMS free"), so one burst of SYNs cannot hold the table
// for the run. Payload toward the device frees it at once (Y-14). And the
// free after 2 x flow_idle_s with no frame on the key applies to a
// half-open entry too (CH-53, "MaxOverlapFlows"): at the entry's frame time
// plus 2 x flow_idle_s, and not 1 us before.
func TestOverlapHalfOpenPayloadFreed(t *testing.T) {
	for _, off := range []int64{-1, 0} {
		o := newOStage(t, ovlConfigIdle(60))
		k := newConn(nodePort, relay, 1000, 7000)
		o.send(0, k.syn())
		o.send(1, k.fromDev(6))
		for at := int64(5_000_000); at < MaxConnectTimeoutUS+off; at += 5_000_000 {
			o.send(at, other())
		}
		o.send(MaxConnectTimeoutUS+off, other())
		if o.has(k) != (off < 0) {
			t.Errorf("payload from the device, %+d us from the timeout: the entry is there %v", off, o.has(k))
		}
		if rs := overlaps(o.end()); len(rs) != 0 {
			t.Errorf("payload from the device: records %v, want none", rs)
		}
	}
	for _, off := range []int64{-1, 0} {
		o := newOStage(t, ovlConfig())
		k := newConn(nodePort, relay, 1000, 7000)
		o.send(0, k.syn())
		o.send(1_000_000, k.syn()) // retransmitted: the frame time moves, the start does not
		o.send(1_000_000+2*idleUS+off, other())
		if o.has(k) != (off < 0) {
			t.Errorf("a half-open entry, %+d us from 2 x flow_idle_s after its frame time: the entry is there %v", off, o.has(k))
		}
	}
}

// TestOverlapFlood is SL-T25 (o): more spoofed SYNs than MaxOverlapFlows
// within MaxConnectTimeoutUS. The table never holds more, each refusal
// counts in overlap_table_full, and the own run's handshake is refused, so
// it writes no record. After MaxConnectTimeoutUS, a frame on another flow,
// then a second own run, which writes its record.
func TestOverlapFlood(t *testing.T) {
	o := newOStage(t, ovlConfig())
	for i := range MaxOverlapFlows + 10 {
		o.send(int64(i), tcpSeg(netip.AddrPortFrom(nodeA, uint16(1024+i)), relay, 1, 0, tcpSYN, nil))
	}
	if n := len(o.s.ovl.table); n != MaxOverlapFlows {
		t.Errorf("the table holds %d, want %d", n, MaxOverlapFlows)
	}
	k := newConn(nodePort, relay, 1000, 7000)
	us := k.handshake(o, 1_000_000)
	o.send(us, k.toDev(5))
	o.send(us+1000, k.finC())
	o.send(us+2000, k.finS())
	o.s.Finish()
	its := o.log.items(t)
	st := its[len(its)-2].rec
	if len(overlaps(its)) != 0 || st.W[pipe3.SOverlapTableFull] != 11 {
		t.Errorf("records %v, overlap_table_full %d; want none, 11 (10 SYNs and the own run's)", overlaps(its), st.W[pipe3.SOverlapTableFull])
	}
	o.send(MaxConnectTimeoutUS+10_000, other())
	k2 := newConn(netip.AddrPortFrom(nodeA, 50000), relay, 1000, 7000)
	us = k2.handshake(o, MaxConnectTimeoutUS+20_000)
	o.send(us, k2.finC())
	o.send(us+1000, k2.finS())
	if r := one(t, overlaps(o.end())); r.node.Port() != 50000 {
		t.Errorf("the second own run: %v", r)
	}
}

// TestOverlapBurst is N-19 (2) and SL-T25 (q): 4,096 tracked flows live,
// all closed in one burst, then a new own handshake and a late payload
// frame toward the device on one closed key, within 2 x flow_idle_s. Live
// and kept entries together never pass 4,096, the new entry is refused and
// counted, and the late frame writes a flagged record.
func TestOverlapBurst(t *testing.T) {
	o := newOStage(t, ovlConfig())
	ks := make([]*conn, MaxOverlapFlows)
	us := int64(0)
	for i := range ks {
		ks[i] = newConn(netip.AddrPortFrom(nodeA, uint16(1024+i)), relay, 1000, 7000)
		o.send(us, ks[i].syn())
		o.send(us+1, ks[i].synAck())
		o.send(us+2, ks[i].ack())
		us += 3
	}
	for _, k := range ks {
		o.send(us, k.finC())
		o.send(us+1, k.finS())
		us += 2
	}
	if n := len(o.s.ovl.table); n != MaxOverlapFlows {
		t.Fatalf("after the burst the table holds %d, want %d", n, MaxOverlapFlows)
	}
	k := newConn(netip.AddrPortFrom(nodeA, 60000), relay, 1000, 7000)
	us = k.handshake(o, us+1000)
	o.send(us, k.finC())
	o.send(us+1, k.finS())
	o.send(us+2, ks[7].toDev(4))
	o.s.Finish()
	its := o.log.items(t)
	rs := overlaps(its)
	if len(o.s.ovl.table) > MaxOverlapFlows {
		t.Errorf("the table holds %d", len(o.s.ovl.table))
	}
	st := its[len(its)-2].rec
	last := rs[len(rs)-1]
	if len(rs) != MaxOverlapFlows+1 || st.W[pipe3.SOverlapTableFull] != 1 || !last.incomplete || last.node.Port() != 1024+7 {
		t.Errorf("%d records (want %d), overlap_table_full %d (want 1), last %v (want flagged, port %d)",
			len(rs), MaxOverlapFlows+1, st.W[pipe3.SOverlapTableFull], last, 1024+7)
	}
}

// TestOverlapFragments is N-10's fragment legs: the substitute as two IPv4
// fragments, and as an IPv6 Fragment header, each marks the record
// incomplete; an IPv6 first fragment whose extension headers end before
// the TCP header marks both tracked flows between the two addresses, and
// not a tracked flow between others; an IPv4 fragment of another protocol
// marks nothing.
func TestOverlapFragments(t *testing.T) {
	type leg struct {
		name string
		v6   bool
		frag func(k *conn) [][]byte
		want []bool // incomplete, per flow: the first flow, a second between the same addresses, one between others
	}
	frag4 := func(k *conn) [][]byte {
		full := k.at(k.cnx-7, 7) // the TCP header and 7 octets
		tcpb := full[14+20:]
		a := ether(1, 2, 0x0800, append(ip4(k.c.Addr(), k.s.Addr(), 6, 24, 0x2000), tcpb[:24]...))
		b := ether(1, 2, 0x0800, append(ip4(k.c.Addr(), k.s.Addr(), 6, len(tcpb)-24, 3), tcpb[24:]...))
		return [][]byte{a, b}
	}
	second4 := func(k *conn) [][]byte { return frag4(k)[1:] }
	first4 := func(k *conn) [][]byte { return frag4(k)[:1] }
	other4 := func(k *conn) [][]byte {
		return [][]byte{ether(1, 2, 0x0800, append(ip4(k.c.Addr(), k.s.Addr(), 17, 16, 0x2000), payload(16, 1)...))}
	}
	frag6 := func(k *conn) [][]byte {
		full := k.at(k.cnx-7, 7)
		tcpb := full[14+40:]
		fh := []byte{6, 0, 0, 1, 0, 0, 0, 9} // the first fragment, M set
		return [][]byte{ether(1, 2, 0x86DD, append(append(ip6(k.c.Addr(), k.s.Addr(), 44, 8+len(tcpb)), fh...), tcpb...))}
	}
	early6 := func(k *conn) [][]byte {
		// Destination options then a Fragment header, and nothing after:
		// the TCP header is in a later fragment.
		ext := append([]byte{44, 0, 0, 0, 0, 0, 0, 0}, 6, 0, 0, 1, 0, 0, 0, 9)
		return [][]byte{ether(1, 2, 0x86DD, append(ip6(k.c.Addr(), k.s.Addr(), 60, len(ext)), ext...))}
	}
	legs := []leg{
		{"IPv4, two fragments", false, frag4, []bool{true, true, false}},
		{"IPv4, the first fragment alone", false, first4, []bool{true, false, false}},
		{"IPv4, the second fragment alone", false, second4, []bool{true, true, false}},
		{"IPv4, a fragment of UDP", false, other4, []bool{false, false, false}},
		{"IPv6, a Fragment header", true, frag6, []bool{true, false, false}},
		{"IPv6, a first fragment that ends before the TCP header", true, early6, []bool{true, true, false}},
	}
	for _, l := range legs {
		o := newOStage(t, OverlapConfig{Nodes: []netip.Addr{nodeA, node6, otherA},
			Endpoints: []netip.AddrPort{relay, netip.AddrPortFrom(relay6, 23), netip.AddrPortFrom(relayA, 24),
				netip.AddrPortFrom(relay6, 24)}, FlowIdleS: 10})
		n, r := nodeA, relayA
		if l.v6 {
			n, r = node6, relay6
		}
		ks := []*conn{newConn(netip.AddrPortFrom(n, 40000), netip.AddrPortFrom(r, 23), 1000, 7000),
			newConn(netip.AddrPortFrom(n, 40001), netip.AddrPortFrom(r, 24), 1000, 7000),
			newConn(netip.AddrPortFrom(otherA, 40002), relay, 1000, 7000)}
		us := int64(0)
		for _, k := range ks {
			us = k.handshake(o, us)
			o.send(us, k.toDev(7))
			us += 1000
		}
		for _, f := range l.frag(ks[0]) {
			o.send(us, f)
			us += 1000
		}
		for _, k := range ks {
			o.send(us, k.finC())
			o.send(us+1, k.finS())
			us += 1000
		}
		rs := overlaps(o.end())
		if len(rs) != 3 {
			t.Errorf("%s: %v", l.name, rs)
			continue
		}
		for i, r := range rs {
			if r.incomplete != l.want[i] || (r.count != 0 && !r.incomplete) {
				t.Errorf("%s: flow %d: %v, want incomplete %v and nothing counted", l.name, i, r, l.want[i])
			}
		}
	}
}

// TestOverlapMalformed: a data offset past the frame, and IPv4 and IPv6
// lengths past the frame, on a tracked flow mark its record incomplete; the
// same on an untracked flow marks nothing.
func TestOverlapMalformed(t *testing.T) {
	for _, c := range []struct {
		name string
		bad  func(k *conn) []byte
	}{
		{"a data offset past the segment", func(k *conn) []byte { f := k.at(k.cnx, 4); f[14+20+12] = 15 << 4; return f }},
		{"an IPv4 total length past the frame", func(k *conn) []byte { f := k.at(k.cnx, 4); f[14+2], f[14+3] = 0x05, 0xdc; return f }},
		{"an IPv4 header length of 4 words", func(k *conn) []byte { f := k.at(k.cnx, 4); f[14] = 0x44; return f }},
	} {
		for _, tracked := range []bool{true, false} {
			o := newOStage(t, ovlConfig())
			k := newConn(nodePort, relay, 1000, 7000)
			us := k.handshake(o, 0)
			o.send(us, k.toDev(5))
			bad := c.bad(k)
			if !tracked {
				bad = c.bad(newConn(netip.AddrPortFrom(otherA, 1), netip.AddrPortFrom(netip.MustParseAddr("192.0.2.52"), 2), 1, 1))
			}
			o.send(us+1000, bad)
			o.send(us+2000, k.finC())
			o.send(us+3000, k.finS())
			if r := one(t, overlaps(o.end())); r.incomplete != tracked {
				t.Errorf("%s, tracked %v: %v", c.name, tracked, r)
			}
		}
	}
}

// TestOverlapUntracked: no record for a flow from another address, to an
// unlisted port, with no SYN seen (a midstream join), or with the
// handshake incomplete: an ACK of the wrong number, a SYN-ACK from the node
// in place of its ACK, or an ACK that carries data.
func TestOverlapUntracked(t *testing.T) {
	cases := map[string]func(o *ostage){
		"another source": func(o *ostage) {
			k := newConn(netip.AddrPortFrom(otherA, 40000), relay, 1, 1)
			o.send(k.handshake(o, 0), k.toDev(4))
		},
		"an unlisted port": func(o *ostage) {
			k := newConn(nodePort, netip.AddrPortFrom(relayA, 2323), 1, 1)
			o.send(k.handshake(o, 0), k.toDev(4))
		},
		"a midstream join": func(o *ostage) {
			k := newConn(nodePort, relay, 1, 1)
			o.send(0, k.toDev(4))
			o.send(1000, k.fromDev(4))
		},
		"an ACK of the wrong number": func(o *ostage) {
			k := newConn(nodePort, relay, 1, 1)
			o.send(0, k.syn())
			o.send(1000, k.synAck())
			o.send(2000, tcpSeg(k.c, k.s, k.cnx, k.snx+1, tcpACK, nil))
			o.send(3000, k.toDev(4))
		},
		"a SYN-ACK from the node of the relay's ISN + 1": func(o *ostage) {
			k := newConn(nodePort, relay, 1, 1)
			o.send(0, k.syn())
			o.send(1000, k.synAck())
			o.send(2000, tcpSeg(k.c, k.s, k.cnx, k.snx, tcpSYN|tcpACK, nil))
			o.send(3000, k.toDev(4))
		},
		"an ACK that carries data": func(o *ostage) {
			k := newConn(nodePort, relay, 1, 1)
			o.send(0, k.syn())
			o.send(1000, k.synAck())
			o.send(2000, k.toDev(4))
		},
	}
	for name, f := range cases {
		o := newOStage(t, ovlConfig())
		f(o)
		if rs := overlaps(o.end()); len(rs) != 0 {
			t.Errorf("%s: %v", name, rs)
		}
	}
}

// TestReadOverlapConfig: the lists' strict reader.
func TestReadOverlapConfig(t *testing.T) {
	good := "node 192.0.2.10\nnode 2001:db8::10\nendpoint 192.0.2.30 23\n"
	c, err := ReadOverlapConfig(strings.NewReader(good))
	if err != nil || len(c.Nodes) != 2 || len(c.Endpoints) != 1 || c.Endpoints[0] != relay {
		t.Fatalf("%+v, %v", c, err)
	}
	for _, bad := range []string{
		"node 192.0.2.10\nnode 192.0.2.10\n",
		"node 192.0.2.10 \n",
		"node  192.0.2.10\n",
		"endpoint 192.0.2.30 023\n",
		"endpoint 192.0.2.30 65536\n",
		"endpoint 192.0.2.30\n",
		"host 192.0.2.10\n",
		"node 192.0.2.300\n",
		"# a comment\n",
		"\n",
	} {
		if _, err := ReadOverlapConfig(strings.NewReader(bad)); err == nil {
			t.Errorf("%q: taken", bad)
		}
	}
	// validate: the zone, a port 0 and flow_idle_s's bounds.
	for _, c := range []OverlapConfig{
		{Nodes: []netip.Addr{nodeA}, Endpoints: []netip.AddrPort{relay}, FlowIdleS: 9},
		{Nodes: []netip.Addr{nodeA}, Endpoints: []netip.AddrPort{relay}, FlowIdleS: 601},
		{Nodes: []netip.Addr{nodeA}, Endpoints: []netip.AddrPort{netip.AddrPortFrom(relayA, 0)}, FlowIdleS: 60},
		{Nodes: []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}, Endpoints: []netip.AddrPort{relay}, FlowIdleS: 60},
		{Nodes: []netip.Addr{netip.IPv4Unspecified()}, Endpoints: []netip.AddrPort{relay}, FlowIdleS: 60},
		{Nodes: []netip.Addr{nodeA}, FlowIdleS: 60},
	} {
		if c.validate() == nil {
			t.Errorf("%+v: taken", c)
		}
	}
	for _, s := range []int{MinFlowIdleS, MaxFlowIdleS} {
		c := OverlapConfig{Nodes: []netip.Addr{nodeA}, Endpoints: []netip.AddrPort{relay}, FlowIdleS: s}
		if err := c.validate(); err != nil {
			t.Errorf("control, flow_idle_s %d: %v", s, err)
		}
	}
}

// FuzzOverlap, the overlap path's fuzz target (AP-30: the frame stage
// parses hostile headers): a sequence of frames, each a seed frame with
// octets changed, through a stage that tracks the seeds' flows. It never
// panics, every pipe 3 record it writes decodes, the table never holds
// more than MaxOverlapFlows, and D3's liveness check holds: frames on an
// untracked flow for MaxConnectTimeoutUS + 2 x flow_idle_s after the last
// leave the table empty. The seed (0, 0, 1, 3) is D3's B2 on #891 (D6's
// 7322716385 section 4). FuzzOverlapOps is its frame order with CH-53's model.
// Their coverage condition (d4-sensor-holder-replay.yml), over both
// targets, is that every site in overlap.go that reads a header as
// malformed or as a fragment is reached, and every line overlap.go marks
// with "cover:": each form of overlap.form on a half-open entry and on a
// kept one, a half-open entry completed, a kept entry replaced, the wrap
// mark, and each free.
func FuzzOverlap(f *testing.F) {
	k := newConn(nodePort, relay, 1<<32-3, 7000)
	k6 := newConn(netip.AddrPortFrom(node6, 40000), netip.AddrPortFrom(relay6, 23), 1000, 7000)
	var seeds [][]byte
	for _, c := range []*conn{k, k6} {
		seeds = append(seeds, c.syn(), c.synAck(), c.ack(), c.toDev(7), c.at(c.cnx-3, 4), c.fromDev(5), c.finC(), c.finS(),
			tcpSeg(c.c, c.s, c.cnx, 0, tcpRST, nil))
	}
	full := k.at(k.cnx-7, 7)[14+20:]
	seeds = append(seeds,
		ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 6, 24, 0x2000), full[:24]...)),
		ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 6, 3, 0x2000), full[:3]...)),
		ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 6, len(full)-24, 3), full[24:]...)),
		ether(1, 2, 0x86DD, append(append(ip6(node6, relay6, 60, 16), 44, 0, 0, 0, 0, 0, 0, 0), 6, 0, 0, 1, 0, 0, 0, 9)),
		ether(1, 2, 0x86DD, append(append(ip6(node6, relay6, 0, 8), 51, 0, 0, 0, 0, 0, 0, 0), 6, 0)),
		ether(1, 2, 0x86DD, append(ip6(node6, relay6, 43, 4), 6, 3, 0, 0)),
		ether(1, 2, 0x86DD, append(ip6(node6, relay6, 44, 4), 6, 0, 0, 0)),
		ether(1, 2, 0x86DD, append(append(ip6(node6, relay6, 44, 12), 6, 0, 0, 1, 0, 0, 0, 9), 1, 2, 3, 4)),
		ether(1, 2, 0x86DD, append(ip6(node6, relay6, 44, 8), 17, 0, 0, 1, 0, 0, 0, 9)),
		ether(1, 2, 0x86DD, append(ip6(node6, relay6, 6, 10), make([]byte, 10)...)),
		ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 6, 10, 0), make([]byte, 10)...)),
		ether(1, 2, 0x86DD, append(append(ip6(node6, relay6, 44, 10), 0, 0, 0, 1, 0, 0, 0, 9), 6, 4)),
	)
	for i := range seeds {
		f.Add(uint8(i), uint16(0), uint8(0), uint8(3))
	}
	f.Add(uint8(3), uint16(14+20+12), uint8(0xf0), uint8(2))
	f.Add(uint8(3), uint16(14), uint8(0x44), uint8(2))
	f.Add(uint8(3), uint16(14+2), uint8(0x05), uint8(2))
	f.Add(uint8(12), uint16(14+4), uint8(0xff), uint8(2))
	f.Add(uint8(0), uint16(0), uint8(1), uint8(3))
	f.Fuzz(func(t *testing.T, pick uint8, at uint16, v uint8, n uint8) {
		o := newOStage(t, ovlConfig())
		us := int64(0)
		for i := range int(n%8) + 1 {
			s := seeds[(int(pick)+i)%len(seeds)]
			fr := bytes.Clone(s)
			if i == 0 && len(fr) > 0 {
				fr[int(at)%len(fr)] = v
			}
			if i == 1 {
				fr = fr[:1+int(at)%len(fr)] // pipe 1 carries no empty frame
			}
			o.send(us, fr)
			if len(o.s.ovl.table) > MaxOverlapFlows {
				t.Fatalf("the table holds %d", len(o.s.ovl.table))
			}
			us += int64(v) * 100_000
		}
		for end, at := us+MaxConnectTimeoutUS+2*idleUS, us; at <= end; at += 1_000_000 {
			o.send(min(at, end), other())
		}
		o.send(us+MaxConnectTimeoutUS+2*idleUS, other())
		if n := len(o.s.ovl.table); n != 0 {
			t.Fatalf("liveness: the table holds %d after MaxConnectTimeoutUS + 2 x flow_idle_s of frames on another flow", n)
		}
		_ = o.end() // items decodes every pipe 3 record
	})
}
