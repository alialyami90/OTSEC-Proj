package agent

import (
	"errors"
	"net/netip"
	"testing"

	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/modules/telemetry/sensor/frames"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The join, in process (C13 0.3 CH-53 as corrected in D4-148; 0.5
// CH-64; 0.7 CH-72 §2.2). Constructed records, desk only.

const t0 = int64(1_780_000_000_000_000) // µs

// X-22 (CH-72 §2.2), the honest join: an entry's first record joins its
// own client-server end from the node, and the four fields are copied
// unchanged, with the count and password_lines.
func TestJoinCopiesFields(t *testing.T) {
	for _, tc := range []struct {
		name    string
		flags   uint8
		content string
		digest  bool
	}{
		{"complete", 0, netobs.ContentComplete, true},
		{"open", pipe3.FlagContentOpen, netobs.ContentOpen, true},
		{"content incomplete", pipe3.FlagContentIncomplete, netobs.ContentIncomplete, false},
	} {
		j := newJoin(t)
		r := ovl(t0, 50001, pipe3.FlagFirst|pipe3.FlagPasswordLines|tc.flags)
		r.W[pipe3.OPasswordLines] = 2
		mustAdd(t, j, r)
		res := j.End(end(50001, t0, t0+1000, true))
		if res.Incomplete || res.Overlap == nil || *res.Overlap != 7 || res.PasswordLines == nil || *res.PasswordLines != 2 {
			t.Fatalf("%s: %+v, want joined complete with count 7 and password_lines 2", tc.name, res)
		}
		if *res.Content != tc.content || *res.Conflicts != 2 || *res.Entry != 3 || (res.Digest != nil) != tc.digest {
			t.Fatalf("%s: content %v conflicts %v entry %v digest %v", tc.name, *res.Content, *res.Conflicts, *res.Entry, res.Digest)
		}
		if tc.digest && *res.Digest != fxDigestHex {
			t.Fatalf("%s: digest %s, want %s", tc.name, *res.Digest, fxDigestHex)
		}
		if j.Pending() != 0 || j.Unjoined() != 0 {
			t.Fatalf("%s: pending %d unjoined %d", tc.name, j.Pending(), j.Unjoined())
		}
	}
}

// X-22 (CH-72 §2.2): on an end the agent marks incomplete for a cause of
// its own (two records in one span, the key bit, the first-record flag)
// it writes none of the four fields; a joined record's count stays
// beside incomplete. On a record the frame stage flagged incomplete, its
// own cause, the four fields are written with content incomplete, and no
// password_lines. Control: an agent that writes the record's fields on an
// end it marked incomplete.
func TestJoinAgentIncompleteWritesNoContent(t *testing.T) {
	check := func(name string, res Result, count bool) {
		t.Helper()
		if !res.Incomplete || res.Digest != nil || res.Content != nil || res.Conflicts != nil || res.Entry != nil || res.PasswordLines != nil {
			t.Errorf("%s: %+v, want incomplete with none of the four fields", name, res)
		}
		if count != (res.Overlap != nil) {
			t.Errorf("%s: count %v, want present %v", name, res.Overlap, count)
		}
	}
	// Two records in one span: the second, later in the fin end's span.
	j := newJoin(t)
	mustAdd(t, j, ovl(t0, 50001, pipe3.FlagFirst))
	mustAdd(t, j, ovl(t0+500, 50001, pipe3.FlagIncomplete|pipe3.FlagContentIncomplete))
	check("two in one span", j.End(end(50001, t0, t0+100, true)), true)

	// The key bit: a record left by age, then a record that joins.
	j = newJoin(t)
	mustAdd(t, j, ovl(t0, 50001, 0))
	ageOut(j, 0)
	mustAdd(t, j, ovl(t0+60_000_000, 50001, 0))
	check("key bit", j.End(end(50001, t0+60_000_000, t0+61_000_000, true)), true)

	// The first-record flag refused: no join, so no count either.
	j = newJoin(t)
	mustAdd(t, j, ovl(t0, 50001, pipe3.FlagFirst))
	e := end(50001, t0, t0+100, true)
	e.ClientServer = false
	check("first-record flag", j.End(e), false)

	// The frame stage's own cause: the fields, content incomplete.
	j = newJoin(t)
	mustAdd(t, j, ovl(t0, 50001, pipe3.FlagIncomplete|pipe3.FlagContentIncomplete))
	res := j.End(end(50001, t0, t0+100, true))
	if !res.Incomplete || res.Content == nil || *res.Content != netobs.ContentIncomplete || res.Digest != nil ||
		res.Entry == nil || res.Conflicts == nil || res.PasswordLines != nil {
		t.Errorf("frame stage's cause: %+v, want the fields with content incomplete", res)
	}
}

// Result.Apply writes what the node accepts: each X-22 result on a 0.7
// TCP end passes the node's channel decoder (C13 0.7 CH-72 §2.2's
// placement and form).
func TestJoinResultAccepted(t *testing.T) {
	for _, flags := range []uint8{pipe3.FlagFirst, pipe3.FlagFirst | pipe3.FlagContentOpen,
		pipe3.FlagFirst | pipe3.FlagIncomplete | pipe3.FlagContentIncomplete} {
		for _, own := range []bool{false, true} {
			j := newJoin(t)
			mustAdd(t, j, ovl(t0, 50001, flags))
			if own {
				mustAdd(t, j, ovl(t0+5, 50001, 0))
			}
			res := j.End(end(50001, t0, t0+1000, true))
			o := tcpEnd()
			res.Apply(o.Flow)
			if err := accepted(t, o); err != nil {
				t.Errorf("flags %#x own %v: %+v refused: %v", flags, own, res, err)
			}
		}
	}
	// An end no record joined.
	o := tcpEnd()
	newJoin(t).End(end(50001, t0, t0+1, true)).Apply(o.Flow)
	if err := accepted(t, o); err != nil {
		t.Errorf("an unjoined end refused: %v", err)
	}
}

// tcpEnd is a 0.7 channel TCP flow end with the engine's counts and none
// of the join's fields.
func tcpEnd() *netobs.Observation {
	cited := netobs.CitedFrame{N: 17, CapturedLen: 74, WireLen: 74, SHA256: fxDigest[7:]}
	flow := &netobs.Flow{Phase: "end", Packets: 3, Bytes: 222, End: "fin", SynOnly: ptr(false), RexmitInconsistent: ptr(int64(0))}
	flow.OrigPayload, flow.RespPayload = ptr(int64(40)), ptr(int64(900))
	flow.OrigPkts, flow.RespPkts = ptr(int64(2)), ptr(int64(1))
	return envelope(&netobs.Observation{
		Kind:         netobs.KindFlow,
		FirstUTC:     "2026-11-07T10:00:00.000001Z",
		LastUTC:      "2026-11-07T10:00:00.120001Z",
		ResolutionNS: 1000,
		L2:           netobs.L2{SrcMAC: "00:30:a7:00:00:01", DstMAC: "00:30:a7:00:00:02", VLAN: ptr(10), EtherType: "0x0800"},
		IP:           &netobs.IP{Src: "192.0.2.10", Dst: "192.0.2.20", L4: "tcp", Sport: ptr(50001), Dport: ptr(23)},
		Direction:    netobs.DirectionClientServer,
		Protocol:     "telnet",
		Citation:     netobs.Citation{CaptureID: "ring:" + fxRun + ":3", FramesTotal: 1, Frames: []netobs.CitedFrame{cited}},
		Flow:         flow,
	})
}

// N-8 (3) (CH-53): a TCP end of a pair not in the lists reads
// incomplete, with no count. Control: an agent that leaves an unjoined
// end unmarked.
func TestJoinUntrackedEnd(t *testing.T) {
	j := newJoin(t)
	e := End{Src: netip.MustParseAddrPort("192.0.2.30:40000"), Dst: fxEP, StartUS: t0, LastUS: t0, Close: true, ClientServer: true}
	if res := j.End(e); !res.Incomplete || res.Overlap != nil {
		t.Fatalf("%+v, want incomplete with no count", res)
	}
	if res := j.End(end(50001, t0, t0, false)); !res.Incomplete || res.Overlap != nil {
		t.Fatalf("a tracked key with no record: %+v, want incomplete", res)
	}
}

// The span: an idle end takes records whose start is at or before its
// last time, and leaves a later one pending; a fin or rst end takes every
// record of its key (CH-53, "An end's span"). Controls: a span that ends
// at the end's last time for a fin end, which leaves the late record
// pending and reads the end complete; an off-by-one at last.
func TestJoinSpan(t *testing.T) {
	j := newJoin(t)
	mustAdd(t, j, ovl(t0, 50001, 0))
	mustAdd(t, j, ovl(t0+1000, 50001, 0)) // exactly at last: taken
	mustAdd(t, j, ovl(t0+1001, 50001, 0)) // after last: stays
	res := j.End(end(50001, t0, t0+1000, false))
	if !res.Incomplete || res.Overlap == nil || j.Pending() != 1 || j.Unjoined() != 1 {
		t.Fatalf("idle end: %+v pending %d unjoined %d, want incomplete with its count, 1 pending, 1 unjoined", res, j.Pending(), j.Unjoined())
	}
	j = newJoin(t)
	mustAdd(t, j, ovl(t0, 50001, 0))
	mustAdd(t, j, ovl(t0+9_000_000, 50001, pipe3.FlagIncomplete|pipe3.FlagContentIncomplete)) // a late record after the close
	if res := j.End(end(50001, t0, t0+1000, true)); !res.Incomplete || j.Pending() != 0 {
		t.Fatalf("fin end: %+v pending %d, want incomplete and none pending", res, j.Pending())
	}
}

// Y-30 (CH-53, "The backward half"): a pending record whose start is
// before an arriving TCP end's start is taken by it and leaves unjoined,
// and the end reads incomplete, though the end's own record joins; with
// both halves a fin or rst end leaves no pending record of its key.
// Legs 1a and 5a's shape: the orphan record R1 pending when the target
// end arrives. Control: an agent with the key bit and no backward half,
// which reads the target complete.
func TestJoinBackwardHalf(t *testing.T) {
	for _, close := range []bool{false, true} {
		j := newJoin(t)
		// R1, the orphan of a forged handshake, then the collector's run.
		mustAdd(t, j, ovl(t0, 50001, pipe3.FlagFirst))
		mustAdd(t, j, ovl(t0+3_000_000, 50001, pipe3.FlagFirst))
		res := j.End(end(50001, t0+3_000_000, t0+4_000_000, close))
		if !res.Incomplete || res.Overlap == nil || res.Content != nil {
			t.Errorf("close %v: %+v, want incomplete with the joined count and no content", close, res)
		}
		if j.Pending() != 0 || j.Unjoined() != 1 {
			t.Errorf("close %v: pending %d unjoined %d, want 0 and 1", close, j.Pending(), j.Unjoined())
		}
	}
}

// ageOut steps frame time in three capped spells, enough for any record
// read before it to leave (N-19 (3)).
func ageOut(j *Join, from int64) {
	j.Frame(uint64(from + 1))
	for i := int64(1); i <= 3; i++ {
		j.Frame(uint64(from + 1 + i*1000*sec))
	}
}

// Y-31 and N-19 (3) (CH-53, "How a pending record leaves" and "The key
// bit"): a record that never joins leaves after three quiet spells, each
// counted at most flow_idle_s, not at the first or second; it is counted
// once in overlap_unjoined, and sets its key's bit. The key's next TCP
// end reads incomplete and clears the bit, so the end after it joins
// complete: D3's planted orphan. A joined count stays beside incomplete.
// Controls: a step counted uncapped, under which the record leaves at the
// first spell; a step counted 0, under which it never leaves; no bit,
// under which the next end reads complete.
func TestJoinLeaveByAge(t *testing.T) {
	j := newJoin(t)
	mustAdd(t, j, ovl(t0, 50001, 0)) // the planted orphan
	j.Frame(uint64(t0 * 1000))
	for spell := 1; spell <= 3; spell++ {
		j.Frame(uint64(t0*1000 + int64(spell)*600*sec))
		if want := spell < 3; (j.Pending() == 1) != want {
			t.Fatalf("after spell %d: pending %d, want held %v", spell, j.Pending(), want)
		}
	}
	if j.Unjoined() != 1 || j.Refused() != 0 {
		t.Fatalf("unjoined %d refused %d, want 1 and 0", j.Unjoined(), j.Refused())
	}
	run1, run2 := t0+60_000_000, t0+120_000_000
	mustAdd(t, j, ovl(run1, 50001, pipe3.FlagFirst))
	if res := j.End(end(50001, run1, run1+1000, true)); !res.Incomplete || res.Overlap == nil || *res.Overlap != 7 {
		t.Fatalf("run 1: %+v, want incomplete with its count", res)
	}
	mustAdd(t, j, ovl(run2, 50001, pipe3.FlagFirst))
	if res := j.End(end(50001, run2, run2+1000, true)); res.Incomplete {
		t.Fatalf("run 2: %+v, want complete: the bit is cleared", res)
	}
}

// The leave age's boundary: a record that has waited exactly 2 ×
// flow_idle_s plus the delay bound is held, and one more nanosecond
// makes it leave. Controls: `<=` for `<` and the reverse.
func TestJoinLeaveBoundary(t *testing.T) {
	j := newJoin(t)
	base := t0 * 1000
	j.Frame(uint64(base))
	mustAdd(t, j, ovl(t0, 50001, 0))
	leave := int64(2*idleS)*sec + int64(DefaultDelayBound)
	for at := int64(0); at < leave; at += 5 * sec { // steps of 5 s, each under flow_idle_s
		j.Frame(uint64(base + at))
	}
	j.Frame(uint64(base + leave))
	if j.Pending() != 1 {
		t.Fatalf("at the leave age: pending %d, want 1", j.Pending())
	}
	j.Frame(uint64(base + leave + 1))
	if j.Pending() != 0 || j.Unjoined() != 1 {
		t.Fatalf("one ns past: pending %d unjoined %d, want 0 and 1", j.Pending(), j.Unjoined())
	}
}

// Y-7 and Y-32 (CH-64): at MaxOverlapJoinPending the record read first is
// removed, whatever its start, and dropped from the index; the new one is
// held; the removal is counted once in overlap_join_refused, never in
// overlap_unjoined; its key's bit is set, so the key's next TCP end reads
// incomplete; nothing ends. At the bound itself nothing is removed.
// Controls: removal by earliest start; the removed record left in the
// index; a removal counted in both; no bit on a removal; removal at the
// bound − 1 or + 1.
func TestJoinBound(t *testing.T) {
	j := newJoin(t)
	mustAdd(t, j, ovl(t0+500, 1, 0)) // read first, the later start
	for i := 1; i < MaxOverlapJoinPending; i++ {
		mustAdd(t, j, ovl(t0+int64(i%400), uint16(2+i%60000), 0))
	}
	if j.Pending() != MaxOverlapJoinPending || j.Refused() != 0 {
		t.Fatalf("at the bound: pending %d refused %d", j.Pending(), j.Refused())
	}
	mustAdd(t, j, ovl(t0+1, 60001, 0))
	if j.Pending() != MaxOverlapJoinPending || j.Refused() != 1 || j.Unjoined() != 0 {
		t.Fatalf("past the bound: pending %d refused %d unjoined %d, want %d, 1 and 0", j.Pending(), j.Refused(), j.Unjoined(), MaxOverlapJoinPending)
	}
	if len(j.index[jkey{fxNode, fxEP.Addr(), 1, fxEP.Port()}]) != 0 {
		t.Fatal("the removed record is still in the index")
	}
	if l := j.index[jkey{fxNode, fxEP.Addr(), 3, fxEP.Port()}]; len(l) == 0 { // read second, start t0+1
		t.Fatal("a record with an earlier start was removed")
	}
	mustAdd(t, j, ovl(t0+900, 1, pipe3.FlagFirst))
	if res := j.End(end(1, t0+900, t0+1000, true)); !res.Incomplete || res.Overlap == nil {
		t.Fatalf("the removed record's key: %+v, want incomplete with its count", res)
	}
}

// Y-33 (CH-53, "The key bit", its bound): lists of exactly MaxJoinPairs
// pairs give that many bitmaps; one pair more refuses the run, with the
// count; a record whose pair is not in the lists is refused (it ends the
// stream); a new join starts with every bit clear. Controls: an agent
// that starts over the bound; one that grows a bitmap on demand.
func TestJoinPairsBound(t *testing.T) {
	lists := func(nodes, eps int) frames.OverlapConfig {
		c := frames.OverlapConfig{FlowIdleS: idleS}
		for i := range nodes {
			c.Nodes = append(c.Nodes, netip.AddrFrom4([4]byte{192, 0, 2, byte(1 + i)}))
		}
		for i := range eps {
			c.Endpoints = append(c.Endpoints, netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(100 + i/200), byte(1 + i%200)}), 23))
		}
		return c
	}
	j, err := NewJoin(lists(4, 256), DefaultDelayBound)
	if err != nil {
		t.Fatalf("1,024 pairs: %v", err)
	}
	if j.Pairs() != MaxJoinPairs {
		t.Fatalf("1,024 pairs: %d bitmaps", j.Pairs())
	}
	var pe *PairsError
	if _, err := NewJoin(lists(5, 205), DefaultDelayBound); !errors.As(err, &pe) || pe.Pairs != 1025 {
		t.Fatalf("1,025 pairs: %v, want a PairsError of 1025", err)
	}
	if _, err := NewJoin(frames.OverlapConfig{Nodes: []netip.Addr{fxNode}, FlowIdleS: idleS}, DefaultDelayBound); err == nil {
		t.Fatal("lists the frame stage refuses were accepted")
	}
	j = newJoin(t)
	r := ovl(t0, 50001, 0)
	r.W[pipe3.OEndpointLo]++ // another endpoint address
	if err := j.Add(r); !errors.Is(err, ErrPair) {
		t.Fatalf("a record off the lists: %v, want ErrPair", err)
	}
	if err := j.Add(ovl(t0, 50001, 0)); err != nil || j.Pairs() != 1 {
		t.Fatalf("pairs %d after a record: %v", j.Pairs(), err)
	}
}

// Y-33, every bit of one pair: all 65,536 node ports' bits set by
// orphans removed at the bound and left by age. The pair's memory does
// not grow, nothing ends, and each port's next end reads incomplete once,
// then joins complete. Control: a bit that marks more than one end.
func TestJoinEveryBit(t *testing.T) {
	j := newJoin(t)
	for p := range 1 << 16 {
		mustAdd(t, j, ovl(t0, uint16(p), 0))
	}
	ageOut(j, t0*1000)
	if j.Pending() != 0 || j.Pairs() != 1 || j.Refused()+j.Unjoined() != 1<<16 {
		t.Fatalf("pending %d pairs %d refused %d unjoined %d", j.Pending(), j.Pairs(), j.Refused(), j.Unjoined())
	}
	for _, w := range j.bits[pairKey{fxNode, fxEP}] {
		if w != ^uint64(0) {
			t.Fatal("a bit is clear")
		}
	}
	for _, p := range []uint16{0, 1, 50001, 65535} {
		s := t0 + 100_000_000
		mustAdd(t, j, ovl(s, p, pipe3.FlagFirst))
		if res := j.End(end(p, s, s+10, true)); !res.Incomplete {
			t.Fatalf("port %d: %+v, want incomplete once", p, res)
		}
		mustAdd(t, j, ovl(s+20, p, pipe3.FlagFirst))
		if res := j.End(end(p, s+20, s+30, true)); res.Incomplete {
			t.Fatalf("port %d: %+v, want complete after the bit is cleared", p, res)
		}
	}
}

// Y-34 (CH-53, "The first-record flag"): a flagged record joins only an
// end the engine began at the node's SYN: client-server with the node as
// src. B′'s three first-frame forms are refused: an ACK as the node
// (midstream, src the node), an ACK as the relay (midstream, src the
// relay) and a SYN as the relay (client-server, src the relay). A record
// without the flag joins a midstream end (an idle cut's later portion).
// The honest twin joins complete. Controls: no flag rule; the rule on
// client-server alone, killed by the SYN as the relay; the rule on src
// alone, killed by the ACK as the node.
func TestJoinFirstRecordFlag(t *testing.T) {
	node, relay := netip.AddrPortFrom(fxNode, 50001), fxEP
	for _, tc := range []struct {
		name     string
		src, dst netip.AddrPort
		cs       bool
		flag     bool
		joins    bool
	}{
		{"honest twin", node, relay, true, true, true},
		{"ACK as the node", node, relay, false, true, false},
		{"ACK as the relay", relay, node, false, true, false},
		{"SYN as the relay", relay, node, true, true, false},
		{"unflagged, midstream", relay, node, false, false, true},
	} {
		j := newJoin(t)
		var f uint8
		if tc.flag {
			f = pipe3.FlagFirst
		}
		mustAdd(t, j, ovl(t0, 50001, f))
		res := j.End(End{Src: tc.src, Dst: tc.dst, StartUS: t0, LastUS: t0 + 1000, Close: true, ClientServer: tc.cs})
		if tc.joins != !res.Incomplete || tc.joins != (res.Overlap != nil) {
			t.Errorf("%s: %+v, want joined %v", tc.name, res, tc.joins)
		}
		if !tc.joins && j.Unjoined() != 1 {
			t.Errorf("%s: unjoined %d, want 1", tc.name, j.Unjoined())
		}
	}
}

// Y-35's join half: the frame stage's record of a portion cut idle, at
// the frame after a spell, joins the engine's idle end at that frame.
func TestJoinIdleCut(t *testing.T) {
	j := newJoin(t)
	j.Frame(uint64(t0 * 1000))
	mustAdd(t, j, ovl(t0, 50001, pipe3.FlagFirst))
	j.Frame(uint64((t0 + 30_000_000) * 1000)) // the frame after the spell: one capped step
	if res := j.End(end(50001, t0, t0+2_000_000, false)); res.Incomplete {
		t.Fatalf("%+v, want joined complete", res)
	}
}
