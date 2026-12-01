package frames

import (
	"bytes"
	"testing"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe1"
)

// TestPutTag: SL-3 item 2. A stripped tag goes back after the source MAC,
// with the kernel's TPID when it gave one. Control: a frame stage that
// passes the bare frame loses the tag (TestPRPPairs' tag pairs and the
// rig's hash leg).
func TestPutTag(t *testing.T) {
	data := ether(1, 2, 0x0800, payload(46, 0xaa))
	dst := make([]byte, 200)
	r := pipe1.Record{Flags: pipe1.FlagVLAN, VLANTCI: 0x400a, OrigLen: 60}
	got, ok := putTag(dst, &r, data)
	if !ok || !bytes.Equal(got, tagged(data, 10, 2)) || wireLen(&r) != 64 {
		t.Errorf("802.1Q: %x, %v, wire %d", got, ok, wireLen(&r))
	}
	r.Flags |= pipe1.FlagTPID
	r.VLANTPID = 0x88a8
	got, _ = putTag(dst, &r, data)
	if got[12] != 0x88 || got[13] != 0xa8 || got[14] != 0x40 || got[15] != 0x0a {
		t.Errorf("802.1ad TPID not put back: %x", got[:16])
	}
	u := pipe1.Record{OrigLen: 60}
	if got, ok := putTag(dst, &u, data); !ok || !bytes.Equal(got, data) || wireLen(&u) != 60 {
		t.Errorf("untagged: changed")
	}
	if _, ok := putTag(dst, &r, data[:11]); ok {
		t.Errorf("a tagged frame of 11 octets accepted")
	}
	if _, ok := putTag(dst, &r, data[:12]); !ok {
		t.Errorf("control, a tagged frame of 12 octets refused")
	}
}

// TestFindRCT: the trailer's place, at the end or, in a frame of at most 64
// octets, before padding; nothing else reads as PRP.
func TestFindRCT(t *testing.T) {
	base := ether(1, 2, 0x0800, payload(50, 0x11))
	f := withRCT(base, 0x2001, lanA)
	if r, ok := findRCT(f); !ok || r.seq != 0x2001 || r.lan != lanA || r.end != len(f) || r.tags != 0 {
		t.Errorf("untagged: %+v, %v", r, ok)
	}
	tg := withRCT(tagged(base, 10, 0), 7, lanB)
	if r, ok := findRCT(tg); !ok || r.lan != lanB || r.tags != 4 || r.hdr != 18 {
		t.Errorf("tagged: %+v, %v", r, ok)
	}
	qq := withRCT(tagged(tagged(base, 10, 0), 20, 0), 7, lanA)
	if r, ok := findRCT(qq); !ok || r.tags != 8 || r.hdr != 22 {
		t.Errorf("two tags: %+v, %v", r, ok)
	}
	// Padding after the RCT: found in a frame of 64 octets, not in one of 65.
	short := withRCT(ether(1, 2, 0x0800, payload(30, 0x22)), 9, lanB)
	padded := append(bytes.Clone(short), make([]byte, 14)...)
	if len(padded) != 64 {
		t.Fatalf("padded is %d octets", len(padded))
	}
	if r, ok := findRCT(padded); !ok || r.end != len(short) {
		t.Errorf("padded to %d: %+v, %v", len(padded), r, ok)
	}
	long := append(withRCT(ether(1, 2, 0x0800, payload(44, 0x22)), 9, lanB), 0)
	if len(long) != 65 {
		t.Fatalf("long is %d octets", len(long))
	}
	if _, ok := findRCT(long); ok {
		t.Errorf("an RCT before an octet of a 65-octet frame read as PRP")
	}
	if _, ok := findRCT(long[:len(long)-1]); !ok {
		t.Errorf("control: the same frame with its RCT last not read as PRP")
	}
	for name, mut := range map[string]func([]byte){
		"LanId 0xC":      func(b []byte) { b[len(b)-4] = 0xc0 | b[len(b)-4]&0x0f },
		"size one short": func(b []byte) { b[len(b)-3]-- },
		"size one long":  func(b []byte) { b[len(b)-3]++ },
		"suffix 0x88FA":  func(b []byte) { b[len(b)-1] = 0xfa },
	} {
		b := bytes.Clone(f)
		mut(b)
		if _, ok := findRCT(b); ok {
			t.Errorf("%s read as PRP", name)
		}
	}
}

// prpCase is a pair: LAN A's copy, then the second copy, on interfaces
// configured a and b, 10 us apart as prp.py makes them.
type prpCase struct {
	name                                    string
	a, b                                    []byte
	bIf                                     string // the second copy's interface lan
	discards, tagDiffers, mismatched, wrong uint64
}

// prpPairs are GT-PCAP's prp-pairs (tests/integration/gt_pcap/prp_pairs.py)
// rebuilt here, and the wrong-LAN case the rig adds (P-2).
func prpPairs() []prpCase {
	p := payload(48, 0x45)
	poll := ether(0x20, 0x14, 0x0800, p)
	altered := bytes.Clone(poll)
	altered[14+8] = 63
	short := ether(0x20, 0x14, 0x0800, payload(28, 0x46)) // 42 octets
	seq := uint16(0x2001)
	next := func() uint16 { seq++; return seq }
	var out []prpCase
	add := func(name string, a, b []byte, bLAN uint8, bIf string, d, td, mm, wl uint64) {
		s := next()
		out = append(out, prpCase{name, withRCT(a, s, lanA), withRCT(b, s, bLAN), bIf, d, td, mm, wl})
	}
	add("identical", poll, poll, lanB, "b", 1, 0, 0, 0)
	add("tag-vid", tagged(poll, 10, 0), tagged(poll, 20, 0), lanB, "b", 1, 1, 0, 0)
	add("tag-absent", poll, tagged(poll, 10, 0), lanB, "b", 1, 1, 0, 0)
	add("priority", tagged(poll, 10, 4), tagged(poll, 10, 0), lanB, "b", 1, 1, 0, 0)
	add("one-octet", poll, altered, lanB, "b", 0, 0, 1, 0)
	add("same-lan", poll, poll, lanA, "a", 0, 0, 0, 0)
	add("wrong-lan", poll, poll, lanB, "a", 1, 0, 0, 1) // a LAN B RCT on the LAN A interface
	// padding: LAN A's copy tagged with its RCT last; LAN B's copy had its
	// tag stripped by a bridge, which padded it to 60 after the RCT.
	s := next()
	a := withRCT(tagged(short, 10, 0), s, lanA)
	bb := withRCT(tagged(short, 10, 0), s, lanB)
	stripped := append(append([]byte{}, bb[:12]...), bb[16:]...)
	for len(stripped) < 60 {
		stripped = append(stripped, 0)
	}
	out = append(out, prpCase{"padding", a, stripped, "b", 1, 1, 0, 0})
	return out
}

// TestPRPPairs: P-2's pairs and D4-73's rule (D3's, from D4-69): only a
// copy identical under CH-28's comparison is discarded. Controls: a check
// that compares the tag would keep tag-vid, tag-absent and priority; one
// that compares the octets after the RCT would keep padding; one that
// ignores content would discard one-octet; one that judges by the
// interface would not discard wrong-lan's pair. Each is a named mutant in
// d4-sensor-holder-replay.yml.
func TestPRPPairs(t *testing.T) {
	for _, c := range prpPairs() {
		s, e, a, _ := newTestStage(t, Config{Slots: []Slot{{1, "a"}, {2, c.bIf}}})
		pa, pb := newP1(1), newP1(2)
		bSlot := uint8(2)
		ns := t0.UnixNano()
		pa.frame(ns, c.a)
		pb.frame(ns+10_000, c.b)
		mustRead(t, s, 1, pa.take())
		mustRead(t, s, bSlot, pb.take())
		s.Finish()
		st, _ := a.last(t)
		w := st.W
		got := []uint64{w[3], w[6], w[4], w[7]}
		want := []uint64{c.discards, c.tagDiffers, c.mismatched, c.wrong}
		if !equal(got, want) {
			t.Errorf("%s: discards, tag_differs, mismatched, wrong_lan = %v, want %v", c.name, got, want)
		}
		if n := len(e.records(t)); n != 2-int(c.discards) {
			t.Errorf("%s: %d frames to the engine, want %d", c.name, n, 2-c.discards)
		}
		if w[0] != 2 {
			t.Errorf("%s: packets %d, want 2 (counted before the discard)", c.name, w[0])
		}
	}
}

func equal(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestPRPWindow: a copy within prp_window_ms of the first on the capture
// clock is a duplicate, at the bound included; one past it is not. The
// clock is the kernel's time: the stage's own clock moves by a minute
// between the copies and changes nothing (P-4's rule, unit form).
// Boundary mutants: <= to < (the copy at the bound kept) and the window
// widened by one (the copy one past the bound discarded).
func TestPRPWindow(t *testing.T) {
	f := ether(0x20, 0x14, 0x0800, payload(48, 0x45))
	for _, c := range []struct {
		name    string
		gap     int64
		discard bool
	}{
		{"at the bound", 400_000_000, true},
		{"one ns past the bound", 400_000_001, false},
		{"far inside", 10_000, true},
	} {
		s, e, _, clk := newTestStage(t, Config{Slots: []Slot{{1, "a"}, {2, "b"}}})
		pa, pb := newP1(1), newP1(2)
		ns := t0.UnixNano()
		pa.frame(ns, withRCT(f, 5, lanA))
		pb.frame(ns+c.gap, withRCT(f, 5, lanB))
		mustRead(t, s, 1, pa.take())
		clk.add(60e9)
		mustRead(t, s, 2, pb.take())
		if n := len(e.records(t)); (n == 1) != c.discard {
			t.Errorf("%s: %d frames to the engine", c.name, n)
		}
	}
}

// TestPRPTableFull: P-3's rule. With prp_table_entries 4, a burst of
// distinct frames fills the table; a frame that finds it full is passed
// unchecked and counted, and its copy is passed too: none is discarded
// unchecked. Once both interfaces are past the window, the table empties
// and discards again.
// Control: a stage that discards when full (a mutant) loses the copies.
func TestPRPTableFull(t *testing.T) {
	s, e, a, _ := newTestStage(t, Config{PRPEntries: 4, Slots: []Slot{{1, "a"}, {2, "b"}}})
	pa, pb := newP1(1), newP1(2)
	ns := t0.UnixNano()
	for i := range 6 {
		f := withRCT(ether(0x20, 0x14, 0x0800, payload(48, byte(i))), uint16(i), lanA)
		pa.frame(ns+int64(i), f)
	}
	for i := range 6 {
		f := withRCT(ether(0x20, 0x14, 0x0800, payload(48, byte(i))), uint16(i), lanB)
		pb.frame(ns+100+int64(i), f)
	}
	mustRead(t, s, 1, pa.take())
	mustRead(t, s, 2, pb.take())
	// Once both interfaces are past the window (slot 2 by a frame with no
	// RCT), the table holds nothing old: a new pair is checked.
	late := ns + 500_000_000
	pb.frame(late, ether(0x20, 0x14, 0x0800, payload(48, 8)))
	mustRead(t, s, 2, pb.take())
	pa.frame(late, withRCT(ether(0x20, 0x14, 0x0800, payload(48, 9)), 9, lanA))
	pb.frame(late+1, withRCT(ether(0x20, 0x14, 0x0800, payload(48, 9)), 9, lanB))
	mustRead(t, s, 1, pa.take())
	mustRead(t, s, 2, pb.take())
	s.Finish()
	st, _ := a.last(t)
	if st.W[5] != 4 || st.W[3] != 5 || len(e.records(t)) != 10 {
		t.Errorf("table_full %d (want 4: two firsts and two copies), discards %d (want 5), frames %d (want 10)",
			st.W[5], st.W[3], len(e.records(t)))
	}
}
