package frames

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The layer-2 first sight's tests: C13 0.6 section 9, Z-18, Z-19, Z-21,
// Z-23 and Z-24's stage half (Z-17 is TestFirstSightLinkClockFrame; Z-22
// is pipe3's TestRefusals and TestStream; Z-20 is the agent's, part 2).
// Evidence class: desk, on the test clock.

// l2f is a frame from the source MAC 02:00:00:00:hi:lo with these tags
// (TPID and VID pairs), then the type et and 46 octets.
func l2f(src uint16, et uint16, tags ...uint16) []byte {
	f := []byte{0x01, 0x0c, 0xcd, 0x01, 0x00, 0x01, 2, 0, 0, 0, byte(src >> 8), byte(src)}
	for i := 0; i+1 < len(tags); i += 2 {
		f = binary.BigEndian.AppendUint16(f, tags[i])
		f = binary.BigEndian.AppendUint16(f, tags[i+1])
	}
	f = binary.BigEndian.AppendUint16(f, et)
	return append(f, payload(46, 0x5a)...)
}

// sight is a first sight read back.
type sight struct {
	et   uint16
	tags int
	vids [4]uint16
}

func sightOf(r pipe3.Record) sight {
	s := sight{et: uint16(r.W[pipe3.LTypeSrc] >> 48), tags: int(r.W[pipe3.LTagsDst] >> 48)}
	for i := range 4 {
		s.vids[i] = uint16(r.W[pipe3.LVIDs] >> (48 - 16*i))
	}
	return s
}

// sights sends each frame 1 us apart on one interface and returns the
// first sights, and the last first-sight counts.
func sights(t *testing.T, frames ...[]byte) ([]sight, pipe3.Record) {
	o := newOStage(t, OverlapConfig{})
	for i, f := range frames {
		o.send(int64(i), f)
	}
	return l2Of(o.end())
}

func l2Of(its []item) ([]sight, pipe3.Record) {
	var out []sight
	var counts pipe3.Record
	for _, it := range its {
		switch it.kind {
		case "l2":
			out = append(out, sightOf(it.rec))
		case "l2counts":
			counts = it.rec
		}
	}
	return out, counts
}

// TestFirstSightClockFramesWritten: Z-18. Clock frames the stage writes on
// pipe 2, and no link frame read: no 0x88b5 first sight.
func TestFirstSightClockFramesWritten(t *testing.T) {
	s, e, a, clk := newTestStage(t, Config{ClockTick: SensorTickInterval})
	p := newP1(1)
	p.frame(t0.UnixNano(), ether(1, 2, 0x0800, payload(46, 1)))
	p.counters()
	mustRead(t, s, 1, p.take())
	quiet(t, s, clk, p, 30*time.Second)
	if n := len(e.records(t)); n < 3 {
		t.Fatalf("%d frames written, want the frame and clock frames", n)
	}
	var st pipe3.Stream
	if err := st.Start(a.b); err != nil {
		t.Fatal(err)
	}
	for b := a.b[pipe3.StartLen:]; len(b) > 0; b = b[pipe3.RecordLen:] {
		r, err := pipe3.Decode(b)
		if err != nil {
			t.Fatal(err)
		}
		if r.Kind == pipe3.KindL2 {
			t.Errorf("Z-18: a first sight %#x from the stage's own clock frames", r.W[pipe3.LTypeSrc]>>48)
		}
	}
}

// TestFirstSightTable: Z-19, and CH-71's budget. MaxOverlapFlows + 1
// distinct keys, at most FirstSightBudget per interval so none is
// deferred: one eviction, counted in the first-sight counts and not in
// overlap_table_full; the evicted key is a first sight again. Then
// FirstSightBudget + 1 new keys in one interval: one deferred, not
// entered, and a first sight in the next interval.
func TestFirstSightTable(t *testing.T) {
	o := newOStage(t, ovlConfig())
	us := int64(0)
	send := func(src uint16) {
		o.send(us, l2f(src, 0x88b8))
		us++
	}
	for i := range FirstSightTable + 1 {
		if i > 0 && i%FirstSightBudget == 0 {
			o.c.add(SensorTickInterval)
		}
		send(uint16(i))
	}
	o.c.add(SensorTickInterval)
	send(0)
	send(1)
	o.c.add(SensorTickInterval)
	for i := range FirstSightBudget + 1 {
		send(uint16(10000 + i))
	}
	o.c.add(SensorTickInterval)
	send(uint16(10000 + FirstSightBudget))
	its := o.end()
	got, counts := l2Of(its)
	if want := FirstSightTable + 1 + 2 + FirstSightBudget + 1; len(got) != want {
		t.Errorf("Z-19: %d first sights, want %d", len(got), want)
	}
	if ev, def := counts.W[pipe3.CEvictions], counts.W[pipe3.CDeferred]; ev != 4+FirstSightBudget || def != 1 {
		t.Errorf("Z-19: evictions %d, deferred %d; want %d and 1", ev, def, 4+FirstSightBudget)
	}
	for _, it := range its {
		if it.kind == "stage" && it.rec.W[pipe3.SOverlapTableFull] != 0 {
			t.Errorf("Z-19: overlap_table_full %d, want 0", it.rec.W[pipe3.SOverlapTableFull])
		}
	}
}

// TestFirstSightDecodedList: Z-21, the stage's outcomes. IPv4 and IPv6,
// untagged and behind one to four tags, an IPv4 OSPF frame, and IP-typed
// frames the engine may discard give no first sight and are written to
// the engine; 0x88b8 and 0x88cc give one each. Whether the engine is
// silent on three and four tags is the rig's leg (0.3 section 15.9).
func TestFirstSightDecodedList(t *testing.T) {
	ip := ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 6, 26, 0), payload(26, 0)...))
	ospf := ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 89, 26, 0), payload(26, 0)...))
	bad := func(i int, v byte) []byte {
		f := append([]byte{}, ip...)
		f[i] = v
		return f
	}
	frames := [][]byte{
		ip, tcpSeg(nodePort, relay, 1, 0, tcpSYN, nil),
		tagged(ip, 10, 0), tagged(tagged(ip, 10, 0), 20, 0), tagged(tagged(tagged(ip, 10, 0), 20, 0), 30, 0),
		tagged(tagged(tagged(tagged(ip, 10, 0), 20, 0), 30, 0), 40, 0),
		tagged(tcpSeg(netip6Port(40000), netip6Port(23), 1, 0, tcpSYN, nil), 10, 0),
		ospf, bad(14, 0x65), bad(14, 0x44), ip[:14+10], bad(14+10, 0xff),
	}
	got, _ := sights(t, frames...)
	if len(got) != 0 {
		t.Errorf("Z-21: %d first sights from the decoded list, want 0: %v", len(got), got)
	}
	got, _ = sights(t, l2f(1, 0x88b8), l2f(1, 0x88cc))
	if len(got) != 2 || got[0].et != 0x88b8 || got[1].et != 0x88cc {
		t.Errorf("Z-21: %v, want one 0x88b8 and one 0x88cc first sight", got)
	}
}

// TestFirstSightKey: Z-23 and Z-24's stage half. 0x9100 ends the read; a
// fifth 802.1Q tag is the key, with four tags read; HSR ends the read,
// untagged, behind a tag, and twice; MPLS and PPPoE give their own types;
// two STP BPDUs of different lengths from one MAC give one key, 0x0000;
// a type field of 0x05dc is a length, keyed 0x0000, and 0x05dd a type.
func TestFirstSightKey(t *testing.T) {
	q := func(vid uint16) []uint16 { return []uint16{0x8100, vid} }
	cat := func(ts ...[]uint16) []uint16 {
		var out []uint16
		for _, x := range ts {
			out = append(out, x...)
		}
		return out
	}
	for _, c := range []struct {
		name string
		f    []byte
		want sight
	}{
		{"0x9100", l2f(1, 0x0800, 0x9100, 5), sight{0x9100, 0, [4]uint16{0xffff, 0xffff, 0xffff, 0xffff}}},
		{"a fifth tag", l2f(2, 0x0800, cat(q(1), q(2), q(3), q(4), q(5))...), sight{0x8100, 4, [4]uint16{1, 2, 3, 4}}},
		{"HSR", l2f(3, 0x0800, 0x892f, 0x1234), sight{0x892f, 0, [4]uint16{0xffff, 0xffff, 0xffff, 0xffff}}},
		{"HSR behind a tag", l2f(4, 0x0800, cat(q(7), []uint16{0x892f, 0x1234})...), sight{0x892f, 1, [4]uint16{7, 0xffff, 0xffff, 0xffff}}},
		{"two HSR tags", l2f(5, 0x0800, 0x892f, 0x1234, 0x892f, 0x1234), sight{0x892f, 0, [4]uint16{0xffff, 0xffff, 0xffff, 0xffff}}},
		{"MPLS", l2f(6, 0x8847), sight{0x8847, 0, [4]uint16{0xffff, 0xffff, 0xffff, 0xffff}}},
		{"PPPoE", l2f(7, 0x8864), sight{0x8864, 0, [4]uint16{0xffff, 0xffff, 0xffff, 0xffff}}},
		// The length bound, both sides (Z-24).
		{"a length of 0x05dc", l2f(8, 0x05dc), sight{0, 0, [4]uint16{0xffff, 0xffff, 0xffff, 0xffff}}},
		{"a type of 0x05dd", l2f(9, 0x05dd), sight{0x05dd, 0, [4]uint16{0xffff, 0xffff, 0xffff, 0xffff}}},
	} {
		got, _ := sights(t, c.f)
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("Z-23 %s: %v, want %v", c.name, got, c.want)
		}
	}
	bpdu := func(n int) []byte {
		f := []byte{0x01, 0x80, 0xc2, 0, 0, 0, 2, 0, 0, 0, 0, 9, 0, byte(n)}
		return append(f, payload(n, 0x42)...)
	}
	got, _ := sights(t, bpdu(38), bpdu(39))
	if len(got) != 1 || got[0].et != 0 {
		t.Errorf("Z-24: %v, want one first sight keyed 0x0000", got)
	}
}

// netip6Port is the node's IPv6 address at port p.
func netip6Port(p uint16) netip.AddrPort { return netip.AddrPortFrom(node6, p) }

// FuzzFirstSight is the first sight's fuzz target (SL-T25 (f); AP-30): a
// seed frame with one octet changed and cut, through a stage. It never
// panics, and every pipe 3 record it writes decodes (items). Its coverage
// condition (d4-sensor-holder-replay.yml) is that every line l2.go marks
// "cover:" is reached.
func FuzzFirstSight(f *testing.F) {
	seeds := [][]byte{l2f(1, 0x88b8), l2f(2, 0x0026), l2f(3, 0x88b8, 0x8100, 5), clockFrame, l2f(4, 0x0800, 0x8100, 1)}
	for i := range seeds {
		f.Add(uint8(i), uint16(0), uint8(0x88), uint16(100))
	}
	f.Add(uint8(0), uint16(0), uint8(0), uint16(12))
	f.Add(uint8(2), uint16(0), uint8(0), uint16(13))
	f.Fuzz(func(t *testing.T, pick uint8, at uint16, v uint8, n uint16) {
		fr := append([]byte{}, seeds[int(pick)%len(seeds)]...)
		fr[int(at)%len(fr)] = v
		fr = fr[:1+int(n)%len(fr)]
		o := newOStage(t, OverlapConfig{})
		o.send(1, fr)
		o.send(2, fr)
		_ = o.end()
	})
}
