package agent

import (
	"crypto/sha256"
	"encoding/binary"
	"reflect"
	"testing"

	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The layer-2 first sight's mapping (C13 0.6 CH-70 §3.4). Constructed
// records and frames, desk only.

// fakeRing holds frames by number, all in ring file 4.
type fakeRing map[uint64][]byte

func (r fakeRing) File(uint64) uint64 { return 4 }

func (r fakeRing) Frame(n uint64) ([]byte, []netobs.Redaction, bool) {
	b, ok := r[n]
	if !ok {
		return nil, nil, false
	}
	return b, []netobs.Redaction{{Offset: 22, Length: len(b) - 22, Reason: netobs.ReasonSlotNotPlaced}}, true
}

// l2Frame is a GOOSE-typed frame behind tags 802.1Q tags of VIDs vids,
// with every octet after its last header 0x2A, as the redaction leaves
// it: 60 octets.
func l2Frame(src, dst uint64, vids []uint16) []byte {
	b := make([]byte, 60)
	put48 := func(o int, v uint64) {
		var x [8]byte
		binary.BigEndian.PutUint64(x[:], v)
		copy(b[o:], x[2:])
	}
	put48(0, dst)
	put48(6, src)
	o := 12
	for _, v := range vids {
		binary.BigEndian.PutUint16(b[o:], 0x8100)
		binary.BigEndian.PutUint16(b[o+2:], v)
		o += 4
	}
	binary.BigEndian.PutUint16(b[o:], 0x88b8)
	for i := o + 2; i < len(b); i++ {
		b[i] = netobs.RedactionByte
	}
	return b
}

// l2Record is the frame stage's KindL2 record of f, frame number n.
func l2Record(f []byte, n uint64, src, dst uint64, vids []uint16) pipe3.Record {
	r := pipe3.Record{Kind: pipe3.KindL2, Slot: 1}
	r.W[pipe3.LTimeNS] = 1_780_000_000_123_456_789
	r.W[pipe3.LNumber] = n
	r.W[pipe3.LTypeSrc] = 0x88b8<<48 | src
	r.W[pipe3.LTagsDst] = uint64(len(vids))<<48 | dst
	v := uint64(0xffffffffffffffff)
	for i, id := range vids {
		v &^= 0xffff << (48 - 16*i)
		v |= uint64(id) << (48 - 16*i)
	}
	r.W[pipe3.LVIDs] = v
	r.W[pipe3.LLens] = uint64(len(f))<<32 | uint64(len(f))
	r.W[pipe3.LLAN] = 1
	s := sha256.Sum256(f)
	for i := range 4 {
		r.W[pipe3.LHash+i] = binary.BigEndian.Uint64(s[8*i:])
	}
	return r
}

const (
	srcMAC = 0x0030a7000001
	dstMAC = 0x010ccd010001
)

// Z-27 (CH-70 §3.4): a first sight whose frame the ring holds is written
// with first_sight true and its bytes; one whose frame the ring no longer
// holds, and one whose ring bytes do not hash to the record's SHA-256,
// are each written once with first_sight false, the citation from the
// record and no frames; every one carries packets 1, and the node accepts
// each. Controls: an agent that drops the record; one that writes
// first_sight true without frames, which the node refuses.
func TestL2FirstSight(t *testing.T) {
	f := l2Frame(srcMAC, dstMAC, []uint16{10})
	r := l2Record(f, 17, srcMAC, dstMAC, []uint16{10})
	altered := append([]byte(nil), f...)
	altered[30] ^= 1
	for _, tc := range []struct {
		name  string
		ring  fakeRing
		first bool
	}{
		{"held", fakeRing{17: f}, true},
		{"not held", fakeRing{}, false},
		{"bytes do not hash", fakeRing{17: altered}, false},
	} {
		o := L2(r, fxRun, tc.ring)
		if o.FirstSight != tc.first || (len(o.Frames) == 1) != tc.first || o.Undecoded == nil || o.Undecoded.Packets != 1 {
			t.Errorf("%s: first_sight %v frames %d undecoded %+v", tc.name, o.FirstSight, len(o.Frames), o.Undecoded)
		}
		cf := o.Citation.Frames[0]
		if o.Citation.CaptureID != "ring:"+fxRun+":4" || cf.N != 17 || cf.CapturedLen != 60 || cf.WireLen != 60 || cf.LAN != "a" {
			t.Errorf("%s: citation %+v", tc.name, o.Citation)
		}
		if err := accepted(t, envelope(o)); err != nil {
			t.Errorf("%s: refused: %v", tc.name, err)
		}
	}
	o := L2(r, fxRun, fakeRing{})
	o.FirstSight = true
	if err := accepted(t, envelope(o)); err == nil {
		t.Error("the control, first_sight true without frames, was accepted")
	}
}

// Z-26 (CH-70 §3.4, D3's 3c): the agent's l2 (both MACs, outer and inner
// VIDs, ethertype) equals the pipe 3 record's, also when the ring's bytes
// were altered after the record was written. vlan is always written, 0
// for an untagged frame and for the null VID (the channel requires it
// from 0.2), and inner_vlans is present exactly when more than one tag
// was read. Each untagged and tagged form is accepted by the node. Control: an agent that re-parses the ring's bytes for l2.
func TestL2FromRecordOnly(t *testing.T) {
	for _, tc := range []struct {
		vids  []uint16
		vlan  *int
		inner []int
	}{
		{nil, ptr(0), nil},
		{[]uint16{10}, ptr(10), nil},
		{[]uint16{0}, ptr(0), nil},
		{[]uint16{10, 20}, ptr(10), []int{20}},
		{[]uint16{10, 20, 30, 40}, ptr(10), []int{20, 30, 40}},
	} {
		f := l2Frame(srcMAC, dstMAC, tc.vids)
		r := l2Record(f, 9, srcMAC, dstMAC, tc.vids)
		var b [pipe3.RecordLen]byte
		if _, err := r.Encode(b[:]); err != nil {
			t.Fatalf("vids %v: the fixture record is refused: %v", tc.vids, err)
		}
		other := l2Frame(0x0030a7000099, 0x0030a7000098, []uint16{99})
		o := L2(r, fxRun, fakeRing{9: other})
		want := netobs.L2{SrcMAC: "00:30:a7:00:00:01", DstMAC: "01:0c:cd:01:00:01", VLAN: tc.vlan, InnerVLANs: tc.inner, EtherType: "0x88b8"}
		if !reflect.DeepEqual(o.L2, want) {
			t.Errorf("vids %v: l2 %+v, want %+v", tc.vids, o.L2, want)
		}
		if o.FirstSight {
			t.Errorf("vids %v: other bytes made a first sight", tc.vids)
		}
		if err := accepted(t, envelope(o)); err != nil {
			t.Errorf("vids %v: refused: %v", tc.vids, err)
		}
	}
}
