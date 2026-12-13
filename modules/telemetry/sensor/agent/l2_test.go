package agent

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The layer-2 first sight's mapping (C13 0.6 CH-70 §3.4). Constructed
// records and frames, desk only.

// fakeRing holds frames by the stage's number, all in ring file 4, frame
// n at number n + 5 within it, so that a citation of the stage's number
// is caught.
type fakeRing map[uint64][]byte

func (r fakeRing) Frame(n uint64) RingFrame {
	f := RingFrame{File: 4, N: n + 5}
	if b, ok := r[n]; ok {
		f.Data, f.Held = b, true
		f.Redactions = []netobs.Redaction{{Offset: 22, Length: len(b) - 22, Reason: netobs.ReasonSlotNotPlaced}}
	}
	return f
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

// Z-27 (CH-70 §3.4): the frame is cited by its ring file and its number
// within that file, as the ring gives them, never by the stage's number.
// A first sight whose frame the ring holds is written
// with first_sight true and its bytes; one whose frame the ring no longer
// holds, and one whose ring bytes do not hash to the record's SHA-256,
// are each written once with first_sight false, the citation from the
// record and no frames; every one carries packets 1, and the node accepts
// each. Controls: an agent that drops the record when the ring lacks the
// frame; one that cites the stage's number; one that writes first_sight
// true without frames, which the node refuses.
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
		if o.Citation.CaptureID != "ring:"+fxRun+":4" || cf.N != 22 || cf.CapturedLen != 60 || cf.WireLen != 60 || cf.LAN != "a" {
			t.Errorf("%s: citation %+v, want frame 22 of ring file 4", tc.name, o.Citation)
		}
		if tc.first && o.Frames[0].N != 22 {
			t.Errorf("%s: frames[0].n %d, want 22", tc.name, o.Frames[0].N)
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
// was read. Each form goes through the node's decoder: an untagged frame,
// one to four tags, an 802.3 length frame (key 0x0000), a fifth tag (key
// 0x8100 with four VIDs, so three inner_vlans), and outer VID 0 with an
// inner VID are accepted. Controls: an agent that re-parses the ring's
// bytes for l2; L2 as at e555435e, which omits vlan for an untagged frame
// and for VID 0.
func TestL2FromRecordOnly(t *testing.T) {
	for _, tc := range []struct {
		et    uint64
		vids  []uint16
		vlan  *int
		inner []int
	}{
		{0x88b8, nil, ptr(0), nil},
		{0x88b8, []uint16{10}, ptr(10), nil},
		{0x88b8, []uint16{0}, ptr(0), nil},
		{0x88b8, []uint16{10, 20}, ptr(10), []int{20}},
		{0x88b8, []uint16{10, 20, 30, 40}, ptr(10), []int{20, 30, 40}},
		{0x0000, nil, ptr(0), nil},
		{0x8100, []uint16{10, 20, 30, 40}, ptr(10), []int{20, 30, 40}},
		{0x88b8, []uint16{0, 20}, ptr(0), []int{20}},
	} {
		o, want := l2Form(t, tc.et, tc.vids)
		want.VLAN, want.InnerVLANs = tc.vlan, tc.inner
		if !reflect.DeepEqual(o.L2, want) {
			t.Errorf("key %#04x vids %v: l2 %+v, want %+v", tc.et, tc.vids, o.L2, want)
		}
		if o.FirstSight {
			t.Errorf("key %#04x vids %v: other bytes made a first sight", tc.et, tc.vids)
		}
		if err := accepted(t, envelope(o)); err != nil {
			t.Errorf("key %#04x vids %v: refused: %v", tc.et, tc.vids, err)
		}
	}
}

// l2Form is L2's record for a frame of key et behind tags vids, whose
// record pipe 3's encoder accepts, cited from a ring that holds other
// bytes; and the l2 expected but for its VIDs.
func l2Form(t *testing.T, et uint64, vids []uint16) (*netobs.Observation, netobs.L2) {
	t.Helper()
	r := l2Record(l2Frame(srcMAC, dstMAC, vids), 9, srcMAC, dstMAC, vids)
	r.W[pipe3.LTypeSrc] = et<<48 | srcMAC
	var b [pipe3.RecordLen]byte
	if _, err := r.Encode(b[:]); err != nil {
		t.Fatalf("key %#04x vids %v: the fixture record is refused: %v", et, vids, err)
	}
	other := l2Frame(0x0030a7000099, 0x0030a7000098, []uint16{99})
	return L2(r, fxRun, fakeRing{9: other}), netobs.L2{SrcMAC: "00:30:a7:00:00:01", DstMAC: "01:0c:cd:01:00:01", EtherType: fmt.Sprintf("0x%04x", et)}
}

// A VID of 4095 (0x0fff), outer and inner: pipe 3 allows it (at most
// 0x0fff), the agent writes it as read, and the node refuses both as
// range (C13 0.3 §15.4). No approved text yet says what the sensor writes
// for such a frame (D2's N3 on #920, an open item D1 records); this pins
// today's outcome, a loud refusal, so that a change to it is seen.
func TestL2VID4095Refused(t *testing.T) {
	o, _ := l2Form(t, 0x88b8, []uint16{4095, 4095})
	if *o.L2.VLAN != 4095 || !reflect.DeepEqual(o.L2.InnerVLANs, []int{4095}) {
		t.Fatalf("l2 %+v, want vlan 4095 and inner_vlans [4095]", o.L2)
	}
	err := accepted(t, envelope(o))
	got := map[string]netobs.Code{}
	var errs []error
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		errs = j.Unwrap()
	} else if err != nil {
		errs = []error{err}
	}
	for _, e := range errs {
		var ne *netobs.Error
		if errors.As(e, &ne) {
			got[ne.Field] = ne.Code
		}
	}
	want := map[string]netobs.Code{"l2.vlan": netobs.CodeRange, "l2.inner_vlans[0]": netobs.CodeRange}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the node's verdict %v (%v), want %v", got, err, want)
	}
}
