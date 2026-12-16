package frames

import (
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"testing"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The content path's tests (C13 0.7, X-17 and X-18's slot legs) and the
// first sight's (C13 0.6, Z-17). Evidence class: desk, on the test clock.

// telnetRun sends a handshake, the relay's prompt, the node's lines, the
// relay's reply to the second, and an RST, and returns the overlap records.
func telnetRun(t *testing.T, lines ...[]byte) []item {
	o := newOStage(t, ovlConfig())
	node := netip.AddrPortFrom(nodeA, 40000)
	o.send(0, tcpSeg(node, relay, 1000, 0, tcpSYN, nil))
	o.send(1, tcpSeg(relay, node, 7000, 1001, tcpSYN|tcpACK, nil))
	o.send(2, tcpSeg(node, relay, 1001, 7001, tcpACK, nil))
	seq, rseq := uint32(1001), uint32(7001)
	us := int64(10)
	// The relay's banner, read before the node's first line.
	b := []byte("\r\nTERMINAL SERVER\r\n=")
	o.send(us, tcpSeg(relay, node, rseq, seq, tcpACK, b))
	rseq += uint32(len(b))
	us++
	for i, l := range lines {
		if i == 1 {
			p := []byte("\r\nPassword: ?")
			o.send(us, tcpSeg(relay, node, rseq, seq, tcpACK, p))
			rseq += uint32(len(p))
			us++
		}
		o.send(us, tcpSeg(node, relay, seq, rseq, tcpACK, l))
		seq += uint32(len(l))
		us++
		if i == 1 {
			// The relay's reply to the password, read before the next line
			// (a line sent before it is typed ahead: D3's B3 on #974).
			r := []byte("\r\n=>")
			o.send(us, tcpSeg(relay, node, rseq, seq, tcpACK, r))
			rseq += uint32(len(r))
			us++
		}
	}
	o.send(us, tcpSeg(node, relay, seq, rseq, tcpRST, nil))
	return o.end()
}

func overlapRec(t *testing.T, its []item) pipe3.Record {
	t.Helper()
	for _, it := range its {
		if it.kind == "overlap" {
			return it.rec
		}
	}
	t.Fatal("no overlap record")
	return pipe3.Record{}
}

func digestOfRec(r pipe3.Record) [32]byte {
	var d [32]byte
	for i := range 4 {
		binary.BigEndian.PutUint64(d[8*i:], r.W[pipe3.ODigest+i])
	}
	return d
}

// TestContentDigestLessSlot: X-17 and X-18's slot legs. The digest is the
// SHA-256 of the raw to-device octets, IAC refusals in, the slot (the
// secret and CR LF) out; a slot octet changed leaves it; an octet outside
// changes it. The record is the entry's first (B′'s flag) and serial 1.
func TestContentDigestLessSlot(t *testing.T) {
	acc := []byte("ACC\r\n\xff\xfe\x01")
	sec := []byte("Test#pw-1\r\n")
	id := []byte("ID\r\n")
	r := overlapRec(t, telnetRun(t, acc, sec, id))
	want := sha256.Sum256(append(append([]byte{}, acc...), id...))
	if r.Flags&(pipe3.FlagContentIncomplete|pipe3.FlagContentOpen) != 0 || digestOfRec(r) != want {
		t.Errorf("flags %#x digest %x, want complete %x", r.Flags, digestOfRec(r), want)
	}
	if r.Flags&pipe3.FlagFirst == 0 || r.W[pipe3.OEntry] != 1 || r.W[pipe3.OConflicts] != 0 {
		t.Errorf("flags %#x entry %d conflicts %d, want the first record of entry 1", r.Flags, r.W[pipe3.OEntry], r.W[pipe3.OConflicts])
	}
	if o := overlapRec(t, telnetRun(t, acc, []byte("Other#pw-2\r\n"), id)); digestOfRec(o) != want {
		t.Error("a slot octet changed the digest")
	}
	if o := overlapRec(t, telnetRun(t, acc, sec, []byte("IE\r\n"))); digestOfRec(o) == want {
		t.Error("an octet outside the slot left the digest")
	}
	if o := overlapRec(t, telnetRun(t, acc, []byte("Test\x01pw\r\n"), id)); o.Flags&pipe3.FlagContentIncomplete == 0 {
		t.Errorf("a slot line with 0x01: flags %#x, want content incomplete (CH-74 (iii))", o.Flags)
	}
}

// TestFirstSightLinkClockFrame: Z-17. A link frame of the clock frame's
// exact bytes read on pipe 1 gives one 0x88b5 first sight; a second frame
// of its key gives none.
func TestFirstSightLinkClockFrame(t *testing.T) {
	o := newOStage(t, OverlapConfig{})
	o.send(0, clockFrame)
	o.send(1, clockFrame)
	var n int
	for _, it := range o.end() {
		if it.kind == "l2" {
			n++
			if et := it.rec.W[pipe3.LTypeSrc] >> 48; et != 0x88b5 {
				t.Errorf("key ethertype %#x, want 0x88b5", et)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d first sights, want 1", n)
	}
}
