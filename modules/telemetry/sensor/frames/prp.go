package frames

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
)

// PRP's Redundancy Control Trailer (IEC 62439-3, PRP-1), as GT-PCAP's
// prp.py writes it: SeqNr (16) | LanId (4) | LSDUsize (12) | suffix 0x88FB
// (16). LSDUsize counts the octets after the EtherType (after the last
// tag's inner EtherType), the RCT included. The standard is not held by
// the project; that LanId is 0xA or 0xB and the sequence number 16 bits is
// C13 0.2's assumption A4. The key, source MAC and sequence number, is
// PRP-1's rule of one counter per source; a PRP-0 sender numbers per
// destination, and which edition SEL devices send is unknown (D2's N4 on
// #884).
const (
	rctLen    = 6
	rctSuffix = 0x88FB
	lanA      = 0xA
	lanB      = 0xB
)

// The window's and the table's bounds (C13 0.2 section 12; CH-28, CH-29).
const (
	MinPRPWindowMS    = 10
	MaxPRPWindowMS    = 2000
	MinPRPTable       = 4
	MaxPRPTable       = 1 << 20
	DefaultPRPWindow  = 400 // ms
	DefaultPRPEntries = 65536
)

// rct is a trailer found in a frame.
type rct struct {
	seq  uint16
	lan  uint8 // lanA or lanB
	end  int   // the offset just after the trailer
	hdr  int   // the offset just after the inner EtherType
	tags int   // octets of 802.1Q and 802.1ad tags, from offset 12
}

// headerLen is the offset after the inner EtherType, and the octets of
// tags before it: 0x8100 and 0x88A8 tags, at most two. ok is false for a
// frame too short for its header.
func headerLen(f []byte) (hdr, tags int, ok bool) {
	off := 12
	for i := 0; i < 2 && len(f) >= off+2; i++ {
		t := binary.BigEndian.Uint16(f[off:])
		if t != 0x8100 && t != 0x88A8 {
			break
		}
		off += TagLen
	}
	if len(f) < off+2 {
		return 0, 0, false
	}
	return off + 2, off - 12, true
}

// findRCT finds the frame's trailer, after its tags were put back (SL-3
// item 2). The trailer is the last six octets, with the suffix, a LanId of
// A or B, and an LSDUsize equal to the octets from the inner EtherType's
// end to the trailer's end. In a frame of at most 64 octets the trailer
// may be followed by padding, which a bridge that stripped a tag from a
// short frame adds (CH-28; GT-PCAP's prp-pairs "padding"): there the last
// such trailer before the end is taken. No other frame is read as PRP.
func findRCT(f []byte) (rct, bool) {
	hdr, tags, ok := headerLen(f)
	if !ok {
		return rct{}, false
	}
	low := len(f)
	if len(f) <= 64 {
		low = hdr + rctLen
	}
	for end := len(f); end >= low && end >= hdr+rctLen; end-- {
		t := f[end-rctLen : end]
		if binary.BigEndian.Uint16(t[4:]) != rctSuffix {
			continue
		}
		lf := binary.BigEndian.Uint16(t[2:])
		lan, size := uint8(lf>>12), int(lf&0x0FFF)
		if (lan == lanA || lan == lanB) && size == end-hdr {
			return rct{seq: binary.BigEndian.Uint16(t), lan: lan, end: end, hdr: hdr, tags: tags}, true
		}
	}
	return rct{}, false
}

// digest is CH-28's comparison as a SHA-256: the frame from the
// destination MAC through the RCT, without its tags (TPID and TCI, so
// VID, PCP and DEI), with the RCT's LanId masked, and nothing after the
// RCT. Two frames are copies only when their digests are equal.
func digest(f []byte, r rct) [32]byte {
	h := sha256.New()
	h.Write(f[:12])
	h.Write(f[12+r.tags : r.end-4])
	lf := binary.BigEndian.Uint16(f[r.end-4:]) & 0x0FFF
	h.Write([]byte{byte(lf >> 8), byte(lf), f[r.end-2], f[r.end-1]})
	var d [32]byte
	h.Sum(d[:0])
	return d
}

// prpKey is a table entry's key: the source MAC and the sequence number.
type prpKey struct {
	mac [6]byte
	seq uint16
}

// prpSlot names an entry in the expiry order.
type prpSlot struct {
	k prpKey
	e *prpEntry
}

type prpEntry struct {
	ns     int64 // the capture time of the first copy
	lan    uint8 // its LanId
	other  bool  // a copy from the other LAN has been judged
	digest [32]byte
	tag    [2 * TagLen]byte
	tags   uint8
}

// prpCounts are the discard step's counters (CH-29), and its discards.
// Unchecked is prp_unchecked (D4-145): frames passed unjudged because their
// time is below the expiry clock less the window. It is in pipe 3's stage
// record; the heartbeat's field waits for C13 0.5.
type prpCounts struct {
	Discards, Mismatched, TableFull, TagDiffers, WrongLAN, Unchecked uint64
	LANsSeen                                                         uint64 // pipe3.LANA, pipe3.LANB
}

// prp is the discard step (CH-28, CH-29; D1's ruling on #884, D4-145,
// option (a)). It runs in the frame stage on the capture clock, the
// kernel's receive time, never the time the frame stage read a frame. A
// copy is judged on its own time against the first copy's. An entry
// expires on the expiry clock: the lowest progress over the interfaces
// configured a or b, or, with none, the largest progress over all (D2's
// fallback). An interface's progress is the larger of the last capture
// time read from it and its watermark (doc.go), so a LAN read late, or
// quiet, holds entries until it has passed them.
type prp struct {
	window int64 // ns
	max    int
	table  map[prpKey]*prpEntry
	order  []prpSlot // entries by insertion, for expiry; at most max live
	head   int
	prog   []int64 // each interface's progress, by its index in Config.Slots
	holds  []bool  // the interface is configured a or b
	prpCounts
	entered, repeats uint64 // for tests: the outcomes CH-29 does not count
}

func newPRP(windowMS, entries int, holds []bool) *prp {
	return &prp{window: int64(windowMS) * 1e6, max: entries, table: make(map[prpKey]*prpEntry),
		prog: make([]int64, len(holds)), holds: holds}
}

// advance moves interface i's progress to ns, if ns is later: each frame's
// capture time, and each watermark.
func (p *prp) advance(i int, ns int64) {
	if ns > p.prog[i] {
		p.prog[i] = ns
	}
}

// clock is the expiry clock: the lowest progress over the interfaces that
// hold expiry, with held true, or the largest over all when none does.
func (p *prp) clock() (int64, bool) {
	var lo, hi int64
	held := false
	for i, v := range p.prog {
		if v > hi {
			hi = v
		}
		if p.holds[i] && (!held || v < lo) {
			lo, held = v, true
		}
	}
	if !held {
		return hi, false // no interface is a or b (D2's fallback)
	}
	return lo, true
}

// judge decides one frame (its tags put back), seen at capture time ns on
// an interface configured as lan ("a", "b", or neither), whose progress
// the caller has advanced. It returns false when the frame is a duplicate
// to discard. Only a copy identical under CH-28's comparison is
// discarded; a frame that cannot be judged, because the table is full or
// its time is below the expiry clock less the window, is passed and
// counted, never discarded unchecked.
func (p *prp) judge(f []byte, ns int64, ifLAN string) bool {
	r, ok := findRCT(f)
	if !ok {
		return true
	}
	if r.lan == lanA {
		p.LANsSeen |= 1
	} else {
		p.LANsSeen |= 2
	}
	if (ifLAN == "a" && r.lan != lanA) || (ifLAN == "b" && r.lan != lanB) {
		p.WrongLAN++ // handled as any other frame (CH-29)
	}
	c, held := p.clock()
	p.expire(c)
	if ns < c-p.window {
		p.Unchecked++ // its partner's entry may have expired: passed, nothing inserted (D4-145)
		return true
	}
	var k prpKey
	copy(k.mac[:], f[6:12])
	k.seq = r.seq
	if e := p.table[k]; e != nil {
		if r.lan == e.lan || e.other || ns-e.ns > p.window || e.ns-ns > p.window {
			// A repeat on one LAN, a third copy, or a copy more than the
			// window from the first in its own time: passed and not counted
			// (CH-28). The entry is kept as it is.
			p.repeats++
			return true
		}
		e.other = true
		if digest(f, r) != e.digest {
			p.Mismatched++
			return true
		}
		if int(e.tags) != r.tags || !bytes.Equal(e.tag[:e.tags], f[12:12+r.tags]) {
			p.TagDiffers++
		}
		p.Discards++
		return false
	}
	if held && ns < c {
		// Behind the expiry clock with no entry: its partner's entry may
		// have expired, so it is passed unjudged and counted (D3's N7 on
		// #884). Not with the fallback, where a slower interface is below
		// the clock in routine lag.
		p.Unchecked++
		return true
	}
	if len(p.table) >= p.max {
		p.TableFull++
		return true
	}
	e := &prpEntry{ns: ns, lan: r.lan, digest: digest(f, r), tags: uint8(r.tags)}
	copy(e.tag[:], f[12:12+r.tags])
	p.table[k] = e
	p.order = append(p.order, prpSlot{k, e})
	p.entered++
	return true
}

// expire removes, from the head of the order, the entries older than the
// window on the expiry clock c. It is the only removal, and an entry is
// added only to a table with room, so the order holds at most max live
// slots (D4-145).
func (p *prp) expire(c int64) {
	for p.head < len(p.order) {
		s := p.order[p.head]
		if c-s.e.ns <= p.window {
			break
		}
		delete(p.table, s.k)
		p.head++
	}
	if p.head > 4096 && p.head*2 > len(p.order) {
		p.order = append(p.order[:0], p.order[p.head:]...)
		p.head = 0
	}
}
