package frames

import (
	"crypto/sha256"
	"hash"
)

// The content path's sensor bounds (C13 0.7, CH-73 section 3.3): the
// octets kept below the contiguous end for comparison, and the octets held
// unhashed. Both are allocated on an entry's first payload toward the
// device, never on a half-open entry.
const (
	ContentWindowBytes = 2048
	ContentHoldBytes   = 2048
)

// ringLen is one entry's buffer: the window below the contiguous end and
// the hold above the hashed end. Positions in use always lie in
// [ce - ContentWindowBytes, hashed + ContentHoldBytes), which spans at most
// ringLen, so no two share a slot.
const ringLen = ContentWindowBytes + ContentHoldBytes

// tcpURG is the TCP urgent flag (CH-73 section 3.4 item 2).
const tcpURG = 0x20

// The Telnet slot is placed by the rule the redactor places it with
// (telrule.go, C13 0.7, CH-74: the digest skips exactly the redacted range).
// Both read the same octets of both directions through one state machine, so
// a line the redactor does not place is a line the digest does not carry:
// the content is incomplete and no digest is written (D3's Form B, 7759593776
// on #974). The prompt rule (promptEnds, slot.go) reads the device's last
// line, so a prompt after output that does not end in CR, LF, STX or ETX is
// a prompt to the stage as well (D1's 7321228210 Q3). C2's rule
// (modules/ied/sel751, promptOf) reads the same octets, but its "first" is
// first in the reply since the adapter's last send. If the stage places a
// slot where the collector sent no secret, the line it skipped is in the
// collector's digest, so the digests differ: a false alert, never a miss.

// content is one tracked entry's content path (C13 0.7, CH-72 to CH-74): the
// SHA-256 of the to-device stream from its first payload octet, each octet
// from its first copy, with each placed Telnet client credential slot left
// out; the comparison of every two copies of an octet; and the sticky
// incomplete causes. Positions are sequence numbers unwrapped as CH-53
// unwraps them. It reads payload on a path of its own: the overlap count
// never calls it (CH-73 section 3.1).
type content struct {
	h          hash.Hash
	base       int64 // the stream's first octet: the completing ACK's sequence number
	ce         int64 // the contiguous end: every octet below it has been seen
	hashed     int64 // every octet below it is hashed or lies in a placed slot
	top        int64 // the highest end of any octet toward the device
	ring       []byte
	have       []byte // a bit per ring slot: an octet at or above ce is held there
	conflicts  uint64
	incomplete bool
	finSet     bool
	// The small fields of the next block sit here, where the padding is, so
	// that the entry's state stays in one size class (X-14).
	holdSet bool
	fin     int64 // the end of the node's FIN segment: its sequence number

	// The client's lines (CH-73 section 3.4 item 8; D3's Form B on #974): cur
	// is the ACK of the segment being read, and holdAck the lowest ACK of the
	// segments whose octets are held above a gap, the ACK a line among them
	// starts with.
	cur     uint32
	holdAck uint32
	devNext uint32

	// t is the Telnet rule (telrule.go), read from both directions. It holds
	// the device's tail: the last data octets, NUL, XON and XOFF left out,
	// promptWindow allocated once, never moved.
	t telRule

	// extra are the configured password prompts, lower-case (slot.go).
	extra [][]byte

	devFinSet bool
	devFin    uint32 // the end of the device's FIN segment: its sequence number
}

// newContent starts an entry's content path when the entry becomes
// tracked: seq is the completing ACK's sequence number, devSeq the device's
// first data sequence number (its ISN + 1).
func newContent(seq int64, devSeq uint32) *content {
	return &content{h: sha256.New(), base: seq, ce: seq, hashed: seq, top: seq, devNext: devSeq}
}

// release zeroes the window and the hold, which may hold slot octets, and
// the device's tail, which may hold a server's echo of them, when the entry
// is freed or replaced (CH-73 section 3.2; D3's N1 on #917).
func (c *content) release() {
	if c == nil {
		return
	}
	clear(c.ring)
	clear(c.have)
	clear(c.t.tail[:cap(c.t.tail)])
	c.ring, c.have, c.t.tail = nil, nil, nil
}

// segment takes a whole TCP segment on the tracked entry, before CH-53's
// count moves hi, the highest end toward the device.
func (c *content) segment(hi int64, s *seg, toDev, syn bool) {
	if !toDev {
		if s.flags&tcpACK != 0 {
			c.ackOf(hi + int64(int32(s.ack-uint32(hi))))
		}
		if !syn && s.plen > 0 {
			c.fromDevice(s.seq, s.pay)
		}
		if s.flags&tcpFIN != 0 {
			c.devFinSet, c.devFin = true, s.seq+uint32(s.plen)
		}
		return
	}
	seq := s.seq
	if syn {
		seq++
		if s.plen > 0 {
			c.incomplete = true // cover: item 3, payload on a SYN on a tracked entry
		}
	}
	st := hi + int64(int32(seq-uint32(hi)))
	// A segment with data and no ACK flag has no acknowledgement to read its
	// line with: the last one would stand for it (A8).
	if s.plen > 0 && s.flags&tcpACK == 0 {
		c.incomplete = true
	}
	// Before the payload is hashed: an acknowledgement of device octets the
	// stage has not read means a prompt may lie in them. The segment is
	// decoded from the client's state only where it starts at the contiguous
	// end (A7).
	if s.flags&tcpACK != 0 {
		c.devAckOf(s.ack, s.pay, st == c.ce)
		c.cur = s.ack
	}
	if s.flags&tcpURG != 0 {
		c.incomplete = true // cover: CH-73 section 3.4 item 2, URG
	}
	if s.plen > 0 {
		c.data(st, s.pay)
	}
	if s.flags&tcpFIN != 0 {
		c.finSet, c.fin = true, st+int64(s.plen)
	}
}

// ackOf is the ACK-ahead rule (CH-73 section 3.5): an acknowledgement above
// the contiguous end, the node's FIN counting one once it lies at that end.
func (c *content) ackOf(a int64) {
	end := c.ce
	if c.finSet && c.fin == c.ce {
		end++
	}
	if a > end {
		c.incomplete = true // cover: item 7, the ACK-ahead rule
	}
}

// devAckOf is the ACK-ahead rule from the device's side (CH-73 section 3.4
// item 8; D3's B1 (b) on #917): a to-device acknowledgement above the
// device octets read, the device's FIN counting one once it lies at
// devNext. The stage has not read a segment the node has, which may hold
// the password prompt (two capture interfaces read out of order, or a
// segment not captured), so the slot cannot be placed. Only a segment that
// holds a data octet counts: the negotiation's refusals and a pure ACK carry
// no line (D1's 7759954832 item 3).
func (c *content) devAckOf(a uint32, pay []byte, contig bool) {
	end := c.devNext
	if c.devFinSet && c.devFin == c.devNext {
		end++
	}
	if int32(a-end) > 0 && c.t.hasData(pay, contig) {
		c.incomplete = true // cover: item 8, a to-device ACK above the device octets read
	}
}

// data takes the payload octets toward the device at st.
func (c *content) data(st int64, pay []byte) {
	if c.ring == nil {
		c.ring, c.have = make([]byte, ringLen), make([]byte, ringLen/8)
	}
	for i, b := range pay {
		p := st + int64(i)
		c.top = max(c.top, p+1)
		switch {
		case p < c.base || p < c.ce-ContentWindowBytes:
			c.incomplete = true // cover: item 6, a copy that cannot be compared
		case p < c.ce || c.held(p):
			if c.ring[p%ringLen] != b {
				c.conflicts = min(c.conflicts+1, maxConflicts) // cover: a conflict; the held copy kept, the arriving one never hashed
			}
		case p >= c.hashed+ContentHoldBytes:
			c.incomplete = true // cover: item 5, the hold overflows
		default:
			c.ring[p%ringLen] = b
			c.have[p%ringLen/8] |= 1 << (p % 8)
		}
	}
	for c.held(c.ce) {
		c.have[c.ce%ringLen/8] &^= 1 << (c.ce % 8)
		c.ce++
	}
	if c.ce < c.top {
		// Octets are held above a gap: the lowest ACK of their segments is
		// the one a line among them starts with.
		if !c.holdSet || int32(c.cur-c.holdAck) < 0 {
			c.holdAck = c.cur
		}
		c.holdSet = true
	}
	c.hash()
	if c.ce >= c.top {
		c.holdSet = false
	}
}

const maxConflicts = 1<<63 - 1

func (c *content) held(p int64) bool {
	return p >= c.ce && p < c.ce+ContentHoldBytes && c.have[p%ringLen/8]&(1<<(p%8)) != 0
}

// hash moves the hashed end up to the contiguous end, reading each octet
// through the Telnet rule (CH-74): the octets of a placed slot are left out
// of the digest, and any line the rule does not place makes the content
// incomplete. Once the content is incomplete, hashing stops and the hashed
// end follows the contiguous end, so comparison goes on.
func (c *content) hash() {
	ea := c.cur
	if c.holdSet && int32(c.holdAck-ea) < 0 {
		ea = c.holdAck
	}
	run := c.hashed
	for p := c.hashed; p < c.ce; p++ {
		if c.incomplete {
			c.hashed = c.ce
			return
		}
		res := c.t.cli(c.ring[p%ringLen], ea, c.devNext)
		if c.t.inc {
			c.incomplete = true // cover: item 8, a line the rule does not place
		}
		if res&tSlot != 0 {
			c.write(run, p) // cover: (i), the slot left out of the hash
			run = p + 1
		}
	}
	if !c.incomplete {
		c.write(run, c.ce)
	}
	c.hashed = c.ce
}

// write hashes the octets [from, to), which lie in the ring.
func (c *content) write(from, to int64) {
	for from < to {
		i := from % ringLen
		n := min(to-from, ringLen-i)
		c.h.Write(c.ring[i : i+n])
		from += n
	}
}

// fromDevice reads the device's data in sequence order for the password
// prompt (CH-74). A gap in it means a prompt may be missed, so the slot
// cannot be placed: the content is incomplete (0.1 section 3.2, "after a
// lost segment"; CH-73 section 3.4 item 8), and the node reads it as
// unjudged M7:incomplete (D4-150 item 3.13, ruling 4).
func (c *content) fromDevice(seq uint32, pay []byte) {
	d := int64(int32(seq - c.devNext))
	switch {
	case d > 0:
		c.incomplete = true // cover: a gap in the device's stream (D4-150 item 3.13, ruling 4)
		return
	case d+int64(len(pay)) <= 0:
		return // a copy already read
	}
	for _, b := range pay[-d:] {
		c.devNext++
		c.device(b)
	}
}

// device takes one octet of the device's stream through the Telnet rule. An
// octet that changes what a client line is read as, while octets toward the
// device are held above a gap, is read before they are, so that the order of
// the two directions is not known: the content is incomplete (CH-73 section
// 3.4 item 8; D3's B1 (a) on #917).
func (c *content) device(b byte) {
	q, l := c.t.q, c.t.l
	c.t.dev(b, c.extra)
	if c.top != c.ce && (c.t.q != q || c.t.l != l) {
		c.incomplete = true // cover: item 8, the rule changes with octets held above a gap
	}
	if c.t.inc {
		c.incomplete = true
	}
}

// The values of to_device_content (CH-72).
const (
	contentComplete = iota
	contentOpen
	contentIncomplete
)

// state is the content's fields for a record: the running conflict count,
// the content, and the digest of the stream so far when it is complete or
// open. A record flagged incomplete makes the content incomplete for good
// (CH-73 section 3.4 item 1).
func (c *content) state(incomplete bool) (conflicts uint64, form uint8, digest [32]byte) {
	if incomplete {
		c.incomplete = true
	}
	switch {
	case c.incomplete:
		return c.conflicts, contentIncomplete, digest
	case c.hashed < c.top || c.t.l == lSlot:
		form = contentOpen // octets are held above a gap, or the slot line is not whole
	}
	c.h.Sum(digest[:0])
	return c.conflicts, form, digest
}
