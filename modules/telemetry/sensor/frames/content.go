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

// The password prompt is placed by promptEnds (slot.go), the rule the
// redactor places the slot with (C13 0.7, CH-74: the digest skips exactly
// the redacted range). It reads the device's last line, so a prompt after
// output that does not end in CR, LF, STX or ETX is a prompt to the stage
// as well (D1's 7321228210 Q3). C2's rule (modules/ied/sel751, promptOf)
// reads the same octets, but its "first" is first in the reply since the
// adapter's last send. If the stage places a slot where the collector sent
// no secret, the line it skipped is in the collector's digest, so the
// digests differ: a false alert, never a miss.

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
	cst      uint8 // the client stream's Telnet state
	lstart   bool  // the next data octet starts a line
	prevCR   bool
	haveLine bool
	holdSet  bool
	pend     bool  // a prompt was disarmed with no line filling it: pendEnd below
	fin      int64 // the end of the node's FIN segment: its sequence number

	// The client's lines outside a slot (CH-73 section 3.4 item 8; D3's B3
	// on #974): a line that starts with an ACK no higher than that of the
	// segment that ended the previous line has read no octet of the relay
	// since, so it is typed ahead and is not placed. cur is the ACK of the
	// segment being read, holdAck the lowest ACK of the segments whose octets
	// are held above a gap, and armEnd where the prompt ended in the
	// device's stream.
	lineAck uint32
	cur     uint32
	holdAck uint32
	armEnd  uint32

	// The slot (CH-74). armed: a password prompt was read and no line has
	// filled the slot since; the slot's line starts at or above armAt.
	// pendEnd (with pend, above) is where the octet that last disarmed a
	// prompt no line had filled ends: a client line that starts with an ACK
	// below it has not read what the relay sent after the prompt, so it may
	// answer the prompt, and it is incomplete (D3's B-1 on #974).
	armed   bool
	pendEnd uint32
	armAt   int64
	slot    uint8 // slotNone, slotCmd (Telnet commands before the line) or slotLine
	lineAt  int64 // the slot line's first octet
	scan    int64 // the next octet of the slot line to read
	devNext uint32
	tst     uint8  // the device stream's Telnet state
	tail    []byte // the device's last data octets, NUL, XON and XOFF left out; promptWindow allocated once, never moved

	// extra are the configured password prompts, lower-case (slot.go).
	extra [][]byte

	devFinSet bool
	devFin    uint32 // the end of the device's FIN segment: its sequence number
}

const (
	slotNone = iota
	slotCmd
	slotLine
)

// newContent starts an entry's content path when the entry becomes
// tracked: seq is the completing ACK's sequence number, devSeq the device's
// first data sequence number (its ISN + 1).
func newContent(seq int64, devSeq uint32) *content {
	return &content{h: sha256.New(), base: seq, ce: seq, hashed: seq, top: seq, devNext: devSeq, lstart: true}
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
	clear(c.tail[:cap(c.tail)])
	c.ring, c.have, c.tail = nil, nil, nil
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
	// Before the payload is hashed: an acknowledgement of device octets the
	// stage has not read means a prompt may lie in them.
	if s.flags&tcpACK != 0 {
		c.devAckOf(s.ack)
		c.cur = s.ack
	}
	if s.flags&tcpURG != 0 {
		c.incomplete = true // cover: CH-73 section 3.4 item 2, URG
	}
	seq := s.seq
	if syn {
		seq++
		if s.plen > 0 {
			c.incomplete = true // cover: item 3, payload on a SYN on a tracked entry
		}
	}
	st := hi + int64(int32(seq-uint32(hi)))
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
// segment not captured), so the slot cannot be placed.
func (c *content) devAckOf(a uint32) {
	end := c.devNext
	if c.devFinSet && c.devFin == c.devNext {
		end++
	}
	if int32(a-end) > 0 {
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

// hash moves the hashed end up to the contiguous end, through the slot's
// rules (CH-74). Once the content is incomplete, hashing stops and the
// hashed end follows the contiguous end, so comparison goes on.
func (c *content) hash() {
	ea := c.cur
	if c.holdSet && int32(c.holdAck-ea) < 0 {
		ea = c.holdAck
	}
	for c.hashed < c.ce {
		if c.incomplete {
			c.hashed = c.ce
			return
		}
		p := c.hashed
		switch c.slot {
		case slotNone:
			if c.armed && p >= c.armAt {
				c.armed, c.slot, c.cst = false, slotCmd, 0
				continue
			}
			end := c.ce
			if c.armed {
				end = min(end, c.armAt)
			}
			end = c.track(p, end, ea)
			c.write(p, end)
			c.hashed = end
		case slotCmd:
			// (ii): a Telnet command before the first data octet is outside
			// the slot, and hashed.
			if c.ring[p%ringLen] != 0xFF {
				c.slot, c.lineAt, c.scan = slotLine, p, p
				if (c.lstart && c.ahead(ea)) || int32(ea-c.armEnd) < 0 {
					c.incomplete = true // cover: item 8, the slot's line sent before the relay's reply or its prompt was read
				}
				// This prompt is used. A line with an ACK below an earlier
				// unfilled prompt's pendEnd has one below armEnd too, which
				// the check above has flagged, so pendEnd needs no check here.
				c.pend = false
				c.lstart = false
				continue
			}
			n := c.command(p)
			if n == 0 {
				return // cover: the command is not whole yet, held
			}
			if n < 0 {
				c.incomplete = true // cover: IAC IAC, a data octet 0xFF in the line, (iii)
				continue
			}
			c.write(p, p+int64(n))
			c.hashed = p + int64(n) // cover: (ii), a Telnet command before the line, hashed
		case slotLine:
			// The line is placed by the redactor's own function (slot.go).
			res, pos := scanSlotLine(c.at, c.lineAt, c.scan, c.ce)
			c.scan = pos
			switch res {
			case slotMore:
				return // cover: the line not whole yet, held unhashed
			case slotBadCR:
				c.incomplete = true // cover: (iii), CR not followed by LF
			case slotBadOctet:
				c.incomplete = true // cover: (iii), an octet that is not printable ASCII
			default:
				c.hashed, c.slot = pos, slotNone // cover: (i), the slot, through CR LF, left out
				c.lstart, c.prevCR, c.cst = true, false, 0
				c.haveLine, c.lineAck = true, ea
			}
		}
	}
}

// ahead reports whether a line that starts now is typed ahead: it carries an
// ACK no higher than the segment that ended the previous line.
func (c *content) ahead(ea uint32) bool {
	return c.haveLine && int32(ea-c.lineAck) <= 0
}

// behind reports whether a line that starts now, with ACK ea, has not read
// the octet that disarmed a prompt no line had filled: it may answer that
// prompt, whatever the order the capture read the relay's octets and the
// line in (D3's B-1 on #974; one-sided, with no lower bound, so a second
// prompt, a reply that arms again and a client that read the prompt's text
// and not what followed it are all caught). A line at or above pendEnd has
// read the reply, and clears it.
func (c *content) behind(ea uint32) bool {
	if !c.pend {
		return false
	}
	if int32(ea-c.pendEnd) < 0 {
		return true
	}
	c.pend = false
	return false
}

// track reads the octets [from, to) outside a slot for the client's lines,
// as the redactor reads them (redact_flow.go, telnetState.clientByte and
// lineByte): a line ends at a CR, whatever follows it, and at a bare LF; the
// LF or NUL after a CR starts no line; Telnet commands are no data. A line
// that starts typed ahead makes the content incomplete. It returns where
// hashing goes up to, which is to.
func (c *content) track(from, to int64, ea uint32) int64 {
	for p := from; p < to; p++ {
		b := c.ring[p%ringLen]
		if !telDecode(&c.cst, b) {
			continue
		}
		tail := c.prevCR && (b == '\n' || b == 0)
		if c.lstart && !tail {
			c.lstart = false
			if c.behind(ea) {
				c.incomplete = true // cover: item 8, a client line that has not read the reply that disarmed a prompt no line filled
			}
			if c.ahead(ea) {
				c.incomplete = true // cover: item 8, a client line typed ahead of the relay's reply
			}
		}
		if b == '\r' || (b == '\n' && !c.prevCR) {
			c.lstart = true
			c.haveLine, c.lineAck = true, ea
		}
		c.prevCR = b == '\r'
	}
	return to
}

// at is the octet at stream position p, which lies in the ring.
func (c *content) at(p int64) byte { return c.ring[p%ringLen] }

// command is the length of the Telnet command at p, 0 when it is not yet
// whole, and -1 for IAC IAC, which is a data octet.
func (c *content) command(p int64) int {
	at := func(i int64) (byte, bool) {
		if p+i >= c.ce {
			return 0, false
		}
		return c.ring[(p+i)%ringLen], true
	}
	b, ok := at(1)
	switch {
	case !ok:
		return 0
	case b == 0xFF:
		return -1
	case b >= 0xFB && b <= 0xFE: // WILL, WONT, DO, DONT and an option
		if _, ok := at(2); !ok {
			return 0
		}
		return 3
	case b == 0xFA: // SB, to IAC SE
		for i := int64(2); p+i+1 < c.ce; i++ {
			if x, _ := at(i); x == 0xFF {
				if y, _ := at(i + 1); y == 0xF0 {
					return int(i + 2)
				}
				i++
			}
		}
		return 0
	}
	return 2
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

// device takes one octet of the device's stream through a Telnet decoder.
func (c *content) device(b byte) {
	switch c.tst {
	case 1: // after IAC
		switch {
		case b == 0xFF:
			c.tst = 0
			c.devData(b)
		case b >= 0xFB && b <= 0xFE:
			c.tst = 2
		case b == 0xFA:
			c.tst = 3
		default:
			c.tst = 0
		}
	case 2: // the option
		c.tst = 0
	case 3: // inside SB
		if b == 0xFF {
			c.tst = 4
		}
	case 4: // IAC inside SB, as C2's stSBIAC (modules/ied/telnet) reads it
		switch b {
		case 0xF0: // SE ends the subnegotiation
			c.tst = 0
		case 0xFF: // IAC IAC is an octet of the subnegotiation
			c.tst = 3
		default: // any other command ends it, and is read as after IAC (D2's N1 on #917)
			c.tst = 1
			c.device(b)
		}
	default:
		if b == 0xFF {
			c.tst = 1
			return
		}
		c.devData(b)
	}
}

// devData takes one data octet from the device: the prompt arms the slot at
// the highest end toward the device; any other octet but a space disarms a
// slot no line has begun to fill.
func (c *content) devData(b byte) {
	if b == 0x00 || b == 0x11 || b == 0x13 {
		return
	}
	if c.tail == nil {
		c.tail = make([]byte, 0, promptWindow)
	}
	was := promptEnds(c.tail, c.extra)
	if len(c.tail) == promptWindow {
		c.tail = append(c.tail[:0], c.tail[1:]...)
	}
	c.tail = append(c.tail, b)
	if promptEnds(c.tail, c.extra) {
		if !was || (b != '\r' && b != '\n') {
			c.armEnd = c.devNext // where the client's ACK must reach for it to have read the prompt: its text, and spaces after it, not a line end (which may begin the reply)
		}
		// The prompt arms the slot where it first ends the device's text;
		// octets that follow it on its line, an echo among them, do not
		// arm another.
		if !was {
			// An octet toward the device held above a gap moves top, so
			// the slot's line cannot be placed (CH-73 section 3.4 item 8;
			// D3's B1 (a) on #917).
			if c.top != c.ce {
				c.incomplete = true // cover: item 8, the prompt with octets held above a gap
			}
			c.armed, c.armAt = true, c.top // cover: the prompt arms the slot
		}
		return
	}
	if b != ' ' {
		if c.armed {
			// A prompt no line has filled is disarmed: a line that starts
			// with an ACK below where this octet ends has not read the
			// reply (behind). A later one is the later value.
			c.pend, c.pendEnd = true, c.devNext
		}
		c.armed = false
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
	case c.hashed < c.top:
		form = contentOpen
	}
	c.h.Sum(digest[:0])
	return c.conflicts, form, digest
}
