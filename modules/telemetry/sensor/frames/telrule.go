package frames

import "bytes"

// The Telnet rule, one state machine that the redactor (redact_flow.go) and
// the content path's digest (content.go) both read the two directions of a
// flow with (D3's decision 7759593776 on #974, adopted by D1's 7759611437:
// Form B). It replaces a list of rules for echo, gaps, arming, typed-ahead
// lines and late replies with one positive rule:
//
//	A client line is stored only if the sensor can show that it was typed in
//	step with the device's text, and nothing is armed. Anything else is not
//	placed.
//
// "In step" is the client's ACK at the line's first data octet being the end
// of the device octets read, and, after an earlier line, above the ACK that
// ended that line. "Armed" is a password prompt read (q is 1), or a prompt
// that the device's text shows without being one the rule knows (q is 2: the
// device sent IAC WILL ECHO after the client's first data, or the previous
// line was an access command, or the device's stream had a gap).
//
// "Not placed" has one meaning on both paths. The redactor covers the whole
// payload of the frame (slot-not-placed), and the digest sets the content
// incomplete (CH-73 section 3.4 item 8), so that no digest is written that
// might hold a credential octet. A placed slot is covered octet by octet by
// the redactor, and skipped by the digest (CH-74).
//
// The table, with D3's row names, D6's changes to it (7759738526,
// 7759938998, adopted by D1 in 7759954832), D3's amendment 1 (7764562567,
// adopted by D1) and amendment 2 (the comment on #974 after 7770233382,
// 7771721683, adopted by D1 in 7771736177), as this file codes it:
//
//	S1  a device data octet that makes the last line a prompt arms it (q 1);
//	    a later octet that is not a space and leaves it disarms it, back to
//	    the q 2 it overwrote, if there was one (E3: a prompt armed over an
//	    unknown one does not lose it). A device STX or ETX read while the
//	    prompt is armed (q 1) changes nothing (E1; A3: with q 0 or 2 it is a
//	    data octet, so that a framed prompt after a framed prompt has its
//	    edge).
//	arm(q) sets q; a stored line that is open when a prompt arms is not
//	    placed from there (X: the rest of it is skipped, and the content is
//	    incomplete; the octets before it were stored: B3b's one octet).
//	S2  IAC WILL ECHO from the device after the client's first data (a bare
//	    line end is none), or in a device segment that acknowledges client
//	    octets this stage has not read (A11: those octets may be the first
//	    data, and the capture read the answer before them), arms q 2 when
//	    nothing is armed, and sets under when a prompt is armed (q 1: the
//	    prompt, once it disarms, returns to q 2; A1). The decoder sees it
//	    inside an unfinished subnegotiation too.
//	S3  a gap in the device's stream, or a flow joined midstream, arms q 2,
//	    empties the tail (A6), and resets the device's decoder (E5); a gap
//	    in the client's resets the client's, and its line reads as an access
//	    command at its end (A4c).
//	S4  a device frame is covered while cov is set: from the first octet of
//	    any client line that was not stored until the next stored one (the
//	    device's reply to a covered line is not stored, since it may echo it).
//	C0  a client segment with a data octet other than CR, LF and NUL that
//	    read device octets this stage has not, or that has no device
//	    direction to compare with, is not placed. The content path decodes
//	    the segment from its own state only when its first octet lies at the
//	    contiguous end, and from state 0 otherwise (A7). A segment toward the
//	    device with data and no ACK flag makes the content incomplete (A8).
//	C1  at a client line's first data octet, step is decided and cov is set.
//	    Step is the ACK equal to the device octets read and, after an
//	    earlier line, above that line's ACK, with a device line end read
//	    since that line ended (dle; E6; CR, LF, STX and ETX count, S5). An
//	    empty line (its first data octet is its end) with q armed is not in
//	    step (E2). An empty line that is stored leaves cov as it was (E6c);
//	C1a q 1 and step: the line is the slot, q is spent;
//	C1b q 2 and step: not placed, q is spent, unless the line after one that
//	    spent a prompt (ls; a line that reads as an access command spent
//	    none, A12: its reply may be the prompt) is read when the device's
//	    last line is a level prompt, "=", "=>", "=>>" or "==>": q is then 0
//	    and the line is C1e (A5: a banner that holds "pass" arms a prompt
//	    that is not one);
//	C1c q armed and not step: not placed, q kept (a line out of step never
//	    consumes the prompt);
//	C1d q 0 and not step: not placed;
//	C1e q 0 and step: stored, cov cleared.
//	C2  a stored line whose first three letters, after leading blanks, in
//	    any case, are PAS, is not placed from there (it puts passwords on its
//	    line and in the reply). So is a stored line that holds a control
//	    octet other than a tab, a CR, a LF or a NUL, or the second octet of a
//	    Telnet command from 0xEC to 0xF9 (a correction typed: PAX BS S; E4;
//	    A2: EOF, SUSP, ABORT and EOR too, D6's R2), and its letters cannot
//	    be trusted: it reads as an access command
//	    at its end (A4a, A2). A NUL in a stored line is a control octet; in a
//	    line that is not stored it is no letter and no mark (A9).
//	C3  a stored line, or a line not placed (other than the slot), that ends
//	    and whose first three letters are an access command (ACC, 2AC, BAC,
//	    PAC, AAC, OAC, CAL), arms q 2 when q is 0 (E8: a line typed ahead of
//	    the one before it, or one that spent an unknown prompt, counts), and
//	    sets under when q is 1 (A4d). A line that held a control octet or a
//	    command from 0xEC to 0xF9, in a line not placed too (A4b, A2), and a
//	    line after a gap in the client's stream (A4c), read as ACC. Such a
//	    line spent no prompt for ls (A12).
//	C4  the slot's octets are covered one by one, through CR LF; an octet
//	    outside 0x20 to 0x7E, a Telnet command, a CR NUL, a bare CR, and a
//	    gap are not placed.
//	C5  client octets inside a Telnet subnegotiation are not placed (E9).
//	E   a line ends at a CR, whatever follows it, or at a bare LF; the LF or
//	    NUL after a CR is that end's second octet.
//
// The device's FIN is not counted in dn or in step, on either path: a client
// line after the device's FIN is not in step, and a client segment with data
// that acknowledges it is not placed (A9). Both fail closed.
type telRule struct {
	// tail is the device's last data octets (NUL, XON and XOFF left out), to
	// promptWindow; it is allocated at the first.
	tail []byte
	// la is the ACK of the segment that carried the last line's CR (or the
	// bare LF), never lowered (E10), crAck the CR's ACK while a slot is open,
	// and a the ACK of the client octet being read.
	la, crAck, a uint32
	// sst and cst are the two Telnet decoders.
	sst, cst uint8
	q, l     uint8
	// m is the first three letters of a line, after leading blanks, and mn
	// how many are read (3 when the line is not one to read them of).
	m  [3]byte
	mn uint8
	// seen is set when a device data octet was read, pe is the last result
	// of promptEnds over tail (D6's N3: one call for each octet), willpend
	// is set when the device's last Telnet command was a WILL, cov is the
	// device's cover, hl that a client line has ended, crSeen that the
	// slot's CR was read, and inc that the digest cannot be complete (the content path reads it; the
	// redactor does not). cd is set once a client line began with a data
	// octet that is not a line end (S2) or a device segment acknowledged
	// client octets the stage had not read (A11), dle that the device sent a
	// line end since the last client line ended (E6), under that a q 1 was
	// armed over a q 2, or after a line that spent a q, or over a WILL ECHO
	// or an access command (E3, E3x, A1, A4d), lq that the line open spent a
	// q (false again at the end of a line that reads as an access command,
	// A12), and ls that the last line ended did (A12).
	seen, pe, willpend, cov, hl, prevCR, crSeen, inc, cd, dle, under, lq, ls bool
}

// The values of telRule.l, the client's line.
const (
	lIdle   uint8 = iota // no line is open
	lStored              // a line that is stored
	lSlot                // the slot line
	lSkip                // a line that is not placed
)

// The results of cli.
const (
	// tCover: the frame's payload on this side is not placed.
	tCover = 1 << iota
	// tSlot: this octet is a slot octet, covered as a credential.
	tSlot
)

func (t *telRule) skipLine() {
	t.l, t.cov, t.inc, t.crSeen = lSkip, true, true, false
}

// mark makes the line read as an access command at its end: its letters
// cannot be trusted (a correction typed, a command erasing a letter, a gap
// before it), so a line that is no access command may be one (A4).
func (t *telRule) mark() {
	t.m, t.mn = [3]byte{'A', 'C', 'C'}, 3
}

// arm sets q. A stored line that is open is not placed from here. A q 1 that
// overwrites a q 2 remembers it (E3).
func (t *telRule) arm(q uint8) {
	switch {
	case q == 1 && (t.q == 2 || t.ls):
		t.under = true
	case q != 1:
		t.under = false
	}
	t.q = q
	if t.l == lStored {
		t.skipLine() // cover: a prompt arms inside an open line (X)
	}
}

// disarm is the q 1 left by a text that was not a prompt after all: back to
// the q 2 it was armed over, or to nothing (E3).
func (t *telRule) disarm() {
	t.q = 0
	if t.under {
		t.q = 2 // cover: a prompt armed over an unknown one is disarmed
	}
	t.under = false
}

// gapC is a gap in the client's stream, or the first octets of it read on a
// flow joined midstream: the rest of that line is not placed, and the
// decoder starts again (S3, E5).
func (t *telRule) gapC() {
	t.skipLine()
	t.cd = true
	t.cst, t.m, t.mn = 0, [3]byte{}, 0
	t.mark() // A4c: the letters before the gap are lost
}

// gapS is a gap in the device's stream, or a flow joined midstream (S3, E5).
func (t *telRule) gapS() {
	t.inc = true
	t.sst, t.willpend = 0, false
	t.tail, t.pe = t.tail[:0], false // A6: a prompt before the gap is no screen after it
	t.arm(2)
}

// dev reads one octet of the device's stream: the prompt arms (S1), and a
// WILL ECHO arms after the client's first data (S2). extra are the
// configured prompts.
func (t *telRule) dev(b byte, extra [][]byte) {
	willEcho := t.sst == 2 && t.willpend && b == 1
	data := telDecode(&t.sst, b)
	if t.sst == 2 {
		t.willpend = b == 0xFB
	}
	if willEcho && t.cd {
		switch t.q {
		case 0:
			t.arm(2) // cover: the device negotiates the echo after the client's first data (S2)
		case 1:
			t.under = true // A1: a prompt armed over a WILL ECHO returns to q 2 when it disarms
		}
	}
	if !data || b == 0x00 || b == 0x11 || b == 0x13 {
		return
	}
	t.seen = true
	if b == '\r' || b == '\n' || b == 0x02 || b == 0x03 {
		t.dle = true
	}
	if (b == 0x02 || b == 0x03) && t.pe && t.q == 1 {
		return // cover: a frame's STX or ETX while the prompt is armed (E1, A3)
	}
	if t.tail == nil {
		t.tail = make([]byte, 0, promptWindow)
	}
	if len(t.tail) == promptWindow {
		t.tail = append(t.tail[:0], t.tail[1:]...)
	}
	t.tail = append(t.tail, b)
	now := promptEnds(t.tail, extra)
	switch {
	case now && !t.pe:
		t.arm(1)
	case !now && b != ' ' && t.q == 1:
		t.disarm()
	}
	t.pe = now
}

// hasData says whether a client segment holds a data octet (C0): the
// refusals of the negotiation and the line ends of a wake do not make it
// one that read the prompt, but any other octet does. The segment is decoded
// from the client's decoder state only when its first octet lies at the
// contiguous end (contig); a segment above a gap starts in state 0 (A7).
func (t *telRule) hasData(pay []byte, contig bool) bool {
	var st uint8
	if contig {
		st = t.cst
	}
	for _, b := range pay {
		if telDecode(&st, b) && b != '\r' && b != '\n' && b != 0 {
			return true
		}
	}
	return false
}

// cli reads one octet of the client's stream. ack is the ACK of the segment
// that carries it, and dn the device octets read: the next sequence number
// the device's stream expects.
func (t *telRule) cli(b byte, ack, dn uint32) uint8 {
	t.a = ack
	was := t.cst
	data := telDecode(&t.cst, b)
	if was >= 3 || t.cst >= 3 {
		t.inc = true // cover: a client octet inside a subnegotiation (E9)
		return tCover
	}
	// A2: an IAC command that a relay may act on (EC and EL erase letters, BRK,
	// IP and AO too, and EOF, SUSP, ABORT and EOR, 0xEC to 0xEF: D6's R2) is no
	// data, and no letter: a line that holds one is not read for its letters.
	// The refusals, FB to FE, are a negotiation and stay.
	if was == 1 && b >= 0xEC && b <= 0xF9 {
		switch t.l {
		case lStored:
			t.skipLine()
			t.mark()
			return tCover
		case lSkip:
			t.mark()
		}
	}
	return t.octet(b, data, dn)
}

func (t *telRule) octet(b byte, data bool, dn uint32) (res uint8) {
	if data && t.l == lIdle && !(t.prevCR && (b == '\n' || b == 0)) {
		empty := b == '\r' || b == '\n'
		var step bool
		if t.seen {
			step = t.a == dn && (!t.hl || (int32(t.a-t.la) > 0 && t.dle))
		} else {
			step = empty
		}
		if empty && t.q != 0 {
			step = false // cover: an empty line with a prompt armed is not in step (E2)
		}
		if step && t.q == 2 && t.ls && levelEnds(t.tail) {
			t.q, t.under = 0, false // A5: after a line that spent a prompt, a level prompt on the screen is no unknown prompt
		}
		if !empty {
			t.cd = true
		}
		prevCov := t.cov
		t.cov = true
		t.m, t.mn = [3]byte{}, 0
		t.lq = t.q != 0 && step
		switch {
		case t.q == 1 && step:
			t.l, t.q, t.under, t.crSeen = lSlot, 0, false, false
		case t.q == 2 && step:
			t.l, t.q, t.under, t.inc = lSkip, 0, false, true // cover: a line after a prompt the rule does not know
		case t.q != 0:
			t.l, t.inc = lSkip, true // cover: a line out of step with a prompt armed
		case !step:
			t.l, t.inc = lSkip, true // cover: a line out of step
		default:
			t.l, t.cov = lStored, false
			if empty {
				t.cov = prevCov // cover: an empty stored line leaves the cover as it was (E6c)
			}
		}
	}
	switch {
	case t.l == lSkip:
		res = tCover
		if data {
			switch {
			case b == '\r' || (b == '\n' && !t.prevCR):
				t.endLine()
			case b != '\n' && b != 0:
				if (b < 0x20 && b != '\t') || b == 0x7F {
					t.mark() // A4b: a control octet in a line that is not stored
				} else {
					t.letter(b)
				}
			}
		}
	case t.l == lSlot:
		res = t.slotByte(b, data, dn)
	case t.l == lStored && data:
		res = t.lineByte(b)
	}
	if data {
		t.prevCR = b == '\r'
	}
	return res
}

// lineEnd records that a client line ended in a segment with this ACK: an
// ACK below the last line's does not lower it (E10, which D6's E10 row of
// TestRedactFormB holds; kept with la, D1's 7763872803, as the reading that
// fails closed).
func (t *telRule) lineEnd(a uint32) {
	if !t.hl || int32(a-t.la) > 0 {
		t.la = a
	}
	t.hl = true
}

// endLine ends a stored, skipped or slot line.
func (t *telRule) endLine() {
	if t.l != lSlot && t.mn == 3 && isAccess(t.m) {
		t.lq = false // A12: its reply may be the prompt, so a level prompt on the screen is the old one
		switch t.q {
		case 0:
			t.q = 2 // cover: an access command arms a prompt the rule may not know (C3)
		case 1:
			t.under = true // A4d: an access command over an armed prompt, which returns to q 2 when it disarms
		}
	}
	a := t.a
	if t.crSeen {
		a = t.crAck
	}
	t.lineEnd(a)
	t.ls = t.lq
	if !t.crSeen {
		t.dle = false
	}
	t.l, t.crSeen, t.mn = lIdle, false, 0
}

// isAccess says whether m is an access command's first three letters, which
// SEL's relays take for the command (751 IM p.7.28 to 7.31; 400-series IM
// Table 5.4; D2's B-D2-1 on #974). 3AC is in no manual held.
func isAccess(m [3]byte) bool {
	switch string(m[:]) {
	case "ACC", "2AC", "BAC", "PAC", "AAC", "OAC", "CAL":
		return true
	}
	return false
}

// levelEnds says whether the device's last line, with trailing blanks, CR, LF,
// STX and ETX left out, is one of SEL's level prompts: "=", "=>", "=>>" or
// "==>" (A5). A relay that is waiting for a command is not asking for a
// password.
func levelEnds(tail []byte) bool {
	t := bytes.TrimRight(tail, " \r\n\x02\x03")
	switch string(t[bytes.LastIndexAny(t, "\r\n\x02\x03")+1:]) {
	case "=", "=>", "=>>", "==>":
		return true
	}
	return false
}

// letter keeps the first three letters of a line, after leading blanks.
func (t *telRule) letter(b byte) {
	if t.mn < 3 && !(t.mn == 0 && (b == ' ' || b == '\t')) {
		t.m[t.mn] = upper(b)
		t.mn++
	}
}

// lineByte reads one data octet of a stored line: its first three letters
// after leading blanks are kept, PAS ends its placement, and so does a
// control octet (E4).
func (t *telRule) lineByte(b byte) uint8 {
	switch {
	case b == '\r' || (b == '\n' && !t.prevCR):
		t.endLine()
	case b == '\n':
	case (b < 0x20 && b != '\t') || b == 0x7F:
		t.skipLine() // cover: a control octet in a stored line (E4)
		t.mark()     // A4a
		return tCover
	default:
		t.letter(b)
		if t.mn == 3 && t.m == [3]byte{'P', 'A', 'S'} {
			t.skipLine() // cover: PAS puts passwords on its line and in the reply (C2)
			return tCover
		}
	}
	return 0
}

// slotByte reads one octet of the slot line (C4). Each is covered as it is
// read, so that a line that turns out not placed has already hidden its
// octets in every frame it spans. The octet after a CR that is not the LF
// ends the slot as not placed, and is read again as the next line's.
func (t *telRule) slotByte(b byte, data bool, dn uint32) uint8 {
	res := uint8(tSlot)
	if t.crSeen {
		if b == '\n' {
			t.endLine()
			return res
		}
		t.inc = true // cover: a slot line ended by a CR and no LF
		t.endLine()
		t.prevCR = true
		return res | tCover | t.octet(b, data, dn)
	}
	switch {
	case b == '\r':
		t.crSeen, t.crAck = true, t.a // the slot's first octet is never a CR: an empty line is not in step with a prompt armed (E2)
		t.dle = false
		return res
	case b >= 0x20 && b <= 0x7E:
		return res
	}
	t.inc, t.l = true, lSkip // cover: a slot line that is not placed
	return res | tCover
}
