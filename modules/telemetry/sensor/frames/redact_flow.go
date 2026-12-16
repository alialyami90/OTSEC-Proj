package frames

import "bytes"

// The redactor's flow table and the three protocol readers it places slots
// with: Telnet (the password after a prompt, and a server's echo of it), FTP
// (the PASS argument; ACCT, and the rest of a flow after AUTH and a 234
// reply, cannot be placed) and plain HTTP (an Authorization: Basic value,
// the values of Cookie and Set-Cookie, and the body of a form request). Each
// reads the octets of its direction in sequence order, one at a time.

// fkey is a tracked flow: the client's address and port, and the server's,
// the server being the end on a redaction port. An IPv4 address is held
// IPv4-mapped.
type fkey struct {
	cli, srv     [16]byte
	cport, sport uint16
}

// tseg is a TCP segment's header fields and payload.
type tseg struct {
	seq, ack uint32
	flags    uint8
	pay      []byte
	// at is the frame offset of pay's first octet.
	at int
}

type seqRange struct{ from, to uint32 }

// rdir is one direction of a flow.
type rdir struct {
	// next is the sequence number expected next, when have is set.
	next uint32
	have bool
	// fin is set when the direction's FIN was read.
	fin bool
	// ranges are the last credential ranges, by sequence number, and n the
	// count recorded: a segment sent again that lies in them is covered
	// as the slot it repeats.
	ranges [8]seqRange
	n      int
}

// record notes that the octet at seq was covered as a credential.
func (d *rdir) record(seq uint32) {
	if d.n > 0 {
		if l := &d.ranges[(d.n-1)%len(d.ranges)]; l.to == seq {
			l.to++
			return
		}
	}
	e := seq + 1
	d.ranges[d.n%len(d.ranges)] = seqRange{from: seq, to: e}
	d.n++
}

func (d *rdir) covered(seq uint32) bool {
	for _, r := range d.ranges[:min(d.n, len(d.ranges))] {
		if int32(seq-r.from) >= 0 && int32(r.to-seq) > 0 {
			return true
		}
	}
	return false
}

// rflow is a tracked flow.
type rflow struct {
	proto uint8
	last  int64
	// fresh is set when the flow was opened by a SYN the redactor read, so
	// that both directions are read from their first octet.
	fresh bool
	cli   rdir
	srv   rdir
	tel   *telnetState
	ftp   *ftpState
	web   *webState
}

func (fl *rflow) release() {
	if fl.tel != nil {
		clear(fl.tel.sec)
		clear(fl.tel.tail[:cap(fl.tel.tail)])
	}
}

func protoSlot(proto uint8) int {
	switch proto {
	case pTelnet:
		return rsTelnet
	case pFTP:
		return rsFTP
	}
	return rsBasic
}

// cred covers the octet at frame offset p, sequence number sq, of direction
// d as a credential, and records it.
func (r *Redactor) cred(slot int, d *rdir, p int, sq uint32) {
	if r.cfg.isOff(slot) {
		return
	}
	r.mark(slot, p, p+1)
	d.record(sq)
}

// sweep frees the flows with no frame for redactIdleNS of frame time, at
// most once for each second of it. A flow with a frame since is live and is
// never freed to make room.
func (r *Redactor) sweep() {
	if r.maxNS-r.sweepNS < 1_000_000_000 {
		return
	}
	r.sweepNS = r.maxNS
	for k, fl := range r.flows {
		if r.maxNS-fl.last > redactIdleNS {
			fl.release()
			delete(r.flows, k)
		}
	}
}

func (r *Redactor) newFlow(k fkey, proto uint8, fresh bool) *rflow {
	if len(r.flows) >= RedactFlows {
		r.sweep()
		if len(r.flows) >= RedactFlows {
			r.Counts.FlowsRefused++
			return nil
		}
	}
	fl := &rflow{proto: proto, fresh: fresh, last: r.maxNS}
	switch proto {
	case pTelnet:
		fl.tel = &telnetState{lineKnown: fresh, lineStart: true}
	case pFTP:
		fl.ftp = &ftpState{}
	default:
		fl.web = &webState{}
		fl.web.cli.clen, fl.web.srv.clen = -1, -1
	}
	r.flows[k] = fl
	return fl
}

// flowSeg takes one TCP segment of a flow on a redaction port. The flow is
// opened by a SYN of the client's, or a SYN-ACK of the server's, or by any
// other segment, which is a midstream join (a late entry, Q4). A SYN never
// resets a live entry. A flow the table has no room for is covered, since
// it cannot be tracked.
func (r *Redactor) flowSeg(k fkey, proto uint8, fromClient bool, g tseg) {
	slot := protoSlot(proto)
	syn, ack := g.flags&tcpSYN != 0, g.flags&tcpACK != 0
	fl := r.flows[k]
	if fl == nil {
		switch {
		case g.flags&tcpRST != 0:
			if len(g.pay) > 0 {
				r.fail(slot)
			}
			return // cover: a reset with no flow
		case syn && !ack && fromClient:
			fl = r.newFlow(k, proto, true)
		case syn && ack && !fromClient:
			fl = r.newFlow(k, proto, true)
			if fl != nil {
				fl.cli = rdir{next: g.ack, have: true}
			}
		default:
			fl = r.newFlow(k, proto, false)
		}
		if fl == nil {
			if len(g.pay) > 0 {
				r.fail(slot)
			}
			return
		}
	}
	fl.last = r.maxNS
	d := &fl.cli
	if !fromClient {
		d = &fl.srv
	}
	switch {
	case syn:
		if !d.have {
			d.next, d.have = g.seq+1, true
		}
		if len(g.pay) > 0 {
			r.fail(slot) // cover: payload on a SYN
		}
	case len(g.pay) > 0:
		r.data(fl, fromClient, d, g, slot)
	}
	if g.flags&tcpFIN != 0 {
		d.fin = true
	}
	if g.flags&tcpRST != 0 || (fl.cli.fin && fl.srv.fin) {
		fl.release()
		delete(r.flows, k)
	}
}

// data takes the payload of a segment in direction d. A segment above the
// next sequence number is a gap: the frame is covered, the octets between
// were never seen, and the reader resumes at the next line end. A segment
// below it is a copy: the octets that lie in a recorded credential range are
// covered as it, and any other are covered whole, since they were not kept
// to compare (D1's 7321228210 Q3, "Gaps and overlaps"). The octets above it
// are read in order.
func (r *Redactor) data(fl *rflow, fromClient bool, d *rdir, g tseg, slot int) {
	from := 0
	switch diff := int32(g.seq - d.next); {
	case !d.have:
		d.next, d.have = g.seq, true
		fl.midstream(fromClient, g.seq)
		r.fail(slot) // cover: the octets before were never seen
	case diff > 0:
		r.fail(slot) // cover: a gap
		d.next = g.seq
		fl.gap(fromClient, g.seq)
	case diff < 0:
		from = min(int(-int64(diff)), len(g.pay))
		for i := range from {
			if sq := g.seq + uint32(i); d.covered(sq) {
				r.mark(slot, g.at+i, g.at+i+1) // cover: a copy in a recorded slot
			} else {
				r.fail(slot) // cover: a copy in no recorded slot
			}
		}
	}
	if from < len(g.pay) {
		r.feed(fl, fromClient, d, g, from)
	}
	if end := g.seq + uint32(len(g.pay)); int32(end-d.next) > 0 {
		d.next = end
	}
}

// midstream is the first data octets of a direction the redactor did not
// open: its lines are not known to start here.
func (fl *rflow) midstream(fromClient bool, seq uint32) {
	fl.gap(fromClient, seq)
}

// gap resets what a direction's reader knows of its line.
func (fl *rflow) gap(fromClient bool, seq uint32) {
	switch {
	case fl.tel != nil && fromClient:
		fl.tel.slotOpen, fl.tel.skip, fl.tel.echo = false, true, false
	case fl.tel != nil:
		// seq is where the server's octets resume: a client that has read
		// no further than it may be answering octets this stage never saw.
		fl.tel.lineKnown, fl.tel.armed = false, false
		fl.tel.haveGap, fl.tel.gapTo = true, seq
	case fl.ftp != nil && fromClient:
		fl.ftp.skipC = true
	case fl.ftp != nil:
		fl.ftp.skipS = true
	case fl.web != nil && fromClient:
		// The rest of the direction cannot be placed: a body length counts
		// octets that were lost, and no later request line resumes the
		// reading, since a sender writes the body and could forge one (D3's
		// B2 on #974, D1's option (i)).
		fl.web.cli.st = hRest
	case fl.web != nil:
		fl.web.srv.skip = true
	}
}

func (r *Redactor) feed(fl *rflow, fromClient bool, d *rdir, g tseg, from int) {
	switch {
	case fl.tel != nil:
		t := fl.tel
		if fromClient {
			t.guard(r, fl, g)
		} else if t.pas {
			r.fail(rsTelnet) // cover: the reply to PAS lists passwords
		}
		for i := from; i < len(g.pay); i++ {
			if fromClient {
				t.clientByte(r, d, g.pay[i], g.at+i, g.seq+uint32(i))
			} else {
				t.serverByte(r, d, g.pay[i], g.at+i, g.seq+uint32(i))
			}
		}
	case fl.ftp != nil:
		for i := from; i < len(g.pay); i++ {
			if fromClient {
				fl.ftp.clientByte(r, d, g.pay[i], g.at+i, g.seq+uint32(i))
			} else {
				fl.ftp.serverByte(r, g.pay[i])
			}
		}
	default:
		w := &fl.web.cli
		if !fromClient {
			w = &fl.web.srv
		}
		if w.split {
			r.fail(rsCookie) // cover: the line a segment ended in goes on here
			w.split = false
		}
		for i := from; i < len(g.pay); i++ {
			w.feed(r, d, g.pay[i], g.at+i, g.seq+uint32(i), fromClient)
		}
		w.end(r)
	}
}

func upper(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - ('a' - 'A')
	}
	return b
}

func lower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// telDecode advances a Telnet stream decoder by one octet and says whether
// the octet is a data octet. An escaped 0xFF is a data octet.
func telDecode(st *uint8, b byte) bool {
	switch *st {
	case 1: // after IAC
		switch {
		case b == 0xFF:
			*st = 0
			return true
		case b >= 0xFB && b <= 0xFE:
			*st = 2
		case b == 0xFA:
			*st = 3
		default:
			*st = 0
		}
		return false
	case 2:
		*st = 0
		return false
	case 3: // inside a subnegotiation
		if b == 0xFF {
			*st = 4
		}
		return false
	case 4:
		switch b {
		case 0xF0:
			*st = 0
		case 0xFF:
			*st = 3
		default:
			*st = 1
			return telDecode(st, b)
		}
		return false
	}
	if b == 0xFF {
		*st = 1
		return false
	}
	return true
}

// telnetState is a Telnet flow's reader.
//
// The server's direction: the data octets it sent, and what its last line
// is. A prompt arms the slot (promptEnds) when the server's last line
// first ends in one and the flow's lines are known, and lastP is where the
// last prompt ended. The client's next line is the slot, from its first
// data octet through CR LF (CH-74), when the server's text still ends in
// the prompt or the client's ACK is the prompt's end, which it is when
// this stage reads the line after the reply that followed it. It is placed
// only when the client had read the prompt: its ACK is at or above the end
// of the prompt, and not above the server octets read.
//
// What is not placed, and so covered whole: client data before any server
// data was read (a password sent before its prompt); client data on a flow
// joined midstream until the server has sent a line end; a line sent after
// an access command (ACC, 2AC, 3AC, CAL) and before the server answered
// (typed ahead); a line that starts with an ACK no higher than that of the
// segment that ended the previous line, which has read no server octet since
// (typed ahead, D3's B3 on #974: a pipelined login, the lines after the
// second of a burst; the cost is an empty Enter twice with no reply between);
// a line that starts with an ACK below where the octet ended that disarmed a
// prompt no line had filled, which has not read the reply and may answer the
// prompt (D3's B-1 on #974: a password line the capture read after the
// reply; a line inside the prompt's own window is still placed, and the
// rule has no lower bound); a PAS line, and the server's reply to it; a slot line with an octet outside
// 0x20 to 0x7E, a bare LF or CR NUL; and a gap. A line ends at a CR, and at
// a bare LF; the LF or NUL after a CR is that end's second octet. A client
// that read only the server's echo, or an unknown prompt, are residuals
// (AP-33).
type telnetState struct {
	sst       uint8
	tail      []byte
	srvSeen   bool
	lineKnown bool
	armed     bool
	armEnd    uint32
	// pend is set when the server's octets disarm a prompt no line has
	// filled, and pendEnd is where the disarming octet ends: a client line
	// that starts with an ACK below it has not read the reply, and is not
	// placed (D3's B-1 on #974).
	pend      bool
	pendEnd   uint32
	pas       bool
	haveP     bool
	lastP     uint32
	lastE     uint32
	haveGap   bool
	gapTo     uint32
	cack      uint32
	prevCR    bool
	cst       uint8
	lineStart bool
	slotOpen  bool
	crSeen    bool
	over      bool
	skip      bool
	pasLine   bool
	afterAcc  bool
	// haveLine is set once a client line has ended, and lineAck is the ACK
	// of the segment that ended it: a line that starts with an ACK no higher
	// has read no server octet since, and is typed ahead.
	haveLine bool
	lineAck  uint32
	line     []byte
	// sec is the slot line's octets so far, to RedactLine; an echo is
	// matched against it.
	sec []byte
	// echo is set from the slot's line end until the server's next data
	// octet that does not continue the echo, and m is how many octets of sec
	// the echo has matched.
	echo bool
	m    int
}

// guard is the conditions on a client segment that put its payload out of
// reach of the slot: each fails closed.
func (t *telnetState) guard(r *Redactor, fl *rflow, g tseg) {
	t.cack = g.ack
	switch {
	case !t.srvSeen || !t.lineKnown:
		r.fail(rsTelnet) // cover: no server data read, or its lines not known
	case g.flags&tcpACK == 0 || int32(g.ack-fl.srv.next) > 0:
		r.fail(rsTelnet) // cover: it has read server octets this stage has not
	case t.haveGap && int32(g.ack-t.gapTo) <= 0:
		r.fail(rsTelnet) // cover: it may be answering server octets this stage never saw, a lost prompt
	}
}

func (t *telnetState) clientByte(r *Redactor, d *rdir, b byte, p int, sq uint32) {
	data := telDecode(&t.cst, b)
	// The octet after a CR that ends a line, an LF or a NUL, is that line's
	// end and starts no line (RFC 854 and 1123: Enter is CR LF or CR NUL).
	tail := t.prevCR && (b == '\n' || b == 0)
	if data && !tail {
		t.pas = false
	}
	if data && t.lineStart && !t.skip && !t.slotOpen && !tail {
		t.lineStart = false
		// A line at or above pendEnd has read the reply that disarmed a prompt
		// no line had filled, and clears it.
		behind := t.pend && int32(t.cack-t.pendEnd) < 0
		if t.pend && !behind {
			t.pend = false
		}
		switch {
		case t.armed && int32(t.cack-t.armEnd) < 0:
			t.skip = true // cover: a line typed before its client read the prompt is no slot, and the prompt stays armed for the line that has
		case t.haveLine && int32(t.cack-t.lineAck) <= 0:
			t.skip = true // cover: typed ahead, no server octet read since the last line (D3's B3 on #974)
		case t.armed || (t.haveP && int32(t.cack-t.lastP) >= 0 && int32(t.lastE-t.cack) >= 0):
			t.armed, t.haveP, t.pend = false, false, false // the prompt is used: a later line at the same ACK is no slot
			t.slotOpen, t.crSeen, t.over, t.sec = true, false, false, t.sec[:0]
		case behind:
			t.skip = true // cover: a line that has not read the reply that disarmed a prompt no line filled may answer it, and is not placed (D3's B-1 on #974)
		case t.afterAcc:
			t.skip = true // cover: typed ahead after an access command
		}
	}
	switch {
	case t.skip:
		r.fail(rsTelnet)
		if data && b == '\n' && t.prevCR {
			t.endLine()
		}
	case t.slotOpen:
		t.slotByte(r, d, b, p, sq)
	case !data:
		// A Telnet command is outside the slot (CH-74 (ii)).
	default:
		t.lineByte(r, b)
	}
	if data {
		t.prevCR = b == '\r'
	}
}

func (t *telnetState) endLine() {
	t.skip, t.lineStart, t.afterAcc, t.line = false, true, false, t.line[:0]
	t.haveLine, t.lineAck = true, t.cack
	if t.pasLine {
		t.pas, t.pasLine = true, false
	}
}

// slotByte reads one octet of the slot line. Every octet of it is covered
// as it is read, so that a line that turns out not placed has already
// hidden its octets, in every frame it spans.
func (t *telnetState) slotByte(r *Redactor, d *rdir, b byte, p int, sq uint32) {
	r.cred(rsTelnet, d, p, sq)
	switch {
	case t.crSeen:
		t.crSeen = false
		if b == '\n' {
			t.slotOpen, t.echo, t.m = false, true, 0
			t.endLine()
			return
		}
	case b == '\r' && len(t.sec) > 0:
		t.crSeen = true
		return
	case b >= 0x20 && b <= 0x7E:
		if len(t.sec) < RedactLine {
			t.sec = append(t.sec, b)
		} else if !t.over {
			t.over = true // cover: a slot line past RedactLine
			r.Counts.LinesOverlong++
		}
		return
	}
	// Not placed: what follows is covered to the next CR LF, so that the
	// rest of a line a bare LF cut is not stored as a command.
	r.fail(rsTelnet) // cover: a slot line that is not placed
	t.slotOpen, t.echo, t.skip = false, false, true
}

// lineByte reads one octet of a line that is not the slot: the access
// command and PAS are recognised from its first octets.
func (t *telnetState) lineByte(r *Redactor, b byte) {
	switch {
	case b == '\r' || (b == '\n' && !t.prevCR):
		// A line ends at a CR, whatever follows it (LF, NUL or nothing), and
		// at a bare LF (D3's B1 on #974).
		l := bytes.TrimSpace(t.line)
		t.afterAcc = string(l) == "ACC" || string(l) == "2AC" || string(l) == "3AC" || string(l) == "CAL"
		t.pasLine = string(l) == "PAS"
		t.lineStart, t.line = true, t.line[:0]
		t.haveLine, t.lineAck = true, t.cack
		if t.pasLine {
			t.pas, t.pasLine = true, false
		}
	case b == '\n' || b == 0:
	default:
		if len(t.line) < 8 {
			t.line = append(t.line, upper(b))
		}
		if len(t.line) == 4 && string(t.line[:3]) == "PAS" && t.line[3] == ' ' {
			r.fail(rsTelnet) // cover: PAS with a password on its line
			t.skip, t.pasLine = true, true
		}
	}
}

func (t *telnetState) serverByte(r *Redactor, d *rdir, b byte, p int, sq uint32) {
	if t.slotOpen {
		r.cred(rsTelnet, d, p, sq) // cover: a server's octets while the slot is open, which may echo it
	}
	if !telDecode(&t.sst, b) || b == 0x00 || b == 0x11 || b == 0x13 {
		return
	}
	t.srvSeen, t.afterAcc = true, false
	if b == '\r' || b == '\n' {
		t.lineKnown = true
	}
	if t.echo && !t.slotOpen {
		if t.m < len(t.sec) && b == t.sec[t.m] {
			r.cred(rsTelnet, d, p, sq) // cover: a server's echo after the line end
			t.m++
			if t.m == len(t.sec) {
				t.echo = false
			}
		} else {
			t.echo = false
		}
	}
	if t.tail == nil {
		t.tail = make([]byte, 0, promptWindow)
	}
	was := promptEnds(t.tail, r.prompts)
	if len(t.tail) == promptWindow {
		t.tail = append(t.tail[:0], t.tail[1:]...)
	}
	t.tail = append(t.tail, b)
	switch now := promptEnds(t.tail, r.prompts); {
	case now && t.lineKnown && (!was || t.armed):
		// The prompt's end is its text and the spaces after it; a CR or LF
		// after it moves lastE only, since it may begin the reply (a client
		// that read no further than the text has read the prompt).
		t.armed, t.lastE = true, sq+1
		if !was || (b != '\r' && b != '\n') {
			t.armEnd = sq + 1
			t.haveP, t.lastP = true, sq+1
		}
	case !now && b != ' ':
		if t.armed {
			t.pend, t.pendEnd = true, sq+1 // an unfilled prompt disarmed: a later one is the later value
		}
		t.armed = false
	}
}

// ftpState is an FTP control flow's reader. The client's lines are read for
// PASS, whose argument is the slot, for ACCT, whose argument has no slot
// name and so is not placed, and for AUTH; the server's for the 234 reply
// to it, after which the rest of the flow is TLS and is covered (D2's two
// FTP points on Q2, D4-146 item 3.5).
type ftpState struct {
	cst        uint8
	verb       []byte
	cl         int
	skipC      bool
	skipS      bool
	authSeen   bool
	tlsPending bool
	tls        bool
	code       []byte
	sl         int
}

func (f *ftpState) clientByte(r *Redactor, d *rdir, b byte, p int, sq uint32) {
	if f.tls || f.skipC {
		r.fail(rsFTP) // cover: TLS, or the rest of a line not placed
		if b == '\n' {
			f.skipC, f.cst, f.cl, f.verb = false, 0, 0, f.verb[:0]
		}
		return
	}
	if f.cl++; f.cl > RedactLine {
		r.Counts.LinesOverlong++
		r.fail(rsFTP)
		f.skipC = true // cover: an FTP client line past RedactLine
		if b == '\n' {
			f.skipC, f.cst, f.cl, f.verb = false, 0, 0, f.verb[:0]
		}
		return
	}
	switch f.cst {
	case 0: // the verb
		switch {
		case b == ' ' || b == '\r' || b == '\n':
			switch string(f.verb) {
			case "PASS":
				f.cst = 1
			case "ACCT":
				f.cst = 2
			case "AUTH":
				f.authSeen, f.cst = true, 3
			default:
				f.cst = 3
			}
			f.verb = f.verb[:0]
		case len(f.verb) < 4:
			f.verb = append(f.verb, upper(b))
		default:
			f.cst = 3
		}
	case 1: // the PASS argument, to the octet before CR
		if b != '\r' && b != '\n' {
			r.cred(rsFTP, d, p, sq)
		} else {
			f.cst = 3
		}
	case 2: // the ACCT argument has no slot name
		if b != '\r' && b != '\n' {
			r.fail(rsFTP) // cover: the ACCT argument
		} else {
			f.cst = 3
		}
	}
	if b == '\n' {
		f.cst, f.cl, f.verb = 0, 0, f.verb[:0]
	}
}

func (f *ftpState) serverByte(r *Redactor, b byte) {
	if f.tls || f.skipS {
		r.fail(rsFTP)
		if b == '\n' {
			f.skipS, f.sl, f.code = false, 0, f.code[:0]
		}
		return
	}
	if f.sl++; f.sl > RedactLine {
		r.Counts.LinesOverlong++
		r.fail(rsFTP)
		f.skipS = true // cover: an FTP server line past RedactLine
		if b == '\n' {
			f.skipS, f.sl, f.code = false, 0, f.code[:0]
		}
		return
	}
	if b == '\n' {
		if f.tlsPending {
			f.tls, f.tlsPending = true, false
		}
		f.sl, f.code = 0, f.code[:0]
		return
	}
	if len(f.code) < 3 {
		f.code = append(f.code, b)
		if len(f.code) == 3 && string(f.code) == "234" && f.authSeen {
			f.tlsPending = true
		}
	}
}

// The states of a plain HTTP direction.
const (
	hStart = iota // the start line
	hName         // a header line's name, or the blank line
	hVal          // a header line's value
	hBody         // a body that holds no slot, left octets of it
	hForm         // a form body, left octets of it, all slot
	hRest         // the rest of the direction, which cannot be placed
)

// The kinds of header the reader acts on.
const (
	kOther = iota
	kAuth
	kCookie
	kSet
	kType
	kLen
	kTE
	kExpect
)

// webState is a plain HTTP flow's reader, one for each direction. A
// header line that a segment ends inside, when it is one of the three that
// hold a slot or its name is not whole, is not placed: that segment and the
// next are covered whole (the frames of secret-http-cookie-split and
// secret-http-set-cookie-split). A form body of unknown length, a chunked
// one, covers the rest of the direction (a limit: no chunk is parsed).
type webState struct {
	cli, srv webDir
}

type webDir struct {
	st    uint8
	kind  uint8
	vs    uint8
	tok   bool
	any   bool
	skip  bool
	split bool
	form  bool
	chunk bool
	// expect is set by an Expect header: the request may not have sent its
	// body, so no length is trusted.
	expect bool
	nlen   int
	ln     int
	left   int64
	clen   int64
	name   []byte
	val    []byte
}

func (w *webDir) endLine() {
	w.st, w.kind, w.nlen, w.ln, w.vs, w.tok, w.any = hName, kOther, 0, 0, 0, false, false
	w.name, w.val = w.name[:0], w.val[:0]
}

func slotOfKind(k uint8) int {
	switch k {
	case kAuth:
		return rsBasic
	case kSet:
		return rsSetCookie
	}
	return rsCookie
}

func kindOf(name []byte) uint8 {
	switch string(bytes.TrimRight(name, " \t")) {
	case "authorization", "proxy-authorization":
		return kAuth
	case "cookie":
		return kCookie
	case "set-cookie":
		return kSet
	case "content-type":
		return kType
	case "content-length":
		return kLen
	case "transfer-encoding":
		return kTE
	case "expect":
		return kExpect
	}
	return kOther
}

func (w *webDir) feed(r *Redactor, d *rdir, b byte, p int, sq uint32, client bool) {
	switch w.st {
	case hBody:
		if w.left--; w.left <= 0 {
			w.st = hStart
		}
		return
	case hForm:
		r.cred(rsForm, d, p, sq) // cover: a form body of known length
		if w.left--; w.left <= 0 {
			w.st = hStart
		}
		return
	case hRest:
		r.fail(rsForm) // cover: a form body of unknown length
		return
	}
	if w.skip {
		r.fail(slotOfKind(w.kind))
		if b == '\n' {
			w.skip = false
			w.endLine()
		}
		return
	}
	if w.ln++; w.ln > RedactLine {
		r.Counts.LinesOverlong++
		r.fail(slotOfKind(w.kind))
		w.skip = true // cover: an HTTP line past RedactLine
		if b == '\n' {
			w.skip = false
			w.endLine()
		}
		return
	}
	switch w.st {
	case hStart:
		if b == '\n' {
			w.endLine()
		}
	case hName:
		w.nameByte(r, b, client)
	case hVal:
		w.valByte(r, d, b, p, sq)
	}
}

func (w *webDir) nameByte(r *Redactor, b byte, client bool) {
	switch {
	case b == '\r':
	case b == '\n':
		if w.nlen == 0 {
			w.endHeaders(client)
			return
		}
		w.endLine() // a line with no colon
	case b == ':':
		w.kind = kindOf(w.name)
		w.st, w.vs, w.tok, w.any = hVal, 0, false, false
	case (b == ' ' || b == '\t') && w.nlen == 0:
		r.fail(rsCookie) // cover: a folded line continues a header that may hold a slot
		w.skip, w.kind = true, kCookie
	default:
		w.nlen++
		if len(w.name) < 24 {
			w.name = append(w.name, lower(b))
		}
	}
}

// endHeaders reads the blank line: a form body of known length is the slot
// (the whole body, CR LF included, as the labels of secret-http-chunked
// and the part 1 form captures say), a form body of unknown length cannot be
// placed, and a client's other body of known length is skipped. The server's
// body is never skipped, and nothing is skipped after a request with Expect
// (D3's B2 on #974).
func (w *webDir) endHeaders(client bool) {
	form, chunk, clen, expect := w.form, w.chunk, w.clen, w.expect
	w.form, w.chunk, w.clen, w.expect = false, false, -1, false
	w.endLine()
	w.st = hStart
	switch {
	case client && expect:
		w.st = hRest // a request with Expect may not have sent its body: no length is trusted
	case client && form && (chunk || clen < 0):
		w.st = hRest
	case client && form && clen > 0:
		w.st, w.left = hForm, clen
	case client && !form && !chunk && clen > 0:
		w.st, w.left = hBody, clen // a server's body is never skipped: a 304 or the answer to a HEAD has a length and no body
	}
}

func (w *webDir) valByte(r *Redactor, d *rdir, b byte, p int, sq uint32) {
	if b == '\n' {
		if w.kind == kAuth && w.vs == 1 {
			r.fail(rsBasic) // cover: an Authorization value of one token, which has no scheme to keep
		}
		w.finishLine()
		return
	}
	switch w.kind {
	case kAuth:
		// Everything after the scheme token, whatever the scheme, is the
		// slot, and the scheme stays (D3's N2 on #974).
		switch {
		case b == '\r':
		case w.vs == 0 && b == ' ':
		case w.vs == 0:
			w.vs = 1 // the scheme
		case w.vs == 1 && b != ' ':
		case w.vs == 1:
			w.vs = 2
		case w.vs == 2 && b == ' ' && !w.any:
		case w.vs == 2:
			w.any = true
			r.cred(rsBasic, d, p, sq)
		}
	case kCookie, kSet:
		w.cookieByte(r, d, b, p, sq)
	case kType, kLen, kTE:
		if b != '\r' && len(w.val) < 96 {
			w.val = append(w.val, lower(b))
		}
	}
}

// cookieByte reads a Cookie or Set-Cookie value: each name=value pair, the
// value being the slot and the name staying. A Set-Cookie's attributes after
// its first pair stay. A token with no "=" cannot be placed.
func (w *webDir) cookieByte(r *Redactor, d *rdir, b byte, p int, sq uint32) {
	slot := slotOfKind(w.kind)
	switch {
	case b == '\r':
		if w.vs == 0 && w.tok {
			r.fail(slot) // cover: a cookie token with no "=" at the line end
		}
	case w.vs == 2:
	case w.vs == 1 && b == ';':
		w.vs, w.tok = 0, false
		if w.kind == kSet {
			w.vs = 2
		}
	case w.vs == 1:
		r.cred(slot, d, p, sq)
	case b == '=':
		w.vs = 1
	case b == ';':
		if w.tok {
			r.fail(slot) // cover: a cookie token with no "=" before a ";"
		}
		w.tok = false
	case b != ' ':
		w.tok = true
	}
}

// finishLine ends a header line at its LF: a content-type, a
// content-length and a transfer-encoding are read.
func (w *webDir) finishLine() {
	v := bytes.TrimSpace(w.val)
	switch w.kind {
	case kType:
		if bytes.Contains(v, []byte("application/x-www-form-urlencoded")) || bytes.Contains(v, []byte("multipart/form-data")) {
			w.form = true
		}
	case kLen:
		n := int64(0)
		for i, c := range v {
			if c < '0' || c > '9' || i > 17 {
				n = -1 // cover: a content-length that is not a number
				break
			}
			n = n*10 + int64(c-'0')
		}
		if len(v) == 0 {
			n = -1
		}
		w.clen = n
	case kTE:
		if bytes.Contains(v, []byte("chunked")) {
			w.chunk = true
		}
	case kExpect:
		w.expect = true
	}
	w.endLine()
}

// end is the check at the end of a segment: a line left open that holds
// or may hold a slot is not placed, and the next segment is covered too.
func (w *webDir) end(r *Redactor) {
	if w.skip {
		return
	}
	open := false
	switch w.st {
	case hName:
		open = w.nlen > 0
	case hVal:
		open = w.kind == kAuth || w.kind == kCookie || w.kind == kSet
	}
	if open {
		r.fail(slotOfKind(w.kind)) // cover: a line left open that holds or may hold a slot
		w.split = true
	}
}
