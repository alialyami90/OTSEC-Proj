package frames

import (
	"bytes"
	"net/netip"
	"testing"
)

// FuzzRedact is the redaction path's fuzz target (SL-T25's redaction row;
// AP-30; brief P4-4-SB-S3b-23). Its first octet picks a mode.
//
// Even: the rest is a run of frames, each with a 2-octet length, through
// one redactor. After each frame the redactions are checked against the
// frame, with no model of the protocols: the result is the frame's first
// capt octets, every octet inside a redaction is 0x2A and every other is the
// frame's, the redactions are in order, whole inside the frame and not above
// MaxRedactions, a slot-not-placed entry stands alone, the two MACs are
// never covered, a TCP frame with a slot-not-placed entry has its whole
// payload covered, and a frame that is neither IP nor a listed type is
// covered from its first octet after the type, the property of D1's Q2:
// where the redactor cannot place a slot, that side's bytes are not written.
//
// Odd: the rest is a list of faults applied to a Telnet login that the
// target builds, with a known test password in the line after the prompt: a
// segment is dropped, sent twice, cut in two, cut to one octet each, or read
// after the one that follows it, and one octet of the password line may be
// replaced by a control octet or an escaped one. The property is the leak
// check AP-33's key search makes: no part of four octets of the password is
// in any octet the redactor returns. Faults that no honest capture can
// make, such as a changed ACK, a prompt the redactor cannot know, or a new
// line sent before the password, are not applied: they are AP-33's
// residuals, which no property of the redactor can hold.
//
// With 3 as the first octet the same faults are applied to a plain HTTP
// session (fuzzRedactHTTP) with a request body in front and one
// Authorization and one Set-Cookie holding the token.
//
// Its coverage condition (d4-sensor-holder-replay.yml) is that every line
// redact.go and redact_flow.go mark "cover:" is reached.
func FuzzRedact(f *testing.F) {
	for _, s := range redactSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		defer func() {
			if t.Failed() {
				t.Logf("the input: %x", data)
			}
		}()
		switch {
		case data[0]&1 == 0:
			fuzzRedactFrames(t, data[1:])
		case data[0]&2 == 0:
			fuzzRedactSession(t, data[1:])
		default:
			fuzzRedactHTTP(t, data[1:])
		}
	})
}

// checkRedacted holds a redactor's result to the properties above.
func checkRedacted(t *testing.T, f []byte, capt int, out []byte, reds []Redaction) {
	t.Helper()
	capt = min(capt, len(f))
	if len(out) != capt {
		t.Fatalf("%d octets for a capture of %d", len(out), capt)
	}
	if len(reds) > MaxRedactions {
		t.Fatalf("%d redactions", len(reds))
	}
	cov := make([]bool, capt)
	end := 0
	for _, r := range reds {
		if r.Offset < max(end, min(12, capt)) || r.Length < 1 || r.Offset+r.Length > capt {
			t.Fatalf("a redaction %+v after %d, in a capture of %d", r, end, capt)
		}
		if r.Reason != ReasonCredential && r.Reason != ReasonNotPlaced {
			t.Fatalf("a reason %q", r.Reason)
		}
		if r.Reason == ReasonNotPlaced && len(reds) != 1 {
			t.Fatalf("a slot-not-placed entry beside %d others", len(reds)-1)
		}
		end = r.Offset + r.Length
		for i := r.Offset; i < end; i++ {
			cov[i] = true
		}
	}
	for i, c := range cov {
		if (c && out[i] != 0x2A) || (!c && out[i] != f[i]) {
			t.Fatalf("octet %d is %#x, the frame's is %#x, covered %v", i, out[i], f[i], c)
		}
	}
	// A TCP frame that holds a slot-not-placed entry covers its payload.
	if s := parse(f); s.kind == segTCP && len(reds) == 1 && reds[0].Reason == ReasonNotPlaced {
		po := cap(f) - cap(s.pay)
		if hi := min(po+len(s.pay), capt); reds[0].Offset > po || reds[0].Offset+reds[0].Length < hi {
			t.Fatalf("a slot-not-placed entry %+v over a payload at %d of %d octets", reds[0], po, len(s.pay))
		}
	}
	// A frame that is neither IP nor of a listed type is covered whole.
	if et, tags, _, ok := l2Key(f); ok && et != 0x0800 && et != 0x86dd && et != 0x0806 && et != 0x88b8 && et != 0x88cc {
		if off := min(14+4*tags, capt); off < capt && (len(reds) != 1 || reds[0].Reason != ReasonNotPlaced || reds[0].Offset != off || reds[0].Offset+reds[0].Length != capt) {
			t.Fatalf("a frame of type %#x is not covered from octet %d: %v", et, off, reds)
		}
	}
}

// fuzzRedactFrames runs frames, each 2 octets of length and its octets,
// through one redactor, whole and cut to half.
func fuzzRedactFrames(t *testing.T, b []byte) {
	r := NewRedactor(RedactConfig{Prompts: []string{"clave"}})
	ns := int64(0)
	for n := 0; len(b) >= 2 && n < 64; n++ {
		l := int(b[0])<<8 | int(b[1])
		b = b[2:]
		l = min(l, len(b))
		f := b[:l]
		b = b[l:]
		ns += 1_000_000
		for _, capt := range []int{len(f), len(f) / 2} {
			out, reds := r.Frame(f, capt, ns)
			checkRedacted(t, f, capt, out, reds)
		}
	}
}

// fuzzRedactSession builds a Telnet login and applies the faults the
// operations choose.
func fuzzRedactSession(t *testing.T, ops []byte) {
	const token = "S3cr3t#Tok"
	line := []byte(token + "\r\n")
	if len(ops) > 0 {
		m := ops[0]
		ops = ops[1:]
		if m&0x80 != 0 {
			line[int(m&0x7f)%len(line)] = []byte{0, 1, '\n', '\r', 0xff, 0x7f, 'x', ' '}[int(m>>3)%8]
		}
	}
	faultRun(t, 23, token, ops, []faultSeg{
		{false, []byte("\r\nTERMINAL SERVER\r\n=")},
		{true, []byte("ACC\r\n")},
		{false, []byte("\r\nPassword: ?")},
		{true, line},
		{false, []byte("\r\nLevel 1\r\n=>")},
		{true, []byte("QUI\r\n")},
	})
}

// fuzzRedactHTTP is the same for plain HTTP (D3's B2 on #974): a request
// with a body of known length that a fault can cut, a response with a
// length and no body, then one Authorization and one Set-Cookie, each
// holding the token.
func fuzzRedactHTTP(t *testing.T, ops []byte) {
	const token = "S3cr3t#Tok"
	head := "POST /up HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: 60\r\n\r\n"
	faultRun(t, 80, token, ops, []faultSeg{
		{true, []byte(head + "aaaaa")},
		{true, bytes.Repeat([]byte("b"), 40)},
		{true, bytes.Repeat([]byte("c"), 15)},
		{false, []byte("HTTP/1.1 304 Not Modified\r\nContent-Length: 4096\r\n\r\n")},
		{true, []byte("GET /y HTTP/1.1\r\nAuthorization: Basic " + token + "\r\n\r\n")},
		{false, []byte("HTTP/1.1 200 OK\r\nSet-Cookie: session=" + token + "; Path=/\r\nContent-Length: 0\r\n\r\n")},
	})
}

// faultSeg is one segment of a session's script, from the client or the
// server.
type faultSeg struct {
	client bool
	pl     []byte
}

// faultRun plays a script through one redactor, each segment with the
// fault the next operation chooses, and holds each side's stored stream to
// the leak property: no four octets of the token survive in the octets the
// redactor returned for that side, frame after frame (D6's N1 on #974: a
// check inside one frame cannot fail on a segment of one octet).
func faultRun(t *testing.T, port uint16, token string, ops []byte, script []faultSeg) {
	next := func() byte {
		if len(ops) == 0 {
			return 0
		}
		b := ops[0]
		ops = ops[1:]
		return b
	}
	k := newConn(nodePort, netip.AddrPortFrom(relayA, port), 1000, 7000)
	r := NewRedactor(RedactConfig{})
	ns := int64(0)
	var stored [2][]byte
	deliver := func(client bool, f []byte) {
		ns += 1_000_000
		out, reds := r.Frame(f, len(f), ns)
		checkRedacted(t, f, len(f), out, reds)
		side := 1
		if client {
			side = 0
		}
		if len(out) > po4 {
			stored[side] = append(stored[side], out[po4:]...)
		}
	}
	defer func() {
		for side, b := range stored {
			for i := 0; i+4 <= len(token); i++ {
				if bytes.Contains(b, []byte(token[i:i+4])) {
					t.Fatalf("%q of the token survives in the stored stream of side %d: %q", token[i:i+4], side, b)
				}
			}
		}
	}()
	for i, f := range [][]byte{k.syn(), k.synAck(), k.ack()} {
		deliver(i != 1, f)
	}
	// mk builds the frame of the next octets of a stream, in its true
	// order: a fault changes only what this stage reads.
	mk := func(client bool, pl []byte) []byte {
		if client {
			f := tcpSeg(k.c, k.s, k.cnx, k.snx, tcpACK|0x08, pl)
			k.cnx += uint32(len(pl))
			return f
		}
		f := tcpSeg(k.s, k.c, k.snx, k.cnx, tcpACK|0x08, pl)
		k.snx += uint32(len(pl))
		return f
	}
	type heldFrame struct {
		client bool
		f      []byte
	}
	var held []heldFrame
	for _, sg := range script {
		op := next()
		var fs [][]byte
		switch op & 7 {
		case 1: // dropped
			mk(sg.client, sg.pl)
		case 2: // sent twice
			f := mk(sg.client, sg.pl)
			fs = [][]byte{f, f}
		case 3: // cut in two
			n := 1 + int(next())%max(len(sg.pl)-1, 1)
			n = min(n, len(sg.pl))
			fs = [][]byte{mk(sg.client, sg.pl[:n])}
			if n < len(sg.pl) {
				fs = append(fs, mk(sg.client, sg.pl[n:]))
			}
		case 4: // read after the segment that follows it
			held = append(held, heldFrame{sg.client, mk(sg.client, sg.pl)})
		case 5: // one octet to a frame
			for i := range sg.pl {
				fs = append(fs, mk(sg.client, sg.pl[i:i+1]))
			}
		default:
			fs = [][]byte{mk(sg.client, sg.pl)}
		}
		for _, f := range fs {
			deliver(sg.client, f)
		}
		if op&7 != 4 {
			for _, h := range held {
				deliver(h.client, h.f)
			}
			held = nil
		}
	}
	for _, h := range held {
		deliver(h.client, h.f)
	}
}

// TestRedactSessionFaults runs every combination of one fault on each of
// the Telnet login's six segments, through the same function the fuzz
// target's odd mode runs: dropped, sent twice, cut in two (at three
// places), read after the segment that follows it, and one octet to a
// frame. No part of the password may survive in any frame, whatever the
// faults (the property of FuzzRedact, held over the whole space it can
// reach, so that a leak is found by the unit tests with its faults named).
func TestRedactSessionFaults(t *testing.T) {
	var cur []byte
	defer func() {
		if t.Failed() {
			t.Logf("the ops that failed, as fuzzRedactSession reads them: %v", cur)
		}
	}()
	faults := [...]byte{0, 1, 2, 3, 4, 5}
	for _, cut := range []byte{0, 1, 5} {
		for n := 0; n < 6*6*6*6*6*6; n++ {
			ops := []byte{0}
			for i, x := 0, n; i < 6; i++ {
				f := faults[x%6]
				x /= 6
				ops = append(ops, f)
				if f == 3 {
					ops = append(ops, cut)
				}
			}
			cur = ops
			fuzzRedactSession(t, ops)
		}
	}
}

// seedB builds a run of frames for FuzzRedact's frame mode.
type seedB struct {
	k  *conn
	fs [][]byte
}

func newSeedB(port uint16) *seedB {
	return &seedB{k: newConn(nodePort, netip.AddrPortFrom(relayA, port), 1000, 7000)}
}

func (b *seedB) hs() *seedB {
	b.fs = append(b.fs, b.k.syn(), b.k.synAck(), b.k.ack())
	return b
}

func (b *seedB) c(pl string) *seedB {
	b.fs = append(b.fs, tcpSeg(b.k.c, b.k.s, b.k.cnx, b.k.snx, tcpACK|0x08, []byte(pl)))
	b.k.cnx += uint32(len(pl))
	return b
}

func (b *seedB) s(pl string) *seedB {
	b.fs = append(b.fs, tcpSeg(b.k.s, b.k.c, b.k.snx, b.k.cnx, tcpACK|0x08, []byte(pl)))
	b.k.snx += uint32(len(pl))
	return b
}

// at is a client segment at this sequence number and ACK.
func (b *seedB) at(seq, ack uint32, pl string) *seedB {
	b.fs = append(b.fs, tcpSeg(b.k.c, b.k.s, seq, ack, tcpACK|0x08, []byte(pl)))
	return b
}

func (b *seedB) raw(fs ...[]byte) *seedB {
	b.fs = append(b.fs, fs...)
	return b
}

// enc is the frame mode's input.
func (b *seedB) enc() []byte {
	out := []byte{0}
	for _, f := range b.fs {
		out = append(out, byte(len(f)>>8), byte(len(f)))
		out = append(out, f...)
	}
	return out
}

// afterLoss makes n octets of the client's stream lost before the stage, so
// that the next segment of the server answers octets this stage never read.
func afterLoss(b *seedB, n uint32) *seedB {
	b.k.cnx += n
	return b
}

// redactSeeds are the corpus: a run for each form the unit tests and the
// coverage condition need, and a session with each fault.
func redactSeeds() [][]byte {
	pw := "Test#pw-1\r\n"
	login := func() *seedB {
		return newSeedB(23).hs().s("\r\nTERMINAL SERVER\r\n=").c("ACC\r\n").s("\r\nPassword: ?")
	}
	// The prompt lost before the stage, the reply read, and the password line
	// carrying the ACK where the server's octets resume: no ACK rule shows it
	// typed ahead, only the gap does (TestRedactTelnetLostPrompt).
	lost := newSeedB(23).hs().s("\r\nTERMINAL SERVER\r\n=").c("ACC\r\n")
	lost.k.snx += uint32(len("\r\nPassword: ?"))
	gapTo := lost.k.snx
	lost.s("\r\nLevel 1\r\n=>").at(lost.k.cnx, gapTo, pw)
	// D3's B-1 on #974: the password line read after the reply, with an ACK
	// one below the prompt's end, which no window places
	// (TestRedactTelnetUnfilledPrompt).
	unfilled := login()
	unfilledEnd := unfilled.k.snx
	unfilled.s("\r\nLevel 1\r\n=>").at(unfilled.k.cnx, unfilledEnd-1, pw)
	seeds := [][]byte{
		lost.enc(),
		login().c(pw).s("\r\nLevel 1\r\n=>").c("QUI\r\n").enc(),
		login().c("T").s("T").c("e").s("e").c("\r").c("\n").s("\r\nLevel 1").enc(),
		login().c(pw).s("Test#pw-1\r\nLevel 1").s("\r\nTest#").enc(),
		login().c(string(bytes.Repeat([]byte("p"), RedactLine+10)) + "\r\n").enc(),
		login().c("\xff\xfa\x1f\x00\x50\x00\x18\xff\xf0" + pw).enc(),
		login().c("Test#pw\xff\xff\r\n").c("ID\r\n").enc(),
		login().c("Test#pw\n").c("more\r\n").c("ID\r\n").enc(),
		login().c("Test#pw\r\x00").c("more\r\n").enc(),
		login().c("\r\n").enc(),
		login().c("Test#\x01pw\r\n").enc(),
		login().c(pw).s("\r\nPassword: ?").c("p").c("w\r\n").enc(),
		login().at(1001+5+4, 7001+20+13, pw).enc(),
		newSeedB(23).hs().s("\r\nTERMINAL SERVER\r\n=").c("ACC\r\n").c(pw).s("\r\nPassword: ?").s("\r\nLevel 1\r\n=>").c("QUI\r\n").enc(),
		newSeedB(23).hs().c(pw).enc(),
		newSeedB(23).c(pw).s("\r\nLevel 1\r\n=>").c("QUI\r\n").enc(),
		login().at(1001+5, 7001, pw).enc(),
		login().at(1001+5, 7001+20+13+9, pw).enc(),
		login().c(pw).s("\r\nLevel 1\r\n=>").c("PAS 1 Test#new-1\r\n").s("1 Test#new-1\r\n=>").c("PAS\r\n").s("1 Test#old-1\r\n=>").c("ID\r\n").enc(),
		login().c(pw).at(1001+5, 7001+20+13, pw).at(1001+5-4, 7001+20+13, "ID\r\n").enc(),
		newSeedB(23).hs().s("\r\nTERMINAL SERVER\r\n=").s("\r\nNew PW: ?").c("Test#pw-2\r\n").s("\r\nContrasena: ").enc(),
		newSeedB(80).hs().c("GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic dGVzdDp0ZXN0\r\nCookie: a=Test#c1; b=Test#c2\r\n\r\n").
			s("HTTP/1.1 200 OK\r\nSet-Cookie: session=xyz789; Path=/\r\nContent-Length: 0\r\n\r\n").enc(),
		newSeedB(80).hs().c("POST /l HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\npass=Test#1").
			c("GET /b HTTP/1.1\r\nUser-Agent: some").c("thing\r\n\r\n").c("GET / HTTP/1.1\r\nCookie: session=ab").c("cd12\r\n\r\n").c("GET / HTTP/1.1\r\nAuthor").enc(),
		newSeedB(80).hs().c("POST /l HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nuser=\r\n").c("more").enc(),
		newSeedB(80).hs().c("POST /l HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello").c("GET /x HTTP/1.1\r\n Cookie: a=b\r\n\r\n").
			c("GET /y HTTP/1.1\r\nCookie: tokenonly\r\n\r\n").c("GET /z HTTP/1.1\r\nSet-Cookie: x\r\n\r\n").enc(),
		newSeedB(80).hs().c("GET /a HTTP/1.1\r\n\r\n").at(1001+100, 7001, "Cookie: session=Test#lost\r\n\r\n").enc(),
		newSeedB(80).hs().c("GET /" + string(bytes.Repeat([]byte("a"), RedactLine+8)) + " HTTP/1.1\r\n\r\n").c("GET / HTTP/1.1\r\n\r\n").enc(),
		newSeedB(80).hs().c("POST /l HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: x\r\n\r\npass=1").enc(),
		newSeedB(80).hs().c("GET / HTTP/1.1\r\nCookie: a; b=c\r\n\r\n").enc(),
		newSeedB(80).hs().c("GET / HTTP/1.1\r\nCookie: " + string(bytes.Repeat([]byte("a=Test#v; "), 17)) + "z=1\r\n\r\n").enc(),
		newSeedB(21).hs().s("220 ready\r\n").c("USER anon\r\n").c("PASS Test#ftp-1\r\n").s("230 ok\r\n").c("ACCT Test#acct\r\n").c("pass lower\r\n").
			c("AUTH TLS\r\n").s("234 Proceed\r\n").c("\x16\x03\x01\x00\x05hello").s("\x16\x03\x03\x00\x05hello").enc(),
		newSeedB(21).hs().s("220 ready\r\n").c("USER verylongverb\r\n").c("PASS\r\n").c("PASS " + string(bytes.Repeat([]byte("p"), RedactLine)) + "\r\n").c("USER x\r\n").
			s(string(bytes.Repeat([]byte("l"), RedactLine+8)) + "\r\n").s("230 ok\r\n").enc(),
		newSeedB(21).s("230 mid\r\n").c("PASS x\r\n").enc(),
		// D3's B1 to B3 and N2 on #974: a login pipelined in one segment, a
		// line ended by a bare CR and one by CR NUL, a prompt followed by a
		// line end, an Authorization value of one token and one of a
		// Bearer scheme, a request with Expect, and a gap in a request.
		newSeedB(23).hs().s("login: ").c("Test#user\r\nTest#pw-2\r\n").enc(),
		newSeedB(23).hs().s("login: ").c("Test#user\r").s("Password:\r\n").c("Test#pw-1\r\n").enc(),
		newSeedB(23).hs().s("login: ").c("Test#user\r\x00").s("Password: ").c("Test#pw-1\r\x00").enc(),
		// D3's Form B with D6's E1 to E10 (telrule.go): a prompt that arms in
		// an open line, one armed over an unknown prompt and disarmed, a
		// WILL ECHO after the client's data, a prompt framed in STX and ETX,
		// a subnegotiation that never ends, an empty line after a prompt, a
		// control octet in a stored line, and a device segment that answers
		// a client segment lost.
		newSeedB(23).hs().s("\r\n").c("T").s("Password: ").c("est#pw-8\r\n").enc(),
		newSeedB(23).hs().s("\r\nTERMINAL SERVER\r\n=").c("ACC\r\n").s("\r\nLast password change\r\nContrasena: ").c(pw).enc(),
		newSeedB(23).hs().s("\r\nUsuario: ").c("Op#user\r\n").s("\r\n\xff\xfb\x01Contrasena: ").c(pw).enc(),
		newSeedB(23).hs().s("\x02\r\n=\x03").c("ACC\r\n").s("\x02\r\nPassword: ?\x03").c(pw).enc(),
		newSeedB(23).hs().c("\xff\xfa").c("ACC\r\n").enc(),
		newSeedB(23).hs().s("\r\nPassword: ?").c("\r\n").s("\r\n").c(pw).enc(),
		newSeedB(23).hs().s("\r\n=").c("ID\x08\r\n").enc(),
		newSeedB(23).hs().c("\r\n").s("\r\n=").c("ID\r\n").enc(),
		afterLoss(login(), 5).s("\r\nLevel 1").enc(),
		newSeedB(80).hs().c("GET / HTTP/1.1\r\nAuthorization: Test#tok\r\n\r\n").c("GET / HTTP/1.1\r\nAuthorization: Bearer Test#tok\r\n\r\n").enc(),
		newSeedB(80).hs().c("POST /u HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 50\r\n\r\n").c("GET / HTTP/1.1\r\nAuthorization: Basic Test#tok\r\n\r\n").enc(),
		newSeedB(80).hs().c("POST /u HTTP/1.1\r\nContent-Length: 60\r\n\r\naaaaa").at(1001+80, 7001, "bbbb").c("GET / HTTP/1.1\r\nAuthorization: Basic Test#tok\r\n\r\n").enc(),
	}
	doff := tcpSeg(nodePort, netip.AddrPortFrom(relayA, 23), 1, 1, tcpACK, []byte("x"))
	doff[46] = 0xf0
	ulen := udpFrame(50000, 53, []byte("query"))
	ulen[38], ulen[39] = 0xff, 0xff
	var b seedB
	b.raw(
		doff, ulen, ether(1, 2, 0x88cc, nil),
		ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 6, 10, 0), make([]byte, 10)...)),
		ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 17, 4, 0), 1, 2, 3, 4)),
		udpFrame(50000, 161, snmp(1, "Test#comm")), udpFrame(161, 50000, snmp(0, "Test#comm")), udpFrame(50000, 161, snmp(3, "Test#comm")),
		udpFrame(50000, 161, append(snmp(1, "Test#comm"), 0)), udpFrame(50000, 161, snmp(7, "Test#comm")), udpFrame(50000, 161, []byte("Test#comm")),
		udpFrame(50000, 53, []byte("query")), udpFrame(50000, 20000, []byte{0x05, 0x64, 8, 0xc4, 1, 0, 2, 0, 0, 0, 0xc0, 0xc0, 1, 0, 0}),
		udpFrame(50000, 20000, []byte{0x05, 0x64, 8, 0xc4, 1, 0, 2, 0, 0, 0, 0xc0, 0xc0, 29, 0, 0}), udpFrame(50000, 53, nil),
		append(udpFrame(50000, 53, []byte("q")), 0, 0, 1),
		ether(1, 2, 0x0806, append([]byte{0, 1, 8, 0, 6, 4, 0, 1}, make([]byte, 38)...)), ether(1, 2, 0x0806, []byte{0, 1}),
		ether(1, 2, 0x88b8, append([]byte{0, 1, 0, 16, 0, 0, 0, 0, 0x61, 6}, make([]byte, 6)...)), ether(1, 2, 0x88b8, []byte{0, 1, 0, 99, 0, 0, 0, 0, 0x61, 6, 0}),
		ether(1, 2, 0x88cc, []byte{0x02, 0x03, 4, 1, 2, 0x06, 0x02, 0, 120, 0, 0}), ether(1, 2, 0x88cc, []byte{0x02, 0x03, 4, 1, 2, 0xfe, 0x04, 0, 0x80, 0xc2, 1, 0, 0}),
		ether(1, 2, 0x88cc, []byte{0x02, 0x03, 4, 1}), ether(1, 2, 0x88b5, []byte("Test#secret")), ether(1, 2, 0x0026, []byte("Test#secret")),
		tagged(ether(1, 2, 0x88b5, []byte("x")), 5, 0), []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 8},
		ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 6, 24, 0x2000), make([]byte, 24)...)), ether(1, 2, 0x0800, []byte{0x45, 0, 0}),
		ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 1, 4, 0), 1, 2, 3, 4)), ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 6, 99, 0), 1)),
		ether(1, 2, 0x86dd, append(ip6(node6, relay6, 58, 4), 1, 2, 3, 4)), ether(1, 2, 0x86dd, []byte{0x60, 0}),
		ether(1, 2, 0x86dd, append(ip6(node6, relay6, 44, 12), 6, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4)), ether(1, 2, 0x86dd, append(ip6(node6, relay6, 0, 4), 6, 0, 1, 2)),
		ether(1, 2, 0x86dd, append(ip6(node6, relay6, 51, 12), 6, 1, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4)), ether(1, 2, 0x86dd, append(ip6(node6, relay6, 6, 8), 0, 0, 0, 0, 0, 0, 0, 0)),
		tcpSeg(nodePort, netip.AddrPortFrom(relayA, 502), 1, 1, tcpACK, []byte{0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1}),
		tcpSeg(nodePort, netip.AddrPortFrom(relayA, 502), 1, 1, tcpACK, []byte{0, 1, 0, 0, 0, 6, 1, 0x41, 0, 0, 0, 1}),
		tcpSeg(nodePort, netip.AddrPortFrom(relayA, 502), 1, 1, tcpACK, []byte{0, 1}),
		tcpSeg(nodePort, netip.AddrPortFrom(relayA, 20000), 1, 1, tcpACK, []byte{0x05, 0x64, 8, 0xc4, 1, 0, 2, 0, 0, 0, 0xc0, 0xc0, 29, 0, 0}),
		tcpSeg(nodePort, netip.AddrPortFrom(relayA, 20000), 1, 1, tcpACK, []byte{0x05, 0x64, 8, 0xc4, 1, 0, 2, 0, 0, 0, 0x80, 0xc0, 1, 0, 0}),
		tcpSeg(nodePort, netip.AddrPortFrom(relayA, 2404), 1, 1, tcpACK, []byte{0x68, 4, 7, 0, 0, 0}),
		tcpSeg(nodePort, netip.AddrPortFrom(relayA, 2404), 1, 1, tcpACK, []byte{0x68, 4, 7}),
		tcpSeg(nodePort, netip.AddrPortFrom(relayA, 8080), 1, 1, tcpACK, []byte("GET /")),
		withRCT(tcpSeg(nodePort, netip.AddrPortFrom(relayA, 502), 1, 1, tcpACK, []byte{0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1}), 7, lanA),
		append(tcpSeg(nodePort, netip.AddrPortFrom(relayA, 502), 1, 1, tcpACK, []byte{0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1}), 0, 0, 1),
		tcpSeg(nodePort, netip.AddrPortFrom(relayA, 23), 1, 1, tcpSYN, []byte("data")), tcpSeg(nodePort, netip.AddrPortFrom(relayA, 23), 1, 1, tcpRST, nil),
		tcpSeg(netip.AddrPortFrom(relayA, 23), netip.AddrPortFrom(relayA, 23), 1, 1, tcpACK, []byte("both")),
	)
	seeds = append(seeds, b.enc())
	// A frame of each header too short to hold its fields.
	for _, f := range [][]byte{
		tcpSeg(nodePort, netip.AddrPortFrom(relayA, 23), 1, 1, tcpACK, []byte("x"))[:44],
		udpFrame(50000, 161, snmp(1, "x"))[:36],
	} {
		var sb seedB
		seeds = append(seeds, sb.raw(f).enc())
	}
	// A flow joined by the server's SYN-ACK alone, and a FIN each way.
	k := newConn(nodePort, netip.AddrPortFrom(relayA, 23), 1000, 7000)
	seeds = append(seeds, (&seedB{k: k}).raw(k.synAck(), k.finC(), k.finS()).enc())
	// The Telnet session, with each fault.
	for _, op := range [][]byte{
		{1}, {1, 0, 0, 0, 0, 0, 0}, {1, 0x80 | 3<<3, 0, 0, 0, 0, 0, 0}, {1, 0, 1, 0, 0, 0, 0, 0}, {1, 0, 0, 0, 1, 0, 0, 0}, {1, 0, 0, 0, 0, 2, 0, 0},
		{1, 0, 0, 0, 0, 3, 3, 0, 0, 0, 0, 3, 5, 0, 0, 0, 0, 0, 0, 0}, {1, 0, 0, 0, 3, 3, 0, 4, 0, 0, 0, 0, 0, 0, 0},
		{1, 0x80 | 4<<3 | 2, 0, 0, 0, 5, 0, 0}, {1, 0x80 | 1<<3 | 6, 0, 0, 0, 4, 0, 0, 0}, {1, 0x80 | 2<<3 | 3, 0, 4, 0, 0, 0, 0, 0},
		{1, 0, 0, 0, 4, 0, 0, 0}, {1, 0, 0, 4, 0, 0, 0, 0}, {1, 0, 0, 0, 0, 4, 0, 0}, {1, 0, 0, 0, 0, 0, 4, 0}, {1, 0, 4, 4, 4, 4, 4, 4},
		// The HTTP session (mode 3): no fault, a lost segment inside the
		// body, one read late, the request cut inside its token.
		{3, 0, 0, 0, 0, 0, 0}, {3, 0, 1, 0, 0, 0, 0}, {3, 0, 4, 0, 0, 0, 0}, {3, 0, 0, 0, 0, 3, 41, 0}, {3, 1, 0, 0, 0, 0, 0}, {3, 0, 0, 0, 0, 2, 0},
	} {
		seeds = append(seeds, op)
	}
	// Last, so that the numbers of the seeds above stay as they were.
	seeds = append(seeds, unfilled.enc())
	return seeds
}
