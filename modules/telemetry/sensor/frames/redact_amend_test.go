package frames

import (
	"net/netip"
	"strings"
	"testing"
)

// The tests that D3's amendment 1 to version 2 of the Telnet rule (7764562567
// on #974) asks for beside its table (redact_v2_test.go), and its rows for
// the flow table, HTTP and FTP: D1's adoption (7764562567's reply, and
// 7763872803), with D2's cases (7763654063). Each is exact. Evidence class:
// desk, and CI-Linux and CI-Windows where they run.

// TestRedactLevelPromptBanner: A5 and A6. The reply to the password line
// holds "pass" (the 751 prints its RID and TID there, and a site may name a
// relay BYPASS): the line after it is stored, whatever the framing, and the
// reply split in two. The costs stay: no password asked (N-D2-5), and a bare
// prompt with no line end before it (N-D2-6), each covers the next line.
func TestRedactLevelPromptBanner(t *testing.T) {
	const banner = "\r\nBYPASS BAY 1\r\nLevel 1\r\n=>"
	signIn := func(what, pr string, f func(string) string) *rsess {
		s := newRsess(t, RedactConfig{}, 23)
		s.handshake()
		s.srv([]byte(f("\r\n=")))
		_, reds := s.cli([]byte("ACC\r\n"))
		wantReds(t, what+", the access command", reds)
		s.srv([]byte(f(pr)))
		out, reds := s.cli([]byte("Test#pw-1\r\n"))
		wantReds(t, what+", the password line", reds, cred(po4, 11))
		noneOf(t, what+", the password line", out, "Test#pw-1")
		return s
	}
	plain := func(s string) string { return s }
	framed := func(s string) string { return "\x02" + s + "\x03" }

	// BAN1: the banner, then QUI.
	s := signIn("BAN1", prompt, plain)
	s.srv([]byte(banner))
	_, reds := s.cli([]byte("QUI\r\n"))
	wantReds(t, "BAN1, the line after a banner that holds pass", reds)

	// BAN2: a rejected password whose text holds "password", the retry, the
	// banner, ID.
	s = signIn("BAN2", prompt, plain)
	s.srv([]byte("\r\nInvalid password\r\nPassword: ?"))
	out, reds := s.cli([]byte("Test#pw-2\r\n"))
	wantReds(t, "BAN2, the retry", reds, cred(po4, 11))
	noneOf(t, "BAN2, the retry", out, "Test#pw-2")
	s.srv([]byte(banner))
	_, reds = s.cli([]byte("ID\r\n"))
	wantReds(t, "BAN2, the line after the banner", reds)

	// BAN4: the same relay framed in STX and ETX.
	s = signIn("BAN4", prompt, framed)
	s.srv([]byte(framed(banner)))
	_, reds = s.cli([]byte("QUI\r\n"))
	wantReds(t, "BAN4, the line after a framed banner", reds)

	// L3: the banner in two segments, the level prompt late.
	s = signIn("L3", prompt, plain)
	s.srv([]byte("\r\nBYPASS BAY 1\r\nLevel 1\r\n"))
	s.srv([]byte("=>"))
	_, reds = s.cli([]byte("QUI\r\n"))
	wantReds(t, "L3, the line after a banner whose level prompt came late", reds)

	// BAN5, N-D2-5: no password asked. ACC arms a prompt that never comes, so
	// the next line is covered (a stated cost).
	s = newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.srv([]byte("\r\n=>"))
	s.cli([]byte("ACC\r\n"))
	s.srv([]byte("\r\nLevel 1\r\n=>"))
	_, reds = s.cli([]byte("QUI\r\n"))
	wantReds(t, "BAN5, no password asked", reds, np(po4, 5))

	// N-D2-6: the relay's reply to the wake is a bare prompt, with no line
	// end before it, so the line after it is not in step (a stated cost).
	s = newRsess(t, RedactConfig{}, 23)
	s.handshake()
	_, reds = s.cli([]byte("\r\n"))
	wantReds(t, "N-D2-6, the wake", reds)
	s.srv([]byte("="))
	_, reds = s.cli([]byte("QUI\r\n"))
	wantReds(t, "N-D2-6, the line after a bare prompt", reds, np(po4, 5))
}

// TestContentNoAckFlag: A8 (D3's N2). A segment toward the device with data
// and no ACK flag has no acknowledgement to read its line with, and the
// content path reads it with the last one: the line is in step by a stale
// ACK. The content is incomplete. The redactor covers the segment whole.
func TestContentNoAckFlag(t *testing.T) {
	s := newSess(t)
	s.login()
	s.put(tcpSeg(s.k.c, s.k.s, s.k.cnx, s.k.snx, tcpACK, nil)) // an ACK that has read the reply
	id := []byte("ID\r\n")
	s.coll = append(s.coll, id...)
	s.put(tcpSeg(s.k.c, s.k.s, s.k.cnx, s.k.snx, 0x08, id))
	s.k.cnx += uint32(len(id))
	if v := s.verdict(s.close()); v != "unjudged" {
		t.Errorf("A8, a line with data and no ACK flag: %s, want unjudged", v)
	}

	r := login(t, RedactConfig{}, prompt)
	r.cli([]byte("Test#pw-1\r\n"))
	r.srv([]byte("\r\nLevel 1\r\n=>"))
	_, reds := r.do(tcpSeg(r.k.c, r.k.s, r.k.cnx, r.k.snx, 0x08, id))
	wantReds(t, "A8, the redactor, a line with data and no ACK flag", reds, np(po4, len(id)))
}

// TestRedactNoFlowForBareAck: A10 (D6's N10). A segment with no payload, no
// SYN and no flow makes no flow, so the last ACK of every closed connection
// takes no slot for redactIdleNS. RedactFlows and one of them, then a data
// flow: nothing is refused, and the table holds only the data flow. The
// covers are the same with or without a bare ACK before the data.
func TestRedactNoFlowForBareAck(t *testing.T) {
	r := NewRedactor(RedactConfig{})
	ns := int64(0)
	feed := func(f []byte) {
		ns += 1_000
		r.Frame(f, len(f), ns)
	}
	srv := netip.AddrPortFrom(relayA, 23)
	for i := range RedactFlows + 1 {
		cl := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 100}), uint16(1024+i))
		feed(tcpSeg(cl, srv, 1000, 7001, tcpACK, nil))
	}
	if n := len(r.flows); n != 0 {
		t.Errorf("A10: %d flows after %d bare ACKs, want none", n, RedactFlows+1)
	}
	feed(tcpSeg(netip.AddrPortFrom(otherA, 5555), srv, 1000, 7001, tcpACK|0x08, []byte("x")))
	if n := len(r.flows); n != 1 || r.Counts.FlowsRefused != 0 {
		t.Errorf("A10: after the data flow %d flows, %d refused, want 1 and none", n, r.Counts.FlowsRefused)
	}

	pay := []byte("Test#pw-1\r\n")
	a := newRsess(t, RedactConfig{}, 23)
	a.do(tcpSeg(a.k.c, a.k.s, a.k.cnx, a.k.snx, tcpACK, nil))
	_, ra := a.cli(pay)
	b := newRsess(t, RedactConfig{}, 23)
	_, rb := b.cli(pay)
	wantReds(t, "A10, a bare ACK first and data first give the same cover", ra, rb...)
	wantReds(t, "A10, the cover", rb, np(po4, len(pay)))
}

// TestRedactHTTPUnreadableHeaders: H1 to H4 (D3's amendment 1, section 6; D6's
// N1 to N4; D1's item 4 of 7763872803). A client header block that the
// reader cannot read whole sends the direction to hRest: the body that
// follows and the request after it are covered, and neither is read for a
// length or a header.
func TestRedactHTTPUnreadableHeaders(t *testing.T) {
	later := "GET /y HTTP/1.1\r\nAuthorization: Basic Test#Zm9v\r\nCookie: s=Test#c1\r\n\r\n"
	form := "application/x-www-form-urlencoded"
	for _, c := range []struct{ name, head, body, secret string }{
		{"H1 a folded Transfer-Encoding", "POST /u HTTP/1.1\r\nContent-Type: text/plain\r\nTransfer-Encoding:\r\n chunked\r\n\r\n",
			"1b\r\nContent-Length: 4096\r\n\r\nabc\r\n0\r\n\r\n", ""},
		{"H1 a folded Content-Type", "POST /f HTTP/1.1\r\nContent-Type:\r\n " + form + "\r\nContent-Length: 12\r\n\r\n", "pw=Test#form", "Test#form"},
		{"H2 two lengths", "POST /d HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nContent-Length: 4096\r\n\r\n", "abc", ""},
		{"H2 a list of lengths", "POST /d HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: 30, 30\r\n\r\n", "x\r\nContent-Length: 4096\r\n\r\nabc\r\n", ""},
		{"H2 a signed length", "POST /d HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: +30\r\n\r\n", "x\r\nContent-Length: 4096\r\n\r\nabc\r\n", ""},
		{"H2 an empty length", "POST /d HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length:\r\n\r\n", "x\r\nContent-Length: 4096\r\n\r\nabc\r\n", ""},
		{"H2 nineteen digits", "POST /d HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: 1234567890123456789\r\n\r\n", "x\r\nContent-Length: 4096\r\n\r\nabc\r\n", ""},
		{"H3 a coding that is not chunked", "POST /t HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n", "5\r\nhello\r\n0\r\n\r\n", ""},
		{"H4 a type of more than 96 octets", "POST /m HTTP/1.1\r\nContent-Type: " + strings.Repeat("x", 90) + "; " + form + "\r\nContent-Length: 12\r\n\r\n", "pw=Test#form", "Test#form"},
		{"B4 a form with no length", "POST /f HTTP/1.1\r\nContent-Type: " + form + "\r\n\r\n", "pw=Test#form", "Test#form"},
	} {
		s := newRsess(t, RedactConfig{}, 80)
		s.handshake()
		s.cli([]byte(c.head))
		out, reds := s.cli([]byte(c.body))
		wantReds(t, c.name+", the body", reds, np(po4, len(c.body)))
		if c.secret != "" {
			noneOf(t, c.name+", the body", out, c.secret)
		}
		out, reds = s.cli([]byte(later))
		wantReds(t, c.name+", the request after it", reds, np(po4, len(later)))
		noneOf(t, c.name+", the request after it", out, "Test#Zm9v")
		noneOf(t, c.name+", the request after it", out, "Test#c1")
	}
	// The controls: one length, a form, a type of 96 octets or fewer, and a
	// plain request after each, are read as before.
	s := newRsess(t, RedactConfig{}, 80)
	s.handshake()
	s.cli([]byte("POST /d HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\n"))
	_, reds := s.cli([]byte("abc"))
	wantReds(t, "a body of its one length", reds)
	out, reds := s.cli([]byte(later))
	wantReds(t, "the request after it", reds, cred(po4+strings.Index(later, "Test#Zm9v"), 9), cred(po4+strings.Index(later, "Test#c1"), 7))
	noneOf(t, "the request after it", out, "Test#Zm9v")
}

// TestRedactFTPUnreadableLines: FT (D3's amendment 1, section 6; D6's N5 and
// D2's N-D2-7). A client line that begins with a blank, holds an octet
// outside 0x20 to 0x7E other than its CR LF, or holds a CR that no LF
// follows, is not placed: the frame is covered whole.
func TestRedactFTPUnreadableLines(t *testing.T) {
	for _, c := range []struct{ name, line string }{
		{"FT a tab after the verb", "PASS\tTest#1\r\n"},
		{"FT a leading blank", " PASS Test#1\r\n"},
		{"FT a CR inside the line, then PASS", "USER a\rPASS Test#1\r\n"},
		{"FT a CR inside the argument", "PASS x\rTest#1\r\n"},
		{"FT Telnet commands before the verb", "\xff\xf4\xff\xf2PASS Test#1\r\n"},
		{"FT a command inside the verb", "PA\xff\xf1SS Test#1\r\n"},
		{"FT a NUL inside the verb", "PA\x00SS Test#1\r\n"},
		{"FT a bare LF", "PASS Test#1\n"},
	} {
		s := newRsess(t, RedactConfig{}, 21)
		s.handshake()
		s.srv([]byte("220 ready\r\n"))
		out, reds := s.cli([]byte(c.line))
		wantReds(t, c.name, reds, np(po4, len(c.line)))
		noneOf(t, c.name, out, "Test#1")
	}
	// The controls: the line before and the line after one that is not
	// placed are read as usual, and so is a lower-case verb.
	s := newRsess(t, RedactConfig{}, 21)
	s.handshake()
	s.srv([]byte("220 ready\r\n"))
	_, reds := s.cli([]byte("USER a\r\nPASS Test#1\r\n"))
	wantReds(t, "FT a USER line, then PASS", reds, cred(po4+len("USER a\r\nPASS "), 6))
	_, reds = s.cli([]byte("PASS\tTest#2\r\n"))
	wantReds(t, "FT a tab", reds, np(po4, 13))
	_, reds = s.cli([]byte("pass Test#3\r\n"))
	wantReds(t, "FT the line after one that is not placed", reds, cred(po4+5, 6))
}

// TestRedactSpentUnknownPrompt: the line that spent an unknown prompt clears
// it. After the reply, which is no level prompt (A5 does not apply), the next
// line is in step with nothing armed and is stored. It is the control of
// mutant "C1b the unknown prompt is not spent", which A5 hides from the rows
// whose reply ends in a level prompt.
func TestRedactSpentUnknownPrompt(t *testing.T) {
	s := newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.srv([]byte("\r\n="))
	_, reds := s.cli([]byte("ACC\r\n"))
	wantReds(t, "C1b, the access command", reds)
	s.srv([]byte("\r\nContrasena: ?"))
	out, reds := s.cli([]byte("Test#pw-1\r\n"))
	wantReds(t, "C1b, the line after the unknown prompt", reds, np(po4, 11))
	noneOf(t, "C1b, the line after the unknown prompt", out, "Test#pw-1")
	s.srv([]byte("\r\nWelcome\r\n"))
	_, reds = s.cli([]byte("ID\r\n"))
	wantReds(t, "C1b, the line after the reply", reds)
}

// TestRedactTelRuleHasData: A7. A segment is decoded from the client's decoder
// state only where it begins at the contiguous end; above a gap it starts at
// state 0, since the octets before it are not known. CR, LF and NUL are no
// data octet. The content path's rows (N1a to N1c) end incomplete by other
// ways as well, so this is the mutants' direct control.
func TestRedactTelRuleHasData(t *testing.T) {
	var tr telRule
	tr.cst = 1 // the last client octet read was IAC
	pay := []byte{0xFC, 0x18}
	if tr.hasData(pay, true) {
		t.Error("A7: FC 18 after an IAC at the contiguous end is a refusal, no data")
	}
	if !tr.hasData(pay, false) {
		t.Error("A7: FC 18 above a gap starts at state 0, where FC is data")
	}
	if tr.cst != 1 {
		t.Errorf("A7: hasData moved the decoder to %d", tr.cst)
	}
	tr.cst = 0
	for _, c := range []struct {
		pay  string
		want bool
	}{{"\r\n\x00", false}, {"\r\x00\n", false}, {"\r\nx", true}, {"\x00a", true}, {"\xff\xfb\x18", false}} {
		if got := tr.hasData([]byte(c.pay), true); got != c.want {
			t.Errorf("A7: hasData(%q) = %v, want %v", c.pay, got, c.want)
		}
	}
}

// TestRedactNulInSkippedLine: A9. A NUL in a line that is not placed is no
// letter and no control mark (the relay's NUL is padding): "I", NUL, "D" are
// the letters I and D and arm nothing, so the next line is stored. It is the
// control of the mutant that makes the NUL a mark, which the access-command
// row (AC, NUL, C) cannot tell from a letter.
func TestRedactNulInSkippedLine(t *testing.T) {
	s := newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.srv([]byte("\r\n="))
	_, reds := s.cli([]byte("ID\r\nI\x00D\r\n"))
	wantReds(t, "A9, a second line in the segment of the first", reds, np(po4, 9))
	s.srv([]byte("\r\nOK\r\n="))
	_, reds = s.cli([]byte("ID\r\n"))
	wantReds(t, "A9, the next line", reds)
}
