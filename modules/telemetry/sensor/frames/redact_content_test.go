package frames

import (
	"testing"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// TestContentSharedPrompt: the digest places the Telnet slot with the
// redactor's rule (slot.go, CH-74: it skips exactly the redacted range), so
// after a prompt other than the SEL's "Password: ?" the password line is
// left out of the hash too, and the verdict reads match. A digest that hashed
// it would put the password in a value that crosses the link, where it can be
// guessed offline. The configured prompts reach the content path as they
// reach the redactor.
func TestContentSharedPrompt(t *testing.T) {
	cfg := Config{Slots: []Slot{{1, "single"}}, PRPWindowMS: DefaultPRPWindow, PRPEntries: DefaultPRPEntries,
		Overlap: ovlConfig(), Redaction: RedactConfig{Prompts: []string{"contrasena"}}}
	// The long prompt holds "password" 10 octets in and runs 82 octets: a
	// window of 64 loses it before the line ends (D3's B4 on #974). A prompt
	// followed by a line end is still the prompt (D3's N1).
	long := "\r\nEnter the password for the administrator account on this relay, then press enter: "
	for _, p := range []string{"\r\nPassword: ?", "\r\nPasscode: ", "\r\nNew PW: ?", "\r\nENTER PWD>", "\r\nEnter the password: ", "\r\nContrasena: ",
		long, "\r\nPassword:\r\n", "\r\nPassword: \r\n\r\n", "\r\nPassword:\n"} {
		k := newConn(nodePort, relay, 1000, 7000)
		o := newOStageWith(t, cfg)
		s := &tsess{o: o, k: k, us: k.handshake(o, 0)}
		s.line([]byte("ACC\r\n"))
		s.dev([]byte(p))
		s.secret([]byte("Test#pw-1\r\n"))
		s.dev([]byte("\r\nLevel 1\r\n=>"))
		s.line([]byte("ID\r\n"))
		if v := s.verdict(s.close()); v != "match" {
			t.Errorf("after the prompt %q: %s, want match", p, v)
		}
	}
	// No prompt, no slot: the line is in the collector's hash and in the
	// stage's, and the collector sent no secret, so they match.
	k := newConn(nodePort, relay, 1000, 7000)
	o := newOStageWith(t, cfg)
	s := &tsess{o: o, k: k, us: k.handshake(o, 0)}
	s.line([]byte("ACC\r\n"))
	s.dev([]byte("\r\n=>"))
	s.line([]byte("ID\r\n"))
	if v := s.verdict(s.close()); v != "match" {
		t.Errorf("after a command prompt: %s, want match", v)
	}
}

// TestContentTypedAhead: B3 (D3's review of #974; CH-73 section 3.4 item 8).
// A to-device line that starts with the node's ACK no higher than at the
// end of its previous line has read no octet of the relay since, so it is
// typed ahead and is not placed: the content is incomplete, never just left
// out of the digest. An injected command sent straight after the node's own
// line would otherwise leave the digest as the collector's, and read match.
func TestContentTypedAhead(t *testing.T) {
	incomplete := func(rs []pipe3.Record) bool {
		return rs[len(rs)-1].Flags&pipe3.FlagContentIncomplete != 0
	}
	// The collector's own session reads each reply before it sends a line:
	// match.
	s := newSess(t)
	s.dev([]byte("\r\n="))
	s.line([]byte("ID\r\n"))
	s.dev([]byte("\r\nFID\r\n="))
	s.line([]byte("SER\r\n"))
	s.dev([]byte("\r\n="))
	s.line([]byte("QUI\r\n"))
	rs := s.close()
	if v := s.verdict(rs); v != "match" {
		t.Errorf("lines each sent after a reply: %s, want match", v)
	}

	// The injection: a line sent straight after the node's own, with no
	// octet read from the relay between, which the collector never sent.
	s = newSess(t)
	s.dev([]byte("\r\n="))
	s.line([]byte("ID\r\n"))
	s.dev([]byte("\r\nFID\r\n="))
	s.line([]byte("SER\r\n"))
	s.put(s.seg(s.k.cnx, tcpACK|0x08, []byte("EVIL\r\n")))
	s.k.cnx += 6
	s.dev([]byte("\r\n="))
	s.line([]byte("QUI\r\n"))
	rs = s.close()
	if v := s.verdict(rs); v != "unjudged" || !incomplete(rs) {
		t.Errorf("a line injected straight after the node's: %s, flags %#x, want unjudged and content incomplete (read as a credential and left out, it reads match)", v, rs[len(rs)-1].Flags)
	}

	// Two lines in one segment: the second is typed ahead, the D3 input
	// (a pipelined login).
	s = newSess(t)
	s.dev([]byte("login: "))
	s.line([]byte("Test#user\r\nTest#pw-2\r\n"))
	s.dev([]byte("Password: "))
	rs = s.close()
	if !incomplete(rs) {
		t.Errorf("a pipelined login: flags %#x, want content incomplete (the password line is in the hash otherwise)", rs[len(rs)-1].Flags)
	}

	// The same, the lines ended by a bare CR and by CR NUL: a CR ends a line.
	for _, end := range []string{"\r\x00", "\r"} {
		s = newSess(t)
		s.dev([]byte("\r\n="))
		s.line([]byte("ID" + end))
		s.dev([]byte("\r\nFID\r\n="))
		s.line([]byte("SER" + end))
		s.put(s.seg(s.k.cnx, tcpACK|0x08, []byte("EVIL"+end)))
		s.k.cnx += uint32(4 + len(end))
		rs = s.close()
		if !incomplete(rs) {
			t.Errorf("a line ended %q injected straight after the node's: flags %#x, want content incomplete", end, rs[len(rs)-1].Flags)
		}
	}

	// A line held above a gap keeps its own ACK: the injected line is read
	// first, with the ACK it carried, and the segment that fills the gap
	// carries a higher one (a resend after the relay's reply).
	s = newSess(t)
	s.dev([]byte("\r\n="))
	s.coll = append(s.coll, "ID\r\n"...)
	at := s.k.cnx
	s.put(s.seg(at, tcpACK|0x08, []byte("ID\r")))
	s.put(s.seg(at+4, tcpACK|0x08, []byte("EVIL\r\n")))
	s.dev([]byte("\r\n="))
	s.put(s.seg(at+3, tcpACK|0x08, []byte("\n")))
	s.k.cnx = at + 10
	rs = s.close()
	if !incomplete(rs) {
		t.Errorf("a line injected above a gap, the gap filled with a higher ACK: flags %#x, want content incomplete", rs[len(rs)-1].Flags)
	}

	// A slot line whose ACK is above the previous line's but below the
	// prompt's end: the node had read the banner and not the prompt.
	s = newSess(t)
	s.line([]byte("ACC\r\n"))
	s.dev([]byte("\r\nBanner\r\n"))
	read := s.k.snx
	s.dev([]byte("\r\nPassword: ?"))
	pw := []byte("Test#pw-3\r\n")
	s.put(tcpSeg(s.k.c, s.k.s, s.k.cnx, read, tcpACK|0x08, pw))
	s.k.cnx += uint32(len(pw))
	rs = s.close()
	if !incomplete(rs) {
		t.Errorf("a password line sent before the prompt was read: flags %#x, want content incomplete", rs[len(rs)-1].Flags)
	}

	// A node that read the prompt's text and not the line end after it,
	// which a capture reads first: the line end may begin the reply, so the
	// prompt's end is its text, and the run still reads match.
	s = newSess(t)
	s.line([]byte("ACC\r\n"))
	s.dev([]byte("\r\nPassword: ?"))
	text := s.k.snx
	s.dev([]byte("\r\n"))
	pw = []byte("Test#pw-4\r\n")
	s.put(tcpSeg(s.k.c, s.k.s, s.k.cnx, text, tcpACK|0x08, pw))
	s.k.cnx += uint32(len(pw))
	s.dev([]byte("Level 1\r\n=>"))
	s.line([]byte("ID\r\n"))
	if v := s.verdict(s.close()); v != "match" {
		t.Errorf("a node that read the prompt's text and not its line end: %s, want match", v)
	}
}
