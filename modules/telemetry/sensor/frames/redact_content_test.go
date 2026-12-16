package frames

import (
	"strings"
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
		s.banner()
		s.line([]byte("ACC\r\n"))
		s.dev([]byte(p))
		s.secret([]byte("Test#pw-1\r\n"))
		s.dev([]byte("\r\nLevel 1\r\n=>"))
		s.line([]byte("ID\r\n"))
		if v := s.verdict(s.close()); v != "match" {
			t.Errorf("after the prompt %q: %s, want match", p, v)
		}
	}
	// An access command whose reply is no prompt the rule knows: the next
	// line may be the password the relay asked for in words the rule does not
	// read, so it is not placed and the content is incomplete (D3's section
	// 3, row C3, and D6's E3 on #974): unjudged, never a false match.
	k := newConn(nodePort, relay, 1000, 7000)
	o := newOStageWith(t, cfg)
	s := &tsess{o: o, k: k, us: k.handshake(o, 0)}
	s.banner()
	s.line([]byte("ACC\r\n"))
	s.dev([]byte("\r\n=>"))
	s.line([]byte("ID\r\n"))
	if v := s.verdict(s.close()); v != "unjudged" {
		t.Errorf("after a command prompt: %s, want unjudged", v)
	}
	// The same prompts, the password line read after the relay's reply (two
	// capture interfaces read in either order), carrying the ACK of the
	// prompt's text: the line is not left to the stage's hash, and the run
	// reads unjudged, never comparison (D3's B-1 on #974).
	for _, p := range []string{"\r\nPassword: ?", "\r\nPasscode: ", "\r\nNew PW: ?", "\r\nENTER PWD>", "\r\nEnter the password: ", "\r\nContrasena: ",
		long, "\r\nPassword:\r\n", "\r\nPassword: \r\n\r\n", "\r\nPassword:\n"} {
		k := newConn(nodePort, relay, 1000, 7000)
		o := newOStageWith(t, cfg)
		s := &tsess{o: o, k: k, us: k.handshake(o, 0)}
		s.banner()
		s.line([]byte("ACC\r\n"))
		s.dev([]byte(p))
		text := s.k.snx - uint32(len(p)-len(strings.TrimRight(p, "\r\n")))
		s.dev([]byte("\r\nLevel 1\r\n=>"))
		s.lateSecret(text, []byte("Test#pw-1\r\n"))
		rs := s.close()
		if v := s.verdict(rs); v != "unjudged" || rs[len(rs)-1].Flags&pipe3.FlagContentIncomplete == 0 {
			t.Errorf("after the prompt %q, the password line read after the reply: %s, flags %#x, want unjudged and content incomplete", p, v, rs[len(rs)-1].Flags)
		}
	}
}

// lateSecret sends the node's password line carrying ack, an octet of the
// relay's stream: the line a capture reads after the relay's reply.
func (s *tsess) lateSecret(ack uint32, pw []byte) {
	s.put(tcpSeg(s.k.c, s.k.s, s.k.cnx, ack, tcpACK|0x08, pw))
	s.k.cnx += uint32(len(pw))
}

// newSessAt is newSess with the relay's first sequence number sisn.
func newSessAt(t *testing.T, sisn uint32) *tsess {
	o := newOStage(t, ovlConfig())
	k := newConn(nodePort, relay, 1000, sisn)
	s := &tsess{o: o, k: k, us: k.handshake(o, 0)}
	s.banner()
	return s
}

// TestContentLateLine: D3's B-1 on #974 (CH-73 section 3.4 item 8). A
// prompt that the relay's next octets disarm before any line fills it
// leaves pendEnd, where the disarming octet ends. A client line that starts
// with an ACK below it has not read the reply, so it may answer the prompt,
// and a capture reads it after the reply only by the order it read them in:
// the content is incomplete, whatever the line, and no digest is sent. The
// rule is one-sided, with no lower bound, so a second prompt, a reply that
// arms again, and a client that read the prompt's text and not what
// followed it are all caught. A line that has read the reply (an ACK at or
// above pendEnd) is no such line. Each late row fails at 8dc11c13, where the
// line is in the stage's hash.
func TestContentLateLine(t *testing.T) {
	const reply = "\r\n=>"
	late := func(name string, sisn uint32, play func(s *tsess) uint32) {
		t.Helper()
		slotUnplaced(t, name, func(_ *tsess, pw []byte) []pipe3.Record {
			s := newSessAt(t, sisn)
			ack := play(s)
			s.lateSecret(ack, pw)
			return s.close()
		})
	}
	acc := func(s *tsess) { s.line([]byte("ACC\r\n")) }

	late("the ACK is the prompt's end", 7000, func(s *tsess) uint32 {
		acc(s)
		s.prompt()
		end := s.k.snx
		s.dev([]byte(reply))
		return end
	})
	late("the ACK is one below the prompt's end", 7000, func(s *tsess) uint32 {
		acc(s)
		s.prompt()
		end := s.k.snx
		s.dev([]byte(reply))
		return end - 1
	})
	late("spaces after the prompt, the reply in two segments, one space unread", 7000, func(s *tsess) uint32 {
		acc(s)
		s.dev([]byte("\r\nPassword:"))
		s.dev([]byte("  "))
		end := s.k.snx
		s.dev([]byte("\r\nLev"))
		s.dev([]byte("el 1\r\n=>"))
		return end - 1
	})
	late("spaces after the prompt, the reply in two segments, the ACK the spaces' end", 7000, func(s *tsess) uint32 {
		acc(s)
		s.dev([]byte("\r\nPassword:"))
		s.dev([]byte("  "))
		end := s.k.snx
		s.dev([]byte("\r\nLev"))
		s.dev([]byte("el 1\r\n=>"))
		return end
	})
	late("two unfilled prompts, the late line of the first", 7000, func(s *tsess) uint32 {
		acc(s)
		s.prompt()
		end := s.k.snx
		s.dev([]byte("\r\nBad\r\n"))
		s.prompt()
		s.dev([]byte(reply))
		return end
	})
	late("two unfilled prompts, a line that read the first reply", 7000, func(s *tsess) uint32 {
		acc(s)
		s.prompt()
		s.dev([]byte("\r\nBad\r\n"))
		read := s.k.snx
		s.prompt()
		s.dev([]byte(reply))
		return read
	})
	late("a reply that arms again", 7000, func(s *tsess) uint32 {
		acc(s)
		s.prompt()
		end := s.k.snx
		s.dev([]byte("\r\nPassword accepted\r\n=>"))
		return end
	})
	late("the ACK is one below the end of the octet that ended the prompt", 7000, func(s *tsess) uint32 {
		acc(s)
		s.prompt()
		s.dev([]byte("\r\n="))
		ended := s.k.snx
		s.dev([]byte(">"))
		return ended - 1
	})
	// The prompt's end is 0xFFFFFFFF and the octet that ends it lies past the
	// wrap: the line's ACK is the larger number and the earlier octet.
	late("the sequence numbers wrap between the prompt and the reply", 0xFFFFFFF1, func(s *tsess) uint32 {
		acc(s)
		s.prompt()
		end := s.k.snx
		s.dev([]byte(reply))
		return end
	})
	// D1's order (7757416543): a line that has read the reply is read first,
	// and the late password line after it. It sets the ACK that the
	// typed-ahead rule compares with, so the late line is still flagged.
	late("a line that has read the reply, then the late password line", 7000, func(s *tsess) uint32 {
		acc(s)
		s.prompt()
		end := s.k.snx
		s.dev([]byte(reply))
		s.put(s.seg(s.k.cnx, tcpACK|0x08, []byte("EVIL\r\n")))
		s.k.cnx += 6
		return end
	})

	// A line sent after the reply was read, though it is no late line, is read
	// after an access command whose prompt was disarmed with no line filling
	// it: the rule cannot tell it from a prompt it did not know (E3), so it
	// is unjudged.
	for _, c := range []struct {
		name string
		play func(s *tsess)
	}{
		{"a line after the reply", func(s *tsess) {
			acc(s)
			s.prompt()
			s.dev([]byte(reply))
			s.line([]byte("ID\r\n"))
		}},
		{"an ACK equal to the end of the octet that ended the prompt", func(s *tsess) {
			acc(s)
			s.prompt()
			s.dev([]byte("\r\n="))
			ended := s.k.snx
			s.dev([]byte(">"))
			s.coll = append(s.coll, "ID\r\n"...)
			s.put(tcpSeg(s.k.c, s.k.s, s.k.cnx, ended, tcpACK|0x08, []byte("ID\r\n")))
			s.k.cnx += 4
		}},
		{"two unfilled prompts, a line that read both replies", func(s *tsess) {
			acc(s)
			s.prompt()
			s.dev([]byte("\r\nBad\r\n"))
			s.prompt()
			s.dev([]byte(reply))
			s.line([]byte("ID\r\n"))
		}},
		{"a reply that arms again, a line that read it", func(s *tsess) {
			acc(s)
			s.prompt()
			s.dev([]byte("\r\nPassword accepted\r\n=>"))
			s.line([]byte("ID\r\n"))
		}},
	} {
		s := newSess(t)
		c.play(s)
		if v := s.verdict(s.close()); v != "unjudged" {
			t.Errorf("%s: %s, want unjudged", c.name, v)
		}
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
	// which a capture reads first: the password line is not in step (C1),
	// so it is not placed and the run reads unjudged.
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
	if v := s.verdict(s.close()); v != "unjudged" {
		t.Errorf("a node that read the prompt's text and not its line end: %s, want unjudged (its ACK is below the device octets read, so it is not in step)", v)
	}

	// A prompt that arms inside a line that is open, with no octet of the
	// client after it: the octet already stored may be the start of the
	// password (B3b), so the digest is incomplete at the close, and not only
	// when a later client octet is hashed (X).
	s = newSess(t)
	s.line([]byte("T"))
	s.dev([]byte("Password: "))
	if v := s.verdict(s.close()); v != "unjudged" {
		t.Errorf("a prompt that arms inside an open line, nothing after: %s, want unjudged", v)
	}
}
