package frames

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// The fix round on #974 (D3's review 7752214814, D1's list): each test
// below fails at the head the review read, 7dd9c4ba, and the mutant steps
// of d4-sensor-holder-replay.yml ("S3b-2 B1 ..." and so on) keep it.
// Evidence class: desk, and CI-Linux and CI-Windows where they run.

// TestRedactTelnetLineEnds: B1. A username line ended by CR NUL, a bare CR,
// a bare LF or CR LF starts the next line, so the password line after it is
// the slot (RFC 854 and 1123: Enter is CR NUL in a client with no CR LF
// mode). The password line's own end, CR LF or CR NUL, is as it was.
func TestRedactTelnetLineEnds(t *testing.T) {
	for _, end := range []string{"\r\n", "\r\x00", "\r", "\n"} {
		for _, pwEnd := range []string{"\r\n", "\r\x00"} {
			what := fmt.Sprintf("a username line ended %q, a password line ended %q", end, pwEnd)
			s := newRsess(t, RedactConfig{}, 23)
			s.handshake()
			s.srv([]byte("login: "))
			_, reds := s.cli([]byte("Test#user" + end))
			wantReds(t, what+", the username line", reds)
			// A line after an earlier one is in step only after a device
			// line end (E6), so the prompt begins on a new line.
			s.srv([]byte("\r\nPassword: "))
			pl := "Test#pw-1" + pwEnd
			out, reds := s.cli([]byte(pl))
			if pwEnd == "\r\n" {
				wantReds(t, what, reds, cred(po4, len(pl)))
			} else {
				wantReds(t, what, reds, np(po4, len(pl)))
			}
			noneOf(t, what, out, "Test#pw-1")
		}
	}
}

// TestRedactTelnetTypedAhead: B3. A client line that starts with the
// client's ACK no higher than at the end of its previous line has read no
// server octet since, so it is typed ahead and is not placed: the whole
// frame is covered, whatever the prompt that follows. A line after any
// server reply is unaffected.
func TestRedactTelnetTypedAhead(t *testing.T) {
	// A pipelined login: both lines in one segment, the prompt after.
	s := newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.srv([]byte("login: "))
	burst := "Test#user\r\nTest#pw-2\r\n"
	out, reds := s.cli([]byte(burst))
	wantReds(t, "a pipelined login", reds, np(po4, len(burst)))
	noneOf(t, "a pipelined login", out, "Test#pw-2")
	s.srv([]byte("Password: "))
	s.srv([]byte("\r\n=>"))
	_, reds = s.cli([]byte("ID\r\n"))
	wantReds(t, "a line after the reply", reds)

	// Three lines, and the password the third.
	s = newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.srv([]byte("login: "))
	three := "a\r\nb\r\nTest#pw-3\r\n"
	out, reds = s.cli([]byte(three))
	wantReds(t, "three lines in one segment", reds, np(po4, len(three)))
	noneOf(t, "three lines in one segment", out, "Test#pw-3")

	// The second line in a segment of its own, with no octet read between.
	s = newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.srv([]byte("login: "))
	_, reds = s.cli([]byte("Test#user\r\n"))
	wantReds(t, "the first line", reds)
	out, reds = s.cli([]byte("Test#pw-4\r\n"))
	wantReds(t, "a line in a segment of its own", reds, np(po4, 11))
	noneOf(t, "a line in a segment of its own", out, "Test#pw-4")

	// A line sent right after a slot line, or after a line that was not
	// placed, with no reply read between, is typed ahead too: each ends the
	// line with the ACK it carried.
	s = login(t, RedactConfig{}, prompt)
	_, reds = s.cli([]byte("Test#pw-5\r\n"))
	wantReds(t, "the password line", reds, cred(po4, 11))
	_, reds = s.cli([]byte("ID\r\n"))
	wantReds(t, "a line right after the slot", reds, np(po4, 4))

	// The cost: an empty Enter twice with no reply between is covered; after
	// a reply it is not.
	s = newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.srv([]byte("\r\n="))
	_, reds = s.cli([]byte("\r\n"))
	wantReds(t, "the first Enter", reds)
	_, reds = s.cli([]byte("\r\n"))
	wantReds(t, "the second Enter, no reply read between", reds, np(po4, 2))
	s.srv([]byte("\r\n="))
	_, reds = s.cli([]byte("\r\n"))
	wantReds(t, "an Enter after a reply", reds)
}

// TestRedactPromptLineEnd: N1. A prompt followed by a line end is still the
// prompt: the last non-empty line is read, trailing CR, LF and spaces
// ignored. A banner that mentions a password and ends in a command prompt
// is not one.
func TestRedactPromptLineEnd(t *testing.T) {
	for _, p := range []string{"\r\nPassword:\r\n", "\r\nPassword: \r\n", "\r\nPassword:\r\n\r\n", "\r\nPassword:\n", "\r\nPassword: ?\r\n"} {
		s := login(t, RedactConfig{}, p)
		out, reds := s.cli([]byte("Test#pw-3\r\n"))
		wantReds(t, fmt.Sprintf("after the prompt %q", p), reds, cred(po4, 11))
		noneOf(t, fmt.Sprintf("after the prompt %q", p), out, "Test#pw-3")
	}
	s := login(t, RedactConfig{}, "\r\nLast password change: today\r\n=>")
	_, reds := s.cli([]byte("ID\r\n"))
	// After an access command a prompt the rule does not know covers the
	// next line (D3's section 3, row C3); a prompt it knows would too.
	wantReds(t, "after a banner that mentions a password", reds, np(po4, 4))
}

// TestRedactHTTPBodies: B2. No body length is trusted where it can be
// wrong. A server's body is never skipped, so the response after one that
// has a length and no body (a 304, the answer to a HEAD) is read from its
// first line. A client's body is skipped by its length only on a stream
// with no gap and no join, and not after a request with Expect: after
// any of them the rest of the direction is covered, and no later request
// line resumes the reading (a sender writes the body, so it could forge
// one).
func TestRedactHTTPBodies(t *testing.T) {
	s := newRsess(t, RedactConfig{}, 80)
	s.handshake()
	s.srv([]byte("HTTP/1.1 304 Not Modified\r\nContent-Length: 4096\r\n\r\n"))
	rsp := "HTTP/1.1 200 OK\r\nSet-Cookie: session=Z7#kx-w419\r\n\r\n"
	out, reds := s.srv([]byte(rsp))
	wantReds(t, "a response after one with a length and no body", reds, cred(po4+strings.Index(rsp, "Z7#kx-w419"), 10))
	noneOf(t, "a response after one with a length and no body", out, "Z7#kx-w419")

	// Octets lost inside a client's body: the frames after are covered, and
	// the request that follows is not read as body.
	s = newRsess(t, RedactConfig{}, 80)
	s.handshake()
	head := "POST /up HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: 60\r\n\r\n"
	s.cli([]byte(head + "aaaaa"))
	seq := s.k.cnx
	_, reds = s.cliAt(seq+40, s.k.snx, []byte("bbbb"))
	wantReds(t, "the frame after the lost octets", reds, np(po4, 4))
	next := "ccccccccccc" + "GET /y HTTP/1.1\r\nAuthorization: Basic Test#Zm9v\r\n\r\n"
	out, reds = s.cliAt(seq+44, s.k.snx, []byte(next))
	wantReds(t, "the request after a gap in a body", reds, np(po4, len(next)))
	noneOf(t, "the request after a gap in a body", out, "Test#Zm9v")

	// A request with Expect that was answered before its body.
	s = newRsess(t, RedactConfig{}, 80)
	s.handshake()
	s.cli([]byte("POST /up HTTP/1.1\r\nExpect: 100-continue\r\nContent-Type: text/plain\r\nContent-Length: 50\r\n\r\n"))
	req := "GET /y HTTP/1.1\r\nAuthorization: Basic Test#Zm9v\r\n\r\n"
	out, reds = s.cli([]byte(req))
	wantReds(t, "the request after one with Expect", reds, np(po4, len(req)))
	noneOf(t, "the request after one with Expect", out, "Test#Zm9v")

	// A form whose length is not a number: no length is trusted, and the rest
	// of the direction is covered, the request after it included.
	s = newRsess(t, RedactConfig{}, 80)
	s.handshake()
	s.cli([]byte("POST /l HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: x\r\n\r\n"))
	req = "GET /y HTTP/1.1\r\nAuthorization: Basic Test#Zm9v\r\n\r\n"
	out, reds = s.cli([]byte(req))
	wantReds(t, "the request after a form of unknown length", reds, np(po4, len(req)))
	noneOf(t, "the request after a form of unknown length", out, "Test#Zm9v")

	// A stream joined midstream.
	s = newRsess(t, RedactConfig{}, 80)
	first := "GET / HTTP/1.1\r\nHost: x\r\n\r\n"
	_, reds = s.cli([]byte(first))
	wantReds(t, "the first frame of a midstream join", reds, np(po4, len(first)))
	req = "GET /b HTTP/1.1\r\nCookie: session=Test#c3\r\n\r\n"
	out, reds = s.cli([]byte(req))
	wantReds(t, "the request after a midstream join", reds, np(po4, len(req)))
	noneOf(t, "the request after a midstream join", out, "Test#c3")
}

// TestRedactHTTPAuthSchemes: N2. The value of Authorization is covered
// after its scheme, whatever the scheme, and the scheme stays; a value of
// one token has no scheme to keep and is not placed.
func TestRedactHTTPAuthSchemes(t *testing.T) {
	for _, c := range []struct{ name, scheme, cred string }{
		{"Authorization", "Bearer", "Test#tok-1"},
		{"Authorization", "Digest", `username="a", response="Test#resp"`},
		{"Authorization", "NTLM", "Test#TlRMTVNT"},
		{"Authorization", "Negotiate", "Test#YII"},
		{"Authorization", "Token", "Test#xyz"},
		{"Authorization", "basic", "Test#Zm9v"},
		{"Proxy-Authorization", "Bearer", "Test#tok-2"},
	} {
		s := newRsess(t, RedactConfig{}, 80)
		s.handshake()
		req := "GET / HTTP/1.1\r\n" + c.name + ": " + c.scheme + " " + c.cred + "\r\n\r\n"
		out, reds := s.cli([]byte(req))
		what := c.name + " " + c.scheme
		wantReds(t, what, reds, cred(po4+strings.Index(req, c.cred), len(c.cred)))
		noneOf(t, what, out, "Test#")
	}
	s := newRsess(t, RedactConfig{}, 80)
	s.handshake()
	req := "GET / HTTP/1.1\r\nAuthorization: Test#tok-3\r\n\r\n"
	out, reds := s.cli([]byte(req))
	wantReds(t, "a value of one token", reds, np(po4, len(req)))
	noneOf(t, "a value of one token", out, "Test#tok-3")
}

// TestRedactHTTPSessionFaults is TestRedactSessionFaults' twin for plain
// HTTP (B2): a body in front of one Authorization and one Set-Cookie, the
// request cut by a lost segment, a response with a length and no body, and
// every combination of one fault on each of the six segments: dropped,
// sent twice, cut in two (at three places), and read after the segment
// that follows it. No part of the token may survive in any frame.
func TestRedactHTTPSessionFaults(t *testing.T) {
	var cur []byte
	defer func() {
		if t.Failed() {
			t.Logf("the ops that failed, as fuzzRedactHTTP reads them: %v", cur)
		}
	}()
	faults := [...]byte{0, 1, 2, 3, 4}
	for _, cut := range []byte{0, 20, 40} {
		for n := 0; n < 5*5*5*5*5*5; n++ {
			var ops []byte
			for i, x := 0, n; i < 6; i++ {
				f := faults[x%5]
				x /= 5
				ops = append(ops, f)
				if f == 3 {
					ops = append(ops, cut)
				}
			}
			cur = ops
			fuzzRedactHTTP(t, ops)
		}
	}
}

// TestRedactTelnetAfterAcc: a line after an access command is covered while
// the stage has read no server data since, even when its ACK is higher than
// the command's (the command was read late, or the client read octets this
// stage read before it): the ACK rule alone does not place it.
func TestRedactTelnetAfterAcc(t *testing.T) {
	s := newRsess(t, RedactConfig{}, 23)
	s.handshake()
	start := s.k.snx
	s.srv([]byte("\r\nTERMINAL SERVER\r\n="))
	_, reds := s.cliAt(s.k.cnx, start, []byte("ACC\r\n"))
	// Its ACK is below the banner's end: not in step, not placed (C1).
	wantReds(t, "the access command", reds, np(po4, 5))
	out, reds := s.cliAt(s.k.cnx+5, s.k.snx, []byte("Test#pw-6\r\n"))
	wantReds(t, "the line after it, with a higher ACK", reds, np(po4, 11))
	noneOf(t, "the line after it, with a higher ACK", out, "Test#pw-6")
}

// TestRedactTelnetAfterSkipped: B3. A line the stage skipped still ends a
// line, with its ACK: the line sent next with that ACK, no octet of the
// server read since, is typed ahead (a PAS line with an argument is skipped
// whole, and its ACK is above the line before it).
func TestRedactTelnetAfterSkipped(t *testing.T) {
	s := newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.srv([]byte("\r\nTERMINAL SERVER\r\n="))
	s.cli([]byte("ACC\r\n"))
	s.srv([]byte("\r\nBanner\r\n="))
	_, reds := s.cli([]byte("PAS x\r\n"))
	wantReds(t, "a PAS line with an argument", reds, np(po4, 7))
	_, reds = s.cli([]byte("ID\r\n"))
	wantReds(t, "the line after it, no octet of the server read between", reds, np(po4, 4))
}

// TestRedactTelnetBareLFSkipped: a line that was not placed ends at its CR
// LF, not at a bare LF inside it. The octets that follow the bare LF, read
// in a later segment that has read the prompt, are the rest of that line:
// covered whole, not a line of their own that would take the prompt's slot.
func TestRedactTelnetBareLFSkipped(t *testing.T) {
	s := newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.srv([]byte("\r\nTERMINAL SERVER\r\n="))
	s.cli([]byte("ACC\r\n"))
	before := s.k.snx
	s.srv([]byte(prompt))
	seq := s.k.cnx
	_, reds := s.cliAt(seq, before, []byte("x\n"))
	wantReds(t, "a line typed before the prompt was read, with a bare LF", reds, np(po4, 2))
	s.k.cnx += 2
	out, reds := s.cli([]byte("Test#pw-g\r\n"))
	// A bare LF ends a line (D3's version 2, row E), and the end clears the
	// device line end that was read before it (dle), so the line after it is
	// not in step even though it has read the prompt: covered whole, which
	// is safe (D3's section 2, C1).
	wantReds(t, "the line after it, in a segment that has read the prompt", reds, np(po4, 11))
	noneOf(t, "the line after it", out, "Test#pw-g")
}

// TestRedactTelnetUnfilledPrompt: D3's B-1 on #974. A prompt that the
// server's next octets disarm before any line fills it leaves pendEnd,
// where the disarming octet ends. A client line that starts with an ACK
// below it has not read the reply and is covered as not placed, after the
// window case, so a line inside the prompt's window is still placed with its
// echo cover. The rule is one-sided, with no lower bound: a second prompt, a
// reply that arms again, and a client that read the prompt's text and not
// what followed it are all caught. A line that has read the reply is
// unaffected. Each not-placed row fails at 8dc11c13, where the line is
// stored in the frame.
func TestRedactTelnetUnfilledPrompt(t *testing.T) {
	const pw = "Test#pw-l\r\n"
	const reply = "\r\nLevel 1\r\n=>"
	late := func(what string, s *rsess, seq, ack uint32, want Redaction) {
		t.Helper()
		out, reds := s.cliAt(seq, ack, []byte(pw))
		wantReds(t, what, reds, want)
		noneOf(t, what, out, "Test#pw-l")
	}

	// The window case comes first: the line that has read exactly the prompt
	// is the slot, and a client that read all but the last octet of the
	// octet before the disarming one is inside the window too.
	s := login(t, RedactConfig{}, prompt)
	seq, end := s.k.cnx, s.k.snx
	s.srv([]byte(reply))
	// Form B: the reply was read first, so the line's ACK is below the device
	// octets read and it is not in step (D3's section 3, row C1).
	late("the ACK is the prompt's end", s, seq, end, np(po4, 11))

	s = login(t, RedactConfig{}, prompt)
	seq, end = s.k.cnx, s.k.snx
	s.srv([]byte(reply))
	late("the ACK is one below the prompt's end", s, seq, end-1, np(po4, 11))

	s = login(t, RedactConfig{}, prompt)
	seq, end = s.k.cnx, s.k.snx
	s.srv([]byte("\r\n="))
	ended := s.k.snx
	s.srv([]byte(">"))
	late("the ACK is the last line end of the window", s, seq, ended-1, np(po4, 11))

	// Spaces after the prompt, the reply in two segments.
	for _, c := range []struct {
		what string
		back uint32
		want Redaction
	}{{"one space unread", 1, np(po4, 11)}, {"the spaces read", 0, np(po4, 11)}} {
		s = login(t, RedactConfig{}, "\r\nPassword:")
		s.srv([]byte("  "))
		seq, end = s.k.cnx, s.k.snx
		s.srv([]byte("\r\nLev"))
		s.srv([]byte("el 1\r\n=>"))
		late("spaces after the prompt, the reply in two segments, "+c.what, s, seq, end-c.back, c.want)
	}

	// Two prompts left unfilled: the late line of the first, and a line that
	// read the first reply and not the second prompt.
	for _, c := range []struct {
		what  string
		first bool
	}{{"the late line of the first", true}, {"a line that read the first reply", false}} {
		s = login(t, RedactConfig{}, prompt)
		seq, end = s.k.cnx, s.k.snx
		s.srv([]byte("\r\nBad\r\n"))
		read := s.k.snx
		s.srv([]byte(prompt))
		s.srv([]byte("\r\n=>"))
		ack := read
		if c.first {
			ack = end
		}
		late("two unfilled prompts, "+c.what, s, seq, ack, np(po4, 11))
	}

	// A reply that arms again.
	s = login(t, RedactConfig{}, prompt)
	seq, end = s.k.cnx, s.k.snx
	s.srv([]byte("\r\nPassword accepted\r\n=>"))
	late("a reply that arms again", s, seq, end, np(po4, 11))

	// The sequence numbers wrap: the prompt's end is 0xFFFFFFFF, and the
	// octet that ends it lies past the wrap.
	k := newConn(nodePort, netip.AddrPortFrom(relayA, 23), 1000, 0xFFFFFFDD)
	s = &rsess{t: t, r: NewRedactor(RedactConfig{}), k: k}
	s.handshake()
	s.srv([]byte("\r\nTERMINAL SERVER\r\n="))
	s.cli([]byte("ACC\r\n"))
	s.srv([]byte(prompt))
	seq, end = s.k.cnx, s.k.snx
	if end != 0xFFFFFFFF {
		t.Fatalf("the prompt ends at %#x, the test means 0xFFFFFFFF", end)
	}
	s.srv([]byte(reply))
	late("the sequence numbers wrap, one below the prompt's end", s, seq, end-1, np(po4, 11))

	// The controls: a line that has read the reply is not covered, down to
	// the octet that ended the prompt, where the ACK equals pendEnd.
	s = login(t, RedactConfig{}, prompt)
	s.srv([]byte("\r\n=>"))
	_, reds := s.cli([]byte("ID\r\n"))
	wantReds(t, "a line after the reply", reds, np(po4, 4)) // a prompt the rule did not know (E3)

	s = login(t, RedactConfig{}, prompt)
	seq = s.k.cnx
	s.srv([]byte("\r\n="))
	ended = s.k.snx
	s.srv([]byte(">"))
	_, reds = s.cliAt(seq, ended, []byte("ID\r\n"))
	wantReds(t, "an ACK equal to the end of the octet that ended the prompt", reds, np(po4, 4))

	// D1's order (7757416543): a line that has read the reply, then the late
	// password line: the first sets the ACK the typed-ahead rule compares
	// with, so the late line is covered still.
	s = login(t, RedactConfig{}, prompt)
	seq, end = s.k.cnx, s.k.snx
	s.srv([]byte("\r\n=>"))
	_, reds = s.cliAt(seq, s.k.snx, []byte("EVIL\r\n"))
	wantReds(t, "a line that has read the reply", reds, np(po4, 6))
	late("then the late password line", s, seq+6, end, np(po4, 11))
}
