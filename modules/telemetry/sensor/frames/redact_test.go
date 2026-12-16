package frames

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The redactor's tests (brief P4-4-SB-S3b-23, deliverable 1; D1's ruling
// 7321228210 Q2 to Q4 on #891). Each runs on any OS, on frame time given
// by the test. Evidence class: desk, and CI-Linux and CI-Windows where
// they run; the GT-PCAP cases are simulated (redact_secret_test.go).

// rsess is a redactor with one TCP connection, the node's end the client.
type rsess struct {
	t  *testing.T
	r  *Redactor
	k  *conn
	ns int64
}

func newRsess(t *testing.T, cfg RedactConfig, port uint16) *rsess {
	t.Helper()
	k := newConn(nodePort, netip.AddrPortFrom(relayA, port), 1000, 7000)
	return &rsess{t: t, r: NewRedactor(cfg), k: k}
}

// do redacts one frame, a millisecond after the last, and returns copies of
// the octets and the redactions.
func (s *rsess) do(f []byte) ([]byte, []Redaction) {
	s.ns += 1_000_000
	out, reds := s.r.Frame(f, len(f), s.ns)
	return bytes.Clone(out), slices.Clone(reds)
}

func (s *rsess) handshake() {
	s.do(s.k.syn())
	s.do(s.k.synAck())
	s.do(s.k.ack())
}

// cli sends pl from the client at its next sequence number, acknowledging
// every server octet sent so far.
func (s *rsess) cli(pl []byte) ([]byte, []Redaction) {
	f := tcpSeg(s.k.c, s.k.s, s.k.cnx, s.k.snx, tcpACK|0x08, pl)
	s.k.cnx += uint32(len(pl))
	return s.do(f)
}

// cliAt sends pl from the client at sequence number seq with this ACK.
func (s *rsess) cliAt(seq, ack uint32, pl []byte) ([]byte, []Redaction) {
	return s.do(tcpSeg(s.k.c, s.k.s, seq, ack, tcpACK|0x08, pl))
}

// srv sends pl from the server.
func (s *rsess) srv(pl []byte) ([]byte, []Redaction) {
	f := tcpSeg(s.k.s, s.k.c, s.k.snx, s.k.cnx, tcpACK|0x08, pl)
	s.k.snx += uint32(len(pl))
	return s.do(f)
}

// The payload of a frame from tcpSeg over IPv4 starts at octet 54.
const po4 = 54

func cred(off, n int) Redaction { return Redaction{Offset: off, Length: n, Reason: ReasonCredential} }
func np(off, n int) Redaction   { return Redaction{Offset: off, Length: n, Reason: ReasonNotPlaced} }

func wantReds(t *testing.T, what string, got []Redaction, want ...Redaction) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: redactions %v, want %v", what, got, want)
	}
}

// noneOf fails when out holds any run of 4 octets of secret (a secret is
// leaked in part when a part this long survives).
func noneOf(t *testing.T, what string, out []byte, secret string) {
	t.Helper()
	for i := 0; i+4 <= len(secret); i++ {
		if bytes.Contains(out, []byte(secret[i:i+4])) {
			t.Errorf("%s: %q of the secret survives in the output", what, secret[i:i+4])
			return
		}
	}
}

// login opens a Telnet session to the prompt.
func login(t *testing.T, cfg RedactConfig, prompt string) *rsess {
	s := newRsess(t, cfg, 23)
	s.handshake()
	s.srv([]byte("\r\nTERMINAL SERVER\r\n="))
	s.cli([]byte("ACC\r\n"))
	s.srv([]byte(prompt))
	return s
}

const prompt = "\r\nPassword: ?"

// TestRedactTelnetPlaced: the slot is the line after the prompt, through CR
// LF (CH-74 (i)), and no other line; commands before the first data octet
// are outside it (CH-74 (ii)); the three prompt forms, a configured one and
// each in any case place it (Q3).
func TestRedactTelnetPlaced(t *testing.T) {
	s := newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.srv([]byte("\r\nTERMINAL SERVER\r\n="))
	_, reds := s.cli([]byte("ACC\r\n"))
	wantReds(t, "the access command", reds)
	s.srv([]byte(prompt))
	out, reds := s.cli([]byte("Test#pw-1\r\n"))
	wantReds(t, "the password line", reds, cred(po4, 11))
	noneOf(t, "the password line", out, "Test#pw-1")
	if !bytes.Equal(out[po4:po4+11], bytes.Repeat([]byte{0x2A}, 11)) || !bytes.Equal(out[:po4], tcpSeg(s.k.c, s.k.s, s.k.cnx-11, s.k.snx, tcpACK|0x08, []byte("Test#pw-1\r\n"))[:po4]) {
		t.Errorf("the password line: the octets are not the frame with 11 octets of 0x2A at 54")
	}
	s.srv([]byte("\r\n751 Date\r\nLevel 1\r\n=>"))
	_, reds = s.cli([]byte("QUI\r\n"))
	wantReds(t, "the line after the reply", reds)

	// Commands before the first data octet are outside the slot.
	naws := []byte{255, 250, 31, 0, 80, 0, 24, 255, 240}
	s = login(t, RedactConfig{}, prompt)
	_, reds = s.cli(append(slices.Clone(naws), "Test#pw-2\r\n"...))
	// A client octet inside a subnegotiation is not placed (E9): the frame
	// is covered whole, the line in it included.
	wantReds(t, "a window-size subnegotiation before the line", reds, np(po4, len(naws)+11))

	// The prompt forms.
	for _, p := range []string{"\r\nPasscode: ", "\r\nNew PW: ?", "\r\nOld Password:   ?", "\r\nENTER PWD>", "\r\nContrasena:",
		"\r\nEnter the password for the administrator account on this relay, then press enter: "} {
		cfg := RedactConfig{Prompts: []string{"contrasena"}}
		s = login(t, cfg, p)
		_, reds = s.cli([]byte("Test#pw-3\r\n"))
		wantReds(t, fmt.Sprintf("prompt %q", p), reds, cred(po4, 11))
	}
	// A line that is not a prompt arms nothing: a lone "pw" in a word, and
	// the last line the command prompt. After an access command the rule
	// does not know what the relay asks, so the next line is not placed
	// (D3's section 3, row C3; D6's E3 on #974).
	for _, p := range []string{"\r\nspwx: ", "\r\n=>"} {
		s = login(t, RedactConfig{}, p)
		_, reds = s.cli([]byte("ID\r\n"))
		wantReds(t, fmt.Sprintf("after %q", p), reds, np(po4, 4))
	}
}

// TestRedactTelnetFrames: a password one octet to a frame is covered in each
// (the slot is placed after reassembly), and so is the line end; a server's
// echo of it, one octet to a frame, is covered too (D1's Q3, "Echo"), and a
// whole-line echo after the line end.
func TestRedactTelnetFrames(t *testing.T) {
	s := login(t, RedactConfig{}, prompt)
	for _, c := range []byte("abc") {
		_, reds := s.cli([]byte{c})
		wantReds(t, "one octet of the line", reds, cred(po4, 1))
		_, reds = s.srv([]byte{c})
		wantReds(t, "the echo of it", reds, np(po4, 1)) // the device's frame is covered whole while the slot's cover stands (S4)
	}
	_, reds := s.cli([]byte("\r"))
	wantReds(t, "the CR", reds, cred(po4, 1))
	_, reds = s.cli([]byte("\n"))
	wantReds(t, "the LF", reds, cred(po4, 1))
	_, reds = s.srv([]byte("\r\nLevel 1\r\n=>"))
	wantReds(t, "the reply, whole, until a line is stored (S4)", reds, np(po4, 13))

	s = login(t, RedactConfig{}, prompt)
	s.cli([]byte("Test#pw-4\r\n"))
	out, reds := s.srv([]byte("Test#pw-4\r\nLevel 1"))
	wantReds(t, "a whole-line echo after the line end", reds, np(po4, 18))
	noneOf(t, "the echo", out, "Test#pw-4")
	_, reds = s.srv([]byte("\r\nTest#"))
	wantReds(t, "text after the echo that begins like the secret", reds, np(po4, 7))
}

// TestRedactTelnetNotPlaced: each form of a line that cannot be placed
// covers the whole client payload of its frame, and the line to its end (D1
// ruling 7321228210 Q3, "Gaps and overlaps", "Typing ahead", "Midstream
// joins"; CH-74 (iii)).
func TestRedactTelnetNotPlaced(t *testing.T) {
	n := func(pl string) []Redaction { return []Redaction{np(po4, len(pl))} }
	for _, c := range []struct{ name, pl string }{
		{"an escaped 0xFF in the line", "Test#pw\xff\xff\r\n"},
		{"a control octet in the line", "Test#\x01pw\r\n"},
		{"a bare LF", "Test#pw\n"},
		{"CR NUL", "Test#pw\r\x00"},
	} {
		s := login(t, RedactConfig{}, prompt)
		out, reds := s.cli([]byte(c.pl))
		wantReds(t, c.name, reds, n(c.pl)...)
		noneOf(t, c.name, out, "Test#pw")
	}
	// A bare LF does not end the line: what follows it is covered to the next
	// CR LF, so that the rest of a line it cut is not stored as a command.
	s := login(t, RedactConfig{}, prompt)
	s.cli([]byte("Test#pw\n"))
	_, reds := s.cli([]byte("#Tok\r\n"))
	wantReds(t, "after a bare LF", reds, np(po4, 6))
	s.srv([]byte("\r\n=>"))
	_, reds = s.cli([]byte("ID\r\n"))
	wantReds(t, "the line after that", reds)
	// A second bare LF inside the covered rest of the line does not end it.
	s = login(t, RedactConfig{}, prompt)
	s.cli([]byte("Test#pw\n"))
	_, reds = s.cli([]byte("#T\n"))
	wantReds(t, "a bare LF in the rest of the line", reds, np(po4, 3))
	_, reds = s.cli([]byte("ok\r\n"))
	wantReds(t, "the rest of the line after that bare LF", reds, np(po4, 4))
	s.srv([]byte("\r\n=>"))
	_, reds = s.cli([]byte("ID\r\n"))
	wantReds(t, "the line after it", reds)

	// CR NUL goes on: the rest of the line is covered in the next frame too.
	s = login(t, RedactConfig{}, prompt)
	s.cli([]byte("Test#pw\r\x00"))
	_, reds = s.cli([]byte("more\r\n"))
	wantReds(t, "the rest of a line that was not placed", reds, np(po4, 6))
	s.srv([]byte("\r\n=>"))
	_, reds = s.cli([]byte("ID\r\n"))
	wantReds(t, "the next line", reds)

	// A line sent after an access command and before the relay answered.
	s = newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.srv([]byte("\r\nTERMINAL SERVER\r\n="))
	s.cli([]byte("ACC\r\n"))
	out, reds := s.cli([]byte("Test#pw-5\r\n"))
	wantReds(t, "typed ahead", reds, np(po4, 11))
	noneOf(t, "typed ahead", out, "Test#pw-5")
	s.srv([]byte(prompt))
	s.srv([]byte("\r\nLevel 1\r\n=>"))
	_, reds = s.cli([]byte("QUI\r\n"))
	// The access command's prompt is spent by the line typed ahead, and the
	// prompt that came after it is answered by a reply: what the rule
	// cannot tell from a prompt it did not know covers the next line, whole
	// (E3, D3's section 3; evidence lost, no credential shown).
	wantReds(t, "the line after the reply", reds, np(po4, 5))

	// An empty line with a prompt armed is not placed and spends nothing
	// (E2).
	s = login(t, RedactConfig{}, prompt)
	_, reds = s.cli([]byte("\r\n"))
	wantReds(t, "an empty line with a prompt armed is not in step and covered (E2, version 2)", reds, np(po4, 2))

	// Before any server data: a password sent before its prompt.
	s = newRsess(t, RedactConfig{}, 23)
	s.handshake()
	_, reds = s.cli([]byte("Test#pw-6\r\n"))
	wantReds(t, "client data before any server data", reds, np(po4, 11))

	// A flow joined midstream: the password line first.
	s = newRsess(t, RedactConfig{}, 23)
	_, reds = s.cli([]byte("Test#pw-7\r\n"))
	wantReds(t, "a midstream join", reds, np(po4, 11))
	s.srv([]byte("\r\nLevel 1\r\n=>"))
	_, reds = s.cli([]byte("QUI\r\n"))
	wantReds(t, "the line after the midstream join's first reply", reds, np(po4, 5)) // a gap in the device's stream arms a prompt the rule does not know (S3)

	// A client that has not read the prompt: its ACK is below the prompt's
	// end. And one that has read server octets the stage has not.
	s = newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.srv([]byte("\r\nTERMINAL SERVER\r\n="))
	before := s.k.snx
	s.srv([]byte(prompt))
	out, reds = s.cliAt(s.k.cnx, before, []byte("Test#pw-8\r\n"))
	wantReds(t, "an ACK below the prompt's end", reds, np(po4, 11))
	noneOf(t, "an ACK below the prompt", out, "Test#pw-8")
	s = login(t, RedactConfig{}, prompt)
	_, reds = s.cliAt(s.k.cnx, s.k.snx+9, []byte("Test#pw-9\r\n"))
	wantReds(t, "an ACK above the server octets read", reds, np(po4, 11))

	// A gap before the line, and a copy that was not seen to hold a slot.
	s = login(t, RedactConfig{}, prompt)
	_, reds = s.cliAt(s.k.cnx+4, s.k.snx, []byte("Test#pw-a\r\n"))
	wantReds(t, "a gap in the client's stream", reds, np(po4, 11))
	s = login(t, RedactConfig{}, "\r\n=>")
	s.cli([]byte("ID\r\n"))
	_, reds = s.cliAt(s.k.cnx-4, s.k.snx, []byte("ID\r\n"))
	wantReds(t, "a copy that holds no recorded slot", reds, np(po4, 4))
}

// TestRedactTelnetReadOrder: the password line read after the reply that
// followed its prompt, as two capture interfaces can read them, is still the
// slot: its ACK is the prompt's end (CH-74, the digest side reads the same
// two streams).
func TestRedactTelnetReadOrder(t *testing.T) {
	s := login(t, RedactConfig{}, prompt)
	seq, ack := s.k.cnx, s.k.snx
	s.srv([]byte("\r\nLevel 1\r\n=>"))
	out, reds := s.cliAt(seq, ack, []byte("Test#pw-e\r\n"))
	// Its ACK is below the device octets read, so it is not in step and not
	// placed: covered whole, nothing stored (D3's section 3, row C1).
	wantReds(t, "the password line read after the reply", reds, np(po4, 11))
	noneOf(t, "the password line read after the reply", out, "Test#pw-e")
}

// TestRedactTelnetLateCommand: an access command read after the prompt that
// follows it (the two directions read in either order) is typed ahead, so
// it is covered, and it does not take the prompt's slot: the password line
// that has read the prompt is still the slot (the fuzz seeds that found
// this, FuzzRedact seed#46 and seed#48).
func TestRedactTelnetLateCommand(t *testing.T) {
	s := newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.srv([]byte("\r\nTERMINAL SERVER\r\n="))
	seq, ack := s.k.cnx, s.k.snx
	s.srv([]byte(prompt))
	_, reds := s.cliAt(seq, ack, []byte("ACC\r\n"))
	wantReds(t, "the command read after the prompt", reds, np(po4, 5))
	out, reds := s.cliAt(seq+5, s.k.snx, []byte("Test#pw-f\r\n"))
	// The late command's line end cleared the device line end that was read
	// before it (dle), so the password line is not in step: covered whole
	// (D3's version 2, rows E and C1), which is safe.
	wantReds(t, "the password line after it", reds, np(po4, 11))
	noneOf(t, "the password line after it", out, "Test#pw-f")
}

// TestRedactTelnetLostPrompt: a client whose ACK reaches no further than
// where the server's octets resume after a gap may be answering octets this
// stage never saw, a prompt among them, so its line is covered (FuzzRedact's
// leak, ops [0 0 0 1 4 0 0] of TestRedactSessionFaults). One that has read
// beyond the gap is read as usual.
func TestRedactTelnetLostPrompt(t *testing.T) {
	s := newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.srv([]byte("\r\nTERMINAL SERVER\r\n="))
	s.cli([]byte("ACC\r\n"))
	s.k.snx += uint32(len(prompt)) // the prompt is lost before the stage
	seq, ack := s.k.cnx, s.k.snx
	s.srv([]byte("\r\nLevel 1\r\n=>"))
	out, reds := s.cliAt(seq, ack, []byte("Test#pw-g\r\n"))
	wantReds(t, "a line that has read only up to the gap's end", reds, np(po4, 11))
	noneOf(t, "a line that has read only up to the gap's end", out, "Test#pw-g")

	s = newRsess(t, RedactConfig{}, 23)
	s.handshake()
	s.k.snx += 5 // the banner is lost
	s.srv([]byte(prompt))
	out, reds = s.cli([]byte("Test#pw-h\r\n"))
	wantReds(t, "a line that has read the prompt after the gap", reds, cred(po4, 11))
	noneOf(t, "a line that has read the prompt after the gap", out, "Test#pw-h")
}

// TestRedactTelnetCopy: a segment sent again that lies in a recorded slot
// is covered as the slot, at the same offset (secret-telnet-retransmit).
func TestRedactTelnetCopy(t *testing.T) {
	s := login(t, RedactConfig{}, prompt)
	seq, ack := s.k.cnx, s.k.snx
	_, reds := s.cli([]byte("Test#pw-b\r\n"))
	wantReds(t, "the first copy", reds, cred(po4, 11))
	out, reds := s.cliAt(seq, ack, []byte("Test#pw-b\r\n"))
	wantReds(t, "the copy", reds, cred(po4, 11))
	noneOf(t, "the copy", out, "Test#pw-b")
}

// TestRedactTelnetPAS: SEL's PAS command puts passwords on its line and in
// the reply (D2's fail-closed case, Q3).
func TestRedactTelnetPAS(t *testing.T) {
	s := login(t, RedactConfig{}, prompt)
	s.cli([]byte("Test#pw-c\r\n"))
	s.srv([]byte("\r\nLevel 1\r\n=>"))
	_, reds := s.cli([]byte("PAS 1 Test#new-1\r\n"))
	wantReds(t, "PAS with a password", reds, np(po4, 18))
	_, reds = s.srv([]byte("1 Test#new-1\r\n=>"))
	wantReds(t, "the reply to PAS", reds, np(po4, 16))
	_, reds = s.cli([]byte("PAS\r\n"))
	wantReds(t, "a bare PAS, from its third letter on (D2's rule, C2)", reds, np(po4, 5))
	_, reds = s.srv([]byte("1 Test#old-1\r\n=>"))
	wantReds(t, "the reply to a bare PAS", reds, np(po4, 16))
	_, reds = s.cli([]byte("ID\r\n"))
	wantReds(t, "the next line", reds)
	_, reds = s.srv([]byte("ID text"))
	wantReds(t, "the reply to it", reds)
}

// TestRedactHTTP: the Authorization: Basic value, the values of Cookie and
// Set-Cookie with their names left, and a form body (D4-67; D4-68).
func TestRedactHTTP(t *testing.T) {
	s := newRsess(t, RedactConfig{}, 80)
	s.handshake()
	req := "GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic dGVzdDp0ZXN0\r\nCookie: session=abc123; theme=dark\r\n\r\n"
	out, reds := s.cli([]byte(req))
	wantReds(t, "Basic and Cookie", reds, cred(po4+strings.Index(req, "dGVz"), 12),
		cred(po4+strings.Index(req, "abc123"), 6), cred(po4+strings.Index(req, "dark"), 4))
	noneOf(t, "Basic and Cookie", out, "dGVzdDp0ZXN0")
	rsp := "HTTP/1.1 200 OK\r\nSet-Cookie: session=xyz789; Path=/; HttpOnly\r\nContent-Length: 0\r\n\r\n"
	_, reds = s.srv([]byte(rsp))
	wantReds(t, "Set-Cookie", reds, cred(po4+strings.Index(rsp, "xyz789"), 6))
	_, reds = s.cli([]byte("GET /a HTTP/1.1\r\nHost: x\r\nUser-Agent: t\r\n\r\n"))
	wantReds(t, "a request that holds no slot", reds)

	body := "user=ab&password=Test%23form1"
	form := fmt.Sprintf("POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	_, reds = s.cli([]byte(form))
	wantReds(t, "a form body", reds, cred(po4+strings.Index(form, body), len(body)))
	_, reds = s.cli([]byte("GET /b HTTP/1.1\r\n\r\n"))
	wantReds(t, "the request after the body", reds)

	// A body that is not a form is skipped by its length.
	other := "Cookie: a=Test#hidden\r\n"
	post := fmt.Sprintf("POST /up HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(other), other)
	_, reds = s.cli([]byte(post))
	wantReds(t, "a body that holds a line like a header", reds)

	// A header line that a segment ends inside is not placed when it holds
	// a slot, in that frame and the next; when it holds none it is.
	s = newRsess(t, RedactConfig{}, 80)
	s.handshake()
	cut := "GET / HTTP/1.1\r\nHost: x\r\nCookie: session=ab"
	_, reds = s.cli([]byte(cut))
	wantReds(t, "a Cookie line cut", reds, np(po4, len(cut)))
	_, reds = s.cli([]byte("cd12\r\n\r\n"))
	wantReds(t, "the rest of the Cookie line", reds, np(po4, 8))
	_, reds = s.cli([]byte("GET / HTTP/1.1\r\nUser-Agent: some"))
	wantReds(t, "a User-Agent line cut", reds)
	_, reds = s.cli([]byte("thing\r\n\r\n"))
	wantReds(t, "the rest of the User-Agent line", reds)
	name := "GET / HTTP/1.1\r\nAuthor"
	_, reds = s.cli([]byte(name))
	wantReds(t, "a name cut", reds, np(po4, len(name)))

	// Sixteen cookie values are sixteen redactions; seventeen are one
	// slot-not-placed over the payload (MaxRedactions).
	for _, c := range []struct {
		n    int
		want int
	}{{16, 16}, {17, 1}} {
		s = newRsess(t, RedactConfig{}, 80)
		s.handshake()
		var pairs []string
		for i := range c.n {
			pairs = append(pairs, fmt.Sprintf("c%d=Test#v%d", i, i))
		}
		pl := "GET / HTTP/1.1\r\nCookie: " + strings.Join(pairs, "; ") + "\r\n\r\n"
		out, reds = s.cli([]byte(pl))
		if len(reds) != c.want {
			t.Errorf("%d cookie values: %d redactions %v, want %d", c.n, len(reds), reds, c.want)
		}
		if c.n == 17 {
			wantReds(t, "17 cookie values", reds, np(po4, len(pl)))
		}
		noneOf(t, fmt.Sprintf("%d cookie values", c.n), out, "Test#v")
	}

	// A form body of unknown length, a chunked one, and a gap.
	s = newRsess(t, RedactConfig{}, 80)
	s.handshake()
	chunked := "POST /l HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n1d\r\nuser=ab&password=Test%23form2\r\n0\r\n\r\n"
	out, reds = s.cli([]byte(chunked))
	wantReds(t, "a chunked form body", reds, np(po4, len(chunked)))
	noneOf(t, "a chunked form body", out, "Test%23")
	s = newRsess(t, RedactConfig{}, 80)
	s.handshake()
	s.cli([]byte("GET / HTTP/1.1\r\n\r\n"))
	_, reds = s.cliAt(s.k.cnx+20, s.k.snx, []byte("Cookie: session=Test#lost\r\n\r\n"))
	wantReds(t, "the frame after a gap", reds, np(po4, 29))
}

// TestRedactFTP: the PASS argument is the slot; ACCT's has no slot name and
// is not placed; after AUTH and a 234 reply the flow is TLS and covered.
func TestRedactFTP(t *testing.T) {
	s := newRsess(t, RedactConfig{}, 21)
	s.handshake()
	s.srv([]byte("220 ready\r\n"))
	_, reds := s.cli([]byte("USER anon\r\n"))
	wantReds(t, "USER", reds)
	out, reds := s.cli([]byte("PASS Test#ftp-1\r\n"))
	wantReds(t, "PASS", reds, cred(po4+5, 10))
	noneOf(t, "PASS", out, "Test#ftp-1")
	_, reds = s.srv([]byte("230 ok\r\n"))
	wantReds(t, "the reply", reds)
	_, reds = s.cli([]byte("ACCT Test#acct\r\n"))
	wantReds(t, "ACCT", reds, np(po4, 16))
	_, reds = s.cli([]byte("pass lower\r\n"))
	wantReds(t, "a verb in lower case", reds, cred(po4+5, 5))
	_, reds = s.cli([]byte("AUTH TLS\r\n"))
	wantReds(t, "AUTH", reds)
	_, reds = s.srv([]byte("234 Proceed\r\n"))
	wantReds(t, "the 234 reply", reds)
	_, reds = s.cli([]byte("\x16\x03\x01\x00\x05hello"))
	wantReds(t, "TLS from the client", reds, np(po4, 10))
	_, reds = s.srv([]byte("\x16\x03\x03\x00\x05hello"))
	wantReds(t, "TLS from the server", reds, np(po4, 10))
}

// udpFrame is an IPv4 UDP frame.
func udpFrame(sport, dport uint16, pl []byte) []byte {
	u := make([]byte, 8)
	binary.BigEndian.PutUint16(u, sport)
	binary.BigEndian.PutUint16(u[2:], dport)
	binary.BigEndian.PutUint16(u[4:], uint16(8+len(pl)))
	u = append(u, pl...)
	return ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 17, len(u), 0), u...))
}

// snmp is a version 1 or 2c (v 0 or 1) or 3 message with this community.
func snmp(v byte, community string) []byte {
	in := append([]byte{0x02, 0x01, v, 0x04, byte(len(community))}, community...)
	in = append(in, 0xa0, 0x00)
	return append([]byte{0x30, byte(len(in))}, in...)
}

// TestRedactSNMP: the community of a version 1 or 2c message, in either
// direction; a version 3 message has none; an unreadable one is covered.
func TestRedactSNMP(t *testing.T) {
	r := NewRedactor(RedactConfig{})
	red := func(f []byte) []Redaction {
		_, reds := r.Frame(f, len(f), 1)
		return slices.Clone(reds)
	}
	const po = 42
	wantReds(t, "v2c request", red(udpFrame(50000, 161, snmp(1, "Test#comm"))), cred(po+7, 9))
	wantReds(t, "v1 response", red(udpFrame(161, 50000, snmp(0, "Test#comm"))), cred(po+7, 9))
	wantReds(t, "a trap", red(udpFrame(50000, 162, snmp(1, "Test#comm"))), cred(po+7, 9))
	wantReds(t, "v3", red(udpFrame(50000, 161, snmp(3, "Test#comm"))))
	m := snmp(1, "Test#comm")
	wantReds(t, "a length that is not the datagram", red(udpFrame(50000, 161, append(slices.Clone(m), 0))), np(po, len(m)+1))
	wantReds(t, "an unknown version", red(udpFrame(50000, 161, snmp(7, "Test#comm"))), np(po, len(m)))
	wantReds(t, "not BER", red(udpFrame(50000, 161, []byte("Test#comm"))), np(po, 9))
}

// TestRedactClosedList: a frame passes only when its payload parses as a
// protocol on the closed list, never by port or type alone (Q2).
func TestRedactClosedList(t *testing.T) {
	r := NewRedactor(RedactConfig{})
	red := func(f []byte) []Redaction {
		_, reds := r.Frame(f, len(f), 1)
		return slices.Clone(reds)
	}
	tcp := func(dport uint16, pl []byte) []byte {
		return tcpSeg(nodePort, netip.AddrPortFrom(relayA, dport), 1, 1, tcpACK|0x08, pl)
	}
	read := []byte{0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1}
	wantReds(t, "Modbus, a public code", red(tcp(502, read)))
	wantReds(t, "Modbus, an exception response", red(tcp(502, []byte{0, 1, 0, 0, 0, 3, 1, 0x83, 2})))
	user := slices.Clone(read)
	user[7] = 0x41
	wantReds(t, "Modbus, a user-defined code", red(tcp(502, user)), np(po4, 12))
	wantReds(t, "Telnet text on 502", red(tcp(502, []byte("login: \r\n"))), np(po4, 9))
	wantReds(t, "Modbus on 5020", red(tcp(5020, read)), np(po4, 12))
	wantReds(t, "port 102", red(tcp(102, read)), np(po4, 12))

	dnp := func(fc, tr byte) []byte {
		return []byte{0x05, 0x64, 8, 0xc4, 1, 0, 2, 0, 0, 0, tr, 0xc0, fc, 0, 0}
	}
	wantReds(t, "DNP3, a read", red(tcp(20000, dnp(1, 0xc0))))
	wantReds(t, "DNP3, authenticate file", red(tcp(20000, dnp(29, 0xc0))), np(po4, 15))
	wantReds(t, "DNP3, a continuation", red(tcp(20000, dnp(1, 0x80))), np(po4, 15))
	wantReds(t, "DNP3 over UDP", red(udpFrame(50000, 20000, dnp(1, 0xc0))))
	wantReds(t, "DNP3 over UDP, authenticate file", red(udpFrame(50000, 20000, dnp(29, 0xc0))), np(42, 15))
	wantReds(t, "IEC 104", red(tcp(2404, []byte{0x68, 4, 7, 0, 0, 0})))
	wantReds(t, "IEC 104, a short APDU", red(tcp(2404, []byte{0x68, 4, 7, 0})), np(po4, 4))
	wantReds(t, "an unlisted port", red(tcp(8080, []byte("GET /\r\n"))), np(po4, 7))
	wantReds(t, "an unlisted port, no payload", red(tcp(8080, nil)))
	wantReds(t, "UDP on an unlisted port", red(udpFrame(50000, 53, []byte("query"))), np(42, 5))

	// The layers below.
	arp := append([]byte{0, 1, 8, 0, 6, 4, 0, 1}, make([]byte, 20)...)
	pad := make([]byte, 18)
	wantReds(t, "ARP with zero padding", red(ether(1, 2, 0x0806, append(slices.Clone(arp), pad...))))
	junk := slices.Clone(pad)
	junk[3] = 1
	wantReds(t, "ARP with other padding", red(ether(1, 2, 0x0806, append(slices.Clone(arp), junk...))), np(14+28, 18))
	goose := append([]byte{0, 1, 0, 16, 0, 0, 0, 0, 0x61, 6}, make([]byte, 6)...)
	wantReds(t, "GOOSE", red(ether(1, 2, 0x88b8, goose)))
	wantReds(t, "GOOSE, a length past the frame", red(ether(1, 2, 0x88b8, append([]byte{0, 1, 0, 99}, goose[4:]...))), np(14, 16))
	lldp := []byte{0x02, 0x03, 4, 1, 2, 0x04, 0x03, 5, 1, 2, 0x06, 0x02, 0, 120, 0, 0}
	wantReds(t, "LLDP", red(ether(1, 2, 0x88cc, lldp)))
	vendor := []byte{0x02, 0x03, 4, 1, 2, 0xfe, 0x04, 0, 0x80, 0xc2, 1, 0, 0}
	wantReds(t, "LLDP with a type 127 TLV", red(ether(1, 2, 0x88cc, vendor)), np(14, 13))
	wantReds(t, "an EtherType not on the list", red(ether(1, 2, 0x88b5, []byte("Test#secret"))), np(14, 11))
	wantReds(t, "an LLC frame", red(ether(1, 2, 0x0026, []byte("Test#secret"))), np(14, 11))
	wantReds(t, "a frame too short for its type", red([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 8}), np(12, 1))
	tags := tagged(ether(1, 2, 0x88b5, []byte("Test#secret")), 5, 0)
	wantReds(t, "a tagged frame of another type", red(tags), np(18, 11))

	part := tcp(8080, []byte("Test"))[34:]
	frag := ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 6, len(part), 0x2000), part...))
	wantReds(t, "an IPv4 first fragment", red(frag), np(34, len(part)))
	later := ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 6, 11, 0x0010), []byte("Test#secret")...))
	wantReds(t, "a later IPv4 fragment", red(later), np(34, 11))
	icmp := ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 1, 11, 0), []byte("Test#secret")...))
	wantReds(t, "ICMP", red(icmp), np(34, 11))
	gre := ether(1, 2, 0x0800, append(ip4(nodeA, relayA, 47, 11, 0), []byte("Test#secret")...))
	wantReds(t, "GRE", red(gre), np(34, 11))
	v6 := ether(1, 2, 0x86dd, append(ip6(node6, relay6, 58, 11), []byte("Test#secret")...))
	wantReds(t, "ICMPv6", red(v6), np(54, 11))
	v6f := ether(1, 2, 0x86dd, append(ip6(node6, relay6, 44, 19), append([]byte{6, 0, 0, 0, 0, 0, 0, 1}, []byte("Test#secret")...)...))
	wantReds(t, "an IPv6 fragment header", red(v6f), np(62, 11))
	short := tcp(502, read)
	binary.BigEndian.PutUint16(short[16:], 9999)
	wantReds(t, "an IPv4 length past the frame", red(short), np(14, len(short)-14))

	// Octets after the datagram: zero padding and a PRP trailer pass, any
	// other octet covers the frame from its payload on.
	f := tcp(502, read)
	wantReds(t, "zero padding", red(append(slices.Clone(f), make([]byte, 6)...)))
	wantReds(t, "a PRP trailer", red(withRCT(f, 7, lanA)))
	wantReds(t, "a PRP trailer after zero padding", red(withRCT(append(slices.Clone(f), 0, 0), 7, lanB)))
	wantReds(t, "other octets after the datagram", red(append(slices.Clone(f), 0, 0, 1)), np(po4, 12+3))
}

// TestRedactFirstSightHash: the first sight's hash is over the octets the
// redactor leaves, so two frames of an unlisted type that differ in every
// octet after the header have one hash (SL-T25 (b), the first sights).
func TestRedactFirstSightHash(t *testing.T) {
	r := NewRedactor(RedactConfig{})
	a, _ := r.Frame(ether(1, 2, 0x88b5, []byte("Test#secret-A")), 27, 1)
	a = bytes.Clone(a)
	b, _ := r.Frame(ether(1, 2, 0x88b5, []byte("Other-secret!")), 27, 2)
	if !bytes.Equal(a, b) || bytes.Contains(a, []byte("secret")) {
		t.Errorf("the octets differ: %q and %q", a, b)
	}
	// Clipped at the captured length: nothing past it, and a redaction
	// inside it is kept clipped.
	out, reds := r.Frame(ether(1, 2, 0x88b5, []byte("Test#secret-A")), 20, 3)
	if len(out) != 20 {
		t.Errorf("%d octets, want 20", len(out))
	}
	wantReds(t, "clipped", reds, np(14, 6))
}

// TestRedactFlowTable: the table takes RedactFlows flows, refuses a new flow
// at the bound, covers its payload and counts it, never evicts a live flow,
// and takes a new one once the others have gone idle (Q4).
func TestRedactFlowTable(t *testing.T) {
	r := NewRedactor(RedactConfig{})
	syn := func(i int) []byte {
		c := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(100 + i/60000)}), uint16(1024+i%60000))
		return tcpSeg(c, netip.AddrPortFrom(relayA, 23), 1000, 0, tcpSYN, nil)
	}
	ns := int64(0)
	for i := range RedactFlows {
		ns += 1_000_000
		r.Frame(syn(i), 80, ns)
	}
	if len(r.flows) != RedactFlows {
		t.Fatalf("%d flows, want %d", len(r.flows), RedactFlows)
	}
	ns += 1_000_000
	extra := tcpSeg(netip.AddrPortFrom(otherA, 5555), netip.AddrPortFrom(relayA, 23), 1000, 0, tcpSYN, nil)
	r.Frame(extra, len(extra), ns)
	data := tcpSeg(netip.AddrPortFrom(otherA, 5555), netip.AddrPortFrom(relayA, 23), 1001, 1, tcpACK|0x08, []byte("Test#pw\r\n"))
	ns += 1_000_000
	_, reds := r.Frame(data, len(data), ns)
	wantReds(t, "a flow the table has no room for", reds, np(po4, 9))
	if r.Counts.FlowsRefused != 2 || len(r.flows) != RedactFlows {
		t.Errorf("refused %d, flows %d, want 2 and %d", r.Counts.FlowsRefused, len(r.flows), RedactFlows)
	}
	data0 := tcpSeg(netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 100}), 1024), netip.AddrPortFrom(relayA, 23), 1001, 1, tcpACK|0x08, []byte("ID\r\n"))
	ns += 1_000_000
	r.Frame(data0, len(data0), ns)
	if len(r.flows) != RedactFlows {
		t.Errorf("a live flow was evicted: %d flows", len(r.flows))
	}
	ns += 400_000_000_000
	ns += 1_000_000
	r.Frame(extra, len(extra), ns)
	if len(r.flows) != 1 {
		t.Errorf("%d flows after the others went idle, want 1", len(r.flows))
	}
}

// TestRedactConfig: the -redaction file's strict reader.
func TestRedactConfig(t *testing.T) {
	var all strings.Builder
	for _, s := range RedactSlots {
		fmt.Fprintf(&all, "redaction %s on\n", s)
	}
	c, err := ReadRedactionConfig(strings.NewReader(all.String() + "port telnet tcp 2300\nport http udp 8080\nprompt contrasena\n"))
	if err != nil || len(c.Ports) != 2 || !c.Ports[1].UDP || c.Ports[0].Port != 2300 || len(c.Prompts) != 1 {
		t.Fatalf("a good file: %+v, %v", c, err)
	}
	s := newRsess(t, c, 2300)
	s.handshake()
	s.srv([]byte("\r\nbanner\r\nPassword: ?"))
	_, reds := s.cli([]byte("Test#pw-d\r\n"))
	wantReds(t, "a configured port", reds, cred(po4, 11))
	if _, err := ReadRedactionConfig(strings.NewReader("")); err == nil {
		t.Error("an empty file was read: the seven slots are each required")
	}
	for _, bad := range []string{
		"redaction telnet-password on\n",
		all.String() + "redaction ftp-pass on\n",
		strings.Replace(all.String(), "ftp-pass", "ftp-word", 1),
		all.String() + "port telnet tcp 0\n",
		all.String() + "port telnet tcp 023\n",
		all.String() + "port telnet tcp 65536\n",
		all.String() + "port telnet udp 161\n",
		all.String() + "port snmp udp 5000\n",
		all.String() + "port telnet icmp 5\n",
		all.String() + "port telnet tcp 2300\nport telnet tcp 2300\n",
		all.String() + "prompt \n",
		all.String() + "prompt  lead\n",
		all.String() + "prompt tab\there\n",
		all.String() + "prompt " + strings.Repeat("x", MaxPromptLen+1) + "\n",
		all.String() + "setting x 1\n",
		strings.Replace(all.String(), "telnet-password on", "telnet-password maybe", 1),
	} {
		if _, err := ReadRedactionConfig(strings.NewReader(bad)); err == nil {
			t.Errorf("a bad file was read: %q", bad)
		}
	}
	var ports strings.Builder
	for i := range MaxRedactPorts + 1 {
		fmt.Fprintf(&ports, "port ftp tcp %d\n", 3000+i)
	}
	if _, err := ReadRedactionConfig(strings.NewReader(all.String() + ports.String())); err == nil {
		t.Errorf("%d port lines were read", MaxRedactPorts+1)
	}
}

// TestRedactionConfigOff: "redaction <slot> off" is refused by the site
// build, which has no switch, and read by the test build (C13 CH-32 G-2;
// SL-22). The build check is redact_build_linux_test.go.
func TestRedactionConfigOff(t *testing.T) {
	var f strings.Builder
	for i, s := range RedactSlots {
		state := "on"
		if i == 0 {
			state = "off"
		}
		fmt.Fprintf(&f, "redaction %s %s\n", s, state)
	}
	c, err := ReadRedactionConfig(strings.NewReader(f.String()))
	switch BuildForm {
	case "site":
		if err == nil || !strings.Contains(err.Error(), "no switch") {
			t.Errorf("the site build read a slot off: %v", err)
		}
	default:
		if err != nil || !c.isOff(0) || c.isOff(1) {
			t.Errorf("the test build did not read the switch: %v", err)
		}
	}
}

// TestRedactStageHash: the stage hashes a first sight over the octets the
// redactor leaves and not over the frame as read, and tells its hook each
// frame it redacted (the ring's input) with the stage's frame number.
func TestRedactStageHash(t *testing.T) {
	o := newOStage(t, OverlapConfig{})
	type got struct {
		n    uint64
		red  []byte
		reds []Redaction
	}
	var seen []got
	o.s.redacted = func(n uint64, red []byte, reds []Redaction) {
		seen = append(seen, got{n, bytes.Clone(red), slices.Clone(reds)})
	}
	pad := strings.Repeat("-", 40)
	o.send(0, ether(1, 2, 0x88b5, []byte("Test#secret!"+pad)))
	o.send(10, ether(1, 2, 0x88b5, []byte("Other-secret"+pad)))
	if len(seen) != 2 || seen[0].n != 1 || seen[1].n != 2 {
		t.Fatalf("the hook saw %d frames", len(seen))
	}
	if !bytes.Equal(seen[0].red, seen[1].red) || len(seen[0].reds) != 1 || seen[0].reds[0].Reason != ReasonNotPlaced {
		t.Errorf("the octets differ, or are not covered: %q and %q", seen[0].red, seen[1].red)
	}
	if bytes.Contains(seen[0].red, []byte("secret")) {
		t.Error("the secret survives in the redacted octets")
	}
	// The record's SHA-256 is over those octets, and the second frame, of
	// the same key, is no first sight.
	var l2 []item
	for _, it := range o.end() {
		if it.kind == "l2" {
			l2 = append(l2, it)
		}
	}
	if len(l2) != 1 {
		t.Fatalf("%d first sights, want 1", len(l2))
	}
	var sum [32]byte
	for i := range 4 {
		binary.BigEndian.PutUint64(sum[8*i:], l2[0].rec.W[pipe3.LHash+i])
	}
	if want := sha256.Sum256(seen[0].red); sum != want {
		t.Errorf("the first sight's SHA-256 is not that of the octets the redactor left")
	}
}

// TestRedactLineBound: a line of RedactLine octets is read whole and one of
// RedactLine+1 is covered to its line end and counted (Q4), in FTP and in
// HTTP. A Telnet slot line is covered octet by octet to its end whatever
// its length, and keeps no buffer, so it is not counted (S3b part 2).
func TestRedactLineBound(t *testing.T) {
	for _, n := range []int{RedactLine, RedactLine + 1} {
		want := uint64(n - RedactLine)

		s := login(t, RedactConfig{}, prompt)
		_, reds := s.cli([]byte(strings.Repeat("p", n) + "\r\n"))
		if got := s.r.Counts.LinesOverlong; got != 0 {
			t.Errorf("Telnet, a slot line of %d octets: %d counted, want none", n, got)
		}
		wantReds(t, "Telnet, a long slot line", reds, cred(po4, n+2))

		s = newRsess(t, RedactConfig{}, 21)
		s.handshake()
		s.srv([]byte("220 ready\r\n"))
		_, reds = s.cli([]byte("USER " + strings.Repeat("u", n-7) + "\r\n"))
		if got := s.r.Counts.LinesOverlong; got != want {
			t.Errorf("FTP, a line of %d octets: %d counted, want %d", n, got, want)
		}
		if covered := len(reds) == 1 && reds[0].Reason == ReasonNotPlaced; covered != (want == 1) {
			t.Errorf("FTP, a line of %d octets: redactions %v", n, reds)
		}

		s = newRsess(t, RedactConfig{}, 80)
		s.handshake()
		_, reds = s.cli([]byte("GET / HTTP/1.1\r\nX-Pad: " + strings.Repeat("a", n-9) + "\r\n\r\n"))
		if got := s.r.Counts.LinesOverlong; got != want {
			t.Errorf("HTTP, a line of %d octets: %d counted, want %d", n, got, want)
		}
		if covered := len(reds) == 1 && reds[0].Reason == ReasonNotPlaced; covered != (want == 1) {
			t.Errorf("HTTP, a line of %d octets: redactions %v", n, reds)
		}
	}
}

// TestRedactFlowIdle: a flow is no longer live once its last frame is more
// than redactIdleNS of frame time behind, and at exactly that it still is.
func TestRedactFlowIdle(t *testing.T) {
	const base = int64(2_000_000_000)
	for _, c := range []struct {
		after int64
		want  int
	}{{redactIdleNS, 1}, {redactIdleNS + 1, 0}} {
		r := NewRedactor(RedactConfig{})
		for i := range RedactFlows {
			cl := netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 100}), uint16(1024+i))
			f := tcpSeg(cl, netip.AddrPortFrom(relayA, 23), 1000, 0, tcpSYN, nil)
			r.Frame(f, len(f), base)
		}
		f := tcpSeg(netip.AddrPortFrom(otherA, 5555), netip.AddrPortFrom(relayA, 23), 1000, 0, tcpSYN, nil)
		r.Frame(f, len(f), base+c.after)
		if got := int(r.Counts.FlowsRefused); got != c.want {
			t.Errorf("a new flow %d ns after the others' last frame: %d refused, want %d", c.after, got, c.want)
		}
	}
}
