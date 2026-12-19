package frames

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The Telnet rule's named cases (brief P4-4-SB-S3b-23; D3's decision
// 7759593776 on #974, section 2, adopted by D1's 7759611437), one for each
// input of its table, and the runner they share with the random sessions
// (redact_random_test.go). Each session is a list of segments in the order
// they were sent; a case may be read in another order, with segments lost or
// sent twice. A session is played through the redactor, and through the
// stage's content path, and held to two properties:
//
//   - over each side's stored stream (the concatenation of the octets the
//     redactor returns for that side, frame after frame), no four octets of
//     a secret survive (N1 of D6's review: a check inside one frame cannot
//     fail on a frame of one octet);
//   - when the content path reads the session as complete, its digest is
//     the SHA-256 of the client's stream less the secret line, which is what
//     the collector's own digest is.
//
// A named case also says whether the content is incomplete. Evidence class:
// desk, and CI-Linux and CI-Windows where it runs.

// fbStep is one segment of a session, in the order it was sent.
type fbStep struct {
	cli bool
	pay string
	// adj is added to the ACK the segment carries, the true ACK being the
	// end of the other side's octets sent before it; ackDev, when set, makes
	// the ACK the end of the ackDev'th device segment.
	adj    int
	ackDev int
	// gap is the octets of the side's stream sent and lost before it.
	gap int
}

// fbCase is a session, and how it was read.
type fbCase struct {
	name  string
	steps []fbStep
	// order is the order the segments were read in (indexes into steps; nil
	// is the order sent), drop the segments never read, dup the segments
	// read twice, and midstream a flow whose handshake was not read.
	order     []int
	drop, dup map[int]bool
	midstream bool
	// tokens are the secrets, of which no four octets may be stored on
	// either side, and forbid octets that may not be stored at all.
	tokens []string
	forbid []string
	// keepC and keepD are text that must be in the client's and the
	// device's stored stream: what the rule has no reason to cover.
	keepC, keepD []string
	// secretLine is the line the collector leaves out of its digest.
	secretLine string
	// inc is whether the content path reads the session as incomplete.
	inc bool
}

func fbS(p string) fbStep { return fbStep{pay: p} }
func fbC(p string) fbStep { return fbStep{cli: true, pay: p} }

const (
	fbBanner = "\r\nTERMINAL SERVER\r\n="
	fbPrompt = "\r\nPassword: ?"
	fbReply  = "\r\nLevel 1\r\n=>"
)

// fbLogin is the collector's login: a banner, ACC, the relay's prompt, the
// password line, and the reply, each line sent after the reply to the one
// before was read.
func fbLogin(pw string) []fbStep {
	return []fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS(fbPrompt), fbC(pw + "\r\n"), fbS(fbReply)}
}

// fbTyped is a line typed one octet at a time, the relay echoing each (a CR
// as CR LF, and a LF or NUL not at all), the octets as the line has them.
func fbTyped(line string, mask bool) []fbStep {
	var st []fbStep
	for i := 0; i < len(line); i++ {
		ch := line[i : i+1]
		st = append(st, fbC(ch))
		switch {
		case ch == "\r":
			st = append(st, fbS("\r\n"))
		case ch == "\n" || ch == "\x00":
		case mask:
			st = append(st, fbS("*"))
		default:
			st = append(st, fbS(ch))
		}
	}
	return st
}

type fbFrame struct {
	cli bool
	f   []byte
	// pay is the segment's payload, and off the offset of its first octet in
	// its side's stream (the payloads of the steps of that side, joined, with
	// the octets lost before a step left out).
	pay string
	off int
}

// fbBuild builds the frames of the segments, in the order sent, and the next
// sequence number of each side.
func fbBuild(c fbCase) (fr []fbFrame, cn, sn uint32) {
	cn, sn = 1001, 7001
	var ends []uint32
	co, so := 0, 0
	for _, s := range c.steps {
		pay := []byte(s.pay)
		if s.cli {
			seq := cn + uint32(s.gap)
			ack := sn
			if s.ackDev > 0 {
				ack = ends[s.ackDev-1]
			}
			ack += uint32(int32(s.adj))
			fr = append(fr, fbFrame{cli: true, f: tcpSeg(nodePort, relay, seq, ack, tcpACK|0x08, pay), pay: s.pay, off: co})
			cn = seq + uint32(len(pay))
			co += len(pay)
			continue
		}
		seq := sn + uint32(s.gap)
		ack := cn + uint32(int32(s.adj))
		fr = append(fr, fbFrame{f: tcpSeg(relay, nodePort, seq, ack, tcpACK|0x08, pay), pay: s.pay, off: so})
		sn = seq + uint32(len(pay))
		so += len(pay)
		ends = append(ends, sn)
	}
	return fr, cn, sn
}

// fbSide is the octets that one side's steps carry, joined.
func fbSide(c fbCase, cli bool) []byte {
	var b strings.Builder
	for _, s := range c.steps {
		if s.cli == cli {
			b.WriteString(s.pay)
		}
	}
	return []byte(b.String())
}

// fbPositions plays the frames through a redactor, in the order they are
// read, and returns a message for each frame that returns a credential octet
// as it was sent: an octet that v2Label marks, at its place in its side's
// stream (D6's N6 on #974). It holds one octet to the property, where fbHeld
// needs four in a row in the joined stream, so that an octet stored out of
// order, or one to three of a line, no longer pass.
func fbPositions(t *testing.T, c fbCase, fr []fbFrame) (msgs []string) {
	t.Helper()
	cl, dl := v2Label(fbSide(c, true)), v2Label(fbSide(c, false))
	s := newRsess(t, RedactConfig{}, 23)
	if !c.midstream {
		s.handshake()
	}
	for _, i := range fbCaptured(c) {
		out, _ := s.do(fr[i].f)
		lab, side := dl, "device"
		if fr[i].cli {
			lab, side = cl, "client"
		}
		for k := range len(fr[i].pay) {
			if lab[fr[i].off+k] && out[po4+k] == fr[i].pay[k] {
				msgs = append(msgs, fmt.Sprintf("segment %d, the %s's octet %d of its stream, %q, is stored: %q", i, side, fr[i].off+k, fr[i].pay[k], out[po4:]))
				break
			}
		}
	}
	return msgs
}

// fbCaptured is the indexes of the segments in the order they are read.
func fbCaptured(c fbCase) []int {
	var out []int
	add := func(i int) {
		if c.drop[i] {
			return
		}
		out = append(out, i)
		if c.dup[i] {
			out = append(out, i)
		}
	}
	if c.order == nil {
		for i := range c.steps {
			add(i)
		}
		return out
	}
	for _, i := range c.order {
		add(i)
	}
	return out
}

// fbStored plays the frames through a redactor, and returns each side's
// stored stream.
func fbStored(t *testing.T, c fbCase, fr []fbFrame) (cs, ds []byte) {
	t.Helper()
	s := newRsess(t, RedactConfig{}, 23)
	if !c.midstream {
		s.handshake()
	}
	for _, i := range fbCaptured(c) {
		out, _ := s.do(fr[i].f)
		if fr[i].cli {
			cs = append(cs, out[po4:]...)
		} else {
			ds = append(ds, out[po4:]...)
		}
	}
	return cs, ds
}

// fbVerdict is the content path's last record for the session.
type fbVerdict struct {
	have, incomplete, open bool
	conflicts              uint64
	digest                 [32]byte
}

func fbContent(t *testing.T, c fbCase, fr []fbFrame, cn, sn uint32) fbVerdict {
	t.Helper()
	s := newSessBare(t)
	for _, i := range fbCaptured(c) {
		s.put(fr[i].f)
	}
	s.k.cnx, s.k.snx = cn, sn
	rs := s.close()
	if len(rs) == 0 {
		return fbVerdict{}
	}
	r := rs[len(rs)-1]
	return fbVerdict{have: true, incomplete: r.Flags&pipe3.FlagContentIncomplete != 0, open: r.Flags&pipe3.FlagContentOpen != 0,
		conflicts: r.W[pipe3.OConflicts], digest: digestOfRec(r)}
}

// fbColl is the collector's stream: every octet the client sent, less the
// secret line.
func fbColl(c fbCase) []byte {
	var b strings.Builder
	for _, s := range c.steps {
		if s.cli {
			b.WriteString(s.pay)
		}
	}
	if c.secretLine == "" {
		return []byte(b.String())
	}
	return []byte(strings.Replace(b.String(), c.secretLine, "", 1))
}

// fbHeld says whether the stored stream holds four octets of tok, or any of
// forbid.
func fbHeld(c fbCase, stored []byte) (string, bool) {
	for _, tok := range c.tokens {
		for i := 0; i+4 <= len(tok); i++ {
			if bytes.Contains(stored, []byte(tok[i:i+4])) {
				return tok[i : i+4], true
			}
		}
	}
	for _, f := range c.forbid {
		if bytes.Contains(stored, []byte(f)) {
			return f, true
		}
	}
	return "", false
}

// fbCheck plays a session on both paths and holds it to the two properties.
// It returns what failed, and the content path's verdict.
func fbCheck(t *testing.T, c fbCase) (msgs []string, v fbVerdict) {
	t.Helper()
	fr, cn, sn := fbBuild(c)
	cs, ds := fbStored(t, c, fr)
	if h, bad := fbHeld(c, cs); bad {
		msgs = append(msgs, fmt.Sprintf("%q is stored on the client's side: %q", h, cs))
	}
	if h, bad := fbHeld(c, ds); bad {
		msgs = append(msgs, fmt.Sprintf("%q is stored on the device's side: %q", h, ds))
	}
	for _, k := range c.keepC {
		if !bytes.Contains(cs, []byte(k)) {
			msgs = append(msgs, fmt.Sprintf("%q is not stored on the client's side, where nothing needs covering: %q", k, cs))
		}
	}
	for _, k := range c.keepD {
		if !bytes.Contains(ds, []byte(k)) {
			msgs = append(msgs, fmt.Sprintf("%q is not stored on the device's side, where nothing needs covering: %q", k, ds))
		}
	}
	if c.midstream {
		return msgs, fbVerdict{}
	}
	v = fbContent(t, c, fr, cn, sn)
	if v.have && !v.incomplete && !v.open && v.conflicts == 0 && v.digest != sha256.Sum256(fbColl(c)) {
		msgs = append(msgs, "the content path reads the session as complete and its digest is not the client's stream less the secret line: the secret reached the hash, or the wrong range was left out")
	}
	return msgs, v
}

// fbProperty is fbCheck, each failure an error of the test.
func fbProperty(t *testing.T, c fbCase) fbVerdict {
	t.Helper()
	msgs, v := fbCheck(t, c)
	for _, m := range msgs {
		t.Errorf("%s: %s", c.name, m)
	}
	return v
}

// fbNamed runs the named cases, each as a subtest.
func fbNamed(t *testing.T, cases []fbCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := fbProperty(t, c)
			if !v.have {
				t.Fatalf("no overlap record")
			}
			if v.incomplete != c.inc {
				t.Errorf("the content is incomplete %v, want %v (open %v)", v.incomplete, c.inc, v.open)
			}
		})
	}
}

// fbNamedCases are D3's section 2 inputs, in its order: B1 to B3 of D6's
// review and its R3, D3's N-1, B-1 and B-1b, D2's PAS forms, the unknown
// prompt after an access command, and the controls. R1 and R4 are open, and
// are in TestRedactOpenResiduals.
func fbNamedCases() []fbCase {
	pw9 := "Test#pw-9\r\n"
	var cs []fbCase
	add := func(c fbCase) { cs = append(cs, c) }

	// B1: the relay negotiates the echo before a password prompt the rule
	// does not know.
	add(fbCase{name: "B1 WILL ECHO, an unknown prompt", inc: true, tokens: []string{"Test#pw-9"}, secretLine: pw9, keepC: []string{"QUI"},
		steps: []fbStep{fbS("\r\nUsuario: "), fbC("Op#user\r\n"), fbS("\r\n\xff\xfb\x01Contrasena: "), fbC("\xff\xfd\x01"), fbC(pw9), fbS(fbReply),
			fbC("QUI\r\n"), fbS("\r\n=>")}})

	// B2a: PAS typed one octet a frame, the relay echoing each.
	add(fbCase{name: "B2a PAS one octet a frame, echoed", inc: true, tokens: []string{"Test#n2", "Test#pw-1"}, secretLine: "Test#pw-1\r\n",
		steps: append(append(fbLogin("Test#pw-1"), fbTyped("PAS 1 Test#n2\r\n", false)...), fbS("\r\n1 Test#n2\r\n=>"))})

	// B2b: a password line ended CR NUL, then PAS.
	add(fbCase{name: "B2b CR NUL, then PAS", inc: true, tokens: []string{"Test#pw-c", "Test#n2"},
		steps: []fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS(fbPrompt), fbC("Test#pw-c\r\x00"), fbS("\r\n=>"), fbC("PAS\r\x00"), fbS("\r\n1:Test#n2\r\n=>>")}})
	add(fbCase{name: "B2b2 a burst, ID and PAS", inc: true, tokens: []string{"Test#n2", "Test#pw-1"}, secretLine: "Test#pw-1\r\n",
		steps: append(fbLogin("Test#pw-1"), fbC("ID\r\nPAS\r\n"), fbS("\r\n1:Test#n2\r\n=>"))})

	// B2c: the echo of a line that was not placed.
	add(fbCase{name: "B2c the echo of a line not placed", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS(fbPrompt), fbC("Test#pw-9\r\x00"), fbS("Test#pw-9\r\n=>")}})

	// B2d: the echo of the first half is back before the line ends.
	add(fbCase{name: "B2d the echo half back first", inc: false, tokens: []string{"Test#pw-9"}, secretLine: pw9,
		steps: []fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS(fbPrompt), fbC("Test"), fbS("Test"), fbC("#pw-9\r\n"), fbS("#pw-9\r\n=>")}})

	// B3a: a segment of the line read before the prompt it acknowledges.
	add(fbCase{name: "B3a one segment read late", inc: true, tokens: []string{"Test#pw-7"},
		steps: []fbStep{fbS("login: "), fbC("Op#user\r\n"), fbS("\r\nPassword: "), fbC("Test"), fbC("#pw-7\r\n")}, order: []int{0, 1, 3, 2, 4}})

	// B3b and B3c: the first octets of a line were typed before the prompt
	// armed. They are stored and no passive rule can tell; the rest is not.
	add(fbCase{name: "B3b a prompt arms in an open line, one octet typed early", inc: true, tokens: []string{"Test#pw-8"}, forbid: []string{"Te"},
		steps: []fbStep{fbS("\r\n"), fbC("T"), fbS("Password: "), fbC("est#pw-8\r\n")}})
	add(fbCase{name: "B3c a line starts in step, the rest read the prompt", inc: true, tokens: []string{"Test#pw-8"}, forbid: []string{"Tes"},
		steps: []fbStep{fbS("\r\n"), fbC("Te"), fbS("Password: "), fbC("st#pw-8\r\n")}})

	// R3: a PAS line lost before the sensor, its reply read.
	add(fbCase{name: "R3 a PAS line lost", inc: true, tokens: []string{"Test#n2", "Test#pw-1"}, secretLine: "Test#pw-1\r\n", drop: map[int]bool{5: true},
		steps: append(fbLogin("Test#pw-1"), fbC("PAS\r\n"), fbS("\r\n1:Test#n2\r\n=>"))})

	// N-1: the echo read before the line it echoes.
	add(fbCase{name: "N-1 the echo read before the line", inc: true, tokens: []string{"Test#pw-9"}, order: []int{0, 1, 2, 4, 3},
		steps: []fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS(fbPrompt), fbC(pw9), fbS("Test#pw-9\r\n=>")}})

	// B-1 and B-1b: the line read the prompt and not the reply, and the reply
	// has been read since.
	add(fbCase{name: "B-1 the ACK is one below the prompt's end", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS(fbPrompt), fbS(fbReply), {cli: true, pay: pw9, ackDev: 2, adj: -1}}})
	add(fbCase{name: "B-1b the ACK is the prompt's end, the reply read", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS(fbPrompt), fbS(fbReply), {cli: true, pay: pw9, ackDev: 2}}})

	// D2's forms of PAS, in the line and in the reply.
	for _, f := range []struct{ name, line, reply string }{
		{"PASSWORD with a password", "PASSWORD 1 Test#n3\r\n", "\r\n1 Test#n3\r\n=>"},
		{"PAS after a blank", " PAS 1 Test#n3\r\n", "\r\n1 Test#n3\r\n=>"},
		{"pas in lower case after a tab", "\tpas 1 Test#n3\r\n", "\r\n1 Test#n3\r\n=>"},
		{"a bare PASSWORD, the reply lists", "PASSWORD\r\n", "\r\n1:Test#n3\r\n2:Test#n4\r\n=>"},
	} {
		add(fbCase{name: "D2 " + f.name, inc: true, tokens: []string{"Test#n3", "Test#n4", "Test#pw-1"}, secretLine: "Test#pw-1\r\n",
			steps: append(fbLogin("Test#pw-1"), fbC(f.line), fbS(f.reply))})
	}

	// An unknown prompt after an access command, with no WILL ECHO.
	add(fbCase{name: "an unknown prompt after ACC", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS("\r\nContrasena: "), fbC(pw9)}})

	// C1c: a line out of step does not use up the prompt, so the line that
	// is in step is still the slot (a decoy that is out of step takes none).
	add(fbCase{name: "a line out of step does not use up the prompt", inc: true, tokens: []string{"Test#pw-9"}, secretLine: pw9,
		steps: []fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS(fbPrompt), {cli: true, pay: "x\r\n", adj: -1}, fbC(pw9), fbS(fbReply)}})

	// D6's E1 to E10 (7759738526, 7759938998), adopted by D1's 7759954832.
	// E1: the relay frames its messages in STX and ETX, the prompt too.
	add(fbCase{name: "E1 STX and ETX after a prompt", inc: false, tokens: []string{"Test#pw-9"}, secretLine: pw9,
		steps: []fbStep{fbS("\x02\r\n=\x03"), fbC("ACC\r\n"), fbS("\x02\r\nPassword: ?\x03"), fbC(pw9), fbS(fbReply)}})
	// E2: an empty line uses up no prompt.
	add(fbCase{name: "E2a an empty line after a known prompt", inc: true, tokens: []string{"Test#pw-9"}, secretLine: pw9,
		steps: []fbStep{fbS(fbPrompt), fbC("\r\n"), fbS("\r\n"), fbC(pw9), fbS(fbReply)}})
	add(fbCase{name: "E2b an empty line after WILL ECHO", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS("\r\nUsuario: "), fbC("Op#user\r\n"), fbS("\r\n\xff\xfb\x01Contrasena: "), fbC("\r\n"), fbS("\r\nContrasena: "), fbC(pw9)}})
	// E3: a prompt armed over an unknown one gives it back.
	add(fbCase{name: "E3a a prompt in text after WILL ECHO", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS("\r\nUsuario: "), fbC("Op#user\r\n"), fbS("\r\n\xff\xfb\x01Last password change 2026\r\nContrasena: "), fbC(pw9)}})
	add(fbCase{name: "E3b a prompt in text after ACC", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS("\r\nLast password change 2026\r\nContrasena: "), fbC(pw9)}})
	// E3 as D1's narrow form closes R1 after an access command.
	add(fbCase{name: "E3c R1 after an access command", inc: true, tokens: []string{"Test#pw-a"},
		steps: []fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS(fbPrompt), fbS("\r\n12/16 ALARM IN101\r\n"), fbC("Test#pw-a\r\n")}})
	// E4: PAS typed with a correction.
	add(fbCase{name: "E4a PAS with a backspace", inc: true, tokens: []string{"Test#n2", "Test#pw-1"}, secretLine: "Test#pw-1\r\n",
		steps: append(fbLogin("Test#pw-1"), fbC("PAX\x08S 1 Test#n2\r\n"), fbS("\r\n1 Test#n2\r\n=>"))})
	add(fbCase{name: "E4b PAS with a DEL, the reply lists", inc: true, tokens: []string{"Test#n2", "Test#pw-1"}, secretLine: "Test#pw-1\r\n",
		steps: append(fbLogin("Test#pw-1"), fbC("PAX\x7fS\r\n"), fbS("\r\n1:Test#n2\r\n=>"))})
	// E5: the device's decoder starts again at a gap.
	add(fbCase{name: "E5 a gap inside a subnegotiation", inc: true, tokens: []string{"Test#pw-9"}, secretLine: pw9,
		steps: []fbStep{fbS("\r\nlogin: \xff"), {pay: "\xfa\r\n", gap: 2}, fbC("Op#user\r\n"), fbS("\r\nPassword: "), fbC(pw9), fbS(fbReply)}})
	// E7: the WILL ECHO is read before the client's first line.
	add(fbCase{name: "E7 WILL ECHO read before the first line", inc: true, tokens: []string{"Test#pw-9"}, order: []int{0, 2, 1, 3},
		steps: []fbStep{fbS("\r\n="), fbC("2AC\r\n"), fbS("\r\n\xff\xfb\x01Contrasena: "), fbC(pw9)}})
	// E8: an access command typed ahead.
	add(fbCase{name: "E8 an access command typed ahead", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS("\r\n="), fbC("ID\r\nACC\r\n"), fbS("\r\nFID\r\n=\r\nContrasena: ?"), fbC(pw9)}})
	// E8 again: the access command read while a gap's unknown prompt is
	// armed spends that prompt, and is read as an access command all the
	// same, so the prompt after it is not read as the password's.
	add(fbCase{name: "E8b an access command that spends the unknown prompt of a gap", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{{pay: "\r\n=", gap: 5}, fbC("ACC\r\n"), fbS("\r\nContrasena: "), fbC(pw9)}})
	// E9: a forged subnegotiation that never ends.
	add(fbCase{name: "E9 a subnegotiation that never ends", inc: true, tokens: []string{"Test#pw-9"}, secretLine: pw9,
		steps: []fbStep{fbS("\r\n="), fbC("\xff\xfa"), fbC("ACC\r\n"), fbS(fbPrompt), fbC(pw9), fbS(fbReply)}})
	// E10: a forged line with an old ACK does not lower la.
	add(fbCase{name: "E10 a line with an old ACK", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS("\r\n="), fbC("ID\r\n"), fbS("\r\nFID\r\n="), {cli: true, pay: "ID\r\n", adj: 7}, {cli: true, pay: "z\r\n", adj: -1},
			fbS("\r\nOK\r\n="), fbC(pw9), fbS(fbPrompt)}})
	// A11: D6's B1 on #974 at be685b91, the WILL ECHO read before the user
	// line it follows. D3's amendment 2 (7771721683).
	add(fbCase{name: "A11 WILL ECHO read before the user line", inc: true, tokens: []string{"Test#pw-9"}, order: []int{0, 2, 1, 3, 4},
		steps: []fbStep{fbS("\r\nUsuario: "), fbC("eng\r\n"), fbS("\xff\xfb\x01"), fbS("\r\nContrasena: ?"), fbC(pw9)}})
	// E10b: the CR LF of a typed line read before the alarm it acknowledges
	// (la). The first password's line is a slot and the second is not placed.
	add(fbCase{name: "E10b an alarm inside a typed line, its CR LF read before the alarm", inc: true, tokens: []string{"Test#pw-1", "Test#pw-9"}, order: []int{0, 1, 3, 2, 4},
		steps: []fbStep{fbS(fbPrompt), fbC("Test#pw-1"), fbS("\r\n12/16 ALARM IN1\r\n"), fbC("\r\n"), fbC(pw9)}})
	// A12: D6's S1, an access command that spent a stale prompt.
	add(fbCase{name: "A12 ACC with no password asked, then 2AC, the password before its prompt", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS("\r\n=>"), fbC("ACC\r\n"), fbS(fbReply), fbC("2AC\r\n"), fbS("\r\n"), fbC(pw9), fbS("Password: ?")}})
	// E6: the reply to a covered line has not ended, and a line typed ahead
	// of it is not in step.
	add(fbCase{name: "E6 no device line end since the last line", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS(fbPrompt), fbC(pw9), fbS("Test"), fbC("ID\r\n"), fbS("#pw-9\r\n=>ID")}})

	// S2 sees a WILL ECHO that follows an unfinished subnegotiation.
	add(fbCase{name: "S2 WILL ECHO after a subnegotiation that has not ended", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS("\r\nUsuario: "), fbC("Op#user\r\n"), fbS("\r\n\xff\xfa\x18\xff\xfb\x01Contrasena: "), fbC(pw9)}})
	// S3: a gap in the device's stream, and in the client's.
	add(fbCase{name: "S3 a gap in the device's stream", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS("\r\nUsuario: "), fbC("Op#user\r\n"), {pay: "\r\nContrasena: ", gap: 5}, fbC(pw9)}})
	add(fbCase{name: "S3 a gap in the client's stream", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS(fbBanner), fbC("I"), {cli: true, pay: pw9, gap: 3}}})
	// C0: a segment that has read a prompt this stage has not.
	add(fbCase{name: "C0 a segment that read a prompt not yet read", inc: true, tokens: []string{"Test#pw-8"}, order: []int{0, 1, 3, 2},
		steps: []fbStep{fbS("\r\n"), fbC("T"), fbS("Password: "), fbC("est#pw-8\r\n")}})
	// C1: a login in one segment, the password typed ahead of its prompt.
	add(fbCase{name: "C1 a burst, the password typed ahead", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS("login: "), fbC("Op#user\r\n" + pw9), fbS(fbPrompt)}})
	// C3: each access command, in any case, after a blank, and the prompt
	// the rule does not know.
	for _, code := range []string{"ACC", "2AC", "BAC", "PAC", "AAC", "OAC", "cal", " Acc"} {
		add(fbCase{name: "C3 access command " + strings.TrimSpace(code), inc: true, tokens: []string{"Test#pw-9"},
			steps: []fbStep{fbS(fbBanner), fbC(code + "\r\n"), fbS("\r\nContrasena: "), fbC(pw9)}})
	}
	// C4: an octet outside 0x20 to 0x7E in the line.
	add(fbCase{name: "C4 a control octet in the password", inc: true, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS(fbPrompt), fbC("Test#p\x01w-9\r\n")}})

	// C0 counts a segment with a data octet only, and a bare line end is
	// not client data for S2 (D1's 7759954832 item 3).
	add(fbCase{name: "C0 a refusal read ahead is not a line", inc: false, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbS("\xff\xfd\x18"), {cli: true, pay: "\xff\xfc\x18", adj: 1}, fbS("\r\n="), fbC("ID\r\n"), fbS("\r\nFID\r\n=")}})
	add(fbCase{name: "S2 a wake is not client data", inc: false, tokens: []string{"Test#pw-9"},
		steps: []fbStep{fbC("\r\n"), fbS("\xff\xfb\x01\r\n="), fbC("QUI\r\n"), fbS("\r\n=")}})

	// The controls.
	add(fbCase{name: "control: an honest login", inc: false, tokens: []string{"Test#pw-1"}, secretLine: "Test#pw-1\r\n", keepC: []string{"ACC", "QUI"}, keepD: []string{"=>"},
		steps: append(fbLogin("Test#pw-1"), fbC("QUI\r\n"), fbS("\r\n=>"))})
	add(fbCase{name: "control: a clear echo of the password, a character at a time", inc: false, tokens: []string{"Test#pw-1"}, secretLine: "Test#pw-1\r\n",
		steps: append(append([]fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS(fbPrompt)}, fbTyped("Test#pw-1\r\n", false)...), fbS(fbReply), fbC("QUI\r\n"))})
	add(fbCase{name: "control: refusals, a wake and ID", inc: false, tokens: []string{"Test#pw-1"}, secretLine: "Test#pw-1\r\n",
		steps: []fbStep{fbS("\xff\xfd\x18\xff\xfb\x01"), fbC("\xff\xfc\x18"), fbC("\xff\xfe\x01"), fbC("\r\n"), fbS("\r\n=>"), fbC("ID\r\n"),
			fbS("\r\nFID=X\r\n=>"), fbC("ACC\r\n"), fbS(fbPrompt), fbC("Test#pw-1\r\n"), fbS(fbReply), fbC("QUI\r\n")}})
	add(fbCase{name: "control: WILL ECHO after a known prompt", inc: false, tokens: []string{"Test#pw-1"}, secretLine: "Test#pw-1\r\n",
		steps: []fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS(fbPrompt + "\xff\xfb\x01"), fbC("Test#pw-1\r\n"), fbS(fbReply)}})
	return cs
}

// TestRedactFormB is D3's section 2 table, each input a subtest, on both
// paths: no octet of a secret is stored beyond what the table says, and the
// content path is incomplete exactly where it says.
func TestRedactFormB(t *testing.T) {
	fbNamed(t, fbNamedCases())
}

// TestRedactOpenResiduals records what the rule does not close (D3's section
// 8; AP-33). Each is stored, on purpose: the test shows the residual as it
// is, so that a change to it shows here. R1: a known prompt, then other text
// from the relay, then the answer, whose line is stored by the redactor and
// hashed by the digest. It is closed after an access command (E3c) and open
// on a login with neither that nor a WILL ECHO (D1's 7759954832 item 2). R4: a forged decoy line in step, then forged relay
// data, and the node's line after both is in step.
func TestRedactOpenResiduals(t *testing.T) {
	for _, c := range []fbCase{
		{name: "R1 a known prompt, other text, then the answer, no access command", tokens: []string{"Test#pw-a"}, secretLine: "Test#pw-a\r\n",
			steps: []fbStep{fbS(fbPrompt), fbS("\r\n12/16 ALARM IN101\r\n"), fbC("Test#pw-a\r\n")}},
		{name: "R4 a forged decoy takes the slot", tokens: []string{"Test#pw-b"}, secretLine: "Test#pw-b\r\n",
			steps: []fbStep{fbS(fbBanner), fbC("ACC\r\n"), fbS(fbPrompt), fbC("x\r\n"), fbS("\r\n=>"), fbC("Test#pw-b\r\n")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			fr, cn, sn := fbBuild(c)
			cs, _ := fbStored(t, c, fr)
			if _, held := fbHeld(c, cs); !held {
				t.Errorf("the line is not stored any more: %q (an open residual has closed; D1 and D3 update AP-33 and this test)", cs)
			}
			if v := fbContent(t, c, fr, cn, sn); v.incomplete || v.open {
				t.Errorf("the content is incomplete %v, open %v: the digest holds the line in this residual", v.incomplete, v.open)
			}
		})
	}
}

// TestRedactHTTPChunkedBody: D6's B4 on #974. A chunked client request, a
// form or not, sends the direction to hRest: its body is not read as
// headers, since a body that holds a Content-Length line and a blank line
// would set a length that the next request is skipped by.
func TestRedactHTTPChunkedBody(t *testing.T) {
	s := newRsess(t, RedactConfig{}, 80)
	s.handshake()
	post := "POST /u HTTP/1.1\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n1b\r\nContent-Length: 4096\r\n\r\nabc\r\n0\r\n\r\n"
	_, reds := s.cli([]byte(post))
	wantReds(t, "a chunked request that is not a form", reds, np(po4, len(post)))
	req := "GET /y HTTP/1.1\r\nAuthorization: Basic Test#Zm9v\r\nCookie: s=Test#c1\r\n\r\n"
	out, reds := s.cli([]byte(req))
	wantReds(t, "the next request on the connection", reds, np(po4, len(req)))
	noneOf(t, "the next request on the connection", out, "Test#Zm9v")
	noneOf(t, "the next request on the connection", out, "Test#c1")
}

// TestRedactConfigPortRefusals: D6's B5 on #974. A port line that names TCP
// 21, 23 or 80, which the stage reads already, would turn that slot into
// another protocol's, and so would a second line for a port and transport.
func TestRedactConfigPortRefusals(t *testing.T) {
	var all strings.Builder
	for _, s := range RedactSlots {
		fmt.Fprintf(&all, "redaction %s on\n", s)
	}
	for _, bad := range []string{
		"port http tcp 23\n", "port ftp tcp 23\n", "port telnet tcp 23\n", "port telnet tcp 21\n", "port http tcp 21\n",
		"port telnet tcp 80\n", "port ftp tcp 80\n",
		"port ftp tcp 2300\nport http tcp 2300\n", "port http udp 8080\nport telnet udp 8080\n",
	} {
		if _, err := ReadRedactionConfig(strings.NewReader(all.String() + bad)); err == nil {
			t.Errorf("a bad file was read: %q", bad)
		}
	}
	for _, good := range []string{"port http udp 80\n", "port telnet tcp 2300\nport telnet udp 2300\n", "port http tcp 8080\n"} {
		if _, err := ReadRedactionConfig(strings.NewReader(all.String() + good)); err != nil {
			t.Errorf("a good file was refused: %q: %v", good, err)
		}
	}
	if err := (&RedactConfig{Ports: []RedactPort{{Proto: "http", Port: 23}}}).validate(); err == nil {
		t.Error("a configuration made in code, with TCP 23 read as HTTP, was taken")
	}
	if err := (&RedactConfig{Ports: []RedactPort{{Proto: "ftp", Port: 2100}, {Proto: "http", Port: 2100}}}).validate(); err == nil {
		t.Error("a configuration made in code, with a port named twice, was taken")
	}
	// The default Telnet slot still places the line on a build that was
	// given the refused line.
	s := login(t, RedactConfig{}, prompt)
	out, reds := s.cli([]byte("Test#pw-1\r\n"))
	wantReds(t, "the default Telnet port", reds, cred(po4, 11))
	noneOf(t, "the default Telnet port", out, "Test#pw-1")
}

// TestRedactFTPGap: D6's N2 on #974. A gap in the client's FTP stream
// covers the frame after it and the rest of that line, and the next line is
// read as usual.
func TestRedactFTPGap(t *testing.T) {
	s := newRsess(t, RedactConfig{}, 21)
	s.handshake()
	s.srv([]byte("220 ready\r\n"))
	_, reds := s.cli([]byte("PASS Te"))
	wantReds(t, "the first octets of PASS", reds, cred(po4+5, 2))
	s.k.cnx += 4 // "st#f" is lost
	out, reds := s.cli([]byte("tp"))
	wantReds(t, "the frame after the gap", reds, np(po4, 2))
	noneOf(t, "the frame after the gap", out, "tp")
	_, reds = s.cli([]byte("-1\r\n"))
	wantReds(t, "the rest of that line", reds, np(po4, 4))
	_, reds = s.cli([]byte("PASS Test#ftp-2\r\n"))
	wantReds(t, "the next line", reds, cred(po4+5, 10))

	// A flow joined midstream, the server's first octets and the client's.
	s = newRsess(t, RedactConfig{}, 21)
	_, reds = s.cli([]byte("PASS Te"))
	wantReds(t, "a midstream join", reds, np(po4, 7))
	_, reds = s.cli([]byte("st#f\r\n"))
	wantReds(t, "the rest of the line after a midstream join", reds, np(po4, 6))
	_, reds = s.srv([]byte("230 ok\r\n"))
	wantReds(t, "the server's reply, a midstream join", reds, np(po4, 8))
	_, reds = s.srv([]byte("230 ok\r\n"))
	wantReds(t, "the server's next line", reds)
}

// TestRedactHTTPFoldedAndBareCookie: D6's N2. A folded header line may
// continue a header that holds a slot, and a cookie token with no "=" cannot
// be placed.
func TestRedactHTTPFoldedAndBareCookie(t *testing.T) {
	s := newRsess(t, RedactConfig{}, 80)
	s.handshake()
	folded := "GET /x HTTP/1.1\r\nHost: x\r\n Cookie: a=Test#fold\r\n\r\n"
	out, reds := s.cli([]byte(folded))
	wantReds(t, "a folded line", reds, np(po4, len(folded)))
	noneOf(t, "a folded line", out, "Test#fold")

	s = newRsess(t, RedactConfig{}, 80)
	s.handshake()
	bare := "GET /y HTTP/1.1\r\nCookie: tokenonly\r\n\r\n"
	_, reds = s.cli([]byte(bare))
	wantReds(t, "a cookie token with no =, at the line end", reds, np(po4, len(bare)))
	semi := "GET /z HTTP/1.1\r\nCookie: tokenonly; b=Test#c2\r\n\r\n"
	out, reds = s.cli([]byte(semi))
	wantReds(t, "a cookie token with no =, before a semicolon", reds, np(po4, len(semi)))
	noneOf(t, "a cookie token with no =, before a semicolon", out, "Test#c2")
}

// TestRedactHTTPAuthTab: D6's N4. A tab after the scheme is a space.
func TestRedactHTTPAuthTab(t *testing.T) {
	for _, sep := range []string{"\t", " \t", "\t "} {
		s := newRsess(t, RedactConfig{}, 80)
		s.handshake()
		rest := `username="a", response="Test#r"`
		req := "GET / HTTP/1.1\r\nAuthorization: Digest" + sep + rest + "\r\n\r\n"
		out, reds := s.cli([]byte(req))
		what := fmt.Sprintf("a tab in the separator %q", sep)
		wantReds(t, what, reds, cred(po4+strings.Index(req, "username"), len(rest)))
		noneOf(t, what, out, "Test#r")
	}
	// A tab before the scheme is skipped as a blank is: the scheme stays.
	for _, lead := range []string{"\t ", " \t", "\t"} {
		s := newRsess(t, RedactConfig{}, 80)
		s.handshake()
		rest := `username="a", response="Test#r"`
		req := "GET / HTTP/1.1\r\nAuthorization:" + lead + "Digest " + rest + "\r\n\r\n"
		out, reds := s.cli([]byte(req))
		what := fmt.Sprintf("a tab before the scheme %q", lead)
		wantReds(t, what, reds, cred(po4+strings.Index(req, "username"), len(rest)))
		noneOf(t, what, out, "Test#r")
	}
}
