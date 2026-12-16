package frames

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// The random sessions of D1's item 5 on #974 (7758798205 item 6, 7759611437
// item 5), run on the redactor and on the content path with the properties
// of redact_formb_test.go, over each side's stored stream and not frame by
// frame. The seed is fixed, and a failure prints the session, so that D3's
// reference program can replay it.
//
// What a session is drawn from: a known prompt, with an access command or a
// user line before it; a burst, with the lines of a login in one segment; an
// unknown prompt after WILL ECHO; an unknown prompt after an access command;
// and PAS, in four forms, after a login. The password is typed in one
// segment or cut into up to three, or one octet a segment; the relay echoes
// nothing, each octet in clear, each octet masked, or the line in clear; the
// line ends CR LF, CR NUL or a bare CR. Then 0 to 5 faults, each one of: two
// segments merged, one split, one cut to single octets, two read in the other
// order, one never read, one read twice, and the flow read from the middle
// (the redactor only: a content path starts at a handshake).
//
// What is left out, and open (D3's section 8; AP-33): R1, a known prompt then
// other text then the answer; R4, forged data; an unknown prompt after
// neither WILL ECHO nor an access command (U-nowill); the first octets of a
// line typed before its prompt armed (B3b, B3c); a password-less relay after
// an access command; a prompt in another language that the configuration
// does not name; and the redactor's own windows (a prompt more than 128
// octets from the last line end, a line of more than 1,024 octets).
// Evidence class: simulated, CI-Linux and CI-Windows.

const fbSeed = 20261216

var fbEnds = []string{"\r\n", "\r\x00", "\r"}

type fbGen struct{ rng *rand.Rand }

func newFbGen(stream uint64) *fbGen {
	return &fbGen{rng: rand.New(rand.NewPCG(fbSeed, stream))}
}

func (g *fbGen) pick(opts []string) string { return opts[g.rng.IntN(len(opts))] }

// tok is a secret no honest text of a session holds four octets of, in the
// form that v2Label marks, so that fbPositions can say which octet of a
// stream is one.
func (g *fbGen) tok(tag string) string {
	const al = "abcdefghjkmnpqrstuvwxyz23456789"
	b := make([]byte, 6)
	for i := range b {
		b[i] = al[g.rng.IntN(len(al))]
	}
	return "Test#" + tag + string(b)
}

// accLine is the access command a client types, as a list of segments with
// the relay's echo of it: ACC, or in a third of the sessions ACC typed with
// a correction (a backspace, a delete, a Telnet erase character or erase
// line), the forms of D6's F4 (7763856231 on #974). It is typed through
// typeLine, so that a fault can cut it and then drop or swap a piece (D6's
// N6). A line that holds an IAC is not echoed.
func (g *fbGen) accLine() []fbStep {
	line := "ACC\r\n"
	if g.rng.IntN(3) == 0 {
		line = g.pick([]string{"AX\x08CC\r\n", "AX\xff\xf7CC\r\n", "ZZ\xff\xf8ACC\r\n", "A\x7fACC\r\n"})
	}
	echo := g.rng.IntN(3)
	if strings.Contains(line, "\xff") {
		echo = 0
	}
	return g.typeLine(line, echo)
}

// typeLine is a client line typed, and the relay's echo of it: echo 0 none,
// 1 each octet in clear, 2 the line in clear after the last octet, 3 each
// octet masked.
func (g *fbGen) typeLine(line string, echo int) []fbStep {
	if echo == 1 || echo == 3 {
		return fbTyped(line, echo == 3)
	}
	cuts := []int{0, len(line)}
	for range g.rng.IntN(3) {
		cuts = append(cuts, 1+g.rng.IntN(len(line)-1))
	}
	slices.Sort(cuts)
	var st []fbStep
	for i := 0; i+1 < len(cuts); i++ {
		if cuts[i] < cuts[i+1] {
			st = append(st, fbC(line[cuts[i]:cuts[i+1]]))
		}
	}
	if echo == 2 {
		st = append(st, fbS(strings.TrimRight(line, "\r\n\x00")+"\r\n"))
	}
	return st
}

var (
	fbKnown   = []string{"\r\nPassword: ?", "\r\nPasscode: ", "\r\nNew PW: ?", "\r\nENTER PWD>"}
	fbUnknown = []string{"\r\nContrasena: ", "\r\nCodigo: "}
)

// session draws a session of a class, 0 to 4, with no fault.
func (g *fbGen) session(class int) fbCase {
	tok := g.tok("p")
	pw := tok + g.pick(fbEnds)
	echo := g.rng.IntN(4)
	c := fbCase{tokens: []string{tok}, secretLine: pw}
	var st []fbStep
	reply := func() {
		st = append(st, fbS(fbReply))
		if g.rng.IntN(2) == 0 {
			st = append(st, fbC("QUI\r\n"), fbS("\r\n=>"))
		}
	}
	switch class {
	case 0: // a known prompt
		if g.rng.IntN(4) > 0 {
			st = append(st, fbS(fbBanner))
			st = append(st, g.accLine()...)
			st = append(st, fbS(g.pick(fbKnown)))
		} else {
			st = append(st, fbS("login: "))
			st = append(st, g.typeLine("Op#user\r\n", g.rng.IntN(3))...)
			st = append(st, fbS(g.pick(fbKnown)))
		}
		st = append(st, g.typeLine(pw, echo)...)
		reply()
		c.name = "known prompt"
	case 1: // a burst
		switch g.rng.IntN(3) {
		case 0:
			st = append(st, fbS("login: "), fbC("Op#user\r\n"+pw), fbS(g.pick(fbKnown)))
		case 1:
			st = append(st, fbS(fbBanner))
			st = append(st, g.accLine()...)
			st = append(st, fbS(g.pick(fbKnown)), fbC("ID\r\n"+pw))
		default:
			st = append(st, fbC("Op#user\r\n"+pw), fbS("login: "), fbS(g.pick(fbKnown)))
		}
		reply()
		c.name = "burst"
	case 2: // an unknown prompt after WILL ECHO
		st = append(st, fbS("\r\nUsuario: "))
		st = append(st, g.typeLine("Op#user\r\n", g.rng.IntN(3))...)
		st = append(st, fbS("\r\n\xff\xfb\x01"+strings.TrimPrefix(g.pick(fbUnknown), "\r\n")))
		if g.rng.IntN(2) == 0 {
			st = append(st, fbC("\xff\xfd\x01"))
		}
		st = append(st, g.typeLine(pw, echo)...)
		reply()
		c.name = "unknown prompt, WILL ECHO"
	case 3: // an unknown prompt after an access command
		st = append(st, fbS(fbBanner))
		st = append(st, g.accLine()...)
		st = append(st, fbS(g.pick(fbUnknown)))
		st = append(st, g.typeLine(pw, echo)...)
		reply()
		c.name = "unknown prompt, ACC"
	default: // PAS after a login
		st = append(st, fbS(fbBanner))
		st = append(st, g.accLine()...)
		st = append(st, fbS(g.pick(fbKnown)), fbC(tok+"\r\n"), fbS(fbReply))
		c.secretLine = tok + "\r\n"
		tok2 := g.tok("n")
		c.tokens = append(c.tokens, tok2)
		line, rsp := "PAS 1 "+tok2+"\r\n", "\r\n1 "+tok2+"\r\n=>"
		switch g.rng.IntN(4) {
		case 0:
			line = "PASSWORD 1 " + tok2 + "\r\n"
		case 1:
			line = " pas 1 " + tok2 + "\r\n"
		case 2:
			line, rsp = "PAS\r\n", "\r\n1:"+tok2+"\r\n2:"+tok2+"\r\n=>"
		}
		st = append(st, g.typeLine(line, g.rng.IntN(4))...)
		st = append(st, fbS(rsp))
		c.name = "PAS"
	}
	c.steps = st
	return c
}

// faults applies n faults to c: first the ones that change the segments, then
// the ones that change how they are read.
func (g *fbGen) faults(c *fbCase, n int) {
	ops := make([]int, n)
	for i := range ops {
		ops[i] = g.rng.IntN(7)
	}
	for _, op := range ops {
		if len(c.steps) < 2 {
			break
		}
		i := g.rng.IntN(len(c.steps))
		switch op {
		case 0: // two segments of one side merged
			if i+1 < len(c.steps) && c.steps[i].cli == c.steps[i+1].cli {
				c.steps[i].pay += c.steps[i+1].pay
				c.steps = slices.Delete(c.steps, i+1, i+2)
			}
		case 1: // one split in two
			if p := c.steps[i].pay; len(p) > 1 {
				k := 1 + g.rng.IntN(len(p)-1)
				c.steps[i].pay = p[:k]
				c.steps = slices.Insert(c.steps, i+1, fbStep{cli: c.steps[i].cli, pay: p[k:]})
			}
		case 2: // one cut to single octets
			p := c.steps[i].pay
			var one []fbStep
			for k := range len(p) {
				one = append(one, fbStep{cli: c.steps[i].cli, pay: p[k : k+1]})
			}
			c.steps = slices.Replace(c.steps, i, i+1, one...)
		}
	}
	ord := make([]int, len(c.steps))
	for i := range ord {
		ord[i] = i
	}
	c.drop, c.dup = map[int]bool{}, map[int]bool{}
	for _, op := range ops {
		switch op {
		case 3: // two read in the other order
			if len(ord) > 1 {
				j := g.rng.IntN(len(ord) - 1)
				ord[j], ord[j+1] = ord[j+1], ord[j]
			}
		case 4: // one never read
			c.drop[g.rng.IntN(len(c.steps))] = true
		case 5: // one read twice
			c.dup[g.rng.IntN(len(c.steps))] = true
		case 6: // the flow read from the middle
			c.midstream = true
			for i := range g.rng.IntN(len(c.steps)) {
				c.drop[i] = true
			}
		}
	}
	c.order = ord
}

// fbDescribe prints a session as its steps, in a form D3's reference program
// takes: C or S, the octets, the ACK adjustment, then the order read.
func fbDescribe(c fbCase) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: tokens %q, secret line %q\n", c.name, c.tokens, c.secretLine)
	for i, s := range c.steps {
		side := "S"
		if s.cli {
			side = "C"
		}
		fmt.Fprintf(&b, "  %d %s %q\n", i, side, s.pay)
	}
	fmt.Fprintf(&b, "  read in the order %v, never %v, twice %v, midstream %v", c.order, c.drop, c.dup, c.midstream)
	return b.String()
}

// TestRedactRandomSessions: 1,500 sessions of the classes above, 0 to 5
// faults each, on both paths, each held to fbCheck's two properties and to
// fbPositions': no credential octet that v2Label marks is stored, at its own
// place in its side's stream. The access command and the user line are typed
// through typeLine, and the access command is in a third of the sessions
// typed with a correction (D6's N6 and F4 on #974). It fails at 120566fd (the list of rules), where
// a relay's echo, a PAS line that is not "PAS ", a line cut across frames or
// a prompt read late leave a credential octet in a stored stream.
//
// Then 2,400 sessions of the shape that the generator lacked, which hid D6's
// B1 at be685b91 (D3's amendment 2, A11): WILL ECHO in a segment of its own,
// no access command, an unknown prompt, and a capture whose two interfaces
// are out of step (one segment read one or two places late, the ACKs true),
// with 0 to 2 faults besides. It fails at be685b91, where the redactor stores
// the password of a session in which the WILL ECHO is read before the user
// line.
func TestRedactRandomSessions(t *testing.T) {
	g := newFbGen(1)
	failed := 0
	for n := 0; n < 1500 && failed < 4; n++ {
		c := g.session(n % 5)
		g.faults(&c, (n/5)%6)
		c.name = fmt.Sprintf("session %d, %s, %d faults", n, c.name, (n/5)%6)
		msgs, _ := fbCheck(t, c)
		fr, _, _ := fbBuild(c)
		if msgs = append(msgs, fbPositions(t, c, fr)...); len(msgs) > 0 {
			failed++
			t.Errorf("%s: %s\n%s", c.name, strings.Join(msgs, "; "), fbDescribe(c))
		}
	}
	w := newFbGen(3)
	failed = 0
	for n := 0; n < 2400 && failed < 4; n++ {
		c := w.willSession(n % 2)
		w.faults(&c, (n/2)%3)
		w.skew(&c)
		c.name = fmt.Sprintf("WILL ECHO session %d, %s, %d faults, out of step", n, c.name, (n/2)%3)
		msgs, _ := fbCheck(t, c)
		fr, _, _ := fbBuild(c)
		if msgs = append(msgs, fbPositions(t, c, fr)...); len(msgs) > 0 {
			failed++
			t.Errorf("%s: %s\n%s", c.name, strings.Join(msgs, "; "), fbDescribe(c))
		}
	}
}

// willSession draws a session that session() does not: the user line, then
// IAC WILL ECHO in a segment of its own (form 1 with a line end before it),
// no access command, an unknown prompt in the next segment, and the password.
func (g *fbGen) willSession(form int) fbCase {
	tok := g.tok("w")
	pw := tok + g.pick(fbEnds)
	echo := g.rng.IntN(4)
	c := fbCase{name: "WILL ECHO of its own", tokens: []string{tok}, secretLine: pw}
	st := []fbStep{fbS("\r\nUsuario: ")}
	if g.rng.IntN(4) > 0 {
		st = append(st, fbC("Op#user\r\n")) // in one segment, which is the shape that B1 needs
	} else {
		st = append(st, g.typeLine("Op#user\r\n", g.rng.IntN(3))...)
	}
	prompt := g.pick(fbUnknown)
	if form == 1 {
		st = append(st, fbS("\r\n\xff\xfb\x01"), fbS(strings.TrimPrefix(prompt, "\r\n")))
	} else {
		st = append(st, fbS("\xff\xfb\x01"), fbS(prompt))
	}
	if g.rng.IntN(2) == 0 {
		st = append(st, fbC("\xff\xfd\x01"))
	}
	st = append(st, g.typeLine(pw, echo)...)
	st = append(st, fbS(fbReply))
	c.steps = st
	return c
}

// skew reads one segment of c one or two places later than the order it is
// read in: two capture interfaces out of step. It moves a segment of either
// side, and the ACKs stay true.
func (g *fbGen) skew(c *fbCase) {
	n := len(c.order)
	i, k := g.rng.IntN(n), 1+g.rng.IntN(2)
	if i+k >= n {
		k = n - 1 - i
	}
	if k <= 0 {
		return
	}
	v := c.order[i]
	c.order = slices.Insert(slices.Delete(c.order, i, i+1), i+k, v)
}

// own draws a session of the shape of our collector's (D2's section 1 on
// #974): an await after every send, so each line is sent after the reply to
// the last was read; the relay's negotiation answered in segments of their
// own; a wake that is a bare line end when the relay is silent; the access
// command, the relay's known prompt, the password in one segment; and the
// replies in up to three segments.
func (g *fbGen) own() fbCase {
	tok := g.tok("o")
	c := fbCase{name: "own", tokens: []string{tok}, secretLine: tok + "\r\n"}
	var st []fbStep
	if g.rng.IntN(2) == 0 {
		st = append(st, fbS("\xff\xfd\x18\xff\xfb\x01"), fbC("\xff\xfc\x18"), fbC("\xff\xfe\x01"))
	}
	if g.rng.IntN(2) == 0 {
		st = append(st, fbC("\r\n")) // the wake, the relay silent
	}
	reply := func(text string) {
		k := 1 + g.rng.IntN(3)
		if k > len(text) {
			k = 1
		}
		cuts := []int{0, len(text)}
		for range k - 1 {
			cuts = append(cuts, 1+g.rng.IntN(len(text)-1))
		}
		slices.Sort(cuts)
		for i := 0; i+1 < len(cuts); i++ {
			if cuts[i] < cuts[i+1] {
				st = append(st, fbS(text[cuts[i]:cuts[i+1]]))
			}
		}
	}
	reply("\r\n=>")
	replies := []string{"\r\nFID=SEL-751-X\r\n=>", "\r\n751 Date: 12/16/2026\r\nLevel 1\r\n=>", "\r\n=>", "\r\nSER\r\n1 12/16/26 10:01:02.003 OUT101 Asserted\r\n=>"}
	for range 1 + g.rng.IntN(2) {
		st = append(st, fbC("ID\r\n"))
		reply(g.pick(replies))
	}
	prompt := g.pick(fbKnown)
	if g.rng.IntN(4) == 0 {
		prompt += "\xff\xfb\x01"
	}
	st = append(st, fbC("ACC\r\n"))
	reply(prompt)
	st = append(st, fbC(tok+"\r\n"))
	if g.rng.IntN(4) == 0 {
		st = append(st, fbS(tok+"\r\n")) // the relay echoes the line in clear
	}
	reply("\r\nLevel 1\r\n=>")
	for range g.rng.IntN(4) {
		st = append(st, fbC(g.pick([]string{"SER 5\r\n", "TIM\r\n", "ID\r\n"})))
		reply(g.pick(replies))
	}
	st = append(st, fbC("QUI\r\n"))
	reply("\r\n=>")
	c.steps = st
	return c
}

// TestRedactOwnSessions: D3's check that the rule raises no false incomplete
// on the shape of our collector's own sessions (D1's item 5, "our own session
// shape with 0 false incomplete"). 600 sessions: the content is complete and
// its digest is the collector's, and the redactor covers the password line
// and nothing else on the client's side.
func TestRedactOwnSessions(t *testing.T) {
	g := newFbGen(2)
	failed := 0
	for n := 0; n < 600 && failed < 4; n++ {
		c := g.own()
		c.name = fmt.Sprintf("own session %d", n)
		fr, _, _ := fbBuild(c)
		msgs, v := fbCheck(t, c)
		if v.incomplete || v.open || v.conflicts != 0 {
			msgs = append(msgs, fmt.Sprintf("the content is incomplete %v, open %v, conflicts %d", v.incomplete, v.open, v.conflicts))
		}
		if cs, _ := fbStored(t, c, fr); !bytes.Equal(cs, fbMasked(c)) {
			msgs = append(msgs, fmt.Sprintf("the client's side is stored as %q, want %q: the redactor covered a line that is not the password line", cs, fbMasked(c)))
		}
		if len(msgs) > 0 {
			failed++
			t.Errorf("%s: %s\n%s", c.name, strings.Join(msgs, "; "), fbDescribe(c))
		}
	}
}

// fbMasked is the client's stream with the secret line as 0x2A octets.
func fbMasked(c fbCase) []byte {
	var b strings.Builder
	for _, s := range c.steps {
		if s.cli {
			b.WriteString(s.pay)
		}
	}
	return []byte(strings.Replace(b.String(), c.secretLine, strings.Repeat("*", len(c.secretLine)), 1))
}
