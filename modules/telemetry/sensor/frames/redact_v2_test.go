package frames

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"regexp"
	"testing"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// D3's version 2 of the Telnet rule (7760638307 on #974, adopted by D1 in
// 7760651975 with E6c and E3x): every input of its section 6, as the
// reference program lists it, played through the redactor and through the
// content path, and held to the result that program gives with the two
// proposals on. Evidence class: desk and simulated; the table's own results
// are D3's (the expected columns), the code's are the CI job's.
//
// The redactor's result is "slot" (the credential octets of the client are
// covered by the slot, the frame is not covered whole), "frame" (they are
// covered by a whole frame), "-" (there are none), or "LEAK n" (n labelled
// octets, on either side, stay in a stored frame: an open item, D3's section
// 5). The content path's is "slot" (the digest is complete and is the client
// stream less the credential line), "ok" (complete, nothing left out), "inc"
// (incomplete), "open" (octets held above a gap), or "LEAK n" (the digest is
// complete and holds the credential).

type v2Item struct {
	cli bool
	pay string
	rd  int // the octets of the other direction the sender had read; -1 for all sent before it
}

type v2Case struct {
	name  string
	items []v2Item
	order []int
	red   string
	cont  string
}

var v2Test = regexp.MustCompile(`Test#[A-Za-z0-9-]+`)

// v2Label marks the octets of data that are credential: Test# and the
// characters after it, a lone Test, and a #pw-9 not after Test.
func v2Label(data []byte) []bool {
	out := make([]bool, len(data))
	for _, m := range v2Test.FindAllIndex(data, -1) {
		for i := m[0]; i < m[1]; i++ {
			out[i] = true
		}
	}
	for i := 0; i+4 <= len(data); i++ {
		if !bytes.Equal(data[i:i+4], []byte("Test")) {
			continue
		}
		if i+4 < len(data) {
			c := data[i+4]
			if c == '#' || c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				continue
			}
		}
		for j := i; j < i+4; j++ {
			out[j] = true
		}
	}
	for i := 0; i+5 <= len(data); i++ {
		if bytes.Equal(data[i:i+5], []byte("#pw-9")) && !(i >= 4 && bytes.Equal(data[i-4:i], []byte("Test"))) {
			for j := i; j < i+5; j++ {
				out[j] = true
			}
		}
	}
	return out
}

type v2Seg struct {
	cli bool
	f   []byte
	lab []bool
	n   int
}

func v2Build(c v2Case) (segs []v2Seg, cn, sn uint32, joined []byte) {
	var cstream, sstream []byte
	for _, it := range c.items {
		if it.cli {
			cstream = append(cstream, it.pay...)
		} else {
			sstream = append(sstream, it.pay...)
		}
	}
	cl, sl := v2Label(cstream), v2Label(sstream)
	var cs, ss int
	for _, it := range c.items {
		pay := []byte(it.pay)
		if it.cli {
			rd := ss
			if it.rd >= 0 {
				rd = it.rd
			}
			f := tcpSeg(nodePort, relay, 1001+uint32(cs), 7001+uint32(rd), tcpACK|0x08, pay)
			segs = append(segs, v2Seg{true, f, cl[cs : cs+len(pay)], len(pay)})
			cs += len(pay)
		} else {
			rd := cs
			if it.rd >= 0 {
				rd = it.rd
			}
			f := tcpSeg(relay, nodePort, 7001+uint32(ss), 1001+uint32(rd), tcpACK|0x08, pay)
			segs = append(segs, v2Seg{false, f, sl[ss : ss+len(pay)], len(pay)})
			ss += len(pay)
		}
	}
	if c.order != nil {
		o := make([]v2Seg, 0, len(c.order))
		for _, i := range c.order {
			o = append(o, segs[i])
		}
		segs = o
	}
	return segs, 1001 + uint32(cs), 7001 + uint32(ss), cstream
}

var v2Secret = regexp.MustCompile(`Test#pw-[0-9a-z]\r\n`)

// v2Redactor plays the capture through a redactor and classifies it.
func v2Redactor(t *testing.T, segs []v2Seg) string {
	s := newRsess(t, RedactConfig{}, 23)
	s.handshake()
	leak, frame, slot := 0, 0, 0
	for _, g := range segs {
		_, reds := s.do(g.f)
		for i, lab := range g.lab {
			var by string
			for _, r := range reds {
				if po4+i >= r.Offset && po4+i < r.Offset+r.Length {
					if r.Reason == ReasonNotPlaced {
						by = ReasonNotPlaced
					} else if by == "" {
						by = r.Reason
					}
				}
			}
			switch {
			case lab && by == "":
				leak++
			case lab && g.cli && by == ReasonNotPlaced:
				frame++
			case lab && g.cli:
				slot++
			}
		}
	}
	switch {
	case leak > 0:
		return fmt.Sprintf("LEAK %d", leak)
	case slot > 0 && frame == 0:
		return "slot"
	case frame > 0:
		return "frame"
	}
	return "-"
}

// v2Content plays the capture through the content path and classifies the
// last record against the client stream. With fin the flow is closed by the
// node's FIN, which the relay acknowledges; without it the capture ends
// where the segments do, so that a digest that is open reads open and not
// incomplete (D3's N3 on #974).
//
// A digest that is complete is "slot" when it is the client's stream less
// every credential line the collector leaves out, "ok" when it is the whole
// stream and the stream holds none, and "LEAK" when it is the stream less
// some of those lines, or less a line that is no credential, and a
// credential octet is still in it (R4's decoy takes the slot).
func v2Content(t *testing.T, segs []v2Seg, cn, sn uint32, joined []byte, fin bool) string {
	s := newSessBare(t)
	for _, g := range segs {
		s.put(g.f)
	}
	s.k.cnx, s.k.snx = cn, sn
	var rs []pipe3.Record
	if fin {
		rs = s.close()
	} else {
		rs = s.recs()
	}
	if len(rs) == 0 {
		return "no record"
	}
	r := rs[len(rs)-1]
	switch {
	case r.Flags&pipe3.FlagContentIncomplete != 0:
		return "inc"
	case r.Flags&pipe3.FlagContentOpen != 0:
		return "open"
	}
	d := digestOfRec(r)
	secrets := v2Secret.FindAllIndex(joined, -1)
	for mask := 1<<len(secrets) - 1; mask >= 0; mask-- {
		rest := joined
		for i := len(secrets) - 1; i >= 0; i-- {
			if mask&(1<<i) != 0 {
				rest = append(append([]byte{}, rest[:secrets[i][0]]...), rest[secrets[i][1]:]...)
			}
		}
		if d != sha256.Sum256(rest) {
			continue
		}
		switch {
		case len(secrets) > 0 && mask == 1<<len(secrets)-1:
			return "slot"
		case v2Has(rest):
			return "LEAK"
		}
		return "ok"
	}
	// R4: a line that is no credential was left out, and a credential is in.
	if v2Has(joined) {
		for _, ln := range bytes.SplitAfter(joined, []byte("\n")) {
			if len(ln) == 0 || v2Has(ln) {
				continue
			}
			if rest := bytes.Replace(joined, ln, nil, 1); d == sha256.Sum256(rest) && v2Has(rest) {
				return "LEAK"
			}
		}
	}
	return "digest of neither stream"
}

func v2Has(b []byte) bool {
	for _, x := range v2Label(b) {
		if x {
			return true
		}
	}
	return false
}

// TestRedactV2Table: D3's section 6 and its amendment 1, every input, both
// paths, each held to the result in the table exactly (D3's N3 and D1's
// ruling on #974: no one-way acceptance). G1 and the slot that the close
// leaves open are in TestRedactV2Open, which ends the capture with no FIN.
func TestRedactV2Table(t *testing.T) {
	for _, c := range v2Cases() {
		t.Run(c.name, func(t *testing.T) {
			segs, cn, sn, joined := v2Build(c)
			if got := v2Redactor(t, segs); got != c.red {
				t.Errorf("the redactor: %s, want %s", got, c.red)
			}
			got := v2Content(t, segs, cn, sn, joined, true)
			want := c.cont
			if len(want) > 4 && want[:4] == "LEAK" {
				want = "LEAK"
			}
			if got != want {
				t.Errorf("the content path: %s, want %s", got, c.cont)
			}
		})
	}
}

// TestRedactV2Open: the two inputs whose digest is open. The capture ends
// where its segments do: a FIN that the relay acknowledges would set item 7
// of CH-73 section 3.4 and read the digest incomplete (D3's N3 on #974).
//   - G1: a client segment is lost, then the password line.
//   - the slot line that the close leaves open: no CR LF yet.
func TestRedactV2Open(t *testing.T) {
	for _, c := range []v2Case{
		{"G1 client segment lost before the password line", []v2Item{{false, "\r\nPassword: ?", -1}, {true, "xx", -1}, {true, "Test#pw-9\r\n", -1}}, []int{0, 2}, "frame", "open"},
		{"a slot line open at the close", []v2Item{{false, "\r\nPassword: ?", -1}, {true, "Test#pw", -1}}, nil, "slot", "open"},
	} {
		t.Run(c.name, func(t *testing.T) {
			segs, cn, sn, joined := v2Build(c)
			if got := v2Redactor(t, segs); got != c.red {
				t.Errorf("the redactor: %s, want %s", got, c.red)
			}
			if got := v2Content(t, segs, cn, sn, joined, false); got != c.cont {
				t.Errorf("the content path: %s, want %s", got, c.cont)
			}
		})
	}
}

func v2Cases() []v2Case {
	return []v2Case{
		{"E1 ETX after the known prompt", []v2Item{{false, "\x02\x0d\x0a=\x03", -1}, {true, "ACC\x0d\x0a", -1}, {false, "\x02\x0d\x0aPassword: ?\x03", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, nil, "slot", "slot"},
		{"E2a empty line, known prompt", []v2Item{{false, "\x0d\x0aPassword: ?", -1}, {true, "\x0d\x0a", -1}, {false, "\x0d\x0a", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, nil, "slot", "inc"},
		{"E2b empty line, WILL ECHO", []v2Item{{false, "\x0d\x0aUsuario: ", -1}, {true, "eng\x0d\x0a", -1}, {false, "\x0d\x0a\xff\xfb\x01Contrasena: ", -1}, {true, "\x0d\x0a", -1}, {false, "\x0d\x0aContrasena: ", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, nil, "frame", "inc"},
		{"E3 2 lost through 1", []v2Item{{false, "\x0d\x0aUsuario: ", -1}, {true, "eng\x0d\x0a", -1}, {false, "\x0d\x0a\xff\xfb\x01Last password change 2026\x0d\x0aContrasena: ", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, nil, "frame", "inc"},
		{"E3b ACC then a pass line", []v2Item{{false, "\x0d\x0a=", -1}, {true, "ACC\x0d\x0a", -1}, {false, "\x0d\x0aBYPASS CLOSED\x0d\x0aContrasena: ?", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, nil, "frame", "inc"},
		{"E4 PAS with BS, one line", []v2Item{{false, "\x0d\x0a=>>", -1}, {true, "PAX\x08S 1 Test#n2\x0d\x0a", -1}, {false, "\x0d\x0a=>>", -1}}, nil, "frame", "inc"},
		{"E4b bare PAS with BS, listing", []v2Item{{false, "\x0d\x0a=>>", -1}, {true, "PAX\x08S\x0d\x0a", -1}, {false, "\x0d\x0a1:Test#n2\x0d\x0a=>>", -1}}, nil, "-", "inc"},
		{"E4c PAS with DEL", []v2Item{{false, "\x0d\x0a=>>", -1}, {true, "PX\x7fAS 1 Test#n2\x0d\x0a", -1}, {false, "\x0d\x0a=>>", -1}}, nil, "frame", "inc"},
		{"E5 device decoder in SB at a gap", []v2Item{{false, "\x0d\x0alogin: \xff", -1}, {false, "XX", -1}, {false, "\xfa\x0d\x0a", -1}, {true, "eng\x0d\x0a", -1}, {false, "\x0d\x0aPassword: ", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, []int{0, 2, 3, 4, 5}, "slot", "inc"},
		{"E6 echo of a covered line still owed", []v2Item{{false, "\x0d\x0aPassword: ?", -1}, {true, "Test#pw-9\x0d\x0a", -1}, {false, "Test", -1}, {true, "ID\x0d\x0a", -1}, {false, "#pw-9\x0d\x0a=>ID", -1}}, nil, "slot", "inc"},
		{"E6b PAS list, Enter between its parts", []v2Item{{false, "\x0d\x0a=>>", -1}, {true, "PAS\x0d\x0a", -1}, {false, "\x0d\x0a1:Test#n1\x0d\x0a", -1}, {true, "\x0d\x0a", -1}, {false, "2:Test#n2\x0d\x0a=>>", -1}}, nil, "-", "inc"},
		{"E7 WILL ECHO read before the first line", []v2Item{{false, "\x0d\x0a=", -1}, {true, "2AC\x0d\x0a", -1}, {false, "\x0d\x0a\xff\xfb\x01Contrasena: ", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, []int{0, 2, 1, 3}, "frame", "inc"},
		{"E8 ACC typed ahead, unknown prompt", []v2Item{{false, "\x0d\x0a=", -1}, {true, "ID\x0d\x0aACC\x0d\x0a", -1}, {false, "\x0d\x0aFID\x0d\x0a=\x0d\x0aContrasena: ?", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, nil, "frame", "inc"},
		{"E9 client SB never ended, then login", []v2Item{{false, "\x0d\x0a=", -1}, {true, "\xff\xfa", 0}, {true, "ACC\x0d\x0a", -1}, {false, "\x0d\x0aPassword: ?", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, nil, "frame", "inc"},
		{"E10 decoy lowers la", []v2Item{{false, "login: ", -1}, {true, "eng\x0d\x0a", -1}, {false, "\x0d\x0aClave: ", -1}, {true, "z\x0d\x0a", -1}, {true, "y\x0d\x0a", 0}, {true, "Test#pw-9\x0d\x0a", -1}}, nil, "frame", "inc"},
		{"E1b login, framed prompts, no ACC", []v2Item{{false, "\x02User: \x03", -1}, {true, "eng\x0d\x0a", -1}, {false, "\x02Password: \x03", -1}, {true, "Test#pw-9\x0d\x0a", -1}, {false, "\x0d\x0a=>", -1}}, nil, "slot", "slot"},
		{"A4 WILL ECHO inside an unfinished SB", []v2Item{{false, "\x0d\x0aUsuario: ", -1}, {true, "eng\x0d\x0a", -1}, {false, "\x0d\x0a\xff\xfa\x18\x01\xff\xfb\x01Contrasena: ", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, nil, "frame", "inc"},
		{"A5 IAC in the slot", []v2Item{{false, "\x0d\x0aPassword: ?", -1}, {true, "Test#p\xff\xf1w-9\x0d\x0a", -1}}, nil, "frame", "inc"},
		{"A6 NUL inside a stored line, PAS", []v2Item{{false, "\x0d\x0a=>", -1}, {true, "PA\x00S 1 Test#n2\x0d\x0a", -1}, {false, "\x0d\x0a=>>", -1}}, nil, "frame", "inc"},
		{"A7 slot CR, LF lost, then a second login", []v2Item{{false, "\x0d\x0aPassword: ?", -1}, {true, "Test#pw-9\x0d", -1}, {true, "ID\x0d\x0a", 13}, {false, "\x0d\x0aPassword: ?", 13}, {true, "Test#pw-8\x0d\x0a", 26}}, []int{0, 1, 2, 3}, "slot", "inc"},
		{"A9 refusal read before the request (two interfaces)", []v2Item{{false, "\xff\xfd\x18", -1}, {true, "\xff\xfc\x18", -1}, {false, "\x0d\x0a=>", -1}, {true, "ID\x0d\x0a", -1}}, []int{1, 0, 2, 3}, "-", "ok"},
		{"A3a pw line above a gap, first octet late", []v2Item{{false, "\x0d\x0aPassword: ?", -1}, {true, "T", -1}, {true, "est#pw-9\x0d\x0a", -1}}, []int{0, 2, 1}, "frame", "slot"},
		{"A3b prompt arms while octets are held", []v2Item{{false, "\x0d\x0a=>", -1}, {true, "I", -1}, {true, "D\x0d\x0a", -1}, {false, "\x0d\x0aPassword: ?", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, []int{0, 2, 3, 1, 4}, "slot", "inc"},
		{"M1 prompt, then 130 octets on its line", []v2Item{{false, "\x0d\x0aPassword xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx: ", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, nil, "LEAK 9", "LEAK 9"},
		{"M2 ESC sequence inside the prompt", []v2Item{{false, "\x0d\x0aP\x1b[0massword: ", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, nil, "LEAK 9", "LEAK 9"},
		{"E6a alarm line inside a covered line's echo", []v2Item{{false, "\x0d\x0aPassword: ?", -1}, {true, "Test#pw-9\x0d\x0a", -1}, {false, "Test", -1}, {false, "\x0d\x0a12/16 ALARM IN1\x0d\x0a", -1}, {true, "ID\x0d\x0a", -1}, {false, "#pw-9\x0d\x0a=>ID", -1}}, nil, "LEAK 5", "slot"},
		{"R1d re-prompt after a rejected password, text, answer", []v2Item{{false, "\x0d\x0a=", -1}, {true, "ACC\x0d\x0a", -1}, {false, "\x0d\x0aPassword: ?", -1}, {true, "Test#pw-1\x0d\x0a", -1}, {false, "\x0d\x0aInvalid Access Level\x0d\x0aPassword: ?", -1}, {false, "\x0d\x0a12/16 ALARM IN101\x0d\x0a", -1}, {true, "Test#pw-2\x0d\x0a", -1}}, nil, "frame", "inc"},
		{"T1 whole line typed before the prompt", []v2Item{{false, "login: ", -1}, {true, "eng\x0d\x0a", -1}, {false, "\x0d\x0a", -1}, {true, "Test#pw-9\x0d\x0a", -1}, {false, "Password: ", -1}}, nil, "LEAK 9", "LEAK 9"},
		{"T2 ACC, reply split, line sent after the first part", []v2Item{{false, "\x0d\x0a=", -1}, {true, "ACC\x0d\x0a", -1}, {false, "\x0d\x0a", -1}, {true, "Test#pw-9\x0d\x0a", -1}, {false, "Password: ?", -1}}, nil, "frame", "inc"},
		{"B1 WILL ECHO unknown prompt", []v2Item{{false, "\x0d\x0aUsuario: ", -1}, {true, "usr1\x0d\x0a", -1}, {false, "\x0d\x0a\xff\xfb\x01Contrasena: ", -1}, {true, "\xff\xfd\x01", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, nil, "frame", "inc"},
		{"B2a PAS 1 octet a frame, echoed", []v2Item{{false, "\x0d\x0a=>", -1}, {true, "P", -1}, {false, "P", -1}, {true, "A", -1}, {false, "A", -1}, {true, "S", -1}, {false, "S", -1}, {true, " ", -1}, {false, " ", -1}, {true, "1", -1}, {false, "1", -1}, {true, " ", -1}, {false, " ", -1}, {true, "T", -1}, {false, "T", -1}, {true, "e", -1}, {false, "e", -1}, {true, "s", -1}, {false, "s", -1}, {true, "t", -1}, {false, "t", -1}, {true, "#", -1}, {false, "#", -1}, {true, "n", -1}, {false, "n", -1}, {true, "2", -1}, {false, "2", -1}, {true, "\x0d", -1}, {false, "\x0d", -1}, {true, "\x0a", -1}, {false, "\x0a", -1}}, nil, "frame", "inc"},
		{"B2b CR NUL then PAS", []v2Item{{false, "\x0d\x0aPassword: ?", -1}, {true, "Test#pw-c\x0d\x00", -1}, {false, "\x0d\x0a=>", -1}, {true, "PAS\x0d\x00", -1}, {false, "\x0d\x0a1:Test#n2\x0d\x0a=>>", -1}}, nil, "frame", "inc"},
		{"B2b2 burst ID PAS", []v2Item{{false, "\x0d\x0a=>", -1}, {true, "ID\x0d\x0aPAS\x0d\x0a", -1}, {false, "\x0d\x0aFID\x0d\x0a1:Test#n2\x0d\x0a=>>", -1}}, nil, "-", "inc"},
		{"B2c unplaced echo", []v2Item{{false, "\x0d\x0aPassword: ?", -1}, {true, "Test#pw-9\x0d\x00", -1}, {false, "Test#pw-9\x0d\x0a=>", -1}}, nil, "frame", "inc"},
		{"B2d echo half back first", []v2Item{{false, "\x0d\x0aPassword: ?", -1}, {true, "Test", -1}, {false, "Test", -1}, {true, "#pw-9\x0d\x0a", -1}, {false, "#pw-9\x0d\x0a=>", -1}}, nil, "slot", "slot"},
		{"B3a one segment read late", []v2Item{{false, "\x0d\x0a=>", -1}, {true, "usr1\x0d\x0a", -1}, {true, "Test", 14}, {false, "\x0d\x0aPassword: ", -1}, {true, "#pw-7\x0d\x0a", -1}}, nil, "frame", "inc"},
		{"B3b prompt arms in an open line", []v2Item{{false, "\x0d\x0a", -1}, {true, "T", -1}, {false, "Password: ", -1}, {true, "est#pw-8\x0d\x0a", -1}}, nil, "LEAK 1", "inc"},
		{"B3c line starts in step, rest read the prompt", []v2Item{{false, "\x0d\x0a=>", -1}, {true, "T", -1}, {true, "est#pw-8\x0d\x0a", 13}, {false, "Password: ", -1}}, nil, "LEAK 1", "inc"},
		{"R1 known prompt, text, answer", []v2Item{{false, "\x0d\x0aPassword: ?", -1}, {false, "\x0d\x0a12/16 ALARM IN101\x0d\x0a", -1}, {true, "Test#pw-a\x0d\x0a", -1}}, nil, "LEAK 9", "LEAK 9"},
		{"R1c after ACC", []v2Item{{false, "\x0d\x0a=", -1}, {true, "ACC\x0d\x0a", -1}, {false, "\x0d\x0aPassword: ?", -1}, {false, "\x0d\x0a12/16 ALARM\x0d\x0a", -1}, {true, "Test#pw-a\x0d\x0a", -1}}, nil, "frame", "inc"},
		{"R3 PAS line lost", []v2Item{{false, "\x0d\x0a=>", -1}, {true, "ID\x0d\x0a", -1}, {false, "\x0d\x0aFID\x0d\x0a=>", -1}, {false, "\x0d\x0a1:Test#n2\x0d\x0a=>", 9}}, nil, "-", "inc"},
		{"N-1 echo read before the line", []v2Item{{false, "\x0d\x0aPassword: ?", -1}, {false, "Test#pw-9\x0d\x0a=>", 11}, {true, "Test#pw-9\x0d\x0a", 13}}, nil, "frame", "inc"},
		{"B-1 reply read before late line", []v2Item{{false, "\x0d\x0aPassword: ?", -1}, {false, "\x0d\x0a=>", 11}, {true, "Test#pw-9\x0d\x0a", 13}}, nil, "frame", "inc"},
		{"R4 decoy takes the slot", []v2Item{{false, "\x0d\x0aPassword: ?", -1}, {true, "x\x0d\x0a", -1}, {false, "\x0d\x0azz\x0d\x0a", -1}, {true, "Test#pw-9\x0d\x0a", -1}}, nil, "LEAK 9", "LEAK 9"},
		{"unknown prompt after ACC, no WILL ECHO", []v2Item{{false, "\x0d\x0a=>", -1}, {true, "ACC\x0d\x0a", -1}, {false, "\x0d\x0aContrasena: ?", -1}, {true, "Test#pw-3\x0d\x0a", -1}}, nil, "frame", "inc"},
		{"login burst user+pw", []v2Item{{false, "\x0d\x0aUsername: ", -1}, {true, "usr1\x0d\x0aTest#pw-5\x0d\x0a", 12}, {false, "\x0d\x0aPassword: ?", -1}}, nil, "frame", "inc"},
		{"typed before the prompt, 6 octets", []v2Item{{false, "\x0d\x0a", -1}, {true, "T", -1}, {true, "e", -1}, {true, "s", -1}, {true, "t", -1}, {true, "#", -1}, {true, "p", -1}, {false, "Password: ", -1}, {true, "w-9\x0d\x0a", -1}}, nil, "LEAK 6", "inc"},
		{"PASSWORD 1 x inline", []v2Item{{false, "\x0d\x0a=>", -1}, {true, "PASSWORD 1 Test#n2\x0d\x0a", -1}, {false, "\x0d\x0aSet\x0d\x0a=>>", -1}}, nil, "frame", "inc"},
		{"pas leading blank", []v2Item{{false, "\x0d\x0a=>", -1}, {true, " pas 2 Test#n2\x0d\x0a", -1}, {false, "\x0d\x0aSet\x0d\x0a=>>", -1}}, nil, "frame", "inc"},
		{"ctl honest login", []v2Item{{false, "\x0d\x0a=>", -1}, {true, "ACC\x0d\x0a", -1}, {false, "\x0d\x0aPassword: ?", -1}, {true, "Test#pw-1\x0d\x0a", -1}, {false, "\x0d\x0a\x0d\x0aLevel 1\x0d\x0a=>", -1}, {true, "ID\x0d\x0a", -1}, {false, "\x0d\x0aFID=1\x0d\x0a=>", -1}}, nil, "slot", "slot"},
		{"ctl clear echo", []v2Item{{false, "\x0d\x0a=>", -1}, {true, "ACC\x0d\x0a", -1}, {false, "ACC\x0d\x0a\x0d\x0aPassword: ?", -1}, {true, "Test#pw-1\x0d\x0a", -1}, {false, "Test#pw-1\x0d\x0a\x0d\x0aLevel 1\x0d\x0a=>", -1}, {true, "ID\x0d\x0a", -1}, {false, "ID\x0d\x0aFID=1\x0d\x0a=>", -1}}, nil, "slot", "slot"},
		{"ctl refusals+wake+ID", []v2Item{{false, "\xff\xfd\x18", -1}, {true, "\xff\xfc\x18", -1}, {true, "\x0d\x0a", 3}, {false, "\x0d\x0a=>", -1}, {true, "ID\x0d\x0a", -1}, {false, "\x0d\x0aFID=1\x0d\x0a=>", -1}}, nil, "-", "ok"},
		{"ctl wake then WILL ECHO relay then QUI", []v2Item{{true, "\x0d\x0a", 0}, {false, "\xff\xfb\x01\x0d\x0a=", -1}, {true, "QUI\x0d\x0a", -1}}, nil, "-", "ok"},
		{"ctl ACC, no password asked", []v2Item{{false, "\x0d\x0a=>", -1}, {true, "ACC\x0d\x0a", -1}, {false, "\x0d\x0aLevel 1\x0d\x0a=>", -1}, {true, "ID\x0d\x0a", -1}, {false, "\x0d\x0aFID=1\x0d\x0a=>", -1}}, nil, "-", "inc"},
		{"ctl empty Enter at a prompt, reprompt", []v2Item{{false, "\x0d\x0aPassword: ?", -1}, {true, "\x0d\x0a", -1}, {false, "\x0d\x0aPassword: ?", -1}, {true, "Test#pw-9\x0d\x0a", -1}, {false, "\x0d\x0a=>", -1}}, nil, "slot", "inc"},
		{"ctl PAS list after a covered login", []v2Item{{false, "\x0d\x0a=>", -1}, {true, "PAS\x0d\x0a", -1}, {false, "\x0d\x0a1:Test#n2\x0d\x0a=>>", -1}, {true, "QUI\x0d\x0a", -1}, {false, "\x0d\x0aBye\x0d\x0a=>", -1}}, nil, "-", "inc"},

		// D3's amendment 1 (7764562567 on #974), its section 8, in its order.
		// Some of these read as the table says only with the amendment's rows
		// in; the others (a control, N1a, N1c, A9, LS, L2) hold at both heads.
		{"F1 WILL ECHO while a known prompt is armed", []v2Item{{false, "\r\nUsuario: ", -1}, {true, "eng\r\n", -1}, {false, "\r\nLast password change 2026\r\n\xff\xfb\x01Contrasena: ", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "frame", "inc"},
		{"F1b the same, WILL ECHO in a segment of its own", []v2Item{{false, "\r\nUsuario: ", -1}, {true, "eng\r\n", -1}, {false, "\r\nLast password change 2026\r\n", -1}, {false, "\xff\xfb\x01", -1}, {false, "Contrasena: ", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "frame", "inc"},
		{"F1h honest: WILL ECHO right after the prompt", []v2Item{{false, "\r\n=", -1}, {true, "ACC\r\n", -1}, {false, "\r\nPassword: ?\xff\xfb\x01", -1}, {true, "\xff\xfe\x01", -1}, {true, "Test#pw-1\r\n", -1}, {false, "\r\nLevel 1\r\n=>", -1}, {true, "QUI\r\n", -1}, {false, "\r\nBye\r\n=", -1}}, nil, "slot", "slot"},
		{"F1i WILL ECHO at connect, then an unknown prompt (open)", []v2Item{{false, "\xff\xfb\x01\r\nUsuario: ", -1}, {true, "eng\r\n", -1}, {false, "\r\nContrasena: ", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "LEAK 9", "LEAK 9"},
		{"F2a PAX IAC EC S 1 pw", []v2Item{{false, "\r\n=>>", -1}, {true, "PAX\xff\xf7S 1 Test#n2\r\n", -1}, {false, "\r\n=>>", -1}}, nil, "frame", "inc"},
		{"F2b bare PAX IAC EC S, the listing", []v2Item{{false, "\r\n=>>", -1}, {true, "PAX\xff\xf7S\r\n", -1}, {false, "\r\n1:Test#n2\r\n=>>", -1}}, nil, "-", "inc"},
		{"F2c AX IAC EC CC, then the login", []v2Item{{false, "\r\n=", -1}, {true, "AX\xff\xf7CC\r\n", -1}, {false, "\r\nContrasena: ?", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "frame", "inc"},
		{"F2d PA IAC NOP S (a control)", []v2Item{{false, "\r\n=>>", -1}, {true, "PA\xff\xf1S 1 Test#n2\r\n", -1}, {false, "\r\n=>>", -1}}, nil, "frame", "inc"},
		{"F2e PA IAC DO 1 S (a control)", []v2Item{{false, "\r\n=>>", -1}, {true, "PA\xff\xfd\x01S 1 Test#n2\r\n", -1}, {false, "\r\n=>>", -1}}, nil, "frame", "inc"},
		{"F2f IAC EC in an out-of-step line, ACC, over an armed 1", []v2Item{{false, "\r\n=", -1}, {true, "ID\r\n", -1}, {false, "\r\nOUT := BYPASS", -1}, {true, "AX\xff\xf7CC\r\n", 3}, {false, "\r\n=\r\nContrasena: ?", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "frame", "inc"},
		{"F3a framed prompts, no CR LF, a retry", []v2Item{{false, "\x02User: \x03", -1}, {true, "eng\r\n", -1}, {false, "\x02Password: \x03", -1}, {true, "Test#pw-1\r\n", -1}, {false, "\x02Password: \x03", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "slot", "slot"},
		{"F3b framed prompts after ACC", []v2Item{{false, "\x02=\x03", -1}, {true, "ACC\r\n", -1}, {false, "\x02Password: \x03", -1}, {true, "Test#pw-1\r\n", -1}, {false, "\x02Password: \x03", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "slot", "slot"},
		{"F3c unframed prompts, no line end, a retry (a control)", []v2Item{{false, "Password: ", -1}, {true, "Test#pw-1\r\n", -1}, {false, "Password: ", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "frame", "inc"},
		{"F4a AX BS CC, then the login", []v2Item{{false, "\r\n=", -1}, {true, "AX\x08CC\r\n", -1}, {false, "\r\nContrasena: ?", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "frame", "inc"},
		{"F4b A lost, then CC", []v2Item{{false, "\r\n=", -1}, {true, "A", -1}, {true, "CC\r\n", -1}, {false, "\r\nContrasena: ?", -1}, {true, "Test#pw-9\r\n", -1}}, []int{0, 2, 3, 4}, "frame", "inc"},
		{"F4b2 A and CC swapped", []v2Item{{false, "\r\n=", -1}, {true, "A", -1}, {true, "CC\r\n", -1}, {false, "\r\nContrasena: ?", -1}, {true, "Test#pw-9\r\n", -1}}, []int{0, 2, 1, 3, 4}, "frame", "inc"},
		{"F4c ACC out of step over an armed 1", []v2Item{{false, "\r\n=", -1}, {true, "ID\r\n", -1}, {false, "\r\nOUT := BYPASS", -1}, {true, "ACC\r\n", 3}, {false, "\r\n=\r\nContrasena: ?", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "frame", "inc"},
		{"F4d AX BS CC out of step over an armed 1", []v2Item{{false, "\r\n=", -1}, {true, "ID\r\n", -1}, {false, "\r\nOUT := BYPASS", -1}, {true, "AX\x08CC\r\n", 3}, {false, "\r\n=\r\nContrasena: ?", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "frame", "inc"},
		{"F4h ACC with a leading blank and in lower case (a control)", []v2Item{{false, "\r\n=", -1}, {true, " acc\r\n", -1}, {false, "\r\nContrasena: ?", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "frame", "inc"},
		{"A9 NUL in a line that is not stored is no letter", []v2Item{{false, "\r\n=", -1}, {true, "ID\r\nAC\x00C\r\n", -1}, {false, "\r\nContrasena: ?", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "frame", "inc"},
		{"BAN1 a banner that holds pass, then QUI", []v2Item{{false, "\r\n=", -1}, {true, "ACC\r\n", -1}, {false, "\r\nPassword: ?", -1}, {true, "Test#pw-1\r\n", -1}, {false, "\r\nBYPASS BAY 1\r\nLevel 1\r\n=>", -1}, {true, "QUI\r\n", -1}, {false, "\r\nBye\r\n=", -1}}, nil, "slot", "slot"},
		{"BAN2 reject text that holds password, a retry, the banner, ID", []v2Item{{false, "\r\n=", -1}, {true, "ACC\r\n", -1}, {false, "\r\nPassword: ?", -1}, {true, "Test#pw-1\r\n", -1}, {false, "\r\nInvalid password\r\nPassword: ?", -1}, {true, "Test#pw-2\r\n", -1}, {false, "\r\nBYPASS BAY 1\r\nLevel 1\r\n=>", -1}, {true, "ID\r\n", -1}, {false, "\r\nFID=1\r\n=>", -1}}, nil, "slot", "slot"},
		{"BAN4 the banner framed in STX and ETX", []v2Item{{false, "\x02=\x03", -1}, {true, "ACC\r\n", -1}, {false, "\x02\r\nPassword: ?\x03", -1}, {true, "Test#pw-1\r\n", -1}, {false, "\x02\r\nBYPASS BAY 1\r\nLevel 1\r\n=>\x03", -1}, {true, "QUI\r\n", -1}, {false, "\x02\r\nBye\r\n=\x03", -1}}, nil, "slot", "slot"},
		{"BAN6 a level line after an alarm, then the answer (R4)", []v2Item{{false, "\r\n=", -1}, {true, "ACC\r\n", -1}, {false, "\r\nPassword: ?", -1}, {true, "Test#pw-1\r\n", -1}, {false, "\r\nInvalid Access Level\r\nPassword: ?", -1}, {false, "\r\n12/16 ALARM IN101\r\n=>", -1}, {true, "Test#pw-2\r\n", -1}}, nil, "LEAK 9", "LEAK 9"},
		{"BAN7 ID and ACC typed together, a level line in the reply (a control)", []v2Item{{false, "\r\n=", -1}, {true, "ID\r\nACC\r\n", -1}, {false, "\r\nFID\r\n=\r\nContrasena: ?", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "frame", "inc"},
		{"L2 a frame's end read late, a stale level prompt in the tail", []v2Item{{false, "\x02\r\n=\x03", -1}, {false, "\x02\r\nLOST\r\n\x03", -1}, {false, "\x02\r\n=\x03", -1}, {true, "ACC\r\n", -1}, {false, "\x02\r\nContrasena: ?", -1}, {false, "\x03", -1}, {true, "Test#pw-9\r\n", -1}}, []int{0, 2, 3, 5, 4, 6}, "frame", "inc"},
		// L2b: A12 made L2's ACC a line that spends no prompt for ls, so L2 no
		// longer reaches A6. This is the shape that does: the line before the gap
		// is a slot (it spent the prompt), the level prompt of its reply is the
		// tail, and the frame after it is lost, so that the tail is no screen.
		{"L2b a stale level prompt after a slot, the next device frame lost (A6)", []v2Item{{false, "\x02\r\n=\x03", -1}, {true, "ACC\r\n", -1}, {false, "\x02\r\nPassword: ?\x03", -1}, {true, "Test#pw-1\r\n", -1}, {false, "\x02\r\nLevel 1\r\n=>\x03", -1}, {false, "\x02\r\nContrasena: ?", -1}, {false, "\x03", -1}, {true, "Test#pw-9\r\n", -1}}, []int{0, 1, 2, 3, 4, 6, 7}, "frame", "inc"},
		{"L3 the banner split, the level prompt late", []v2Item{{false, "\r\n=", -1}, {true, "ACC\r\n", -1}, {false, "\r\nPassword: ?", -1}, {true, "Test#pw-1\r\n", -1}, {false, "\r\nBYPASS BAY 1\r\nLevel 1\r\n", -1}, {false, "=>", -1}, {true, "QUI\r\n", -1}, {false, "\r\nBye\r\n=", -1}}, nil, "slot", "slot"},
		{"LS a line that spends no prompt clears ls", []v2Item{{false, "\r\n=", -1}, {true, "ACC\r\n", -1}, {false, "\r\nPassword: ?", -1}, {true, "Test#pw-1\r\n", -1}, {false, "\r\nLevel 1\r\n=>", -1}, {true, "ID\r\n", -1}, {false, "\r\nBYPASS\r\nOK", -1}, {true, "ID\r\n", -1}, {false, "\r\nFID=1\r\n=>", -1}}, nil, "slot", "slot"},
		{"N1a a CR LF read before the echo it acknowledges", []v2Item{{false, "\r\nPassword: ?", -1}, {true, "Test#pw-9", -1}, {false, "*********", -1}, {true, "\r\n", -1}}, []int{0, 1, 3, 2}, "slot", "slot"},
		{"N1b the same with a letter in the late segment", []v2Item{{false, "\r\nPassword: ?", -1}, {true, "Test#pw-9", -1}, {false, "*********", -1}, {true, "x\r\n", -1}}, []int{0, 1, 3, 2}, "frame", "inc"},
		{"N1c FF, then 01 lost, then FC 18 that acknowledges unread text", []v2Item{{false, "\xff\xfd\x18", -1}, {false, "\r\n=>", -1}, {true, "\xff", 3}, {true, "\x01", -1}, {true, "\xfc\x18", 7}}, []int{0, 2, 4, 1}, "-", "inc"},

		// D3's amendment 2 (7771721683 on #974, its section 6; D1's ruling
		// 7771736177), in its order. A11, E10b, A12 and R2 read differently at
		// be685b91; E10c, A11b, A12c and the two open rows are controls that
		// hold at both heads.
		{"A11 WILL ECHO read before the user line (D6's B1)", []v2Item{{false, "\r\nUsuario: ", -1}, {true, "eng\r\n", -1}, {false, "\xff\xfb\x01", -1}, {false, "\r\nContrasena: ?", -1}, {true, "Test#pw-9\r\n", -1}}, []int{0, 2, 1, 3, 4}, "frame", "inc"},
		{"A11b the same, read in the order sent (a control)", []v2Item{{false, "\r\nUsuario: ", -1}, {true, "eng\r\n", -1}, {false, "\xff\xfb\x01", -1}, {false, "\r\nContrasena: ?", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "frame", "inc"},
		{"E10b an alarm inside a typed line, its CR LF read before the alarm (la)", []v2Item{{false, "\r\nPassword: ?", -1}, {true, "Test#pw-1", -1}, {false, "\r\n12/16 ALARM IN1\r\n", -1}, {true, "\r\n", -1}, {true, "Test#pw-9\r\n", -1}}, []int{0, 1, 3, 2, 4}, "frame", "inc"},
		{"E10c CR and LF sent apart, the reply between them (crAck)", []v2Item{{false, "\r\nPassword: ?", -1}, {true, "Test#pw-1\r", -1}, {false, "\r\nLevel 1\r\n=>", -1}, {true, "\n", -1}, {true, "ID\r\n", -1}, {false, "\r\nFID=1\r\n=>", -1}}, nil, "slot", "slot"},
		{"A12 ACC, no password asked, then 2AC, the password typed before its prompt (D6's S1)", []v2Item{{false, "\r\n=>", -1}, {true, "ACC\r\n", -1}, {false, "\r\nLevel 1\r\n=>", -1}, {true, "2AC\r\n", -1}, {false, "\r\n", -1}, {true, "Test#pw-9\r\n", -1}, {false, "Password: ?", -1}}, nil, "frame", "inc"},
		{"A12c 2AC with a password asked, a banner that holds pass, then ID (a control, S1c)", []v2Item{{false, "\r\n=>", -1}, {true, "ACC\r\n", -1}, {false, "\r\nPassword: ?", -1}, {true, "Test#pw-1\r\n", -1}, {false, "\r\nBYPASS BAY 1\r\nLevel 1\r\n=>", -1}, {true, "2AC\r\n", -1}, {false, "\r\nPassword: ?", -1}, {true, "Test#pw-2\r\n", -1}, {false, "\r\nBYPASS BAY 1\r\nLevel 2\r\n=>>", -1}, {true, "ID\r\n", -1}, {false, "\r\nFID=1\r\n=>>", -1}}, nil, "slot", "slot"},
		{"R1u the second attempt at an unknown prompt after ACC (open)", []v2Item{{false, "\r\n=", -1}, {true, "ACC\r\n", -1}, {false, "\r\nContrasena: ?", -1}, {true, "Test#pw-1\r\n", -1}, {false, "\r\nInvalido\r\nContrasena: ?", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "LEAK 9", "inc"},
		{"R1uw the same after WILL ECHO (open)", []v2Item{{false, "\r\nUsuario: ", -1}, {true, "eng\r\n", -1}, {false, "\xff\xfb\x01", -1}, {false, "\r\nContrasena: ?", -1}, {true, "Test#pw-1\r\n", -1}, {false, "\r\nInvalido\r\nContrasena: ?", -1}, {true, "Test#pw-9\r\n", -1}}, nil, "LEAK 9", "inc"},

		// D6's R2 on #974, taken by D1 (7771736177 item 2): IAC EOF, SUSP,
		// ABORT and EOR (0xEC to 0xEF) are in A2's range, so that a relay that
		// clears its input line on one reads PAS 1 <new> typed after it as
		// what it is. EE is D6's input; EC is the range's lower end.
		{"R2 X IAC ABORT PAS 1 (D6's R2)", []v2Item{{false, "\r\n=>>", -1}, {true, "X\xff\xeePAS 1 Test#n2\r\n", -1}, {false, "\r\n=>>", -1}}, nil, "frame", "inc"},
		{"R2b X IAC EOF PAS 1 (the range's lower end)", []v2Item{{false, "\r\n=>>", -1}, {true, "X\xff\xecPAS 1 Test#n2\r\n", -1}, {false, "\r\n=>>", -1}}, nil, "frame", "inc"},
	}
}
