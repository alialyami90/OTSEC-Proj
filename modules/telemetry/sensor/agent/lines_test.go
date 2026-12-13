package agent

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
)

// Constructed engine lines, desk only, in the form C13 0.4 §2.6 measured
// (#849): no engine wrote them and no device was contacted. Addresses are
// from RFC 5737's documentation range.
const (
	lnStart = `{"kind":"start","ts":1780000000.123456,"uid":"CAbc123","id":{"orig_h":"192.0.2.10","orig_p":{"port":50001,"proto":"tcp"},"resp_h":"192.0.2.20","resp_p":{"port":502,"proto":"tcp"}},"vlan":10,"inner_vlan":0}`
	lnConn  = `{"kind":"log","stream":"Conn::LOG","path":"conn","rec":{"ts":1780000000.123456,"uid":"CAbc123","id":{"orig_h":"192.0.2.10","orig_p":{"port":50001,"proto":"tcp"},"resp_h":"192.0.2.20","resp_p":{"port":502,"proto":"tcp"}},"proto":"tcp","service":"modbus","duration":"8.0 msecs 0.135422 usecs","orig_bytes":12,"conn_state":"SF","local_orig":false,"missed_bytes":0,"history":"ShADadFf","orig_pkts":5,"orig_ip_bytes":300,"resp_pkts":4,"resp_ip_bytes":250}}`
	lnDNP3  = `{"kind":"log","stream":"DNP3::LOG","path":"dnp3","rec":{"ts":1780000001.5,"uid":"CAbc124","id":{"orig_h":"192.0.2.14","orig_p":{"port":20001,"proto":"udp"},"resp_h":"192.0.2.21","resp_p":{"port":20000,"proto":"udp"}},"fc_request":"WRITE","fc_reply":"RESPONSE","iin":0}}`
	lnDone  = `{"kind":"done","ts":1780000002.0}`
)

// readAll takes every line of in, and returns them, the refused count
// and whether the stream ended clean.
func readAll(t *testing.T, in string) ([]Line, uint64, bool) {
	t.Helper()
	l := NewLines(strings.NewReader(in))
	var out []Line
	for {
		ln, err := l.Next()
		if errors.Is(err, io.EOF) {
			return out, l.Refused(), l.Clean()
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, ln)
	}
}

// The three kinds taken (C13 0.4 §2.6): a start line's five-tuple, time,
// uid and VLANs; a log line's allow-listed fields by their types, with a
// field not on the list (orig_bytes, local_orig) not taken and the line
// still used; a done line last, which makes the end clean.
func TestLinesTakesKinds(t *testing.T) {
	got, refused, clean := readAll(t, lnStart+"\n"+lnConn+"\n"+lnDNP3+"\n"+lnDone+"\n")
	if refused != 0 || !clean || len(got) != 4 {
		t.Fatalf("refused %d clean %v lines %d, want 0, true, 4", refused, clean, len(got))
	}
	s := got[0]
	want := ConnID{OrigH: netip.MustParseAddr("192.0.2.10"), OrigP: Port{50001, "tcp"}, RespH: netip.MustParseAddr("192.0.2.20"), RespP: Port{502, "tcp"}}
	if s.Kind != LineStart || s.TS != 1780000000.123456 || s.UID != "CAbc123" || s.ID != want || s.VLAN == nil || *s.VLAN != 10 || s.InnerVLAN == nil || *s.InnerVLAN != 0 {
		t.Errorf("start: %+v", s)
	}
	c := got[1]
	if c.Kind != LineLog || c.Stream != "Conn::LOG" || c.Path != "conn" {
		t.Fatalf("conn: %+v", c)
	}
	for k, v := range map[string]any{
		"ts": 1780000000.123456, "uid": "CAbc123", "id": want, "proto": "tcp", "service": "modbus",
		"duration": Interval(0.008000135422), "conn_state": "SF", "missed_bytes": uint64(0), "history": "ShADadFf",
		"orig_pkts": uint64(5), "orig_ip_bytes": uint64(300), "resp_pkts": uint64(4), "resp_ip_bytes": uint64(250),
	} {
		if g := c.Rec[k]; g != v {
			if d, ok := g.(Interval); !ok || d-v.(Interval) > 1e-15 || v.(Interval)-d > 1e-15 {
				t.Errorf("conn %s: %#v, want %#v", k, g, v)
			}
		}
	}
	for _, k := range []string{"orig_bytes", "local_orig"} {
		if _, ok := c.Rec[k]; ok {
			t.Errorf("conn: %s taken, but it is not on the allow-list", k)
		}
	}
	if d := got[2]; d.Path != "dnp3" || d.Rec["fc_request"] != "WRITE" || d.Rec["iin"] != uint64(0) {
		t.Errorf("dnp3: %+v", d)
	}
	if got[3].Kind != LineDone || got[3].TS != 1780000002 {
		t.Errorf("done: %+v", got[3])
	}
}

// Each malformed line is refused and counted once, and the stream reads
// on: the good line after it is taken (CH-34; C13 0.4 §2.6). Controls, as
// mutants in job agent: no UTF-8 check, no duplicate-key check, extra
// keys allowed, a stream off the list taken, a listed field of the wrong
// form skipped, an interval that does not parse taken, the VLAN bound at
// 4096, a negative time taken.
func TestLinesRefuses(t *testing.T) {
	conn := func(old, new string) string { return strings.Replace(lnConn, old, new, 1) }
	for _, tc := range []struct{ name, line string }{
		{"not UTF-8", conn(`"service":"modbus"`, "\"service\":\"mod\xffbus\"")},
		{"not JSON", `{"kind":"done","ts":1`},
		{"two values", lnDone + lnDone},
		{"an array", `[` + lnDone + `]`},
		{"empty", ``},
		{"duplicate kind", `{"kind":"log","stream":"Conn::LOG","path":"conn","rec":{},"kind":"done"}`},
		{"duplicate key, escaped", `{"kind":"done","ts":1,"kind":"done"}`},
		{"duplicate key in rec", conn(`"proto":"tcp",`, `"proto":"tcp","proto":"udp",`)},
		{"duplicate key in a port", conn(`{"port":502,"proto":"tcp"}`, `{"port":502,"proto":"tcp","port":503}`)},
		{"a start line's key missing", strings.Replace(lnStart, `"uid":"CAbc123",`, ``, 1)},
		{"a start line's extra key", strings.Replace(lnStart, `"vlan":10`, `"vlan":10,"x":1`, 1)},
		{"a log line's extra key", strings.Replace(lnConn, `"path":"conn"`, `"path":"conn","x":1`, 1)},
		{"a done line's extra key", `{"kind":"done","ts":1,"rec":{}}`},
		{"no known kind", `{"kind":"tick","ts":1}`},
		{"kind not a string", `{"kind":1,"ts":1}`},
		{"a stream not on the list", strings.Replace(lnConn, `"stream":"Conn::LOG","path":"conn"`, `"stream":"FTP::LOG","path":"ftp"`, 1)},
		{"a listed stream on another path", strings.Replace(lnConn, `"path":"conn"`, `"path":"conn2"`, 1)},
		{"rec not an object", `{"kind":"log","stream":"Conn::LOG","path":"conn","rec":[]}`},
		{"a time as text", conn(`"ts":1780000000.123456,"uid"`, `"ts":"1780000000","uid"`)},
		{"a negative time", `{"kind":"done","ts":-0.5}`},
		{"a count negative", conn(`"orig_pkts":5`, `"orig_pkts":-5`)},
		{"a count with a fraction", conn(`"orig_pkts":5`, `"orig_pkts":5.0`)},
		{"a count with an exponent", conn(`"orig_pkts":5`, `"orig_pkts":5e0`)},
		{"a count past 64 bits", conn(`"orig_pkts":5`, `"orig_pkts":18446744073709551616`)},
		{"a string as a number", strings.Replace(lnConn, `"stream":"Conn::LOG","path":"conn","rec":{`, `"stream":"OtsecViol::LOG","path":"otsec_viol","rec":{"analyzer":1,`, 1)},
		{"a port past 65535", conn(`{"port":502,"proto":"tcp"}`, `{"port":65536,"proto":"tcp"}`)},
		{"a port's proto unknown", conn(`{"port":502,"proto":"tcp"}`, `{"port":502,"proto":"sctp"}`)},
		{"a port's extra key", conn(`{"port":502,"proto":"tcp"}`, `{"port":502,"proto":"tcp","x":1}`)},
		{"an address that does not parse", conn(`"resp_h":"192.0.2.20"`, `"resp_h":"192.0.2.300"`)},
		{"an address with a zone", conn(`"resp_h":"192.0.2.20"`, `"resp_h":"fe80::1%eth0"`)},
		{"a uid with a space", strings.Replace(lnStart, `"uid":"CAbc123"`, `"uid":"C 1"`, 1)},
		{"a VLAN of 4096", strings.Replace(lnStart, `"vlan":10`, `"vlan":4096`, 1)},
		{"a VLAN below 0", strings.Replace(lnStart, `"inner_vlan":0`, `"inner_vlan":-1`, 1)},
		{"an interval as a number", conn(`"duration":"8.0 msecs 0.135422 usecs"`, `"duration":0.008`)},
		{"an interval with no unit", conn(`"duration":"8.0 msecs 0.135422 usecs"`, `"duration":"8.0"`)},
		{"an interval's unknown unit", conn(`"duration":"8.0 msecs 0.135422 usecs"`, `"duration":"8.0 weeks"`)},
		{"an interval's double space", conn(`"duration":"8.0 msecs 0.135422 usecs"`, `"duration":"8.0  msecs"`)},
		{"an interval empty", conn(`"duration":"8.0 msecs 0.135422 usecs"`, `"duration":""`)},
		{"an interval of inf", conn(`"duration":"8.0 msecs 0.135422 usecs"`, `"duration":"inf secs"`)},
	} {
		got, refused, _ := readAll(t, tc.line+"\n"+lnDone+"\n")
		if refused != 1 || len(got) != 1 || got[0].Kind != LineDone {
			t.Errorf("%s: refused %d, lines %d, want the line refused and the next taken", tc.name, refused, len(got))
		}
	}
}

// The bounds at their edges: port 65535, VLAN 4095 and a time of 0 are
// taken (and port 65536, VLAN 4096 and a negative time are refused, in
// TestLinesRefuses). Controls, as mutants in job agent: each bound one
// step tighter.
func TestLinesEdges(t *testing.T) {
	start := strings.Replace(strings.Replace(lnStart, `"port":502`, `"port":65535`, 1), `"vlan":10`, `"vlan":4095`, 1)
	got, refused, _ := readAll(t, start+"\n"+`{"kind":"done","ts":0}`+"\n")
	if refused != 0 || len(got) != 2 || got[0].ID.RespP.Port != 65535 || *got[0].VLAN != 4095 || got[1].TS != 0 {
		t.Fatalf("refused %d lines %d, want both taken at their edges", refused, len(got))
	}
}

// U-1's and U-2's line half (C13 0.2 CH-48 and CH-49): the reader passes
// on what the engine wrote and infers nothing. A conn line with no
// service, on a port the engine names nothing for (modbus-moved-port's
// shape), is taken with no service field: no protocol from the port. A
// UDP dnp3 line's conn_id is taken as written, the originator first,
// whatever its ports (dnp3-udp-temp-port's responses' flow, its first
// sender 192.0.2.20:20000). The mapping's halves are PR 3's. Controls, as
// mutants in job agent: an absent field taken as a zero value; a conn_id
// read with its ends swapped.
func TestLinesU1U2(t *testing.T) {
	moved := strings.Replace(strings.Replace(lnConn, `"service":"modbus",`, ``, 1), `"port":502`, `"port":5020`, 1)
	resp := `{"kind":"log","stream":"DNP3::LOG","path":"dnp3","rec":{"ts":1780000001.5,"uid":"CAbc125","id":{"orig_h":"192.0.2.20","orig_p":{"port":20000,"proto":"udp"},"resp_h":"192.0.2.14","resp_p":{"port":20001,"proto":"udp"}},"fc_reply":"RESPONSE","iin":0}}`
	got, refused, _ := readAll(t, moved+"\n"+resp+"\n")
	if refused != 0 || len(got) != 2 {
		t.Fatalf("refused %d lines %d, want 0 and 2", refused, len(got))
	}
	if _, ok := got[0].Rec["service"]; ok {
		t.Errorf("U-1: a service taken for a conn line that has none: %#v", got[0].Rec["service"])
	}
	if _, ok := got[1].Rec["fc_request"]; ok {
		t.Errorf("U-2: an fc_request taken for a line that has none")
	}
	want := ConnID{OrigH: netip.MustParseAddr("192.0.2.20"), OrigP: Port{20000, "udp"}, RespH: netip.MustParseAddr("192.0.2.14"), RespP: Port{20001, "udp"}}
	if id := got[1].Rec["id"]; id != want {
		t.Errorf("U-2: id %+v, want %+v as written", id, want)
	}
}

// The interval's grammar (C13 0.4 §2.6; D2's N1 on #849), on the forms
// it names: plural and singular units, several groups, a zero, and an
// exponent.
func TestParseInterval(t *testing.T) {
	for s, want := range map[string]Interval{
		"0 secs": 0, "1 sec": 1, "2 days 3 hrs": 2*86400 + 3*3600, "1 min": 60,
		"8.0 msecs 0.135422 usecs": 0.008000135422, "1e-06 usecs": 1e-12, "5.0 usecs": 5e-6,
	} {
		got, ok := ParseInterval(s)
		if !ok || got-want > 1e-15 || want-got > 1e-15 {
			t.Errorf("%q: %v %v, want %v", s, got, ok, want)
		}
	}
}

// The line's bound (C13 0.4 §2.6, engine_line_max_bytes): a line of
// exactly MaxEngineLine bytes, its line feed included, is taken; one byte
// more is refused once, discarded up to its line feed, and the line after
// it is taken. A long line is never the stream's end. Controls, as
// mutants in job agent: the buffer one byte short; an overlong line's
// tail read as a line of its own.
func TestLinesBound(t *testing.T) {
	pad := func(total int) string {
		// lnConn with an unlisted field padded so that the line and its
		// line feed are total bytes.
		base := strings.Replace(lnConn, `"orig_bytes":12`, `"orig_bytes":12,"pad":""`, 1)
		n := total - len(base) - 1
		return strings.Replace(base, `"pad":""`, `"pad":"`+strings.Repeat("a", n)+`"`, 1)
	}
	exact := pad(MaxEngineLine)
	if len(exact)+1 != MaxEngineLine {
		t.Fatalf("the exact line is %d bytes", len(exact)+1)
	}
	got, refused, clean := readAll(t, exact+"\n"+pad(MaxEngineLine+1)+"\n"+pad(3*MaxEngineLine)+"\n"+lnDone+"\n")
	if refused != 2 || len(got) != 2 || got[0].Path != "conn" || got[1].Kind != LineDone || !clean {
		t.Fatalf("refused %d lines %d clean %v, want 2 refused, the exact line and done taken", refused, len(got), clean)
	}
}

// The end of the stream: a last line with no line feed is refused and
// counted, and the end is io.EOF; a stream with no done line, or with a
// line, taken or refused, after its done line, does not end clean (C13
// 0.4 §2.6). A read error ends the stream and is returned. Controls, as
// mutants in job agent: a partial last line not counted; a line after
// done not marked.
func TestLinesEnd(t *testing.T) {
	if got, refused, clean := readAll(t, lnConn+"\n"+lnDone); refused != 1 || len(got) != 1 || clean {
		t.Errorf("a partial done line: refused %d lines %d clean %v, want 1, 1, false", refused, len(got), clean)
	}
	if _, _, clean := readAll(t, lnDone+"\n"); !clean {
		t.Errorf("done last: not clean")
	}
	if _, refused, clean := readAll(t, lnDone+"\n"+"x\n"); refused != 1 || clean {
		t.Errorf("a refused line after done: refused %d clean %v, want 1, false", refused, clean)
	}
	if _, _, clean := readAll(t, lnConn+"\n"); clean {
		t.Errorf("no done line: clean")
	}
	if _, _, clean := readAll(t, lnDone+"\n"+lnConn+"\n"); clean {
		t.Errorf("a line after done: clean")
	}
	if _, _, clean := readAll(t, lnDone+"\n"+lnDone+"\n"); clean {
		t.Errorf("two done lines: clean")
	}
	l := NewLines(errReader{})
	if _, err := l.Next(); err == nil || errors.Is(err, io.EOF) {
		t.Errorf("a read error: %v, want it returned", err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

// The wipe (SL-22): once a line is handled, taken or refused, none of
// its bytes stay in the read buffer: a refused line's secret, and a taken
// line's field not on the list. Control, as a mutant in job agent: no
// wipe of a handled line.
func TestLinesWipe(t *testing.T) {
	const secret = "otsec-test-secret-1"
	refused := `{"kind":"log","stream":"FTP::LOG","path":"ftp","rec":{"password":"` + secret + `"}}`
	taken := strings.Replace(lnConn, `"local_orig":false`, `"local_orig":false,"user":"`+secret+`x"`, 1)
	l := NewLines(strings.NewReader(refused + "\n" + taken + "\n"))
	ln, err := l.Next()
	if err != nil || ln.Path != "conn" || l.Refused() != 1 {
		t.Fatalf("%+v %v refused %d", ln, err, l.Refused())
	}
	if bytes.Contains(l.buf, []byte(secret)) {
		t.Errorf("the read buffer still holds a handled line's bytes")
	}
}

// fuzzLineSeeds reach every refusal site marked "cover:" in lines.go.
func fuzzLineSeeds() []string {
	return []string{
		lnStart + "\n" + lnConn + "\n" + lnDNP3 + "\n" + lnDone + "\n",
		"\xff\n",
		`{"kind":"done","ts":1,"kind":"done"}` + "\n",
		`{"kind":"start","ts":1}` + "\n",
		`{"kind":"log","stream":"Conn::LOG"}` + "\n",
		`{"kind":"done","ts":1,"x":1}` + "\n",
		`{"kind":"tick"}` + "\n",
		`{"kind":"log","stream":"FTP::LOG","path":"ftp","rec":{}}` + "\n",
		strings.Replace(lnConn, `"orig_pkts":5`, `"orig_pkts":-5`, 1) + "\n",
		`{"kind":"done","ts":-1}` + "\n",
		strings.Replace(lnStart, `"vlan":10`, `"vlan":5000`, 1) + "\n",
		strings.Replace(lnStart, `"resp_h":"192.0.2.20"`, `"resp_h":"x"`, 1) + "\n",
		strings.Replace(lnConn, `"duration":"8.0 msecs 0.135422 usecs"`, `"duration":"8.0"`, 1) + "\n",
		strings.Repeat("a", MaxEngineLine+10) + "\n" + lnDone + "\n",
		lnDone,
	}
}

// FuzzLines is the engine-line reader's fuzz target (SL-T25 (f) and
// AP-30: the agent's decoders are fuzzed). Any bytes, read as the
// engine's stream: no panic; every line handled once, so the lines taken
// and the lines refused add up to the line feeds, plus one for a partial
// last line; every field taken is on the allow-list for its stream, of
// its type; and the read buffer holds nothing once the stream has ended.
// The campaign and its coverage condition (each line marked "cover:" in
// lines.go reached by the corpus) run in d4-sensor-holder-replay.yml's
// agent job.
func FuzzLines(f *testing.F) {
	for _, s := range fuzzLineSeeds() {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		l := NewLines(bytes.NewReader(in))
		taken := 0
		for {
			ln, err := l.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			taken++
			switch ln.Kind {
			case LineStart, LineDone:
				if ln.Rec != nil {
					t.Fatalf("a %d line with a rec", ln.Kind)
				}
			case LineLog:
				fields := allowList[[2]string{ln.Stream, ln.Path}]
				if fields == nil {
					t.Fatalf("a log line of %s %s, which is not on the list", ln.Stream, ln.Path)
				}
				for k, v := range ln.Rec {
					if !ofType(fields[k], v) {
						t.Fatalf("%s.%s: %#v is not of its listed type", ln.Path, k, v)
					}
				}
			default:
				t.Fatalf("a line of kind %d", ln.Kind)
			}
		}
		want := bytes.Count(in, []byte{'\n'})
		if len(in) > 0 && in[len(in)-1] != '\n' {
			want++
		}
		if taken+int(l.Refused()) != want {
			t.Fatalf("%d taken and %d refused, but the input holds %d lines", taken, l.Refused(), want)
		}
		if bytes.Count(l.buf, []byte{0}) != len(l.buf) {
			t.Fatal("the read buffer is not wiped at the end")
		}
	})
}

// ofType says v is of the Go type that takeField gives t.
func ofType(t ftype, v any) bool {
	switch v.(type) {
	case float64:
		return t == fTime
	case uint64:
		return t == fCount
	case int64:
		return t == fInt
	case bool:
		return t == fBool
	case string:
		return t == fString
	case ConnID:
		return t == fConnID
	case Interval:
		return t == fInterval
	}
	return false
}

// The seeds reach what they are meant to: each refusal seed is refused,
// and the first is taken whole (the coverage condition's premise).
func TestFuzzLineSeeds(t *testing.T) {
	for i, s := range fuzzLineSeeds() {
		got, refused, _ := readAll(t, s)
		switch {
		case i == 0 && (refused != 0 || len(got) != 4):
			t.Errorf("seed 0: refused %d lines %d", refused, len(got))
		case i == len(fuzzLineSeeds())-2 && (refused != 1 || len(got) != 1):
			t.Errorf("seed %d (overlong): refused %d lines %d", i, refused, len(got))
		case i > 0 && refused != 1:
			t.Errorf("seed %d: refused %d, want 1", i, refused)
		}
	}
}
