package agent

import (
	"bytes"
	"errors"
	"io"
	"math"
	"net/netip"
	"strings"
	"testing"
)

// Constructed engine lines, desk only, in the form C13 0.4 §2.6 measured
// (#849): no engine wrote them and no device was contacted. Addresses are
// from RFC 5737's documentation range. A start line's id has the keys
// TestLinesZeekStart's measured line has.
const (
	lnStart = `{"kind":"start","ts":1780000000.123456,"uid":"CAbc123","id":{"orig_h":"192.0.2.10","orig_p":{"port":50001,"proto":"tcp"},"resp_h":"192.0.2.20","resp_p":{"port":502,"proto":"tcp"},"proto":6,"ctx":{}},"vlan":10,"inner_vlan":0}`
	lnConn  = `{"kind":"log","stream":"Conn::LOG","path":"conn","rec":{"ts":1780000000.123456,"uid":"CAbc123","id":{"orig_h":"192.0.2.10","orig_p":{"port":50001,"proto":"tcp"},"resp_h":"192.0.2.20","resp_p":{"port":502,"proto":"tcp"}},"proto":"tcp","service":"modbus","duration":"8.0 msecs 0.135422 usecs","orig_bytes":12,"conn_state":"SF","local_orig":false,"missed_bytes":0,"history":"ShADadFf","orig_pkts":5,"orig_ip_bytes":300,"resp_pkts":4,"resp_ip_bytes":250}}`
	lnDNP3  = `{"kind":"log","stream":"DNP3::LOG","path":"dnp3","rec":{"ts":1780000001.5,"uid":"CAbc124","id":{"orig_h":"192.0.2.14","orig_p":{"port":20001,"proto":"udp"},"resp_h":"192.0.2.21","resp_p":{"port":20000,"proto":"udp"}},"fc_request":"WRITE","fc_reply":"RESPONSE","iin":0}}`
	lnDone  = `{"kind":"done","ts":1780000002.0}`

	// resync.zeek's rows (C13 0.4 CH-62, 0.6 CH-69): a resync row, the
	// overflow row, which has no flow and the uid "", and an fc row with
	// the cause of the last resync on its end.
	lnResync   = `{"kind":"log","stream":"OtsecProbe::LOG","path":"otsec_probe","rec":{"ts":1780000001.6,"uid":"CAbc124","is_orig":true,"kind":"resync","ev":"dnp3_resync","why":"first","cause":"dnp3_header_lacks_magic","counts":[3,0,1],"scanned_octets":42}}`
	lnOverflow = `{"kind":"log","stream":"OtsecProbe::LOG","path":"otsec_probe","rec":{"ts":1780000001.7,"uid":"","is_orig":false,"kind":"resync","ev":"overflow","why":"overflow","overflow":7}}`
	lnFC       = `{"kind":"log","stream":"OtsecProbe::LOG","path":"otsec_probe","rec":{"ts":1780000001.8,"uid":"CAbc124","is_orig":true,"kind":"fc","ev":"dnp3_application_request_header","fc":2,"resync_cause":"dnp3_header_lacks_magic"}}`
)

// sub is s with old replaced once by new; old must be in s, so that a
// fixture never stays unchanged by mistake.
func sub(s, old, new string) string {
	if !strings.Contains(s, old) {
		panic("sub: " + old + " is not in " + s)
	}
	return strings.Replace(s, old, new, 1)
}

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
// still used; resync.zeek's resync, overflow and fc rows with their
// fields (D2's B1 on #922), the overflow row's uid "" included; a done
// line last, which makes the end clean.
func TestLinesTakesKinds(t *testing.T) {
	got, refused, clean := readAll(t, lnStart+"\n"+lnConn+"\n"+lnDNP3+"\n"+lnResync+"\n"+lnOverflow+"\n"+lnFC+"\n"+lnDone+"\n")
	if refused != 0 || !clean || len(got) != 7 {
		t.Fatalf("refused %d clean %v lines %d, want 0, true, 7", refused, clean, len(got))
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
	r := got[3].Rec
	if c, ok := r["counts"].([]uint64); r["why"] != "first" || r["cause"] != "dnp3_header_lacks_magic" || r["scanned_octets"] != uint64(42) ||
		!ok || len(c) != 3 || c[0] != 3 || c[1] != 0 || c[2] != 1 {
		t.Errorf("resync row: %+v", r)
	}
	if o := got[4].Rec; o["uid"] != "" || o["why"] != "overflow" || o["overflow"] != uint64(7) || o["is_orig"] != false {
		t.Errorf("overflow row: %+v", o)
	}
	if f := got[5].Rec; f["resync_cause"] != "dnp3_header_lacks_magic" || f["fc"] != uint64(2) {
		t.Errorf("fc row: %+v", f)
	}
	if got[6].Kind != LineDone || got[6].TS != 1780000002 {
		t.Errorf("done: %+v", got[6])
	}
}

// The start line's id, measured, not assumed (D1's ruling 7 on #922): the
// first start line and the first conn line that Zeek 9.0.1 (the pinned
// image) wrote with probe.zeek, zeek-patch/viol.zeek and stream.zeek under
// in-container.sh (-C, -D), on z21's synthesized capture v4-t2-q
// (192.0.2.0/24, two tags), in a container with no network over that file
// only: job z21 150948333312, run 49072267605, at 2905c515 (simulated,
// CI-Linux). Both are taken as written. The start line's id carries proto
// and ctx, and the reader takes exactly those six keys; the conn line's id
// carries ctx. Controls, as mutants in job agent: the start line's id read
// as a conn_id, which ignores keys beyond the four and requires neither
// proto nor ctx; proto's check dropped; ctx's check dropped (the last two
// killed in TestLinesRefuses).
func TestLinesZeekStart(t *testing.T) {
	const start = `{"kind":"start","ts":1762545600.001,"uid":"CJKFoj4bpHEhTeaRoj","id":{"orig_h":"192.0.2.21","orig_p":{"port":40021,"proto":"tcp"},"resp_h":"192.0.2.22","resp_p":{"port":20000,"proto":"tcp"},"proto":6,"ctx":{}},"vlan":101,"inner_vlan":102}`
	const conn = `{"kind":"log","stream":"Conn::LOG","path":"conn","rec":{"ts":1762545600.001,"uid":"CJKFoj4bpHEhTeaRoj","id":{"orig_h":"192.0.2.21","orig_p":{"port":40021,"proto":"tcp"},"resp_h":"192.0.2.22","resp_p":{"port":20000,"proto":"tcp"},"ctx":{}},"proto":"tcp","duration":"8.0 msecs 0.135422 usecs","orig_bytes":11,"resp_bytes":9,"conn_state":"SF","local_orig":true,"local_resp":true,"missed_bytes":0,"history":"ShADadFf","orig_pkts":6,"orig_ip_bytes":251,"resp_pkts":4,"resp_ip_bytes":169,"ip_proto":6}}`
	got, refused, _ := readAll(t, start+"\n"+conn+"\n")
	if refused != 0 || len(got) != 2 {
		t.Fatalf("refused %d lines %d, want the engine's two lines taken", refused, len(got))
	}
	want := ConnID{OrigH: netip.MustParseAddr("192.0.2.21"), OrigP: Port{40021, "tcp"}, RespH: netip.MustParseAddr("192.0.2.22"), RespP: Port{20000, "tcp"}}
	s := got[0]
	if s.Kind != LineStart || s.TS != 1762545600.001 || s.UID != "CJKFoj4bpHEhTeaRoj" || s.ID != want ||
		s.VLAN == nil || *s.VLAN != 101 || s.InnerVLAN == nil || *s.InnerVLAN != 102 {
		t.Errorf("start: %+v", s)
	}
	if c := got[1]; c.Rec["uid"] != s.UID || c.Rec["id"] != want {
		t.Errorf("conn: %+v", c.Rec)
	}
	for _, tc := range []struct{ name, line string }{
		{"no proto", sub(start, `"proto":6,`, ``)},
		{"no ctx", sub(start, `,"ctx":{}`, ``)},
		{"an extra key", sub(start, `"ctx":{}`, `"ctx":{},"x":1`)},
	} {
		if _, refused, _ := readAll(t, tc.line+"\n"); refused != 1 {
			t.Errorf("the start line's id with %s: refused %d, want 1", tc.name, refused)
		}
	}
}

// Each malformed line is refused and counted once, and the stream reads
// on: the good line after it is taken (CH-34; C13 0.4 §2.6). Controls, as
// mutants in job agent: no UTF-8 check, no duplicate-key check, extra
// keys allowed, a stream off the list taken, a listed field of the wrong
// form skipped, an interval that does not parse taken, the VLAN bound at
// 4096, a negative time taken, otsec_viol listed again, an interval's
// term or sum not checked for a finite value, a log line's uid taken as
// any string, the empty uid taken off the overflow row, a conn line's
// VLAN unbounded, an IPv4-mapped address taken, counts' elements not
// checked.
func TestLinesRefuses(t *testing.T) {
	conn := func(old, new string) string { return strings.Replace(lnConn, old, new, 1) }
	for _, tc := range []struct{ name, line string }{
		{"not UTF-8", conn(`"service":"modbus"`, "\"service\":\"mod\xffbus\"")},
		{"not JSON", `{"kind":"done","ts":1`},
		{"two values", lnDone + lnDone},
		{"an array", `[` + lnDone + `]`},
		{"empty", ``},
		{"duplicate kind", `{"kind":"log","stream":"Conn::LOG","path":"conn","rec":{},"kind":"done"}`},
		{"duplicate key", `{"kind":"done","ts":1,"kind":"done"}`},
		{"duplicate key, escaped", `{"kind":"done","ts":1,"\u006bind":"done"}`},
		{"duplicate key in rec", conn(`"proto":"tcp",`, `"proto":"tcp","proto":"udp",`)},
		{"duplicate key in rec, escaped", conn(`"proto":"tcp",`, `"proto":"tcp","\u0070roto":"udp",`)},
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
		{"a string as a number", conn(`"service":"modbus"`, `"service":1`)},
		{"an otsec_viol line", `{"kind":"log","stream":"OtsecViol::LOG","path":"otsec_viol","rec":{"ts":1,"uid":"CAbc1","analyzer":"DNP3_TCP"}}`},
		{"a bool as a number", sub(lnResync, `"is_orig":true`, `"is_orig":1`)},
		{"an int as text", sub(lnResync, `"scanned_octets":42`, `"scanned_octets":42,"v3_usm_boots":"1"`)},
		{"an int with a fraction", sub(lnResync, `"scanned_octets":42`, `"scanned_octets":42,"v3_usm_boots":1.5`)},
		{"counts not an array", sub(lnResync, `"counts":[3,0,1]`, `"counts":3`)},
		{"counts with a negative element", sub(lnResync, `"counts":[3,0,1]`, `"counts":[3,-1]`)},
		{"counts with a text element", sub(lnResync, `"counts":[3,0,1]`, `"counts":[3,"0"]`)},
		{"a log line's uid with a space", conn(`"uid":"CAbc123"`, `"uid":"C 1"`)},
		{"a log line's uid empty", conn(`"uid":"CAbc123"`, `"uid":""`)},
		{"a log line's uid as a number", conn(`"uid":"CAbc123"`, `"uid":1`)},
		{"a resync row's uid empty", sub(lnResync, `"uid":"CAbc124"`, `"uid":""`)},
		{"an overflow row's uid empty, why not overflow", sub(lnOverflow, `"why":"overflow"`, `"why":"first"`)},
		{"an overflow row's uid empty on another stream", sub(sub(lnOverflow, `"stream":"OtsecProbe::LOG"`, `"stream":"DNP3::LOG"`), `"path":"otsec_probe"`, `"path":"dnp3"`)},
		{"a conn line's VLAN of 4096", conn(`"proto":"tcp",`, `"proto":"tcp","vlan":4096,`)},
		{"a conn line's inner VLAN below 0", conn(`"proto":"tcp",`, `"proto":"tcp","inner_vlan":-1,`)},
		{"a conn_id not an object", conn(`"id":{"orig_h"`, `"id":1,"x":{"orig_h"`)},
		{"an address as a number", conn(`"resp_h":"192.0.2.20"`, `"resp_h":1`)},
		{"an IPv4-mapped IPv6 address", conn(`"resp_h":"192.0.2.20"`, `"resp_h":"::ffff:192.0.2.20"`)},
		{"a start line's id proto as text", sub(lnStart, `"proto":6`, `"proto":"tcp"`)},
		{"a start line's id ctx not empty", sub(lnStart, `"ctx":{}`, `"ctx":{"x":1}`)},
		{"a start line's VLAN with a fraction", sub(lnStart, `"vlan":10`, `"vlan":10.5`)},
		{"two values, no space", `{"kind":"done","ts":1}{"kind":"done","ts":1}`},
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
		{"an interval's terms of opposite infinity", conn(`"duration":"8.0 msecs 0.135422 usecs"`, `"duration":"1e308 days -1e308 days"`)},
		{"an interval's sum past the range", conn(`"duration":"8.0 msecs 0.135422 usecs"`, `"duration":"1e308 secs 1e308 secs"`)},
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
	// Refused, never read as zero: each of ParseInterval's refusals, and
	// a term or sum that is not finite (D3's B2 and D6's B1 on #922).
	for _, s := range []string{
		"", "8.0", "8.0  msecs", "x secs", "1e400 secs", "8.0 weeks",
		"1e308 days", "1e308 days -1e308 days", "1e308 secs 1e308 secs",
	} {
		if got, ok := ParseInterval(s); ok {
			t.Errorf("%q: taken as %v, want refused", s, got)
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
	// A full line, then a partial one: the partial line moves to the
	// buffer's start, and its old place is cleared (D6's N2 on #922).
	l = NewLines(strings.NewReader(lnDone + "\n" + `{"kind":"done","x":"` + secret + `"`))
	for {
		if _, err := l.Next(); err != nil {
			break
		}
	}
	if l.Refused() != 1 || bytes.Count(l.buf, []byte{0}) != len(l.buf) {
		t.Errorf("the read buffer is not all zero after a full line and a partial one: refused %d", l.Refused())
	}
}

// fuzzLineSeeds reach every refusal site marked "cover:" in lines.go.
func fuzzLineSeeds() []string {
	dur := `"duration":"8.0 msecs 0.135422 usecs"`
	conn := func(old, new string) string { return sub(lnConn, old, new) + "\n" }
	return []string{
		lnStart + "\n" + lnConn + "\n" + lnDNP3 + "\n" + lnResync + "\n" + lnOverflow + "\n" + lnFC + "\n" + lnDone + "\n",
		"\xff\n",
		`{"kind":"done","ts":1,"\u006bind":"done"}` + "\n",
		"1\n",
		`{"kind":"log","stream":"Conn::LOG","path":"conn","rec":[]}` + "\n",
		`{"kind":"done","ts":1}{"kind":"done","ts":1}` + "\n",
		conn(`"orig_pkts":5`, `"orig_pkts":"5"`),
		sub(lnResync, `"scanned_octets":42`, `"scanned_octets":42,"v3_usm_boots":"1"`) + "\n",
		sub(lnStart, `"vlan":10`, `"vlan":1.5`) + "\n",
		sub(lnResync, `"is_orig":true`, `"is_orig":1`) + "\n",
		conn(`"service":"modbus"`, `"service":1`),
		conn(dur, `"duration":0.008`),
		sub(lnResync, `"counts":[3,0,1]`, `"counts":3`) + "\n",
		sub(lnResync, `"counts":[3,0,1]`, `"counts":[-1]`) + "\n",
		`{"kind":"done","ts":"1"}` + "\n",
		conn(`"uid":"CAbc123"`, `"uid":"C 1"`),
		sub(lnStart, `"proto":6,`, ``) + "\n",
		sub(lnStart, `"proto":6`, `"proto":"x"`) + "\n",
		sub(lnStart, `"ctx":{}`, `"ctx":{"x":1}`) + "\n",
		`{"kind":"log","stream":"DNP3::LOG","path":"dnp3","rec":{"id":1}}` + "\n",
		conn(`"resp_h":"192.0.2.20"`, `"resp_h":1`),
		conn(`"resp_h":"192.0.2.20"`, `"resp_h":"fe80::1%eth0"`),
		conn(`"resp_h":"192.0.2.20"`, `"resp_h":"::ffff:192.0.2.20"`),
		conn(`{"port":502,"proto":"tcp"}`, `{"port":502,"proto":"tcp","x":1}`),
		conn(`{"port":502,"proto":"tcp"}`, `{"port":65536,"proto":"tcp"}`),
		conn(`{"port":502,"proto":"tcp"}`, `{"port":502,"proto":"sctp"}`),
		conn(dur, `"duration":"x secs"`),
		conn(dur, `"duration":"1e400 secs"`),
		conn(dur, `"duration":"8.0 weeks"`),
		conn(dur, `"duration":"1e308 days"`),
		conn(dur, `"duration":"1e308 secs 1e308 secs"`),
		lnDone + "\n" + `{"kind":"done"`,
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
				if !inForm(fTime, ln.TS) {
					t.Fatalf("a %d line's time %v", ln.Kind, ln.TS)
				}
				if ln.Kind == LineStart && (!uidForm.MatchString(ln.UID) ||
					ln.VLAN != nil && !inForm(fVLAN, int64(*ln.VLAN)) || ln.InnerVLAN != nil && !inForm(fVLAN, int64(*ln.InnerVLAN))) {
					t.Fatalf("a start line out of form: %+v", ln)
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
					if !inForm(fields[k], v) && !(k == "uid" && v == "" && overflowRow(ln.Stream, ln.Rec)) {
						t.Fatalf("%s.%s: %#v is not of its listed form", ln.Path, k, v)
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
		return t == fInt || t == fVLAN
	case bool:
		return t == fBool
	case string:
		return t == fString || t == fUID
	case ConnID:
		return t == fConnID
	case Interval:
		return t == fInterval
	case []uint64:
		return t == fCounts
	}
	return false
}

// inForm says a value taken as t is within t's form, checked apart from
// lines.go: a time finite and not negative, an interval finite (D3's B2
// and D6's B1 on #922), a uid of the start line's form, a VLAN 0 to 4095.
func inForm(t ftype, v any) bool {
	switch t {
	case fTime:
		f := v.(float64)
		return !math.IsInf(f, 0) && !math.IsNaN(f) && f >= 0
	case fInterval:
		f := float64(v.(Interval))
		return !math.IsInf(f, 0) && !math.IsNaN(f)
	case fUID:
		return uidForm.MatchString(v.(string))
	case fVLAN:
		n := v.(int64)
		return n >= 0 && n <= 4095
	}
	return true
}

// The seeds reach what they are meant to: each refusal seed is refused,
// and the first is taken whole (the coverage condition's premise).
func TestFuzzLineSeeds(t *testing.T) {
	for i, s := range fuzzLineSeeds() {
		got, refused, _ := readAll(t, s)
		switch {
		case i == 0 && (refused != 0 || len(got) != 7):
			t.Errorf("seed 0: refused %d lines %d", refused, len(got))
		case i == len(fuzzLineSeeds())-2 && (refused != 1 || len(got) != 1):
			t.Errorf("seed %d (overlong): refused %d lines %d", i, refused, len(got))
		case i > 0 && refused != 1:
			t.Errorf("seed %d: refused %d, want 1", i, refused)
		}
	}
}
