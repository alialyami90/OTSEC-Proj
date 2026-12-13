package agent

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxEngineLine is engine_line_max_bytes: the longest engine line the
// agent takes, its line feed included (C13 0.4 §2.6, CH-34).
const MaxEngineLine = 65536

// LineKind is the kind of one engine line (C13 0.4 §2.6).
type LineKind uint8

// The three kinds stream.zeek writes.
const (
	LineStart LineKind = iota + 1
	LineLog
	LineDone
)

// Port is a Zeek port as the stream writes it, {"port":N,"proto":P}.
type Port struct {
	Port  uint16
	Proto string // tcp, udp, icmp or unknown
}

// ConnID is a Zeek conn_id: its four loggable fields. Any other key in
// the object is not taken (CH-34).
type ConnID struct {
	OrigH netip.Addr
	OrigP Port
	RespH netip.Addr
	RespP Port
}

// Line is one engine line the agent took. A start line fills TS, UID,
// ID and, when Zeek recorded them, VLAN and InnerVLAN; a log line fills
// Stream, Path and Rec; a done line fills TS.
type Line struct {
	Kind            LineKind
	TS              float64 // seconds, as the engine's double
	UID             string
	ID              ConnID
	VLAN, InnerVLAN *int
	Stream, Path    string

	// Rec holds the allow-listed fields of the record that the line
	// carried, and no other: by the field's type, a float64 (a time, in
	// seconds), a uint64 (a count), an int64 (an int), a bool, a string,
	// a ConnID, or an Interval.
	Rec map[string]any
}

// Interval is a Zeek interval read by C13 0.4 §2.6's grammar, in seconds.
type Interval float64

// ftype is the type the allow-list gives a field.
type ftype uint8

const (
	fTime ftype = iota + 1
	fCount
	fInt
	fBool
	fString
	fConnID
	fInterval
)

// The allow-list (SL-22; C13 0.2 CH-34): the streams the agent takes,
// each by its stream ID and path, and the fields it takes from each. A
// log line of any other stream is refused and counted; a field not
// listed is not taken and not counted, and the line is still used. No
// field listed carries device text, a credential or payload octets: the
// SNMP community, the FTP and HTTP streams, and the weird and analyzer
// streams' free text are left out. Whether stream.zeek and the agent
// take this list from one source is open (D4-141 item 5.5, D3's N3).
var allowList = map[[2]string]map[string]ftype{
	{"Conn::LOG", "conn"}: {
		"ts": fTime, "uid": fString, "id": fConnID, "proto": fString,
		"service": fString, "duration": fInterval, "conn_state": fString,
		"history": fString, "missed_bytes": fCount,
		"orig_pkts": fCount, "orig_ip_bytes": fCount,
		"resp_pkts": fCount, "resp_ip_bytes": fCount,
		"vlan": fInt, "inner_vlan": fInt,
	},
	{"DNP3::LOG", "dnp3"}: {
		"ts": fTime, "uid": fString, "id": fConnID,
		"fc_request": fString, "fc_reply": fString, "iin": fCount,
	},
	{"Modbus::LOG", "modbus"}: {
		"ts": fTime, "uid": fString, "id": fConnID,
		"tid": fCount, "unit": fCount, "func": fString, "pdu_type": fString, "exception": fString,
	},
	{"SNMP::LOG", "snmp"}: {
		"ts": fTime, "uid": fString, "id": fConnID, "duration": fInterval, "version": fString,
		"get_requests": fCount, "get_bulk_requests": fCount, "get_responses": fCount, "set_requests": fCount,
	},
	{"OtsecProbe::LOG", "otsec_probe"}: {
		"ts": fTime, "uid": fString, "is_orig": fBool, "kind": fString, "ev": fString,
		"link_src": fCount, "link_dst": fCount, "link_dir": fBool,
		"fc": fCount, "group": fCount, "variation": fCount,
		"snmp_version": fCount, "v3_auth": fBool, "v3_priv": fBool, "v3_reportable": fBool,
		"v3_security_model": fCount, "v3_security_params_len": fCount,
		"v3_context_engine_id_len": fCount, "v3_encrypted_pdu": fBool,
		"v3_usm_parsed": fBool, "v3_usm_engine_id_len": fCount, "v3_usm_user_name_len": fCount,
		"v3_usm_boots": fInt, "v3_usm_time": fInt,
		"done": fString, "seq": fCount, "req_ts": fTime,
	},
	{"OtsecViol::LOG", "otsec_viol"}: {
		"ts": fTime, "uid": fString, "analyzer": fString, "reason": fString,
	},
}

// Lines reads the engine's stream (C13 0.4 §2.6, CH-34) strictly. A line
// longer than MaxEngineLine, one that is not valid UTF-8, not one JSON
// object, has a duplicate key at any depth, is not exactly one of the
// three kinds with its keys, is of a stream not on the allow-list, or has
// a listed field of the wrong form, is refused and counted in Refused. A
// refusal never ends the stream: an overlong line is discarded up to the
// next line feed, and reading resumes there.
//
// Each line's bytes are wiped from the read buffer once the line is
// handled, taken or refused, so the buffer never holds a line already
// handled (SL-22). The limit: the JSON decoder's own copy of a line, and
// the values of fields not taken, are unreferenced heap the Go runtime
// does not wipe; they live until the collector reuses that memory.
type Lines struct {
	r       io.Reader
	buf     []byte // the read buffer: [s, n) is read and not yet handled
	s, n    int
	skip    bool // discarding an overlong line up to its line feed
	refused uint64
	done    bool // a done line was read
	unclean bool // a line, taken or refused, came after a done line
	end     error
}

// NewLines reads the engine's stream from r.
func NewLines(r io.Reader) *Lines {
	return &Lines{r: r, buf: make([]byte, MaxEngineLine)}
}

// Refused is counters.engine_lines_refused: a run total.
func (l *Lines) Refused() uint64 { return l.refused }

// Clean says the stream ended with a done line and nothing after it
// (C13 0.4 §2.6). It is meaningful once Next has returned io.EOF.
func (l *Lines) Clean() bool { return l.done && !l.unclean }

// Next returns the next line taken. At the end of the stream it returns
// io.EOF, after refusing and counting a partial last line, one with no
// line feed. Any other read error ends the stream the same way and is
// returned.
func (l *Lines) Next() (Line, error) {
	for {
		if i := bytes.IndexByte(l.buf[l.s:l.n], '\n'); i >= 0 {
			b := l.buf[l.s : l.s+i+1]
			l.s += i + 1
			skip := l.skip
			l.skip = false
			var ln Line
			ok := false
			if !skip {
				ln, ok = parseLine(b[:i])
			}
			clear(b)
			switch {
			case skip:
				// The tail of an overlong line, counted when it was found.
			case !ok:
				l.refuse()
			default:
				l.after()
				if ln.Kind == LineDone {
					l.done = true
				}
				return ln, nil
			}
			continue
		}
		if l.s > 0 {
			copy(l.buf, l.buf[l.s:l.n])
			clear(l.buf[l.n-l.s : l.n])
			l.n -= l.s
			l.s = 0
		}
		if l.n == len(l.buf) {
			// MaxEngineLine bytes and no line feed: too long.
			if !l.skip {
				l.refuse() // cover: an overlong line
			}
			l.skip = true
			clear(l.buf)
			l.n = 0
		}
		if l.end != nil {
			if l.n > 0 && !l.skip {
				l.refuse() // cover: a last line with no line feed
			}
			clear(l.buf[:l.n])
			l.n = 0
			return Line{}, l.end
		}
		m, err := l.r.Read(l.buf[l.n:])
		l.n += m
		if err != nil {
			l.end = err
		}
	}
}

// refuse counts a refused line.
func (l *Lines) refuse() {
	l.refused++
	l.after()
}

// after marks the end unclean when a line, taken or refused, comes
// after a done line (C13 0.4 §2.6).
func (l *Lines) after() {
	if l.done {
		l.unclean = true
	}
}

// parseLine checks one line, without its line feed, and takes it.
func parseLine(b []byte) (Line, bool) {
	if !utf8.Valid(b) {
		return Line{}, false // cover: not UTF-8
	}
	v, ok := strictValue(b)
	if !ok {
		return Line{}, false // cover: not one JSON value, or a duplicate key
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return Line{}, false
	}
	var ln Line
	switch obj["kind"] {
	case "start":
		if !onlyKeys(obj, []string{"kind", "ts", "uid", "id"}, []string{"vlan", "inner_vlan"}) {
			return Line{}, false // cover: a start line's keys
		}
		ln.Kind = LineStart
		var vlan, inner int64
		var hasV, hasI bool
		ok = takeTime(obj["ts"], &ln.TS) && takeUID(obj["uid"], &ln.UID) && takeConnID(obj["id"], &ln.ID) &&
			takeVLAN(obj, "vlan", &vlan, &hasV) && takeVLAN(obj, "inner_vlan", &inner, &hasI)
		if hasV {
			n := int(vlan)
			ln.VLAN = &n
		}
		if hasI {
			n := int(inner)
			ln.InnerVLAN = &n
		}
	case "log":
		if !onlyKeys(obj, []string{"kind", "stream", "path", "rec"}, nil) {
			return Line{}, false // cover: a log line's keys
		}
		ln.Kind = LineLog
		s, ok1 := obj["stream"].(string)
		p, ok2 := obj["path"].(string)
		rec, ok3 := obj["rec"].(map[string]any)
		fields := allowList[[2]string{s, p}]
		if !ok1 || !ok2 || !ok3 || fields == nil {
			return Line{}, false // cover: a stream not on the allow-list
		}
		ln.Stream, ln.Path, ln.Rec = s, p, map[string]any{}
		for k, t := range fields {
			raw, has := rec[k]
			if !has {
				continue
			}
			x, ok := takeField(t, raw)
			if !ok {
				return Line{}, false // cover: a listed field of the wrong form
			}
			ln.Rec[k] = x
		}
		return ln, true
	case "done":
		if !onlyKeys(obj, []string{"kind", "ts"}, nil) {
			return Line{}, false // cover: a done line's keys
		}
		ln.Kind = LineDone
		ok = takeTime(obj["ts"], &ln.TS)
	default:
		return Line{}, false // cover: no known kind
	}
	if !ok {
		return Line{}, false
	}
	return ln, true
}

// onlyKeys says obj has every key of need, none outside need and opt.
func onlyKeys(obj map[string]any, need, opt []string) bool {
	n := 0
	for _, k := range need {
		if _, ok := obj[k]; !ok {
			return false
		}
		n++
	}
	for _, k := range opt {
		if _, ok := obj[k]; ok {
			n++
		}
	}
	return n == len(obj)
}

// strictValue decodes exactly one JSON value, with numbers kept as
// json.Number, refusing a duplicate key at any depth (C13 0.4 §2.6:
// encoding/json keeps the last of two). Keys are compared as decoded, so
// an escaped spelling of a key is the same key.
func strictValue(b []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	v, ok := walk(dec)
	if !ok {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return v, true
}

func walk(dec *json.Decoder) (any, bool) {
	tok, err := dec.Token()
	if err != nil {
		return nil, false
	}
	switch tok {
	case json.Delim('{'):
		m := map[string]any{}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return nil, false
			}
			key := k.(string)
			if _, dup := m[key]; dup {
				return nil, false // cover: a duplicate key
			}
			v, ok := walk(dec)
			if !ok {
				return nil, false
			}
			m[key] = v
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return m, true
	case json.Delim('['):
		var a []any
		for dec.More() {
			v, ok := walk(dec)
			if !ok {
				return nil, false
			}
			a = append(a, v)
		}
		if _, err := dec.Token(); err != nil {
			return nil, false
		}
		return a, true
	}
	return tok, true
}

var uidForm = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)

func takeField(t ftype, v any) (any, bool) {
	switch t {
	case fTime:
		var f float64
		if !takeTime(v, &f) {
			return nil, false
		}
		return f, true
	case fCount:
		// ParseUint takes digits only: no sign, fraction or exponent.
		n, ok := v.(json.Number)
		if !ok {
			return nil, false
		}
		u, err := strconv.ParseUint(string(n), 10, 64)
		return u, err == nil
	case fInt:
		// ParseInt takes an optional sign and digits; JSON has no "+".
		n, ok := v.(json.Number)
		if !ok {
			return nil, false
		}
		i, err := strconv.ParseInt(string(n), 10, 64)
		return i, err == nil
	case fBool:
		b, ok := v.(bool)
		return b, ok
	case fString:
		s, ok := v.(string)
		return s, ok
	case fConnID:
		var c ConnID
		return c, takeConnID(v, &c)
	case fInterval:
		s, ok := v.(string)
		if !ok {
			return nil, false
		}
		d, ok := ParseInterval(s)
		return d, ok
	}
	return nil, false
}

// takeTime takes a time: a finite JSON number of seconds, not negative.
func takeTime(v any, out *float64) bool {
	n, ok := v.(json.Number)
	if !ok {
		return false
	}
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) || f < 0 {
		return false // cover: a time out of range
	}
	*out = f
	return true
}

func takeUID(v any, out *string) bool {
	s, ok := v.(string)
	if !ok || !uidForm.MatchString(s) {
		return false
	}
	*out = s
	return true
}

// takeVLAN takes an optional VLAN key of a start line: 0 to 4095.
func takeVLAN(obj map[string]any, key string, out *int64, has *bool) bool {
	v, ok := obj[key]
	if !ok {
		return true
	}
	x, ok := takeField(fInt, v)
	if !ok {
		return false
	}
	n := x.(int64)
	if n < 0 || n > 4095 {
		return false // cover: a VLAN out of range
	}
	*out, *has = n, true
	return true
}

// takeConnID takes a conn_id's four loggable fields; any other key in it
// is not taken.
func takeConnID(v any, out *ConnID) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	var c ConnID
	if !takeAddr(m["orig_h"], &c.OrigH) || !takePort(m["orig_p"], &c.OrigP) ||
		!takeAddr(m["resp_h"], &c.RespH) || !takePort(m["resp_p"], &c.RespP) {
		return false // cover: a conn_id of the wrong form
	}
	*out = c
	return true
}

func takeAddr(v any, out *netip.Addr) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return false
	}
	*out = a
	return true
}

// takePort takes {"port":N,"proto":P}, with exactly those keys.
func takePort(v any, out *Port) bool {
	m, ok := v.(map[string]any)
	if !ok || !onlyKeys(m, []string{"port", "proto"}, nil) {
		return false
	}
	x, ok := takeField(fCount, m["port"])
	if !ok || x.(uint64) > 65535 {
		return false
	}
	p, _ := m["proto"].(string)
	switch p {
	case "tcp", "udp", "icmp", "unknown":
	default:
		return false
	}
	*out = Port{Port: uint16(x.(uint64)), Proto: p}
	return true
}

// The interval's units in seconds (C13 0.4 §2.6, "The interval's
// grammar"; D2's N1 on #849).
var intervalUnits = map[string]float64{
	"day": 86400, "hr": 3600, "min": 60, "sec": 1, "msec": 1e-3, "usec": 1e-6,
}

// numberForm is a number in Zeek's %g-style form, with an optional sign,
// fraction and exponent.
var numberForm = regexp.MustCompile(`^-?[0-9]+(\.[0-9]+)?([eE][-+]?[0-9]+)?$`)

// ParseInterval reads Zeek's text form of an interval: one or more
// groups "<number> <unit>", separated by single spaces, the units day,
// hr, min, sec, msec and usec, each with an s added when plural, and a
// zero interval as "0 secs". A value that does not parse is refused,
// never read as zero.
func ParseInterval(s string) (Interval, bool) {
	f := strings.Split(s, " ")
	if len(f)%2 != 0 || len(f) == 0 {
		return 0, false // cover: an interval that does not parse
	}
	var sum float64
	for i := 0; i < len(f); i += 2 {
		if !numberForm.MatchString(f[i]) {
			return 0, false
		}
		x, err := strconv.ParseFloat(f[i], 64)
		if err != nil || math.IsInf(x, 0) {
			return 0, false
		}
		scale, ok := intervalUnits[strings.TrimSuffix(f[i+1], "s")]
		if !ok {
			return 0, false
		}
		sum += x * scale
	}
	if math.IsInf(sum, 0) {
		return 0, false
	}
	return Interval(sum), true
}
