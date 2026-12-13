package netobs

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/version"
)

// C13 0.4's contract tests (docs/phase4/D4-c13-0.4-proposal.md §9): Q-1,
// Q-2, Q-7, Q-8 and Q-11. Q-3 to Q-5 are INT-D4b's (checkpoint04_test.go,
// and the detector's in modules/detection/netdetect), and Q-9 is the
// detector's and the learner's. Every value is illustrative: no sensor
// produced them and no device was contacted.

// minorOf is schema's minor.
func minorOf(schema string) int {
	v, _ := version.Parse(schema)
	return v.Minor
}

// fxResync is a 0.4 channel resync record (CH-62): one row of HR-25's
// probe log on the end ip.src names, not a first sight.
func fxResync() *Observation {
	o := nullRepeat(Identifier04)
	o.Kind, o.Function = KindFlow, nil
	o.Flow = &Flow{Phase: "resync", DNP3Resync: &DNP3Resync{Why: "interval", Cause: "header_crc",
		Counts: map[string]int64{"header_crc": 2}, ScannedOctets: 4096}}
	return o
}

// fxInsecure04 is a 0.4 channel insecure record of reason on its placement
// (C13 0.4 §5): goose on layer 2 with no ip, snmp-v3-noauth on UDP, and the
// rest on TCP.
func fxInsecure04(reason string) *Observation {
	o := nullOther(Identifier04, KindInsecure, "insecure", func(o *Observation) { o.Insecure = &Insecure{Reason: reason} })
	switch l4s := ch61[reason]; {
	case l4s == nil:
		o.IP, o.Direction, o.L2.EtherType, o.Protocol = nil, DirectionNone, "0x88b8", "goose"
	case l4s[0] == "udp":
		o.IP.L4, o.Direction = "udp", DirectionNone
	}
	return o
}

// The 0.4 closed sets as C13 0.4 writes them, copied by hand from
// docs/phase4/D4-c13-0.4-proposal.md, never from the code: section 5's
// table, each reason with the transports its "Where" column names (goose
// on layer 2, none), and section 6.1's why values and fourteen causes, in
// its order. Q-1, Q-2, Q-7 and Q-8 run from these, and TestQ7Q8Literals
// holds the code's lists to them (D3's and D6's B1 on #882).
var (
	ch61 = map[string][]string{
		"iec104":           {"tcp"},
		"mms":              {"tcp"},
		"goose":            nil,
		"c37.118":          {"tcp", "udp"},
		"enip":             {"tcp", "udp"},
		"sel-fast-operate": {"tcp"},
		"snmp-v3-noauth":   {"udp"},
		"amt-redirection":  {"tcp"},
		"serial-tunnel":    {"tcp"},
	}
	ch62Whys   = []string{"first", "interval", "end", "budget"}
	ch62Causes = []string{"magic", "header_crc", "link_length", "chunk_crc", "embedded_header", "first_chunk_missing",
		"fir_restart", "transport_seq", "fragment_limit", "app_parse", "gap", "truncated", "budget", "invariant"}
)

// reasons04 lists CH-61's nine reasons, from the literal, in a fixed order.
func reasons04() []string { return slices.Sorted(maps.Keys(ch61)) }

// TestQ7Q8Literals: the code's closed sets of 0.4 equal the text's. A
// value missing, added, misspelt or placed on another transport fails it.
// Controls: the mutants of #882's B1 (the PR's fix-round comment).
func TestQ7Q8Literals(t *testing.T) {
	if len(ch61) != 9 || len(ch62Whys) != 4 || len(ch62Causes) != 14 {
		t.Fatalf("the literals hold %d, %d and %d values, want 9, 4 and 14", len(ch61), len(ch62Whys), len(ch62Causes))
	}
	if !reflect.DeepEqual(InsecureReasons04, ch61) {
		t.Errorf("InsecureReasons04 %v, want section 5's %v", InsecureReasons04, ch61)
	}
	if !slices.Equal(ResyncWhys, ch62Whys) {
		t.Errorf("ResyncWhys %v, want section 6.1's %v", ResyncWhys, ch62Whys)
	}
	if !slices.Equal(ResyncCauses, ch62Causes) {
		t.Errorf("ResyncCauses %v, want section 6.1's %v", ResyncCauses, ch62Causes)
	}
}

// Q-1 (C13 0.4 §1.2). Each key new in 0.4 is refused as decode in a record
// stamped 0.3, by its presence, with a real value, its zero value and
// null; "" and [] for a count, and "", 0 and [] for dnp3_resync, fail as
// decode by their type. Each value new in 0.4 of a 0.3 key (phase resync,
// each new reason) is refused as form in a record stamped 0.3, on the
// channel and stored. Each is accepted at 0.4. node.would_tie's leg is
// TestWouldTieRefusedBelow04. Controls: a key check by Go value, which
// accepts 0 and null; a closed set the record's minor does not gate.
func TestQ1New04RefusedBelow04(t *testing.T) {
	if _, err := DecodeFromSensorIn(mustJSON(t, fxHeartbeat04()), Identifier04); err != nil {
		t.Fatalf("control: the 0.4 heartbeat: %v", err)
	}
	for _, key := range []string{"dnp3_resync_overflow"} {
		for _, v := range []any{5, 0, nil, "", []any{}} {
			b := encodeWith(t, fxHeartbeat03(), func(m map[string]any) { m["agent"].(map[string]any)[key] = v })
			_, err := DecodeFromSensorIn(b, Identifier03)
			ok := hasCode(err, CodeDecode)
			if _, typed := v.(int); typed || v == nil {
				ok = refusedAt(err, CodeDecode, "agent."+key)
			}
			if !ok {
				t.Errorf("a 0.3 heartbeat with agent.%s %#v: %v, want decode", key, v, err)
			}
		}
	}

	resync := map[string]any{"why": "first", "cause": "magic", "counts": map[string]any{"magic": 1}, "scanned_octets": 9}
	start03 := sweepFlow(Identifier03)
	stored03 := sweepStored(sweepFlow(Identifier03))
	for _, v := range []any{resync, map[string]any{}, nil, "", 0, []any{}} {
		set := func(m map[string]any) { m["flow"].(map[string]any)["dnp3_resync"] = v }
		_, errC := DecodeFromSensorIn(encodeWith(t, start03, set), Identifier03)
		_, errS := DecodeStored(encodeWith(t, stored03, set))
		for path, err := range map[string]error{"channel": errC, "stored": errS} {
			ok := hasCode(err, CodeDecode)
			if _, obj := v.(map[string]any); obj || v == nil {
				ok = refusedAt(err, CodeDecode, "flow.dnp3_resync")
			}
			if !ok {
				t.Errorf("%s: a 0.3 flow with dnp3_resync %#v: %v, want decode", path, v, err)
			}
		}
	}

	phase := func(o *Observation) { o.Flow.Phase = "resync" }
	reason := func(r string) func(o *Observation) { return func(o *Observation) { o.Insecure.Reason = r } }
	values := []struct {
		name  string
		rec   func() *Observation
		set   func(o *Observation)
		field string
	}{{"phase resync", func() *Observation { return sweepFlow(Identifier03) }, phase, "flow.phase"}}
	for _, r := range reasons04() {
		values = append(values, struct {
			name  string
			rec   func() *Observation
			set   func(o *Observation)
			field string
		}{"reason " + r, func() *Observation { o := fxInsecure04(r); o.Schema = Identifier03; return o }, reason(r), "insecure.reason"})
	}
	for _, v := range values {
		o := v.rec()
		v.set(o)
		if err := in03(t, o); !refusedAt(err, CodeForm, v.field) {
			t.Errorf("%s on the 0.3 channel: %v, want form at %s", v.name, err, v.field)
		}
		if _, err := DecodeStored(mustJSON(t, sweepStored(o))); !refusedAt(err, CodeForm, v.field) {
			t.Errorf("%s stored at 0.3: %v, want form at %s", v.name, err, v.field)
		}
	}
	for _, r := range reasons04() {
		o := fxInsecure04(r)
		if _, err := DecodeFromSensorIn(mustJSON(t, o), Identifier04); err != nil {
			t.Errorf("reason %s on the 0.4 channel: %v", r, err)
		}
		if _, err := DecodeStored(mustJSON(t, sweepStored(o))); err != nil {
			t.Errorf("reason %s stored at 0.4: %v", r, err)
		}
	}
	if _, err := DecodeFromSensorIn(mustJSON(t, fxResync()), Identifier04); err != nil {
		t.Errorf("a resync record on the 0.4 channel: %v", err)
	}
}

// Q-2 (C13 0.4 §1.2): a stored 0.4 record of each new form, read by a 0.3
// reader (self set to 0.3, its later minor computed as self + 1), is
// refused as schema with ErrLaterMinor, alone, and the observation is nil.
// Each is read at 0.4 first. Control: E6-12's mutant, the refusal removed
// from validateStored.
func TestQ2Stored04RefusedBy03Reader(t *testing.T) {
	wt := fxWouldTie(AggregateClockSkew)
	wt.Schema = Identifier04
	recs := map[string]*Observation{"resync": sweepStored(fxResync()), "would_tie": wt}
	for _, r := range reasons04() {
		recs["reason "+r] = sweepStored(fxInsecure04(r))
	}
	docs := map[string][]byte{}
	for name, o := range recs {
		docs[name] = mustJSON(t, o)
		if _, err := DecodeStored(docs[name]); err != nil {
			t.Fatalf("control: %s at %s: %v", name, SelfIdentifier(), err)
		}
	}
	at := self
	defer func() { self = at }()
	self = version.ID{Name: at.Name, Major: at.Major, Minor: 3}
	if later := (version.ID{Name: self.Name, Major: self.Major, Minor: self.Minor + 1}).String(); later != Identifier04 {
		t.Fatalf("the 0.3 reader's later minor is %s, not %s", later, Identifier04)
	}
	for name, b := range docs {
		if got, err := DecodeStored(b); !laterRefusal(err, "schema") || got != nil {
			t.Errorf("%s, read by the 0.3 reader: %v, %v; want schema with ErrLaterMinor and nil", name, got, err)
		}
	}
}

// Q-7 (C13 0.4 §5, CH-61): each new reason is accepted on its placement
// and refused off it: goose without ip and with ip, every other reason on
// its transport and on the other; login or redirect_only on a new reason
// refused as conflict; an unknown reason refused as form. Controls: a
// closed set left at 0.3's six; the needsIP check left unchanged, which
// refuses goose.
func TestQ7Reasons04(t *testing.T) {
	in04 := func(o *Observation) error {
		_, err := DecodeFromSensorIn(mustJSON(t, o), Identifier04)
		return err
	}
	for _, r := range reasons04() {
		o := fxInsecure04(r)
		if err := in04(o); err != nil {
			t.Errorf("%s on its placement: %v", r, err)
			continue
		}
		off := fxInsecure04(r)
		switch l4s := ch61[r]; {
		case l4s == nil:
			ip := fxInsecure04("iec104")
			off.IP, off.Direction, off.L2.EtherType = ip.IP, ip.Direction, "0x0800"
			if err := in04(off); !refusedAt(err, CodeConflict, "insecure") {
				t.Errorf("%s with ip: %v, want conflict", r, err)
			}
		case len(l4s) == 1:
			other := map[string]string{"tcp": "udp", "udp": "tcp"}[l4s[0]]
			off.IP.L4 = other
			off.Direction = map[string]string{"tcp": DirectionClientServer, "udp": DirectionNone}[other]
			if err := in04(off); !refusedAt(err, CodeConflict, "insecure") {
				t.Errorf("%s on %s: %v, want conflict", r, other, err)
			}
		default:
			off.IP.L4, off.Direction = "udp", DirectionNone
			if err := in04(off); err != nil {
				t.Errorf("%s on udp: %v", r, err)
			}
		}
		if r == "goose" {
			continue
		}
		withLogin := fxInsecure04(r)
		withLogin.Insecure.Login = &Login{Attempts: 1, Slot: "none"}
		if err := in04(withLogin); !refusedAt(err, CodeConflict, "insecure.login") {
			t.Errorf("%s with login: %v, want conflict", r, err)
		}
		redirect := fxInsecure04(r)
		redirect.Insecure.RedirectOnly = ptr(true)
		if err := in04(redirect); !refusedAt(err, CodeConflict, "insecure.redirect_only") {
			t.Errorf("%s with redirect_only: %v, want conflict", r, err)
		}
	}
	if err := in04(fxInsecure04("vnc")); !refusedAt(err, CodeForm, "insecure.reason") {
		t.Errorf("an unknown reason: %v, want form", err)
	}
}

// Q-8 (C13 0.4 CH-62 §6.1): a resync record's placement and form, on the
// 0.4 channel and stored. Each row breaks one rule and is refused at its
// field with its code. Control: each check removed in turn (the mutants in
// the PR body).
func TestQ8Resync(t *testing.T) {
	if _, err := DecodeStored(mustJSON(t, sweepStored(fxResync()))); err != nil {
		t.Fatalf("control: the resync record stored: %v", err)
	}
	udp := fxResync()
	udp.IP.L4, udp.Direction = "udp", DirectionNone
	max := fxResync()
	max.Flow.DNP3Resync.ScannedOctets = 1<<63 - 1
	zero := fxResync()
	zero.Flow.DNP3Resync.ScannedOctets = 0
	all := fxResync()
	for i, c := range ch62Causes {
		all.Flow.DNP3Resync.Counts[c] = int64(i + 1)
	}
	for _, w := range ch62Whys {
		o := fxResync()
		o.Flow.DNP3Resync.Why = w
		if _, err := DecodeFromSensorIn(mustJSON(t, o), Identifier04); err != nil {
			t.Errorf("why %s: %v", w, err)
		}
	}
	for _, c := range ch62Causes {
		o := fxResync()
		o.Flow.DNP3Resync.Cause, o.Flow.DNP3Resync.Counts = c, map[string]int64{c: 1}
		if _, err := DecodeFromSensorIn(mustJSON(t, o), Identifier04); err != nil {
			t.Errorf("cause %s: %v", c, err)
		}
	}
	for name, o := range map[string]*Observation{"udp": udp, "scanned_octets 2^63 - 1": max, "scanned_octets 0": zero, "every cause counted": all} {
		if _, err := DecodeFromSensorIn(mustJSON(t, o), Identifier04); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	rs := func(o *Observation) *DNP3Resync { return o.Flow.DNP3Resync }
	cases := []struct {
		name, field string
		code        Code
		mut         func(o *Observation)
		doc         func(m map[string]any)
	}{
		{"packets", "flow.packets", CodeConflict, func(o *Observation) { o.Flow.Packets = 1 }, nil},
		{"packets 0", "flow.packets", CodeConflict, nil, func(m map[string]any) { m["flow"].(map[string]any)["packets"] = 0 }},
		{"bytes", "flow.bytes", CodeConflict, func(o *Observation) { o.Flow.Bytes = 1 }, nil},
		{"end", "flow.end", CodeConflict, func(o *Observation) { o.Flow.End = "fin" }, nil},
		{"syn_only", "flow.syn_only", CodeConflict, func(o *Observation) { o.Flow.SynOnly = ptr(false) }, nil},
		{"an end's count", "flow.orig_payload", CodeConflict, func(o *Observation) { o.Flow.OrigPayload = ptr(int64(1)) }, nil},
		{"a first sight", "first_sight", CodeConflict, func(o *Observation) {
			f := nullFunction(Identifier04)
			o.FirstSight, o.Frames = true, f.Frames
		}, nil},
		{"protocol modbus", "protocol", CodeConflict, func(o *Observation) { o.Protocol = "modbus" }, nil},
		{"why", "flow.dnp3_resync.why", CodeForm, func(o *Observation) { rs(o).Why = "later" }, nil},
		{"cause", "flow.dnp3_resync.cause", CodeForm, func(o *Observation) { rs(o).Cause = "crc" }, nil},
		// D2's N4 on #882: the cause is the end's last, so it is counted.
		{"a cause not counted", "flow.dnp3_resync.cause", CodeConflict, func(o *Observation) { rs(o).Cause = "magic" }, nil},
		{"counts empty", "flow.dnp3_resync.cause", CodeConflict, func(o *Observation) { rs(o).Counts = map[string]int64{} }, nil},
		{"a count's key", "flow.dnp3_resync.counts", CodeDecode, func(o *Observation) { rs(o).Counts["crc"] = 1 }, nil},
		{"a count of 0", "flow.dnp3_resync.counts.header_crc", CodeRange, func(o *Observation) { rs(o).Counts["header_crc"] = 0 }, nil},
		{"a negative count", "flow.dnp3_resync.counts.header_crc", CodeRange, func(o *Observation) { rs(o).Counts["header_crc"] = -1 }, nil},
		{"scanned_octets -1", "flow.dnp3_resync.scanned_octets", CodeRange, func(o *Observation) { rs(o).ScannedOctets = -1 }, nil},
		{"scanned_octets 2^63", "record", CodeDecode, nil, func(m map[string]any) {
			m["flow"].(map[string]any)["dnp3_resync"].(map[string]any)["scanned_octets"] = uint64(1 << 63)
		}},
		{"no dnp3_resync", "flow.dnp3_resync", CodeMissing, func(o *Observation) { o.Flow.DNP3Resync = nil }, nil},
		{"dnp3_resync on a start", "flow.dnp3_resync", CodeConflict, func(o *Observation) {
			o.Flow.Phase, o.Flow.Packets, o.Flow.Bytes = "start", 3, 222
		}, nil},
	}
	for _, tc := range cases {
		o := fxResync()
		if tc.mut != nil {
			tc.mut(o)
		}
		b := mustJSON(t, o)
		if tc.doc != nil {
			b = encodeWith(t, o, tc.doc)
		}
		if _, err := DecodeFromSensorIn(b, Identifier04); !refusedAt(err, tc.code, tc.field) {
			t.Errorf("%s on the channel: %v, want %s at %s", tc.name, err, tc.code, tc.field)
		}
		if tc.name == "a first sight" || tc.field == "record" {
			continue // a stored record has no frames, and the decode is the channel's
		}
		s := sweepStored(o)
		if tc.name == "dnp3_resync on a start" {
			s = asStored(o)
		}
		b = mustJSON(t, s)
		if tc.doc != nil {
			b = encodeWith(t, s, tc.doc)
		}
		if _, err := DecodeStored(b); !refusedAt(err, tc.code, tc.field) {
			t.Errorf("%s stored: %v, want %s at %s", tc.name, err, tc.code, tc.field)
		}
	}
}

// Q-11 (C13 0.4 CH-62, §8, as D1 corrected it in D4-144): a 0.4 heartbeat
// requires agent.dnp3_resync_overflow and refuses it when it falls within a
// run (Follows); the agent carries no engine_lines_refused, which stays
// counters' (CH-34), and 0.4 adds no member to counters or to C4's
// sensor.counters (0.5 adds prp_unchecked to both, with C4 0.7). Controls: a heartbeat decoder that accepts it absent;
// Follows that skips it.
func TestQ11Agent04(t *testing.T) {
	for _, key := range []string{"dnp3_resync_overflow"} {
		b := encodeWith(t, fxHeartbeat04(), func(m map[string]any) { delete(m["agent"].(map[string]any), key) })
		if _, err := DecodeFromSensorIn(b, Identifier04); !refusedAt(err, CodeMissing, "agent."+key) {
			t.Errorf("a 0.4 heartbeat without agent.%s: %v, want missing", key, err)
		}
	}
	for _, name := range []string{"dnp3_resync_overflow"} {
		prev, next := fxHeartbeat04(), fxHeartbeat04()
		next.Seq = "45"
		set := func(h *Heartbeat, n uint64) { h.Agent.DNP3ResyncOverflow = ptr(n) }
		set(prev, 5)
		set(next, 5)
		if err := next.Follows(prev); err != nil {
			t.Errorf("agent.%s held at 5: %v", name, err)
		}
		set(next, 4)
		if err := next.Follows(prev); !refusedAt(err, CodeOrder, "agent."+name) {
			t.Errorf("agent.%s from 5 to 4: %v, want order", name, err)
		}
	}
	var got []string
	for _, p := range jsonPaths(reflect.TypeFor[Counters](), "") {
		got = append(got, p)
	}
	want := slices.Concat(event.SensorCounters, event.SensorCounters04, event.SensorCounters07, event.SensorCounters08)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("counters is %v, want C4 0.8's sensor.counters %v: 0.4 adds no member, 0.5 adds prp_unchecked, and 0.6 first_sights_deferred", got, want)
	}
	b := encodeWith(t, fxHeartbeat04(), func(m map[string]any) { m["agent"].(map[string]any)["engine_lines_refused"] = 0 })
	if _, err := DecodeFromSensorIn(b, Identifier04); !hasCode(err, CodeDecode) {
		t.Errorf("a 0.4 heartbeat with agent.engine_lines_refused: %v, want decode: the count is counters'", err)
	}
	for _, name := range []string{"dnp3_resync_overflow"} {
		if slices.Contains(got, name) || strings.Contains(strings.Join(event.SensorCounters04, " "), name) {
			t.Errorf("%s is in counters or sensor.counters", name)
		}
	}
}

// Q-8's stored rows for the two keys the channel's key sweep also refuses
// (D3's N2 and D6's N1 on #882): a stored resync record with counts or
// scanned_octets absent is refused as missing by checkResync alone.
// Controls: either missing check removed.
func TestQ8ResyncStoredMissing(t *testing.T) {
	for _, k := range []string{"counts", "scanned_octets"} {
		s := sweepStored(fxResync())
		b := encodeWith(t, s, func(m map[string]any) {
			delete(m["flow"].(map[string]any)["dnp3_resync"].(map[string]any), k)
		})
		if _, err := DecodeStored(b); !refusedAt(err, CodeMissing, "flow.dnp3_resync."+k) {
			t.Errorf("stored with no %s: %v, want missing", k, err)
		}
	}
}

// Q-7's goose placement (D3's N1 and D2's N3 on #882): goose is ethertype
// 0x88b8, the type after every tag, and on any other it is refused as
// conflict. Control: the ethertype check removed.
func TestQ7GooseEtherType(t *testing.T) {
	for _, et := range []string{"0x0806", "0x88ba"} {
		o := fxInsecure04("goose")
		o.L2.EtherType = et
		if _, err := DecodeFromSensorIn(mustJSON(t, o), Identifier04); !refusedAt(err, CodeConflict, "l2.ethertype") {
			t.Errorf("goose on %s: %v, want conflict", et, err)
		}
	}
	if _, err := DecodeFromSensorIn(mustJSON(t, fxInsecure04("goose")), Identifier04); err != nil {
		t.Errorf("control, goose on 0x88b8: %v", err)
	}
}
