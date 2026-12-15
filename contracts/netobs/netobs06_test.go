package netobs

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// C13 0.6 (docs/phase4/D4-c13-0.6-proposal.md, approved in D4-149): Z-1 to
// Z-5 and Z-24's node half as D4 unit tests. Constructed fixtures, desk
// only: no sensor wrote any of them.

// fxHeartbeat06 is a 0.6 heartbeat: 0.5's, with CH-71's counter and
// CH-70's agent count.
func fxHeartbeat06() *Heartbeat {
	h := fxHeartbeat05()
	h.Schema = Identifier06
	h.Counters.FirstSightsDeferred = ptr(uint64(0))
	h.Agent.FirstSightEvictions = ptr(uint64(0))
	return h
}

// z1Observation is the rule's observation text (C13 0.6 §2.1), with src
// the record's ip.src and dst:dport in hostPort's form. The node-detector
// brief's text function is its writer; this is the contract's copy of it,
// for the length.
func z1Observation(src, dstPort string) string {
	return "The DNP3 decoder stopped before one whole fragment: its failure budget was spent on " + src +
		"'s deliveries, on the flow with " + dstPort + ". The flow may not be DNP3."
}

// fxDecodeStopped is a 0.6 dnp3-decode-stopped alert raised before any
// baseline is acknowledged: no baseline, no params.
func fxDecodeStopped() *Alert {
	a := fxAlert()
	a.Schema, a.Rule, a.Baseline, a.BaselineVersion, a.Params = Identifier06, RuleDNP3DecodeStopped, "", 0, nil
	a.KeyText = "dnp3-decode-stopped against " + fxAsset
	a.BaselineValue = "A DNP3 decoder parses a whole fragment before its failure budget is spent"
	a.Observation = z1Observation("192.0.2.10", "192.0.2.20:20000")
	return a
}

// fxDecodeStoppedWindow is k's first window turned into a window of the
// rule, as the detector would hold it.
func fxDecodeStoppedWindow(k *DetectorCheckpoint) DetectorWindow {
	a := fxDecodeStopped()
	w := k.Windows[0]
	w.Rule, w.KeyText, w.BaselineValue, w.Observation = a.Rule, a.KeyText, a.BaselineValue, a.Observation
	return w
}

// Z-1 (§1.2, §2.1): dnp3-decode-stopped is accepted in an alert of 0.6
// with no baseline and no params, refused as form at rule in an alert of
// 0.1 to 0.5, and refused with any param. DetectorWindow.Alert stamps a
// window of the rule 0.6, and the alert validates. A 0.6 checkpoint holds
// such a window; a 0.5 checkpoint refuses it. The observation text's
// worst case, two 39-character IPv6 addresses and port 65535, is 229
// bytes, within ExplainMax; its fixed text is 143 bytes (§2.1). Controls:
// Rules without the 0.6 gate in Alert.Validate, which accepts it at 0.5;
// the stamp switch without the rule's case, which stamps 0.1, so
// Alert.Validate refuses the alert.
func TestZ1DecodeStoppedRule(t *testing.T) {
	if !slices.Contains(Rules, RuleDNP3DecodeStopped) || RuleDNP3DecodeStopped != "dnp3-decode-stopped" || len(RuleParams(RuleDNP3DecodeStopped)) != 0 {
		t.Fatalf("the rule %q: in Rules %v, params %v", RuleDNP3DecodeStopped, slices.Contains(Rules, RuleDNP3DecodeStopped), RuleParams(RuleDNP3DecodeStopped))
	}
	if err := fxDecodeStopped().Validate(); err != nil {
		t.Fatalf("a 0.6 dnp3-decode-stopped alert: %v", err)
	}
	for _, schema := range []string{Identifier, Identifier02, Identifier03, Identifier04, Identifier05} {
		a := fxDecodeStopped()
		a.Schema = schema
		if err := a.Validate(); !refusedAt(err, CodeForm, "rule") {
			t.Errorf("dnp3-decode-stopped in a %s alert: %v, want form at rule", schema, err)
		}
	}
	a := fxDecodeStopped()
	a.Params = []Param{{Name: "tie_grace_s", Value: "30"}}
	if err := a.Validate(); !refusedAt(err, CodeConflict, "params") {
		t.Errorf("dnp3-decode-stopped with a param: %v, want conflict at params", err)
	}
	// The observation text's length.
	ip6 := "1111:2222:3333:4444:5555:6666:7777:8888"
	if n := len(z1Observation("", "")); n != 143 {
		t.Errorf("the fixed text is %d bytes, want 143", n)
	}
	a = fxDecodeStopped()
	a.Observation = z1Observation(ip6, "["+ip6+"]:65535")
	if n := len(a.Observation); n != 229 {
		t.Errorf("the worst observation text is %d bytes, want 229", n)
	}
	if err := a.Validate(); err != nil {
		t.Errorf("the worst observation text: %v", err)
	}
	// The stamp.
	k := fxDetectorCheckpoint()
	w := fxDecodeStoppedWindow(k)
	got := w.Alert(k, nil)
	if got.Schema != Identifier06 {
		t.Errorf("a window of the rule stamped %s, want %s", got.Schema, Identifier06)
	}
	got.Capture = fmt.Sprintf("%064x", 0)
	if err := got.Validate(); err != nil {
		t.Errorf("a window of the rule, as its alert: %v", err)
	}
	// The checkpoint: windows sorted by rule, and dnp3-decode-stopped sorts
	// before unauthorized-write.
	for _, tc := range []struct {
		schema string
		ok     bool
	}{{CheckpointIdentifier, true}, {CheckpointIdentifier05, false}} {
		k := fxDetectorCheckpoint()
		k.Schema = tc.schema
		k.Windows = append([]DetectorWindow{fxDecodeStoppedWindow(k)}, k.Windows...)
		if err := k.Validate(); tc.ok != (err == nil) {
			t.Errorf("a dnp3-decode-stopped window in %s: %v, want accepted %v", tc.schema, err, tc.ok)
		}
	}
}

// Z-2 (§2.1, T2-3): the rule is in BaselineFree, so its 0.6 alert without
// a baseline validates. Control: the rule left out of BaselineFree, which
// refuses the alert as missing at baseline.
func TestZ2DecodeStoppedBaselineFree(t *testing.T) {
	if !slices.Contains(BaselineFree, RuleDNP3DecodeStopped) {
		t.Fatalf("BaselineFree %v lacks %s", BaselineFree, RuleDNP3DecodeStopped)
	}
	a := fxDecodeStopped()
	if err := a.Validate(); err != nil {
		t.Errorf("a 0.6 dnp3-decode-stopped alert with no baseline: %v", err)
	}
}

// z3Keys are the two keys 0.6 adds to a heartbeat: the path, and how to
// reach the key's map in a decoded heartbeat.
var z3Keys = []struct {
	path   string
	parent string
	key    string
}{
	{"counters.first_sights_deferred", "counters", "first_sights_deferred"},
	{"agent.first_sight_evictions", "agent", "first_sight_evictions"},
}

// Z-3 (§1.2, §3.5, CH-71): counters.first_sights_deferred and
// agent.first_sight_evictions are required in a 0.6 heartbeat (missing when
// absent, form when null) and accepted at 0 and above. In a heartbeat of
// 0.2 to 0.5 either is refused as decode by its key's presence, whatever
// its value: a real value, 0 and null at the key; "" and [] fail as decode
// by their type. The 0.1 channel refuses either too. A fall of either
// within a run is refused by Follows. Controls: a key check by Go value,
// which accepts 0 below 0.6; Follows without the key in its list.
func TestZ3HeartbeatKeys(t *testing.T) {
	for _, v := range []uint64{0, 1, 18446744073709551615} {
		h := fxHeartbeat06()
		h.Counters.FirstSightsDeferred, h.Agent.FirstSightEvictions = ptr(v), ptr(v)
		if _, err := DecodeFromSensorIn(mustJSON(t, h), Identifier06); err != nil {
			t.Errorf("a 0.6 heartbeat with both keys at %d: %v", v, err)
		}
	}
	for _, k := range z3Keys {
		b := encodeWith(t, fxHeartbeat06(), func(m map[string]any) { delete(m[k.parent].(map[string]any), k.key) })
		if _, err := DecodeFromSensorIn(b, Identifier06); !refusedAt(err, CodeMissing, k.path) {
			t.Errorf("a 0.6 heartbeat without %s: %v, want missing", k.path, err)
		}
		b = encodeWith(t, fxHeartbeat06(), func(m map[string]any) { m[k.parent].(map[string]any)[k.key] = nil })
		if _, err := DecodeFromSensorIn(b, Identifier06); !refusedAt(err, CodeForm, k.path) {
			t.Errorf("a 0.6 heartbeat with %s null: %v, want form", k.path, err)
		}
	}
	for schema, fx := range map[string]func() *Heartbeat{
		Identifier02: fxHeartbeat02, Identifier03: fxHeartbeat03, Identifier04: fxHeartbeat04, Identifier05: fxHeartbeat05,
	} {
		if _, err := DecodeFromSensorIn(mustJSON(t, fx()), schema); err != nil {
			t.Fatalf("control: the %s heartbeat: %v", schema, err)
		}
		for _, k := range z3Keys {
			for _, v := range []any{5, 0, nil, "", []any{}} {
				b := encodeWith(t, fx(), func(m map[string]any) { m[k.parent].(map[string]any)[k.key] = v })
				_, err := DecodeFromSensorIn(b, schema)
				ok := hasCode(err, CodeDecode)
				if _, typed := v.(int); typed || v == nil {
					ok = refusedAt(err, CodeDecode, k.path)
				}
				if !ok {
					t.Errorf("a %s heartbeat with %s %#v: %v, want decode", schema, k.path, v, err)
				}
			}
		}
	}
	if _, err := DecodeChannel(mustJSON(t, fxHeartbeat())); err != nil {
		t.Fatalf("control: the 0.1 heartbeat: %v", err)
	}
	for _, v := range []any{0, nil} {
		b := encodeWith(t, fxHeartbeat(), func(m map[string]any) { m["counters"].(map[string]any)["first_sights_deferred"] = v })
		if _, err := DecodeChannel(b); !refusedAt(err, CodeDecode, "counters.first_sights_deferred") {
			t.Errorf("a 0.1 heartbeat with counters.first_sights_deferred %#v: %v, want decode", v, err)
		}
	}
	// Follows: a run total never falls.
	for _, k := range z3Keys {
		set := func(h *Heartbeat, n uint64) {
			if k.parent == "counters" {
				h.Counters.FirstSightsDeferred = ptr(n)
			} else {
				h.Agent.FirstSightEvictions = ptr(n)
			}
		}
		for _, tc := range []struct {
			prev, next uint64
			fall       bool
		}{{5, 5, false}, {5, 6, false}, {5, 4, true}, {1, 0, true}} {
			prev, next := fxHeartbeat06(), fxHeartbeat06()
			next.Seq = "45"
			set(prev, tc.prev)
			set(next, tc.next)
			err := next.Follows(prev)
			if tc.fall != refusedAt(err, CodeOrder, k.path) || (!tc.fall && err != nil) {
				t.Errorf("%s from %d to %d: %v, want a refusal %v", k.path, tc.prev, tc.next, err, tc.fall)
			}
		}
		prev, next := fxHeartbeat06(), fxHeartbeat06()
		set(prev, 9)
		set(next, 0)
		next.RunID = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
		if err := next.Follows(prev); err != nil {
			t.Errorf("%s: a new run at 0: %v", k.path, err)
		}
	}
}

// Z-4 (§1.2, CH-71): first-sights-deferred in coverage.degraded is
// accepted at 0.6 and refused as form in a record and a heartbeat of 0.1
// to 0.5. A stored alert of a later minor keeps it, and any unknown value,
// as a token (CH-35 item 4). An alert of an older rule whose coverage
// carries it is stamped 0.6 by DetectorWindow.Alert, with or without a 0.2
// coverage field, and validates. Controls: the value added to Degraded
// without a minor gate, which accepts it at 0.5; the stamp switch without
// the degraded case, which stamps 0.1, or 0.2 when the coverage carries a
// 0.2 field, so Alert.Validate refuses the alert.
func TestZ4FirstSightsDeferredValue(t *testing.T) {
	fsd := []string{DegradedFirstSightsDeferred}
	if DegradedFirstSightsDeferred != "first-sights-deferred" || !slices.Contains(Degraded, DegradedFirstSightsDeferred) {
		t.Fatalf("the value %q, in Degraded %v", DegradedFirstSightsDeferred, Degraded)
	}
	// Heartbeats.
	for schema, fx := range map[string]func() *Heartbeat{
		Identifier02: fxHeartbeat02, Identifier03: fxHeartbeat03, Identifier04: fxHeartbeat04, Identifier05: fxHeartbeat05, Identifier06: fxHeartbeat06,
	} {
		h := fx()
		h.Coverage.Degraded = fsd
		_, err := DecodeFromSensorIn(mustJSON(t, h), schema)
		if want := schema == Identifier06; want != (err == nil) || (!want && !refusedAt(err, CodeForm, "coverage.degraded[0]")) {
			t.Errorf("a %s heartbeat with %v: %v, want accepted %v", schema, fsd, err, want)
		}
	}
	h := fxHeartbeat()
	h.Coverage.Degraded = fsd
	if _, err := DecodeChannel(mustJSON(t, h)); !refusedAt(err, CodeForm, "coverage.degraded[0]") {
		t.Errorf("a 0.1 heartbeat with %v: %v, want form", fsd, err)
	}
	// Records, on the channel and stored.
	for _, schema := range channelIdentifiers {
		o := sweepFlow(schema)
		o.Coverage.Degraded = fsd
		want := minorOf(schema) >= 6
		if _, err := DecodeFromSensorIn(mustJSON(t, o), schema); want != (err == nil) || (!want && !refusedAt(err, CodeForm, "coverage.degraded[0]")) {
			t.Errorf("a %s record with %v: %v, want accepted %v", schema, fsd, err, want)
		}
		if _, err := DecodeStored(mustJSON(t, sweepStored(o))); want != (err == nil) || (!want && !refusedAt(err, CodeForm, "coverage.degraded[0]")) {
			t.Errorf("a stored %s record with %v: %v, want accepted %v", schema, fsd, err, want)
		}
	}
	// Alerts: refused below 0.6, accepted at 0.6, and a later minor keeps
	// the value and an unknown one as tokens.
	for _, schema := range []string{Identifier, Identifier02, Identifier03, Identifier04, Identifier05} {
		a := fxAlert()
		a.Schema, a.Coverage.Degraded = schema, fsd
		if err := a.Validate(); !refusedAt(err, CodeForm, "coverage.degraded[0]") {
			t.Errorf("a %s alert with %v: %v, want form", schema, fsd, err)
		}
	}
	for _, schema := range []string{Identifier06, c13Later()} {
		a := fxAlert()
		a.Schema, a.Coverage.Degraded = schema, append(slices.Clone(fsd), "condition-added-later")
		if schema == Identifier06 {
			a.Coverage.Degraded = fsd
		}
		if err := a.Validate(); err != nil {
			t.Errorf("a %s alert with %v: %v", schema, a.Coverage.Degraded, err)
		}
	}
	// The stamp of an older rule's alert.
	for _, cv := range []Coverage{fxCoverage(), fxCoverage02()} {
		k := fxDetectorCheckpoint()
		w := k.Windows[0]
		w.Coverage = cv
		w.Coverage.Degraded = fsd
		a := w.Alert(k, nil)
		if a.Rule != RuleUnauthorizedWrite || a.Schema != Identifier06 {
			t.Errorf("a %s window whose coverage carries %v stamped %s, want %s", a.Rule, fsd, a.Schema, Identifier06)
		}
		a.Capture = fmt.Sprintf("%064x", 0)
		if err := a.Validate(); err != nil {
			t.Errorf("the window as its alert: %v", err)
		}
	}
}

// z5Coverage is the worst real coverage a sensor writes at 0.6 (C13 0.6
// §8): every degraded value, 64 VLANs, the most interfaces, the longest
// tokens, and every 0.2 field at its widest. The longest interface name
// is a Linux interface name's bound, 15 octets (IFNAMSIZ less its NUL),
// because that is the longest a sensor can produce; at the token form's 64
// the same coverage is 2,122 bytes, which Coverage.check refuses loudly
// (D1's ruling on #909, recorded in D4-149 as a correction to 0.6 §8; the
// contract's bound on the interface token is an open item for the next C13
// minor). decodes is the protocol list of C13 0.1 §3.3's example. Every
// other token is the token form's 64.
func z5Coverage() Coverage {
	cv := fxCoverage02()
	cv.SensorVersion, cv.Engine = worstToken("v"), Engine{Name: worstToken("n"), Version: worstToken("e")}
	cv.Interfaces = nil
	for i := range MaxInterfaces {
		cv.Interfaces = append(cv.Interfaces, Interface{Name: fmt.Sprintf("%015d", i), Attachment: "unknown", LAN: "unknown"})
	}
	cv.PRP = PRP{LANsSeen: []string{"a", "b"}, DuplicatesDiscarded: true}
	cv.VLANsSeen = nil
	for v := 4094 - MaxVLANs + 1; v <= 4094; v++ {
		cv.VLANsSeen = append(cv.VLANsSeen, v)
	}
	cv.VLANsOverflow, cv.UntaggedSeen = true, true
	cv.Decodes = []string{"dnp3", "modbus", "telnet", "ftp", "http", "snmp", "tls"}
	// Every value a 0.6 record may carry: engine-counts is 0.8's (CH-84).
	cv.Degraded = slices.DeleteFunc(slices.Clone(Degraded), func(d string) bool { return d == DegradedEngineCounts })
	cv.Settings = Settings{SAReplyTimeoutMS: MaxSAReplyTimeoutMS, MaxPendingDNP3: MaxMaxPendingDNP3, FlowIdleS: MaxFlowIdleS, PRPWindowMS: MaxPRPWindowMS}
	cv.SinceUTC = "2026-11-07T08:00:00.123456789Z"
	cv.ConfigDigest = "sha256:" + strings.Repeat("f", 64)
	return cv
}

// Z-5 (§8): the worst real coverage encodes to exactly 1,730 bytes, 24 of
// them first-sights-deferred with its comma, at most MaxCoverageBytes, and
// an alert of 0.6 that carries it validates. Control: a field or render
// change, which moves the exact size.
func TestZ5WorstRealCoverage(t *testing.T) {
	cv := z5Coverage()
	b, err := json.Marshal(cv)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 1730 || len(b) > MaxCoverageBytes {
		t.Errorf("the worst real coverage is %d bytes, want 1730, at most %d: %s", len(b), MaxCoverageBytes, b)
	}
	cv.Degraded = slices.DeleteFunc(cv.Degraded, func(d string) bool { return d == DegradedFirstSightsDeferred })
	if b, _ := json.Marshal(cv); len(b) != 1730-24 {
		t.Errorf("without first-sights-deferred, %d bytes, want %d", len(b), 1730-24)
	}
	a := fxAlert()
	a.Schema, a.Coverage = Identifier06, z5Coverage()
	if err := a.Validate(); err != nil {
		t.Errorf("a 0.6 alert with the worst real coverage: %v", err)
	}
	t.Logf("the worst real coverage: %d bytes of %d", len(b), MaxCoverageBytes)
}

// z24L2 is a layer-2 undecoded record of the given type: no ip, basis
// ethertype.
func z24L2(schema, ethertype string) *Observation {
	o := nullUndecoded(schema)
	o.IP, o.Direction = nil, DirectionNone
	o.L2.EtherType, o.Undecoded.Basis = ethertype, "ethertype"
	return o
}

// Z-24's node half (§3.3, §1.2, CH-70): in a record of 0.6 an
// l2.ethertype from 0x0001 to 0x05dc, an IEEE 802.3 length, is refused as
// form, on the channel and stored; 0x0000, the length frames' one key, is
// accepted, and so is 0x05dd. Below 0.6 the check does not apply: 0x0040
// in a 0.5 record is still accepted. Control: etherTypeForm alone, which
// accepts 0x0040 at 0.6.
func TestZ24LengthEthertype(t *testing.T) {
	for _, tc := range []struct {
		schema, ethertype string
		ok                bool
	}{
		{Identifier06, "0x0000", true}, {Identifier06, "0x0001", false}, {Identifier06, "0x0040", false},
		{Identifier06, "0x05dc", false}, {Identifier06, "0x05dd", true}, {Identifier06, "0x88b8", true},
		{Identifier05, "0x0040", true}, {Identifier05, "0x0000", true}, {Identifier02, "0x05dc", true},
	} {
		o := z24L2(tc.schema, tc.ethertype)
		_, err := DecodeFromSensorIn(mustJSON(t, o), tc.schema)
		if tc.ok != (err == nil) || (!tc.ok && !refusedAt(err, CodeForm, "l2.ethertype")) {
			t.Errorf("a %s layer-2 record of type %s: %v, want accepted %v", tc.schema, tc.ethertype, err, tc.ok)
		}
		_, err = DecodeStored(mustJSON(t, sweepStored(o)))
		if tc.ok != (err == nil) || (!tc.ok && !refusedAt(err, CodeForm, "l2.ethertype")) {
			t.Errorf("a stored %s layer-2 record of type %s: %v, want accepted %v", tc.schema, tc.ethertype, err, tc.ok)
		}
	}
}
