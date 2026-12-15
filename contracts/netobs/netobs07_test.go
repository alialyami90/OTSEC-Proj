package netobs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"otsec.local/otsec/contracts/event"
)

// C13 0.7 (docs/phase4/D4-c13-0.7-proposal.md, approved in D4-150): X-1
// to X-3, X-4's contract half, X-28 and X-29 as D4 unit tests (brief
// P4-4-C13-07-CODE). Constructed fixtures, desk only: no sensor wrote any
// of them. The node's strip at intake and X-30 are D5's.

// emptyDigest is SHA-256 of zero octets, the digest of an entry that
// carried no to-device payload (CH-72 §2.1).
const emptyDigest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// fxHeartbeat07 is a 0.7 heartbeat: 0.6's, restamped. 0.7 adds no
// heartbeat key.
func fxHeartbeat07() *Heartbeat {
	h := fxHeartbeat06()
	h.Schema = Identifier07
	return h
}

// fxEnd07 gives o, when it is a TCP end that carries
// to_device_overlap_octets, C13 0.7's content fields: complete, the empty
// stream's digest, no conflicts and the stage's first entry. It returns o.
func fxEnd07(o *Observation) *Observation {
	if f := o.Flow; f != nil && f.Phase == "end" && o.IP != nil && o.IP.L4 == "tcp" && f.ToDeviceOverlapOctets != nil {
		f.ToDeviceDigest, f.ToDeviceContent = ptr(emptyDigest), ptr(ContentComplete)
		f.ToDeviceConflicts, f.StageEntry = ptr(int64(0)), ptr(int64(1))
	}
	return o
}

// end07 is a 0.7 channel TCP end that a frame-stage record joined.
func end07() *Observation {
	o := fxEnd03("tcp")
	o.Schema = Identifier07
	return fxEnd07(o)
}

// incomplete07 is end07 marked incomplete, with content incomplete and no
// digest: password_lines is never beside incomplete (CH-55).
func incomplete07() *Observation {
	o := end07()
	f := o.Flow
	f.Incomplete, f.PasswordLines = ptr(true), nil
	f.ToDeviceDigest, f.ToDeviceContent = nil, ptr(ContentIncomplete)
	return o
}

// in07 decodes v's JSON on a 0.7 connection.
func in07(t *testing.T, v any) error {
	t.Helper()
	_, err := DecodeFromSensorIn(mustJSON(t, v), Identifier07)
	return err
}

// x1Keys are 0.7's four channel keys under flow, with a real value of
// each.
var x1Keys = []struct {
	key  string
	real any
}{
	{"to_device_digest", emptyDigest}, {"to_device_content", ContentComplete},
	{"to_device_conflicts", 3}, {"stage_entry", 1},
}

// X-1 (CH-72 §2.2): the channel form. The four keys are accepted together
// on a 0.7 TCP end that carries to_device_overlap_octets, with complete,
// open or incomplete, and at the ranges' ends. Each of content, conflicts
// and stage_entry absent alone is refused as missing, and all of them
// absent on such an end that is not incomplete. On a start, a UDP end, a
// TCP end with no overlap count and a layer-2 record they are refused as
// conflict. The digest in upper case, of 63 and of 65 characters is
// refused as form, beside incomplete as form, and absent beside complete
// or open as form. incomplete: true beside the keys with content other
// than incomplete is refused as form; incomplete: true with none of the
// keys is accepted, with and without the overlap count (the agent-cause
// and the unjoined end). stage_entry 0 and conflicts -1 are refused as
// range, and an unknown content value as form. In a record of 0.2 to 0.6
// each key is refused as decode for a real value, 0, "", [] and null.
// Controls: a key check by Go value, which accepts 0 and "" below 0.7; a
// digest check without the content tie, which accepts a digest beside
// incomplete.
func TestX1ChannelForm(t *testing.T) {
	accept := map[string]*Observation{"complete": end07(), "incomplete": incomplete07()}
	o := end07()
	o.Flow.ToDeviceContent = ptr(ContentOpen)
	accept["open"] = o
	o = end07()
	o.Flow.ToDeviceContent, o.Flow.ToDeviceDigest = ptr(ContentIncomplete), nil
	accept["content incomplete, end not incomplete"] = o
	o = end07()
	o.Flow.ToDeviceConflicts, o.Flow.StageEntry = ptr(int64(math.MaxInt64)), ptr(int64(math.MaxInt64))
	accept["conflicts and stage_entry at 2^63 - 1"] = o
	o = incomplete07()
	o.Flow.ToDeviceDigest, o.Flow.ToDeviceContent, o.Flow.ToDeviceConflicts, o.Flow.StageEntry = nil, nil, nil, nil
	accept["incomplete, none of the keys, overlap count kept (an agent cause)"] = o
	o = incomplete07()
	o.Flow.ToDeviceDigest, o.Flow.ToDeviceContent, o.Flow.ToDeviceConflicts, o.Flow.StageEntry = nil, nil, nil, nil
	o.Flow.ToDeviceOverlapOctets = nil
	accept["incomplete, no overlap count, none of the keys (unjoined)"] = o
	for name, o := range accept {
		if err := in07(t, o); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Each of the three absent alone, and all of them.
	for _, k := range []string{"to_device_content", "to_device_conflicts", "stage_entry"} {
		b := encodeWith(t, end07(), func(m map[string]any) { delete(m["flow"].(map[string]any), k) })
		if _, err := DecodeFromSensorIn(b, Identifier07); !refusedAt(err, CodeMissing, "flow."+k) {
			t.Errorf("%s absent alone: %v, want missing", k, err)
		}
	}
	o = end07()
	o.Flow.ToDeviceDigest, o.Flow.ToDeviceContent, o.Flow.ToDeviceConflicts, o.Flow.StageEntry = nil, nil, nil, nil
	if err := in07(t, o); !refusedAt(err, CodeMissing, "flow.to_device_content") || !refusedAt(err, CodeMissing, "flow.stage_entry") {
		t.Errorf("a joined 0.7 end without the keys: %v, want missing", err)
	}
	// Placement.
	set := func(f *Flow) {
		f.ToDeviceDigest, f.ToDeviceContent = ptr(emptyDigest), ptr(ContentComplete)
		f.ToDeviceConflicts, f.StageEntry = ptr(int64(0)), ptr(int64(1))
	}
	start := sweepFlow(Identifier07)
	set(start.Flow)
	udp := fxEnd03("udp")
	udp.Schema = Identifier07
	set(udp.Flow)
	noOverlap := incomplete07()
	noOverlap.Flow.ToDeviceOverlapOctets = nil
	l2 := z24L2(Identifier07, "0x88cc")
	l2.Flow = &Flow{Phase: "end", Packets: 3, Bytes: 222, End: "fin"}
	set(l2.Flow)
	for name, o := range map[string]*Observation{"a start": start, "a udp end": udp, "a tcp end with no overlap count": noOverlap, "a layer-2 record": l2} {
		if err := in07(t, o); !refusedAt(err, CodeConflict, "flow.to_device_content") {
			t.Errorf("the keys on %s: %v, want conflict", name, err)
		}
	}
	// The digest's form and its tie to the content.
	for _, d := range []string{strings.ToUpper(emptyDigest), emptyDigest[:63], emptyDigest + "0", ""} {
		o := end07()
		o.Flow.ToDeviceDigest = ptr(d)
		if err := in07(t, o); !refusedAt(err, CodeForm, "flow.to_device_digest") {
			t.Errorf("digest %q: %v, want form", d, err)
		}
	}
	o = incomplete07()
	o.Flow.ToDeviceDigest = ptr(emptyDigest)
	if err := in07(t, o); !refusedAt(err, CodeForm, "flow.to_device_digest") {
		t.Errorf("a digest beside incomplete: %v, want form", err)
	}
	for _, c := range []string{ContentComplete, ContentOpen} {
		o := end07()
		o.Flow.ToDeviceContent, o.Flow.ToDeviceDigest = ptr(c), nil
		if err := in07(t, o); !refusedAt(err, CodeForm, "flow.to_device_digest") {
			t.Errorf("no digest beside %s: %v, want form", c, err)
		}
	}
	// incomplete: true beside the keys carries content incomplete.
	for _, c := range []string{ContentComplete, ContentOpen} {
		o := incomplete07()
		o.Flow.ToDeviceContent, o.Flow.ToDeviceDigest = ptr(c), ptr(emptyDigest)
		if err := in07(t, o); !refusedAt(err, CodeForm, "flow.to_device_content") {
			t.Errorf("incomplete beside content %s: %v, want form", c, err)
		}
	}
	// Ranges and the closed set.
	o = end07()
	o.Flow.StageEntry = ptr(int64(0))
	if err := in07(t, o); !refusedAt(err, CodeRange, "flow.stage_entry") {
		t.Errorf("stage_entry 0: %v, want range", err)
	}
	o = end07()
	o.Flow.ToDeviceConflicts = ptr(int64(-1))
	if err := in07(t, o); !refusedAt(err, CodeRange, "flow.to_device_conflicts") {
		t.Errorf("to_device_conflicts -1: %v, want range", err)
	}
	b := encodeWith(t, end07(), func(m map[string]any) { m["flow"].(map[string]any)["stage_entry"] = uint64(1) << 63 })
	if _, err := DecodeFromSensorIn(b, Identifier07); !hasCode(err, CodeDecode) {
		t.Errorf("stage_entry 2^63: %v, want decode", err)
	}
	o = end07()
	o.Flow.ToDeviceContent = ptr("partial")
	if err := in07(t, o); !refusedAt(err, CodeForm, "flow.to_device_content") {
		t.Errorf("content partial: %v, want form", err)
	}
	// Below 0.7, by presence.
	for _, schema := range []string{Identifier02, Identifier03, Identifier04, Identifier05, Identifier06} {
		base := sweepEnd("tcp")(schema)
		if _, err := DecodeFromSensorIn(mustJSON(t, base), schema); err != nil {
			t.Fatalf("control: the %s end: %v", schema, err)
		}
		for _, k := range x1Keys {
			for _, v := range []any{k.real, 0, "", []any{}, nil} {
				b := encodeWith(t, sweepEnd("tcp")(schema), func(m map[string]any) { m["flow"].(map[string]any)[k.key] = v })
				_, err := DecodeFromSensorIn(b, schema)
				_, isString := k.real.(string)
				_, vString := v.(string)
				_, vInt := v.(int)
				typed := v == nil || (isString && vString) || (!isString && vInt)
				ok := hasCode(err, CodeDecode)
				if typed {
					ok = refusedAt(err, CodeDecode, "flow."+k.key)
				}
				if !ok {
					t.Errorf("a %s end with flow.%s %#v: %v, want decode", schema, k.key, v, err)
				}
			}
		}
	}
}

// stored07 is end07 as the node stores it: the digest taken out at intake
// (sweepStored), and tied to a run.
func stored07() *Observation {
	s := sweepStored(end07())
	s.Node.PlatformSession = &PlatformSession{InvocationID: fxInv(1), Tie: "connection"}
	return s
}

// X-2 (CH-75 §5.3, §1.2): the stored form. A stored TCP end holding
// to_device_digest is refused as form at 0.2 to 0.7, by DecodeStored and
// by ValidateStored. node.sent_match match and mismatch are accepted on a
// tied stored 0.7 end with content complete or open, and refused on the
// channel (node is never there), and as form on an untied end, beside
// content incomplete, on a UDP end, below 0.7, and with any other value.
// Control: a stored check without the digest refusal, which stores a
// digest.
func TestX2StoredForm(t *testing.T) {
	for _, schema := range []string{Identifier02, Identifier03, Identifier04, Identifier05, Identifier06, Identifier07} {
		s := sweepStored(sweepEnd("tcp")(schema))
		if _, err := DecodeStored(mustJSON(t, s)); err != nil {
			t.Fatalf("control: a stored %s end: %v", schema, err)
		}
		s.Flow.ToDeviceDigest = ptr(emptyDigest)
		if _, err := DecodeStored(mustJSON(t, s)); !refusedAt(err, CodeForm, "flow.to_device_digest") || hasCode(err, CodeDecode) {
			t.Errorf("DecodeStored, a stored %s end with a digest: %v, want form", schema, err)
		}
		if err := s.ValidateStored(); !refusedAt(err, CodeForm, "flow.to_device_digest") {
			t.Errorf("ValidateStored, a stored %s end with a digest: %v, want form", schema, err)
		}
	}
	for _, c := range []string{ContentComplete, ContentOpen} {
		for _, v := range []string{SentMatch, SentMismatch} {
			s := stored07()
			s.Flow.ToDeviceContent, s.Node.SentMatch = ptr(c), v
			if _, err := DecodeStored(mustJSON(t, s)); err != nil {
				t.Errorf("a tied stored 0.7 end, content %s, sent_match %s: %v", c, v, err)
			}
		}
	}
	b := encodeWith(t, end07(), func(m map[string]any) { m["node"] = map[string]any{"sent_match": SentMatch} })
	if _, err := DecodeFromSensorIn(b, Identifier07); !refusedAt(err, CodeConflict, "node") {
		t.Errorf("node.sent_match on the channel: %v, want conflict", err)
	}
	refuse := map[string]*Observation{}
	s := stored07()
	s.Node.PlatformSession, s.Node.SentMatch = nil, SentMatch
	refuse["untied"] = s
	s = stored07()
	s.Flow.ToDeviceContent, s.Node.SentMatch = ptr(ContentIncomplete), SentMismatch
	refuse["beside content incomplete"] = s
	s = sweepStored(sweepEnd("udp")(Identifier07))
	s.Node.PlatformSession, s.Node.SentMatch = &PlatformSession{InvocationID: fxInv(1), Tie: "connection"}, SentMatch
	refuse["on a udp end"] = s
	s = sweepStored(sweepEnd("tcp")(Identifier06))
	s.Node.PlatformSession, s.Node.SentMatch = &PlatformSession{InvocationID: fxInv(1), Tie: "connection"}, SentMatch
	refuse["below 0.7"] = s
	s = stored07()
	s.Node.SentMatch = "equal"
	refuse["another value"] = s
	for name, s := range refuse {
		if _, err := DecodeStored(mustJSON(t, s)); !refusedAt(err, CodeForm, "node.sent_match") {
			t.Errorf("node.sent_match %s: %v, want form", name, err)
		}
	}
	b = encodeWith(t, stored07(), func(m map[string]any) { m["node"].(map[string]any)["sent_match"] = "" })
	if _, err := DecodeStored(b); !refusedAt(err, CodeForm, "node.sent_match") {
		t.Errorf("node.sent_match empty: %v, want form", err)
	}
}

// longestHead07 is the 0.7 grammar's longest head: every item of every
// part, M7's three included (CH-76 §6.3).
const longestHead07 = "comparison M1 M2 M3 M4 M5 M6a M6b M7 unjudged M2:incomplete M3:incomplete M5:incomplete M6a:incomplete M6b:incomplete M6b:no-profile M7:incomplete M7:no-profile reason prp-table-full prp-mismatched no-profile"

// x3Window is k's first window turned into an own-session-mismatch window
// whose observation is obs, as the detector would hold it.
func x3Window(k *DetectorCheckpoint, obs string) DetectorWindow {
	m := fxMismatch()
	w := k.Windows[0]
	w.Rule, w.KeyText, w.BaselineValue, w.Observation = m.Rule, m.KeyText, m.BaselineValue, obs
	return w
}

// X-3 (CH-76 §6.3, §8): the grammar. M7 after M6b, M7:incomplete and
// M7:no-profile after M6b:no-profile, in that order, are accepted in a 0.7
// alert; out of order and repeated they are refused. Each M7 item in an
// alert of 0.3 to 0.6 is refused as form at observation, and of 0.1 and
// 0.2 as form (the rule is refused there). DetectorWindow.Alert stamps an
// alert with an M7 item 0.7, and it validates. The 208-octet head with
// ": " and 46 octets of free text validates at exactly 256, and one more
// octet is refused as range. Controls: the grammar without the 0.7 gate,
// which accepts M7 at 0.6; the stamp switch without the case, which stamps
// 0.3, so that Alert.Validate refuses the alert.
func TestX3MismatchGrammar07(t *testing.T) {
	accept := []string{"comparison M7", "comparison M6b M7", "unjudged M7:incomplete", "unjudged M7:no-profile",
		"unjudged M6b:no-profile M7:incomplete M7:no-profile", "comparison M5 M7 unjudged M7:no-profile",
		"comparison M1 unjudged M3:incomplete M5:incomplete M6b:incomplete M7:incomplete", longestHead07}
	for _, h := range accept {
		a := fxMismatch()
		a.Schema, a.Observation = Identifier07, h+": content differs"
		if err := a.Validate(); err != nil {
			t.Errorf("%q at 0.7: %v", h, err)
		}
		for _, schema := range []string{Identifier03, Identifier04, Identifier05, Identifier06} {
			a.Schema = schema
			if err := a.Validate(); !refusedAt(err, CodeForm, "observation") {
				t.Errorf("%q at %s: %v, want form at observation", h, schema, err)
			}
		}
		for _, schema := range []string{Identifier, Identifier02} {
			a.Schema = schema
			if err := a.Validate(); !hasCode(err, CodeForm) {
				t.Errorf("%q at %s: %v, want form", h, schema, err)
			}
		}
	}
	for _, h := range []string{"comparison M7 M6b", "comparison M7 M7", "unjudged M7:no-profile M7:incomplete",
		"unjudged M7:incomplete M6b:no-profile", "unjudged M7:incomplete M7:incomplete", "comparison M7:incomplete",
		"unjudged M7", "unjudged M7:no-profile M6b:incomplete"} {
		a := fxMismatch()
		a.Schema, a.Observation = Identifier07, h
		if err := a.Validate(); !refusedAt(err, CodeForm, "observation") {
			t.Errorf("%q at 0.7: %v, want form", h, err)
		}
	}
	// The stamp.
	for _, h := range []string{"comparison M7", "unjudged M7:incomplete", "unjudged M7:no-profile"} {
		k := fxDetectorCheckpoint()
		w := x3Window(k, h+": content sent to the relay differs from the run's writes")
		a := w.Alert(k, nil)
		if a.Schema != Identifier07 {
			t.Errorf("a window whose head lists %s stamped %s, want %s", h, a.Schema, Identifier07)
		}
		a.Capture = fmt.Sprintf("%064x", 0)
		if err := a.Validate(); err != nil {
			t.Errorf("the window as its alert: %v", err)
		}
	}
	k := fxDetectorCheckpoint()
	w := x3Window(k, "comparison M3: 412 octets")
	if a := w.Alert(k, nil); a.Schema != Identifier03 {
		t.Errorf("control: a window without M7 stamped %s, want %s", a.Schema, Identifier03)
	}
	// The longest head and ExplainMax.
	if len(longestHead07) != 208 {
		t.Errorf("the 0.7 longest head is %d octets, the text says 208", len(longestHead07))
	}
	a := fxMismatch()
	a.Schema, a.Observation = Identifier07, longestHead07+": "+strings.Repeat("x", 46)
	if err := a.Validate(); err != nil || len(a.Observation) != ExplainMax {
		t.Errorf("the longest head with 46 octets of free text, %d octets: %v", len(a.Observation), err)
	}
	a.Observation += "x"
	if err := a.Validate(); !refusedAt(err, CodeRange, "observation") {
		t.Errorf("one octet past ExplainMax: %v", err)
	}
}

// X-4, the contract half (§1.2): this code wrote otsec.netcheckpoint/0.7
// for both halves, and read 0.6 strictly; C13 0.8's code writes 0.8 and
// reads 0.7 and 0.6 (TestX4Checkpoint07 keeps its 0.7 legs). A 0.7 detector checkpoint
// holds a window whose head lists M7; a 0.6 one refuses it, which is why
// the checkpoint moves. Control: a checkpoint kept at 0.6 with an M7
// window, which fails to validate. The node's half (no alarm on a 0.6
// checkpoint, CH-35's bridge on a 0.7 one read by a 0.6 node) is D5's.
func TestX4Checkpoint07(t *testing.T) {
	if CheckpointIdentifier != "otsec.netcheckpoint/0.8" || CheckpointIdentifier07 != "otsec.netcheckpoint/0.7" || CheckpointIdentifier06 != "otsec.netcheckpoint/0.6" {
		t.Errorf("CheckpointIdentifier %s, CheckpointIdentifier07 %s, CheckpointIdentifier06 %s", CheckpointIdentifier, CheckpointIdentifier07, CheckpointIdentifier06)
	}
	l := fxLearnerCheckpoint(t)
	b, err := l.Encode()
	if err != nil || !bytes.HasPrefix(b, []byte(`{"schema":"otsec.netcheckpoint/0.8"`)) {
		t.Errorf("the learner checkpoint: %.60s, %v", b, err)
	}
	l.Schema = CheckpointIdentifier06
	if b, err = l.Encode(); err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeLearnerCheckpoint(b); err != nil || got.Schema != CheckpointIdentifier06 {
		t.Errorf("a 0.6 learner checkpoint: %v", err)
	}
	k := fxDetectorCheckpoint()
	if b, err = k.Encode(); err != nil || !bytes.HasPrefix(b, []byte(`{"schema":"otsec.netcheckpoint/0.8"`)) {
		t.Errorf("the detector checkpoint: %.60s, %v", b, err)
	}
	k.Schema = CheckpointIdentifier06
	if b, err = k.Encode(); err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeDetectorCheckpoint(b); err != nil || got.Schema != CheckpointIdentifier06 {
		t.Errorf("a 0.6 detector checkpoint: %v", err)
	}
	for _, tc := range []struct {
		schema string
		ok     bool
	}{{CheckpointIdentifier, true}, {CheckpointIdentifier07, true}, {CheckpointIdentifier06, false}, {CheckpointIdentifier05, false}} {
		k := fxDetectorCheckpoint()
		k.Schema = tc.schema
		k.Windows = append([]DetectorWindow{x3Window(k, "comparison M3 M7: content sent to the relay differs")}, k.Windows...)
		err := k.Validate()
		if tc.ok != (err == nil) || (!tc.ok && !refusedAt(err, CodeForm, "windows[0]")) {
			t.Errorf("an M7 window in %s: %v, want accepted %v", tc.schema, err, tc.ok)
		}
	}
}

// worstEnd07 sets o's flow, a 0.6 worst TCP end (worstEnd03), to 0.7's
// widest content fields: complete with a digest, or, with incomplete,
// content incomplete and no digest; conflicts and stage_entry at 2^63 - 1.
func worstEnd07(f *Flow, incomplete bool) {
	f.ToDeviceDigest, f.ToDeviceContent = ptr(strings.Repeat("f", 64)), ptr(ContentComplete)
	if incomplete {
		f.ToDeviceDigest, f.ToDeviceContent = nil, ptr(ContentIncomplete)
	}
	f.ToDeviceConflicts, f.StageEntry = ptr(int64(math.MaxInt64)), ptr(int64(math.MaxInt64))
}

// worstCoverage07 is worstCoverage with CH-77's interface names, 15
// octets, every degraded value, and the 0.2 fields at their widest,
// refilled with decodes to MaxCoverageBytes.
func worstCoverage07(t testing.TB) Coverage {
	cv := worstCoverage(t)
	for i := range cv.Interfaces {
		cv.Interfaces[i].Name = fmt.Sprintf("%015d", i)
	}
	// Every value a 0.7 record may carry: engine-counts is 0.8's (CH-84).
	cv.Degraded = slices.DeleteFunc(slices.Clone(Degraded), func(d string) bool { return d == DegradedEngineCounts })
	cv.ConfigDigest, cv.Settings.PRPWindowMS = fxDigest, MaxPRPWindowMS
	for {
		if b, _ := json.Marshal(cv); len(b) <= MaxCoverageBytes {
			break
		}
		cv.Decodes = cv.Decodes[:len(cv.Decodes)-1]
	}
	for i := len(cv.Decodes); ; i++ {
		next := cv
		next.Decodes = append(slices.Clone(cv.Decodes), fmt.Sprintf("%064d", i))
		if b, _ := json.Marshal(next); len(b) > MaxCoverageBytes {
			break
		}
		cv = next
	}
	return cv
}

// X-28 (§8): the worst 0.7 channel TCP end renders exactly 193 octets
// above the same 0.6 end (109 beside incomplete), and the worst stored 0.7
// TCP end exactly 131 above it (109 beside incomplete, with no verdict).
// The worst-body pin is rerun with every new field: the worst 0.7 flow end
// is accepted on the 0.7 channel within MaxChannelFrame, and stored within
// C4's MaxNetobsBytes, its event with its capture and a cursor within the
// smallest record cap. Control: a field or render change, which moves the
// exact size.
func TestX28Sizes07(t *testing.T) {
	var flow *Observation
	for _, o := range worstObservations(t) {
		if o.Kind == KindFlow {
			flow = o
		}
	}
	worstRecord, worstBody := 0, 0
	for _, inc := range []bool{false, true} {
		build := func(schema string, with07 bool) *Observation {
			o := *flow
			fl := *flow.Flow
			o.Flow = &fl
			o.Schema, o.MadeUTC = schema, "2026-11-07T10:00:01.123456789Z"
			worstChannel02(&o)
			o.Coverage = worstCoverage07(t)
			worstEnd03(o.Flow, inc)
			if with07 {
				worstEnd07(o.Flow, inc)
			}
			return &o
		}
		v06, v07 := build(Identifier06, false), build(Identifier07, true)
		want := map[bool][2]int{false: {193, 131}, true: {109, 109}}[inc]
		b06, b07 := mustJSON(t, v06), mustJSON(t, v07)
		if n := len(b07) - len(b06); n != want[0] {
			t.Errorf("incomplete %v: the 0.7 channel end is %d octets above 0.6's, the text says %d", inc, n, want[0])
		}
		if _, err := DecodeFromSensorIn(b07, Identifier07); err != nil || len(b07) > MaxChannelFrame {
			t.Fatalf("incomplete %v: the worst 0.7 channel end, %d bytes: %v", inc, len(b07), err)
		}
		s06, s07 := worstStored(v06), worstStored(v07)
		fl := *s07.Flow
		fl.ToDeviceDigest = nil // taken out at intake (CH-75)
		s07.Flow = &fl
		if !inc {
			s07.Node.SentMatch = SentMismatch
		}
		for _, s := range []*Observation{s06, s07} {
			s.Node.Late, s.Node.Backlog, s.Node.Skewed, s.Node.Lost = true, true, true, worstSpans()
		}
		body06, body07 := mustJSON(t, s06), mustJSON(t, s07)
		if n := len(body07) - len(body06); n != want[1] {
			t.Errorf("incomplete %v: the stored 0.7 end is %d octets above 0.6's, the text says %d", inc, n, want[1])
		}
		e := &event.Event{
			Schema: event.Identifier, ID: event.EventID{NodeID: worstNode, Stream: worstStrm, Seq: ^uint64(0)},
			Origin: event.OriginPlatform, Kind: event.KindNetworkObservation,
			Source:   event.Source{Asset: &event.AssetRef{ID: fxAsset, Binding: event.Binding{Method: "observed-address", Confidence: "inferred"}}, OriginAuth: "platform"},
			Received: event.Received{UTC: "2026-11-07T10:00:01.123456789Z", ResolutionNS: 1, Clock: event.Clock{Sync: "synchronized", Source: worstToken("c")[:32]}},
			Netobs:   body07,
		}
		if _, err := ObservationFromEvent(e); err != nil {
			t.Fatalf("incomplete %v: the worst stored 0.7 end: %v", inc, err)
		}
		worstBody = max(worstBody, len(body07))
		worstRecord = max(worstRecord, len(mustJSON(t, e))+MaxCaptureBytes+maxLinkCursorBytes)
	}
	if worstBody > event.MaxNetobsBytes {
		t.Errorf("worst 0.7 stored end %d bytes, above MaxNetobsBytes %d", worstBody, event.MaxNetobsBytes)
	}
	if worstRecord > minRecordBytes {
		t.Errorf("worst 0.7 record %d bytes, above %d", worstRecord, minRecordBytes)
	}
	t.Logf("worst 0.7 stored end %d bytes (MaxNetobsBytes %d); worst record with a %d-byte cursor %d bytes (cap %d)",
		worstBody, event.MaxNetobsBytes, maxLinkCursorBytes, worstRecord, minRecordBytes)
}

// x29Names sets every interface name of cv to name, and returns cv.
func x29Names(cv Coverage, name string) Coverage {
	cv.Interfaces = slices.Clone(cv.Interfaces)
	for i := range cv.Interfaces {
		cv.Interfaces[i].Name = name
	}
	return cv
}

// X-29 (CH-77): an interface name of 15 octets is accepted, and of 16
// refused as range, in the coverage of a record and of a heartbeat stamped
// 0.7, on the channel and stored; a 16-octet name in a record stamped 0.6
// is still accepted, on the channel and stored. The worst real coverage at
// 0.7 (Z-5's form, every interface name at 15 octets) encodes to Z-5's
// 1,730 bytes, within MaxCoverageBytes, and a 0.7 record carrying it is
// accepted. Control: the token form alone at 0.7, under which 64-octet
// names are accepted and the same coverage is 2,122 bytes, above
// MaxCoverageBytes (D1's Z-5 ruling on #909).
func TestX29InterfaceNameBound(t *testing.T) {
	n15, n16 := strings.Repeat("e", 15), strings.Repeat("e", 16)
	for _, tc := range []struct {
		schema, name string
		ok           bool
	}{{Identifier07, n15, true}, {Identifier07, n16, false}, {Identifier06, n16, true}, {Identifier06, strings.Repeat("e", 64), true}} {
		o := sweepFlow(tc.schema)
		o.Coverage = x29Names(o.Coverage, tc.name)
		_, err := DecodeFromSensorIn(mustJSON(t, o), tc.schema)
		if tc.ok != (err == nil) || (!tc.ok && !refusedAt(err, CodeRange, "coverage.interfaces[0].name")) {
			t.Errorf("a %s record with a %d-octet interface name: %v, want accepted %v", tc.schema, len(tc.name), err, tc.ok)
		}
		_, err = DecodeStored(mustJSON(t, sweepStored(o)))
		if tc.ok != (err == nil) || (!tc.ok && !refusedAt(err, CodeRange, "coverage.interfaces[0].name")) {
			t.Errorf("a stored %s record with a %d-octet interface name: %v, want accepted %v", tc.schema, len(tc.name), err, tc.ok)
		}
	}
	for _, tc := range []struct {
		name string
		ok   bool
	}{{n15, true}, {n16, false}} {
		h := fxHeartbeat07()
		h.Coverage = x29Names(h.Coverage, tc.name)
		h.Interfaces[0].Name = tc.name
		_, err := DecodeFromSensorIn(mustJSON(t, h), Identifier07)
		if tc.ok != (err == nil) || (!tc.ok && !refusedAt(err, CodeRange, "coverage.interfaces[0].name")) {
			t.Errorf("a 0.7 heartbeat with a %d-octet interface name: %v, want accepted %v", len(tc.name), err, tc.ok)
		}
	}
	h := fxHeartbeat06()
	h.Coverage = x29Names(h.Coverage, n16)
	h.Interfaces[0].Name = n16
	if _, err := DecodeFromSensorIn(mustJSON(t, h), Identifier06); err != nil {
		t.Errorf("a 0.6 heartbeat with a 16-octet interface name: %v", err)
	}
	// The worst real coverage at 0.7.
	cv := z5Coverage()
	b, err := json.Marshal(cv)
	if err != nil || len(b) != 1730 || len(b) > MaxCoverageBytes {
		t.Errorf("the worst real coverage is %d bytes, want 1730: %v", len(b), err)
	}
	o := sweepFlow(Identifier07)
	o.Coverage = cv
	if err := in07(t, o); err != nil {
		t.Errorf("a 0.7 record with the worst real coverage: %v", err)
	}
	for i := range cv.Interfaces {
		cv.Interfaces[i].Name = fmt.Sprintf("%064d", i)
	}
	if b, _ := json.Marshal(cv); len(b) != 2122 {
		t.Errorf("at the token form's 64 octets the coverage is %d bytes, want 2122", len(b))
	}
}
