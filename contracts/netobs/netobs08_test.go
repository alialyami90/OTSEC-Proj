package netobs

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"otsec.local/otsec/contracts/config"
)

// C13 0.8 (docs/phase4/D4-c13-0.8-proposal.md, approved in D4-160 item 2),
// the contract half (brief P4-4-C13-08-CODE, D4-161): J-27 and J-40 to
// J-48 as D4 unit tests. Constructed fixtures, desk only: no sensor wrote
// any of them. The node's readers of the citation, the alert's head
// grammar, the high-water table's logic and J-35's concurrent leg are the
// node-detector brief's and D5's.

// fxHeartbeat08 is a 0.8 heartbeat: 0.7's, restamped, with the seventeen
// agent counters 0.8 requires (CH-80, CH-81, CH-84, CH-86).
func fxHeartbeat08() *Heartbeat {
	h := fxHeartbeat07()
	h.Schema = Identifier08
	a := h.Agent
	for _, p := range []**uint64{&a.CiteCountDiffers, &a.CiteKeysEvicted, &a.CitePartial, &a.CiteNoneNoRing, &a.CiteNoneNoEntry,
		&a.CiteNoneNotMeasured, &a.CiteNoneTie, &a.CiteNoneRange, &a.CiteNoneLate, &a.CiteNoneEvicted, &a.CiteNoneRotated,
		&a.CiteNoneIndexRefused, &a.EngineLinesUnlisted, &a.CountsMissing, &a.CoveredTableFull, &a.FlowCountsOverflow, &a.IndexWriteFailed} {
		*p = ptr(uint64(0))
	}
	return h
}

// fxEnd08 gives o, when it is a TCP end, C13 0.8's counts: no reuse of the
// five-tuple, no tunnel change, and a stage comparison that found no
// conflict. It returns o.
func fxEnd08(o *Observation) *Observation {
	if f := o.Flow; f != nil && f.Phase == "end" && o.IP != nil && o.IP.L4 == "tcp" {
		f.ReuseOldSpace, f.TunnelChanged = ptr(int64(0)), ptr(int64(0))
		f.CopyConflicts, f.CopyContent = ptr(int64(0)), ptr(CopyContentCompared)
	}
	return o
}

// end08 is a 0.8 channel TCP end that a frame-stage record joined.
func end08() *Observation {
	o := end07()
	o.Schema = Identifier08
	return fxEnd08(o)
}

// incomplete08 is end08 marked incomplete beside content incomplete and no
// digest (CH-72), with no password lines (CH-55).
func incomplete08() *Observation {
	o := incomplete07()
	o.Schema = Identifier08
	return fxEnd08(o)
}

// in08 decodes v's JSON on a 0.8 connection.
func in08(t *testing.T, v any) error {
	t.Helper()
	_, err := DecodeFromSensorIn(mustJSON(t, v), Identifier08)
	return err
}

// fxFlowCount is a flow_counts entry whose rexmit_inconsistent is 1.
func fxFlowCount(src string, sport int, start string) FlowCount {
	e := FlowCount{Src: src, Dst: "192.0.2.20", Sport: sport, Dport: 20000, FirstUTC: start}
	e.RexmitInconsistent, e.CopyContent = 1, CopyContentCompared
	return e
}

const j44Start = "2026-11-07T10:00:00.000001Z"

// TestVersion08 pins C13 0.8's identifiers and what this code reads: self
// and the channel list, the checkpoint and the baseline.
func TestVersion08(t *testing.T) {
	if Identifier08 != "otsec.netobs/0.8" || SelfIdentifier() != Identifier08 || self.Minor != 8 {
		t.Errorf("Identifier08 %s, SelfIdentifier %s, self %s", Identifier08, SelfIdentifier(), self)
	}
	if !slices.Equal(channelIdentifiers, []string{Identifier02, Identifier03, Identifier04, Identifier05, Identifier06, Identifier07, Identifier08}) {
		t.Errorf("channel minors %v", channelIdentifiers)
	}
	if CheckpointIdentifier != "otsec.netcheckpoint/0.8" || BaselineIdentifier != "otsec.netbaseline/0.2" {
		t.Errorf("CheckpointIdentifier %s, BaselineIdentifier %s", CheckpointIdentifier, BaselineIdentifier)
	}
	if _, err := DecodeFromSensorIn(mustJSON(t, fxHeartbeat08()), c13Later()); !hasCode(err, CodeSchema) {
		t.Errorf("a 0.8 heartbeat read on a %s connection: %v, want schema", c13Later(), err)
	}
	if err := in08(t, fxHeartbeat08()); err != nil {
		t.Errorf("the 0.8 heartbeat: %v", err)
	}
	if err := in08(t, end08()); err != nil {
		t.Errorf("the 0.8 end: %v", err)
	}
}

// j40Key is a key 0.8 adds: its path, the record it sits in below 0.8, how
// to set it in that record's decoded form, a real value, and whether the
// Go type reads a value (so that the presence check is what refuses it).
type j40Key struct {
	name  string
	base  func(schema string) any
	set   func(m map[string]any, v any)
	real  any
	typed func(v any) bool
}

func typedInt(v any) bool {
	_, ok := v.(int)
	return ok || v == nil
}

func typedString(v any) bool {
	_, ok := v.(string)
	return ok || v == nil
}

func typedBool(v any) bool {
	_, ok := v.(bool)
	return ok || v == nil
}

func typedList(v any) bool {
	_, ok := v.([]any)
	return ok || v == nil
}

func j40Keys() []j40Key {
	endTCP := func(s string) any { return sweepEnd("tcp")(s) }
	flow := func(k string, real any, typed func(any) bool) j40Key {
		set := func(m map[string]any, v any) { m["flow"].(map[string]any)[k] = v }
		return j40Key{"flow." + k, endTCP, set, real, typed}
	}
	keys := []j40Key{flow("reuse_old_space", 1, typedInt), flow("tunnel_changed", 1, typedInt), flow("copy_conflicts", 1, typedInt),
		flow("copy_content", CopyContentCompared, typedString), flow("copy_cause", "keepalive-octet", typedString),
		flow("agent_cause", AgentCauseMidstream, typedString)}
	flowStart := func(s string) any { return sweepFlow(s) }
	setNone := func(m map[string]any, v any) { m["citation_none"] = v }
	setContinues := func(m map[string]any, v any) { m["citation"].(map[string]any)["continues"] = v }
	keys = append(keys, j40Key{"citation_none", flowStart, setNone, "late", typedString}, j40Key{"citation.continues", flowStart, setContinues, true, typedBool})
	heartbeat := func(s string) any { return nullHeartbeat(s) }
	for _, x := range fxHeartbeat08().Agent.counts08() {
		name := x.name
		set := func(m map[string]any, v any) { m["agent"].(map[string]any)[name] = v }
		keys = append(keys, j40Key{"agent." + name, heartbeat, set, 1, typedInt})
	}
	entry := map[string]any{"src": "192.0.2.10", "dst": "192.0.2.20", "sport": 51234, "dport": 20000, "first_utc": j44Start, "rexmit_inconsistent": 1, "reuse_old_space": 0, "tunnel_changed": 0, "copy_conflicts": 0}
	setList := func(m map[string]any, v any) { m["flow_counts"] = v }
	return append(keys, j40Key{"flow_counts", heartbeat, setList, []any{entry}, typedList})
}

// J-40 (§1.2): each key 0.8 adds, with a real value, 0, "", [] and null,
// is refused as decode by its presence in a record of 0.2 to 0.7: at its
// own path where the Go type reads the value, and as a decode of the
// record where it does not. Control: a presence check by Go value, which
// accepts "" and null below 0.8 (citation_none: the key test removed).
func TestJ40NewKeysRefusedBelow08(t *testing.T) {
	for _, schema := range []string{Identifier02, Identifier03, Identifier04, Identifier05, Identifier06, Identifier07} {
		for _, k := range j40Keys() {
			if _, err := DecodeFromSensorIn(mustJSON(t, k.base(schema)), schema); err != nil {
				t.Fatalf("control: the %s record for %s: %v", schema, k.name, err)
			}
			for _, v := range []any{k.real, 0, "", []any{}, nil} {
				b := encodeWith(t, k.base(schema), func(m map[string]any) { k.set(m, v) })
				_, err := DecodeFromSensorIn(b, schema)
				ok := hasCode(err, CodeDecode)
				if k.typed(v) {
					ok = refusedAt(err, CodeDecode, k.name)
				}
				if !ok {
					t.Errorf("a %s record with %s %#v: %v, want decode", schema, k.name, v, err)
				}
			}
		}
	}
	// The stored form carries each, and refuses each below 0.8 as decode.
	s := sweepStored(sweepEnd("tcp")(Identifier07))
	s.Flow.ReuseOldSpace, s.Flow.TunnelChanged, s.Flow.CopyConflicts = ptr(int64(0)), ptr(int64(0)), ptr(int64(0))
	s.Flow.CopyContent, s.Flow.CopyCause, s.Flow.AgentCause = ptr(CopyContentIncomplete), ptr("encap"), ptr(AgentCauseMidstream)
	for _, f := range []string{"flow.reuse_old_space", "flow.tunnel_changed", "flow.copy_conflicts", "flow.copy_content", "flow.copy_cause", "flow.agent_cause"} {
		if _, err := DecodeStored(mustJSON(t, s)); !refusedAt(err, CodeDecode, f) {
			t.Errorf("a stored 0.7 end with the 0.8 keys: %v, want decode at %s", err, f)
		}
	}
	if _, err := DecodeStored(mustJSON(t, sweepStored(sweepCitationNone(Identifier07)))); !refusedAt(err, CodeDecode, "citation_none") {
		t.Errorf("a stored 0.7 record with citation_none: %v, want decode", err)
	}
	if _, err := DecodeStored(mustJSON(t, sweepStored(sweepContinues(Identifier07)))); !refusedAt(err, CodeDecode, "citation.continues") {
		t.Errorf("a stored 0.7 record with continues: %v, want decode", err)
	}
	// At 0.8 each is accepted on the channel and stored.
	for _, mk := range []func() *Observation{func() *Observation { return sweepCitationNone(Identifier08) }, func() *Observation { return sweepContinues(Identifier08) }, end08} {
		if err := in08(t, mk()); err != nil {
			t.Errorf("a 0.8 record: %v", err)
		}
		if _, err := DecodeStored(mustJSON(t, sweepStored(mk()))); err != nil {
			t.Errorf("a stored 0.8 record: %v", err)
		}
	}
}

// J-41 (CH-81): an observation carries exactly one of citation and
// citation_none from 0.8, and citation below it. Both and neither are
// refused (conflict, missing); the cause is one of the nine, form
// otherwise; a layer-2 observation and a first sight carry citation. Below
// 0.8 citation is required. Control: either-or loosened, which accepts
// both or neither.
func TestJ41CitationOrNone(t *testing.T) {
	for _, cause := range CitationNoneCauses {
		o := sweepCitationNone(Identifier08)
		o.CitationNone = cause
		if err := in08(t, o); err != nil {
			t.Errorf("citation_none %s: %v", cause, err)
		}
	}
	if len(CitationNoneCauses) != 9 {
		t.Errorf("%d causes, want 9", len(CitationNoneCauses))
	}
	both := sweepFlow(Identifier08)
	both.CitationNone = "late"
	if err := in08(t, both); !refusedAt(err, CodeConflict, "citation_none") {
		t.Errorf("citation and citation_none: %v, want conflict", err)
	}
	neither := sweepFlow(Identifier08)
	neither.Citation = nil
	if err := in08(t, neither); !refusedAt(err, CodeMissing, "citation") {
		t.Errorf("neither: %v, want missing", err)
	}
	for _, cause := range []string{"other", "No-Ring", "no_ring"} {
		o := sweepCitationNone(Identifier08)
		o.CitationNone = cause
		if err := in08(t, o); !refusedAt(err, CodeForm, "citation_none") {
			t.Errorf("citation_none %q: %v, want form", cause, err)
		}
	}
	empty := encodeWith(t, sweepCitationNone(Identifier08), func(m map[string]any) { m["citation_none"] = "" })
	if _, err := DecodeFromSensorIn(empty, Identifier08); !refusedAt(err, CodeForm, "citation_none") {
		t.Errorf("citation_none \"\": %v, want form", err)
	}
	l2 := z24L2(Identifier08, "0x88cc")
	l2.Citation, l2.CitationNone = nil, "no-ring"
	if err := in08(t, l2); !refusedAt(err, CodeConflict, "citation_none") {
		t.Errorf("a layer-2 record with citation_none: %v, want conflict", err)
	}
	first := nullFunction(Identifier08)
	first.Citation, first.CitationNone = nil, "no-ring"
	if err := in08(t, first); !refusedAt(err, CodeConflict, "citation_none") {
		t.Errorf("a first sight with citation_none: %v, want conflict", err)
	}
	for _, schema := range []string{Identifier02, Identifier07} {
		o := sweepFlow(schema)
		o.Citation = nil
		if _, err := DecodeFromSensorIn(mustJSON(t, o), schema); !refusedAt(err, CodeMissing, "citation") {
			t.Errorf("a %s record with no citation: %v, want missing", schema, err)
		}
	}
	// The stored form: exactly one at 0.8, citation below it.
	if _, err := DecodeStored(mustJSON(t, sweepStored(both))); !refusedAt(err, CodeConflict, "citation_none") {
		t.Errorf("a stored record with both: %v, want conflict", err)
	}
	if _, err := DecodeStored(mustJSON(t, sweepStored(neither))); !refusedAt(err, CodeMissing, "citation") {
		t.Errorf("a stored record with neither: %v, want missing", err)
	}
	// A stored record of 0.7 marshals as before: citation, no citation_none.
	b := string(mustJSON(t, sweepStored(sweepFlow(Identifier07))))
	if !strings.Contains(b, `"citation":{`) || strings.Contains(b, "citation_none") || strings.Contains(b, "continues") {
		t.Errorf("a stored 0.7 record: %s", b)
	}
	// The accessors are nil-safe.
	if n := sweepCitationNone(Identifier08); n.CitedFrames() != nil || n.CitedCaptureID() != "" {
		t.Errorf("an observation with no citation: frames %v, capture %q", n.CitedFrames(), n.CitedCaptureID())
	}
	if f := sweepFlow(Identifier08); len(f.CitedFrames()) != 2 || f.CitedCaptureID() != "ring:"+fxRun+":3" {
		t.Errorf("an observation with a citation: frames %v, capture %q", f.CitedFrames(), f.CitedCaptureID())
	}
}

// J-42 (CH-81): continues is present only as true, only at 0.8, and only
// beside a list shorter than MaxCitedFrames and a frames_total above the
// list. Controls: continues false accepted; a short list with no continues
// accepted at 0.8.
func TestJ42Continues(t *testing.T) {
	if err := in08(t, sweepContinues(Identifier08)); err != nil {
		t.Errorf("a continuing citation: %v", err)
	}
	eight := sweepContinues(Identifier08)
	eight.Citation.Frames = nil
	for i := range MaxCitedFrames {
		n := int64(i) + 1
		eight.Citation.Frames = append(eight.Citation.Frames, CitedFrame{N: n, CapturedLen: 74, WireLen: 74, SHA256: hash([]byte{byte(i)})})
	}
	eight.Citation.FramesTotal = 9
	same := sweepContinues(Identifier08)
	same.Citation.FramesTotal = 2
	short := sweepContinues(Identifier08)
	short.Citation.Continues = nil
	no := sweepContinues(Identifier08)
	no.Citation.Continues = ptr(false)
	for _, c := range []struct {
		name string
		o    *Observation
		code Code
		path string
	}{
		{"continues false", no, CodeForm, "citation.continues"},
		{"a list of 8", eight, CodeConflict, "citation.continues"},
		{"frames_total equal to the list", same, CodeConflict, "citation.continues"},
		{"a short list with no continues", short, CodeConflict, "citation.frames_total"},
	} {
		if err := in08(t, c.o); !refusedAt(err, c.code, c.path) {
			t.Errorf("%s: %v, want %s at %s", c.name, err, c.code, c.path)
		}
	}
	// A list of 8 with the total at 8 and no continues is the ordinary form.
	eight.Citation.Continues, eight.Citation.FramesTotal = nil, 8
	if err := in08(t, eight); err != nil {
		t.Errorf("a list of 8 with frames_total 8: %v", err)
	}
	null := encodeWith(t, sweepContinues(Identifier08), func(m map[string]any) { m["citation"].(map[string]any)["continues"] = nil })
	if _, err := DecodeFromSensorIn(null, Identifier08); !refusedAt(err, CodeForm, "citation.continues") {
		t.Errorf("continues null: %v, want form", err)
	}
	if _, err := DecodeFromSensorIn(mustJSON(t, sweepContinues(Identifier07)), Identifier07); !refusedAt(err, CodeDecode, "citation.continues") {
		t.Errorf("continues at 0.7: %v, want decode", err)
	}
}

// j43NoCounts is incomplete08 without the engine's three counts, with mut
// applied to its flow.
func j43NoCounts(mut func(f *Flow)) *Observation {
	o := incomplete08()
	o.Flow.RexmitInconsistent, o.Flow.ReuseOldSpace, o.Flow.TunnelChanged = nil, nil, nil
	mut(o.Flow)
	return o
}

// J-43 (CH-82 to CH-84): a TCP end's new keys. A joined end carries the
// counts; copy_conflicts and copy_content are present together, copy_cause
// exactly beside copy_content incomplete and from the twelve tokens;
// agent_cause is one of the four and beside incomplete: true. A 0.8 end
// that lacks a count is accepted only with incomplete and counts-missing or
// engine-factory. Each key is refused on a start, a UDP end and a layer-2
// record. Controls: a presence check on one key alone; an open copy_cause.
func TestJ43EndKeys(t *testing.T) {
	if len(CopyCauses) != 12 || len(AgentCauses) != 4 {
		t.Errorf("%d copy causes and %d agent causes, want 12 and 4", len(CopyCauses), len(AgentCauses))
	}
	zero := func(f *Flow) {
		f.RexmitInconsistent, f.ReuseOldSpace, f.TunnelChanged = ptr(int64(0)), ptr(int64(0)), ptr(int64(0))
	}
	wide := end08()
	wide.Flow.CopyConflicts, wide.Flow.ReuseOldSpace, wide.Flow.TunnelChanged = ptr(int64(math.MaxInt64)), ptr(int64(math.MaxInt64)), ptr(int64(math.MaxInt64))
	for _, c := range []struct {
		name string
		o    *Observation
	}{
		{"a joined end", end08()},
		{"incomplete", incomplete08()},
		{"incomplete, midstream", j43NoCounts(func(f *Flow) { zero(f); f.AgentCause = ptr(AgentCauseMidstream) })},
		{"incomplete, table-full", j43NoCounts(func(f *Flow) { zero(f); f.AgentCause = ptr(AgentCauseTableFull) })},
		{"counts-missing", j43NoCounts(func(f *Flow) { f.AgentCause = ptr(AgentCauseCountsMissing) })},
		{"engine-factory", j43NoCounts(func(f *Flow) { f.AgentCause = ptr(AgentCauseEngineFactory) })},
		{"counts at 2^63 - 1", wide},
	} {
		if err := in08(t, c.o); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	for _, cause := range CopyCauses {
		o := end08()
		o.Flow.CopyContent, o.Flow.CopyCause = ptr(CopyContentIncomplete), ptr(cause)
		if err := in08(t, o); err != nil {
			t.Errorf("copy_cause %s: %v", cause, err)
		}
	}
	// The counts are required, except as the relaxed form says.
	for _, k := range []string{"rexmit_inconsistent", "reuse_old_space", "tunnel_changed"} {
		b := encodeWith(t, end08(), func(m map[string]any) { delete(m["flow"].(map[string]any), k) })
		if _, err := DecodeFromSensorIn(b, Identifier08); !refusedAt(err, CodeMissing, "flow."+k) {
			t.Errorf("%s absent from a complete end: %v, want missing", k, err)
		}
	}
	for _, c := range []struct {
		name string
		o    *Observation
	}{
		{"incomplete with no agent_cause", j43NoCounts(func(f *Flow) {})},
		{"incomplete, midstream", j43NoCounts(func(f *Flow) { f.AgentCause = ptr(AgentCauseMidstream) })},
		{"incomplete, table-full", j43NoCounts(func(f *Flow) { f.AgentCause = ptr(AgentCauseTableFull) })},
		{"counts-missing, not incomplete", j43NoCounts(func(f *Flow) { f.AgentCause, f.Incomplete = ptr(AgentCauseCountsMissing), nil })},
		{"only reuse_old_space missing", j43NoCounts(func(f *Flow) { zero(f); f.ReuseOldSpace = nil })},
		{"only tunnel_changed missing", j43NoCounts(func(f *Flow) { zero(f); f.TunnelChanged = nil })},
		{"only rexmit_inconsistent missing", j43NoCounts(func(f *Flow) { zero(f); f.RexmitInconsistent = nil })},
	} {
		if err := in08(t, c.o); !hasCode(err, CodeMissing) {
			t.Errorf("%s: %v, want missing", c.name, err)
		}
	}
	// The pairing rules and the closed sets.
	for _, c := range []struct {
		name string
		mut  func(f *Flow)
		code Code
		path string
	}{
		{"copy_conflicts without copy_content", func(f *Flow) { f.CopyContent = nil }, CodeMissing, "flow.copy_content"},
		{"copy_content without copy_conflicts", func(f *Flow) { f.CopyConflicts = nil }, CodeMissing, "flow.copy_conflicts"},
		{"copy_cause beside compared", func(f *Flow) { f.CopyCause = ptr("encap") }, CodeConflict, "flow.copy_cause"},
		{"incomplete content without a cause", func(f *Flow) { f.CopyContent = ptr(CopyContentIncomplete) }, CodeMissing, "flow.copy_cause"},
		{"copy_cause outside the twelve", func(f *Flow) { f.CopyContent, f.CopyCause = ptr(CopyContentIncomplete), ptr("other") }, CodeForm, "flow.copy_cause"},
		{"copy_content outside its set", func(f *Flow) { f.CopyContent = ptr("partial") }, CodeForm, "flow.copy_content"},
		{"a negative reuse_old_space", func(f *Flow) { f.ReuseOldSpace = ptr(int64(-1)) }, CodeRange, "flow.reuse_old_space"},
		{"a negative tunnel_changed", func(f *Flow) { f.TunnelChanged = ptr(int64(-1)) }, CodeRange, "flow.tunnel_changed"},
		{"a negative copy_conflicts", func(f *Flow) { f.CopyConflicts = ptr(int64(-1)) }, CodeRange, "flow.copy_conflicts"},
		{"agent_cause without incomplete", func(f *Flow) { f.AgentCause = ptr(AgentCauseMidstream) }, CodeForm, "flow.agent_cause"},
		{"agent_cause outside the four", func(f *Flow) { f.Incomplete, f.AgentCause = ptr(true), ptr("other") }, CodeForm, "flow.agent_cause"},
	} {
		o := end08()
		c.mut(o.Flow)
		if err := in08(t, o); !refusedAt(err, c.code, c.path) {
			t.Errorf("%s: %v, want %s at %s", c.name, err, c.code, c.path)
		}
	}
	// Placement: a start, a UDP end and a layer-2 record refuse each key.
	set := func(f *Flow) {
		f.ReuseOldSpace, f.TunnelChanged, f.CopyConflicts = ptr(int64(0)), ptr(int64(0)), ptr(int64(0))
		f.CopyContent = ptr(CopyContentCompared)
	}
	start := sweepFlow(Identifier08)
	set(start.Flow)
	udp := fxEnd03("udp")
	udp.Schema = Identifier08
	set(udp.Flow)
	l2 := z24L2(Identifier08, "0x88cc")
	l2.Flow = &Flow{Phase: "end", Packets: 3, Bytes: 222, End: "fin"}
	set(l2.Flow)
	for _, c := range []struct {
		name string
		o    *Observation
	}{{"a start", start}, {"a udp end", udp}, {"a layer-2 record", l2}} {
		for _, k := range []string{"flow.reuse_old_space", "flow.tunnel_changed", "flow.copy_conflicts", "flow.copy_content"} {
			if err := in08(t, c.o); !refusedAt(err, CodeConflict, k) {
				t.Errorf("%s: %v, want conflict at %s", c.name, err, k)
			}
		}
	}
	// rexmit_inconsistent is still required of a 0.7 end: the relaxation is
	// 0.8's alone.
	o := end07()
	o.Flow.RexmitInconsistent, o.Flow.Incomplete = nil, ptr(true)
	o.Flow.ToDeviceDigest, o.Flow.ToDeviceContent, o.Flow.PasswordLines = nil, ptr(ContentIncomplete), nil
	if err := in07(t, o); !refusedAt(err, CodeMissing, "flow.rexmit_inconsistent") {
		t.Errorf("a 0.7 incomplete end with no rexmit_inconsistent: %v, want missing", err)
	}
}

// J-44 (CH-84): flow_counts. 64 entries are accepted and 65 refused; a
// count below 0 or above 2^63 - 1, a copy_cause beside no incomplete, a
// duplicate (the five-tuple in either order, and the start) and an entry
// with no first_utc are refused; two entries with one five-tuple and two
// starts are accepted. The heartbeat with 64 worst entries, 384 octets
// each, fits MaxChannelFrame. Controls: the bound unchecked; a duplicate
// accepted; the duplicate rule on the five-tuple alone.
func TestJ44FlowCounts(t *testing.T) {
	entries := func(n int) []FlowCount {
		var out []FlowCount
		for i := range n {
			out = append(out, fxFlowCount(fmt.Sprintf("192.0.2.%d", 10+i%200), 40000+i, j44Start))
		}
		return out
	}
	for _, n := range []int{0, 1, MaxFlowCounts} {
		h := fxHeartbeat08()
		h.FlowCounts = entries(n)
		if err := in08(t, h); err != nil {
			t.Errorf("%d entries: %v", n, err)
		}
	}
	over := fxHeartbeat08()
	over.FlowCounts = entries(MaxFlowCounts + 1)
	if err := in08(t, over); !refusedAt(err, CodeRange, "flow_counts") {
		t.Errorf("%d entries: %v, want range", MaxFlowCounts+1, err)
	}
	// One five-tuple, two starts: two entries. The same start: one.
	a, later := fxFlowCount("192.0.2.10", 51234, j44Start), fxFlowCount("192.0.2.10", 51234, "2026-11-07T10:05:00.000001Z")
	h := fxHeartbeat08()
	h.FlowCounts = []FlowCount{a, later}
	if err := in08(t, h); err != nil {
		t.Errorf("two connections on one five-tuple: %v", err)
	}
	h.FlowCounts = []FlowCount{a, a}
	if err := in08(t, h); !refusedAt(err, CodeConflict, "flow_counts[1]") {
		t.Errorf("a duplicate: %v, want conflict", err)
	}
	reversed := FlowCount{Src: a.Dst, Dst: a.Src, Sport: a.Dport, Dport: a.Sport, FirstUTC: a.FirstUTC, RexmitInconsistent: 2}
	h.FlowCounts = []FlowCount{a, reversed}
	if err := in08(t, h); !refusedAt(err, CodeConflict, "flow_counts[1]") {
		t.Errorf("the same connection with its ends swapped: %v, want conflict", err)
	}
	// The entry's own rules.
	for _, c := range []struct {
		name string
		mut  func(e *FlowCount)
		code Code
		path string
	}{
		{"a negative count", func(e *FlowCount) { e.TunnelChanged = -1 }, CodeRange, "flow_counts[0].tunnel_changed"},
		{"copy_cause beside compared", func(e *FlowCount) { e.CopyCause = "encap" }, CodeConflict, "flow_counts[0].copy_cause"},
		{"copy_cause beside no copy_content", func(e *FlowCount) { e.CopyContent, e.CopyCause = "", "encap" }, CodeConflict, "flow_counts[0].copy_cause"},
		{"incomplete with no copy_cause", func(e *FlowCount) { e.CopyContent = CopyContentIncomplete }, CodeMissing, "flow_counts[0].copy_cause"},
		{"copy_cause outside the twelve", func(e *FlowCount) { e.CopyContent, e.CopyCause = CopyContentIncomplete, "other" }, CodeForm, "flow_counts[0].copy_cause"},
		{"copy_content outside its set", func(e *FlowCount) { e.CopyContent = "partial" }, CodeForm, "flow_counts[0].copy_content"},
		{"an address that is not canonical", func(e *FlowCount) { e.Src = "::ffff:192.0.2.10" }, CodeForm, "flow_counts[0].src"},
		{"a port above 65535", func(e *FlowCount) { e.Dport = 65536 }, CodeRange, "flow_counts[0].dport"},
		{"a first_utc that is not UTC", func(e *FlowCount) { e.FirstUTC = "2026-11-07T10:00:00+01:00" }, CodeForm, "flow_counts[0].first_utc"},
	} {
		e := a
		c.mut(&e)
		one := fxHeartbeat08()
		one.FlowCounts = []FlowCount{e}
		if err := in08(t, one); !refusedAt(err, c.code, c.path) {
			t.Errorf("%s: %v, want %s at %s", c.name, err, c.code, c.path)
		}
	}
	h = fxHeartbeat08()
	h.FlowCounts = []FlowCount{a}
	for _, k := range []string{"src", "dst", "sport", "dport", "first_utc", "rexmit_inconsistent", "reuse_old_space", "tunnel_changed", "copy_conflicts"} {
		doc := encodeWith(t, h, func(m map[string]any) { delete(m["flow_counts"].([]any)[0].(map[string]any), k) })
		if _, err := DecodeFromSensorIn(doc, Identifier08); !refusedAt(err, CodeMissing, "flow_counts[0]."+k) {
			t.Errorf("an entry with no %s: %v, want missing", k, err)
		}
	}
	big := encodeWith(t, h, func(m map[string]any) {
		m["flow_counts"].([]any)[0].(map[string]any)["copy_conflicts"] = uint64(1) << 63
	})
	if _, err := DecodeFromSensorIn(big, Identifier08); !hasCode(err, CodeDecode) {
		t.Errorf("a count of 2^63: %v, want decode", err)
	}
	// The worst heartbeat: 64 entries of two IPv6 addresses, ports, a start
	// of nine fraction digits, four 19-digit counts, and incomplete with the
	// longest cause.
	worst := fxHeartbeat08()
	for i := range MaxFlowCounts {
		e := FlowCount{Src: fmt.Sprintf("ffff:ffff:ffff:ffff:ffff:ffff:ffff:f%03x", i), Dst: fmt.Sprintf("ffff:ffff:ffff:ffff:ffff:ffff:ffff:e%03x", i), Sport: 65535, Dport: 65535, FirstUTC: "2026-11-07T10:04:00.123456789Z"}
		e.RexmitInconsistent, e.ReuseOldSpace, e.TunnelChanged, e.CopyConflicts = math.MaxInt64, math.MaxInt64, math.MaxInt64, math.MaxInt64
		e.CopyContent, e.CopyCause = CopyContentIncomplete, "keepalive-octet"
		worst.FlowCounts = append(worst.FlowCounts, e)
	}
	eb, err := json.Marshal(worst.FlowCounts[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(eb)+1 != 384 {
		t.Errorf("the worst entry is %d octets with its comma, the text says 384", len(eb)+1)
	}
	wb := mustJSON(t, worst)
	if len(wb) > MaxChannelFrame {
		t.Errorf("the worst heartbeat is %d octets, above %d", len(wb), MaxChannelFrame)
	}
	if _, err := DecodeFromSensorIn(wb, Identifier08); err != nil {
		t.Errorf("the worst heartbeat: %v", err)
	}
	t.Logf("the worst 0.8 heartbeat: %d octets of %d", len(wb), MaxChannelFrame)
}

// TestHeartbeat08Counters: the seventeen counters are required at 0.8,
// refused as form when null, and checked by Follows; the nine cite_none
// counters are the nine causes'.
func TestHeartbeat08Counters(t *testing.T) {
	names := map[string]bool{}
	for _, x := range fxHeartbeat08().Agent.counts08() {
		names[x.name] = true
		b := encodeWith(t, fxHeartbeat08(), func(m map[string]any) { delete(m["agent"].(map[string]any), x.name) })
		if _, err := DecodeFromSensorIn(b, Identifier08); !refusedAt(err, CodeMissing, "agent."+x.name) {
			t.Errorf("a 0.8 heartbeat without agent.%s: %v, want missing", x.name, err)
		}
		b = encodeWith(t, fxHeartbeat08(), func(m map[string]any) { m["agent"].(map[string]any)[x.name] = nil })
		if _, err := DecodeFromSensorIn(b, Identifier08); !refusedAt(err, CodeForm, "agent."+x.name) {
			t.Errorf("a 0.8 heartbeat with agent.%s null: %v, want form", x.name, err)
		}
	}
	if len(names) != 17 {
		t.Errorf("%d counters, want 17", len(names))
	}
	for _, cause := range CitationNoneCauses {
		if want := "cite_none_" + strings.ReplaceAll(cause, "-", "_"); !names[want] {
			t.Errorf("no counter %s for the cause %s", want, cause)
		}
	}
	// Follows: a run total never falls.
	prev, next := fxHeartbeat08(), fxHeartbeat08()
	next.Seq = "45"
	prev.Agent.CountsMissing, next.Agent.CountsMissing = ptr(uint64(5)), ptr(uint64(4))
	prev.Agent.CiteNoneLate, next.Agent.CiteNoneLate = ptr(uint64(5)), ptr(uint64(5))
	if err := next.Follows(prev); !refusedAt(err, CodeOrder, "agent.counts_missing") || refusedAt(err, CodeOrder, "agent.cite_none_late") {
		t.Errorf("counts_missing from 5 to 4: %v, want one order refusal", err)
	}
	next.Agent.CountsMissing = ptr(uint64(5))
	if err := next.Follows(prev); err != nil {
		t.Errorf("equal counters: %v", err)
	}
}

// fxTCPConflict is a 0.8 tcp-session-conflict alert, raised before any
// baseline is acknowledged. Its head grammar is the node-detector brief's.
func fxTCPConflict() *Alert {
	a := fxAlert()
	a.Schema, a.Rule, a.Baseline, a.BaselineVersion = Identifier08, RuleTCPSessionConflict, "", 0
	a.KeyText = "tcp-session-conflict for " + fxAsset
	a.BaselineValue = "no baseline: any count above 0"
	a.Observation = "the engine's reading of this flow's traffic is contested"
	return a
}

// fxTCPConflictWindow is k's first window turned into one of the rule.
func fxTCPConflictWindow(k *DetectorCheckpoint) DetectorWindow {
	m := fxTCPConflict()
	w := k.Windows[0]
	w.Rule, w.KeyText, w.BaselineValue, w.Observation = m.Rule, m.KeyText, m.BaselineValue, m.Observation
	return w
}

// J-45 (CH-84, CH-85): the degraded value engine-counts and the rule
// tcp-session-conflict. The value is accepted at 0.8 and refused as form
// in a record, a heartbeat and an alert below it; DegradesIP exempts it
// beside first-sights-deferred, so the hold, the own-session check and the
// learner do not read it as a loss of IP coverage. The rule is in Rules and
// BaselineFree with no params, accepted at 0.8 with no baseline and refused
// as form below it, and DetectorWindow.Alert stamps its alert 0.8; a 0.7
// checkpoint refuses its window. Controls: engine-counts degrading IP; the
// rule without the 0.8 gate; the stamp switch without the case.
func TestJ45DegradedValueAndRule(t *testing.T) {
	ec := []string{DegradedEngineCounts}
	if DegradedEngineCounts != "engine-counts" || !slices.Contains(Degraded, DegradedEngineCounts) {
		t.Fatalf("the value %q, in Degraded %v", DegradedEngineCounts, Degraded)
	}
	for _, schema := range channelIdentifiers {
		want := minorOf(schema) >= 8
		h := nullHeartbeat(schema)
		h.Coverage.Degraded = ec
		o := sweepFlow(schema)
		o.Coverage.Degraded = ec
		if _, err := DecodeFromSensorIn(mustJSON(t, h), schema); want != (err == nil) || (!want && !refusedAt(err, CodeForm, "coverage.degraded[0]")) {
			t.Errorf("a %s heartbeat with %v: %v, want accepted %v", schema, ec, err, want)
		}
		if _, err := DecodeFromSensorIn(mustJSON(t, o), schema); want != (err == nil) || (!want && !refusedAt(err, CodeForm, "coverage.degraded[0]")) {
			t.Errorf("a %s record with %v: %v, want accepted %v", schema, ec, err, want)
		}
		if _, err := DecodeStored(mustJSON(t, sweepStored(o))); want != (err == nil) || (!want && !refusedAt(err, CodeForm, "coverage.degraded[0]")) {
			t.Errorf("a stored %s record with %v: %v, want accepted %v", schema, ec, err, want)
		}
	}
	for _, schema := range []string{Identifier, Identifier02, Identifier03, Identifier04, Identifier05, Identifier06, Identifier07} {
		a := fxAlert()
		a.Schema, a.Coverage.Degraded = schema, ec
		if err := a.Validate(); !refusedAt(err, CodeForm, "coverage.degraded[0]") {
			t.Errorf("a %s alert with %v: %v, want form", schema, ec, err)
		}
	}
	ok := fxAlert()
	ok.Schema, ok.Coverage.Degraded = Identifier08, ec
	if err := ok.Validate(); err != nil {
		t.Errorf("a 0.8 alert with %v: %v", ec, err)
	}
	for _, c := range []struct {
		in   []string
		want bool
	}{
		{[]string{DegradedEngineCounts}, false},
		{[]string{DegradedEngineCounts, DegradedFirstSightsDeferred}, false},
		{[]string{DegradedEngineCounts, "drops-decoder"}, true},
		{[]string{DegradedEngineCounts, "condition-added-later"}, true},
	} {
		if got := DegradesIP(c.in); got != c.want {
			t.Errorf("DegradesIP(%q) = %v, want %v", c.in, got, c.want)
		}
	}
	// The stamp of an older rule's alert whose coverage carries the value.
	k := fxDetectorCheckpoint()
	w := k.Windows[0]
	w.Coverage.Degraded = ec
	got := w.Alert(k, nil)
	got.Capture = fmt.Sprintf("%064x", 0)
	if got.Schema != Identifier08 || got.Validate() != nil {
		t.Errorf("a window whose coverage carries %v stamped %s: %v", ec, got.Schema, got.Validate())
	}
	// The rule.
	if RuleTCPSessionConflict != "tcp-session-conflict" || !slices.Contains(Rules, RuleTCPSessionConflict) || !slices.Contains(BaselineFree, RuleTCPSessionConflict) || len(RuleParams(RuleTCPSessionConflict)) != 0 {
		t.Fatalf("the rule %q: in Rules %v, baseline-free %v, params %v", RuleTCPSessionConflict, slices.Contains(Rules, RuleTCPSessionConflict),
			slices.Contains(BaselineFree, RuleTCPSessionConflict), RuleParams(RuleTCPSessionConflict))
	}
	r := fxTCPConflict()
	if err := r.Validate(); err != nil {
		t.Errorf("a 0.8 tcp-session-conflict alert with no baseline: %v", err)
	}
	if h, err := r.Health(); err != nil {
		t.Errorf("its health body: %v", err)
	} else if back, err := AlertFromHealth(h); err != nil || back.Rule != RuleTCPSessionConflict || back.Schema != Identifier08 {
		t.Errorf("read back %+v, %v", back, err)
	}
	for _, schema := range []string{Identifier, Identifier02, Identifier03, Identifier04, Identifier05, Identifier06, Identifier07} {
		r.Schema = schema
		if err := r.Validate(); !refusedAt(err, CodeForm, "rule") {
			t.Errorf("a %s alert of the rule: %v, want form at rule", schema, err)
		}
	}
	k = fxDetectorCheckpoint()
	k.Windows = []DetectorWindow{fxTCPConflictWindow(k)}
	if a := k.Windows[0].Alert(k, nil); a.Schema != Identifier08 {
		t.Errorf("a window of the rule stamped %s, want %s", a.Schema, Identifier08)
	}
	for _, tc := range []struct {
		schema string
		ok     bool
	}{{CheckpointIdentifier, true}, {CheckpointIdentifier07, false}, {CheckpointIdentifier06, false}} {
		k.Schema = tc.schema
		if err := k.Validate(); tc.ok != (err == nil) || (!tc.ok && !refusedAt(err, CodeForm, "windows[0]")) {
			t.Errorf("a tcp-session-conflict window in %s: %v, want accepted %v", tc.schema, err, tc.ok)
		}
	}
}

// vidRecord is a flow start of the schema with mut applied.
func vidRecord(schema string, mut func(o *Observation)) *Observation {
	o := sweepFlow(schema)
	mut(o)
	return o
}

// J-46 and J-27 (CH-86): VID 4095. Outer, inner and vlans_seen accept it
// at 0.8 and refuse it as range below; 4096 is refused at 0.8. The
// baseline's addresses[].vlans accept it in a document of otsec.netbaseline
// 0.2 and refuse it as range in a 0.1 document, and the checkpoint's
// endpoints[].vlans accept it at 0.8 and refuse it below. Controls: the
// range widened for every minor; BaselineIdentifier left at 0.1.
func TestJ46J27VID4095(t *testing.T) {
	for _, schema := range channelIdentifiers {
		want := minorOf(schema) >= 8
		for _, c := range []struct {
			name string
			o    *Observation
		}{
			{"outer", vidRecord(schema, func(o *Observation) { o.L2.VLAN = ptr(4095) })},
			{"inner", vidRecord(schema, func(o *Observation) { o.L2.InnerVLANs = []int{4095} })},
			{"vlans_seen", vidRecord(schema, func(o *Observation) { o.Coverage.VLANsSeen = []int{10, 4095} })},
			{"outer and inner", vidRecord(schema, func(o *Observation) { o.L2.VLAN, o.L2.InnerVLANs = ptr(4095), []int{4095} })},
		} {
			_, err := DecodeFromSensorIn(mustJSON(t, c.o), schema)
			if want != (err == nil) || (!want && !hasCode(err, CodeRange)) {
				t.Errorf("a %s record with VID 4095 (%s): %v, want accepted %v", schema, c.name, err, want)
			}
			if _, err := DecodeStored(mustJSON(t, sweepStored(c.o))); want != (err == nil) || (!want && !hasCode(err, CodeRange)) {
				t.Errorf("a stored %s record with VID 4095 (%s): %v, want accepted %v", schema, c.name, err, want)
			}
		}
		h := nullHeartbeat(schema)
		h.Coverage.VLANsSeen = []int{10, 4095}
		if _, err := DecodeFromSensorIn(mustJSON(t, h), schema); want != (err == nil) || (!want && !refusedAt(err, CodeRange, "coverage.vlans_seen[1]")) {
			t.Errorf("a %s heartbeat with VID 4095 in vlans_seen: %v, want accepted %v", schema, err, want)
		}
		o := vidRecord(schema, func(o *Observation) { o.L2.VLAN = ptr(4096) })
		if _, err := DecodeFromSensorIn(mustJSON(t, o), schema); !refusedAt(err, CodeRange, "l2.vlan") {
			t.Errorf("a %s record with VID 4096: %v, want range", schema, err)
		}
	}
	// The baseline: the learner's draft holds 4095 at 0.2, and a 0.1
	// document refuses it as range.
	b := fxBaseline()
	b.Addresses[1].VLANs = []int{0, 10, 4095}
	out, err := b.Encode()
	if err != nil || !strings.Contains(string(out), `"schema":"otsec.netbaseline/0.2"`) {
		t.Fatalf("a baseline with VID 4095 at %s: %v", BaselineIdentifier, err)
	}
	if got, err := DecodeBaseline(out); err != nil || !slices.Contains(got.Addresses[1].VLANs, 4095) || !IsCanonical(out) {
		t.Errorf("the baseline read back: %v", err)
	}
	b.Schema = "otsec.netbaseline/0.1"
	if _, err := b.Encode(); !refusedAt(err, CodeRange, "addresses[1].vlans") {
		t.Errorf("a 0.1 baseline with VID 4095: %v, want range", err)
	}
	b.Schema = "otsec.netbaseline/0.2"
	b.Addresses[1].VLANs = []int{0, 10, 4096}
	if _, err := b.Encode(); !refusedAt(err, CodeRange, "addresses[1].vlans") {
		t.Errorf("a 0.2 baseline with VID 4096: %v, want range", err)
	}
	// A 0.1 baseline stays readable, with its range.
	old := fxBaseline()
	old.Schema = "otsec.netbaseline/0.1"
	if enc, err := old.Encode(); err != nil {
		t.Errorf("a 0.1 baseline: %v", err)
	} else if _, err := DecodeBaseline(enc); err != nil {
		t.Errorf("a 0.1 baseline read: %v", err)
	}
	// The checkpoint: endpoints[].vlans.
	k := fxDetectorCheckpoint()
	k.Endpoints[0].VLANs = []int{4095}
	if _, err := k.Encode(); err != nil {
		t.Errorf("a 0.8 checkpoint with VID 4095 at an endpoint: %v", err)
	}
	k.Schema = CheckpointIdentifier07
	if err := k.Validate(); !hasCode(err, CodeOrder) {
		t.Errorf("a 0.7 checkpoint with VID 4095 at an endpoint: %v, want order", err)
	}
	k = fxDetectorCheckpoint()
	k.Endpoints[0].VLANs = []int{4096}
	if err := k.Validate(); !hasCode(err, CodeOrder) {
		t.Errorf("a 0.8 checkpoint with VID 4096 at an endpoint: %v, want order", err)
	}
	// The learner's checkpoint holds the draft with 4095.
	l := fxLearnerCheckpoint(t)
	l.Draft = out
	if _, err := l.Encode(); err != nil {
		t.Errorf("a learner checkpoint whose draft holds VID 4095: %v", err)
	}
}

// j48Uncited is a 0.8 alert whose flows are all uncited, with no capture.
func j48Uncited(causes ...string) *Alert {
	a := fxAlert()
	a.Schema, a.Capture, a.Cites = Identifier08, "", nil
	for _, c := range causes {
		a.Cites = append(a.Cites, Cite{Uncited: c})
	}
	return a
}

// j48Mixed is fxAlert at 0.8 with its second flow uncited.
func j48Mixed() *Alert {
	a := fxAlert()
	a.Schema, a.Cites[1] = Identifier08, Cite{Uncited: "tie"}
	return a
}

// J-48 (CH-81): the uncited alert. An alert whose flows are all uncited is
// accepted and stored with no capture; a mixed alert needs one; a flow with
// both a cite and an uncited, an uncited outside the nine, and every flow
// uncited with a capture or a frames_missing are refused; below 0.8
// uncited.<i> is refused by presence, as decode, in the Go value and in the
// health body. Control: the validator requiring a cite for every flow, which
// refuses every alert at the site default.
func TestJ48UncitedAlert(t *testing.T) {
	for i := 0; i < len(CitationNoneCauses); i += MaxAlertFlows {
		causes := CitationNoneCauses[i:min(i+MaxAlertFlows, len(CitationNoneCauses))]
		a := j48Uncited(causes...)
		if err := a.Validate(); err != nil {
			t.Errorf("an alert of %v: %v", causes, err)
		}
		h, err := a.Health()
		if err != nil {
			t.Fatalf("the health body: %v", err)
		}
		if _, ok := h.Details["capture"]; ok {
			t.Errorf("an uncited alert's health body has a capture")
		}
		back, err := AlertFromHealth(h)
		if err != nil || !reflect.DeepEqual(back.Cites, a.Cites) || back.Capture != "" || back.Schema != Identifier08 {
			t.Errorf("read back %+v, %v", back, err)
		}
	}
	mixed := j48Mixed()
	if err := mixed.Validate(); err != nil {
		t.Errorf("a mixed alert: %v", err)
	}
	if h, err := mixed.Health(); err != nil {
		t.Errorf("a mixed alert's health body: %v", err)
	} else if back, err := AlertFromHealth(h); err != nil || !reflect.DeepEqual(back.Cites, mixed.Cites) || back.Capture != mixed.Capture {
		t.Errorf("a mixed alert read back %+v, %v", back, err)
	}
	noCapture := j48Mixed()
	noCapture.Capture = ""
	withCapture := j48Uncited("late")
	withCapture.Capture = hash([]byte("c"))
	withMissing := j48Uncited("late")
	withMissing.FramesMissing = 1
	both := fxAlert()
	both.Schema, both.Cites[0].Uncited = Identifier08, "late"
	for _, c := range []struct {
		name string
		a    *Alert
		code Code
		path string
	}{
		{"a mixed alert with no capture", noCapture, CodeForm, "capture"},
		{"every flow uncited, with a capture", withCapture, CodeConflict, "capture"},
		{"every flow uncited, frames_missing", withMissing, CodeRange, "frames_missing"},
		{"a flow with a cite and an uncited", both, CodeConflict, "uncited.1"},
		{"an uncited outside the nine", j48Uncited("other"), CodeForm, "uncited.1"},
		{"no flow", j48Uncited(), CodeRange, "cite"},
	} {
		if err := c.a.Validate(); !refusedAt(err, c.code, c.path) {
			t.Errorf("%s: %v, want %s at %s", c.name, err, c.code, c.path)
		}
	}
	for _, schema := range []string{Identifier, Identifier02, Identifier03, Identifier04, Identifier05, Identifier06, Identifier07} {
		a := j48Uncited("no-ring")
		a.Schema = schema
		if err := a.Validate(); !refusedAt(err, CodeDecode, "uncited.1") {
			t.Errorf("a %s alert with uncited.1: %v, want decode", schema, err)
		}
		// The health body of a 0.8 alert, restamped, is refused too.
		h, err := j48Uncited("no-ring").Health()
		if err != nil {
			t.Fatal(err)
		}
		h.Details["schema"] = schema
		if _, err := AlertFromHealth(h); !hasCode(err, CodeDecode) {
			t.Errorf("a %s health body with uncited.1: %v, want decode", schema, err)
		}
	}
	h, err := fxAlert().Health()
	if err != nil {
		t.Fatal(err)
	}
	h.Details["uncited.1"], h.Details["schema"] = "late", Identifier08
	if _, err := AlertFromHealth(h); !hasCode(err, CodeConflict) {
		t.Errorf("a health body with cite.1 and uncited.1: %v, want conflict", err)
	}
	// A window with every flow uncited: stamped 0.8, valid in a 0.8
	// checkpoint with no capture, refused in a 0.7 one.
	k := fxDetectorCheckpoint()
	k.Windows[0].Cites = []Cite{{Uncited: "no-ring"}, {Uncited: "late"}}
	if a := k.Windows[0].Alert(k, nil); a.Schema != Identifier08 || a.Validate() != nil {
		t.Errorf("an uncited window stamped %s: %v", a.Schema, a.Validate())
	}
	b, err := k.Encode()
	if err != nil {
		t.Fatalf("a 0.8 checkpoint with an uncited window: %v", err)
	}
	if _, err := DecodeDetectorCheckpoint(b); err != nil {
		t.Errorf("read back: %v", err)
	}
	k.Schema = CheckpointIdentifier07
	if err := k.Validate(); !refusedAt(err, CodeForm, "windows[0]") {
		t.Errorf("a 0.7 checkpoint with an uncited window: %v, want form", err)
	}
}

// fxFlowHigh is a table of n entries, each a different connection, judged
// in order: entry i has order i, and next_order is n.
func fxFlowHigh(n int) *FlowHighCheckpoint {
	k := &FlowHighCheckpoint{Schema: CheckpointIdentifier, Half: HalfFlowHigh, SensorID: fxSensor, Through: 40, NextOrder: int64(n)}
	for i := range n {
		e := FlowHighEntry{RunID: fxRun, Src: fmt.Sprintf("2001:db8::%x", 0x1000+i), Dst: "192.0.2.20", SrcPort: 40000, DstPort: 20000, FirstUTC: j44Start, Order: int64(i)}
		e.RexmitInconsistent = 1
		k.Entries = append(k.Entries, e)
	}
	return k
}

// worstFlowHighEntry is the longest entry for CH-85 (5)'s key names: a
// 36-octet run, two 39-octet addresses, ports of 65535, a 30-octet start,
// four 19-digit counts and a 19-digit order.
func worstFlowHighEntry(i int) FlowHighEntry {
	e := FlowHighEntry{RunID: fxRun, Src: fmt.Sprintf("ffff:ffff:ffff:ffff:ffff:ffff:ffff:f%03x", i), Dst: fmt.Sprintf("ffff:ffff:ffff:ffff:ffff:ffff:ffff:e%03x", i), SrcPort: 65535, DstPort: 65535, FirstUTC: "2026-11-07T10:04:00.123456789Z"}
	e.Order = math.MaxInt64 - 2048 + int64(i)
	e.RexmitInconsistent, e.ReuseOldSpace, e.TunnelChanged, e.CopyConflicts = math.MaxInt64, math.MaxInt64, math.MaxInt64, math.MaxInt64
	return e
}

// TestWorstFlowHighFits is J-47's pin of the table's sizes: the worst entry
// is 407 octets with its comma and MaxFlowHighBytes is at least it; a
// record of MaxFlowHigh worst entries encodes within
// MaxFlowHighCheckpointBytes, and one more is refused as range; the
// envelope with every field at its longest is under 1 KiB. Control: a
// MaxFlowHighBytes below the worst entry.
func TestWorstFlowHighFits(t *testing.T) {
	if MaxFlowHigh != 1024 || MaxFlowHighBytes != 448 || MaxFlowHighCheckpointBytes != 459776 {
		t.Fatalf("bounds %d, %d, %d", MaxFlowHigh, MaxFlowHighBytes, MaxFlowHighCheckpointBytes)
	}
	eb, err := json.Marshal(worstFlowHighEntry(0))
	if err != nil {
		t.Fatal(err)
	}
	if len(eb)+1 != 407 || len(eb)+1 > MaxFlowHighBytes {
		t.Errorf("the worst entry is %d octets with its comma, the text says 407, and the bound is %d", len(eb)+1, MaxFlowHighBytes)
	}
	k := &FlowHighCheckpoint{Schema: CheckpointIdentifier, Half: HalfFlowHigh, SensorID: fxSensor, Through: math.MaxUint64, NextOrder: math.MaxInt64}
	env, err := k.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(env) >= 1<<10 || !strings.Contains(string(env), `"entries":[]`) {
		t.Errorf("the envelope is %d octets: %s", len(env), env)
	}
	for i := range MaxFlowHigh {
		k.Entries = append(k.Entries, worstFlowHighEntry(i))
	}
	b, err := k.Encode()
	if err != nil {
		t.Fatalf("%d worst entries: %v", MaxFlowHigh, err)
	}
	if len(b) > MaxFlowHighCheckpointBytes {
		t.Errorf("%d worst entries encode to %d octets, above %d", MaxFlowHigh, len(b), MaxFlowHighCheckpointBytes)
	}
	t.Logf("%d worst entries: %d octets of %d", MaxFlowHigh, len(b), MaxFlowHighCheckpointBytes)
	if got, err := DecodeFlowHighCheckpoint(b); err != nil || len(got.Entries) != MaxFlowHigh {
		t.Errorf("read back: %v", err)
	}
	k.Entries = append(k.Entries, worstFlowHighEntry(MaxFlowHigh))
	if _, err := k.Encode(); !hasCode(err, CodeRange) {
		t.Errorf("%d entries: %v, want range", MaxFlowHigh+1, err)
	}
}

// TestFlowHighBounds is J-47's own tenth rule beside the detector's: the
// record is strictly below the configuration record cap less headroom with
// a tenth of it spare, pinned by value, and the detector's bound does not
// grow.
func TestFlowHighBounds(t *testing.T) {
	limit := config.RecordCap - config.RecordHeadroom
	if limit-limit/10 != 1356596 {
		t.Fatalf("the configuration record cap less headroom, less a tenth, is %d, the text says 1,356,596", limit-limit/10)
	}
	if MaxFlowHighCheckpointBytes > limit-limit/10 {
		t.Errorf("%d, within a tenth of the configuration record cap less headroom %d", MaxFlowHighCheckpointBytes, limit)
	}
	if MaxFlowHighCheckpointBytes != 459776 || MaxDetectorCheckpointBytes != 1354752 {
		t.Errorf("MaxFlowHighCheckpointBytes %d, MaxDetectorCheckpointBytes %d", MaxFlowHighCheckpointBytes, MaxDetectorCheckpointBytes)
	}
}

// TestFlowHighRecord is J-47's record legs that need no store: a record
// round-trips; half is flowhigh, so the detector's and the learner's
// readers refuse it and never read it as theirs; each rule has its refusal.
func TestFlowHighRecord(t *testing.T) {
	k := fxFlowHigh(3)
	b, err := k.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeFlowHighCheckpoint(b)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := back.Encode(); string(again) != string(b) {
		t.Errorf("round trip:\n%s\n%s", b, again)
	}
	if _, err := DecodeDetectorCheckpoint(b); err == nil {
		t.Error("the detector's reader accepted a flowhigh record")
	}
	if _, err := DecodeLearnerCheckpoint(b); err == nil {
		t.Error("the learner's reader accepted a flowhigh record")
	}
	empty := &FlowHighCheckpoint{Schema: CheckpointIdentifier, Half: HalfFlowHigh, SensorID: fxSensor}
	if eb, err := empty.Encode(); err != nil || !strings.Contains(string(eb), `"entries":[]`) {
		t.Errorf("an empty table: %s, %v", eb, err)
	}
	for _, tc := range []struct {
		name string
		code Code
		mut  func(k *FlowHighCheckpoint)
	}{
		{"half", CodeForm, func(k *FlowHighCheckpoint) { k.Half = HalfDetector }},
		{"a 0.7 schema", CodeSchema, func(k *FlowHighCheckpoint) { k.Schema = CheckpointIdentifier07 }},
		{"a later schema", CodeSchema, func(k *FlowHighCheckpoint) { k.Schema = "otsec.netcheckpoint/0.9" }},
		{"sensor", CodeForm, func(k *FlowHighCheckpoint) { k.SensorID = "sensor-1" }},
		{"run", CodeForm, func(k *FlowHighCheckpoint) { k.Entries[0].RunID = "run" }},
		{"address", CodeForm, func(k *FlowHighCheckpoint) { k.Entries[0].Src = "::ffff:192.0.2.10" }},
		{"port", CodeRange, func(k *FlowHighCheckpoint) { k.Entries[0].DstPort = 65536 }},
		{"start", CodeForm, func(k *FlowHighCheckpoint) { k.Entries[0].FirstUTC = "yesterday" }},
		{"a negative count", CodeRange, func(k *FlowHighCheckpoint) { k.Entries[0].CopyConflicts = -1 }},
		{"order at next_order", CodeRange, func(k *FlowHighCheckpoint) { k.Entries[2].Order = k.NextOrder }},
		{"orders falling", CodeOrder, func(k *FlowHighCheckpoint) { k.Entries[0].Order, k.Entries[1].Order = 1, 0 }},
		{"orders repeated", CodeOrder, func(k *FlowHighCheckpoint) { k.Entries[1].Order = 0 }},
		{"a connection twice", CodeConflict, func(k *FlowHighCheckpoint) { k.Entries[1].Src = k.Entries[0].Src }},
		{"a connection twice, ends swapped", CodeConflict, func(k *FlowHighCheckpoint) {
			e := k.Entries[0]
			k.Entries[1].Src, k.Entries[1].Dst, k.Entries[1].SrcPort, k.Entries[1].DstPort = e.Dst, e.Src, e.DstPort, e.SrcPort
		}},
	} {
		k := fxFlowHigh(3)
		tc.mut(k)
		if got := Codes(k.Validate()); !slices.Contains(got, tc.code) {
			t.Errorf("%s: got %v, want %s", tc.name, got, tc.code)
		}
		if _, err := k.Encode(); err == nil {
			t.Errorf("%s: encoded", tc.name)
		}
	}
	// One run's connection and another run's, with one five-tuple and start,
	// are two entries: the key holds the run.
	two := fxFlowHigh(2)
	two.Entries[1].Src = two.Entries[0].Src
	two.Entries[1].RunID = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	if err := two.Validate(); err != nil {
		t.Errorf("two runs' connections on one five-tuple and start: %v", err)
	}
	if _, err := DecodeFlowHighCheckpoint(append(slices.Clone(b[:len(b)-1]), []byte(`,"added":1}`)...)); !hasCode(err, CodeDecode) {
		t.Errorf("an unknown field: %v, want decode", err)
	}
	if _, err := DecodeFlowHighCheckpoint(make([]byte, MaxFlowHighCheckpointBytes+1)); !hasCode(err, CodeRange) {
		t.Errorf("an oversized record: %v, want range", err)
	}
}

// TestWorstEnd08Growth: a TCP end's six new keys at their widest add at most
// 215 octets to the same end without them (C13 0.8 §11), and the end is
// accepted on the 0.8 channel within MaxChannelFrame.
func TestWorstEnd08Growth(t *testing.T) {
	wide := incomplete08()
	f := wide.Flow
	f.ReuseOldSpace, f.TunnelChanged, f.CopyConflicts = ptr(int64(math.MaxInt64)), ptr(int64(math.MaxInt64)), ptr(int64(math.MaxInt64))
	f.CopyContent, f.CopyCause, f.AgentCause = ptr(CopyContentIncomplete), ptr("keepalive-octet"), ptr(AgentCauseEngineFactory)
	base := incomplete08()
	base.Flow.ReuseOldSpace, base.Flow.TunnelChanged, base.Flow.CopyConflicts, base.Flow.CopyContent = nil, nil, nil, nil
	grew := len(mustJSON(t, wide)) - len(mustJSON(t, base))
	t.Logf("the six keys at their widest add %d octets", grew)
	if grew > 215 {
		t.Errorf("the six keys add %d octets, above 215", grew)
	}
	if err := in08(t, wide); err != nil {
		t.Errorf("the widest end: %v", err)
	}
	if n := len(mustJSON(t, wide)); n > MaxChannelFrame {
		t.Errorf("the widest end is %d octets, above %d", n, MaxChannelFrame)
	}
}
