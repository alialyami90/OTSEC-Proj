package netobs

import (
	"fmt"
	"math"
	"testing"

	"otsec.local/otsec/contracts/event"
)

// The legs the five reviews of #952 asked for (D7's B1, D3's B1, B2 and N1
// to N3, D5's N1 and N2, D6's B2, N1): constructed fixtures, desk only,
// each with the control that must fail it.

// J-46's alert leg (CH-86): an alert whose coverage lists the VID 4095 is
// stamped 0.8, since an alert refuses the 4095 as range below it. A sender
// that puts one frame tagged 4095 on the tap would otherwise make every
// later alert of the run unreadable. Control: the stamp left at the
// lowest minor that carries the alert's other fields, which fails here.
func TestJ46AlertStamp4095(t *testing.T) {
	k := fxDetectorCheckpoint()
	w := k.Windows[0]
	before := w.Alert(k, nil)
	w.Coverage.VLANsSeen = []int{10, 4095}
	got := w.Alert(k, nil)
	got.Capture = fmt.Sprintf("%064x", 0)
	if before.Schema == Identifier08 {
		t.Fatalf("control: the window without 4095 is already stamped %s", before.Schema)
	}
	if got.Schema != Identifier08 {
		t.Errorf("a window whose coverage lists VID 4095 stamped %s, want %s", got.Schema, Identifier08)
	}
	if err := got.Validate(); err != nil {
		t.Errorf("that alert: %v", err)
	}
	if h, err := got.Health(); err != nil {
		t.Errorf("its health body: %v", err)
	} else if back, err := AlertFromHealth(h); err != nil || back.Schema != Identifier08 {
		t.Errorf("read back: %v", err)
	}
	// The same alert stamped below 0.8 is refused as range: what the stamp
	// prevents.
	for _, schema := range []string{Identifier, Identifier02, Identifier03, Identifier04, Identifier05, Identifier06, Identifier07} {
		old := got
		old.Schema = schema
		if err := old.Validate(); !refusedAt(err, CodeRange, "coverage.vlans_seen[1]") {
			t.Errorf("the alert stamped %s: %v, want range at coverage.vlans_seen[1]", schema, err)
		}
	}
	// The checkpoint that holds the window reads and writes at 0.8.
	k.Windows[0].Coverage.VLANsSeen = []int{10, 4095}
	b, err := k.Encode()
	if err != nil {
		t.Fatalf("a 0.8 checkpoint whose window lists VID 4095: %v", err)
	}
	if _, err := DecodeDetectorCheckpoint(b); err != nil {
		t.Errorf("read back: %v", err)
	}
	// The endpoint message names the bound of the checkpoint's minor.
	k = fxDetectorCheckpoint()
	k.Endpoints[0].VLANs = []int{4096}
	if err := k.Validate(); !refusedAt(err, CodeOrder, "0 to 4095") {
		t.Errorf("an endpoint VLAN of 4096 in a 0.8 checkpoint: %v, want a message naming 0 to 4095", err)
	}
	k.Schema = CheckpointIdentifier07
	k.Endpoints[0].VLANs = []int{4095}
	if err := k.Validate(); !refusedAt(err, CodeOrder, "0 to 4094") {
		t.Errorf("an endpoint VLAN of 4095 in a 0.7 checkpoint: %v, want a message naming 0 to 4094", err)
	}
}

// J-41's null leg (CH-81, D3's B2, D6's B2): a stored citation of null is
// refused as form at every minor, on its own and beside a citation_none,
// and so is one on the 0.1 channel and the 0.2 to 0.8 channel. It is
// neither a citation nor a citation_none, and is never read as absent.
// Control: the null check removed.
func TestJ41CitationNull(t *testing.T) {
	null := func(m map[string]any) { m["citation"] = nil }
	for _, schema := range channelIdentifiers {
		if _, err := DecodeStored(encodeWith(t, sweepStored(sweepFlow(schema)), null)); !refusedAt(err, CodeForm, "citation") {
			t.Errorf("a stored %s record with citation null: %v, want form", schema, err)
		}
		if _, err := DecodeFromSensorIn(encodeWith(t, sweepFlow(schema), null), schema); !refusedAt(err, CodeForm, "citation") {
			t.Errorf("a %s channel record with citation null: %v, want form", schema, err)
		}
	}
	if _, err := DecodeChannel(encodeWith(t, fxFunction(), null)); !refusedAt(err, CodeForm, "citation") {
		t.Errorf("a 0.1 channel record with citation null: %v, want form", err)
	}
	// Beside a valid citation_none the record is still refused, and its
	// first refusal is the null.
	beside := encodeWith(t, sweepStored(sweepCitationNone(Identifier08)), null)
	_, err := DecodeStored(beside)
	if !refusedAt(err, CodeForm, "citation") {
		t.Errorf("a stored 0.8 record with citation null beside citation_none: %v, want form", err)
	}
	if codes := Codes(err); len(codes) == 0 || codes[0] != CodeForm {
		t.Errorf("its first refusal is %v, want form", codes)
	}
	// A record with neither key stays a missing, not a null.
	neither := sweepFlow(Identifier08)
	neither.Citation = nil
	if _, err := DecodeStored(mustJSON(t, sweepStored(neither))); !refusedAt(err, CodeMissing, "citation") {
		t.Errorf("a stored 0.8 record with neither key: %v, want missing", err)
	}
}

// J-43's string leg (CH-83, D3's N1): a flow_counts entry's copy_content or
// copy_cause is present by its key, so "" is a value. An empty copy_content
// is form; an empty copy_cause is form beside copy_content incomplete and
// conflict beside compared. Control: the key test on the two strings
// removed, which reads each "" as absent.
func TestJ43FlowCountEmptyStrings(t *testing.T) {
	entry := func(content, cause string) *Heartbeat {
		h := fxHeartbeat08()
		e := fxFlowCount("192.0.2.10", 51234, j44Start)
		e.CopyContent, e.CopyCause = content, cause
		h.FlowCounts = []FlowCount{e}
		return h
	}
	set := func(key, v string) func(m map[string]any) {
		return func(m map[string]any) {
			m["flow_counts"].([]any)[0].(map[string]any)[key] = v
		}
	}
	if err := in08(t, entry(CopyContentIncomplete, "keepalive-octet")); err != nil {
		t.Fatalf("control: an incomplete entry with its cause: %v", err)
	}
	for _, tc := range []struct {
		name string
		h    *Heartbeat
		key  string
		code Code
	}{
		{"copy_content empty", entry(CopyContentCompared, ""), "copy_content", CodeForm},
		{"copy_cause empty beside compared", entry(CopyContentCompared, ""), "copy_cause", CodeConflict},
		{"copy_cause empty beside incomplete", entry(CopyContentIncomplete, "keepalive-octet"), "copy_cause", CodeForm},
	} {
		_, err := DecodeFromSensorIn(encodeWith(t, tc.h, set(tc.key, "")), Identifier08)
		if !refusedAt(err, tc.code, "flow_counts[0]."+tc.key) {
			t.Errorf("%s: %v, want %s at flow_counts[0].%s", tc.name, err, tc.code, tc.key)
		}
	}
}

// J-48's empty leg (CH-81, D3's N2, D6's N1): uncited.<i> is present by its
// key, in an alert's detail and in a checkpoint window's cite. Below 0.8 it
// is refused as decode, an empty value included; at 0.8 an empty value is
// form. Control: the key test removed, which reads each "" as absent.
func TestJ48UncitedEmpty(t *testing.T) {
	h, err := j48Uncited("no-ring").Health()
	if err != nil {
		t.Fatal(err)
	}
	h.Details["uncited.1"] = ""
	if _, err := AlertFromHealth(h); !refusedAt(err, CodeForm, "uncited.1") {
		t.Errorf("a 0.8 health body with uncited.1 empty: %v, want form", err)
	}
	for _, schema := range []string{Identifier, Identifier02, Identifier03, Identifier04, Identifier05, Identifier06, Identifier07} {
		h.Details["schema"] = schema
		if _, err := AlertFromHealth(h); !refusedAt(err, CodeDecode, "uncited.1") {
			t.Errorf("a %s health body with uncited.1 empty: %v, want decode", schema, err)
		}
	}
	// A checkpoint window's cite: the key beside a valid cite.
	b, err := fxDetectorCheckpoint().Encode()
	if err != nil {
		t.Fatal(err)
	}
	const key = "windows[0].cites[0].uncited"
	for _, v := range []any{"", nil} {
		at08 := docEdit(t, b, func(d map[string]any) {
			d["windows"].([]any)[0].(map[string]any)["cites"].([]any)[0].(map[string]any)["uncited"] = v
		})
		if _, err := DecodeDetectorCheckpoint(at08); !refusedAt(err, CodeForm, key) {
			t.Errorf("a 0.8 checkpoint with a cite whose uncited is %#v: %v, want form at %s", v, err, key)
		}
		at07 := docEdit(t, b, func(d map[string]any) {
			d["schema"] = CheckpointIdentifier07
			d["windows"].([]any)[0].(map[string]any)["cites"].([]any)[0].(map[string]any)["uncited"] = v
		})
		if _, err := DecodeDetectorCheckpoint(at07); !refusedAt(err, CodeDecode, key) {
			t.Errorf("a 0.7 checkpoint with a cite whose uncited is %#v: %v, want decode at %s", v, err, key)
		}
	}
}

// The flow-high record's required keys (CH-85 (5), D5's N1, D3's N3): an
// absent through reads as 0, the side on which the node uses the table, so
// through, next_order and entries must be present, and a null anywhere is
// form. Control: the key and null checks removed.
func TestFlowHighRequiredKeys(t *testing.T) {
	b, err := fxFlowHigh(2).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeFlowHighCheckpoint(b); err != nil {
		t.Fatalf("control: the record as written: %v", err)
	}
	for _, key := range []string{"through", "next_order", "entries"} {
		out := docEdit(t, b, func(d map[string]any) { delete(d, key) })
		if _, err := DecodeFlowHighCheckpoint(out); !refusedAt(err, CodeMissing, key) {
			t.Errorf("a record with %s left out: %v, want missing", key, err)
		}
		out = docEdit(t, b, func(d map[string]any) { d[key] = nil })
		if _, err := DecodeFlowHighCheckpoint(out); !refusedAt(err, CodeForm, key) {
			t.Errorf("a record with %s null: %v, want form", key, err)
		}
	}
	out := docEdit(t, b, func(d map[string]any) { d["entries"].([]any)[0].(map[string]any)["src_port"] = nil })
	if _, err := DecodeFlowHighCheckpoint(out); !refusedAt(err, CodeForm, "entries[0].src_port") {
		t.Errorf("an entry with src_port null: %v, want form", err)
	}
	// An empty table is the key with [], accepted.
	empty, err := (&FlowHighCheckpoint{Schema: CheckpointIdentifier, Half: HalfFlowHigh, SensorID: fxSensor}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeFlowHighCheckpoint(empty); err != nil {
		t.Errorf("an empty table: %v", err)
	}
}

// worstEnd08 sets f, a worst TCP end, to 0.8's six keys at their widest:
// three counts at 2^63 - 1, copy_content, and with incomplete the longest
// copy_cause and an agent_cause.
func worstEnd08(f *Flow, incomplete bool) {
	f.ReuseOldSpace, f.TunnelChanged, f.CopyConflicts = ptr(int64(math.MaxInt64)), ptr(int64(math.MaxInt64)), ptr(int64(math.MaxInt64))
	f.CopyContent, f.CopyCause, f.AgentCause = ptr(CopyContentCompared), nil, nil
	if incomplete {
		f.CopyContent, f.CopyCause, f.AgentCause = ptr(CopyContentIncomplete), ptr("keepalive-octet"), ptr(AgentCauseEngineFactory)
	}
}

// A stored 0.8 TCP end with the six new keys at their widest fits C4's
// MaxNetobsBytes, and its event with the largest capture and a cursor fits
// the smallest record cap (D5's N2 on #952). The worst 0.7 end of X-28,
// restamped, with 0.8's keys added; desk, a count, not a store write.
func TestWorstStoredEnd08Fits(t *testing.T) {
	var flow *Observation
	for _, o := range worstObservations(t) {
		if o.Kind == KindFlow {
			flow = o
		}
	}
	worstBody, worstRecord := 0, 0
	for _, inc := range []bool{false, true} {
		o := *flow
		fl := *flow.Flow
		o.Flow = &fl
		o.Schema, o.MadeUTC = Identifier08, "2026-11-07T10:00:01.123456789Z"
		worstChannel02(&o)
		o.Coverage = worstCoverage07(t)
		worstEnd03(o.Flow, inc)
		worstEnd07(o.Flow, inc)
		before := len(mustJSON(t, worstStored(&o)))
		worstEnd08(o.Flow, inc)
		s := worstStored(&o)
		fl2 := *s.Flow
		fl2.ToDeviceDigest = nil // taken out at intake (CH-75)
		s.Flow = &fl2
		if !inc {
			s.Node.SentMatch = SentMismatch
		}
		s.Node.Late, s.Node.Backlog, s.Node.Skewed, s.Node.Lost = true, true, true, worstSpans()
		if err := s.ValidateStored(); err != nil {
			t.Fatalf("incomplete %v: the worst stored 0.8 end: %v", inc, err)
		}
		body := mustJSON(t, s)
		e := &event.Event{
			Schema: event.Identifier, ID: event.EventID{NodeID: worstNode, Stream: worstStrm, Seq: ^uint64(0)},
			Origin: event.OriginPlatform, Kind: event.KindNetworkObservation,
			Source:   event.Source{Asset: &event.AssetRef{ID: fxAsset, Binding: event.Binding{Method: "observed-address", Confidence: "inferred"}}, OriginAuth: "platform"},
			Received: event.Received{UTC: "2026-11-07T10:00:01.123456789Z", ResolutionNS: 1, Clock: event.Clock{Sync: "synchronized", Source: worstToken("c")[:32]}},
			Netobs:   body,
		}
		if _, err := ObservationFromEvent(e); err != nil {
			t.Fatalf("incomplete %v: the worst stored 0.8 end as an event: %v", inc, err)
		}
		t.Logf("incomplete %v: the six keys add about %d octets to the stored 0.7 end (%d)", inc, len(body)-before, before)
		worstBody = max(worstBody, len(body))
		worstRecord = max(worstRecord, len(mustJSON(t, e))+MaxCaptureBytes+maxLinkCursorBytes)
	}
	if worstBody > event.MaxNetobsBytes {
		t.Errorf("worst 0.8 stored end %d bytes, above MaxNetobsBytes %d", worstBody, event.MaxNetobsBytes)
	}
	if worstRecord > minRecordBytes {
		t.Errorf("worst 0.8 record %d bytes, above %d", worstRecord, minRecordBytes)
	}
	t.Logf("worst 0.8 stored end %d bytes (MaxNetobsBytes %d); worst record with a %d-byte cursor %d bytes (cap %d)",
		worstBody, event.MaxNetobsBytes, maxLinkCursorBytes, worstRecord, minRecordBytes)
}
