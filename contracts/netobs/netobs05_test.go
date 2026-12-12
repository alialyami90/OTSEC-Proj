package netobs

import (
	"testing"
)

// C13 0.5 (docs/phase4/D4-c13-0.5-proposal.md, approved in D4-146 item
// 2.2): Y-1 as D4 unit tests.

// fxHeartbeat05 is a 0.5 heartbeat: 0.4's, with CH-63's counter.
func fxHeartbeat05() *Heartbeat {
	h := fxHeartbeat04()
	h.Schema = Identifier05
	h.Counters.PRPUnchecked = ptr(uint64(0))
	return h
}

// Y-1 (CH-63, §1.2): counters.prp_unchecked is required in a 0.5
// heartbeat, refused as missing when absent and as form when null, and
// accepted at 0 and above. Control: a decoder that accepts it absent at
// 0.5 (new05 skipping the required check).
func TestY1PRPUncheckedRequiredAt05(t *testing.T) {
	for _, v := range []uint64{0, 1, 18446744073709551615} {
		h := fxHeartbeat05()
		h.Counters.PRPUnchecked = ptr(v)
		if _, err := DecodeFromSensorIn(mustJSON(t, h), Identifier05); err != nil {
			t.Errorf("a 0.5 heartbeat with prp_unchecked %d: %v", v, err)
		}
	}
	b := encodeWith(t, fxHeartbeat05(), func(m map[string]any) { delete(m["counters"].(map[string]any), "prp_unchecked") })
	if _, err := DecodeFromSensorIn(b, Identifier05); !refusedAt(err, CodeMissing, "counters.prp_unchecked") {
		t.Errorf("a 0.5 heartbeat without counters.prp_unchecked: %v, want missing", err)
	}
	b = encodeWith(t, fxHeartbeat05(), func(m map[string]any) { m["counters"].(map[string]any)["prp_unchecked"] = nil })
	if _, err := DecodeFromSensorIn(b, Identifier05); !refusedAt(err, CodeForm, "counters.prp_unchecked") {
		t.Errorf("a 0.5 heartbeat with counters.prp_unchecked null: %v, want form", err)
	}
}

// Y-1 (§1.2): counters.prp_unchecked in a heartbeat stamped 0.2, 0.3 or
// 0.4 is refused as decode by its key's presence, whatever its value: a
// real value, 0 and null at the key; "" and [] fail as decode by their
// type. The same heartbeat without the key is accepted. The 0.1 channel
// (DecodeChannel) refuses it too, with 0 and null (D3's N1 on #900).
// Controls: a key check by Go value, which accepts 0 below 0.5; a check
// gated on the 0.2 channel or later, which accepts it on the 0.1 channel.
func TestY1PRPUncheckedRefusedBelow05(t *testing.T) {
	for schema, fx := range map[string]func() *Heartbeat{
		Identifier02: fxHeartbeat02, Identifier03: fxHeartbeat03, Identifier04: fxHeartbeat04,
	} {
		if _, err := DecodeFromSensorIn(mustJSON(t, fx()), schema); err != nil {
			t.Fatalf("control: the %s heartbeat: %v", schema, err)
		}
		for _, v := range []any{5, 0, nil, "", []any{}} {
			b := encodeWith(t, fx(), func(m map[string]any) { m["counters"].(map[string]any)["prp_unchecked"] = v })
			_, err := DecodeFromSensorIn(b, schema)
			ok := hasCode(err, CodeDecode)
			if _, typed := v.(int); typed || v == nil {
				ok = refusedAt(err, CodeDecode, "counters.prp_unchecked")
			}
			if !ok {
				t.Errorf("a %s heartbeat with counters.prp_unchecked %#v: %v, want decode", schema, v, err)
			}
		}
	}
	if _, err := DecodeChannel(mustJSON(t, fxHeartbeat())); err != nil {
		t.Fatalf("control: the 0.1 heartbeat: %v", err)
	}
	for _, v := range []any{0, nil} {
		b := encodeWith(t, fxHeartbeat(), func(m map[string]any) { m["counters"].(map[string]any)["prp_unchecked"] = v })
		if _, err := DecodeChannel(b); !refusedAt(err, CodeDecode, "counters.prp_unchecked") {
			t.Errorf("a 0.1 heartbeat with counters.prp_unchecked %#v: %v, want decode", v, err)
		}
	}
}

// Y-1 (CH-63): prp_unchecked is a run total, so Follows refuses a fall
// within a run, and accepts it held or risen. Control: Follows without
// prp_unchecked in its list.
func TestY1PRPUncheckedFollows(t *testing.T) {
	for _, tc := range []struct {
		prev, next uint64
		fall       bool
	}{{5, 5, false}, {5, 6, false}, {5, 4, true}, {1, 0, true}} {
		prev, next := fxHeartbeat05(), fxHeartbeat05()
		next.Seq = "45"
		prev.Counters.PRPUnchecked, next.Counters.PRPUnchecked = ptr(tc.prev), ptr(tc.next)
		err := next.Follows(prev)
		if tc.fall != refusedAt(err, CodeOrder, "counters.prp_unchecked") || (!tc.fall && err != nil) {
			t.Errorf("prp_unchecked from %d to %d: %v, want a refusal %v", tc.prev, tc.next, err, tc.fall)
		}
	}
	// A new run starts afresh.
	prev, next := fxHeartbeat05(), fxHeartbeat05()
	prev.Counters.PRPUnchecked, next.Counters.PRPUnchecked = ptr(uint64(9)), ptr(uint64(0))
	next.RunID = "1c2d3e4f-5a6b-4c7d-8e9f-0a1b2c3d4e5f"
	if err := next.Follows(prev); err != nil {
		t.Errorf("a new run at 0: %v", err)
	}
}
