package event

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"otsec.local/otsec/contracts/version"
)

// counters07 is the E7-2 fixture: a sensor.counters event stamped 0.7 with
// diff.packets and diff.prp_unchecked, the counter C4 0.7 adds
// (docs/phase4/D4-c13-0.5-proposal.md §2.3, option (A)).
const counters07 = "testdata/valid/health-sensor-counters-07.json"

// E7-2: an earlier reader accepts a 0.7 sensor.counters event, so 0.7
// needs no reader floor for it (C13 0.5 §2.3, "Earlier readers"). This
// test was committed with the fixture before the 0.7 code and run in CI on
// the C4 0.6 code of main at e63c6095; the run is recorded in the pull
// request that moves C4 to 0.7. It stays as a regression.
func TestCounters07OldReader(t *testing.T) {
	b, err := os.ReadFile(counters07)
	if err != nil {
		t.Fatal(err)
	}
	e, err := Decode(b)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if err := e.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if e.Schema != "otsec.event/0.7" || e.Health.Details["diff.prp_unchecked"] != "3" || e.Health.Details["diff.packets"] == "" {
		t.Fatalf("fixture changed: %s %v", e.Schema, e.Health.Details)
	}
}

// load07 is the E7-2 fixture as a Go value.
func load07(t *testing.T) *Event {
	t.Helper()
	return load(t, counters07)
}

// E7-1 (C4-0.7-1): diff.prp_unchecked is accepted on sensor.counters
// stamped 0.7, as a decimal difference up to 2^64 - 1 with no leading
// zero, and refused at 0.6 and below. A total is refused. It is not a
// capture loss, so capture_loss does not name it.
func TestCounters07PRPUnchecked(t *testing.T) {
	if err := load07(t).Validate(); err != nil {
		t.Fatalf("0.7 with diff.prp_unchecked: %v", err)
	}
	for _, ok := range []string{"0", "1", "18446744073709551615"} {
		e := load07(t)
		e.Health.Details["diff.prp_unchecked"] = ok
		if err := e.Validate(); err != nil {
			t.Errorf("diff.prp_unchecked %q at 0.7: %v", ok, err)
		}
	}
	for _, bad := range []string{"18446744073709551616", "01", "-1", "+1", "", "1.0", " 1"} {
		e := load07(t)
		e.Health.Details["diff.prp_unchecked"] = bad
		if got := Codes(e.Validate()); !slices.Equal(got, []Code{CodeEnum}) {
			t.Errorf("diff.prp_unchecked %q at 0.7: %v, want [enum]", bad, got)
		}
	}
	for _, k := range []string{"prp_unchecked", "total.prp_unchecked"} {
		e := load07(t)
		e.Health.Details[k] = "3"
		if got := Codes(e.Validate()); !slices.Equal(got, []Code{CodeForbidden}) {
			t.Errorf("%s at 0.7: %v, want [forbidden]", k, got)
		}
	}
	// Not a capture loss: a rise needs no capture_loss, and one naming it
	// is refused.
	e := load07(t)
	e.Health.Details[DetailCaptureLoss] = "prp_unchecked"
	if got := Codes(e.Validate()); !slices.Equal(got, []Code{CodeEnum}) {
		t.Errorf("capture_loss naming prp_unchecked: %v, want [enum]", got)
	}
	// Refused at 0.6 and below, as a detail the event's minor does not
	// define.
	for _, schema := range []string{"otsec.event/0.4", "otsec.event/0.5", "otsec.event/0.6"} {
		e := load07(t)
		e.Schema = schema
		err := e.Validate()
		want := "not a detail of sensor.counters in " + schema
		if !slices.Equal(Codes(err), []Code{CodeEnum}) || !strings.Contains(err.Error(), want) {
			t.Errorf("diff.prp_unchecked at %s: %v, want enum %q", schema, err, want)
		}
	}
}

// E6-5's contract part, moved to 0.7 (C13 0.5 §2.3): every event this
// code builds is stamped 0.7, and this reader reads 0.7 strictly and a
// later minor forward. Replaces TestIdentifier06.
func TestIdentifier07(t *testing.T) {
	if Identifier != "otsec.event/0.7" || self.Minor != 7 {
		t.Fatalf("Identifier %s, self minor %d", Identifier, self.Minor)
	}
	if v, err := version.Parse(Identifier); err != nil || v != self {
		t.Fatalf("Identifier %s is not self %s: %v", Identifier, self, err)
	}
	e := load07(t)
	e.Schema = selfMinor()
	e.Health.Details["note"] = "x"
	if !slices.Contains(Codes(e.Validate()), CodeEnum) {
		t.Errorf("an unknown detail at %s: accepted", selfMinor())
	}
	e.Schema = laterMinor()
	if err := e.Validate(); err != nil {
		t.Errorf("an unknown detail at %s: %v", laterMinor(), err)
	}
	// Decode reads 0.7 strictly: an unknown top-level field is refused at
	// 0.7 and passed over one minor later.
	b, err := os.ReadFile(counters07)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["added_later"] = "x"
	for schema, want := range map[string]Code{selfMinor(): CodeDecode, laterMinor(): ""} {
		m["schema"] = schema
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Decode(raw)
		if got := Codes(err); (want == "" && err != nil) || (want != "" && !slices.Contains(got, want)) {
			t.Errorf("Decode at %s with an unknown field: %v, want %q", schema, err, want)
		}
	}
}
