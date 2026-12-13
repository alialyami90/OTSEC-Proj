package event

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"otsec.local/otsec/contracts/version"
)

// counters08 is the E8-2 fixture: a sensor.counters event stamped 0.8 with
// diff.packets and diff.first_sights_deferred, the counter C4 0.8 adds
// (docs/phase4/D4-c13-0.6-proposal.md §5, option (A)).
const counters08 = "testdata/valid/health-sensor-counters-08.json"

// E8-2: an earlier reader accepts a 0.8 sensor.counters event, so 0.8
// needs no reader floor for it (C13 0.6 §5, "Earlier readers"). This test
// was committed with the fixture before the 0.8 code and run in CI on the
// C4 0.7 code of main at 9713ce7a; the run is recorded in the pull request
// that moves C4 to 0.8. It stays as a regression.
func TestCounters08OldReader(t *testing.T) {
	b, err := os.ReadFile(counters08)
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
	if e.Schema != "otsec.event/0.8" || e.Health.Details["diff.first_sights_deferred"] != "5" || e.Health.Details["diff.packets"] == "" {
		t.Fatalf("fixture changed: %s %v", e.Schema, e.Health.Details)
	}
}

// load08 is the E8-2 fixture as a Go value.
func load08(t *testing.T) *Event {
	t.Helper()
	return load(t, counters08)
}

// E8-1 (C4-0.8-1): diff.first_sights_deferred is accepted on
// sensor.counters stamped 0.8, as a decimal difference up to 2^64 - 1 with
// no leading zero, and refused at 0.7 and below. A total is refused. It is
// not a capture loss, so capture_loss does not name it. Control: the name
// added to SensorCounters07, which accepts it at 0.7.
func TestCounters08FirstSightsDeferred(t *testing.T) {
	if err := load08(t).Validate(); err != nil {
		t.Fatalf("0.8 with diff.first_sights_deferred: %v", err)
	}
	for _, ok := range []string{"0", "1", "18446744073709551615"} {
		e := load08(t)
		e.Health.Details["diff.first_sights_deferred"] = ok
		if err := e.Validate(); err != nil {
			t.Errorf("diff.first_sights_deferred %q at 0.8: %v", ok, err)
		}
	}
	for _, bad := range []string{"18446744073709551616", "01", "-1", "+1", "", "1.0", " 1"} {
		e := load08(t)
		e.Health.Details["diff.first_sights_deferred"] = bad
		if got := Codes(e.Validate()); !slices.Equal(got, []Code{CodeEnum}) {
			t.Errorf("diff.first_sights_deferred %q at 0.8: %v, want [enum]", bad, got)
		}
	}
	for _, k := range []string{"first_sights_deferred", "total.first_sights_deferred"} {
		e := load08(t)
		e.Health.Details[k] = "3"
		if got := Codes(e.Validate()); !slices.Equal(got, []Code{CodeForbidden}) {
			t.Errorf("%s at 0.8: %v, want [forbidden]", k, got)
		}
	}
	// Not a capture loss: a rise needs no capture_loss, and one naming it
	// is refused.
	e := load08(t)
	e.Health.Details[DetailCaptureLoss] = "first_sights_deferred"
	if got := Codes(e.Validate()); !slices.Equal(got, []Code{CodeEnum}) {
		t.Errorf("capture_loss naming first_sights_deferred: %v, want [enum]", got)
	}
	// Refused at 0.7 and below, as a detail the event's minor does not
	// define.
	for _, schema := range []string{"otsec.event/0.4", "otsec.event/0.5", "otsec.event/0.6", "otsec.event/0.7"} {
		e := load08(t)
		e.Schema = schema
		err := e.Validate()
		want := "not a detail of sensor.counters in " + schema
		if !slices.Equal(Codes(err), []Code{CodeEnum}) || !strings.Contains(err.Error(), want) {
			t.Errorf("diff.first_sights_deferred at %s: %v, want enum %q", schema, err, want)
		}
	}
	// diff.prp_unchecked (0.7) is still accepted at 0.8 beside it.
	e = load08(t)
	e.Health.Details["diff.prp_unchecked"] = "2"
	if err := e.Validate(); err != nil {
		t.Errorf("diff.prp_unchecked beside diff.first_sights_deferred at 0.8: %v", err)
	}
}

// E6-5's contract part, moved to 0.8 (C13 0.6 §5): every event this code
// builds is stamped 0.8, and this reader reads 0.8 strictly and a later
// minor forward. Replaces TestIdentifier07.
func TestIdentifier08(t *testing.T) {
	if Identifier != "otsec.event/0.8" || self.Minor != 8 {
		t.Fatalf("Identifier %s, self minor %d", Identifier, self.Minor)
	}
	if v, err := version.Parse(Identifier); err != nil || v != self {
		t.Fatalf("Identifier %s is not self %s: %v", Identifier, self, err)
	}
	e := load08(t)
	e.Schema = selfMinor()
	e.Health.Details["note"] = "x"
	if !slices.Contains(Codes(e.Validate()), CodeEnum) {
		t.Errorf("an unknown detail at %s: accepted", selfMinor())
	}
	e.Schema = laterMinor()
	if err := e.Validate(); err != nil {
		t.Errorf("an unknown detail at %s: %v", laterMinor(), err)
	}
	// Decode reads 0.8 strictly: an unknown top-level field is refused at
	// 0.8 and passed over one minor later.
	b, err := os.ReadFile(counters08)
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
