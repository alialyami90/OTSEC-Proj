package event

import (
	"os"
	"testing"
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
