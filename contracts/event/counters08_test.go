package event

import (
	"os"
	"testing"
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
