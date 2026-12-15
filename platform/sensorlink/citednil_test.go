package sensorlink

import (
	"testing"

	"otsec.local/otsec/contracts/netobs"
)

// TestFirstSightCaptureUncited (C13 0.8 CH-81): a first sight's capture is
// built through the nil-safe accessor. An observation with no citation but
// frames is refused with an error, never a panic, and the link counts it as
// refused (link.go, observe); one with its citation builds as before.
// Control: the builder reading o.Citation.Frames, which dereferences nil
// (the test panics). Constructed record, desk only.
func TestFirstSightCaptureUncited(t *testing.T) {
	o := firstSight(1, "192.0.2.10", "192.0.2.20", "")
	if c, err := firstSightCapture(o); err != nil || c == nil {
		t.Fatalf("the cited first sight: %v", err)
	}
	o.Citation, o.CitationNone = nil, "no-ring"
	if c, err := firstSightCapture(o); err == nil || c != nil {
		t.Fatalf("a first sight with frames and no citation built a capture: %v", err)
	}
}
