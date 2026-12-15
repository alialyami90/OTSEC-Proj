package node

import (
	"testing"

	"otsec.local/otsec/contracts/netobs"
)

// C13 0.8 CH-81 in the node's readers (P4-4-C13-08-CODE, D5's legs): an
// observation can carry citation_none and no citation, so no reader of the
// node takes o.Citation by field. Constructed records, desk only: no sensor
// produced them and no device was contacted.

// TestFrameIndexNoteUncited: a stored first sight with no citation adds
// nothing to the frame index and does not panic; one with a citation adds
// each cited frame. Control: the reader taking o.Citation.Frames, which
// dereferences nil (the test panics).
func TestFrameIndexNoteUncited(t *testing.T) {
	var x frameIndex
	x.note(&netobs.Observation{CitationNone: "no-ring", Node: &netobs.Node{StoredCapture: "ab"}})
	if len(x.at) != 0 || len(x.order) != 0 {
		t.Fatalf("an uncited observation indexed %v", x.at)
	}
	o := spoofFlow(1, frameData(1), "")
	o.Node = &netobs.Node{StoredCapture: "ab"}
	x.note(o)
	if got := x.at[hashOf(frameData(1))]; got != "sha256:ab" || len(x.order) != 1 {
		t.Fatalf("the cited frame is indexed as %q, order %v", got, x.order)
	}
}

// TestAlertRecordUncitedNoCapture: an alert with every flow uncited is
// stored with no capture and no frames_missing, and one with a cited flow
// beside an uncited one has a capture of the cited frame (CH-81). Control:
// alertRecord building a capture whatever the cites, under which the
// every-flow-uncited alert carries a capture the contract refuses as
// conflict, and the record is not made.
func TestAlertRecordUncitedNoCapture(t *testing.T) {
	c, dir := holdConfig(t)
	r, _, _ := start(t, c, dir)
	defer r.Close()
	f1 := frameData(1)
	if err := serveSensor(r, sensorChannel(t, spoofFlow(1, f1, ""))); err != nil {
		t.Fatal(err)
	}
	tick(t, r)
	got := committedAlerts(t, r)
	if len(got) != 2 || len(got[0].alert.Cites) != 1 {
		t.Fatalf("%d alerts, want the 2 the flow raised, each citing one flow", len(got))
	}
	stream := NetAlertStream(sensorID)
	cited := got[0].alert.Cites[0]

	all := *got[0].alert
	all.Schema = netobs.Identifier08
	all.Cites = []netobs.Cite{{Uncited: "no-ring"}, {Uncited: "evicted"}}
	all.Capture, all.FramesMissing = "", 0
	rec, err := r.alertRecord(bg, r.detector, stream, &all)
	if err != nil || rec.Capture != nil || all.Capture != "" || all.FramesMissing != 0 {
		t.Fatalf("every flow uncited: capture %v (alert's %q), %d missing, %v", rec.Capture, all.Capture, all.FramesMissing, err)
	}

	mixed := *got[0].alert
	mixed.Schema = netobs.Identifier08
	mixed.Cites = []netobs.Cite{{Uncited: "no-ring"}, cited}
	mixed.Capture, mixed.FramesMissing = "", 0
	rec, err = r.alertRecord(bg, r.detector, stream, &mixed)
	if err != nil || rec.Capture == nil || mixed.Capture != rec.Capture.SHA256 || mixed.FramesMissing != 0 {
		t.Fatalf("one flow cited: capture %v (alert's %q), %d missing, %v", rec.Capture, mixed.Capture, mixed.FramesMissing, err)
	}
}
