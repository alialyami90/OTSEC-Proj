package node

import (
	"encoding/json"
	"slices"
	"testing"

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
)

// C13 0.8 CH-81's ring-off leg through the node's readers of an
// observation's citation (J-24, J-48; P4-4-C13-08-CODE, D5's legs). The
// channel reads only the 0.1 record today, so no sensor can send a record
// with citation_none; the record is stored by hand with the node stopped,
// as a sensor at 0.8 would have had it stored, and read by the node's own
// detector. Desk only: no sensor wrote it and no device was contacted.

// ringOffOf is the stored observation doc as the flow of a sensor with the
// ring off: the first sight's frames and capture removed, its citation
// replaced by citation_none no-ring, at 0.8, as sequence seq at the later
// flow's times.
func ringOffOf(t *testing.T, doc []byte, seq string) []byte {
	t.Helper()
	var top map[string]json.RawMessage
	if err := json.Unmarshal(doc, &top); err != nil {
		t.Fatal(err)
	}
	var node map[string]json.RawMessage
	if err := json.Unmarshal(top["node"], &node); err != nil {
		t.Fatal(err)
	}
	delete(node, "stored_capture")
	nb, err := json.Marshal(node)
	if err != nil {
		t.Fatal(err)
	}
	delete(top, "citation")
	delete(top, "frames")
	top["node"] = nb
	top["first_sight"] = json.RawMessage(`false`)
	top["citation_none"] = json.RawMessage(`"no-ring"`)
	top["schema"] = json.RawMessage(`"` + netobs.Identifier08 + `"`)
	top["seq"] = json.RawMessage(`"` + seq + `"`)
	top["first_utc"] = json.RawMessage(`"2026-11-07T10:20:00.000001Z"`)
	top["last_utc"] = json.RawMessage(`"2026-11-07T10:20:00.120001Z"`)
	b, err := json.Marshal(top)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestRingOffThroughNodeReaders: a first sight's frames are indexed; a
// stored observation of a sensor with the ring off (citation_none, no
// citation) is then taken by the detector, which raises its alerts with
// every flow uncited and so no capture and no frames_missing (CH-81); and at
// the next start the frame index is rebuilt over the stream that now holds
// it, with the first sight's frame in the index and no refusal. The legs
// run through frameIndex.note (the detector's consumer), alertRecord and
// rebuildFrameIndex. Controls: alertRecord building a capture whatever the
// cites (the alerts of the ring-off flow carry a capture the contract
// refuses, so they are not stored and the alert count fails); and
// frameIndex.note reading o.Citation.Frames (the unit leg,
// TestFrameIndexNoteUncited, panics). Not a control: rebuildFrameIndex
// reading o.Citation.Frames, which this test cannot fail, because the read
// follows a check that the record has a stored capture and only a first
// sight has one (C13 section 5), and a first sight never carries
// citation_none; the accessor there is defence in depth, and this leg shows
// the rebuild passes over a ring-off record in the stream.
func TestRingOffThroughNodeReaders(t *testing.T) {
	c, dir := holdConfig(t)
	r, _, _ := start(t, c, dir)
	f1 := frameData(1)
	if err := serveSensor(r, sensorChannel(t, spoofFlow(1, f1, ""))); err != nil {
		t.Fatal(err)
	}
	tick(t, r)
	before := len(committedAlerts(t, r))
	obs := NetObservationStream(sensorID)
	got, err := r.Store(obs).Read(bg, obs, 0, 10)
	if err != nil || len(got) != 1 || before != 2 {
		t.Fatalf("%d observations, %d alerts: %v", len(got), before, err)
	}
	e, err := event.Decode(got[0].Event)
	if err != nil {
		t.Fatal(err)
	}
	e.ID.Seq = 0
	e.Netobs = ringOffOf(t, e.Netobs, "2")
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	appendStoredAs(t, c, c5.Record{Stream: obs, Class: c5.ClassNetworkObservation, Event: b}, c5.DocumentInfo{}, nil)

	r, st, _ := start(t, c, dir)
	tick(t, r)
	d := detectorStatus(t, st)
	if !d.Restored || d.Through != 2 || d.Refused != 0 {
		t.Fatalf("status %+v", d)
	}
	alerts := committedAlerts(t, r)
	if len(alerts) <= before {
		t.Fatalf("%d alerts after the ring-off flow, %d before", len(alerts), before)
	}
	for _, a := range alerts[before:] {
		cited := slices.ContainsFunc(a.alert.Cites, func(ct netobs.Cite) bool { return ct.Uncited == "" })
		if len(a.alert.Cites) == 0 || cited || a.alert.Capture != "" || a.alert.FramesMissing != 0 || len(a.frames) != 0 {
			t.Errorf("%s: cites %+v, capture %q, %d missing, %d frames", a.alert.Rule, a.alert.Cites, a.alert.Capture, a.alert.FramesMissing, len(a.frames))
		}
	}
	r.Close()

	// The next start rebuilds the index over the stream with the ring-off
	// record in it.
	r, st, _ = start(t, c, dir)
	defer r.Close()
	if d := detectorStatus(t, st); !d.Restored || d.Through != 2 || d.Refused != 0 || r.detector.index.at[hashOf(f1)] == "" {
		t.Fatalf("status %+v, index %v", d, r.detector.index.at)
	}
}
