package netdetect

import (
	"bytes"
	"testing"

	"otsec.local/otsec/contracts/netobs"
)

// X-4's D4 half in the detector (C13 0.7 §1.2, brief P4-4-C13-07-CODE):
// the learner and the detector write otsec.netcheckpoint/0.7, and each
// restores from a 0.6 checkpoint, in either key order, its next checkpoint
// this code's 0.7 one. The node's half (no alarm on the 0.6 checkpoint,
// CH-35's bridge on a 0.7 one read by a 0.6 node) is D5's. Control: a
// writer kept at 0.6, under which the prefix check fails. Constructed
// fixtures, desk only.
func TestX4CheckpointsWritten07(t *testing.T) {
	const prefix = `{"schema":"otsec.netcheckpoint/0.7"`
	l := mustV(NewLearner(lxConfig()))
	for i, o := range lxStream(t, 20) {
		if err := l.Observe(uint64(i+1), o); err != nil {
			t.Fatal(err)
		}
	}
	cp := checkpoint(t, l)
	if !bytes.HasPrefix(cp, []byte(prefix)) {
		t.Fatalf("the learner checkpoint: %.60s", cp)
	}
	ordered, sorted := lxRestamp(t, cp, netobs.CheckpointIdentifier06)
	for name, doc := range map[string][]byte{"ordered": ordered, "sorted": sorted} {
		r, err := RestoreLearner(lxConfig(), doc)
		if err != nil {
			t.Fatalf("the learner from a 0.6 checkpoint, %s: %v", name, err)
		}
		if again := checkpoint(t, r); !bytes.Equal(again, cp) {
			t.Errorf("the learner from a 0.6 checkpoint, %s: the next checkpoint is not this code's\n got %s\nwant %s", name, again, cp)
		}
	}

	base := dxBaseline(t)
	d := dxDetector(t, base)
	for i, o := range dxStream(t, 6) {
		if _, err := d.Observe(dxID(uint64(i+1)), o); err != nil {
			t.Fatal(err)
		}
	}
	cp = must(d.Checkpoint(0))
	if !bytes.HasPrefix(cp, []byte(prefix)) {
		t.Fatalf("the detector checkpoint: %.60s", cp)
	}
	cfg := DetectorConfig{SensorID: lxSensor, NodeID: dxNode, Stream: dxStreamName, NodeAddresses: dxNodeAddrs, NodeMACs: dxNodeMACs, NodeVLANs: dxNodeVLANs, Baseline: base,
		Params: netobs.BaselineParams{TieGraceS: netobs.DefaultTieGraceS, CoalesceWindowS: 60}, Exclusions: dxExclusions, Endpoints: dxEndpoints}
	ordered, sorted = dxRestamp(t, cp, netobs.CheckpointIdentifier06, nil)
	for name, doc := range map[string][]byte{"ordered": ordered, "sorted": sorted} {
		r, err := RestoreDetector(cfg, doc, nil, 6)
		if err != nil {
			t.Fatalf("the detector from a 0.6 checkpoint, %s: %v", name, err)
		}
		if again := must(r.Checkpoint(0)); !bytes.Equal(again, cp) {
			t.Errorf("the detector from a 0.6 checkpoint, %s: the next checkpoint is not this code's\n got %s\nwant %s", name, again, cp)
		}
	}
}
