package netdetect

import (
	"bytes"
	"testing"

	"otsec.local/otsec/contracts/netobs"
)

// X-4's D4 half in the detector (C13 0.7 §1.2, brief P4-4-C13-07-CODE;
// moved to 0.8 by C13 0.8 §1.2, brief P4-4-C13-08-CODE): the learner and
// the detector write otsec.netcheckpoint/0.8, and each restores from a 0.7
// or a 0.6 checkpoint, in either key order, its next checkpoint this code's
// 0.8 one. The node's half (no alarm on the older checkpoint, CH-35's
// bridge on a 0.8 one read by an older node) is D5's. Control: a writer
// kept at 0.7, under which the prefix check fails. Constructed fixtures,
// desk only.
func TestX4CheckpointsWritten07(t *testing.T) {
	const prefix = `{"schema":"otsec.netcheckpoint/0.8"`
	older := []string{netobs.CheckpointIdentifier07, netobs.CheckpointIdentifier06}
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
	for _, old := range older {
		ordered, sorted := lxRestamp(t, cp, old)
		for name, doc := range map[string][]byte{"ordered": ordered, "sorted": sorted} {
			r, err := RestoreLearner(lxConfig(), doc)
			if err != nil {
				t.Fatalf("the learner from a %s checkpoint, %s: %v", old, name, err)
			}
			if again := checkpoint(t, r); !bytes.Equal(again, cp) {
				t.Errorf("the learner from a %s checkpoint, %s: the next checkpoint is not this code's\n got %s\nwant %s", old, name, again, cp)
			}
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
	for _, old := range older {
		ordered, sorted := dxRestamp(t, cp, old, nil)
		for name, doc := range map[string][]byte{"ordered": ordered, "sorted": sorted} {
			r, err := RestoreDetector(cfg, doc, nil, 6)
			if err != nil {
				t.Fatalf("the detector from a %s checkpoint, %s: %v", old, name, err)
			}
			if again := must(r.Checkpoint(0)); !bytes.Equal(again, cp) {
				t.Errorf("the detector from a %s checkpoint, %s: the next checkpoint is not this code's\n got %s\nwant %s", old, name, again, cp)
			}
		}
	}
}
