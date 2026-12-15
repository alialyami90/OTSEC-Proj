package netdetect

import (
	"bytes"
	"slices"
	"testing"

	"otsec.local/otsec/contracts/netobs"
)

// C13 0.8's readers in the detector and the learner (CH-81, CH-86; brief
// P4-4-C13-08-CODE). Constructed fixtures, desk only.

// An observation of an engine line that named no frame (citation_none) is
// judged as any other: the rules it raises are the same, each alert's flow
// is uncited with the sensor's cause, and the alert has no capture and is
// stamped 0.8. The same observation with a citation gives a cited alert
// stamped as before. Control: a cite() that dereferences the citation
// panics on the first.
func TestUncitedObservationAlerts(t *testing.T) {
	base := dxBaseline(t)
	o := lxObs(t, netobs.KindFlow, "192.0.2.20", "192.0.2.10", 20000) // a new client polls the outstation
	cited, err := dxDetector(t, base).Observe(dxID(1), o)
	if err != nil || len(cited) != 1 || cited[0].Rule != netobs.RuleUnknownPair {
		t.Fatalf("control: the cited observation: %v, %v", cited, err)
	}
	if len(cited[0].Cites) != 1 || cited[0].Cites[0].CaptureID == "" || cited[0].Cites[0].Uncited != "" || cited[0].Schema != netobs.Identifier {
		t.Errorf("control: the cited alert's flow %+v, schema %s", cited[0].Cites, cited[0].Schema)
	}

	u := lxObs(t, netobs.KindFlow, "192.0.2.20", "192.0.2.10", 20000)
	u.Schema, u.Citation, u.CitationNone = netobs.Identifier08, nil, "no-ring"
	if err := u.ValidateStored(); err != nil {
		t.Fatalf("the fixture: %v", err)
	}
	alerts, err := dxDetector(t, base).Observe(dxID(1), u)
	if err != nil || len(alerts) != 1 || alerts[0].Rule != netobs.RuleUnknownPair {
		t.Fatalf("the uncited observation: %v, %v", alerts, err)
	}
	a := alerts[0]
	if len(a.Cites) != 1 || a.Cites[0].Uncited != "no-ring" || a.Cites[0].CaptureID != "" || len(a.Cites[0].Frames) != 0 {
		t.Errorf("the alert's flow %+v, want uncited no-ring", a.Cites)
	}
	if a.Schema != netobs.Identifier08 || a.Capture != "" {
		t.Errorf("the alert is stamped %s with capture %q, want %s and none", a.Schema, a.Capture, netobs.Identifier08)
	}
	if err := a.Validate(); err != nil {
		t.Errorf("the alert: %v", err)
	}
	if _, err := a.Health(); err != nil {
		t.Errorf("the alert's health body: %v", err)
	}
}

// A frame with VID 4095 (outer, and the coverage's vlans_seen) at 0.8 is
// folded: the learner's draft holds it in addresses[].vlans, validates as
// otsec.netbaseline/0.2, and the learner checkpoint round-trips and
// restores to the same next checkpoint. Control: the draft stamped 0.1,
// which refuses it as range.
func TestLearnerFoldsVID4095(t *testing.T) {
	l := mustV(NewLearner(lxConfig()))
	o := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20000)
	o.Schema, o.L2.VLAN, o.Coverage.VLANsSeen = netobs.Identifier08, ptr(4095), []int{10, 4095}
	if err := o.ValidateStored(); err != nil {
		t.Fatalf("the fixture: %v", err)
	}
	if err := l.Observe(1, o); err != nil {
		t.Fatal(err)
	}
	draft, err := l.Draft()
	if err != nil {
		t.Fatalf("the draft with VID 4095: %v", err)
	}
	b, err := netobs.DecodeBaseline(draft)
	if err != nil {
		t.Fatalf("the draft: %v", err)
	}
	if b.Schema != netobs.BaselineIdentifier || b.Schema != "otsec.netbaseline/0.2" {
		t.Fatalf("the draft's schema is %s", b.Schema)
	}
	seen := false
	for _, a := range b.Addresses {
		seen = seen || slices.Contains(a.VLANs, 4095)
	}
	if !seen {
		t.Errorf("no address of the draft holds VID 4095: %+v", b.Addresses)
	}
	b.Schema = "otsec.netbaseline/0.1"
	if _, err := b.Encode(); err == nil {
		t.Error("a 0.1 baseline with VID 4095 was encoded")
	}
	cp := checkpoint(t, l)
	r, err := RestoreLearner(lxConfig(), cp)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if again := checkpoint(t, r); !bytes.Equal(again, cp) {
		t.Errorf("the restored learner's checkpoint differs\n got %s\nwant %s", again, cp)
	}
}
