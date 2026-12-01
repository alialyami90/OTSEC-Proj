package netdetect

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
)

// Q-9 (C13 0.4 CH-62 §6.3): the detector and the learner take a resync
// record's seq and read nothing else of it. Constructed fixtures on the
// test clock, desk only.

// rsResync makes o a stored 0.4 resync record: a budget row on o's flow
// end, at s seconds after owT0.
func rsResync(t testing.TB, o *netobs.Observation, s int) *netobs.Observation {
	t.Helper()
	o.Schema, o.Kind, o.Protocol = netobs.Identifier04, netobs.KindFlow, "dnp3"
	o.Flow = &netobs.Flow{Phase: "resync", DNP3Resync: &netobs.DNP3Resync{Why: "budget", Cause: "budget",
		Counts: map[string]int64{"gap": 3, "budget": 1}, ScannedOctets: 70000}}
	return dxAt(t, o, owT0.Add(time.Duration(s)*time.Second))
}

// withoutThrough is a checkpoint's JSON with its through set to 0, so two
// checkpoints compare on everything else.
func withoutThrough(t *testing.T, b []byte) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	m["through"] = 0
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestQ9DetectorSkipsResync: with a baseline, a window open and a session
// pending, two resync records, one tied to the pending session and one
// from an unresolved address an hour later, raise nothing, and leave the
// checkpoint as it was but for through: no clock, window, coverage or
// address moves, and the session stays pending, so a resync record that
// takes its flow's tie never stands in for the flow's start (D3's N4).
// Controls: the resync case removed from Detector.Observe; and with it a
// flow test that reads any record but an end as a start.
func TestQ9DetectorSkipsResync(t *testing.T) {
	r := newOwRun(t, accept(t, dxBaseline(t)))
	r.obs(owQuiet(t), 0)
	r.obs(lxObs(t, netobs.KindFlow, "198.51.100.7", "192.0.2.20", 20000), 10) // opens a window
	if err := r.session(owSession(1, 1, lxRelay, owRelay, true, 20, 25)); err != nil {
		t.Fatal(err)
	}
	if len(r.alerts) == 0 {
		t.Fatal("control: the unknown address raised nothing, so no window is open")
	}
	before, err := r.d.Checkpoint(0)
	if err != nil {
		t.Fatal(err)
	}
	r.alerts = nil
	r.obs(rsResync(t, owTied(t, 1, owRelay), 22), 22)
	r.obs(rsResync(t, lxObs(t, netobs.KindFlow, "198.51.100.9", "192.0.2.20", 20000), 3600), 3600)
	if len(r.alerts) != 0 {
		t.Errorf("resync records raised %d alerts: %+v", len(r.alerts), r.alerts)
	}
	if r.d.Through() != r.seq {
		t.Errorf("through %d, want %d: a resync record's seq is taken", r.d.Through(), r.seq)
	}
	after, err := r.d.Checkpoint(0)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(withoutThrough(t, before), withoutThrough(t, after)) {
		t.Errorf("the checkpoint changed:\nbefore %s\nafter  %s", before, after)
	}
}

// TestQ9LearnerSkipsResync: a resync record, untied from an unresolved
// address and tied to a session, changes no draft, period count, held
// start or address, and its seq moves Through. Control: Learner.Observe
// without the resync case, which counts the record and folds its
// addresses (D6's N4).
func TestQ9LearnerSkipsResync(t *testing.T) {
	l, err := NewLearner(lxConfig())
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Observe(1, lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20000)); err != nil {
		t.Fatal(err)
	}
	before, err := l.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	tied := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20000)
	tied.Node.PlatformSession = &netobs.PlatformSession{InvocationID: dxInv, Tie: "connection"}
	for i, o := range []*netobs.Observation{lxObs(t, netobs.KindFlow, "198.51.100.9", "192.0.2.20", 502), tied} {
		if err := l.Observe(uint64(2+i), rsResync(t, o, 30)); err != nil {
			t.Fatal(err)
		}
	}
	if l.Through() != 3 {
		t.Errorf("through %d, want 3", l.Through())
	}
	after, err := l.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(withoutThrough(t, before), withoutThrough(t, after)) {
		t.Errorf("the learner's checkpoint changed:\nbefore %s\nafter  %s", before, after)
	}
}
