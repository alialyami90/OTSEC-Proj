package sensorlink

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
)

// C13 0.7's node side in sensorlink (docs/phase4/D4-c13-0.7-proposal.md
// CH-75 sections 5.1 and 5.4, section 9's X-30; P4-4-C13-07-CODE, D5's
// legs): the sensor's to_device_digest is taken out at intake, before the
// stored check and the marshal, and kept in memory only, in a HeldRecord
// field with no JSON form. Constructed 0.7 records, desk only: no sensor
// produced them and no device was contacted.

// digest07 is a to_device_digest: SHA-256 of zero octets, the digest of
// an entry that carried no to-device payload (CH-72 section 2.1).
const digest07 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// at07 stamps a hello 0.7.
func at07(h *netobs.SensorHello) *netobs.SensorHello {
	h.Schema = netobs.Identifier07
	return h
}

// content07 makes o a 0.7 TCP fin end that a frame-stage record joined:
// the 0.3 counts with to_device_overlap_octets, and the four keys of
// CH-72 with the digest present beside complete.
func content07(o *netobs.Observation) *netobs.Observation {
	o.Schema = netobs.Identifier07
	o.Flow.Phase, o.Flow.End, o.Flow.SynOnly = "end", "fin", ptr(false)
	end03(o)
	o.Flow.ToDeviceDigest, o.Flow.ToDeviceContent = ptr(digest07), ptr("complete")
	o.Flow.ToDeviceConflicts, o.Flow.StageEntry = ptr(int64(0)), ptr(int64(1))
	return o
}

// noDigest fails t if b holds the digest's key or its hex.
func noDigest(t *testing.T, what string, b []byte) {
	t.Helper()
	if bytes.Contains(b, []byte("to_device_digest")) || bytes.Contains(b, []byte(digest07)) {
		t.Fatalf("%s holds the digest: %s", what, b)
	}
}

// TestX30DigestStrippedAtIntake, X-30 (CH-75 sections 5.1 and 5.4): a 0.7
// channel TCP end with a digest, through Serve, is stored without the
// digest, with its other three content keys as sent, and is not refused:
// the count refuseStored adds to stays 0. ValidateStored and DecodeStored
// refuse the stored body with the digest put back, as form. Control, run
// as a pushed commit that CI fails: observe unchanged (no strip), under
// which ValidateStored refuses the end, refuseStored counts it, and
// nothing is stored.
func TestX30DigestStrippedAtIntake(t *testing.T) {
	r := newRig(t, nil)
	p := r.accepted(at07(hello02()))
	p.send(content07(obs02(1)))
	p.taken()
	p.end()
	if st := r.l.Stats(); st.Refused[RefusedStored] != 0 || sumCounts(st.Refused)+sumCounts(st.Dropped) != 0 {
		t.Fatalf("the 0.7 end was refused or dropped: %v, %v", st.Refused, st.Dropped)
	}
	got := stored(t, r.s)
	if len(got) != 1 {
		t.Fatalf("%d stored records, want the end", len(got))
	}
	noDigest(t, "the stored event", got[0].Event)
	var e event.Event
	if err := json.Unmarshal(got[0].Event, &e); err != nil {
		t.Fatal(err)
	}
	o, err := netobs.DecodeStored(e.Netobs)
	if err != nil {
		t.Fatalf("the stored end does not decode: %v", err)
	}
	if f := o.Flow; o.Schema != netobs.Identifier07 || f.ToDeviceDigest != nil || f.ToDeviceContent == nil || *f.ToDeviceContent != "complete" ||
		f.ToDeviceConflicts == nil || *f.ToDeviceConflicts != 0 || f.StageEntry == nil || *f.StageEntry != 1 {
		t.Fatalf("the stored end: schema %s, flow %+v", o.Schema, f)
	}

	// The stored form refuses the digest: ValidateStored is the self-check
	// that the strip ran.
	o.Flow.ToDeviceDigest = ptr(digest07)
	if err := o.ValidateStored(); !slices.Equal(netobs.Codes(err), []netobs.Code{netobs.CodeForm}) {
		t.Fatalf("ValidateStored on a stored end with the digest: %v, want form", err)
	}
	back, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := netobs.DecodeStored(back); !slices.Contains(netobs.Codes(err), netobs.CodeForm) {
		t.Fatalf("DecodeStored on a stored end with the digest: %v, want form", err)
	}
}

// TestDigestHeldInMemoryOnly (CH-75 section 5.1): the node's own flow
// held, its 0.7 end with a digest is held too. The held record in memory
// keeps the digest beside its body, and the body and the hold's saved
// form (HoldConfig.Save's RunRecord, as JSON) hold none. Controls: the
// field given a JSON key, under which the saved form holds the digest;
// observe unchanged (no strip), under which the end is refused and never
// held.
func TestDigestHeldInMemoryOnly(t *testing.T) {
	r, hs := holdRig02(t)
	if err := r.l.Dispatch(bg, HoldRun{RequestID: "req-1", AssetID: relay, Endpoint: endpoint, L4: "tcp"}); err != nil {
		t.Fatal(err)
	}
	p := r.accepted(at07(live02()))
	start := nodeFlow02(1)
	start.Schema = netobs.Identifier07
	p.send(start)
	fin := content07(nodeFlow02(2))
	fin.IP.Sport = start.IP.Sport // the start's flow
	p.send(fin)
	p.taken()
	if st := r.l.Stats(); sumCounts(st.Refused)+sumCounts(st.Dropped) != 0 {
		t.Fatalf("a 0.7 frame was refused or dropped: %v, %v", st.Refused, st.Dropped)
	}
	rec := hs.last()
	if rec.State != HoldHolding || len(rec.Flows) != 1 || len(rec.Flows[0].Records) != 2 {
		t.Fatalf("the start and the end not held as one flow: %+v", rec)
	}
	saved, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	noDigest(t, "the hold's saved form", saved)
	r.l.cmu.Lock()
	mem := r.l.hold.runs["req-1"].rec.Flows[0].Records[1]
	r.l.cmu.Unlock()
	noDigest(t, "the held body", mem.Observation)
	if mem.ToDeviceDigest == nil || *mem.ToDeviceDigest != digest07 {
		t.Fatalf("the held end's digest in memory: %v, want %s", mem.ToDeviceDigest, digest07)
	}
	p.end()
}
