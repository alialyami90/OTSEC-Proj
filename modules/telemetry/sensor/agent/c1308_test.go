package agent

import (
	"encoding/json"
	"testing"

	"otsec.local/otsec/contracts/netobs"
)

// C13 0.8's contract half moves netobs's self to 0.8 and the agent stays
// at 0.7 (D4-161 item 3, C13 0.8 §1.4): its heartbeat's stamp and its
// check are pinned to netobs.Identifier07 until the agent PR that writes
// 0.8's counters and CH-84's start check. So no build writes 0.8 without
// that check. Control: HeartbeatSchema set to netobs.SelfIdentifier(),
// under which the heartbeat is stamped 0.8 and lacks every 0.8 counter.
func TestHeartbeatStaysAt07(t *testing.T) {
	if HeartbeatSchema != netobs.Identifier07 || HeartbeatSchema == netobs.SelfIdentifier() {
		t.Fatalf("HeartbeatSchema %s, SelfIdentifier %s", HeartbeatSchema, netobs.SelfIdentifier())
	}
	r := newRun(t)
	takeAll(t, r, batchOf(0, true)...)
	h, b := heartbeat(t, r, 1, CheckOK)
	if h.Schema != netobs.Identifier07 {
		t.Errorf("the heartbeat is stamped %s, want %s", h.Schema, netobs.Identifier07)
	}
	if _, err := netobs.DecodeFromSensorIn(b, netobs.Identifier07); err != nil {
		t.Errorf("a 0.7 connection refuses the heartbeat: %v", err)
	}
	if _, err := netobs.DecodeFromSensorIn(b, netobs.SelfIdentifier()); err == nil {
		t.Errorf("a connection at %s accepted a heartbeat stamped %s", netobs.SelfIdentifier(), h.Schema)
	}
	if h.Agent.CiteCountDiffers != nil || h.Agent.CountsMissing != nil || h.Agent.EngineLinesUnlisted != nil || h.FlowCounts != nil {
		t.Errorf("the heartbeat carries a 0.8 key: %+v", h.Agent)
	}
	if err := newRun(t).CheckStart(); err != nil {
		t.Errorf("CheckStart: %v", err)
	}
	enc, err := encodeHeartbeat(h)
	if err != nil || string(enc) != string(b) {
		t.Errorf("encodeHeartbeat: %v", err)
	}
}

// A frame with VID 4095, outer and inner, which pipe 3 allows: the agent
// writes it as read, and the node refuses it as range at 0.7 and accepts it
// at 0.8 (C13 0.8 CH-86; TestL2VID4095Refused holds the 0.7 refusal).
func TestL2VID4095At08(t *testing.T) {
	o, _ := l2Form(t, 0x88b8, []uint16{4095, 4095})
	o = envelope(o)
	o.Schema = netobs.Identifier08
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := netobs.DecodeFromSensorIn(b, netobs.Identifier08); err != nil {
		t.Errorf("the 0.8 node's verdict on VID 4095: %v", err)
	}
	if o.Citation == nil || len(o.Citation.Frames) != 1 {
		t.Errorf("the observation's citation: %+v", o.Citation)
	}
}
