package node

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"

	"otsec.local/otsec/contracts/asset"
	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/platform/sensorlink"
)

// Y-2's node-status half (docs/phase4/D4-c13-0.5-proposal.md section 9;
// D6's N2 and D4's N1 on #900): tickSensor copies the PRP lines of the
// latest heartbeat taken in the sensor run into
// SensorStatus.FlowCountsUnreliable. The runtime's link is the 0.1 link
// until F-027's gate opens, and a 0.1 heartbeat carries no PRP counters,
// so the test gives the intake a 0.2 link, made as the node will make it,
// that has taken a 0.5 hello and heartbeat over a pipe. Constructed
// records, desk only: no sensor produced them. Control: tickSensor
// without the copy, which leaves the field empty.
func TestSensorStatusFlowCountsUnreliable(t *testing.T) {
	z := func() *uint64 { return new(uint64(0)) }
	h := handBeat(1, 100)
	h.FrameStage = &netobs.FrameStage{OverlapTableFull: z()}
	h.Agent.OverlapJoinRefused, h.Agent.OverlapUnjoined, h.Agent.DNP3ResyncOverflow = z(), z(), z()
	h.Counters.PRPTableFull, h.Counters.PRPTagDiffers, h.Counters.PRPUnchecked = new(uint64(3)), new(uint64(4)), new(uint64(5))
	snap, failed := sensorStatusAfter(t, netobs.Identifier05, h)
	s := snap.Sensor
	got := s.FlowCountsUnreliable
	want := []string{"prp_table_full 3:", "prp_tag_differs 4:", "prp_unchecked 5:"}
	if len(got) != len(want) {
		for _, a := range snap.Alarms {
			if a.Code == AlarmSensorFailed {
				t.Logf("%s: %s", a.Code, a.Detail)
			}
		}
		t.Fatalf("status's flow_counts_unreliable %q, want the prefixes %q; status's run %q, heartbeat %+v; sensor failed %v", got, want, s.RunID, s.Heartbeat, failed)
	}
	for i, w := range want {
		if !strings.HasPrefix(got[i], w) {
			t.Fatalf("status's flow_counts_unreliable %q, want the prefixes %q", got, want)
		}
	}
}

// sensorStatusAfter starts a node, gives its intake a 0.2 link, made as
// the node will make it, that has taken a hello stamped schema and the
// heartbeat h over a pipe, and runs tickSensor: what status then shows,
// and whether the sensor's part failed.
func sensorStatusAfter(t *testing.T, schema string, h *netobs.Heartbeat) (StatusFile, bool) {
	t.Helper()
	g := newRetentionRig(t)
	r, st := g.start()
	defer r.Close()
	old := r.sensor.Load()
	l, err := sensorlink.New(sensorlink.Config{NodeID: r.cfg.NodeID, SensorID: sensorID, EvidenceClass: asset.Simulated, OutageHours: 1,
		ObservationQuota: 64 << 20, Stream: old.stream},
		sensorlink.Options{Assets: r.cfg.AssetRecords(), Store: liveAppender{r, old.stream}, Monotonic: r.opt.Mono, Received: r.received,
			Now: func() time.Time { return time.Now().UTC() }, Cursor: &memCursor{}, Pins: &memPinStore{m: map[uint64]string{}},
			Raise: func(string, string) {}, Owed: func(context.Context, sensorlink.Owed) error { return nil },
			Timeouts: sensorlink.ConnTimeouts{Hello: 10 * time.Second, Idle: time.Hour}, Hold: sensorlink.HoldConfig{Now: r.opt.Now}})
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	done := make(chan string, 1)
	go func() {
		done <- l.ServeConn(bg, b, sensorlink.Enrolment{SensorID: sensorID, Generation: 2, Began: 1, ConfigDigest: handDigest})
	}()
	defer func() {
		a.Close()
		<-done
	}()
	_ = a.SetDeadline(time.Now().Add(time.Minute))
	send := func(v any) {
		t.Helper()
		bs, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := netobs.WriteFrame(a, bs); err != nil {
			t.Fatal(err)
		}
	}
	ack := func(want string) {
		t.Helper()
		for {
			f, err := netobs.ReadFrame(a)
			if err != nil {
				t.Fatalf("no ack of %s: %v", want, err)
			}
			if m, err := netobs.DecodeFromNode(f); err == nil && m.Ack != nil && m.Ack.Seq == want {
				return
			}
		}
	}
	hello := handHello(2, 5, handRun5, 1, 20, true)
	hello.Schema = schema
	send(hello)
	ack("0")
	_ = a.SetReadDeadline(time.Time{})
	go func() { // the pipe is unbuffered: read whatever the link writes next
		for {
			if _, err := netobs.ReadFrame(a); err != nil {
				return
			}
		}
	}()
	h.Schema = schema
	g.advance(time.Second) // the position is saved a second apart (CH-17)
	send(h)
	// What tickSensor reads: the link has taken the heartbeat.
	for deadline := time.Now().Add(30 * time.Second); l.Stats().Heartbeat == nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the heartbeat was not taken: stats %+v, conn %+v", l.Stats(), l.ConnStats())
		}
	}

	// The intake as startSensor makes it, over this link.
	in := &sensorIntake{link: l, stream: old.stream, refused: map[string]bool{}, quietFrom: r.startMono,
		base: dropCounts{map[string]uint64{}, map[string]uint64{}}, alerts: dropCounts{map[string]uint64{}, map[string]uint64{}},
		obs: dropReport{stream: old.stream, since: g.now()}, alert: dropReport{stream: NetAlertStream(sensorID), since: g.now()}}
	in.obs.written, in.alert.written = in.base, dropCounts{map[string]uint64{}, map[string]uint64{}}
	r.sensor.Store(in)
	sensorStep(t, r) // a step already asked for may have begun before the swap
	sensorStep(t, r)
	return st.Snapshot("x"), r.sensorFailed.Load()
}

// C13 0.6's two first-sight status lines through the node
// (docs/phase4/D4-c13-0.6-proposal.md sections 3.5 and 4; D5's N3 and N6
// on #907): tickSensor copies sensorlink.FirstSightLines of the latest
// heartbeat taken in the sensor run into SensorStatus.FirstSightsDeferred
// and FirstSightEvictions, each a line of its own and neither one of
// flow_counts_unreliable's. The same 0.2 link as above, over a 0.6 hello
// and heartbeat. Constructed records, desk only: no sensor produced them.
// Control: tickSensor without the copy, which leaves both fields empty.
func TestSensorStatusFirstSightLines(t *testing.T) {
	z := func() *uint64 { return new(uint64(0)) }
	h := handBeat(1, 100)
	h.FrameStage = &netobs.FrameStage{OverlapTableFull: z()}
	h.Agent.OverlapJoinRefused, h.Agent.OverlapUnjoined, h.Agent.DNP3ResyncOverflow = z(), z(), z()
	h.Counters.PRPTableFull, h.Counters.PRPTagDiffers, h.Counters.PRPUnchecked = z(), z(), z()
	h.Counters.FirstSightsDeferred, h.Agent.FirstSightEvictions = new(uint64(7)), new(uint64(9))
	snap, failed := sensorStatusAfter(t, netobs.Identifier06, h)
	s := snap.Sensor
	if s == nil || !strings.HasPrefix(s.FirstSightsDeferred, "first_sights_deferred 7:") ||
		!strings.HasPrefix(s.FirstSightEvictions, "first_sight_evictions 9:") || len(s.FlowCountsUnreliable) != 0 {
		t.Fatalf("status's sensor %+v; sensor failed %v", s, failed)
	}
}
