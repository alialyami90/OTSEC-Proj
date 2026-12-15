package node

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/contracts/syslog"
	"otsec.local/otsec/platform/sensorlink"
	"otsec.local/otsec/platform/sensorlink/sensorlinktest"
)

// Constructed C13 records, desk only: no sensor produced them and no device
// was contacted. Addresses are TEST-NET-2 (198.51.100.0/24), which no
// asset holds, so every observation is unresolved.
const sensorRun = "0b9e4c6d-1a2f-4e3b-8c7d-5f6a7b8c9d0e"

func sensorFlow(seq int, sensor string) *netobs.Observation {
	p := func(v int) *int { return &v }
	return &netobs.Observation{
		Schema: netobs.Identifier, Type: netobs.TypeObservation, SensorID: sensor, RunID: sensorRun, Seq: strconv.Itoa(seq),
		Kind: netobs.KindFlow, FirstUTC: "2026-11-07T10:00:00.000001Z", LastUTC: "2026-11-07T10:00:00.120001Z", ResolutionNS: 1000,
		L2:        netobs.L2{SrcMAC: "02:00:00:00:00:01", DstMAC: "02:00:00:00:00:02", VLAN: p(10), EtherType: "0x0800"},
		IP:        &netobs.IP{Src: "198.51.100.1", Dst: "198.51.100.2", L4: "tcp", Sport: p(51234), Dport: p(20000)},
		Direction: netobs.DirectionClientServer, Protocol: "dnp3",
		Citation: &netobs.Citation{CaptureID: "ring:" + sensorRun + ":3", FramesTotal: 1, Frames: []netobs.CitedFrame{
			{N: 17, CapturedLen: 74, WireLen: 74, SHA256: "5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"}}},
		Coverage: netobs.Coverage{
			SensorVersion: "0.1.0", Engine: netobs.Engine{Name: "test-engine", Version: "1"},
			Interfaces: []netobs.Interface{{Name: "eth1", Attachment: "span", LAN: "single"}},
			PRP:        netobs.PRP{LANsSeen: []string{}}, HSR: netobs.HSRNotDecoded,
			VLANsSeen: []int{10}, UntaggedSeen: true, Decodes: []string{"dnp3"}, Degraded: []string{},
			Settings: netobs.Settings{SAReplyTimeoutMS: netobs.DefaultSAReplyTimeoutMS, MaxPendingDNP3: netobs.DefaultMaxPendingDNP3, FlowIdleS: netobs.DefaultFlowIdleS},
			SinceUTC: "2026-11-07T08:00:00.000000Z",
		},
		Flow: &netobs.Flow{Phase: "start", Packets: 3, Bytes: 222},
	}
}

// serveLinkKey is the link key of every sensor connection a test of this
// package serves: one lab-files key, made once. The directory is removed
// once the key is read, since the signer is then held in memory (D6's N5
// on #828; TestServeLinkKeyLeavesNoDir).
var serveLinkKey = sync.OnceValues(func() (*sensorlink.LinkKey, error) {
	dir, err := os.MkdirTemp("", "otsec-node-linkkey-")
	if err != nil {
		return nil, err
	}
	serveLinkKeyDir = dir
	defer os.RemoveAll(dir)
	return makeLinkKey(dir, "site-a-node1")
})

// serveLinkKeyDir is the directory serveLinkKey made.
var serveLinkKeyDir string

// TestServeLinkKeyLeavesNoDir (D6's N5 on #828): the helper's key is
// loaded, and its temporary directory is gone. Control: the directory not
// removed.
func TestServeLinkKeyLeavesNoDir(t *testing.T) {
	k, err := serveLinkKey()
	if err != nil || k.Pin() == "" {
		t.Fatalf("the key: %v", err)
	}
	if _, err := os.Stat(serveLinkKeyDir); serveLinkKeyDir == "" || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the key's directory %q: %v", serveLinkKeyDir, err)
	}
}

// sensorEnd dials the configured sensor through a real loopback handshake
// (sensorlinktest; D3's B4 and N-a on #809), with ServeSensor as the
// dialer's serve function. It returns the sensor's end of the connection
// and the channel that carries ServeSensor's result. It calls no t method,
// so a test's goroutine may call it.
func sensorEnd(r *Runtime) (net.Conn, <-chan error, error) {
	k, err := serveLinkKey()
	if err != nil {
		return nil, nil, err
	}
	return sensorlinktest.Dial(bg, k, r.sensorID(), r.ServeSensor)
}

// serveSensor serves rd's bytes as one connection of the configured
// sensor, which closes at rd's end, and returns ServeSensor's result.
func serveSensor(r *Runtime, rd io.Reader) error {
	c, done, err := sensorEnd(r)
	if err != nil {
		return err
	}
	go func() {
		_, _ = io.Copy(c, rd)
		_ = c.Close()
	}()
	return <-done
}

// sensorChannel frames records as the sensor writes them.
func sensorChannel(t *testing.T, recs ...any) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	for _, r := range recs {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := netobs.WriteFrame(&buf, b); err != nil {
			t.Fatal(err)
		}
	}
	return &buf
}

// dropEvents are the intake.drop-counted events on platform/health.
func dropEvents(t *testing.T, r *Runtime) (out []map[string]string) {
	t.Helper()
	got, err := r.Store(HealthStream).Read(bg, HealthStream, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range got {
		var e struct {
			Health *event.Health `json:"health"`
		}
		if json.Unmarshal(st.Event, &e) == nil && e.Health != nil && e.Health.Type == event.HealthDropCounted {
			out = append(out, e.Health.Details)
		}
	}
	return out
}

// The sensor's intake in the runtime (P4-4-B5 deliverable 2). Unresolved
// observations over the budget, which starts empty, are dropped and
// counted by reason and in the unresolved bucket, and a record from
// another sensor is refused, counted and alarmed once. The counts are
// written as an intake.drop-counted event at once, then at most once every
// SensorDropReportEvery and only when they changed, and at a clean stop; a restart shows
// the same counts, and the same since (D5-c5-0.9.md section 4). Desk only.
func TestSensorDropCounts(t *testing.T) {
	g := newRetentionRig(t)
	r, st := g.start()
	serve := func(recs ...any) {
		t.Helper()
		if err := serveSensor(r, sensorChannel(t, recs...)); err != nil {
			t.Fatal(err)
		}
	}
	seq := 0
	flows := func(n int) (out []any) {
		for range n {
			seq++
			out = append(out, sensorFlow(seq, sensorID))
		}
		return out
	}
	serve(flows(2)...)
	seq++
	serve(sensorFlow(seq, "11111111-2222-4333-8444-555555555555")) // another sensor's
	tick(t, r)
	s := st.Snapshot("x").Sensor
	if s == nil || s.Dropped[sensorlink.DropUnresolvedBudget] != 2 || s.DroppedByAsset[netobs.AssetUnresolved] != 2 ||
		s.Refused[sensorlink.RefusedSensorID] != 1 || s.Connected {
		t.Fatalf("status %+v", s)
	}
	since := s.DropsSince
	if n := alarms(st, AlarmSensorRecordRefused); n != 1 {
		t.Fatalf("%d refused alarms", n)
	}
	ev := dropEvents(t, r)
	if len(ev) != 1 || ev[0]["count"] != "2" || ev[0]["reason."+sensorlink.DropUnresolvedBudget] != "2" ||
		ev[0]["asset."+netobs.AssetUnresolved] != "2" || ev[0]["stream"] != string(NetObservationStream(sensorID)) {
		t.Fatalf("events %v", ev)
	}

	// More drops: not written again within the interval, then written.
	serve(flows(3)...)
	g.advance(SensorDropReportEvery - time.Second)
	tick(t, r)
	if ev := dropEvents(t, r); len(ev) != 1 {
		t.Fatalf("written again within the interval: %v", ev)
	}
	g.advance(time.Second)
	tick(t, r)
	if ev := dropEvents(t, r); len(ev) != 2 || ev[1]["count"] != "5" {
		t.Fatalf("after the interval: %v", ev)
	}
	tick(t, r) // unchanged: nothing written
	seq++
	serve(sensorFlow(seq, "11111111-2222-4333-8444-555555555555"))
	tick(t, r)
	if n := alarms(st, AlarmSensorRecordRefused); n != 1 || len(dropEvents(t, r)) != 2 {
		t.Fatalf("%d refused alarms, %d events", n, len(dropEvents(t, r)))
	}

	// A clean stop writes what changed since, and a start reads it back.
	// The interval has refilled the budget by some records, so flows are
	// sent until two more drop.
	dropped := func() uint64 { return r.sensor.Load().link.Stats().Dropped[sensorlink.DropUnresolvedBudget] }
	for i := 0; dropped() < 7; i++ {
		if i == 1000 {
			t.Fatalf("only %d dropped in all", dropped())
		}
		serve(flows(4)...)
	}
	want := dropped() // all since this start, with nothing restored
	r.Close()
	r, st = g.start()
	defer r.Close()
	if ev := dropEvents(t, r); len(ev) != 3 || ev[2]["count"] != strconv.FormatUint(want, 10) {
		t.Fatalf("at the stop, want %d: %v", want, ev)
	}
	s = st.Snapshot("x").Sensor
	if s.Dropped[sensorlink.DropUnresolvedBudget] != want || s.DroppedByAsset[netobs.AssetUnresolved] != want || !s.DropsSince.Equal(since) || s.Committed != 0 {
		t.Fatalf("after the restart: %+v, want %d, since %s", s, want, since)
	}
}

// The worst intake.drop-counted event: many enrolled assets and the
// unresolved bucket all dropping, under every reason. The event names
// SensorDropDetailAssets assets, the most dropped first, and sums the rest
// in asset.other, so the asset details sum to count; a restored
// asset.other is summed again, never listed twice. With every value at its
// widest the event renders in under three quarters of a default target's
// octets (D4-72, D4's low row on #568). Desk only.
func TestSensorDropEventFits(t *testing.T) {
	const enrolled = 4 * SensorDropDetailAssets
	d := dropCounts{map[string]uint64{}, map[string]uint64{}}
	for _, r := range []string{sensorlink.DropUnresolvedBudget, sensorlink.DropClassFull, sensorlink.DropRecordCap, sensorlink.DropStore} {
		d.reason[r] = 1000
	}
	d.asset[netobs.AssetUnresolved] = 5
	for i := range enrolled {
		d.asset[fmt.Sprintf("00000000-0000-4000-8000-%012d", i)] = uint64(i + 1)
	}
	d.asset[sensorDropOther] = 7 // as a restart restores it
	sum := func(det map[string]string) (n uint64, assets int) {
		for k, v := range det {
			if strings.HasPrefix(k, "asset.") {
				x, err := strconv.ParseUint(v, 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				n += x
				assets++
			}
		}
		return n, assets
	}
	var all uint64
	for _, v := range d.asset {
		all += v
	}
	stream := NetObservationStream(sensorID)
	det := dropDetails(stream, time.Date(2026, 11, 1, 0, 0, 0, 123456789, time.UTC), d)
	if n, k := sum(det); n != all || k != SensorDropDetailAssets+1 {
		t.Fatalf("asset details sum to %d in %d details, want %d in %d: %v", n, k, all, SensorDropDetailAssets+1, det)
	}
	for i := enrolled - SensorDropDetailAssets; i < enrolled; i++ { // the most dropped are named
		if id := fmt.Sprintf("00000000-0000-4000-8000-%012d", i); det["asset."+id] == "" {
			t.Fatalf("%s not named: %v", id, det)
		}
	}
	if det["asset."+sensorDropOther] == "" || det["asset."+netobs.AssetUnresolved] != "" {
		t.Fatalf("asset.other or the unresolved bucket: %v", det)
	}

	// Every value at its widest, and the longest node ID.
	for k := range det {
		if k != "stream" && k != "class" && k != "since" {
			det[k] = strconv.FormatUint(math.MaxUint64, 10)
		}
	}
	e := &event.Event{Schema: event.Identifier, ID: event.EventID{NodeID: event.NodeID(strings.Repeat("n", 63)), Stream: event.Stream(HealthStream), Seq: math.MaxUint64 >> 1},
		Origin: event.OriginPlatform, Kind: event.KindHealth, Source: event.Source{OriginAuth: event.AuthPlatform},
		Received: event.Received{UTC: "2026-11-01T00:00:00.000000001Z", ResolutionNS: 1, Clock: event.Clock{Sync: event.SyncSynchronized, Source: "ntp"}},
		Health:   &event.Health{Type: event.HealthDropCounted, Details: det}}
	tg, err := syslog.ParseTarget([]byte(`{"schema": "otsec.syslog/0.1", "name": "central", "host": "collector.example", "port": 6514,
		"transport": "tls", "format": "rfc5424", "framing": "octet-counting", "class": "best-effort", "replay_seconds": 3600, "max_message_octets": 2048,
		"tls": {"server_name": "collector.example", "trust_anchor_ref": "ca"}}`))
	if err != nil {
		t.Fatal(err)
	}
	msg, out, err := syslog.Render(e, tg)
	if err != nil || out.SummaryDropped || len(msg) > syslog.DefaultMaxOctets*3/4 {
		t.Fatalf("%d octets (limit %d), %+v, %v: %s", len(msg), syslog.DefaultMaxOctets*3/4, out, err, msg)
	}
	t.Logf("worst case: %d octets", len(msg))
}

// The alert class's intake.drop-counted event at its worst case (D1 on
// B3): eight pairs of the longest rule name and a 36-character asset ID,
// other, both reasons, and every count at its widest, with the
// longest node ID, render within a default Syslog target's 2048 octets,
// and within three quarters of it as the observation event does.
func TestSensorAlertDropEventFits(t *testing.T) {
	d := dropCounts{map[string]uint64{sensorlink.DropClassFull: math.MaxUint64, sensorlink.DropRecordCap: math.MaxUint64}, map[string]uint64{}}
	var longest netobs.Rule
	for _, r := range netobs.Rules {
		if len(r) > len(longest) {
			longest = r
		}
	}
	for i := range SensorDropDetailAssets + 2 {
		d.asset[string(longest)+"."+fmt.Sprintf("ffffffff-ffff-4fff-bfff-%012d", i)] = math.MaxUint64 - uint64(i)
	}
	det := alertDropDetails(NetAlertStream(strings.Repeat("f", 36)), time.Date(2026, 11, 1, 0, 0, 0, 123456789, time.UTC), d)
	for k := range det {
		if k != "stream" && k != "class" && k != "since" {
			det[k] = strconv.FormatUint(math.MaxUint64, 10)
		}
	}
	if n := len(det); n != 4+2+SensorDropDetailAssets+1 {
		t.Fatalf("%d details: %v", n, det)
	}
	e := &event.Event{Schema: event.Identifier, ID: event.EventID{NodeID: event.NodeID(strings.Repeat("n", 63)), Stream: event.Stream(HealthStream), Seq: math.MaxUint64 >> 1},
		Origin: event.OriginPlatform, Kind: event.KindHealth, Source: event.Source{OriginAuth: event.AuthPlatform},
		Received: event.Received{UTC: "2026-11-01T00:00:00.000000001Z", ResolutionNS: 1, Clock: event.Clock{Sync: event.SyncSynchronized, Source: "ntp"}},
		Health:   &event.Health{Type: event.HealthDropCounted, Details: det}}
	tg, err := syslog.ParseTarget([]byte(`{"schema": "otsec.syslog/0.1", "name": "central", "host": "collector.example", "port": 6514,
		"transport": "tls", "format": "rfc5424", "framing": "octet-counting", "class": "best-effort", "replay_seconds": 3600, "max_message_octets": 2048,
		"tls": {"server_name": "collector.example", "trust_anchor_ref": "ca"}}`))
	if err != nil {
		t.Fatal(err)
	}
	msg, out, err := syslog.Render(e, tg)
	if err != nil || out.SummaryDropped || len(msg) > syslog.DefaultMaxOctets*3/4 {
		t.Fatalf("%d octets (limit %d), %+v, %v: %s", len(msg), syslog.DefaultMaxOctets*3/4, out, err, msg)
	}
	t.Logf("worst case: %d octets", len(msg))
}

// D6's B8 on #597 and D1's ruling: more than SensorDropDetailAssets
// (rule, asset) pairs, every rule's on the enrolled relay as a spoofed
// source could land them, plus decoys to unresolved addresses, written at
// a tick and kept across a clean stop and start. The pairs past the eighth
// come back in other, and other plus the named pairs equals the totals
// from before the stop. Desk: the drops are counted through the hook the
// detector calls, not by a store that refused them.
func TestSensorAlertDropOtherKept(t *testing.T) {
	g := newRetentionRig(t)
	r, _ := g.start()
	total := uint64(0)
	for i, rule := range netobs.Rules {
		for range i + 1 {
			r.alertDropped(sensorlink.DropClassFull, string(rule)+"."+relayID)
			total++
		}
	}
	for _, rule := range netobs.Rules[:2] {
		r.alertDropped(sensorlink.DropRecordCap, string(rule)+"."+netobs.AssetUnresolved)
		total++
	}
	sensorStep(t, r)
	r.Close()
	r, st := g.start()
	defer r.Close()
	s := st.Snapshot("x").Sensor
	var named, all uint64
	for k, n := range s.AlertsDroppedBy {
		all += n
		if k != sensorDropOther {
			named++
		}
	}
	if s.AlertsDroppedBy[sensorDropOther] == 0 || named != SensorDropDetailAssets || all != total ||
		s.AlertsDropped[sensorlink.DropClassFull]+s.AlertsDropped[sensorlink.DropRecordCap] != total {
		t.Fatalf("after the restart: by (rule, asset) %v, by reason %v, want a total of %d with %d named", s.AlertsDroppedBy, s.AlertsDropped, total, SensorDropDetailAssets)
	}
}

// D6's B14 on #597 and D1's ruling: an alert-class drop-count event is
// written again SensorDropReportEvery after the first when more alerts
// were dropped,
// with the higher count, so the written counts are not the live ones.
// Desk only.
func TestSensorAlertDropEventRewritten(t *testing.T) {
	g := newRetentionRig(t)
	r, _ := g.start()
	defer r.Close()
	key := string(netobs.RuleNodeAddressSpoofed) + "." + relayID
	alertEvents := func() (out []string) {
		for _, d := range dropEvents(t, r) {
			if d["class"] == string(c5.ClassNetworkAlert) {
				out = append(out, d["count"]+"/"+d[key])
			}
		}
		return out
	}
	r.alertDropped(sensorlink.DropClassFull, key)
	sensorStep(t, r)
	g.advance(SensorDropReportEvery)
	r.alertDropped(sensorlink.DropClassFull, key)
	sensorStep(t, r)
	if got := alertEvents(); !slices.Equal(got, []string{"1/1", "2/2"}) {
		t.Fatalf("alert drop events (count/pair) %v", got)
	}
}

// A drop-count write that fails raises store-commit-failed on the health
// stream's database, once for each try, and is tried again
// SensorDropReportEvery later, not at every tick (D4-72, D4's low row on #568). Desk only.
func TestSensorDropWriteFails(t *testing.T) {
	g := newRetentionRig(t)
	r, st := g.start()
	defer r.Close()
	d := r.dbFor(HealthStream)
	r.state.Lock()
	mode := d.report.Mode
	d.report.Mode = c5.ModeDrainOnly
	r.state.Unlock()
	if err := serveSensor(r, sensorChannel(t, sensorFlow(1, sensorID))); err != nil {
		t.Fatal(err)
	}
	failed := func() (n int) {
		for _, a := range st.Snapshot("x").Alarms {
			if a.Code == string(c5.AlarmCommitFailed) && a.Stream == string(HealthStream) && a.Database == d.spec.ID {
				n++
			}
		}
		return n
	}
	sensorStep(t, r)
	sensorStep(t, r)
	g.advance(SensorDropReportEvery - time.Second)
	sensorStep(t, r)
	if n := failed(); n != 1 || len(dropEvents(t, r)) != 0 {
		t.Fatalf("%d store-commit-failed alarms, %d events", n, len(dropEvents(t, r)))
	}
	g.advance(time.Second)
	sensorStep(t, r)
	if n := failed(); n != 2 {
		t.Fatalf("%d store-commit-failed alarms after the interval", n)
	}
	r.state.Lock()
	d.report.Mode = mode
	r.state.Unlock()
	g.advance(SensorDropReportEvery)
	sensorStep(t, r)
	if ev := dropEvents(t, r); failed() != 2 || len(ev) != 1 || ev[0]["count"] != "1" {
		t.Fatalf("after the store recovered: %d alarms, %v", failed(), ev)
	}
}

// Two refusal reasons raise two sensor-record-refused alarms, one each
// (D6's M6 on #568). Desk only.
func TestSensorRefusedAlarmPerReason(t *testing.T) {
	g := newRetentionRig(t)
	r, st := g.start()
	defer r.Close()
	if err := serveSensor(r, sensorChannel(t, sensorFlow(1, sensorID), sensorFlow(1, sensorID),
		sensorFlow(2, "11111111-2222-4333-8444-555555555555"))); err != nil {
		t.Fatal(err)
	}
	sensorStep(t, r)
	s := st.Snapshot("x").Sensor
	if n := alarms(st, AlarmSensorRecordRefused); n != 2 || s.Refused[sensorlink.RefusedSeq] != 1 || s.Refused[sensorlink.RefusedSensorID] != 1 {
		t.Fatalf("%d refused alarms, refused %v", n, s.Refused)
	}
}

// TestServeSensorPeerOnly (CH-25, SL-10; D3's B4 on #809): ServeSensor
// serves only a Peer from a handshake of the configured sensor. A zero
// Peer, the only one another package can make, and a handshake under
// another sensor_id are refused, and nothing of the connection is read.
// Control: ServeSensor without its peer check, which reads the record.
func TestServeSensorPeerOnly(t *testing.T) {
	g := newRetentionRig(t)
	r, _ := g.start()
	defer r.Close()
	if err := r.ServeSensor(bg, sensorlink.Peer{}, sensorChannel(t, sensorFlow(1, sensorID))); err == nil {
		t.Fatal("a zero Peer was served")
	}
	k, err := serveLinkKey()
	if err != nil {
		t.Fatal(err)
	}
	const other = "1d2e3f40-5a6b-4c7d-8e9f-a0b1c2d3e4f5"
	if err := sensorlinktest.Serve(bg, k, other, sensorChannel(t, sensorFlow(1, sensorID)).Bytes(), r.ServeSensor); err == nil {
		t.Fatal("another sensor's handshake was served")
	}
	if n := r.sensor.Load().link.Stats().LastSeq; n != 0 {
		t.Fatalf("seq %d read", n)
	}
	if err := serveSensor(r, sensorChannel(t, sensorFlow(1, sensorID))); err != nil {
		t.Fatalf("the configured sensor: %v", err)
	}
	if n := r.sensor.Load().link.Stats().LastSeq; n != 1 {
		t.Fatalf("seq %d read from the configured sensor, want 1", n)
	}
}

// Status shows the link connected while ServeSensor reads, and not after
// (D6's M7 on #568). Desk only.
func TestSensorConnected(t *testing.T) {
	g := newRetentionRig(t)
	r, st := g.start()
	defer r.Close()
	pw, done, err := sensorEnd(r)
	if err != nil {
		t.Fatal(err)
	}
	b := sensorChannel(t, sensorFlow(1, sensorID)).Bytes()
	if _, err := pw.Write(b); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); r.sensor.Load().link.Stats().LastSeq < 1; { // Serve has read it
		if time.Now().After(deadline) {
			t.Fatal("the record was not read")
		}
		time.Sleep(time.Millisecond)
	}
	sensorStep(t, r)
	if s := st.Snapshot("x").Sensor; !s.Connected {
		t.Fatalf("not connected while serving: %+v", s)
	}
	pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	sensorStep(t, r)
	if s := st.Snapshot("x").Sensor; s.Connected {
		t.Fatalf("connected after the stream ended: %+v", s)
	}
}

// The first write happens at once even at monotonic time 0, which the
// minute gate alone would hold back (D6's M2 on #568). Desk only.
func TestSensorFirstWriteAtMonoZero(t *testing.T) {
	g := newRetentionRig(t)
	r, _ := g.start()
	defer r.Close()
	g.mu.Lock()
	g.mono = 0
	g.mu.Unlock()
	if err := serveSensor(r, sensorChannel(t, sensorFlow(1, sensorID))); err != nil {
		t.Fatal(err)
	}
	sensorStep(t, r)
	if ev := dropEvents(t, r); len(ev) != 1 || ev[0]["count"] != "1" {
		t.Fatalf("events %v", ev)
	}
}

// A start finds the last drop counts behind more than one page of other
// health records, and past sensorDropScanRecords starts from zero, with
// since the start (D6's M10 and M11 on #568). Desk only.
func TestSensorDropRestoreScan(t *testing.T) {
	g := newRetentionRig(t)
	r, _ := g.start()
	if err := serveSensor(r, sensorChannel(t, sensorFlow(1, sensorID))); err != nil {
		t.Fatal(err)
	}
	sensorStep(t, r)
	fill := func(r *Runtime, n int) {
		t.Helper()
		for n > 0 {
			k := min(n, 100)
			recs := make([]c5.Record, k)
			for i := range recs {
				rec, err := r.healthRecord(HealthStream, "store.test", map[string]string{"i": strconv.Itoa(i)})
				if err != nil {
					t.Fatal(err)
				}
				recs[i] = rec
			}
			if _, err := r.Log(HealthStream).AppendBatch(bg, recs); err != nil {
				t.Fatal(err)
			}
			n -= k
		}
	}
	fill(r, 600) // more than one 500-record page
	r.Close()
	g.advance(time.Hour)
	r, st := g.start()
	s := st.Snapshot("x").Sensor
	if s.Dropped[sensorlink.DropUnresolvedBudget] != 1 || !s.DropsSince.Equal(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("behind 600 records: %+v", s)
	}
	fill(r, sensorDropScanRecords)
	r.Close()
	g.advance(time.Hour)
	r, st = g.start()
	defer r.Close()
	if s := st.Snapshot("x").Sensor; s.Dropped[sensorlink.DropUnresolvedBudget] != 0 || !s.DropsSince.Equal(g.now()) {
		t.Fatalf("behind %d records: %+v", sensorDropScanRecords+600, s)
	}
}

// sensorHeartbeat is a heartbeat of sensorRun.
func sensorHeartbeat(seq int) *netobs.Heartbeat {
	return &netobs.Heartbeat{Schema: netobs.Identifier, Type: netobs.TypeHeartbeat, SensorID: sensorID, RunID: sensorRun,
		Seq: strconv.Itoa(seq), AtUTC: "2026-11-07T10:00:10.000000Z", Coverage: sensorFlow(1, sensorID).Coverage,
		Counters: netobs.Counters{Packets: uint64(seq), Bytes: uint64(seq) * 90}, InterfaceCheck: "ok"}
}

// unreachable is the sensor-unreachable alarms raised and status's flag.
func unreachable(t *testing.T, r *Runtime, st *Status) (int, bool) {
	t.Helper()
	sensorStep(t, r)
	return alarms(st, AlarmSensorUnreachable), st.Snapshot("x").Sensor.Unreachable
}

// sensor-unreachable on the node's monotonic clock (D4-73): it is raised
// at SensorUnreachableAfter (60 s) exactly, so not at 59 s from the start
// and raised by 61 s, with no heartbeat ever; once only; and cleared by a
// heartbeat. Desk only.
func TestSensorUnreachable(t *testing.T) {
	g := newRetentionRig(t)
	r, st := g.start()
	defer r.Close()
	step := func(d time.Duration, wantN int, wantFlag bool) {
		t.Helper()
		g.advance(d)
		if n, f := unreachable(t, r, st); n != wantN || f != wantFlag {
			t.Fatalf("at mono %s: %d alarms, unreachable %v; want %d, %v", g.monoNow(), n, f, wantN, wantFlag)
		}
	}
	step(59*time.Second, 0, false)
	step(2*time.Second, 1, true)
	step(120*time.Second, 1, true) // once
	if err := serveSensor(r, sensorChannel(t, sensorHeartbeat(1))); err != nil {
		t.Fatal(err)
	}
	step(0, 1, false) // cleared by the heartbeat
	step(59*time.Second, 1, false)
	step(2*time.Second, 2, true) // a new quiet stretch
}

// A connect never resets the timer (D3's S1, D1 in D4-73): reconnecting
// every 30 s for 120 s with no heartbeat raises once, at 61 s after the
// last heartbeat, and the flag stays until a heartbeat. Desk only.
func TestSensorUnreachableReconnects(t *testing.T) {
	g := newRetentionRig(t)
	r, st := g.start()
	defer r.Close()
	if err := serveSensor(r, sensorChannel(t, sensorHeartbeat(1))); err != nil {
		t.Fatal(err)
	}
	reconnect := func() {
		t.Helper()
		if err := serveSensor(r, sensorChannel(t)); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		advance   time.Duration
		reconnect bool
		n         int
	}{{30 * time.Second, true, 0}, {29 * time.Second, false, 0}, {time.Second, true, 1}, {time.Second, false, 1},
		{29 * time.Second, true, 1}, {30 * time.Second, true, 1}} {
		g.advance(c.advance)
		if c.reconnect {
			reconnect()
		}
		if n, f := unreachable(t, r, st); n != c.n || f != (c.n > 0) {
			t.Fatalf("at %s after the heartbeat: %d alarms, unreachable %v; want %d", g.monoNow()-time.Minute, n, f, c.n)
		}
	}
}

// (d): the wall clock moves nothing. A forward wall jump of an hour with
// 10 s of monotonic time raises nothing; a backward wall step with 61 s of
// monotonic time still raises. Desk only.
func TestSensorUnreachableWallSteps(t *testing.T) {
	g := newRetentionRig(t)
	r, st := g.start()
	defer r.Close()
	g.mu.Lock()
	g.wall, g.mono = g.wall.Add(time.Hour), g.mono+10*time.Second
	g.mu.Unlock()
	if n, f := unreachable(t, r, st); n != 0 || f {
		t.Fatalf("a wall jump raised it: %d, %v", n, f)
	}
	g.mu.Lock()
	g.wall, g.mono = g.wall.Add(-3*time.Hour), g.mono+51*time.Second
	g.mu.Unlock()
	if n, f := unreachable(t, r, st); n != 1 || !f {
		t.Fatalf("a backward wall step held it back: %d, %v", n, f)
	}
}

// The quiet stretch runs from the last accepted heartbeat, not from the
// connect before it. Desk only.
func TestSensorUnreachableFromHeartbeat(t *testing.T) {
	g := newRetentionRig(t)
	r, st := g.start()
	defer r.Close()
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- serveSensor(r, pr) }()
	// Write returns once Serve has read the bytes, which may be before it
	// has accepted the heartbeat, so the test waits for each one before it
	// moves the clock (D1 on #590, go on windows-latest at 0f8fdaf8).
	accepted := func(n uint64) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); r.sensor.Load().link.Stats().Heartbeats < n; {
			if time.Now().After(deadline) {
				t.Fatalf("heartbeat %d not accepted", n)
			}
			time.Sleep(time.Millisecond)
		}
	}
	if _, err := pw.Write(sensorChannel(t, sensorHeartbeat(1)).Bytes()); err != nil {
		t.Fatal(err)
	}
	accepted(1)
	g.advance(40 * time.Second)
	if _, err := pw.Write(sensorChannel(t, sensorHeartbeat(2)).Bytes()); err != nil {
		t.Fatal(err)
	}
	accepted(2)
	g.advance(59 * time.Second)
	if n, f := unreachable(t, r, st); n != 0 || f {
		t.Fatalf("raised 59 s after a heartbeat: %d, %v", n, f)
	}
	g.advance(2 * time.Second)
	if n, f := unreachable(t, r, st); n != 1 || !f {
		t.Fatalf("not raised 61 s after a heartbeat: %d, %v", n, f)
	}
	pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// The cadence through the exported Tick at the real TickInterval (D1 on
// #581): a heartbeat just after a tick raises nothing at the next tick,
// TickInterval later, and the tick after that raises it, within 60 s +
// TickInterval of the heartbeat. Desk only.
func TestSensorUnreachableTickCadence(t *testing.T) {
	g := newRetentionRig(t)
	r, st := g.start()
	defer r.Close()
	tick(t, r)
	g.advance(time.Second)
	if err := serveSensor(r, sensorChannel(t, sensorHeartbeat(1))); err != nil {
		t.Fatal(err)
	}
	hb := g.monoNow()
	g.advance(TickInterval - time.Second)
	tick(t, r)
	if n := alarms(st, AlarmSensorUnreachable); n != 0 {
		t.Fatalf("raised at the first tick after the heartbeat: %d", n)
	}
	g.advance(TickInterval)
	tick(t, r)
	if n, f := alarms(st, AlarmSensorUnreachable), st.Snapshot("x").Sensor.Unreachable; n != 1 || !f {
		t.Fatalf("not raised at the second tick: %d, %v", n, f)
	}
	if d := g.monoNow() - hb; d < SensorUnreachableAfter || d > SensorUnreachableAfter+TickInterval {
		t.Fatalf("raised %s after the heartbeat, outside [60 s, 60 s + TickInterval]", d)
	}
}
