package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// Constructed counters, desk only: no frame stage wrote them.

// fxCoverage is a run's coverage statement for two interfaces, eth1 on
// slot 1 and eth2 on slot 2.
func fxCoverage() netobs.Coverage {
	var cv netobs.Coverage
	cv.SensorVersion, cv.Engine = "0.1.0", netobs.Engine{Name: "zeek", Version: "9.0.1"}
	cv.Interfaces = []netobs.Interface{{Name: "eth1", Attachment: "tap", LAN: "a"}, {Name: "eth2", Attachment: "tap", LAN: "b"}}
	cv.PRP = netobs.PRP{LANsSeen: []string{}, DuplicatesDiscarded: true}
	cv.HSR, cv.VLANsSeen, cv.Decodes, cv.Degraded = netobs.HSRNotDecoded, []int{}, []string{"dnp3"}, []string{}
	cv.Settings = netobs.Settings{SAReplyTimeoutMS: netobs.DefaultSAReplyTimeoutMS, MaxPendingDNP3: netobs.DefaultMaxPendingDNP3, FlowIdleS: netobs.DefaultFlowIdleS, PRPWindowMS: netobs.DefaultPRPWindowMS}
	cv.SinceUTC, cv.ConfigDigest = "2026-11-07T08:00:00.000000000Z", fxDigest
	return cv
}

func newRun(t testing.TB) *Run {
	t.Helper()
	return NewRun(fxSensor, fxRun, fxCoverage(), []uint8{1, 2}, newJoin(t))
}

// batchOf is one whole counters batch at level b: the stage record, the
// first-sight counts, and slot 1's and slot 2's interface records, every
// count distinct so that a word read from the wrong place shows. The
// interfaces' packets sum to the stage's. A larger b gives counts no
// lower, as the stream requires.
func batchOf(b uint64, holder bool) []pipe3.Record {
	st := pipe3.Record{Kind: pipe3.KindStage}
	w := &st.W
	w[pipe3.SPackets], w[pipe3.SBytes], w[pipe3.SDropsDecoder], w[pipe3.SPRPDiscards] = 2*b+30, 1000+b, 3+b, 4+b
	w[pipe3.SPRPMismatched], w[pipe3.SPRPTableFull], w[pipe3.SPRPTagDiffers], w[pipe3.SPRPWrongLAN] = 5+b, 6+b, 7+b, 8+b
	w[pipe3.SClockFrames], w[pipe3.SLANsSeen], w[pipe3.SLastFrameNS] = 9+b, pipe3.LANA|pipe3.LANB, uint64(sec)*(100+b)
	w[pipe3.SPRPUnchecked], w[pipe3.SOverlapTableFull] = 12+b, 13+b
	lc := pipe3.Record{Kind: pipe3.KindL2Counts}
	lc.W[pipe3.CEvictions], lc.W[pipe3.CDeferred] = 40+b, 41+b
	recs := []pipe3.Record{st, lc}
	for i, s := range []uint8{1, 2} {
		in := pipe3.Record{Kind: pipe3.KindInterface, Slot: s}
		k := uint64(10 * (i + 1))
		in.W[pipe3.IPackets], in.W[pipe3.IBytes] = b+k, 500+b+k
		if holder {
			in.Flags = pipe3.FlagHolder
			in.W[pipe3.IReceived], in.W[pipe3.IDropsHolder], in.W[pipe3.IFramesOverlong] = 60+b+k, 1+b+k, 2+b+k
			in.W[pipe3.IFramesOutgoing], in.W[pipe3.IDropsDriver] = 3+b+k, 4+b+k
		}
		recs = append(recs, in)
	}
	return recs
}

func takeAll(t testing.TB, r *Run, recs ...pipe3.Record) {
	t.Helper()
	for _, rec := range recs {
		if err := r.Take(rec); err != nil {
			t.Fatal(err)
		}
	}
}

var fxAt = time.Date(2026, 11, 7, 10, 0, 0, 123456789, time.UTC)

// heartbeat builds the run's next heartbeat with interface_check ok and
// both carriers up, and returns it with its JSON.
func heartbeat(t testing.TB, r *Run, seq uint64, check string) (*netobs.Heartbeat, []byte) {
	t.Helper()
	h, err := r.Heartbeat(seq, fxAt, check, []string{"up", "down"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	return h, b
}

// Every count in its key (C13 0.2 CH-26, CH-31; 0.3 CH-53; 0.4; 0.5
// CH-63; 0.6 CH-70, CH-71), from one whole batch: the node's decoder at
// the agent's own minor accepts it; the holder's four counts are the sums
// over the slots; the link's counts are 0; and neither egress_check nor
// ring_oldest_utc is written.
func TestHeartbeatAccepted(t *testing.T) {
	r := newRun(t)
	takeAll(t, r, batchOf(0, true)...)
	h, b := heartbeat(t, r, 1, CheckOK)
	if _, err := netobs.DecodeFromSensorIn(b, netobs.SelfIdentifier()); err != nil {
		t.Fatalf("the node refuses the heartbeat: %v\n%s", err, b)
	}
	k := h.Counters
	got := []uint64{k.Packets, k.Bytes, *k.DropsDriver, k.DropsDecoder, k.PRPDiscards, *k.PRPMismatched, *k.PRPTableFull,
		*k.PRPTagDiffers, *k.PRPWrongLAN, *k.PRPUnchecked, *k.DropsHolder, *k.FramesOverlong, *k.FramesOutgoing,
		*k.FirstSightsDeferred, *h.FrameStage.OverlapTableFull, *h.Agent.FirstSightEvictions, k.DropsChannel}
	want := []uint64{30, 1000, 14 + 24, 3, 4, 5, 6, 7, 8, 12, 11 + 21, 12 + 22, 13 + 23, 41, 13, 40, 0}
	if !slices.Equal(got, want) {
		t.Fatalf("counts %v, want %v", got, want)
	}
	if h.Interfaces[0].Packets != 10 || h.Interfaces[1].Packets != 20 || h.Interfaces[1].Name != "eth2" || h.Interfaces[1].Carrier != "down" {
		t.Fatalf("interfaces %+v", h.Interfaces)
	}
	if !slices.Equal(h.Coverage.PRP.LANsSeen, []string{"a", "b"}) || h.Seq != "1" || h.AtUTC != "2026-11-07T10:00:00.123456789Z" {
		t.Fatalf("lans_seen %v, seq %s, at_utc %s", h.Coverage.PRP.LANsSeen, h.Seq, h.AtUTC)
	}
	if *h.Agent.Closes.Handshake != 0 || *h.Agent.TakenAhead != 0 || *h.Agent.OverlapUnjoined != 0 {
		t.Fatalf("agent %+v", h.Agent)
	}
	for _, key := range []string{`"egress_check"`, `"ring_oldest_utc"`} {
		if bytes.Contains(b, []byte(key)) {
			t.Fatalf("the heartbeat carries %s: %s", key, b)
		}
	}
}

// A heartbeat comes from a whole batch only: none before the first batch
// is whole; a batch read in part leaves the last whole one in force, so
// counters.packets and the interfaces' packets always sum (CH-31); and an
// interface whose holder's counts have not crossed gives no heartbeat,
// never a count of 0 that is not known (CH-26's drops_driver rule).
func TestHeartbeatWholeBatch(t *testing.T) {
	r := newRun(t)
	b0 := batchOf(0, true)
	takeAll(t, r, b0[:3]...)
	if _, err := r.Heartbeat(1, fxAt, CheckOK, []string{"up", "up"}); !errors.Is(err, ErrNoBatch) {
		t.Fatalf("one slot of two read: %v, want ErrNoBatch", err)
	}
	takeAll(t, r, b0[3])
	takeAll(t, r, batchOf(5, true)[:3]...)
	h, b := heartbeat(t, r, 1, CheckOK)
	if h.Counters.Packets != 30 || h.Interfaces[0].Packets != 10 {
		t.Fatalf("a part batch was read: packets %d, slot 1 %d", h.Counters.Packets, h.Interfaces[0].Packets)
	}
	// The part batch's first-sight counts (46 deferred, 45 evictions) are
	// read but not yet in force (D6's N1 on #925).
	if *h.Counters.FirstSightsDeferred != 41 || *h.Agent.FirstSightEvictions != 40 {
		t.Fatalf("a part batch's first-sight counts were read: deferred %d, evictions %d; want 41 and 40",
			*h.Counters.FirstSightsDeferred, *h.Agent.FirstSightEvictions)
	}
	if _, err := netobs.DecodeFromSensorIn(b, netobs.SelfIdentifier()); err != nil {
		t.Fatal(err)
	}
	r = newRun(t)
	takeAll(t, r, batchOf(0, false)...)
	if _, err := r.Heartbeat(1, fxAt, CheckOK, []string{"up", "up"}); !errors.Is(err, ErrNoBatch) {
		t.Fatalf("no holder's counts: %v, want ErrNoBatch", err)
	}
}

// An interface record of a slot the configuration does not name, or one
// that follows no stage record, ends the stream.
func TestBatchRefusals(t *testing.T) {
	r := newRun(t)
	if err := r.Take(batchOf(0, true)[2]); !errors.Is(err, ErrBatch) {
		t.Fatalf("an interface record before any stage record: %v", err)
	}
	r = newRun(t)
	b := batchOf(0, true)
	b[3].Slot = 3
	takeAll(t, r, b[:3]...)
	if err := r.Take(b[3]); !errors.Is(err, ErrBatch) {
		t.Fatalf("slot 3, not configured: %v", err)
	}
	r = newRun(t)
	b = batchOf(0, true)
	takeAll(t, r, b...)
	if err := r.Take(b[2]); !errors.Is(err, ErrBatch) {
		t.Fatalf("an interface record after its batch was whole: %v", err)
	}
}

// coverage.degraded names each count that rose since the previous
// heartbeat, and only those; equal counts name nothing; interface-bound
// stands while the check reads bound (C13 0.1 §3.3; 0.6 CH-71).
func TestHeartbeatDegraded(t *testing.T) {
	r := newRun(t)
	takeAll(t, r, batchOf(0, true)...)
	h, _ := heartbeat(t, r, 1, CheckOK)
	first := []string{"drops-driver", "drops-decoder", netobs.DegradedFirstSightsDeferred}
	if !slices.Equal(h.Coverage.Degraded, first) {
		t.Fatalf("first heartbeat: %v, want %v", h.Coverage.Degraded, first)
	}
	h, _ = heartbeat(t, r, 2, CheckOK)
	if len(h.Coverage.Degraded) != 0 {
		t.Fatalf("no count rose: %v", h.Coverage.Degraded)
	}
	h, _ = heartbeat(t, r, 3, CheckBound)
	if !slices.Equal(h.Coverage.Degraded, []string{"interface-bound"}) {
		t.Fatalf("bound: %v", h.Coverage.Degraded)
	}
	b := batchOf(0, true)
	b[0].W[pipe3.SDropsDecoder]++
	b[1].W[pipe3.CDeferred]++
	takeAll(t, r, b...)
	r.Engine.TableEvictions, r.Engine.DNP3PendingOverflows = 1, 1
	h, _ = heartbeat(t, r, 4, CheckUnknown)
	want := []string{"drops-decoder", "table-evictions", "dnp3-pending-overflow", netobs.DegradedFirstSightsDeferred}
	if !slices.Equal(h.Coverage.Degraded, want) {
		t.Fatalf("each rose by 1: %v, want %v", h.Coverage.Degraded, want)
	}
}

// The overlap join's two counts reach the heartbeat (CH-53).
func TestHeartbeatJoinCounts(t *testing.T) {
	r := newRun(t)
	takeAll(t, r, ovl(t0, 1, 0))
	for spell := int64(0); spell <= 3; spell++ {
		takeAll(t, r, stage(t0*1000+spell*600*sec))
	}
	takeAll(t, r, batchOf(0, true)...)
	h, _ := heartbeat(t, r, 1, CheckOK)
	if *h.Agent.OverlapUnjoined != 1 || *h.Agent.OverlapJoinRefused != 0 {
		t.Fatalf("unjoined %d, refused %d; want 1 and 0", *h.Agent.OverlapUnjoined, *h.Agent.OverlapJoinRefused)
	}
}

// fakeHost is a host whose sysfs and procfs are a test's tree, for an
// interface eth1 that passes every condition of CH-27, and eth2 the same.
func fakeHost(t testing.TB) Host {
	t.Helper()
	d := t.TempDir()
	h := Host{Sys: filepath.Join(d, "sys"), Proc: filepath.Join(d, "proc"), Addrs: func(string) (int, error) { return 0, nil }}
	files := map[string]string{"proc/sys/net/ipv4/ip_forward": "0\n"}
	for _, n := range []string{"all", "default", "lo", "eth1", "eth2"} {
		files["proc/sys/net/ipv4/conf/"+n+"/forwarding"] = "0\n"
		files["proc/sys/net/ipv6/conf/"+n+"/forwarding"] = "0\n"
	}
	for _, n := range []string{"eth1", "eth2"} {
		files["sys/class/net/"+n+"/flags"] = "0x1083\n"
		files["sys/class/net/"+n+"/carrier"] = "1\n"
		files["sys/class/net/"+n+"/operstate"] = "up\n"
		files["proc/sys/net/ipv6/conf/"+n+"/disable_ipv6"] = "1\n"
	}
	for p, v := range files {
		writeFile(t, filepath.Join(d, filepath.FromSlash(p)), v)
	}
	return h
}

func writeFile(t testing.TB, p, v string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(v), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Loop: a heartbeat at each tick, none before a whole batch, and one at
// the end of pipe 3, each a channel frame the node's decoder accepts,
// numbered from 1 in order. A refusal on pipe 3 ends the loop with it;
// pipe 3 ending before any whole batch ends it with ErrNoBatch.
func TestLoop(t *testing.T) {
	var recs [][]byte
	for _, b := range []uint64{0, 10} {
		for _, rec := range batchOf(b, true) {
			recs = append(recs, raw(rec))
		}
	}
	pr, pw := io.Pipe()
	tick := make(chan time.Time)
	var out bytes.Buffer
	done := make(chan error, 1)
	r := newRun(t)
	go func() { done <- Loop(r, pr, &out, tick, func() time.Time { return fxAt }, fakeHost(t)) }()
	// Each step fails, never hangs, if Loop has ended early.
	step := func(what string, f func()) {
		t.Helper()
		ok := make(chan struct{})
		go func() { f(); close(ok) }()
		select {
		case <-ok:
		case err := <-done:
			t.Fatalf("%s: Loop ended early: %v", what, err)
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: not taken within 10 s", what)
		}
	}
	write := func(b []byte) func() { return func() { pw.Write(b) } }
	s := stream(recs[:4]...)
	step("the start and two records", write(s[:pipe3.StartLen+2*pipe3.RecordLen]))
	step("a tick before a whole batch", func() { tick <- fxAt }) // nothing written
	step("the batch's two interface records", write(s[pipe3.StartLen+2*pipe3.RecordLen:]))
	// Loop's channel is unbuffered, so once the next batch's first two
	// records are read the whole first batch has been taken.
	step("the next batch's first two records", write(bytes.Join(recs[4:6], nil)))
	step("a tick", func() { tick <- fxAt })
	step("the rest", write(bytes.Join(recs[6:], nil)))
	pw.Close()
	if err := <-done; err != nil {
		t.Fatalf("Loop: %v", err)
	}
	var packets []uint64
	for i := 1; ; i++ {
		b, err := netobs.ReadFrame(&out)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		m, err := netobs.DecodeFromSensorIn(b, netobs.SelfIdentifier())
		if err != nil || m.Heartbeat == nil || m.Heartbeat.Seq != strconv.Itoa(i) {
			t.Fatalf("frame %d: %v %+v", i, err, m)
		}
		if m.Heartbeat.InterfaceCheck != CheckOK || m.Heartbeat.Interfaces[0].Carrier != "up" {
			t.Fatalf("frame %d: check %s, carrier %s", i, m.Heartbeat.InterfaceCheck, m.Heartbeat.Interfaces[0].Carrier)
		}
		packets = append(packets, m.Heartbeat.Counters.Packets)
	}
	if !slices.Equal(packets, []uint64{30, 50}) {
		t.Fatalf("heartbeats' packets %v, want a tick's 30 and the end's 50", packets)
	}

	// A heartbeat the node would refuse ends the loop with nothing written
	// (D6's N2 on #925): sa_reply_timeout_ms below C13's bound.
	refused := newRun(t)
	refused.Coverage.Settings.SAReplyTimeoutMS = netobs.MinSAReplyTimeoutMS - 1
	var none bytes.Buffer
	if err := Loop(refused, bytes.NewReader(stream(rawAll(batchOf(0, true))...)), &none, nil, time.Now, fakeHost(t)); err == nil || errors.Is(err, ErrNoBatch) || none.Len() != 0 {
		t.Fatalf("a heartbeat the node refuses: %v, %d octets written; want an error and none", err, none.Len())
	}

	bad := raw(batchOf(0, true)[0])
	bad[1] = 1 // a stage record with a slot
	if err := Loop(newRun(t), bytes.NewReader(stream(bad)), io.Discard, nil, time.Now, fakeHost(t)); !errors.Is(err, pipe3.ErrField) {
		t.Fatalf("a refused record: %v", err)
	}
	if err := Loop(newRun(t), bytes.NewReader(stream(raw(batchOf(0, true)[0]))), io.Discard, nil, time.Now, fakeHost(t)); !errors.Is(err, ErrNoBatch) {
		t.Fatalf("pipe 3 ended before a whole batch: %v", err)
	}
}

func rawAll(recs []pipe3.Record) [][]byte {
	var out [][]byte
	for _, rec := range recs {
		out = append(out, raw(rec))
	}
	return out
}

// CheckStart refuses at the start a run whose coverage statement the node
// would refuse, and takes one it would accept, changing nothing in the
// run (D6's N2 on #925).
func TestCheckStart(t *testing.T) {
	r := newRun(t)
	if err := r.CheckStart(); err != nil {
		t.Fatalf("a good coverage statement: %v", err)
	}
	if _, err := r.Heartbeat(1, fxAt, CheckOK, []string{"up", "up"}); !errors.Is(err, ErrNoBatch) {
		t.Fatalf("CheckStart left a batch in the run: %v", err)
	}
	for name, edit := range map[string]func(c *netobs.Coverage){
		"sa_reply_timeout_ms 999": func(c *netobs.Coverage) { c.Settings.SAReplyTimeoutMS = netobs.MinSAReplyTimeoutMS - 1 },
		"flow_idle_s 601":         func(c *netobs.Coverage) { c.Settings.FlowIdleS = netobs.MaxFlowIdleS + 1 },
	} {
		r := newRun(t)
		edit(&r.Coverage)
		if err := r.CheckStart(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}
