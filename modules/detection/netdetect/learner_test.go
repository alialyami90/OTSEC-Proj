package netdetect

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"

	"otsec.local/otsec/contracts/netobs"
)

// Constructed fixtures, desk only: no sensor produced them and no device
// was contacted. Addresses are TEST-NET-1 (192.0.2.0/24) and TEST-NET-2.
const (
	lxSensor = "5f0c2a7e-3b1d-4c8e-9a2f-6d4e8b1c7a90"
	lxRun    = "0b9e4c6d-1a2f-4e3b-8c7d-5f6a7b8c9d0e"
	lxRelay  = "2b7d4e10-8c3f-4a5b-9e21-7c4f0d6a8b13"
	lxMaster = "7c1e5a20-4d3b-4f6a-8b2c-9e0d1f2a3b4c"
	lxStart  = "2026-11-01T00:00:00Z"
)

func ptr[T any](v T) *T { return &v }

func lxConfig() LearnerConfig {
	return LearnerConfig{SensorID: lxSensor, Version: 1, StartUTC: lxStart,
		Params: netobs.BaselineParams{TieGraceS: netobs.DefaultTieGraceS, CoalesceWindowS: netobs.DefaultCoalesceWindowS}}
}

// lxObs is a stored observation of kind k from src to dst on TCP port
// dport. An address in 192.0.2.10 or .20 resolves to the master or the
// relay; any other is unresolved. Each is checked against C13's stored
// rules, so the learner is fed only what the node can store.
func lxObs(t testing.TB, k netobs.Kind, src, dst string, dport int) *netobs.Observation {
	t.Helper()
	o := &netobs.Observation{
		Schema: netobs.Identifier, Type: netobs.TypeObservation, SensorID: lxSensor, RunID: lxRun, Seq: "7",
		Kind: k, FirstUTC: "2026-11-01T10:00:00.000001Z", LastUTC: "2026-11-01T10:00:00.120001Z", ResolutionNS: 1000,
		L2:        netobs.L2{SrcMAC: "02:00:00:00:00:01", DstMAC: "02:00:00:00:00:02", VLAN: ptr(10), EtherType: "0x0800"},
		IP:        &netobs.IP{Src: src, Dst: dst, L4: "tcp", Sport: ptr(51234), Dport: ptr(dport)},
		Direction: netobs.DirectionClientServer, Protocol: "dnp3",
		Citation: &netobs.Citation{CaptureID: "ring:" + lxRun + ":3", FramesTotal: 1, Frames: []netobs.CitedFrame{{N: 17, CapturedLen: 74, WireLen: 74, SHA256: fmt.Sprintf("%064x", 1)}}},
		Coverage: netobs.Coverage{SensorVersion: "0.1.0", Engine: netobs.Engine{Name: "test-engine", Version: "1"},
			Interfaces: []netobs.Interface{{Name: "eth1", Attachment: "span", LAN: "single"}},
			PRP:        netobs.PRP{LANsSeen: []string{}}, HSR: netobs.HSRNotDecoded, VLANsSeen: []int{10}, UntaggedSeen: true,
			Decodes: []string{"dnp3", "modbus"}, Degraded: []string{},
			Settings: netobs.Settings{SAReplyTimeoutMS: netobs.DefaultSAReplyTimeoutMS, MaxPendingDNP3: netobs.DefaultMaxPendingDNP3, FlowIdleS: netobs.DefaultFlowIdleS},
			SinceUTC: "2026-11-01T00:00:00.000000Z"},
	}
	resolve := func(ip string) string {
		switch ip {
		case "192.0.2.10":
			return lxMaster
		case "192.0.2.20":
			return lxRelay
		}
		return netobs.AssetUnresolved
	}
	nd := &netobs.Node{SrcAsset: resolve(src), DstAsset: resolve(dst), ResolvedBy: "none", EvidenceClass: "simulated"}
	if nd.SrcAsset != netobs.AssetUnresolved || nd.DstAsset != netobs.AssetUnresolved {
		nd.ResolvedBy = "ip"
	}
	o.Node = nd
	switch k {
	case netobs.KindFlow:
		o.Flow = &netobs.Flow{Phase: "start", Packets: 3, Bytes: 222}
	case netobs.KindService:
		o.Service = &netobs.Service{Basis: "content"}
	case netobs.KindFunction:
		// A function is a 0.2 record, so that it can say its headers were
		// read to the end (C13 0.3 §15.3).
		o.Schema = netobs.Identifier02
		o.Function = &netobs.Function{Code: 5, Objects: []string{"g12v1"}, ObjectsUnread: ptr(false), SA: netobs.SANone}
		row := ClassifyFunction("dnp3", o.Function)
		nd.FunctionClass, nd.FunctionTable = row.Class, Table
		nd.DNP3NoSA = ptr(true)
	}
	if err := o.ValidateStored(); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	return o
}

// lxEnd is the end of the client-server TCP flow lxObs starts from src to
// dst's dport, syn_only or not.
func lxEnd(t testing.TB, src, dst string, dport int, synOnly bool) *netobs.Observation {
	t.Helper()
	o := lxObs(t, netobs.KindFlow, src, dst, dport)
	o.Flow = &netobs.Flow{Phase: "end", End: "rst", Packets: 2, Bytes: 120, SynOnly: ptr(synOnly)}
	if err := o.ValidateStored(); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	return o
}

// The parts of §2.1, one observation each.
func TestLearnerFolds(t *testing.T) {
	l, err := NewLearner(lxConfig())
	if err != nil {
		t.Fatal(err)
	}
	seq := uint64(0)
	feed := func(o *netobs.Observation) {
		t.Helper()
		seq++
		if err := l.Observe(seq, o); err != nil {
			t.Fatal(err)
		}
	}
	feed(lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20000))     // a start, held
	feed(lxObs(t, netobs.KindService, "192.0.2.10", "192.0.2.20", 20000))  // a service
	feed(lxObs(t, netobs.KindFunction, "192.0.2.10", "192.0.2.20", 20000)) // a function, which proves the pair
	feed(lxObs(t, netobs.KindFlow, "198.51.100.7", "192.0.2.20", 502))     // an unresolved client's start, held
	feed(lxEnd(t, "198.51.100.7", "192.0.2.20", 502, false))               // and its end, which proves it
	mid := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20001)    // midstream: no pair
	mid.Direction = netobs.DirectionMidstream
	feed(mid)
	end := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20002) // an end: no pair
	end.Flow = &netobs.Flow{Phase: "end", End: "fin", Packets: 9, Bytes: 900, SynOnly: ptr(false)}
	feed(end)
	own := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 22) // the node's own session
	own.Node.PlatformSession = &netobs.PlatformSession{InvocationID: "inv-1", Tie: "connection"}
	feed(own)
	deg := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 23) // degraded coverage
	deg.Coverage.Degraded = []string{"drops"}
	feed(deg)
	lan := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20000) // seen untagged on LAN b
	lan.L2.VLAN = nil
	lan.Citation.Frames[0].LAN = "b"
	feed(lan)

	got, err := l.Freeze("2026-11-08T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := netobs.DecodeBaseline(got); err != nil {
		t.Fatal(err)
	}
	want := &netobs.Baseline{Schema: netobs.BaselineIdentifier, SensorID: lxSensor, Version: 1, FunctionTable: Table,
		Period: netobs.Period{StartUTC: lxStart, EndUTC: "2026-11-08T00:00:00Z",
			Observations: netobs.Counts{Flow: 6, Service: 1, Function: 1}, Degraded: 1, PlatformSession: 1},
		Params: lxConfig().Params,
		Pairs: []netobs.Pair{
			{Client: lxMaster, Server: lxRelay, L4: "tcp", Port: 20000, Protocol: "dnp3"},
			{Client: "addr:198.51.100.7", Server: lxRelay, L4: "tcp", Port: 502, Protocol: "dnp3"},
		},
		Services:  []netobs.BaselineService{{Server: lxRelay, L4: "tcp", Port: 20000, Protocol: "dnp3", Basis: "content"}},
		Functions: []netobs.BaselineFunction{{Pair: netobs.Pair{Client: lxMaster, Server: lxRelay, L4: "tcp", Port: 20000, Protocol: "dnp3"}, Code: 5, Objects: []string{"g12v1"}}},
		Addresses: []netobs.Address{
			{IP: "192.0.2.10", Endpoint: lxMaster, VLANs: []int{0, 10}, LANs: []string{"b"}},
			{IP: "192.0.2.20", Endpoint: lxRelay, VLANs: []int{0, 10}, LANs: []string{"b"}},
			{IP: "198.51.100.7", Endpoint: "addr:198.51.100.7", VLANs: []int{10}, LANs: []string{}},
		},
		AuthorizedWriters: []netobs.Writer{},
	}
	netobs.SortBaseline(want)
	wb, err := want.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, wb) {
		t.Fatalf("draft\n%s\nwant\n%s", got, wb)
	}
	if l.Through() != seq {
		t.Fatalf("through %d, want %d", l.Through(), seq)
	}
}

// lxStream is a deterministic stream of n observations over a few
// addresses, ports and kinds, with excluded ones mixed in.
func lxStream(t testing.TB, n int) []*netobs.Observation {
	t.Helper()
	srcs := []string{"192.0.2.10", "198.51.100.7", "198.51.100.8"}
	dsts := []string{"192.0.2.20", "198.51.100.9"}
	kinds := []netobs.Kind{netobs.KindFlow, netobs.KindService, netobs.KindFunction, netobs.KindFlow}
	var out []*netobs.Observation
	for i := range n {
		o := lxObs(t, kinds[i%len(kinds)], srcs[i%len(srcs)], dsts[(i/3)%len(dsts)], 20000+i%5)
		if i%4 == 3 { // an end: some prove a held start, some show a dial only
			o.Flow = &netobs.Flow{Phase: "end", End: "fin", Packets: 4, Bytes: 300, SynOnly: ptr(i%8 == 3)}
		}
		switch {
		case i%11 == 0:
			o.Node.PlatformSession = &netobs.PlatformSession{InvocationID: "inv-1", Tie: "window"}
		case i%13 == 0:
			o.Coverage.Degraded = []string{"drops"}
		case i%7 == 0:
			o.L2.VLAN = ptr(20)
		}
		out = append(out, o)
	}
	return out
}

func checkpoint(t testing.TB, l *Learner) []byte {
	t.Helper()
	b, err := l.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Acceptance: determinism across fold-batch splits, and restore equals an
// uninterrupted run. A run cut at every observation, checkpointed,
// restored and fed again from an earlier seq, as a node re-reads after a
// crash, gives the same draft bytes and the same checkpoints.
func TestLearnerRestoreAtEveryCut(t *testing.T) {
	obs := lxStream(t, 60)
	whole, err := NewLearner(lxConfig())
	if err != nil {
		t.Fatal(err)
	}
	var marks [][]byte
	for i, o := range obs {
		if err := whole.Observe(uint64(i+1), o); err != nil {
			t.Fatal(err)
		}
		marks = append(marks, checkpoint(t, whole))
	}
	if !slices.ContainsFunc(marks, func(b []byte) bool { return bytes.Contains(b, []byte(`"held":[{`)) }) {
		t.Fatal("no checkpoint holds a start: the cuts don't cover the held state")
	}
	want, err := whole.Freeze("2026-11-08T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	for cut := 1; cut <= len(obs); cut++ {
		l, err := RestoreLearner(lxConfig(), marks[cut-1])
		if err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		// Re-read from a few seqs back: those are passed over.
		for i := max(0, cut-3); i < len(obs); i++ {
			if err := l.Observe(uint64(i+1), obs[i]); err != nil {
				t.Fatal(err)
			}
			if i >= cut && !bytes.Equal(checkpoint(t, l), marks[i]) {
				t.Fatalf("cut %d: checkpoint at %d differs", cut, i+1)
			}
		}
		got, err := l.Freeze("2026-11-08T00:00:00Z")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("cut %d: draft differs", cut)
		}
	}
	// A restored frozen learner gives the same draft and folds nothing.
	l, err := RestoreLearner(lxConfig(), checkpoint(t, whole))
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := l.Draft(); !l.Frozen() || !bytes.Equal(d, want) {
		t.Fatal("frozen restore")
	}
	if err := l.Observe(1000, obs[0]); !errors.Is(err, ErrFrozen) {
		t.Fatalf("observe after freeze: %v", err)
	}
}

// The order the node's map iteration or batching happens to take never
// shows: two learners fed the same stream give the same bytes, whatever
// was checkpointed between.
func TestLearnerDeterministic(t *testing.T) {
	obs := lxStream(t, 40)
	run := func(every int) []byte {
		l, _ := NewLearner(lxConfig())
		for i, o := range obs {
			if err := l.Observe(uint64(i+1), o); err != nil {
				t.Fatal(err)
			}
			if every > 0 && (i+1)%every == 0 {
				var err error
				if l, err = RestoreLearner(lxConfig(), checkpoint(t, l)); err != nil {
					t.Fatal(err)
				}
			}
		}
		b, err := l.Freeze("2026-11-08T00:00:00Z")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	want := run(0)
	for _, every := range []int{1, 2, 3, 7, 256} {
		if !bytes.Equal(run(every), want) {
			t.Fatalf("fold batch %d differs", every)
		}
	}
}

// fill feeds new functions, on new ports, until one doesn't fit, and
// returns the learner just before that observation and the observation
// itself.
func fill(t *testing.T) (*Learner, uint64, *netobs.Observation) {
	t.Helper()
	l, err := NewLearner(lxConfig())
	if err != nil {
		t.Fatal(err)
	}
	o := lxObs(t, netobs.KindFunction, "192.0.2.10", "192.0.2.20", 1)
	near := 0
	for port := 1; port <= 65535; port++ {
		o.IP.Dport = ptr(port)
		var before []byte
		if l.size() > netobs.MaxBaselineBytes-1<<10 { // near the bound: keep the state before each fold
			if near++; near > 100 {
				t.Fatal("the draft is full and nothing overflowed")
			}
			before = checkpoint(t, l)
		}
		if err := l.Observe(uint64(port), o); err != nil {
			t.Fatal(err)
		}
		if l.period.Overflow == 1 {
			if before == nil {
				t.Fatal("overflow far from the bound")
			}
			full, err := RestoreLearner(lxConfig(), before)
			if err != nil {
				t.Fatal(err)
			}
			return full, uint64(port), o
		}
	}
	t.Fatal("the draft never filled")
	return nil, 0, nil
}

// D4-71 condition 2: a draft at the bound plus one observation with a new
// entry gives overflow 1, with every list unchanged and the draft within
// MaxBaselineBytes. A repeat of the refused entry counts again: overflow
// counts observations, not entries.
func TestLearnerOverflow(t *testing.T) {
	l, seq, o := fill(t)
	lists := func() []byte {
		b, err := netobs.DecodeBaseline(must(l.Draft()))
		if err != nil {
			t.Fatal(err)
		}
		j, _ := json.Marshal([]any{b.Pairs, b.Services, b.Functions, b.Addresses})
		return j
	}
	before := lists()
	if err := l.Observe(seq, o); err != nil {
		t.Fatal(err)
	}
	if l.period.Overflow != 1 || !bytes.Equal(lists(), before) {
		t.Fatalf("overflow %d, lists changed %v", l.period.Overflow, !bytes.Equal(lists(), before))
	}
	refused := netobs.Pair{Client: lxMaster, Server: lxRelay, L4: "tcp", Port: *o.IP.Dport, Protocol: "dnp3"}
	if _, ok := l.functions[functionKey(functionOf(refused, o.Function))]; ok {
		t.Fatal("the refused function is in the draft")
	}
	// Known entries still fold: a repeat of a held function adds nothing
	// and does not count.
	held := lxObs(t, netobs.KindFunction, "192.0.2.10", "192.0.2.20", 1)
	if err := l.Observe(seq+1, held); err != nil || l.period.Overflow != 1 {
		t.Fatalf("held pair: %v, overflow %d", err, l.period.Overflow)
	}
	if err := l.Observe(seq+2, o); err != nil || l.period.Overflow != 2 {
		t.Fatalf("repeat: %v, overflow %d", err, l.period.Overflow)
	}
	// A new VLAN on a held address is growth: it folds while it fits, and
	// once it doesn't, it is refused the same way and the entry is left
	// as it was.
	next := seq + 3
	grew := false
	for v := 4094; v >= 0 && !grew; v-- { // bounded, so a regression fails here and doesn't hang (D6's row 5)
		vl := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 1)
		vl.L2.VLAN = ptr(v)
		over := l.period.Overflow
		if err := l.Observe(next, vl); err != nil {
			t.Fatal(err)
		}
		next++
		if l.period.Overflow != over {
			// The source's entry may still have grown; the refused one
			// is left as it was, without the VLAN.
			src := l.addresses[addrKey{"192.0.2.10", lxMaster}].VLANs
			dst := l.addresses[addrKey{"192.0.2.20", lxRelay}].VLANs
			if l.period.Overflow != 3 || (slices.Contains(src, v) && slices.Contains(dst, v)) {
				t.Fatalf("vlan growth refused: overflow %d, src %v, dst %v", l.period.Overflow, src, dst)
			}
			grew = true
			continue
		}
		// Not counted: both entries took the VLAN.
		src := l.addresses[addrKey{"192.0.2.10", lxMaster}].VLANs
		dst := l.addresses[addrKey{"192.0.2.20", lxRelay}].VLANs
		if !slices.Contains(src, v) || !slices.Contains(dst, v) {
			t.Fatalf("vlan %d refused and not counted: src %v, dst %v", v, src, dst)
		}
	}
	if !grew {
		t.Fatal("4095 VLANs on two held addresses and nothing overflowed")
	}
	// With the draft now within a few bytes of the bound, a new source
	// address alone, on an observation that learns no pair and whose
	// destination is held as it is, is refused and counted too.
	was := lists()
	end := lxObs(t, netobs.KindFlow, "198.51.100.200", "192.0.2.20", 1)
	end.Flow = &netobs.Flow{Phase: "end", End: "fin", Packets: 9, Bytes: 900, SynOnly: ptr(false)}
	if err := l.Observe(next, end); err != nil || l.period.Overflow != 4 || !bytes.Equal(lists(), was) {
		t.Fatalf("new source address: %v, overflow %d", err, l.period.Overflow)
	}
	// So are a new service and a new function between held addresses, and
	// a pair once its flow proves it: its start is held, which takes no
	// draft room, and its end is refused like any new entry.
	read := lxObs(t, netobs.KindFunction, "192.0.2.10", "192.0.2.20", 1)
	read.Function.Code, read.Function.Objects = 1, []string{"g60v1"}
	read.Node.FunctionClass, read.Node.DNP3NoSA = ClassifyFunction("dnp3", read.Function).Class, nil
	start := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 2)
	for i, step := range []struct {
		o    *netobs.Observation
		over int64
	}{
		{lxObs(t, netobs.KindService, "192.0.2.10", "192.0.2.20", 1), 5},
		{read, 6},
		{start, 6},
		{lxEnd(t, "192.0.2.10", "192.0.2.20", 2, false), 7},
	} {
		if err := step.o.ValidateStored(); err != nil {
			t.Fatal(err)
		}
		if err := l.Observe(next+1+uint64(i), step.o); err != nil || l.period.Overflow != step.over || !bytes.Equal(lists(), was) {
			t.Fatalf("step %d: %v, overflow %d, want %d", i, err, l.period.Overflow, step.over)
		}
	}
	d, err := l.Freeze("9999-12-31T23:59:59.999999999Z")
	if err != nil {
		t.Fatal(err)
	}
	if len(d) > netobs.MaxBaselineBytes {
		t.Fatalf("draft %d bytes", len(d))
	}
}

// D4-71: overflow saturates at MaxOverflow and never wraps.
func TestLearnerOverflowSaturates(t *testing.T) {
	l, seq, o := fill(t)
	var k netobs.LearnerCheckpoint
	if err := json.Unmarshal(checkpoint(t, l), &k); err != nil {
		t.Fatal(err)
	}
	b, err := netobs.DecodeBaseline(k.Draft)
	if err != nil {
		t.Fatal(err)
	}
	b.Period.Overflow = netobs.MaxOverflow
	if k.Draft, err = b.Encode(); err != nil {
		t.Fatal(err)
	}
	cp, err := k.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if l, err = RestoreLearner(lxConfig(), cp); err != nil {
		t.Fatal(err)
	}
	if err := l.Observe(seq, o); err != nil {
		t.Fatal(err)
	}
	if l.period.Overflow != netobs.MaxOverflow {
		t.Fatalf("overflow %d, want %d", l.period.Overflow, int64(netobs.MaxOverflow))
	}
	if _, err := l.Draft(); err != nil {
		t.Fatal(err)
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}

// A checkpoint restores only into its own run, and only whole.
func TestRestoreRefuses(t *testing.T) {
	l, _ := NewLearner(lxConfig())
	if err := l.Observe(1, lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20000)); err != nil {
		t.Fatal(err)
	}
	cp := checkpoint(t, l)
	for name, cfg := range map[string]func(*LearnerConfig){
		"version": func(c *LearnerConfig) { c.Version = 2 },
		"start":   func(c *LearnerConfig) { c.StartUTC = "2026-11-02T00:00:00Z" },
		"params":  func(c *LearnerConfig) { c.Params.TieGraceS++ },
		"sensor":  func(c *LearnerConfig) { c.SensorID = lxRelay },
	} {
		c := lxConfig()
		cfg(&c)
		if _, err := RestoreLearner(c, cp); err == nil {
			t.Errorf("%s: restored into another run", name)
		}
	}
	for name, edit := range map[string]func([]byte) []byte{
		"truncated":   func(b []byte) []byte { return b[:len(b)-1] },
		"whitespace":  func(b []byte) []byte { return bytes.Replace(b, []byte(`"pairs":[`), []byte(`"pairs": [`), 1) },
		"other table": func(b []byte) []byte { return bytes.Replace(b, []byte(Table), []byte("fc-classes/9"), 1) },
		"unfrozen end": func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"end_utc":"`+lxStart), []byte(`"end_utc":"2026-11-03T00:00:00Z`), 1)
		},
	} {
		if _, err := RestoreLearner(lxConfig(), edit(slices.Clone(cp))); err == nil {
			t.Errorf("%s: restored", name)
		}
	}
	if _, err := RestoreLearner(lxConfig(), cp); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestLearnerRefuses(t *testing.T) {
	if _, err := NewLearner(LearnerConfig{SensorID: lxSensor, Version: 0, StartUTC: lxStart, Params: lxConfig().Params}); err == nil {
		t.Error("version 0 accepted")
	}
	l, _ := NewLearner(lxConfig())
	other := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20000)
	other.SensorID = lxRelay
	// A refused observation is reported and folds nothing, but takes its
	// seq, so the node's cursor moves past it (D5-S1 on #561); fed again,
	// it is passed over.
	empty := must(l.Draft())
	if err := l.Observe(1, other); err == nil || l.Through() != 1 {
		t.Errorf("another sensor's observation: %v, through %d", err, l.Through())
	}
	if err := l.Observe(1, other); err != nil {
		t.Errorf("a refused seq fed again: %v", err)
	}
	bare := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20000)
	bare.Node = nil
	if err := l.Observe(2, bare); err == nil || l.Through() != 2 {
		t.Errorf("an observation without its node object: %v, through %d", err, l.Through())
	}
	if !bytes.Equal(must(l.Draft()), empty) {
		t.Error("a refused observation folded")
	}
	if _, err := l.Freeze("2026-10-01T00:00:00Z"); err == nil || l.Frozen() {
		t.Error("frozen before its start")
	}
	a, err := l.Freeze("2026-11-08T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := l.Freeze("2026-11-08T00:00:00Z"); err != nil || !bytes.Equal(a, b) {
		t.Errorf("freeze again: %v", err)
	}
	if _, err := l.Freeze("2026-11-09T00:00:00Z"); err == nil {
		t.Error("frozen twice at different times")
	}
}

// D3's S1 on #561: with room for a service but not for the new address it
// was seen at, the observation learns nothing and counts in overflow, so
// every entry's ends keep their address in the draft. A service is the
// entry that can be smaller than an address; a pair or a function, larger
// than any address, never fits where its address doesn't.
func TestLearnerNoEntryWithoutItsAddress(t *testing.T) {
	const v6 = "2001:db8:ffff:ffff:ffff:ffff:ffff:fff1"
	l, err := NewLearner(lxConfig())
	if err != nil {
		t.Fatal(err)
	}
	o := lxObs(t, netobs.KindService, "192.0.2.10", "192.0.2.20", 502)
	o.IP.Dst = v6 // the relay, seen at a second address
	svc := encodedLen(netobs.BaselineService{Server: lxRelay, L4: "tcp", Port: 502, Protocol: "dnp3", Basis: "content"})
	src := addressLen(&netobs.Address{IP: "192.0.2.10", Endpoint: lxMaster, VLANs: []int{10}, LANs: []string{}})
	dst := addressLen(&netobs.Address{IP: v6, Endpoint: lxRelay, VLANs: []int{10}, LANs: []string{}})
	pair := netobs.Pair{Client: lxMaster, Server: lxRelay, L4: "tcp", Port: 502, Protocol: "dnp3"}
	if svc >= dst || encodedLen(pair)+1 <= dst {
		t.Fatalf("sizes: service %d, address %d, pair %d", svc, dst, encodedLen(pair))
	}
	// Room for the source address and the service, not for the
	// destination address.
	l.lists[listPairs].bytes = netobs.MaxBaselineBytes - l.size() - (src + svc)
	l.lists[listPairs].n = 1
	if err := l.Observe(1, o); err != nil {
		t.Fatal(err)
	}
	_, held := l.addresses[addrKey{v6, lxRelay}]
	if held || len(l.services) != 0 || l.period.Overflow != 1 {
		t.Errorf("address held %v, services %d, overflow %d", held, len(l.services), l.period.Overflow)
	}
}

// D1's ruling on A2 (D4-71): a TCP start is held until its flow shows it
// was not only a dial. A SYN-only probe learns no pair, so a real session
// on that pair after acknowledgement alerts as unknown-pair (the
// detector's test); a completed session, or one with a decoded function,
// is learned; a start still unproven at the period's end is not.
func TestLearnerHoldsStarts(t *testing.T) {
	master, relay := "192.0.2.10", "192.0.2.20"
	pair := func(port int) netobs.Pair {
		return netobs.Pair{Client: lxMaster, Server: lxRelay, L4: "tcp", Port: port, Protocol: "dnp3"}
	}
	l, _ := NewLearner(lxConfig())
	feed := func(seq uint64, o *netobs.Observation) {
		t.Helper()
		if err := l.Observe(seq, o); err != nil {
			t.Fatal(err)
		}
	}
	feed(1, lxObs(t, netobs.KindFlow, master, relay, 23)) // a SYN probe
	feed(2, lxEnd(t, master, relay, 23, true))
	feed(3, lxObs(t, netobs.KindFlow, master, relay, 20000)) // a completed session
	if l.pairs[pair(20000)] {
		t.Fatal("a start learned before its flow proved it")
	}
	feed(4, lxEnd(t, master, relay, 20000, false))
	feed(5, lxObs(t, netobs.KindFlow, master, relay, 502)) // a session with a decoded function
	feed(6, lxObs(t, netobs.KindFunction, master, relay, 502))
	feed(7, lxObs(t, netobs.KindFlow, master, relay, 102)) // unproven at the period's end
	switch {
	case l.pairs[pair(23)]:
		t.Error("a SYN-only probe was learned")
	case !l.pairs[pair(20000)] || !l.pairs[pair(502)]:
		t.Errorf("a proven pair was not learned: %v", l.pairs)
	case len(l.held) != 1 || l.period.Overflow != 0:
		t.Errorf("held %d, overflow %d", len(l.held), l.period.Overflow)
	}
	cp := checkpoint(t, l)
	if !bytes.Contains(cp, []byte(`"held":[{"src":"192.0.2.10","sport":51234,"dst":"192.0.2.20","pair":{`)) {
		t.Errorf("the held start is not in the checkpoint: %s", cp[len(cp)-200:])
	}
	if _, err := l.Freeze("2026-11-08T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if l.pairs[pair(102)] || len(l.held) != 0 || !bytes.Contains(checkpoint(t, l), []byte(`"held":[]`)) {
		t.Error("a start unproven at the period's end was learned or kept")
	}
}

// A full hold refuses the next start, which counts in overflow and so
// fails closed; the same flow started again takes no new slot, and an end
// frees one.
func TestLearnerHoldBound(t *testing.T) {
	l, _ := NewLearner(lxConfig())
	start := func(sport int) *netobs.Observation {
		o := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20000)
		o.IP.Sport = ptr(sport)
		return o
	}
	seq := uint64(0)
	feed := func(o *netobs.Observation, over int64) {
		t.Helper()
		seq++
		if err := l.Observe(seq, o); err != nil || l.period.Overflow != over {
			t.Fatalf("seq %d: %v, overflow %d, want %d", seq, err, l.period.Overflow, over)
		}
	}
	for i := range netobs.MaxHeldStarts {
		feed(start(1000+i), 0)
	}
	feed(start(1000+netobs.MaxHeldStarts), 1) // full
	feed(start(1000), 1)                      // a flow held already
	end := lxEnd(t, "192.0.2.10", "192.0.2.20", 20000, true)
	end.IP.Sport = ptr(1000)
	feed(end, 1)
	feed(start(1000+netobs.MaxHeldStarts), 1) // a slot is free
	if len(l.held) != netobs.MaxHeldStarts || len(l.pairs) != 0 {
		t.Fatalf("held %d, pairs %d", len(l.held), len(l.pairs))
	}
	if b := checkpoint(t, l); len(b) > netobs.MaxLearnerCheckpointBytes {
		t.Fatalf("checkpoint %d bytes", len(b))
	}
}

// D6's row 1 (L2): an observation both tied to the node's own session and
// seen while degraded counts as the node's own, first (§2.2).
func TestLearnerExclusionOrder(t *testing.T) {
	l, _ := NewLearner(lxConfig())
	o := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 22)
	o.Node.PlatformSession = &netobs.PlatformSession{InvocationID: "inv-1", Tie: "connection"}
	o.Coverage.Degraded = []string{"drops-driver"}
	if err := l.Observe(1, o); err != nil || l.period.PlatformSession != 1 || l.period.Degraded != 0 {
		t.Fatalf("%v: platform_session %d, degraded %d", err, l.period.PlatformSession, l.period.Degraded)
	}
}

// D6's row 2 (L8): one function with its objects in two orders, or with a
// duplicate, is one entry.
func TestLearnerFunctionObjectsSorted(t *testing.T) {
	l, _ := NewLearner(lxConfig())
	for i, objects := range [][]string{{"g12v1", "g1v2"}, {"g1v2", "g12v1"}, {"g1v2", "g12v1", "g1v2"}} {
		o := lxObs(t, netobs.KindFunction, "192.0.2.10", "192.0.2.20", 20000)
		o.Function.Objects = objects
		if err := l.Observe(uint64(i+1), o); err != nil {
			t.Fatal(err)
		}
	}
	if len(l.functions) != 1 {
		t.Fatalf("%d entries", len(l.functions))
	}
}

// D6's row 3 (L11): the bound is exact to the byte. With room for exactly
// the first service, it is taken and the draft's accounting reaches
// MaxBaselineBytes; with one byte less, it is refused.
func TestLearnerBoundExact(t *testing.T) {
	svc := encodedLen(netobs.BaselineService{Server: lxRelay, L4: "tcp", Port: 1, Protocol: "dnp3", Basis: "content"})
	for _, short := range []int{0, 1} {
		l, _ := NewLearner(lxConfig())
		if err := l.Observe(1, lxEnd(t, "192.0.2.10", "192.0.2.20", 1, false)); err != nil { // both addresses, no pair
			t.Fatal(err)
		}
		l.lists[listPairs].bytes, l.lists[listPairs].n = netobs.MaxBaselineBytes-l.size()-svc+short, 1
		if err := l.Observe(2, lxObs(t, netobs.KindService, "192.0.2.10", "192.0.2.20", 1)); err != nil {
			t.Fatal(err)
		}
		taken := len(l.services) == 1
		if taken != (short == 0) || (taken && l.size() != netobs.MaxBaselineBytes) || l.period.Overflow != int64(short) {
			t.Errorf("short %d: taken %v, size %d, overflow %d", short, taken, l.size(), l.period.Overflow)
		}
	}
}

// D6's row 4 (L13): with room for the destination's growth but not for the
// source's new address, the destination still grows, and the observation
// counts in overflow.
func TestLearnerDestinationGrowsAlone(t *testing.T) {
	l, _ := NewLearner(lxConfig())
	if err := l.Observe(1, lxEnd(t, "192.0.2.10", "192.0.2.20", 1, false)); err != nil {
		t.Fatal(err)
	}
	src := addressLen(&netobs.Address{IP: "198.51.100.200", Endpoint: "addr:198.51.100.200", VLANs: []int{20}, LANs: []string{}})
	grow := addressLen(&netobs.Address{IP: "192.0.2.20", Endpoint: lxRelay, VLANs: []int{10, 20}, LANs: []string{}}) - l.addrLen[addrKey{"192.0.2.20", lxRelay}]
	if grow >= src+1 {
		t.Fatalf("sizes: growth %d, new address %d", grow, src)
	}
	l.lists[listPairs].bytes, l.lists[listPairs].n = netobs.MaxBaselineBytes-l.size()-grow, 1
	o := lxEnd(t, "198.51.100.200", "192.0.2.20", 1, false)
	o.L2.VLAN = ptr(20)
	if err := l.Observe(2, o); err != nil {
		t.Fatal(err)
	}
	_, srcHeld := l.addresses[addrKey{"198.51.100.200", "addr:198.51.100.200"}]
	if srcHeld || !slices.Contains(l.addresses[addrKey{"192.0.2.20", lxRelay}].VLANs, 20) || l.period.Overflow != 1 {
		t.Errorf("source held %v, destination VLANs %v, overflow %d", srcHeld, l.addresses[addrKey{"192.0.2.20", lxRelay}].VLANs, l.period.Overflow)
	}
}

// D6's A1, confirmed by D1 (C13 §14 item 14): a midstream DNP3 flow first
// seen on the outstation's response has the outstation as its src, but its
// function is the master's request and its service the outstation's, so
// the learner learns master→outstation on the server's port, adds no pair,
// and keys nothing on the master's ephemeral port.
func TestLearnerMidstreamOrientedByRole(t *testing.T) {
	l, _ := NewLearner(lxConfig())
	flow := lxObs(t, netobs.KindFlow, "192.0.2.20", "192.0.2.10", 51234) // the response: outstation to master
	flow.IP.Sport, flow.Direction = ptr(20000), netobs.DirectionMidstream
	fn := lxObs(t, netobs.KindFunction, "192.0.2.10", "192.0.2.20", 20000) // the request, master to outstation
	fn.Direction = netobs.DirectionMidstream
	svc := lxObs(t, netobs.KindService, "192.0.2.10", "192.0.2.20", 20000) // the outstation's service
	svc.Direction = netobs.DirectionMidstream
	for i, o := range []*netobs.Observation{flow, fn, svc} {
		if err := o.ValidateStored(); err != nil {
			t.Fatal(err)
		}
		if err := l.Observe(uint64(i+1), o); err != nil {
			t.Fatal(err)
		}
	}
	b, err := netobs.DecodeBaseline(must(l.Draft()))
	if err != nil {
		t.Fatal(err)
	}
	want := netobs.Pair{Client: lxMaster, Server: lxRelay, L4: "tcp", Port: 20000, Protocol: "dnp3"}
	switch {
	case len(b.Pairs) != 0 || len(l.held) != 0:
		t.Errorf("a midstream flow learned or held a pair: %v", b.Pairs)
	case len(b.Functions) != 1 || b.Functions[0].Pair != want:
		t.Errorf("functions %v, want one on %v", b.Functions, want)
	case len(b.Services) != 1 || b.Services[0].Server != lxRelay || b.Services[0].Port != 20000:
		t.Errorf("services %v, want the relay's on 20000", b.Services)
	case bytes.Contains(must(l.Draft()), []byte("51234")):
		t.Error("an entry is keyed on the master's ephemeral port")
	}
}

// lxUDP is a stored UDP flow start from src to dst's dport: no direction,
// as C13 has it, and an undecoded protocol.
func lxUDP(t testing.TB, src string, sport int, dst string, dport int) *netobs.Observation {
	t.Helper()
	o := lxObs(t, netobs.KindFlow, src, dst, dport)
	o.IP.L4, o.IP.Sport, o.Direction, o.Protocol = "udp", ptr(sport), netobs.DirectionNone, "unknown"
	if err := o.ValidateStored(); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	return o
}

// D1 in D4-71: a UDP start learns its pair at once, from the first
// datagram's sender, and is never held. In order, the client's pair is
// learned. A capture that begins on the reply learns the reversed pair,
// on the client's port, which is the stated limit (§2.2, §8). A UDP start
// whose address is refused learns no pair (D3's S1).
func TestLearnerUDPStart(t *testing.T) {
	l, _ := NewLearner(lxConfig())
	for i, o := range []*netobs.Observation{
		lxUDP(t, "192.0.2.10", 40000, "192.0.2.20", 123), // in order: the client's request
		lxUDP(t, "192.0.2.20", 161, "192.0.2.10", 50000), // reply first: the server's datagram
	} {
		if err := l.Observe(uint64(i+1), o); err != nil {
			t.Fatal(err)
		}
	}
	inOrder := netobs.Pair{Client: lxMaster, Server: lxRelay, L4: "udp", Port: 123, Protocol: "unknown"}
	reversed := netobs.Pair{Client: lxRelay, Server: lxMaster, L4: "udp", Port: 50000, Protocol: "unknown"}
	if !l.pairs[inOrder] || !l.pairs[reversed] || len(l.pairs) != 2 || len(l.held) != 0 {
		t.Fatalf("pairs %v, held %d", l.pairs, len(l.held))
	}
	if !bytes.Contains(checkpoint(t, l), []byte(`"held":[]`)) {
		t.Fatal("a UDP start was held")
	}
	// The other half: a TCP start is still held, not learned.
	if err := l.Observe(3, lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20000)); err != nil {
		t.Fatal(err)
	}
	if len(l.held) != 1 || len(l.pairs) != 2 {
		t.Fatalf("TCP start: held %d, pairs %d", len(l.held), len(l.pairs))
	}
	// D6's U4, in 2a: with both addresses held and no room for the pair,
	// a UDP start learns nothing and counts once in overflow.
	room, _ := NewLearner(lxConfig())
	if err := room.Observe(1, lxEnd(t, "192.0.2.10", "192.0.2.20", 1, false)); err != nil {
		t.Fatal(err)
	}
	room.lists[listPairs].bytes, room.lists[listPairs].n = netobs.MaxBaselineBytes-room.size(), 1
	if err := room.Observe(2, lxUDP(t, "192.0.2.10", 40000, "192.0.2.20", 123)); err != nil {
		t.Fatal(err)
	}
	if len(room.pairs) != 0 || room.period.Overflow != 1 {
		t.Fatalf("no room for the pair: pairs %d, overflow %d", len(room.pairs), room.period.Overflow)
	}
	// With no room for its new address, a UDP start learns no pair.
	full, _ := NewLearner(lxConfig())
	full.lists[listPairs].bytes, full.lists[listPairs].n = netobs.MaxBaselineBytes-full.size(), 1
	if err := full.Observe(1, lxUDP(t, "192.0.2.10", 40000, "192.0.2.20", 123)); err != nil {
		t.Fatal(err)
	}
	if len(full.pairs) != 0 || full.period.Overflow != 1 {
		t.Fatalf("pairs %d, overflow %d", len(full.pairs), full.period.Overflow)
	}
}

// D6's rows on the hold: a start for a pair already learned holds nothing
// (H8); a start with no source port has no flow to prove it, so it is
// neither held nor counted (H11); and a function's pair is its request's,
// client to server's port, whatever the ports' order (M1).
func TestLearnerHoldEdges(t *testing.T) {
	l, _ := NewLearner(lxConfig())
	for i, o := range []*netobs.Observation{
		lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20000),
		lxEnd(t, "192.0.2.10", "192.0.2.20", 20000, false),
		lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20000), // known now
	} {
		if err := l.Observe(uint64(i+1), o); err != nil {
			t.Fatal(err)
		}
	}
	if len(l.pairs) != 1 || len(l.held) != 0 {
		t.Fatalf("a known pair's start: pairs %d, held %d", len(l.pairs), len(l.held))
	}
	bare := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20001)
	bare.IP.Sport = nil // not storable; the learner still neither holds nor counts it
	if err := l.Observe(4, bare); err != nil || len(l.held) != 0 || l.period.Overflow != 0 {
		t.Fatalf("no sport: %v, held %d, overflow %d", err, len(l.held), l.period.Overflow)
	}
	fn := lxObs(t, netobs.KindFunction, "192.0.2.10", "192.0.2.20", 20000)
	fn.IP.Sport, fn.Direction = ptr(1024), netobs.DirectionMidstream // the master on a port below the server's, midstream (D6's M1, in 2a)
	if err := l.Observe(5, fn); err != nil {
		t.Fatal(err)
	}
	want := netobs.Pair{Client: lxMaster, Server: lxRelay, L4: "tcp", Port: 20000, Protocol: "dnp3"}
	if len(l.functions) != 1 || l.functions[functionKey(functionOf(want, fn.Function))].Pair != want {
		t.Fatalf("functions %v", l.functions)
	}
	low := lxObs(t, netobs.KindFunction, "192.0.2.10", "192.0.2.20", 502)
	low.IP.Sport = ptr(20000) // and above it
	if err := l.Observe(6, low); err != nil {
		t.Fatal(err)
	}
	want.Port = 502
	if _, ok := l.functions[functionKey(functionOf(want, low.Function))]; !ok || len(l.functions) != 2 {
		t.Fatalf("functions %v", l.functions)
	}
}
