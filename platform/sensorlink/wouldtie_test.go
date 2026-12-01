package sensorlink

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/modules/detection/netdetect"
)

// node.would_tie's link side (C13 0.4 CH-60, Q-6; P4-4-INT-D5b), desk
// only: the test-only source on the rig's clocks; no sensor and no device.
// Every run here is a 0.4 run unless a case says otherwise, since the
// field is written only on a record stamped 0.4 or later.

// outsideKeys runs the rig's stored observations of the node's flow from
// sport through a detector of their own, so that no other flow's alert
// coalesces with theirs, and returns the asset_id of each
// own-session-outside-record alert: the key the alert goes under.
func outsideKeys(t *testing.T, r *rig, sport int) []string {
	t.Helper()
	d, err := netdetect.NewDetector(netdetect.DetectorConfig{SensorID: testSensor, NodeID: event.NodeID(testNode), Stream: event.Stream(obsStream),
		Params:        netobs.BaselineParams{TieGraceS: netobs.DefaultTieGraceS, CoalesceWindowS: netobs.DefaultCoalesceWindowS},
		NodeAddresses: []string{nodeAddr}, NodeMACs: []string{"02:00:00:00:00:01"}, NodeVLANs: []int{10},
		Endpoints: []netdetect.Endpoint{{AssetID: relay, Destination: netdetect.Destination{Addr: endpoint.Addr().String(), L4: "tcp", Port: int(endpoint.Port())}}}})
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, st := range stored(t, r.s) {
		var e event.Event
		if err := json.Unmarshal(st.Event, &e); err != nil {
			t.Fatal(err)
		}
		o, err := netobs.ObservationFromEvent(&e)
		if err != nil {
			t.Fatal(err)
		}
		if o.IP == nil || o.IP.Sport == nil || *o.IP.Sport != sport {
			continue
		}
		as, err := d.Observe(e.ID, o)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range as {
			if a.Rule == netobs.RuleOwnSessionOutsideRecord {
				keys = append(keys, a.AssetID)
			}
		}
	}
	return keys
}

// keyed checks sport's one stored record's would_tie and its alert's key:
// the value under that key, or "" under the relay's own.
func keyed(t *testing.T, r *rig, sport int, want string) {
	t.Helper()
	nd := r.startOf(sport)
	if nd.WouldTie != want || nd.PlatformSession != nil {
		t.Fatalf("port %d: would_tie %q, tie %+v; want %q, untied", sport, nd.WouldTie, nd.PlatformSession, want)
	}
	key := want
	if key == "" {
		key = relay
	}
	if ks := outsideKeys(t, r, sport); len(ks) != 1 || ks[0] != key {
		t.Fatalf("port %d: own-session-outside-record keys %v, want [%s]", sport, ks, key)
	}
}

// skewRun is a 0.4 run (minor) dispatched while sensor-clock-skew stands:
// the sensor's clock o behind the node's from its hello, and with second
// set, one tick at o and one at second after it, so that E is o and the
// latest sample second. Its Result comes 40 s after the dispatch, with the
// session at [start, start + 2 s] from the node's port 40001.
type skewRun struct {
	t     *testing.T
	r     *rig
	p     *peer
	o     time.Duration
	minor string
	start time.Time
	seq   int
}

func newSkewRun(t *testing.T, minor string, o, second time.Duration) *skewRun {
	r, _ := holdRig02(t)
	r.minor = minor
	h := r.helloO(o)
	h.Schema = minor
	k := &skewRun{t: t, r: r, p: r.accepted(h), o: o, minor: minor}
	if second != 0 {
		r.tickO(k.p, o, 0, 0)
		r.tickO(k.p, second, 0, 0)
	}
	if r.l.standing() == "" {
		t.Fatal("no cause stands")
	}
	if err := r.l.Dispatch(bg, HoldRun{RequestID: "req-1", AssetID: relay, Endpoint: endpoint, L4: "tcp"}); err != nil {
		t.Fatal(err)
	}
	k.start = r.now()
	return k
}

// flow sends a flow start from the node's port sport to the relay, which
// happened at at on the node's clock: stamped at - o on the sensor's.
func (k *skewRun) flow(sport int, at time.Time) {
	k.t.Helper()
	k.seq++
	o := ownFlow02(k.seq, sport, at.Add(-k.o), false)
	o.Schema = k.minor
	k.p.send(o)
	k.p.taken()
}

// spoof sends a flow from the node's port sport, started at at on the
// node's clock, and its fin end: a flow from another port than the
// session's that ended with data, which no rule of the hold ties and which
// does not wait as a failed dial.
func (k *skewRun) spoof(sport int, at time.Time) {
	k.t.Helper()
	k.flow(sport, at)
	k.seq++
	o := ownFlow02(k.seq, sport, at.Add(-k.o), true)
	o.Schema = k.minor
	end03(o)
	k.p.send(o)
	k.p.taken()
}

func (k *skewRun) result() Released {
	k.t.Helper()
	k.r.pass(40 * time.Second)
	s := Session{InvocationID: inv1, StartedAt: k.start, EndedAt: k.start.Add(2 * time.Second), Connected: true,
		Local: netip.AddrPortFrom(netip.MustParseAddr(nodeAddr), 40001), ConnectedAt: k.start}
	rel, err := k.r.l.Result(bg, "req-1", s)
	if err != nil {
		k.t.Fatal(err)
	}
	return rel
}

// TestWouldTieCappedWindow, Q-6 (D3's condition 4) with its cap leg: the
// sensor's clock 10 minutes behind, |E| far above the cap. Of the flows
// held by a run dispatched under skew and released untied at its Result,
// the run's own and a spoofed one inside the window widened by g are
// marked clock-skew and alert under it; a spoofed flow just outside the
// window plus g, and one after the Result outside the window plus the cap
// plus g, have no
// would_tie and alert under the relay's own key. Controls: a link that
// marks every flow committed during skew; one that widens by the uncapped
// |E|; one that holds nothing under skew, so the flows commit before the
// window is known (none marked); and a 0.3 run, on which no mark is
// written, nor refused.
func TestWouldTieCappedWindow(t *testing.T) {
	run := func(t *testing.T, minor string) *rig {
		k := newSkewRun(t, minor, 10*time.Minute, 0)
		k.flow(40001, k.start.Add(time.Second))
		k.spoof(40002, k.start.Add(time.Second))   // spoofed, inside
		k.flow(40003, k.start.Add(33*time.Second)) // the window's end + g + 1 s
		if rel := k.result(); !rel.Skewed {
			t.Fatalf("released %+v: the window not refused", rel)
		}
		// After the Result, decided from the memory: the run holds at most
		// HoldFlowCap flows.
		k.flow(40004, k.start.Add(63*time.Second)) // the window's end + cap + g + 1 s
		return k.r
	}
	r := run(t, netobs.Identifier04)
	keyed(t, r, 40001, netobs.AggregateClockSkew)
	keyed(t, r, 40002, netobs.AggregateClockSkew)
	keyed(t, r, 40003, "")
	keyed(t, r, 40004, "")
	if st := r.l.Stats().Hold; st.WouldTieMarked != 2 || st.WouldTieRefused != 0 || st.WouldTieRuns != 1 {
		t.Fatalf("hold %+v", st)
	}
	t.Run("control: every flow committed during skew marked", func(t *testing.T) {
		withSeam(t, &wouldTieAll)
		if nd := run(t, netobs.Identifier04).one(40003); nd.WouldTie == "" {
			t.Fatal("the control left the flow outside the window unmarked")
		}
	})
	t.Run("control: widened by the uncapped |E|", func(t *testing.T) {
		withSeam(t, &wouldTieUncapped)
		if nd := run(t, netobs.Identifier04).one(40004); nd.WouldTie == "" {
			t.Fatal("the control left the flow outside the capped window unmarked")
		}
	})
	t.Run("control: nothing held under skew", func(t *testing.T) {
		withSeam(t, &skewDispatchNoHold)
		if nd := run(t, netobs.Identifier04).startOf(40002); nd.WouldTie != "" || !nd.Skewed {
			t.Fatalf("the control marked a flow committed before its window was known: %+v", nd)
		}
	})
	t.Run("a 0.3 run", func(t *testing.T) {
		r := run(t, netobs.Identifier03)
		if nd := r.startOf(40002); nd.WouldTie != "" || !nd.Skewed {
			t.Fatalf("a 0.3 record marked: %+v", nd)
		}
		if st := r.l.Stats().Hold; st.WouldTieRefused != 0 {
			t.Fatalf("a 0.3 record's mark was decided and refused, %d times, not gated", st.WouldTieRefused)
		}
	})
}

// TestWouldTieCapBoundary: the cap is 30 s, and the cap plus the node's g
// is at most 60 s. With E 10 minutes and the latest sample 30 s from it
// (and the K move of 30 s that raised the floor past the flow), a flow
// inside the window is marked; at 30 s and 1 ms it is not. A link whose g
// is 45 s has a cap of 15 s. Control: a cap that is not lowered with g.
func TestWouldTieCapBoundary(t *testing.T) {
	if WouldTieCap != 30*time.Second || WouldTieCap+netobs.DefaultTieGraceS*time.Second > WouldTieWiden || WouldTieWiden != 60*time.Second {
		t.Fatalf("cap %s, g %ds, widening %s", WouldTieCap, netobs.DefaultTieGraceS, WouldTieWiden)
	}
	for _, tc := range []struct {
		d    time.Duration
		want string
	}{{WouldTieCap, netobs.AggregateClockSkew}, {WouldTieCap + time.Millisecond, ""}} {
		k := newSkewRun(t, netobs.Identifier04, 10*time.Minute, 10*time.Minute+tc.d)
		k.flow(40001, k.start.Add(time.Second))
		k.result()
		if st := k.r.l.SkewStats(); st.FloorBy != skewMoved || k.r.l.skew.floorMove != tc.d {
			t.Fatalf("floor by %q moved %s, want by a K move of %s", st.FloorBy, k.r.l.skew.floorMove, tc.d)
		}
		if nd := k.r.one(40001); nd.WouldTie != tc.want {
			t.Fatalf("a displacement of %s: would_tie %q, want %q", tc.d, nd.WouldTie, tc.want)
		}
	}
	r, _ := holdRig02With(t, func(o *Options) { o.Hold.TieGrace = 45 * time.Second })
	if c := r.l.wouldCap(); c != 15*time.Second {
		t.Fatalf("cap %s with g 45 s, want 15 s", c)
	}
}

// TestWouldTieDisplacement, Q-6's displacement legs (D3's B1), each
// unmarked, with its alert under the relay's own key: (i) both clocks
// stepped back 10 minutes after the run's Result, and a spoofed flow
// stamped inside the run's recorded window; (ii) the sensor's clock
// stepped by 10 minutes before E catches up, the latest sample 10 minutes
// from E. Control: a link that widens by the cap and compares across the
// move, which marks both. (iii), a short-break record, is
// TestWouldTieBacklog's.
func TestWouldTieDisplacement(t *testing.T) {
	i := func(t *testing.T) *rig {
		k := newSkewRun(t, netobs.Identifier04, 10*time.Minute, 0)
		k.result()
		k.r.addWall(-10 * time.Minute) // the node's clock; the sensor's stamp placed inside the window
		k.flow(40002, k.start.Add(time.Second))
		return k.r
	}
	ii := func(t *testing.T) *rig {
		k := newSkewRun(t, netobs.Identifier04, 10*time.Minute, 20*time.Minute)
		k.flow(40001, k.start.Add(time.Second))
		k.result()
		return k.r
	}
	port := map[string]int{"(i) both clocks stepped back": 40002, "(ii) the sensor's clock stepped": 40001}
	for name, run := range map[string]func(*testing.T) *rig{"(i) both clocks stepped back": i, "(ii) the sensor's clock stepped": ii} {
		t.Run(name, func(t *testing.T) {
			keyed(t, run(t), port[name], "")
			t.Run("control: widened by the cap across the move", func(t *testing.T) {
				withSeam(t, &wouldTieWidenCap)
				if nd := run(t).one(port[name]); nd.WouldTie != netobs.AggregateClockSkew {
					t.Fatalf("the control did not mark: %+v", nd)
				}
			})
		})
	}
}

// lateFlow is a spoofed flow from port 40002 that arrives after k's
// Result, at the window's start + 1 s: no run holds it, and it commits
// untied with node.skewed, decided from the memory.
func (k *skewRun) lateFlow() *netobs.Node {
	k.t.Helper()
	k.flow(40002, k.start.Add(time.Second))
	return k.r.one(40002)
}

// TestWouldTieMemory, Q-6's memory, horizon and start legs (§4.4): a
// spoofed flow that arrives after its run's Result is marked from the
// memory while the run is in it. With WouldTieRuns - 1 later runs added
// it is marked; with WouldTieRuns it is evicted, counted, and the flow is
// unmarked. At 15 minutes after the Result on the monotonic clock it is
// marked, and 1 ms later unmarked; with the wall clock stepped back by the
// whole horizon meanwhile (the measures set aside, so the horizon alone
// decides), unmarked. After a node start the memory is empty. Controls: a
// memory that is never trimmed, which marks on overflow; one that never
// expires; one whose horizon runs on the wall clock.
func TestWouldTieMemory(t *testing.T) {
	fill := func(k *skewRun, n int) {
		l := k.r.l
		l.cmu.Lock()
		defer l.cmu.Unlock()
		for j := range n {
			ep := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.30"), uint16(1000+j))
			l.wouldAdd(wouldRun{run: HoldRun{RequestID: fmt.Sprintf("fill-%d", j), Endpoint: ep, L4: "tcp"}, mono: l.opt.Monotonic()})
		}
	}
	over := func(t *testing.T, n int) (*netobs.Node, HoldStats) {
		k := newSkewRun(t, netobs.Identifier04, 10*time.Minute, 0)
		k.result()
		fill(k, n)
		return k.lateFlow(), k.r.l.Stats().Hold
	}
	if nd, st := over(t, WouldTieRuns-1); nd.WouldTie != netobs.AggregateClockSkew || st.WouldTieEvicted != 0 {
		t.Fatalf("at the bound: %+v, evicted %d", nd, st.WouldTieEvicted)
	}
	if nd, st := over(t, WouldTieRuns); nd.WouldTie != "" || st.WouldTieEvicted != 1 || st.WouldTieRuns != WouldTieRuns {
		t.Fatalf("past the bound: %+v, %+v", nd, st)
	}
	t.Run("control: a memory never trimmed", func(t *testing.T) {
		withSeam(t, &wouldTieNoEvict)
		if nd, _ := over(t, WouldTieRuns); nd.WouldTie == "" {
			t.Fatal("the control did not mark on overflow")
		}
	})
	horizon := func(t *testing.T, after time.Duration, wallBack bool) *netobs.Node {
		k := newSkewRun(t, netobs.Identifier04, 10*time.Minute, 0)
		k.result()
		if wallBack {
			k.r.clk.add(after) // the monotonic clock alone: the wall clock stepped back by after
		} else {
			k.r.pass(after)
		}
		return k.lateFlow()
	}
	if nd := horizon(t, WouldTieHorizon, false); nd.WouldTie != netobs.AggregateClockSkew {
		t.Fatalf("at the horizon: %+v", nd)
	}
	if nd := horizon(t, WouldTieHorizon+time.Millisecond, false); nd.WouldTie != "" {
		t.Fatalf("past the horizon: %+v", nd)
	}
	t.Run("the wall clock stepped back", func(t *testing.T) {
		withSeam(t, &wouldTieWidenCap) // the horizon alone decides
		if nd := horizon(t, WouldTieHorizon+time.Millisecond, true); nd.WouldTie != "" {
			t.Fatalf("past the monotonic horizon: %+v", nd)
		}
		t.Run("control: the horizon on the wall clock", func(t *testing.T) {
			withSeam(t, &wouldTieWallHorizon)
			if nd := horizon(t, WouldTieHorizon+time.Millisecond, true); nd.WouldTie == "" {
				t.Fatal("the control did not mark")
			}
		})
	})
	t.Run("control: a memory that never expires", func(t *testing.T) {
		withSeam(t, &wouldTieNoHorizon)
		if nd := horizon(t, WouldTieHorizon+time.Millisecond, false); nd.WouldTie == "" {
			t.Fatal("the control did not mark")
		}
	})
	t.Run("after a node start", func(t *testing.T) {
		r, _ := holdRig02(t)
		s := newSim(r)
		s.minor, s.off = netobs.Identifier04, -10*time.Minute
		s.connect(true)
		s.pass(20 * time.Second)
		ss := s.dialFails(1, 2*time.Second)
		if n := len(r.l.hold.would); n != 1 {
			t.Fatalf("%d runs in the memory before the start", n)
		}
		s.cut()
		r.restart()
		s.connect(true)
		s.flow(40002, ss.StartedAt.Add(time.Second+s.off), time.Time{}, false)
		s.p.taken()
		if nd := r.one(40002); nd.WouldTie != "" || len(r.l.hold.would) != 0 {
			t.Fatalf("after the start: %+v, %d in the memory", nd, len(r.l.hold.would))
		}
	})
}

// longBreakKeyed is TestBreakOverBoundNoTie's alert-key leg (D6's B2 on
// #719, as C13 0.4 §4.5 reads T-7): a break longer than backlog_tie_s, a
// dial that fails in it, and a backlog record of the node's own flow made
// inside the break and stamped in the dial's window, on a 0.4 run: marked
// sensor-records-late, its alert under it. Control: a memory that holds
// only runs released while skew stood, which leaves it unmarked, under the
// relay's own key.
func longBreakKeyed(t *testing.T) {
	long := func(t *testing.T) *rig {
		r, _ := cut20At(t, netobs.Identifier04, 61*time.Second, func(b time.Time) time.Time { return b.Add(6 * time.Second) })
		return r
	}
	r := long(t)
	backlogUntied(t, r.one(40001))
	keyed(t, r, 40001, netobs.AggregateRecordsLate)
	t.Run("control: only runs released under skew in the memory", func(t *testing.T) {
		withSeam(t, &wouldTieSkewOnly)
		keyed(t, long(t), 40001, "")
	})
}

// TestWouldTieBacklog: Q-6 (iii): a
// short break whose record's made_utc + E lies 10 minutes outside it:
// unmarked, its own key. Precedence (D6's N6): the long break read while
// sensor-clock-skew stands, the record carrying both causes, is marked
// sensor-records-late. The final body is checked (D5's (b) on #882): a
// mark C13 refuses, clock-skew on a backlog record, is not written, and is
// counted. Controls: for (iii), a link that widens by the cap across the
// displacement, which marks it; for
// precedence, a link that reads skew first; for the check, no check, which
// stores a body C13 refuses.
func TestWouldTieBacklog(t *testing.T) {
	short := func(t *testing.T) *rig {
		r, _ := cut20At(t, netobs.Identifier04, 20*time.Second, func(b time.Time) time.Time { return b.Add(-10 * time.Minute) })
		return r
	}
	t.Run("(iii) made 10 minutes outside a short break", func(t *testing.T) {
		r := short(t)
		backlogUntied(t, r.one(40001))
		keyed(t, r, 40001, "")
		t.Run("control: widened by the cap across the displacement", func(t *testing.T) {
			withSeam(t, &wouldTieWidenCap)
			if nd := short(t).one(40001); nd.WouldTie != netobs.AggregateRecordsLate {
				t.Fatalf("the control did not mark: %+v", nd)
			}
		})
	})
	both := func(t *testing.T) *rig {
		r, _ := holdRig02(t)
		s := newSim(r)
		s.minor, s.off = netobs.Identifier04, -10*time.Minute
		s.connect(true)
		s.pass(20 * time.Second)
		b := s.now()
		s.cut()
		s.pass(5 * time.Second)
		s.dialFails(1, 2*time.Second)
		s.flow(40001, b.Add(6*time.Second), b.Add(6*time.Second), false)
		s.pass(54 * time.Second)
		s.connect(true)
		if r.l.standing() == "" {
			t.Fatal("no skew stands")
		}
		return r
	}
	t.Run("precedence: both causes", func(t *testing.T) {
		r := both(t)
		backlogUntied(t, r.one(40001))
		keyed(t, r, 40001, netobs.AggregateRecordsLate)
		t.Run("control: skew read first", func(t *testing.T) {
			withSeam(t, &wouldTieSkewFirst)
			r := both(t)
			if nd := r.one(40001); nd.WouldTie != "" || r.l.Stats().Hold.WouldTieRefused != 1 {
				t.Fatalf("a mark C13 refuses: %+v, refused %d", nd, r.l.Stats().Hold.WouldTieRefused)
			}
			t.Run("control: no check of the final body", func(t *testing.T) {
				withSeam(t, &wouldTieNoCheck)
				r := both(t)
				st := stored(t, r.s)
				var e event.Event
				if err := json.Unmarshal(st[len(st)-1].Event, &e); err != nil {
					t.Fatal(err)
				}
				if _, err := netobs.DecodeStored(e.Netobs); err == nil {
					t.Fatal("the control stored a body C13 reads")
				}
			})
		})
	})
}

// end03 gives an end the counts a 0.3 or later end carries (C13 0.3).
func end03(o *netobs.Observation) {
	o.Flow.Packets, o.Flow.Bytes = 6, 420
	o.Flow.OrigPayload, o.Flow.RespPayload, o.Flow.OrigPkts, o.Flow.RespPkts = ptr(int64(100)), ptr(int64(80)), ptr(int64(3)), ptr(int64(3))
	o.Flow.ToDeviceOverlapOctets, o.Flow.RexmitInconsistent = ptr(int64(0)), ptr(int64(0))
	if o.Flow.SynOnly != nil && *o.Flow.SynOnly {
		o.Flow.Packets, o.Flow.Bytes = 1, 60
		*o.Flow.OrigPayload, *o.Flow.RespPayload, *o.Flow.OrigPkts, *o.Flow.RespPkts = 0, 0, 1, 0
	}
}

// startOf is the stored start of sport's flow.
func (r *rig) startOf(sport int) *netobs.Node {
	r.t.Helper()
	for _, o := range r.fromPort(sport) {
		if isStart(o) {
			return o.Node
		}
	}
	r.t.Fatalf("no stored start of port %d", sport)
	return nil
}

// cut20At is cut20 on a run of minor.
func cut20At(t *testing.T, minor string, brk time.Duration, made func(b time.Time) time.Time) (*rig, *netobs.Node) {
	r, s := breakRigAt(t, 30*time.Second, minor)
	b := s.now()
	s.cut()
	s.pass(5 * time.Second)
	s.dialFails(1, 2*time.Second)
	s.flow(40001, b.Add(6*time.Second), made(b), false) // a start: would_tie is decided on one
	s.pass(brk - 7*time.Second)
	s.connect(true)
	return r, r.one(40001)
}

// resync04 is a 0.4 resync record of the node's own flow from port 40001
// to the relay (C13 0.4 CH-62), why and its own cause counted; reversed,
// its src is the relay's end.
func resync04(seq int, why string, reversed bool) *netobs.Observation {
	o := nodeFlow02(seq)
	o.Schema, o.Protocol = netobs.Identifier04, "dnp3"
	o.IP.Sport = ptr(40001)
	cause := "header_crc"
	if why == "budget" {
		cause = "budget"
	}
	o.Flow = &netobs.Flow{Phase: "resync", DNP3Resync: &netobs.DNP3Resync{Why: why, Cause: cause,
		Counts: map[string]int64{cause: 2}, ScannedOctets: 4096}}
	if reversed {
		o.IP.Src, o.IP.Dst, o.IP.Sport, o.IP.Dport = o.IP.Dst, o.IP.Src, o.IP.Dport, o.IP.Sport
		o.L2.SrcMAC, o.L2.DstMAC = o.L2.DstMAC, o.L2.SrcMAC
	}
	return o
}

// heartbeat04 is a 0.4 heartbeat: 0.2's, with 0.3's frame stage and
// agent counts and 0.4's dnp3_resync_overflow.
func heartbeat04(seq int, packets, overflow uint64) *netobs.Heartbeat {
	h := heartbeat02(seq, packets)
	h.Schema = netobs.Identifier04
	h.FrameStage = &netobs.FrameStage{OverlapTableFull: z()}
	h.Agent.OverlapJoinRefused, h.Agent.OverlapUnjoined, h.Agent.DNP3ResyncOverflow = z(), z(), ptr(overflow)
	return h
}

// TestResyncStoredCountedTied, Q-10 (C13 0.4 §6.3) with D5's (d) on #882:
// over a 0.4 hello, a resync record of a tied flow is stored, takes its
// flow's tie, also when its src is the relay's end (CH-62, "Whose
// counts"), and is counted at commit; a why budget record raises the
// budget total. A 0.4 heartbeat with dnp3_resync_overflow 3 makes the
// budget total a lower bound; after a node start inside the run, both
// totals are lower bounds. Controls: a node that drops a resync record as
// an unknown phase; for the reversed leg, a hold keyed by src as the
// node's end.
func TestResyncStoredCountedTied(t *testing.T) {
	var p *peer
	run := func(t *testing.T) *rig {
		r, _ := holdRig02(t)
		r.minor = netobs.Identifier04
		if err := r.l.Dispatch(bg, HoldRun{RequestID: "req-1", AssetID: relay, Endpoint: endpoint, L4: "tcp"}); err != nil {
			t.Fatal(err)
		}
		h := r.agreeHello(live02())
		h.Schema = netobs.Identifier04
		p = r.accepted(h)
		f := nodeFlow02(1)
		f.Schema, f.IP.Sport = netobs.Identifier04, ptr(40001)
		p.send(f)
		p.taken()
		r.pass(30 * time.Second)
		if _, err := r.l.Result(bg, "req-1", session09(inv1, 40001, 0)); err != nil {
			t.Fatal(err)
		}
		p.send(resync04(2, "interval", false), resync04(3, "interval", true), resync04(4, "budget", false))
		p.taken()
		return r
	}
	r := run(t)
	var resyncs []*netobs.Observation
	for _, o := range storedObs(t, r.s) {
		if o.Flow != nil && o.Flow.Phase == "resync" {
			resyncs = append(resyncs, o)
		}
	}
	if len(resyncs) != 3 {
		t.Fatalf("%d resync records stored, want 3", len(resyncs))
	}
	for _, o := range resyncs {
		if o.Node.PlatformSession == nil || o.Node.PlatformSession.InvocationID != inv1 {
			t.Fatalf("a resync record from %s did not take its flow's tie: %+v", o.IP.Src, o.Node)
		}
	}
	if rs := r.l.Stats().Resync; rs.RunID != testRun || rs.Stored != 3 || rs.Budget != 1 || rs.StoredBound || rs.BudgetBound {
		t.Fatalf("status %+v", rs)
	}
	t.Run("a heartbeat states rows held back", func(t *testing.T) {
		r := run(t)
		p.send(heartbeat04(5, 10, 3))
		p.taken()
		if rs := r.l.Stats().Resync; rs.Overflow != 3 || !rs.BudgetBound || rs.StoredBound || rs.Budget != 1 {
			t.Fatalf("status %+v", rs)
		}
	})
	t.Run("after a node start inside the run", func(t *testing.T) {
		r := run(t)
		p.end()
		r.restart()
		h := r.agreeHello(resume(5, 5))
		h.Schema = netobs.Identifier04
		p := r.dial(enrolment())
		p.send(h)
		p.ack(4)
		p.send(resync04(5, "budget", false))
		p.taken()
		if rs := r.l.Stats().Resync; rs.Stored != 1 || rs.Budget != 1 || !rs.StoredBound || !rs.BudgetBound {
			t.Fatalf("status %+v", rs)
		}
	})
	// D6's N6 on #887: the totals are per run; a new run's first resync
	// record starts them again. Control: no reset at a new run.
	t.Run("a new run", func(t *testing.T) {
		next := func(t *testing.T) ResyncStats {
			r := run(t)
			p.end()
			h := r.agreeHello(run6())
			h.Schema = netobs.Identifier04
			p := r.accepted(h)
			o := resync04(1, "budget", false)
			o.RunID, o.Citation.CaptureID = testRun2, "ring:"+testRun2+":3"
			p.send(o)
			p.taken()
			return r.l.Stats().Resync
		}
		if rs := next(t); rs.RunID != testRun2 || rs.Stored != 1 || rs.Budget != 1 {
			t.Fatalf("status %+v; want run 6's own totals, 1 and 1", rs)
		}
		t.Run("control: no reset", func(t *testing.T) {
			withDrop(t, "resyncReset")
			if rs := next(t); rs.Stored != 4 {
				t.Fatalf("the control reset the totals: %+v", rs)
			}
		})
	})
	t.Run("control: dropped as an unknown phase", func(t *testing.T) {
		withSeam(t, &resyncUnknownPhase)
		if rs := run(t).l.Stats().Resync; rs.Stored != 0 {
			t.Fatalf("the control counted %d", rs.Stored)
		}
	})
	t.Run("control: keyed by src as the node's end", func(t *testing.T) {
		withSeam(t, &holdKeySrcOnly)
		for _, o := range storedObs(t, run(t).s) {
			if o.Flow != nil && o.Flow.Phase == "resync" && o.IP.Src != nodeAddr && o.Node.PlatformSession != nil {
				t.Fatal("the control tied the reversed record")
			}
		}
	})
}

// TestWouldTieRestoreAtEveryCut, the aggregating-flow legs owed from
// INT-D4b (D6's N2 on #878): the node's own stored records, with the flows
// the link marked clock-skew, give the same alert records from a detector
// restored at every cut as from one that ran without a stop. Controls (D6's
// B4 on #887): a detector started afresh at each cut in place of the
// restore, which differs at the first cut; and the records fed with
// node.would_tie cleared, which raise no alert under clock-skew.
func TestWouldTieRestoreAtEveryCut(t *testing.T) {
	k := newSkewRun(t, netobs.Identifier04, 10*time.Minute, 0)
	k.flow(40001, k.start.Add(time.Second))
	k.spoof(40002, k.start.Add(time.Second))
	k.flow(40003, k.start.Add(33*time.Second))
	k.result()
	k.flow(40005, k.start.Add(time.Second))
	k.flow(40006, k.start.Add(20*time.Minute)) // closes the windows
	cfg := netdetect.DetectorConfig{SensorID: testSensor, NodeID: event.NodeID(testNode), Stream: event.Stream(obsStream),
		Params:        netobs.BaselineParams{TieGraceS: netobs.DefaultTieGraceS, CoalesceWindowS: netobs.DefaultCoalesceWindowS},
		NodeAddresses: []string{nodeAddr}, NodeMACs: []string{"02:00:00:00:00:01"}, NodeVLANs: []int{10},
		Endpoints: []netdetect.Endpoint{{AssetID: relay, Destination: netdetect.Destination{Addr: endpoint.Addr().String(), L4: "tcp", Port: int(endpoint.Port())}}}}
	type rec struct {
		id event.EventID
		o  *netobs.Observation
	}
	var recs []rec
	marked := 0
	for _, st := range stored(t, k.r.s) {
		var e event.Event
		if err := json.Unmarshal(st.Event, &e); err != nil {
			t.Fatal(err)
		}
		o, err := netobs.ObservationFromEvent(&e)
		if err != nil {
			t.Fatal(err)
		}
		if o.Node.WouldTie != "" {
			marked++
		}
		recs = append(recs, rec{e.ID, o})
	}
	if marked < 3 {
		t.Fatalf("%d records marked, want the run's flows and the late one", marked)
	}
	feed := func(d *netdetect.Detector, rs []rec, out *[]string) {
		for _, x := range rs {
			as, err := d.Observe(x.id, x.o)
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range as {
				b, err := json.Marshal(a)
				if err != nil {
					t.Fatal(err)
				}
				*out = append(*out, string(b))
			}
		}
	}
	whole := func(rs []rec) (alerts []string, aggregated bool) {
		d, err := netdetect.NewDetector(cfg)
		if err != nil {
			t.Fatal(err)
		}
		feed(d, rs, &alerts)
		for _, a := range alerts {
			aggregated = aggregated || strings.Contains(a, `"AssetID":"clock-skew"`)
		}
		return alerts, aggregated
	}
	// differs is the first cut at which a detector restored there (or,
	// with fresh, started afresh there) gives other alerts than want; -1
	// when none does.
	differs := func(want []string, fresh bool) int {
		for c := range len(recs) + 1 {
			a, err := netdetect.NewDetector(cfg)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			feed(a, recs[:c], &got)
			cp, err := a.Checkpoint(uint64(len(got)))
			if err != nil {
				t.Fatal(err)
			}
			var head uint64
			if c > 0 {
				head = uint64(recs[c-1].id.Seq)
			}
			b, err := netdetect.RestoreDetector(cfg, cp, nil, head)
			if fresh {
				b, err = netdetect.NewDetector(cfg)
			}
			if err != nil {
				t.Fatalf("cut %d: %v", c, err)
			}
			feed(b, recs[c:], &got)
			if fmt.Sprint(got) != fmt.Sprint(want) {
				return c
			}
		}
		return -1
	}
	want, aggregated := whole(recs)
	if !aggregated {
		t.Fatalf("no alert under clock-skew: %v", want)
	}
	if c := differs(want, false); c >= 0 {
		t.Fatalf("restored at cut %d, the alerts differ from the uninterrupted run's", c)
	}
	t.Run("control: a fresh detector at each cut", func(t *testing.T) {
		if c := differs(want, true); c != 1 {
			t.Fatalf("the control first differs at cut %d, want 1", c)
		}
	})
	t.Run("control: would_tie cleared", func(t *testing.T) {
		var cleared []rec
		for _, x := range recs {
			o := *x.o
			nd := *o.Node
			nd.WouldTie, o.Node = "", &nd
			cleared = append(cleared, rec{x.id, &o})
		}
		if _, aggregated := whole(cleared); aggregated {
			t.Fatal("the control raised an alert under clock-skew")
		}
	})
}
