package sensorlink

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
)

// node.would_tie's rules one by one (C13 0.4 CH-60 §4.1 to §4.4; D6's B2
// and B3 and D3's B2 on #887), desk only: the test-only source on the
// rig's clocks; no sensor and no device. Each leg has the one rule it pins
// removed as its control (wouldTieDrop), shown failing as a subtest that
// asserts the control's wrong outcome.

// withDrop removes one rule for one test (wouldTieDrop).
func withDrop(t *testing.T, rule string) {
	wouldTieDrop = rule
	t.Cleanup(func() { wouldTieDrop = "" })
}

// newMeasureRun is a 0.4 rig, g as given (0: 30 s), its sensor connected
// with a clock o behind the node's from its hello; nothing is dispatched.
// k.o is the E the test stamps its flows with.
func newMeasureRun(t *testing.T, o, g time.Duration) *skewRun {
	r, _ := holdRig02With(t, func(op *Options) {
		if g != 0 {
			op.Hold.TieGrace = g
		}
	})
	r.minor = netobs.Identifier04
	h := r.helloO(o)
	h.Schema = r.minor
	return &skewRun{t: t, r: r, p: r.accepted(h), o: o, minor: r.minor}
}

// dispatch dispatches req-1 now; its session starts here.
func (k *skewRun) dispatch() {
	k.t.Helper()
	if err := k.r.l.Dispatch(bg, HoldRun{RequestID: "req-1", AssetID: relay, Endpoint: endpoint, L4: "tcp"}); err != nil {
		k.t.Fatal(err)
	}
	k.start = k.r.now()
}

// measures is the skew state a measure is read from: the latest sample,
// E, the floor and its cause, and the closure (the node's offset moved
// since the latest sample).
type measures struct {
	latest, e, closure time.Duration
	floor              time.Time
	floorBy            string
}

func measured(l *Link) measures {
	s := &l.skew
	s.mu.Lock()
	defer s.mu.Unlock()
	return measures{latest: s.latest, e: s.minE(), closure: absDur(time.Duration(l.offNow() - s.latestOff)), floor: s.floor, floorBy: s.floorBy}
}

// TestWouldTieEachMeasure, D6's B3 and N8 and D3's B2 (i) to (k) on #887:
// D6's 10-minute spoof, a flow from the node's port 40002 stamped so that
// its first_utc + E lands inside the run's recorded window, with exactly
// one of §4.3's measures (and the node's extra ones) above the cap. Each
// is unmarked, its alert under the relay's own key. Control: that one
// measure removed, under which the flow is marked clock-skew.
func TestWouldTieEachMeasure(t *testing.T) {
	cases := []struct {
		name, drop string
		run        func(t *testing.T) *rig
		check      func(t *testing.T, m measures)
	}{{
		// The node's wall clock stepped forward 10 minutes, the sensor's
		// not, so K does not move; one tick, then the run.
		name: "the latest sample", drop: "latest",
		run: func(t *testing.T) *rig {
			k := newMeasureRun(t, 10*time.Minute, 0)
			k.r.tickO(k.p, 10*time.Minute, 0, 0) // a connection's first tick replaces the hello's sample
			k.r.addWall(10 * time.Minute)
			k.r.tickO(k.p, 20*time.Minute, 0, 0)
			k.dispatch()
			k.spoof(40002, k.start.Add(time.Second))
			k.result()
			return k.r
		},
		check: func(t *testing.T, m measures) {
			if m.latest != 20*time.Minute || m.e != 10*time.Minute || !m.floor.IsZero() || m.closure != 0 {
				t.Fatalf("%+v; want latest 20m, E 10m, no floor, no closure", m)
			}
		},
	}, {
		// The sensor's clock stepped back 10 minutes, then SkewSamples + 1
		// ticks, so that E catches up: the floor the K move raised refuses
		// the flow.
		name: "the K move that raised the floor", drop: "floorMove",
		run: func(t *testing.T) *rig {
			k := newMeasureRun(t, 10*time.Minute, 0)
			for range SkewSamples + 1 {
				k.r.tickO(k.p, 20*time.Minute, 0, 0)
			}
			k.o = 20 * time.Minute
			k.dispatch()
			k.spoof(40002, k.start.Add(time.Second))
			k.result()
			if k.r.l.skew.floorMove != 10*time.Minute {
				t.Fatalf("the K move %s, want 10m", k.r.l.skew.floorMove)
			}
			return k.r
		},
		check: func(t *testing.T, m measures) {
			if m.latest != 20*time.Minute || m.e != 20*time.Minute || m.floorBy != skewMoved || m.closure != 0 {
				t.Fatalf("%+v; want latest = E = 20m, the floor by a K move, no closure", m)
			}
		},
	}, {
		// The run dispatched and resulted at o 20 minutes; then the node's
		// wall clock stepped back 10 minutes and one tick taken, and a late
		// spoof stamped inside the recorded window.
		name: "the run's offsets", drop: "runOffsets",
		run: func(t *testing.T) *rig {
			k := newMeasureRun(t, 20*time.Minute, 0)
			k.dispatch()
			k.result()
			k.r.addWall(-10 * time.Minute)
			k.r.tickO(k.p, 10*time.Minute, 0, 0)
			k.o = 10 * time.Minute
			k.flow(40002, k.start.Add(time.Second))
			return k.r
		},
		check: func(t *testing.T, m measures) {
			if m.latest != 10*time.Minute || m.e != 10*time.Minute || !m.floor.IsZero() || m.closure != 0 {
				t.Fatalf("%+v; want latest = E = 10m, no floor, no closure", m)
			}
		},
	}, {
		// The node's wall clock stepped forward 10 minutes after the
		// latest sample, with no tick since: the closure (D6's N8).
		name: "the node's clock moved since the latest sample", drop: "closure",
		run: func(t *testing.T) *rig {
			k := newMeasureRun(t, 10*time.Minute, 0)
			k.r.addWall(10 * time.Minute)
			k.dispatch()
			k.spoof(40002, k.start.Add(time.Second))
			k.result()
			return k.r
		},
		check: func(t *testing.T, m measures) {
			if m.latest != m.e || !m.floor.IsZero() || m.closure != 10*time.Minute {
				t.Fatalf("%+v; want latest = E, no floor, a closure of 10m", m)
			}
		},
	}, {
		// The node's clock stepped forward 10 minutes after Dispatch, the
		// session recorded on it, and stepped back before the Result: the
		// offsets equal, the window 10 minutes off the node's wall times
		// (D3's B2 (i), D6's N8).
		name: "the window against the node's wall times", drop: "runWall",
		run: func(t *testing.T) *rig {
			k := newMeasureRun(t, 10*time.Minute, 0)
			k.dispatch()
			k.r.addWall(10 * time.Minute)
			k.start = k.r.now()
			k.r.addWall(-10 * time.Minute)
			k.spoof(40002, k.start.Add(time.Second))
			k.result()
			return k.r
		},
		check: func(t *testing.T, m measures) {
			if m.latest != m.e || !m.floor.IsZero() || m.closure != 0 {
				t.Fatalf("%+v; want latest = E, no floor, no closure", m)
			}
		},
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.run(t)
			tc.check(t, measured(r.l))
			keyed(t, r, 40002, "")
			t.Run("control: the measure removed", func(t *testing.T) {
				withDrop(t, tc.drop)
				keyed(t, tc.run(t), 40002, netobs.AggregateClockSkew)
			})
		})
	}
}

// TestWouldTieNoMeasure, §4.3's "the node has none" (D3's B2 (c) and (d),
// D6's B3): a floor that refuses the flow and was raised by M or a
// heartbeat (prestart) or by a span, and the start bound, leave the field
// absent. The state is set as takeM, heartbeatRaise and spansRaise set it,
// past the late spoof's capture time. Controls: such a floor taken as
// measure 0; the start bound not read.
func TestWouldTieNoMeasure(t *testing.T) {
	far := func(t *testing.T, set func(s *skew, at time.Time)) *netobs.Node {
		k := newSkewRun(t, netobs.Identifier04, 10*time.Minute, 0)
		k.result()
		s := &k.r.l.skew
		s.mu.Lock()
		set(s, k.start.Add(time.Hour))
		s.mu.Unlock()
		return k.lateFlow()
	}
	for _, tc := range []struct {
		name, drop string
		set        func(s *skew, at time.Time)
	}{
		{"a floor by M or a heartbeat", "floorBy", func(s *skew, at time.Time) { s.floor, s.floorBy = at, skewPrestart }},
		{"a floor by a span", "floorBy", func(s *skew, at time.Time) { s.floor, s.floorBy = at, skewSpan }},
		{"the start bound", "startBound", func(s *skew, at time.Time) { s.startBound = at }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if nd := far(t, tc.set); nd.WouldTie != "" || !nd.Skewed {
				t.Fatalf("marked with no measure: %+v", nd)
			}
			t.Run("control: "+tc.drop+" removed", func(t *testing.T) {
				withDrop(t, tc.drop)
				if nd := far(t, tc.set); nd.WouldTie != netobs.AggregateClockSkew {
					t.Fatalf("the control did not mark: %+v", nd)
				}
			})
		})
	}
}

// TestWouldTieExactEndpoint, D3's B2 (a) and Q-6's "outside every run's
// capped window": a spoofed flow from the node to another port of the
// relay, inside the run's window, is unmarked. Control: the run matched by
// the relay's address alone, which marks it.
func TestWouldTieExactEndpoint(t *testing.T) {
	run := func(t *testing.T) *netobs.Node {
		k := newSkewRun(t, netobs.Identifier04, 10*time.Minute, 0)
		k.result()
		k.seq++ // after the Result: no run holds a flow to another port
		o := ownFlow02(k.seq, 40002, k.start.Add(time.Second-k.o), false)
		o.Schema, o.IP.Dport = k.minor, ptr(int(endpoint.Port())+1)
		k.p.send(o)
		k.p.taken()
		return k.r.startOf(40002)
	}
	if nd := run(t); nd.WouldTie != "" || !nd.Skewed {
		t.Fatalf("a flow to another port marked: %+v", nd)
	}
	t.Run("control: by the address alone", func(t *testing.T) {
		withDrop(t, "addrOnly")
		if nd := run(t); nd.WouldTie != netobs.AggregateClockSkew {
			t.Fatalf("the control did not mark: %+v", nd)
		}
	})
}

// TestWouldTieNodeSource, §4.2 (D3's B2 (b), D6's N7): a reversed flow
// start, from the relay's endpoint to the node's port, inside the run's
// window under skew, has no mark, and none is refused. Control: no
// node-address rule, which marks it or has C13 refuse the mark.
func TestWouldTieNodeSource(t *testing.T) {
	run := func(t *testing.T) (*netobs.Node, HoldStats) {
		k := newSkewRun(t, netobs.Identifier04, 10*time.Minute, 0)
		k.seq++
		o := ownFlow02(k.seq, 40002, k.start.Add(time.Second-k.o), false)
		o.Schema = k.minor
		o.IP.Src, o.IP.Dst, o.IP.Sport, o.IP.Dport = o.IP.Dst, o.IP.Src, o.IP.Dport, o.IP.Sport
		o.L2.SrcMAC, o.L2.DstMAC = o.L2.DstMAC, o.L2.SrcMAC
		end := *o
		fl := *o.Flow
		end.Flow, end.Seq = &fl, itoa(k.seq+1)
		k.seq++
		end.Flow.Phase, end.Flow.End, end.Flow.SynOnly = "end", "fin", ptr(false)
		end03(&end)
		k.p.send(o, &end) // with its end, so that it does not wait as a dial
		k.p.taken()
		k.result()
		for _, s := range storedObs(t, k.r.s) {
			if s.IP != nil && s.IP.Src == endpoint.Addr().String() && s.IP.Dport != nil && *s.IP.Dport == 40002 {
				return s.Node, k.r.l.Stats().Hold
			}
		}
		t.Fatal("the reversed flow is not stored")
		return nil, HoldStats{}
	}
	if nd, st := run(t); nd.WouldTie != "" || !nd.Skewed || st.WouldTieRefused != 0 {
		t.Fatalf("a reversed flow: %+v, refused %d", nd, st.WouldTieRefused)
	}
	t.Run("control: no node-address rule", func(t *testing.T) {
		withDrop(t, "anySrc")
		if nd, st := run(t); nd.WouldTie == "" && st.WouldTieRefused == 0 {
			t.Fatalf("the control neither marked nor refused: %+v", nd)
		}
	})
}

// TestWouldTieWidening, D6's N1 and N2: the window widens on each side by
// the measured displacement d plus g, and the cap is lowered with g. With
// g 30 s and d 10 s (the latest sample 10 s from E), a flow at the
// window's end + d + g is marked, and 1 ms later it is not; with g 45 s
// the cap is 15 s in use: d 15 s marked, 15 s + 1 ms not.
func TestWouldTieWidening(t *testing.T) {
	widen := func(t *testing.T, past time.Duration) *netobs.Node {
		k := newSkewRun(t, netobs.Identifier04, 10*time.Minute, 10*time.Minute+10*time.Second)
		k.result()
		k.flow(40002, k.start.Add(2*time.Second+10*time.Second+30*time.Second+past))
		return k.r.startOf(40002)
	}
	if nd := widen(t, 0); nd.WouldTie != netobs.AggregateClockSkew {
		t.Fatalf("at the window's end + d + g: %+v", nd)
	}
	if nd := widen(t, time.Millisecond); nd.WouldTie != "" {
		t.Fatalf("past the window's end + d + g: %+v", nd)
	}
	capAt45 := func(t *testing.T, d time.Duration) *netobs.Node {
		k := newMeasureRun(t, 10*time.Minute, 45*time.Second)
		k.r.tickO(k.p, 10*time.Minute, 0, 0)
		k.r.tickO(k.p, 10*time.Minute+d, 0, 0)
		k.dispatch()
		k.flow(40001, k.start.Add(time.Second))
		k.result()
		return k.r.startOf(40001)
	}
	if nd := capAt45(t, 15*time.Second); nd.WouldTie != netobs.AggregateClockSkew {
		t.Fatalf("g 45 s, d 15 s: %+v", nd)
	}
	if nd := capAt45(t, 15*time.Second+time.Millisecond); nd.WouldTie != "" {
		t.Fatalf("g 45 s, d 15 s + 1 ms: %+v", nd)
	}
}

// dialRel is dialFails with the Result's Released; with local set, the
// session connected from the node's port local.
func (s *sim) dialRel(n int, d time.Duration, local int) (Session, Released) {
	s.t.Helper()
	r := s.r
	req := "req-" + itoa(n)
	if err := r.l.Dispatch(bg, HoldRun{RequestID: req, AssetID: relay, Endpoint: endpoint, L4: "tcp"}); err != nil {
		s.t.Fatal(err)
	}
	from := r.now()
	s.pass(d)
	ss := Session{InvocationID: inv(n), StartedAt: from, EndedAt: r.now()}
	if local != 0 {
		ss.Connected, ss.ConnectedAt = true, from
		ss.Local = netip.AddrPortFrom(netip.MustParseAddr(nodeAddr), uint16(local))
	}
	rel, err := r.l.Result(bg, req, ss)
	if err != nil {
		s.t.Fatal(err)
	}
	return ss, rel
}

// TestWouldTieBacklogEnds, "For D1" item 2 (D3's B2 (f) to (h), D6's B3):
// a backlog record's measure needs one break with both ends on one clock.
// Each leg's spoofed flow start, read in the backlog with node.backlog,
// stamped inside a dial made in the break, is unmarked:
//   - a break on two clocks: both the node's and the sensor's clocks
//     stepped 20 s inside it, the record made before the step;
//   - the first break after a start, with a dial before the first frame;
//   - a backlog extended by a second break.
//
// Controls: the ends kept on two clocks, on the first break, and across a
// second break, each of which marks it sensor-records-late.
func TestWouldTieBacklogEnds(t *testing.T) {
	twoClocks := func(t *testing.T) *rig {
		r, s := breakRigAt(t, 30*time.Second, netobs.Identifier04)
		b := s.now()
		s.cut()
		s.pass(3 * time.Second)
		s.flow(40002, b.Add(3*time.Second), time.Time{}, false)
		s.step(20*time.Second, 20*time.Second)
		s.pass(2 * time.Second)
		s.dialFails(1, 2*time.Second)
		s.pass(10 * time.Second)
		s.connect(true)
		return r
	}
	first := func(t *testing.T) *rig {
		r, _ := holdRig02(t)
		s := newSim(r)
		s.minor = netobs.Identifier04
		ss := s.dialFails(1, 2*time.Second)
		s.flow(40002, ss.StartedAt.Add(time.Second), time.Time{}, false)
		s.pass(5 * time.Second)
		s.connect(true)
		return r
	}
	extended := func(t *testing.T) *rig {
		r, s := breakRigAt(t, 30*time.Second, netobs.Identifier04)
		s.cut()
		s.hold = true
		s.write(obs02(0))
		s.write(obs02(0))
		s.pass(50 * time.Second)
		s.connect(true) // N = 2
		s.sendN(1)
		s.cut()
		s.pass(5 * time.Second)
		d := s.dialFails(1, time.Second)
		s.flow(40003, d.StartedAt.Add(500*time.Millisecond), time.Time{}, false)
		s.pass(4 * time.Second)
		s.connect(true)
		s.flush()
		return r
	}
	for _, tc := range []struct {
		name, drop string
		port       int
		run        func(*testing.T) *rig
	}{
		{"a break on two clocks", "endsAnyClock", 40002, twoClocks},
		{"the first break after a start", "endsFirst", 40002, first},
		{"a backlog extended by a second break", "endsExtended", 40003, extended},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.run(t)
			backlogUntied(t, r.one(tc.port))
			keyed(t, r, tc.port, "")
			t.Run("control: "+tc.drop, func(t *testing.T) {
				withDrop(t, tc.drop)
				keyed(t, tc.run(t), tc.port, netobs.AggregateRecordsLate)
			})
		})
	}
}

// TestWouldTieMemoryNoFlowTied, §4.4's "with no flow tied" (D3's B2 (e),
// D6's B3): a run whose own flow ties at its Result inside a break does
// not enter the memory, so a spoofed flow start stamped in its window and
// read in a long break's backlog is unmarked. Control: a memory that takes
// a run that tied a flow, under which it is marked sensor-records-late.
func TestWouldTieMemoryNoFlowTied(t *testing.T) {
	run := func(t *testing.T) *rig {
		r, s := breakRigAt(t, 30*time.Second, netobs.Identifier04)
		if err := r.l.Dispatch(bg, HoldRun{RequestID: "req-1", AssetID: relay, Endpoint: endpoint, L4: "tcp"}); err != nil {
			t.Fatal(err)
		}
		start := r.now()
		s.flow(40001, s.now(), time.Time{}, false)
		s.pass(time.Second)
		s.cut()
		s.pass(time.Second)
		ss := Session{InvocationID: inv(1), StartedAt: start, EndedAt: r.now(), Connected: true,
			Local: netip.AddrPortFrom(netip.MustParseAddr(nodeAddr), 40001), ConnectedAt: start}
		if _, err := r.l.Result(bg, "req-1", ss); err != nil {
			t.Fatal(err)
		}
		tiedTo(t, r.one(40001), 1)
		s.flow(40002, start.Add(500*time.Millisecond), time.Time{}, false)
		s.pass(61 * time.Second)
		s.connect(true)
		return r
	}
	r := run(t)
	if n := len(r.l.hold.would); n != 0 {
		t.Fatalf("%d runs in the memory, want none", n)
	}
	backlogUntied(t, r.one(40002))
	keyed(t, r, 40002, "")
	t.Run("control: a run that tied a flow kept", func(t *testing.T) {
		withDrop(t, "anyRun")
		keyed(t, run(t), 40002, netobs.AggregateRecordsLate)
	})
}

// waitConnected waits until the link serves a connection.
func waitConnected(t *testing.T, l *Link) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); l.ConnStats().Connected != 1; {
		if time.Now().After(end) {
			t.Fatal("the connection was not served")
		}
		time.Sleep(time.Millisecond)
	}
}

// backlogOutcome is what a Result shows of the break: Released.Backlog on
// the release's path and on the early return for a run not held, and the
// runs in node.would_tie's memory.
type backlogOutcome struct {
	rel, early bool
	memory     int
}

// resultAt dispatches req-1, lets d pass and gives its Result with no flow
// held, then a Result for a run not held.
func resultAt(t *testing.T, r *rig, d time.Duration) backlogOutcome {
	t.Helper()
	if err := r.l.Dispatch(bg, HoldRun{RequestID: "req-1", AssetID: relay, Endpoint: endpoint, L4: "tcp"}); err != nil {
		t.Fatal(err)
	}
	from := r.now()
	r.pass(d)
	rel, err := r.l.Result(bg, "req-1", Session{InvocationID: inv(1), StartedAt: from, EndedAt: r.now()})
	if err != nil {
		t.Fatal(err)
	}
	early, err := r.l.Result(bg, "req-x", Session{InvocationID: inv(2), StartedAt: from, EndedAt: r.now()})
	if err != nil {
		t.Fatal(err)
	}
	return backlogOutcome{rel.Backlog, early.Backlog, len(r.l.hold.would)}
}

// downFor is a 0.4 link whose sensor's last frame was accepted, then the
// connection cut: the Result comes down after it, on the monotonic clock.
func downFor(t *testing.T, down time.Duration) backlogOutcome {
	r, s := breakRigAt(t, 30*time.Second, netobs.Identifier04)
	s.cut()
	s.pass(down - time.Second)
	return resultAt(t, r, time.Second)
}

// noFrame is a link after a start with a connection served and its hello
// not yet read: no frame accepted since the start.
func noFrame(t *testing.T) backlogOutcome {
	r, _ := holdRig02(t)
	r.dial(enrolment())
	waitConnected(t, r.l)
	return resultAt(t, r, time.Second)
}

// readingAfter is a link reading the backlog of a break of brk.
func readingAfter(t *testing.T, brk time.Duration) backlogOutcome {
	r, s := breakRigAt(t, 30*time.Second, netobs.Identifier04)
	s.cut()
	s.hold = true
	s.write(obs02(0))
	s.pass(brk)
	s.connect(true) // N = 1, not yet read
	if !r.l.skew.bl.on {
		t.Fatal("no backlog being read")
	}
	return resultAt(t, r, time.Second)
}

// TestBrokenAtResult, D6's B2 on #887: "the link was broken" at a Result
// ("For D1" item 1), which puts a run released with no flow tied in
// node.would_tie's memory, is each of: no live connection, however short
// the break; no frame accepted since the start; a backlog being read,
// however short its break. A live connection with no backlog is none.
// Control: each term of broken() dropped.
func TestBrokenAtResult(t *testing.T) {
	for _, tc := range []struct {
		name, drop string
		run        func(*testing.T) backlogOutcome
	}{
		{"no live connection", "brokenLive", func(t *testing.T) backlogOutcome { return downFor(t, 5*time.Second) }},
		{"no frame since the start", "brokenSeen", noFrame},
		{"a backlog being read", "brokenBacklog", func(t *testing.T) backlogOutcome { return readingAfter(t, 20*time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if o := tc.run(t); o.memory != 1 {
				t.Fatalf("%+v; want the run in the memory", o)
			}
			t.Run("control: the term dropped", func(t *testing.T) {
				withDrop(t, tc.drop)
				if o := tc.run(t); o.memory != 0 {
					t.Fatalf("%+v; the control kept the run", o)
				}
			})
		})
	}
	t.Run("a live connection, no backlog", func(t *testing.T) {
		r, _ := breakRigAt(t, 30*time.Second, netobs.Identifier04)
		if o := resultAt(t, r, time.Second); o != (backlogOutcome{}) {
			t.Fatalf("%+v; want neither", o)
		}
	})
}

// TestBacklogMarkLongBreak, D1's ruling on D3's B1 on #887 (CH-39): the
// collection.run backlog mark (Released.Backlog, on the release's path and
// the early return) is written only for a break known at the Result to be
// longer than backlog_tie_s (60 s). The attack leg: the link down for 5 s
// around a Result (a keyless reset) gives no mark, though the run enters
// the memory; control: the mark on any break, as at b6020b21. The
// boundary: down exactly 60 s, no mark; 60 s + 1 ms, marked; control: the
// bound compared with >=. One leg per term, each marked: no frame since
// the start; down past the bound; a long backlog being read; and the
// short-backlog negative, unmarked. Control: each term dropped.
func TestBacklogMarkLongBreak(t *testing.T) {
	bound := DefaultBacklogTie
	t.Run("the attack: down 5 s", func(t *testing.T) {
		if o := downFor(t, 5*time.Second); o != (backlogOutcome{false, false, 1}) {
			t.Fatalf("%+v; want no mark, the run in the memory", o)
		}
		t.Run("control: the mark on any break", func(t *testing.T) {
			withDrop(t, "backlogBroken")
			if o := downFor(t, 5*time.Second); !o.rel || !o.early {
				t.Fatalf("%+v; the control did not mark", o)
			}
		})
	})
	t.Run("the boundary", func(t *testing.T) {
		if o := downFor(t, bound); o.rel || o.early {
			t.Fatalf("down exactly backlog_tie_s: %+v; want no mark", o)
		}
		if o := downFor(t, bound+time.Millisecond); !o.rel || !o.early {
			t.Fatalf("down backlog_tie_s + 1 ms: %+v; want the mark", o)
		}
		t.Run("control: >=", func(t *testing.T) {
			withDrop(t, "longGE")
			if o := downFor(t, bound); !o.rel {
				t.Fatalf("%+v; the control did not mark", o)
			}
		})
	})
	for _, tc := range []struct {
		name, drop string
		run        func(*testing.T) backlogOutcome
	}{
		{"no frame since the start", "longSeen", noFrame},
		{"down past the bound", "longLive", func(t *testing.T) backlogOutcome { return downFor(t, bound+time.Second) }},
		{"a long backlog being read", "longBacklog", func(t *testing.T) backlogOutcome { return readingAfter(t, bound+time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if o := tc.run(t); !o.rel || !o.early {
				t.Fatalf("%+v; want the mark", o)
			}
			t.Run("control: the term dropped", func(t *testing.T) {
				withDrop(t, tc.drop)
				if o := tc.run(t); o.rel || o.early {
					t.Fatalf("%+v; the control marked", o)
				}
			})
		})
	}
	t.Run("a short backlog being read", func(t *testing.T) {
		if o := readingAfter(t, 20*time.Second); o.rel || o.early || o.memory != 1 {
			t.Fatalf("%+v; want no mark, the run in the memory", o)
		}
	})
}

// TestWouldTieReleaseEnds, D6's N4 and D3's note 1 on #887: a panic after
// the release's receipts finishes it, so its Released keeps Skewed and its
// run stays in the memory; a panic before them takes the run out again.
// Controls: the finished path without the marks and with the undo, as at
// b6020b21; no undo after a release that did not end.
func TestWouldTieReleaseEnds(t *testing.T) {
	panicAt := func(t *testing.T, state string) (Released, error, int) {
		k := newSkewRun(t, netobs.Identifier04, 10*time.Minute, 0)
		k.spoof(40002, k.start.Add(time.Second)) // a batch, so the release has receipts
		k.r.pass(40 * time.Second)
		save := k.r.l.hold.cfg.Save
		k.r.l.hold.cfg.Save = func(ctx context.Context, rec RunRecord) error {
			if rec.State == state {
				panic("sensorlink test: a fault in the release's save")
			}
			return save(ctx, rec)
		}
		rel, err := k.r.l.Result(bg, "req-1", Session{InvocationID: inv1, StartedAt: k.start, EndedAt: k.start.Add(2 * time.Second)})
		k.r.l.hold.cfg.Save = save
		return rel, err, len(k.r.l.hold.would)
	}
	if rel, err, n := panicAt(t, HoldReleased); err != nil || !rel.Skewed || n != 1 {
		t.Fatalf("a panic after the receipts: %+v, %v, %d in the memory; want Skewed and 1", rel, err, n)
	}
	t.Run("control: the finished path as at b6020b21", func(t *testing.T) {
		withDrop(t, "finished")
		if rel, _, n := panicAt(t, HoldReleased); rel.Skewed || n != 0 {
			t.Fatalf("the control kept the marks or the run: %+v, %d", rel, n)
		}
	})
	if _, err, n := panicAt(t, HoldReleasing); !errors.Is(err, ErrHoldTimeout) || n != 0 {
		t.Fatalf("a panic before the receipts: %v, %d in the memory; want a timeout and none", err, n)
	}
	t.Run("control: no undo", func(t *testing.T) {
		withDrop(t, "undo")
		if _, _, n := panicAt(t, HoldReleasing); n != 1 {
			t.Fatalf("the control took the run out: %d", n)
		}
	})
}

// TestWouldTieBacklogStepAfterHello, D3's B2 (k) on #887: the node's
// offset moved since the break's end. A short break of 20 s; the sensor
// connects with its backlog held, the node's clock alone steps back 40 s,
// a tick is read (so the closure is 0 and E equals the latest sample), and
// a dial is made while the backlog is still being read. The backlog's
// record, made 19 s into the break, is then read: refused a tie for the
// step (node.backlog), it lies 21 s outside the break, under the cap, and
// within the dial's window widened by that and g. It is unmarked, its own
// key. Control: the offset's move not measured, which marks it
// sensor-records-late.
func TestWouldTieBacklogStepAfterHello(t *testing.T) {
	run := func(t *testing.T) *rig {
		r, s := breakRigAt(t, 30*time.Second, netobs.Identifier04)
		b := s.now()
		s.cut()
		s.pass(19 * time.Second)
		s.flow(40002, b.Add(19*time.Second), time.Time{}, false)
		s.pass(time.Second)
		s.hold = true
		s.connect(true) // N = the record's seq, not yet read
		s.step(-40*time.Second, 0)
		s.pass(11 * time.Second) // one tick, its sample after the step
		s.dialFails(1, 2*time.Second)
		s.hold = false
		s.flush()
		return r
	}
	r := run(t)
	if m := measured(r.l); m.latest != m.e || m.closure != 0 || !m.floor.IsZero() {
		t.Fatalf("%+v; want latest = E, no closure, no floor", m)
	}
	backlogUntied(t, r.one(40002))
	keyed(t, r, 40002, "")
	t.Run("control: the offset's move not measured", func(t *testing.T) {
		withDrop(t, "blOffset")
		keyed(t, run(t), 40002, netobs.AggregateRecordsLate)
	})
}
