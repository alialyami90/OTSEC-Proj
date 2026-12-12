package sensorlink

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/modules/detection/netdetect"
)

// The open table's expiry on the node's monotonic clock (AP-35; brief
// P4-4-HOLD-MONO), desk only: the test-only sources on the rigs' clocks; no
// sensor and no device.

// openBound is an open entry's bound after its latest record: flow_idle_s
// + g in these rigs.
const openBound = netobs.DefaultFlowIdleS*time.Second + 30*time.Second

// lateRules runs the stored records of the node's flow from port 40001
// through a detector with an acknowledged baseline that has learned
// nothing, and returns the rules the last record raises.
func lateRules(t *testing.T, r *rig) (rules []netobs.Rule) {
	t.Helper()
	params := netobs.BaselineParams{TieGraceS: netobs.DefaultTieGraceS, CoalesceWindowS: netobs.DefaultCoalesceWindowS}
	base, err := (&netobs.Baseline{Schema: netobs.BaselineIdentifier, SensorID: testSensor, Version: 1, FunctionTable: netobs.FunctionTable,
		Period: netobs.Period{StartUTC: "2026-11-01T00:00:00Z", EndUTC: "2026-11-07T00:00:00Z"}, Params: params,
		Pairs: []netobs.Pair{}, Services: []netobs.BaselineService{}, Functions: []netobs.BaselineFunction{},
		Addresses: []netobs.Address{}, AuthorizedWriters: []netobs.Writer{}}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	d, err := netdetect.NewDetector(netdetect.DetectorConfig{SensorID: testSensor, NodeID: event.NodeID(testNode), Stream: event.Stream(obsStream),
		Baseline: base, Params: params, NodeAddresses: []string{nodeAddr}, NodeMACs: []string{"02:00:00:00:00:01"}, NodeVLANs: []int{10}})
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range stored(t, r.s) {
		var e event.Event
		if err := json.Unmarshal(st.Event, &e); err != nil {
			t.Fatal(err)
		}
		o, err := netobs.ObservationFromEvent(&e)
		if err != nil {
			t.Fatal(err)
		}
		if o.IP == nil || o.IP.Sport == nil || *o.IP.Sport != 40001 {
			continue
		}
		as, err := d.Observe(e.ID, o)
		if err != nil {
			t.Fatal(err)
		}
		rules = nil
		for _, a := range as {
			rules = append(rules, a.Rule)
		}
	}
	return rules
}

// TestOpenExpiryStepSeries is the concealing sequence of D5's comment
// 7641479025 on #895: a tied flow's end never reaches the node; the node's
// wall clock is stepped back 60 s for each 60 s of true time, 60 times,
// with the station's flow starts read all along; the steps are undone; and
// 2 min later, before any flow start, a record that is not a start arrives
// on the flow's 5-tuple, its own start lost too. The record is committed
// untied and the base rules judge it. Control: main at ce3cd2f6, or
// expired without the monotonic time, which tie it to the old session in
// the first two cases, and the base rules skip it.
//
// The third case is an entry restored at a node start before the steps. It
// has no monotonic time, so it stands through them, as at ce3cd2f6, and it
// ties nothing: it was made before the node's start (section 1.5).
func TestOpenExpiryStepSeries(t *testing.T) {
	for _, c := range []struct {
		name    string
		sensor  bool // the sensor's clock is stepped with the node's
		restart bool
	}{
		{"both clocks", true, false},
		{"the node's clock alone", false, false},
		{"both clocks, the entry restored at a start", true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, s, hs := t13(t, 30*time.Second, nil, nil)
			if err := r.l.Dispatch(bg, HoldRun{RequestID: "req-1", AssetID: relay, Endpoint: endpoint, L4: "tcp"}); err != nil {
				t.Fatal(err)
			}
			from := r.now()
			s.flow(40001, s.now(), time.Time{}, false)
			s.pass(time.Second)
			if _, err := r.l.Result(bg, "req-1", Session{InvocationID: inv1, StartedAt: from, EndedAt: r.now(), Connected: true,
				Local: netip.AddrPortFrom(netip.MustParseAddr(nodeAddr), 40001), ConnectedAt: from}); err != nil {
				t.Fatal(err)
			}
			if h := r.l.Stats().Hold; h.Open != 1 || h.Tied != 1 {
				t.Fatalf("hold %+v: want the flow tied and open", h)
			}
			if c.restart {
				s.cut()
				hs.mu.Lock()
				hs.restore = []RunRecord{hs.saved[len(hs.saved)-1]}
				hs.mu.Unlock()
				r.restart()
				s.connect(true)
			}
			step := func(d time.Duration) {
				if c.sensor {
					s.step(d, d)
				} else {
					s.step(d, 0)
				}
			}
			const n = 60
			for range n {
				s.pass(time.Minute)
				step(-time.Minute)
				s.write(obs02(0)) // a flow start between two other assets
				r.l.TickHold(bg)
			}
			step(n * time.Minute)
			s.pass(2 * time.Minute)
			r.l.TickHold(bg)

			o := ownFlow02(0, 40001, s.now(), false)
			o.MadeUTC, o.Kind, o.Flow = "", netobs.KindFunction, nil
			o.Function = &netobs.Function{Code: 5, Objects: []string{"g12v1"}, ObjectsUnread: ptr(false), SA: netobs.SANone}
			s.write(o)

			got := r.fromPort(40001)
			if len(got) != 2 || got[1].Kind != netobs.KindFunction {
				t.Fatalf("%d records stored, want the start and the late function", len(got))
			}
			if nd := got[1].Node; nd.PlatformSession != nil || nd.Skewed != c.restart {
				t.Errorf("the late record: tie %+v, skewed %v; want untied, skewed %v", nd.PlatformSession, nd.Skewed, c.restart)
			}
			if rules := lateRules(t, r); !slices.Contains(rules, netobs.RuleUnauthorizedWrite) {
				t.Errorf("the late record raised %v, want %s among them", rules, netobs.RuleUnauthorizedWrite)
			}
			open, expired := 0, uint64(1)
			if c.restart {
				open, expired = 1, 0
			}
			if h := r.l.Stats().Hold; h.Open != open || h.OpenExpired != expired {
				t.Errorf("hold %+v, want %d open and %d expired", h, open, expired)
			}
		})
	}
}

// monoLeg checks that the one open entry's bound is at end on the monotonic
// clock mono: a flow start read 1 ns before end leaves the entry, and one
// read at end expires it. pass moves both clocks, and start sends a flow
// start of the run.
func monoLeg(t *testing.T, l func() *Link, mono func() time.Duration, pass func(time.Duration), start func(), end time.Duration) {
	t.Helper()
	pass(end - 1 - mono())
	start()
	l().TickHold(bg)
	if h := l().Stats().Hold; h.Open != 1 || h.OpenExpired != 0 {
		t.Fatalf("a start 1 ns before the bound: hold %+v, want the entry open", h)
	}
	pass(1)
	l().TickHold(bg)
	if h := l().Stats().Hold; h.Open != 1 || h.OpenExpired != 0 {
		t.Fatalf("at the bound, no start taken there: hold %+v, want the entry open (CH-57)", h)
	}
	start()
	l().TickHold(bg)
	if h := l().Stats().Hold; h.Open != 0 || h.OpenExpired != 1 {
		t.Fatalf("a start at the bound: hold %+v, want the entry expired", h)
	}
}

// TestOpenExpiryMonoBound: an open entry expires once a flow start is taken
// at or after its latest record's monotonic time + flow_idle_s + g, however
// the entry was made, with the wall clock an hour back. Mutants: the
// comparison off by one either way (> for >=, and a bound 1 ns early); and
// for each row, the entry's monotonic time not taken there, or taken at the
// Result rather than at the flow's latest held record.
func TestOpenExpiryMonoBound(t *testing.T) {
	// made ties a flow whose records come at 0 and 10 s by a Result at 30 s.
	made := func(t *testing.T) *holdRig {
		g := newHoldRig(t)
		g.dispatch("req-1")
		g.send(g.obs("start", 40001, 0))
		g.pass(10 * time.Second)
		g.send(g.obs("function", 40001, 10*time.Second))
		g.pass(20 * time.Second)
		if _, err := g.l.Result(bg, "req-1", session09(inv1, 40001, 0)); err != nil {
			t.Fatal(err)
		}
		return g
	}
	for _, c := range []struct {
		name string
		then func(t *testing.T, g *holdRig)
		last time.Duration // the entry's latest record
	}{
		{"tied by a Result", func(*testing.T, *holdRig) {}, 10 * time.Second},
		{"a later record renews it", func(_ *testing.T, g *holdRig) {
			g.pass(15 * time.Second)
			g.send(g.obs("function", 40001, 45*time.Second))
		}, 45 * time.Second},
		{"a Result's re-point leaves it", func(t *testing.T, g *holdRig) {
			g.dispatch("req-2")
			g.pass(15 * time.Second)
			if rel, err := g.l.Result(bg, "req-2", session09(inv2, 40001, 40*time.Second)); err != nil || !rel.OpenFlow {
				t.Fatalf("released %+v, %v; want the entry re-pointed", rel, err)
			}
		}, 10 * time.Second},
		{"restored at a start, then renewed", func(_ *testing.T, g *holdRig) {
			g.l = g.link(g.restore())
			g.pass(15 * time.Second)
			g.send(g.obs("function", 40001, 45*time.Second))
		}, 45 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := made(t)
			c.then(t, g)
			g.wall = g.wall.Add(-time.Hour)
			monoLeg(t, func() *Link { return g.l }, g.c.mono, g.pass, func() { g.send(g.otherStart()) }, c.last+openBound)
		})
	}
	// D6's B1 on #896: a 0.8 result, with no local address, leaves the
	// flow's start waiting as a possible failed dial; its next record takes
	// the window tie in takeHeld, and the flow joins the open table there.
	// Mutant Y5: takeHeld's MonoEnd set after that release, so the entry
	// takes the previous record's time.
	t.Run("a window tie made at a waiting flow's record", func(t *testing.T) {
		g := newHoldRig(t)
		g.dispatch("req-1")
		g.send(g.obs("start", 40001, 0))
		s := Session{InvocationID: inv1, StartedAt: t0.Add(-time.Second), EndedAt: t0.Add(20 * time.Second), Connected: true, ConnectedAt: t0}
		if _, err := g.l.Result(bg, "req-1", s); err != nil {
			t.Fatal(err)
		}
		g.pass(10 * time.Second)
		g.send(g.obs("function", 40001, 10*time.Second))
		if h := g.l.Stats().Hold; h.Open != 1 || h.Tied != 1 {
			t.Fatalf("hold %+v: want the window tie made and the flow open", h)
		}
		want(t, g.committed(), tied{1, inv1, TieWindow}, tied{2, inv1, TieWindow})
		g.wall = g.wall.Add(-time.Hour)
		monoLeg(t, func() *Link { return g.l }, g.c.mono, g.pass, func() { g.send(g.otherStart()) }, 10*time.Second+openBound)
	})
	t.Run("tied by the late index", func(t *testing.T) {
		r, s := released(t, Session{InvocationID: inv(1), Connected: true, Local: netip.AddrPortFrom(netip.MustParseAddr(nodeAddr), 40002)}, endpoint, "tcp")
		s.flow(40002, s.now(), time.Time{}, false)
		end := r.clk.mono() + openBound
		r.addWall(-time.Hour)
		monoLeg(t, func() *Link { return r.l }, r.clk.mono, s.pass, func() { s.write(obs02(0)) }, end)
	})
}

// TestOpenExpiryNoStep: with no step of the wall clock the bound is as at
// ce3cd2f6, the same on both clocks. (A forward step, under which the
// wall-time bound comes first, is TestOpenExpiryWallStepForward.)
func TestOpenExpiryNoStep(t *testing.T) {
	g := newHoldRig(t)
	g.dispatch("req-1")
	g.send(g.obs("start", 40001, 0))
	if _, err := g.l.Result(bg, "req-1", session09(inv1, 40001, 0)); err != nil {
		t.Fatal(err)
	}
	monoLeg(t, func() *Link { return g.l }, g.c.mono, g.pass, func() { g.send(g.otherStart()) }, openBound)
}

// TestOpenExpiryRestoredEntry: an entry restored at a node start has no
// monotonic time, and expires at its wall-time bound alone, as at ce3cd2f6:
// not before it, whatever the new link's monotonic clock reads, and not
// after it. Mutant: the missing time read as a bound of 0, which expires
// the entry at the first flow start taken.
func TestOpenExpiryRestoredEntry(t *testing.T) {
	g := newHoldRig(t)
	g.dispatch("req-1")
	g.send(g.obs("start", 40001, 0))
	if _, err := g.l.Result(bg, "req-1", session09(inv1, 40001, 0)); err != nil {
		t.Fatal(err)
	}
	g.c.now += 1000 * time.Hour // the new link's clock, unrelated to the old one's
	g.l = g.link(g.restore())
	if of := g.l.hold.open; len(of) != 1 || of[0].MonoEnd != 0 {
		t.Fatalf("the restored table %+v, want one entry with no monotonic time", of)
	}
	monoLeg(t, func() *Link { return g.l }, g.c.mono, g.pass, func() { g.send(g.otherStart()) }, g.c.now+openBound)
}

// pass moves the rig's wall and monotonic clocks together by d.
func (g *holdRig) pass(d time.Duration) { g.wall, g.c.now = g.wall.Add(d), g.c.now+d }
