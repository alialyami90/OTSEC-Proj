package netdetect

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
)

// INT-D4b's detector legs (docs/phase4/D5-p44int-split.md §2.2): the
// node's marks node.lost and node.would_tie, the aggregate keys with
// assets and assets_total (CH-47; G4 on #864), and the session's cause.
// Constructed fixtures on the test clock, desk only. node.would_tie is new
// in C13 0.4, so no stored record carries it while netobs's self is 0.3:
// each leg that needs it sets it on the observation after the fixture's
// stored check, as the node will once INT-D5b writes it.

// agCfg is owCfg with base and, past dxEndpoints, n enrolled assets
// capAsset(1) to capAsset(n), each with its run endpoint on the relay's
// address at TCP 1000+i.
func agCfg(base []byte, n int) DetectorConfig {
	cfg := owCfg(base)
	cfg.Exclusions, cfg.Endpoints = dxExclusions, slices.Clone(dxEndpoints)
	for i := 1; i <= n; i++ {
		cfg.Endpoints = append(cfg.Endpoints, Endpoint{capAsset(i), Destination{"192.0.2.20", "tcp", 1000 + i}})
	}
	return cfg
}

func agDetector(t testing.TB, base []byte, n int) *Detector {
	t.Helper()
	d, err := NewDetector(agCfg(base, n))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// agSession is a connected session of asset to the relay's address at TCP
// port over [from, to] seconds after owT0, handed over at health seq, with
// cause.
func agSession(seq uint64, n int, asset string, port int, cause string, from, to int) Session {
	s := owSession(seq, n, asset, Destination{"192.0.2.20", "tcp", port}, true, from, to)
	s.Cause = cause
	return s
}

// marks are the node's marks on a stored observation.
type marks struct {
	skewed, backlog bool
	lost            []netobs.Span
	wouldTie        string
}

// agMark makes o a 0.2 stored record carrying m at s seconds after owT0,
// checked as the node stores it, and then sets would_tie, which a 0.3
// reader refuses.
func agMark(t testing.TB, o *netobs.Observation, s int, m marks) *netobs.Observation {
	t.Helper()
	o.Schema = netobs.Identifier02
	o.Node.Skewed, o.Node.Backlog, o.Node.Lost = m.skewed, m.backlog, m.lost
	o = dxAt(t, o, owT0.Add(time.Duration(s)*time.Second))
	o.Node.WouldTie = m.wouldTie
	return o
}

// agFlow is the node's own untied flow start to dst:dport, sent from its
// MAC on its VLAN.
func agFlow(t testing.TB, dst string, dport int) *netobs.Observation {
	return nodeFlow(dst, dport, dxNodeMACs[0], ptr(10), false)(t)
}

// agRun feeds a detector and keeps the alerts it raises.
type agRun struct {
	t      *testing.T
	d      *Detector
	seq    uint64
	alerts []netobs.Alert
}

func (r *agRun) obs(o *netobs.Observation) {
	r.t.Helper()
	r.seq++
	out, err := r.d.Observe(dxID(r.seq), o)
	if err != nil {
		r.t.Fatal(err)
	}
	r.alerts = append(r.alerts, out...)
}

func (r *agRun) session(s Session) {
	r.t.Helper()
	out, err := r.d.Session(s, r.seq)
	if err != nil {
		r.t.Fatal(err)
	}
	r.alerts = append(r.alerts, out...)
}

// quiet takes traffic that raises nothing without a baseline and moves the
// capture clock to s seconds after owT0; the first records the relay's
// address on VLAN 10.
func (r *agRun) quiet(s int) { r.obs(dxAt(r.t, owQuiet(r.t), owT0.Add(time.Duration(s)*time.Second))) }

// under is every alert of rule under key, each checked by Alert.Validate
// as the node stores it.
func (r *agRun) under(rule netobs.Rule, key string) []netobs.Alert {
	r.t.Helper()
	var out []netobs.Alert
	for _, a := range r.alerts {
		if a.Rule != rule || a.AssetID != key {
			continue
		}
		if a.Rule != netobs.RuleOwnSessionUnseen {
			a.Capture = fmt.Sprintf("%064x", 1)
		}
		if err := a.Validate(); err != nil {
			r.t.Errorf("%s under %s: %v", rule, key, err)
		}
		out = append(out, a)
	}
	return out
}

// keys is the asset_id of every alert of rule, in order.
func (r *agRun) keys(rule netobs.Rule) []string {
	var out []string
	for _, a := range r.alerts {
		if a.Rule == rule {
			out = append(out, a.AssetID)
		}
	}
	return out
}

func newAgRun(t *testing.T, base []byte, n int) *agRun {
	return &agRun{t: t, d: agDetector(t, base, n)}
}

// S-7's detector leg (CH-40): a session inside a node.lost span raises no
// own-session-unseen, and one outside every span does. The span reaches
// the detector on a later observation, as the node marks it, and is held
// in the checkpoint's degraded intervals, so a restore after the mark
// still keeps the first session from being judged. Control: a detector
// that ignores node.lost.
func TestLostSpanSessionNotJudged(t *testing.T) {
	at := func(s int) string { return owT0.Add(time.Duration(s) * time.Second).Format(time.RFC3339Nano) }
	run := func(restore bool) []string {
		r := newAgRun(t, nil, 0)
		r.quiet(0)
		r.session(owSession(1, 1, lxRelay, owRelay, true, 10, 20))   // inside the span
		r.session(owSession(2, 2, lxRelay, owRelay, true, 100, 110)) // outside it
		r.obs(agMark(t, owQuiet(t), 30, marks{lost: []netobs.Span{{FromUTC: at(5), ToUTC: at(25)}}}))
		if restore {
			cp := must(r.d.Checkpoint(0))
			k, err := netobs.DecodeDetectorCheckpoint(cp)
			if err != nil || !slices.Contains(k.Degraded, netobs.Interval{StartUTC: at(5), EndUTC: at(25)}) {
				t.Fatalf("the span is not held in the checkpoint's degraded intervals: %v, %+v", err, k)
			}
			if r.d, err = RestoreDetector(agCfg(nil, 0), cp, nil, r.seq); err != nil {
				t.Fatal(err)
			}
		}
		r.quiet(60)
		r.quiet(150)
		var got []string
		for _, a := range r.under(netobs.RuleOwnSessionUnseen, lxRelay) {
			got = append(got, a.Observation)
		}
		return got
	}
	for _, restore := range []bool{false, true} {
		got := run(restore)
		if len(got) != 1 || !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, owInv(2)) }) {
			t.Errorf("restore %v: unseen %q, want session 2's alone", restore, got)
		}
	}

	// A span that arrives while degraded coverage is open goes before the
	// open interval, so the next degraded observation extends the open
	// interval and not the span: a session between the span and the
	// degraded stretch is judged and alerts (D6's B2 on #878, its probe).
	// Control: the span appended after the open interval, which widens the
	// span over the session and hides its alert.
	degraded := func(s int, lost []netobs.Span) *netobs.Observation {
		o := owQuiet(t)
		o.Coverage.Degraded = []string{"drops-driver"}
		return agMark(t, o, s, marks{lost: lost})
	}
	r := newAgRun(t, nil, 0)
	r.quiet(0)
	r.obs(degraded(100, nil))
	r.obs(degraded(110, []netobs.Span{{FromUTC: at(5), ToUTC: at(10)}}))
	r.obs(degraded(200, nil))
	r.quiet(210)
	r.session(owSession(1, 1, lxRelay, owRelay, true, 60, 62)) // 30 s to 92 s with g: between the span and the stretch
	k, err := netobs.DecodeDetectorCheckpoint(must(r.d.Checkpoint(0)))
	if err != nil {
		t.Fatal(err)
	}
	if want := []netobs.Interval{{StartUTC: at(5), EndUTC: at(10)}, {StartUTC: at(100), EndUTC: at(200)}}; !slices.Equal(k.Degraded, want) {
		t.Errorf("degraded intervals %+v, want %+v", k.Degraded, want)
	}
	if got := r.under(netobs.RuleOwnSessionUnseen, lxRelay); len(got) != 1 {
		t.Errorf("the session between the span and the degraded stretch raised %d own-session-unseen, want 1", len(got))
	}

	// Past MaxDegradedIntervals spans, the first in the list is dropped and
	// counted, and the checkpoint still encodes (D6's N1 on #878). Control:
	// the trim removed from addLost, whose checkpoint Encode refuses.
	r = newAgRun(t, nil, 0)
	r.quiet(0)
	n := 0
	for o := 0; n <= netobs.MaxDegradedIntervals+7; o++ {
		var spans []netobs.Span
		for range netobs.MaxLostSpans {
			spans = append(spans, netobs.Span{FromUTC: at(1000 + 2*n), ToUTC: at(1001 + 2*n)})
			n++
		}
		r.obs(agMark(t, owQuiet(t), 2000+o, marks{lost: spans}))
	}
	k, err = netobs.DecodeDetectorCheckpoint(must(r.d.Checkpoint(0)))
	if err != nil || len(k.Degraded) != netobs.MaxDegradedIntervals || r.d.DegradedDropped() != int64(n-netobs.MaxDegradedIntervals) ||
		k.Degraded[0].StartUTC != at(1000+2*(n-netobs.MaxDegradedIntervals)) {
		t.Errorf("%d spans: %v, %d held, %d dropped, first %+v", n, err, len(k.Degraded), r.d.DegradedDropped(), k.Degraded[0])
	}
}

// T-6 (CH-41, CH-47): 50 sessions whose cause is clock-skew give at most
// 2 records a window under clock-skew, naming 8 assets with assets_total
// 50, enrolled assets first; every observation is node.skewed. A flow
// marked node.skewed with no node.would_tie keeps its own key (the
// own-session-outside-record half that needs the node's writer is owed by
// INT-D5b). Restore leg (G4): the same 50 sessions over dxStream, cut at
// every checkpoint, equal the uninterrupted run. Control: keyed by asset
// (the session's cause ignored).
func TestSkewAggregateTwoPerWindow(t *testing.T) {
	r := newAgRun(t, nil, 50)
	r.obs(agMark(t, owQuiet(t), 0, marks{skewed: true}))
	for i := 1; i <= 50; i++ {
		r.session(agSession(uint64(i), i, capAsset(i), 1000+i, netobs.AggregateClockSkew, 10, 20))
	}
	r.obs(agMark(t, agFlow(t, "192.0.2.20", 23), 50, marks{skewed: true}))
	r.obs(agMark(t, owQuiet(t), 200, marks{skewed: true}))
	got := r.under(netobs.RuleOwnSessionUnseen, netobs.AggregateClockSkew)
	if len(got) != 2 || got[0].Hits != 1 || got[1].Hits != 50 {
		t.Fatalf("%d records under clock-skew, want the first and one summary of 50: %+v", len(got), got)
	}
	want := []string{capAsset(1), capAsset(2), capAsset(3), capAsset(4), capAsset(5), capAsset(6), capAsset(7), capAsset(8)}
	if s := got[1]; !slices.Equal(s.Assets, want) || s.AssetsTotal != 50 || !slices.Equal(got[0].Assets, want[:1]) || got[0].AssetsTotal != 1 {
		t.Fatalf("the summary names %v of %d, the first %v of %d", s.Assets, s.AssetsTotal, got[0].Assets, got[0].AssetsTotal)
	}
	if n := len(r.keys(netobs.RuleOwnSessionUnseen)); n != 2 {
		t.Fatalf("%d own-session-unseen records, want 2", n)
	}
	if k := r.keys(netobs.RuleOwnSessionOutsideRecord); !slices.Equal(k, []string{lxRelay}) {
		t.Fatalf("the skewed flow with no would_tie went under %v, want its own key", k)
	}

	// The restore leg.
	base := accept(t, dxBaseline(t))
	var hs []handoff
	for i := 1; i <= 50; i++ {
		hs = append(hs, handoff{uint64(7 + (i-1)/5), agSession(uint64(i), i, capAsset(i), 1000+i, netobs.AggregateClockSkew, 0, 1)})
	}
	sum := uninterrupted(t, agCfg(base, 50), dxStream(t, 60), hs, netobs.RuleOwnSessionUnseen, netobs.AggregateClockSkew)
	if len(sum) != 2 || len(sum[1].Assets) != 8 || sum[1].AssetsTotal != 50 {
		t.Fatalf("over dxStream: %+v", sum)
	}
	for _, after := range []bool{false, true} {
		restoreAtEveryCut(t, agCfg(base, 50), dxStream(t, 60), hs, after, 4, 4, true)
	}
}

// uninterrupted runs obs with hs handed over, and returns the alerts of
// rule under key.
func uninterrupted(t *testing.T, cfg DetectorConfig, obs []*netobs.Observation, hs []handoff, rule netobs.Rule, key string) []netobs.Alert {
	t.Helper()
	d, err := NewDetector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := &agRun{t: t, d: d}
	for _, o := range obs {
		r.obs(o)
		for _, h := range hs {
			if h.after == r.seq {
				r.session(h.s)
			}
		}
	}
	return r.under(rule, key)
}

// CH-39 and CH-47's sensor-records-late: sessions marked by a break alert
// under sensor-records-late, one record a window and its summary, naming
// their assets; a backlog flow that node.would_tie marks goes under it
// too, and a backlog flow without it keeps its own key. Controls: keyed
// by asset (the cause ignored); keyed by node.backlog, which aggregates
// the unmarked flow.
func TestRecordsLateAggregate(t *testing.T) {
	r := newAgRun(t, nil, 10)
	r.quiet(0)
	for i := 1; i <= 10; i++ {
		r.session(agSession(uint64(i), i, capAsset(i), 1000+i, netobs.AggregateRecordsLate, 10, 20))
	}
	r.obs(agMark(t, agFlow(t, "192.0.2.20", 1003), 50, marks{backlog: true, wouldTie: netobs.AggregateRecordsLate}))
	r.obs(agMark(t, agFlow(t, "192.0.2.20", 1004), 51, marks{backlog: true, wouldTie: netobs.AggregateRecordsLate}))
	r.obs(agMark(t, agFlow(t, "192.0.2.20", 23), 52, marks{backlog: true}))
	r.quiet(200)
	unseen := r.under(netobs.RuleOwnSessionUnseen, netobs.AggregateRecordsLate)
	if len(unseen) != 2 || unseen[1].Hits != 10 || unseen[1].AssetsTotal != 10 || len(unseen[1].Assets) != 8 {
		t.Fatalf("own-session-unseen under sensor-records-late: %+v", unseen)
	}
	flows := r.under(netobs.RuleOwnSessionOutsideRecord, netobs.AggregateRecordsLate)
	if len(flows) != 2 || !slices.Equal(flows[1].Assets, []string{capAsset(3), capAsset(4)}) || flows[1].AssetsTotal != 2 {
		t.Fatalf("own-session-outside-record under sensor-records-late: %+v", flows)
	}
	if k := r.keys(netobs.RuleOwnSessionOutsideRecord); !slices.Equal(k, []string{netobs.AggregateRecordsLate, lxRelay, netobs.AggregateRecordsLate}) {
		t.Fatalf("own-session-outside-record keys %v, want the backlog flow without would_tie under its own", k)
	}
}

// C13 0.4 CH-60 §4.5 (Q-4, Q-5): a flow's own-session-outside-record goes
// under node.would_tie's key when present, and under node.dst_asset
// otherwise; node.skewed and node.backlog alone key nothing. At the shared
// address 192.0.2.21 the unmarked flow stays in the unresolved bucket and
// the marked one names the endpoint's asset. A would_tie on a flow from
// another address, or on another rule's alert, changes no key. Controls:
// (a) keyed by node.skewed, which aggregates the flow without the field;
// (b) keyed by node.backlog; one that reads only clock-skew; one that
// reads would_tie on every rule.
func TestWouldTieKeys(t *testing.T) {
	r := newAgRun(t, accept(t, dxBaseline(t)), 0)
	r.quiet(0)
	feed := func(dst string, port, s int, m marks) []string {
		n := len(r.alerts)
		r.obs(agMark(t, agFlow(t, dst, port), s, m))
		var out []string
		for _, a := range r.alerts[n:] {
			out = append(out, string(a.Rule)+" "+a.AssetID)
		}
		return out
	}
	osr := string(netobs.RuleOwnSessionOutsideRecord) + " "
	cases := []struct {
		name string
		dst  string
		m    marks
		want string
	}{
		{"skewed and would_tie clock-skew", "192.0.2.20", marks{skewed: true, wouldTie: netobs.AggregateClockSkew}, osr + netobs.AggregateClockSkew},
		{"backlog and would_tie sensor-records-late", "192.0.2.20", marks{backlog: true, wouldTie: netobs.AggregateRecordsLate}, osr + netobs.AggregateRecordsLate},
		{"skewed, no would_tie (control a)", "192.0.2.20", marks{skewed: true}, osr + lxRelay},
		{"backlog, no would_tie (control b)", "192.0.2.20", marks{backlog: true}, osr + lxRelay},
		{"no mark", "192.0.2.20", marks{}, osr + lxRelay},
		{"shared address, skewed, no would_tie", "192.0.2.21", marks{skewed: true}, osr + netobs.AssetUnresolved},
		{"shared address, would_tie clock-skew", "192.0.2.21", marks{skewed: true, wouldTie: netobs.AggregateClockSkew}, osr + netobs.AggregateClockSkew},
	}
	for i, tc := range cases {
		got := feed(tc.dst, 23, 100*(i+1), tc.m) // apart by more than the window, so each opens its own
		if !slices.Contains(got, tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, got, tc.want)
		}
	}
	shared := r.under(netobs.RuleOwnSessionOutsideRecord, netobs.AggregateClockSkew)
	if len(shared) == 0 || !slices.Equal(shared[0].Assets, []string{lxRelay}) {
		t.Fatalf("clock-skew names %v, want the relay endpoint's asset", shared)
	}

	// Q-5: would_tie on a flow from another address, or on a rule other
	// than own-session-outside-record, changes no key.
	o := agMark(t, lxObs(t, netobs.KindFlow, "192.0.2.10", "203.0.113.9", 20000), 1000, marks{skewed: true, wouldTie: netobs.AggregateClockSkew})
	n := len(r.alerts)
	r.obs(o)
	spoof := agMark(t, nodeFlow("192.0.2.20", 23, "02:00:00:00:00:01", ptr(10), false)(t), 1001, marks{skewed: true, wouldTie: netobs.AggregateClockSkew})
	r.obs(spoof)
	if len(r.alerts) == n {
		t.Fatal("the other rules raised nothing: the leg shows nothing")
	}
	for _, a := range r.alerts[n:] {
		if slices.Contains(netobs.AggregateKeys, a.AssetID) && a.Rule != netobs.RuleOwnSessionOutsideRecord {
			t.Errorf("%s went under %s", a.Rule, a.AssetID)
		}
	}
}

// G4 §1.1 and the amendment's R1: a hit on an enrolled run endpoint counts
// that endpoint's asset, the first configured where two assets share the
// exact endpoint, and the aggregated alert validates. At the shared
// address 192.0.2.21, whose dst_asset is asset-unresolved, the marked
// flow counts the endpoint's asset and the unmarked one keeps the
// unresolved bucket. Controls: counting dst_asset (the alert names
// asset-unresolved and is refused); counting the last configured asset;
// keying the unmarked flow by the counted asset.
func TestOwnSessionHitAsset(t *testing.T) {
	cfg := agCfg(nil, 0)
	cfg.Endpoints = append(cfg.Endpoints, Endpoint{capAsset(7), Destination{"192.0.2.20", "tcp", 2404}}, Endpoint{capAsset(8), Destination{"192.0.2.20", "tcp", 2404}})
	d, err := NewDetector(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := &agRun{t: t, d: d}
	r.quiet(0)
	r.obs(agMark(t, agFlow(t, "192.0.2.20", 2404), 10, marks{skewed: true, wouldTie: netobs.AggregateClockSkew}))
	r.obs(agMark(t, agFlow(t, "192.0.2.21", 23), 11, marks{skewed: true, wouldTie: netobs.AggregateClockSkew}))
	r.obs(agMark(t, agFlow(t, "192.0.2.21", 23), 12, marks{skewed: true}))
	r.quiet(100)
	got := r.under(netobs.RuleOwnSessionOutsideRecord, netobs.AggregateClockSkew)
	if len(got) != 2 || !slices.Equal(got[0].Assets, []string{capAsset(7)}) || !slices.Equal(got[1].Assets, []string{capAsset(7), lxRelay}) {
		t.Fatalf("clock-skew records %+v, want the first configured asset of the shared endpoint, then the relay's", got)
	}
	if k := r.keys(netobs.RuleOwnSessionOutsideRecord); !slices.Equal(k, []string{netobs.AggregateClockSkew, netobs.AssetUnresolved, netobs.AggregateClockSkew}) {
		t.Fatalf("keys %v, want the unmarked flow to 192.0.2.21 under asset-unresolved", k)
	}
}

// G4 §1.1's counting rule and C13 0.4 §4.5's assets_total: exact at 32, a
// bound at 33 and above, never above hits. 40 distinct assets that are not
// enrolled hold 32 with assets_total 40; a held repeat adds nothing and an
// unheld repeat adds 1; an enrolled asset after them displaces the last
// one not enrolled and comes first among the names. Controls: a detector
// that counts every hit; one that stops at 32; one that appends an
// enrolled asset at the end; one that never displaces.
func TestAssetsTotalPastHeld(t *testing.T) {
	flowTo := func(r *agRun, i, s int) {
		o := agFlow(t, "192.0.2.20", 2000+i)
		o.Node.DstAsset = capAsset(500 + i)
		r.obs(agMark(t, o, s, marks{skewed: true, wouldTie: netobs.AggregateClockSkew}))
	}
	window := func(r *agRun) netobs.DetectorWindow {
		k, err := netobs.DecodeDetectorCheckpoint(must(r.d.Checkpoint(0)))
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(k.Windows, func(w netobs.DetectorWindow) bool { return w.AssetID == netobs.AggregateClockSkew })
		if i < 0 {
			t.Fatal("no clock-skew window")
		}
		return k.Windows[i]
	}
	for _, n := range []int{31, 32, 33} {
		r := newAgRun(t, nil, 1)
		r.quiet(0)
		for i := 1; i <= n; i++ {
			flowTo(r, i, 1)
		}
		w := window(r)
		if held := min(n, 32); len(w.Assets) != held || w.AssetsTotal != int64(n) || w.Hits != int64(n) {
			t.Errorf("%d distinct: %d held, assets_total %d, hits %d", n, len(w.Assets), w.AssetsTotal, w.Hits)
		}
	}

	r := newAgRun(t, nil, 1)
	r.quiet(0)
	for i := 1; i <= 40; i++ {
		flowTo(r, i, 1)
	}
	if w := window(r); len(w.Assets) != 32 || w.AssetsTotal != 40 || w.Hits != 40 {
		t.Fatalf("40 distinct: %d held, assets_total %d, hits %d", len(w.Assets), w.AssetsTotal, w.Hits)
	}
	flowTo(r, 5, 2) // held: adds nothing
	if w := window(r); w.AssetsTotal != 40 || w.Hits != 41 {
		t.Fatalf("a held repeat: assets_total %d, hits %d", w.AssetsTotal, w.Hits)
	}
	flowTo(r, 35, 3) // not held: adds 1
	if w := window(r); w.AssetsTotal != 41 || w.Hits != 42 {
		t.Fatalf("an unheld repeat: assets_total %d, hits %d", w.AssetsTotal, w.Hits)
	}
	r.obs(agMark(t, agFlow(t, "192.0.2.20", 1001), 4, marks{skewed: true, wouldTie: netobs.AggregateClockSkew})) // capAsset(1), enrolled
	w := window(r)
	if len(w.Assets) != 32 || w.Assets[0] != capAsset(1) || slices.Contains(w.Assets, capAsset(532)) || w.AssetsTotal != 42 || w.AssetsTotal > w.Hits {
		t.Fatalf("an enrolled asset past 32: held %v, assets_total %d, hits %d", w.Assets, w.AssetsTotal, w.Hits)
	}
	r.quiet(100)
	got := r.under(netobs.RuleOwnSessionOutsideRecord, netobs.AggregateClockSkew)
	if s := got[len(got)-1]; s.Assets[0] != capAsset(1) || len(s.Assets) != 8 || s.AssetsTotal != 42 {
		t.Fatalf("the summary names %v of %d", s.Assets, s.AssetsTotal)
	}
}

// T-9 and CH-47's hold-timeout: a session whose cause is hold-timeout
// alerts under hold-timeout, naming its asset, and the alert validates. A
// cause outside the keys is refused with an error and takes its seq.
// Restore leg (G4): pending hold-timeout sessions, restored before they
// are due, alert under hold-timeout naming their assets, at every cut.
// Controls: Session's cause ignored; the cause dropped on the checkpoint's
// write side.
func TestHoldTimeoutAlertNamesAssets(t *testing.T) {
	r := newAgRun(t, nil, 3)
	r.quiet(0)
	r.session(agSession(1, 1, capAsset(2), 1002, netobs.AggregateHoldTimeout, 10, 20))
	r.quiet(60)
	got := r.under(netobs.RuleOwnSessionUnseen, netobs.AggregateHoldTimeout)
	if len(got) != 1 || !slices.Equal(got[0].Assets, []string{capAsset(2)}) || got[0].AssetsTotal != 1 {
		t.Fatalf("hold-timeout: %+v", got)
	}
	if _, err := r.d.Session(agSession(2, 2, capAsset(3), 1003, "flood", 10, 20), r.seq); err == nil || r.d.SessionThrough() != 2 {
		t.Fatalf("a cause outside the keys: %v, session through %d", err, r.d.SessionThrough())
	}

	base := accept(t, dxBaseline(t))
	hs := []handoff{
		{10, agSession(1, 1, capAsset(1), 1001, netobs.AggregateHoldTimeout, 100, 110)},
		{11, agSession(2, 2, capAsset(2), 1002, "", 100, 110)},
		{14, agSession(3, 3, capAsset(3), 1003, netobs.AggregateHoldTimeout, 120, 130)},
	}
	sum := uninterrupted(t, agCfg(base, 3), dxStream(t, 60), hs, netobs.RuleOwnSessionUnseen, netobs.AggregateHoldTimeout)
	if len(sum) != 2 || !slices.Equal(sum[0].Assets, []string{capAsset(1)}) || !slices.Equal(sum[1].Assets, []string{capAsset(1), capAsset(3)}) {
		t.Fatalf("over dxStream: %+v", sum)
	}
	for _, after := range []bool{false, true} {
		restoreAtEveryCut(t, agCfg(base, 3), dxStream(t, 60), hs, after, 4, 4, true)
	}
}

// D1's ruling 7297968065 item 2, and the amendment's R2: the flows of a
// timed-out session, with no node.would_tie, alert under their own key
// (node.dst_asset) while the session is pending under hold-timeout. The
// session is handed over before its flow arrives, so a detector that
// matched flows to pending sessions would act. Control: a detector that
// puts a flow under hold-timeout when it matches a pending hold-timeout
// session's endpoint.
func TestHoldTimeoutFlowsOwnKey(t *testing.T) {
	r := newAgRun(t, nil, 3)
	r.quiet(0)
	r.session(agSession(1, 1, capAsset(2), 1002, netobs.AggregateHoldTimeout, 10, 20))
	r.obs(agMark(t, agFlow(t, "192.0.2.20", 1002), 15, marks{}))
	r.quiet(60)
	if k := r.keys(netobs.RuleOwnSessionOutsideRecord); !slices.Equal(k, []string{lxRelay}) {
		t.Fatalf("the timed-out session's flow went under %v, want its own key", k)
	}
	if k := r.keys(netobs.RuleOwnSessionUnseen); !slices.Equal(k, []string{netobs.AggregateHoldTimeout}) {
		t.Fatalf("own-session-unseen under %v, want hold-timeout", k)
	}
}

// U-3's detector leg (CH-50): on dnp3-udp-temp-port's shape, an operate
// from 192.0.2.14 at udp/41017 to the relay's udp/20000 whose 129 comes
// back from udp/20000 to udp/20000, judged against a baseline without
// that writer, raises unauthorized-write whose cite.1 names the function
// observation's capture and both frames, the request and then the 129. It
// passes on main's cite, and this test pins it. CitedFrame carries no
// 5-tuple, so the detector cannot tell the 129's flow from the request's:
// what this test catches is a cite that keeps one frame, drops the 129, or
// reorders the frames (control: a cite of the first frame alone). Whether
// the sensor's function record cites a 129 on another 5-tuple stays with
// the rig leg (split §2.2).
func TestFunctionCiteSpansTwoFlows(t *testing.T) {
	// Frames 3 and 4 of tests/fixtures/network/gt-pcap/dnp3/dnp3-udp-temp-port.tsv.
	const req, resp = "d28b6a40d18ce05c59368118fc9d479c31fd74dfe4a9dc1429cdd0aba60291a0", "f3a95f14ca770ec74f2696e271637ec488b9dbb43f9c3bd02375990178514450"
	o := lxObs(t, netobs.KindFunction, "192.0.2.14", "192.0.2.20", 20000)
	o.IP.L4, o.IP.Sport, o.Direction = "udp", ptr(41017), netobs.DirectionNone
	o.Citation = netobs.Citation{CaptureID: "ring:" + lxRun + ":9", FramesTotal: 2, Frames: []netobs.CitedFrame{
		{N: 3, CapturedLen: 77, WireLen: 77, SHA256: req},
		{N: 4, CapturedLen: 79, WireLen: 79, SHA256: resp},
	}}
	o = dxFn(t, o, 5, []string{"g12v1"}, netobs.SANone, "")
	d := dxDetector(t, accept(t, dxBaseline(t)))
	out, err := d.Observe(dxID(1), dxAt(t, o, owT0))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(out, func(a netobs.Alert) bool { return a.Rule == netobs.RuleUnauthorizedWrite })
	if i < 0 {
		t.Fatalf("no unauthorized-write: %+v", out)
	}
	c := out[i].Cites
	if len(c) != 1 || c[0].CaptureID != o.Citation.CaptureID || len(c[0].Frames) != 2 ||
		c[0].Frames[0] != (netobs.CiteFrame{N: 3, SHA256: req}) || c[0].Frames[1] != (netobs.CiteFrame{N: 4, SHA256: resp}) {
		t.Fatalf("cite.1 %+v, want the request then the 129", c)
	}
}
