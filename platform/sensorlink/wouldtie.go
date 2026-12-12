package sensorlink

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"slices"
	"time"

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/contracts/version"
)

// node.would_tie (C13 0.4 CH-60, §4.1 to §4.4): the node's decision, at an
// untied flow start's commit, that the flow would have tied but for skew
// or a break. The detector puts such a flow's own-session-outside-record
// alert under the value's aggregate key; every other own flow keeps its
// own key, which is loud and hides nothing.
//
//   - It is written once, at commit (record), only on a flow start from a
//     node address with no platform_session, stamped 0.4 or later, that
//     carries node.backlog (sensor-records-late) or node.skewed
//     (clock-skew): backlog takes precedence, as in CH-39.
//   - The flow matched a run in the memory by its exact endpoint, every
//     displacement the node measured for it is at most the cap, and its
//     first_utc + E falls in that run's window as Result recorded it,
//     widened on each side by the largest displacement plus g (§4.3).
//   - A measure the node does not have leaves the field absent: no sample
//     since the start; a capture floor or start bound that refuses the
//     record and was not last raised by a move of K; a backlog record
//     whose break's ends are not both known on one clock; a run recorded
//     before the start.
//   - The memory (§4.4) holds each run released at its Result with no flow
//     tied while skew stood or the link was broken, at most WouldTieRuns,
//     oldest out first and counted, each for WouldTieHorizon after the
//     node's monotonic time at its Result. It is in memory only, empty at
//     each start, and only a Result adds to it.
//   - The final body is checked as a stored observation before commit
//     (D5's (b) on #882): a mark C13 refuses is not written, and counted.

const (
	// WouldTieCap is would_tie_cap_s (C13 0.4 §4.3), a fixed constant, not
	// a setting.
	WouldTieCap = 30 * time.Second
	// WouldTieWiden is the most the window widens on each side, the cap
	// plus g (D3's N1; CH-39's figure). A link whose g is above
	// WouldTieWiden - WouldTieCap has its cap lowered with it.
	WouldTieWiden = 60 * time.Second
	// WouldTieRuns and WouldTieHorizon are would_tie_runs and its horizon,
	// on the node's monotonic clock (§4.4).
	WouldTieRuns    = 1024
	WouldTieHorizon = 15 * time.Minute
)

// Test seams, each false in the node: the controls of Q-6. wouldTieAll
// marks every candidate, as a link that marks each flow committed during
// skew; wouldTieUncapped widens by the uncapped |E| and checks no cap;
// wouldTieWidenCap widens by the cap and compares across a move, with no
// displacement measured; wouldTieSkewFirst reads skew before the backlog;
// wouldTieNoEvict keeps every run past WouldTieRuns; wouldTieNoHorizon
// keeps every run for good, and wouldTieWallHorizon runs the horizon on
// the wall clock; wouldTieNoCheck writes the mark without checking the
// final body; wouldTieSkewOnly keeps only the runs released while skew
// stood, not those released while the link was broken.
var wouldTieAll, wouldTieUncapped, wouldTieWidenCap, wouldTieSkewFirst, wouldTieNoEvict, wouldTieNoHorizon,
	wouldTieWallHorizon, wouldTieNoCheck, wouldTieSkewOnly bool

// wouldTieDrop is a test seam, "" in the node: the one rule a control
// removes, by name (the reviews of #887). In wouldMeasure: "latest" (the
// latest sample's distance from E), "closure" (the node's clock moved
// since it), "floorBy" (a floor not raised by K taken as measure 0),
// "floorMove" (the K move's size), "startBound", "ends" (the backlog's
// ends), "blOffset" (the offset moved since the break's end); in
// runMeasure, "runOffsets" and "runWall"; in wouldTie, "addrOnly" (the
// endpoint by address alone) and "anySrc" (no node-address rule); in
// result, "anyRun" (a run that tied a flow enters the memory) and "undo"
// (no undo after a release that did not end) and "finished" (a release
// finished after a panic past its receipts returns no mark and leaves the
// memory, as at b6020b21); in broken, "brokenLive",
// "brokenSeen" and "brokenBacklog", each term; in breakEnd,
// "endsAnyClock", "endsFirst" and "endsExtended"; in brokenLong,
// "backlogBroken" (the mark on any break), "longGE" (the bound compared
// with >=), "longSeen", "longLive" and "longBacklog", each term; and Q-10's
// "resyncReset" (countResync's reset at a new run).
var wouldTieDrop string

// wouldRun is a run in the memory: its endpoint, its window as its Result
// recorded it, the stored-time half of that window, and the node's wall
// and monotonic times at the Result.
type wouldRun struct {
	run HoldRun
	s   Session
	stamps
	resWall time.Time
	mono    time.Duration
}

// wouldAdd puts e in the memory: past the horizon an entry leaves, and past
// WouldTieRuns the oldest leaves, counted. The caller holds cmu.
func (l *Link) wouldAdd(e wouldRun) {
	h := l.hold
	h.would = slices.DeleteFunc(h.would, func(w wouldRun) bool { return l.wouldPast(w) })
	h.would = append(h.would, e)
	if n := len(h.would) - WouldTieRuns; n > 0 && !wouldTieNoEvict {
		h.would = slices.Delete(h.would, 0, n)
		h.stats.WouldTieEvicted += uint64(n)
	}
}

// wouldUndo takes out the newest entry of the run requestID: its release
// did not end. The caller holds cmu.
func (l *Link) wouldUndo(requestID string) {
	h := l.hold
	if n := len(h.would); n > 0 && h.would[n-1].run.RequestID == requestID {
		h.would = h.would[:n-1]
	}
}

// wouldPast reports whether e is past its horizon.
func (l *Link) wouldPast(e wouldRun) bool {
	switch {
	case wouldTieNoHorizon:
		return false
	case wouldTieWallHorizon:
		return l.hold.now().Sub(e.resWall) > WouldTieHorizon
	}
	return l.opt.Monotonic()-e.mono > WouldTieHorizon
}

// broken reports whether the link is broken now: no connection is live, no
// frame was accepted since the start, or a break's backlog is being read
// (CH-39). Off the 0.2 path it is false.
func (l *Link) broken() bool {
	if !l.skewOn() {
		return false
	}
	l.guard.mu.Lock()
	live := l.guard.live != nil
	l.guard.mu.Unlock()
	s := &l.skew
	s.mu.Lock()
	defer s.mu.Unlock()
	return !live && wouldTieDrop != "brokenLive" || !s.bl.seen && wouldTieDrop != "brokenSeen" ||
		s.bl.on && wouldTieDrop != "brokenBacklog"
}

// brokenLong reports whether the link is broken now by a break known to
// be longer than backlog_tie_s (CH-39; D1's ruling on D3's B1 on #887),
// which marks the run's collection.run backlog: no frame accepted since
// the start; no live connection, with the node's monotonic time since the
// last accepted frame above backlog_tie_s; or a long backlog being read, a
// break on two clocks included. A break that becomes long only after the
// Result leaves the run unmarked: its session alerts under its own key.
// Off the 0.2 path it is false.
func (l *Link) brokenLong() bool {
	if !l.skewOn() {
		return false
	}
	if wouldTieDrop == "backlogBroken" {
		return l.broken() // the control: the mark on any break, as at b6020b21
	}
	l.guard.mu.Lock()
	live := l.guard.live != nil
	l.guard.mu.Unlock()
	mono, bound := l.opt.Monotonic(), l.backlogTie()
	s := &l.skew
	s.mu.Lock()
	defer s.mu.Unlock()
	down := mono - s.bl.lastMono
	over := down > bound || wouldTieDrop == "longGE" && down >= bound
	return !s.bl.seen && wouldTieDrop != "longSeen" || !live && over && wouldTieDrop != "longLive" ||
		s.bl.on && s.bl.long && wouldTieDrop != "longBacklog"
}

// wouldCap is the cap for the link's g: WouldTieCap, lowered so that the
// cap plus g stays at most WouldTieWiden.
func (l *Link) wouldCap() time.Duration {
	return min(WouldTieCap, WouldTieWiden-l.hold.grace())
}

// wouldMeasure is the largest displacement the node has measured for a
// record captured at capt and made at made, and false where it has none
// (§4.3): the latest sample's distance from E and the node's clock moved
// since it; a capture floor that refuses the record, by the K move that
// last raised it; for a backlog record, the distance of made + E outside
// its break and the node's clock moved since the break's end. With it, E.
func (l *Link) wouldMeasure(capt time.Time, made string, backlog bool) (d, e time.Duration, ok bool) {
	s := &l.skew
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.has || len(s.samples) == 0 {
		return 0, 0, false
	}
	e = s.minE()
	if wouldTieDrop != "latest" {
		d = absDur(s.latest - e)
	}
	if wouldTieDrop != "closure" {
		d = max(d, absDur(time.Duration(l.offNow()-s.latestOff)))
	}
	switch {
	case !s.startBound.IsZero() && !capt.After(s.startBound) && wouldTieDrop != "startBound":
		return 0, e, false
	case !s.floor.IsZero() && !capt.After(s.floor):
		switch {
		case s.floorBy == skewMoved && wouldTieDrop != "floorMove":
			d = max(d, s.floorMove)
		case s.floorBy != skewMoved && wouldTieDrop != "floorBy":
			return 0, e, false
		}
	}
	if backlog {
		b, m := &s.bl, parseUTC(made)
		if !b.ends && wouldTieDrop != "ends" || m.IsZero() {
			return 0, e, false
		}
		at := s.toNodeLocked(m)
		d = max(d, b.from.Sub(at), at.Sub(b.to))
		if wouldTieDrop != "blOffset" {
			d = max(d, absDur(time.Duration(l.offNow()-b.toOff)))
		}
	}
	return d, e, true
}

// runMeasure is the largest displacement the node has measured for run
// e's window, and false for a window recorded before the start: its
// offsets at Dispatch and at Result each against the current one, and its
// times outside the node's wall times at those two moments (the rule on
// the two clocks).
func (l *Link) runMeasure(e wouldRun) (time.Duration, bool) {
	if !e.live || !e.resulted {
		return 0, false
	}
	off, d := l.offStored(), time.Duration(0)
	if wouldTieDrop != "runOffsets" {
		d = max(absDur(time.Duration(off-e.dispOff)), absDur(time.Duration(off-e.resOff)))
	}
	if wouldTieDrop != "runWall" {
		d = max(d, e.dispWall.Sub(e.s.StartedAt), e.s.EndedAt.Sub(e.resWall))
	}
	return d, true
}

// wouldTie is the value of node.would_tie for st, committed untied with
// node.skewed when skewed, or "" when the field stays absent. The caller
// holds cmu.
func (l *Link) wouldTie(st *netobs.Observation, skewed bool) string {
	h := l.hold
	if !l.skewOn() || !h.on() || !isStart(st) || st.Node == nil || st.Node.PlatformSession != nil || st.IP == nil {
		return ""
	}
	if v, err := version.Parse(st.Schema); err != nil || v.Name != "netobs" || v.Major != 0 || v.Minor < 4 {
		return "" // a record stamped below 0.4 refuses the key (D5's (a) on #882)
	}
	val := ""
	switch {
	case wouldTieSkewFirst && l.standing() != "":
		val = netobs.AggregateClockSkew
	case st.Node.Backlog:
		val = netobs.AggregateRecordsLate
	case skewed:
		val = netobs.AggregateClockSkew
	default:
		return ""
	}
	src, err := netip.ParseAddr(st.IP.Src)
	k, ok := h.keyOf(st)
	if err != nil || !ok || !h.addrs[src.Unmap().WithZone("")] && wouldTieDrop != "anySrc" {
		return "" // only a flow from a node address (§4.2)
	}
	if wouldTieAll {
		return val
	}
	capt := flowStart(st)
	d0, e, ok0 := l.wouldMeasure(capt, st.MadeUTC, st.Node.Backlog)
	at, g, limit := l.toNode(capt), h.grace(), l.wouldCap()
	for i := len(h.would) - 1; i >= 0; i-- {
		w := h.would[i]
		same := w.run.Endpoint == k.Peer || wouldTieDrop == "addrOnly" && w.run.Endpoint.Addr() == k.Peer.Addr()
		if !same || w.run.L4 != k.L4 || l.wouldPast(w) {
			continue
		}
		d1, ok1 := l.runMeasure(w)
		d := max(d0, d1)
		widen := d + g
		switch {
		case wouldTieWidenCap:
			widen = limit + g // the control: no displacement measured
		case wouldTieUncapped:
			if !ok0 || !ok1 {
				continue
			}
			widen = max(d, absDur(e)) + g // the control: no cap
		case !ok0 || !ok1 || d > limit:
			continue
		}
		if in(at, w.s.StartedAt.Add(-widen), w.s.EndedAt.Add(widen)) {
			return val
		}
	}
	return ""
}

// markWouldTie writes node.would_tie into body, st's held form, when the
// link decides it, and checks the final body as a stored observation; a
// body C13 refuses keeps no mark, and is counted. The caller holds cmu.
func (l *Link) markWouldTie(body []byte, st *netobs.Observation, skewed bool) []byte {
	v := l.wouldTie(st, skewed)
	if v == "" {
		return body
	}
	h := l.hold
	b, err := nodeBody(body, "would_tie", v)
	if err == nil && !wouldTieNoCheck {
		_, err = netobs.DecodeStored(b)
	}
	if err != nil || len(b) > event.MaxNetobsBytes {
		h.stats.WouldTieRefused++
		return body
	}
	h.stats.WouldTieMarked++
	return b
}

// ResyncStats are CH-62's two run totals (C13 0.4 §6.3), counted at
// commit: the resync records stored in the run, and those with why budget.
// Both are counted since the node's start; for a run not begun in this
// process both are lower bounds (StoredBound), and the budget total is one
// too while the run's kept heartbeat states dnp3_resync_overflow above 0
// (BudgetBound): rows the sensor held back may be budget rows.
type ResyncStats struct {
	RunID       string `json:"run_id"`
	Stored      uint64 `json:"resync_stored"`
	Budget      uint64 `json:"budget_stored"`
	StoredBound bool   `json:"resync_lower_bound"`
	BudgetBound bool   `json:"budget_lower_bound"`
	// Overflow is the kept heartbeat's dnp3_resync_overflow, 0 without one.
	Overflow uint64 `json:"dnp3_resync_overflow"`
}

// resyncUnknownPhase is a test seam, false in the node: Q-10's control, a
// node that drops a resync record as an unknown phase.
var resyncUnknownPhase bool

var resyncPhase = []byte(`"phase":"resync"`)

// countResync counts hr at its commit when it is a resync record. The
// caller holds l.mu.
func (l *Link) countResync(hr HeldRecord) {
	if !bytes.Contains(hr.Observation, resyncPhase) {
		return
	}
	var x struct {
		Flow *struct {
			Phase  string `json:"phase"`
			Resync *struct {
				Why string `json:"why"`
			} `json:"dnp3_resync"`
		} `json:"flow"`
	}
	if json.Unmarshal(hr.Observation, &x) != nil || x.Flow == nil || x.Flow.Phase != "resync" {
		return
	}
	rs := &l.stats.Resync
	if rs.RunID != hr.RunID && wouldTieDrop != "resyncReset" {
		*rs = ResyncStats{RunID: hr.RunID}
	}
	rs.Stored++
	if x.Flow.Resync != nil && x.Flow.Resync.Why == "budget" {
		rs.Budget++
	}
}

// resyncNow is the totals with their bounds as they stand. The caller
// holds l.mu.
func (l *Link) resyncNow() ResyncStats {
	rs := l.stats.Resync
	if rs.RunID == "" {
		return rs
	}
	s := &l.skew
	s.mu.Lock()
	rs.StoredBound = s.wt.newRun != rs.RunID
	s.mu.Unlock()
	if hb := l.stats.Heartbeat; hb != nil && hb.RunID == rs.RunID && hb.Agent != nil && hb.Agent.DNP3ResyncOverflow != nil {
		rs.Overflow = *hb.Agent.DNP3ResyncOverflow
	}
	rs.BudgetBound = rs.StoredBound || rs.Overflow > 0
	return rs
}
