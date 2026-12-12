package netdetect

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"otsec.local/otsec/contracts/adapter"
	"otsec.local/otsec/contracts/netobs"
)

// The rules on the platform's own traffic (baseline note §5, AP-35). The
// node's intake ties each of the node's own flows to its session record
// before it commits the observation (D1 in D4-72), so here a tie is only
// node.platform_session: the detector judges its absence, and never holds
// a flow itself.

// MaxNodeAddresses and MaxNodeMACs bound the install configuration's lists
// (D1 in D4-72).
const (
	MaxNodeAddresses = 8
	MaxNodeMACs      = 8
)

// ownConfig is the node's own identity as the detector compares it:
// addresses parsed and unmapped, MACs lowercase.
type ownConfig struct {
	addrs     map[netip.Addr]bool
	macs      map[string]bool
	vlans     map[int]bool
	untagged  bool
	excluded  map[destKey]bool
	endpoints map[destKey]string // to the asset, the first configured for the endpoint
	// enrolled are the assets with a run endpoint in the configuration:
	// an aggregated window names them first (G4 §1.1).
	enrolled map[string]bool
	// recorded are the endpoint addresses the coverage record keeps, the
	// first MaxDetectorEndpoints by address; endpointList is every
	// endpoint, in the configuration's order.
	recorded     map[netip.Addr]bool
	endpointList []configEndpoint
	// untracked counts the endpoint addresses past MaxDetectorEndpoints.
	untracked int
}

type configEndpoint struct {
	Endpoint
	addr netip.Addr
}

var macForm = regexp.MustCompile(`^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$`)

type destKey struct {
	addr netip.Addr
	l4   string
	port int
}

func parseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

func newOwnConfig(cfg DetectorConfig) (ownConfig, error) {
	o := ownConfig{addrs: map[netip.Addr]bool{}, macs: map[string]bool{}, vlans: map[int]bool{}, untagged: cfg.NodeUntagged,
		excluded: map[destKey]bool{}, endpoints: map[destKey]string{}, enrolled: map[string]bool{}}
	switch {
	case len(cfg.NodeAddresses) < 1 || len(cfg.NodeAddresses) > MaxNodeAddresses:
		return o, fmt.Errorf("netdetect: %d node addresses, not 1 to %d", len(cfg.NodeAddresses), MaxNodeAddresses)
	case len(cfg.NodeMACs) < 1 || len(cfg.NodeMACs) > MaxNodeMACs:
		return o, fmt.Errorf("netdetect: %d node MACs, not 1 to %d", len(cfg.NodeMACs), MaxNodeMACs)
	case len(cfg.NodeVLANs) == 0 && !cfg.NodeUntagged:
		return o, fmt.Errorf("netdetect: no node segment")
	}
	for _, s := range cfg.NodeAddresses {
		a, ok := parseAddr(s)
		if !ok {
			return o, fmt.Errorf("netdetect: node address %q is not an IP literal", s)
		}
		o.addrs[a] = true
	}
	for _, m := range cfg.NodeMACs {
		if !macForm.MatchString(m) {
			return o, fmt.Errorf("netdetect: node MAC %q is not a lowercase MAC", m)
		}
		o.macs[m] = true
	}
	for _, v := range cfg.NodeVLANs {
		if v < 1 || v > 4094 {
			return o, fmt.Errorf("netdetect: node VLAN %d is not 1 to 4094", v)
		}
		o.vlans[v] = true
	}
	for _, x := range cfg.Exclusions {
		k, err := newDestKey(x)
		if err != nil {
			return o, err
		}
		o.excluded[k] = true
	}
	for _, e := range cfg.Endpoints {
		k, err := newDestKey(e.Destination)
		if err != nil {
			return o, err
		}
		if !netobs.ValidUUID(e.AssetID) {
			return o, fmt.Errorf("netdetect: endpoint asset %q is not a UUID", e.AssetID)
		}
		// Two assets on one exact endpoint: the first in the configuration's
		// order is the endpoint's (G4 §1.1, D5's B2).
		if _, ok := o.endpoints[k]; !ok {
			o.endpoints[k] = e.AssetID
		}
		o.enrolled[e.AssetID] = true
		o.endpointList = append(o.endpointList, configEndpoint{e, k.addr})
	}
	var addrs []netip.Addr
	for _, e := range o.endpointList {
		addrs = append(addrs, e.addr)
	}
	slices.SortFunc(addrs, func(a, b netip.Addr) int { return strings.Compare(a.String(), b.String()) })
	addrs = slices.Compact(addrs)
	o.recorded = map[netip.Addr]bool{}
	for _, a := range addrs[:min(len(addrs), netobs.MaxDetectorEndpoints)] {
		o.recorded[a] = true
	}
	o.untracked = len(addrs) - len(o.recorded)
	return o, nil
}

func newDestKey(dst Destination) (destKey, error) {
	a, ok := parseAddr(dst.Addr)
	if !ok || (dst.L4 != "tcp" && dst.L4 != "udp") || dst.Port < 1 || dst.Port > 65535 {
		return destKey{}, fmt.Errorf("netdetect: %q %s %d is not an exact destination", dst.Addr, dst.L4, dst.Port)
	}
	return destKey{a, dst.L4, dst.Port}, nil
}

// fromNode reports whether o's source is one of the node's addresses.
func (d *Detector) fromNode(o *netobs.Observation) bool {
	a, ok := parseAddr(o.IP.Src)
	return ok && d.own.addrs[a]
}

// dest is o's destination as an exact destination.
func dest(o *netobs.Observation) (destKey, bool) {
	a, ok := parseAddr(o.IP.Dst)
	if !ok || o.IP.Dport == nil {
		return destKey{}, false
	}
	return destKey{a, o.IP.L4, *o.IP.Dport}, true
}

// ownSessionOutsideRecord: a flow start from a node address to an asset,
// or to an enrolled asset's run endpoint, that intake did not tie to a
// session record, and whose destination is not one the node excludes.
func ownSessionOutsideRecord(d *Detector, o *netobs.Observation) bool {
	if !flowStart(o) || !d.fromNode(o) || o.Node.PlatformSession != nil {
		return false
	}
	k, ok := dest(o)
	if ok && d.own.excluded[k] {
		return false
	}
	return o.Node.DstAsset != netobs.AssetUnresolved || (ok && d.own.endpoints[k] != "")
}

func explainOwnSessionOutsideRecord(_ *Detector, o *netobs.Observation) (string, string) {
	return "the node's own sessions: each flow tied to a session record",
		fmt.Sprintf("%s flow from the node's address %s to %s, tied to no session record", strings.ToUpper(o.IP.L4), o.IP.Src, hostPort(o.IP.Dst, o.IP.Dport))
}

// nodeAddressSpoofed: a flow start from a node address, on one of the
// node's own layer-2 segments, whose source MAC is not one of the node's.
// Its first frame is the source's, so the MAC is the sender's (C13 §4.1).
// Across a router a frame carries the router's MAC, so only the node's own
// segments are judged (§4). On a stacked frame the inner VIDs are matched
// too (ownSegment).
func nodeAddressSpoofed(d *Detector, o *netobs.Observation) bool {
	if !flowStart(o) || !d.fromNode(o) {
		return false
	}
	return d.ownSegment(o) >= 0 && !d.own.macs[o.L2.SrcMAC]
}

// ownSegment returns the index of the first of o's tags on one of the
// node's segments, 0 for the outer VID and i for the i-th inner VID, or -1.
// The outer VID is matched as before, nil as the untagged segment; an
// inner VID of 0 names the untagged segment too. Only this check reads the
// inner VIDs, and only to add a match: the sender chooses them, so they
// never make a frame covered or seen (C13 0.3 §15.4; D3's B1 and D6's B1
// on #741).
func (d *Detector) ownSegment(o *netobs.Observation) int {
	if (o.L2.VLAN == nil && d.own.untagged) || (o.L2.VLAN != nil && d.own.vlans[*o.L2.VLAN]) {
		return 0
	}
	for i, v := range o.L2.InnerVLANs {
		if (v == 0 && d.own.untagged) || (v != 0 && d.own.vlans[v]) {
			return i + 1
		}
	}
	return -1
}

func vlanText(v int) string {
	if v == 0 {
		return "untagged"
	}
	return fmt.Sprintf("VLAN %d", v)
}

func explainNodeAddressSpoofed(d *Detector, o *netobs.Observation) (string, string) {
	seg := "untagged"
	if o.L2.VLAN != nil {
		seg = vlanText(*o.L2.VLAN)
	}
	// A stacked frame names its inner tags and the one that matched.
	if len(o.L2.InnerVLANs) > 0 {
		inner := make([]string, len(o.L2.InnerVLANs))
		for i, v := range o.L2.InnerVLANs {
			inner[i] = strconv.Itoa(v)
		}
		match := "no tag"
		switch i := d.ownSegment(o); {
		case i == 0:
			match = "the outer tag"
		case i > 0:
			match = fmt.Sprintf("inner tag %d, %s", i, vlanText(o.L2.InnerVLANs[i-1]))
		}
		seg += fmt.Sprintf(" with inner VIDs %s, matched by %s", strings.Join(inner, " "), match)
	}
	return "the node's own addresses are sent only from the node's MACs",
		fmt.Sprintf("flow from the node's address %s sent from MAC %s on %s, to %s", o.IP.Src, o.L2.SrcMAC, seg, hostPort(o.IP.Dst, o.IP.Dport))
}

// Session is a session record of the node's own, as the node hands it over
// from its committed collection.run record (D1 in D4-72).
type Session struct {
	// Seq is the collection.run record's seq on the node's health stream.
	Seq          uint64
	InvocationID string
	AssetID      string
	Endpoint     Destination
	// Connected is the C2 result's: a session that never connected expects
	// no flow, so it is never judged.
	Connected bool
	// OpenFlow is intake's report, carried on collection.run, that the
	// session's exact 5-tuple was a conversation still open from an earlier
	// session, which intake re-pointed to this one (baseline note §5 (a) 2).
	// Such a session may give no new observation, so it counts as seen,
	// under its own count (D1 in D4-73, on D4's finding 3 on #576).
	OpenFlow bool
	// StartedUTC and EndedUTC are the run's window on the collector host's
	// clock.
	StartedUTC string
	EndedUTC   string
	// Cause is the aggregate key the session's own-session-unseen alert
	// goes under, one of netobs.AggregateKeys, or "" for its asset's own
	// key (CH-47; G4 §1.2). The node fills it from the run's own
	// collection.run record, in the order hold-timeout, then
	// sensor-records-late, then clock-skew (G4 §6.2).
	Cause string
}

var (
	// ErrOrdering is a session handed over after observations it says it
	// precedes: the node's ordering fault. The detector counts it and
	// changes nothing else; the node raises the alarm.
	ErrOrdering = errors.New("netdetect: a session handed over after_seq below through")
	// ErrNotJudged is a session the detector has no room to judge
	// (MaxPendingSessions). It is counted; the node raises the alarm.
	ErrNotJudged = errors.New("netdetect: a session not judged, the pending sessions are full")
)

// tiedHorizon is how long, on the capture clock, an invocation ID tied
// with no session record taken stays known: twice the longest a run's
// flows can wait for their record, its deadline and the largest grace.
// Dropping one later is quiet, because the session it would mark seen then
// alerts, which fails loud.
const tiedHorizon = 2 * (adapter.MaxDeadlineMS*time.Millisecond + netobs.MaxTieGraceS*time.Second)

// Session takes the session record s, handed over once every observation
// to after_seq of the observation stream had committed, and returns the
// alerts it raises. A session whose flow was already seen is done; a
// connected one not seen is pending, and is judged once the detector has
// taken after_seq and its capture clock has passed the session's end plus
// tie_grace_s. Sessions are judged in the order taken, so the node hands
// them over in health-stream seq order, live and on restore. A seq at or
// below the last one taken was taken already and raises nothing. A
// malformed record is refused with an error, and its seq is taken.
func (d *Detector) Session(s Session, afterSeq uint64) ([]netobs.Alert, error) {
	if s.Seq <= d.sessionThrough {
		return nil, nil
	}
	if afterSeq < d.through {
		d.orderingFaults++
		return nil, ErrOrdering
	}
	d.sessionThrough = s.Seq
	k, err := newDestKey(s.Endpoint)
	start, err1 := time.Parse(time.RFC3339Nano, s.StartedUTC)
	end, err2 := time.Parse(time.RFC3339Nano, s.EndedUTC)
	switch {
	case !netobs.ValidUUID(s.InvocationID) || !netobs.ValidUUID(s.AssetID):
		return nil, fmt.Errorf("netdetect: session %q of asset %q", s.InvocationID, s.AssetID)
	case err != nil:
		return nil, err
	case err1 != nil || err2 != nil || end.Before(start):
		return nil, fmt.Errorf("netdetect: session window %q to %q", s.StartedUTC, s.EndedUTC)
	case s.Cause != "" && !slices.Contains(netobs.AggregateKeys, s.Cause):
		return nil, fmt.Errorf("netdetect: session cause %q is not one of %v", s.Cause, netobs.AggregateKeys)
	}
	if i := slices.IndexFunc(d.tied, func(t netobs.TiedSession) bool { return t.InvocationID == s.InvocationID }); i >= 0 {
		d.tied = slices.Delete(d.tied, i, i+1)
		d.take(s.InvocationID)
		return nil, nil
	}
	if s.OpenFlow {
		d.openFlowSeen++
		d.take(s.InvocationID)
		return nil, nil
	}
	if !s.Connected {
		d.take(s.InvocationID)
		return nil, nil
	}
	if len(d.sessions) >= netobs.MaxPendingSessions {
		d.pendingFull++
		return nil, ErrNotJudged
	}
	d.sessions = append(d.sessions, netobs.PendingSession{InvocationID: s.InvocationID, AssetID: s.AssetID,
		IP: k.addr.String(), L4: k.l4, Port: k.port, StartedUTC: s.StartedUTC, EndedUTC: s.EndedUTC, AfterSeq: afterSeq, Cause: s.Cause})
	return d.hold(d.judge(nil)), nil
}

// Skip takes the session record s as Session would, without judging it:
// the node's first-start guard found that its observations may have been
// pruned, so it is not judged, for before-retained (D1 in D4-74). Skip
// applies Session's ordering check and moves the sessions taken, so a
// restart that hands s over again finds it taken, never an ordering
// fault. Its invocation ID is taken too, so its late tied records take no
// tied room. A session already tied was seen, so it is done as Session
// does and isn't counted (D5's N1 on #589). A malformed record is refused
// with an error, and its seq is taken.
func (d *Detector) Skip(s Session, afterSeq uint64) error {
	if s.Seq <= d.sessionThrough {
		return nil
	}
	if afterSeq < d.through {
		d.orderingFaults++
		return ErrOrdering
	}
	d.sessionThrough = s.Seq
	if !netobs.ValidUUID(s.InvocationID) {
		return fmt.Errorf("netdetect: session %q", s.InvocationID)
	}
	if i := slices.IndexFunc(d.tied, func(t netobs.TiedSession) bool { return t.InvocationID == s.InvocationID }); i >= 0 {
		d.tied = slices.Delete(d.tied, i, i+1)
		d.take(s.InvocationID)
		return nil
	}
	d.beforeRetained++
	d.take(s.InvocationID)
	return nil
}

// PendingFull counts, since this detector was built or restored, the
// sessions refused past MaxPendingSessions (ErrNotJudged). The node shows
// it in status as not judged for pending-full, beside its own reasons,
// and raises the alarm (D1 in D4-72 and D4-74).
func (d *Detector) PendingFull() int64 { return d.pendingFull }

// Uncovered counts, since this detector was built or restored, the due
// sessions dropped unjudged because the coverage did not cover them: a
// degraded interval, an endpoint the record does not hold, or a coverage
// statement that reports the sensor blind to it. The node shows it in
// status beside PendingFull (C13 0.3 §15.6).
func (d *Detector) Uncovered() int64 { return d.uncovered }

// TiedEvicted counts, since this detector was built or restored, the tied
// invocation IDs dropped past MaxTiedSessions before their session came:
// sessions not judged for tied-evicted (D1 in D4-74).
func (d *Detector) TiedEvicted() int64 { return d.tiedEvicted }

// BeforeRetained counts, since this detector was built or restored, the
// sessions taken with Skip: not judged, for before-retained (D1 in D4-74).
func (d *Detector) BeforeRetained() int64 { return d.beforeRetained }

// SessionThrough is the health-stream seq of the last session record taken,
// or 0: a restored detector takes none at or below it, so the node can
// start its health read there (D1's note 2 on #590).
func (d *Detector) SessionThrough() uint64 { return d.sessionThrough }

// OpenFlowSeen counts, since this detector was built or restored, the
// sessions counted as seen because intake reported their 5-tuple open from
// an earlier session, with no observation tied to them first. The node
// shows it in status apart from the sessions seen by a tie (D1 in D4-73).
func (d *Detector) OpenFlowSeen() int64 { return d.openFlowSeen }

// OrderingFaults counts, since this detector was built or restored, the
// sessions refused with ErrOrdering.
func (d *Detector) OrderingFaults() int64 { return d.orderingFaults }

// DegradedDropped counts, since this detector was built or restored, the
// degraded intervals dropped past MaxDegradedIntervals. A session in a
// dropped interval may then alert, which fails loud.
func (d *Detector) DegradedDropped() int64 { return d.degradedDropped }

// NotYetSeen lists the enrolled run endpoints whose address the coverage
// record holds nothing for: the acknowledged baseline's addresses, or
// before acknowledgement the detector's own record. own-session-unseen
// never alerts for one, so status shows them (D6, D4-68).
func (d *Detector) NotYetSeen() []Endpoint {
	var out []Endpoint
	for _, e := range d.own.endpointList {
		if _, _, _, ok := d.record(e.addr); !ok {
			out = append(out, e.Endpoint)
		}
	}
	return out
}

// EndpointsNotTracked counts the enrolled endpoint addresses past
// MaxDetectorEndpoints, which the detector's own coverage record never
// holds. Before acknowledgement their sessions are never judged, so the
// node shows the count in status beside NotYetSeen (D1's C1 on #575).
func (d *Detector) EndpointsNotTracked() int { return d.own.untracked }

// track keeps the own-session state o changes: the degraded intervals, the
// endpoint record, and the sessions o's tie marks seen. A coverage whose
// degraded list holds only first-sights-deferred opens no degraded
// interval: it concerns layer-2 first sights, not IP coverage (C13 0.6 §4).
func (d *Detector) track(o *netobs.Observation) {
	if netobs.DegradesIP(o.Coverage.Degraded) {
		at := o.LastUTC
		if d.degradedOpen {
			v := &d.degraded[len(d.degraded)-1]
			if mustTime(at).Before(mustTime(v.StartUTC)) {
				v.StartUTC = at
			}
			if mustTime(at).After(mustTime(v.EndUTC)) {
				v.EndUTC = at
			}
		} else {
			d.degraded = append(d.degraded, netobs.Interval{StartUTC: at, EndUTC: at})
			if len(d.degraded) > netobs.MaxDegradedIntervals {
				d.degraded = slices.Delete(d.degraded, 0, 1)
				d.degradedDropped++
			}
		}
	}
	d.degradedOpen = netobs.DegradesIP(o.Coverage.Degraded)
	d.addLost(o.Node.Lost)
	ps := o.Node.PlatformSession
	if ps == nil && !d.degradedOpen && o.IP != nil {
		vlan := 0
		if o.L2.VLAN != nil {
			vlan = *o.L2.VLAN
		}
		for _, s := range []string{o.IP.Src, o.IP.Dst} {
			if a, ok := parseAddr(s); ok && d.own.recorded[a] {
				d.see(a, vlan, o.Citation.Frames)
			}
		}
	}
	if ps == nil {
		return
	}
	if slices.ContainsFunc(d.taken, func(t netobs.TiedSession) bool { return t.InvocationID == ps.InvocationID }) {
		d.take(ps.InvocationID) // a later record of a session handed over: it refreshes, and takes no tied room
		return
	}
	if i := slices.IndexFunc(d.sessions, func(p netobs.PendingSession) bool { return p.InvocationID == ps.InvocationID }); i >= 0 {
		d.sessions = slices.Delete(d.sessions, i, i+1)
		d.take(ps.InvocationID)
		return
	}
	if i := slices.IndexFunc(d.tied, func(t netobs.TiedSession) bool { return t.InvocationID == ps.InvocationID }); i >= 0 {
		d.tied[i].ClockUTC = d.clockUTC
		return
	}
	d.tied = append(d.tied, netobs.TiedSession{InvocationID: ps.InvocationID, ClockUTC: d.clockUTC})
	if len(d.tied) > netobs.MaxTiedSessions {
		d.tied = slices.Delete(d.tied, 0, 1)
		d.tiedEvicted++
	}
}

// addLost adds each span of node.lost to the degraded intervals, so that
// covers keeps own-session-unseen from judging a session inside a declared
// loss (CH-40, "What the detector does with it"). The open interval stays
// last, so the next degraded observation still extends it. Past
// MaxDegradedIntervals the oldest is dropped and counted, as for any
// degraded interval.
func (d *Detector) addLost(spans []netobs.Span) {
	for _, s := range spans {
		v := netobs.Interval{StartUTC: s.FromUTC, EndUTC: s.ToUTC}
		at := len(d.degraded)
		if d.degradedOpen {
			at--
		}
		d.degraded = slices.Insert(d.degraded, at, v)
		if len(d.degraded) > netobs.MaxDegradedIntervals {
			d.degraded = slices.Delete(d.degraded, 0, 1)
			d.degradedDropped++
		}
	}
}

// take records that id's session was handed over and is done with, so a
// later record tied to it takes no room in tied (D6's F1 on #575). The
// newest is last; past MaxTakenSessions the oldest is dropped. A dropped
// ID's later record then counts as tied with no session, which can only
// count a session as not judged, so it fails loud.
func (d *Detector) take(id string) {
	if d.clockUTC == "" {
		return // nothing observed yet, so the session had no flow to tie
	}
	d.taken = slices.DeleteFunc(d.taken, func(t netobs.TiedSession) bool { return t.InvocationID == id })
	d.taken = append(d.taken, netobs.TiedSession{InvocationID: id, ClockUTC: d.clockUTC})
	if len(d.taken) > netobs.MaxTakenSessions {
		d.taken = slices.Delete(d.taken, 0, 1)
	}
}

// see records that a was seen on vlan, the frame's outer VID, and on the
// frames' PRP LANs. An inner VID is never read here (C13 0.3 §15.4).
func (d *Detector) see(a netip.Addr, vlan int, frames []netobs.CitedFrame) {
	e := d.seen[a]
	if e == nil {
		e = &netobs.EndpointSeen{IP: a.String(), VLANs: []int{}, LANs: []string{}}
		d.seen[a] = e
	}
	if i, found := slices.BinarySearch(e.VLANs, vlan); !found {
		if len(e.VLANs) < netobs.MaxEndpointVLANs {
			e.VLANs = slices.Insert(e.VLANs, i, vlan)
		} else {
			e.VLANsOverflow = true
		}
	}
	for _, f := range frames {
		if i, found := slices.BinarySearch(e.LANs, f.LAN); f.LAN != "" && !found {
			e.LANs = slices.Insert(e.LANs, i, f.LAN)
		}
	}
}

// record is what the coverage record holds for a: the acknowledged
// baseline's addresses, or before acknowledgement the detector's own.
func (d *Detector) record(a netip.Addr) (vlans []int, overflow bool, lans []string, ok bool) {
	if d.base == nil {
		e := d.seen[a]
		if e == nil {
			return nil, false, nil, false
		}
		return e.VLANs, e.VLANsOverflow, e.LANs, true
	}
	for _, x := range d.base.Addresses {
		if b, good := parseAddr(x.IP); good && b == a {
			vlans, lans, ok = append(vlans, x.VLANs...), append(lans, x.LANs...), true
		}
	}
	return vlans, false, lans, ok
}

// covers reports whether the coverage covers p's endpoint: no degraded
// interval meets the session's window, widened by g, and the record holds
// the address on a VLAN, and a PRP LAN, the last coverage statement says
// the sensor sees (baseline note §4). An overflowed VLAN list on either
// side counts as seen, which fails loud.
func (d *Detector) covers(p *netobs.PendingSession, g time.Duration) bool {
	from, to := mustTime(p.StartedUTC).Add(-g), mustTime(p.EndedUTC).Add(g)
	for _, v := range d.degraded {
		if !mustTime(v.EndUTC).Before(from) && !mustTime(v.StartUTC).After(to) {
			return false
		}
	}
	a, _ := parseAddr(p.IP)
	vlans, overflow, lans, ok := d.record(a)
	if !ok || d.cov == nil {
		return false
	}
	vlanOK := overflow || d.cov.VLANsOverflow
	for _, v := range vlans {
		vlanOK = vlanOK || (v == 0 && d.cov.UntaggedSeen) || (v != 0 && slices.Contains(d.cov.VLANsSeen, v))
	}
	lanOK := len(lans) == 0
	for _, l := range lans {
		lanOK = lanOK || slices.Contains(d.cov.PRP.LANsSeen, l)
	}
	return vlanOK && lanOK
}

// judge judges every pending session that is due, in the order taken, and
// appends the alerts it raises to out. It also drops the tied and taken
// invocation IDs past tiedHorizon.
func (d *Detector) judge(out []netobs.Alert) []netobs.Alert {
	if d.clockUTC == "" {
		return out
	}
	stale := func(t netobs.TiedSession) bool { return d.clock.After(mustTime(t.ClockUTC).Add(tiedHorizon)) }
	d.tied = slices.DeleteFunc(d.tied, stale)
	d.taken = slices.DeleteFunc(d.taken, stale)
	g := time.Duration(d.params.TieGraceS) * time.Second
	kept := d.sessions[:0]
	var due []netobs.PendingSession
	for _, p := range d.sessions {
		if d.through >= p.AfterSeq && !d.clock.Before(mustTime(p.EndedUTC).Add(g)) {
			due = append(due, p)
		} else {
			kept = append(kept, p)
		}
	}
	d.sessions = kept
	for _, p := range due {
		d.take(p.InvocationID)
		if !d.covers(&p, g) {
			d.uncovered++
			continue
		}
		bv := "each connected session of the node's own is seen by the sensor while its coverage covers the asset"
		text := fmt.Sprintf("connected session %s to %s, %s to %s, not seen", p.InvocationID,
			strings.ToUpper(p.L4)+" "+hostPort(p.IP, &p.Port), p.StartedUTC, p.EndedUTC)
		// A session with a cause alerts under it, naming its asset among
		// the window's assets (CH-47; G4 §1.2).
		key := Key{netobs.RuleOwnSessionUnseen, p.AssetID}
		if p.Cause != "" {
			key.AssetID = p.Cause
		}
		out = d.raise(out, key, p.AssetID, d.clockUTC, bv, text, "", 0, nil, *d.cov)
	}
	return out
}
