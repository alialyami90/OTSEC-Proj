package netdetect

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
)

// DetectorConfig is what a Detector judges with.
type DetectorConfig struct {
	SensorID string
	// NodeID and Stream are the sensor's observation stream on this node,
	// which every observation's event ID names.
	NodeID event.NodeID
	Stream event.Stream
	// Baseline is the acknowledged network baseline's exact stored bytes,
	// or nil before any acknowledgement. Without one, only the
	// baseline-free rules run (D4-68 ruling 10).
	Baseline []byte
	// Params are the rules' parameters while there is no baseline. With
	// one, the baseline's own params are in force.
	Params netobs.BaselineParams

	// The node's own addresses, MACs and layer-2 segments, from the install
	// configuration (network_sensor's node_addresses, node_macs and
	// node_vlans), never from traffic (baseline note §5). Untagged is the
	// "untagged" segment.
	NodeAddresses []string
	NodeMACs      []string
	NodeVLANs     []int
	NodeUntagged  bool
	// Exclusions are the exact destinations the node derives from its
	// forward targets: own-session-outside-record never judges a flow to
	// one (§5, D1 in D4-72).
	Exclusions []Destination
	// Endpoints are the enrolled assets' run endpoints (C1).
	Endpoints []Endpoint
}

// Destination is an exact destination: an address, a transport and a port.
type Destination struct {
	Addr string
	L4   string
	Port int
}

// Endpoint is an enrolled asset's run endpoint.
type Endpoint struct {
	AssetID string
	Destination
}

// Key is an alert's coalescing key, which is also the key the node counts
// a dropped alert under (C13 §7.3, D4-68 ruling 4): the rule and the
// destination asset, or netobs.AssetUnresolved for the one unresolved
// bucket. No port or address is in it, so traffic can't mint new keys.
type Key struct {
	Rule    netobs.Rule
	AssetID string
}

// KeyOf is a's key.
func KeyOf(a *netobs.Alert) Key { return Key{a.Rule, a.AssetID} }

// Committed is an alert record already on the sensor's alert stream, at
// its seq.
type Committed struct {
	Seq   uint64
	Alert netobs.Alert
}

// Detector raises the network alerts of one sensor's observation stream
// (baseline note §3, §4). It holds no clock of its own: its time is the
// capture time of the observations it takes, so the same observations in
// the same order give the same alerts. It leaves each alert's Capture
// empty and FramesMissing 0; the node builds the capture from the cited
// frames it still holds and fills both (C13 §7.1).
//
// It runs every rule of 0.1: the five that judge against the baseline,
// sa-failed, and the three on the node's own traffic, which also take the
// node's session records (Session).
type Detector struct {
	sensor  string
	node    event.NodeID
	stream  event.Stream
	own     ownConfig
	base    *netobs.Baseline
	hash    string
	version int64
	params  netobs.BaselineParams

	pairs     map[netobs.Pair]bool
	services  map[serviceKey]bool
	functions map[string]bool
	writers   map[netobs.Writer]bool
	addresses map[addrKey]bool

	through  uint64
	clock    time.Time
	clockUTC string
	windows  map[Key]*netobs.DetectorWindow

	// After a restore: the committed alerts not yet raised again, and the
	// stream's last observation seq when the restore began.
	pending    []Committed
	head       uint64
	mismatches int64

	earlyCloses int64

	// The own-session state (baseline note §5): the last coverage
	// statement, the sessions taken and pending, the invocation IDs tied
	// before their session, the endpoint record and the degraded intervals.
	cov            *netobs.Coverage
	sessionThrough uint64
	sessions       []netobs.PendingSession
	tied           []netobs.TiedSession
	taken          []netobs.TiedSession
	seen           map[netip.Addr]*netobs.EndpointSeen
	degraded       []netobs.Interval
	degradedOpen   bool

	pendingFull, tiedEvicted, beforeRetained, orderingFaults, degradedDropped, openFlowSeen, uncovered int64
}

// serviceKey is a service without its basis: new-service asks whether the
// service was seen, by content or by port.
type serviceKey struct {
	server, l4 string
	port       int
	protocol   string
}

// NewDetector starts a detector with no open windows.
func NewDetector(cfg DetectorConfig) (*Detector, error) {
	d := &Detector{sensor: cfg.SensorID, node: cfg.NodeID, stream: cfg.Stream, params: cfg.Params, windows: map[Key]*netobs.DetectorWindow{},
		seen: map[netip.Addr]*netobs.EndpointSeen{}}
	switch {
	case !netobs.ValidUUID(cfg.SensorID):
		return nil, fmt.Errorf("netdetect: sensor %q is not a UUID", cfg.SensorID)
	case !cfg.NodeID.Valid() || !cfg.Stream.Valid():
		return nil, fmt.Errorf("netdetect: %q:%q is not an observation stream", cfg.NodeID, cfg.Stream)
	}
	own, err := newOwnConfig(cfg)
	if err != nil {
		return nil, err
	}
	d.own = own
	if cfg.Baseline == nil {
		if err := checkParams(cfg.Params); err != nil {
			return nil, err
		}
		return d, nil
	}
	b, err := netobs.DecodeBaseline(cfg.Baseline)
	switch {
	case err != nil:
		return nil, err
	case !netobs.IsCanonical(cfg.Baseline):
		return nil, errors.New("netdetect: the baseline is not in canonical encoding")
	case b.SensorID != cfg.SensorID:
		return nil, fmt.Errorf("netdetect: the baseline is sensor %s's, not %s", b.SensorID, cfg.SensorID)
	case b.FunctionTable != Table:
		return nil, fmt.Errorf("netdetect: the baseline's function table is %s, not %s", b.FunctionTable, Table)
	}
	sum := sha256.Sum256(cfg.Baseline)
	d.base, d.hash, d.version, d.params = b, "sha256:"+hex.EncodeToString(sum[:]), b.Version, b.Params
	d.pairs, d.services, d.functions = map[netobs.Pair]bool{}, map[serviceKey]bool{}, map[string]bool{}
	d.writers, d.addresses = map[netobs.Writer]bool{}, map[addrKey]bool{}
	for _, p := range b.Pairs {
		d.pairs[p] = true
	}
	for _, s := range b.Services {
		d.services[serviceKey{s.Server, s.L4, s.Port, s.Protocol}] = true
	}
	for _, f := range b.Functions {
		d.functions[functionKey(f)] = true
	}
	for _, w := range b.AuthorizedWriters {
		d.writers[w] = true
	}
	for _, a := range b.Addresses {
		d.addresses[addrKey{a.IP, a.Endpoint}] = true
	}
	return d, nil
}

func checkParams(p netobs.BaselineParams) error {
	// The baseline's own check holds the bounds; borrow it on an empty one.
	b := netobs.Baseline{Schema: netobs.BaselineIdentifier, SensorID: "00000000-0000-4000-8000-000000000000", Version: 1,
		FunctionTable: Table, Params: p, Period: netobs.Period{StartUTC: "2026-01-01T00:00:00Z", EndUTC: "2026-01-01T00:00:00Z"}}
	if _, err := b.Encode(); err != nil {
		return fmt.Errorf("netdetect: params: %w", err)
	}
	return nil
}

// Through is the last observation-stream seq the detector has taken.
func (d *Detector) Through() uint64 { return d.through }

// Mismatches counts, since this detector was built or restored, the
// departures a restore found from the run it replays: an alert raised
// again that is not the next committed one, and a committed alert never
// raised again by the stream's head. The node raises each as an alarm. An
// alert raised again that didn't match is still returned, so it is
// committed: only an exact match is held back (D1 on the 2a/2b plan).
func (d *Detector) Mismatches() int64 { return d.mismatches }

// EarlyCloses counts, since this detector was built or restored, the
// windows closed early because MaxDetectorWindows were open (C13 §7.3 item
// 3). Each is a key whose coalescing was cut short, so a rising count is
// the sign of decoys rotated over more keys than the cap, before the alert
// class fills (D3's C1 on #569). The node shows it in status. A restore
// counts again the early closes of the observations it replays.
func (d *Detector) EarlyCloses() int64 { return d.earlyCloses }

// Observe takes the stored observation o, whose event ID is id, and returns
// the alerts it raises, in order: first the summaries of the windows its
// capture time closes, then each rule's alert. A seq at or below Through
// was taken already and raises nothing. A refused observation (not stored,
// another sensor's, or with no readable time) returns an error, raises
// nothing, and still takes its seq. An ID on another stream is refused
// and takes nothing.
func (d *Detector) Observe(id event.EventID, o *netobs.Observation) ([]netobs.Alert, error) {
	if id.NodeID != d.node || id.Stream != d.stream {
		return nil, fmt.Errorf("netdetect: %v is not on %s:%s", id, d.node, d.stream)
	}
	if id.Seq <= d.through {
		return nil, nil
	}
	d.through = id.Seq
	defer d.settle()
	switch {
	case o == nil || o.Node == nil:
		return nil, errors.New("netdetect: not a stored observation")
	case o.SensorID != d.sensor:
		return nil, fmt.Errorf("netdetect: observation of sensor %s, not %s", o.SensorID, d.sensor)
	case resync(o):
		// A resync record takes its seq and nothing else: no clock, window,
		// rule or address reads it, and it never marks a session seen, even
		// when it takes its flow's tie (C13 0.4 CH-62 §6.3; D3's N4).
		return nil, nil
	}
	at, err := time.Parse(time.RFC3339Nano, o.FirstUTC)
	if err != nil {
		return nil, fmt.Errorf("netdetect: first_utc: %w", err)
	}
	if d.clockUTC == "" || at.After(d.clock) {
		d.clock, d.clockUTC = at, o.FirstUTC
	}
	cov := cloneCoverage(o.Coverage)
	d.cov = &cov
	d.track(o)
	out := d.close()
	for _, r := range rules {
		if r.base && (d.base == nil || o.Node.PlatformSession != nil) {
			continue
		}
		if o.IP == nil || !r.applies(d, o) {
			continue
		}
		bv, text := r.explain(d, o)
		c := cite(o, r.rule)
		k, asset := d.keyOf(r.rule, o)
		out = d.raise(out, k, asset, o.FirstUTC, bv, text, o.IP.Src, id.Seq, &c, o.Coverage)
	}
	return d.hold(d.judge(out)), nil
}

// keyOf is the key an alert of rule on o goes under, and the asset the hit
// counts in an aggregated window. Only own-session-outside-record reads
// node.would_tie: its alert goes under the key would_tie names when
// present, and otherwise under node.dst_asset, as every rule's does.
// node.skewed and node.backlog alone key nothing (C13 0.4 CH-60 §4.5). The
// counted asset is the enrolled endpoint's (the first configured for it)
// when o's destination is one, and otherwise node.dst_asset (G4 §1.1).
func (d *Detector) keyOf(rule netobs.Rule, o *netobs.Observation) (Key, string) {
	k := Key{rule, o.Node.DstAsset}
	w := o.Node.WouldTie
	if rule != netobs.RuleOwnSessionOutsideRecord || (w != netobs.AggregateClockSkew && w != netobs.AggregateRecordsLate) {
		return k, ""
	}
	k.AssetID = w
	if dst, ok := dest(o); ok && d.own.endpoints[dst] != "" {
		return k, d.own.endpoints[dst]
	}
	return k, o.Node.DstAsset
}

// close ends every window whose time has passed on the capture clock, and
// returns the summaries of those that had repeats, in key order.
func (d *Detector) close() []netobs.Alert {
	var ended []*netobs.DetectorWindow
	for k, w := range d.windows {
		start, _ := time.Parse(time.RFC3339Nano, w.WindowStartUTC)
		if !d.clock.Before(start.Add(time.Duration(d.params.CoalesceWindowS) * time.Second)) {
			ended = append(ended, w)
			delete(d.windows, k)
		}
	}
	slices.SortFunc(ended, compareWindow)
	var out []netobs.Alert
	for _, w := range ended {
		if w.Hits > 1 {
			out = append(out, d.alert(w))
		}
	}
	return out
}

func compareWindow(a, b *netobs.DetectorWindow) int {
	return cmp.Or(cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.AssetID, b.AssetID))
}

// raise counts one hit on key k, at capture time at, and appends what it
// raises to out. asset is the hit's asset, counted when k is an aggregate
// key. src, seq and c are the hit's source address, observation
// seq and citation; own-session-unseen has none of them ("", 0, nil). The
// first hit of a window opens it and is raised at once; a later one is
// counted for the summary. With MaxDetectorWindows open, the window that
// started earliest closes first, with its summary if it had repeats (D1 in
// D4-72), so the new key still alerts at once and the state stays bounded.
func (d *Detector) raise(out []netobs.Alert, k Key, asset, at, bv, text, src string, seq uint64, c *netobs.Cite, cov netobs.Coverage) []netobs.Alert {
	w, ok := d.windows[k]
	if !ok {
		if len(d.windows) >= netobs.MaxDetectorWindows {
			out = d.evict(out)
		}
		w = &netobs.DetectorWindow{Rule: k.Rule, AssetID: k.AssetID, KeyText: string(k.Rule) + " against " + k.AssetID,
			BaselineValue: bv, Observation: text, AtUTC: at, WindowStartUTC: at, Hits: 1,
			Sources: []string{}, Related: []uint64{}, Cites: []netobs.Cite{}, Coverage: cov}
		if src != "" {
			w.Sources, w.Related, w.Cites = []string{src}, []uint64{seq}, []netobs.Cite{*c}
		}
		d.count(w, asset)
		d.windows[k] = w
		return append(out, d.alert(w))
	}
	// A summary shows the latest hit's text and coverage, and the latest
	// capture time among the hits, which is never before the window's start.
	w.Hits++
	d.count(w, asset)
	w.BaselineValue, w.Observation, w.Coverage = bv, text, cov
	if mustTime(at).After(mustTime(w.AtUTC)) {
		w.AtUTC = at
	}
	if src == "" {
		return out
	}
	if i, found := slices.BinarySearch(w.Sources, src); !found && len(w.Sources) < netobs.MaxRelated {
		w.Sources = slices.Insert(w.Sources, i, src)
	}
	if len(w.Related) < netobs.MaxRelated {
		w.Related = append(w.Related, seq)
	}
	if len(w.Cites) < netobs.MaxAlertFlows {
		w.Cites = append(w.Cites, *c)
	}
	return out
}

// count counts the hit's asset in w when w's key is an aggregate key (G4
// §1.1). A held asset adds nothing. One not held is inserted while fewer
// than MaxAggregateAssetsHeld are held: an enrolled asset after the last
// held enrolled one, any other at the end. With the list full, an enrolled
// asset displaces the last held asset that is not enrolled, if there is
// one. Either way assets_total rises by 1, so it is exact while at most
// MaxAggregateAssetsHeld, may count a displaced asset again past it (an
// over-count, never an under-count), and never exceeds hits. "Enrolled"
// is judged against the current configuration at each insert, and the
// insertion point is found in the held list each time, so a restore with
// the same configuration repeats the uninterrupted run.
func (d *Detector) count(w *netobs.DetectorWindow, asset string) {
	if !slices.Contains(netobs.AggregateKeys, w.AssetID) || slices.Contains(w.Assets, asset) {
		return
	}
	w.AssetsTotal++
	enrolled := d.own.enrolled[asset]
	if len(w.Assets) >= netobs.MaxAggregateAssetsHeld {
		i := len(w.Assets) - 1
		for i >= 0 && d.own.enrolled[w.Assets[i]] {
			i--
		}
		if !enrolled || i < 0 {
			return
		}
		w.Assets = slices.Delete(w.Assets, i, i+1)
	}
	at := len(w.Assets)
	if enrolled {
		at = 0
		for j, a := range w.Assets {
			if d.own.enrolled[a] {
				at = j + 1
			}
		}
	}
	w.Assets = slices.Insert(w.Assets, at, asset)
}

// evict closes the open window that started earliest, ties going by rule
// and then asset, and appends its summary if it had repeats.
func (d *Detector) evict(out []netobs.Alert) []netobs.Alert {
	var first *netobs.DetectorWindow
	for _, w := range d.windows {
		if first == nil {
			first = w
			continue
		}
		if c := mustTime(w.WindowStartUTC).Compare(mustTime(first.WindowStartUTC)); c < 0 || (c == 0 && compareWindow(w, first) < 0) {
			first = w
		}
	}
	delete(d.windows, Key{first.Rule, first.AssetID})
	d.earlyCloses++
	if first.Hits > 1 {
		out = append(out, d.alert(first))
	}
	return out
}

func mustTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}

// alert is the alert w gives now.
func (d *Detector) alert(w *netobs.DetectorWindow) netobs.Alert {
	var params []netobs.Param
	for _, name := range netobs.RuleParams(w.Rule) {
		if name == "tie_grace_s" {
			params = append(params, netobs.Param{Name: name, Value: strconv.FormatInt(d.params.TieGraceS, 10)})
		}
	}
	k := netobs.DetectorCheckpoint{NodeID: d.node, Stream: d.stream, Baseline: d.hash, BaselineVersion: d.version}
	a := w.Alert(&k, params)
	a.Cites = slices.Clone(a.Cites)
	a.Coverage = cloneCoverage(a.Coverage)
	return a
}

func cloneCoverage(c netobs.Coverage) netobs.Coverage {
	b, err := json.Marshal(c)
	if err != nil {
		panic(err)
	}
	var out netobs.Coverage
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

// cite is o's citation as an alert shows it: the first two cited frames,
// or for sa-failed the request and the error, its first and last (C13 §7.1),
// and for an observation with no citation its uncited cause.
func cite(o *netobs.Observation, rule netobs.Rule) netobs.Cite {
	// An observation of an engine line that named no frame is an uncited
	// flow of the alert, with the cause the sensor gave (C13 0.8 CH-81).
	if o.Citation == nil {
		return netobs.Cite{Uncited: o.CitationNone}
	}
	fs := o.Citation.Frames
	pick := fs[:min(len(fs), netobs.MaxAlertFramesPerFlow)]
	if rule == netobs.RuleSAFailed && len(fs) > 1 {
		pick = []netobs.CitedFrame{fs[0], fs[len(fs)-1]}
	}
	c := netobs.Cite{CaptureID: o.Citation.CaptureID}
	for _, f := range pick {
		c.Frames = append(c.Frames, netobs.CiteFrame{N: f.N, SHA256: f.SHA256})
	}
	return c
}

// hold drops from out each alert a restore finds already committed. The
// committed alerts after the checkpoint are a prefix of what the replay
// raises, in order, so each alert raised again is compared with the next
// committed one: an exact match is held back; anything else is returned,
// and the committed one it stood against is passed over, as one mismatch.
func (d *Detector) hold(out []netobs.Alert) []netobs.Alert {
	kept := out[:0]
	for _, a := range out {
		if len(d.pending) == 0 {
			kept = append(kept, a)
			continue
		}
		next := d.pending[0]
		d.pending = d.pending[1:]
		if !same(&a, &next.Alert) {
			d.mismatches++
			kept = append(kept, a)
		}
	}
	return kept
}

// same reports whether a, raised again, is the committed c byte for byte
// as a health body, but for the capture and frames_missing the node filled
// in.
func same(a, c *netobs.Alert) bool {
	x := *a
	x.Capture, x.FramesMissing = c.Capture, c.FramesMissing
	hx, err1 := x.Health()
	hc, err2 := c.Health()
	if err1 != nil || err2 != nil {
		return false
	}
	bx, _ := json.Marshal(hx)
	bc, _ := json.Marshal(hc)
	return bytes.Equal(bx, bc)
}

// settle ends a restore's matching once the detector has taken the
// stream's head as of the restore: every committed alert came from an
// observation at or below it, so one still waiting was never raised again.
func (d *Detector) settle() {
	if len(d.pending) > 0 && d.through >= d.head {
		d.mismatches += int64(len(d.pending))
		d.pending = nil
	}
}

// Checkpoint returns the detector's otsec.netcheckpoint/0.1 document.
// lastAlertSeq is the last seq on the alert stream the node has committed;
// every alert Observe returned before this call must be committed by then.
// While a restore still has committed alerts waiting, the checkpoint names
// the seq before the first of them, so a second restore reads them again.
func (d *Detector) Checkpoint(lastAlertSeq uint64) ([]byte, error) {
	return d.checkpoint(netobs.CheckpointIdentifier, lastAlertSeq)
}

// checkpoint encodes the detector's state stamped schema: the writer's
// identifier, or a restored checkpoint's own for its round trip.
func (d *Detector) checkpoint(schema string, lastAlertSeq uint64) ([]byte, error) {
	if len(d.pending) > 0 {
		lastAlertSeq = d.pending[0].Seq - 1
	}
	k := netobs.DetectorCheckpoint{Schema: schema, Half: netobs.HalfDetector, SensorID: d.sensor,
		NodeID: d.node, Stream: d.stream, Baseline: d.hash, BaselineVersion: d.version, Through: d.through, LastAlertSeq: lastAlertSeq, ClockUTC: d.clockUTC,
		Windows: []netobs.DetectorWindow{}, Coverage: d.cov, SessionThrough: d.sessionThrough, Sessions: d.sessions,
		Tied: d.tied, Taken: d.taken, Degraded: d.degraded, DegradedOpen: d.degradedOpen}
	for _, e := range d.seen {
		k.Endpoints = append(k.Endpoints, *e)
	}
	slices.SortFunc(k.Endpoints, func(a, b netobs.EndpointSeen) int { return cmp.Compare(a.IP, b.IP) })
	for _, w := range d.windows {
		k.Windows = append(k.Windows, *w)
	}
	slices.SortFunc(k.Windows, func(a, b netobs.DetectorWindow) int { return compareWindow(&a, &b) })
	return k.Encode()
}

// RestoreDetector resumes a detector from its checkpoint (baseline note
// §3). committed are the alert records on the sensor's alert stream after
// the checkpoint's last_alert_seq, in seq order. head is the observation
// stream's last seq when the restore begins. The node then reads the
// observations after Through again: an alert raised again that is exactly
// a committed one is held back, so a restore gives the alert records of an
// uninterrupted run. It goes by seq, not time, so a backward clock step
// between the commits changes nothing.
func RestoreDetector(cfg DetectorConfig, checkpoint []byte, committed []Committed, head uint64) (*Detector, error) {
	k, err := netobs.DecodeDetectorCheckpoint(checkpoint)
	if err != nil {
		return nil, err
	}
	d, err := NewDetector(cfg)
	if err != nil {
		return nil, err
	}
	switch {
	case k.SensorID != d.sensor:
		return nil, fmt.Errorf("netdetect: the checkpoint is sensor %s's, not %s", k.SensorID, d.sensor)
	case k.NodeID != d.node || k.Stream != d.stream:
		return nil, fmt.Errorf("netdetect: the checkpoint read %s:%s, not %s:%s", k.NodeID, k.Stream, d.node, d.stream)
	case k.Baseline != d.hash:
		return nil, fmt.Errorf("netdetect: the checkpoint judged against %q, not %q", k.Baseline, d.hash)
	}
	last := k.LastAlertSeq
	for _, c := range committed {
		if c.Seq <= last {
			return nil, fmt.Errorf("netdetect: committed alert seq %d is not after %d", c.Seq, last)
		}
		last = c.Seq
	}
	d.through, d.clockUTC = k.Through, k.ClockUTC
	if k.ClockUTC != "" {
		d.clock = mustTime(k.ClockUTC)
	}
	for i := range k.Windows {
		w := k.Windows[i]
		d.windows[Key{w.Rule, w.AssetID}] = &w
	}
	d.cov, d.sessionThrough, d.sessions, d.tied, d.taken = k.Coverage, k.SessionThrough, k.Sessions, k.Tied, k.Taken
	d.degraded, d.degradedOpen = k.Degraded, k.DegradedOpen
	for i := range k.Endpoints {
		e := k.Endpoints[i]
		a, _ := parseAddr(e.IP)
		d.seen[a] = &e
	}
	// The round trip is at the checkpoint's own minor: the restored state,
	// stamped with the document's schema, must encode as this code's
	// document, byte for byte, and as an earlier minor's decoded content,
	// which another writer encoded. So a 0.1 checkpoint restores (CH-35,
	// "Read"), and one whose state this detector would not write back, such
	// as unsorted or duplicate windows or endpoints, is still refused.
	want := checkpoint
	if k.Schema != netobs.CheckpointIdentifier {
		if want, err = k.Encode(); err != nil {
			return nil, err
		}
	}
	if again, err := d.checkpoint(k.Schema, k.LastAlertSeq); err != nil || !bytes.Equal(again, want) {
		return nil, errors.New("netdetect: the checkpoint does not restore to itself")
	}
	// An endpoint no longer enrolled is no longer recorded.
	for a := range d.seen {
		if !d.own.recorded[a] {
			delete(d.seen, a)
		}
	}
	d.pending, d.head = slices.Clone(committed), head
	d.settle()
	return d, nil
}
