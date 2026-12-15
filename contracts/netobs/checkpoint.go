package netobs

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/internal/strictjson"
)

// CheckpointIdentifier is the schema of both network checkpoints, the
// learner's and the detector's, its first field (C13 §8): what this code
// writes. A checkpoint's minor maps to the C13 minor of the records it
// holds (C13 0.4 §1.2): G4's minor (#864) moved it to 0.4, which holds C13
// 0.3 records and adds the detector window's assets and assets_total and
// the pending session's cause, and C13 0.4's code moves it to 0.5, which
// holds C13 0.4 and 0.5 records, whose forms are equal, and adds no field
// (D4-143 item 4.2; C13 0.5 §1.2). C13 0.6's code moves it to 0.6, which
// holds C13 0.4 to 0.6 records and whose windows can hold the rule
// dnp3-decode-stopped and the degraded value first-sights-deferred, which
// no 0.5 checkpoint can (C13 0.6 §1.2). It adds no field: the learner's
// half moves with the detector's because they share the identifier. C13
// 0.7's code moves it to 0.7, which holds C13 0.4 to 0.7 records and whose
// windows can hold an own-session-mismatch head that lists M7, which no
// 0.6 checkpoint can (C13 0.7 §1.2); it adds no field either. This code
// always writes 0.7, for both halves, so that one identifier is never
// written by two binaries (C13 0.3 §1.2). C13 0.8's code moves it to 0.8,
// which holds C13 0.4 to 0.8 records and whose windows can hold the rule
// tcp-session-conflict, the degraded value engine-counts and a flow that
// is uncited, none of which a 0.7 checkpoint can, and whose endpoints may
// name VID 4095 (C13 0.8 §1.2, CH-86); it adds no field. This code always
// writes 0.8, for both halves.
const CheckpointIdentifier = "otsec.netcheckpoint/0.8"

// CheckpointIdentifier07 to CheckpointIdentifier01 are the schemas earlier
// nodes wrote. The decoders read each strictly, as a checkpoint holding C13
// records of the minor it maps to: a 0.1 checkpoint's coverage carries no
// field new in 0.2 (CH-35's table, "Read"), a 0.2 checkpoint's windows no
// rule new in 0.3 (C13 0.3 §1.2), a checkpoint below 0.4 none of G4's
// three keys, whatever its value, and a checkpoint below 0.6 no rule or
// degraded value new in 0.6, a checkpoint below 0.7 no M7 item in a
// window's head, and a checkpoint below 0.8 no 0.8 form. A 0.4 checkpoint
// holds C13 0.3 records, a 0.5 checkpoint C13 0.4 and 0.5 records, a 0.6
// checkpoint C13 0.4 to 0.6 records, and a 0.7 checkpoint C13 0.4 to 0.7
// records.
const (
	CheckpointIdentifier07 = "otsec.netcheckpoint/0.7"
	CheckpointIdentifier06 = "otsec.netcheckpoint/0.6"
	CheckpointIdentifier05 = "otsec.netcheckpoint/0.5"
	CheckpointIdentifier04 = "otsec.netcheckpoint/0.4"
	CheckpointIdentifier03 = "otsec.netcheckpoint/0.3"
	CheckpointIdentifier02 = "otsec.netcheckpoint/0.2"
	CheckpointIdentifier01 = "otsec.netcheckpoint/0.1"
)

// checkpointChecker starts a checkpoint's validation: the schema one of the
// eight, and the checker's minor that of the C13 records the checkpoint
// holds. own is the checkpoint's own minor: 0.8 holds C13 0.4 to 0.8
// records, so its windows are checked as alerts of 0.8 (C13 0.8 §1.2); 0.7
// holds C13 0.4 to 0.7 records, checked as alerts of 0.7 (C13 0.7 §1.2); 0.6
// holds C13 0.4 to 0.6 records, checked as alerts of 0.6 (C13 0.6 §1.2); 0.5
// holds C13 0.4 and 0.5 records, whose forms are equal, so its windows are
// checked at C13 0.4 (C13 0.5 §1.2); 0.4 and 0.3 hold C13 0.3 records.
func checkpointChecker(schema string) (c *checker, own int) {
	c = &checker{minor: 3}
	switch schema {
	case CheckpointIdentifier:
		c.minor, own = 8, 8
	case CheckpointIdentifier07:
		c.minor, own = 7, 7
	case CheckpointIdentifier06:
		c.minor, own = 6, 6
	case CheckpointIdentifier05:
		c.minor, own = 4, 5
	case CheckpointIdentifier04:
		own = 4
	case CheckpointIdentifier03:
		own = 3
	case CheckpointIdentifier02:
		c.minor, own = 2, 2
	case CheckpointIdentifier01:
		c.minor, own = 1, 1
	default:
		c.minor, own = 8, 8
		c.fail(CodeSchema, "schema", "%q is not %s, %s, %s, %s, %s, %s, %s or %s", schema, CheckpointIdentifier, CheckpointIdentifier07, CheckpointIdentifier06, CheckpointIdentifier05, CheckpointIdentifier04, CheckpointIdentifier03, CheckpointIdentifier02, CheckpointIdentifier01)
	}
	return c, own
}

// The checkpoint halves. Each is its own C5 series (C13 §8): the learner's
// in netcheckpoint.learner, the detector's in netcheckpoint.detector.
const (
	HalfLearner  = "learner"
	HalfDetector = "detector"
)

// MaxHeldStarts bounds the TCP starts a learner holds until its flow shows
// it was not only a dial (baseline note §2.2, D1 in D4-71). A start that
// can't be held counts in period.overflow.
const MaxHeldStarts = 512

// MaxHeldStartBytes bounds one held start as encoded, with its comma
// (TestWorstHeldStartFits).
const MaxHeldStartBytes = 384

// MaxDetectorWindows bounds the open coalescing windows a detector holds
// (C13 §7.3, D1 in D4-72). When it is full, a new key still alerts at once,
// and the window that started earliest closes early with its summary.
const MaxDetectorWindows = 96

// MaxDetectorWindowBytes bounds one open window as encoded, with its comma
// (TestWorstDetectorWindowFits).
const MaxDetectorWindowBytes = 12 << 10

// MaxAggregateAssetsHeld bounds the asset IDs an aggregated window holds
// (G4 §1.1, D4-142 item 2.1): assets_total is exact while it is at most
// this, and above it a bound (CH-60 §4.5). It is the literal 32, not
// MaxRelated.
const MaxAggregateAssetsHeld = 32

// The own-session state's bounds (D1 in D4-72). Past MaxPendingSessions
// pending sessions or MaxTiedSessions tied invocation IDs, the extra
// session is counted as not judged and the node raises the alarm. Past
// MaxDegradedIntervals the first interval in the list is dropped, never
// merged; the list is not in time order (DetectorCheckpoint.Degraded). Past
// MaxDetectorEndpoints the extra endpoints are never recorded, so they show
// as not yet seen. Past MaxTakenSessions the oldest taken ID is dropped.
// A taken entry is a tied entry's size. Each Max*Bytes bounds one entry as encoded, with its
// comma (TestWorstDetectorCheckpointFits).
const (
	MaxPendingSessions       = 128
	MaxPendingSessionBytes   = 512
	MaxTiedSessions          = 256
	MaxTiedSessionBytes      = 128
	MaxTakenSessions         = 128
	MaxDetectorEndpoints     = 256
	MaxDetectorEndpointBytes = 192
	MaxEndpointVLANs         = 8
	MaxDegradedIntervals     = 64
	MaxDegradedIntervalBytes = 128
)

// MaxDetectorCheckpointBytes bounds a detector checkpoint: the sum of its
// parts at their worst (its windows, pending sessions, tied and taken
// invocation IDs, endpoint record, degraded intervals and coverage
// statement) and an envelope of under 1 KiB, 1,354,752 bytes. It is
// strictly below the configuration record cap less its headroom
// (1,507,328), with 152,576 bytes (10.1%) to spare, so a checkpoint that fits is never refused there
// (C13 §14 item 17).
const MaxDetectorCheckpointBytes = MaxDetectorWindows*MaxDetectorWindowBytes +
	MaxPendingSessions*MaxPendingSessionBytes + (MaxTiedSessions+MaxTakenSessions)*MaxTiedSessionBytes +
	MaxDetectorEndpoints*MaxDetectorEndpointBytes + MaxDegradedIntervals*MaxDegradedIntervalBytes +
	MaxCoverageBytes + 1<<10

// MaxLearnerCheckpointBytes bounds a learner checkpoint: its draft, at
// most MaxBaselineBytes, its held starts, and an envelope of under 1 KiB.
const MaxLearnerCheckpointBytes = MaxBaselineBytes + MaxHeldStarts*MaxHeldStartBytes + 1<<10

// HeldStart is a TCP client-server flow start whose pair the learner has
// not learned yet: its flow (the client's address and port, and the
// server's address with the pair's port) and the pair it would learn.
type HeldStart struct {
	Src   string `json:"src"`
	Sport int    `json:"sport"`
	Dst   string `json:"dst"`
	Pair  Pair   `json:"pair"`
}

// CompareHeldStart orders held starts by flow: src, sport, dst, then the
// server port.
func CompareHeldStart(a, b HeldStart) int {
	return cmp.Or(cmp.Compare(a.Src, b.Src), cmp.Compare(a.Sport, b.Sport), cmp.Compare(a.Dst, b.Dst), cmp.Compare(a.Pair.Port, b.Pair.Port))
}

// LearnerCheckpoint is the learner's checkpoint (C13 §8, baseline note
// §2.2). The learner's whole state is its draft, so restoring is decoding
// the draft and folding on after Through.
type LearnerCheckpoint struct {
	Schema   string `json:"schema"`
	Half     string `json:"half"`
	SensorID string `json:"sensor_id"`
	// Through is the last observation-stream seq the learner folded or
	// passed over. It folds nothing at or below it, so a re-read after a
	// restore folds each observation once.
	Through uint64 `json:"through"`
	// Frozen says learning has ended: the draft is final and the learner
	// folds nothing more.
	Frozen bool `json:"frozen"`
	// Draft is the draft baseline in C13 §8's canonical encoding, with no
	// authorized writers. Until it is frozen, its end_utc is its start_utc.
	Draft json.RawMessage `json:"draft"`
	// Held are the starts held unproven, sorted by flow, one per flow, at
	// most MaxHeldStarts, and none once frozen: a start unproven at the
	// period's end is not learned.
	Held []HeldStart `json:"held"`
}

// Validate checks the checkpoint: its schema and half, its sensor, and a
// draft that is a canonical baseline of the same sensor with no writers.
func (k *LearnerCheckpoint) Validate() error {
	c, _ := checkpointChecker(k.Schema)
	if k.Half != HalfLearner {
		c.fail(CodeForm, "half", "%q is not %s", k.Half, HalfLearner)
	}
	c.uuid("sensor_id", k.SensorID)
	b, err := DecodeBaseline(k.Draft)
	switch {
	case err != nil:
		c.fail(CodeForm, "draft", "not a network baseline: %v", err)
	case !IsCanonical(k.Draft):
		c.fail(CodeForm, "draft", "not in canonical encoding")
	case b.SensorID != k.SensorID:
		c.fail(CodeConflict, "draft.sensor_id", "%s, not the checkpoint's %s", b.SensorID, k.SensorID)
	case len(b.AuthorizedWriters) != 0:
		c.fail(CodeForm, "draft.authorized_writers", "a draft has none; a person adds them")
	}
	switch {
	case len(k.Held) > MaxHeldStarts:
		c.fail(CodeRange, "held", "%d starts, above %d", len(k.Held), MaxHeldStarts)
	case k.Frozen && len(k.Held) != 0:
		c.fail(CodeConflict, "held", "a frozen draft holds no starts")
	}
	for i := range k.Held {
		h := &k.Held[i]
		f := fmt.Sprintf("held[%d]", i)
		c.addr(f+".src", h.Src)
		c.addr(f+".dst", h.Dst)
		if h.Sport < 0 || h.Sport > 65535 {
			c.fail(CodeRange, f+".sport", "%d not in [0, 65535]", h.Sport)
		}
		h.Pair.check(c, f+".pair")
		if h.Pair.L4 != "tcp" {
			c.fail(CodeForm, f+".pair.l4", "%q: only a TCP start is held", h.Pair.L4)
		}
		if i > 0 && CompareHeldStart(k.Held[i-1], *h) >= 0 {
			c.fail(CodeOrder, "held", "sorted by flow, one per flow")
		}
	}
	return c.err()
}

// Encode validates k and encodes it.
func (k *LearnerCheckpoint) Encode() ([]byte, error) {
	if err := k.Validate(); err != nil {
		return nil, err
	}
	e := *k
	if e.Held == nil {
		e.Held = []HeldStart{}
	}
	out, err := json.Marshal(&e)
	if err != nil {
		return nil, err
	}
	if len(out) > MaxLearnerCheckpointBytes {
		return nil, &Error{Code: CodeRange, Field: "checkpoint", Detail: fmt.Sprintf("%d bytes, above %d", len(out), MaxLearnerCheckpointBytes)}
	}
	return out, nil
}

// DecodeLearnerCheckpoint decodes a learner checkpoint strictly and
// validates it. The draft is kept as its exact bytes.
func DecodeLearnerCheckpoint(b []byte) (*LearnerCheckpoint, error) {
	if len(b) > MaxLearnerCheckpointBytes {
		return nil, &Error{Code: CodeRange, Field: "checkpoint", Detail: fmt.Sprintf("%d bytes, above %d", len(b), MaxLearnerCheckpointBytes)}
	}
	var k LearnerCheckpoint
	if err := strictjson.Decode(b, &k); err != nil {
		return nil, &Error{Code: CodeDecode, Field: "checkpoint", Detail: err.Error()}
	}
	k.Draft = bytes.Clone(k.Draft)
	return &k, k.Validate()
}

// DetectorCheckpoint is the detector's checkpoint (C13 §8, baseline note
// §3): the baseline it judges against, the last observation it took, the
// capture clock, the open coalescing windows, and the last alert seq it
// knew of. A restore replays the observations after Through from this
// state, and the alerts committed after LastAlertSeq tell it which of the
// alerts it raises again were committed already.
type DetectorCheckpoint struct {
	Schema   string `json:"schema"`
	Half     string `json:"half"`
	SensorID string `json:"sensor_id"`
	// NodeID and Stream are the observation stream the detector reads. A
	// window's related observations are seqs on it.
	NodeID event.NodeID `json:"node_id"`
	Stream event.Stream `json:"stream"`
	// Baseline and BaselineVersion name the acknowledged baseline the
	// detector judges against: its hash and version, or "" and 0 before any
	// acknowledgement.
	Baseline        string `json:"baseline"`
	BaselineVersion int64  `json:"baseline_version"`
	// Through is the last observation-stream seq the detector took.
	Through uint64 `json:"through"`
	// LastAlertSeq is the last seq on the sensor's alert stream that the
	// detector knew to be committed.
	LastAlertSeq uint64 `json:"last_alert_seq"`
	// ClockUTC is the capture clock: the latest first_utc taken, or "" when
	// none has been.
	ClockUTC string `json:"clock_utc"`
	// Windows are the open coalescing windows, sorted by rule and then
	// asset, one per key, at most MaxDetectorWindows (C13 §7.3).
	Windows []DetectorWindow `json:"windows"`
	// Coverage is the coverage statement of the last observation taken, or
	// null when none has been. own-session-unseen judges against it.
	Coverage *Coverage `json:"coverage"`
	// SessionThrough is the health-stream seq of the last session record
	// taken, or 0.
	SessionThrough uint64 `json:"session_through"`
	// Sessions are the connected sessions taken and not yet judged, in the
	// order taken.
	Sessions []PendingSession `json:"sessions"`
	// Tied are the invocation IDs that observations were tied to and whose
	// session record has not been taken yet, in the order first tied.
	Tied []TiedSession `json:"tied"`
	// Taken are the invocation IDs of sessions handed over and done with,
	// oldest first, so a later record tied to one takes no room in Tied
	// (D6's F1 on #575).
	Taken []TiedSession `json:"taken"`
	// Endpoints are the enrolled run endpoints' addresses seen in
	// observations neither tied nor degraded, sorted by address: the
	// coverage record before acknowledgement (D1 in D4-72).
	Endpoints []EndpointSeen `json:"endpoints"`
	// Degraded are the capture-time intervals the own-session check does
	// not judge: runs of observations whose coverage was degraded, and the
	// node.lost spans (CH-40), in the order they arrived, each span placed
	// before the open interval, so the list is not in time order.
	// DegradedOpen says the last observation taken was degraded, so the
	// next degraded one extends the last interval.
	Degraded     []Interval `json:"degraded"`
	DegradedOpen bool       `json:"degraded_open"`
}

// PendingSession is a connected session of the node's own whose flow has
// not been seen yet (baseline note §5): its run's invocation ID, asset and
// endpoint, its window on the collector host's clock, and the observation
// seq it was handed over after.
type PendingSession struct {
	InvocationID string `json:"invocation_id"`
	AssetID      string `json:"asset_id"`
	IP           string `json:"ip"`
	L4           string `json:"l4"`
	Port         int    `json:"port"`
	StartedUTC   string `json:"started_utc"`
	EndedUTC     string `json:"ended_utc"`
	AfterSeq     uint64 `json:"after_seq"`
	// Cause, new in 0.4, is the aggregate key its own-session-unseen
	// alert goes under, one of AggregateKeys; absent, the asset's own.
	Cause string `json:"cause,omitempty"`
}

// TiedSession is an invocation ID observations were tied to, and the
// capture clock when one last was.
type TiedSession struct {
	InvocationID string `json:"invocation_id"`
	ClockUTC     string `json:"clock_utc"`
}

// EndpointSeen is an enrolled run endpoint's address and the VLANs (0 for
// untagged) and PRP LANs it was seen on, at most MaxEndpointVLANs VLANs;
// VLANsOverflow says there were more.
type EndpointSeen struct {
	IP            string   `json:"ip"`
	VLANs         []int    `json:"vlans"`
	VLANsOverflow bool     `json:"vlans_overflow"`
	LANs          []string `json:"lans"`
}

// Interval is a capture-time interval, both ends inclusive.
type Interval struct {
	StartUTC string `json:"start_utc"`
	EndUTC   string `json:"end_utc"`
}

// DetectorWindow is one open coalescing window: what its summary alert
// would carry so far, and the distinct source addresses it has counted.
// Its first alert was raised when it opened.
type DetectorWindow struct {
	Rule           Rule   `json:"rule"`
	AssetID        string `json:"asset_id"`
	KeyText        string `json:"key_text"`
	BaselineValue  string `json:"baseline_value"`
	Observation    string `json:"observation"`
	AtUTC          string `json:"at_utc"`
	WindowStartUTC string `json:"window_start_utc"`
	Hits           int64  `json:"hits"`
	// Sources are the distinct source addresses counted, sorted, at most
	// MaxRelated; past that the count stops (baseline note §8).
	Sources []string `json:"sources"`
	// Related are the seqs, on the checkpoint's observation stream, of the
	// first min(hits, MaxRelated) hits, in order.
	Related  []uint64 `json:"related"`
	Cites    []Cite   `json:"cites"`
	Coverage Coverage `json:"coverage"`
	// Assets and AssetsTotal, new in 0.4, are present exactly under an
	// aggregate key (G4 §1.1): the asset IDs held, enrolled first, at most
	// MaxAggregateAssetsHeld, and the count of assets the window covers,
	// exact while at most MaxAggregateAssetsHeld and never above Hits.
	Assets      []string `json:"assets,omitempty"`
	AssetsTotal int64    `json:"assets_total,omitempty"`
}

// Alert is the summary alert w would give now, without its capture, under
// the baseline k names and with the rule's params.
func (w *DetectorWindow) Alert(k *DetectorCheckpoint, params []Param) Alert {
	related := make([]event.EventID, len(w.Related))
	for i, seq := range w.Related {
		related[i] = event.EventID{NodeID: k.NodeID, Stream: k.Stream, Seq: seq}
	}
	total := w.Hits
	if w.Rule == RuleOwnSessionUnseen {
		total = 0 // it names a session record, no traffic
	}
	// An alert carries its observation's coverage, so one whose coverage
	// has a field new in 0.2 is a 0.2 alert. An own-session-mismatch alert
	// is 0.3, the first minor with its rule (CH-51; D6's N3 on #689). An
	// aggregated alert is at least 0.2, since a 0.1 alert refuses its keys
	// (CH-47; G4 §1.1).
	// A dnp3-decode-stopped alert, and one whose coverage carries
	// first-sights-deferred, is 0.6, the first minor with each (C13 0.6
	// §1.2).
	// An own-session-mismatch alert whose head lists an M7 item is 0.7,
	// the first minor with it (C13 0.7 §1.2).
	// An alert of the rule tcp-session-conflict, one whose coverage carries
	// engine-counts, and one with a flow that is uncited, is 0.8, the first
	// minor with each (C13 0.8 §1.2). So is one whose coverage lists the
	// VID 4095, which an alert refuses as range below 0.8 (CH-86): the
	// observation that saw it is 0.8, and its alert must be too, or every
	// later alert of the run would be refused (D7's B1, D3's B1 on #952).
	schema := Identifier
	switch {
	case w.Rule == RuleTCPSessionConflict || contains(w.Coverage.Degraded, DegradedEngineCounts) || windowUncited(w.Cites) ||
		slices.ContainsFunc(w.Coverage.VLANsSeen, func(v int) bool { return v > vidMax(7) }):
		schema = Identifier08
	case w.Rule == RuleOwnSessionMismatch && mismatchHasM7(w.Observation):
		schema = Identifier07
	case w.Rule == RuleDNP3DecodeStopped || contains(w.Coverage.Degraded, DegradedFirstSightsDeferred):
		schema = Identifier06
	case w.Rule == RuleOwnSessionMismatch:
		schema = Identifier03
	case w.Coverage.ConfigDigest != "" || w.Coverage.Settings.PRPWindowMS != 0 || contains(AggregateKeys, w.AssetID):
		schema = Identifier02
	}
	var assets []string
	if len(w.Assets) > 0 {
		assets = slices.Clone(w.Assets[:min(len(w.Assets), MaxAggregateAssets)])
	}
	return Alert{Schema: schema, Rule: w.Rule, AssetID: w.AssetID, Baseline: k.Baseline, BaselineVersion: k.BaselineVersion,
		KeyText: w.KeyText, Params: params, BaselineValue: w.BaselineValue, Observation: w.Observation, Clock: ClockCapture,
		AtUTC: w.AtUTC, WindowStartUTC: w.WindowStartUTC, Hits: w.Hits, Sources: int64(len(w.Sources)),
		Related: related, RelatedTotal: total, Cites: w.Cites, Coverage: w.Coverage, Assets: assets, AssetsTotal: w.AssetsTotal}
}

// windowUncited reports whether any of a window's flows is uncited (CH-81).
func windowUncited(cites []Cite) bool {
	return slices.ContainsFunc(cites, func(ct Cite) bool { return ct.Uncited != "" })
}

// allUncited reports whether every flow of a non-empty list is uncited: an
// alert of such flows has no capture (CH-81).
func allUncited(cites []Cite) bool {
	return len(cites) > 0 && !slices.ContainsFunc(cites, func(ct Cite) bool { return ct.Uncited == "" })
}

// Validate checks the checkpoint: its schema, half and sensor, the baseline
// named or not, the clock, and every window as the alert it would give.
func (k *DetectorCheckpoint) Validate() error { return k.validate(nil, nil) }

// validate is Validate; keys are the decoded document's key paths and
// nulls the paths whose value is null, both nil for a Go value.
func (k *DetectorCheckpoint) validate(keys, nulls map[string]bool) error {
	c, own := checkpointChecker(k.Schema)
	c.keys = keys
	// new04 judges a key G4's minor adds: refused as decode below 0.4 by
	// its presence, whatever its value, null included; refused as form
	// when null in a 0.4 document. It reports whether the value is judged.
	new04 := func(field string, set bool) bool {
		present := set || keys[field]
		switch {
		case present && own < 4:
			c.fail(CodeDecode, field, "new in otsec.netcheckpoint/0.4; not in a 0.%d checkpoint", own)
			return false
		case nulls[field]:
			c.fail(CodeForm, field, "null is not a value")
			return false
		}
		return present
	}
	if k.Half != HalfDetector {
		c.fail(CodeForm, "half", "%q is not %s", k.Half, HalfDetector)
	}
	c.uuid("sensor_id", k.SensorID)
	if !k.NodeID.Valid() {
		c.fail(CodeForm, "node_id", "%q is not a node ID", k.NodeID)
	}
	if !k.Stream.Valid() {
		c.fail(CodeForm, "stream", "%q is not a stream", k.Stream)
	}
	if len(k.Windows) > MaxDetectorWindows {
		c.fail(CodeRange, "windows", "%d open, above %d", len(k.Windows), MaxDetectorWindows)
	}
	switch {
	case k.Baseline == "" && k.BaselineVersion != 0:
		c.fail(CodeConflict, "baseline_version", "a version with no baseline")
	case k.Baseline != "" && !baselineHashForm.MatchString(k.Baseline):
		c.fail(CodeForm, "baseline", "%q is not sha256:<hex>", k.Baseline)
	case k.Baseline != "" && k.BaselineVersion < 1:
		c.fail(CodeRange, "baseline_version", "%d is below 1", k.BaselineVersion)
	}
	if k.ClockUTC == "" && len(k.Windows) != 0 {
		c.fail(CodeConflict, "clock_utc", "windows open with no clock")
	}
	if k.ClockUTC != "" {
		c.utc("clock_utc", k.ClockUTC)
	}
	for i := range k.Windows {
		w := &k.Windows[i]
		f := fmt.Sprintf("windows[%d]", i)
		if i > 0 {
			p := &k.Windows[i-1]
			if p.Rule > w.Rule || (p.Rule == w.Rule && p.AssetID >= w.AssetID) {
				c.fail(CodeOrder, f, "windows sorted by rule and asset, one per key")
			}
		}
		if !checkWindowAssets(c, w, f, new04) {
			continue // assets past the bound: no entry, and nothing else of the window, is judged (G4's N3)
		}
		// The window's coverage is judged inside its alert, from the Go
		// value, where an empty or zero 0.2 field reads as absent. So a 0.2
		// key in it is judged here, by its presence: refused in a 0.1
		// checkpoint, and its value checked in a later one, as the
		// top-level coverage's is.
		cv := &w.Coverage
		if c.new02(f+".coverage.config_digest", cv.ConfigDigest != "") && !baselineHashForm.MatchString(cv.ConfigDigest) {
			c.fail(CodeForm, f+".coverage.config_digest", "%q is not sha256:<hex>", cv.ConfigDigest)
		}
		if ms := cv.Settings.PRPWindowMS; c.new02(f+".coverage.settings.prp_window_ms", ms != 0) && (ms < MinPRPWindowMS || ms > MaxPRPWindowMS) {
			c.fail(CodeRange, f+".coverage.settings.prp_window_ms", "%d not in [%d, %d]", ms, MinPRPWindowMS, MaxPRPWindowMS)
		}
		// A cite's uncited is present by its key, as an alert's detail is:
		// refused as decode below 0.8, and as form when empty or null at
		// 0.8 (D3's N2, D6's N1 on #952).
		for j := range w.Cites {
			if p := fmt.Sprintf("%s.cites[%d].uncited", f, j); keys[p] && w.Cites[j].Uncited == "" {
				if c.minor < 8 {
					c.fail(CodeDecode, p, "new in otsec.netobs/0.8; not in a 0.%d checkpoint", c.minor)
				} else {
					c.fail(CodeForm, p, "empty or null is not one of %v", CitationNoneCauses)
				}
			}
		}
		var params []Param
		for _, name := range ruleParams[w.Rule] {
			params = append(params, Param{Name: name, Value: "1"}) // the values are the detector's
		}
		a := w.Alert(k, params)
		// The window is judged as an alert of the checkpoint's minor.
		a.Schema = fmt.Sprintf("otsec.netobs/0.%d", c.minor)
		if w.Rule != RuleOwnSessionUnseen && !(c.minor >= 8 && allUncited(w.Cites)) {
			a.Capture = fmt.Sprintf("%064x", 0)
		}
		if err := a.Validate(); err != nil {
			c.fail(CodeForm, f, "%v", err)
		}
		if w.Rule == RuleOwnSessionUnseen {
			continue
		}
		if n := min(w.Hits, MaxRelated); int64(len(w.Related)) != n {
			c.fail(CodeConflict, f+".related", "%d seqs for %d hits", len(w.Related), w.Hits)
		}
		for j, seq := range w.Related {
			if seq == 0 || seq > k.Through || (j > 0 && w.Related[j-1] >= seq) {
				c.fail(CodeOrder, f+".related", "seqs rising, from 1 to through %d", k.Through)
				break
			}
		}
		for j, s := range w.Sources {
			c.addr(fmt.Sprintf("%s.sources[%d]", f, j), s)
			if j > 0 && w.Sources[j-1] >= s {
				c.fail(CodeOrder, f+".sources", "sorted, without duplicates")
			}
		}
		if len(w.Sources) > MaxRelated {
			c.fail(CodeRange, f+".sources", "%d, above %d", len(w.Sources), MaxRelated)
		}
	}
	k.validateOwn(c, new04)
	return c.err()
}

// checkWindowAssets applies G4 §3's rows to w's assets and assets_total.
// It reports false when assets is past MaxAggregateAssetsHeld: the length
// is judged first, and then nothing else of the window.
func checkWindowAssets(c *checker, w *DetectorWindow, f string, new04 func(string, bool) bool) bool {
	hasAssets := new04(f+".assets", len(w.Assets) != 0)
	hasTotal := new04(f+".assets_total", w.AssetsTotal != 0)
	if !contains(AggregateKeys, w.AssetID) {
		if hasAssets || hasTotal {
			c.fail(CodeConflict, f+".assets", "only under an aggregate key %v", AggregateKeys)
		}
		return true
	}
	n := len(w.Assets)
	switch {
	case n > MaxAggregateAssetsHeld:
		c.fail(CodeRange, f+".assets", "%d assets, above %d", n, MaxAggregateAssetsHeld)
		return false
	case n == 0:
		c.fail(CodeConflict, f+".assets", "an aggregate window names the assets it holds")
		return true
	}
	held := map[string]bool{}
	for j, id := range w.Assets {
		c.uuid(fmt.Sprintf("%s.assets[%d]", f, j), id)
		if held[id] {
			c.fail(CodeOrder, f+".assets", "%q repeated", id)
		}
		held[id] = true
	}
	if w.AssetsTotal < int64(n) || w.AssetsTotal > w.Hits || (n < MaxAggregateAssetsHeld && w.AssetsTotal != int64(n)) {
		c.fail(CodeConflict, f+".assets_total", "%d for %d assets held and %d hits: exact below %d held, never above hits", w.AssetsTotal, n, w.Hits, MaxAggregateAssetsHeld)
	}
	return true
}

// validateOwn checks the own-session state.
func (k *DetectorCheckpoint) validateOwn(c *checker, new04 func(string, bool) bool) {
	if k.Coverage != nil {
		k.Coverage.check(c, "coverage")
	}
	// With no clock, only sessions handed over before any observation may
	// be held, pending: the rest comes from observations (D1 on #590).
	if k.ClockUTC == "" && (k.Coverage != nil || len(k.Tied)+len(k.Taken)+len(k.Endpoints)+len(k.Degraded) != 0 || k.DegradedOpen) {
		c.fail(CodeConflict, "clock_utc", "own-session state with no clock")
	}
	if k.DegradedOpen && len(k.Degraded) == 0 {
		c.fail(CodeConflict, "degraded_open", "no interval to extend")
	}
	bound := func(f string, n, most, each int, v any) {
		if n > most {
			c.fail(CodeRange, f, "%d, above %d", n, most)
		}
		if b, err := json.Marshal(v); err != nil || len(b)+1 > each {
			c.fail(CodeRange, f, "%d bytes encoded with its comma, above %d", len(b)+1, each)
		}
	}
	ids := map[string]bool{}
	for i, p := range k.Sessions {
		f := fmt.Sprintf("sessions[%d]", i)
		bound("sessions", len(k.Sessions), MaxPendingSessions, MaxPendingSessionBytes, p)
		c.uuid(f+".invocation_id", p.InvocationID)
		c.uuid(f+".asset_id", p.AssetID)
		if ids[p.InvocationID] {
			c.fail(CodeConflict, f+".invocation_id", "pending twice")
		}
		ids[p.InvocationID] = true
		c.addr(f+".ip", p.IP)
		if (p.L4 != "tcp" && p.L4 != "udp") || p.Port < 1 || p.Port > 65535 {
			c.fail(CodeForm, f, "%s %d is not a transport and port", p.L4, p.Port)
		}
		s, ok1 := c.utc(f+".started_utc", p.StartedUTC)
		e, ok2 := c.utc(f+".ended_utc", p.EndedUTC)
		if ok1 && ok2 && e.Before(s) {
			c.fail(CodeOrder, f+".ended_utc", "before started_utc")
		}
		if i > 0 && p.AfterSeq < k.Sessions[i-1].AfterSeq {
			c.fail(CodeOrder, f+".after_seq", "sessions in the order taken, after_seq not falling")
		}
		if k.SessionThrough == 0 {
			c.fail(CodeConflict, "session_through", "sessions pending, none taken")
		}
		if new04(f+".cause", p.Cause != "") && !contains(AggregateKeys, p.Cause) {
			c.fail(CodeForm, f+".cause", "%q is not one of %v", p.Cause, AggregateKeys)
		}
	}
	for i, t := range k.Tied {
		f := fmt.Sprintf("tied[%d]", i)
		bound("tied", len(k.Tied), MaxTiedSessions, MaxTiedSessionBytes, t)
		c.uuid(f+".invocation_id", t.InvocationID)
		c.utc(f+".clock_utc", t.ClockUTC)
		if ids[t.InvocationID] {
			c.fail(CodeConflict, f+".invocation_id", "both pending and tied")
		}
		ids[t.InvocationID] = true
	}
	for i, t := range k.Taken {
		f := fmt.Sprintf("taken[%d]", i)
		bound("taken", len(k.Taken), MaxTakenSessions, MaxTiedSessionBytes, t)
		c.uuid(f+".invocation_id", t.InvocationID)
		c.utc(f+".clock_utc", t.ClockUTC)
		if ids[t.InvocationID] {
			c.fail(CodeConflict, f+".invocation_id", "taken and also pending, tied or taken")
		}
		ids[t.InvocationID] = true
	}
	for i, e := range k.Endpoints {
		f := fmt.Sprintf("endpoints[%d]", i)
		bound("endpoints", len(k.Endpoints), MaxDetectorEndpoints, MaxDetectorEndpointBytes, e)
		c.addr(f+".ip", e.IP)
		if i > 0 && k.Endpoints[i-1].IP >= e.IP {
			c.fail(CodeOrder, f, "sorted by address, without duplicates")
		}
		if len(e.VLANs) == 0 || len(e.VLANs) > MaxEndpointVLANs || (e.VLANsOverflow && len(e.VLANs) != MaxEndpointVLANs) {
			c.fail(CodeRange, f+".vlans", "%d VLANs, from 1 to %d, all %d when overflowed", len(e.VLANs), MaxEndpointVLANs, MaxEndpointVLANs)
		}
		for j, v := range e.VLANs {
			if v < 0 || v > vidMax(c.minor) || (j > 0 && e.VLANs[j-1] >= v) {
				c.fail(CodeOrder, f+".vlans", "0 to %d, ascending", vidMax(c.minor))
				break
			}
		}
		if !slices.Equal(e.LANs, []string{}) && !slices.Equal(e.LANs, []string{"a"}) && !slices.Equal(e.LANs, []string{"b"}) && !slices.Equal(e.LANs, []string{"a", "b"}) {
			c.fail(CodeForm, f+".lans", "%q is not a sorted set of a and b", e.LANs)
		}
	}
	for i, v := range k.Degraded {
		f := fmt.Sprintf("degraded[%d]", i)
		bound("degraded", len(k.Degraded), MaxDegradedIntervals, MaxDegradedIntervalBytes, v)
		s, ok1 := c.utc(f+".start_utc", v.StartUTC)
		e, ok2 := c.utc(f+".end_utc", v.EndUTC)
		if ok1 && ok2 && e.Before(s) {
			c.fail(CodeOrder, f+".end_utc", "before start_utc")
		}
	}
}

// Encode validates k and encodes it.
func (k *DetectorCheckpoint) Encode() ([]byte, error) {
	if err := k.Validate(); err != nil {
		return nil, err
	}
	e := *k
	if e.Windows == nil {
		e.Windows = []DetectorWindow{}
	}
	if e.Sessions == nil {
		e.Sessions = []PendingSession{}
	}
	if e.Tied == nil {
		e.Tied = []TiedSession{}
	}
	if e.Taken == nil {
		e.Taken = []TiedSession{}
	}
	if e.Endpoints == nil {
		e.Endpoints = []EndpointSeen{}
	}
	if e.Degraded == nil {
		e.Degraded = []Interval{}
	}
	out, err := json.Marshal(&e)
	if err != nil {
		return nil, err
	}
	if len(out) > MaxDetectorCheckpointBytes {
		return nil, &Error{Code: CodeRange, Field: "checkpoint", Detail: fmt.Sprintf("%d bytes, above %d", len(out), MaxDetectorCheckpointBytes)}
	}
	return out, nil
}

// DecodeDetectorCheckpoint decodes a detector checkpoint strictly and
// validates it.
func DecodeDetectorCheckpoint(b []byte) (*DetectorCheckpoint, error) {
	if len(b) > MaxDetectorCheckpointBytes {
		return nil, &Error{Code: CodeRange, Field: "checkpoint", Detail: fmt.Sprintf("%d bytes, above %d", len(b), MaxDetectorCheckpointBytes)}
	}
	var k DetectorCheckpoint
	if err := strictjson.Decode(b, &k); err != nil {
		return nil, &Error{Code: CodeDecode, Field: "checkpoint", Detail: err.Error()}
	}
	keys, nulls := docPaths(b)
	return &k, k.validate(keys, nulls)
}
