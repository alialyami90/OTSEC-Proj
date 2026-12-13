package event

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"otsec.local/otsec/contracts/asset"
	"otsec.local/otsec/contracts/version"
)

// Code is a validation failure. Closed list.
type Code string

const (
	CodeSchema             Code = "schema"              // schema identifier missing, malformed or another contract/major
	CodeID                 Code = "id"                  // node ID, stream or seq invalid
	CodeEnum               Code = "enum"                // value outside a closed enum, or malformed open-set token
	CodeMissing            Code = "missing"             // required field absent
	CodeForbidden          Code = "forbidden"           // field present where the contract forbids it
	CodeTimeFormat         Code = "time-format"         // a time string not in its required form
	CodePrecision          Code = "precision"           // a time claims more fractional digits than its resolution
	CodeOffset             Code = "offset"              // offset and UTC inconsistent, or UTC without a known offset
	CodeDecode             Code = "decode"              // not one JSON object, a duplicate key, or a key in the wrong case (Decode)
	CodeEvidence           Code = "evidence"            // native bytes, hashes, lengths or span inconsistent
	CodeUnjustifiedMeaning Code = "unjustified-meaning" // a category without the mapping that assigned it
)

// Error is one validation failure.
type Error struct {
	Code   Code
	Field  string
	Detail string
}

func (e *Error) Error() string { return fmt.Sprintf("event: %s: %s: %s", e.Field, e.Code, e.Detail) }

// Codes returns the codes of every *Error in err, which may be a join.
func Codes(err error) []Code {
	var out []Code
	if ve, ok := err.(*Error); ok {
		return append(out, ve.Code)
	}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		for _, x := range j.Unwrap() {
			out = append(out, Codes(x)...)
		}
	}
	return out
}

type checker struct{ errs []error }

func (c *checker) fail(code Code, field, format string, a ...any) {
	c.errs = append(c.errs, &Error{Code: code, Field: field, Detail: fmt.Sprintf(format, a...)})
}

var (
	hexSHA256      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	alignKeyFormat = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	wallClockForm  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.(\d{1,9}))?$`)
	utcForm        = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.(\d{1,9}))?Z$`)
	offsetForm     = regexp.MustCompile(`^([+-])(0\d|1[0-4]):([0-5]\d)$`)
	hexForm        = regexp.MustCompile(`^(?:[0-9a-f]{2})+$`)
	runsFoldedForm = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
)

var self = version.ID{Name: "event", Major: 0, Minor: 8}

// Validate checks every rule of the contract that can be checked on one
// event. It returns nil or a join of *Error values.
func (e *Event) Validate() error { return e.validate(false) }

// ValidatePending checks an event a producer hands to the store, before the
// store assigns its sequence number (C5). It applies every rule of Validate
// except that id.seq must be 0: a producer never chooses seq. The store
// writes the assigned seq into id before any reader can see the event, so a
// stored event always carries its full ID and passes Validate.
func (e *Event) ValidatePending() error { return e.validate(true) }

func (e *Event) validate(pending bool) error {
	c := &checker{}
	if got, err := version.Parse(e.Schema); err != nil || !self.Accepts(got) {
		c.fail(CodeSchema, "schema", "%q is not an otsec.event/0.x identifier", e.Schema)
	}
	if !e.ID.NodeID.Valid() {
		c.fail(CodeID, "id.node_id", "%q is not a lowercase DNS label", e.ID.NodeID)
	}
	if !e.ID.Stream.Valid() {
		c.fail(CodeID, "id.stream", "%q is not a stream token", e.ID.Stream)
	}
	switch {
	case pending && e.ID.Seq != 0:
		c.fail(CodeID, "id.seq", "a pending event has seq 0; the store assigns it")
	case !pending && e.ID.Seq == 0:
		c.fail(CodeID, "id.seq", "seq starts at 1")
	}
	if !tokenPattern.MatchString(string(e.Kind)) {
		c.fail(CodeEnum, "kind", "%q is not a kind token", e.Kind)
	}
	for i, f := range e.Flags {
		checkFlag(c, fmt.Sprintf("flags[%d]", i), f)
	}
	checkReceived(c, &e.Received)
	checkNetobs(c, e)
	checkObservedAddress(c, e)
	checkSensorCounters(c, e)
	checkObservationRefused(c, e)
	checkBaselineRefused(c, e)
	switch e.Origin {
	case OriginDevice:
		checkDeviceEvent(c, e)
	case OriginPlatform:
		checkPlatformEvent(c, e)
	default:
		c.fail(CodeEnum, "origin", "%q is not device or platform", e.Origin)
	}
	return errors.Join(c.errs...)
}

// AllowedOriginAuth is the closed table of origin_auth values each
// collection method can produce (A6 C4 review item 5, rated by A3 in
// C4-A3.md). A producer bug that labels UDP Syslog as an authenticated
// session is then rejected, because AP-22 decides from origin_auth how far
// content is trusted. Platform events carry platform and nothing else.
// adapter-poll has no TLS values: the strength of the link to the device is
// C1's downstream_security, not an event field. tls-mutual proves who sent
// the bytes, but until certificates are pinned to assets (C1 pinned-key) it
// does not tie the sender to the bound asset, so the asset binding of such
// an event is still sender-address.
var AllowedOriginAuth = map[CollectionMethod][]OriginAuth{
	MethodAdapterPoll:   {AuthSession},
	MethodSyslogReceive: {AuthNone, AuthTLSServerOnly, AuthTLSMutual},
	MethodHostPush:      {AuthNone, AuthTLSServerOnly, AuthTLSMutual},
}

func checkFlag(c *checker, field, f string) {
	name, _, _ := strings.Cut(f, ":")
	if !tokenPattern.MatchString(name) || strings.ContainsAny(f, "\x00\n\r") {
		c.fail(CodeEnum, field, "%q is not a flag token", f)
	}
}

func checkReceived(c *checker, r *Received) {
	if r.ResolutionNS <= 0 {
		c.fail(CodeMissing, "received.resolution_ns", "must be positive")
	}
	checkUTC(c, "received.utc", r.UTC, r.ResolutionNS, true)
	if !oneOf(r.Clock.Sync, SyncSynchronized, SyncUnsynchronized, SyncUnknown) {
		c.fail(CodeEnum, "received.clock.sync", "%q", r.Clock.Sync)
	}
}

func checkDeviceEvent(c *checker, e *Event) {
	s := &e.Source
	if !oneOf(s.OriginAuth, AuthNone, AuthTLSServerOnly, AuthTLSMutual, AuthSession) {
		c.fail(CodeEnum, "source.origin_auth", "%q is not valid for a device event", s.OriginAuth)
	}
	if s.Asset == nil && s.Sender == nil {
		c.fail(CodeMissing, "source", "a device event names its asset, its sender, or both")
	}
	if s.Asset == nil && !contains(e.Flags, "asset-unresolved") {
		c.fail(CodeMissing, "flags", "an event without an asset carries asset-unresolved")
	}
	if s.Asset != nil {
		checkAsset(c, s.Asset)
	}
	if s.Sender != nil && strings.TrimSpace(s.Sender.Address) == "" {
		c.fail(CodeMissing, "source.sender.address", "empty")
	}
	checkTLSLeaf(c, e)
	// evidence_class is open to later minors (D1-23): a class this reader
	// does not know is kept and read as simulated through Source.Simulated.
	// An event of this minor or earlier takes only the two values.
	switch s.EvidenceClass {
	case asset.DeviceObserved, asset.Simulated:
	case "":
		c.fail(CodeMissing, "source.evidence_class", "a device event says whether its device was real or a simulator (D1-23)")
	default:
		if got, err := version.Parse(e.Schema); err != nil || got.Minor <= self.Minor || !tokenPattern.MatchString(string(s.EvidenceClass)) {
			c.fail(CodeEnum, "source.evidence_class", "%q is not %s or %s", s.EvidenceClass, asset.DeviceObserved, asset.Simulated)
		}
	}
	if e.Health != nil {
		c.fail(CodeForbidden, "health", "only platform events carry health")
	}
	if e.Collection == nil {
		c.fail(CodeMissing, "collection", "required on device events")
	} else {
		checkCollection(c, e.Collection)
		if allowed, ok := AllowedOriginAuth[e.Collection.Method]; ok && !oneOf(s.OriginAuth, allowed...) {
			c.fail(CodeEnum, "source.origin_auth", "%q cannot come from collection method %q (allowed: %v)", s.OriginAuth, e.Collection.Method, allowed)
		}
	}
	if e.Native == nil {
		c.fail(CodeMissing, "native", "device events keep their native evidence (EP-1)")
	} else {
		checkNative(c, e.Native)
	}
	if e.DeviceTime != nil {
		checkDeviceTime(c, e.DeviceTime)
	}
	if e.Normalized != nil {
		checkNormalized(c, e.Normalized)
		if e.Collection != nil && e.Collection.ParseStatus == ParseFailed {
			c.fail(CodeForbidden, "normalized", "a failed parse has no normalized form")
		}
	}
}

func checkPlatformEvent(c *checker, e *Event) {
	if e.Source.OriginAuth != AuthPlatform {
		c.fail(CodeEnum, "source.origin_auth", "platform events use %q", AuthPlatform)
	}
	if e.Source.Asset != nil {
		checkAsset(c, e.Source.Asset)
	}
	if e.Source.EvidenceClass != "" {
		c.fail(CodeForbidden, "source.evidence_class", "platform events have no far end to classify (D1-23)")
	}
	if e.Native != nil || e.DeviceTime != nil || e.Collection != nil {
		c.fail(CodeForbidden, "native/device_time/collection", "platform events carry no device record")
	}
	if e.Kind == KindHealth {
		if e.Health == nil {
			c.fail(CodeMissing, "health", "required on telemetry-health events")
		} else {
			if !tokenPattern.MatchString(e.Health.Type) {
				c.fail(CodeEnum, "health.type", "%q is not a health type token", e.Health.Type)
			}
			for k := range e.Health.Details {
				if !detailKeyPattern.MatchString(k) {
					c.fail(CodeEnum, "health.details", "key %q is not a detail key token; a key with '=' could not be split back from C6 hd=\"key=value\" (C6-A6-2)", k)
				}
			}
			for i, r := range e.Health.Related {
				if !r.NodeID.Valid() || !r.Stream.Valid() || r.Seq == 0 {
					c.fail(CodeID, fmt.Sprintf("health.related[%d]", i), "%v is not a valid event ID", r)
				}
			}
		}
	}
	if e.Normalized != nil {
		checkNormalized(c, e.Normalized)
	}
}

// checkTLSLeaf applies the 0.2 sender certificate rule: a fingerprint only
// with tls-mutual and only from 0.2, and always with tls-mutual from 0.2.
func checkTLSLeaf(c *checker, e *Event) {
	s := &e.Source
	leaf := ""
	if s.Sender != nil {
		leaf = s.Sender.TLSLeafSHA256
	}
	v, err := version.Parse(e.Schema)
	from02 := err == nil && v.Minor >= 2
	switch {
	case leaf != "" && !from02:
		c.fail(CodeForbidden, "source.sender.tls_leaf_sha256", "new in otsec.event/0.2; this event is %s", e.Schema)
	case leaf != "" && s.OriginAuth != AuthTLSMutual:
		c.fail(CodeForbidden, "source.sender.tls_leaf_sha256", "only a tls-mutual sender has a verified certificate; origin_auth is %q", s.OriginAuth)
	case leaf != "" && !hexSHA256.MatchString(leaf):
		c.fail(CodeEvidence, "source.sender.tls_leaf_sha256", "not a lowercase hex SHA-256")
	case leaf == "" && from02 && s.OriginAuth == AuthTLSMutual:
		c.fail(CodeMissing, "source.sender.tls_leaf_sha256", "a tls-mutual event of 0.2 or later names the certificate that spoke")
	}
}

// checkObservedAddress applies D4-71: observed-address is new in 0.3, is
// only on a network-observation event and a netobs.alert health event, and
// only inferred; those two bind their asset by observed-address alone, so a
// network resolution never reads as sender-address or as configured.
func checkObservedAddress(c *checker, e *Event) {
	a := e.Source.Asset
	if a == nil {
		return
	}
	observed := a.Binding.Method == BindObservedAddress
	network := e.Kind == KindNetworkObservation || (e.Kind == KindHealth && e.Health != nil && e.Health.Type == HealthNetobsAlert)
	if v, err := version.Parse(e.Schema); observed && err == nil && v.Minor < 3 {
		c.fail(CodeForbidden, "source.asset.binding.method", "observed-address is new in otsec.event/0.3; this event is %s", e.Schema)
	}
	switch {
	case observed && !network:
		c.fail(CodeForbidden, "source.asset.binding.method", "observed-address is only on a %s event or a %s health event", KindNetworkObservation, HealthNetobsAlert)
	case network && !observed:
		c.fail(CodeEnum, "source.asset.binding.method", "a network observation or alert binds its asset by observed-address, not %q", a.Binding.Method)
	case observed && a.Binding.Confidence != ConfidenceInferred:
		c.fail(CodeEnum, "source.asset.binding.confidence", "observed-address is inferred, never %q", a.Binding.Confidence)
	}
}

// checkSensorCounters checks a sensor.counters health event (D4-72): new
// in 0.3; reported_by "sensor", because the counts are the sensor's own
// report; the sensor's and run's IDs; and at least one counter, each as
// diff.<name>, a decimal difference since the previous report. A total is
// never carried: a detail named for a counter without diff. is refused,
// as is any detail the event's minor doesn't define, unless the event is
// of a later minor than this reader's. From 0.4 (C4-0.4-1 to C4-0.4-3) the
// counters of SensorCounters04 are accepted too, diff.packets is required,
// and capture_loss names exactly the CaptureLossCounters that rose. From
// 0.5 (C4-0.5-1) runs_folded is accepted, a decimal from 1 to 2^64 - 1
// with no leading zero; whether it is present when it should be is the
// writer's rule, not checked here. From 0.7 (C4-0.7-1) the counter of
// SensorCounters07 is accepted too, and from 0.8 (C4-0.8-1) that of
// SensorCounters08; neither is a capture loss.
func checkSensorCounters(c *checker, e *Event) {
	if e.Kind != KindHealth || e.Health == nil || e.Health.Type != HealthSensorCounters {
		return
	}
	v, err := version.Parse(e.Schema)
	if err == nil && v.Minor < 3 {
		c.fail(CodeForbidden, "health.type", "%s is new in otsec.event/0.3; this event is %s", HealthSensorCounters, e.Schema)
	}
	at4 := err == nil && v.Minor >= 4
	at5 := err == nil && v.Minor >= 5
	at7 := err == nil && v.Minor >= 7
	at8 := err == nil && v.Minor >= 8
	later := err == nil && v.Minor > self.Minor
	counters := SensorCounters
	if at4 {
		counters = append(slices.Clip(SensorCounters), SensorCounters04...)
	}
	if at7 {
		counters = append(slices.Clip(counters), SensorCounters07...)
	}
	if at8 {
		counters = append(slices.Clip(counters), SensorCounters08...)
	}
	d := e.Health.Details
	if d["reported_by"] != SensorReported {
		c.fail(CodeEnum, "health.details.reported_by", "%q: the counts are the sensor's own report, %q", d["reported_by"], SensorReported)
	}
	for _, k := range []string{"sensor_id", "run_id"} {
		if !assetIDPattern.MatchString(d[k]) {
			c.fail(CodeMissing, "health.details."+k, "%q is not a lowercase UUID", d[k])
		}
	}
	diffs := 0
	for k, val := range d {
		name, isDiff := strings.CutPrefix(k, "diff.")
		switch {
		case k == "reported_by" || k == "sensor_id" || k == "run_id":
		case k == DetailCaptureLoss && at4:
		case k == DetailRunsFolded && at5:
			if _, err := strconv.ParseUint(val, 10, 64); err != nil || !runsFoldedForm.MatchString(val) {
				c.fail(CodeEnum, "health.details."+k, "%q is not a count of earlier runs from 1 to 2^64 - 1 (C4-0.5-1)", val)
			}
		case isDiff && slices.Contains(counters, name):
			diffs++
			if n, err := strconv.ParseUint(val, 10, 64); err != nil || strconv.FormatUint(n, 10) != val {
				c.fail(CodeEnum, "health.details."+k, "%q is not a decimal difference", val)
			}
		case slices.Contains(counters, k) || slices.Contains(counters, strings.TrimPrefix(k, "total.")):
			c.fail(CodeForbidden, "health.details."+k, "a counter's total; sensor.counters carries diff.<name> only")
		case !later:
			c.fail(CodeEnum, "health.details."+k, "not a detail of %s in %s", HealthSensorCounters, e.Schema)
		}
	}
	if diffs == 0 {
		c.fail(CodeMissing, "health.details", "no diff.<counter>")
	}
	if !at4 {
		return
	}
	if _, ok := d["diff.packets"]; !ok {
		c.fail(CodeMissing, "health.details.diff.packets", "required from 0.4, as 0 when no frame was read (C4-0.4-3)")
	}
	var rose []string
	for _, n := range CaptureLossCounters {
		if x, ok := d["diff."+n]; ok && x != "0" {
			rose = append(rose, n)
		}
	}
	want := strings.Join(rose, " ")
	got, ok := d[DetailCaptureLoss]
	switch {
	case want != "" && !ok:
		c.fail(CodeMissing, "health.details."+DetailCaptureLoss, "required: %s rose (C4-0.4-2)", want)
	case ok && (want == "" || got != want):
		c.fail(CodeEnum, "health.details."+DetailCaptureLoss, "%q: it names, in order, the capture-loss counters that rose, %q (C4-0.4-2)", got, want)
	}
}

func checkAsset(c *checker, a *AssetRef) {
	if !assetIDPattern.MatchString(a.ID) {
		c.fail(CodeID, "source.asset.id", "%q is not an asset ID", a.ID)
	}
	if !oneOf(a.Binding.Method, BindAdapterTarget, BindSenderAddress, BindContentField, BindOperator, BindObservedAddress) {
		c.fail(CodeEnum, "source.asset.binding.method", "%q", a.Binding.Method)
	}
	if !oneOf(a.Binding.Confidence, ConfidenceConfigured, ConfidenceAsserted, ConfidenceInferred) {
		c.fail(CodeEnum, "source.asset.binding.confidence", "%q", a.Binding.Confidence)
	}
	if a.Binding.Method == BindContentField && a.Binding.Confidence == ConfidenceConfigured {
		c.fail(CodeEnum, "source.asset.binding.confidence", "a subject named by the content is asserted or inferred, never configured (AP-22)")
	}
}

func checkCollection(c *checker, col *Collection) {
	if !oneOf(col.Method, MethodAdapterPoll, MethodSyslogReceive, MethodHostPush) {
		c.fail(CodeEnum, "collection.method", "%q", col.Method)
	}
	if !oneOf(col.ParseStatus, ParseOK, ParsePartial, ParseFailed) {
		c.fail(CodeEnum, "collection.parse_status", "%q", col.ParseStatus)
	}
	if col.Alignment != "" && !oneOf(col.Alignment, AlignFirstRead, AlignOK, AlignGapBefore, AlignPossibleDuplicate) {
		c.fail(CodeEnum, "collection.alignment", "%q", col.Alignment)
	}
	if col.Method == MethodAdapterPoll && (col.InvocationID == "" || col.OperationID == "") {
		c.fail(CodeMissing, "collection.invocation_id/operation_id", "adapter-poll events name their invocation and operation")
	}
	if col.Parser != nil && (col.Parser.Name == "" || col.Parser.Version == "") {
		c.fail(CodeMissing, "collection.parser", "name and version are both required")
	}
}

func checkNative(c *checker, n *Native) {
	if !hexSHA256.MatchString(n.RecordSHA256) {
		c.fail(CodeEvidence, "native.record_sha256", "not lowercase hex SHA-256")
	}
	if n.RecordLength < 0 {
		c.fail(CodeEvidence, "native.record_length", "negative")
	}
	if n.Bytes != nil {
		sum := sha256.Sum256(n.Bytes)
		if hex.EncodeToString(sum[:]) != n.RecordSHA256 {
			c.fail(CodeEvidence, "native.bytes", "SHA-256 does not match record_sha256")
		}
		if int64(len(n.Bytes)) != n.RecordLength {
			c.fail(CodeEvidence, "native.bytes", "length %d does not match record_length %d", len(n.Bytes), n.RecordLength)
		}
	}
	if !hexSHA256.MatchString(n.Evidence.SHA256) {
		c.fail(CodeEvidence, "native.evidence.sha256", "not lowercase hex SHA-256")
	}
	if n.Evidence.Ref != "" && n.Evidence.Ref != "sha256:"+n.Evidence.SHA256 {
		c.fail(CodeEvidence, "native.evidence.ref", "must be \"sha256:\" followed by evidence.sha256 (the C5 capture name)")
	}
	if n.Evidence.Length < 0 {
		c.fail(CodeEvidence, "native.evidence.length", "negative")
	}
	if n.Span != nil {
		if !n.Span.inside(n.Evidence.Length) || n.Span.Length != n.RecordLength {
			c.fail(CodeEvidence, "native.span", "span must lie inside the evidence and match record_length")
		}
	}
	if n.ContextSpan != nil && !n.ContextSpan.inside(n.Evidence.Length) {
		c.fail(CodeEvidence, "native.context_span", "span must lie inside the evidence")
	}
	if n.AlignmentKey != "" && !alignKeyFormat.MatchString(n.AlignmentKey) {
		c.fail(CodeEvidence, "native.alignment_key", "not sha256:<hex>")
	}
	for i, f := range n.Fields {
		if f.Name == "" {
			c.fail(CodeMissing, fmt.Sprintf("native.fields[%d].name", i), "empty")
		}
	}
}

func checkDeviceTime(c *checker, t *DeviceTime) {
	if t.Native == "" {
		c.fail(CodeMissing, "device_time.native", "the native time is kept verbatim")
	}
	switch t.NativeEncoding {
	case EncodingText:
	case EncodingHex:
		if !hexForm.MatchString(t.Native) {
			c.fail(CodeTimeFormat, "device_time.native", "not lowercase hex")
		}
	default:
		c.fail(CodeEnum, "device_time.native_encoding", "%q", t.NativeEncoding)
	}
	if !tokenPattern.MatchString(t.Format) {
		c.fail(CodeEnum, "device_time.format", "%q is not a format token", t.Format)
	}
	if t.ResolutionNS <= 0 {
		c.fail(CodeMissing, "device_time.resolution_ns", "must be positive")
	}
	if t.AccuracyNS != nil && *t.AccuracyNS <= 0 {
		c.fail(CodeMissing, "device_time.accuracy_ns", "must be positive when stated; omit when unknown")
	}
	invalid := contains(t.Flags, "invalid-time")
	var wall time.Time
	wallOK, leap := false, false
	defer func() {
		if leap {
			checkLeap(c, t, wall)
		}
	}()
	switch {
	case t.WallClock == "" && invalid:
		// The native time could not be decoded; Native keeps it (EP-1).
	case t.WallClock == "":
		c.fail(CodeMissing, "device_time.wall_clock", "required unless the invalid-time flag is set")
	case invalid:
		c.fail(CodeForbidden, "device_time.wall_clock", "invalid-time means the native time has no decodable wall clock")
	default:
		wall, wallOK, leap = parseLocal(c, "device_time.wall_clock", t.WallClock, t.ResolutionNS)
	}
	noUTC := t.WallClock == "" || leap
	if !oneOf(t.OffsetBasis, BasisNone, BasisOnWire, BasisFormatUTC, BasisDeviceSetting, BasisOperator) {
		c.fail(CodeEnum, "device_time.offset_basis", "%q", t.OffsetBasis)
	}
	if t.Offset == "unknown" {
		if t.UTC != "" {
			c.fail(CodeOffset, "device_time.utc", "no UTC time when the offset is unknown")
		}
		if t.OffsetBasis != BasisNone {
			c.fail(CodeOffset, "device_time.offset_basis", "must be none when the offset is unknown")
		}
	} else if m := offsetForm.FindStringSubmatch(t.Offset); m == nil {
		c.fail(CodeTimeFormat, "device_time.offset", "%q is not +HH:MM, -HH:MM or unknown", t.Offset)
	} else {
		if t.OffsetBasis == BasisNone {
			c.fail(CodeOffset, "device_time.offset_basis", "a known offset states its basis")
		}
		if noUTC {
			if t.UTC != "" {
				c.fail(CodeOffset, "device_time.utc", "no UTC for a record without a decodable wall clock or with a leap second")
			}
		} else if t.UTC == "" {
			c.fail(CodeOffset, "device_time.utc", "required when the offset is known")
		} else if utc, ok := checkUTC(c, "device_time.utc", t.UTC, t.ResolutionNS, false); ok && wallOK {
			off := time.Duration(atoi(m[2]))*time.Hour + time.Duration(atoi(m[3]))*time.Minute
			if m[1] == "-" {
				off = -off
			}
			if !wall.Add(-off).Equal(utc) {
				c.fail(CodeOffset, "device_time.utc", "%s is not wall_clock %s minus offset %s", t.UTC, t.WallClock, t.Offset)
			}
		}
	}
	if q := t.Quality; q != nil {
		if !oneOf(q.Sync, SyncSynchronized, SyncUnsynchronized, SyncUnknown) {
			c.fail(CodeEnum, "device_time.quality.sync", "%q", q.Sync)
		}
		if !oneOf(q.Scope, ScopeRecord, ScopeReport, ScopeDevice, ScopeStream) {
			c.fail(CodeEnum, "device_time.quality.scope", "%q", q.Scope)
		}
		if q.AccuracyRelativeNS != nil && *q.AccuracyRelativeNS <= 0 {
			c.fail(CodeMissing, "device_time.quality.accuracy_relative_ns", "must be positive when stated")
		}
	}
	for i, f := range t.Flags {
		checkFlag(c, fmt.Sprintf("device_time.flags[%d]", i), f)
	}
}

func checkNormalized(c *checker, n *Normalized) {
	if n.Category == "" {
		c.fail(CodeMissing, "normalized.category", "use %q when no mapping applies", Unmapped)
	}
	if n.Category != Unmapped && n.Category != "" {
		if n.Mapping == nil || n.Mapping.Table == "" || n.Mapping.Version == "" {
			c.fail(CodeUnjustifiedMeaning, "normalized.category", "%q needs the mapping table and version that assigned it", n.Category)
		}
	}
}

// parseLocal parses a zone-less wall-clock time and checks its precision.
// Second 60 is accepted as a leap second; it is reported in leap, and the
// returned time is second 59 of the same minute.
func parseLocal(c *checker, field, s string, resNS int64) (t time.Time, ok, leap bool) {
	m := wallClockForm.FindStringSubmatch(s)
	if m == nil {
		c.fail(CodeTimeFormat, field, "%q is not YYYY-MM-DDTHH:MM:SS[.fraction]", s)
		return time.Time{}, false, false
	}
	check := s
	if s[17:19] == "60" {
		// Local time: a leap second prints as 15:59:60 on a -08:00 clock, so
		// any HH:MM is accepted here; checkLeap ties it to 23:59 UTC when the
		// offset is known (A6 re-check S-2).
		check, leap = s[:17]+"59"+s[19:], true
	}
	t, err := time.Parse("2006-01-02T15:04:05.999999999", check)
	if err != nil {
		c.fail(CodeTimeFormat, field, "%q: %v", s, err)
		return time.Time{}, false, false
	}
	checkDigits(c, field, m[1], resNS)
	return t, !leap, leap
}

// checkUTC parses an RFC 3339 UTC time with a Z suffix and checks its precision.
func checkUTC(c *checker, field, s string, resNS int64, required bool) (time.Time, bool) {
	if s == "" {
		if required {
			c.fail(CodeMissing, field, "required")
		}
		return time.Time{}, false
	}
	m := utcForm.FindStringSubmatch(s)
	if m == nil {
		c.fail(CodeTimeFormat, field, "%q is not RFC 3339 UTC with a Z suffix", s)
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		c.fail(CodeTimeFormat, field, "%q: %v", s, err)
		return time.Time{}, false
	}
	checkDigits(c, field, m[1], resNS)
	return t, true
}

// checkDigits rejects a fraction whose last digit is finer than the
// resolution: d digits express steps of 10^(9-d) ns.
func checkDigits(c *checker, field, frac string, resNS int64) {
	if frac == "" || resNS <= 0 {
		return
	}
	step := int64(1)
	for i := len(frac); i < 9; i++ {
		step *= 10
	}
	if step < resNS {
		c.fail(CodePrecision, field, "%d fractional digits claim %d ns steps, finer than the %d ns resolution", len(frac), step, resNS)
	}
}

func atoi(s string) int {
	n := 0
	for _, r := range s {
		n = n*10 + int(r-'0')
	}
	return n
}

func oneOf[T comparable](v T, set ...T) bool {
	for _, s := range set {
		if v == s {
			return true
		}
	}
	return false
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func (s *Span) inside(length int64) bool {
	return s.Offset >= 0 && s.Length >= 0 && s.Offset+s.Length <= length
}

// checkLeap ties a leap second on a known offset to 23:59:60 UTC.
func checkLeap(c *checker, t *DeviceTime, wall time.Time) {
	m := offsetForm.FindStringSubmatch(t.Offset)
	if m == nil {
		return
	}
	off := time.Duration(atoi(m[2]))*time.Hour + time.Duration(atoi(m[3]))*time.Minute
	if m[1] == "-" {
		off = -off
	}
	if u := wall.Add(-off); u.Hour() != 23 || u.Minute() != 59 {
		c.fail(CodeTimeFormat, "device_time.wall_clock", "%q at offset %s is not 23:59:60 UTC", t.WallClock, t.Offset)
	}
}

// checkNetobs applies the 0.3 rules for C13 observations: netobs exactly on
// a network-observation event stamped 0.3 or later, one JSON object within
// MaxNetobsBytes, on a platform event. As every platform event, it has no
// native record and no evidence_class (checkPlatformEvent); the
// observation's evidence class is in its body (C13 §5). With no destination
// asset, it carries asset-unresolved.
func checkNetobs(c *checker, e *Event) {
	isObs := e.Kind == KindNetworkObservation
	switch {
	case e.Netobs != nil && !isObs:
		c.fail(CodeForbidden, "netobs", "only a %s event carries netobs", KindNetworkObservation)
	case e.Netobs == nil && isObs:
		c.fail(CodeMissing, "netobs", "required on %s events", KindNetworkObservation)
	}
	if e.Netobs != nil {
		if v, err := version.Parse(e.Schema); err == nil && v.Minor < 3 {
			c.fail(CodeForbidden, "netobs", "new in otsec.event/0.3; this event is %s", e.Schema)
		}
		b := bytes.TrimLeft(e.Netobs, " \t\r\n")
		if len(b) == 0 || b[0] != '{' || !json.Valid(e.Netobs) {
			c.fail(CodeEnum, "netobs", "not one JSON object")
		}
		if len(e.Netobs) > MaxNetobsBytes {
			c.fail(CodeForbidden, "netobs", "%d bytes, over MaxNetobsBytes (%d)", len(e.Netobs), MaxNetobsBytes)
		}
	}
	if !isObs {
		return
	}
	if e.Origin != OriginPlatform {
		c.fail(CodeEnum, "origin", "a %s event is a platform event", KindNetworkObservation)
	}
	if e.Source.Asset == nil && !contains(e.Flags, "asset-unresolved") {
		c.fail(CodeMissing, "flags", "an observation without a destination asset carries asset-unresolved")
	}
}
