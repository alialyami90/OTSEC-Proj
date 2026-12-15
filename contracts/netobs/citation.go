package netobs

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
)

// Citation names the packets that show an item (C13 §3.2): a capture, and
// the first min(FramesTotal, MaxCitedFrames) frames in it. Continues, new in
// 0.8 (CH-81), is present only as true: the flow goes on in the next ring
// file of the run, so the list holds the frames of the capture named and
// FramesTotal counts the frames after the boundary too.
type Citation struct {
	CaptureID   string       `json:"capture_id"`
	Frames      []CitedFrame `json:"frames"`
	FramesTotal int64        `json:"frames_total"`
	Continues   *bool        `json:"continues,omitempty"`
}

// CitationNoneCauses are the nine closed causes of an observation's
// citation_none and an alert flow's uncited.<i> (CH-81), new in 0.8.
var CitationNoneCauses = []string{"no-ring", "no-entry", "not-measured", "tie", "range", "late", "evicted", "rotated", "index-refused"}

// CitedFrame is one frame of a citation. SHA256 is over the frame's
// link-layer bytes as stored, redacted, with no pcap record header.
type CitedFrame struct {
	N           int64       `json:"n"`
	CapturedLen int         `json:"captured_len"`
	WireLen     int         `json:"wire_len"`
	SHA256      string      `json:"sha256"`
	LAN         string      `json:"lan,omitempty"`
	Redactions  []Redaction `json:"redactions,omitempty"`
}

// Redaction is a stored-frame byte range replaced by RedactionByte.
type Redaction struct {
	Offset int    `json:"offset"`
	Length int    `json:"length"`
	Reason string `json:"reason"`
}

// RedactionByte is the constant every redacted byte is replaced by. It is
// never derived from the secret (HR-3).
const RedactionByte = 0x2a

// Redaction reasons. Closed.
const (
	ReasonCredential    = "credential"
	ReasonSlotNotPlaced = "slot-not-placed"
)

var captureIDForm = regexp.MustCompile(`^(?:ring:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}):(0|[1-9][0-9]{0,18})|file:[0-9a-f]{64})$`)

// ValidCaptureID reports whether s is "ring:<run_id>:<n>" or
// "file:<sha256>" (C13 §2).
func ValidCaptureID(s string) bool { return captureIDForm.MatchString(s) }

// captureRun returns the run ID of a ring capture ID, or "" for a file.
func captureRun(s string) string {
	if m := captureIDForm.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

func (ct *Citation) check(c *checker, field string) {
	if !ValidCaptureID(ct.CaptureID) {
		c.fail(CodeForm, field+".capture_id", "%q is not ring:<run_id>:<n> or file:<sha256>", ct.CaptureID)
	}
	n := len(ct.Frames)
	switch {
	case n == 0:
		c.fail(CodeMissing, field+".frames", "a citation lists at least one frame")
	case n > MaxCitedFrames:
		c.fail(CodeRange, field+".frames", "%d frames, above %d", n, MaxCitedFrames)
	}
	// continues is new in 0.8: refused as decode below it by its presence,
	// whatever its value, and from 0.8 only as true, beside a list shorter
	// than MaxCitedFrames and a frames_total above the list (CH-81).
	continues := false
	if ct.Continues != nil || c.keys[field+".continues"] {
		if c.new08(field+".continues", true) {
			c.null(field+".continues", ct.Continues == nil)
			if ct.Continues != nil && !*ct.Continues {
				c.fail(CodeForm, field+".continues", "present only as true")
			}
			continues = ct.Continues != nil && *ct.Continues
		}
	}
	switch {
	case continues:
		if n >= MaxCitedFrames || ct.FramesTotal <= int64(n) {
			c.fail(CodeConflict, field+".continues", "beside %d listed frames and frames_total %d: only a list shorter than %d with a total above it continues", n, ct.FramesTotal, MaxCitedFrames)
		}
	case ct.FramesTotal < int64(n) || (n < MaxCitedFrames && ct.FramesTotal != int64(n)):
		c.fail(CodeConflict, field+".frames_total", "%d, but %d frames are listed: the list holds the first min(total, %d)", ct.FramesTotal, n, MaxCitedFrames)
	}
	for i, f := range ct.Frames {
		ff := fmt.Sprintf("%s.frames[%d]", field, i)
		if i > 0 && f.N <= ct.Frames[i-1].N {
			c.fail(CodeOrder, ff+".n", "%d does not follow %d", f.N, ct.Frames[i-1].N)
		}
		f.check(c, ff)
	}
}

func (f *CitedFrame) check(c *checker, field string) {
	if f.N < 1 {
		c.fail(CodeRange, field+".n", "%d: frame numbers start at 1", f.N)
	}
	if f.CapturedLen < 1 || f.CapturedLen > MaxFrameBytes {
		c.fail(CodeRange, field+".captured_len", "%d not in [1, %d]", f.CapturedLen, MaxFrameBytes)
	}
	// wire_len is larger only for a frame cut at MaxFrameBytes.
	if f.WireLen < f.CapturedLen || f.WireLen > MaxWireLen {
		c.fail(CodeRange, field+".wire_len", "%d not in [captured_len %d, %d]", f.WireLen, f.CapturedLen, MaxWireLen)
	} else if f.WireLen > f.CapturedLen && f.CapturedLen != MaxFrameBytes {
		c.fail(CodeConflict, field+".wire_len", "%d with captured_len %d: a frame is cut only at %d", f.WireLen, f.CapturedLen, MaxFrameBytes)
	}
	c.sha256(field+".sha256", f.SHA256)
	if f.LAN != "" && f.LAN != "a" && f.LAN != "b" {
		c.fail(CodeForm, field+".lan", "%q is not a or b", f.LAN)
	}
	if len(f.Redactions) > MaxRedactions {
		c.fail(CodeRange, field+".redactions", "%d, above %d", len(f.Redactions), MaxRedactions)
	}
	end := 0
	for i, r := range f.Redactions {
		rf := fmt.Sprintf("%s.redactions[%d]", field, i)
		c.required(rf + ".offset")
		if r.Reason != ReasonCredential && r.Reason != ReasonSlotNotPlaced {
			c.fail(CodeForm, rf+".reason", "%q is not %s or %s", r.Reason, ReasonCredential, ReasonSlotNotPlaced)
		}
		switch {
		case r.Offset < 0 || r.Length < 1 || r.Offset+r.Length > f.CapturedLen:
			c.fail(CodeRange, rf, "offset %d length %d is not inside the %d stored bytes", r.Offset, r.Length, f.CapturedLen)
		case r.Offset < end:
			c.fail(CodeOrder, rf, "offset %d: redactions are sorted and never overlap", r.Offset)
		}
		end = max(end, r.Offset+r.Length)
	}
	// A slot-not-placed entry covers that side's whole payload in the frame
	// and replaces the per-slot entries over it, so it is the frame's only
	// redaction (C13 §3.2, §14, D1 on #543).
	if len(f.Redactions) > 1 && slices.ContainsFunc(f.Redactions, func(r Redaction) bool { return r.Reason == ReasonSlotNotPlaced }) {
		c.fail(CodeConflict, field+".redactions", "a slot-not-placed entry covers the payload, so it is the frame's only redaction")
	}
}

// Coverage is the sensor's coverage statement (C13 §3.3): what it could see.
// It is at most MaxCoverageBytes encoded compact.
type Coverage struct {
	SensorVersion string      `json:"sensor_version"`
	Engine        Engine      `json:"engine"`
	Interfaces    []Interface `json:"interfaces"`
	PRP           PRP         `json:"prp"`
	HSR           string      `json:"hsr"`
	VLANsSeen     []int       `json:"vlans_seen"`
	VLANsOverflow bool        `json:"vlans_overflow"`
	UntaggedSeen  bool        `json:"untagged_seen"`
	Decodes       []string    `json:"decodes"`
	Degraded      []string    `json:"degraded"`
	Settings      Settings    `json:"settings"`
	SinceUTC      string      `json:"since_utc"`
	// ConfigDigest is the run's configuration digest, "sha256:" and 64
	// lowercase hex digits (new in 0.2, CH-32): required in a 0.2 channel
	// record, optional in a stored record or an alert of 0.2 or later.
	ConfigDigest string `json:"config_digest,omitempty"`
}

// Engine names the sensor's decoding engine.
type Engine struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Interface is one capture interface, as the sensor's configuration
// declares it.
type Interface struct {
	Name       string `json:"name"`
	Attachment string `json:"attachment"`
	LAN        string `json:"lan"`
}

// PRP says which PRP LANs the sensor has seen RCTs from, and whether it
// discards duplicates before decoding (C13 §4.4).
type PRP struct {
	LANsSeen            []string `json:"lans_seen"`
	DuplicatesDiscarded bool     `json:"duplicates_discarded"`
}

// Settings are the sensor settings a checker needs to read its records.
type Settings struct {
	SAReplyTimeoutMS int `json:"sa_reply_timeout_ms"`
	MaxPendingDNP3   int `json:"max_pending_dnp3"`
	FlowIdleS        int `json:"flow_idle_s"`
	// PRPWindowMS is the PRP discard's window (new in 0.2, CH-28), 0 when
	// absent; present as Coverage.ConfigDigest is.
	PRPWindowMS int `json:"prp_window_ms,omitempty"`
}

// HSRNotDecoded is coverage.hsr in 0.1.
const HSRNotDecoded = "not-decoded"

// Degraded lists what coverage.degraded may name. Closed.
// DegradedFirstSightsDeferred is new in 0.6 and refused below it.
var Degraded = []string{"drops-driver", "drops-decoder", "drops-channel", "decoder-errors",
	"sessions-unparsed", "table-evictions", "dnp3-pending-overflow", "interface-bound",
	DegradedFirstSightsDeferred, DegradedEngineCounts}

// DegradedFirstSightsDeferred is the degraded value new in 0.6 (CH-71): the
// frame stage's first-sight budget was spent since the previous heartbeat,
// so a layer-2 first sight was not written. It concerns layer-2 first
// sights only, not IP coverage, so the node's three readers of degraded,
// the hold, the own-session check and the learner, ignore it (C13 0.6 §4;
// DegradesIP).
const DegradedFirstSightsDeferred = "first-sights-deferred"

// DegradedEngineCounts is the degraded value new in 0.8 (CH-84): the
// engine's count rows are not loaded, or the connection-key factory is not
// the default, so every TCP end of the run is incomplete. It concerns TCP
// counts only, not IP coverage, so the hold, the own-session check and the
// learner ignore it, as they ignore first-sights-deferred (C13 0.8 §8;
// DegradesIP). It is refused as form below 0.8.
const DegradedEngineCounts = "engine-counts"

// DegradesIP reports whether a coverage.degraded list names a condition
// other than first-sights-deferred and engine-counts: whether the record
// or heartbeat that carries it is degraded to the readers that suspend on
// a loss of IP coverage (C13 0.6 §4, 0.8 §8). A list holding only those
// two reads, to them, as not degraded; any other value, a later minor's
// unknown one included (CH-35 item 4), reads as degraded.
func DegradesIP(degraded []string) bool {
	return slices.ContainsFunc(degraded, func(d string) bool {
		return d != DegradedFirstSightsDeferred && d != DegradedEngineCounts
	})
}

// vidMax is the highest VLAN ID a record of the given minor may carry: 4094
// below 0.8, and 4095 from 0.8, the value 802.1Q reserves, which a tap can
// still see and the sender chooses (C13 0.8 CH-86).
func vidMax(minor int) int {
	if minor >= 8 {
		return 4095
	}
	return 4094
}

// MaxInterfaceName bounds each coverage.interfaces[].name of a record or
// heartbeat stamped 0.7 or later, in octets (CH-77): Linux's IFNAMSIZ less
// its NUL, so no capture interface the sensor can open has a longer name.
const MaxInterfaceName = 15

// checkInterfaceNames applies CH-77 to the coverage of a record or a
// heartbeat: from 0.7 an interface name longer than MaxInterfaceName is
// refused as range. An alert's and a checkpoint's coverage are not
// bounded here, since they may carry an earlier record's coverage; below
// 0.7 the token form alone applies, so no stored record is newly refused.
func (cv *Coverage) checkInterfaceNames(c *checker, field string) {
	if c.minor < 7 {
		return
	}
	for i, in := range cv.Interfaces {
		if len(in.Name) > MaxInterfaceName {
			c.fail(CodeRange, fmt.Sprintf("%s.interfaces[%d].name", field, i), "%d octets, above %d (CH-77)", len(in.Name), MaxInterfaceName)
		}
	}
}

var (
	attachments   = []string{"span", "tap", "unknown"}
	interfaceLANs = []string{"a", "b", "single", "unknown"}
)

func (cv *Coverage) check(c *checker, field string) {
	if b, err := json.Marshal(cv); err != nil || len(b) > MaxCoverageBytes {
		c.fail(CodeRange, field, "%d bytes encoded, above %d", len(b), MaxCoverageBytes)
	}
	c.token(field+".sensor_version", cv.SensorVersion)
	c.token(field+".engine.name", cv.Engine.Name)
	c.token(field+".engine.version", cv.Engine.Version)
	if n := len(cv.Interfaces); n == 0 || n > MaxInterfaces {
		c.fail(CodeRange, field+".interfaces", "%d interfaces, not in [1, %d]", n, MaxInterfaces)
	}
	for i, in := range cv.Interfaces {
		f := fmt.Sprintf("%s.interfaces[%d]", field, i)
		c.token(f+".name", in.Name)
		if !contains(attachments, in.Attachment) {
			c.fail(CodeForm, f+".attachment", "%q is not span, tap or unknown", in.Attachment)
		}
		if !contains(interfaceLANs, in.LAN) {
			c.fail(CodeForm, f+".lan", "%q is not a, b, single or unknown", in.LAN)
		}
	}
	if !slices.Equal(cv.PRP.LANsSeen, nil) && !slices.Equal(cv.PRP.LANsSeen, []string{}) &&
		!slices.Equal(cv.PRP.LANsSeen, []string{"a"}) && !slices.Equal(cv.PRP.LANsSeen, []string{"b"}) &&
		!slices.Equal(cv.PRP.LANsSeen, []string{"a", "b"}) {
		c.fail(CodeForm, field+".prp.lans_seen", "%q is not a sorted subset of a and b", cv.PRP.LANsSeen)
	}
	if cv.HSR != HSRNotDecoded {
		c.fail(CodeForm, field+".hsr", "%q: HSR is %s in 0.1", cv.HSR, HSRNotDecoded)
	}
	if len(cv.VLANsSeen) > MaxVLANs {
		c.fail(CodeRange, field+".vlans_seen", "%d VLANs, above %d", len(cv.VLANsSeen), MaxVLANs)
	}
	// VID 4095 is accepted from 0.8 and reported as seen, never as a
	// configured VLAN (CH-86).
	maxVID := vidMax(c.minor)
	for i, v := range cv.VLANsSeen {
		if v < 1 || v > maxVID {
			c.fail(CodeRange, fmt.Sprintf("%s.vlans_seen[%d]", field, i), "%d not in [1, %d]", v, maxVID)
		}
		if i > 0 && v <= cv.VLANsSeen[i-1] {
			c.fail(CodeOrder, field+".vlans_seen", "ascending, without repeats")
		}
	}
	if cv.VLANsOverflow && len(cv.VLANsSeen) != MaxVLANs {
		c.fail(CodeConflict, field+".vlans_overflow", "set with %d VLANs listed: the list is full before it overflows", len(cv.VLANsSeen))
	}
	for i, p := range cv.Decodes {
		c.token(fmt.Sprintf("%s.decodes[%d]", field, i), p)
		if slices.Index(cv.Decodes, p) != i {
			c.fail(CodeOrder, field+".decodes", "%q repeated", p)
		}
	}
	for i, d := range cv.Degraded {
		// A later minor may add a condition. Its record keeps the value, so it
		// reads as degraded, not as a refusal (CH-35 item 4); the value must
		// still be a token, since an alert flattens the list space-separated.
		f := fmt.Sprintf("%s.degraded[%d]", field, i)
		if c.later {
			c.token(f, d)
		} else if !contains(Degraded, d) || (d == DegradedFirstSightsDeferred && c.minor < 6) || (d == DegradedEngineCounts && c.minor < 8) {
			c.fail(CodeForm, f, "%q is not a degraded condition", d)
		}
		if slices.Index(cv.Degraded, d) != i {
			c.fail(CodeOrder, field+".degraded", "%q repeated", d)
		}
	}
	s := cv.Settings
	if s.SAReplyTimeoutMS < MinSAReplyTimeoutMS || s.SAReplyTimeoutMS > MaxSAReplyTimeoutMS {
		c.fail(CodeRange, field+".settings.sa_reply_timeout_ms", "%d not in [%d, %d]", s.SAReplyTimeoutMS, MinSAReplyTimeoutMS, MaxSAReplyTimeoutMS)
	}
	if s.MaxPendingDNP3 < MinMaxPendingDNP3 || s.MaxPendingDNP3 > MaxMaxPendingDNP3 {
		c.fail(CodeRange, field+".settings.max_pending_dnp3", "%d not in [%d, %d]", s.MaxPendingDNP3, MinMaxPendingDNP3, MaxMaxPendingDNP3)
	}
	if s.FlowIdleS < MinFlowIdleS || s.FlowIdleS > MaxFlowIdleS {
		c.fail(CodeRange, field+".settings.flow_idle_s", "%d not in [%d, %d]", s.FlowIdleS, MinFlowIdleS, MaxFlowIdleS)
	}
	c.utc(field+".since_utc", cv.SinceUTC)
	if c.new02(field+".config_digest", cv.ConfigDigest != "") && !baselineHashForm.MatchString(cv.ConfigDigest) {
		c.fail(CodeForm, field+".config_digest", "%q is not sha256:<hex>", cv.ConfigDigest)
	}
	if c.new02(field+".settings.prp_window_ms", s.PRPWindowMS != 0) && (s.PRPWindowMS < MinPRPWindowMS || s.PRPWindowMS > MaxPRPWindowMS) {
		c.fail(CodeRange, field+".settings.prp_window_ms", "%d not in [%d, %d]", s.PRPWindowMS, MinPRPWindowMS, MaxPRPWindowMS)
	}
}
