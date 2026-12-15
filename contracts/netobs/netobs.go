package netobs

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"otsec.local/otsec/contracts/version"
)

// Identifier is C13 0.1's identifier: the identifier of the records on the
// 0.1 channel, the one main's intake reads (DecodeChannel), and of the
// alerts the detector stamps today. It stays 0.1 until the C13 0.2 intake
// brief moves the channel to 0.2 under CH-36 (D4-103 ruling 2), so that no
// intermediate main breaks that intake or its tests.
const Identifier = "otsec.netobs/0.1"

// Identifier02 is C13 0.2's identifier, carried by every message and record
// of a 0.2 connection (DecodeFromSensorIn, DecodeFromNode; C13 0.2 §1), and
// by the node's two messages at 0.3 too (NodeHello.Validate). The stored
// readers read 0.1, 0.2 and 0.3 strictly, and a later 0.x minor forward.
const Identifier02 = "otsec.netobs/0.2"

// Identifier03 is C13 0.3's identifier (docs/phase4/D4-c13-0.3-proposal.md,
// approved in D4-102), the minor a 0.3 sensor offers on the channel. A 0.3
// node also knows 0.2 on the channel, so that it can drain a 0.2 sensor's
// buffered runs (C13 0.3 §1.1, CH-36).
const Identifier03 = "otsec.netobs/0.3"

// Identifier04 is C13 0.4's identifier (docs/phase4/D4-c13-0.4-proposal.md,
// approved in D4-143 item 2.2). A 0.4 node lists 0.2, 0.3 and 0.4 on the
// channel and stores a run's records at the minor of its hello (C13 0.4
// §1.2, CH-36). Every 0.4 form of CH-58 to CH-62 is accepted by the merge
// that moves self to 0.4; a later key or value takes 0.5 (§1.2).
const Identifier04 = "otsec.netobs/0.4"

// Identifier05 is C13 0.5's identifier (docs/phase4/D4-c13-0.5-proposal.md,
// approved in D4-146 item 2.2). A 0.5 node lists 0.2, 0.3, 0.4 and 0.5 on
// the channel and stores a run's records at the minor of its hello (C13
// 0.5 §1.2, CH-36). 0.5 adds one key, the heartbeat's
// counters.prp_unchecked (CH-63), and no key or value to any record or
// alert; a later key or value takes 0.6 (§1.2).
const Identifier05 = "otsec.netobs/0.5"

// Identifier06 is C13 0.6's identifier (docs/phase4/D4-c13-0.6-proposal.md,
// approved in D4-149). A 0.6 node lists 0.2 to 0.6 on the channel and
// stores a run's records at the minor of its hello (C13 0.6 §1.2, CH-36).
// 0.6 adds the rule dnp3-decode-stopped (CH-69), the heartbeat's
// counters.first_sights_deferred (CH-71) and agent.first_sight_evictions
// (CH-70), the degraded value first-sights-deferred (CH-71), and the
// refusal of an IEEE 802.3 length as l2.ethertype (CH-70); a later key or
// value takes 0.7 (§1.2).
const Identifier06 = "otsec.netobs/0.6"

// Identifier07 is C13 0.7's identifier (docs/phase4/D4-c13-0.7-proposal.md,
// approved in D4-150). A 0.7 node lists 0.2 to 0.7 on the channel and
// stores a run's records at the minor of its hello (C13 0.7 §1.2, CH-36).
// 0.7 adds a TCP end's to_device_digest, to_device_content,
// to_device_conflicts and stage_entry (CH-72), the stored node.sent_match
// (CH-75), M7 in own-session-mismatch's head (CH-76), and a bound of 15
// octets on a record's or heartbeat's interface names (CH-77); a later key
// or value takes 0.8 (§1.2).
const Identifier07 = "otsec.netobs/0.7"

// Identifier08 is C13 0.8's identifier (docs/phase4/D4-c13-0.8-proposal.md,
// approved in D4-160 item 2). A 0.8 node lists 0.2 to 0.8 on the channel and
// stores a run's records at the minor of its hello (C13 0.8 §1.2, CH-36).
// 0.8 adds the citation's citation_none and continues and an alert's
// uncited.<i> (CH-81), a TCP end's reuse_old_space, tunnel_changed,
// copy_conflicts, copy_content, copy_cause and agent_cause (CH-82 to
// CH-84), the heartbeat's flow_counts and seventeen agent counters (CH-80,
// CH-81, CH-84, CH-86), the degraded value engine-counts (CH-84), the rule
// tcp-session-conflict (CH-85) and VID 4095 (CH-86); a later key or value
// takes 0.9 (§1.2).
const Identifier08 = "otsec.netobs/0.8"

// channelIdentifiers are the channel minors this code knows (CH-36).
var channelIdentifiers = []string{Identifier02, Identifier03, Identifier04, Identifier05, Identifier06, Identifier07, Identifier08}

var self = version.ID{Name: "netobs", Major: 0, Minor: 8}

// SelfIdentifier returns this code's own C13 identifier, the minor its
// stored readers read strictly (self). It is the netobs detail of a C4
// detector.observation-refused event (C4-0.6-1). Identifier is the 0.1
// channel's identifier and does not track self, so it cannot serve.
func SelfIdentifier() string { return self.String() }

// Bounds (C13 §10).
const (
	// MaxChannelFrame bounds one framed record on the channel. A length
	// above it closes the channel (ErrFrameTooLarge).
	MaxChannelFrame = 64 << 10
	// MaxCitedFrames bounds the frames a citation lists.
	MaxCitedFrames = 8
	// MaxFrameBytes is the most bytes of one frame the sensor stores.
	MaxFrameBytes = 2048
	// MaxWireLen bounds a frame's wire_len, so the stored capture's
	// 32-bit orig_len can't wrap (C13 §3.2, §10; D3 on #553).
	MaxWireLen = 256 << 10
	// MaxTextBytes is the most original bytes a Text keeps, and
	// MaxTextEscaped the longest escaped value.
	MaxTextBytes   = 256
	MaxTextEscaped = 4 * MaxTextBytes
	// MaxCoverageBytes bounds a coverage statement encoded compact.
	MaxCoverageBytes = 2 << 10
	// MaxObjects bounds the DNP3 object headers of a function observation.
	MaxObjects = 16
	// MaxRedactions bounds the redactions in one cited frame. A frame with
	// more slots is covered as one slot-not-placed over that side's payload
	// (raised with D1 with this code).
	MaxRedactions = 16
	// MaxVLANs bounds coverage.vlans_seen, and MaxInterfaces
	// coverage.interfaces.
	MaxVLANs      = 64
	MaxInterfaces = 8
	// An alert cites at most MaxAlertFlows flows, each with at most
	// MaxAlertFramesPerFlow frames, and lists at most MaxRelated
	// observation event IDs.
	MaxAlertFlows         = 4
	MaxAlertFramesPerFlow = 2
	MaxRelated            = 32
	// MaxCaptureBytes is the largest capture an observation or an alert
	// stores: a classic pcap of MaxCitedFrames frames of MaxFrameBytes
	// (24-byte file header, 16-byte record headers).
	MaxCaptureBytes = 24 + MaxCitedFrames*(16+MaxFrameBytes)
	// ExplainMax bounds an alert's key_text, baseline_value and
	// observation, as C10's ExplainMax does.
	ExplainMax = 256
)

// Sensor settings carried in coverage.settings, and the detector's
// coalescing window (C13 §7.3, §10).
const (
	DefaultSAReplyTimeoutMS = 5000
	MinSAReplyTimeoutMS     = 1000
	MaxSAReplyTimeoutMS     = 30000

	DefaultMaxPendingDNP3 = 4096
	MinMaxPendingDNP3     = 256
	MaxMaxPendingDNP3     = 65536

	DefaultFlowIdleS = 60
	MinFlowIdleS     = 10
	MaxFlowIdleS     = 600

	DefaultCoalesceWindowS = 300
	MinCoalesceWindowS     = 60
	MaxCoalesceWindowS     = 3600

	// coverage.settings.prp_window_ms, new in 0.2 (CH-28).
	DefaultPRPWindowMS = 400
	MinPRPWindowMS     = 10
	MaxPRPWindowMS     = 2000
)

// C13 0.2's bounds that the channel's pure checks use (C13 0.2 §12).
const (
	// MaxNodeMessage bounds a frame from the node: the agent closes on a
	// longer one (frame-too-large, CH-2).
	MaxNodeMessage = 1 << 10
	// MaxLostSpans bounds each lost list (CH-40).
	MaxLostSpans = 8
	// sensor-hello's buffer_bytes is from MinBufferBytes to MaxBufferBytes
	// on the wire; below SiteBufferFloor the node raises sensor-buffer-small
	// and does not close (CH-7, CH-13 row 9, CH-20).
	MinBufferBytes  = 16 << 20
	MaxBufferBytes  = 64 << 30
	SiteBufferFloor = 256 << 20
	// TickMinSpacing: an accepted tick less than this after the previous
	// one on the connection, other than the first after the hello, is
	// tick_early and does nothing more (CH-8).
	TickMinSpacing = 5 * time.Second
)

// Code is a validation failure. Closed.
type Code string

const (
	CodeSchema   Code = "schema"   // identifier missing, malformed, another contract, or a minor this reader does not know
	CodeDecode   Code = "decode"   // not one JSON object, an unknown or duplicate key, or a key in the wrong case
	CodeMissing  Code = "missing"  // a required field is absent
	CodeForm     Code = "form"     // a field's value is not in its form or its closed set
	CodeRange    Code = "range"    // a number or a size outside its bound
	CodeOrder    Code = "order"    // entries out of order, or repeated
	CodeConflict Code = "conflict" // fields that must agree do not
	CodeHash     Code = "hash"     // frame bytes do not match their cited hash, or a redaction was not applied
	CodeType     Code = "type"     // a channel record whose type the channel does not carry
)

// ErrLaterMinor marks a refusal of a record stamped with a later minor than
// this reader's, at judging (docs/phase4/D4-c4-0.6-proposal.md §3.1 and
// §3.2): a stored observation of a later C13 minor (DecodeStored), or a
// network-observation event of a later C4 minor (CheckEventMinor). The
// refusal is an *Error with CodeSchema and Field "schema" for which
// errors.Is(err, ErrLaterMinor) holds, returned alone and never joined. A
// schema that cannot be read is refused as CodeSchema without it.
var ErrLaterMinor = errors.New("a later minor than this reader's")

// Error is one validation failure. err, when set, is the sentinel it
// carries (ErrLaterMinor), read with errors.Is.
type Error struct {
	Code   Code
	Field  string
	Detail string
	err    error
}

func (e *Error) Error() string {
	return fmt.Sprintf("netobs: %s: %s: %s", e.Field, e.Code, e.Detail)
}

// Unwrap returns the sentinel e carries, or nil.
func (e *Error) Unwrap() error { return e.err }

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

// checker collects a validation's failures. minor is the record's minor,
// set by strictSchema and storedSchema, so that a field new in 0.2 is
// refused in a 0.1 record, and one new in 0.3 in a 0.1 or 0.2 record.
// later is set by storedSchema when the record is of a later 0.x minor
// than this reader's, so the bridge rules of CH-35 (C13 0.2 §11) read it
// forward. need is the channel minor whose required fields a channel
// record must carry, 0 for a stored record (C13 0.2 §11, C13 0.3 §1.1:
// optional in the Go type and in a stored record, required on the channel
// of their minor and later). keys holds a decoded document's key paths
// (keyPaths), nil when a Go value is validated. nulls holds the paths of
// those keys and list elements whose value is null (docPaths), set only
// for a record read from a sensor on the 0.2 or 0.3 channel, where
// refuseNulls refuses each.
type checker struct {
	errs  []error
	minor int
	later bool
	need  int
	keys  map[string]bool
	nulls map[string]bool

	// stored is set by validateStored: the record is the node's stored
	// form, which never holds to_device_digest (C13 0.7 CH-75).
	stored bool
}

func (c *checker) fail(code Code, field, format string, a ...any) {
	// A key is missing once, however many rules require it (requireKeys
	// and a rule's own check may both name it).
	if code == CodeMissing && slices.ContainsFunc(c.errs, func(e error) bool {
		x, ok := e.(*Error)
		return ok && x.Code == CodeMissing && x.Field == field
	}) {
		return
	}
	c.errs = append(c.errs, &Error{Code: code, Field: field, Detail: fmt.Sprintf(format, a...)})
}

func (c *checker) err() error { return errors.Join(c.errs...) }

var (
	tokenForm   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+-]{0,63}$`)
	uuidForm    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	utcForm     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$`)
	sha256Form  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	decimalForm = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	tableForm   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}/[1-9][0-9]{0,5}$`)
)

// ValidToken reports whether s is a C13 token: a sensor-supplied name that
// is never device text (C13 §2).
func ValidToken(s string) bool { return tokenForm.MatchString(s) }

// ValidUUID reports whether s is a lowercase UUID, the form of sensor_id,
// run_id and every asset ID C13 names: version 1 to 8 and variant 8, 9, a or
// b, the same form as C1's asset IDs and C2's invocation IDs (D5 on #549).
func ValidUUID(s string) bool { return uuidForm.MatchString(s) }

func (c *checker) token(field, s string) {
	if !ValidToken(s) {
		c.fail(CodeForm, field, "%q is not a token", s)
	}
}

// table checks a class table's name and version, such as "fc-classes/1".
func (c *checker) table(field, s string) {
	if !tableForm.MatchString(s) {
		c.fail(CodeForm, field, "%q is not <table>/<version>", s)
	}
}

func (c *checker) uuid(field, s string) {
	if !ValidUUID(s) {
		c.fail(CodeForm, field, "%q is not a lowercase UUID", s)
	}
}

func (c *checker) sha256(field, s string) {
	if !sha256Form.MatchString(s) {
		c.fail(CodeForm, field, "%q is not a lowercase hex SHA-256", s)
	}
}

// utc parses an RFC 3339 UTC time with a Z suffix and at most nine
// fractional digits, or fails c.
func (c *checker) utc(field, s string) (time.Time, bool) {
	if s == "" {
		c.fail(CodeMissing, field, "required")
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if !utcForm.MatchString(s) || err != nil {
		c.fail(CodeForm, field, "%q is not RFC 3339 UTC with Z", s)
		return time.Time{}, false
	}
	return t, true
}

// seq parses a record's seq: a decimal from 1, with no leading zero, that
// fits a uint64.
func (c *checker) seq(field, s string) uint64 {
	n, err := strconv.ParseUint(s, 10, 64)
	if !decimalForm.MatchString(s) || err != nil {
		c.fail(CodeForm, field, "%q is not a decimal from 1", s)
		return 0
	}
	return n
}

// addr parses an IP address in the canonical form netip.Addr.String gives,
// unmapped and with no zone, as the sensor reads it from the IP header.
func (c *checker) addr(field, s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.String() != s || a.Is4In6() || a.Zone() != "" {
		c.fail(CodeForm, field, "%q is not a canonical IP address", s)
		return netip.Addr{}, false
	}
	return a, true
}

// strictSchema checks a channel record's schema against want, the
// connection's minor. C13 is strict: another minor refuses the record (C13
// §1; C13 0.2 CH-36).
func (c *checker) strictSchema(s, want string) {
	c.minor = 1
	if v, err := version.Parse(want); err == nil && v.Minor >= 2 {
		c.minor, c.need = v.Minor, v.Minor
	}
	if s != want {
		c.fail(CodeSchema, "schema", "%q is not %s", s, want)
	}
}

// channelSchema checks a sensor message's schema: one of the channel
// minors this code knows, read strictly at that minor (CH-36).
func (c *checker) channelSchema(s string) {
	if contains(channelIdentifiers, s) {
		c.strictSchema(s, s)
		return
	}
	c.strictSchema(Identifier08, Identifier08)
	c.fail(CodeSchema, "schema", "%q is not a channel minor this code knows, %v", s, channelIdentifiers)
}

// storedSchema checks a stored record's schema: any 0.x minor, because a
// stored record written by a later node is read forward (contracts/README.md).
func (c *checker) storedSchema(s string) {
	got, err := version.Parse(s)
	if err != nil || !self.Accepts(got) {
		c.fail(CodeSchema, "schema", "%q is not %s or another 0.x minor of it", s, Identifier02)
		return
	}
	c.minor = got.Minor
	c.later = got.Minor > self.Minor
}

// new02 checks a field that C13 0.2 adds (C13 0.2 §11). In a record of a
// minor below 0.2 it must be absent, so a 0.1 record stays as strict as
// the 0.1 reader was (D4-103 ruling 2). In a 0.2 channel record it must be
// present.
func (c *checker) new02(field string, set bool) bool {
	return c.newAt(2, field, set)
}

// new03 checks a field that C13 0.3 adds (C13 0.3 §1.1), as new02 does for
// 0.2: refused below 0.3, required on the 0.3 channel.
func (c *checker) new03(field string, set bool) bool {
	return c.newAt(3, field, set)
}

// new04 checks a key that C13 0.4 adds (C13 0.4 §1.2): refused as decode
// below 0.4 by its presence, whatever its value, and required on the 0.4
// channel.
func (c *checker) new04(field string, set bool) bool {
	return c.newAt(4, field, set)
}

// new05 checks a key that C13 0.5 adds (C13 0.5 §1.2): refused as decode
// below 0.5 by its presence, whatever its value, and required on the 0.5
// channel.
func (c *checker) new05(field string, set bool) bool {
	return c.newAt(5, field, set)
}

// new06 checks a key that C13 0.6 adds (C13 0.6 §1.2): refused as decode
// below 0.6 by its presence, whatever its value, and required on the 0.6
// channel.
func (c *checker) new06(field string, set bool) bool {
	return c.newAt(6, field, set)
}

// new07 checks a key that C13 0.7 adds (C13 0.7 §1.2): refused as decode
// below 0.7 by its presence, whatever its value. Each of 0.7's keys is
// required only where its rule places it, so callers pass true for a
// present key.
func (c *checker) new07(field string, set bool) bool {
	return c.newAt(7, field, set)
}

// new08 checks a key that C13 0.8 adds (C13 0.8 §1.2): refused as decode
// below 0.8 by its presence, whatever its value. Each of 0.8's keys is
// required only where its rule places it, so callers pass true for a
// present key.
func (c *checker) new08(field string, set bool) bool {
	return c.newAt(8, field, set)
}

// newAt checks a field new in the given minor. The field is present when
// set holds (its Go value is not the zero value) or when its key is in the
// decoded document, whatever its value ("", 0, false, null). newAt reports
// whether the field's value is to be checked: present, and not already
// refused as new.
func (c *checker) newAt(minor int, field string, set bool) bool {
	present := set || c.keys[field]
	switch {
	case present && c.minor < minor:
		c.fail(CodeDecode, field, "new in otsec.netobs/0.%d; not in a 0.%d record", minor, c.minor)
		return false
	case !present && c.need >= minor:
		c.fail(CodeMissing, field, "required in an otsec.netobs/0.%d channel record", c.need)
	}
	return present
}

// null refuses a key whose value was null: its pointer field is nil while
// its key is in the document. Such a key is never read as absent.
func (c *checker) null(field string, isNil bool) {
	if isNil && c.keys[field] {
		c.fail(CodeForm, field, "null is not a value")
	}
}

// required refuses, on the 0.2 and 0.3 channels, a key that C13 requires
// and the decoded document leaves out, as missing: its Go zero value is
// never read as the value (D1's ruling on #735). The 0.1 channel and stored
// records read as they did.
func (c *checker) required(field string) {
	if c.need >= 2 && c.keys != nil && !c.keys[field] {
		c.fail(CodeMissing, field, "required")
	}
}

// requireKeys refuses as missing, on the 0.2 and 0.3 channels, every key
// of v's Go type whose tag does not mark it omitempty and that the decoded
// document leaves out, at any depth under a key that is present and not
// null (C13 0.3 §15.1, §15.9's key sweep). An omitempty key is optional
// here, and a rule that requires it names it itself. path is v's path; a
// stored record and the 0.1 channel are not read by it.
func (c *checker) requireKeys(path string, v reflect.Value) {
	if c.need < 2 || c.keys == nil {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			c.requireKeys(path, v.Elem())
		}
	case reflect.Slice:
		for i := range v.Len() {
			if p := fmt.Sprintf("%s[%d]", path, i); !c.nulls[p] {
				c.requireKeys(p, v.Index(i))
			}
		}
	case reflect.Struct:
		t := v.Type()
		for i := range t.NumField() {
			name, opts, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
			if name == "" || name == "-" {
				continue
			}
			p := name
			if path != "" {
				p = path + "." + name
			}
			switch {
			case !c.keys[p] && opts != "omitempty":
				c.fail(CodeMissing, p, "required")
			case c.keys[p] && !c.nulls[p]:
				c.requireKeys(p, v.Field(i))
			}
		}
	}
}

// refuseNulls refuses, as form, every key and list element in c.nulls
// that no check has already refused as form at its path, and puts every
// null refusal ahead of the record's other failures, so that a record
// carrying a null is counted as form (codeOf takes the first code; D6's N1
// on #735). No value on the 0.2 or 0.3
// channel is null (C13 0.2 CH-5, C13 0.3 §1.1; D1's ruling on #732): an
// optional field is shown absent by leaving its key out, and a list is [].
// One rule covers every path, a field added later included.
func (c *checker) refuseNulls() {
	refused := map[string]bool{}
	for _, err := range c.errs {
		if e, ok := err.(*Error); ok && e.Code == CodeForm {
			refused[e.Field] = true
		}
	}
	var first, rest []error
	for _, err := range c.errs {
		if e, ok := err.(*Error); ok && e.Code == CodeForm && c.nulls[e.Field] {
			first = append(first, err)
		} else {
			rest = append(rest, err)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(c.nulls)) {
		if !refused[p] {
			first = append(first, &Error{Code: CodeForm, Field: p, Detail: "null is not a value"})
		}
	}
	c.errs = append(first, rest...)
}

// firstNull refuses, as form at its path, the first key or list element of
// a sensor-hello or tick whose value is null, in sorted order: the
// connection then closes as hello or tick (D3's B1 on #735). It is the
// rule refuseNulls applies to a record, for the two messages that have no
// checker.
func firstNull(b []byte) error {
	_, nulls := docPaths(b)
	if len(nulls) == 0 {
		return nil
	}
	p := slices.Sorted(maps.Keys(nulls))[0]
	return &Error{Code: CodeForm, Field: p, Detail: "null is not a value"}
}

// keyPaths lists every key of a JSON document by its path in the checker's
// field form ("coverage.settings.prp_window_ms", "windows[0].coverage").
// It is called only on a document strictjson has read, so no key repeats.
func keyPaths(b []byte) map[string]bool {
	keys, _ := docPaths(b)
	return keys
}

// docPaths is keyPaths, and also the paths of the keys and list elements
// whose value is null. A null decodes into a plain count as 0, so only
// this set tells the two apart.
func docPaths(b []byte) (keys, nulls map[string]bool) {
	var doc any
	if json.Unmarshal(b, &doc) != nil {
		return nil, nil
	}
	out, nulls := map[string]bool{}, map[string]bool{}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				p := k
				if path != "" {
					p = path + "." + k
				}
				out[p] = true
				if e == nil {
					nulls[p] = true
				}
				walk(p, e)
			}
		case []any:
			for i, e := range x {
				p := fmt.Sprintf("%s[%d]", path, i)
				if e == nil {
					nulls[p] = true
				}
				walk(p, e)
			}
		}
	}
	walk("", doc)
	return out, nulls
}

// decimal parses a C13 0.2 number written "decimal from 1" (from1) or
// "decimal from 0": no leading zero, at most 2^64 - 1 (CH-5).
func (c *checker) decimal(field, s string, from1 bool) uint64 {
	n, err := strconv.ParseUint(s, 10, 64)
	switch {
	case err != nil || strconv.FormatUint(n, 10) != s:
		c.fail(CodeForm, field, "%q is not a decimal", s)
	case from1 && n == 0:
		c.fail(CodeForm, field, "%q is not a decimal from 1", s)
	}
	return n
}

func contains[T comparable](list []T, v T) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
