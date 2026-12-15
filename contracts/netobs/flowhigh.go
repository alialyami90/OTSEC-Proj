package netobs

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"otsec.local/otsec/contracts/internal/strictjson"
)

// HalfFlowHigh is the half of the node's flow-high table, the high-water
// marks of CH-85 (5): its own record, apart from the detector's, so that
// the detector's record and its bound do not change (D1's ruling 7722949432
// on #941). Its document's half is flowhigh, so that the detector's reader
// and the learner's skip it. The store series that holds it is a C5 minor
// (C13 0.8 CH-85 (5), brief P4-4-C5-FLOWHIGH); this file is the record's
// type only and writes nothing.
const HalfFlowHigh = "flowhigh"

// MaxFlowHigh bounds the table's entries (CH-85 (5)). At the bound the entry
// judged longest ago is evicted, which the node counts and alarms.
const MaxFlowHigh = 1024

// MaxFlowHighBytes bounds one entry as encoded, with its comma: the worst
// entry for the key names below is 407 octets (TestWorstFlowHighFits), and
// 41 octets are room that a later key name would need. No later key joins
// under 0.8 (C13 0.8 §1.2).
const MaxFlowHighBytes = 448

// MaxFlowHighCheckpointBytes bounds the record: its entries at their
// bound, and an envelope of 1 KiB (CH-85 (5)). It is 459,776, 30.5% of the
// configuration record cap less headroom, with its own tenth rule beside
// the detector's (TestFlowHighBounds).
const MaxFlowHighCheckpointBytes = MaxFlowHigh*MaxFlowHighBytes + 1<<10

// FlowHighCheckpoint is the node's flow-high table as the checkpoint
// stores it (CH-85 (5)): the high-water mark of the four counts the node
// has judged, for each (run, five-tuple, start). Through is the detector's
// cursor position the table was cut at, and NextOrder the next judging
// order number: an entry's Order says when it was judged, so that the
// entry judged longest ago is the lowest, and no clock is read. The
// entries are in judging order, lowest first, each Order below NextOrder.
type FlowHighCheckpoint struct {
	Schema    string          `json:"schema"`
	Half      string          `json:"half"`
	SensorID  string          `json:"sensor_id"`
	Through   uint64          `json:"through"`
	NextOrder int64           `json:"next_order"`
	Entries   []FlowHighEntry `json:"entries"`
}

// FlowHighEntry is one connection's mark: its run, its five-tuple (Src and
// Dst with their ports, the protocol being TCP, since the rule is TCP-only),
// the connection's start, the four counts judged so far, and the judging
// order number. The key names are fixed by C13 0.8 CH-85 (5).
type FlowHighEntry struct {
	RunID              string `json:"run_id"`
	Src                string `json:"src"`
	Dst                string `json:"dst"`
	SrcPort            int    `json:"src_port"`
	DstPort            int    `json:"dst_port"`
	FirstUTC           string `json:"first_utc"`
	RexmitInconsistent int64  `json:"rexmit_inconsistent"`
	ReuseOldSpace      int64  `json:"reuse_old_space"`
	TunnelChanged      int64  `json:"tunnel_changed"`
	CopyConflicts      int64  `json:"copy_conflicts"`
	Order              int64  `json:"order"`
}

// Validate checks the record: its schema, which is CheckpointIdentifier (the
// table is new in 0.8, so no earlier checkpoint holds it), its half and
// sensor, at most MaxFlowHigh entries, and each entry in its form with its order rising and below NextOrder, and no
// two entries for one (run, five-tuple, start). The five-tuple is unordered:
// the same pair of endpoints in either order is one key.
func (k *FlowHighCheckpoint) Validate() error {
	c, own := checkpointChecker(k.Schema)
	if own < 8 {
		c.fail(CodeSchema, "schema", "%q is not %s: the flow-high table is new in 0.8", k.Schema, CheckpointIdentifier)
	}
	if k.Half != HalfFlowHigh {
		c.fail(CodeForm, "half", "%q is not %s", k.Half, HalfFlowHigh)
	}
	c.uuid("sensor_id", k.SensorID)
	if k.NextOrder < 0 {
		c.fail(CodeRange, "next_order", "%d not in [0, 2^63 - 1]", k.NextOrder)
	}
	if len(k.Entries) > MaxFlowHigh {
		c.fail(CodeRange, "entries", "%d entries, above %d", len(k.Entries), MaxFlowHigh)
	}
	seen := map[string]bool{}
	for i := range k.Entries {
		e := &k.Entries[i]
		f := fmt.Sprintf("entries[%d]", i)
		c.uuid(f+".run_id", e.RunID)
		a, ok1 := c.addr(f+".src", e.Src)
		b, ok2 := c.addr(f+".dst", e.Dst)
		for _, p := range []struct {
			name string
			v    int
		}{{"src_port", e.SrcPort}, {"dst_port", e.DstPort}} {
			if p.v < 0 || p.v > 65535 {
				c.fail(CodeRange, f+"."+p.name, "%d not in [0, 65535]", p.v)
			}
		}
		t, ok3 := c.utc(f+".first_utc", e.FirstUTC)
		for _, x := range []struct {
			name string
			v    int64
		}{{"rexmit_inconsistent", e.RexmitInconsistent}, {"reuse_old_space", e.ReuseOldSpace}, {"tunnel_changed", e.TunnelChanged}, {"copy_conflicts", e.CopyConflicts}} {
			if x.v < 0 {
				c.fail(CodeRange, f+"."+x.name, "%d not in [0, 2^63 - 1]", x.v)
			}
		}
		switch {
		case e.Order < 0 || e.Order >= k.NextOrder:
			c.fail(CodeRange, f+".order", "%d not in [0, next_order %d)", e.Order, k.NextOrder)
		case i > 0 && k.Entries[i-1].Order >= e.Order:
			c.fail(CodeOrder, f+".order", "judging order rising, one number for each entry")
		}
		if ok1 && ok2 && ok3 {
			key := flowHighKey(e, a, b, t.UnixNano())
			if seen[key] {
				c.fail(CodeConflict, f, "a second entry for one (run, five-tuple, start)")
			}
			seen[key] = true
		}
	}
	return c.err()
}

// flowHighKey names an entry's (run, five-tuple, start), the five-tuple
// unordered.
func flowHighKey(e *FlowHighEntry, a, b netip.Addr, startNS int64) string {
	x, y := fmt.Sprintf("%s|%d", a, e.SrcPort), fmt.Sprintf("%s|%d", b, e.DstPort)
	if y < x {
		x, y = y, x
	}
	return fmt.Sprintf("%s|%s|%s|%d", e.RunID, x, y, startNS)
}

// Encode validates k and encodes it, an empty table with "entries":[]. It
// refuses a record above MaxFlowHighCheckpointBytes.
func (k *FlowHighCheckpoint) Encode() ([]byte, error) {
	if err := k.Validate(); err != nil {
		return nil, err
	}
	e := *k
	if e.Entries == nil {
		e.Entries = []FlowHighEntry{}
	}
	out, err := json.Marshal(&e)
	if err != nil {
		return nil, err
	}
	if len(out) > MaxFlowHighCheckpointBytes {
		return nil, &Error{Code: CodeRange, Field: "checkpoint", Detail: fmt.Sprintf("%d bytes, above %d", len(out), MaxFlowHighCheckpointBytes)}
	}
	return out, nil
}

// DecodeFlowHighCheckpoint decodes a flow-high record strictly and
// validates it. A key through, next_order or entries that the record
// leaves out is refused as missing, and any null as form: an absent through
// would read as 0, the side on which the node uses the table, and an
// absent or null entries as an empty table (D5's N1, D3's N3 on #952).
func DecodeFlowHighCheckpoint(b []byte) (*FlowHighCheckpoint, error) {
	if len(b) > MaxFlowHighCheckpointBytes {
		return nil, &Error{Code: CodeRange, Field: "checkpoint", Detail: fmt.Sprintf("%d bytes, above %d", len(b), MaxFlowHighCheckpointBytes)}
	}
	var k FlowHighCheckpoint
	if err := strictjson.Decode(b, &k); err != nil {
		return nil, &Error{Code: CodeDecode, Field: "checkpoint", Detail: err.Error()}
	}
	keys, nulls := docPaths(b)
	var errs []error
	for _, name := range []string{"through", "next_order", "entries"} {
		if !keys[name] {
			errs = append(errs, &Error{Code: CodeMissing, Field: name, Detail: "required"})
		}
	}
	for _, path := range slices.Sorted(maps.Keys(nulls)) {
		errs = append(errs, &Error{Code: CodeForm, Field: path, Detail: "null is not a value"})
	}
	if err := k.Validate(); err != nil {
		errs = append(errs, err)
	}
	return &k, errors.Join(errs...)
}
