package netobs

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// G4's checkpoint minor, otsec.netcheckpoint/0.4 (issue #864: D4's
// 7298489019 as amended by 7298548302, approved by D1 in 7300420838), and
// the read of node.would_tie (C13 0.4 CH-60 §1.2 and §4.2). Constructed
// fixtures, desk only.

func g4Asset(i int) string { return fmt.Sprintf("00000000-0000-4000-8000-%012d", i) }

// g4Window is an aggregated own-session-unseen window under key, holding
// held assets of total, with hits hits.
func g4Window(key string, held int, total, hits int64) DetectorWindow {
	w := DetectorWindow{Rule: RuleOwnSessionUnseen, AssetID: key, KeyText: "own-session-unseen for " + key,
		BaselineValue: "each connected session of the node's own is seen", Observation: "connected session not seen",
		AtUTC: "2026-11-07T10:04:00.000001Z", WindowStartUTC: "2026-11-07T10:00:00.000001Z", Hits: hits,
		Sources: []string{}, Related: []uint64{}, Cites: []Cite{}, Coverage: fxCoverage(), AssetsTotal: total}
	for i := range held {
		w.Assets = append(w.Assets, g4Asset(i+1))
	}
	return w
}

// fxCheckpoint04 is fxDetectorCheckpoint with an aggregated window of 32
// held and assets_total 50 under clock-skew, one of 9 held under
// hold-timeout, and a pending session under cause.
func fxCheckpoint04(cause string) *DetectorCheckpoint {
	k := fxDetectorCheckpoint()
	k.Windows = append(k.Windows, g4Window(AggregateClockSkew, 32, 50, 60), g4Window(AggregateHoldTimeout, 9, 9, 9))
	slices.SortFunc(k.Windows, func(a, b DetectorWindow) int {
		if c := strings.Compare(string(a.Rule), string(b.Rule)); c != 0 {
			return c
		}
		return strings.Compare(a.AssetID, b.AssetID)
	})
	k.Sessions[0].Cause = cause
	return k
}

// windowAt is the index of k's window under key.
func windowAt(k *DetectorCheckpoint, key string) int {
	return slices.IndexFunc(k.Windows, func(w DetectorWindow) bool { return w.AssetID == key })
}

// docEdit decodes the document b into a map, applies edit and encodes it
// again, so a test can set a key to a value no Go value gives ("", 0, [],
// null) or leave one out.
func docEdit(t *testing.T, b []byte, edit func(doc map[string]any)) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	return mustJSON(t, doc)
}

func docWindow(doc map[string]any, i int) map[string]any {
	return doc["windows"].([]any)[i].(map[string]any)
}

func docSession(doc map[string]any, i int) map[string]any {
	return doc["sessions"].([]any)[i].(map[string]any)
}

// G4 §3's rows, each with its code, null included, and the valid
// checkpoints that round-trip: an aggregated window holding 32 with
// assets_total 50, one holding 9 with 9, and a pending session under each
// cause. Control: a checker that judges cause by its Go value accepts "".
func TestDetectorCheckpoint04Fields(t *testing.T) {
	for _, cause := range append([]string{""}, AggregateKeys...) {
		k := fxCheckpoint04(cause)
		b, err := k.Encode()
		if err != nil {
			t.Fatalf("cause %q: %v", cause, err)
		}
		back, err := DecodeDetectorCheckpoint(b)
		if err != nil {
			t.Fatalf("cause %q: %v", cause, err)
		}
		if again, _ := back.Encode(); !bytes.Equal(again, b) || back.Sessions[0].Cause != cause {
			t.Fatalf("cause %q: round trip\n%s\n%s", cause, b, again)
		}
		if cause == "" && bytes.Contains(b, []byte(`"cause"`)) {
			t.Fatalf("a session with no cause writes the key: %s", b)
		}
		w := back.Windows[windowAt(back, AggregateClockSkew)]
		a := w.Alert(back, []Param{{Name: "tie_grace_s", Value: "30"}})
		if err := a.Validate(); err != nil || len(a.Assets) != MaxAggregateAssets || a.AssetsTotal != 50 || a.Schema != Identifier02 {
			t.Fatalf("the window's alert: %v, %d assets, total %d, %s", err, len(a.Assets), a.AssetsTotal, a.Schema)
		}
	}
	// A window under an asset's own key writes neither key.
	if b, _ := fxDetectorCheckpoint().Encode(); bytes.Contains(b, []byte(`"assets"`)) || bytes.Contains(b, []byte(`"assets_total"`)) {
		t.Fatalf("an asset's window writes the aggregate keys: %s", b)
	}

	skew := func(k *DetectorCheckpoint) *DetectorWindow { return &k.Windows[windowAt(k, AggregateClockSkew)] }
	hold := func(k *DetectorCheckpoint) *DetectorWindow { return &k.Windows[windowAt(k, AggregateHoldTimeout)] }
	own := func(k *DetectorCheckpoint) *DetectorWindow { return &k.Windows[windowAt(k, fxAsset)] }
	values := []struct {
		name  string
		code  Code
		field string
		mut   func(k *DetectorCheckpoint)
	}{
		{"an aggregate window with no assets", CodeConflict, ".assets", func(k *DetectorCheckpoint) { skew(k).Assets, skew(k).AssetsTotal = nil, 0 }},
		{"assets under an asset's key", CodeConflict, ".assets", func(k *DetectorCheckpoint) { own(k).Assets, own(k).AssetsTotal = []string{fxAsset}, 1 }},
		{"assets_total alone under an asset's key", CodeConflict, ".assets", func(k *DetectorCheckpoint) { own(k).AssetsTotal = 1 }},
		{"33 assets", CodeRange, ".assets", func(k *DetectorCheckpoint) {
			skew(k).Assets = append(skew(k).Assets, g4Asset(99))
		}},
		{"an asset that is not a UUID", CodeForm, ".assets[3]", func(k *DetectorCheckpoint) { hold(k).Assets[3] = "relay-1" }},
		{"an asset repeated", CodeOrder, ".assets", func(k *DetectorCheckpoint) { hold(k).Assets[8] = hold(k).Assets[0] }},
		{"assets_total below the held", CodeConflict, ".assets_total", func(k *DetectorCheckpoint) { skew(k).AssetsTotal = 31 }},
		{"assets_total above hits", CodeConflict, ".assets_total", func(k *DetectorCheckpoint) { skew(k).AssetsTotal = 61 }},
		{"9 held, assets_total 50", CodeConflict, ".assets_total", func(k *DetectorCheckpoint) { hold(k).AssetsTotal, hold(k).Hits = 50, 60 }},
		{"9 held, assets_total 10", CodeConflict, ".assets_total", func(k *DetectorCheckpoint) { hold(k).AssetsTotal, hold(k).Hits = 10, 60 }},
		{"a cause outside the keys", CodeForm, "sessions[0].cause", func(k *DetectorCheckpoint) { k.Sessions[0].Cause = "flood" }},
		{"cause asset-unresolved", CodeForm, "sessions[0].cause", func(k *DetectorCheckpoint) { k.Sessions[0].Cause = AssetUnresolved }},
	}
	for _, tc := range values {
		k := fxCheckpoint04(AggregateHoldTimeout)
		tc.mut(k)
		if err := k.Validate(); !refusedAt(err, tc.code, tc.field) {
			t.Errorf("%s: %v, want %s at %s", tc.name, err, tc.code, tc.field)
		}
	}
	// The valid twins at the boundaries: 32 held and assets_total equal to
	// hits; 31 held and exact.
	for name, mut := range map[string]func(k *DetectorCheckpoint){
		"32 held, assets_total = hits": func(k *DetectorCheckpoint) { skew(k).AssetsTotal = 60 },
		"32 held, assets_total 32":     func(k *DetectorCheckpoint) { skew(k).AssetsTotal = 32 },
		"31 held, exact":               func(k *DetectorCheckpoint) { skew(k).Assets, skew(k).AssetsTotal = skew(k).Assets[:31], 31 },
	} {
		k := fxCheckpoint04(AggregateHoldTimeout)
		mut(k)
		if err := k.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// In the document: "", [], null, and a key left out.
	good, err := fxCheckpoint04(AggregateHoldTimeout).Encode()
	if err != nil {
		t.Fatal(err)
	}
	ws, ss := windowAt(fxCheckpoint04(""), AggregateClockSkew), 0
	wo := windowAt(fxCheckpoint04(""), fxAsset)
	docs := []struct {
		name  string
		code  Code
		field string
		edit  func(doc map[string]any)
	}{
		{"cause \"\"", CodeForm, "sessions[0].cause", func(d map[string]any) { docSession(d, ss)["cause"] = "" }},
		{"cause null", CodeForm, "sessions[0].cause", func(d map[string]any) { docSession(d, ss)["cause"] = nil }},
		{"assets null", CodeForm, fmt.Sprintf("windows[%d].assets", ws), func(d map[string]any) { docWindow(d, ws)["assets"] = nil }},
		{"assets_total null", CodeForm, fmt.Sprintf("windows[%d].assets_total", ws), func(d map[string]any) { docWindow(d, ws)["assets_total"] = nil }},
		{"assets [] under an aggregate key", CodeConflict, fmt.Sprintf("windows[%d].assets", ws), func(d map[string]any) { docWindow(d, ws)["assets"] = []any{} }},
		{"assets left out under an aggregate key", CodeConflict, fmt.Sprintf("windows[%d].assets", ws), func(d map[string]any) { delete(docWindow(d, ws), "assets") }},
		{"assets [] under an asset's key", CodeConflict, fmt.Sprintf("windows[%d].assets", wo), func(d map[string]any) { docWindow(d, wo)["assets"] = []any{} }},
		{"assets_total 0 under an asset's key", CodeConflict, fmt.Sprintf("windows[%d].assets", wo), func(d map[string]any) { docWindow(d, wo)["assets_total"] = 0 }},
	}
	for _, tc := range docs {
		_, err := DecodeDetectorCheckpoint(docEdit(t, good, tc.edit))
		if !refusedAt(err, tc.code, tc.field) {
			t.Errorf("%s: %v, want %s at %s", tc.name, err, tc.code, tc.field)
		}
	}
}

// G4 §2 and C13 0.4 §1.2's newAt rule for the checkpoint: each of the
// three keys, with a real value, a zero value of each JSON type ("", 0,
// []) and null, is refused as decode in a 0.1, 0.2 and 0.3 checkpoint, by
// its key's presence. The same checkpoint without the keys reads at each
// minor. Control: a key check by Go value, which accepts every zero value.
func TestCheckpoint04KeysRefusedBelow04(t *testing.T) {
	for _, schema := range []string{CheckpointIdentifier01, CheckpointIdentifier02, CheckpointIdentifier03} {
		k := fxDetectorCheckpoint()
		k.Schema = schema
		base, err := k.Encode()
		if err != nil {
			t.Fatalf("%s: %v", schema, err)
		}
		if _, err := DecodeDetectorCheckpoint(base); err != nil {
			t.Fatalf("%s without the keys: %v", schema, err)
		}
		for _, key := range []struct {
			name, at string
			real     any
		}{{"assets", "window", []any{fxAsset}}, {"assets_total", "window", 1}, {"cause", "session", AggregateClockSkew}} {
			for _, v := range []any{key.real, "", 0, []any{}, nil} {
				doc := docEdit(t, base, func(d map[string]any) {
					if key.at == "window" {
						docWindow(d, 0)[key.name] = v
					} else {
						docSession(d, 0)[key.name] = v
					}
				})
				if _, err := DecodeDetectorCheckpoint(doc); !hasCode(err, CodeDecode) {
					t.Errorf("%s with %s %#v: %v, want decode", schema, key.name, v, err)
				}
			}
		}
	}
}

// G4's N3: an assets list of about 1 MB is refused as range with one
// error: the length is judged first, and no entry past it. Control: a scan
// of every entry first, which reports one error for each of them.
func TestCheckpoint04AssetsOversize(t *testing.T) {
	good, err := fxCheckpoint04("").Encode()
	if err != nil {
		t.Fatal(err)
	}
	ws := windowAt(fxCheckpoint04(""), AggregateClockSkew)
	big := make([]any, 250_000)
	for i := range big {
		big[i] = "x"
	}
	doc := docEdit(t, good, func(d map[string]any) { docWindow(d, ws)["assets"] = big })
	if len(doc) < 1_000_000 || len(doc) > MaxDetectorCheckpointBytes {
		t.Fatalf("the document is %d bytes, not about 1 MB under the checkpoint's bound", len(doc))
	}
	_, err = DecodeDetectorCheckpoint(doc)
	if got := Codes(err); len(got) != 1 || !refusedAt(err, CodeRange, fmt.Sprintf("windows[%d].assets", ws)) {
		t.Fatalf("%d errors %v, want one range: %.300v", len(got), got, err)
	}
}

// fxWouldTie is a stored observation as the node writes it with
// node.would_tie: an untied flow start, marked skewed or backlog for
// value.
func fxWouldTie(value string) *Observation {
	o := fxStored()
	o.Schema, o.MadeUTC = Identifier03, o.FirstUTC
	o.Kind, o.Function, o.FirstSight, o.Flow = KindFlow, nil, false, &Flow{Phase: "start", Packets: 3, Bytes: 222}
	o.Node.StoredCapture, o.Node.FunctionClass, o.Node.FunctionTable = "", "", ""
	o.Node.WouldTie = value
	switch value {
	case AggregateClockSkew:
		o.Node.Skewed = true
	case AggregateRecordsLate:
		o.Node.Backlog = true
	}
	return o
}

// C13 0.4 §1.2 (Q-1's would_tie leg): node.would_tie in a stored record of
// 0.1, 0.2 or 0.3 is refused as decode by its key's presence, with a real
// value, "", 0, [] and null. The record without it is read. Control: a key
// check by Go value, which accepts "" and null.
func TestWouldTieRefusedBelow04(t *testing.T) {
	o := fxWouldTie("")
	o.Node.Skewed = true
	base := mustJSON(t, o)
	if _, err := DecodeStored(base); err != nil {
		t.Fatalf("without the key: %v", err)
	}
	for _, schema := range []string{Identifier, Identifier02, Identifier03} {
		at := func(d map[string]any) {
			d["schema"] = schema
			if schema == Identifier {
				delete(d, "made_utc")
				delete(d["node"].(map[string]any), "skewed")
			}
		}
		if _, err := DecodeStored(docEdit(t, base, at)); err != nil {
			t.Fatalf("%s without the key: %v", schema, err)
		}
		for _, v := range []any{AggregateClockSkew, AggregateRecordsLate, "", 0, []any{}, nil} {
			doc := docEdit(t, base, func(d map[string]any) {
				at(d)
				d["node"].(map[string]any)["would_tie"] = v
			})
			_, err := DecodeStored(doc)
			ok := hasCode(err, CodeDecode)
			if _, str := v.(string); str || v == nil {
				ok = refusedAt(err, CodeDecode, "node.would_tie") // the key's own refusal, not a type error
			}
			if !ok {
				t.Errorf("%s with would_tie %#v: %v, want decode", schema, v, err)
			}
		}
	}
}

// C13 0.4 §4.2 (Q-3), judged as a 0.4 record would be: only on an untied
// flow start; clock-skew with node.skewed and without node.backlog;
// sensor-records-late with node.backlog; hold-timeout, "" (a key present
// with no value) and any other value refused as form. The two valid twins
// pass. Controls: a checker that accepts hold-timeout; one that judges
// would_tie by its Go value, which accepts "".
func TestWouldTieValidity(t *testing.T) {
	judge := func(o *Observation, keys map[string]bool) error {
		c := &checker{minor: 4, keys: keys}
		o.checkNode(c)
		return c.err()
	}
	for _, v := range []string{AggregateClockSkew, AggregateRecordsLate} {
		if err := judge(fxWouldTie(v), nil); err != nil {
			t.Errorf("valid %s: %v", v, err)
		}
	}
	cases := []struct {
		name string
		code Code
		o    func() *Observation
		keys map[string]bool
	}{
		{"on a flow end", CodeConflict, func() *Observation {
			o := fxWouldTie(AggregateClockSkew)
			o.Flow = &Flow{Phase: "end", End: "fin", Packets: 9, Bytes: 900}
			return o
		}, nil},
		{"on a service", CodeConflict, func() *Observation {
			o := fxWouldTie(AggregateClockSkew)
			o.Kind, o.Flow, o.Service = KindService, nil, &Service{Basis: "content"}
			return o
		}, nil},
		{"on a tied flow", CodeConflict, func() *Observation {
			o := fxWouldTie(AggregateClockSkew)
			o.Node.PlatformSession = &PlatformSession{InvocationID: fxInv(1), Tie: "connection"}
			return o
		}, nil},
		{"clock-skew without skewed", CodeConflict, func() *Observation {
			o := fxWouldTie(AggregateClockSkew)
			o.Node.Skewed = false
			return o
		}, nil},
		{"clock-skew with backlog", CodeConflict, func() *Observation {
			o := fxWouldTie(AggregateClockSkew)
			o.Node.Backlog = true
			return o
		}, nil},
		{"sensor-records-late without backlog", CodeConflict, func() *Observation {
			o := fxWouldTie(AggregateRecordsLate)
			o.Node.Backlog, o.Node.Skewed = false, true
			return o
		}, nil},
		{"hold-timeout", CodeForm, func() *Observation { return fxWouldTie(AggregateHoldTimeout) }, nil},
		{"asset-unresolved", CodeForm, func() *Observation { return fxWouldTie(AssetUnresolved) }, nil},
		{"\"\" or null, the key present", CodeForm, func() *Observation { return fxWouldTie("") }, map[string]bool{"node.would_tie": true}},
	}
	for _, tc := range cases {
		if err := judge(tc.o(), tc.keys); !refusedAt(err, tc.code, "node.would_tie") {
			t.Errorf("%s: %v, want %s", tc.name, err, tc.code)
		}
	}
}
