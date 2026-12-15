package node

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
)

// C5 0.10 in the node (docs/phase4/D5-c5-0.10.md section 7, tests 7 to 9):
// ConfigDocuments tells the detector's checkpoint from the flow-high table
// by the half, and returns a series only after the half's own decoder has
// accepted the document. The code adds no writer: nothing on this build
// writes the table. Evidence class: simulated (the real store, a loopback
// sensor channel); the documents are this build's own, edited by hand.

var (
	wantDetector = c5.DocumentInfo{Kind: c5.DocumentWorkingState, Series: c5.SeriesNetCheckpointDetector}
	wantFlowHigh = c5.DocumentInfo{Kind: c5.DocumentWorkingState, Series: c5.SeriesNetCheckpointFlowHigh}
)

// flowHighTable is a valid table of n entries, each a different connection,
// judged in order.
func flowHighTable(n int) *netobs.FlowHighCheckpoint {
	k := &netobs.FlowHighCheckpoint{Schema: netobs.CheckpointIdentifier, Half: netobs.HalfFlowHigh, SensorID: sensorID, Through: 7, NextOrder: int64(n)}
	for i := range n {
		k.Entries = append(k.Entries, netobs.FlowHighEntry{RunID: sensorID, Src: fmt.Sprintf("2001:db8::%x", 0x1000+i), Dst: "192.0.2.20",
			SrcPort: 40000, DstPort: 20000, FirstUTC: "2026-11-07T10:00:00.000001Z", Order: int64(i)})
	}
	return k
}

func flowHighBytes(t *testing.T, n int) []byte {
	t.Helper()
	b, err := flowHighTable(n).Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// halfKey matches the half member, with its comma.
var halfKey = regexp.MustCompile(`"half":"[^"]*",`)

// edit returns doc with its first from replaced by to, and fails the test
// when from is not there, so an edit never passes by changing nothing.
func edit(t *testing.T, doc []byte, from, to string) []byte {
	t.Helper()
	if !bytes.Contains(doc, []byte(from)) {
		t.Fatalf("%s is not in the document", from)
	}
	return bytes.Replace(doc, []byte(from), []byte(to), 1)
}

// Test 7. ConfigDocuments classifies a flow-high table as working state in
// its series and a detector checkpoint in the detector's; each is refused
// with a capture; a table over 1,024 entries is refused, and so is an entry
// with a field out of range; a document of one half is never classified
// into the other's series, whatever its head says: the half twice in both
// orders, in another case, absent, empty, learner or unknown, null or not a
// string, and a body under the other half's name. A refusal returns no
// series.
func TestConfigDocumentsHalvesV10(t *testing.T) {
	c, dir := holdConfig(t)
	_, det := ownCheckpoint(t, c, dir)
	tab := flowHighBytes(t, 3)

	for _, c := range []struct {
		name string
		doc  []byte
		want c5.DocumentInfo
	}{
		{"a detector checkpoint", det, wantDetector},
		{"a flow-high table", tab, wantFlowHigh},
		{"an empty table", flowHighBytes(t, 0), wantFlowHigh},
		{"a table of MaxFlowHigh entries", flowHighBytes(t, netobs.MaxFlowHigh), wantFlowHigh},
	} {
		if got, err := ConfigDocuments(c.doc, nil); err != nil || got != c.want {
			t.Errorf("%s: %+v, %v, want %+v", c.name, got, err, c.want)
		}
		if got, err := ConfigDocuments(c.doc, &c5.Capture{}); err == nil || got != (c5.DocumentInfo{}) {
			t.Errorf("%s with a capture: %+v, %v, want a refusal", c.name, got, err)
		}
	}

	var refused []struct {
		name string
		doc  []byte
	}
	refuse := func(name string, doc []byte) {
		refused = append(refused, struct {
			name string
			doc  []byte
		}{name, doc})
	}
	over, err := json.Marshal(flowHighTable(netobs.MaxFlowHigh + 1))
	if err != nil {
		t.Fatal(err)
	}
	refuse("a table over MaxFlowHigh entries", over)
	// The field cases are built from each field's form and never from
	// padding, which would test the length cap and not the field.
	badAddr, badPort := flowHighTable(2), flowHighTable(2)
	badAddr.Entries[1].Src = strings.Repeat("a", 40)
	badPort.Entries[1].SrcPort = 100000
	for name, k := range map[string]*netobs.FlowHighCheckpoint{"an entry with a 40-octet address": badAddr, "an entry with a six-digit port": badPort} {
		b, err := json.Marshal(k)
		if err != nil {
			t.Fatal(err)
		}
		refuse(name, b)
	}
	for _, d := range []struct {
		name  string
		doc   []byte
		half  string // the half the document carries
		other string
	}{{"table", tab, netobs.HalfFlowHigh, netobs.HalfDetector}, {"detector checkpoint", det, netobs.HalfDetector, netobs.HalfFlowHigh}} {
		member := `"half":"` + d.half + `"`
		refuse("a "+d.name+" with its half twice, its own then the other's", edit(t, d.doc, member, member+`,"half":"`+d.other+`"`))
		refuse("a "+d.name+" with its half twice, the other's then its own", edit(t, d.doc, member, `"half":"`+d.other+`",`+member))
		refuse("a "+d.name+" with the key Half", edit(t, d.doc, `"half":`, `"Half":`))
		refuse("a "+d.name+" with the key HALF", edit(t, d.doc, `"half":`, `"HALF":`))
		refuse("a "+d.name+" with no half", halfKey.ReplaceAll(d.doc, nil))
		for _, v := range []string{`""`, `"learner"`, `"unknown"`, `"Detector"`, `"FlowHigh"`, `"detector "`, `null`, `5`, `["flowhigh"]`, `{}`} {
			refuse("a "+d.name+" with half "+v, edit(t, d.doc, member, `"half":`+v))
		}
		refuse("a "+d.name+" under the other half's name", edit(t, d.doc, member, `"half":"`+d.other+`"`))
	}
	if len(halfKey.ReplaceAll(tab, nil)) >= len(tab) || len(halfKey.ReplaceAll(det, nil)) >= len(det) {
		t.Fatal("the half's removal changed nothing")
	}
	for _, c := range refused {
		if got, err := ConfigDocuments(c.doc, nil); err == nil || got != (c5.DocumentInfo{}) {
			t.Errorf("%s: %+v, %v, want a refusal with no series", c.name, got, err)
		}
	}
}

// padded is doc followed by spaces, so that it is n octets long. A trailing
// space is whitespace after the first value, which the strict reader
// accepts, so the length cap is the only thing that refuses it.
func padded(t *testing.T, doc []byte, n int) []byte {
	t.Helper()
	if len(doc) > n {
		t.Fatalf("a document of %d octets is over %d", len(doc), n)
	}
	return append(bytes.Clone(doc), bytes.Repeat([]byte(" "), n-len(doc))...)
}

// Tests 7 and 9. The table's own cap is below the configuration class's
// record cap as the node's layout sets it, so a valid table always fits the
// store; a table of exactly the cap is accepted, and one of one octet more
// is refused by the validator.
func TestFlowHighFitsTheClassV10(t *testing.T) {
	c, _ := holdConfig(t)
	l, err := c.Layout()
	if err != nil {
		t.Fatal(err)
	}
	stream, found := NetBaselineStream(sensorID), false
	for _, d := range l.Databases {
		if !holdsStream(d, stream) {
			continue
		}
		for _, q := range d.Quotas {
			if q.Class != c5.ClassConfiguration {
				continue
			}
			found = true
			if q.MaxRecordBytes != ConfigRecordBytes || netobs.MaxFlowHighCheckpointBytes >= q.MaxRecordBytes {
				t.Errorf("record cap %d (ConfigRecordBytes %d), table cap %d: the table does not fit", q.MaxRecordBytes, ConfigRecordBytes, netobs.MaxFlowHighCheckpointBytes)
			}
			if q.MaxRecordBytes-netobs.MaxFlowHighCheckpointBytes != 1113088 {
				t.Errorf("room to spare %d, the proposal says 1,113,088", q.MaxRecordBytes-netobs.MaxFlowHighCheckpointBytes)
			}
		}
	}
	if !found {
		t.Fatalf("no configuration quota holds %s", stream)
	}
	tab := flowHighBytes(t, 3)
	if got, err := ConfigDocuments(padded(t, tab, netobs.MaxFlowHighCheckpointBytes), nil); err != nil || got != wantFlowHigh {
		t.Errorf("a table of exactly %d octets: %+v, %v", netobs.MaxFlowHighCheckpointBytes, got, err)
	}
	if got, err := ConfigDocuments(padded(t, tab, netobs.MaxFlowHighCheckpointBytes+1), nil); err == nil || got != (c5.DocumentInfo{}) {
		t.Errorf("a table of %d octets: %+v, %v, want a refusal", netobs.MaxFlowHighCheckpointBytes+1, got, err)
	}
}

// holdsStream reports whether database d has stream s.
func holdsStream(d c5.Database, s c5.StreamID) bool {
	for _, x := range d.Streams {
		if x.ID == s {
			return true
		}
	}
	return false
}

// Test 8. The readers of the detector's records pass a flow-high table
// over, though its schema is the detector's and it sits after the
// detector's record in the stream: the restore takes the detector's record
// and raises no alarm, the next checkpoint removes the older detector
// record and leaves the table, and the intake hold's rebuild at start skips
// it. The control is a reader that takes the schema alone.
func TestFlowHighRecordIsPassedOverV10(t *testing.T) {
	c, dir := holdConfig(t)
	seqs, _ := ownCheckpoint(t, c, dir)
	tableSeq := appendStoredAs(t, c, c5.Record{Stream: NetBaselineStream(sensorID), Class: c5.ClassConfiguration, Event: flowHighBytes(t, 2)}, wantFlowHigh, nil)
	if tableSeq <= seqs[len(seqs)-1] {
		t.Fatalf("the table is seq %d, not after the detector's %v", tableSeq, seqs)
	}

	r, st, _ := start(t, c, dir)
	defer r.Close()
	tick(t, r)
	if d := detectorStatus(t, st); !d.Restored || d.Through != 1 || countAlarms(st, AlarmDetectorNotRestored) != 0 {
		t.Fatalf("restore: status %+v, %d not-restored alarms", d, countAlarms(st, AlarmDetectorNotRestored))
	}
	if got, _, err := r.detectorCheckpoints(bg); err != nil || fmt.Sprint(got) != fmt.Sprint(seqs) {
		t.Fatalf("detector checkpoints %v (%v), want %v with the table at %d not among them", got, err, seqs, tableSeq)
	}
	if got, _ := intakeDocs(t, r); len(got) != 0 {
		t.Fatalf("the intake hold read %v from the stream", got)
	}

	// The next checkpoint removes the older detector record, and only it.
	if err := serveSensor(r, sensorChannel(t, spoofFlow(2, frameData(2), ""))); err != nil {
		t.Fatal(err)
	}
	tick(t, r)
	now, _, err := r.detectorCheckpoints(bg)
	if err != nil || len(now) != 1 || now[0] <= tableSeq {
		t.Fatalf("detector checkpoints %v (%v), want one, after the table at %d", now, err, tableSeq)
	}
	stream := r.intakeStream()
	got, err := r.Store(stream).Read(bg, stream, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var tables []c5.Seq
	for _, s := range got {
		var head struct{ Schema, Half string }
		if err := json.Unmarshal(s.Event, &head); err != nil {
			t.Fatal(err)
		}
		if head.Half == netobs.HalfFlowHigh {
			tables = append(tables, s.Key.Seq)
		}
	}
	if fmt.Sprint(tables) != fmt.Sprint([]c5.Seq{tableSeq}) {
		t.Errorf("tables left in the stream %v, want [%d]: the detector's removal took the table or the table was lost", tables, tableSeq)
	}
	if n := countAlarms(st, AlarmDetectorNotRestored); n != 0 {
		t.Errorf("%d not-restored alarms", n)
	}
}
