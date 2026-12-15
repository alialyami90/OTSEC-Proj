package store

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	c5 "otsec.local/otsec/contracts/store"
)

// C5 0.10 in the SQLite store (docs/phase4/D5-c5-0.10.md section 7, tests 4
// to 6): the series netcheckpoint.flowhigh beside the detector's records on
// one stream, a table-sized record, and its commit beside concurrent
// intake-sized records. The store needs nothing new in 0.10 (section 5: no
// column, index or migration), so these tests show that what it has already
// does what the proposal relies on. Evidence class: simulated (the real
// SQLite store, on the runner's disk).

const (
	flowStream c5.StreamID = "netbaseline/s1"
	// tableBytes is MaxFlowHighCheckpointBytes (C13 0.8 CH-85 (5)):
	// 1,024 entries of at most 448 octets and an envelope of 1 KiB.
	tableBytes = 1024*448 + 1<<10
)

// flowDB is one configuration database holding the sensor's stream, with
// the given record cap and a quota that holds many records of it.
func flowDB(recordCap int64) c5.Database {
	return c5.Database{
		ID:      "configuration",
		Writer:  "node",
		Streams: []c5.StreamSpec{{ID: flowStream, Class: c5.ClassConfiguration}},
		Classes: []c5.StreamClass{c5.ClassConfiguration},
		Quotas:  []c5.Quota{{Class: c5.ClassConfiguration, Bytes: 16 << 20, WarnFraction: 0.8, MaxRecordBytes: recordCap}},
	}
}

// flowDocs is testDocs with the network checkpoint series as working state,
// as the node's validator returns them.
func flowDocs(doc []byte, capture *c5.Capture) (c5.DocumentInfo, error) {
	info, err := testDocs(doc, capture)
	if err == nil && strings.HasPrefix(info.Series, "netcheckpoint.") {
		info.Kind = c5.DocumentWorkingState
	}
	return info, err
}

func openFlow(t *testing.T, d c5.Database) *DB {
	t.Helper()
	db, _ := testStore(t, Options{Dir: storeDir(t), Node: testNode, Database: d, Documents: flowDocs}, policy(d), c5.ModeCollecting)
	return db
}

// Test 4. RemoveConfig on the layout the save order makes on one stream:
// d1, t1, d2, t2, the detector's records and the table's alternating. The
// newest of each series stays, whatever the other series' newest is; a
// record is removed only under its own series; a step that names one of
// each removes nothing.
func TestRemoveConfigDetectorAndTableV10(t *testing.T) {
	const det, tab = c5.SeriesNetCheckpointDetector, c5.SeriesNetCheckpointFlowHigh
	d := flowDB(c5.MinRecordBytes)
	db := openFlow(t, d)
	appendSeries(t, db, d, flowStream, det, tab, det, tab) // seqs 1 to 4: d1, t1, d2, t2
	all := storedSeqs(t, db, flowStream)
	if !slices.Equal(all, []c5.Seq{1, 2, 3, 4}) {
		t.Fatalf("stored %v, want 1 to 4", all)
	}
	for _, c := range []struct {
		name   string
		series string
		seq    c5.Seq
	}{
		{"the newest table (t2)", tab, 4},
		{"the newest detector record, with a newer table after it (d2)", det, 3},
		{"a table named as a detector record (t1)", det, 2},
		{"a detector record named as a table (d1)", tab, 1},
	} {
		if r, err := db.RemoveConfig(bg, flowStream, c.series, []c5.Seq{c.seq}); !isCode(err, c5.CodeInvalid) || r.Records != 0 {
			t.Errorf("%s: %+v %v, want CodeInvalid and nothing removed", c.name, r, err)
		}
	}
	// A step of two whose first is removable and whose second is of the
	// other series removes nothing, in either order.
	for _, step := range []struct {
		series string
		seqs   []c5.Seq
	}{{det, []c5.Seq{1, 2}}, {det, []c5.Seq{2, 1}}, {tab, []c5.Seq{2, 1}}, {tab, []c5.Seq{1, 2}}} {
		if r, err := db.RemoveConfig(bg, flowStream, step.series, step.seqs); !isCode(err, c5.CodeInvalid) || r.Records != 0 {
			t.Errorf("%s step %v: %+v %v, want CodeInvalid and nothing removed", step.series, step.seqs, r, err)
		}
	}
	if got := storedSeqs(t, db, flowStream); !slices.Equal(got, all) {
		t.Fatalf("after the refusals %v, want %v", got, all)
	}
	checkCounted(t, db, "after the refusals")

	// What is removable is removed, each under its own series.
	for _, step := range []struct {
		series string
		seq    c5.Seq
	}{{det, 1}, {tab, 2}} {
		if r, err := db.RemoveConfig(bg, flowStream, step.series, []c5.Seq{step.seq}); err != nil || r.Records != 1 || len(r.Skipped) != 0 {
			t.Fatalf("%s seq %d: %+v %v", step.series, step.seq, r, err)
		}
	}
	if got := storedSeqs(t, db, flowStream); !slices.Equal(got, []c5.Seq{3, 4}) {
		t.Errorf("after the removals %v, want [3 4]", got)
	}
	for seq, want := range map[c5.Seq]string{3: det, 4: tab} {
		if k, s := seriesOf(t, db, flowStream, seq); k.String != "working-state" || s.String != want {
			t.Errorf("seq %d: %v %v, want working-state %s", seq, k, s, want)
		}
	}
	checkCounted(t, db, "after the removals")
}

// tableDoc is a test document of exactly tableBytes octets, in the table's
// series.
func tableDoc(t *testing.T, n int) []byte {
	t.Helper()
	prefix := fmt.Sprintf(`{"doc":%d,"series":%q,"pad":"`, n, c5.SeriesNetCheckpointFlowHigh)
	b := append([]byte(prefix), bytes.Repeat([]byte{'x'}, tableBytes-len(prefix)-2)...)
	b = append(b, '"', '}')
	if len(b) != tableBytes {
		t.Fatalf("table document of %d octets, want %d", len(b), tableBytes)
	}
	return b
}

// Test 5. A table-sized record (459,776 octets, working state, the new
// series, no capture) commits, reads back byte for byte, counts in
// ClassBytes, and is removed in a step that frees its bytes. Under a record
// cap below it the same record is refused as too large and nothing is
// stored.
func TestTableSizedRecordV10(t *testing.T) {
	d := flowDB(3 << 19)
	db := openFlow(t, d)
	l := configLog(t, db, d)
	first, second := tableDoc(t, 1), tableDoc(t, 2)
	for i, doc := range [][]byte{first, second} {
		if _, err := l.Append(bg, c5.Record{Stream: flowStream, Class: c5.ClassConfiguration, Event: doc}); err != nil {
			t.Fatalf("table %d of %d octets: %v", i+1, len(doc), err)
		}
	}
	got, err := db.Read(bg, flowStream, 0, 10)
	if err != nil || len(got) != 2 || !bytes.Equal(got[0].Event, first) || !bytes.Equal(got[1].Event, second) {
		t.Fatalf("read back %d records: %v", len(got), err)
	}
	if n, err := db.ClassBytes(bg, c5.ClassConfiguration); err != nil || n != 2*tableBytes {
		t.Errorf("class bytes %d (%v), want %d", n, err, 2*tableBytes)
	}
	if k, s := seriesOf(t, db, flowStream, 2); k.String != "working-state" || s.String != c5.SeriesNetCheckpointFlowHigh {
		t.Errorf("seq 2: %v %v", k, s)
	}
	checkCounted(t, db, "after the commits")
	r, err := db.RemoveConfig(bg, flowStream, c5.SeriesNetCheckpointFlowHigh, []c5.Seq{1})
	if err != nil || r.Records != 1 || r.Bytes != tableBytes {
		t.Fatalf("removal: %+v %v, want one record and %d bytes freed", r, err, tableBytes)
	}
	if n, err := db.ClassBytes(bg, c5.ClassConfiguration); err != nil || n != tableBytes {
		t.Errorf("class bytes after the removal %d (%v), want %d", n, err, tableBytes)
	}
	checkCounted(t, db, "after the removal")

	// The negative twin: a record cap below the table's.
	small := flowDB(400 << 10)
	sdb := openFlow(t, small)
	if _, err := configLog(t, sdb, small).Append(bg, c5.Record{Stream: flowStream, Class: c5.ClassConfiguration, Event: first}); !isCode(err, c5.CodeRecordTooLarge) {
		t.Errorf("a table under a record cap of 400 KiB: %v, want CodeRecordTooLarge", err)
	}
	if got := storedSeqs(t, sdb, flowStream); len(got) != 0 {
		t.Errorf("stored %v under the smaller cap", got)
	}
}

// flowCommitCounter records what each commit of the real store carried.
type flowCommitCounter struct {
	*DB
	mu     sync.Mutex
	counts []int
	bytes  []int64
}

func (c *flowCommitCounter) CommitBatch(ctx context.Context, s c5.StreamID, recs []c5.Record) (c5.Commit, error) {
	var n int64
	for _, r := range recs {
		n += r.Bytes()
	}
	c.mu.Lock()
	c.counts = append(c.counts, len(recs))
	c.bytes = append(c.bytes, n)
	c.mu.Unlock()
	return c.DB.CommitBatch(ctx, s, recs)
}

// Test 6. A table-sized record appended beside concurrent intake-sized
// records on the one configuration stream: each commit holds one record,
// and each commits inside the one-record term of the reserve at the class's
// record cap. The group's wait is a second, so that appends that were
// allowed to group would group.
func TestTableCommitsAloneBesideIntakeRecordsV10(t *testing.T) {
	const recordCap = 3 << 19
	d := flowDB(recordCap)
	db := openFlow(t, d)
	cc := &flowCommitCounter{DB: db}
	opt := c5.GroupOptions{MaxEvents: 100, MaxWait: time.Second, MaxCommitRecords: 1000}
	l, err := c5.NewLogFor(cc, testNode, d, opt, nil)
	if err != nil {
		t.Fatal(err)
	}
	const intake = 24
	var wg sync.WaitGroup
	appendDoc := func(doc []byte) {
		defer wg.Done()
		if _, err := l.Append(bg, c5.Record{Stream: flowStream, Class: c5.ClassConfiguration, Event: doc}); err != nil {
			t.Error(err)
		}
	}
	wg.Add(1)
	go appendDoc(tableDoc(t, 0))
	for i := 1; i <= intake; i++ {
		wg.Add(1)
		go appendDoc(fmt.Appendf(nil, `{"doc":%d,"series":%q,"pad":%q}`, i, c5.SeriesNetCheckpointIntake, strings.Repeat("y", 4<<10)))
	}
	wg.Wait()
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if len(cc.counts) != intake+1 {
		t.Fatalf("%d commits for %d records", len(cc.counts), intake+1)
	}
	if c5.LargestCommitRecords(d, opt) != 1 {
		t.Errorf("LargestCommitRecords %d, want 1", c5.LargestCommitRecords(d, opt))
	}
	if c5.CommitWALBytes(recordCap, 1) != 1798758 {
		t.Errorf("the one-record term at the cap is %d, the proposal says 1,798,758", c5.CommitWALBytes(recordCap, 1))
	}
	reserve := c5.RecoveryReserveFor(WALBoundBytes, c5.LargestCommit(d, opt), c5.LargestCommitRecords(d, opt))
	sawTable := false
	for i, n := range cc.counts {
		if n != 1 {
			t.Errorf("commit %d held %d records", i, n)
		}
		if cc.bytes[i] == tableBytes {
			sawTable = true
		}
		if need := 2*WALBoundBytes + c5.CommitWALBytes(cc.bytes[i], int64(n)); need > reserve {
			t.Errorf("commit %d of %d octets needs %d, over the reserve's %d", i, cc.bytes[i], need, reserve)
		}
	}
	if !sawTable {
		t.Errorf("no commit carried the %d-octet table", tableBytes)
	}
	if got := storedSeqs(t, db, flowStream); len(got) != intake+1 {
		t.Errorf("stored %d records, want %d", len(got), intake+1)
	}
}
