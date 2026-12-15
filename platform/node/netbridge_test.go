package node

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/platform/store"
)

// CH-35's bridge (P4-4-CC deliverable 1), kept by the C13 0.2 code for a
// later minor (C13 0.3 section 1.2; deliverable 2): the node's reading of
// what a node of a later minor stored before it was rolled back to this
// build, and of the 0.1 and 0.2 checkpoints it finds at the upgrade. Under
// the brief's "Later-minor legs move with the minor", the later
// checkpoint minor is computed, one above this build's (now 0.9, since this
// build writes otsec.netcheckpoint/0.8, C13 0.8 section 1.2;
// P4-4-C13-08-CODE), and so is the later alert minor, one above C13's self
// (otsec.netobs/0.9, since C13's self is 0.8).
// Desk only: the 0.1 to 0.7 and 0.9 documents and the later-minor records are this
// build's own, edited by hand to C13 0.2 section 11's and C13 0.3 section
// 1.2's text; no sensor, and
// no node of another minor, wrote them, and no device was contacted.

// appendStoredAs commits rec with the node stopped, past this build's
// configuration document check, as a build of a later minor would have,
// with info as the document's kind and series; then it removes the records
// of info's series at remove, as that build's own checkpoint did. It
// returns rec's seq.
func appendStoredAs(t *testing.T, c *Config, rec c5.Record, info c5.DocumentInfo, remove []c5.Seq) c5.Seq {
	t.Helper()
	return appendStoredAll(t, c, []c5.Record{rec}, info, remove)[0]
}

// appendStoredAll is appendStoredAs for recs, all of one stream, committed
// in batches of 100, and returns their seqs.
func appendStoredAll(t *testing.T, c *Config, recs []c5.Record, info c5.DocumentInfo, remove []c5.Seq) []c5.Seq {
	t.Helper()
	rec := recs[0]
	layout, err := c.Layout()
	if err != nil {
		t.Fatal(err)
	}
	var spec c5.Database
	for _, d := range layout.Databases {
		for _, s := range d.Streams {
			if s.ID == rec.Stream {
				spec = d
			}
		}
	}
	env, err := store.NewEnv(store.Options{Dir: c.Store.Dir, Node: c.NodeID, Database: spec, Now: time.Now, WallMark: spec.ID == NetworkDB,
		Documents: func([]byte, *c5.Capture) (c5.DocumentInfo, error) { return info, nil }})
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := env.Lock(bg)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	rs, err := env.Open(bg)
	if err != nil {
		t.Fatal(err)
	}
	db, _ := store.AsDB(rs)
	defer db.Close()
	if err := db.CheckSettings(bg); err != nil {
		t.Fatal(err)
	}
	last, err := db.LastCommitted(bg, rec.Stream)
	if err != nil {
		t.Fatal(err)
	}
	log, err := c5.NewLogFor(db, c.NodeID, spec, groupFor(spec, c5.DefaultGroup), map[c5.StreamID]c5.Seq{rec.Stream: last})
	if err != nil {
		t.Fatal(err)
	}
	var seqs []c5.Seq
	for b := range slices.Chunk(recs, 100) {
		rcs, err := log.AppendBatch(bg, b)
		if err != nil {
			t.Fatal(err)
		}
		for _, rc := range rcs {
			seqs = append(seqs, rc.Key().Seq)
		}
	}
	if len(remove) > 0 {
		if _, err := db.RemoveConfig(bg, rec.Stream, info.Series, remove); err != nil {
			t.Fatal(err)
		}
	}
	return seqs
}

// later02 rewrites a JSON object: schema to sch, and each of set's members
// added or replaced, with a key "a.b" naming member b of object a.
func laterMinor(t *testing.T, doc []byte, sch string, set map[string]string) []byte {
	t.Helper()
	var top map[string]json.RawMessage
	if err := json.Unmarshal(doc, &top); err != nil {
		t.Fatal(err)
	}
	top["schema"] = json.RawMessage(`"` + sch + `"`)
	for k, v := range set {
		outer, inner, nested := strings.Cut(k, ".")
		if !nested {
			top[k] = json.RawMessage(v)
			continue
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(top[outer], &m); err != nil || m == nil {
			t.Fatalf("%s is not an object: %v", outer, err)
		}
		m[inner] = json.RawMessage(v)
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		top[outer] = b
	}
	b, err := json.Marshal(top)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// configSchemas are the schemas of the documents on the intake's
// configuration stream, in order.
func configSchemas(t *testing.T, r *Runtime) []string {
	t.Helper()
	stream := r.intakeStream()
	got, err := r.Store(stream).Read(bg, stream, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, st := range got {
		var head struct{ Schema string }
		if err := json.Unmarshal(st.Event, &head); err != nil {
			t.Fatal(err)
		}
		out = append(out, head.Schema)
	}
	return out
}

// ownCheckpoint runs a node over one spoofed flow, which raises its two
// alerts, and returns the stored detector checkpoints' seqs and the
// newest's document, written by this build.
func ownCheckpoint(t *testing.T, c *Config, dir string) ([]c5.Seq, []byte) {
	t.Helper()
	r, _, _ := start(t, c, dir)
	defer r.Close()
	if err := serveSensor(r, sensorChannel(t, spoofFlow(1, frameData(1), ""))); err != nil {
		t.Fatal(err)
	}
	tick(t, r)
	if n := len(committedAlerts(t, r)); n != 2 {
		t.Fatalf("%d alerts, want 2", n)
	}
	seqs, doc, err := r.detectorCheckpoints(bg)
	if err != nil || len(seqs) != 1 {
		t.Fatalf("checkpoints %v: %v", seqs, err)
	}
	return seqs, doc
}

// storedAlerts counts the records on the alert stream, read or not.
func storedAlerts(t *testing.T, r *Runtime) int {
	t.Helper()
	stream := NetAlertStream(sensorID)
	got, err := r.Store(stream).Read(bg, stream, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	return len(got)
}

// The read of an older detector checkpoint at the upgrade: a 0.1 one (C13
// 0.2 CH-35's table, "Read"; P4-4-CC deliverable 2, D5's node leg) and a
// 0.2 one (N-13's leg (3); C13 0.3 sections 1.2 and 12), a 0.3 one,
// main's before G4 (G4 section 5; D6's B3 on #878), and a 0.4 one, G4's,
// which holds C13 0.3 records (C13 0.4 section 1.2). A node at this
// code, given the checkpoint an older node left, the only detector
// checkpoint in the store, restores from it with no alarm and raises no
// alert again, and its next checkpoint is otsec.netcheckpoint/0.8, after
// which the older document is gone. ConfigDocuments still refuses to write
// the older document: this build writes 0.8 only. A 0.5 one, main's before
// C13 0.6's code, holds C13 0.4 and 0.5 records (C13 0.6 section 1.2), and
// a 0.6 one, main's before C13 0.7's code, C13 0.4 to 0.6 records (X-4's
// node half, C13 0.7 section 1.2: read strictly, with no alarm), and a
// 0.7 one, main's before C13 0.8's code, C13 0.4 to 0.7 records (C13 0.8
// section 1.2). The control is an exact match on the 0.8 identifier in
// detectorDocument, which passes the older document over: a first start
// that raises the two alerts again.
func TestDetectorReads01Checkpoint(t *testing.T) {
	readsOlderCheckpoint(t, netobs.CheckpointIdentifier01)
}

func TestDetectorReads02Checkpoint(t *testing.T) {
	readsOlderCheckpoint(t, netobs.CheckpointIdentifier02)
}

func TestDetectorReads03Checkpoint(t *testing.T) {
	readsOlderCheckpoint(t, netobs.CheckpointIdentifier03)
}

func TestDetectorReads04Checkpoint(t *testing.T) {
	readsOlderCheckpoint(t, netobs.CheckpointIdentifier04)
}

func TestDetectorReads05Checkpoint(t *testing.T) {
	readsOlderCheckpoint(t, netobs.CheckpointIdentifier05)
}

func TestDetectorReads06Checkpoint(t *testing.T) {
	readsOlderCheckpoint(t, netobs.CheckpointIdentifier06)
}

func TestDetectorReads07Checkpoint(t *testing.T) {
	readsOlderCheckpoint(t, netobs.CheckpointIdentifier07)
}

func readsOlderCheckpoint(t *testing.T, schema string) {
	c, dir := holdConfig(t)
	seqs, doc := ownCheckpoint(t, c, dir)
	older := laterMinor(t, doc, schema, nil)
	if _, err := netobs.DecodeDetectorCheckpoint(older); err != nil {
		t.Fatalf("the %s document is not read strictly: %v", schema, err)
	}
	if _, err := ConfigDocuments(older, nil); err == nil {
		t.Fatalf("ConfigDocuments accepts a %s detector checkpoint for writing", schema)
	}
	vOld := appendStoredAs(t, c, c5.Record{Stream: NetBaselineStream(sensorID), Class: c5.ClassConfiguration, Event: older},
		c5.DocumentInfo{Kind: c5.DocumentWorkingState, Series: c5.SeriesNetCheckpointDetector}, seqs)

	r, st, _ := start(t, c, dir)
	defer r.Close()
	tick(t, r)
	if d := detectorStatus(t, st); !d.Restored || d.Through != 1 || countAlarms(st, AlarmDetectorNotRestored) != 0 {
		t.Fatalf("%s restore: status %+v, %d not-restored alarms", schema, d, countAlarms(st, AlarmDetectorNotRestored))
	}
	if n := storedAlerts(t, r); n != 2 {
		t.Fatalf("%d alerts, want the 2 held back", n)
	}
	if err := serveSensor(r, sensorChannel(t, spoofFlow(2, frameData(2), ""))); err != nil {
		t.Fatal(err)
	}
	tick(t, r)
	now := detectorCkpts(t, r)
	if got := configSchemas(t, r); len(now) != 1 || now[0] <= vOld || len(got) != 1 || got[0] != netobs.CheckpointIdentifier {
		t.Fatalf("checkpoints %v (the %s one %d), schemas %v", now, schema, vOld, got)
	}
}

// R-4 (C13 0.2 section 15; CH-35's bridge items 1 and 2) and N-13's leg
// (1) (C13 0.3 sections 1.2 and 12), moved to 0.9 with the minor (the
// brief's "Later-minor legs move with the minor"; C13 0.4 section 1.2):
// this build restores its own checkpoint with no alarm. Given the 0.9 one a
// rolled-forward node,
// which this build refuses as schema,
// left, the only detector checkpoint in the store, and an
// own-session-mismatch alert that node stored, it raises
// network-detector-not-restored, starts from the oldest retained
// observation and raises its alerts again, as CH-35 states, removes the
// 0.9 document once its own first checkpoint commits, and keeps the
// later-minor alert. The next start restores from its own. The control is main's exact
// match on CheckpointIdentifier, which passes the 0.9 document over: a
// first start with no alarm, and the document never removed.
func TestDetectorLaterCheckpoint(t *testing.T) {
	c, dir := holdConfig(t)
	seqs, doc := ownCheckpoint(t, c, dir)

	// Its own checkpoint restores, with no alarm.
	r, st, _ := start(t, c, dir)
	tick(t, r)
	if d := detectorStatus(t, st); !d.Restored || d.Through != 1 || countAlarms(st, AlarmDetectorNotRestored) != 0 {
		t.Fatalf("own restore: status %+v, %d alarms", d, countAlarms(st, AlarmDetectorNotRestored))
	}
	alerts := NetAlertStream(sensorID)
	got, err := r.Store(alerts).Read(bg, alerts, 0, 1)
	if err != nil || len(got) != 1 {
		t.Fatalf("%d alerts: %v", len(got), err)
	}
	r.Close()

	// A 0.9 node's checkpoint, in this build's form, and an
	// own-session-mismatch alert it stored; the older checkpoint is gone,
	// as that node's first checkpoint removed it.
	later := laterID(t, netobs.CheckpointIdentifier)
	doc09 := laterMinor(t, doc, later, nil)
	if _, err := netobs.DecodeDetectorCheckpoint(doc09); !slices.Equal(netobs.Codes(err), []netobs.Code{netobs.CodeSchema}) {
		t.Fatalf("the 0.9 checkpoint: %v, want schema, so the test shows nothing", err)
	}
	v09 := appendStoredAs(t, c, c5.Record{Stream: NetBaselineStream(sensorID), Class: c5.ClassConfiguration, Event: doc09},
		c5.DocumentInfo{Kind: c5.DocumentWorkingState, Series: c5.SeriesNetCheckpointDetector}, seqs)
	e, err := event.Decode(got[0].Event)
	if err != nil {
		t.Fatal(err)
	}
	e.ID.Seq = 0
	e.Health.Details["schema"], e.Health.Details["rule"] = laterID(t, netobs.SelfIdentifier()), "own-session-mismatch"
	if _, err := netobs.AlertFromEvent(e); err == nil {
		t.Fatal("this build reads the later-minor alert, so the test shows nothing")
	}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	appendStoredAs(t, c, c5.Record{Stream: alerts, Class: c5.ClassNetworkAlert, Event: b}, c5.DocumentInfo{}, nil)

	r, st, _ = start(t, c, dir)
	tick(t, r)
	d, now := detectorStatus(t, st), detectorCkpts(t, r)
	if countAlarms(st, AlarmDetectorNotRestored) != 1 || d.Restored || d.Through != 1 {
		t.Fatalf("0.9 checkpoint: status %+v, %d not-restored alarms", d, countAlarms(st, AlarmDetectorNotRestored))
	}
	if n := storedAlerts(t, r); n != 5 {
		t.Fatalf("%d alerts after the restart from the oldest retained, want the 2, the later-minor one, and the 2 raised again", n)
	}
	if len(now) != 1 || now[0] <= v09 || slices.Contains(configSchemas(t, r), later) {
		t.Fatalf("checkpoints %v (the 0.9 one %d), schemas %v", now, v09, configSchemas(t, r))
	}
	r.Close()

	r, st, _ = start(t, c, dir)
	defer r.Close()
	if d := detectorStatus(t, st); !d.Restored || d.Through != 1 || countAlarms(st, AlarmDetectorNotRestored) != 0 {
		t.Fatalf("after its own checkpoint: status %+v", d)
	}
	if n := eventsContaining(t, c, `"rule":"own-session-mismatch"`); n != 1 {
		t.Fatalf("%d stored own-session-mismatch alerts, want the 1 kept", n)
	}
}

// R-4's record legs (CH-35's bridge items 3 and 4, read by the node). The
// three asset_id values are 0.2's own now and do not move (the brief's
// "Later-minor legs move with the minor"): a stored 0.2 alert keyed
// clock-skew, with its assets, is read by the restore and not skipped. The
// unknown degraded value is carried one C13 minor above this build's,
// computed (0.8 now that this build is 0.7), since its own records refuse
// it strictly: a stored later-minor alert whose coverage.degraded holds a
// value this build does not know is read and not skipped. A stored
// observation one C13 minor above this build's, computed,
// is refused at judging under later-minor since C4 0.6 step 3
// (docs/phase4/D4-c4-0.6-proposal.md section 3.2), and still taken. The
// controls are D4's on contracts/netobs: each value refused at every minor
// makes the restore skip the alert; and the value left at this build's own
// minor, which the restore skips.
func TestDetectorBridgeLaterRecords(t *testing.T) {
	c, dir := holdConfig(t)
	r, _, _ := start(t, c, dir)
	if err := serveSensor(r, sensorChannel(t, spoofFlow(1, frameData(1), ""))); err != nil {
		t.Fatal(err)
	}
	tick(t, r)
	alerts, obs := NetAlertStream(sensorID), NetObservationStream(sensorID)
	got, err := r.Store(alerts).Read(bg, alerts, 0, 2)
	if err != nil || len(got) != 2 {
		t.Fatalf("%d alerts: %v", len(got), err)
	}
	var outside []byte // the own-session-outside-record alert, the rule an aggregate key is for
	for _, st := range got {
		if strings.Contains(string(st.Event), `"rule":"`+string(netobs.RuleOwnSessionOutsideRecord)+`"`) {
			outside = st.Event
		}
	}
	if outside == nil {
		t.Fatal("no own-session-outside-record alert")
	}
	var recs []c5.Record
	for _, set := range []map[string]string{
		{"schema": netobs.Identifier02, "asset_id": netobs.AggregateClockSkew, "assets": relayID, "assets_total": "1"},
		{"schema": laterID(t, netobs.SelfIdentifier()), "coverage.degraded": "drops-driver prp-late"}} {
		e, err := event.Decode(outside)
		if err != nil {
			t.Fatal(err)
		}
		e.ID.Seq = 0
		for k, v := range set {
			e.Health.Details[k] = v
		}
		b, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, c5.Record{Stream: alerts, Class: c5.ClassNetworkAlert, Event: b})
	}
	o, err := r.Store(obs).Read(bg, obs, 0, 1)
	if err != nil || len(o) != 1 {
		t.Fatalf("%d observations: %v", len(o), err)
	}
	e, err := event.Decode(o[0].Event)
	if err != nil {
		t.Fatal(err)
	}
	e.ID.Seq = 0
	e.Netobs = laterMinor(t, e.Netobs, laterID(t, netobs.SelfIdentifier()), map[string]string{"seq": `"2"`,
		"made_utc": `"2026-11-07T10:00:00.250000Z"`, "coverage.degraded": `["prp-late"]`})
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	recs = append(recs, c5.Record{Stream: obs, Class: c5.ClassNetworkObservation, Event: b})
	r.Close()
	// Stored with the node stopped, so its clean stop's checkpoint passes
	// none of them.
	for _, rec := range recs {
		appendStoredAs(t, c, rec, c5.DocumentInfo{}, nil)
	}

	r, st, _ := start(t, c, dir)
	defer r.Close()
	tick(t, r)
	d := detectorStatus(t, st)
	if !d.Restored || d.AlertsUnreadable != 0 || countAlarms(st, AlarmAlertUnreadable) != 0 || d.Through != 2 || d.Refused != 1 || d.RefusedBy[RefusedLaterMinor] != 1 {
		t.Fatalf("status %+v, %d unreadable alarms", d, countAlarms(st, AlarmAlertUnreadable))
	}
}

// corruptEvent rewrites the stored event at stream and seq with the node
// stopped, replacing old by new in its text, as a disk fault or a record
// of another build would leave it.
func corruptEvent(t *testing.T, c *Config, stream c5.StreamID, seq c5.Seq, old, new string) {
	t.Helper()
	corruptEvents(t, c, stream, seq, seq, old, new)
}

// corruptEvents is corruptEvent for each seq from seq to last.
func corruptEvents(t *testing.T, c *Config, stream c5.StreamID, seq, last c5.Seq, old, new string) {
	t.Helper()
	var n int64
	paths, _ := filepath.Glob(filepath.Join(c.Store.Dir, "*.db"))
	for _, p := range paths {
		db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(p)+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		if res, err := db.Exec(`UPDATE events SET event = CAST(replace(CAST(event AS TEXT), ?, ?) AS BLOB) WHERE stream = ? AND seq BETWEEN ? AND ?`,
			old, new, string(stream), int64(seq), int64(last)); err == nil {
			k, _ := res.RowsAffected()
			n += k
		}
		db.Close()
	}
	if n != int64(last-seq+1) {
		t.Fatalf("%d events of %s:%d to %d rewritten", n, stream, seq, last)
	}
}

// eventsContaining counts the stored events, in every database, whose
// text holds s.
func eventsContaining(t *testing.T, c *Config, s string) (n int64) {
	t.Helper()
	paths, _ := filepath.Glob(filepath.Join(c.Store.Dir, "*.db"))
	for _, p := range paths {
		db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(p)+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		var k int64
		if err := db.QueryRow(`SELECT count(*) FROM events WHERE CAST(event AS TEXT) LIKE ?`, "%"+s+"%").Scan(&k); err != nil {
			t.Fatal(err)
		}
		n += k
		db.Close()
	}
	return n
}

// N-13's leg (2) (C13 0.3 section 12; D4-102 item 5 (d)): a restore from a
// checkpoint it reads, with one alert after last_alert_seq that
// AlertFromEvent refuses and one that event.Decode refuses, skips both,
// counts 2 under detector_alerts_unreadable, raises
// network-alert-unreadable once, in status and the OS log, with no health
// event, holds neither back (no mismatch), and keeps both in the store. At
// the next restore, which skips none, the alarm is not raised and the
// count is 0. The control is main's alertsAfter, which fails the whole
// restore at the first.
func TestDetectorAlertUnreadableSkipped(t *testing.T) {
	c, dir := holdConfig(t)
	r, _, _ := start(t, c, dir)
	if err := serveSensor(r, sensorChannel(t, spoofFlow(1, frameData(1), ""))); err != nil {
		t.Fatal(err)
	}
	tick(t, r)
	alerts := NetAlertStream(sensorID)
	got, err := r.Store(alerts).Read(bg, alerts, 0, 1)
	if err != nil || len(got) != 1 {
		t.Fatalf("%d alerts: %v", len(got), err)
	}
	e, err := event.Decode(got[0].Event)
	if err != nil {
		t.Fatal(err)
	}
	e.ID.Seq = 0
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	h := healthHead(t, r)
	r.Close()
	// The control for the health events: a restore that skips none, and
	// the health events its stop and start commit (D6's N3 on #682).
	r, _, _ = start(t, c, dir)
	tick(t, r)
	clean := healthTypesAfter(t, r, h)
	h = healthHead(t, r)
	r.Close()
	var bad []c5.Seq
	for range 2 {
		bad = append(bad, appendStoredAs(t, c, c5.Record{Stream: alerts, Class: c5.ClassNetworkAlert, Event: b}, c5.DocumentInfo{}, nil))
	}
	corruptEvent(t, c, alerts, bad[0], `"type":"`+netobs.HealthAlert+`"`, `"type":"netobs.alerx"`)
	corruptEvent(t, c, alerts, bad[1], `"schema":"`+event.Identifier+`"`, `"schema":"otsec.event/9.0"`)

	r, st, logged := start(t, c, dir)
	tick(t, r)
	d := detectorStatus(t, st)
	if !d.Restored || d.AlertsUnreadable != 2 || d.Mismatches != 0 || countAlarms(st, AlarmAlertUnreadable) != 1 ||
		countAlarms(st, AlarmDetectorNotRestored) != 0 {
		t.Fatalf("status %+v, %d unreadable alarms, %d not-restored", d, countAlarms(st, AlarmAlertUnreadable), countAlarms(st, AlarmDetectorNotRestored))
	}
	raw, err := r.Store(alerts).Read(bg, alerts, 0, 1000)
	if err != nil || len(raw) != 4 {
		t.Fatalf("%d alerts stored, want the 2 unreadable kept: %v", len(raw), err)
	}
	if e, err := event.Decode(raw[2].Event); err != nil {
		t.Fatalf("the first should fail AlertFromEvent only: %v", err)
	} else if _, err := netobs.AlertFromEvent(e); err == nil {
		t.Fatal("AlertFromEvent reads the first")
	}
	if _, err := event.Decode(raw[3].Event); err == nil {
		t.Fatal("event.Decode reads the second")
	}
	var inLog bool
	for _, l := range *logged {
		inLog = inLog || strings.Contains(l, AlarmAlertUnreadable+" the restore skipped 2 ")
	}
	if !inLog {
		t.Fatalf("not in the OS log: %q", *logged)
	}
	if n := eventsContaining(t, c, AlarmAlertUnreadable); n != 0 {
		t.Fatalf("%d stored events name %s; it writes no health event", n, AlarmAlertUnreadable)
	}
	if got := healthTypesAfter(t, r, h); !slices.Equal(got, clean) {
		t.Fatalf("the stop and the start with the skip committed health events %q, the ones without it %q", got, clean)
	}

	// A checkpoint past the two, then a restore that skips none.
	if err := serveSensor(r, sensorChannel(t, spoofFlow(2, frameData(2), ""))); err != nil {
		t.Fatal(err)
	}
	tick(t, r)
	r.Close()
	r, st, _ = start(t, c, dir)
	defer r.Close()
	tick(t, r)
	if d := detectorStatus(t, st); !d.Restored || d.AlertsUnreadable != 0 || countAlarms(st, AlarmAlertUnreadable) != 0 {
		t.Fatalf("the next restore: status %+v, %d alarms", d, countAlarms(st, AlarmAlertUnreadable))
	}
}

// healthHead is the last seq on the health stream.
func healthHead(t *testing.T, r *Runtime) c5.Seq {
	t.Helper()
	h, err := r.Store(HealthStream).LastCommitted(bg, HealthStream)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// healthTypesAfter are the types of the health events committed after
// seq, of any type, sorted.
func healthTypesAfter(t *testing.T, r *Runtime, seq c5.Seq) []string {
	t.Helper()
	got, err := r.Store(HealthStream).Read(bg, HealthStream, seq, 10000)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, st := range got {
		e, err := event.Decode(st.Event)
		if err != nil || e.Health == nil {
			t.Fatalf("health record %d: %v", st.Key.Seq, err)
		}
		out = append(out, e.Health.Type)
	}
	slices.Sort(out)
	return out
}

// N-13's leg (2) at its bounds (D6's N1 and N2 on #682): exactly one
// unreadable alert after last_alert_seq is counted and alarmed, and 257,
// more than a read page (detectorReadPage), are all read past and each
// counted once, with the restore ending. The controls are the mutants
// skipped > 1, which hides the one, and after set only for an alert that
// reads, which reads the first page again and never ends the start.
func TestDetectorAlertUnreadableBounds(t *testing.T) {
	for _, n := range []int{1, detectorReadPage + 1} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			c, dir := holdConfig(t)
			r, _, _ := start(t, c, dir)
			if err := serveSensor(r, sensorChannel(t, spoofFlow(1, frameData(1), ""))); err != nil {
				t.Fatal(err)
			}
			tick(t, r)
			alerts := NetAlertStream(sensorID)
			got, err := r.Store(alerts).Read(bg, alerts, 0, 1)
			if err != nil || len(got) != 1 {
				t.Fatalf("%d alerts: %v", len(got), err)
			}
			e, err := event.Decode(got[0].Event)
			if err != nil {
				t.Fatal(err)
			}
			e.ID.Seq = 0
			b, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			r.Close()
			recs := make([]c5.Record, n)
			for i := range recs {
				recs[i] = c5.Record{Stream: alerts, Class: c5.ClassNetworkAlert, Event: b}
			}
			seqs := appendStoredAll(t, c, recs, c5.DocumentInfo{}, nil)
			corruptEvents(t, c, alerts, seqs[0], seqs[n-1], `"type":"`+netobs.HealthAlert+`"`, `"type":"netobs.alerx"`)

			r, st, _ := start(t, c, dir)
			defer r.Close()
			tick(t, r)
			if d := detectorStatus(t, st); !d.Restored || d.AlertsUnreadable != int64(n) || countAlarms(st, AlarmAlertUnreadable) != 1 {
				t.Fatalf("status %+v, %d unreadable alarms", d, countAlarms(st, AlarmAlertUnreadable))
			}
		})
	}
}
