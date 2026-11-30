package sensorlink

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// sensorrun.json (docs/phase4/D5-sensor-node.md sections 1.1, 1.3, 1.4,
// 1.8 and 1.9 item 5): what changes at the sensor's will and is not in a
// sensor database's cursor. This build keeps sensor-transmitted's standing
// state and latest raise, the held pool events (as counts and facts, never
// as event bytes), and the run and capture totals the held capture loss
// counts up to, and the copy of W and R (2e-1; 2e-3 adds the held gap). SL-30's
// dial counts and proofs and the re-arm's spent set are dialcount.go's
// (P4-4-DE PR 6b); the run's second copy is P4-4-DE PR 6c-1's (Run, below,
// SL-31); the drop counts and the poison record are P4-4-DE PR 6d's.
//
// The write number (section 1.1): each write carries write_no, one above
// the last, and after the rename the node saves it in the cursor of every
// open sensor database. At a start a file below the highest number in a
// cursor is behind, one missing while a cursor holds a number above 0 is
// lost, and both read as unreadable; a sensor whose database cannot be
// compared (no cursor, or unread) reads as lost for its values. Each reads
// sensor-state-unread, cause run-file, and raises sensor-transmitted.

// RunFileSchema is the file's schema, the node's own. 0.2 adds the drop
// counts and the poison record (P4-4-DE PR 6d). A file of 0.1 reads as one
// of 0.2 that holds neither, and is written back as 0.2; a build of 0.1
// reads a file of 0.2 as unreadable, so a rollback loses what the file
// held, as a lost file does, and names it (sensor-state-unread, cause
// run-file).
const RunFileSchema = "otsec.node-sensorrun/0.2"

// runFileSchema01 is the form before 0.2, which this build reads.
const runFileSchema01 = "otsec.node-sensorrun/0.1"

type runFileDoc struct {
	Schema  string                    `json:"schema"`
	WriteNo uint64                    `json:"write_no"`
	Sensors map[string]*runFileSensor `json:"sensors"`
	// Pairs are SL-30's counts, by address and pin, and Rearm the
	// re-arm's spent set (dialcount.go).
	Pairs map[string]*pairCount `json:"pairs,omitempty"`
	Rearm *rearmSet             `json:"rearm,omitempty"`
}

type runFileSensor struct {
	Transmitted *transmitState `json:"transmitted,omitempty"`
	Held        []HeldEvent    `json:"held,omitempty"`
	Capture     *captureState  `json:"capture,omitempty"`
	// Copy is the earliest of W, R and the held gap's start (section 1.9
	// item 5; watch.go), the bound of a start whose cursor holds no W
	// (gapstart.go).
	Copy string `json:"w_r_copy,omitempty"`
	// Refused is C8-5's last record time for each generation and code
	// (refused.go), written with each record.
	Refused map[string]string `json:"refused,omitempty"`
	// RefusedHold is the wall time of the held start whose hour C8-5's
	// start hold lasts (refused.go): written at a held start, and again at
	// each later start inside that hour. A build without the field ignores
	// it (OpenRunFile does not refuse an unknown field).
	RefusedHold string `json:"refused_hold,omitempty"`
	// Run is the run's second copy (section 1.4; SL-31), written at each
	// new run accepted and not at a resume: the run the lost-database
	// hello names (Link.NodeHello).
	Run *runCopy `json:"run,omitempty"`
	// Drops are the node's intake.drop-counted counts of each class,
	// keyed by class, as the node last kept them (Health.KeepDrops; 0.2).
	Drops map[string]*HeldDrops `json:"drops,omitempty"`
	// Poison are the observation seqs at which a detector step panicked,
	// oldest first, at most MaxPoison (Health.KeepPoison; section 1.9 item
	// 9; 0.2).
	Poison []uint64 `json:"poison,omitempty"`
}

// HeldDrops is one class's intake.drop-counted counts since Since (an
// RFC 3339 time), by reason and by asset, the assets as the event names
// them: SensorDropDetailAssets of them and the rest summed in "other", so
// the entry is bounded (D5-c5-0.9.md section 4).
type HeldDrops struct {
	Since  string            `json:"since"`
	Reason map[string]uint64 `json:"reason,omitempty"`
	Asset  map[string]uint64 `json:"asset,omitempty"`
}

// runCopy is a run accepted as new: its generation, counter and run_id.
type runCopy struct {
	Generation uint64 `json:"generation"`
	RunCounter uint64 `json:"run_counter"`
	RunID      string `json:"run_id"`
}

type transmitState struct {
	Standing bool   `json:"standing"`
	RaisedAt string `json:"raised_at"`
}

type captureState struct {
	RunID string `json:"run_id"`
	// Key is the run's sensor.counters key (its position generation),
	// "" when not known.
	Key    string            `json:"key,omitempty"`
	Totals map[string]uint64 `json:"totals"`
}

// runFile01Refused is a test seam, false in the node: a file of 0.1 reads
// as unreadable, as a reader without the migration would take it.
var runFile01Refused bool

// runFileFault is a test seam, nil in the node: it fails a write before its
// rename, as a kill or a full disk would.
var runFileFault func() error

// RunFile is the node's sensorrun.json.
type RunFile struct {
	path string
	// wmu makes one writer at a time, from the number taken to its
	// rename, so an older snapshot never lands after a newer one (D6's
	// B2 on #747).
	wmu sync.Mutex
	// dmu makes one BeforeDial at a time, from the count read to its
	// commit (dialcount.go).
	dmu     sync.Mutex
	mu      sync.Mutex
	doc     runFileDoc
	readErr error // the file at open: unreadable
	missing bool
	healths []*Health
	links   []*Link
}

// OpenRunFile reads sensorrun.json at path. A file that cannot be read or
// parsed is kept as unreadable for Start; nothing fails here.
func OpenRunFile(path string) *RunFile {
	f := &RunFile{path: path, doc: runFileDoc{Schema: RunFileSchema, Sensors: map[string]*runFileSensor{}}}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		f.missing = true
	case err != nil:
		f.readErr = err
	default:
		var d runFileDoc
		if err := json.Unmarshal(b, &d); err != nil || d.Schema != RunFileSchema && (d.Schema != runFileSchema01 || runFile01Refused) || d.Sensors == nil {
			f.readErr = fmt.Errorf("sensorlink: sensorrun.json is not %s: %v", RunFileSchema, err)
		} else {
			d.Schema = RunFileSchema // 0.1 holds nothing 0.2 reads otherwise
			f.doc = d
		}
	}
	return f
}

func (f *RunFile) add(h *Health) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.healths = append(f.healths, h)
}

func (f *RunFile) addLink(l *Link) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.links = append(f.links, l)
}

func (f *RunFile) put(sensor string, e runFileSensor) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.doc.Sensors[sensor] = &e
}

// write writes the file whole under the next write number (temporary
// file, flush, rename), then saves the number in the cursor of every
// sensor database the file knows. Only the file's own write can fail it:
// a cursor whose save fails is behind the file, which reads as current,
// and its next write of the position carries the number.
func (f *RunFile) write(ctx context.Context) error {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	f.mu.Lock()
	n := f.doc.WriteNo + 1
	d := f.doc
	d.WriteNo = n
	b, err := json.Marshal(&d)
	links := append([]*Link(nil), f.links...)
	f.mu.Unlock()
	if err != nil {
		return err
	}
	if err := writeSynced(f.path, b); err != nil {
		return err
	}
	f.mu.Lock()
	f.doc.WriteNo = max(f.doc.WriteNo, n)
	f.mu.Unlock()
	for _, l := range links {
		_ = l.saveWriteNo(ctx, n)
	}
	return nil
}

func writeSynced(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".sensorrun-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if runFileFault != nil {
		if err := runFileFault(); err != nil {
			return err
		}
	}
	return os.Rename(tmp.Name(), path)
}

// Start applies the file at the node's start, before any connection, to
// each sensor's link (each made with this file's Health): it judges the
// file against the links' cursors, gives each Health what stands, raises
// what does not, and writes the file once under a number above every
// cursor's. A cursor that cannot be read makes its sensor not comparable.
func (f *RunFile) Start(ctx context.Context, links ...*Link) error {
	type db struct {
		l     *Link
		cur   *Cursor
		ok    bool // a cursor read, with its write number
		noPos bool // read without error, with no cursor or its first cursor only
	}
	var dbs []db
	var top uint64
	for _, l := range links {
		c, err := l.readCursor(ctx)
		d := db{l: l, cur: c, ok: err == nil && (c != nil || noCursorTrusted) && !(c != nil && firstCursorReadsLost && firstCursor(c)),
			noPos: err == nil && (c == nil || firstCursor(c) || noPosAnyRead)}
		if d.ok && c != nil {
			top = max(top, c.WriteNo)
		}
		dbs = append(dbs, d)
	}
	f.mu.Lock()
	cause := ""
	switch {
	case f.readErr != nil:
		cause = "unreadable"
	case f.missing && top > 0:
		cause = "lost"
	case !f.missing && (f.doc.WriteNo < top || aboveReadsBehind && f.doc.WriteNo != top):
		cause = "behind"
	}
	if cause != "" && refusalFileFatal {
		f.mu.Unlock()
		return fmt.Errorf("sensorlink: sensorrun.json is %s", cause) // the control: the start fails
	}
	doc := f.doc
	if cause != "" && cause != "behind" {
		doc.Sensors = map[string]*runFileSensor{}
	}
	f.doc.WriteNo = max(f.doc.WriteNo, top)
	f.doc.Sensors = map[string]*runFileSensor{}
	var notComparable []string
	for _, d := range dbs {
		if !d.ok {
			notComparable = append(notComparable, d.l.cfg.SensorID)
		}
	}
	f.startPairs(cause, notComparable, time.Now())
	f.mu.Unlock()
	var errs []error
	for _, d := range dbs {
		h := d.l.opt.Health
		if h == nil {
			continue
		}
		c := cause
		if c == "" && !d.ok {
			c = "not-comparable" // its database lost, absent, unread or without a cursor
		}
		e := doc.Sensors[d.l.cfg.SensorID]
		// Status names the copy only where a hello would take it: at or
		// above the Began of the enrolment handed before the start
		// (Link.fileCopy, SL-R6); with none handed, Began reads 0.
		noPos := d.noPos && (e == nil || e.Run == nil || e.Run.Generation >= d.l.handedBegan() && !(copyStatusAboveOnly && e.Run.Generation == d.l.handedBegan()) || copyStatusAnyGen)
		next := h.start(e, c == "", c == "" || c == "behind", c, d.cur, noPos)
		d.l.startCap() // C8-5's cap takes the file's times and the hold here, not before
		if next != nil {
			errs = append(errs, d.l.saveStart(ctx, next))
		}
		// Any gap held for the floor first, then the node-start gap
		// (CH-45, "At a start"; gapstart.go).
		h.mu.Lock()
		copyAt := h.copyFile
		h.mu.Unlock()
		capped := d.l.nodeStart(ctx, copyAt)
		h.mu.Lock()
		if !capped.IsZero() {
			// The copy as capped, so a kill after the cap loses nothing
			// (D6's B2 on #788, option (a)).
			h.copyFile = capped
		}
		_ = h.pool.Write(ctx, h.cfg.Monotonic(), h.emit) // what the start counted, at the start's time
		if startCopyFromCursor && d.cur != nil && !firstCursor(d.cur) {
			h.runCopy = &runCopy{Generation: d.cur.Generation, RunCounter: d.cur.RunCounter, RunID: d.cur.RunID} // the control
		}
		f.put(d.l.cfg.SensorID, h.entry())
		h.mu.Unlock()
		// Section 1.4's rule for a database that holds a position (fork.go).
		if e != nil && d.ok {
			if g := startFork(d.cur, e.Run, d.l.handedBegan()); g != 0 {
				d.l.forkAtStart(ctx, g)
			}
		}
	}
	if err := f.write(ctx); err != nil {
		errs = append(errs, err)
	} else {
		for _, d := range dbs {
			if h := d.l.opt.Health; h != nil {
				h.mu.Lock()
				h.fileAt, h.fileWritten, h.dirty = h.cfg.Monotonic(), true, false
				h.fileRun, h.fileTotals = h.run, h.totals
				h.mu.Unlock()
			}
		}
	}
	return errors.Join(errs...)
}
