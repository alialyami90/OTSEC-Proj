package sensorlink

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// SL-30's dial limit in sensorrun.json (docs/phase4/D5-sensor-node.md
// section 1.1, "The dial limit before a sensor has answered"; P4-4-DE PR
// 6b). For each pair of an enrolled address and pin, until a cursor of the
// live generation proves it, the node makes at most DialsBeforeAnswer
// dials; each is counted, written and synced, and its write number
// committed in the dialled sensor's own database, before the TCP connect.
//
// A pair is listed in the file when an enrolment names it (RegisterPair,
// before the succeeded sensor.enrolled); a pair the file does not list
// reads as spent, so a file that is unreadable, lost or behind, which
// Start empties of pairs, dials nothing to a pair that has not answered.
// A sensor whose database cannot be compared at the start has its pairs
// marked spent in the file Start writes, before any database is created
// again, so "spent" holds across restarts until a re-arm (RearmGrant).
//
// Not wired (F-027's gate): only the node's tests hand the manager a run
// file.

// DialsBeforeAnswer is SL-30's three.
const DialsBeforeAnswer = 3

// AlarmDialLimit: a pair that has not answered has no dial left, or its
// count could not be read or saved, so the node does not dial that sensor
// until an administrator acts (SL-30).
const AlarmDialLimit = "sensor-dial-limit"

// ErrDialLimit is BeforeDial's refusal of a pair with no dial left.
var ErrDialLimit = errors.New("sensorlink: the pair has no dial left under SL-30, or its count is unread")

// pairCount is one pair's count: the dials made before it answered, its
// proof, and the sensor_ids whose enrolments name it.
type pairCount struct {
	Dials   int      `json:"dials"`
	Proven  bool     `json:"proven"`
	Sensors []string `json:"sensors"`
}

// rearmSet is the re-arm's spent set: the request files' hashes, and when
// the set was last rebuilt (RFC 3339, UTC). A request whose own time is
// before Rebuilt is refused.
type rearmSet struct {
	Spent   []string `json:"spent"`
	Rebuilt string   `json:"rebuilt"`
}

func pairKey(a netip.AddrPort, pin string) string {
	if pairByAddrOnly {
		return a.String()
	}
	return a.String() + " " + pin
}

// noRun is the run of a first cursor (RunFile.SaveFirstCursor): a fixed UUID
// of the form the cursor admits, at generation 0, below every enrolment's
// Began, so no hello reads it as a position and it proves no pair.
const noRun = "00000000-0000-4000-8000-000000000000"

// firstCursor reports whether c is a first cursor: generation 0, which no
// cursor a hello saves holds, and noRun.
func firstCursor(c *Cursor) bool { return c.Generation == 0 && c.RunID == noRun }

// Test seams, each false in the node: dialCountAfter allows the dial with
// no count taken and nothing saved; dialUnlistedFresh reads a pair the file
// does not list as three dials left; dialSaveErrIgnored dials when the
// file's write fails, and dialCommitErrIgnored when the write number's
// commit in the sensor's database fails; dialAnyCursorProves takes a
// cursor of any generation as proof; proofNeedsListing reads the listing
// before the proof, so a pair the file does not list is spent even when a
// cursor of the live generation proves it; firstCursorBeforeFile commits a
// first cursor at the link's write number with no write of the file first.
var dialCountAfter, dialUnlistedFresh, dialSaveErrIgnored, dialCommitErrIgnored, dialAnyCursorProves bool
var proofNeedsListing, firstCursorBeforeFile bool

// firstCursorWriteErrIgnored is a test seam, false in the node: the first
// cursor is committed after the file's write failed (D6's N12 on #830).
var firstCursorWriteErrIgnored bool

// firstCursorOwes is a test seam, false in the node: a new run's hello
// over a first cursor reads it as a run replaced (acceptHello).
var firstCursorOwes bool

// Test seams of Start's judgement, each false in the node: rearmStartFresh
// keeps the spent set of a file that is unreadable, lost or behind;
// pairsKeptBehind keeps the pairs of a file that is behind; lostDBTrusted
// marks nothing spent for a sensor whose database cannot be compared.
var rearmStartFresh, pairsKeptBehind, lostDBTrusted bool

// Test seams of P4-4-DE PR 6c-1, each false in the node: noCursorTrusted
// takes a database with no cursor as comparable, at write number 0
// (SL-T23 (q)'s second control); aboveReadsBehind reads a file above the
// highest cursor's write number as behind (SL-T23 (r)'s second case's
// control, D3's clause); firstCursorReadsLost reads a database holding
// only its first cursor as lost (SL-T23 (r)'s third case's control);
// pairByAddrOnly keys a count by the address alone (SL-T23 (g)'s
// control); pairCreateIgnored lists a pair the file does not list
// whatever create says, a renew's included (SL-T23 (n)'s control for a
// renew after a lost file; D6's accepted survivor on #830); proofMemOnly
// takes no proof from the cursor or the file, as a proof kept in memory
// reads after a restart (SL-T23 (e)'s control).
var noCursorTrusted, aboveReadsBehind, firstCursorReadsLost, pairByAddrOnly, pairCreateIgnored, proofMemOnly bool

// startPairs applies Start's judgement to the pairs and the spent set: a
// file that is not usable lists no pair, and its spent set is rebuilt at
// now; a sensor that cannot be compared has its pairs marked spent. The
// caller holds f.mu.
func (f *RunFile) startPairs(cause string, notComparable []string, now time.Time) {
	if f.doc.Pairs == nil {
		f.doc.Pairs = map[string]*pairCount{}
	}
	if cause != "" && !(cause == "behind" && pairsKeptBehind) {
		f.doc.Pairs = map[string]*pairCount{}
		if !rearmStartFresh || f.doc.Rearm == nil {
			f.doc.Rearm = &rearmSet{Rebuilt: now.UTC().Format(time.RFC3339Nano)}
		}
	}
	if f.doc.Rearm == nil {
		f.doc.Rearm = &rearmSet{Rebuilt: now.UTC().Format(time.RFC3339Nano)}
	}
	for _, p := range f.doc.Pairs {
		if lostDBTrusted {
			break
		}
		for _, s := range notComparable {
			if slices.Contains(p.Sensors, s) {
				p.Dials, p.Proven = DialsBeforeAnswer, false
			}
		}
	}
}

// RegisterPair lists the pair an enrolment of sensorID names, at no dial
// made, when the file does not list it and create is set (a new, a rekey
// or a replace); a renew never creates one, so a pair a lost file dropped
// stays spent. It names sensorID on the pair, and writes the file when it
// changed. The node calls it before the succeeded sensor.enrolled.
func (f *RunFile) RegisterPair(ctx context.Context, sensorID string, a netip.AddrPort, pin string, create bool) error {
	f.mu.Lock()
	if f.doc.Pairs == nil {
		f.doc.Pairs = map[string]*pairCount{}
	}
	k := pairKey(a, pin)
	p := f.doc.Pairs[k]
	changed := false
	if p == nil && (create || pairCreateIgnored) {
		p = &pairCount{}
		f.doc.Pairs[k] = p
		changed = true
	}
	if p != nil && !slices.Contains(p.Sensors, sensorID) {
		p.Sensors = append(p.Sensors, sensorID)
		changed = true
	}
	f.mu.Unlock()
	if !changed {
		return nil
	}
	return f.write(ctx)
}

// BeforeDial is SL-30 before one dial of t to link l's sensor: a pair a
// cursor of t's generation proves dials at the ordinary rule, whether or
// not the file lists it, and is then listed as proven (section 1.1: the
// count is spent "unless a cursor of the live generation proves the
// pair"; D6's B1 on #830); any other takes one of its three, written and
// synced, with the write number then committed in l's own database.
// ErrDialLimit, or the save's error, forbids the dial. Only one BeforeDial
// runs at a time.
func (f *RunFile) BeforeDial(ctx context.Context, l *Link, t DialTarget) error {
	f.dmu.Lock()
	defer f.dmu.Unlock()
	cur, err := l.readCursor(ctx)
	if err != nil {
		return fmt.Errorf("%w: the sensor's cursor cannot be read: %v", ErrDialLimit, err)
	}
	if cur == nil {
		// A database created again after a loss: its first cursor comes
		// after the file's write that holds its pairs' spent marks
		// (section 1.1, "Spent holds across any number of restarts").
		if err := f.SaveFirstCursor(ctx, l); err != nil {
			return fmt.Errorf("%w: the sensor's first cursor was not saved: %v", ErrDialLimit, err)
		}
		if cur, err = l.readCursor(ctx); err != nil || cur == nil {
			return fmt.Errorf("%w: the sensor's database holds no cursor", ErrDialLimit)
		}
	}
	k := pairKey(t.Addr, t.Pin)
	proves := !firstCursor(cur) && (cur.Generation == t.Generation || dialAnyCursorProves) && !proofMemOnly
	f.mu.Lock()
	p := f.doc.Pairs[k]
	if p != nil && proofMemOnly {
		p.Proven = false
	}
	if p == nil && (proves && !proofNeedsListing || dialUnlistedFresh) {
		p = &pairCount{Sensors: []string{t.SensorID}}
		f.doc.Pairs[k] = p
	}
	if p == nil {
		f.mu.Unlock()
		return fmt.Errorf("%w: sensorrun.json does not list %s", ErrDialLimit, k)
	}
	switch {
	case p.Proven || proves:
		changed := !p.Proven
		p.Proven = true
		f.mu.Unlock()
		if !changed {
			return nil
		}
		return f.write(ctx) // the proof kept; a failed write costs nothing here
	case p.Dials >= DialsBeforeAnswer:
		f.mu.Unlock()
		return fmt.Errorf("%w: %d dials made to %s, none answered", ErrDialLimit, p.Dials, k)
	}
	if dialCountAfter {
		f.mu.Unlock()
		return nil
	}
	p.Dials++
	f.mu.Unlock()
	if err := f.write(ctx); err != nil && !dialSaveErrIgnored {
		f.mu.Lock()
		p.Dials--
		f.mu.Unlock()
		return fmt.Errorf("sensorlink: the dial's count was not saved: %w", err)
	}
	f.mu.Lock()
	n := f.doc.WriteNo
	f.mu.Unlock()
	if err := l.saveWriteNoNow(ctx, n); err != nil && !dialCommitErrIgnored {
		return fmt.Errorf("sensorlink: the dial's write number was not committed in the sensor's database: %w", err)
	}
	return nil
}

// SaveFirstCursor is the first cursor of l's sensor database when it holds
// none (enrolment step 3, section 1.3; SL-30): the file is written first,
// synced, with whatever spent marks Start gave l's pairs, and only then is
// the first cursor committed, carrying that write's number, so a copy of
// the file from before that write reads as behind (section 1.1, "Spent
// holds across any number of restarts"; D6's B2 on #830). A failed write
// saves no cursor. A database that holds a cursor is left as it is.
func (f *RunFile) SaveFirstCursor(ctx context.Context, l *Link) error {
	cur, err := l.readCursor(ctx)
	if err != nil || cur != nil {
		return err
	}
	var n uint64
	if !firstCursorBeforeFile {
		if err := f.write(ctx); err != nil && !firstCursorWriteErrIgnored {
			return fmt.Errorf("sensorrun.json was not written before the first cursor: %w", err)
		}
		f.mu.Lock()
		n = f.doc.WriteNo
		f.mu.Unlock()
	}
	return l.saveFirstCursor(ctx, n)
}

// Dials is the count of the pair a and pin, and whether the file lists it
// and it is proven: for status and tests.
func (f *RunFile) Dials(a netip.AddrPort, pin string) (dials int, listed, proven bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := f.doc.Pairs[pairKey(a, pin)]
	if p == nil {
		return 0, false, false
	}
	return p.Dials, true, p.Proven
}

// ErrRearmRefused is a re-arm request the spent set refuses: spent before,
// or written before the set was last rebuilt.
var ErrRearmRefused = errors.New("sensorlink: the re-arm request is spent, or older than the spent set")

// RearmSpend records a re-arm request's hash as spent, written and synced,
// before anything is granted: a request spent before, or whose own time at
// is before the set's rebuild, is refused (section 1.1, "The re-arm").
func (f *RunFile) RearmSpend(ctx context.Context, hash string, at time.Time) error {
	f.mu.Lock()
	if f.doc.Rearm == nil {
		f.doc.Rearm = &rearmSet{Rebuilt: time.Now().UTC().Format(time.RFC3339Nano)}
	}
	rb, err := time.Parse(time.RFC3339Nano, f.doc.Rearm.Rebuilt)
	if err != nil || slices.Contains(f.doc.Rearm.Spent, hash) || at.Before(rb) {
		f.mu.Unlock()
		return ErrRearmRefused
	}
	f.doc.Rearm.Spent = append(f.doc.Rearm.Spent, hash)
	f.mu.Unlock()
	if err := f.write(ctx); err != nil {
		f.mu.Lock()
		f.doc.Rearm.Spent = slices.DeleteFunc(f.doc.Rearm.Spent, func(s string) bool { return s == hash })
		f.mu.Unlock()
		return err
	}
	return nil
}

// rearmGrantRollback is a test seam, false in the node: RearmGrant puts
// the old count back when its write fails, as RearmSpend does (D6's B4 on
// #833).
var rearmGrantRollback bool

// RearmGrant gives the pair three dials again, written and synced, after
// its request was spent and its record made durable. A pair the file does
// not list is listed for sensorID. A failed write leaves the grant in
// memory: its record may already be written, and BeforeDial writes the
// grant with the dial's count before that dial.
func (f *RunFile) RearmGrant(ctx context.Context, sensorID string, a netip.AddrPort, pin string) error {
	f.mu.Lock()
	k := pairKey(a, pin)
	p := f.doc.Pairs[k]
	if p == nil {
		p = &pairCount{}
		f.doc.Pairs[k] = p
	}
	old := p.Dials
	p.Dials = 0
	if !slices.Contains(p.Sensors, sensorID) {
		p.Sensors = append(p.Sensors, sensorID)
	}
	f.mu.Unlock()
	err := f.write(ctx)
	if err != nil && rearmGrantRollback {
		f.mu.Lock()
		p.Dials = old
		f.mu.Unlock()
	}
	return err
}
