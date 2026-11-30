package sensorlink

import (
	"context"
	"slices"

	"otsec.local/otsec/contracts/audit"
)

// The link's half of the node's fork hold (docs/phase4/D5-sensor-node.md
// sections 1.3 and 1.4; SL-16; D1's rulings 7267209461 and 7267677077 on
// #809; P4-4-DE PR 6c-2b). The link names each generation that forked: a
// hello closed run-forked under that generation's enrolment, or a start
// found the run file's copy of the cursor's run under another run_id. The
// node's manager reads the names (Forked) and holds the forked key; the
// node's dial wrapper reads them as each connection ends. Not wired
// (F-027's gate): only the node's tests hand the manager a link.

// forked names gen as forked. The caller holds no lock of the link's.
func (l *Link) forked(gen uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.conn.ForkHeld = true
	if !slices.Contains(l.forks, gen) {
		l.forks = append(l.forks, gen)
	}
}

// Forked returns the generations named as forked since the link was made,
// in the order found.
func (l *Link) Forked() []uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.forks)
}

// RetryForked writes, for each generation named as forked, the run_forked
// count that C8-5's cap holds, after a write that failed (K1) or one the
// cap held back, when the cap allows a record now. It counts no new refusal. The manager calls
// it at each full step, so the record the fold derives the hold from is
// written once the audit stream takes it (D1's 7267209461 item 3). The
// start hold never holds run_forked, so a count whose write failed under
// it is written at the next step; a count held back by the stretch or the
// hour waits, as any refusal's does (D1's 7290507679 items 1 and 3 on
// #809).
func (l *Link) RetryForked(ctx context.Context) {
	for _, g := range l.Forked() {
		l.writeRefused(ctx, audit.RefusedRunForked, g, false)
	}
}

// startForkOff is a test seam, false in the node: a start compares the run
// file's copy with the cursor only when the database holds no position, as
// main did before P4-4-DE PR 6c-2b. higherCopyOff, false too, judges a
// hello against the cursor whatever the copy holds. startCopyFromCursor,
// false too, writes the cursor's run over the copy at the start.
var startForkOff, higherCopyOff, startCopyFromCursor bool

// The retry's seams, each false in the node: retryRaisesAgain raises
// sensor-state-not-durable at each failed retry, once a step;
// retryNeverRaises raises nothing at a retry's failure, even the first
// for the count held; retryIgnoresCap writes a retry whatever C8-5's cap
// holds (D6's B1 on #837).
var retryRaisesAgain, retryNeverRaises, retryIgnoresCap bool

// The seams of section 1.4's guards at a start, each false in the node
// (D3's N2 and D6's B2 and N1 on #837): startForkBelowBegan names a fork
// for a cursor below Began; startForkAnyRunID names one under the
// cursor's own run_id too; startForkNoHold opens no held gap for a fork a
// start found; higherCopyAnyGen takes a higher copy of any generation;
// higherCopyBelowBegan takes one for a cursor below Began.
var startForkBelowBegan, startForkAnyRunID, startForkNoHold, higherCopyAnyGen, higherCopyBelowBegan bool

// startForkCapSkipped, false in the node, writes a fork a start found
// whatever C8-5's hour holds (leg 7 (a)'s control; P4-4-DE PR 6c-4).
var startForkCapSkipped bool

// startFork is section 1.4's rule at a start for a database that holds a
// position: a copy of the cursor's own generation, at or above the Began
// of the enrolment handed, at the cursor's run counter under another
// run_id, is a fork. A copy of another generation reads as none (SL-R6;
// D1's 7267209461 item 4). It reports the generation that forked, 0 for
// none.
func startFork(cur *Cursor, c *runCopy, began uint64) uint64 {
	if startForkOff || cur == nil || firstCursor(cur) || c == nil || c.Generation != cur.Generation || cur.Generation < began && !startForkBelowBegan {
		return 0
	}
	if c.RunCounter == cur.RunCounter && (c.RunID != cur.RunID || startForkAnyRunID) {
		return cur.Generation
	}
	return 0
}

// forkAtStart is a fork a start found: named, held as a hello's fork is
// (a held gap; CH-45, V-11), and written as the same run_forked record
// under the same cap (D1's 7267677077 item 3).
func (l *Link) forkAtStart(ctx context.Context, gen uint64) {
	l.forked(gen)
	if !startForkNoHold {
		l.Hold(ctx)
	}
	if startForkCapSkipped {
		l.rcap.mu.Lock()
		delete(l.rcap.last, refusalKey(gen, audit.RefusedRunForked)) // the control
		l.rcap.mu.Unlock()
	}
	l.refusedCode(ctx, audit.RefusedRunForked, gen)
}

// higherCopy is the run file's copy when the database holds a position of
// the copy's own generation, at or above began, and the copy's run counter
// is above the cursor's: the higher copy, which the hello is judged
// against (section 1.4, "At start the node takes the higher copy"). A
// resume of the copy's run starts from seq 0 with a D of 0 and no spans,
// as a lost database's does (SL-31). nil otherwise.
func (l *Link) higherCopy(cur *Cursor, began uint64) *runCopy {
	if higherCopyOff || cur == nil || firstCursor(cur) || cur.Generation < began && !higherCopyBelowBegan || l.opt.Health == nil {
		return nil
	}
	c := l.opt.Health.copyOfRun()
	if c == nil || c.Generation != cur.Generation && !higherCopyAnyGen || c.RunCounter <= cur.RunCounter {
		return nil
	}
	l.opt.Health.nameCopy(c)
	return c
}
