package sensorlink

import (
	"context"
	"fmt"
	"time"

	"otsec.local/otsec/contracts/netobs"
)

// The node's decisions that stop a sensor's link (docs/phase4/D5-sensor-node.md
// section 1.3, "Revocation"; section 1.9 item 5's held and revoked rows;
// CH-37, CH-45; C13 0.2 section 15's V-11 and V-12). P4-4-DE PR 3. Not
// wired (F-027's gate): only the node's sensor manager calls these, and
// only tests hand it a link.

// The two causes a decision of the node's opens (CH-45).
const (
	CauseHeld    = "held"
	CauseRevoked = "revoked"
)

// Test seams, each false in the node: decisionAsLink leaves a decision's
// gap as the link gap the close opened, so its cause stays link (V-11's
// and V-12's control "recorded as link"); decisionAtDecision starts a
// decision's gap at the decision, not at the earlier of W and R (the 20 s
// cases' control); revokedChainCloses lets a chain close a revoked gap as
// covered, and any current heartbeat end it (V-12's control "closed as
// covered on the new key's run").
var decisionAsLink, decisionAtDecision, revokedChainCloses bool

// Hold is a decision of the node's own that stops the sensor's link other
// than a revocation: a fork hold, a pending revocation file (section 1.3's
// fast path), and the other holds of CH-45's held row. It opens a held gap
// from the earlier of W and R, written open at once, or makes held the
// cause of a gap open and not yet written; a gap already written open
// takes held among its causes.
func (l *Link) Hold(ctx context.Context) {
	l.decide(ctx, CauseHeld, 0)
}

// Revoked is a revocation's close (section 1.3, "Revocation" step 2). The
// generation in force, the highest of the enrolment held and of those
// served, is revoked whatever the gap model holds: from now on the link
// refuses a connection under it or one below, and a connection served
// under one since the close is closed with enrolment and waited for (D3's
// B1 on #821). A revoked gap opens as Hold's does, and is closed only by
// the first current heartbeat, showing capture, of a run under a later
// generation, and always unwatched (SL-16; CH-45).
func (l *Link) Revoked(ctx context.Context) {
	g := &l.guard
	g.mu.Lock()
	g.revoked = max(g.revoked, g.enrolled, g.served)
	gen := g.revoked
	var done chan struct{}
	if g.live != nil && g.refusedLocked(g.gen) && !revokedServes {
		g.closeLocked(netobs.CloseEnrolment)
		done = g.done
	}
	g.mu.Unlock()
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
	l.decide(ctx, CauseRevoked, gen)
}

// revokedServes, false in the node, leaves a connection served under the
// revoked generation since the close open (D3's B1 on #821, the control).
var revokedServes bool

func (l *Link) decide(ctx context.Context, cause string, gen uint64) {
	if !l.skewOn() {
		return
	}
	l.gmu.Lock()
	defer l.gmu.Unlock()
	wall, mono := l.now(), l.opt.Monotonic()
	s := &l.skew
	s.mu.Lock()
	s.decideLocked(cause, gen, wall, mono)
	s.mu.Unlock()
	if err := l.gapAct(ctx, nil); err != nil {
		l.raise(AlarmPositionNotSaved, fmt.Sprintf("sensor %s: a gap's raise was not saved: %v", l.cfg.SensorID, err))
	}
}

// decideLocked opens cause's gap, or gives it to the gap open now (CH-45:
// held and revoked are written open when they open); a revocation's gen is
// the generation it ends. The caller holds s.mu.
func (s *skew) decideLocked(cause string, gen uint64, wall time.Time, mono time.Duration) {
	wt := &s.wt
	if cause == CauseRevoked {
		wt.revokedGen = max(wt.revokedGen, gen)
	}
	if decisionAsLink && wt.open != nil {
		return
	}
	if g := wt.open; g != nil {
		g.causes |= gapCauseBit(cause)
		if !g.written {
			g.cause = cause
			if decisionAtDecision {
				g.from = wall
			}
		}
		wt.gapDue = true
		return
	}
	s.openLocked(cause, wall, mono)
	if g := wt.open; g != nil && decisionAtDecision {
		g.from = wall
	}
}

// ReleaseAll releases, untied, every run the sensor's hold still holds,
// each in one release, so no held record is left once a revocation has
// closed the link (section 1.3, "Revocation" step 3). A result that came
// was released when it came. A release that fails is reported; what it
// held stays held, and the next call tries it again.
func (l *Link) ReleaseAll(ctx context.Context) error {
	l.cmu.Lock()
	defer l.cmu.Unlock()
	defer l.syncHold()
	h := l.hold
	var first error
	for _, r := range h.sorted() {
		rec := cloneRec(r.rec)
		switch rec.State {
		case HoldHolding, HoldWaiting:
			if _, err := l.release(ctx, r, rec, h.untied(rec.Flows), nil); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}
