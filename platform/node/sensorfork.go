package node

import (
	"context"
	"io"
	"slices"
	"strconv"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/platform/sensorlink"
)

// The node's fork hold (docs/phase4/D5-sensor-node.md section 1.3, "A
// failed write of fork-held", and section 1.9 item 6; SL-16; D1's rulings
// 7267209461 and 7267677077 on #809; P4-4-DE PR 6c-2b). A fork is named by
// the sensor's link (sensorlink's Link.Forked): a hello closed run-forked,
// or a start found the run file's copy forked from the cursor. The hold
// has three parts:
//   - at the dial: the serve wrapper keeps the pin of a Peer whose
//     generation the link names, and beforeDial refuses a kept pin for the
//     rest of the run, before the asset check and SL-30's count, so no
//     step that reads sensors.json again can restore a dial;
//   - at each full step, after the fold and before the decisions and the
//     dial step: the enrolment of a forked key, every generation from its
//     Began to the live one, is marked fork-held, its pin and the kept pins
//     join ForkPins, sensors.json is written, and the run_forked record
//     the cap still holds is tried again (Link.RetryForked);
//   - in the fold: a sensor.link_refused (run_forked) record holds the key
//     over the same span, and enrol makes a pin in ForkPins fork-held, so
//     the hold goes through a renew.
//
// Not wired (F-027's gate): sdials and slinks are set only by tests.

// Test seams of the fork hold, each false in the node: forkClearOnly keeps
// no pin at the dial, so the wrapper only clears the target; forkDialByBool
// refuses a dial while the link's ForkHeld is set, whatever the pin;
// forkMarkMemOnly marks nothing in the sensor state, so the hold is the
// dial's, in memory only; forkNoRetry tries no record again; forkFieldUnread
// marks from the kept pins only, never from the link's forked generations;
// forkKeptPinsUnread marks from the link's forked generations only, never
// from the kept pins (D3's B1 on #837); foldIgnoresForked folds no
// sensor.link_refused, as main did; enrolIgnoresForkPins enrols a pin in
// ForkPins live. The span's, one site each (D6's B3 on #837): foldAnyGen
// and markAnyGen hold an enrolment on a fork of any generation, in the fold
// and at the step's mark of the link's field; foldOwnGenOnly and
// markOwnGenOnly hold it only on a fork of its own generation.
var forkClearOnly, forkDialByBool, forkMarkMemOnly, forkNoRetry, forkFieldUnread, forkKeptPinsUnread bool
var foldIgnoresForked, enrolIgnoresForkPins bool
var foldAnyGen, markAnyGen, foldOwnGenOnly, markOwnGenOnly bool

// forkServe is the dialer's serve function: sd's, then, when the link names
// the Peer's generation as forked, the Peer's pin kept for the rest of the
// run and the target cleared. It runs on the dialer's goroutine, so the
// next BeforeDial of that goroutine sees the pin.
func forkServe(sd *sensorDial, l *sensorlink.Link) func(ctx context.Context, p sensorlink.Peer, conn io.ReadWriter) error {
	serve := sd.serve
	return func(ctx context.Context, p sensorlink.Peer, conn io.ReadWriter) error {
		err := serve(ctx, p, conn)
		if l != nil && slices.Contains(l.Forked(), p.Generation()) {
			if !forkClearOnly {
				sd.keepForkPin(p.Pin())
			}
			sd.target.Store(nil)
		}
		return err
	}
}

// keepForkPin keeps pin as held for a fork for the rest of the run.
func (sd *sensorDial) keepForkPin(pin string) {
	sd.forkMu.Lock()
	defer sd.forkMu.Unlock()
	if !slices.Contains(sd.forkPins, pin) {
		sd.forkPins = append(sd.forkPins, pin)
	}
}

// forkHeld reports whether pin is held for a fork in this run.
func (sd *sensorDial) forkHeld(pin string) bool {
	sd.forkMu.Lock()
	defer sd.forkMu.Unlock()
	return slices.Contains(sd.forkPins, pin)
}

func (sd *sensorDial) keptForkPins() []string {
	sd.forkMu.Lock()
	defer sd.forkMu.Unlock()
	return slices.Clone(sd.forkPins)
}

// stepForks is the manager's step of the fork hold, for each sensor link.
func (r *Runtime) stepForks(ctx context.Context) {
	m := r.smgr
	st := m.sstate
	for id, l := range m.slinks {
		if ctx.Err() != nil {
			return
		}
		if !forkNoRetry {
			l.RetryForked(ctx)
		}
		sd := m.sdials[id]
		var pins []string
		if sd != nil && !forkKeptPinsUnread {
			pins = sd.keptForkPins()
		}
		if st != nil && st.loaded && !forkFieldUnread {
			if e := st.file.Sensors[id]; e != nil {
				for _, g := range l.Forked() {
					if forkSpan(e, g, markAnyGen, markOwnGenOnly) {
						pins = append(pins, e.SensorSPKI)
					}
				}
			}
		}
		changed := false
		for _, p := range pins {
			if sd != nil {
				sd.keepForkPin(p)
			}
			if st != nil && st.loaded && !forkMarkMemOnly && st.holdForkPin(p) {
				changed = true
			}
		}
		if changed {
			r.saveSensorState(ctx, st, true)
		}
	}
}

// forkSpan reports whether a fork of generation g holds enrolment e: g is
// of e's key, from e's Began to e's generation, since a renew keeps the
// pin and Began and a new, a rekey and a replace begin again (D1's
// 7267209461 item 2). anyGen and ownGenOnly are a site's test seams.
func forkSpan(e *sensorEnrolment, g uint64, anyGen, ownGenOnly bool) bool {
	switch {
	case anyGen:
		return true
	case ownGenOnly:
		return g == e.Generation
	}
	return e.Began <= g && g <= e.Generation
}

// holdForkPin puts pin in ForkPins, never removed, and marks fork-held each
// live enrolment of it. It reports whether the state changed.
func (st *sensorState) holdForkPin(pin string) bool {
	f := &st.file
	changed := false
	if !slices.Contains(f.ForkPins, pin) {
		f.ForkPins = append(f.ForkPins, pin)
		changed = true
	}
	for _, e := range f.Sensors {
		if e.SensorSPKI == pin && e.State == sensorLive {
			e.State = sensorForkHeld
			changed = true
		}
	}
	return changed
}

// forkRecord folds a sensor.link_refused (run_forked) record: the
// enrolment its sensor holds when the fold reads the record, when the
// record's generation is of its key, is held, and its pin joins ForkPins.
// At a restart's fold that is the enrolment at that point in the chain. In
// the run it can be a later one: the manager applies its own
// sensor.enrolled at once, so a rekey decided after a fork and before the
// fold reads the fork's record leaves the record below the new Began, and
// the fold holds nothing. The forked pin then reaches ForkPins from the
// pin the dial kept, at the step (stepForks; D3's B1 on #837).
func (st *sensorState) forkRecord(rec *audit.Record) {
	if foldIgnoresForked || rec.ReasonCode != audit.RefusedRunForked || rec.Target == nil || rec.Sensor == nil {
		return
	}
	g, err := strconv.ParseUint(rec.Sensor.Generation, 10, 64)
	if err != nil {
		return // checked by Validate
	}
	if e := st.file.Sensors[rec.Target.SensorID]; e != nil && forkSpan(e, g, foldAnyGen, foldOwnGenOnly) {
		st.holdForkPin(e.SensorSPKI)
	}
}
