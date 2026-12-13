package sensorlink

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"otsec.local/otsec/contracts/netobs"
)

// The enrolment the node hands the link (docs/phase4/D5-sensor-node.md
// section 1.3, "Enrolment" step 6, and section 1.9 item 5; C13 CH-6,
// CH-12 and CH-45's link row; P4-4-DE PR 2, option (A) of D1's ruling
// 7242591601 on #809). Not wired (F-027's gate): only tests call these.
//
//   - SetEnrolment, before the node's start (RunFile.Start): its
//     enrolled_at is the node-start gap's bound when the node holds no W
//     and no copy (gapstart.go). It opens nothing.
//   - Enrol, at an enrolment applied while the node runs: with no W held
//     and no gap open, the never-watched gap opens from its enrolled_at,
//     cause link, with from_bound (V-15). With a gap standing it moves
//     nothing: that gap keeps the from_utc it opened with, the enrolled_at
//     of the enrolment in force then, so one closed record pairs every
//     open record of it (CH-45's pairing rule; D4's 7242369702 on #809).
//     No cause is added for an enrolment: an enrolment is none of CH-45's
//     nine.
//   - NodeHello is CH-6's node-hello for an enrolment: taken only from a
//     saved position at or above the generation the position began at;
//     with the sensor's database lost (no cursor, or its first cursor
//     only), from the run file's copy of the run at seq 0, when the copy
//     is at or above that generation (CH-6's third bullet; SL-31; H-9).
//   - ReplaceTail is CH-12's count at a replace: the old generation's
//     unsent tail, the last newest_seq the old host stated less T, both
//     from the cursor, so it survives a node restart since the last
//     connection (H-11).

// Test seams, each false in the node: enrolNoGap opens no gap at an
// enrolment applied while the node runs (V-15's control: a gap only at a
// connection's end or a failed dial); enrolGapReopen moves a standing
// gap's start to each enrolment's enrolled_at and writes it open again
// (option (A)'s control); startEnrolledEpoch starts a gap with no W and no
// copy from the epoch, the enrolment's enrolled_at ignored (main's, V-9's
// second case's control); startEnrolledAny starts it from enrolled_at
// whatever its value, a later bound included (D4-132 item 6.1's branch);
// copyNoBound leaves a standing never-watched gap's start out of the run
// file's copy (CH-18's item for option (A)); closeNoR leaves R unset at an
// unwatched close when none was held (V-15's second case's control);
// tailMemOnly counts a replace's tail from the newest_seq this process
// read, not the cursor's (H-11's control); replacedDropped saves a new
// run's cursor over one that owes events without writing them (H-8
// (iii)'s control).
var enrolNoGap, enrolGapReopen, startEnrolledEpoch, startEnrolledAny, copyNoBound, closeNoR, tailMemOnly, replacedDropped bool

// Test seams of H-9, each false in the node: copyAnyGen takes the run
// file's copy whatever its generation; copyNoTaken judges a hello against
// the copy but names it in no taken; copyAtBeganNone reads a copy at
// exactly the generation the position began at as none (D3's N1 and D6's
// N2 on #831).
var copyAnyGen, copyNoTaken, copyAtBeganNone bool

// Test seams of the start's status, each false in the node:
// copyStatusAnyGen names the run file's copy whatever its generation
// (D6's N8 on #831); noPosAnyRead reads any database read without error as
// holding no position (D6's N9, mutant M14); copyStatusAboveOnly names it
// only above the handed Began, not at it (D6's N11, mutant M16).
var copyStatusAnyGen, noPosAnyRead, copyStatusAboveOnly bool

// SetEnrolment hands the link the enrolment in force before the node's
// start. It opens nothing.
func (l *Link) SetEnrolment(en Enrolment) {
	l.enrolledGen(en.Generation)
	s := &l.skew
	s.mu.Lock()
	defer s.mu.Unlock()
	s.wt.en = en
}

// handedBegan is the Began of the enrolment handed to the link, 0 when
// none was.
func (l *Link) handedBegan() uint64 {
	s := &l.skew
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.wt.en.Began
}

// Enrol hands the link an enrolment applied while the node runs, and opens
// the never-watched gap from its enrolled_at when the node holds no W and
// no gap stands.
func (l *Link) Enrol(ctx context.Context, en Enrolment) {
	l.enrolledCap()
	if !l.skewOn() {
		l.SetEnrolment(en)
		return
	}
	l.enrolledGen(en.Generation)
	l.gmu.Lock()
	defer l.gmu.Unlock()
	wall, mono := l.now(), l.opt.Monotonic()
	s := &l.skew
	s.mu.Lock()
	s.wt.en = en
	if !enrolNoGap {
		s.neverWatchedLocked(wall, mono)
	}
	s.mu.Unlock()
	if err := l.gapAct(ctx, nil); err != nil {
		l.raise(AlarmPositionNotSaved, fmt.Sprintf("sensor %s: a gap's raise was not saved: %v", l.cfg.SensorID, err))
	}
}

// neverWatchedLocked opens the never-watched gap from the enrolment's
// enrolled_at (CH-45's link row). The caller holds s.mu.
func (s *skew) neverWatchedLocked(wall time.Time, mono time.Duration) {
	wt := &s.wt
	if gapsOff || !wt.w.IsZero() || wt.en.EnrolledAt.IsZero() {
		return
	}
	if g := wt.open; g != nil {
		if enrolGapReopen && g.bound {
			g.from, _ = wt.enrolledBound(wall)
			g.written, g.gen = false, wt.en.Generation
		}
		return
	}
	from, stepped := wt.enrolledBound(wall)
	wt.obsSeen = false
	wt.open = &openGap{from: from, cause: CauseLink, causes: gapCauseBit(CauseLink), openMono: mono,
		wMono: min(mono-wall.Sub(from), mono), stepped: stepped, bound: true, gen: wt.en.Generation, enrolled: !stepped}
	wt.gapDue = true
}

// enrolledBound is the bound enrolled_at gives on the wall clock as it now
// is: enrolled_at at or before it, and otherwise the epoch, marked, since
// a time later than the wall clock was written before a step back and
// bounds nothing on the clock as it now is (D4-132 item 6.1's rule for the
// copy, applied to enrolled_at).
func (wt *watch) enrolledBound(wall time.Time) (from time.Time, stepped bool) {
	ea := wt.en.EnrolledAt
	if ea.After(wall) && !startEnrolledAny {
		wt.owedStep += ea.Sub(wall)
		return time.Unix(0, 0).UTC(), true
	}
	return ea, false
}

// NodeHello is CH-6's node-hello for en: taken names the saved position
// only when its generation is at or above en.Began (CH-12, SL-R6).
func (l *Link) NodeHello(ctx context.Context, en Enrolment) (*netobs.NodeHello, error) {
	cur, err := l.readCursor(ctx)
	if err != nil {
		return nil, err
	}
	m := &netobs.NodeHello{Schema: netobs.Identifier02, Type: netobs.TypeNodeHello, SensorID: en.SensorID, Generation: strconv.FormatUint(en.Generation, 10)}
	if c := l.higherCopy(cur, en.Began); c != nil {
		// A higher copy is the position, at seq 0 (section 1.4; fork.go).
		m.Taken = &netobs.Taken{RunCounter: strconv.FormatUint(c.RunCounter, 10), RunID: c.RunID, Seq: "0"}
	} else if cur != nil && cur.RunID != "" && cur.Generation >= en.Began {
		m.Taken = &netobs.Taken{RunCounter: strconv.FormatUint(cur.RunCounter, 10), RunID: cur.RunID, Seq: strconv.FormatUint(cur.Taken, 10)}
	} else if c := l.fileCopy(cur, en.Began); c != nil && !copyNoTaken {
		m.Taken = &netobs.Taken{RunCounter: strconv.FormatUint(c.RunCounter, 10), RunID: c.RunID, Seq: "0"}
	}
	return m, m.Validate()
}

// fileCopy is the run file's copy of the run for a sensor whose database
// holds no position, cur nil or its first cursor (SL-31; section 1.4, "A
// sensor database lost where a position existed"): nil when there is no
// copy, or when the copy is from below began, the generation at which the
// position began, which reads as none (SL-R6). A copy at began is the
// position: a new enrolment's own run. Status names each copy it returns
// (Health.nameCopy).
func (l *Link) fileCopy(cur *Cursor, began uint64) *runCopy {
	if cur != nil && !firstCursor(cur) || l.opt.Health == nil {
		return nil
	}
	c := l.opt.Health.copyOfRun()
	if c == nil || (c.Generation < began || copyAtBeganNone && c.Generation == began) && !copyAnyGen {
		return nil
	}
	l.opt.Health.nameCopy(c)
	return c
}

// ReplaceTail writes CH-12's count at a replace to generation gen: the
// saved run's last newest_seq less T, as a sensor.run-loss through
// Options.Owed. Nothing is written when the cursor holds no run or no tail,
// or when its run is of gen or later: a new host's run is never counted as
// the old one's (D3's N1 on #813).
func (l *Link) ReplaceTail(ctx context.Context, gen uint64) error {
	cur, err := l.readCursor(ctx)
	if err != nil {
		return err
	}
	if cur == nil || cur.RunID == "" || cur.Generation >= gen {
		return nil
	}
	newest := cur.NewestSeq
	if tailMemOnly {
		newest = l.newestRead.Load()
	}
	if newest <= cur.Taken {
		return nil
	}
	if l.opt.Owed == nil {
		return errors.New("sensorlink: no writer for the health stream")
	}
	return l.opt.Owed(ctx, Owed{Generation: cur.Generation, RunCounter: cur.RunCounter, RunID: cur.RunID, Tail: newest - cur.Taken})
}

// enrolledGen: from now on the link refuses a connection under a
// generation below gen, the handed enrolment's (D3's B1 on #821).
func (l *Link) enrolledGen(gen uint64) {
	g := &l.guard
	g.mu.Lock()
	defer g.mu.Unlock()
	g.enrolled = max(g.enrolled, gen)
}
