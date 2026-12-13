package sensorlink

import (
	"context"
	"maps"
	"strconv"
	"strings"
	"sync"
	"time"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/netobs"
)

// sensor.link_refused's map and cap (docs/phase4/D5-sensor-node.md section
// 1.9 item 6; C8-4, C8-5, C8-7; C8 0.13's F1 and K1, D4-107 item 2).
// P4-4-DE PR 3. Not wired (F-027's gate): the node's writer is
// Options.Refused, which only tests set. The dialer's two codes, peer_key
// and expired, are the dialer's verdicts (dial.go, refusedCode).

// verdict is a typed verdict of the intake that can end in a refusal
// record: never a close reason, which is not a C8 code.
type verdict string

const (
	// verdictHello is JudgeHello's close (CH-13).
	verdictHello verdict = "hello"
	// verdictTickSensorID is TickVerdict.SensorID: a tick under another
	// sensor_id (CH-8).
	verdictTickSensorID verdict = "tick-sensor-id"
	// verdictPlaceSensorID is PlaceRecord's PlaceSensorID: a record under
	// another sensor_id, refused with the connection left open (CH-14).
	verdictPlaceSensorID verdict = "place-sensor-id"
)

// refusalMap is C8 0.13's F1 map: for each close reason of the node's
// set, total over netobs.NodeCloseReasons, and for "" (a refusal that
// leaves the connection open), the typed verdicts that write
// sensor.link_refused, each with its C8-4 code in reason_code's form. A row
// that is empty writes no record (C8-7).
var refusalMap = map[string]map[verdict]string{
	netobs.CloseHello:            {},
	netobs.CloseHelloTimeout:     {},
	netobs.CloseBinding:          {verdictHello: audit.RefusedBinding},
	netobs.CloseRunRegressed:     {verdictHello: audit.RefusedRunRegressed},
	netobs.CloseRunForked:        {verdictHello: audit.RefusedRunForked},
	netobs.CloseRun:              {},
	netobs.CloseTick:             {verdictTickSensorID: audit.RefusedSensorID},
	netobs.CloseIdle:             {},
	netobs.CloseFrameTooLarge:    {},
	netobs.CloseStore:            {},
	netobs.ClosePositionNotSaved: {},
	netobs.CloseSecondConnection: {},
	netobs.CloseEnrolment:        {},
	netobs.CloseShutdown:         {},
	netobs.CloseStateUnread:      {},
	"":                           {verdictPlaceSensorID: audit.RefusedSensorID},
}

// The F1 map's three controls (D4-107 item 2), each false in the node:
// refusalByClose maps by the close reason alone, whatever the verdict;
// refusalNoPlace drops the PlaceSensorID entry; refusalReplaceAll writes the
// close reason with "-" as "_". The cap's controls: refusalHourOnly caps by
// the hour alone, with no stretch; refusalCountFirst clears K1's count
// before the record commits; refusalFutureKept takes a last record time
// after now as it stands; refusalFileFatal fails a start whose run file
// cannot be used.
var refusalByClose, refusalNoPlace, refusalReplaceAll bool
var refusalHourOnly, refusalCountFirst, refusalFutureKept, refusalFileFatal bool

// The seams of run-forked's exemption from the start hold and of the hold
// carried from a held start (C8-5; D1's 7290507679 on #809; P4-4-DE PR
// 6c-4), each false in the node: StartHoldForked (M1) holds run-forked
// under the start hold as any key, exported because platform/node's leg 8
// sets it (D1's 7292801040 item 3 on #843; listed in node's
// TestSensorSeamsUnsetInProduct); exemptRunRegressed widens the exemption
// to run-regressed; exemptCountedOnly exempts a counted refusal only, not a
// retry; carriedHoldsForked holds run-forked under a carried hold;
// refusalHourSkipForked skips the hour for run-forked, and
// refusalHourSkipForkedHeld skips it under a hold only; commitClearsHold
// clears the hold at a commit; holdSkipsNotComparable puts no hold on a
// start whose database cannot be compared; capLatchEarly loads the cap at
// a read before the start; loadRestoresHold puts back at the start a hold
// an enrolment cleared; holdNotCarried carries no hold from a held start;
// carriedHoldRestarts starts the carried hold afresh at the next start;
// heldFutureKept keeps a carried hold's time after now; heldMalformedIgnored
// reads a carried hold's time that does not parse as no hold; enrolKeepsHeldAt
// leaves the carried hold's time in Health at an enrolment; clearedCapOnly
// clears a hold an enrolment before the start cleared in the cap only, not
// in Health (D3's B1, D6's N1 on #843).
var StartHoldForked, exemptRunRegressed, exemptCountedOnly, carriedHoldsForked bool
var refusalHourSkipForked, refusalHourSkipForkedHeld, commitClearsHold, holdSkipsNotComparable bool
var capLatchEarly, loadRestoresHold, holdNotCarried, carriedHoldRestarts bool
var heldFutureKept, heldMalformedIgnored, enrolKeepsHeldAt, clearedCapOnly bool

// refusalCode is the C8-4 code verdict v writes at a close for reason, or
// "" for none.
func refusalCode(v verdict, reason string) string {
	if refusalReplaceAll {
		if reason == "" {
			reason = netobs.PlaceSensorID
		}
		return strings.ReplaceAll(reason, "-", "_")
	}
	row := refusalMap[reason]
	if refusalByClose {
		for _, c := range row {
			return c
		}
		return ""
	}
	if refusalNoPlace && v == verdictPlaceSensorID {
		return ""
	}
	return row[v]
}

// Refusal is one sensor.link_refused for the node to write (C8-4): its
// sensor, its generation, its code, and the count, at least 1, of this
// refusal and those the cap held back since the last record of the same
// sensor, generation and code, in this node run (K1).
type Refusal struct {
	SensorID   string
	Generation uint64
	Reason     string
	Count      uint64
}

// RefusalCapHour is C8-5's hour.
const RefusalCapHour = time.Hour

// refusalCap is C8-5's cap for one sensor, by generation and code: at most
// once in a stretch and once an hour. Within a run the hour is on the
// monotonic clock; across a start it starts from the run file's last
// record time for each key, taken at RunFile.Start. A stretch ends at the next accepted hello and
// at a node start, so it is kept in memory.
type refusalCap struct {
	mu      sync.Mutex
	stretch map[string]bool
	last    map[string]time.Duration
	held    map[string]uint64
	// raised: the key's held count has raised sensor-state-not-durable,
	// until a record commits; a retry raises only for a count not yet
	// raised (D1's 7279228398 item 2 on #837).
	raised map[string]bool
	// hold: the run file could not be used at the start, or at a held
	// start whose hour has not ended (carried), so no key but run-forked
	// writes a record within the hour from started (C8-5).
	hold    bool
	carried bool
	started time.Duration
	// loaded: the run file's times and the start hold are taken, at
	// RunFile.Start (startCap); cleared: an enrolment before then cleared
	// the hold, which the start does not put back.
	loaded  bool
	cleared bool
}

func refusalKey(gen uint64, code string) string { return strconv.FormatUint(gen, 10) + " " + code }

// loadCapLocked makes the cap's maps. It takes nothing from the run file:
// a read or a write before RunFile.Start neither loads the cap nor fixes
// it, so the start still applies the file's times or the hold (C8-5; D6's
// B5 and D1's 7290507679 item 3 on #809). The caller holds c.mu.
func (l *Link) loadCapLocked() {
	c := &l.rcap
	if c.stretch == nil {
		c.stretch, c.last, c.held, c.raised = map[string]bool{}, map[string]time.Duration{}, map[string]uint64{}, map[string]bool{}
	}
	if capLatchEarly && !c.loaded && l.opt.Health != nil {
		l.takeCapLocked() // the control: the cap latched at an early read
	}
}

// startCap is RunFile.Start's, after Health.start: the cap takes the run
// file's last record times and the start hold, once.
func (l *Link) startCap() {
	c := &l.rcap
	c.mu.Lock()
	defer c.mu.Unlock()
	l.loadCapLocked()
	if !c.loaded {
		l.takeCapLocked()
	}
}

// takeCapLocked takes Health's last record times, each as a monotonic time,
// a time after now taken as now, and its hold: the start's own, or one
// carried from a held start whose hour has not ended. A count, a stretch or
// a time already in the maps is kept, and a hold an enrolment cleared stays
// cleared. The caller holds c.mu.
func (l *Link) takeCapLocked() {
	c := &l.rcap
	c.loaded = true
	h := l.opt.Health
	if h == nil {
		return
	}
	h.mu.Lock()
	if c.cleared && !loadRestoresHold && !clearedCapOnly {
		h.refusedHold, h.refusedHeldAt = false, time.Time{}
	}
	times, hold, started, heldAt := maps.Clone(h.refusedAt), h.refusedHold, h.refusedStart, h.refusedHeldAt
	h.mu.Unlock()
	if c.cleared && clearedCapOnly {
		hold, heldAt = false, time.Time{} // the control: cleared in the cap only
	}
	now, mono := l.now(), l.opt.Monotonic()
	at := func(t time.Time) time.Duration {
		if t.After(now) && !refusalFutureKept {
			t = now
		}
		return mono - now.Sub(t)
	}
	c.hold, c.carried, c.started = hold, false, started
	if !hold && !heldAt.IsZero() {
		c.hold, c.carried, c.started = true, true, at(heldAt)
		if carriedHoldRestarts {
			c.started = mono // the control: the carried hold restarted
		}
	}
	for k, s := range times {
		if _, ok := c.last[k]; !ok {
			c.last[k] = at(parseUTC(s))
		}
	}
}

// holdExempt reports whether code is out of the start hold and of a hold
// carried from a held start: run-forked alone (C8-5; D1's 7290507679 item
// 1 on #809). Its stretch and its hour still hold it.
func (c *refusalCap) holdExempt(code string, count bool) bool {
	switch {
	case code == audit.RefusedRunRegressed:
		return exemptRunRegressed
	case code != audit.RefusedRunForked, StartHoldForked:
		return false
	case !count && exemptCountedOnly, c.carried && carriedHoldsForked:
		return false
	}
	return true
}

// refused writes verdict v's sensor.link_refused at a close for reason,
// under the cap. A refusal the cap holds back, or whose record does not
// commit, is counted in the key's next record.
func (l *Link) refused(ctx context.Context, v verdict, reason string, gen uint64) {
	if code := refusalCode(v, reason); code != "" {
		l.refusedCode(ctx, code, gen)
	}
}

// refusedCode writes sensor.link_refused with C8-4 code under the cap: the
// intake's codes through refused, and the dialer's two, peer_key and
// expired, which no close reason carries (dial.go).
func (l *Link) refusedCode(ctx context.Context, code string, gen uint64) {
	l.writeRefused(ctx, code, gen, true)
}

// writeRefused is refusedCode, with count false for a retry
// (Link.RetryForked): no new refusal is counted, nothing is written when
// the cap holds no count for the key, and a retry is under the same cap.
// sensor-state-not-durable is raised at a counted refusal's failed write,
// and at a retry's only when nothing has been raised for the count it
// holds: a count the cap held back was never written, so its first
// failure may be a retry's (D1's 7279228398 item 2 on #837).
func (l *Link) writeRefused(ctx context.Context, code string, gen uint64, count bool) {
	k := refusalKey(gen, code)
	c := &l.rcap
	c.mu.Lock()
	defer c.mu.Unlock()
	l.loadCapLocked()
	if !count && c.held[k] == 0 {
		return
	}
	mono := l.opt.Monotonic()
	last, ok := c.last[k]
	if !ok && c.hold && !c.holdExempt(code, count) {
		last, ok = c.started, true
	}
	capped := c.stretch[k] && !refusalHourOnly || ok && mono-last < RefusalCapHour
	if code == audit.RefusedRunForked && (refusalHourSkipForked || refusalHourSkipForkedHeld && c.hold) {
		capped = c.stretch[k] // the controls: the hour skipped
	}
	if retryIgnoresCap && !count {
		capped = false
	}
	if capped || l.opt.Refused == nil {
		if count {
			c.held[k]++
		}
		return
	}
	n := c.held[k]
	if count {
		n++
	}
	c.held[k] = 0
	if err := l.opt.Refused(ctx, Refusal{SensorID: l.cfg.SensorID, Generation: gen, Reason: code, Count: n}); err != nil {
		if !refusalCountFirst {
			c.held[k] = n // K1: kept until a record commits
		}
		if !count && (c.raised[k] && !retryRaisesAgain || retryNeverRaises) {
			return // a retry's later failure: the count's alarm is raised
		}
		c.raised[k] = true
		l.raise(AlarmStateNotDurable, "sensor "+l.cfg.SensorID+": sensor.link_refused ("+code+") was not written; its count is kept for the next: "+err.Error())
		return
	}
	c.held[k] = 0
	delete(c.raised, k)
	c.stretch[k], c.last[k] = true, mono
	if commitClearsHold {
		c.hold = false // the control
	}
	if h := l.opt.Health; h != nil {
		h.keepRefused(ctx, k, l.now())
	}
}

// stretchEnd ends C8-5's stretch: a hello accepted.
func (l *Link) stretchEnd() {
	c := &l.rcap
	c.mu.Lock()
	defer c.mu.Unlock()
	l.loadCapLocked()
	clear(c.stretch)
}

// enrolledCap is a succeeded enrolment handed to the link: C8-5's hour
// starts again (the generation changes, so its keys are new), and the hold
// a run file that could not be used put on the start no longer applies,
// nor is it carried to the next start. Before the start, the start does
// not put it back (D5's N2 on #840).
func (l *Link) enrolledCap() {
	c := &l.rcap
	c.mu.Lock()
	defer c.mu.Unlock()
	l.loadCapLocked()
	if !c.loaded {
		c.cleared = true
	}
	c.hold, c.carried = false, false
	if h := l.opt.Health; h != nil {
		h.mu.Lock()
		if !h.refusedHeldAt.IsZero() {
			if !enrolKeepsHeldAt {
				h.refusedHeldAt = time.Time{}
			}
			h.dirty = true
		}
		h.mu.Unlock()
	}
}

// RefusalHeld is the count the cap holds for gen and code, for status and
// the tests.
func (l *Link) RefusalHeld(gen uint64, code string) uint64 {
	c := &l.rcap
	c.mu.Lock()
	defer c.mu.Unlock()
	l.loadCapLocked()
	return c.held[refusalKey(gen, code)]
}

// keepRefused keeps key's last record time in the run file, written at
// once (section 1.9 item 6: written with each record).
func (h *Health) keepRefused(ctx context.Context, key string, at time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.refusedAt == nil {
		h.refusedAt = map[string]string{}
	}
	h.refusedAt[key] = canonUTC(at)
	h.dirty = true
	_ = h.persist(ctx, true) // a failure is raised by persist, and the next write carries it
}
