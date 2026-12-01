package node

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/modules/security/collectorwire"
	"otsec.local/otsec/platform/sensorlink"
	"otsec.local/otsec/platform/store/protect"
)

// Revocation and sensor.link_refused's writer (docs/phase4/D5-sensor-node.md
// section 1.3, "Revocation"; section 1.9 item 6; C8-3, C8-4, C8-5; C8 0.13's
// T1 and K1; CH-37). P4-4-DE PR 3, unwired (F-027's gate): nodeActKinds
// lists no sensor kind, so no product code hands the manager a revocation;
// only this package's tests call decideRevoke, and only tests hand the
// manager a link. Nothing here dials.

// The revocation's alarms and event.
const (
	// AlarmSensorRevokePending: an admin-request file of kind
	// node.sensor_revoke names a live sensor and is not decided; the node
	// holds that sensor's link until the collector decides it, the file
	// goes away, or the request expires (section 1.3, the fast path).
	AlarmSensorRevokePending = "sensor-revoke-pending"
	// AlarmSensorRevokedOwed: a sensor.revoked is owed and not yet
	// written; it is kept in sensors.json and written once it can be.
	AlarmSensorRevokedOwed = "sensor-revoked-owed"
)

// RevokeFastPathEvery is how often the manager reads admin_dir for a
// pending revocation (section 1.3, ruling 3).
const RevokeFastPathEvery = 15 * time.Second

// owedRevoke is a sensor.revoked the node owes (C8-3), kept in sensors.json
// with applied_at, the node's time of the mark, from step 1 until the
// record commits. Ended: a link that used the pin was ended, so the record
// carries both through_seqs; Taken: the observation stream's was taken,
// once the read loop had returned and the hold was released.
type owedRevoke struct {
	DecisionSeq   uint64 `json:"decision_seq"`
	PayloadSHA256 string `json:"payload_sha256"`
	SensorID      string `json:"sensor_id"`
	Generation    string `json:"generation"`
	SensorSPKI    string `json:"sensor_spki"`
	Reason        string `json:"reason"`
	SuspectFrom   string `json:"suspect_from,omitempty"`
	AppliedAt     string `json:"applied_at"`
	Ended         bool   `json:"ended,omitempty"`
	Taken         bool   `json:"taken,omitempty"`
	ObsThrough    uint64 `json:"observation_through_seq,omitempty"`
}

// revokeDecision is an accepted revocation as the manager decides it: the
// acceptance's decision_seq and payload hash, and the verified body.
type revokeDecision struct {
	DecisionSeq   uint64
	PayloadSHA256 string
	Body          authz.NodeSensorRevokeBody
}

// Controls of the revocation's tests, each false in the node:
// revokeAuditFirst closes the link only after the record's write;
// revokeThroughAtClose takes the observation stream's through_seq at the
// close, before the read loop has returned; revokeAlertAtClose takes the
// alert stream's at the revocation, before the detector has judged;
// revokeNoLookup writes the record again whatever the chain holds;
// revokeAppliedNow takes applied_at at the record's write, not at the mark;
// revokeNoClamp leaves a saved applied_at after the record's time as it
// stands; revokeNoStep leaves applied_at out of the start's step check;
// revokeFastIgnored reads no admin_dir; revokeNoGap opens no revoked gap;
// revokeOnLiveOnly applies a revocation only to the live enrolment's pin
// (the "no-enrolment" denial put back: a pending, an older or an unread
// pin is not revoked); revokeKill ends the write after the append, as a
// kill there would.
var revokeAuditFirst, revokeThroughAtClose, revokeAlertAtClose, revokeNoLookup, revokeAppliedNow, revokeNoClamp, revokeNoStep bool
var revokeFastIgnored, revokeNoGap, revokeOnLiveOnly, revokeKill bool

// dialHeldKept is a test seam, false in the node: a dial step that leaves
// the dialer's target set for a held sensor (PR 6b's "stops the dial");
// fastPathKeepsTarget, false too, is a fast path that leaves it set (D6's
// N1 on #830).
var dialHeldKept, fastPathKeepsTarget bool

// refusedNoWrite, false in the node, writes no sensor.link_refused (H-1's,
// H-4's and T-5's control: a node that closes and writes no record).
var refusedNoWrite bool

// decideRevoke is the manager's decision on one accepted revocation (section
// 1.3, "Revocation"; C8-3). A verified revocation is never dropped and never
// held up: whatever the node holds, its pin is added to the revoked pins at
// once, in memory, and the link that used it is closed before anything is
// written. Only the sensor.revoked record may wait; it is owed in
// sensors.json with applied_at until it commits (stepRevocations). It
// returns done, the part's state, once the pin is marked.
func (r *Runtime) decideRevoke(ctx context.Context, d revokeDecision) adminPart {
	m := r.smgr
	st := m.sstate
	if st == nil {
		st = &sensorState{file: newSensorsFile()}
		m.sstate = st
	}
	b := d.Body
	if st.revokeKnown(d.DecisionSeq, d.PayloadSHA256) && !revokeNoLookup {
		return adminPart{state: partDone}
	}
	live := st.file.Sensors[b.SensorID]
	if revokeOnLiveOnly && (!st.loaded || !st.read || live == nil || live.SensorSPKI != b.SensorSPKI) {
		return adminPart{state: partDone} // the control: the revocation dropped
	}
	o := owedRevoke{DecisionSeq: d.DecisionSeq, PayloadSHA256: d.PayloadSHA256, SensorID: b.SensorID, Generation: b.Generation,
		SensorSPKI: b.SensorSPKI, Reason: string(b.Reason), SuspectFrom: b.SuspectFrom, AppliedAt: r.received().UTC}
	// The link that used the pin: the live enrolment's, or, while the state
	// is unread or unknown, the sensor's link whatever it holds, which
	// fails closed (an over-mark of streams, never an under-mark).
	l := m.slinks[b.SensorID]
	used := l != nil && (!st.loaded || !st.read || st.unknownFor(b.SensorID) || live != nil && live.SensorSPKI == b.SensorSPKI)
	o.Ended = used
	if used && revokeThroughAtClose {
		// The control: through_seq taken at the close, before the read
		// loop has returned.
		l.CloseConn(netobs.CloseEnrolment)
		if n, err := r.streamLast(ctx, NetObservationStream(b.SensorID)); err == nil {
			o.ObsThrough, o.Taken = n, true
		}
	}
	// Step 1: the mark, in memory and in sensors.json; the dial stops
	// before the close (SL-R2; D3's B1 on #830).
	st.markRevoked(o)
	if !decideKeepsTarget {
		r.stopDial(b.SensorID)
	}
	if !revokeAuditFirst {
		r.closeRevoked(ctx, l, used)
	}
	if !r.saveSensorState(ctx, st, true) {
		r.raiseOnceSensor(AlarmSensorStateNotDurable, fmt.Sprintf("sensor %s: the revocation of %s is in memory only; nothing dials it in this run, and the chain's decision gives it again at the next start", b.SensorID, b.SensorSPKI))
	}
	r.stepRevocations(ctx)
	return adminPart{state: partDone}
}

// closeRevoked is step 2: the connection closed with enrolment, its read
// loop waited for, and the revoked gap opened (CH-37, CH-45).
func (r *Runtime) closeRevoked(ctx context.Context, l *sensorlink.Link, used bool) {
	if !used {
		return
	}
	_, _ = l.CloseWait(ctx, netobs.CloseEnrolment)
	if !revokeNoGap {
		l.Revoked(ctx)
	}
}

// revokeKnown reports whether the decision is owed or recorded already.
func (st *sensorState) revokeKnown(seq uint64, hash string) bool {
	same := func(dseq uint64, h string) bool { return dseq == seq && h == hash }
	return slices.ContainsFunc(st.file.RevokeDecided, func(e sensorDecided) bool { return same(e.DecisionSeq, e.PayloadSHA256) }) ||
		slices.ContainsFunc(st.file.OwedRevoked, func(o owedRevoke) bool { return same(o.DecisionSeq, o.PayloadSHA256) }) ||
		slices.ContainsFunc(st.early, func(o owedRevoke) bool { return same(o.DecisionSeq, o.PayloadSHA256) })
}

// markRevoked adds o's pin to the revoked pins and owes its record. While
// sensors.json has not been read, both are kept apart and joined to the
// file when it loads, so the load never drops them.
func (st *sensorState) markRevoked(o owedRevoke) {
	if !st.loaded {
		st.early = append(st.early, o)
		return
	}
	st.revoke(o.SensorSPKI)
	st.file.OwedRevoked = append(st.file.OwedRevoked, o)
}

// joinEarly joins the revocations decided before the load to the file.
func (st *sensorState) joinEarly() {
	for _, o := range st.early {
		st.revoke(o.SensorSPKI)
		if !slices.ContainsFunc(st.file.OwedRevoked, func(e owedRevoke) bool {
			return e.DecisionSeq == o.DecisionSeq && e.PayloadSHA256 == o.PayloadSHA256
		}) {
			st.file.OwedRevoked = append(st.file.OwedRevoked, o)
		}
	}
	st.early = nil
}

// revokedPin reports whether pin is revoked, in the file or decided before
// its load.
func (st *sensorState) revokedPin(pin string) bool {
	return slices.Contains(st.file.RevokedPins, pin) || slices.ContainsFunc(st.early, func(o owedRevoke) bool { return o.SensorSPKI == pin })
}

// stepRevocations works each owed sensor.revoked forward (section 1.3,
// "Revocation" steps 3 to 6), at each manager step and at the decision:
// the hold released and the observation stream's through_seq taken, then
// the alert stream's once the detector has judged through it, then the
// record, once the fold has read the chain, so that a record a kill left
// is found and never written twice (C8-3's writer rule, D4-108 item 4).
func (r *Runtime) stepRevocations(ctx context.Context) {
	st := r.smgr.sstate
	if st == nil || !st.loaded || len(st.file.OwedRevoked) == 0 {
		return
	}
	var keep []owedRevoke
	changed := false
	for i := range st.file.OwedRevoked {
		o := st.file.OwedRevoked[i]
		done, moved := r.stepRevocation(ctx, st, &o)
		changed = changed || moved || done
		if !done {
			keep = append(keep, o)
		}
	}
	st.file.OwedRevoked = keep
	if changed {
		r.saveSensorState(ctx, st, true)
	}
	if len(keep) > 0 {
		r.raiseOnceSensor(AlarmSensorRevokedOwed, fmt.Sprintf("%d sensor.revoked records are owed; the pins are revoked, and each record is written once it can be", len(keep)))
	} else {
		r.quiet("sensor-state "+AlarmSensorRevokedOwed, false)
	}
}

func (r *Runtime) stepRevocation(ctx context.Context, st *sensorState, o *owedRevoke) (done, moved bool) {
	if o.Ended && !o.Taken {
		// The records the hold holds are committed before the through_seq
		// is taken (SL-R3), so with no link to release them, as after a
		// start that holds none for the sensor, it stays owed (D3's N2 on
		// #821).
		l := r.smgr.slinks[o.SensorID]
		if l == nil {
			return false, false
		}
		if err := l.ReleaseAll(ctx); err != nil {
			return false, false
		}
		n, err := r.streamLast(ctx, NetObservationStream(o.SensorID))
		if err != nil {
			return false, false
		}
		o.ObsThrough, o.Taken, moved = n, true, true
	}
	var streams audit.Streams
	if o.Ended {
		if !revokeAlertAtClose && !r.judgedThrough(o.SensorID, o.ObsThrough) {
			return false, moved
		}
		a, err := r.streamLast(ctx, NetAlertStream(o.SensorID))
		if err != nil {
			return false, moved
		}
		obs := o.ObsThrough
		streams = audit.Streams{ObservationThroughSeq: &obs, AlertThroughSeq: &a}
	}
	if !st.read || st.byRecord {
		return false, moved // the lookup needs the chain read through its head
	}
	if !revokeNoLookup && slices.ContainsFunc(st.file.RevokeDecided, func(e sensorDecided) bool {
		return e.DecisionSeq == o.DecisionSeq && e.PayloadSHA256 == o.PayloadSHA256
	}) {
		return true, moved // a kill after the append: the chain holds it
	}
	rec, err := r.revokedRecord(*o, streams)
	if err != nil {
		r.raiseOnceSensor(AlarmSensorRevokedOwed, "a sensor.revoked is not valid, and stays owed: "+err.Error())
		return false, moved
	}
	if err := c5.AuditBeforeAct(ctx, r.Log(AuditStream), rec.stored, func(c5.Receipt) error {
		if revokeKill {
			return errEnrolKilled
		}
		st.apply(rec.rec)
		return nil
	}); err != nil {
		return false, moved
	}
	if revokeAuditFirst {
		r.closeRevoked(ctx, r.smgr.slinks[o.SensorID], o.Ended) // the control: the close after the write
	}
	r.heldSensorEvent(ctx, sensorlink.EventRevocationApplied, map[string]string{"sensor_id": o.SensorID, "generation": o.Generation,
		"sensor_spki": o.SensorSPKI, "decision_seq": strconv.FormatUint(o.DecisionSeq, 10)})
	return true, true
}

// revokedRecord is o's sensor.revoked: applied_at never after the record's
// own time, compared as the truncated instants both carry (T1).
func (r *Runtime) revokedRecord(o owedRevoke, streams audit.Streams) (enrolRec, error) {
	at := r.received()
	applied := o.AppliedAt
	if revokeAppliedNow {
		applied = at.UTC
	}
	if a, e1 := time.Parse(time.RFC3339Nano, applied); e1 == nil && !revokeNoClamp {
		if t, e2 := time.Parse(time.RFC3339Nano, at.UTC); e2 == nil && a.After(t) {
			applied = at.UTC
		}
	}
	rec := &audit.Record{Contract: auditSensorContract, NodeID: string(r.cfg.NodeID), Time: at,
		Actor:  audit.Actor{Type: authz.PrincipalNode, ID: string(r.cfg.NodeID)},
		Action: audit.ActionSensorRevoked, Outcome: audit.OutcomeSucceeded, Target: &audit.Target{SensorID: o.SensorID},
		Sensor: &audit.Sensor{DecisionSeq: o.DecisionSeq, PayloadSHA256: o.PayloadSHA256, Generation: o.Generation, SensorSPKI: o.SensorSPKI,
			Reason: o.Reason, SuspectFrom: o.SuspectFrom, AppliedAt: applied, Streams: &streams}}
	bs, err := json.Marshal(rec)
	if err != nil {
		return enrolRec{}, err
	}
	if _, err := audit.ValidatePending(bs); err != nil {
		return enrolRec{}, err
	}
	return enrolRec{rec: rec, stored: c5.Record{Stream: AuditStream, Class: c5.ClassAudit, Event: bs}}, nil
}

// streamLast is a stream's last committed C5 seq.
func (r *Runtime) streamLast(ctx context.Context, s c5.StreamID) (uint64, error) {
	db := r.Store(s)
	if db == nil {
		return 0, fmt.Errorf("the database of %s is not open", s)
	}
	n, err := db.LastCommitted(ctx, s)
	return uint64(n), err
}

// judgedThrough reports whether the detector has judged every observation
// of sensor id at or below seq and committed every alert it raised from
// them (section 1.3 step 4; D3's L3 (ii)). Observe moves Through before
// its alerts commit, and an alert whose commit fails stays unsent (D6's B2
// on #821), so the alert stream's through_seq waits for none to be unsent.
func (r *Runtime) judgedThrough(id string, seq uint64) bool {
	nd := r.detector
	return nd != nil && r.cfg.NetworkSensor != nil && r.cfg.NetworkSensor.SensorID == id && nd.d.Through() >= seq && len(nd.unsent) == 0
}

// stepAppliedAtStep is T1's step check at the start (D6's T1-a): a saved
// applied_at later than the node's clock is a step back, written as
// time.node-stepped once for the largest, so the clamp leaves it in the
// health stream.
func (r *Runtime) stepAppliedAtStep(ctx context.Context, st *sensorState) {
	if revokeNoStep {
		return
	}
	now := r.opt.Now()
	var back time.Duration
	for _, o := range st.file.OwedRevoked {
		if a, err := time.Parse(time.RFC3339Nano, o.AppliedAt); err == nil && a.After(now) {
			back = max(back, a.Sub(now))
		}
	}
	if back > 0 {
		r.heldSensorEvent(ctx, eventNodeStepped, map[string]string{"step_back_ms": strconv.FormatInt(back.Milliseconds(), 10),
			"found_utc": now.UTC().Format(time.RFC3339Nano)})
	}
}

// eventNodeStepped is C4's time.node-stepped.
const eventNodeStepped = sensorlink.EventNodeStepped

// The fast path (section 1.3, ruling 3).

// revokeFile is what the fast path reads of an admin-request file: the
// kind, and of the payload only its expiry and the body's sensor_id and
// pin, before any signature is checked, so it can only stop a link.
type revokeFile struct {
	Kind             authz.RequestKind           `json:"kind"`
	ExpiresAt        string                      `json:"expires_at"`
	NodeSensorRevoke *authz.NodeSensorRevokeBody `json:"node_sensor_revoke"`
}

// stepRevokeFastPath reads admin_dir every RevokeFastPathEvery, under the
// protected-file rule and the bounds scanAdmin keeps, and holds each live
// sensor that an undecided, unexpired node.sensor_revoke file names: its
// connection closed (enrolment) and its read loop waited for, then a held
// gap, no enrolment handed to its link, and sensor-revoke-pending raised.
// A hold lifts only when the file that gave it no longer holds it: the
// collector refused the request, the file went away, or its expiry passed
// (SL-R2). A read that fails lifts nothing: admin_dir refused or not
// listed keeps every hold and raises admin-request-unread, and a file
// that cannot be read, or one past MaxAdminRequestFiles, keeps the hold it
// gave (D3's N1 on #821).
func (r *Runtime) stepRevokeFastPath(ctx context.Context) {
	m := r.smgr
	st := m.sstate
	if revokeFastIgnored || st == nil || r.cfg.AdminDir == "" || m.fastAt != 0 && r.opt.Mono()-m.fastAt < RevokeFastPathEvery {
		return
	}
	m.fastAt = r.opt.Mono()
	files, err := r.pendingRevokeFiles(st.heldBy)
	if err != nil {
		r.raiseOnceSensor(AlarmAdminRequestUnread, "the revocation fast path cannot read admin_dir, so every hold it gave stands: "+err.Error())
		return
	}
	r.quiet("sensor-state "+AlarmAdminRequestUnread, false)
	by, held := map[string]authz.NodeSensorRevokeBody{}, map[string]string{}
	for name, b := range files {
		e := st.file.Sensors[b.SensorID]
		if e == nil || e.State != sensorLive || e.SensorSPKI != b.SensorSPKI {
			continue
		}
		by[name], held[b.SensorID] = b, b.SensorSPKI
	}
	for id := range held {
		if _, was := st.held[id]; was {
			continue
		}
		// The dial stops first, so no dial begins between the close and
		// the hold (sensordial.go; the next full step keeps it nil).
		if !fastPathKeepsTarget {
			r.stopDial(id)
		}
		if l := m.slinks[id]; l != nil {
			_, _ = l.CloseWait(ctx, netobs.CloseEnrolment)
			l.Hold(ctx)
		}
		r.opt.Status.Raise("", AlarmSensorRevokePending, fmt.Sprintf("sensor %s: a pending node.sensor_revoke names it; its link is held until the request is decided, its file goes away, or it expires", id))
	}
	st.held, st.heldBy = held, by
}

// errAdminDirUnread is a fast-path read of admin_dir that failed.
var errAdminDirUnread = errors.New("admin_dir refused or not listed")

// pendingRevokeFiles are the admin-request files of kind node.sensor_revoke
// that are neither decided, refused nor expired, by name: at most
// MaxAdminRequestFiles, by name, as scanAdmin reads, each at most
// MaxAdminRequestFileBytes. A file that cannot be read, or one past the
// bound, keeps the body it gave in kept. An error is admin_dir refused or
// not listed.
func (r *Runtime) pendingRevokeFiles(kept map[string]authz.NodeSensorRevokeBody) (map[string]authz.NodeSensorRevokeBody, error) {
	dir := r.cfg.AdminDir
	if err := protect.CheckDirFor(dir, AdminReaders()); err != nil {
		return nil, fmt.Errorf("%w: %v", errAdminDirUnread, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errAdminDirUnread, err)
	}
	st, now := r.smgr.sstate, r.opt.Now()
	out := map[string]authz.NodeSensorRevokeBody{}
	read := 0
	for _, e := range entries { // os.ReadDir sorts by name
		name := e.Name()
		if !adminRequestName.MatchString(name) {
			continue
		}
		if read++; read > MaxAdminRequestFiles {
			if b, ok := kept[name]; ok {
				out[name] = b
			}
			continue
		}
		bs, err := protect.ReadFileFor(filepath.Join(dir, name), MaxAdminRequestFileBytes, AdminReaders())
		if err != nil {
			if b, ok := kept[name]; ok {
				out[name] = b
			}
			continue
		}
		var raw adminRequestFile
		if collectorwire.DecodeStrict(bs, &raw) != nil || raw.Kind != authz.KindNodeSensorRevoke || raw.Signed == nil {
			continue
		}
		var f revokeFile
		if json.Unmarshal(raw.Signed.Payload, &f) != nil || f.Kind != authz.KindNodeSensorRevoke || f.NodeSensorRevoke == nil {
			continue
		}
		exp, err := time.Parse(time.RFC3339, f.ExpiresAt)
		sum := sha256.Sum256(raw.Signed.Payload)
		hash := hex.EncodeToString(sum[:])
		if err != nil || !now.Before(exp) || r.smgr.revokeRefused[hash] || slices.ContainsFunc(st.file.RevokeDecided, func(d sensorDecided) bool {
			return d.PayloadSHA256 == hash
		}) || slices.ContainsFunc(st.file.OwedRevoked, func(o owedRevoke) bool { return o.PayloadSHA256 == hash }) {
			continue
		}
		out[name] = *f.NodeSensorRevoke
	}
	return out, nil
}

// noteRevokeRefused is the collector's refusal of a node.sensor_revoke
// request, by its payload hash: its file no longer holds a link. The relay
// reports it when the kinds are relayed (PR 7); only tests call it here.
func (r *Runtime) noteRevokeRefused(payloadSHA256 string) {
	m := r.smgr
	if m.revokeRefused == nil {
		m.revokeRefused = map[string]bool{}
	}
	m.revokeRefused[payloadSHA256] = true
}

// writeLinkRefused is sensorlink.Options.Refused: one sensor.link_refused,
// denied with its C8-4 code, through the audit stream. An error leaves the
// link's count (K1).
func (r *Runtime) writeLinkRefused(ctx context.Context, f sensorlink.Refusal) error {
	if refusedNoWrite {
		return nil // the control: a close that writes no record
	}
	rec := &audit.Record{Contract: auditSensorContract, NodeID: string(r.cfg.NodeID), Time: r.received(),
		Actor:  audit.Actor{Type: authz.PrincipalNode, ID: string(r.cfg.NodeID)},
		Action: audit.ActionSensorLinkRefused, Outcome: audit.OutcomeDenied, ReasonCode: f.Reason, Target: &audit.Target{SensorID: f.SensorID},
		Sensor: &audit.Sensor{Generation: strconv.FormatUint(f.Generation, 10), Count: f.Count}}
	bs, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if _, err := audit.ValidatePending(bs); err != nil {
		return err
	}
	log := r.Log(AuditStream)
	if log == nil {
		return errors.New("the audit stream is not open")
	}
	_, err = log.Append(ctx, c5.Record{Stream: AuditStream, Class: c5.ClassAudit, Event: bs})
	return err
}
