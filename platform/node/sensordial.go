package node

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"otsec.local/otsec/modules/security/collectorwire"
	"otsec.local/otsec/platform/sensorlink"
	"otsec.local/otsec/platform/store/protect"
)

// The manager's half of the dial (docs/phase4/D5-sensor-node.md section
// 1.1, "When it dials" and "The dial limit before a sensor has answered";
// P4-4-DE PR 6b). For each sensor with a dial entry, the manager sets the
// dialer's target, at each full step, to the live enrolment when every
// condition of "When it dials" holds, and to nil when one does not, so the
// dialer makes no dial; it starts the sensor's dialer once the link key
// has loaded; and the dialer's BeforeDial checks the address against the
// assets again and takes SL-30's count from the run file
// (sensorlink.RunFile.BeforeDial). A revocation, a hold or any change of
// the state clears the target at the next step; the dialer reads the
// target again at the handshake (D3's B1 on #828).
//
// Not wired (F-027's gate; PRs 7 and 8 of #809's split): nothing in the
// product sets sdials, which a test fills with the sensor's entry, its run
// file and health, and its serve function. PR 8 makes the entry the
// configuration's sensors entry and the serve function ServeSensor.

// sensorDial is one sensor's dial. The test sets addr, pin, file, health,
// serve and sleep; the rest is the manager's.
type sensorDial struct {
	// addr and pin are the configuration's entry (section 1.2): the
	// manager dials only while they equal the live enrolment (SL-9).
	addr netip.AddrPort
	pin  string
	// file is the node's sensorrun.json, and health the sensor's health,
	// for SL-30's count and the re-arm's record.
	file   *sensorlink.RunFile
	health *sensorlink.Health
	serve  func(ctx context.Context, p sensorlink.Peer, conn io.ReadWriter) error
	// sleep is the dialer's back-off sleep; nil is the wall clock.
	sleep func(ctx context.Context, d time.Duration) error
	// ctlKey is the key a dialNoKeyCheck control dials with.
	ctlKey *sensorlink.LinkKey

	target atomic.Pointer[sensorlink.DialTarget]
	d      *sensorlink.Dialer
	done   chan struct{}
	// why is the reason the last step held the target back, "" while it
	// is set; limit: sensor-dial-limit is raised for this stretch.
	why   string
	limit atomic.Bool
	// refused counts the dials BeforeDial refused.
	refused atomic.Uint64
	// forkPins are the pins held for a fork in this run (sensorfork.go),
	// under forkMu: the dialer's goroutine and the manager's both reach
	// them.
	forkMu   sync.Mutex
	forkPins []string
}

// Test seams of the dial's conditions, each false in the node: dialAnyState
// sets the target whatever the sensor state and the enrolment's state;
// dialEntryUnchecked does not compare the entry with the enrolment;
// dialPositionUnchecked dials with the position unread or the intake not
// started; dialAddrAtDialOff skips the asset check at each dial;
// dialNoKeyCheck starts the dialer and sets the target with no link key
// loaded, with the test's ctlKey. Narrower ones (D6's N2 on #830):
// dialStateUnchecked does not read the enrolment's state, and
// dialRevokedUnchecked whether its pin is revoked; dialEntryAddrOnly
// compares the entry's address only.
var dialAnyState, dialEntryUnchecked, dialPositionUnchecked, dialAddrAtDialOff, dialNoKeyCheck bool
var dialStateUnchecked, dialRevokedUnchecked, dialEntryAddrOnly bool

// Test seams of P4-4-DE PR 6c-2, each false in the node: dialLimitUnchecked
// dials without SL-30's count (RunFile.BeforeDial); dialLimitNoAlarm raises
// no sensor-dial-limit; dialCountWithEntry begins the pair's count afresh
// at each dialer made, as a count kept with the entry does (SL-T23 (j));
// dialUnlistedAsNew lists the entry's pair at no dial when the run file
// does not list it, as a new node's file reads (V-9's re-arm leg);
// dialUnderFile dials on sensors.json before a fold has read the audit
// stream (TestSensorUnreadAtStartDialsNothing); dialDBExistsLive takes a
// readable sensor database with no enrolment for a live enrolment of
// generation 1 at the entry (SL-T23 (r) case 3); dialOtherKey dials with
// the test's ctlKey whether or not the link key has loaded (NK-4).
var dialLimitUnchecked, dialLimitNoAlarm, dialCountWithEntry, dialUnlistedAsNew bool
var dialUnderFile, dialDBExistsLive, dialOtherKey bool

// decideKeepsTarget is a test seam, false in the node: a revocation or an
// enrolment decided leaves the dialer's target set until the next full step
// (D3's B1 on #830). failKeepsDials, false too, is a sensor-failed that
// leaves every target set and the dialers running (D6's B3 on #830).
var decideKeepsTarget, failKeepsDials bool

// stopDial clears sensor id's dialer target, so the dialer makes no dial
// and the handshake of one in progress fails its check against the target
// (sensorlink's sameEnrolment), until a full step works the target out
// again. The manager's goroutine calls it, at a revocation, a hold or an
// enrolment decided, before the connection closes (SL-R2).
func (r *Runtime) stopDial(id string) {
	if sd := r.smgr.sdials[id]; sd != nil {
		sd.target.Store(nil)
	}
}

// stepDials is the manager's dial step: the re-arm requests, then each
// sensor's target, then its dialer.
func (r *Runtime) stepDials(ctx context.Context) {
	m := r.smgr
	for id, sd := range m.sdials {
		if ctx.Err() != nil {
			return
		}
		r.stepRearm(ctx, id, sd)
		t, why := r.dialTarget(ctx, id, sd)
		if cur := sd.target.Load(); !sameDialTarget(cur, t) {
			sd.target.Store(t)
		}
		if why != sd.why && why != "" {
			r.opt.Status.Raise("", AlarmSensorNotDialled, fmt.Sprintf("sensor %s: not dialled: %s", id, why))
		}
		sd.why = why
		r.startDialer(id, sd)
	}
}

// AlarmSensorNotDialled: the manager holds a sensor's dial back, naming
// the condition of section 1.1's "When it dials" that does not hold. It is
// raised once each time the reason changes; the condition's own alarm
// (sensor-state-unread, sensor-link-key, sensor-address-is-asset and the
// others) stands beside it.
const AlarmSensorNotDialled = "sensor-not-dialled"

func sameDialTarget(a, b *sensorlink.DialTarget) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// dialTarget is the target the dialer may dial now, or nil and why not
// (section 1.1, "When it dials"). The dial limit is BeforeDial's.
func (r *Runtime) dialTarget(ctx context.Context, id string, sd *sensorDial) (*sensorlink.DialTarget, string) {
	m := r.smgr
	if r.sensorFailed.Load() {
		return nil, "the sensor's work has failed"
	}
	if (m.linkKey == nil || m.linkFault != "") && !dialNoKeyCheck {
		return nil, "the link key is not loaded"
	}
	st := m.sstate
	// unknownFor holds byRecord; for any other cause it holds only with no
	// enrolment of id, which the check below refuses too.
	if !dialAnyState && (st == nil || !st.loaded || !st.read && !dialUnderFile || st.unknownFor(id)) {
		return nil, "the sensor state is not read, or is unknown"
	}
	if st == nil {
		return nil, "the sensor state is not read"
	}
	e := st.file.Sensors[id]
	if e == nil && dialDBExistsLive {
		if l := m.slinks[id]; l != nil && l.PositionRead(ctx) == nil {
			return &sensorlink.DialTarget{SensorID: id, Generation: 1, Addr: sd.addr, Pin: sd.pin}, ""
		}
	}
	if e == nil {
		return nil, "no enrolment"
	}
	if !dialAnyState && !st.dialLive(id, e) {
		return nil, "the enrolment is revoked, fork-held or held by a pending revocation file"
	}
	addr, err := netip.ParseAddrPort(e.SensorAddress)
	if err != nil {
		return nil, "the enrolment's address does not parse"
	}
	if !dialEntryUnchecked && (sd.addr != addr || sd.pin != e.SensorSPKI && !dialEntryAddrOnly) {
		return nil, "the configuration's entry no longer equals the enrolment"
	}
	if !dialPositionUnchecked {
		l := m.slinks[id]
		if l == nil {
			return nil, "the sensor's database is not open"
		}
		if err := l.PositionRead(ctx); err != nil {
			r.raiseOnceSensor(sensorlink.AlarmStateUnread, fmt.Sprintf("sensor %s: cause position: the sensor's cursor cannot be read: %v", id, err))
			return nil, "the position is unread"
		}
		if r.sensor.Load() == nil {
			r.raiseOnceSensor(sensorlink.AlarmStateUnread, fmt.Sprintf("sensor %s: cause position: the sensor's intake has not started", id))
			return nil, "the intake has not started"
		}
	}
	// The address is checked against the assets at each dial, in
	// beforeDial, against the configuration as loaded.
	var na time.Time
	if e.NotAfter != "" {
		na, _ = time.Parse(time.RFC3339Nano, e.NotAfter) // checked by Validate
	}
	return &sensorlink.DialTarget{SensorID: id, Generation: e.Generation, Addr: addr, Pin: e.SensorSPKI, NotAfter: na}, ""
}

// dialLive reports whether enrolment e of sensor id is live for a dial or
// a re-arm: its state live, its pin not revoked, and no pending
// revocation file holding it (section 1.1, "When it dials"; SL-30
// condition 2, D3's N3 on #830).
func (st *sensorState) dialLive(id string, e *sensorEnrolment) bool {
	_, held := st.held[id]
	held = held && !dialHeldKept
	return (e.State == sensorLive || dialStateUnchecked) && !held && (!st.revokedPin(e.SensorSPKI) || dialRevokedUnchecked)
}

// startDialer starts the sensor's dialer once the link key has loaded, on
// a goroutine of its own, never the manager's.
func (r *Runtime) startDialer(id string, sd *sensorDial) {
	m := r.smgr
	key := m.linkKey
	if dialNoKeyCheck && key == nil || dialOtherKey {
		key = sd.ctlKey
	}
	if sd.d != nil || key == nil || sd.serve == nil {
		return
	}
	if sd.file != nil && (dialCountWithEntry || dialUnlistedAsNew) {
		if _, listed, _ := sd.file.Dials(sd.addr, sd.pin); dialCountWithEntry || !listed {
			_ = sd.file.RearmGrant(m.dialCtx, id, sd.addr, sd.pin)
		}
	}
	d, err := sensorlink.NewDialer(sensorlink.DialConfig{Key: key, Target: &sd.target, BeforeDial: r.beforeDial(id, sd),
		Serve: forkServe(sd, m.slinks[id]), Link: m.slinks[id], Sleep: sd.sleep})
	if err != nil {
		r.raiseOnceSensor(AlarmSensorNotDialled, fmt.Sprintf("sensor %s: the dialer was not made: %v", id, err))
		return
	}
	ctx, cancel := context.WithCancel(m.dialCtx)
	sd.d, sd.done = d, make(chan struct{})
	go func() {
		defer close(sd.done)
		defer cancel()
		_ = d.Run(ctx)
		if dialEndLate {
			time.Sleep(5 * time.Second)
		}
	}()
}

// dialEndLate is a test seam, false in the node: a dialer returns 5 s
// after its Run, as one whose close waited for close_notify's own 5 s
// write deadline would (TestSensorStopDialledBounded's control of the
// dialer's own time).
var dialEndLate bool

// beforeDial is the dialer's BeforeDial: the fork hold, a pin held for a
// fork in this run refused before anything is spent or written
// (sensorfork.go), then the asset check against the configuration as
// loaded (SL-9, "at each dial"), then SL-30's count. It runs on the
// dialer's goroutine and reads nothing the manager writes but sd's fork
// pins, under their lock.
func (r *Runtime) beforeDial(id string, sd *sensorDial) func(ctx context.Context, t sensorlink.DialTarget) error {
	l := r.smgr.slinks[id]
	return func(ctx context.Context, t sensorlink.DialTarget) error {
		held := sd.forkHeld(t.Pin)
		if forkDialByBool {
			held = l != nil && l.ConnStats().ForkHeld
		}
		if held {
			return fmt.Errorf("node: the sensor's key %s is held for a fork", t.Pin)
		}
		if a := assetAddrs(r.cfg.assets)[normAddr(t.Addr.Addr())]; a != "" && !dialAddrAtDialOff {
			sd.refused.Add(1)
			return fmt.Errorf("node: %s is asset %s's address", t.Addr.Addr(), a)
		}
		if sd.file == nil || l == nil {
			return errors.New("node: no run file or no link for the sensor")
		}
		if dialLimitUnchecked {
			return nil
		}
		err := sd.file.BeforeDial(ctx, l, t)
		switch {
		case err == nil:
			sd.limit.Store(false)
		case sd.limit.CompareAndSwap(false, true) && !dialLimitNoAlarm:
			r.opt.Status.Raise("", sensorlink.AlarmDialLimit, fmt.Sprintf("sensor %s: no dial to %s until an administrator re-arms it: %v", id, t.Addr, err))
		}
		return err
	}
}

// The re-arm (section 1.1, "The re-arm"; SL-30's four conditions). An
// administrator's elevated act writes one request file into admin_dir,
// named sensor-redial-*.json; the subcommand that writes it is the
// wiring's (PR 8). The manager grants three dials only when its address
// and pin equal the live enrolment of the sensor, in this order: the
// file's hash spent in sensorrun.json, written and synced; then a
// sensor.redial-granted health event naming the hash and the claimed
// person, written or held durably, past the platform ceiling too; then the
// grant; then the file removed. A record neither written nor held grants
// nothing and is withdrawn, so no later write names a grant that was not
// made (sensorlink's Health.Record; D1's ruling on #833). A grant whose own
// file write fails stands in memory, and the next dial's count write
// carries it before that dial, so it is not refused. A crash between the
// spend and the grant leaves the act spent with no grant, which fails
// safe: a person acts again, and the sensor.redial-granted record, once
// written or held, stands in the health stream naming a grant that was not
// made (D4-137 item 4.1.1). It writes no audit record (C8-7).

// RedialRequestSchema is the re-arm request file's schema, the node's own.
const RedialRequestSchema = "otsec.node-sensor-redial/0.1"

// AlarmSensorRedialRefused: a re-arm request was refused: spent before,
// older than the spent set or malformed, or its record neither written
// nor held.
const AlarmSensorRedialRefused = "sensor-redial-refused"

// redialRequest is a re-arm request file. At is its own time (RFC 3339,
// UTC); By is the person it claims, which the node does not verify.
type redialRequest struct {
	Schema  string `json:"schema"`
	Address string `json:"address"`
	Pin     string `json:"pin"`
	At      string `json:"at"`
	By      string `json:"by"`
}

// rearmNoCompare is a test seam, false in the node: a grant that does not
// compare the request's address and pin with the live enrolment.
// rearmStateOnly, false too, takes an enrolment as live on its state alone.
var rearmNoCompare, rearmStateOnly bool

// Test seams of SL-T23 (l)'s node cases (P4-4-DE PR 6c-2), each false in
// the node: rearmUnspent grants without spending the request's hash, so
// the act put back grants again; rearmGrantBeforeRecord grants before the
// record and writes none, as a kill between the grant and the record
// leaves it; rearmHeldRefused grants only once the record is written, and
// leaves a record that waits to be written later, as #833 at d4122c35 did
// past the platform ceiling (D6's B2 on #833).
var rearmUnspent, rearmGrantBeforeRecord, rearmHeldRefused bool

// stepRearm reads admin_dir's re-arm requests and grants each one that
// names sensor id's live enrolment. A request that names no live
// enrolment of this sensor is left for another, or for none.
func (r *Runtime) stepRearm(ctx context.Context, id string, sd *sensorDial) {
	dir := r.cfg.AdminDir
	st := r.smgr.sstate
	if dir == "" || sd.file == nil || sd.health == nil || st == nil {
		return
	}
	if protect.CheckDirFor(dir, AdminReaders()) != nil {
		return // the fast path's admin-request-unread covers the directory
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	e := st.file.Sensors[id]
	if e == nil || e.State != sensorLive || !rearmStateOnly && !st.dialLive(id, e) {
		return
	}
	addr, err := netip.ParseAddrPort(e.SensorAddress)
	if err != nil {
		return
	}
	for _, de := range entries {
		name := de.Name()
		if !strings.HasPrefix(name, "sensor-redial-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		path := filepath.Join(dir, name)
		bs, err := protect.ReadFileFor(path, MaxAdminRequestFileBytes, AdminReaders())
		if err != nil {
			continue
		}
		var q redialRequest
		if collectorwire.DecodeStrict(bs, &q) != nil || q.Schema != RedialRequestSchema {
			r.raiseOnceSensor(AlarmSensorRedialRefused, fmt.Sprintf("re-arm request %s is not %s", name, RedialRequestSchema))
			continue
		}
		qa, qerr := netip.ParseAddr(q.Address)
		if !rearmNoCompare && (qerr != nil || normAddr(qa) != normAddr(addr.Addr()) || q.Pin != e.SensorSPKI) {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, q.At)
		if err != nil {
			at = time.Time{} // no time of its own: before any rebuild, so refused
		}
		sum := sha256.Sum256(bs)
		hash := hex.EncodeToString(sum[:])
		if rearmGrantBeforeRecord {
			_ = os.Remove(path)
			_ = sd.file.RearmGrant(ctx, id, addr, e.SensorSPKI)
			continue
		}
		if err := sd.file.RearmSpend(ctx, hash, at); err != nil && !rearmUnspent {
			if errors.Is(err, sensorlink.ErrRearmRefused) {
				_ = os.Remove(path)
			}
			r.raiseOnceSensor(AlarmSensorRedialRefused, fmt.Sprintf("sensor %s: re-arm request %s refused: %v", id, name, err))
			continue
		}
		_ = os.Remove(path) // spent: whatever follows, it grants nothing again
		details := map[string]string{"request_sha256": hash, "claimed_by": q.By}
		record := func() error { return sd.health.Record(ctx, sensorlink.EventRedialGranted, hash, details) }
		if rearmHeldRefused {
			record = func() error {
				err := sd.health.Event(ctx, sensorlink.EventRedialGranted, details)
				for _, w := range sd.health.Status().Waiting {
					if w.Name == sensorlink.EventRedialGranted {
						return errors.Join(err, errors.New("node: the record waits, not written"))
					}
				}
				return err
			}
		}
		if err := record(); err != nil {
			r.raiseOnceSensor(AlarmSensorRedialRefused, fmt.Sprintf("sensor %s: re-arm request %s is spent and its record is neither written nor held in sensorrun.json, so nothing is granted and the record is withdrawn: %v", id, name, err))
			continue
		}
		if err := sd.file.RearmGrant(ctx, id, addr, e.SensorSPKI); err != nil {
			r.raiseOnceSensor(sensorlink.AlarmStateNotDurable, fmt.Sprintf("sensor %s: re-arm request %s is granted, and its grant is in memory only: sensorrun.json was not written (%v); the next dial's count write carries it, before that dial", id, name, err))
			continue
		}
		// The stretch of sensor-dial-limit ends at the next dial allowed
		// (beforeDial), not here: a store here could land after the three
		// granted dials and leave the next stretch unalarmed.
	}
}

// waitDials waits for every dialer to return, until ctx ends. Close
// cancels their context first (closeSensorStores). A connection's close is
// bounded (sensorlink.CloseBound), so a dialer that serves one returns
// within it. Only the manager's goroutine calls it, as it ends.
func (r *Runtime) waitDials(ctx context.Context) {
	for _, sd := range r.smgr.sdials {
		if sd.done == nil {
			continue
		}
		select {
		case <-sd.done:
		case <-ctx.Done():
			return
		}
	}
}
