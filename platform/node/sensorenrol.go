package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"otsec.local/otsec/contracts/asset"
	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/authz"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/modules/security/collectorwire"
	"otsec.local/otsec/platform/sensorlink"
)

// The sensor enrolment state (docs/phase4/D5-sensor-node.md section 1.3,
// "Where the state lives" and "Enrolment"; C7-4, C8-2; SL-9). P4-4-DE PR 2:
// sensors.json, the node-sensors consumer, the fold's reading of the sensor
// records, and the manager's decision on one enrolment. Not wired (F-027's
// gate): nodeActKinds lists no sensor kind, so no product code hands the
// manager a decision; only this package's tests call decideEnrol. Nothing
// here dials. Revocation and the refusal records are sensorrevoke.go's (PR
// 3), and the dialer is PR 6's.

const (
	// SensorsFileName is the sensor state's checkpoint, in the store
	// directory, written whole to a temporary file and renamed.
	SensorsFileName = "sensors.json"
	sensorsSchema   = "otsec.node-sensors/0.1"
	// SensorsConsumer keeps the audit stream from being pruned past what
	// the sensor fold still needs. Its cursor is one write behind
	// sensors.json, so a file that a power cut rolls back still finds its
	// records. It is added only on a node with the network_sensor section,
	// and only where the audit stream already has a required consumer, as
	// SuspensionConsumer is (sensorConsumers).
	SensorsConsumer c5.ConsumerID = "node-sensors"
	// MaxSensorDecided bounds the decisions sensors.json keeps, so a
	// decision found again after a crash is never decided twice
	// (D3's B1 on #809). A signed request lives at most
	// authz.MaxAdminLifetime, far less than 64 decisions of one node.
	MaxSensorDecided = 64
	// SensorEnrolMaxDays is check 6's bound on not_after after issued_at
	// (C8-2).
	SensorEnrolMaxDays = 366
)

// The sensor state's alarms.
const (
	// AlarmSensorAddressIsAsset: an enrolment's address is one an asset
	// declares (SL-9). That sensor is not started; the node starts and
	// collects as without it.
	AlarmSensorAddressIsAsset = "sensor-address-is-asset"
	// AlarmSensorStateNotDurable: sensors.json, or the consumer's cursor,
	// was not written. The state in memory stands, and the write is tried
	// again at the next step.
	AlarmSensorStateNotDurable = "sensor-state-not-durable"
)

// The states of an enrolment.
const (
	sensorLive     = "live"
	sensorRevoked  = "revoked"
	sensorForkHeld = "fork-held"
)

// sensorEnrolment is one sensor_id's enrolment in sensors.json.
type sensorEnrolment struct {
	Generation    uint64 `json:"generation"`
	SensorSPKI    string `json:"sensor_spki"`
	SensorAddress string `json:"sensor_address"`
	NodeSPKI      string `json:"node_spki"`
	NotAfter      string `json:"not_after"`
	DecisionSeq   uint64 `json:"decision_seq"`
	PayloadSHA256 string `json:"payload_sha256"`
	// EnrolledAt is the sensor.enrolled record's time: the earliest bound
	// of a coverage gap while the node holds no W for the sensor.
	EnrolledAt string `json:"enrolled_at"`
	State      string `json:"state"`
	// Began is the generation at which the node's position began (SL-R6,
	// CH-12): a new, a rekey and a replace set it to their generation, and
	// a renew with the pin unchanged keeps it.
	Began uint64 `json:"began"`
}

// sensorDecided is one decision the node recorded in a sensor.enrolled.
type sensorDecided struct {
	DecisionSeq   uint64        `json:"decision_seq"`
	PayloadSHA256 string        `json:"payload_sha256"`
	Outcome       audit.Outcome `json:"outcome"`
	Reason        string        `json:"reason,omitempty"`
}

// sensorsFile is sensors.json.
type sensorsFile struct {
	Schema     string `json:"schema"`
	ThroughSeq uint64 `json:"through_seq"`
	// Unknown: the state could not be rebuilt (the file lost or old with
	// the stream pruned past it). A sensor_id with no enrolment applied
	// since is unknown: only a rekey or a replace is accepted for it
	// (C7-4).
	Unknown     bool                        `json:"unknown,omitempty"`
	Sensors     map[string]*sensorEnrolment `json:"sensors"`
	RevokedPins []string                    `json:"revoked_pins"`
	// ForkPins are the pins of the enrolments held for a fork when the
	// state was made unknown: like the revoked pins, they stay in force
	// through the unknown state (check 4; D3's B2 on #813).
	ForkPins []string        `json:"fork_held_pins,omitempty"`
	Decided  []sensorDecided `json:"decided"`
	// ChainGen is, for an unknown state, the highest generation of each
	// sensor_id the node has seen; check 2 then needs one above it.
	ChainGen map[string]uint64 `json:"chain_generation,omitempty"`
	// OwedRevoked are the sensor.revoked records owed, each with its
	// applied_at (C8-3; sensorrevoke.go), and RevokeDecided the last
	// MaxSensorDecided revocations recorded, so that one is never written
	// twice after a kill.
	OwedRevoked   []owedRevoke    `json:"owed_revoked,omitempty"`
	RevokeDecided []sensorDecided `json:"revoke_decided,omitempty"`
}

// sensorState is the manager's copy of the sensor state.
type sensorState struct {
	file sensorsFile
	// loaded: sensors.json was read, or found missing, at this start.
	loaded bool
	// read: a fold has read through the audit stream's head since then.
	read bool
	// byRecord: a record in the fold cannot be parsed, so the state after
	// it is unknown for every sensor_id until it reads (section 1.3).
	byRecord bool
	// prev is the through_seq of the file before the last one written,
	// where SensorsConsumer stands; saved is the last file's bytes, and
	// savedAt when they were written, on the monotonic clock.
	prev    uint64
	saved   []byte
	savedAt time.Duration
	// at is where SensorsConsumer's cursor stands in the store, read at
	// the load and raised by each save; a save never moves it back.
	at c5.Seq
	// addrAlarm: AlarmSensorAddressIsAsset was raised at this start.
	addrAlarm bool
	// early are the revocations decided before sensors.json was read,
	// joined to it at the load (sensorrevoke.go); held are the sensors the
	// fast path holds, by sensor_id, to the pin, and heldBy the body of
	// each admin-request file that gives a hold, by the file's name.
	early  []owedRevoke
	held   map[string]string
	heldBy map[string]authz.NodeSensorRevokeBody
}

func newSensorsFile() sensorsFile {
	return sensorsFile{Schema: sensorsSchema, Sensors: map[string]*sensorEnrolment{}, RevokedPins: []string{}, Decided: []sensorDecided{}}
}

// Controls of this file's tests, each false in the node. sensorsConsumerEverywhere
// adds SensorsConsumer on every node; sensorsFileFatal reads sensors.json
// in Start and fails the start on a read error; sensorOldFileFolded folds a
// file below the stream's first record, and reads across any gap the fold
// meets, as if nothing were missing;
// enrolNoLookup decides a decision found in the chain again; enrolApplyFirst
// applies an enrolment before its audit write; enrolDenyNoKey denies
// node-key with no link key loaded; enrolReasonAlone decides check 5 and
// the carry-over from the reason alone, with no pin comparison;
// enrolBeganAlways begins the position again at every enrolment;
// enrolCheckOrder makes check 7 before check 1; sensorsConsumerOff leaves
// SensorsConsumer out; addrNoUnmap compares addresses without Unmap;
// addrHostsOnly reads only endpoints' hosts; addrCheckOff makes no SL-9
// check.
var sensorsConsumerEverywhere, sensorsConsumerOff, sensorsFileFatal, sensorOldFileFolded bool
var enrolNoLookup, enrolApplyFirst, enrolDenyNoKey, enrolReasonAlone, enrolBeganAlways, enrolCheckOrder bool
var addrNoUnmap, addrHostsOnly, addrCheckOff bool

// Controls of D6's B2 on #818 (D4-133 item 8.5), each false in the node:
// addrAllAttrs reads every attribute's value and observations, the
// device-reported ones included; addrNoValue leaves out the ip_address
// attribute's own value, reading its observations alone.
var addrAllAttrs, addrNoValue bool

// addrTelnetOnly, false in the node, reads only telnet endpoints' hosts
// (D3 on #819's control).
var addrTelnetOnly bool

// Controls of the fold's tests, each false in the node:
// sensorCursorHeldAtFill holds the fold's cursor at a record it cannot
// parse whatever the audit class holds (TestSensorCursorMovesAtFill);
// sensorFoldJoined makes such a record stop the suspension fold too, as a
// sensor fold inside the scheduler's would (TestSensorFoldErrorKeepsCollection).
var sensorCursorHeldAtFill, sensorFoldJoined bool

// enrolNoHand is a test seam, false in the node: the manager hands the
// sensor's link no enrolment it applies (TestSensorEnrolHandsLink).
var enrolNoHand bool

// enrolKill, set by a test, ends a decision after its sensor.enrolled is
// appended and before anything is applied or marked, as a kill there
// would (TestSensorEnrolOnceAcrossKill).
var enrolKill bool

var errEnrolKilled = errors.New("test: killed after the append")

// sensorConsumers adds SensorsConsumer to the audit stream's consumers on a
// node with the network_sensor section, where the stream already has a
// required consumer (pruneConsumers' rule: it must never make an
// unforwarded record prunable). A node without the section has the audit
// boundary main has (D6's B3 and N4 on #809).
func sensorConsumers(cfg *Config, cs []c5.Consumer) []c5.Consumer {
	if cfg.NetworkSensor == nil && !sensorsConsumerEverywhere || sensorsConsumerOff {
		return cs
	}
	for _, c := range cs {
		if c.Stream == AuditStream && c.Delivery == c5.Required {
			return append(cs, c5.Consumer{ID: SensorsConsumer, Stream: AuditStream, Delivery: c5.Required})
		}
	}
	return cs
}

func (r *Runtime) sensorsPath() string { return filepath.Join(r.cfg.Store.Dir, SensorsFileName) }

// readSensorsFile reads sensors.json: a missing file is an empty state at
// through_seq 0; a file that cannot be read or decoded is an error.
func readSensorsFile(path string) (sensorsFile, error) {
	f := newSensorsFile()
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return f, nil
	case err != nil:
		return f, err
	}
	if err := collectorwire.DecodeStrict(b, &f); err != nil {
		return newSensorsFile(), fmt.Errorf("%s does not decode: %w", SensorsFileName, err)
	}
	if f.Schema != sensorsSchema {
		return newSensorsFile(), fmt.Errorf("%s has schema %q, not %s", SensorsFileName, f.Schema, sensorsSchema)
	}
	if f.Sensors == nil {
		f.Sensors = map[string]*sensorEnrolment{}
	}
	return f, nil
}

// checkSensorsFileAtStart is sensorsFileFatal's control: the file read in
// Start, which fails the start.
func checkSensorsFileAtStart(cfg *Config) error {
	if !sensorsFileFatal || cfg.NetworkSensor == nil {
		return nil
	}
	_, err := readSensorsFile(filepath.Join(cfg.Store.Dir, SensorsFileName))
	return err
}

// stepSensorState is the manager's step of the sensor state: sensors.json
// read once at the start, then a fold of the audit stream from its
// through_seq, then the file written when it changed. An unreadable file
// leaves the state unread (sensor-state-unread, cause fold-read), retried
// at each step; the node starts and collects as without it (D6's B3 on
// #809). Nothing is decided while the state is unread.
func (r *Runtime) stepSensorState(ctx context.Context) {
	m := r.smgr
	if m.sfold == nil {
		m.sstate = &sensorState{file: newSensorsFile()}
		st := m.sstate
		m.sfold = &sensorFold{
			read: func(ctx context.Context, after c5.Seq, max int) ([]c5.Stored, error) {
				db := r.Store(AuditStream)
				if db == nil {
					return nil, errors.New("the audit database is not open")
				}
				return db.Read(ctx, AuditStream, after, max)
			},
			last: func(ctx context.Context) (c5.Seq, error) {
				db := r.Store(AuditStream)
				if db == nil {
					return 0, errors.New("the audit database is not open")
				}
				return db.LastCommitted(ctx, AuditStream)
			},
			raise: func(alarm, detail string) { r.opt.Status.Raise("", alarm, detail) },
			apply: st.apply,
			// The old-file rule wherever the fold meets a gap, at the load
			// or at any later read: the records pruned unread may hold a
			// revocation, so the state is unknown (D6's B1 on #813).
			gap: func() {
				if !sensorOldFileFolded {
					st.markUnknown()
				}
			},
		}
	}
	st, f := m.sstate, m.sfold
	f.links = f.links[:0]
	for _, l := range m.slinks {
		f.links = append(f.links, l)
	}
	if !st.loaded {
		if err := r.loadSensorState(ctx, st); err != nil {
			f.stand(StateUnreadFoldRead, err)
			if r.auditPastFill(ctx) {
				r.releaseAtFill(ctx, st)
			}
			return
		}
	}
	f.fold(ctx)
	if f.unread == StateUnreadFoldRead && r.auditPastFill(ctx) && r.saveSensorState(ctx, st, true) {
		// F8 for a read that fails: what was read is in sensors.json, the
		// file is read again under the old-file rule at the next step, and
		// the cursor no longer holds the audit class (D6's B2 on #813).
		st.loaded = false
		r.releaseAtFill(ctx, st)
		return
	}
	st.byRecord = f.unread == StateUnreadFoldRecord
	if st.byRecord && !sensorCursorHeldAtFill && r.auditPastFill(ctx) && r.saveSensorState(ctx, st, true) {
		// F8: the cursor never holds the audit class past three quarters
		// of its quota. Every revoked pin read is in sensors.json first
		// (the write above); the state is then unknown, and the fold goes
		// on past the record (section 1.3).
		st.markUnknown()
		f.through, f.unread, st.byRecord = f.bad, "", false
		f.fold(ctx)
		st.byRecord = f.unread == StateUnreadFoldRecord
	}
	r.sensorFoldBad.Store(st.byRecord)
	if f.unread == "" {
		st.read = true
	}
	if st.read && !st.addrAlarm {
		r.checkSensorAddrsAtLoad(st)
	}
	r.saveSensorState(ctx, st, false)
}

// loadSensorState reads sensors.json, and applies the old-file rule (D3's
// condition 1): a file whose through_seq is below the audit stream's first
// record less one is folded only from what the stream still holds, and the
// state is unknown, so a revoked pin never comes back live from an old
// file. A missing file is through_seq 0, so it is known only while the
// stream still holds seq 1.
func (r *Runtime) loadSensorState(ctx context.Context, st *sensorState) error {
	f, err := readSensorsFile(r.sensorsPath())
	if err != nil {
		return fmt.Errorf("%s cannot be read: %w", SensorsFileName, err)
	}
	db := r.Store(AuditStream)
	if db == nil {
		return errors.New("the audit database is not open")
	}
	rctx, cancel := context.WithTimeout(ctx, sensorFoldDeadline)
	first, err := db.Read(rctx, AuditStream, 0, 1)
	cancel()
	if err != nil {
		return err
	}
	cs, err := db.LoadCursors(ctx, AuditStream)
	if err != nil {
		return err
	}
	st.at = 0
	for _, c := range cs {
		if c.Consumer == SensorsConsumer {
			st.at = c.Through
		}
	}
	st.file, st.loaded, st.prev = f, true, f.ThroughSeq
	st.joinEarly()
	r.stepAppliedAtStep(ctx, st)
	r.smgr.sfold.through = c5.Seq(f.ThroughSeq)
	if len(first) == 1 && uint64(first[0].Key.Seq) > f.ThroughSeq+1 && !sensorOldFileFolded {
		st.markUnknown()
		r.smgr.sfold.through = first[0].Key.Seq - 1
	}
	return nil
}

// markUnknown makes the state unknown: the revoked pins and the pins held
// for a fork stay in force, the enrolments held are set aside, and their
// generations stay the floor of check 2. It does so at every call, so an
// enrolment applied while the state was already unknown is set aside by a
// later gap too (D3's B1 of 7251815832 on #813).
func (st *sensorState) markUnknown() {
	f := &st.file
	f.Unknown = true
	if f.ChainGen == nil {
		f.ChainGen = map[string]uint64{}
	}
	for id, e := range f.Sensors {
		f.ChainGen[id] = max(f.ChainGen[id], e.Generation)
		if e.State == sensorForkHeld && !slices.Contains(f.ForkPins, e.SensorSPKI) {
			f.ForkPins = append(f.ForkPins, e.SensorSPKI)
		}
	}
	f.Sensors = map[string]*sensorEnrolment{}
}

// unknownFor reports whether the state of sensor id is unknown: a record in
// the fold cannot be parsed, or the state could not be rebuilt and no
// enrolment of id has been applied since.
func (st *sensorState) unknownFor(id string) bool {
	return st.byRecord || st.file.Unknown && st.file.Sensors[id] == nil
}

// apply folds one audit record into the state: a succeeded sensor.enrolled
// applies its enrolment, any sensor.enrolled is a decision kept, a
// sensor.revoked adds its pin to the revoked pins, and a sensor.link_refused
// (run_forked) holds the forked key (sensorfork.go). The manager applies its
// own records through it too, so a record read again changes nothing.
func (st *sensorState) apply(rec *audit.Record) {
	switch rec.Action {
	case audit.ActionSensorEnrolled:
		st.decided(sensorDecided{DecisionSeq: rec.Sensor.DecisionSeq, PayloadSHA256: rec.Sensor.PayloadSHA256, Outcome: rec.Outcome, Reason: rec.ReasonCode})
		if rec.Outcome == audit.OutcomeSucceeded {
			st.enrol(rec)
		}
	case audit.ActionSensorRevoked:
		st.revoke(rec.Sensor.SensorSPKI)
		st.revokeDecided(sensorDecided{DecisionSeq: rec.Sensor.DecisionSeq, PayloadSHA256: rec.Sensor.PayloadSHA256, Outcome: rec.Outcome})
	case audit.ActionSensorLinkRefused:
		st.forkRecord(rec) // run_forked only (sensorfork.go)
	}
}

func (st *sensorState) revokeDecided(d sensorDecided) {
	f := &st.file
	if slices.ContainsFunc(f.RevokeDecided, func(e sensorDecided) bool {
		return e.DecisionSeq == d.DecisionSeq && e.PayloadSHA256 == d.PayloadSHA256
	}) {
		return
	}
	f.RevokeDecided = append(f.RevokeDecided, d)
	if len(f.RevokeDecided) > MaxSensorDecided {
		f.RevokeDecided = slices.Clone(f.RevokeDecided[len(f.RevokeDecided)-MaxSensorDecided:])
	}
}

func (st *sensorState) decided(d sensorDecided) {
	f := &st.file
	if slices.ContainsFunc(f.Decided, func(e sensorDecided) bool {
		return e.DecisionSeq == d.DecisionSeq && e.PayloadSHA256 == d.PayloadSHA256
	}) {
		return
	}
	f.Decided = append(f.Decided, d)
	if len(f.Decided) > MaxSensorDecided {
		f.Decided = slices.Clone(f.Decided[len(f.Decided)-MaxSensorDecided:])
	}
}

func (st *sensorState) enrol(rec *audit.Record) {
	f, s, id := &st.file, rec.Sensor, rec.Target.SensorID
	gen, _ := strconv.ParseUint(s.Generation, 10, 64) // checked by Validate
	e := f.Sensors[id]
	if e != nil && e.Generation >= gen {
		return // read again, or older than what is held
	}
	if f.ChainGen != nil {
		f.ChainGen[id] = max(f.ChainGen[id], gen)
	}
	began := gen
	switch {
	case enrolBeganAlways:
	case enrolReasonAlone && s.Reason == string(authz.SensorEnrolRenew):
		began = 0 // the control: a renew carries any position over
	case s.Reason == string(authz.SensorEnrolRenew) && e != nil && e.SensorSPKI == s.SensorSPKI:
		began = e.Began
	}
	state := sensorLive
	switch {
	case slices.Contains(f.RevokedPins, s.SensorSPKI):
		state = sensorRevoked
	case slices.Contains(f.ForkPins, s.SensorSPKI) && !enrolIgnoresForkPins:
		state = sensorForkHeld // a forked key stays held, through a renew too (sensorfork.go)
	}
	f.Sensors[id] = &sensorEnrolment{Generation: gen, SensorSPKI: s.SensorSPKI, SensorAddress: s.SensorAddress, NodeSPKI: s.NodeSPKI,
		NotAfter: s.NotAfter, DecisionSeq: s.DecisionSeq, PayloadSHA256: s.PayloadSHA256, EnrolledAt: rec.Time.UTC, State: state, Began: began}
}

func (st *sensorState) revoke(pin string) {
	f := &st.file
	if !slices.Contains(f.RevokedPins, pin) {
		f.RevokedPins = append(f.RevokedPins, pin)
	}
	for _, e := range f.Sensors {
		if e.SensorSPKI == pin {
			e.State = sensorRevoked
		}
	}
}

// sensorsFileFault is a test seam, nil in the node: when set, a write of
// sensors.json does not happen and fails with its error, while the file
// on disk stays readable (P4-4-DE PR 6c-2b's restart legs).
var sensorsFileFault func() error

// saveSensorState writes sensors.json when its sensor content changed, or
// when only through_seq moved and a minute has passed (section 1.3: at
// most once a minute, outside any loop over records), then moves
// SensorsConsumer to the previous file's through_seq. It reports whether
// the file holds the state in memory.
func (r *Runtime) saveSensorState(ctx context.Context, st *sensorState, changed bool) bool {
	if !st.loaded {
		return false
	}
	st.file.ThroughSeq = uint64(r.smgr.sfold.through)
	b, err := json.MarshalIndent(st.file, "", "  ")
	if err != nil {
		return false
	}
	if bytes.Equal(b, st.saved) {
		return true
	}
	if !changed && st.saved != nil && sameSensorContent(b, st.saved) && r.opt.Mono()-st.savedAt < time.Minute {
		return true
	}
	if sensorsFileFault != nil {
		err = sensorsFileFault()
	} else {
		err = writeFileAtomic(r.sensorsPath(), ".sensors-*", b)
	}
	if err != nil {
		r.raiseOnceSensor(AlarmSensorStateNotDurable, fmt.Sprintf("%s not written; the state in memory stands, and the write is tried again: %v", SensorsFileName, err))
		return false
	}
	through := max(c5.Seq(st.prev), st.at)
	st.prev, st.saved, st.savedAt = st.file.ThroughSeq, b, r.opt.Mono()
	if db := r.Store(AuditStream); db != nil {
		if err := db.SaveCursor(ctx, c5.Cursor{Consumer: SensorsConsumer, Stream: AuditStream, Through: through}); err != nil {
			r.raiseOnceSensor(AlarmSensorStateNotDurable, "the node-sensors cursor was not saved; the audit stream is pruned less: "+err.Error())
		} else {
			st.at = through
		}
	}
	return true
}

// releaseAtFill is F8 for a state that cannot be read (D6's B2 on #813):
// past three quarters of the audit quota, SensorsConsumer moves to the
// stream's head, so the other consumers alone bound the prune. Nothing is
// written over sensors.json and nothing is decided; when the state reads
// again, the old-file rule makes it unknown if the stream was pruned past
// it, at the load or at any later read (the fold's gap), and its revoked
// pins stay in force (section 1.3).
func (r *Runtime) releaseAtFill(ctx context.Context, st *sensorState) {
	db := r.Store(AuditStream)
	if db == nil {
		return
	}
	last, err := db.LastCommitted(ctx, AuditStream)
	if err != nil || last <= st.at {
		return
	}
	if err := db.SaveCursor(ctx, c5.Cursor{Consumer: SensorsConsumer, Stream: AuditStream, Through: last}); err != nil {
		r.raiseOnceSensor(AlarmSensorStateNotDurable, "the node-sensors cursor was not moved past the fill: "+err.Error())
		return
	}
	st.at = last
}

// auditPastFill reports whether the audit class holds more than three
// quarters of its quota (F8; section 1.3).
func (r *Runtime) auditPastFill(ctx context.Context) bool {
	q := r.cfg.Store.Quotas[string(c5.ClassAudit)]
	db := r.Store(AuditStream)
	if q <= 0 || db == nil {
		return false
	}
	used, err := db.ClassBytes(ctx, c5.ClassAudit)
	return err == nil && pastFill(used, q)
}

// pastFill: used is more than three quarters of quota q.
func pastFill(used, q int64) bool { return used*4 > q*3 }

// linkEnrolment is the enrolment the node hands sensor id's link (section
// 1.3, "Enrolment" step 6; section 1.9 item 5): its generation, the
// generation its position began at, and enrolled_at. The expected
// config_digest (CH-32) is the wiring's, with the dialer. ok is false
// while the state is unread or unknown for id, or id has no live
// enrolment.
func (st *sensorState) linkEnrolment(id string) (sensorlink.Enrolment, bool) {
	if st == nil || !st.loaded || !st.read || st.unknownFor(id) {
		return sensorlink.Enrolment{}, false
	}
	e := st.file.Sensors[id]
	if _, held := st.held[id]; e == nil || e.State != sensorLive || held || st.revokedPin(e.SensorSPKI) {
		return sensorlink.Enrolment{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, e.EnrolledAt)
	if err != nil {
		return sensorlink.Enrolment{}, false
	}
	return sensorlink.Enrolment{SensorID: id, Generation: e.Generation, Began: e.Began, EnrolledAt: at.UTC()}, true
}

// handEnrolment hands the enrolment just applied to the sensor's link, when
// the manager holds one (section 1.3, "Enrolment" step 6): a replace first
// writes the old generation's unsent tail from the cursor (CH-12), then
// the link takes the enrolment, which opens the never-watched gap when no
// W is held.
func (r *Runtime) handEnrolment(ctx context.Context, st *sensorState, b authz.NodeSensorEnrolBody) {
	l := r.smgr.slinks[b.SensorID]
	if l == nil || enrolNoHand {
		return
	}
	if b.Reason == authz.SensorEnrolReplace {
		r.replaceTail(ctx, l, b)
	}
	if en, ok := st.linkEnrolment(b.SensorID); ok {
		l.Enrol(ctx, en)
	}
}

// replaceTail writes a replace's count of the old generation's unsent tail
// (CH-12), while the link's cursor is of a generation below the replace's.
func (r *Runtime) replaceTail(ctx context.Context, l *sensorlink.Link, b authz.NodeSensorEnrolBody) {
	gen, _ := strconv.ParseUint(b.Generation, 10, 64) // checked by Validate
	if err := l.ReplaceTail(ctx, gen); err != nil {
		r.opt.Status.Raise("", sensorlink.AlarmPositionNotSaved, fmt.Sprintf("sensor %s: the replaced generation's unsent tail was not written: %v", b.SensorID, err))
	}
}

// sameSensorContent reports whether two sensors.json forms differ only in
// through_seq.
func sameSensorContent(a, b []byte) bool {
	var x, y sensorsFile
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	x.ThroughSeq, y.ThroughSeq = 0, 0
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return bytes.Equal(xa, ya)
}

func (r *Runtime) raiseOnceSensor(code, detail string) {
	if r.quiet("sensor-state "+code, true) {
		r.opt.Status.Raise("", code, detail)
	}
}

// writeFileAtomic writes b to path through a synced temporary file and a
// rename.
func writeFileAtomic(path, pattern string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), pattern)
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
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
	return os.Rename(tmp.Name(), path)
}

// sensorAddr is a sensor address's IP, unmapped and without a zone; ok is
// false when it is not an IP literal and port (C7-2 refuses such a body).
func sensorAddr(addrPort string) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(addrPort)
	if err != nil {
		return netip.Addr{}, false
	}
	return normAddr(ap.Addr()), true
}

func normAddr(a netip.Addr) netip.Addr {
	if addrNoUnmap {
		return a
	}
	return a.Unmap().WithZone("")
}

// assetAddrs is SL-9's set of the addresses the node's assets declare (D2's
// set, D1's ruling 7242591601 item 4 on #809): each endpoint's host except
// a serial one, and the ip_address attribute's value and every value
// observed for it, each unmapped and without a zone, compared on the IP
// alone. Device-reported values (hostname, snmp_engine_id, vendor
// attributes) stay out: SL-9 fails closed, so a value the far end chooses
// must not hold the link down. The node never resolves a name for it.
func assetAddrs(assets []asset.Asset) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	add := func(s, where string) {
		if a, err := netip.ParseAddr(s); err == nil {
			out[normAddr(a)] = where
		}
	}
	for _, a := range assets {
		for _, ep := range a.Endpoints {
			if ep.Transport != asset.Serial && (!addrTelnetOnly || ep.Transport == asset.Telnet) {
				add(ep.Host, "asset "+a.AssetID+" endpoint "+ep.ID)
			}
		}
		if addrHostsOnly {
			continue
		}
		for _, at := range a.Attributes {
			if at.Name != asset.AttrIPAddress && !addrAllAttrs {
				continue
			}
			if !addrNoValue {
				add(at.Value, "asset "+a.AssetID+" ip_address")
			}
			for _, o := range at.Observations {
				add(o.Value, "asset "+a.AssetID+" ip_address observation")
			}
		}
	}
	return out
}

// checkSensorAddrsAtLoad is SL-9 at the start, once the state is read: a
// live enrolment whose address is one an asset declares, or an asset that
// declares an enrolled sensor's address, raises AlarmSensorAddressIsAsset
// and that sensor is not started. The node starts and collects.
func (r *Runtime) checkSensorAddrsAtLoad(st *sensorState) {
	st.addrAlarm = true
	if addrCheckOff {
		return
	}
	addrs := assetAddrs(r.cfg.assets)
	for id, e := range st.file.Sensors {
		if e.State != sensorLive {
			continue
		}
		if a, ok := sensorAddr(e.SensorAddress); ok {
			if where, hit := addrs[a]; hit {
				r.opt.Status.Raise("", AlarmSensorAddressIsAsset, fmt.Sprintf("sensor %s is enrolled at %s, which %s declares; the sensor is not started (SL-9)", id, e.SensorAddress, where))
			}
		}
	}
}

// sensorDecision is an accepted enrolment request as the manager decides
// it: the acceptance's decision_seq (its collector_seq, or repeat_of) and
// payload hash, the payload's issued_at, and the verified body.
type sensorDecision struct {
	DecisionSeq   uint64
	PayloadSHA256 string
	IssuedAt      string
	Body          authz.NodeSensorEnrolBody
}

// decideEnrol is the manager's decision on one accepted enrolment
// (section 1.3, "Enrolment", steps 2, 4 and 6; C8-2). It runs on the
// manager's goroutine. It returns the part's state:
//
//   - pending, with nothing written, while the state is unread (checks 2
//     to 5 are made only once it is read), while a record in the fold
//     cannot be parsed (the fold has not read the chain past it, so this
//     decision's own record after it is not found; SL-6, D3's B1 on
//     #813), or while the link key is not loaded (check 1): a fault of the
//     node's own denies nothing;
//   - done or refused, with nothing written, when the chain already holds
//     a sensor.enrolled of this decision: a decision is never made twice
//     (D3's B1 on #809, C8-3's writer rule). A replace found succeeded
//     writes its tail again while the link's cursor is of an older
//     generation, so a kill after the append counts it twice, never not
//     at all (D3's N1 on #813);
//   - refused, after a denied sensor.enrolled with the first failing
//     check's code, which changes nothing else;
//   - done, after a succeeded sensor.enrolled written with
//     c5.AuditBeforeAct, then applied in memory and in sensors.json; if
//     that write fails, nothing is applied and the part is pending.
//
// Not wired: step 1 (policy.apply for a new key set) is the relay's in PR
// 7. Step 3 (the sensor's first cursor and its pair's count) is
// enrolStep3, and step 6's dial the manager's next step (sensordial.go),
// both for a sensor a test gives a dial until the wiring. Step 5's close is
// closeForEnrolment (M-9).
func (r *Runtime) decideEnrol(ctx context.Context, d sensorDecision) adminPart {
	m := r.smgr
	st := m.sstate
	if st == nil || !st.loaded || !st.read || st.byRecord {
		return adminPart{state: partPending, detail: "the sensor state is not read yet"}
	}
	if !enrolNoLookup {
		for _, e := range st.file.Decided {
			if e.DecisionSeq == d.DecisionSeq && e.PayloadSHA256 == d.PayloadSHA256 {
				if e.Outcome == audit.OutcomeSucceeded {
					if l := m.slinks[d.Body.SensorID]; l != nil && d.Body.Reason == authz.SensorEnrolReplace && !enrolNoHand {
						r.replaceTail(ctx, l, d.Body)
					}
					return adminPart{state: partDone}
				}
				return adminPart{state: partRefused, detail: "denied: " + e.Reason}
			}
		}
	}
	pin := r.linkKeyPin()
	if pin == "" && !enrolDenyNoKey {
		return adminPart{state: partPending, detail: "the link key is not loaded"}
	}
	reason := st.check(d, pin, assetAddrs(r.cfg.assets))
	rec, err := r.enrolRecord(st, d, reason)
	if err != nil {
		return adminPart{state: partPending, detail: "the sensor.enrolled record is not valid: " + err.Error()}
	}
	log := r.Log(AuditStream)
	if reason != "" {
		// One path for a stream not open and an append that fails, so that
		// a denial not recorded is never kept (D6's N1 on #813, M-i).
		if err := c5.AuditBeforeAct(ctx, log, rec.stored, func(c5.Receipt) error {
			if enrolKill {
				return errEnrolKilled
			}
			st.apply(rec.rec)
			return nil
		}); err != nil {
			return adminPart{state: partPending, detail: "the denial was not recorded: " + err.Error()}
		}
		r.saveSensorState(ctx, st, true)
		return adminPart{state: partRefused, detail: "denied: " + reason}
	}
	if err := r.enrolStep3(ctx, d.Body); err != nil {
		return adminPart{state: partPending, detail: "the sensor's first cursor or its pair's count was not saved: " + err.Error()}
	}
	if enrolApplyFirst {
		st.apply(rec.rec)
	}
	if err := c5.AuditBeforeAct(ctx, log, rec.stored, func(c5.Receipt) error {
		if enrolKill {
			return errEnrolKilled
		}
		st.apply(rec.rec)
		return nil
	}); err != nil {
		return adminPart{state: partPending, detail: "not applied: " + err.Error()}
	}
	r.saveSensorState(ctx, st, true)
	if !decideKeepsTarget {
		r.stopDial(d.Body.SensorID) // before step 5's close (D3's B1 on #830)
	}
	r.closeForEnrolment(ctx, d.Body)
	r.handEnrolment(ctx, st, d.Body)
	return adminPart{state: partDone}
}

// enrolPairAlwaysCreated is a test seam, false in the node: step 3 lists
// the pair at no dial for a new, a rekey or a replace even when another
// sensor_id's enrolment names it.
var enrolPairAlwaysCreated bool

// Test seams of step 3 (P4-4-DE PR 6c-2), each false in the node:
// enrolNoFirstCursor saves no first cursor, so the database is created only
// at the first dial (SL-T23 (r) case 1's control; D6's accepted survivor on
// #830); enrolRenewCreates lists the pair for a renew too (D6's accepted
// survivor on #830, "a renew that creates a pair").
var enrolNoFirstCursor, enrolRenewCreates bool

// enrolStep3 is "Enrolment" step 3 (section 1.3; SL-30), before the
// succeeded sensor.enrolled: the sensor's first cursor, when its database
// holds none, after the run file's write (RunFile.SaveFirstCursor), then
// the pair's count in the run file, listed at no dial for a new, a rekey or
// a replace (a renew keeps the pair's). A pair that another sensor_id's
// enrolment in sensors.json names, in any state, was listed at that
// enrolment's step 3, so when the file does not list it the file lost it,
// and it is not listed again: it reads as spent (SL-30, "the count is the
// pair's"; D3's N1 on #830). It acts only for a sensor the manager dials
// (sensordial.go): not wired (F-027).
func (r *Runtime) enrolStep3(ctx context.Context, b authz.NodeSensorEnrolBody) error {
	sd, l := r.smgr.sdials[b.SensorID], r.smgr.slinks[b.SensorID]
	if sd == nil || l == nil || sd.file == nil {
		return nil
	}
	if !enrolNoFirstCursor {
		if err := sd.file.SaveFirstCursor(ctx, l); err != nil {
			return err
		}
	}
	addr, err := netip.ParseAddrPort(b.SensorAddress)
	if err != nil {
		return err
	}
	create := b.Reason != authz.SensorEnrolRenew || enrolRenewCreates
	if create && !enrolPairAlwaysCreated && r.smgr.sstate.pairNamedElsewhere(b.SensorID, addr, b.SensorSPKI) {
		create = false
	}
	return sd.file.RegisterPair(ctx, b.SensorID, addr, b.SensorSPKI, create)
}

// pairNamedElsewhere reports whether an enrolment of a sensor_id other than
// id, in any state, names the address a and the pin.
func (st *sensorState) pairNamedElsewhere(id string, a netip.AddrPort, pin string) bool {
	if st == nil {
		return false
	}
	for oid, e := range st.file.Sensors {
		ea, err := netip.ParseAddrPort(e.SensorAddress)
		if oid != id && err == nil && e.SensorSPKI == pin && normAddr(ea.Addr()) == normAddr(a.Addr()) && ea.Port() == a.Port() {
			return true
		}
	}
	return false
}

// Controls of M-9's enrolment legs, each false in the node: enrolKeepConn
// keeps the old connection open; enrolClosePinOnly closes it only when the
// pin changes.
var enrolKeepConn, enrolClosePinOnly bool

// closeForEnrolment is step 5 (CH-37; SL-6, SL-R6): the sensor's open
// connection closes with enrolment, whatever the enrolment's reason, a
// renew with the pin unchanged included, and its read loop is waited for,
// so the old pin takes no record after the decision; and from then on the
// link refuses a connection under a generation below the new one (D3's B1
// on #821).
func (r *Runtime) closeForEnrolment(ctx context.Context, b authz.NodeSensorEnrolBody) {
	l := r.smgr.slinks[b.SensorID]
	if l == nil || enrolKeepConn || enrolClosePinOnly && b.Reason == authz.SensorEnrolRenew {
		return
	}
	gen, _ := strconv.ParseUint(b.Generation, 10, 64) // checked by Validate
	_, _ = l.Superseded(ctx, gen)
}

// check makes C8-2's seven checks in its order, so one request has one
// reason, and returns the first failing one's code, or "".
func (st *sensorState) check(d sensorDecision, nodePin string, assets map[netip.Addr]string) string {
	f, b := &st.file, d.Body
	e := f.Sensors[b.SensorID]
	unknown := st.unknownFor(b.SensorID)
	floor := f.ChainGen[b.SensorID]
	if e != nil {
		floor = max(floor, e.Generation)
	}
	gen, _ := strconv.ParseUint(b.Generation, 10, 64) // checked by Validate
	addrHit := func() bool {
		a, ok := sensorAddr(b.SensorAddress)
		_, hit := assets[a]
		return !addrCheckOff && (!ok || hit)
	}
	if enrolCheckOrder && addrHit() {
		return audit.DeniedAssetAddress
	}
	// (1) node-key: the node's pin is its link key's.
	if b.NodeSPKI != nodePin {
		return audit.DeniedNodeKey
	}
	// (2) generation: one above the last, or 1, or with the state unknown
	// above every generation the node has seen.
	switch {
	case unknown && gen <= floor:
		return audit.DeniedGeneration
	case !unknown && e != nil && gen != e.Generation+1:
		return audit.DeniedGeneration
	case !unknown && e == nil && gen != 1:
		return audit.DeniedGeneration
	}
	// (3) revoked-key, under any sensor_id.
	if st.revokedPin(b.SensorSPKI) {
		return audit.DeniedRevokedKey
	}
	// (4) forked-key, the pins held for a fork kept through an unknown
	// state too.
	if slices.Contains(f.ForkPins, b.SensorSPKI) {
		return audit.DeniedForkedKey
	}
	for _, o := range f.Sensors {
		if o.State == sensorForkHeld && o.SensorSPKI == b.SensorSPKI {
			return audit.DeniedForkedKey
		}
	}
	// (5) reason, by C7-4's table: renew with the same pin, rekey and
	// replace with another; neither new nor renew while the state is
	// unknown. A new is at generation 1 only (C7-4, which Validate
	// enforces), so a new for an enrolled sensor_id is refused by check 2
	// before this one (D6's B1 on #813).
	switch b.Reason {
	case authz.SensorEnrolNew:
		if unknown {
			return audit.DeniedReason
		}
	case authz.SensorEnrolRenew:
		if unknown || e == nil || e.SensorSPKI != b.SensorSPKI && !enrolReasonAlone {
			return audit.DeniedReason
		}
	case authz.SensorEnrolRekey, authz.SensorEnrolReplace:
		if !unknown && (e == nil || e.SensorSPKI == b.SensorSPKI && !enrolReasonAlone) {
			return audit.DeniedReason
		}
	}
	// (6) not-after: after issued_at, and at most 366 days after it.
	na, err1 := time.Parse(time.RFC3339, b.NotAfter)
	issued, err2 := time.Parse(time.RFC3339, d.IssuedAt)
	if err1 != nil || err2 != nil || !na.After(issued) || na.Sub(issued) > SensorEnrolMaxDays*24*time.Hour {
		return audit.DeniedNotAfter
	}
	// (7) asset-address (SL-9).
	if addrHit() {
		return audit.DeniedAssetAddress
	}
	return ""
}

// enrolRec is a sensor.enrolled record, decoded and as stored.
type enrolRec struct {
	rec    *audit.Record
	stored c5.Record
}

// enrolRecord is the sensor.enrolled record of a decision: succeeded when
// reason is "", denied with it otherwise. It names what it replaces: the
// sensor's enrolment held, or previous_state unknown, or nothing for a
// first enrolment (C8-2).
func (r *Runtime) enrolRecord(st *sensorState, d sensorDecision, reason string) (enrolRec, error) {
	b := d.Body
	s := &audit.Sensor{DecisionSeq: d.DecisionSeq, PayloadSHA256: d.PayloadSHA256, Generation: b.Generation, SensorSPKI: b.SensorSPKI,
		SensorAddress: b.SensorAddress, NodeSPKI: b.NodeSPKI, NodeAddress: b.NodeAddress, NotAfter: b.NotAfter, Reason: string(b.Reason)}
	switch e := st.file.Sensors[b.SensorID]; {
	case st.unknownFor(b.SensorID):
		s.PreviousState = audit.PreviousStateUnknown
	case e != nil:
		s.PreviousGeneration, s.PreviousSPKI = strconv.FormatUint(e.Generation, 10), e.SensorSPKI
	}
	rec := &audit.Record{Contract: auditSensorContract, NodeID: string(r.cfg.NodeID), Time: r.received(),
		Actor:  audit.Actor{Type: authz.PrincipalNode, ID: string(r.cfg.NodeID)},
		Action: audit.ActionSensorEnrolled, Outcome: audit.OutcomeSucceeded, Target: &audit.Target{SensorID: b.SensorID}, Sensor: s}
	if reason != "" {
		rec.Outcome, rec.ReasonCode = audit.OutcomeDenied, reason
	}
	bs, err := json.Marshal(rec)
	if err != nil {
		return enrolRec{}, err
	}
	if _, err := audit.ValidatePending(bs); err != nil {
		return enrolRec{}, err
	}
	return enrolRec{rec: rec, stored: c5.Record{Stream: AuditStream, Class: c5.ClassAudit, Event: bs}}, nil
}
