//go:build otsec_rig && !otsec_testclock

package node

// The test-built node's sensor wiring (brief P4-4-SB-W0; D4-141 item 4.1).
// Only a build tagged otsec_rig, and never one tagged otsec_testclock too,
// has this file; every other build has sensorrig_stub.go, so a build with
// both tags does not compile. It never reaches a product binary: C1 to C4
// in cmd/otsec's rigbuild_test.go guard that. A run of a node built with it
// is a rehearsal, labelled "test-built node (otsec_rig) at <sha>",
// simulated, and closes nothing (G1 to G5). PRs 7 and 8 stay the only
// product wiring (D3's K4).
//
// It acts only when called (C2): no init and no package-level variable.
//
//   - RigAdmitSensorKinds adds node.sensor_enrol and node.sensor_revoke to
//     relayKinds and nodeActKinds, before the node starts, and its undo
//     removes them. Without it this build relays and acts on neither kind,
//     as the product does.
//   - The act hand-off is rigSensorPart, reached from applyAdminPart's kind
//     switch only after every common guard (D3's K1, option (alpha)). It never
//     builds an acceptance: it takes the verified payload applyAdminPart
//     decoded and hands it to decideEnrol or decideRevoke.
//   - The dial wiring is rigWire: the configured sensor's link, run file,
//     health and dial, given to the manager at the first act, with the
//     configuration's entry (address and pin) that RigSensorContext puts on
//     the node's context. It reads the node's own options first, and wires
//     nothing while a field of SensorSeams is set.
//   - The serve function is rigServe (D3's S1 to S6 on #869): node-hello
//     and Link.ServeConn on the link in the manager's slinks, the one its
//     revocation and enrolment close, for the manager's live enrolment of
//     the peer's sensor, read under the manager's step lock. A connection
//     whose peer is not the configured sensor, or whose generation or pin
//     is not the live enrolment's, closes unserved.
//
// It imports neither crypto/tls nor crypto/x509, builds no tls.Config, and
// holds no key, pin or certificate: the dialer is the product's and the key
// is the manager's (D3's section 4 item 4).
//
// Where it differs from the design it rehearses, so that G5's comparison
// with PRs 7 and 8 is made on these lines and not assumed:
//   - The hand-off takes the manager's step lock between its steps, and the
//     scheduler waits for it at most rigHandWait; past that the part is
//     pending and is tried again at the next relay. The design (section
//     1.3, "Enrolment") hands the decision over a buffered channel, so the
//     scheduler never waits on the manager; that needs a field this file
//     may not add.
//   - The dial is wired at an act, so after a restart it is wired again
//     only when an accepted request's file is still in admin_dir.
//   - The dialled link is a link of its own, with the observation stream's
//     source cursor in the network database and its pins in memory; the
//     intake's link, which ServeSensor serves, has no cursor store on main,
//     and on the test-built node it serves nothing. One link for both is
//     PR 8's.
//   - The enrolment rigServe hands the link carries no expected
//     config_digest (CH-32 is PR 8's, with the configuration's entry), so
//     an accepted hello raises sensor-coverage-mismatch.
//   - rigServe waits for the manager's step lock while it reads the live
//     enrolment, bounded by the dial's context.
//   - sensor.revoked's wait for a trusted install key is PR 7's (#821's
//     placement), so a revocation is handed on whatever the install key.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/platform/sensorlink"
)

// sensorRigBuild is true in this build only: applyAdminPart's kind switch
// calls rigSensorPart.
const sensorRigBuild = true

// rigRunFileName is the run file of the dialled sensor, in the store
// directory.
const rigRunFileName = "sensorrun.json"

// RigAdmitSensorKinds admits the two sensor kinds to the relay and to the
// node's part, and returns the function that removes them. Call it before
// the node starts, and the undo after it has stopped; a test that calls it
// must not run in parallel with another.
func RigAdmitSensorKinds() (undo func()) {
	kinds := []authz.RequestKind{authz.KindNodeSensorEnrol, authz.KindNodeSensorRevoke}
	for _, k := range kinds {
		relayKinds[k] = true
		nodeActKinds[k] = true
	}
	return func() {
		for _, k := range kinds {
			delete(relayKinds, k)
			delete(nodeActKinds, k)
		}
	}
}

// rigEntryKey is the context key of the configuration's entry.
type rigEntryKey struct{}

// rigEntry is the configuration's entry for the configured sensor: the
// address and pin the manager dials only while they equal the live
// enrolment (SL-9).
type rigEntry struct {
	addr netip.AddrPort
	pin  string
}

// RigSensorContext returns ctx carrying the configuration's entry of the
// configured sensor, its address and pin, for the node run under it.
func RigSensorContext(ctx context.Context, addr netip.AddrPort, pin string) context.Context {
	return context.WithValue(ctx, rigEntryKey{}, rigEntry{addr: addr, pin: pin})
}

// rigSensorPart is the node's part of an accepted sensor kind, past every
// guard of applyAdminPart, which hands it the verified payload p and the
// collector's install keys. A sensor enrolment is bound to the install key
// as node.baseline_ack is (section 1.3, "Enrolment").
func (s *Scheduler) rigSensorPart(ctx context.Context, f *adminFile, e relayEntry, p *authz.AdminRequest, open, trusted string) adminPart {
	decision := e.CollectorSeq
	if e.RepeatOf != 0 {
		decision = e.RepeatOf
	}
	r := s.rt
	switch p.Kind {
	case authz.KindNodeSensorEnrol:
		b := p.NodeSensorEnrol
		if b == nil {
			return s.notApplied(f, "the accepted payload has no node_sensor_enrol body")
		}
		switch {
		case open != "":
			return s.notApplied(f, "the collector was reinstalled and the reset on install key "+open+" is not acknowledged yet; the request is bound to install key "+p.InstallKeyID)
		case p.InstallKeyID != trusted && false: // CONTROL tf_installkey (D6's N3 on #869): reverted in the next commit
			return s.neverApplied(f, "accepted for install key "+p.InstallKeyID+", which is not the key the node trusts ("+keyOrNone(trusted)+"): a reinstall retired it. Sign the request again")
		}
		d := sensorDecision{DecisionSeq: decision, PayloadSHA256: e.Verified.PayloadSHA256, IssuedAt: p.IssuedAt, Body: *b}
		return r.rigHand(ctx, func() adminPart { return r.decideEnrol(ctx, d) })
	case authz.KindNodeSensorRevoke:
		b := p.NodeSensorRevoke
		if b == nil {
			return s.notApplied(f, "the accepted payload has no node_sensor_revoke body")
		}
		d := revokeDecision{DecisionSeq: decision, PayloadSHA256: e.Verified.PayloadSHA256, Body: *b}
		return r.rigHand(ctx, func() adminPart { return r.decideRevoke(ctx, d) })
	}
	return s.notApplied(f, "the node does no part of "+string(p.Kind))
}

// rigHandWait bounds the scheduler's wait for the manager's step lock.
const rigHandWait = 5 * time.Second

// rigHand runs decide with the manager held between its steps. It waits
// for the manager at most rigHandWait; past that the part is pending, and
// the lock, once taken, is let go at once.
func (r *Runtime) rigHand(ctx context.Context, decide func() adminPart) adminPart {
	m := r.smgr
	if m == nil || m.kick == nil {
		return adminPart{state: partPending, detail: "the node has no sensor manager (no network_sensor section)"}
	}
	wctx, cancel := context.WithTimeout(context.Background(), rigHandWait)
	defer cancel()
	if !m.rigLock(wctx) {
		return adminPart{state: partPending, detail: "the sensor manager held its step past " + rigHandWait.String() + "; the part is tried again at the next relay"}
	}
	defer m.run.Unlock()
	if r.sensorFailed.Load() {
		return adminPart{state: partPending, detail: "the sensor's work has failed"}
	}
	r.rigWire(ctx)
	p := decide()
	r.kickSensorManager()
	return p
}

// rigLock takes the manager's step lock unless ctx ends first; then the
// lock, once taken, is let go at once, and it reports false.
func (m *sensorManager) rigLock(ctx context.Context) bool {
	got := make(chan struct{})
	go func() {
		m.run.Lock()
		close(got)
	}()
	select {
	case <-got:
		return true
	case <-ctx.Done():
		go func() {
			<-got
			m.run.Unlock()
		}()
		return false
	}
}

// rigWire gives the manager the configured sensor's link and dial, once,
// when ctx carries the configuration's entry. The manager's step lock is
// held.
func (r *Runtime) rigWire(ctx context.Context) {
	ent, ok := ctx.Value(rigEntryKey{}).(rigEntry)
	s, m := r.cfg.NetworkSensor, r.smgr
	if !ok || s == nil || m.sdials[s.SensorID] != nil {
		return
	}
	if err := rigSeamsUnset(r.opt.SensorSeams); err != nil {
		r.raiseOnceSensor(AlarmSensorNotDialled, fmt.Sprintf("sensor %s: the test-built node wires no dial: %v", s.SensorID, err))
		return
	}
	id, stream := s.SensorID, NetObservationStream(s.SensorID)
	now := func() time.Time { return r.opt.Now().UTC() }
	raise := func(alarm, detail string) { r.opt.Status.Raise("", alarm, detail) }
	file := sensorlink.OpenRunFile(filepath.Join(r.cfg.Store.Dir, rigRunFileName))
	h := sensorlink.NewHealth(sensorlink.HealthConfig{SensorID: id, Sink: r.SensorHealthSink(), Monotonic: r.opt.Mono, Now: now, Raise: raise, File: file})
	l, err := sensorlink.New(sensorlink.Config{NodeID: r.cfg.NodeID, SensorID: id, EvidenceClass: s.EvidenceClass, OutageHours: s.OutageHours,
		ObservationQuota: r.cfg.Store.Quotas[string(c5.ClassNetworkObservation)], Stream: stream},
		sensorlink.Options{Assets: r.cfg.AssetRecords(), Store: liveAppender{r, stream}, Monotonic: r.opt.Mono, Received: r.received, Now: now,
			Raise: raise, Cursor: rigCursor{r, stream}, Pins: &rigPins{m: map[uint64]string{}}, Health: h, Refused: r.writeLinkRefused})
	if err != nil {
		r.raiseOnceSensor(AlarmSensorNotDialled, fmt.Sprintf("sensor %s: the test-built node's link was not made: %v", id, err))
		return
	}
	if err := file.Start(ctx, l); err != nil {
		raise(AlarmSensorNotDialled, fmt.Sprintf("sensor %s: the run file's start on the test-built node: %v", id, err))
	}
	if m.slinks == nil {
		m.slinks = map[string]*sensorlink.Link{}
	}
	if m.sdials == nil {
		m.sdials = map[string]*sensorDial{}
	}
	m.slinks[id] = l
	m.sdials[id] = &sensorDial{addr: ent.addr, pin: ent.pin, file: file, health: h, serve: r.rigServe(l)}
}

// rigSeamsUnset is the start check on the node's own options (B2): every
// field of seams is its zero value, read by reflection over the type, so
// a field added later is covered.
func rigSeamsUnset(seams SensorSeams) error {
	v := reflect.ValueOf(seams)
	for i := range v.NumField() {
		if !v.Field(i).IsZero() {
			return fmt.Errorf("SensorSeams.%s is set", v.Type().Field(i).Name)
		}
	}
	return nil
}

// rigServe is the dialled connection's serve function on l, the link the
// manager holds in slinks for the configured sensor (D3's S1): the peer
// checked as ServeSensor checks it, then the manager's live enrolment of
// its sensor, which must be the peer's generation and pin (S2), then
// node-hello for that enrolment and Link.ServeConn under it, which closes
// the connection. The dialer closes a connection it returns unserved.
func (r *Runtime) rigServe(l *sensorlink.Link) func(ctx context.Context, p sensorlink.Peer, conn io.ReadWriter) error {
	return func(ctx context.Context, p sensorlink.Peer, conn io.ReadWriter) error {
		if !p.Valid() || p.SensorID() != r.sensorID() {
			return errors.New("node: the peer is not an authenticated handshake of the configured sensor")
		}
		c, ok := conn.(sensorlink.Conn)
		if !ok {
			return errors.New("node: the dialled connection has no deadlines")
		}
		en, err := r.rigEnrolment(ctx, p)
		if err != nil {
			return err
		}
		nh, err := l.NodeHello(ctx, en)
		if err != nil {
			return fmt.Errorf("node: node-hello for sensor %s: %w", en.SensorID, err)
		}
		b, err := json.Marshal(nh)
		if err != nil {
			return err
		}
		_ = c.SetWriteDeadline(time.Now().Add(sensorlink.HelloTimeout))
		if err := netobs.WriteFrame(c, b); err != nil {
			return fmt.Errorf("node: node-hello not sent: %w", err)
		}
		_ = c.SetWriteDeadline(time.Time{})
		if reason := l.ServeConn(ctx, c, en); reason != "" {
			return errors.New("node: the dialled connection closed: " + reason)
		}
		return nil
	}
}

// rigEnrolment is the manager's live enrolment of p's sensor, read under
// the manager's step lock, so with no race with its goroutine; never the
// context's entry, a record or the sensor's hello. It is refused when
// there is none, or when its generation or pin is not p's.
func (r *Runtime) rigEnrolment(ctx context.Context, p sensorlink.Peer) (sensorlink.Enrolment, error) {
	m := r.smgr
	if !m.rigLock(ctx) {
		return sensorlink.Enrolment{}, fmt.Errorf("node: the manager's live enrolment not read: %w", ctx.Err())
	}
	defer m.run.Unlock()
	id := p.SensorID()
	en, ok := m.sstate.linkEnrolment(id)
	if !ok {
		return sensorlink.Enrolment{}, fmt.Errorf("node: sensor %s has no live enrolment", id)
	}
	if e := m.sstate.file.Sensors[id]; en.Generation != p.Generation() || e.SensorSPKI != p.Pin() {
		return sensorlink.Enrolment{}, fmt.Errorf("node: sensor %s: the peer's generation %d and pin %s are not the live enrolment's (%d, %s)",
			id, p.Generation(), p.Pin(), en.Generation, e.SensorSPKI)
	}
	return en, nil
}

// rigCursor is the dialled link's cursor store: the observation stream's
// source cursor in the network database.
type rigCursor struct {
	r      *Runtime
	stream c5.StreamID
}

func (c rigCursor) SourceCursor(ctx context.Context) ([]byte, error) {
	db := c.r.Store(c.stream)
	if db == nil {
		return nil, errors.New("node: the network database is not open")
	}
	return db.SourceCursor(ctx, c.stream)
}

func (c rigCursor) SaveSourceCursor(ctx context.Context, b []byte) error {
	db := c.r.Store(c.stream)
	if db == nil {
		return errors.New("node: the network database is not open")
	}
	return db.SaveSourceCursor(ctx, c.stream, b)
}

// rigPins keeps the first pinned_by of each generation in memory only
// (CH-33's keeping in sensors.json is PR 8's).
type rigPins struct {
	mu sync.Mutex
	m  map[uint64]string
}

func (p *rigPins) PinnedBy(g uint64) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.m[g], nil
}

func (p *rigPins) KeepPinnedBy(g uint64, v string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m[g] = v
	return nil
}
