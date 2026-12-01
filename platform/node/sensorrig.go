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
//     the node's context. The serve function is ServeSensor.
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
//     intake's link, which ServeSensor serves, has no cursor store on main.
//     One link for both is PR 8's.
//   - sensor.revoked's wait for a trusted install key is PR 7's (#821's
//     placement), so a revocation is handed on whatever the install key.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"sync"
	"time"

	"otsec.local/otsec/contracts/authz"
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
		case p.InstallKeyID != trusted:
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
	got := make(chan struct{})
	go func() {
		m.run.Lock()
		close(got)
	}()
	t := time.NewTimer(rigHandWait)
	defer t.Stop()
	select {
	case <-got:
	case <-t.C:
		go func() {
			<-got
			m.run.Unlock()
		}()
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

// rigWire gives the manager the configured sensor's link and dial, once,
// when ctx carries the configuration's entry. The manager's step lock is
// held.
func (r *Runtime) rigWire(ctx context.Context) {
	ent, ok := ctx.Value(rigEntryKey{}).(rigEntry)
	s, m := r.cfg.NetworkSensor, r.smgr
	if !ok || s == nil || m.sdials[s.SensorID] != nil {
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
	m.sdials[id] = &sensorDial{addr: ent.addr, pin: ent.pin, file: file, health: h, serve: r.ServeSensor}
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
