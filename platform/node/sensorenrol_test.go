package node

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"otsec.local/otsec/contracts/asset"
	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/modules/security/linkkey"
	"otsec.local/otsec/modules/security/nodekey"
	"otsec.local/otsec/platform/node/nodeconfigtest"
	"otsec.local/otsec/platform/sensorlink"
	"otsec.local/otsec/platform/store"
)

// P4-4-DE PR 2 (#809, D5's split 7242627907): the enrolment state, unwired.
// Each test hands the sensor manager a decision as PR 7's applyAdminPart
// case will, on the manager's goroutine (heldManager); nothing relays a
// sensor kind (F-027's gate). Every control is a named mutant switched on
// inside the test, which must make the test's own check fail. Desk only:
// no sensor and no device. The link key is a lab-files key in a temporary
// directory, read by sensorlink.ReadLinkKey and handed to the manager as
// stepLinkKey would; its own reading is linkkey_test.go's.

// enrolNode is a node with the network_sensor section and a loaded link
// key.
type enrolNode struct {
	nc  *nodeconfigtest.Config
	dir string
	key *sensorlink.LinkKey
	pin string // the link key's pin
	r   *Runtime
	st  *Status
	// assets are added to the configuration's decoded assets at each start.
	assets []asset.Asset
	// seams are the sensor seams of each start.
	seams SensorSeams
}

// enrolConfig is a node with a scheduled SER read and the network_sensor
// section naming linkRef, with no key register: no link key loads unless
// the test hands the manager one.
func enrolConfig(t *testing.T, mod func(nc *nodeconfigtest.Config)) (*nodeconfigtest.Config, string) {
	t.Helper()
	dir := t.TempDir()
	storeDir := filepath.Join(dir, "store")
	if err := store.CreateDir(storeDir, ""); err != nil {
		t.Fatal(err)
	}
	nc := nodeconfigtest.New("site-a-node1", storeDir).AddSEL751(relayID, "", 2323, 300)
	sensorQuotas(nc)
	nc.NetworkSensor = sensorSection()
	nc.NetworkSensor["link_key_ref"] = linkRef
	if mod != nil {
		mod(nc)
	}
	if err := nc.WriteInstallKey(testInstallKey); err != nil {
		t.Fatal(err)
	}
	return nc, dir
}

// testLinkKey makes a lab-files link key for linkRef in a directory of its
// own and reads it as the node does, through sensorlink.ReadLinkKey.
func testLinkKey(t *testing.T, nodeID string) *sensorlink.LinkKey {
	t.Helper()
	lk, err := makeLinkKey(t.TempDir(), nodeID)
	if err != nil {
		t.Fatal(err)
	}
	return lk
}

// makeLinkKey is testLinkKey in dir.
func makeLinkKey(dir, nodeID string) (*sensorlink.LinkKey, error) {
	k, err := nodekey.LabFiles{Dir: dir}.Create(nodekey.KeyName(linkRef, 1))
	if err != nil {
		return nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(pub)
	f := linkkey.File{Format: linkkey.Format, NodeID: nodeID, Entries: []linkkey.Entry{{
		Ref: linkRef, Kind: linkkey.KindLinkKey, Version: 1, State: nodekey.StateActive, Provider: nodekey.ProviderLabFiles,
		PublicKey: pub, Fingerprint: hex.EncodeToString(h[:]), InstalledBy: nodeconfigtest.KeyAdmin, InstalledAt: time.Now().UTC().Format(time.RFC3339)}}}
	b, err := f.Marshal()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, LinkKeyFileName)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return nil, err
	}
	lk := sensorlink.ReadLinkKey(func(p string, _ int64) ([]byte, error) { return os.ReadFile(p) }, path, nodeID, linkRef,
		(&keyStore{lab: dir}).provider, sensorlink.RegisterView{})
	return lk, lk.Err()
}

func newEnrolNode(t *testing.T, mod func(nc *nodeconfigtest.Config)) *enrolNode {
	t.Helper()
	nc, dir := enrolConfig(t, mod)
	e := &enrolNode{nc: nc, dir: dir, key: testLinkKey(t, nc.NodeID)}
	e.pin = e.key.Pin()
	e.start(t)
	t.Cleanup(func() { e.r.Close() })
	return e
}

func (e *enrolNode) start(t *testing.T) {
	t.Helper()
	c := parse(t, e.nc)
	c.assets = append(c.assets, e.assets...)
	e.r, e.st = startSeams(t, c, e.dir, e.seams)
	if e.key != nil {
		heldManager(e.r, func() { e.r.smgr.linkKey = e.key })
	}
	sensorStep(t, e.r)
}

func (e *enrolNode) restart(t *testing.T) {
	t.Helper()
	e.r.Close()
	e.start(t)
}

// decide hands the manager one decision and returns the part's state.
func (e *enrolNode) decide(d sensorDecision) adminPart {
	var p adminPart
	heldManager(e.r, func() { p = e.r.decideEnrol(bg, d) })
	return p
}

// state is a copy of the manager's sensor state.
func (e *enrolNode) state() sensorsFile {
	var f sensorsFile
	heldManager(e.r, func() {
		b, _ := json.Marshal(e.r.smgr.sstate.file)
		_ = json.Unmarshal(b, &f)
	})
	return f
}

// fileState is sensors.json as written.
func (e *enrolNode) fileState(t *testing.T) sensorsFile {
	t.Helper()
	f, err := readSensorsFile(filepath.Join(e.nc.Store.Dir, SensorsFileName))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// enrolled are the chain's sensor.enrolled records.
func (e *enrolNode) enrolled(t *testing.T) []*audit.Record {
	t.Helper()
	var out []*audit.Record
	for _, rec := range auditRecords(t, e.r) {
		if rec.Action == audit.ActionSensorEnrolled {
			out = append(out, rec)
		}
	}
	return out
}

// auditOff closes the audit stream to appends, as a database not open
// does, until the returned function is called.
func auditOff(r *Runtime) func() {
	r.state.Lock()
	d := r.find(AuditDB)
	l := d.log
	d.log = nil
	r.state.Unlock()
	return func() {
		r.state.Lock()
		d.log = l
		r.state.Unlock()
	}
}

// enrolDecision is an accepted enrolment of sensorID at gen with pin.
func enrolDecision(seq uint64, gen, pin string, reason authz.SensorEnrolReason, nodePin string) sensorDecision {
	h := sha256.Sum256([]byte(fmt.Sprintf("payload %d", seq)))
	return sensorDecision{DecisionSeq: seq, PayloadSHA256: hex.EncodeToString(h[:]), IssuedAt: "2026-11-15T00:00:00Z",
		Body: authz.NodeSensorEnrolBody{SensorID: sensorID, Generation: gen, SensorSPKI: pin, SensorAddress: "192.0.2.50:8443",
			NodeSPKI: nodePin, NodeAddress: "192.0.2.10", NotAfter: "2027-11-15T00:00:00Z", Reason: reason}}
}

// testPin is a pin made from a name.
func testPin(name string) string {
	h := sha256.Sum256([]byte(name))
	return "sha256:" + hex.EncodeToString(h[:])
}

// withControl runs check, then runs it again with the control on, which
// must make it fail.
func withControl(t *testing.T, name string, control *bool, run func() error) {
	t.Helper()
	if err := run(); err != nil {
		t.Fatal(err)
	}
	*control = true
	defer func() { *control = false }()
	err := run()
	if err == nil {
		t.Fatalf("control %s: the check passed", name)
	}
	t.Logf("control %s fails: %v", name, err)
}

// TestSensorEnrolApplied (C8-2's writer; section 1.3, "Enrolment", steps 4
// and 6): a new at generation 1 is done after one succeeded sensor.enrolled;
// sensors.json then holds the enrolment live, with the decision, its
// enrolled_at (the record's time) and the generation its position began
// at, in memory and on disk, and keeps it across a restart. Every enrolment
// held has its sensor.enrolled. Control: an enrolment applied with the
// audit stream closed, so held with no sensor.enrolled.
func TestSensorEnrolApplied(t *testing.T) {
	run := func() error {
		e := newEnrolNode(t, nil)
		d := enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)
		on := auditOff(e.r)
		e.decide(d)
		on()
		e.decide(d)
		recs := e.enrolled(t)
		for _, f := range []sensorsFile{e.state(), e.fileState(t)} {
			en := f.Sensors[sensorID]
			switch {
			case len(recs) != 1 || recs[0].Outcome != audit.OutcomeSucceeded:
				return fmt.Errorf("%d sensor.enrolled records; want one succeeded", len(recs))
			case en == nil || en.State != sensorLive || en.Generation != 1 || en.Began != 1 || en.DecisionSeq != 40:
				return fmt.Errorf("enrolment %+v", en)
			case en.EnrolledAt != recs[0].Time.UTC:
				return fmt.Errorf("enrolled_at %s; the record's time is %s", en.EnrolledAt, recs[0].Time.UTC)
			}
		}
		e.restart(t)
		if en := e.state().Sensors[sensorID]; en == nil || en.EnrolledAt != recs[0].Time.UTC {
			return fmt.Errorf("after a restart: %+v", en)
		}
		return nil
	}
	withControl(t, "enrolApplyFirst", &enrolApplyFirst, run)
}

// TestSensorEnrolAuditFirst (C8-2's writer; SL-5 step 5): with the audit
// write failing the decision is pending, nothing is applied in memory or in
// sensors.json, and nothing is recorded; once the stream takes writes it is
// tried again and done. Control: the enrolment applied before the audit
// write, which then stands with the write failing.
func TestSensorEnrolAuditFirst(t *testing.T) {
	run := func() error {
		e := newEnrolNode(t, nil)
		d := enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)
		on := auditOff(e.r)
		p := e.decide(d)
		on()
		switch {
		case p.state != partPending:
			return fmt.Errorf("with the audit write failing: %+v", p)
		case e.state().Sensors[sensorID] != nil || e.fileState(t).Sensors[sensorID] != nil:
			return errors.New("applied with the audit write failing")
		case len(e.enrolled(t)) != 0:
			return errors.New("recorded with the audit write failing")
		}
		if p := e.decide(d); p.state != partDone || len(e.enrolled(t)) != 1 {
			return fmt.Errorf("retried: %+v, %d records", p, len(e.enrolled(t)))
		}
		return nil
	}
	withControl(t, "enrolApplyFirst", &enrolApplyFirst, run)
}

// TestSensorEnrolDenied (C7-4's node test; C8-2's seven checks): each code
// in C8-2's order, a request that fails two checks carrying the earlier
// code, and the reason legs. Each denial is refused after one denied
// sensor.enrolled with its code, and changes nothing else. With the state
// unknown a renew and a new are denied, and a replace is applied with
// previous_state unknown. Controls: check 7 made first, under which the
// request failing checks 1 and 7 carries asset_address; and check 5 decided
// from the reason alone, with no pin comparison, under which a rekey and a
// replace with the same pin are applied.
func TestSensorEnrolDenied(t *testing.T) {
	a, b, c, dd := testPin("a"), testPin("b"), testPin("c"), testPin("d")
	type leg struct {
		name string
		d    func(e *enrolNode) sensorDecision
		want string
	}
	legs := []leg{
		{"node_key", func(e *enrolNode) sensorDecision {
			return enrolDecision(50, "2", b, authz.SensorEnrolRekey, testNodePin)
		}, audit.DeniedNodeKey},
		{"node_key before asset_address", func(e *enrolNode) sensorDecision {
			d := enrolDecision(51, "2", b, authz.SensorEnrolRekey, testNodePin)
			d.Body.SensorAddress = "127.0.0.1:8443" // the SEL-751's host
			return d
		}, audit.DeniedNodeKey},
		{"generation", func(e *enrolNode) sensorDecision {
			return enrolDecision(52, "3", b, authz.SensorEnrolRekey, e.pin)
		}, audit.DeniedGeneration},
		{"revoked_key", func(e *enrolNode) sensorDecision {
			return enrolDecision(53, "2", c, authz.SensorEnrolRekey, e.pin)
		}, audit.DeniedRevokedKey},
		{"forked_key", func(e *enrolNode) sensorDecision {
			return enrolDecision(54, "2", dd, authz.SensorEnrolRekey, e.pin)
		}, audit.DeniedForkedKey},
		{"reason: renew with another pin", func(e *enrolNode) sensorDecision {
			return enrolDecision(55, "2", b, authz.SensorEnrolRenew, e.pin)
		}, audit.DeniedReason},
		{"reason: rekey with the same pin", func(e *enrolNode) sensorDecision {
			return enrolDecision(56, "2", a, authz.SensorEnrolRekey, e.pin)
		}, audit.DeniedReason},
		{"reason: replace with the same pin", func(e *enrolNode) sensorDecision {
			return enrolDecision(57, "2", a, authz.SensorEnrolReplace, e.pin)
		}, audit.DeniedReason},
		// A new is at generation 1 only (C7-4), so check 2 refuses it
		// first: check 5 has no new clause for an enrolled sensor_id (D6's
		// B1 on #813).
		{"reason: new for an enrolled sensor_id", func(e *enrolNode) sensorDecision {
			return enrolDecision(58, "1", b, authz.SensorEnrolNew, e.pin)
		}, audit.DeniedGeneration},
		{"not_after", func(e *enrolNode) sensorDecision {
			d := enrolDecision(59, "2", b, authz.SensorEnrolRekey, e.pin)
			d.Body.NotAfter = "2027-11-17T00:00:00Z" // 367 days after issued_at
			return d
		}, audit.DeniedNotAfter},
		{"asset_address", func(e *enrolNode) sensorDecision {
			d := enrolDecision(60, "2", b, authz.SensorEnrolRekey, e.pin)
			d.Body.SensorAddress = "127.0.0.1:8443"
			return d
		}, audit.DeniedAssetAddress},
	}
	run := func(t *testing.T) error {
		e := newEnrolNode(t, nil)
		if p := e.decide(enrolDecision(40, "1", a, authz.SensorEnrolNew, e.pin)); p.state != partDone {
			return fmt.Errorf("the first enrolment: %+v", p)
		}
		heldManager(e.r, func() {
			st := e.r.smgr.sstate
			st.revoke(c)
			st.file.Sensors["7a1c2a3b-4d5e-4f60-8a71-92b3c4d5e6f7"] = &sensorEnrolment{Generation: 1, SensorSPKI: dd, State: sensorForkHeld}
		})
		before := e.state().Sensors[sensorID]
		for _, l := range legs {
			p := e.decide(l.d(e))
			recs := e.enrolled(t)
			last := recs[len(recs)-1]
			switch {
			case p.state != partRefused:
				return fmt.Errorf("%s: %+v", l.name, p)
			case last.Outcome != audit.OutcomeDenied || last.ReasonCode != l.want:
				return fmt.Errorf("%s: recorded %s %q; want denied %q", l.name, last.Outcome, last.ReasonCode, l.want)
			case *e.state().Sensors[sensorID] != *before:
				return fmt.Errorf("%s changed the enrolment to %+v", l.name, e.state().Sensors[sensorID])
			}
		}
		if n := len(e.enrolled(t)); n != len(legs)+1 {
			return fmt.Errorf("%d sensor.enrolled records; want %d", n, len(legs)+1)
		}
		// With the state unknown: a renew and a new are denied (reason), a
		// replace naming the pin held for a fork is denied (forked_key;
		// D3's B2 on #813), and a replace is applied with previous_state
		// unknown.
		// The new names a sensor_id the node has seen no generation of, so
		// check 2 passes it to check 5.
		heldManager(e.r, func() { e.r.smgr.sstate.markUnknown() })
		fresh := enrolDecision(71, "1", b, authz.SensorEnrolNew, e.pin)
		fresh.Body.SensorID = "8b2d3c4e-5f60-4a71-9b82-a3c4d5e6f708"
		for i, l := range []struct {
			d    sensorDecision
			want string
		}{
			{enrolDecision(70, "2", a, authz.SensorEnrolRenew, e.pin), audit.DeniedReason},
			{fresh, audit.DeniedReason},
			{enrolDecision(74, "2", dd, authz.SensorEnrolReplace, e.pin), audit.DeniedForkedKey},
		} {
			if p := e.decide(l.d); p.state != partRefused || p.detail != "denied: "+l.want {
				return fmt.Errorf("unknown state, leg %d: %+v, want denied %s", i, p, l.want)
			}
		}
		if p := e.decide(enrolDecision(72, "2", b, authz.SensorEnrolReplace, e.pin)); p.state != partDone {
			return fmt.Errorf("unknown state, replace: %+v", p)
		}
		recs := e.enrolled(t)
		if last := recs[len(recs)-1]; last.Outcome != audit.OutcomeSucceeded || last.Sensor.PreviousState != audit.PreviousStateUnknown {
			return fmt.Errorf("unknown state, replace recorded %+v", last.Sensor)
		}
		return nil
	}
	t.Run("checks", func(t *testing.T) {
		if err := run(t); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("control: check 7 first", func(t *testing.T) {
		enrolCheckOrder = true
		defer func() { enrolCheckOrder = false }()
		if err := run(t); err == nil || !strings.Contains(err.Error(), "before asset_address") {
			t.Fatalf("control: %v", err)
		}
	})
	t.Run("control: the reason alone", func(t *testing.T) {
		enrolReasonAlone = true
		defer func() { enrolReasonAlone = false }()
		if err := run(t); err == nil || !strings.Contains(err.Error(), "reason: ") {
			t.Fatalf("control: %v", err)
		}
	})
	t.Run("pending", enrolPendingLegs)
}

// enrolPendingLegs are TestSensorEnrolDenied's pending legs (C8-2: a
// denial is final, so a fault of the node's own denies nothing): with the
// link key not loaded, and with the sensor state unread (sensors.json
// unreadable), the request stays pending and no sensor.enrolled is
// written. Control: a node that denies node-key with no link key loaded,
// which uses up the request.
func enrolPendingLegs(t *testing.T) {
	t.Run("link key not loaded", func(t *testing.T) {
		run := func() error {
			nc, dir := enrolConfig(t, nil)
			e := &enrolNode{nc: nc, dir: dir}
			e.start(t)
			defer e.r.Close()
			p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, testNodePin))
			if p.state != partPending || len(e.enrolled(t)) != 0 {
				return fmt.Errorf("%+v, %d records", p, len(e.enrolled(t)))
			}
			return nil
		}
		withControl(t, "enrolDenyNoKey", &enrolDenyNoKey, run)
	})
	t.Run("state unread", func(t *testing.T) {
		e := newEnrolNode(t, nil)
		e.r.Close()
		if err := os.WriteFile(filepath.Join(e.nc.Store.Dir, SensorsFileName), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		e.start(t)
		p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin))
		if p.state != partPending || len(e.enrolled(t)) != 0 {
			t.Fatalf("%+v, %d records", p, len(e.enrolled(t)))
		}
	})
}

// acceptanceRecord appends the collector's allowed, verified acceptance of
// d, as relayRecord writes it from 0.13 (C8-6), and returns its seq.
func acceptanceRecord(t *testing.T, r *Runtime, d sensorDecision) c5.Seq {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "contracts", "audit", "testdata", "valid", "collector-request-sensor-enrol.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec audit.Record
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	rec.Seq, rec.PrevHash = 0, ""
	rec.NodeID, rec.Time, rec.CollectorSeq = string(r.cfg.NodeID), r.received(), d.DecisionSeq
	rec.Target.SensorID, rec.Verified.PayloadSHA256 = d.Body.SensorID, d.PayloadSHA256
	rec.Sensor.Generation, rec.Sensor.SensorSPKI = d.Body.Generation, d.Body.SensorSPKI
	eb, err := json.Marshal(&rec)
	if err != nil {
		t.Fatal(err)
	}
	got, err := r.Log(AuditStream).Append(bg, c5.Record{Stream: AuditStream, Class: c5.ClassAudit, Event: eb})
	if err != nil {
		t.Fatal(err)
	}
	return got.Key().Seq
}

// TestSensorEnrolOnceAcrossKill (D3's B1 on #809): a node killed after a
// decision's sensor.enrolled is appended and before anything is applied or
// marked decides it again after the restart from the chain's own record:
// the chain holds one record of that decision, the enrolment is live, the
// part is done, and the chain verifies (VerifyChain, and VerifySensorFrom
// from the acceptance). A second leg does the same with a denied append:
// one denied record, the part refused. Control: a manager with no lookup,
// which writes a second, denied (generation) record, and a second denial.
func TestSensorEnrolOnceAcrossKill(t *testing.T) {
	type leg struct {
		name    string
		d       func(e *enrolNode) sensorDecision
		outcome audit.Outcome
		part    string
	}
	legs := []leg{
		{"succeeded", func(e *enrolNode) sensorDecision {
			return enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)
		}, audit.OutcomeSucceeded, partDone},
		{"denied", func(e *enrolNode) sensorDecision {
			d := enrolDecision(41, "1", testPin("a"), authz.SensorEnrolNew, e.pin)
			d.Body.SensorAddress = "127.0.0.1:8443"
			return d
		}, audit.OutcomeDenied, partRefused},
	}
	for _, l := range legs {
		t.Run(l.name, func(t *testing.T) {
			run := func() error {
				e := newEnrolNode(t, nil)
				d := l.d(e)
				acc := acceptanceRecord(t, e.r, d)
				enrolKill = true
				p := e.decide(d)
				enrolKill = false
				if p.state != partPending || len(e.enrolled(t)) != 1 {
					return fmt.Errorf("the killed decision: %+v, %d records", p, len(e.enrolled(t)))
				}
				e.restart(t)
				p = e.decide(d)
				recs := e.enrolled(t)
				var of []*audit.Record
				for _, rec := range recs {
					if rec.Sensor.DecisionSeq == d.DecisionSeq {
						of = append(of, rec)
					}
				}
				switch {
				case p.state != l.part:
					return fmt.Errorf("after the restart: %+v", p)
				case len(of) != 1 || of[0].Outcome != l.outcome:
					return fmt.Errorf("%d records of the decision; want one %s", len(of), l.outcome)
				case l.outcome == audit.OutcomeSucceeded && (e.state().Sensors[sensorID] == nil || e.state().Sensors[sensorID].State != sensorLive):
					return fmt.Errorf("the enrolment is not live: %+v", e.state().Sensors[sensorID])
				}
				var view []*audit.Record
				for _, rec := range auditRecords(t, e.r) { // verifies the chain
					if rec.Seq >= uint64(acc) {
						view = append(view, rec)
					}
				}
				return audit.VerifySensorFrom(view, uint64(acc))
			}
			withControl(t, "enrolNoLookup", &enrolNoLookup, run)
		})
	}
	t.Run("fold-record", enrolOnceFoldRecord)
}

// enrolOnceFoldRecord is TestSensorEnrolOnceAcrossKill's fold-record leg
// (D3's B1 on #813; SL-6): a rekey killed after its append, with an
// unreadable record before that append when the node starts again. While
// that record stands the fold has not read the decision's own record, so
// the decision stays pending, nothing is written, and no link is handed
// an enrolment; once the record reads the decision is found: one record
// of it, the part done. A later record that cannot be parsed, after a
// full read, again hands no link an enrolment and holds a new decision
// (D6's B1 on #813, M-m). The chain verifies from the acceptance.
// Controls: enrolNoLookup, and the source mutants that decide while the
// record stands and that leave byRecord out of unknownFor (the PR's
// comment).
func enrolOnceFoldRecord(t *testing.T) {
	run := func() error {
		e := newEnrolNode(t, nil)
		if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
			return fmt.Errorf("the first enrolment: %+v", p)
		}
		bad := testPin("unparseable")
		revokedRecord(t, e.r, bad) // not folded: no step before the restart
		d := enrolDecision(41, "2", testPin("b"), authz.SensorEnrolRekey, e.pin)
		acc := acceptanceRecord(t, e.r, d)
		enrolKill = true
		p := e.decide(d)
		enrolKill = false
		of := func() (n int) {
			for _, rec := range e.enrolled(t) {
				if rec.Sensor.DecisionSeq == d.DecisionSeq {
					n++
				}
			}
			return n
		}
		if p.state != partPending || of() != 1 {
			return fmt.Errorf("the killed decision: %+v, %d records", p, of())
		}
		unparseable := func(pin string) {
			parseAuditRecord = func(b []byte) (*audit.Record, error) {
				if bytes.Contains(b, []byte(pin)) {
					return nil, errors.New("test: unparseable")
				}
				return audit.ParseRecord(b)
			}
		}
		unparseable(bad)
		defer func() { parseAuditRecord = audit.ParseRecord }()
		e.restart(t)
		var handed bool
		heldManager(e.r, func() { _, handed = e.r.smgr.sstate.linkEnrolment(sensorID) })
		if p := e.decide(d); p.state != partPending || of() != 1 || handed {
			return fmt.Errorf("with the record unreadable: %+v, %d records of the decision, an enrolment handed %v", p, of(), handed)
		}
		parseAuditRecord = audit.ParseRecord
		sensorStep(t, e.r)
		if p := e.decide(d); p.state != partDone || of() != 1 {
			return fmt.Errorf("with the record read: %+v, %d records of the decision", p, of())
		}
		if en := e.state().Sensors[sensorID]; en == nil || en.Generation != 2 || en.State != sensorLive {
			return fmt.Errorf("the enrolment %+v", en)
		}
		// A record that cannot be parsed after a full read: while it stands
		// the enrolment held is handed to no link, and a new decision waits
		// (D6's B1 on #813, M-m).
		unparseable(testPin("unparseable later"))
		revokedRecord(t, e.r, testPin("unparseable later"))
		sensorStep(t, e.r)
		heldManager(e.r, func() { _, handed = e.r.smgr.sstate.linkEnrolment(sensorID) })
		if p := e.decide(enrolDecision(42, "3", testPin("c"), authz.SensorEnrolRekey, e.pin)); p.state != partPending || handed {
			return fmt.Errorf("with a later record unreadable: %+v, an enrolment handed %v", p, handed)
		}
		parseAuditRecord = audit.ParseRecord
		var view []*audit.Record
		for _, rec := range auditRecords(t, e.r) {
			if rec.Seq >= uint64(acc) {
				view = append(view, rec)
			}
		}
		return audit.VerifySensorFrom(view, uint64(acc))
	}
	withControl(t, "enrolNoLookup", &enrolNoLookup, run)
}

// slAsset is C1's golden sel-751-address-only.json (ip_address 192.0.2.21,
// one telnet endpoint at 192.0.2.21) with its address fields set as a leg
// needs, decoded as C1 decodes it.
func slAsset(t *testing.T, id, host, ip string, observed ...string) asset.Asset {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "contracts", "asset", "testdata", "valid", "sel-751-address-only.json"))
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	raw["asset_id"] = id
	raw["endpoints"].([]any)[0].(map[string]any)["host"] = host
	for _, at := range raw["attributes"].([]any) {
		m := at.(map[string]any)
		if m["name"] != asset.AttrIPAddress {
			continue
		}
		m["value"] = ip
		obs := m["observations"].([]any)
		obs[0].(map[string]any)["value"] = ip
		for _, o := range observed {
			// Another source's value, as a later commissioning document
			// might state it; the attribute keeps the declared one.
			obs = append(obs, map[string]any{"value": o, "evidence_class": "documented",
				"source": map[string]any{"method": "document", "ref": "commissioning-sheet-08", "observed_at": "2026-10-25T09:00:00Z", "kind": "operator"}})
		}
		m["observations"] = obs
		if len(observed) > 0 {
			m["confidence"] = "conflicting"
		}
	}
	nb, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	a, err := asset.Decode(nb)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// slLegs are SL-9's legs (D2's set, D1's ruling 7242591601 item 4 on
// #809): the asset whose address fields name the sensor's address, and the
// sensor's address, each compared after Unmap().WithZone("") on the IP.
func slLegs(t *testing.T) []struct {
	name   string
	a      asset.Asset
	sensor string
	mapped bool // only Unmap finds it
	obs    bool // only the observations find it
} {
	const id = "3c8e5f21-9d40-4b6c-8f32-8d5e1e7b9c24"
	return []struct {
		name   string
		a      asset.Asset
		sensor string
		mapped bool
		obs    bool
	}{
		{"endpoint host", slAsset(t, id, "192.0.2.60", "192.0.2.21"), "192.0.2.60:8443", false, false},
		{"IPv4-mapped sensor address", slAsset(t, id, "192.0.2.61", "192.0.2.21"), "[::ffff:192.0.2.61]:8443", true, false},
		{"IPv4-mapped asset host", slAsset(t, id, "::ffff:192.0.2.62", "192.0.2.21"), "192.0.2.62:8443", true, false},
		{"zoned IPv6 host", slAsset(t, id, "fe80::1%eth0", "192.0.2.21"), "[fe80::1]:8443", true, false},
		{"ip_address in an observation only", slAsset(t, id, "192.0.2.21", "192.0.2.21", "192.0.2.70"), "192.0.2.70:8443", false, true},
	}
}

// slControls are an address leg's controls: the check removed, and the
// comparison without Unmap (mapped) or of endpoints' hosts alone (obs) where
// the leg's form needs it.
func slControls(mapped, obs bool) map[string]*bool {
	c := map[string]*bool{"addrCheckOff": &addrCheckOff}
	if mapped {
		c["addrNoUnmap"] = &addrNoUnmap
	}
	if obs {
		c["addrHostsOnly"] = &addrHostsOnly
	}
	return c
}

// TestSensorAddressNotAsset (SL-9, D4-108 item 4; D2's set): at enrolment,
// each leg's request is denied (asset_address) and nothing is applied; at
// load, an enrolment held whose address an asset declares raises
// sensor-address-is-asset, and the node starts and stores a run. Controls:
// the check removed, under which each leg is applied (or nothing is
// alarmed); a check of endpoints' hosts alone, which misses the
// observation; a comparison without Unmap, which misses the mapped and
// zoned forms. The check runs once per leg, and each control on a fresh node
// of its own (withControlsNode; D6's O1.1 on #809).
func TestSensorAddressNotAsset(t *testing.T) {
	for _, l := range slLegs(t) {
		t.Run("enrolment: "+l.name, func(t *testing.T) {
			run := func() error {
				e := newEnrolNode(t, nil)
				heldManager(e.r, func() { e.r.cfg.assets = append(e.r.cfg.assets, l.a) })
				d := enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)
				d.Body.SensorAddress = l.sensor
				p := e.decide(d)
				recs := e.enrolled(t)
				if p.state != partRefused || len(recs) != 1 || recs[0].ReasonCode != audit.DeniedAssetAddress || e.state().Sensors[sensorID] != nil {
					return fmt.Errorf("%+v, records %d", p, len(recs))
				}
				return nil
			}
			withControlsNode(t, run, slControls(l.mapped, l.obs))
		})
	}
	for _, l := range slLegs(t) {
		t.Run("load: "+l.name, func(t *testing.T) {
			run := func() error {
				e := newEnrolNode(t, nil)
				d := enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)
				d.Body.SensorAddress = l.sensor
				if p := e.decide(d); p.state != partDone {
					return fmt.Errorf("the enrolment: %+v", p)
				}
				e.assets = []asset.Asset{l.a}
				e.restart(t)
				runSent(t, e.r)
				if n := countAlarms(e.st, AlarmSensorAddressIsAsset); n != 1 {
					return fmt.Errorf("%d %s alarms; want 1", n, AlarmSensorAddressIsAsset)
				}
				return nil
			}
			withControlsNode(t, run, slControls(l.mapped, l.obs))
		})
	}
}

// TestCarryOverStartGeneration (H-8 (i), SL-T10's carry-over leg; section
// 1.3, "The generation at which the position began"): generation 1 a new
// with a hello accepted, 2 a rekey with none, 3 a renew of 2's pin. The
// position began at generation 2, so the enrolment the manager hands the
// link reads the generation 1 cursor as none: the first node-hello under
// generation 3 carries no taken, and the sensor's run is accepted as new.
// The same Began holds when sensors.json is lost and the fold derives it
// from the chain. Control: the carry-over decided from the renew's reason
// and pin alone, which carries run 5 over, so the node-hello names it and
// the new run closes run-regressed and writes sensor.link_refused
// (run_regressed). H-8 (ii) (PR 3): no sensor.link_refused is written, the
// link writing through the node's writer. Its other parts: the pair's proof
// (PR 6); the owed marks are sensorlink's TestCarryOverOwedMarks.
func TestCarryOverStartGeneration(t *testing.T) {
	run := func() error {
		e := newEnrolNode(t, nil)
		h := newHandLinkRefused(t, e)
		a, b := testPin("a"), testPin("b")
		if p := e.decide(enrolDecision(40, "1", a, authz.SensorEnrolNew, e.pin)); p.state != partDone {
			return fmt.Errorf("enrolment 1: %+v", p)
		}
		if r := h.serve(e.enrolment(t), handHello(1, 5, handRun5, 1, 20, true)); r != "" {
			return fmt.Errorf("run 5's hello under generation 1 closed %q", r)
		}
		for i, d := range []sensorDecision{enrolDecision(41, "2", b, authz.SensorEnrolRekey, e.pin), enrolDecision(42, "3", b, authz.SensorEnrolRenew, e.pin)} {
			if p := e.decide(d); p.state != partDone {
				return fmt.Errorf("enrolment %d: %+v", i+2, p)
			}
		}
		check := func(when string) error {
			en := e.enrolment(t)
			nh, err := h.l.NodeHello(bg, en)
			if err != nil || en.Generation != 3 || en.Began != 2 || nh.Taken != nil {
				return fmt.Errorf("%s: handed %+v, node-hello %+v (%v): a generation 1 cursor must read as none", when, en, nh, err)
			}
			return nil
		}
		if err := check("applied"); err != nil {
			return err
		}
		if r := h.serve(e.enrolment(t), handHello(3, 1, handRun6, 1, 5, true)); r != "" {
			var codes []string
			for _, rec := range auditRecords(t, e.r) {
				if rec.Action == audit.ActionSensorLinkRefused {
					codes = append(codes, rec.ReasonCode)
				}
			}
			return fmt.Errorf("the first hello under generation 3 closed %q, and sensor.link_refused %v was written; want it accepted as a new run", r, codes)
		}
		if codes := refusedCodes(t, e); len(codes) != 0 {
			return fmt.Errorf("sensor.link_refused %v written", codes)
		}
		e.r.Close()
		if err := os.Remove(filepath.Join(e.nc.Store.Dir, SensorsFileName)); err != nil {
			return err
		}
		e.start(t)
		en := e.enrolment(t)
		if en.Generation != 3 || en.Began != 2 {
			return fmt.Errorf("folded from the chain: handed %+v", en)
		}
		return nil
	}
	withControl(t, "enrolReasonAlone", &enrolReasonAlone, run)
	// H-8 (ii)'s own check under the control (D6's B5 on #821): past the
	// handed enrolment, the first hello under generation 3 closes
	// run-regressed and writes the record.
	enrolReasonAlone = true
	defer func() { enrolReasonAlone = false }()
	e := newEnrolNode(t, nil)
	h := newHandLinkRefused(t, e)
	a, b := testPin("a"), testPin("b")
	for _, d := range []sensorDecision{enrolDecision(40, "1", a, authz.SensorEnrolNew, e.pin), enrolDecision(41, "2", b, authz.SensorEnrolRekey, e.pin),
		enrolDecision(42, "3", b, authz.SensorEnrolRenew, e.pin)} {
		if d.Body.Generation == "2" {
			if r := h.serve(e.enrolment(t), handHello(1, 5, handRun5, 1, 20, true)); r != "" {
				t.Fatalf("run 5's hello under generation 1 closed %q", r)
			}
		}
		if p := e.decide(d); p.state != partDone {
			t.Fatalf("enrolment %s: %+v", d.Body.Generation, p)
		}
	}
	r := h.serve(e.enrolment(t), handHello(3, 1, handRun6, 1, 5, true))
	if codes := refusedCodes(t, e); r != netobs.CloseRunRegressed || fmt.Sprint(codes) != fmt.Sprint([]string{audit.RefusedRunRegressed}) {
		t.Fatalf("control enrolReasonAlone: the first hello under generation 3 closed %q and wrote %v; want run-regressed and the run_regressed record", r, codes)
	}
	t.Logf("control enrolReasonAlone fails at H-8 (ii)'s own check: closed %q, sensor.link_refused [%s]", r, audit.RefusedRunRegressed)
}

// refusedCodes are the reason codes of the chain's sensor.link_refused.
func refusedCodes(t *testing.T, e *enrolNode) (codes []string) {
	t.Helper()
	for _, rec := range auditRecords(t, e.r) {
		if rec.Action == audit.ActionSensorLinkRefused {
			codes = append(codes, rec.ReasonCode)
		}
	}
	return codes
}

// TestRenewCarriesPosition (section 1.3): a renew with the pin unchanged
// keeps the generation the position began at, so the node-hello names run
// 5's T and the old run resumes, not run-regressed; a rekey begins it
// again, and the node-hello then carries no taken. Control: the position
// begun at every enrolment, which sends no taken at the renew and closes
// the resume.
func TestRenewCarriesPosition(t *testing.T) {
	run := func() error {
		e := newEnrolNode(t, nil)
		h := newHandLink(t, e)
		a := testPin("a")
		if p := e.decide(enrolDecision(40, "1", a, authz.SensorEnrolNew, e.pin)); p.state != partDone {
			return fmt.Errorf("enrolment 1: %+v", p)
		}
		if r := h.serve(e.enrolment(t), handHello(1, 5, handRun5, 11, 20, true)); r != "" {
			return fmt.Errorf("run 5's hello closed %q", r)
		}
		if p := e.decide(enrolDecision(41, "2", a, authz.SensorEnrolRenew, e.pin)); p.state != partDone {
			return fmt.Errorf("the renew: %+v", p)
		}
		en := e.enrolment(t)
		nh, err := h.l.NodeHello(bg, en)
		if err != nil || en.Began != 1 || nh.Taken == nil || nh.Taken.RunID != handRun5 || nh.Taken.RunCounter != "5" || nh.Taken.Seq != "10" {
			return fmt.Errorf("after the renew: handed %+v, node-hello %+v (%v): run 5 at 10 carries over", en, nh, err)
		}
		if r := h.serve(en, handHello(2, 5, handRun5, 11, 20, false)); r != "" {
			return fmt.Errorf("run 5's resume under generation 2 closed %q", r)
		}
		if p := e.decide(enrolDecision(42, "3", testPin("b"), authz.SensorEnrolRekey, e.pin)); p.state != partDone {
			return fmt.Errorf("the rekey: %+v", p)
		}
		en = e.enrolment(t)
		if nh, err := h.l.NodeHello(bg, en); err != nil || en.Began != 3 || nh.Taken != nil {
			return fmt.Errorf("after the rekey: handed %+v, node-hello %+v (%v)", en, nh, err)
		}
		return nil
	}
	withControl(t, "enrolBeganAlways", &enrolBeganAlways, run)
}

// TestNoSensorManagerPrunesAsMain (D6's B3 and N4 on #809): on a node with
// no network_sensor section the sensor manager does not start and the
// audit stream has main's consumers, so it prunes to main's boundary; the
// same with a network database left on disk by an earlier configuration
// that had the section. Control: node-sensors on every node, which holds
// the stream at seq 0.
func TestNoSensorManagerPrunesAsMain(t *testing.T) {
	legs := []struct {
		name string
		left bool
	}{{"no section", false}, {"a network database left on disk", true}}
	for _, l := range legs {
		t.Run(l.name, func(t *testing.T) {
			run := func() error {
				nc, dir := enrolConfig(t, func(nc *nodeconfigtest.Config) { withSensorTarget(t, nc) })
				if l.left {
					r, _ := startSeams(t, parse(t, nc), dir, SensorSeams{})
					sensorStep(t, r)
					r.Close()
					if _, err := os.Stat(filepath.Join(nc.Store.Dir, SensorsFileName)); err != nil {
						return fmt.Errorf("the sensor node left no state: %v", err)
					}
				}
				nc.NetworkSensor = nil
				c := parse(t, nc)
				r, _ := startSeams(t, c, dir, SensorSeams{})
				defer r.Close()
				if r.smgr.kick != nil {
					return errors.New("the sensor manager started with no network_sensor section")
				}
				base, err := c.Consumers()
				if err != nil {
					return err
				}
				main := pruneConsumers(base)
				db := r.Store(AuditStream)
				last, err := db.LastCommitted(bg, AuditStream)
				if err != nil {
					return err
				}
				for _, cs := range main {
					if cs.Stream == AuditStream {
						if err := db.SaveCursor(bg, c5.Cursor{Consumer: cs.ID, Stream: AuditStream, Through: last}); err != nil {
							return err
						}
					}
				}
				want, err := c5.ComputeBoundary(bg, db, db, main, AuditStream, c5.ClassAudit, time.Now())
				if err != nil {
					return err
				}
				got, err := c5.ComputeBoundary(bg, db, db, r.consumers, AuditStream, c5.ClassAudit, time.Now())
				if err != nil {
					return err
				}
				if got.Through() != want.Through() || want.Through() == 0 {
					return fmt.Errorf("the audit boundary is %d; main's is %d", got.Through(), want.Through())
				}
				return nil
			}
			withControl(t, "sensorsConsumerEverywhere", &sensorsConsumerEverywhere, run)
		})
	}
}

// TestSensorsFileUnreadableNodeStarts (D6's B3 on #809, as
// TestLinkKeyFaultNodeStarts shows for the key): with sensors.json
// unreadable at a start the node starts, a scheduled run is sent and stores
// its rows, and sensor-state-unread stands with cause fold-read, once.
// Control: the file read in Start, which fails the start.
func TestSensorsFileUnreadableNodeStarts(t *testing.T) {
	nc, dir := enrolConfig(t, nil)
	if err := os.WriteFile(filepath.Join(nc.Store.Dir, SensorsFileName), []byte(`{"schema":`), 0o600); err != nil {
		t.Fatal(err)
	}
	r, st := startSeams(t, parse(t, nc), dir, SensorSeams{})
	sensorStep(t, r)
	runSent(t, r)
	sensorStep(t, r)
	var unread []string
	for _, a := range st.Snapshot("x").Alarms {
		if a.Code == alarmSensorStateUnread {
			unread = append(unread, a.Detail)
		}
	}
	r.Close()
	if len(unread) != 1 || !strings.Contains(unread[0], "cause fold-read") || !strings.Contains(unread[0], SensorsFileName) {
		t.Fatalf("sensor-state-unread alarms %q", unread)
	}
	sensorsFileFatal = true
	defer func() { sensorsFileFatal = false }()
	if _, err := Start(bg, parse(t, nc), RuntimeOptions{Status: NewStatus(filepath.Join(dir, "status2.json"), nil, nil)}); err == nil {
		t.Fatal("control (the file read in Start): the node started")
	} else {
		t.Logf("control fails the start: %v", err)
	}
}

// revokedRecord appends a sensor.revoked of pin, as PR 3's writer will, to
// the chain (C8 0.13's golden with its pin).
func revokedRecord(t *testing.T, r *Runtime, pin string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "contracts", "audit", "testdata", "valid", "sensor-revoked-no-link.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec audit.Record
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	rec.Seq, rec.PrevHash = 0, ""
	rec.NodeID, rec.Actor.ID, rec.Time = string(r.cfg.NodeID), string(r.cfg.NodeID), r.received()
	rec.Target.SensorID, rec.Sensor.SensorSPKI = sensorID, pin
	rec.Sensor.AppliedAt = rec.Time.UTC
	eb, err := json.Marshal(&rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Log(AuditStream).Append(bg, c5.Record{Stream: AuditStream, Class: c5.ClassAudit, Event: eb}); err != nil {
		t.Fatal(err)
	}
}

// pruneAuditAll confirms the audit stream to its head for every consumer
// but node-sensors, and prunes it to the boundary r's consumers give.
func pruneAuditAll(t *testing.T, r *Runtime) {
	t.Helper()
	db := r.Store(AuditStream)
	last, err := db.LastCommitted(bg, AuditStream)
	if err != nil {
		t.Fatal(err)
	}
	for _, cs := range r.consumers {
		if cs.Stream == AuditStream && cs.ID != SensorsConsumer {
			if err := db.SaveCursor(bg, c5.Cursor{Consumer: cs.ID, Stream: AuditStream, Through: last}); err != nil {
				t.Fatal(err)
			}
		}
	}
	b, err := c5.ComputeBoundary(bg, db, db, r.consumers, AuditStream, c5.ClassAudit, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.PruneStep(bg, b, 100000); err != nil {
		t.Fatal(err)
	}
}

// targetNode is an enrolNode with a forwarding target, so the audit stream
// has a required consumer and can be pruned.
func targetNode(t *testing.T) *enrolNode {
	return newEnrolNode(t, func(nc *nodeconfigtest.Config) { withSensorTarget(t, nc) })
}

// withSensorTarget gives nc a RELP target, with the test PKI it names, and
// the section without alert_retention_days, which a target refuses.
func withSensorTarget(t *testing.T, nc *nodeconfigtest.Config) {
	t.Helper()
	if _, err := nc.WritePKI("127.0.0.1", "test-ca", "test-client"); err != nil {
		t.Fatal(err)
	}
	nc.AddRELPTarget("central", "127.0.0.1", 6514, "test-ca", "test-client", "test/durable-ack", true)
	if nc.NetworkSensor != nil {
		delete(nc.NetworkSensor, "alert_retention_days")
	}
}

// TestSensorStateSurvivesPrune (D3's condition 1; section 1.3, "A consumer
// node-sensors"): an enrolment written to sensors.json, then a revocation
// of its pin folded and written; the audit stream pruned as far as the
// consumers allow; then sensors.json rolled back to the file before the
// revocation, as a power cut after a rename can leave it. At the restart
// the fold still reads the revocation, the pin is revoked, and a replace
// naming it is denied (revoked_key). Control: node-sensors left out, so
// the stream is pruned past the rolled-back file, which then enrols the
// revoked pin again.
func TestSensorStateSurvivesPrune(t *testing.T) {
	run := func() error {
		e := targetNode(t)
		a := testPin("a")
		if p := e.decide(enrolDecision(40, "1", a, authz.SensorEnrolNew, e.pin)); p.state != partDone {
			return fmt.Errorf("the enrolment: %+v", p)
		}
		old, err := os.ReadFile(filepath.Join(e.nc.Store.Dir, SensorsFileName))
		if err != nil {
			return err
		}
		revokedRecord(t, e.r, a)
		sensorStep(t, e.r)
		if e.fileState(t).Sensors[sensorID].State != sensorRevoked {
			return errors.New("the revocation was not written")
		}
		pruneAuditAll(t, e.r)
		e.r.Close()
		if err := os.WriteFile(filepath.Join(e.nc.Store.Dir, SensorsFileName), old, 0o600); err != nil {
			return err
		}
		e.start(t)
		p := e.decide(enrolDecision(41, "2", a, authz.SensorEnrolReplace, e.pin))
		if p.state != partRefused || !strings.Contains(p.detail, audit.DeniedRevokedKey) {
			return fmt.Errorf("a replace naming the revoked pin: %+v", p)
		}
		return nil
	}
	withControl(t, "sensorsConsumerOff", &sensorsConsumerOff, run)
}

// TestSensorStateOldFile (D3's condition 1): sensors.json older than the
// audit stream's first record, with the revocation between them pruned,
// makes the state unknown: the enrolment the old file held is set aside,
// so the revoked pin is not live, and only a rekey or a replace is
// accepted. Control: the old file folded as if nothing were missing, which
// brings the revoked pin back live.
func TestSensorStateOldFile(t *testing.T) {
	run := func() error {
		e := targetNode(t)
		a := testPin("a")
		if p := e.decide(enrolDecision(40, "1", a, authz.SensorEnrolNew, e.pin)); p.state != partDone {
			return fmt.Errorf("the enrolment: %+v", p)
		}
		old, err := os.ReadFile(filepath.Join(e.nc.Store.Dir, SensorsFileName))
		if err != nil {
			return err
		}
		revokedRecord(t, e.r, a)
		sensorStep(t, e.r)
		// The consumer confirmed too, as an older build without it left it.
		heldManager(e.r, func() {
			db := e.r.Store(AuditStream)
			last, _ := db.LastCommitted(bg, AuditStream)
			_ = db.SaveCursor(bg, c5.Cursor{Consumer: SensorsConsumer, Stream: AuditStream, Through: last})
		})
		db := e.r.Store(AuditStream)
		last, _ := db.LastCommitted(bg, AuditStream)
		for _, cs := range e.r.consumers {
			if cs.Stream == AuditStream {
				_ = db.SaveCursor(bg, c5.Cursor{Consumer: cs.ID, Stream: AuditStream, Through: last})
			}
		}
		b, _ := c5.ComputeBoundary(bg, db, db, e.r.consumers, AuditStream, c5.ClassAudit, time.Now())
		if _, err := db.PruneStep(bg, b, 100000); err != nil {
			return err
		}
		e.r.Close()
		if err := os.WriteFile(filepath.Join(e.nc.Store.Dir, SensorsFileName), old, 0o600); err != nil {
			return err
		}
		e.start(t)
		st := e.state()
		if en := st.Sensors[sensorID]; !st.Unknown || en != nil && en.State == sensorLive {
			return fmt.Errorf("unknown %v, enrolment %+v: the revoked pin is live", st.Unknown, en)
		}
		if p := e.decide(enrolDecision(41, "2", testPin("b"), authz.SensorEnrolRenew, e.pin)); p.state != partRefused {
			return fmt.Errorf("a renew with the state unknown: %+v", p)
		}
		return nil
	}
	withControl(t, "sensorOldFileFolded", &sensorOldFileFolded, run)
}

// slAttrAsset is slAsset with the ip_address attribute's value ip, apart
// from its observations, which state other, and with a hostname attribute
// whose value is hostname, reported by the device: observed simulated
// through simulator-session, a device read on the asset's simulated telnet
// endpoint, as sel-2731m-snmpv3.json's hostname is (D6's B6 on #821).
func slAttrAsset(t *testing.T, id, ip, other, hostname string) asset.Asset {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "contracts", "asset", "testdata", "valid", "sel-751-address-only.json"))
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	raw["asset_id"] = id
	raw["endpoints"].([]any)[0].(map[string]any)["host"] = "192.0.2.21"
	attrs := raw["attributes"].([]any)
	for _, at := range attrs {
		m := at.(map[string]any)
		if m["name"] != asset.AttrIPAddress {
			continue
		}
		m["value"] = ip
		if ip != other {
			// Two sources that disagree, neither operator-declared, and
			// neither the value: C1's conflicting form.
			m["confidence"] = "conflicting"
			m["observations"] = []any{
				map[string]any{"value": other, "evidence_class": "documented",
					"source": map[string]any{"method": "document", "ref": "commissioning-sheet-08", "observed_at": "2026-10-25T09:00:00Z", "kind": "operator"}},
				map[string]any{"value": "192.0.2.22", "evidence_class": "inferred",
					"source": map[string]any{"method": "derived", "ref": "commissioning-sheet-08", "observed_at": "2026-10-25T09:05:00Z", "kind": "operator"}}}
		}
	}
	if hostname != "" {
		attrs = append(attrs, map[string]any{"name": asset.AttrHostname, "value": hostname, "confidence": "single-source",
			"observations": []any{map[string]any{"value": hostname, "evidence_class": "simulated",
				"source": map[string]any{"method": "simulator-session", "ref": "6f1c2b9e-3d4a-4c1e-9b7a-2f0e8d5c1a30", "observed_at": "2026-10-24T09:15:00.5Z",
					"span": map[string]any{"offset": 260, "length": len(hostname)}, "kind": "device-read",
					"read": map[string]any{"transport": "telnet", "operation": "sel.id"}}}}})
		raw["attributes"] = attrs
	}
	nb, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	a, err := asset.Decode(nb)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// TestSensorAddressAttributes (D6's B2 on #818, D4-133 item 8.5; SL-9 as
// D2's set gives it): a device-reported attribute, hostname, that holds the
// sensor's address is not an asset's address, so the enrolment is applied
// and no sensor-address-is-asset is raised at load (control: every
// attribute read); and the ip_address attribute's own value is read apart
// from its observations, which state another address, so an enrolment at
// that value is denied (asset_address) (control: the value left out).
func TestSensorAddressAttributes(t *testing.T) {
	const id = "3c8e5f21-9d40-4b6c-8f32-8d5e1e7b9c24"
	t.Run("device-reported hostname", func(t *testing.T) {
		withControl(t, "addrAllAttrs", &addrAllAttrs, func() error {
			e := newEnrolNode(t, nil)
			a := slAttrAsset(t, id, "192.0.2.21", "192.0.2.21", "192.0.2.80")
			heldManager(e.r, func() { e.r.cfg.assets = append(e.r.cfg.assets, a) })
			d := enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)
			d.Body.SensorAddress = "192.0.2.80:8443"
			if p := e.decide(d); p.state != partDone {
				return fmt.Errorf("the enrolment: %+v", p)
			}
			e.assets = []asset.Asset{a}
			e.restart(t)
			runSent(t, e.r)
			if n := countAlarms(e.st, AlarmSensorAddressIsAsset); n != 0 {
				return fmt.Errorf("%d %s alarms at load; want none", n, AlarmSensorAddressIsAsset)
			}
			return nil
		})
	})
	t.Run("ip_address value apart from its observations", func(t *testing.T) {
		withControl(t, "addrNoValue", &addrNoValue, func() error {
			e := newEnrolNode(t, nil)
			a := slAttrAsset(t, id, "192.0.2.90", "192.0.2.21", "")
			heldManager(e.r, func() { e.r.cfg.assets = append(e.r.cfg.assets, a) })
			d := enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)
			d.Body.SensorAddress = "192.0.2.90:8443"
			p := e.decide(d)
			if recs := e.enrolled(t); p.state != partRefused || len(recs) != 1 || recs[0].ReasonCode != audit.DeniedAssetAddress {
				return fmt.Errorf("%+v, records %d", p, len(recs))
			}
			return nil
		})
	})
}

// TestSensorAddressSSHEndpoint (D3 on #819; SL-9): an asset whose endpoint
// is on SSH, not telnet, and whose host is the sensor's address is the
// asset's address: an enrolment at it is denied (asset_address), and one
// held is alarmed at load. Control: only telnet endpoints read.
func TestSensorAddressSSHEndpoint(t *testing.T) {
	a := slAsset(t, "3c8e5f21-9d40-4b6c-8f32-8d5e1e7b9c24", "192.0.2.21", "192.0.2.21")
	a.Endpoints = append(a.Endpoints, sshEndpoint(t, "192.0.2.95"))
	t.Run("enrolment", func(t *testing.T) {
		withControl(t, "addrTelnetOnly", &addrTelnetOnly, func() error {
			e := newEnrolNode(t, nil)
			heldManager(e.r, func() { e.r.cfg.assets = append(e.r.cfg.assets, a) })
			d := enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)
			d.Body.SensorAddress = "192.0.2.95:8443"
			p := e.decide(d)
			if recs := e.enrolled(t); p.state != partRefused || len(recs) != 1 || recs[0].ReasonCode != audit.DeniedAssetAddress {
				return fmt.Errorf("%+v, records %d", p, len(recs))
			}
			return nil
		})
	})
	t.Run("load", func(t *testing.T) {
		withControl(t, "addrTelnetOnly", &addrTelnetOnly, func() error {
			e := newEnrolNode(t, nil)
			d := enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)
			d.Body.SensorAddress = "192.0.2.95:8443"
			if p := e.decide(d); p.state != partDone {
				return fmt.Errorf("the enrolment: %+v", p)
			}
			e.assets = []asset.Asset{a}
			e.restart(t)
			runSent(t, e.r)
			if n := countAlarms(e.st, AlarmSensorAddressIsAsset); n != 1 {
				return fmt.Errorf("%d %s alarms; want 1", n, AlarmSensorAddressIsAsset)
			}
			return nil
		})
	})
}

// sshEndpoint is an SSH endpoint at host, decoded as C1 decodes an asset
// that holds it.
func sshEndpoint(t *testing.T, host string) asset.Endpoint {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "contracts", "asset", "testdata", "valid", "sel-751-address-only.json"))
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	ep := raw["endpoints"].([]any)[0].(map[string]any)
	ep["id"], ep["transport"], ep["host"], ep["port"] = "port2-ssh", "ssh", host, 22
	nb, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	a, err := asset.Decode(nb)
	if err != nil {
		t.Fatal(err)
	}
	return a.Endpoints[0]
}
