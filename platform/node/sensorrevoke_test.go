package node

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/platform/node/nodeconfigtest"
	"otsec.local/otsec/platform/sensorlink"
	"otsec.local/otsec/platform/store"
)

// P4-4-DE PR 3 (#809, D5's split 7242627907): revocation, sensor.revoked
// (C8-3, its crash check and T1), sensor.link_refused's writer (C8-4) and
// M-9's close legs, unwired. Each test hands the sensor manager a decision
// as PR 7's applyAdminPart case will, on the manager's goroutine
// (heldManager), and the link is the test's (handLink); nothing relays a
// sensor kind (F-027's gate). Every control is a named mutant switched on
// inside the test, which must make the test's own check fail. Desk only:
// a test source in place of the sensor, no device.

// revokeDec is an accepted revocation of sensorID's pin at gen.
func revokeDec(seq uint64, gen, pin string) revokeDecision {
	h := sha256.Sum256([]byte(fmt.Sprintf("revoke %d", seq)))
	return revokeDecision{DecisionSeq: seq, PayloadSHA256: hex.EncodeToString(h[:]),
		Body: authz.NodeSensorRevokeBody{SensorID: sensorID, Generation: gen, SensorSPKI: pin, Reason: authz.SensorRevokeLost}}
}

// revoke hands the manager one revocation and returns the part's state.
func (e *enrolNode) revoke(d revokeDecision) adminPart {
	var p adminPart
	heldManager(e.r, func() { p = e.r.decideRevoke(bg, d) })
	return p
}

// revokedOf are the chain's records of action a.
func (e *enrolNode) recordsOf(t *testing.T, a audit.Action) []*audit.Record {
	t.Helper()
	var out []*audit.Record
	for _, rec := range auditRecords(t, e.r) {
		if rec.Action == a {
			out = append(out, rec)
		}
	}
	return out
}

// steps runs n manager steps.
func (e *enrolNode) steps(t *testing.T, n int) {
	t.Helper()
	for range n {
		sensorStep(t, e.r)
	}
}

// liveLink is a node with generation 1 of pin a enrolled and the test's
// link holding one connection whose hello was accepted.
func liveLink(t *testing.T, e *enrolNode) (*handLink, *handConn) {
	t.Helper()
	h := newHandLink(t, e)
	if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
		t.Fatalf("the enrolment: %+v", p)
	}
	c, acked := h.open(e.enrolment(t), handHello(1, 5, handRun5, 1, 0, true))
	if !acked {
		t.Fatal("the hello was not accepted")
	}
	return h, c
}

// closedNow is the connection's close reason if it has closed, or "".
func (c *handConn) closedNow() string {
	select {
	case r := <-c.done:
		c.done <- r
		return r
	default:
		return ""
	}
}

// TestSensorRevokeClosesFirst (C8-3's writer; section 1.3, "Revocation"
// steps 1, 2 and 5) and TestSensorRevokeCloseWithinOneSecond (ruling 2): a
// revocation during an open connection closes it with enrolment by the time
// the decision returns, on the test clock within 1 s of it, with the audit
// write failing; the pin is revoked in memory and in sensors.json, the
// record is owed there with applied_at, sensor-revoked-owed is raised, and
// nothing is written, sensor.revocation-applied included. Once the audit
// stream takes writes, one sensor.revoked is written, with both
// through_seqs and the mark's applied_at, the owed record is gone, and one
// sensor.revocation-applied follows it (D6's N5 on #821). The close is
// read from the link's count, made before its read loop returns (D6's N2).
// Control: the close after the audit write, which the failing write holds
// open.
func TestSensorRevokeClosesFirst(t *testing.T) { revokeClosesFirst(t) }

func TestSensorRevokeCloseWithinOneSecond(t *testing.T) { revokeClosesFirst(t) }

func revokeClosesFirst(t *testing.T) {
	withControl(t, "revokeAuditFirst", &revokeAuditFirst, func() error {
		e := newEnrolNode(t, nil)
		h, _ := liveLink(t, e)
		on := auditOff(e.r)
		start := e.r.opt.Mono()
		e.revoke(revokeDec(41, "1", testPin("a")))
		took := e.r.opt.Mono() - start
		got := h.l.ConnStats().Closes[netobs.CloseEnrolment]
		on()
		if got != 1 || took > time.Second {
			return fmt.Errorf("when the decision returned, %s later: %d enrolment closes, want one within 1 s", took, got)
		}
		f := e.fileState(t)
		if len(f.OwedRevoked) != 1 || f.OwedRevoked[0].AppliedAt == "" || !f.OwedRevoked[0].Ended || len(e.recordsOf(t, audit.ActionSensorRevoked)) != 0 ||
			e.state().Sensors[sensorID].State != sensorRevoked {
			return fmt.Errorf("with the write failing: owed %+v, state %+v", f.OwedRevoked, e.state().Sensors[sensorID])
		}
		if n, a := countAlarms(e.st, AlarmSensorRevokedOwed), len(healthOf(t, e.r, sensorlink.EventRevocationApplied)); n == 0 || a != 0 {
			t.Fatalf("while owed: %d %s alarms, %d sensor.revocation-applied; want the alarm and no event", n, AlarmSensorRevokedOwed, a)
		}
		e.steps(t, 3)
		recs := e.recordsOf(t, audit.ActionSensorRevoked)
		if len(recs) != 1 || recs[0].Sensor.Streams.ObservationThroughSeq == nil || recs[0].Sensor.Streams.AlertThroughSeq == nil ||
			recs[0].Sensor.AppliedAt != f.OwedRevoked[0].AppliedAt || len(e.fileState(t).OwedRevoked) != 0 {
			return fmt.Errorf("records %+v, owed %+v: want one with both through_seqs and the mark's applied_at", recs, e.fileState(t).OwedRevoked)
		}
		if a := len(healthOf(t, e.r, sensorlink.EventRevocationApplied)); a != 1 {
			t.Fatalf("%d sensor.revocation-applied after the record, want one", a)
		}
		return nil
	})
}

// revokeFlow is a 0.2 flow start of handRun5 at seq.
func revokeFlow(e *enrolNode, seq int) *netobs.Observation {
	o := sensorFlow(seq, sensorID)
	o.Schema, o.RunID, o.MadeUTC = netobs.Identifier02, handRun5, "2026-11-07T10:00:00.200000Z"
	o.Citation.CaptureID = "ring:" + handRun5 + ":3"
	o.Coverage.ConfigDigest, o.Coverage.Settings.PRPWindowMS = handDigest, netobs.DefaultPRPWindowMS
	o.IP.Dst = e.r.cfg.assets[0].Endpoints[0].Host // the relay, so the flow resolves
	return o
}

func (c *handConn) send(t *testing.T, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := netobs.WriteFrame(c.c, b); err != nil {
		t.Fatal(err)
	}
}

// TestSensorRevokeAfterReadLoop (section 1.3 step 2; D3's L3 (i); M-9's
// revocation leg): a record in commit when the revocation comes lands at or
// below the record's observation through_seq, because the through_seq is
// taken only once the read loop has returned. Control (section 15's):
// through_seq taken at the close, which misses the record.
func TestSensorRevokeAfterReadLoop(t *testing.T) {
	withControl(t, "revokeThroughAtClose", &revokeThroughAtClose, func() error {
		gate, reached := make(chan struct{}), make(chan struct{}, 1)
		armed := make(chan struct{})
		e := newEnrolNodeSeams(t, SensorSeams{Append: func(context.Context) {
			select {
			case <-armed:
				select {
				case reached <- struct{}{}:
				default:
				}
				<-gate
			default:
			}
		}})
		_, c := liveLink(t, e)
		close(armed)
		c.send(t, revokeFlow(e, 1))
		select {
		case <-reached:
		case <-time.After(time.Minute):
			t.Fatal("the observation's commit never began")
		}
		done := make(chan struct{})
		go func() {
			e.revoke(revokeDec(41, "1", testPin("a")))
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second): // the decision waits for the commit, as it must
		}
		close(gate)
		<-done
		e.steps(t, 3)
		n, err := e.r.streamLast(bg, NetObservationStream(sensorID))
		if err != nil || n == 0 {
			t.Fatalf("the observation was not committed: %d %v", n, err)
		}
		recs := e.recordsOf(t, audit.ActionSensorRevoked)
		if len(recs) != 1 || recs[0].Sensor.Streams.ObservationThroughSeq == nil || *recs[0].Sensor.Streams.ObservationThroughSeq < n {
			return fmt.Errorf("records %+v: want observation_through_seq at or above the record in commit, %d", recs, n)
		}
		return nil
	})
}

// TestSensorRevokeAlertThrough (section 1.3 step 4; D3's L3 (ii)): the
// alert stream's through_seq is taken only once the detector has judged
// every observation at or below the observation stream's, so the record
// is owed while the detector has not, and written after it has. The leg
// checks the order with the manager held, so no drive runs; no alert is
// raised from the flow, so it does not show an alert landing below the
// mark. Control: the alert through_seq taken at the revocation, which
// writes the record before the detector has judged.
func TestSensorRevokeAlertThrough(t *testing.T) {
	withControl(t, "revokeAlertAtClose", &revokeAlertAtClose, func() error {
		e := newEnrolNode(t, nil)
		h, c := liveLink(t, e)
		var during int
		heldManager(e.r, func() {
			c.send(t, revokeFlow(e, 1))
			end := time.Now().Add(time.Minute)
			for n, _ := e.r.streamLast(bg, NetObservationStream(sensorID)); n == 0; n, _ = e.r.streamLast(bg, NetObservationStream(sensorID)) {
				if time.Now().After(end) {
					t.Fatalf("the observation was not committed: %+v %+v", h.l.Stats(), h.l.ConnStats())
				}
				time.Sleep(10 * time.Millisecond) // a poll of the commit, not an order
			}
			e.r.decideRevoke(bg, revokeDec(41, "1", testPin("a")))
			during = len(e.recordsOf(t, audit.ActionSensorRevoked))
		})
		if during != 0 {
			return fmt.Errorf("%d sensor.revoked written before the detector judged the observation", during)
		}
		e.steps(t, 3)
		recs := e.recordsOf(t, audit.ActionSensorRevoked)
		if len(recs) != 1 || e.r.detector.d.Through() < *recs[0].Sensor.Streams.ObservationThroughSeq {
			return fmt.Errorf("records %+v: want one, written once the detector judged", recs)
		}
		return nil
	})
}

// TestSensorRevokeAppliedAtKept (C8-3; section 1.3 step 5): a sensor.revoked
// owed across a restart carries the applied_at of the mark, kept in
// sensors.json, not the time of its write. Control: applied_at taken at
// the write.
func TestSensorRevokeAppliedAtKept(t *testing.T) {
	withControl(t, "revokeAppliedNow", &revokeAppliedNow, func() error {
		e := newEnrolNode(t, nil)
		on := auditOff(e.r)
		e.revoke(revokeDec(41, "1", testPin("a")))
		on()
		mark := e.fileState(t).OwedRevoked[0].AppliedAt
		e.restart(t)
		e.steps(t, 2)
		recs := e.recordsOf(t, audit.ActionSensorRevoked)
		if len(recs) != 1 || recs[0].Sensor.AppliedAt != mark {
			return fmt.Errorf("records %+v: want applied_at %s, the mark's", recs, mark)
		}
		return nil
	})
}

// revokeAcceptance appends the relayed acceptance of d (C8-6), so that
// VerifySensorFrom can judge the sensor.revoked that names it.
func revokeAcceptance(t *testing.T, e *enrolNode, d revokeDecision) c5.Seq {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "contracts", "audit", "testdata", "valid", "collector-request-sensor-revoke.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec audit.Record
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	rec.Seq, rec.PrevHash = 0, ""
	rec.NodeID, rec.Time, rec.CollectorSeq = string(e.r.cfg.NodeID), e.r.received(), d.DecisionSeq
	rec.Target.SensorID, rec.Verified.PayloadSHA256 = d.Body.SensorID, d.PayloadSHA256
	rec.Sensor.Generation, rec.Sensor.SensorSPKI, rec.Sensor.Reason, rec.Sensor.SuspectFrom = d.Body.Generation, d.Body.SensorSPKI, string(d.Body.Reason), ""
	eb, err := json.Marshal(&rec)
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.r.Log(AuditStream).Append(bg, c5.Record{Stream: AuditStream, Class: c5.ClassAudit, Event: eb})
	if err != nil {
		t.Fatal(err)
	}
	return got.Key().Seq
}

// TestSensorRevokedOnceAcrossKill (D4-108 item 4's crash check; C8-3): a
// node killed after the sensor.revoked append and before the owed record
// is marked done finds its own record in the chain at the restart and
// writes nothing more: one record of the decision, and the chain verifies
// (VerifyChain, and VerifySensorFrom from the acceptance). Control: a
// writer without the check, which leaves two and breaks the chain.
func TestSensorRevokedOnceAcrossKill(t *testing.T) {
	withControl(t, "revokeNoLookup", &revokeNoLookup, func() error {
		e := newEnrolNode(t, nil)
		d := revokeDec(41, "1", testPin("a"))
		acc := revokeAcceptance(t, e, d)
		revokeKill = true
		e.revoke(d)
		revokeKill = false
		if n := len(e.recordsOf(t, audit.ActionSensorRevoked)); n != 1 || len(e.fileState(t).OwedRevoked) != 1 {
			t.Fatalf("after the kill: %d records, owed %+v", n, e.fileState(t).OwedRevoked)
		}
		e.restart(t)
		e.steps(t, 2)
		recs := e.recordsOf(t, audit.ActionSensorRevoked)
		var view []*audit.Record
		for _, rec := range auditRecords(t, e.r) { // verifies the chain
			if rec.Seq >= uint64(acc) {
				view = append(view, rec)
			}
		}
		if len(recs) != 1 {
			return fmt.Errorf("%d sensor.revoked of the decision, want one (verify: %v)", len(recs), audit.VerifySensorFrom(view, uint64(acc)))
		}
		return audit.VerifySensorFrom(view, uint64(acc))
	})
}

// owedInFuture leaves a node whose sensors.json owes a revocation whose
// applied_at is an hour after the node's clock, as a clock stepped back
// across a restart leaves it.
func owedInFuture(t *testing.T) *enrolNode {
	t.Helper()
	e := newEnrolNode(t, nil)
	on := auditOff(e.r)
	e.revoke(revokeDec(41, "1", testPin("a")))
	on()
	e.r.Close()
	path := filepath.Join(e.nc.Store.Dir, SensorsFileName)
	f := e.fileState(t)
	f.OwedRevoked[0].AppliedAt = time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05.000000Z")
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	e.start(t)
	e.steps(t, 2)
	return e
}

// TestAppliedAtClamp (T1, D4-107 item 2): a saved applied_at after the
// record's time is written as the record's time, compared as the truncated
// microsecond instants both carry, so the record is valid and written.
// Control: no clamp, under which the record fails C8 0.13 and stays owed.
func TestAppliedAtClamp(t *testing.T) {
	withControl(t, "revokeNoClamp", &revokeNoClamp, func() error {
		e := owedInFuture(t)
		recs := e.recordsOf(t, audit.ActionSensorRevoked)
		if len(recs) != 1 || recs[0].Sensor.AppliedAt != recs[0].Time.UTC {
			return fmt.Errorf("records %+v: want one, applied_at clamped to its time", recs)
		}
		return nil
	})
}

// TestAppliedAtStepCheck (T1, D6's T1-a): a saved applied_at joins the
// node-start clock-step check, so a clamp leaves time.node-stepped in the
// health stream. Control: a step check that skips it.
func TestAppliedAtStepCheck(t *testing.T) {
	withControl(t, "revokeNoStep", &revokeNoStep, func() error {
		e := owedInFuture(t)
		got := healthOf(t, e.r, eventNodeStepped)
		if len(got) != 1 {
			return fmt.Errorf("%d time.node-stepped, want one", len(got))
		}
		ms, err := strconv.ParseInt(got[0].Details["step_back_ms"], 10, 64)
		if err != nil || ms < int64(50*time.Minute/time.Millisecond) {
			return fmt.Errorf("time.node-stepped %+v: want a step of about an hour", got[0].Details)
		}
		return nil
	})
}

// TestSensorRevokeNeverDropped (C8-3, the three "never dropped" cases):
// a revocation while the enrolment is pending, after which the enrolment is
// denied (revoked_key); a revocation of generation 1's pin after a rekey to
// generation 2, after which the link stays up and an enrolment naming the
// old pin is denied; and a revocation while sensors.json cannot be read,
// after which the pin is in force from the acceptance on, in memory, before
// the state is read: nothing is handed, and once the file reads the
// enrolment is revoked. Control: the "no-enrolment" denial put back, a
// revocation applied only to the live enrolment's pin, under which each
// case ends with the revoked pin enrolled. The fourth case, a revocation
// folded while a collector reset is open, is the relay's (PR 7).
func TestSensorRevokeNeverDropped(t *testing.T) {
	a, b, c := testPin("a"), testPin("b"), testPin("c")
	t.Run("pending", func(t *testing.T) {
		withControl(t, "revokeOnLiveOnly", &revokeOnLiveOnly, func() error {
			e := newEnrolNode(t, nil)
			e.revoke(revokeDec(41, "1", b))
			if p := e.decide(enrolDecision(42, "1", b, authz.SensorEnrolNew, e.pin)); p.state != partRefused || p.detail != "denied: "+audit.DeniedRevokedKey {
				return fmt.Errorf("the pending enrolment: %+v", p)
			}
			return nil
		})
	})
	t.Run("older", func(t *testing.T) {
		withControl(t, "revokeOnLiveOnly", &revokeOnLiveOnly, func() error {
			e := newEnrolNode(t, nil)
			h, _ := liveLink(t, e)
			if p := e.decide(enrolDecision(41, "2", c, authz.SensorEnrolRekey, e.pin)); p.state != partDone {
				t.Fatalf("the rekey: %+v", p)
			}
			c2, acked := h.open(e.enrolment(t), handHello(2, 1, handRun6, 1, 0, true))
			if !acked {
				t.Fatal("generation 2's hello was not accepted")
			}
			e.revoke(revokeDec(42, "1", a))
			if r := c2.closedNow(); r != "" {
				t.Fatalf("generation 2's connection closed %q at generation 1's revocation", r)
			}
			if p := e.decide(enrolDecision(43, "3", a, authz.SensorEnrolRekey, e.pin)); p.state != partRefused || p.detail != "denied: "+audit.DeniedRevokedKey {
				return fmt.Errorf("a rekey naming the old pin: %+v", p)
			}
			return nil
		})
	})
	t.Run("unread", func(t *testing.T) {
		withControl(t, "revokeOnLiveOnly", &revokeOnLiveOnly, func() error {
			e := newEnrolNode(t, nil)
			if p := e.decide(enrolDecision(40, "1", a, authz.SensorEnrolNew, e.pin)); p.state != partDone {
				t.Fatalf("the enrolment: %+v", p)
			}
			e.r.Close()
			path := filepath.Join(e.nc.Store.Dir, SensorsFileName)
			good, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
			e.start(t)
			e.revoke(revokeDec(41, "1", a))
			var handed bool
			heldManager(e.r, func() { _, handed = e.r.smgr.sstate.linkEnrolment(sensorID) })
			if handed {
				return fmt.Errorf("an enrolment handed while the state is unread")
			}
			if err := os.WriteFile(path, good, 0o600); err != nil {
				t.Fatal(err)
			}
			e.steps(t, 2)
			heldManager(e.r, func() { _, handed = e.r.smgr.sstate.linkEnrolment(sensorID) })
			if s := e.state(); handed || s.Sensors[sensorID] == nil || s.Sensors[sensorID].State != sensorRevoked {
				return fmt.Errorf("once the file reads: handed %v, state %+v", handed, s.Sensors[sensorID])
			}
			return nil
		})
	})
}

// TestSensorEnrolClosesOldConnection (M-9's replacing enrolment; section
// 1.3, "Enrolment" step 5; CH-37): a rekey during an open connection closes
// it with enrolment, so the old pin takes no record after the decision;
// and a renew with the pin unchanged during an open connection closes it
// too. Each close is read from the link's count, made before its read loop
// returns (D6's N2 on #821). A connection under the replaced generation 1,
// served after the rekey's decision, is closed with enrolment before its
// hello is read (D3's B1 on #821; its control is a ServeConn without the
// refusal, a source mutant). Controls: the old connection kept; a node
// that closes only when the pin changes, which keeps it at the renew.
func TestSensorEnrolClosesOldConnection(t *testing.T) {
	b := testPin("b")
	run := func() error {
		e := newEnrolNode(t, nil)
		h, _ := liveLink(t, e)
		old := e.enrolment(t)
		closes := func() uint64 { return h.l.ConnStats().Closes[netobs.CloseEnrolment] }
		if p := e.decide(enrolDecision(41, "2", b, authz.SensorEnrolRekey, e.pin)); p.state != partDone {
			t.Fatalf("the rekey: %+v", p)
		}
		if n := closes(); n != 1 {
			return fmt.Errorf("at the rekey %d enrolment closes, want the connection closed", n)
		}
		c2, acked := h.open(e.enrolment(t), handHello(2, 1, handRun6, 1, 0, true))
		if !acked {
			t.Fatal("generation 2's hello was not accepted")
		}
		if p := e.decide(enrolDecision(42, "3", b, authz.SensorEnrolRenew, e.pin)); p.state != partDone {
			t.Fatalf("the renew: %+v", p)
		}
		if n := closes(); n != 2 {
			return fmt.Errorf("at the renew with the pin unchanged %d enrolment closes, want the connection closed", n)
		}
		c2.wait()
		if c1, acked := h.open(old, handHello(1, 5, handRun5, 1, 0, false)); acked || c1.wait() != netobs.CloseEnrolment {
			t.Fatalf("a connection under the replaced generation 1: acked %v; want it closed with enrolment, its hello unread", acked)
		}
		return nil
	}
	withControl(t, "enrolKeepConn", &enrolKeepConn, run)
	withControl(t, "enrolClosePinOnly", &enrolClosePinOnly, run)
}

// newEnrolNodeSeams is newEnrolNode with the sensor seams s.
func newEnrolNodeSeams(t *testing.T, s SensorSeams) *enrolNode {
	t.Helper()
	nc, dir := enrolConfig(t, nil)
	e := &enrolNode{nc: nc, dir: dir, key: testLinkKey(t, nc.NodeID), seams: s}
	e.pin = e.key.Pin()
	e.start(t)
	t.Cleanup(func() { e.r.Close() })
	return e
}

// TestLinkRefusedAuditLegs (C8-4's writer; H-1's audit legs, H-4's and
// T-5's): through the node's writer, a hello whose generation is not the
// enrolment's (row 2) writes sensor.link_refused (binding), a resume whose
// drops_channel is below the D the node holds (row 5a, H-1 and H-4) writes
// run_regressed, and a tick under another sensor_id writes sensor_id; each
// record is denied with its code, at generation 1, count 1, and passes
// C8 0.13. Control: a node that closes and writes no record.
func TestLinkRefusedAuditLegs(t *testing.T) {
	withControl(t, "refusedNoWrite", &refusedNoWrite, func() error {
		e := newEnrolNode(t, nil)
		h := newHandLinkRefused(t, e)
		if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
			t.Fatalf("the enrolment: %+v", p)
		}
		en := e.enrolment(t)
		if r := h.serve(en, handHello(2, 5, handRun5, 1, 0, true)); r != netobs.CloseBinding {
			t.Fatalf("a hello at generation 2 closed %q, want binding", r)
		}
		hello := handHello(1, 5, handRun5, 1, 0, true)
		hello.DropsChannel = "5"
		if r := h.serve(en, hello); r != "" {
			t.Fatalf("run 5's hello closed %q", r)
		}
		resume := handHello(1, 5, handRun5, 1, 0, false)
		resume.DropsChannel = "3"
		if r := h.serve(en, resume); r != netobs.CloseRunRegressed {
			t.Fatalf("a resume with a falling drops_channel closed %q, want run-regressed", r)
		}
		again := handHello(1, 5, handRun5, 1, 0, false)
		again.DropsChannel = "5"
		c, acked := h.open(en, again)
		if !acked {
			t.Fatal("the resume was not accepted")
		}
		tk := &netobs.Tick{Schema: netobs.Identifier02, Type: netobs.TypeTick, SensorID: "9a1f0c3e-2b4d-4e6f-8a9b-0c1d2e3f4a5b", RunID: handRun5,
			SensorUTC: time.Now().UTC().Format(time.RFC3339Nano), NewestSeq: "0", SentSeq: "0", DropsChannel: "5", Lost: []netobs.Span{},
			BufferedRecords: "0", BufferedBytes: "0"}
		c.send(t, tk)
		if r := c.wait(); r != netobs.CloseTick {
			t.Fatalf("a tick under another sensor_id closed %q, want tick", r)
		}
		var got []string
		for _, rec := range e.recordsOf(t, audit.ActionSensorLinkRefused) {
			if rec.Outcome != audit.OutcomeDenied || rec.Sensor.Generation != "1" || rec.Sensor.Count != 1 {
				return fmt.Errorf("record %+v", rec)
			}
			got = append(got, rec.ReasonCode)
		}
		if fmt.Sprint(got) != fmt.Sprint([]string{audit.RefusedBinding, audit.RefusedRunRegressed, audit.RefusedSensorID}) {
			return fmt.Errorf("sensor.link_refused records %v, want binding, run_regressed, sensor_id", got)
		}
		return nil
	})
}

// TestSensorRevokeFastPath (section 1.3, the fast path; M-9's fast-path
// leg; D6's B1 and D3's N1 on #821): a pending node.sensor_revoke file in
// admin_dir naming the live sensor, read by the manager's own steps on the
// test clock, 15 s after the last read: within those 15 s the open
// connection is closed with enrolment and its read loop waited for (the
// link's count), sensor-revoke-pending is raised, a held gap is written
// open, and the node hands the sensor no enrolment. The collector's refusal
// lifts it, and so does the file going away. With admin_dir not readable
// the hold stands and admin-request-unread is raised; a file whose request
// has expired holds nothing. The dial it stops is
// TestSensorRevokeFastPathStopsDial's (PR 6b).
// Control: the file ignored. The interval at 15 minutes and a failed read
// that lifts the holds are source mutants (#821's body).
func TestSensorRevokeFastPath(t *testing.T) {
	withControl(t, "revokeFastIgnored", &revokeFastIgnored, func() error {
		nc, dir := enrolConfig(t, func(n *nodeconfigtest.Config) { n.AdminDir = n.TLSDir })
		if err := store.CreateDir(nc.TLSDir, ""); err != nil {
			t.Fatal(err)
		}
		lockTLS(t, nc)
		locked := *nc
		t.Cleanup(func() { locked.UnlockTLS() })
		// The test clock: the node's monotonic clock, moved on by the test.
		var off atomic.Int64
		base := time.Now()
		mono := func() time.Duration { return time.Since(base) + time.Duration(off.Load()) }
		e := &enrolNode{nc: nc, dir: dir, key: testLinkKey(t, nc.NodeID)}
		e.pin = e.key.Pin()
		st := NewStatus(filepath.Join(dir, "status.json"), nil, nil)
		r, err := Start(bg, parse(t, nc), RuntimeOptions{Status: st, Group: c5.GroupOptions{MaxEvents: 10, MaxWait: 5 * time.Millisecond},
			BusyTimeout: heldBusyTimeout, Mono: mono})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close() })
		waitSensor(t, r)
		e.r, e.st = r, st
		heldManager(r, func() { r.smgr.linkKey = e.key })
		sensorStep(t, r)
		sink := &linkHealth{}
		h := newHandLinkWith(t, e, withHealth(e, sink))
		if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
			t.Fatalf("the enrolment: %+v", p)
		}
		if _, acked := h.open(e.enrolment(t), handHello(1, 5, handRun5, 1, 0, true)); !acked {
			t.Fatal("the hello was not accepted")
		}
		// fast lets 15 s pass on the test clock and runs a manager step.
		fast := func() {
			off.Add(int64(15 * time.Second)) // section 1.3: within 15 s
			sensorStep(t, e.r)
		}
		handed := func() (ok bool) {
			heldManager(e.r, func() { _, ok = e.r.smgr.sstate.linkEnrolment(sensorID) })
			return ok
		}
		body := func(p *authz.AdminRequest, nonce string) {
			p.Nonce = nonce
			p.NodeSensorRevoke = &authz.NodeSensorRevokeBody{SensorID: sensorID, Generation: "1", SensorSPKI: testPin("a"), Reason: authz.SensorRevokeLost}
		}
		env := signAdmin(t, authz.KindNodeSensorRevoke, func(p *authz.AdminRequest) { body(p, p.Nonce) })
		writeAdminFile(t, e.nc, "admin-request-r1.json", authz.KindNodeSensorRevoke, env)
		fast()
		closes := h.l.ConnStats().Closes[netobs.CloseEnrolment]
		if closes != 1 || countAlarms(e.st, AlarmSensorRevokePending) != 1 || len(sink.gaps(sensorlink.CauseHeld, "open")) != 1 || handed() {
			return fmt.Errorf("a pending file, 15 s on: %d enrolment closes, %d %s, held gaps open %v, handed %v; want the close, the alarm, a held gap and nothing handed",
				closes, countAlarms(e.st, AlarmSensorRevokePending), AlarmSensorRevokePending, sink.gaps(sensorlink.CauseHeld, "open"), handed())
		}
		sum := sha256.Sum256(env.Payload)
		e.r.noteRevokeRefused(hex.EncodeToString(sum[:]))
		fast()
		if !handed() {
			return fmt.Errorf("the refusal did not lift the hold")
		}
		env2 := signAdmin(t, authz.KindNodeSensorRevoke, func(p *authz.AdminRequest) { body(p, "AAECAwQFBgcICQoLDA0OEA") })
		writeAdminFile(t, e.nc, "admin-request-r2.json", authz.KindNodeSensorRevoke, env2)
		fast()
		if handed() {
			return fmt.Errorf("a second pending file did not hold")
		}
		// admin_dir not readable: the hold stands (SL-R2; D3's N1).
		heldManager(e.r, func() { e.r.cfg.AdminDir = filepath.Join(dir, "admin-dir-gone") })
		fast()
		heldManager(e.r, func() { e.r.cfg.AdminDir = nc.AdminDir })
		if handed() || countAlarms(e.st, AlarmAdminRequestUnread) != 1 {
			return fmt.Errorf("admin_dir not readable: handed %v, %d %s; want the hold kept and the alarm", handed(), countAlarms(e.st, AlarmAdminRequestUnread), AlarmAdminRequestUnread)
		}
		removeAdminFile(t, e.nc, "admin-request-r2.json")
		fast()
		if !handed() {
			return fmt.Errorf("the file's removal did not lift the hold")
		}
		env3 := signAdmin(t, authz.KindNodeSensorRevoke, func(p *authz.AdminRequest) {
			body(p, "AAECAwQFBgcICQoLDA0OEQ")
			p.ExpiresAt = time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
		})
		writeAdminFile(t, e.nc, "admin-request-r3.json", authz.KindNodeSensorRevoke, env3)
		fast()
		if !handed() {
			return fmt.Errorf("an expired request held the sensor")
		}
		return nil
	})
}
