package node

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/platform/sensorlink"
)

// The fix round on #830 at 0bf8d80e (P4-4-DE PR 6b): what stops a dial
// between two full steps, the re-arm's test of live, the dial's narrower
// conditions, and a pair another sensor_id's enrolment names. Unwired as
// sensordial_test.go is: the test sets slinks and sdials. The sensor's end
// is the loopback listener on 127.0.0.2. Desk only: no sensor and no
// device.

// TestSensorDecisionStopsDial (SL-R2, SL-12; D3's B1 on #830): with a
// dialled connection held, a revocation decided by the collector, or a
// rekey applied, clears the dialer's target before the connection closes,
// so when the connection ends the dialer makes no further dial before the
// next full step: one SYN in all. Control: a decision that leaves the
// target set until the next full step (decideKeepsTarget), which redials
// the revoked pin, or the rekey's old pin.
func TestSensorDecisionStopsDial(t *testing.T) {
	for _, c := range []struct {
		name   string
		decide func(e *enrolNode, d *dialLink) error
	}{
		{"revoke", func(e *enrolNode, d *dialLink) error {
			if p := e.revoke(revokeDec(41, "1", d.s.pin)); p.state != partDone {
				return fmt.Errorf("the revocation: %+v", p)
			}
			return nil
		}},
		{"rekey", func(e *enrolNode, d *dialLink) error {
			dec := enrolDecision(41, "2", testPin("the rekey's key"), authz.SensorEnrolRekey, e.pin)
			dec.Body.SensorAddress = d.s.addr().String()
			if p := e.decide(dec); p.state != partDone {
				return fmt.Errorf("the rekey: %+v", p)
			}
			return nil
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			withControl(t, "decideKeepsTarget", &decideKeepsTarget, func() error {
				e := newEnrolNode(t, nil)
				d := newDialLink(t, e, newDialEnd(t, false))
				served, release := d.hold()
				defer release()
				d.enrol()
				sensorStep(t, e.r)
				waitServed(t, served)
				if err := c.decide(e, d); err != nil {
					return err
				}
				return d.afterRelease(c.name, release)
			})
		})
	}
}

// TestSensorFailedStopsDial (section 1.9 item 9; D6's B3 on #830): with a
// dialled connection held, sensor-failed clears every target and cancels
// the dialers, so the dialer returns and makes no further dial: one SYN.
// The fault is failSensor, which both recovers in the manager (managerStep
// and finalStep) call, run under the manager's lock as they run it.
// Control: a sensor-failed that leaves the targets set and the dialers
// running (failKeepsDials), which redials once the connection ends.
func TestSensorFailedStopsDial(t *testing.T) {
	withControl(t, "failKeepsDials", &failKeepsDials, func() error {
		e := newEnrolNode(t, nil)
		d := newDialLink(t, e, newDialEnd(t, false))
		served, release := d.hold()
		defer release()
		d.enrol()
		sensorStep(t, e.r)
		waitServed(t, served)
		var done chan struct{}
		heldManager(e.r, func() {
			done = d.sd.done
			e.r.failSensor("node test: a panic in a step")
		})
		release()
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if n := d.s.n.Load(); n > 1 {
				return fmt.Errorf("after sensor-failed: %d SYNs, want 1", n)
			}
			select {
			case <-done:
				if n := d.s.n.Load(); n != 1 {
					return fmt.Errorf("after sensor-failed: %d SYNs, want 1", n)
				}
				return nil
			default:
			}
		}
		return errors.New("after sensor-failed: the dialer did not return")
	})
}

// TestSensorFastPathClearsTarget (section 1.3, the fast path; D6's N1 on
// #830): with a dialled connection held, the fast path alone, as a drive
// between full steps runs it, holds the sensor named by a pending
// revocation file and clears the dialer's target, so when the connection
// ends no further dial is made: one SYN. No full step runs, so the dial
// step's held check (TestSensorRevokeFastPathStopsDial) plays no part.
// Control: a fast path that leaves the target set (fastPathKeepsTarget).
func TestSensorFastPathClearsTarget(t *testing.T) {
	withControl(t, "fastPathKeepsTarget", &fastPathKeepsTarget, func() error {
		e, off := newEnrolNodeAdmin(t)
		d := newDialLink(t, e, newDialEnd(t, false))
		served, release := d.hold()
		defer release()
		d.enrol()
		sensorStep(t, e.r)
		waitServed(t, served)
		env := signAdmin(t, authz.KindNodeSensorRevoke, func(p *authz.AdminRequest) {
			p.NodeSensorRevoke = &authz.NodeSensorRevokeBody{SensorID: sensorID, Generation: "1", SensorSPKI: d.s.pin, Reason: authz.SensorRevokeLost}
		})
		writeAdminFile(t, e.nc, "admin-request-r1.json", authz.KindNodeSensorRevoke, env)
		off.Add(int64(RevokeFastPathEvery))
		heldManager(e.r, func() { e.r.stepRevokeFastPath(bg) })
		if n := countAlarms(e.st, AlarmSensorRevokePending); n != 1 {
			return fmt.Errorf("%d %s alarms, want 1", n, AlarmSensorRevokePending)
		}
		return d.afterRelease("the fast path", release)
	})
}

// TestSensorRearmNotLive (SL-30 condition 2; D3's N3 on #830): a re-arm
// request naming the address and pin of an enrolment that a pending
// revocation file holds grants nothing: the request is not spent, its file
// is left in place, no sensor.redial-granted is written, and no dial
// follows. Control: an enrolment taken as live on its state alone
// (rearmStateOnly), which spends the request and writes the record.
func TestSensorRearmNotLive(t *testing.T) {
	withControl(t, "rearmStateOnly", &rearmStateOnly, func() error {
		e, off := newEnrolNodeAdmin(t)
		s := newDialEnd(t, true)
		d := newDialLink(t, e, s)
		d.enrol()
		sensorStep(t, e.r)
		for deadline := time.Now().Add(20 * time.Second); !d.sd.limit.Load() || s.n.Load() != 3; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				return fmt.Errorf("the limit did not stand at 3 SYNs (%d)", s.n.Load())
			}
		}
		env := signAdmin(t, authz.KindNodeSensorRevoke, func(p *authz.AdminRequest) {
			p.NodeSensorRevoke = &authz.NodeSensorRevokeBody{SensorID: sensorID, Generation: "1", SensorSPKI: s.pin, Reason: authz.SensorRevokeLost}
		})
		writeAdminFile(t, e.nc, "admin-request-r1.json", authz.KindNodeSensorRevoke, env)
		b := fmt.Appendf(nil, `{"schema":%q,"address":%q,"pin":%q,"at":%q,"by":"test-admin"}`,
			RedialRequestSchema, s.addr().Addr().String(), s.pin, time.Now().UTC().Format(time.RFC3339Nano))
		writeAdminBytes(t, e.nc, "sensor-redial-1.json", b)
		off.Add(int64(RevokeFastPathEvery))
		sensorStep(t, e.r)
		if n := countAlarms(e.st, AlarmSensorRevokePending); n != 1 {
			return fmt.Errorf("%d %s alarms, want 1", n, AlarmSensorRevokePending)
		}
		if _, err := os.Stat(filepath.Join(e.nc.AdminDir, "sensor-redial-1.json")); err != nil {
			return fmt.Errorf("the request for a held enrolment was taken: %v", err)
		}
		d.sink.mu.Lock()
		granted := 0
		for _, ev := range d.sink.ev {
			if ev["type"] == sensorlink.EventRedialGranted {
				granted++
			}
		}
		d.sink.mu.Unlock()
		if granted != 0 {
			return fmt.Errorf("%d sensor.redial-granted records for a held enrolment", granted)
		}
		if n := s.n.Load(); n != 3 {
			return fmt.Errorf("%d SYNs, want 3", n)
		}
		return nil
	})
}

// TestSensorDialEnrolmentNotLive (section 1.1, "When it dials"; D6's N2 on
// #830): an enrolment whose state is not live, with its pin not revoked
// (fork-held), is not dialled. Control: the state not read
// (dialStateUnchecked). An enrolment whose pin is revoked while its entry
// reads live is not dialled. Control: the revoked pins not read
// (dialRevokedUnchecked). Each state is set in the manager's state, since
// a revocation the node decides sets both at once (sensorState.revoke).
func TestSensorDialEnrolmentNotLive(t *testing.T) {
	run := func(set func(st *sensorState)) func() error {
		return func() error {
			e := newEnrolNode(t, nil)
			d := newDialLink(t, e, newDialEnd(t, false))
			d.enrol()
			heldManager(e.r, func() { set(e.r.smgr.sstate) })
			return d.noDial("an enrolment that is not live")
		}
	}
	withControl(t, "dialStateUnchecked", &dialStateUnchecked, run(func(st *sensorState) {
		st.file.Sensors[sensorID].State = sensorForkHeld
	}))
	withControl(t, "dialRevokedUnchecked", &dialRevokedUnchecked, run(func(st *sensorState) {
		st.file.RevokedPins = append(st.file.RevokedPins, st.file.Sensors[sensorID].SensorSPKI)
	}))
}

// otherSensorID is a second sensor_id, for a pair two enrolments name.
const otherSensorID = "5d2e8f14-7c3b-4a9e-b1d6-2f8a9c0e4b7d"

// TestSensorPairNamedElsewhere (SL-30, "the count is the pair's"; D3's N1
// on #830): sensor A's pair spends its three dials; sensorrun.json is
// deleted and the node restarted; then a new for a second sensor_id names
// A's address and pin. A's enrolment in sensors.json names the pair, so the
// new does not list it again: it reads as spent, the second sensor's
// dialer is refused by the limit, and the sensor's end sees no SYN.
// Control: the pair listed at no dial whatever another enrolment names
// (enrolPairAlwaysCreated), which dials three more.
func TestSensorPairNamedElsewhere(t *testing.T) {
	withControl(t, "enrolPairAlwaysCreated", &enrolPairAlwaysCreated, func() error {
		e := newEnrolNode(t, nil)
		s := newDialEnd(t, true)
		a := newDialLink(t, e, s)
		a.enrol()
		sensorStep(t, e.r)
		for deadline := time.Now().Add(20 * time.Second); !a.sd.limit.Load() || s.n.Load() != 3; time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				return fmt.Errorf("the limit did not stand at 3 SYNs (%d)", s.n.Load())
			}
		}
		if err := os.Remove(a.path); err != nil {
			t.Fatal(err)
		}
		e.restart(t)
		a.make()
		b := &dialLink{t: t, e: e, s: s, cs: &memCursor{}, pins: &memPinStore{m: map[uint64]string{}}, sink: &linkHealth{},
			id: otherSensorID, shared: a}
		b.make()
		b.enrol()
		sensorStep(t, e.r)
		for deadline := time.Now().Add(20 * time.Second); !b.sd.limit.Load(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				return fmt.Errorf("the second sensor's dialer was not refused by the limit (%d SYNs)", s.n.Load())
			}
		}
		if n := s.n.Load(); n != 3 {
			return fmt.Errorf("after the second sensor_id's new: %d SYNs, want the first 3", n)
		}
		if _, listed, _ := b.file.Dials(s.addr(), s.pin); listed {
			return errors.New("the pair is listed again after the file's loss")
		}
		return nil
	})
}
