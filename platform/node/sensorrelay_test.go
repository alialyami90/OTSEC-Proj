package node

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/authz"
)

// P4-4-DE PR 2 (#809, D5's split 7242627907): the relay's records of a
// sensor kind. relayKinds lists neither kind (F-027's gate), so these call
// relayRecord directly, as relayOne would once PR 7 widens it. Desk only.

const (
	testSensorPin  = "sha256:c49c27897f7dbd010e27c45bdf400059ba1e4d231ccd6d7100e2d228902db804"
	testSensorPin2 = "sha256:d49c27897f7dbd010e27c45bdf400059ba1e4d231ccd6d7100e2d228902db805"
	testNodePin    = "sha256:aa93a3e7ada5ab510cf0f07cc3b20d1fef748c9935ffeca8a9e245047ed472cd"
)

// sensorRelayFile is the adminFile relayOne would read for a signed request
// of kind, with its claims as readAdminFile takes them.
func sensorRelayFile(t *testing.T, kind authz.RequestKind) (*adminFile, *authz.CollectorRequest) {
	t.Helper()
	env := signAdmin(t, kind, func(p *authz.AdminRequest) {
		switch kind {
		case authz.KindNodeSensorEnrol:
			p.NodeSensorEnrol = &authz.NodeSensorEnrolBody{SensorID: sensorID, Generation: "1", SensorSPKI: testSensorPin,
				SensorAddress: "192.0.2.50:8443", NodeSPKI: testNodePin, NodeAddress: "192.0.2.10", NotAfter: "2027-11-15T00:00:00Z", Reason: authz.SensorEnrolNew}
		case authz.KindNodeSensorRevoke:
			p.NodeSensorRevoke = &authz.NodeSensorRevokeBody{SensorID: sensorID, Generation: "1", SensorSPKI: testSensorPin, Reason: authz.SensorRevokeLost}
		}
	})
	b, err := json.Marshal(adminRequestFile{Schema: AdminRequestFileSchema, Kind: kind, Signed: env})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	f := &adminFile{name: "admin-request-test.json", sum: hex.EncodeToString(sum[:]), kind: kind, signed: env}
	f.id = adminRequestID(f.sum)
	if err := json.Unmarshal(env.Payload, &f.claims); err != nil {
		t.Fatal(err)
	}
	req := &authz.CollectorRequest{Contract: authz.ContractID, Kind: kind, RequestID: f.id, OnBehalfOf: f.claims.Principal, AdminSigned: env}
	return f, req
}

// sensorAcceptance is a collector's numbered acceptance of req, naming the
// test key set with both sensor kinds.
func sensorAcceptance(t *testing.T, f *adminFile, req *authz.CollectorRequest) authz.CollectorReply {
	t.Helper()
	keys := authz.AdminKeyEntries([]authz.AdminKey{{KeyID: authz.AdminKeyID(relayAdminPriv.Public().(ed25519.PublicKey)),
		PublicKey: relayAdminPriv.Public().(ed25519.PublicKey), Principal: relayAdmin.ID, Status: authz.KeyActive,
		Kinds: []authz.RequestKind{authz.KindNodeSensorEnrol, authz.KindNodeSensorRevoke}}})
	return authz.CollectorReply{Contract: authz.ContractID, RequestID: req.RequestID, CollectorSeq: 7, Status: authz.ReplyAccepted,
		Admin: &authz.AdminAccepted{AdminKeyID: req.AdminSigned.KeyID, Principal: req.OnBehalfOf, Nonce: f.claims.Nonce,
			PayloadSHA256: authz.AdminPayloadSHA256(req.AdminSigned), KeysDigest: authz.AdminKeysDigest(keys), Keys: keys}}
}

func sensorRefusal(req *authz.CollectorRequest) authz.CollectorReply {
	return authz.CollectorReply{Contract: authz.ContractID, RequestID: req.RequestID, CollectorSeq: 8, Status: authz.ReplyRefused,
		Refusal: &authz.Refusal{Code: authz.RefusePrincipal, Detail: "test"}}
}

// relayRecordOf is relayRecord's record decoded, or its error.
func relayRecordOf(s *Scheduler, f *adminFile, req *authz.CollectorRequest, o audit.Outcome, reply authz.CollectorReply) (*audit.Record, error) {
	st, err := s.relayRecord(f, req, o, reply)
	if err != nil {
		return nil, err
	}
	if _, err := audit.ValidatePending(st.Event); err != nil {
		return nil, err
	}
	var rec audit.Record
	return &rec, json.Unmarshal(st.Event, &rec)
}

// TestSensorKindRecordsStamped013 (D6's B1 on #809): every collector.request
// record of a sensor kind that carries claimed or verified, the info record
// and the accepted one, is stamped otsec.audit/0.13 and passes
// ValidatePending; the accepted one names the collector's key set. A record
// of any other kind keeps audit.ContractID. Control (in the test): the 0.11
// stamp, which ValidatePending refuses as new in 0.13 for each sensor kind.
func TestSensorKindRecordsStamped013(t *testing.T) {
	c, dir := schedConfig(t, nil)
	r, _, _ := start(t, c, dir)
	defer r.Close()
	s := newScheduler(t, r, newAdminCollector())
	check := func() error {
		for _, kind := range []authz.RequestKind{authz.KindNodeSensorEnrol, authz.KindNodeSensorRevoke} {
			f, req := sensorRelayFile(t, kind)
			for _, o := range []audit.Outcome{audit.OutcomeInfo, audit.OutcomeAllowed} {
				reply := authz.CollectorReply{}
				if o == audit.OutcomeAllowed {
					reply = sensorAcceptance(t, f, req)
				}
				rec, err := relayRecordOf(s, f, req, o, reply)
				switch {
				case err != nil:
					return fmt.Errorf("%s %s: %w", kind, o, err)
				case rec.Contract != auditSensorContract:
					return fmt.Errorf("%s %s stamped %s", kind, o, rec.Contract)
				case o == audit.OutcomeAllowed && (rec.Verified == nil || rec.Verified.KeysDigest == ""):
					return fmt.Errorf("%s accepted: verified %+v names no key set", kind, rec.Verified)
				}
			}
		}
		f, req := sensorRelayFile(t, authz.KindCredentialRevoke)
		rec, err := relayRecordOf(s, f, req, audit.OutcomeInfo, authz.CollectorReply{})
		if err != nil || rec.Contract != audit.ContractID {
			return fmt.Errorf("credential.revoke: %v, stamped %v", err, rec)
		}
		return nil
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	relayStamp011 = true
	defer func() { relayStamp011 = false }()
	if err := check(); err == nil || !strings.Contains(err.Error(), "0.13") {
		t.Fatalf("control (the 0.11 stamp): %v; want a refusal naming 0.13", err)
	}
}

// TestRelayRecordSensorFields (C8-6's writer, the unit leg; D6's N5 on
// #809): an accepted, verified request of a sensor kind carries
// Target.sensor_id and a sensor object with the verified body's generation
// and sensor_spki, and for a revocation its reason; the info and denied
// records carry neither. Control (in the test): the fields written on every
// record of a sensor kind, which ValidatePending refuses on the info and
// denied records.
func TestRelayRecordSensorFields(t *testing.T) {
	c, dir := schedConfig(t, nil)
	r, _, _ := start(t, c, dir)
	defer r.Close()
	s := newScheduler(t, r, newAdminCollector())
	check := func() error {
		for _, kind := range []authz.RequestKind{authz.KindNodeSensorEnrol, authz.KindNodeSensorRevoke} {
			f, req := sensorRelayFile(t, kind)
			acc, err := relayRecordOf(s, f, req, audit.OutcomeAllowed, sensorAcceptance(t, f, req))
			if err != nil {
				return fmt.Errorf("%s accepted: %w", kind, err)
			}
			want := audit.Sensor{Generation: "1", SensorSPKI: testSensorPin}
			if kind == authz.KindNodeSensorRevoke {
				want.Reason = string(authz.SensorRevokeLost)
			}
			if acc.Target == nil || acc.Target.SensorID != sensorID || acc.Sensor == nil || *acc.Sensor != want {
				return fmt.Errorf("%s accepted: target %+v, sensor %+v; want %+v", kind, acc.Target, acc.Sensor, want)
			}
			for o, reply := range map[audit.Outcome]authz.CollectorReply{audit.OutcomeInfo: {}, audit.OutcomeDenied: sensorRefusal(req)} {
				rec, err := relayRecordOf(s, f, req, o, reply)
				switch {
				case err != nil:
					return fmt.Errorf("%s %s: %w", kind, o, err)
				case rec.Target != nil || rec.Sensor != nil:
					return fmt.Errorf("%s %s carries target %+v, sensor %+v", kind, o, rec.Target, rec.Sensor)
				}
			}
		}
		return nil
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	relaySensorFieldsAll = true
	defer func() { relaySensorFieldsAll = false }()
	if err := check(); err == nil {
		t.Fatal("control (the fields on every record): passed")
	} else {
		t.Logf("control: %v", err)
	}
}
