package collector

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"otsec.local/otsec/contracts/authz"
)

// The collector's part of C7 0.11's two sensor kinds (C7-5, brief P4-4-DE
// PR 5): a verified request of either kind is accepted and numbered as
// every admin kind is, its acceptance carries no sensor field, and the
// collector's state changes only by the spent nonce and the kept decision.
// The checks before the decision refuse as for every kind, and no refusal
// names a target. Nothing the collector links reaches the sensor link.
// Every key is a test key (D2-5), and nothing is dialled.

var sensorKinds = []authz.RequestKind{authz.KindNodeSensorEnrol, authz.KindNodeSensorRevoke}

// The body's values: none of them is the collector's to know.
const (
	testSensorID   = "5a3c2e10-7b4d-4c8e-9f1a-2b3c4d5e6f70"
	testSensorPin  = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	testNodePin    = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
	testSensorAddr = "192.0.2.10:8443"
	testNodeAddr   = "192.0.2.1"
	testNotAfter   = "2027-10-26T00:00:00Z"
)

// sensorTargets are the body values no reply, alarm or acceptance may hold.
var sensorTargets = []string{testSensorID, testSensorPin, testNodePin, testSensorAddr, testNodeAddr, testNotAfter}

// sensorPayload is a valid payload of kind for this fixture's collector.
func (f *pipeFixture) sensorPayload(t *testing.T, kind authz.RequestKind) (*authz.CollectorRequest, authz.AdminRequest) {
	t.Helper()
	req := &authz.CollectorRequest{Contract: authz.ContractID, Kind: kind, RequestID: "req-" + string(kind),
		OnBehalfOf: pipeAdmin, PolicyVersion: policyVersion}
	p := f.adminPayload(t, req)
	switch kind {
	case authz.KindNodeSensorEnrol:
		p.NodeSensorEnrol = &authz.NodeSensorEnrolBody{SensorID: testSensorID, Generation: "1", SensorSPKI: testSensorPin,
			SensorAddress: testSensorAddr, NodeSPKI: testNodePin, NodeAddress: testNodeAddr, NotAfter: testNotAfter,
			Reason: authz.SensorEnrolNew}
	case authz.KindNodeSensorRevoke:
		p.NodeSensorRevoke = &authz.NodeSensorRevokeBody{SensorID: testSensorID, Generation: "1", SensorSPKI: testSensorPin,
			Reason: authz.SensorRevokeCompromised}
	default:
		t.Fatalf("%s is not a sensor kind", kind)
	}
	return req, p
}

func (f *pipeFixture) sensorRequest(t *testing.T, kind authz.RequestKind) *authz.CollectorRequest {
	t.Helper()
	req, p := f.sensorPayload(t, kind)
	return f.signPayload(t, req, p)
}

// noTarget fails if s holds any of the body's values.
func noTarget(t *testing.T, what, s string) {
	t.Helper()
	for _, v := range sensorTargets {
		if strings.Contains(s, v) {
			t.Errorf("%s holds the body's %q: %s", what, v, s)
		}
	}
}

// TestSensorKindsAccepted: a verified request of each kind, by a key whose
// list names both, is accepted and numbered, starts no work, spends its
// nonce, and gets the repeat answer for its exact bytes. Control: main's
// collector, whose decideAdmin had no case for the kinds and refused them.
func TestSensorKindsAccepted(t *testing.T) {
	for _, kind := range sensorKinds {
		t.Run(string(kind), func(t *testing.T) {
			f := newPipeline(t, withAdminKinds(sensorKinds...))
			ctx := context.Background()
			req := f.sensorRequest(t, kind)
			var p authz.AdminRequest
			if err := json.Unmarshal(req.AdminSigned.Payload, &p); err != nil {
				t.Fatal(err)
			}
			before := f.reopenState(t).doc.CollectorSeq
			reply, work := f.pipe.Handle(ctx, req)
			switch {
			case !reply.Accepted() || work != nil:
				t.Fatalf("reply %+v (refusal %+v), work %v", reply, reply.Refusal, work != nil)
			case reply.CollectorSeq != before+1:
				t.Fatalf("collector_seq %d, want %d", reply.CollectorSeq, before+1)
			case !f.nonceSpent(t, p.Nonce):
				t.Fatal("the nonce is not spent")
			case f.runner.count() != 0:
				t.Fatal("the runner ran")
			}
			a, err := reply.AdminAcceptance(req)
			if err != nil || a.Principal != pipeAdmin || a.Nonce != p.Nonce || a.KeysDigest == "" {
				t.Fatalf("acceptance %+v: %v", a, err)
			}
			again, work := f.pipe.Handle(ctx, req)
			if !again.Accepted() || work != nil || again.RepeatOf != reply.CollectorSeq || again.CollectorSeq <= reply.CollectorSeq {
				t.Fatalf("resend %+v", again)
			}
			b, err := json.Marshal(reply)
			if err != nil {
				t.Fatal(err)
			}
			var back authz.CollectorReply
			if err := json.Unmarshal(b, &back); err != nil || back.Validate() != nil {
				t.Fatalf("round trip: %v %v", err, back.Validate())
			}
		})
	}
}

// adminAcceptedFields is the admin object's JSON fields as C7 0.10 left
// them. C7-5 adds none for the sensor kinds.
var adminAcceptedFields = []string{"admin_key_id", "principal", "nonce", "payload_sha256", "keys_digest", "keys"}

// stringsIn lists every string value reachable from v.
func stringsIn(v reflect.Value) []string {
	switch v.Kind() {
	case reflect.String:
		return []string{v.String()}
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return nil
		}
		return stringsIn(v.Elem())
	case reflect.Struct:
		var out []string
		for i := range v.NumField() {
			out = append(out, stringsIn(v.Field(i))...)
		}
		return out
	case reflect.Slice, reflect.Array:
		var out []string
		for i := range v.Len() {
			out = append(out, stringsIn(v.Index(i))...)
		}
		return out
	case reflect.Map:
		var out []string
		for _, k := range v.MapKeys() {
			out = append(out, stringsIn(k)...)
			out = append(out, stringsIn(v.MapIndex(k))...)
		}
		return out
	}
	return nil
}

// TestSensorAcceptanceNoSensorField: the accepted reply's admin object has
// only the fields every admin kind's has, and no value reachable from it,
// nor the reply on the wire, holds a value of the body. Control: a
// collector that copies a body field into admin.
func TestSensorAcceptanceNoSensorField(t *testing.T) {
	typ := reflect.TypeFor[authz.AdminAccepted]()
	var names []string
	for i := range typ.NumField() {
		names = append(names, strings.Split(typ.Field(i).Tag.Get("json"), ",")[0])
	}
	if !slices.Equal(names, adminAcceptedFields) {
		t.Fatalf("admin's fields are %v, want %v: a new field must be read against C7-5", names, adminAcceptedFields)
	}
	for _, kind := range sensorKinds {
		t.Run(string(kind), func(t *testing.T) {
			f := newPipeline(t, withAdminKinds(sensorKinds...))
			reply, _ := f.pipe.Handle(context.Background(), f.sensorRequest(t, kind))
			if !reply.Accepted() || reply.Admin == nil {
				t.Fatalf("reply %+v (refusal %+v)", reply, reply.Refusal)
			}
			for _, s := range stringsIn(reflect.ValueOf(reply.Admin)) {
				noTarget(t, "the admin object", s)
			}
			b, err := json.Marshal(reply)
			if err != nil {
				t.Fatal(err)
			}
			noTarget(t, "the reply", string(b))
		})
	}
}

// dirFiles is each file in dir with its bytes, but the state file's.
func dirFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, e := range ents {
		if e.Name() == "state.json" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = b
	}
	return out
}

// TestSensorKindsStateNonceOnly: an accepted request of each kind changes
// the collector's state only by its number, its spent nonce, the decision
// kept for the repeat answer and the admin clock, and changes no other file
// in the collector's folder. Control: a collector that keeps something of
// the body in its state.
func TestSensorKindsStateNonceOnly(t *testing.T) {
	for _, kind := range sensorKinds {
		t.Run(string(kind), func(t *testing.T) {
			f := newPipeline(t, withAdminKinds(sensorKinds...))
			dir := filepath.Dir(f.state.path)
			req := f.sensorRequest(t, kind)
			var p authz.AdminRequest
			if err := json.Unmarshal(req.AdminSigned.Payload, &p); err != nil {
				t.Fatal(err)
			}
			was, files := f.reopenState(t).doc, dirFiles(t, dir)
			if reply, _ := f.pipe.Handle(context.Background(), req); !reply.Accepted() {
				t.Fatalf("reply %+v (refusal %+v)", reply, reply.Refusal)
			}
			now := f.reopenState(t).doc
			if now.CollectorSeq != was.CollectorSeq+1 {
				t.Errorf("collector_seq %d, want %d", now.CollectorSeq, was.CollectorSeq+1)
			}
			for n := range now.AdminNonces {
				if _, ok := was.AdminNonces[n]; !ok && n != p.Nonce {
					t.Errorf("a nonce not the request's was kept: %q", n)
				}
			}
			if _, ok := now.AdminNonces[p.Nonce]; !ok || len(now.AdminNonces) != len(was.AdminNonces)+1 {
				t.Errorf("nonces %v, want the earlier ones and %q", now.AdminNonces, p.Nonce)
			}
			if _, ok := now.AdminDecisions[p.Nonce]; !ok || len(now.AdminDecisions) != len(was.AdminDecisions)+1 {
				t.Errorf("decisions %v, want the earlier ones and %q's", now.AdminDecisions, p.Nonce)
			}
			// Everything else is as it was.
			rest := func(d stateDoc) stateDoc {
				d.CollectorSeq, d.AdminNonces, d.AdminDecisions, d.AdminClockUTC = 0, nil, nil, ""
				return d
			}
			if !reflect.DeepEqual(rest(now), rest(was)) {
				t.Errorf("the state changed beyond the nonce and the decision:\nwas %+v\nnow %+v", rest(was), rest(now))
			}
			b, err := json.Marshal(now)
			if err != nil {
				t.Fatal(err)
			}
			noTarget(t, "the state", string(b))
			after := dirFiles(t, dir)
			if len(after) != len(files) {
				t.Errorf("the folder's files changed: %d, want %d", len(after), len(files))
			}
			for name, b := range files {
				if !bytes.Equal(after[name], b) {
					t.Errorf("%s changed", name)
				}
			}
		})
	}
}

// TestSensorKindsRefusedFirst: each check every admin kind passes first
// refuses a request of each sensor kind with the fixed refusal, numbered,
// and neither the reply nor the alarm names a target. A key without the
// kind is refused at authority with its nonce unspent: a key with no list
// (DefaultAdminKinds) and one allowed only node.network_baseline_ack.
// Controls: the kinds added to DefaultAdminKinds pass the first authority
// leg; a refusal that carries the payload names a target.
func TestSensorKindsRefusedFirst(t *testing.T) {
	both := withAdminKinds(sensorKinds...)
	otherPriv := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	type tc struct {
		check authz.AdminCheck
		opt   pipeOption
		req   func(t *testing.T, f *pipeFixture, kind authz.RequestKind) *authz.CollectorRequest
	}
	plain := func(t *testing.T, f *pipeFixture, kind authz.RequestKind) *authz.CollectorRequest {
		return f.sensorRequest(t, kind)
	}
	with := func(m func(*authz.AdminRequest)) func(t *testing.T, f *pipeFixture, kind authz.RequestKind) *authz.CollectorRequest {
		return func(t *testing.T, f *pipeFixture, kind authz.RequestKind) *authz.CollectorRequest {
			req, p := f.sensorPayload(t, kind)
			m(&p)
			return f.signPayload(t, req, p)
		}
	}
	cases := map[string]tc{
		"wrong signature": {authz.AdminCheckSignature, both, func(t *testing.T, f *pipeFixture, kind authz.RequestKind) *authz.CollectorRequest {
			req := f.sensorRequest(t, kind)
			req.AdminSigned.Signature = ed25519.Sign(otherPriv, authz.AdminSigningInput(req.Kind, req.AdminSigned.Payload))
			return req
		}},
		"key with no list":                 {authz.AdminCheckAuthority, nil, plain},
		"key allowed only the network ack": {authz.AdminCheckAuthority, withAdminKinds(authz.KindNodeNetworkBaselineAck), plain},
		"spent nonce": {authz.AdminCheckReplay, both, func(t *testing.T, f *pipeFixture, kind authz.RequestKind) *authz.CollectorRequest {
			first, p := f.sensorPayload(t, kind)
			if reply, _ := f.pipe.Handle(context.Background(), f.signPayload(t, first, p)); !reply.Accepted() {
				t.Fatalf("first: %+v (refusal %+v)", reply, reply.Refusal)
			}
			// The same nonce under other signed bytes.
			if p.NodeSensorEnrol != nil {
				p.NodeSensorEnrol.Generation = "2"
				p.NodeSensorEnrol.Reason = authz.SensorEnrolRekey
			} else {
				p.NodeSensorRevoke.Generation = "2"
			}
			return f.signPayload(t, first, p)
		}},
		"expired window":  {authz.AdminCheckWindow, both, with(func(p *authz.AdminRequest) { p.ExpiresAt = p.IssuedAt })},
		"another node":    {authz.AdminCheckBinding, both, with(func(p *authz.AdminRequest) { p.NodeID = "site-a-node2" })},
		"old install key": {authz.AdminCheckBinding, both, with(func(p *authz.AdminRequest) { p.InstallKeyID = "install-0000000000000000" })},
	}
	for name, c := range cases {
		for _, kind := range sensorKinds {
			t.Run(name+"/"+string(kind), func(t *testing.T) {
				var opts []pipeOption
				if c.opt != nil {
					opts = append(opts, c.opt)
				}
				f := newPipeline(t, opts...)
				req := c.req(t, f, kind)
				var p authz.AdminRequest
				if err := json.Unmarshal(req.AdminSigned.Payload, &p); err != nil {
					t.Fatal(err)
				}
				spent := f.nonceSpent(t, p.Nonce)
				n := len(f.alarmList())
				reply, work := f.pipe.Handle(context.Background(), req)
				if work != nil {
					t.Fatal("work for a refused request")
				}
				wantAdminRefusal(t, name, reply, c.check)
				if reply.CollectorSeq == 0 {
					t.Error("the refusal is not numbered")
				}
				if c.check == authz.AdminCheckAuthority && !spent && f.nonceSpent(t, p.Nonce) {
					t.Error("a key without the kind spent the nonce")
				}
				b, err := json.Marshal(reply)
				if err != nil {
					t.Fatal(err)
				}
				noTarget(t, "the refusal", string(b))
				for _, a := range f.alarmList()[n:] {
					noTarget(t, "the alarm", a.Error())
				}
			})
		}
	}
}

// TestCollectorNoSensorlinkImport: neither the collector's package nor its
// binary links platform/sensorlink, so the collector can hold no link key
// and open no sensor connection through it (C7-5). Control, in the test:
// the node's package, which does link it, is seen to.
func TestCollectorNoSensorlinkImport(t *testing.T) {
	const link = "otsec.local/otsec/platform/sensorlink"
	gobin := filepath.Join(os.Getenv("GOROOT"), "bin", "go")
	if _, err := os.Stat(gobin); err != nil {
		if gobin, err = exec.LookPath("go"); err != nil {
			// Every runner of this package builds it with the go tool, so
			// a missing tool is a broken rig, and a skip would count for
			// nothing.
			t.Fatal("no go tool to list dependencies")
		}
	}
	deps := func(pkg string) []string {
		t.Helper()
		out, err := exec.Command(gobin, "list", "-deps", pkg).Output()
		if err != nil {
			t.Fatalf("go list %s: %v", pkg, err)
		}
		return strings.Fields(string(out))
	}
	if !slices.Contains(deps("otsec.local/otsec/platform/node"), link) {
		t.Fatalf("control: platform/node is not seen to link %s", link)
	}
	for _, pkg := range []string{"otsec.local/otsec/modules/security/collector", "otsec.local/otsec/cmd/otsec-collector"} {
		if slices.Contains(deps(pkg), link) {
			t.Errorf("%s links %s", pkg, link)
		}
	}
}
