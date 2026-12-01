package security

// C7 0.11's two sensor kinds, node.sensor_enrol and node.sensor_revoke.
// The collector's part is C7-5 (docs/phase4/D3-sensor-link.md; brief
// P4-4-DE PR 5, D1's ruling 7242591601 on #809): a verified request of
// either kind is accepted and numbered as every admin kind is, its
// acceptance is the reply's admin object with no sensor field, the
// collector keeps nothing about the sensor and opens no connection to it,
// and a key whose list lacks the kind is refused at the key check. No node
// relays either kind yet (D4-103 ruling 2.3), so no product path reaches
// the collector's case. The collector legs run against the collector's own
// Server and Pipeline on a 127.0.0.1 listener, reached through the node's
// own collector client; the node leg runs the node's scheduler over an
// admin_dir that holds a signed request file of each kind. Ground truth is
// C7-5's text and the brief's, not the code. Every key is a test key
// (D2-5), and no address but loopback is dialled. Evidence class:
// simulated.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/modules/security/collector"
	"otsec.local/otsec/modules/security/collectorclient"
	"otsec.local/otsec/platform/node"
	"otsec.local/otsec/platform/node/nodeconfigtest"
	"otsec.local/otsec/platform/store"
)

const d6KindsSensor = "5a3c2e10-7b4d-4c8e-9f1a-2b3c4d5e6f70"

var d6SensorKinds = []authz.RequestKind{authz.KindNodeSensorEnrol, authz.KindNodeSensorRevoke}

func d6KindsPin(s string) string {
	sum := sha256.Sum256([]byte("d6 sensor kinds " + s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// d6SeenHandler is the collector's pipeline, with a record of the kind of
// every request that reached it and of how long the pipeline took to
// decide it (P4-D6-EOF1).
type d6SeenHandler struct {
	collector.Handler
	mu    sync.Mutex
	kinds []authz.RequestKind
	took  []string
}

func (h *d6SeenHandler) Handle(ctx context.Context, req *authz.CollectorRequest) (authz.CollectorReply, collector.Work) {
	h.mu.Lock()
	h.kinds = append(h.kinds, req.Kind)
	h.mu.Unlock()
	start := time.Now()
	reply, work := h.Handler.Handle(ctx, req)
	h.mu.Lock()
	h.took = append(h.took, fmt.Sprintf("%s in %s", req.Kind, time.Since(start).Round(time.Millisecond)))
	h.mu.Unlock()
	return reply, work
}

func (h *d6SeenHandler) seen(k authz.RequestKind) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Contains(h.kinds, k)
}

// decided lists each request the pipeline has decided, with the time it took.
func (h *d6SeenHandler) decided() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return strings.Join(h.took, ", ")
}

// d6TestLog writes the collector server's log to the test's own log, where
// the server says why it closed a connection without a reply (P4-D6-EOF1).
type d6TestLog struct{ t *testing.T }

func (l d6TestLog) Write(p []byte) (int, error) {
	l.t.Log(strings.TrimSuffix(string(p), "\n"))
	return len(p), nil
}

// d6KindsCollector is the repeat rig's collector, its administrator key
// allowed kinds (none given: no list, so DefaultAdminKinds), served on a
// 127.0.0.1 listener, and the node's client for it.
func d6KindsCollector(t *testing.T, kinds ...authz.RequestKind) (*rptRig, *d6SeenHandler, *collectorclient.Client) {
	t.Helper()
	r := newRptRig(t)
	key := rptKey(authz.KeyActive)
	key.Kinds = kinds
	r.restart(t, key)
	h := &d6SeenHandler{Handler: r.pipe}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &collector.Server{Handler: h, Log: slog.New(slog.NewTextHandler(d6TestLog{t}, nil))}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	addr := ln.Addr().String()
	return r, h, collectorclient.NewWithDialer(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	})
}

// d6KindsPayload is what the administrator signs for kind: a valid body,
// bound to the rig's node and install key, ten minutes to live.
func d6KindsPayload(t *testing.T, r *rptRig, kind authz.RequestKind) authz.AdminRequest {
	t.Helper()
	now := r.clock.now()
	p := authz.AdminRequest{
		Format: authz.AdminRequestFormat, Kind: kind, Principal: rptAdmin,
		AdminKeyID: rptKey(authz.KeyActive).KeyID, NodeID: string(r.asset.Asset.NodeID), InstallKeyID: r.creds.InstallKey().KeyID,
		Nonce: a6NewNonce(t), IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
	}
	switch kind {
	case authz.KindNodeSensorEnrol:
		p.NodeSensorEnrol = &authz.NodeSensorEnrolBody{SensorID: d6KindsSensor, Generation: "1", SensorSPKI: d6KindsPin("sensor key"),
			SensorAddress: "192.0.2.10:8443", NodeSPKI: d6KindsPin("node link key"), NodeAddress: "192.0.2.1",
			NotAfter: "2027-10-26T00:00:00Z", Reason: authz.SensorEnrolNew}
	case authz.KindNodeSensorRevoke:
		p.NodeSensorRevoke = &authz.NodeSensorRevokeBody{SensorID: d6KindsSensor, Generation: "1",
			SensorSPKI: d6KindsPin("sensor key"), Reason: authz.SensorRevokeCompromised}
	case authz.KindNodeNetworkBaselineAck:
		p.NodeNetworkBaselineAck = &authz.NodeNetworkBaselineAckBody{SensorID: d6KindsSensor,
			DraftDigest: d6KindsPin("draft"), BaselineDigest: d6KindsPin("baseline")}
	default:
		return r.payload(t, kind)
	}
	return p
}

func d6KindsSigned(t *testing.T, r *rptRig, kind authz.RequestKind) *authz.AdminSigned {
	t.Helper()
	return d6KindsSign(t, d6KindsPayload(t, r, kind))
}

func d6KindsSign(t *testing.T, p authz.AdminRequest) *authz.AdminSigned {
	t.Helper()
	env, err := authz.SignAdminRequest(rptPriv, p)
	if err != nil {
		t.Fatalf("sign %s: %v", p.Kind, err)
	}
	return env
}

// d6KindsSend sends env as a request of kind through the node's client.
func d6KindsSend(t *testing.T, client *collectorclient.Client, h *d6SeenHandler, kind authz.RequestKind, env *authz.AdminSigned) (*authz.CollectorRequest, authz.CollectorReply) {
	t.Helper()
	req := rptRequest(kind, env, authz.ContractID, "d6-kinds-"+string(kind))
	resp, err := client.Do(context.Background(), req)
	t.Logf("decided so far: %s", h.decided())
	if err != nil {
		t.Fatalf("%s: %v", kind, err)
	}
	return req, resp.Reply
}

// d6KindsTargets are the sensor bodies' values (d6KindsPayload): what the
// sensor is, where it and the node are, their keys and the enrolment's end.
// C7-5: no refusal names them, no acceptance carries them, and the
// collector keeps none of them.
var d6KindsTargets = []string{d6KindsSensor, d6KindsPin("sensor key"), d6KindsPin("node link key"),
	"192.0.2.10:8443", "192.0.2.1", "2027-10-26T00:00:00Z"}

func d6KindsNoTarget(t *testing.T, what, s string) {
	t.Helper()
	for _, v := range d6KindsTargets {
		if strings.Contains(s, v) {
			t.Errorf("%s holds the body's %q", what, v)
		}
	}
}

// d6KindsAdmin is the reply's admin object as it goes on the wire.
func d6KindsAdmin(t *testing.T, reply authz.CollectorReply) map[string]json.RawMessage {
	t.Helper()
	b, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Admin map[string]json.RawMessage `json:"admin"`
	}
	if err := json.Unmarshal(b, &wire); err != nil {
		t.Fatal(err)
	}
	return wire.Admin
}

// d6KindsSpent reports whether the collector's state holds nonce as spent.
func d6KindsSpent(t *testing.T, r *rptRig, nonce string) bool {
	t.Helper()
	var spent map[string]string
	if raw, ok := r.stateDoc(t)["admin_nonces"]; ok {
		if err := json.Unmarshal(raw, &spent); err != nil {
			t.Fatal(err)
		}
	}
	_, ok := spent[nonce]
	return ok
}

// C7-5: a verified request of each sensor kind, by a key whose list names
// it, is accepted and numbered as every admin kind is, with no refusal; its
// nonce is spent, so the collector's checks ran. The acceptance is the
// reply's admin object: it names the request's signed bytes, it has the
// fields every admin kind's has, and neither it nor the reply holds a value
// of the body. Afterwards no file in the collector's folder holds a value
// of the body, nor the signed payload. Controls: node.network_baseline_ack,
// signed by the same key and sent the same way, is accepted and gives the
// admin object's fields; main's collector, which refused both kinds, and a
// collector that copies a body field into admin each fail this test.
func TestD6SensorKindsAcceptedByCollector(t *testing.T) {
	r, h, client := d6KindsCollector(t, authz.KindNodeSensorEnrol, authz.KindNodeSensorRevoke, authz.KindNodeNetworkBaselineAck)
	admins := map[authz.RequestKind]map[string]json.RawMessage{}
	var payloads [][]byte
	for _, kind := range d6SensorKinds {
		p := d6KindsPayload(t, r, kind)
		env := d6KindsSign(t, p)
		payloads = append(payloads, env.Payload)
		before := r.state.LastSeq()
		req, reply := d6KindsSend(t, client, h, kind, env)
		if !h.seen(kind) {
			t.Errorf("%s did not reach the pipeline", kind)
		}
		if !reply.Accepted() || reply.Refusal != nil {
			t.Errorf("%s: %+v (refusal %+v), want accepted", kind, reply, reply.Refusal)
			continue
		}
		if reply.CollectorSeq != before+1 || reply.RepeatOf != 0 {
			t.Errorf("%s: collector_seq %d, repeat_of %d, want %d and none", kind, reply.CollectorSeq, reply.RepeatOf, before+1)
		}
		if _, err := reply.AdminAcceptance(req); err != nil {
			t.Errorf("%s: the acceptance does not name the request: %v", kind, err)
		}
		if !d6KindsSpent(t, r, p.Nonce) {
			t.Errorf("%s: the nonce is not spent", kind)
		}
		b, err := json.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		d6KindsNoTarget(t, string(kind)+"'s reply", string(b))
		admins[kind] = d6KindsAdmin(t, reply)
	}

	err := filepath.WalkDir(r.dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		d6KindsNoTarget(t, "the collector's "+d.Name(), string(b))
		for _, p := range payloads {
			if bytes.Contains(b, p) || bytes.Contains(b, []byte(base64.StdEncoding.EncodeToString(p))) {
				t.Errorf("the collector's %s holds a signed sensor payload", d.Name())
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	ctlReq, ctl := d6KindsSend(t, client, h, authz.KindNodeNetworkBaselineAck, d6KindsSigned(t, r, authz.KindNodeNetworkBaselineAck))
	if _, err := ctl.AdminAcceptance(ctlReq); err != nil {
		t.Fatalf("control: node.network_baseline_ack: %v (refusal %+v)", err, ctl.Refusal)
	}
	want := slices.Sorted(maps.Keys(d6KindsAdmin(t, ctl)))
	for kind, admin := range admins {
		if got := slices.Sorted(maps.Keys(admin)); !slices.Equal(got, want) {
			t.Errorf("%s: admin has the fields %v, every admin kind's has %v", kind, got, want)
		}
	}
}

// C7-5 and SL-7: a sensor kind signed by a key whose list lacks it is
// refused at the key check (authority), numbered, with no acceptance, and
// neither the refusal nor an alarm names a value of the body. The keys: one
// pinned with no list (DefaultAdminKinds), and one allowed only
// node.network_baseline_ack. Control: each key's own kind, signed and sent
// the same way, is accepted; and TestD6SensorKindsAcceptedByCollector sends
// the same requests under a key whose list names them.
func TestD6SensorKindsRefusedAtKeyCheck(t *testing.T) {
	for _, c := range []struct {
		name  string
		kinds []authz.RequestKind
		own   authz.RequestKind
	}{
		{"no list", nil, authz.KindNodeSeqResetAck},
		{"network baseline ack only", []authz.RequestKind{authz.KindNodeNetworkBaselineAck}, authz.KindNodeNetworkBaselineAck},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, h, client := d6KindsCollector(t, c.kinds...)
			if _, reply := d6KindsSend(t, client, h, c.own, d6KindsSigned(t, r, c.own)); !reply.Accepted() {
				t.Fatalf("control: %s: %+v", c.own, reply.Refusal)
			}
			for _, kind := range d6SensorKinds {
				before := r.state.LastSeq()
				_, reply := d6KindsSend(t, client, h, kind, d6KindsSigned(t, r, kind))
				if reply.Accepted() || rptCheck(reply) != authz.AdminCheckAuthority || reply.CollectorSeq != before+1 || reply.Admin != nil {
					t.Errorf("%s: %+v (refusal %+v), want refused at %s as collector_seq %d", kind, reply, reply.Refusal, authz.AdminCheckAuthority, before+1)
				}
				b, err := json.Marshal(reply)
				if err != nil {
					t.Fatal(err)
				}
				d6KindsNoTarget(t, string(kind)+"'s refusal", string(b))
			}
			r.alarmMu.Lock()
			alarms := slices.Clone(r.alarms)
			r.alarmMu.Unlock()
			for _, a := range alarms {
				d6KindsNoTarget(t, "an alarm", a.Error())
			}
		})
	}
}

// C7-5: the collector opens no connection to a sensor host. A listener on
// 127.0.0.1 holds the port the enrolment's sensor_address names, and the
// revocation names the same sensor. After the collector answers each kind,
// the test connects to the listener itself, and that connection must be
// the first the listener accepts: one the collector opened while it handled
// the request would be queued ahead of it. Controls: the test's own
// connection shows the listener sees one; a collector that dials
// sensor_address fails this test. Not seen: a connection the collector
// would open only after the test ends.
func TestD6SensorKindsCollectorDialsNoSensor(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	conns := make(chan net.Conn, 16)
	go func() {
		defer close(conns)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns <- c
		}
	}()
	r, h, client := d6KindsCollector(t, d6SensorKinds...)
	for _, kind := range d6SensorKinds {
		p := d6KindsPayload(t, r, kind)
		if p.NodeSensorEnrol != nil {
			p.NodeSensorEnrol.SensorAddress = ln.Addr().String()
		}
		if _, reply := d6KindsSend(t, client, h, kind, d6KindsSign(t, p)); !reply.Accepted() {
			t.Fatalf("%s: %+v, want accepted: the collector's handling of the kind is what this test watches", kind, reply.Refusal)
		}
		own, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		for seen := false; !seen; {
			select {
			case c, ok := <-conns:
				if !ok {
					t.Fatal("the listener closed")
				}
				seen = c.RemoteAddr().String() == own.LocalAddr().String()
				if !seen {
					t.Errorf("%s: a connection to the sensor's address %s came from %s while the collector handled it", kind, ln.Addr(), c.RemoteAddr())
				}
				c.Close()
			case <-time.After(10 * time.Second):
				t.Fatalf("control: the listener did not accept the test's own connection within 10 s")
			}
		}
		own.Close()
	}
}

// No node relays a request file of either sensor kind: the collector never
// sees one, and the node's status shows each file as not relayed. Control:
// a file of a relayed kind (credential.revoke), signed by the same key in
// the same admin_dir, reaches the collector in the same relay.
func TestD6SensorKindsNotRelayedByNode(t *testing.T) {
	for _, p := range d6KindsRelayProblems(d6KindsNodeRelay(t)) {
		t.Error(p)
	}
}

// d6KindsNodeRelay runs a node's first relay of an admin_dir holding a
// signed file of each sensor kind and a credential.revoke, to a collector
// that records what it sees, and returns that collector, the node's status
// of each file, and the files' kinds by name. The tagged P3 leg
// (rig_relay_probe_d6_test.go) reads the same run.
func d6KindsNodeRelay(t *testing.T) (*d6SeenHandler, map[string]node.AdminRequestStatus, map[string]authz.RequestKind) {
	t.Helper()
	const asset = "6f1c2e8a-4b3d-4c5e-9f70-0a1b2c3d4e5f"
	r, h, client := d6KindsCollector(t, authz.KindNodeSensorEnrol, authz.KindNodeSensorRevoke, authz.KindNodeNetworkBaselineAck)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "store")
	if err := store.CreateDir(dir, ""); err != nil {
		t.Fatal(err)
	}
	nc := nodeconfigtest.New("site-a-node1", dir).AddSEL751(asset, "", 2323, 300)
	nc.AdminDir = nc.TLSDir
	if err := nc.WriteInstallKey("ik_d6_kinds"); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateDir(nc.AdminDir, ""); err != nil && !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	files := map[string]authz.RequestKind{
		"admin-request-d6-enrol.json":   authz.KindNodeSensorEnrol,
		"admin-request-d6-revoke.json":  authz.KindNodeSensorRevoke,
		"admin-request-d6-control.json": authz.KindCredentialRevoke,
	}
	for name, kind := range files {
		b, err := json.Marshal(map[string]any{"schema": node.AdminRequestFileSchema, "kind": kind, "signed": d6KindsSigned(t, r, kind)})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nc.AdminDir, name), b, 0o440); err != nil {
			t.Fatal(err)
		}
	}
	if err := nc.LockTLS(); errors.Is(err, nodeconfigtest.ErrNeedsElevation) {
		if os.Getenv("GITHUB_ACTIONS") == "true" || os.Getenv("OTSEC_REQUIRE_ELEVATED") == "1" {
			t.Fatal(err)
		}
		t.Skip(err)
	} else if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.UnlockTLS() })
	c, err := node.ParseConfig(nc.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	st := node.NewStatus("", nil, time.Now)
	rt, err := node.Start(ctx, c, node.RuntimeOptions{Status: st})
	if err != nil {
		t.Fatal(err)
	}
	defer rt.Close()
	s, err := node.NewScheduler(ctx, rt, client)
	if err != nil {
		t.Fatal(err)
	}
	// Run relays admin_dir before anything else, then waits
	// RelayEverySeconds; the first relay is read from status, then Run ends.
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- s.Run(runCtx) }()
	byFile := map[string]node.AdminRequestStatus{}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		clear(byFile)
		for _, a := range st.Snapshot("site-a-node1").AdminRequests {
			byFile[a.File] = a
		}
		if a := byFile["admin-request-d6-control.json"]; a.State == "accepted" || a.State == "refused" {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatalf("control: the relayed file was not decided within 30 s: %+v", byFile)
		}
	}
	cancel()
	<-done
	return h, byFile, files
}

// d6KindsRelayProblems is TestD6SensorKindsNotRelayedByNode's two checks
// for each sensor kind, and its control.
func d6KindsRelayProblems(h *d6SeenHandler, byFile map[string]node.AdminRequestStatus, files map[string]authz.RequestKind) []string {
	var out []string
	if !h.seen(authz.KindCredentialRevoke) {
		out = append(out, "control: credential.revoke did not reach the collector")
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		kind := files[name]
		if kind == authz.KindCredentialRevoke {
			continue
		}
		if h.seen(kind) {
			out = append(out, fmt.Sprintf("%s: the node relayed %s to the collector", name, kind))
		}
		if a := byFile[name]; a.State != "unread" || !strings.Contains(a.Detail, "is not relayed by this node") {
			out = append(out, fmt.Sprintf("%s: status %+v, want unread as not relayed", name, a))
		}
	}
	return out
}
