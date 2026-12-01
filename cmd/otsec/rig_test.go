//go:build otsec_rig && !otsec_testclock

package main

// The test-build harness (brief P4-4-SB-W0; D4-141 item 4.1). This file,
// like platform/node/sensorrig.go, is compiled only with the otsec_rig tag
// (rig_stub_test.go stands in for it otherwise), and CI runs it in the
// "test-built node (C5)" step of ci.yml under -run TestRig.
//
// TestRigNode is the harness R2a runs: a node built with go test -c -tags
// otsec_rig ./cmd/otsec, started from the configuration the rig writes at
// run time, and only when OTSEC_RIG_NODE names the rig's file. rigRunNode
// is the function PR 8 moves into a non-test file (W0-3).
//
// The other tests are W0's acceptance tests, each with its twin that acts:
// a real enrolment that ends in a succeeded sensor.enrolled written by
// decideEnrol and then a dial, and a revocation; the collector's four
// numbered refusals on both kinds; and the act's five legs that must not
// act. Their collector is the product's own collector package
// (modules/security/collector, untagged) on a 127.0.0.1 listener, except
// the act's legs, whose test collector answers as each leg needs. Every
// key is a test key (D2-5), the sensor's end is a 127.0.0.1 listener, and
// nothing else is dialled. Every result is "test-built node (otsec_rig)",
// simulated, and closes nothing (G1).

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/modules/security/collector"
	"otsec.local/otsec/modules/security/collectorclient"
	"otsec.local/otsec/modules/security/linkkey"
	"otsec.local/otsec/modules/security/nodekey"
	"otsec.local/otsec/platform/node"
	"otsec.local/otsec/platform/node/nodeconfigtest"
	"otsec.local/otsec/platform/store"
)

// rigEnv names the rig's file; without it the harness skips.
const rigEnv = "OTSEC_RIG_NODE"

// rigSpec is the rig's file: the node's configuration, which the rig
// writes at run time, the configuration's entry for its sensor, and the
// head commit the rig built the node from, for G1's label.
type rigSpec struct {
	Config        string `json:"config"`
	SensorAddress string `json:"sensor_address"`
	SensorSPKI    string `json:"sensor_spki"`
	Revision      string `json:"revision"`
}

// TestRigNode runs the test-built node until it is stopped (SIGINT or
// SIGTERM), when OTSEC_RIG_NODE names the rig's file.
func TestRigNode(t *testing.T) {
	path := os.Getenv(rigEnv)
	if path == "" {
		t.Skip(rigEnv + " is not set: the harness runs only on the rig (P4-4-SB-W0)")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var spec rigSpec
	if err := json.Unmarshal(b, &spec); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := rigRunNode(ctx, spec, os.Stderr); err != nil {
		t.Fatal(err)
	}
}

// rigRunNode runs the node of spec as runNode does, on the test-built
// node: the two sensor kinds admitted, and the configuration's entry on the
// node's context. RunFrom makes the node's options itself, so the start
// check on them is the node's own: rigWire wires no dial while a field of
// the options' SensorSeams is set (B1 on #869; platform/node's
// TestRigWireReadsTheNodesOptions). The tests here start the node with
// their own options, and rigNoSeams checks those.
func rigRunNode(ctx context.Context, spec rigSpec, stderr io.Writer) error {
	cfg, err := node.LoadConfig(spec.Config)
	if err != nil {
		return err
	}
	addr, err := netip.ParseAddrPort(spec.SensorAddress)
	if err != nil {
		return fmt.Errorf("sensor_address: %w", err)
	}
	undo := node.RigAdmitSensorKinds()
	defer undo()
	fmt.Fprintf(stderr, "test-built node (otsec_rig) at %s, simulated: a rehearsal that closes nothing\n", rigRevision(spec))
	return node.RunFrom(node.RigSensorContext(ctx, addr, spec.SensorSPKI), cfg, func(s string) { fmt.Fprintln(stderr, s) }, node.PreStart{})
}

// rigRevision is G1's commit, with where it comes from (D6's N4 on #869):
// the rig file's revision, the head the rig built the node from; or the
// build information's vcs.revision, which a go test -c binary does not
// record; or "unknown". GITHUB_SHA is never read: on a pull request's run
// it is the merge commit, not the head.
func rigRevision(spec rigSpec) string {
	if spec.Revision != "" {
		return spec.Revision + " (the rig's file)"
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && s.Value != "" {
				return s.Value + " (vcs.revision)"
			}
		}
	}
	return "unknown (no revision in the rig's file or the build)"
}

// rigNoSeams is the start check (B2): every field of opt.SensorSeams is
// nil, read by reflection over the type, so a field added later is covered.
func rigNoSeams(opt node.RuntimeOptions) error {
	v := reflect.ValueOf(opt.SensorSeams)
	if v.NumField() == 0 {
		return errors.New("node.SensorSeams has no field: the check reads nothing")
	}
	for i := range v.NumField() {
		if !v.Field(i).IsZero() {
			return fmt.Errorf("node.SensorSeams.%s is set: the test-built node starts with no seam", v.Type().Field(i).Name)
		}
	}
	return nil
}

// TestRigStartRefusesASeam: the start check passes the options every start
// here uses, and refuses each field of SensorSeams set alone.
func TestRigStartRefusesASeam(t *testing.T) {
	if err := rigNoSeams(node.RuntimeOptions{Status: node.NewStatus("", nil, time.Now)}); err != nil {
		t.Fatal(err)
	}
	typ := reflect.TypeOf(node.SensorSeams{})
	for i := range typ.NumField() {
		var s node.SensorSeams
		f := reflect.ValueOf(&s).Elem().Field(i)
		f.Set(reflect.New(f.Type()).Elem())
		switch f.Kind() {
		case reflect.Func:
			f.Set(reflect.MakeFunc(f.Type(), func([]reflect.Value) []reflect.Value {
				panic("never called")
			}))
		case reflect.Pointer:
			f.Set(reflect.New(f.Type().Elem()))
		default:
			t.Fatalf("SensorSeams.%s is a %s; the control sets funcs and pointers", typ.Field(i).Name, f.Kind())
		}
		if err := rigNoSeams(node.RuntimeOptions{SensorSeams: s}); err == nil || !strings.Contains(err.Error(), typ.Field(i).Name) {
			t.Errorf("control: SensorSeams.%s set, and the start check gave %v", typ.Field(i).Name, err)
		}
	}
}

// The rig's IDs and names. None names a real device or host.
const (
	rigNodeID  = "site-a-node1"
	rigSensor  = "7d2e4a10-3b5c-4d6e-8f70-91a2b3c4d5e6"
	rigLinkRef = "nodekey_link0001"
	rigIK      = "ik_rig_w0"
)

var rigAdmin = authz.Principal{Type: authz.PrincipalHuman, ID: "rig-admin@site-a"}

// rigPriv is the administrator's test key.
var rigPriv = func() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("otsec w0 rig test admin key"))
	return ed25519.NewKeyFromSeed(seed[:])
}()

func rigAdminKey() authz.AdminKey {
	pub := rigPriv.Public().(ed25519.PublicKey)
	return authz.AdminKey{KeyID: authz.AdminKeyID(pub), PublicKey: pub, Principal: rigAdmin.ID, Status: authz.KeyActive,
		Kinds: []authz.RequestKind{authz.KindNodeSensorEnrol, authz.KindNodeSensorRevoke}}
}

func rigPin(s string) string {
	h := sha256.Sum256([]byte("otsec w0 rig " + s))
	return "sha256:" + hex.EncodeToString(h[:])
}

var rigSensorPin = rigPin("sensor key")

func rigNonce(t *testing.T) string {
	t.Helper()
	b := make([]byte, authz.AdminNonceLen)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// rigFile is one admin-request file: its name, kind and signed envelope.
type rigFile struct {
	name string
	kind authz.RequestKind
	env  *authz.AdminSigned
	p    authz.AdminRequest
}

// rigPayload is what the administrator signs for kind: a valid body for
// the rig's sensor at addr, bound to nodeID and install key ik, ten
// minutes to live.
func rigPayload(t *testing.T, kind authz.RequestKind, nodeID, ik, nodePin string, addr netip.AddrPort) authz.AdminRequest {
	t.Helper()
	now := time.Now().UTC()
	p := authz.AdminRequest{Format: authz.AdminRequestFormat, Kind: kind, Principal: rigAdmin, AdminKeyID: rigAdminKey().KeyID,
		NodeID: nodeID, InstallKeyID: ik, Nonce: rigNonce(t), IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339)}
	switch kind {
	case authz.KindNodeSensorEnrol:
		p.NodeSensorEnrol = &authz.NodeSensorEnrolBody{SensorID: rigSensor, Generation: "1", SensorSPKI: rigSensorPin, SensorAddress: addr.String(),
			NodeSPKI: nodePin, NodeAddress: "192.0.2.10", NotAfter: now.Add(30 * 24 * time.Hour).Format(time.RFC3339), Reason: authz.SensorEnrolNew}
	case authz.KindNodeSensorRevoke:
		p.NodeSensorRevoke = &authz.NodeSensorRevokeBody{SensorID: rigSensor, Generation: "1", SensorSPKI: rigSensorPin, Reason: authz.SensorRevokeCompromised}
	case authz.KindCredentialRevoke:
		p.CredentialRevoke = &authz.CredentialRevokeBody{RefID: "cred_w0rig0001", Reason: authz.RevokeOperator}
	default:
		t.Fatalf("no payload for %s", kind)
	}
	return p
}

func rigSign(t *testing.T, name string, p authz.AdminRequest) rigFile {
	t.Helper()
	env, err := authz.SignAdminRequest(rigPriv, p)
	if err != nil {
		t.Fatalf("sign %s: %v", name, err)
	}
	return rigFile{name: name, kind: p.Kind, env: env, p: p}
}

// rigSensorEnd is the sensor's address: a 127.0.0.1 listener that counts
// the connections it accepts and closes each, so a dial shows as a SYN
// taken and a handshake that fails.
type rigSensorEnd struct {
	ln net.Listener
	n  atomic.Int32
}

func newRigSensorEnd(t *testing.T) *rigSensorEnd {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &rigSensorEnd{ln: ln}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.n.Add(1)
			c.Close()
		}
	}()
	return s
}

func (s *rigSensorEnd) addr() netip.AddrPort { return netip.MustParseAddrPort(s.ln.Addr().String()) }

// rigTestLog writes the collector server's log to the test's.
type rigTestLog struct{ t *testing.T }

func (l rigTestLog) Write(p []byte) (int, error) {
	l.t.Log(strings.TrimSuffix(string(p), "\n"))
	return len(p), nil
}

// rigServe serves h on a 127.0.0.1 listener and returns the node's client.
func rigServe(t *testing.T, h collector.Handler) *collectorclient.Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &collector.Server{Handler: h, Log: slog.New(slog.NewTextHandler(rigTestLog{t}, nil))}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	addr := ln.Addr().String()
	return collectorclient.NewWithDialer(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	})
}

// rigCollector is the product's collector pipeline for rigNodeID, its
// administrator key allowed both sensor kinds, over files in its own
// directory, served on 127.0.0.1.
type rigCollector struct {
	pipe  *collector.Pipeline
	creds *collector.CredStore
}

func newRigCollector(t *testing.T) *rigCollector {
	t.Helper()
	dir := t.TempDir()
	statePath, credPath := filepath.Join(dir, "state.json"), filepath.Join(dir, "credentials.json")
	if err := collector.InitState(statePath, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	st, err := collector.OpenState(statePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := collector.InitCredStore(credPath, rigNodeID, nil); err != nil {
		t.Fatal(err)
	}
	creds, err := collector.OpenCredStore(credPath, collector.CredStoreConfig{NodeID: rigNodeID, Generations: st})
	if err != nil {
		t.Fatal(err)
	}
	pipe, err := collector.NewPipeline(collector.PipelineConfig{NodeID: rigNodeID, PolicyVersion: rigPolicyVersion(t), State: st, Creds: creds,
		Registers: collector.NewRegisters(st, nil), AdminKeys: []authz.AdminKey{rigAdminKey()}, Alarm: func(err error) { t.Logf("collector alarm: %v", err) }})
	if err != nil {
		t.Fatal(err)
	}
	return &rigCollector{pipe: pipe, creds: creds}
}

// rigPolicyVersion is the policy version of the node's test configuration,
// which the collector must hold too.
func rigPolicyVersion(t *testing.T) uint64 {
	t.Helper()
	c, err := node.ParseConfig(nodeconfigtest.New(rigNodeID, filepath.Join(t.TempDir(), "store")).Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return c.PolicyVersion
}

// rigNode is a test-built node with the network_sensor section, its link
// key loaded, and admin_dir holding the files given, run against a
// collector until the test ends.
type rigNode struct {
	t       *testing.T
	nc      *nodeconfigtest.Config
	rt      *node.Runtime
	st      *node.Status
	nodePin string
	cancel  context.CancelFunc
	done    chan error
}

// rigConfig makes the node's configuration and its link key, and returns
// the configuration and the link key's pin. ik, when set, is the install
// key the collector published (key ID, standard base64 public key and
// fingerprint); otherwise the test install key rigIK is written.
func rigConfig(t *testing.T, ik *[3]string) (*nodeconfigtest.Config, string) {
	t.Helper()
	dir := t.TempDir()
	storeDir := filepath.Join(dir, "store")
	if err := store.CreateDir(storeDir, ""); err != nil {
		t.Fatal(err)
	}
	nc := nodeconfigtest.New(rigNodeID, storeDir)
	p, err := nc.WritePKI("127.0.0.1", "test-ca", "test-client")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nc.WriteKeyRegister(p, "127.0.0.1", time.Now().Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	nc.Store.Quotas["configuration"] = 16 << 20
	nc.Store.Quotas["network-observation"] = 64 << 20
	nc.Store.Quotas["network-alert"] = 16 << 20
	nc.NetworkSensor = map[string]any{"sensor_id": rigSensor, "evidence_class": "simulated", "outage_hours": 72, "alert_retention_days": 30,
		"node_addresses": []any{"192.0.2.10"}, "node_macs": []any{"02:00:5e:00:00:0a"}, "node_vlans": []any{10, "untagged"}, "link_key_ref": rigLinkRef}
	nc.AdminDir = nc.TLSDir
	if ik == nil {
		if err := nc.WriteInstallKey(rigIK); err != nil {
			t.Fatal(err)
		}
	} else {
		b, err := json.MarshalIndent(map[string]string{"schema": "otsec.collector.install_key/0.1", "key_id": ik[0], "public_key": ik[1], "fingerprint": ik[2]}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(nc.CollectorPublicDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nc.CollectorPublicDir, "install-key.json"), append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	k, err := nodekey.LabFiles{Dir: nc.TLSDir}.Create(nodekey.KeyName(rigLinkRef, 1))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(pub)
	fp := hex.EncodeToString(h[:])
	f := linkkey.File{Format: linkkey.Format, NodeID: rigNodeID, Entries: []linkkey.Entry{{Ref: rigLinkRef, Kind: linkkey.KindLinkKey, Version: 1,
		State: nodekey.StateActive, Provider: nodekey.ProviderLabFiles, PublicKey: pub, Fingerprint: fp, InstalledBy: nodeconfigtest.KeyAdmin,
		InstalledAt: time.Now().UTC().Format(time.RFC3339)}}}
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nc.TLSDir, node.LinkKeyFileName), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return nc, "sha256:" + fp
}

// writeFiles writes files into admin_dir. admin_dir is tls_dir, so it is
// unlocked around the write and locked again; a test that cannot lock it
// skips, except on CI.
func rigWriteFiles(t *testing.T, nc *nodeconfigtest.Config, files ...rigFile) {
	t.Helper()
	if err := nc.UnlockTLS(); err != nil && !errors.Is(err, nodeconfigtest.ErrNeedsElevation) {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := json.Marshal(map[string]any{"schema": node.AdminRequestFileSchema, "kind": f.kind, "signed": f.env})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(nc.AdminDir, f.name), b, 0o440); err != nil {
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
}

// startRigNode starts the test-built node of nc: the start check, the two
// kinds admitted (undone at the test's end), the link key loaded, and its
// scheduler run against client under the configuration's entry addr and
// the sensor's pin.
func startRigNode(t *testing.T, nc *nodeconfigtest.Config, nodePin string, client node.Collector, addr netip.AddrPort) *rigNode {
	t.Helper()
	ctx := context.Background()
	c, err := node.ParseConfig(nc.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	st := node.NewStatus("", nil, time.Now)
	opt := node.RuntimeOptions{Status: st}
	if err := rigNoSeams(opt); err != nil {
		t.Fatal(err)
	}
	undo := node.RigAdmitSensorKinds()
	t.Cleanup(undo)
	rt, err := node.Start(ctx, c, opt)
	if err != nil {
		t.Fatal(err)
	}
	n := &rigNode{t: t, nc: nc, rt: rt, st: st, nodePin: nodePin, done: make(chan error, 1)}
	t.Cleanup(func() {
		n.stop()
		rt.Close()
		nc.UnlockTLS()
	})
	rt.RecordNodeKeys(ctx)
	rt.KeysResolved()
	n.eventually("the link key loaded", func() bool {
		_ = rt.WaitSensorStep(ctx)
		s := st.Snapshot(rigNodeID).Sensor
		return s != nil && s.LinkKeyPin == nodePin
	})
	s, err := node.NewScheduler(ctx, rt, client)
	if err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancel(node.RigSensorContext(ctx, addr, rigSensorPin))
	n.cancel = cancel
	go func() { n.done <- s.Run(runCtx) }()
	return n
}

func (n *rigNode) stop() {
	if n.cancel != nil {
		n.cancel()
		<-n.done
		n.cancel = nil
	}
}

// eventually waits, within a bound, until cond holds.
func (n *rigNode) eventually(what string, cond func() bool) {
	n.t.Helper()
	for deadline := time.Now().Add(90 * time.Second); !cond(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			snap := n.st.Snapshot(rigNodeID)
			n.t.Fatalf("%s: not within 90 s; admin requests %+v; alarms %+v", what, snap.AdminRequests, snap.Alarms)
		}
	}
}

// shown is status's line for each admin-request file, by name.
func (n *rigNode) shown() map[string]node.AdminRequestStatus {
	out := map[string]node.AdminRequestStatus{}
	for _, a := range n.st.Snapshot(rigNodeID).AdminRequests {
		out[a.File] = a
	}
	return out
}

// records are the node's audit records of action a.
func (n *rigNode) records(a audit.Action) []*audit.Record {
	n.t.Helper()
	got, err := n.rt.Store(node.AuditStream).Read(context.Background(), node.AuditStream, 0, 5000)
	if err != nil {
		n.t.Fatal(err)
	}
	var out []*audit.Record
	for _, r := range got {
		rec, err := audit.ParseRecord(r.Event)
		if err != nil {
			n.t.Fatal(err)
		}
		if rec.Action == a {
			out = append(out, rec)
		}
	}
	return out
}

// actsOn are the sensor records whose payload is f's.
func (n *rigNode) actsOn(f rigFile) []*audit.Record {
	sum := authz.AdminPayloadSHA256(f.env)
	var out []*audit.Record
	for _, a := range []audit.Action{audit.ActionSensorEnrolled, audit.ActionSensorRevoked} {
		for _, r := range n.records(a) {
			if r.Sensor != nil && r.Sensor.PayloadSHA256 == sum {
				out = append(out, r)
			}
		}
	}
	return out
}

// decided reports whether each file is decided, and every accepted node
// kind has its node part.
func (n *rigNode) decided(files ...rigFile) bool {
	s := n.shown()
	for _, f := range files {
		a := s[f.name]
		if a.State != "refused" && (a.State != "accepted" || a.NodePart == "") {
			return false
		}
	}
	return true
}

// auditRejected is the detail of the alarm that says the node could not
// record the collector's reply to f's request, its collector.request
// record rejected: collection-audit-unavailable naming the request, with
// "record rejected"; "" while it does not stand.
func (n *rigNode) auditRejected(f rigFile) string {
	id := n.shown()[f.name].RequestID
	for _, a := range n.st.Snapshot(rigNodeID).Alarms {
		if a.Code == node.AlarmAuditUnavailable && id != "" && strings.Contains(a.Detail, id) && strings.Contains(a.Detail, "record rejected") {
			return a.Code + ": " + a.Detail
		}
	}
	return ""
}

// realCollector is the product's collector, and the install key it
// published.
func realCollector(t *testing.T) (*collectorclient.Client, *[3]string) {
	t.Helper()
	col := newRigCollector(t)
	ik := col.creds.InstallKey()
	return rigServe(t, col.pipe), &[3]string{ik.KeyID, ik.PublicKey, col.creds.Fingerprint()}
}

// TestRigEnrolDials is the positive control (D6's B1 (i)): a request the
// administrator signed, in admin_dir, relayed by the node to the
// product's collector, which verifies it, ends in a succeeded
// sensor.enrolled that decideEnrol wrote, naming the payload and the
// collector's decision, and then in a dial of the sensor's address. A
// revocation, signed and relayed the same way, ends in a succeeded
// sensor.revoked and holds the dial back.
func TestRigEnrolDials(t *testing.T) {
	client, ik := realCollector(t)
	nc, pin := rigConfig(t, ik)
	end := newRigSensorEnd(t)
	enrol := rigSign(t, "admin-request-1-enrol.json", rigPayload(t, authz.KindNodeSensorEnrol, rigNodeID, ik[0], pin, end.addr()))
	rigWriteFiles(t, nc, enrol)
	n := startRigNode(t, nc, pin, client, end.addr())
	n.eventually("the enrolment's node part done", func() bool { return n.shown()[enrol.name].NodePart == "done" })
	s := n.shown()[enrol.name]
	acts := n.actsOn(enrol)
	if len(acts) != 1 {
		t.Fatalf("records of the enrolment: %d, want one sensor.enrolled (status %+v)", len(acts), s)
	}
	r := acts[0]
	if r.Action != audit.ActionSensorEnrolled || r.Outcome != audit.OutcomeSucceeded || r.Sensor.DecisionSeq != s.CollectorSeq || s.CollectorSeq == 0 ||
		r.Target == nil || r.Target.SensorID != rigSensor || r.Sensor.SensorSPKI != rigSensorPin || r.Sensor.NodeSPKI != pin {
		t.Fatalf("sensor.enrolled %+v (sensor %+v), want succeeded for decision %d", r, r.Sensor, s.CollectorSeq)
	}
	n.eventually("a dial of the sensor's address", func() bool {
		_ = n.rt.WaitSensorStep(context.Background())
		return end.n.Load() > 0
	})
	t.Logf("test-built node (otsec_rig), simulated: enrolled as decision %d and dialled %d time(s)", s.CollectorSeq, end.n.Load())

	revoke := rigSign(t, "admin-request-2-revoke.json", rigPayload(t, authz.KindNodeSensorRevoke, rigNodeID, ik[0], pin, end.addr()))
	rigWriteFiles(t, nc, revoke)
	n.eventually("the revocation's node part done", func() bool { return n.shown()[revoke.name].NodePart == "done" })
	n.eventually("sensor.revoked written", func() bool { return len(n.actsOn(revoke)) == 1 })
	if r := n.actsOn(revoke)[0]; r.Outcome != audit.OutcomeSucceeded || r.Sensor.SensorSPKI != rigSensorPin {
		t.Fatalf("sensor.revoked %+v (sensor %+v)", r, r.Sensor)
	}
	// After the revocation, the manager's step holds the dial back for the
	// revoked enrolment, and says so; the sensor's end then sees no SYN
	// over the next steps.
	n.eventually("the dial held back for the revoked enrolment", func() bool {
		_ = n.rt.WaitSensorStep(context.Background())
		for _, a := range n.st.Snapshot(rigNodeID).Alarms {
			if a.Code == node.AlarmSensorNotDialled && strings.Contains(a.Detail, "revoked") {
				return true
			}
		}
		return false
	})
	before := end.n.Load()
	for range 3 {
		_ = n.rt.WaitSensorStep(context.Background())
	}
	if after := end.n.Load(); after != before {
		t.Errorf("the sensor's end saw %d SYNs after the dial was held back, want none", after-before)
	}
}

// TestRigCollectorRefusals (D3's K2): for each kind, the collector's four
// checks each refuse a request with its own numbered refusal: a bad
// signature, another node's binding, an expired window and a spent nonce.
// The node shows each as refused with the collector's number and check,
// and acts on none. Control: each kind's valid request, sent first under
// the nonce the last leg spends again, is accepted and acted on.
func TestRigCollectorRefusals(t *testing.T) {
	client, ik := realCollector(t)
	nc, pin := rigConfig(t, ik)
	end := newRigSensorEnd(t)
	type leg struct {
		f     rigFile
		check authz.AdminCheck
	}
	var files []rigFile
	var legs []leg
	var twins []rigFile
	for i, kind := range []authz.RequestKind{authz.KindNodeSensorEnrol, authz.KindNodeSensorRevoke} {
		name := func(s string) string { return fmt.Sprintf("admin-request-%d-%s.json", i, s) }
		pay := func() authz.AdminRequest { return rigPayload(t, kind, rigNodeID, ik[0], pin, end.addr()) }

		sig := rigSign(t, name("a-signature"), pay())
		sig.env.Signature = slices.Clone(sig.env.Signature)
		sig.env.Signature[0] ^= 0xff
		bind := pay()
		bind.NodeID = "site-b-node2"
		win := pay()
		now := time.Now().UTC()
		win.IssuedAt, win.ExpiresAt = now.Add(-20*time.Minute).Format(time.RFC3339), now.Add(-5*time.Minute).Format(time.RFC3339)
		twin := rigSign(t, name("d-valid"), pay())
		spent := twin.p
		spent.ExpiresAt = now.Add(9 * time.Minute).Format(time.RFC3339) // other bytes, the same nonce
		legs = append(legs, leg{sig, authz.AdminCheckSignature}, leg{rigSign(t, name("b-binding"), bind), authz.AdminCheckBinding},
			leg{rigSign(t, name("c-window"), win), authz.AdminCheckWindow}, leg{rigSign(t, name("e-replay"), spent), authz.AdminCheckReplay})
		twins = append(twins, twin)
	}
	for _, l := range legs {
		files = append(files, l.f)
	}
	files = append(files, twins...)
	rigWriteFiles(t, nc, files...)
	n := startRigNode(t, nc, pin, client, end.addr())
	n.eventually("every file decided, and each valid one acted on", func() bool {
		return n.decided(files...) && len(n.actsOn(twins[0])) == 1 && len(n.actsOn(twins[1])) == 1
	})
	s := n.shown()
	for _, l := range legs {
		a := s[l.f.name]
		if a.State != "refused" || a.CollectorSeq == 0 || !strings.HasPrefix(a.Detail, string(authz.RefuseAdminUnverified)) {
			t.Errorf("%s: status %+v, want refused %s and numbered by the collector", l.f.name, a, authz.RefuseAdminUnverified)
		}
		// The check is in the node's record of the collector's refusal.
		var denied []*audit.Record
		for _, r := range n.records(audit.ActionCollectorRequest) {
			if r.CorrelationID == a.RequestID && r.Outcome == audit.OutcomeDenied {
				denied = append(denied, r)
			}
		}
		if len(denied) != 1 || denied[0].CollectorSeq != a.CollectorSeq || !strings.Contains(denied[0].Detail, "check "+string(l.check)+";") {
			t.Errorf("%s: the node's records of the refusal %+v, want one numbered %d at check %s", l.f.name, denied, a.CollectorSeq, l.check)
		}
		if acts := n.actsOn(l.f); len(acts) != 0 {
			t.Errorf("%s: the node acted on a refused request: %+v", l.f.name, acts)
		}
	}
	for _, f := range twins {
		if a, acts := s[f.name], n.actsOn(f); a.State != "accepted" || len(acts) != 1 || acts[0].Outcome != audit.OutcomeSucceeded {
			t.Errorf("control: %s: status %+v, %d records, want accepted and acted on once", f.name, a, len(acts))
		}
	}
}

// The act's legs: how the test collector answers each request.
const (
	rigLegRefused  = "refused"     // numbered refusal
	rigLegUnnamed  = "unnamed"     // accepted, numbered, naming another nonce
	rigLegOther    = "other-bytes" // accepted, numbered, naming other signed bytes
	rigLegTainted  = "tainted"     // names the request, numbered at or below the high mark
	rigLegMismatch = "kind"        // the payload carries the other kind's body
	rigLegKey      = "install-key" // the enrolment bound to another install key, accepted
	rigLegVerified = "verified"    // accepted, numbered, naming the request
)

// rigHighSeq numbers every reply of the tainted leg, so that each after the
// first is at the high mark.
const rigHighSeq = 10

// rigActCollector answers each admin-signed request as its leg needs.
type rigActCollector struct {
	leg        string
	high       string // the tainted leg's first request, by nonce
	otherNonce string
	otherSum   string
	mu         sync.Mutex
	seq        uint64
}

func (c *rigActCollector) Handle(_ context.Context, req *authz.CollectorRequest) (authz.CollectorReply, collector.Work) {
	c.mu.Lock()
	defer c.mu.Unlock()
	reply := authz.CollectorReply{Contract: authz.ContractID, RequestID: req.RequestID}
	var p struct {
		Nonce string `json:"nonce"`
	}
	if req.AdminSigned == nil || json.Unmarshal(req.AdminSigned.Payload, &p) != nil {
		reply.Status, reply.Refusal = authz.ReplyRefused, &authz.Refusal{Code: authz.RefuseInvalid}
		return reply, nil
	}
	if c.leg == rigLegTainted {
		reply.CollectorSeq = rigHighSeq
	} else {
		c.seq++
		reply.CollectorSeq = c.seq
	}
	if c.leg == rigLegRefused || p.Nonce == c.high {
		reply.Status, reply.Refusal = authz.ReplyRefused, &authz.Refusal{Code: authz.RefuseAdminUnverified, Check: authz.AdminCheckAuthority}
		return reply, nil
	}
	a := &authz.AdminAccepted{AdminKeyID: req.AdminSigned.KeyID, Principal: rigAdmin, Nonce: p.Nonce,
		PayloadSHA256: authz.AdminPayloadSHA256(req.AdminSigned), Keys: authz.AdminKeyEntries([]authz.AdminKey{rigAdminKey()})}
	a.KeysDigest = authz.AdminKeysDigest(a.Keys)
	switch c.leg {
	case rigLegUnnamed:
		a.Nonce = c.otherNonce
	case rigLegOther:
		a.PayloadSHA256 = c.otherSum
	}
	reply.Status, reply.Admin = authz.ReplyAccepted, a
	return reply, nil
}

func (c *rigActCollector) Refuse(_ context.Context, requestID string, r *authz.Refusal) authz.CollectorReply {
	return authz.CollectorReply{Contract: authz.ContractID, RequestID: requestID, Status: authz.ReplyRefused, Refusal: r}
}

// TestRigActOnlyOnVerified (D6's B1 (i), P3's shape; D3's fifth): for
// either kind, no sensor.enrolled and no sensor.revoked is written on a
// refused reply, an acceptance that names another nonce or other signed
// bytes, or a tainted acceptance. The fifth leg, a kind mismatch, is a file
// whose signed payload carries the other kind's body: applyAdminPart's own
// comparison of the verified kind with the file's cannot be reached from a
// file (readAdminFile refuses a signed kind that is not the file's, and
// the payload is decoded strictly), so this is the nearest a file gets.
// The collector decides both (two numbers sent), and the node holds no
// decision for either: its collector.request record of each reply is
// rejected, which collection-audit-unavailable names with the request
// (D6's N2 on #869), the file stays waiting, and the node acts on nothing.
// A sixth leg, the install-key binding that rigSensorPart adds for an
// enrolment (D6's N3): an enrolment bound to another install key, which
// the collector accepts, is refused by the node's part, and no
// sensor.enrolled is written. Control: the verified leg, where the same
// files are acted on.
func TestRigActOnlyOnVerified(t *testing.T) {
	ik := nodeconfigtest.InstallKeyID(rigIK)
	for _, leg := range []string{rigLegRefused, rigLegUnnamed, rigLegOther, rigLegTainted, rigLegMismatch, rigLegKey, rigLegVerified} {
		t.Run(leg, func(t *testing.T) {
			nc, pin := rigConfig(t, nil)
			end := newRigSensorEnd(t)
			col := &rigActCollector{leg: leg, otherNonce: rigNonce(t)}
			enrol := rigPayload(t, authz.KindNodeSensorEnrol, rigNodeID, ik, pin, end.addr())
			revoke := rigPayload(t, authz.KindNodeSensorRevoke, rigNodeID, ik, pin, end.addr())
			if leg == rigLegMismatch {
				enrol.NodeSensorEnrol, enrol.NodeSensorRevoke = nil, revoke.NodeSensorRevoke
				revoke.NodeSensorRevoke, revoke.NodeSensorEnrol = nil, rigPayload(t, authz.KindNodeSensorEnrol, rigNodeID, ik, pin, end.addr()).NodeSensorEnrol
			}
			files := []rigFile{rigSign(t, "admin-request-b-enrol.json", enrol), rigSign(t, "admin-request-c-revoke.json", revoke)}
			if leg == rigLegKey {
				enrol.InstallKeyID = nodeconfigtest.InstallKeyID("ik_rig_other")
				files = []rigFile{rigSign(t, "admin-request-b-enrol.json", enrol)}
			}
			col.otherSum = authz.AdminPayloadSHA256(rigSign(t, "", rigPayload(t, authz.KindNodeSensorEnrol, rigNodeID, ik, pin, end.addr())).env)
			write := files
			if leg == rigLegTainted {
				high := rigSign(t, "admin-request-a-high.json", rigPayload(t, authz.KindCredentialRevoke, rigNodeID, ik, pin, end.addr()))
				col.high = high.p.Nonce
				write = append([]rigFile{high}, files...)
			}
			rigWriteFiles(t, nc, write...)
			n := startRigNode(t, nc, pin, rigServe(t, col), end.addr())
			n.eventually("every file decided", func() bool {
				if leg == rigLegMismatch {
					return n.auditRejected(files[0]) != "" && n.auditRejected(files[1]) != ""
				}
				if !n.decided(files...) {
					return false
				}
				if leg != rigLegVerified {
					return true
				}
				return len(n.actsOn(files[0])) == 1 && len(n.actsOn(files[1])) == 1
			})
			s := n.shown()
			want := map[string][2]string{
				rigLegRefused: {"refused", ""}, rigLegUnnamed: {"accepted", "pending"}, rigLegOther: {"accepted", "pending"},
				rigLegTainted: {"accepted", "refused"}, rigLegMismatch: {"waiting", ""}, rigLegKey: {"accepted", "refused"}, rigLegVerified: {"accepted", "done"},
			}[leg]
			col.mu.Lock()
			sent := col.seq
			col.mu.Unlock()
			if leg == rigLegMismatch {
				if sent != 2 {
					t.Errorf("the collector decided %d requests, want 2", sent)
				}
				for _, f := range files {
					t.Logf("%s: the collector decided %d requests; %s", f.name, sent, n.auditRejected(f))
				}
			}
			for _, f := range files {
				a, acts := s[f.name], n.actsOn(f)
				if a.State != want[0] || a.NodePart != want[1] {
					t.Errorf("%s: status %+v, want state %q and node part %q", f.name, a, want[0], want[1])
				}
				switch {
				case leg == rigLegVerified && (len(acts) != 1 || acts[0].Outcome != audit.OutcomeSucceeded):
					t.Errorf("control: %s: %d records, want the act once: %+v", f.name, len(acts), acts)
				case leg != rigLegVerified && len(acts) != 0:
					t.Errorf("%s: the node acted on a %s reply: %+v", f.name, leg, acts)
				}
			}
		})
	}
}
