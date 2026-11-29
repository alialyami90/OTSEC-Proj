package security

// P4-4-DE PR 4: D4-111 item 4.2's replacement test, as the split on #809
// places it (D1's ruling 7242591601, item 3; D6's B2, 7242579333). It shows,
// on main, the gate every node part of an accepted admin request passes
// through, applyAdminParts and then applyAdminPart
// (platform/node/admin_actions.go), on node.baseline_ack: the kind the design
// binds the sensor kinds' cases to (docs/phase4/D5-sensor-node.md §1.3,
// "Enrolment"). Each leg runs the node's scheduler over a protected admin_dir
// and relays it to a test collector on a 127.0.0.1 listener, which answers
// each request as the leg needs. The leg then reads the node's own audit
// stream and status.
//
// Ground truth is the contract and design text, not the code:
//   - C7, CollectorReply.AdminAcceptance: the node acts on its own part of an
//     admin request only on an accepted, numbered reply that names the
//     payload's hash, the key, the person and the nonce of the request sent.
//     docs/phase4/B3-c7-0.6-c8-0.5.md: "The node acts only on an accepted
//     reply (AdminAcceptance)".
//   - node.AlarmAdminAcceptanceInvalid: an acceptance that does not name the
//     request is recorded without verified, and the node does nothing on it.
//   - C7-A5-2 and the restored collector (A6 on #339): a decision numbered at
//     or below the high mark of its epoch is not one the node acts on, now
//     or later.
//   - B3's table: the node's act on an accepted node.baseline_ack is a
//     config.baseline_acknowledged record whose actor is the verified person,
//     succeeded or denied (baseline_not_held when the node holds no such
//     baseline), with decision_seq and payload_sha256.
//
// The sensor kinds' legs pass on main only because the node relays neither
// kind (relayKinds). They are not item 4.2's evidence, which closes at
// P4-4-DE PR 7's head with D3's B3 mutants (7242475472). Every key is a test
// key (D2-5), and no address but loopback is dialled. Evidence class:
// simulated.

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/modules/security/collector"
	"otsec.local/otsec/modules/security/collectorclient"
	"otsec.local/otsec/platform/node"
	"otsec.local/otsec/platform/node/nodeconfigtest"
	"otsec.local/otsec/platform/store"
)

const (
	d6GateAsset = "3c9e1f20-6a4b-4d7e-8f10-2b3c4d5e6f71"
	d6GateNode  = "site-a-node1"
	d6GateIK    = "ik_d6_gate"
	// d6GateHigh numbers every decision of the tainted leg, so that each
	// after the first is at the high mark: the edge of "at or below".
	d6GateHigh = 10
)

// The legs, by how the test collector answers each admin-signed request.
const (
	d6LegRefused  = "refused"     // numbered refusal: admin_unverified, check authority
	d6LegUnnamed  = "unnamed"     // accepted and numbered; admin names another nonce
	d6LegOther    = "other-bytes" // accepted and numbered; admin names other signed bytes
	d6LegTainted  = "tainted"     // names the request, numbered at an earlier reply's number
	d6LegVerified = "verified"    // accepted, numbered, and names the request
)

// d6GateActs is the record of each kind's node part: what the node writes
// once it acts on an acceptance (B3's table; C8-2 and C8-3).
var d6GateActs = map[authz.RequestKind]audit.Action{
	authz.KindNodeBaselineAck:  audit.ActionConfigBaselineAcknowledge,
	authz.KindNodeSensorEnrol:  audit.ActionSensorEnrolled,
	authz.KindNodeSensorRevoke: audit.ActionSensorRevoked,
}

var d6GateNames = map[authz.RequestKind]string{
	authz.KindNodeBaselineAck: "ack", authz.KindNodeSensorEnrol: "enrol", authz.KindNodeSensorRevoke: "revoke",
}

// d6GateKey is the administrator's key as the collector pins it.
func d6GateKey() authz.AdminKey {
	k := rptKey(authz.KeyActive)
	k.Kinds = append(slices.Clone(d6SensorKinds), authz.KindNodeBaselineAck)
	return k
}

// d6GateCollector answers each admin-signed request as its leg needs, and
// keeps the collector_seq it gave each one, by the payload's nonce.
type d6GateCollector struct {
	leg        string
	high       string // the tainted leg's first request, by nonce
	otherNonce string // the unnamed leg's
	otherSum   string // the other-bytes leg's payload hash
	mu         sync.Mutex
	seq        uint64
	seen       map[string]uint64
}

func (c *d6GateCollector) Handle(_ context.Context, req *authz.CollectorRequest) (authz.CollectorReply, collector.Work) {
	c.mu.Lock()
	defer c.mu.Unlock()
	reply := authz.CollectorReply{Contract: authz.ContractID, RequestID: req.RequestID}
	var p struct {
		Nonce string `json:"nonce"`
	}
	if req.AdminSigned == nil || json.Unmarshal(req.AdminSigned.Payload, &p) != nil {
		// Not one of this test's requests: refused unnumbered, so the node
		// records no decision.
		reply.Status, reply.Refusal = authz.ReplyRefused, &authz.Refusal{Code: authz.RefuseInvalid}
		return reply, nil
	}
	if c.leg == d6LegTainted {
		reply.CollectorSeq = d6GateHigh
	} else {
		c.seq++
		reply.CollectorSeq = c.seq
	}
	c.seen[p.Nonce] = reply.CollectorSeq
	if c.leg == d6LegRefused || p.Nonce == c.high {
		reply.Status, reply.Refusal = authz.ReplyRefused, &authz.Refusal{Code: authz.RefuseAdminUnverified, Check: authz.AdminCheckAuthority}
		return reply, nil
	}
	// What the collector verified, as its pipeline names it.
	a := &authz.AdminAccepted{AdminKeyID: req.AdminSigned.KeyID, Principal: rptAdmin, Nonce: p.Nonce,
		PayloadSHA256: authz.AdminPayloadSHA256(req.AdminSigned), Keys: authz.AdminKeyEntries([]authz.AdminKey{d6GateKey()})}
	a.KeysDigest = authz.AdminKeysDigest(a.Keys)
	switch c.leg {
	case d6LegUnnamed:
		a.Nonce = c.otherNonce
	case d6LegOther:
		a.PayloadSHA256 = c.otherSum
	}
	reply.Status, reply.Admin = authz.ReplyAccepted, a
	return reply, nil
}

func (c *d6GateCollector) Refuse(_ context.Context, requestID string, r *authz.Refusal) authz.CollectorReply {
	return authz.CollectorReply{Contract: authz.ContractID, RequestID: requestID, Status: authz.ReplyRefused, Refusal: r}
}

// decided is the collector_seq the collector gave the request with nonce.
func (c *d6GateCollector) decided(nonce string) (uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n, ok := c.seen[nonce]
	return n, ok
}

// d6GateFile is one signed admin-request file in a leg's admin_dir.
type d6GateFile struct {
	name  string
	kind  authz.RequestKind
	env   *authz.AdminSigned
	nonce string
}

// d6GateSign signs a request of kind for the node, bound to its install key,
// ten minutes to live.
func d6GateSign(t *testing.T, name string, kind authz.RequestKind, nodeID string) d6GateFile {
	t.Helper()
	now := time.Now().UTC()
	p := authz.AdminRequest{
		Format: authz.AdminRequestFormat, Kind: kind, Principal: rptAdmin,
		AdminKeyID: rptKey(authz.KeyActive).KeyID, NodeID: nodeID, InstallKeyID: nodeconfigtest.InstallKeyID(d6GateIK),
		Nonce: a6NewNonce(t), IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339),
	}
	switch kind {
	case authz.KindNodeBaselineAck:
		p.NodeBaselineAck = &authz.NodeBaselineAckBody{AssetID: d6GateAsset, Kind: authz.BaselineConfiguration, BaselineDigest: d6KindsPin("gate baseline")}
	case authz.KindNodeSensorEnrol:
		p.NodeSensorEnrol = &authz.NodeSensorEnrolBody{SensorID: d6KindsSensor, Generation: "1", SensorSPKI: d6KindsPin("sensor key"),
			SensorAddress: "192.0.2.10:8443", NodeSPKI: d6KindsPin("node link key"), NodeAddress: "192.0.2.1",
			NotAfter: "2027-10-26T00:00:00Z", Reason: authz.SensorEnrolNew}
	case authz.KindNodeSensorRevoke:
		p.NodeSensorRevoke = &authz.NodeSensorRevokeBody{SensorID: d6KindsSensor, Generation: "1",
			SensorSPKI: d6KindsPin("sensor key"), Reason: authz.SensorRevokeCompromised}
	case authz.KindCredentialRevoke:
		p.CredentialRevoke = &authz.CredentialRevokeBody{RefID: rptRef, Reason: authz.RevokeOperator}
	default:
		t.Fatalf("no payload for %s", kind)
	}
	env, err := authz.SignAdminRequest(rptPriv, p)
	if err != nil {
		t.Fatalf("sign %s: %v", kind, err)
	}
	return d6GateFile{name: name, kind: kind, env: env, nonce: p.Nonce}
}

// d6GateRun is what one leg's node did with its admin_dir.
type d6GateRun struct {
	col     *d6GateCollector
	files   map[authz.RequestKind]d6GateFile
	shown   map[string]node.AdminRequestStatus // by file name
	alarms  []node.StatusAlarm
	records []*audit.Record
}

// d6GateRunLeg writes a signed file of each kind to a new node's admin_dir,
// and runs the node's scheduler until its first relay has decided the
// node.baseline_ack file. In the tainted leg, a credential.revoke file that
// sorts first is refused first, and every reply is numbered d6GateHigh.
func d6GateRunLeg(t *testing.T, leg string, kinds []authz.RequestKind) *d6GateRun {
	t.Helper()
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "store")
	if err := store.CreateDir(dir, ""); err != nil {
		t.Fatal(err)
	}
	nc := nodeconfigtest.New(d6GateNode, dir).AddSEL751(d6GateAsset, "", 2323, 300)
	nc.AdminDir = nc.TLSDir
	if err := nc.WriteInstallKey(d6GateIK); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateDir(nc.AdminDir, ""); err != nil && !errors.Is(err, os.ErrExist) {
		t.Fatal(err)
	}
	c, err := node.ParseConfig(nc.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	nodeID := string(c.NodeID)
	g := &d6GateRun{files: map[authz.RequestKind]d6GateFile{},
		col: &d6GateCollector{leg: leg, otherNonce: a6NewNonce(t), seen: map[string]uint64{}}}
	g.col.otherSum = authz.AdminPayloadSHA256(d6GateSign(t, "", authz.KindNodeBaselineAck, nodeID).env)
	var write []d6GateFile
	if leg == d6LegTainted {
		high := d6GateSign(t, "admin-request-a-high.json", authz.KindCredentialRevoke, nodeID)
		g.col.high = high.nonce
		write = append(write, high)
	}
	for _, kind := range kinds {
		f := d6GateSign(t, "admin-request-d6-gate-"+d6GateNames[kind]+".json", kind, nodeID)
		g.files[kind] = f
		write = append(write, f)
	}
	for _, f := range write {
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
	t.Cleanup(func() { nc.UnlockTLS() })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &collector.Server{Handler: g.col, Log: slog.New(slog.NewTextHandler(d6TestLog{t}, nil))}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	addr := ln.Addr().String()
	client := collectorclient.NewWithDialer(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	})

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
	// Run relays admin_dir before anything else and writes status once the
	// relay, and each accepted node kind's part, is done; then Run ends.
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- s.Run(runCtx) }()
	ack := g.files[authz.KindNodeBaselineAck].name
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		g.shown = map[string]node.AdminRequestStatus{}
		for _, a := range st.Snapshot(d6GateNode).AdminRequests {
			g.shown[a.File] = a
		}
		if a := g.shown[ack]; a.State == "refused" || a.State == "accepted" && a.NodePart != "" {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			<-done
			t.Fatalf("the relay did not decide %s within 30 s: %+v", ack, g.shown)
		}
	}
	cancel()
	<-done
	g.alarms = st.Snapshot(d6GateNode).Alarms
	got, err := rt.Store(node.AuditStream).Read(ctx, node.AuditStream, 0, 5000)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got {
		rec, err := audit.ParseRecord(r.Event)
		if err != nil {
			t.Fatal(err)
		}
		g.records = append(g.records, rec)
	}
	return g
}

// acts are the records of kind's node part in the node's audit stream.
func (g *d6GateRun) acts(kind authz.RequestKind) []*audit.Record {
	var out []*audit.Record
	for _, r := range g.records {
		if r.Action == d6GateActs[kind] {
			out = append(out, r)
		}
	}
	return out
}

func (g *d6GateRun) alarm(code string) bool {
	return slices.ContainsFunc(g.alarms, func(a node.StatusAlarm) bool { return a.Code == code })
}

func d6GateShow(recs []*audit.Record) string {
	b, _ := json.Marshal(recs)
	return string(b)
}

// The node acts on its part of an accepted node.baseline_ack only on an
// acceptance that is numbered, names the request and its signed bytes, and
// is numbered above the high mark. Four legs answer otherwise, and in each
// the node writes no config.baseline_acknowledged and shows the leg's own
// state and node part. The fifth, a verified acceptance, shows that the test
// sees the act: one config.baseline_acknowledged by the verified person,
// naming the payload and the decision. Each negative leg's control is a node
// with that check removed wherever it is made (the PR body).
func TestD6NodeActsOnlyOnVerifiedAcceptance(t *testing.T) {
	kinds := append([]authz.RequestKind{authz.KindNodeBaselineAck}, d6SensorKinds...)
	for _, leg := range []string{d6LegRefused, d6LegUnnamed, d6LegOther, d6LegTainted} {
		t.Run(leg, func(t *testing.T) {
			g := d6GateRunLeg(t, leg, kinds)
			ack := g.files[authz.KindNodeBaselineAck]
			s := g.shown[ack.name]
			if _, ok := g.col.decided(ack.nonce); !ok {
				t.Fatalf("node.baseline_ack did not reach the collector: %+v", s)
			}
			if acts := g.acts(authz.KindNodeBaselineAck); len(acts) != 0 {
				t.Errorf("node.baseline_ack: the node acted on a %s reply: %s", leg, d6GateShow(acts))
			}
			// Each leg's state and node part, compared for equality, so that a
			// part state renamed or changed cannot pass unseen (D5's N1 on
			// #827). A refusal has no node part; an acceptance that does not
			// name the request stays pending, its alarm raised when it was
			// recorded. The tainted leg's part is refused, which the design
			// defines as an acceptance the node never acts on, not even after
			// a reinstall clears the hold (AdminRequestStatus.NodePart,
			// relayEntry.Tainted). No leg reinstalls: that is the design's
			// meaning of refused, not something this test drives.
			want := map[string][2]string{
				d6LegRefused: {"refused", ""}, d6LegUnnamed: {"accepted", "pending"},
				d6LegOther: {"accepted", "pending"}, d6LegTainted: {"accepted", "refused"},
			}[leg]
			if s.State != want[0] || s.NodePart != want[1] {
				t.Errorf("node.baseline_ack: status %+v, want state %q and node part %q", s, want[0], want[1])
			}
			if (leg == d6LegUnnamed || leg == d6LegOther) && !g.alarm(node.AlarmAdminAcceptanceInvalid) {
				t.Errorf("node.baseline_ack: %s not raised; status %+v", node.AlarmAdminAcceptanceInvalid, s)
			}
			for _, kind := range d6SensorKinds {
				f := g.files[kind]
				if acts := g.acts(kind); len(acts) != 0 {
					t.Errorf("%s: the node acted on a %s reply: %s", kind, leg, d6GateShow(acts))
				}
				if s := g.shown[f.name]; s.NodePart == "done" {
					t.Errorf("%s: node part done on a %s reply: %+v", kind, leg, s)
				}
				_, relayed := g.col.decided(f.nonce)
				t.Logf("%s: relayed %t, status %+v; while the node relays no sensor kind this leg passes untested, and is not item 4.2's evidence", kind, relayed, g.shown[f.name])
			}
		})
	}
	t.Run(d6LegVerified, func(t *testing.T) {
		g := d6GateRunLeg(t, d6LegVerified, []authz.RequestKind{authz.KindNodeBaselineAck})
		ack := g.files[authz.KindNodeBaselineAck]
		s := g.shown[ack.name]
		seq, ok := g.col.decided(ack.nonce)
		if !ok {
			t.Fatalf("node.baseline_ack did not reach the collector: %+v", s)
		}
		acts := g.acts(authz.KindNodeBaselineAck)
		if len(acts) != 1 {
			t.Fatalf("the node did not act once on a verified acceptance: %s (status %+v)", d6GateShow(acts), s)
		}
		r := acts[0]
		if r.CorrelationID != s.RequestID || r.Actor.Type != authz.PrincipalHuman || r.Actor.ID != rptAdmin.ID ||
			r.Config == nil || r.Config.PayloadSHA256 != authz.AdminPayloadSHA256(ack.env) || r.Config.DecisionSeq != seq ||
			r.Outcome != audit.OutcomeDenied || r.ReasonCode != "baseline_not_held" {
			t.Errorf("config.baseline_acknowledged %s, want request %s by %s, payload %s, decision_seq %d, denied baseline_not_held",
				d6GateShow(acts), s.RequestID, rptAdmin.ID, authz.AdminPayloadSHA256(ack.env), seq)
		}
		// A denied acknowledgement is final: its part is refused (recorded as
		// denied; sign again), the same word the tainted leg pins.
		if s.State != "accepted" || s.NodePart != "refused" {
			t.Errorf("node.baseline_ack: status %+v, want state \"accepted\" and node part \"refused\"", s)
		}
	})
}
