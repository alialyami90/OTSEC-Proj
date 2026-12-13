package collector

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"otsec.local/otsec/contracts/adapter"
	"otsec.local/otsec/contracts/asset"
	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/contracts/register"
	"otsec.local/otsec/modules/security/collectorwire"
)

// Enrolled is one asset this collector collects from, with its capability
// profile. It comes from the collector's own configuration, never from a
// request.
type Enrolled struct {
	Asset   asset.Asset
	Profile asset.CapabilityProfile
}

// Runner runs one accepted run: the adapter session against the device, and
// the outcome the node receives. The SEL-751 runner wraps A2's sel751.Run.
// Run must return even when the session fails; a failure is a C2 result.
type Runner interface {
	Run(ctx context.Context, plan RunPlan) RunReport
}

// Hoster is optionally implemented by a Runner that can say which operations
// and runs its adapter hosts. decideRun asks it before it reads a
// credential, so a register run the adapter would not run (it hosts only the
// runs it was built and tested for) is refused as not_invocable and costs
// no secret read, floor entry or interval. A Runner without it is trusted
// to refuse in Run, as before.
type Hoster interface {
	Hosts(operationID string) bool
}

// RunPlan is one run that passed every check. Everything in it comes from
// the collector's configuration, its verified register and its stores; from
// the request only the operation, its parameters and the credential
// reference, all checked.
type RunPlan struct {
	Invocation adapter.Invocation
	Asset      asset.Asset
	Profile    asset.CapabilityProfile
	Endpoint   asset.Endpoint
	Register   *register.Package
	// Credential and Secret are nil for an operation at level 0.
	Credential *authz.CredentialRef
	Secret     *SecretHandle
	// Floor is the asset's failed-auth gate for this run.
	Floor *FloorGate
	// Dial connects only to the endpoint's configured host and port, and
	// only to a loopback address (D2-10, W-3).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// ReplySeq is the collector_seq of the accepted reply. NextSeq numbers
	// each event the run reports, durably.
	ReplySeq uint64
	NextSeq  func() (uint64, error)
	// Principal is the schedule the run is for; its records name it as the
	// actor, in the collector role.
	Principal authz.Principal
	// Audit builds the records the run reports, numbered from NextSeq. The
	// pipeline puts them in the outcome after the runner returns, with the
	// credential suspension it applies; a runner never sets Outcome.Audit.
	Audit *RunAudit

	runner Runner // Runner, or SNMPRunner for an SNMP run
}

// RunReport is what a run tells the pipeline besides the outcome. Its zero
// value is the cautious reading: QUI not sent, nothing learned.
type RunReport struct {
	Outcome collectorwire.RunOutcome
	// QUISent is true when the session sent QUI before the TCP close, or
	// when no login was confirmed. When a login was confirmed (the floor
	// gate saw "=>") and this is false, the relay may keep Level 1 until
	// TIDLE expires, so the pipeline sets the floor again: no new session
	// reaches the asset within TIDLE plus one minute (C7-A6-2).
	QUISent bool
	// Suspend is a credential fault the session found; empty when none.
	Suspend authz.SuspendReason
	// TIDLE is the port TIDLE read in the session; 0 when not read.
	TIDLE time.Duration
}

// PipelineConfig configures NewPipeline.
type PipelineConfig struct {
	NodeID        string
	PolicyVersion uint64
	Assets        []Enrolled
	State         *State
	Creds         *CredStore
	Registers     *Registers
	// Runner runs accepted runs. Nil means this collector hosts no adapter
	// yet: every run is refused with not_invocable after the checks that
	// need no adapter, and credential requests still work.
	Runner Runner
	// SNMPRunner runs accepted SNMPv3 runs (P4-3-C3 deliverable 5, D4-54).
	// Nil means this collector hosts no SNMP adapter: every SNMP run is
	// refused with not_invocable.
	SNMPRunner Runner
	// Limits are the C2 limits of every invocation, except MinIntervalMS,
	// which is the profile's. Zero values take DefaultLimits.
	Limits adapter.Limits
	// AdminKeys are the administrators' public keys, pinned out of band
	// (collector.json admin_keys). From C7 0.4 every credential request,
	// and an asset clear an administrator signed, is checked against them
	// (authz.VerifyAdminRequest). None pinned means every such request is
	// refused.
	AdminKeys []authz.AdminKey
	// InstallLimit installs are allowed per InstallWindow. Zero means 10
	// per hour. The budget stays as defence in depth: it now bounds how
	// fast a real administrator can be pressed into signing (D2-11).
	InstallLimit  int
	InstallWindow time.Duration
	// ReadClearFile returns the administrator's clear-suspension.json
	// (ClearSuspensionFileName) from the folder the node and the collector
	// both read, after checking that neither service can write the folder
	// or the file (protect.CheckDirFor, ReadFileFor). It
	// is read again for every asset.clear_suspension request, never
	// cached. Nil means no folder is configured, so no asset suspension
	// can be cleared.
	ReadClearFile func() ([]byte, error)
	// Alarm receives safety and integrity failures: a state write that
	// failed after a run, a result that fails the collector's own checks,
	// a runner panic. Nil drops them; the binary always sets it.
	Alarm func(error)
	// Now is the clock; nil means time.Now.
	Now func() time.Time
	// NewID returns invocation IDs; nil means a random UUID. Tests only.
	NewID func() string
}

// DefaultLimits are the invocation limits when the configuration sets none.
// They sit within the C2 ceilings. ConnectRetries is 0: nothing is retried.
var DefaultLimits = adapter.Limits{
	ConnectTimeoutMS: 10_000,
	StepTimeoutMS:    15_000,
	DeadlineMS:       120_000,
	MaxResponseBytes: adapter.MaxResponseBytes,
	ConnectRetries:   0,
}

// Pipeline is the collector's Handler: it decides every request and runs
// the accepted ones.
type Pipeline struct {
	cfg    PipelineConfig
	assets map[string]Enrolled

	mu   sync.Mutex
	busy map[string]bool // assets with a session open (D9)
}

// NewPipeline checks the configuration: every asset valid, enrolled on this
// node, with a valid profile it matches.
func NewPipeline(cfg PipelineConfig) (*Pipeline, error) {
	if cfg.State == nil || cfg.Creds == nil || cfg.Registers == nil {
		return nil, errors.New("collector: pipeline needs state, credentials and registers")
	}
	if cfg.PolicyVersion == 0 {
		return nil, errors.New("collector: policy version must be at least 1")
	}
	if cfg.Limits == (adapter.Limits{}) {
		cfg.Limits = DefaultLimits
	}
	if cfg.InstallLimit <= 0 {
		cfg.InstallLimit = 10
	}
	if cfg.InstallWindow <= 0 {
		cfg.InstallWindow = time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Alarm == nil {
		cfg.Alarm = func(error) {}
	}
	if cfg.NewID == nil {
		cfg.NewID = newUUID
	}
	p := &Pipeline{cfg: cfg, assets: map[string]Enrolled{}, busy: map[string]bool{}}
	outbound := map[string]string{} // "l4 host:port" -> the asset that has it
	for _, e := range cfg.Assets {
		if err := e.Asset.Validate(); err != nil {
			return nil, fmt.Errorf("collector: asset %s: %w", e.Asset.AssetID, err)
		}
		if string(e.Asset.NodeID) != cfg.NodeID {
			return nil, fmt.Errorf("collector: asset %s is enrolled on node %s, not %s", e.Asset.AssetID, e.Asset.NodeID, cfg.NodeID)
		}
		if err := e.Asset.CheckProfile(e.Profile); err != nil {
			return nil, fmt.Errorf("collector: asset %s: %w", e.Asset.AssetID, err)
		}
		if _, dup := p.assets[e.Asset.AssetID]; dup {
			return nil, fmt.Errorf("collector: asset %s is enrolled twice", e.Asset.AssetID)
		}
		// Two assets on one transport layer, host and port: the node could
		// not tie a flow there to one asset's session, so the collector does
		// not start (C2 0.9 §4, D4-68). The host is compared unmapped and
		// without a zone, as the sensor sees it. Only endpoints whose
		// CheckPath passes are compared: no other gets a session. So
		// port-server assets sharing one port, a real multi-drop layout,
		// load (D5, D1 on #547), and a transport from a later C1 minor loads
		// and is refused per endpoint at session time (D2-16; D3, D1 on
		// #547).
		for _, ep := range e.Asset.Endpoints {
			if ep.CheckPath() != nil {
				continue
			}
			l4, err := sharedL4(ep.Transport)
			if err != nil {
				return nil, fmt.Errorf("collector: asset %s: endpoint %s: %w", e.Asset.AssetID, ep.ID, err)
			}
			if l4 == "" {
				continue // a serial line: no outbound connection
			}
			a, err := netip.ParseAddr(ep.Host)
			if err != nil {
				return nil, fmt.Errorf("collector: asset %s: endpoint %s: host %q is not an IP address", e.Asset.AssetID, ep.ID, ep.Host)
			}
			k := l4 + " " + netip.AddrPortFrom(a.Unmap().WithZone(""), uint16(ep.Port)).String()
			if other, ok := outbound[k]; ok && other != e.Asset.AssetID {
				return nil, fmt.Errorf("collector: assets %s and %s share the outbound endpoint %s", other, e.Asset.AssetID, k)
			}
			outbound[k] = e.Asset.AssetID
		}
		p.assets[e.Asset.AssetID] = e
	}
	return p, nil
}

// sharedL4 is the transport layer the shared-endpoint check keys a
// transport on, or "" for a serial line, which has no outbound connection.
// Every transport whose endpoints can pass CheckPath has a case
// (TestSharedL4CoversEveryTransport), so the error is for a C1 transport
// added without one.
func sharedL4(t asset.Transport) (string, error) {
	switch t {
	case asset.Telnet, asset.SSH:
		return "tcp", nil
	case asset.SNMPv3:
		return "udp", nil
	case asset.Serial:
		return "", nil
	default:
		return "", fmt.Errorf("transport %q is not one the shared-endpoint check knows", t)
	}
}

// Refuse answers a request that failed decoding.
func (p *Pipeline) Refuse(ctx context.Context, requestID string, r *authz.Refusal) authz.CollectorReply {
	seq, err := p.cfg.State.NextSeq()
	if err != nil {
		return refused(requestID, 0, &authz.Refusal{Code: authz.RefuseStateUnavailable, Detail: "collector_seq unavailable"})
	}
	return refused(requestID, seq, r)
}

// Handle decides one request that passed authz.DecodeRequest. The decision
// is numbered first, so a number exists for every decision whatever it is,
// including one whose own state write then fails.
func (p *Pipeline) Handle(ctx context.Context, req *authz.CollectorRequest) (authz.CollectorReply, Work) {
	seq, err := p.cfg.State.NextSeq()
	if err != nil {
		return refused(req.RequestID, 0, &authz.Refusal{Code: authz.RefuseStateUnavailable, Detail: "collector_seq unavailable"}), nil
	}
	if req.PolicyVersion != p.cfg.PolicyVersion {
		return refused(req.RequestID, seq, &authz.Refusal{Code: authz.RefusePolicyVersion,
			Detail: fmt.Sprintf("request names policy %d, the collector has %d", req.PolicyVersion, p.cfg.PolicyVersion)}), nil
	}
	var r error
	if req.AdminSigned != nil || isCredentialKind(req.Kind) {
		// Every credential request, and a signed asset clear, must be an
		// administrator's signed request (C7 0.4, D2-11). The checks and
		// the nonce come before anything else is decided: before the
		// install budget, the store and the reuse rule, so no reply to an
		// unsigned or mis-bound request depends on a stored secret.
		admin, repeatOf, r := p.verifyAdmin(req, seq)
		if r == nil && repeatOf == 0 {
			r = p.decideAdmin(req, admin)
			if r == nil {
				p.recordAdmin(req, admin, seq)
			}
		}
		if r != nil {
			return refused(req.RequestID, seq, asRefusal(r).ForRequest(req.Contract)), nil
		}
		reply := authz.CollectorReply{Contract: authz.ContractID, RequestID: req.RequestID, Status: authz.ReplyAccepted, CollectorSeq: seq}
		if authz.AnswersRepeat(req.Contract) {
			// What the collector verified, so the node acts on its own
			// part only for this request (C7 0.5). A repeat takes its own
			// number and names the first decision; it ran nothing.
			reply.RepeatOf = repeatOf
			reply.Admin = &authz.AdminAccepted{
				AdminKeyID:    req.AdminSigned.KeyID,
				Principal:     admin.Principal,
				Nonce:         admin.Nonce,
				PayloadSHA256: authz.AdminPayloadSHA256(req.AdminSigned),
			}
			if authz.NamesAdminKeys(req.Contract) {
				// The keys this decision was made under (C7 0.10), so the
				// node records a key's grant of a kind before its first use
				// (D4-68 ruling 9). Only a request stamped 0.10 or later
				// gets them: a node built for 0.9 decodes replies strictly.
				reply.Admin.Keys = authz.AdminKeyEntries(p.cfg.AdminKeys)
				reply.Admin.KeysDigest = authz.AdminKeysDigest(reply.Admin.Keys)
			}
		}
		return reply, nil
	}
	switch {
	case req.Kind == authz.KindRun && req.Run != nil:
		var work Work
		var invID string
		invID, work, r = p.decideRun(req, seq)
		if r == nil {
			reply := authz.CollectorReply{Contract: authz.ContractID, RequestID: req.RequestID, Status: authz.ReplyAccepted, InvocationID: invID, CollectorSeq: seq}
			if w, ok := work.(*runWork); ok && authz.NamesRuns(req.Contract) {
				// The bound the node holds its wait to (D4-24). Only a
				// request stamped 0.7 or later gets it: a node built for
				// 0.6 decodes replies strictly.
				reply.RunDeadlineMS = uint64(w.plan.Invocation.Limits.DeadlineMS)
			}
			return reply, work
		}
	case req.Kind == authz.KindAssetClearSusp && req.AssetClearSusp != nil:
		r = p.clearAsset(req)
	default:
		r = &authz.Refusal{Code: authz.RefuseInvalid, Detail: "body does not match kind"}
	}
	if r != nil {
		return refused(req.RequestID, seq, asRefusal(r).ForRequest(req.Contract)), nil
	}
	return authz.CollectorReply{Contract: authz.ContractID, RequestID: req.RequestID, Status: authz.ReplyAccepted, CollectorSeq: seq}, nil
}

func isCredentialKind(k authz.RequestKind) bool {
	return k == authz.KindCredentialInstall || k == authz.KindCredentialRevoke || k == authz.KindCredentialClearSusp
}

// verifyAdmin checks an admin-signed request against the pinned keys, this
// collector's node and current install key, and the clock, then spends its
// nonce durably. Every failure is admin_unverified naming the check, and
// raises an alarm with the reason, which never holds the payload: a
// request the node invented, altered or replayed is worth an operator's
// look.
//
// A request stamped 0.5 or later whose exact payload was accepted while
// its nonce is still held is a repeat: repeatOf is the first decision's
// collector_seq, the nonce is not spent again, and the caller runs nothing
// (C7 0.5). The request has passed every check first, so a repeat is only
// ever the bytes the administrator signed, inside their window.
//
// seq is this decision's number. Two sends of the same bytes can overlap:
// the one numbered first can find the decision the other recorded, under a
// higher number. A repeat names an earlier decision, so that is refused as
// a replay, the answer the second send got before 0.5 (A6 F1 on #186).
func (p *Pipeline) verifyAdmin(req *authz.CollectorRequest, seq uint64) (admin *authz.AdminRequest, repeatOf uint64, err error) {
	bind := authz.AdminBinding{NodeID: p.cfg.NodeID, InstallKeyID: p.cfg.Creds.InstallKey().KeyID}
	// Judged at the state's admin clock, which never goes back, so a
	// clock put back cannot reopen a spent request's window (A6 on #153).
	at, behind := p.cfg.State.AdminClock()
	if behind > authz.MaxAdminClockSkew {
		p.cfg.Alarm(fmt.Errorf("collector: the clock is %s behind the last admin decision; %s request %s is judged at %s",
			behind.Round(time.Second), req.Kind, req.RequestID, at.UTC().Format(time.RFC3339)))
	}
	admin, err = authz.VerifyAdminRequest(req, p.cfg.AdminKeys, bind, at)
	if err == nil && authz.AnswersRepeat(req.Contract) {
		if first, ok := p.cfg.State.AdminRepeat(admin.Nonce, authz.AdminPayloadSHA256(req.AdminSigned)); ok {
			if first < seq {
				return admin, first, nil
			}
			err = &authz.AdminRejected{Check: authz.AdminCheckReplay,
				Reason: fmt.Sprintf("decided as collector_seq %d, after this decision %d", first, seq)}
		}
	}
	if err == nil {
		err = p.cfg.State.SpendAdminNonce(admin.Nonce, admin.Expires())
	}
	var rej *authz.AdminRejected
	switch {
	case err == nil:
		return admin, 0, nil
	case errors.As(err, &rej):
		p.cfg.Alarm(fmt.Errorf("collector: %s request %s refused: %w", req.Kind, req.RequestID, err))
		return nil, 0, rej.Refusal()
	default:
		return nil, 0, err // the state could not record the nonce
	}
}

// recordAdmin keeps an accepted request stamped 0.5 or later for the
// repeat answer. The decision has already acted, so a failure to record
// is an alarm, not a refusal: the reply says what happened, and a resend
// is then refused as a replay, never repeated.
func (p *Pipeline) recordAdmin(req *authz.CollectorRequest, admin *authz.AdminRequest, seq uint64) {
	if !authz.AnswersRepeat(req.Contract) {
		return
	}
	if err := p.cfg.State.RecordAdminDecision(admin.Nonce, authz.AdminPayloadSHA256(req.AdminSigned), seq); err != nil {
		p.cfg.Alarm(fmt.Errorf("collector: %s request %s was accepted as collector_seq %d but not kept for a repeat: %w", req.Kind, req.RequestID, seq, err))
	}
}

// decideAdmin runs a verified admin request's body, as the 0.3 request
// in the clear ran, with the signed principal.
func (p *Pipeline) decideAdmin(req *authz.CollectorRequest, a *authz.AdminRequest) error {
	switch {
	case a.CredentialInstall != nil:
		return p.install(*a.CredentialInstall)
	case a.CredentialRevoke != nil:
		_, err := p.cfg.Creds.Revoke(*a.CredentialRevoke)
		return err
	case a.CredentialClearSusp != nil:
		_, err := p.cfg.Creds.ClearSuspension(*a.CredentialClearSusp)
		return err
	case a.AssetClearSusp != nil:
		// The administrator signed the clear, so the collector needs no
		// file from the shared folder: the request names the suspension.
		if _, ok := p.assets[a.AssetClearSusp.AssetID]; !ok {
			return &authz.Refusal{Code: authz.RefuseAssetNotEnrolled, Detail: a.AssetClearSusp.AssetID}
		}
		return p.cfg.State.ClearAssetSuspension(a.AssetClearSusp.AssetID, a.AssetClearSusp.Ref)
	case a.NodeQuarantineClear != nil, a.NodeSeqResetAck != nil:
		// The node's own action, which it takes only on the reply's
		// AdminAcceptance. The collector's part is the checks and the
		// spent nonce, and the decision in the node's audit chain.
		return nil
	case a.NodeChangeApproval != nil, a.NodeBaselineAck != nil:
		// The node's own action too (C7 0.6): the collector's part is the
		// checks, the approval's window included, and the spent nonce. Its
		// collector_seq is what makes an approval provably prior to a read
		// (C8 ApprovalCovers). The asset is checked only now, after a valid
		// signature by a key allowed the kind, so the answer is no probe.
		id := ""
		if a.NodeChangeApproval != nil {
			id = a.NodeChangeApproval.AssetID
		} else {
			id = a.NodeBaselineAck.AssetID
		}
		if _, ok := p.assets[id]; !ok {
			return &authz.Refusal{Code: authz.RefuseAssetNotEnrolled, Detail: id}
		}
		return nil
	case a.NodeNetworkBaselineAck != nil:
		// The node's own action (C7 0.10). The collector does not know the
		// node's sensors, so it has no asset to check: the node checks the
		// sensor, both digests and the accepted document after this
		// acceptance (docs/phase4/D3-c7-0.10-c8-0.12.md §1.2).
		return nil
	case a.NodeSensorEnrol != nil, a.NodeSensorRevoke != nil:
		// The node's own action (C7 0.11, C7-5). The collector does not
		// know the node's sensors: it checks no body field, opens no
		// connection to a sensor host, and changes its state only as for
		// every admin kind: the decision's collector_seq, the spent nonce,
		// the kept decision (which holds the payload's hash) and the admin
		// clock. The acceptance names the
		// payload's hash and no sensor field; the node reads the body it
		// relayed once the acceptance names it, and makes C7-4's and C8-2's
		// checks itself, SL-9's among them.
		return nil
	}
	// VerifyAdminRequest refuses a body that does not match its kind before
	// this, so no verified request reaches it.
	return &authz.Refusal{Code: authz.RefuseInvalid, Detail: "body does not match kind"}
}

// ClearSuspensionFileName, ClearSuspensionSchema and
// MaxClearSuspensionBytes are the node's (platform/node): the collector
// reads the same administrator file. cmd/otsec-collector's tests keep
// them equal.
const (
	ClearSuspensionFileName = "clear-suspension.json"
	ClearSuspensionSchema   = "otsec.clear-suspension/0.1"
	MaxClearSuspensionBytes = 4 << 10
)

type clearFile struct {
	Schema  string `json:"schema"`
	AssetID string `json:"asset_id"`
	Ref     string `json:"ref"`
}

// clearAsset decides an asset.clear_suspension in the clear (C7 0.2, D2-15),
// for an asset whose endpoints are all labelled simulated. The node
// asks after it has recorded its own clear, but the request alone clears
// nothing: the collector reads the administrator's file itself, and the
// request, the file and the invocation that suspended the asset must all
// name the same asset and ref. Anything else is suspension_mismatch and
// changes nothing, so the asset stays suspended here. The decision reaches
// the audit chain as the node's collector.request record for this reply.
func (p *Pipeline) clearAsset(req *authz.CollectorRequest) error {
	if req.OnBehalfOf.Type != authz.PrincipalNode {
		return &authz.Refusal{Code: authz.RefusePrincipal, Detail: "asset clear requests come from the node"}
	}
	body := *req.AssetClearSusp
	e, ok := p.assets[body.AssetID]
	if !ok {
		return &authz.Refusal{Code: authz.RefuseAssetNotEnrolled, Detail: body.AssetID}
	}
	if ep, off := offLabEndpoint(e.Asset); off {
		// Off the lab only an administrator's signed clear lifts a
		// suspension (P4-H1). The node's clear in the clear is an unsigned
		// admin request, refused before the file is read, whatever the
		// node believes about itself.
		p.cfg.Alarm(fmt.Errorf("collector: %s request %s refused: asset %s has endpoint %s not labelled simulated, so %s lifts nothing; only a signed %s does",
			req.Kind, req.RequestID, body.AssetID, ep, ClearSuspensionFileName, authz.KindAssetClearSusp))
		return authz.AdminRefusal(authz.AdminCheckEnvelope)
	}
	if p.cfg.ReadClearFile == nil {
		return &authz.Refusal{Code: authz.RefuseSuspensionMismatch, Detail: "no administrators' folder is configured"}
	}
	b, err := p.cfg.ReadClearFile()
	if err != nil {
		msg := err.Error()
		if len(msg) > 256 {
			msg = msg[:256] // the reply detail is bounded (C7 reply schema)
		}
		return &authz.Refusal{Code: authz.RefuseSuspensionMismatch, Detail: ClearSuspensionFileName + " not read: " + msg}
	}
	var f clearFile
	if err := collectorwire.DecodeStrict(b, &f); err != nil || f.Schema != ClearSuspensionSchema {
		return &authz.Refusal{Code: authz.RefuseSuspensionMismatch, Detail: ClearSuspensionFileName + " is not a " + ClearSuspensionSchema + " object"}
	}
	if f.AssetID != body.AssetID || f.Ref != body.Ref {
		return &authz.Refusal{Code: authz.RefuseSuspensionMismatch, Detail: "the request and " + ClearSuspensionFileName + " name different suspensions"}
	}
	return p.cfg.State.ClearAssetSuspension(body.AssetID, body.Ref)
}

// offLabEndpoint returns the first endpoint of a that is not labelled
// simulated, if it has one. Such an asset's suspension is never lifted
// through the unsigned clear-suspension.json (P4-H1).
func offLabEndpoint(a asset.Asset) (string, bool) {
	for _, ep := range a.Endpoints {
		if ep.Target != asset.Simulated {
			return ep.ID, true
		}
	}
	return "", false
}

// install spends one install from the budget, then installs. The budget is
// spent before any check of the body, so a request that a later check
// refuses still counts: that bounds guessing through the reuse rule, now
// by an administrator who signs (D2-11).
func (p *Pipeline) install(body authz.CredentialInstallBody) error {
	if err := p.cfg.State.TakeInstall(p.cfg.InstallLimit, p.cfg.InstallWindow); err != nil {
		return err
	}
	var t InstallTarget
	if e, ok := p.assets[body.Ref.AssetID]; ok {
		a := e.Asset
		t.Asset = &a
		t.Register, _, _ = p.registerFor(e.Profile)
	}
	_, err := p.cfg.Creds.Install(body, t)
	return err
}

// decideRun runs the checks for a run, in this order, and stops at the
// first refusal. Nothing before the accepted reply opens a connection.
//
//  1. The principal is a schedule, which acts with the collector role. A
//     person, whatever their role, never causes device I/O directly.
//  2. The asset is enrolled on this node.
//  3. D2-4: no endpoint of the asset is labelled device-observed, and the
//     run's endpoint is labelled simulated.
//  4. D2-10: every outbound endpoint of the asset has a loopback IP
//     literal as its host. Host names, localhost included, are refused.
//  5. The register package the profile's firmware allowlist names is
//     active, which means its signature verified in this collector, and the
//     run names its revision; and an adapter is hosted. An allowlist of
//     "none" finds no package (C1 on deliverable 5). An SNMP run (every
//     step an SNMP operation) goes to the SNMP runner, anything else to the
//     line runner.
//  6. The operation is invocable, read-only, in the operate phase, with
//     parameters that render, and a credential exactly when it needs one
//     (RunBody.ValidateAgainst). A register run (C7 0.7) takes no
//     parameters, its steps are each held to the same rules, its level is
//     its highest step's, and a request stamped before 0.7 may not name
//     one (CollectorRequest.ValidateRun). If the runner says which
//     operations it hosts (Hoster), the name must be one of them. An SNMP
//     run instead needs a request that may name runs, no parameters, a
//     credential and an snmpv3 endpoint; a line operation is never run on
//     an snmpv3 endpoint.
//  7. The invocation the collector builds passes C2's checks against the
//     asset and profile (Validate, ValidateWith, CheckAgainst): asset not
//     suspended, a binding that compares something, a credential only where
//     C1 allows one; and no earlier run's outcome suspended the asset.
//  8. The failed-auth floor, then the profile's minimum interval.
//  9. One session per device: no other run to the asset is open.
//  10. The credential: current version active, bound to this use, its
//     access level reached by the register; the secret is decrypted only
//     here, after every other check. An snmpv3 credential's engine ID must
//     still be the asset's declared snmp_engine_id (C2 2.3 step 1).
//  11. The run's start is recorded durably.
func (p *Pipeline) decideRun(req *authz.CollectorRequest, seq uint64) (string, Work, error) {
	body := req.Run
	// 1.
	if req.OnBehalfOf.Type != authz.PrincipalSchedule {
		return "", nil, &authz.Refusal{Code: authz.RefusePrincipal, Detail: "run requests come from a schedule"}
	}
	// 2.
	e, ok := p.assets[body.AssetID]
	if !ok {
		return "", nil, &authz.Refusal{Code: authz.RefuseAssetNotEnrolled, Detail: fmt.Sprintf("asset %s is not enrolled on this node", body.AssetID)}
	}
	// 3 and 4.
	ep, err := collectionEndpoint(e.Asset)
	if err != nil {
		return "", nil, err
	}
	// 5.
	pkg, m, ok := p.registerFor(e.Profile)
	if !ok {
		return "", nil, &authz.Refusal{Code: authz.RefuseRegisterUnverified, Detail: fmt.Sprintf("no verified register package for allowlist %s", e.Profile.Firmware.Allowlist)}
	}
	if body.RegisterVersion != pkg.Revision {
		return "", nil, &authz.Refusal{Code: authz.RefuseRegisterVersion, Detail: fmt.Sprintf("request names register %d, active is %d", body.RegisterVersion, pkg.Revision)}
	}
	snmp := snmpRun(pkg, body.OperationID) != nil
	runner := p.cfg.Runner
	if snmp {
		runner = p.cfg.SNMPRunner
	}
	if runner == nil {
		return "", nil, &authz.Refusal{Code: authz.RefuseNotInvocable, Detail: fmt.Sprintf("this collector hosts no adapter for family %s", e.Profile.ProductFamily)}
	}
	// 6.
	level := ""
	if snmp {
		if err := checkSNMPRun(req, ep); err != nil {
			return "", nil, err
		}
	} else {
		if ep.Transport == asset.SNMPv3 {
			return "", nil, &authz.Refusal{Code: authz.RefuseNotInvocable, Detail: fmt.Sprintf("%s is not an SNMP run, and endpoint %s is snmpv3", body.OperationID, ep.ID)}
		}
		if err := req.ValidateRun(m); err != nil {
			return "", nil, err
		}
		if level, err = body.AccessLevel(m); err != nil {
			return "", nil, err
		}
	}
	if h, ok := runner.(Hoster); ok && !h.Hosts(body.OperationID) {
		return "", nil, &authz.Refusal{Code: authz.RefuseNotInvocable, Detail: fmt.Sprintf("this collector's adapter for family %s does not host %s", e.Profile.ProductFamily, body.OperationID)}
	}
	// 7.
	inv, err := p.invocation(req, e, ep, pkg, m)
	if err != nil {
		return "", nil, err
	}
	if err := p.cfg.State.CheckSuspended(body.AssetID); err != nil {
		return "", nil, err
	}
	// 8.
	if err := p.cfg.State.CheckFloor(body.AssetID); err != nil {
		return "", nil, err
	}
	if err := p.cfg.State.CheckInterval(body.AssetID, time.Duration(inv.Limits.MinIntervalMS)*time.Millisecond); err != nil {
		return "", nil, err
	}
	// 9.
	if !p.claim(body.AssetID) {
		return "", nil, &authz.Refusal{Code: authz.RefuseBusy, Detail: fmt.Sprintf("a session to asset %s is open", body.AssetID)}
	}
	release := func() { p.release(body.AssetID) }
	// 10.
	var secret *SecretHandle
	var cred *authz.CredentialRef
	if body.CredentialRef != "" {
		use := authz.Use{
			NodeID: p.cfg.NodeID, AssetID: body.AssetID, EndpointID: ep.ID,
			Transport: authz.Transport(ep.Transport), AckScope: ackScope(&ep), AccessLevel: level,
		}
		h, ref, err := p.cfg.Creds.Acquire(body.CredentialRef, use, pkg)
		if err != nil {
			release()
			return "", nil, err
		}
		// Acquire has no asset: the engine ID it was installed for must
		// still be the asset's declared one (C2 2.3 step 1; C1 and C6 on
		// #456).
		if ref.Transport == authz.TransportSNMPv3 {
			if id, ok := e.Asset.Declared(asset.AttrSNMPEngineID); !ok || ref.USM == nil || id != ref.USM.EngineID {
				h.Close()
				release()
				return "", nil, &authz.Refusal{Code: authz.RefuseCredentialMismatch, Detail: fmt.Sprintf("credential %s is for another engine ID than the asset's declared %s", ref.ID, asset.AttrSNMPEngineID)}
			}
		}
		secret, cred = h, &ref
	}
	// 11.
	if err := p.cfg.State.BeginRun(body.AssetID); err != nil {
		if secret != nil {
			secret.Close()
		}
		release()
		return "", nil, err
	}
	plan := RunPlan{
		Invocation: inv, Asset: e.Asset, Profile: e.Profile, Endpoint: ep, Register: pkg,
		Credential: cred, Secret: secret, Floor: NewFloorGate(p.cfg.State, body.AssetID),
		Dial: endpointDialer(ep), ReplySeq: seq, NextSeq: p.cfg.State.NextSeq,
		Principal: req.OnBehalfOf, runner: runner,
	}
	plan.Floor.Alarm = p.cfg.Alarm
	plan.Audit = newRunAudit(p, &plan)
	return inv.InvocationID, &runWork{p: p, plan: plan, release: release}, nil
}

// runWork is an accepted run. Whichever of Run and Discard the server calls
// first, the run happens at most once, and the secret is wiped and the
// device freed exactly once. A later call does nothing, so it can never run
// without the claim or free a claim a later run holds (D9; A6 on #97).
type runWork struct {
	p       *Pipeline
	plan    RunPlan
	release func()
	once    sync.Once
}

// Run runs the plan. Called after Run or Discard, it runs nothing and
// returns an outcome with no result.
func (w *runWork) Run(ctx context.Context) collectorwire.RunOutcome {
	out := collectorwire.RunOutcome{InvocationID: w.plan.Invocation.InvocationID}
	w.once.Do(func() {
		defer w.finish()
		out = w.p.execute(ctx, w.plan)
	})
	return out
}

// Discard frees what the decision holds when the run never starts: no
// connection is made, and the floor and interval stay as recorded.
func (w *runWork) Discard() { w.once.Do(w.finish) }

func (w *runWork) finish() {
	if w.plan.Secret != nil {
		w.plan.Secret.Close()
	}
	w.release()
}

// execute runs the plan and applies what the run reported to the stores.
func (p *Pipeline) execute(ctx context.Context, plan RunPlan) collectorwire.RunOutcome {
	deadline := time.Duration(plan.Invocation.Limits.DeadlineMS)*time.Millisecond + 10*time.Second
	ctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	report := p.runSafely(ctx, plan)
	asset := plan.Asset.AssetID
	if report.TIDLE > 0 {
		if err := p.cfg.State.SetTIDLE(asset, report.TIDLE); err != nil {
			p.cfg.Alarm(fmt.Errorf("collector: record TIDLE of %s: %w", asset, err))
		}
	}
	// The outcome code's suspensions apply even when the result fails the
	// checks below: suspending is the cautious direction.
	code := outcomeCode(report.Outcome)
	if r := code.Suspends(); r != "" {
		if err := p.cfg.State.SuspendAsset(asset, code, plan.Invocation.InvocationID); err != nil {
			p.cfg.Alarm(fmt.Errorf("collector: suspend asset %s (%s): %w", asset, r, err))
		}
	}
	credSuspend := report.Suspend
	if credSuspend == "" && !snmpEndpoint(plan.Endpoint) {
		// An SNMP run suspends no credential, whatever its code: an
		// authenticated FID mismatch suspends the asset only, above
		// (Result.SuspendsCredential; C1 on #445, D4-54).
		credSuspend = authz.SuspendReason(code.SuspendsCredential())
	}
	if credSuspend != "" && plan.Credential != nil {
		if _, changed, err := p.cfg.Creds.Suspend(plan.Credential.ID, plan.Credential.Version, credSuspend); err != nil {
			p.cfg.Alarm(fmt.Errorf("collector: suspend %s: %w", plan.Credential.ID, err))
		} else if changed {
			// Only a suspension that happened is recorded: not one the
			// store refused, nor a credential already suspended or
			// revoked (A6 on #112).
			plan.Audit.Add(audit.ActionCredentialSuspend, audit.OutcomeSucceeded, suspendReason(credSuspend), nil)
		}
	}
	switch {
	case plan.Floor.LoginConfirmed() && !report.QUISent:
		// Level 1 may outlive the connection until TIDLE expires: set the
		// floor again so no session lands on it (no TIDLE reconnect).
		err := p.cfg.State.BeginAuth(asset)
		if errors.Is(err, ErrStateUnavailable) {
			// The state broke during this session: the run began only
			// after CheckFloor passed, and FloorAfterBreak needs a broken
			// state. The floor on disk runs from ACC; move it to the
			// session's end (D4-3).
			err = p.cfg.State.FloorAfterBreak(asset)
		}
		if err != nil {
			p.cfg.Alarm(fmt.Errorf("collector: set floor after unclean exit from %s: %w", asset, err))
		}
	case plan.Floor.LoginConfirmed():
		// QUI was sent, so the relay is back at Level 0: the floor kept
		// since "=>" can go (D2-16).
		if err := p.cfg.State.EndAuth(asset); err != nil {
			p.cfg.Alarm(fmt.Errorf("collector: clear floor after QUI to %s: %w", asset, err))
		}
	}
	report.Outcome.Audit = plan.Audit.Records()
	p.checkResult(plan, report.Outcome)
	return report.Outcome
}

// outcomeCode is the error code of the outcome's result, read leniently and
// without Result.Validate: a result inconsistent with its own bytes (an
// adapter fault, or a redaction over a prompt) still suspends what its code
// suspends (A6 on #106). "" when the result is ok or has no error object.
// An unknown code reads as failed.unknown, which suspends nothing.
func outcomeCode(o collectorwire.RunOutcome) adapter.Code {
	var r struct {
		Error *struct {
			Code adapter.Code `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(o.Result, &r) != nil || r.Error == nil {
		return ""
	}
	return r.Error.Code.Effective()
}

// runSafely calls the runner, and turns a panic into an alarm and an empty
// outcome, which the node treats as outcome unknown. The floor and the
// stores stay in their cautious state.
func (p *Pipeline) runSafely(ctx context.Context, plan RunPlan) (report RunReport) {
	defer func() {
		if v := recover(); v != nil {
			p.cfg.Alarm(fmt.Errorf("collector: runner panicked in invocation %s: %v", plan.Invocation.InvocationID, v))
			report = RunReport{Outcome: collectorwire.RunOutcome{InvocationID: plan.Invocation.InvocationID}}
		}
	}()
	runner := plan.runner
	if runner == nil {
		runner = p.cfg.Runner // a plan built outside decideRun
	}
	return runner.Run(ctx, plan)
}

// checkResult runs the collector's own checks on the result before it is
// sent (C2 EP-4): Validate, CheckLines against the verified register, and
// CheckAgainst the asset. A failure is an alarm, and the outcome is still
// sent, because evidence is never dropped; the node quarantines it.
func (p *Pipeline) checkResult(plan RunPlan, o collectorwire.RunOutcome) {
	id := plan.Invocation.InvocationID
	if o.InvocationID != id {
		p.cfg.Alarm(fmt.Errorf("collector: runner returned the outcome of %q for invocation %s", o.InvocationID, id))
		return
	}
	res, err := adapter.DecodeResult(o.Result)
	if err == nil {
		err = res.Validate()
	}
	if err == nil && snmpEndpoint(plan.Endpoint) {
		// An SNMP result has no lines: CheckSNMP holds its reads, its
		// redactions and its identity to the register (C2 0.7).
		if serr := res.CheckSNMP(plan.Register, plan.Invocation); serr != nil {
			p.cfg.Alarm(fmt.Errorf("collector: SAFETY: the SNMP result of invocation %s fails CheckSNMP: %w", id, serr))
			return
		}
		err = res.CheckAgainst(plan.Invocation, plan.Asset)
	} else if err == nil {
		if lerr := res.CheckLines(plan.Register, plan.Invocation); lerr != nil {
			p.cfg.Alarm(fmt.Errorf("collector: SAFETY: invocation %s put a line on the wire the register does not allow: %w", id, lerr))
			return
		}
		err = res.CheckAgainst(plan.Invocation, plan.Asset)
	}
	if err != nil {
		p.cfg.Alarm(fmt.Errorf("collector: result of invocation %s fails the collector's checks: %w", id, err))
	}
}

// invocation builds the C2 invocation for a run and checks it (step 7).
func (p *Pipeline) invocation(req *authz.CollectorRequest, e Enrolled, ep asset.Endpoint, pkg *register.Package, m *register.Matcher) (adapter.Invocation, error) {
	inv := adapter.Invocation{
		Schema:        adapter.Contract,
		InvocationID:  p.cfg.NewID(),
		RequestedAt:   p.cfg.Now().UTC().Format(time.RFC3339),
		PrincipalRef:  req.OnBehalfOf.ID,
		AssetID:       e.Asset.AssetID,
		EndpointID:    ep.ID,
		ProfileID:     e.Profile.ProfileID,
		OperationID:   req.Run.OperationID,
		Params:        req.Run.Params,
		CredentialRef: req.Run.CredentialRef,
		Limits:        p.cfg.Limits,
	}
	var lookup adapter.OperationLookup = adapter.RegisterLookup{M: m}
	if run := snmpRun(pkg, req.Run.OperationID); run != nil {
		inv.Limits, lookup = snmpLimits(p.cfg.Limits, pkg, run), snmpLookup{pkg}
	} else if _, isRun := m.Run(req.Run.OperationID); isRun {
		// A run's bytes, deadline and step timeout come from the signed
		// register, never from the request or this collector's defaults
		// (C7 0.7): the defaults would cut a run short.
		var err error
		if inv.Limits, err = p.cfg.Limits.ForRun(m, req.Run.OperationID); err != nil {
			return adapter.Invocation{}, &authz.Refusal{Code: authz.RefuseNotInvocable, Detail: err.Error()}
		}
	}
	if len(inv.Params) == 0 {
		inv.Params = nil
	}
	if e.Profile.SessionLimits != nil {
		inv.Limits.MinIntervalMS = e.Profile.SessionLimits.MinIntervalMS
	}
	for _, name := range e.Asset.Effective().IdentityBinding.Attributes {
		if v, ok := e.Asset.Declared(name); ok {
			inv.Expected = append(inv.Expected, adapter.Expected{Name: name, Value: v})
		}
	}
	if err := inv.ValidateWith(lookup); err != nil {
		return adapter.Invocation{}, c2Refusal(err)
	}
	if err := inv.CheckAgainst(e.Asset, e.Profile); err != nil {
		return adapter.Invocation{}, c2Refusal(err)
	}
	return inv, nil
}

// c2Refusal maps a C2 invocation check to the C7 refusal the collector
// replies with. The C2 code stays in the detail.
func c2Refusal(err error) *authz.Refusal {
	code := authz.RefuseInvalid
	var ce *adapter.CodedError
	if errors.As(err, &ce) {
		switch ce.Code {
		case adapter.RefusedAssetSuspended:
			code = authz.RefuseAssetNotEnrolled
		case adapter.RefusedNotInvocable:
			code = authz.RefuseNotInvocable
		case adapter.RefusedInvalidParams:
			code = authz.RefuseBadParams
		case adapter.RefusedCredentialUnavailable:
			code = authz.RefuseCredentialUnusable
		}
	}
	return &authz.Refusal{Code: code, Detail: err.Error()}
}

// collectionEndpoint applies D2-4, D2-10 and the C1 path rule (D2-16) to
// the asset and returns its one outbound endpoint. C7 0.1 runs carry no endpoint ID, so an asset with more
// than one outbound endpoint is refused rather than guessed at.
func collectionEndpoint(a asset.Asset) (asset.Endpoint, error) {
	var out []asset.Endpoint
	for _, ep := range a.Endpoints {
		if ep.Target == asset.DeviceObserved {
			return asset.Endpoint{}, &authz.Refusal{Code: authz.RefuseAssetNotEnrolled,
				Detail: fmt.Sprintf("D2-4: endpoint %s is labelled device-observed; Phase 2 collects from simulators only", ep.ID)}
		}
		if ep.Transport == asset.Telnet || ep.Transport == asset.SSH || ep.Transport == asset.SNMPv3 {
			if err := loopbackLiteral(ep.Host); err != nil {
				return asset.Endpoint{}, &authz.Refusal{Code: authz.RefuseAssetNotEnrolled,
					Detail: fmt.Sprintf("D2-10: endpoint %s: %v", ep.ID, err)}
			}
			out = append(out, ep)
		}
	}
	switch {
	case len(out) == 0:
		return asset.Endpoint{}, &authz.Refusal{Code: authz.RefuseAssetNotEnrolled, Detail: "asset has no outbound endpoint"}
	case len(out) > 1:
		return asset.Endpoint{}, &authz.Refusal{Code: authz.RefuseInvalid, Detail: "asset has more than one outbound endpoint and the run names none"}
	case out[0].Target != asset.Simulated:
		return asset.Endpoint{}, &authz.Refusal{Code: authz.RefuseAssetNotEnrolled,
			Detail: fmt.Sprintf("D2-4: endpoint %s is not labelled simulated", out[0].ID)}
	}
	// C1 0.2: only a direct path gets a session. The adapter checks it too,
	// before it dials (defence in depth).
	if err := out[0].CheckPath(); err != nil {
		return asset.Endpoint{}, &authz.Refusal{Code: authz.RefuseAssetNotEnrolled, Detail: err.Error()}
	}
	return out[0], nil
}

// loopbackLiteral accepts only an IPv4 literal in 127.0.0.0/8 or the IPv6
// literal ::1 (D2-10). It never resolves a name, so "localhost" is refused,
// and it refuses zones and IPv4-mapped IPv6 forms.
func loopbackLiteral(host string) error {
	a, err := netip.ParseAddr(host)
	if err != nil || a.Zone() != "" {
		return fmt.Errorf("host %q is not an IP literal", host)
	}
	if (a.Is4() && a.IsLoopback()) || a == netip.IPv6Loopback() {
		return nil
	}
	return fmt.Errorf("host %q is not a loopback address", host)
}

// errDialRefused is returned by an endpoint dialer for any other address.
var errDialRefused = errors.New("collector: dial refused: not the run's endpoint")

// endpointDialer permits exactly the endpoint's host and port, over UDP for
// an snmpv3 endpoint and TCP for any other, and checks D2-10 again at dial
// time. A telnet endpoint is dialed with TCP keep-alive off (C2 0.11 §4): a
// probe resends one octet the to-device digest cannot tell from a changed
// one. The setting comes from the endpoint's transport alone.
func endpointDialer(ep asset.Endpoint) func(ctx context.Context, network, addr string) (net.Conn, error) {
	want := net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port))
	proto := "tcp"
	if ep.Transport == asset.SNMPv3 {
		proto = "udp"
	}
	var d net.Dialer
	if ep.Transport == asset.Telnet {
		d.KeepAlive = -1 // "keep-alive probes are disabled" (net.Dialer)
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if (network != proto && network != proto+"4" && network != proto+"6") || addr != want {
			return nil, fmt.Errorf("%w: %s %s", errDialRefused, network, addr)
		}
		if err := loopbackLiteral(ep.Host); err != nil {
			return nil, fmt.Errorf("%w: %v", errDialRefused, err)
		}
		return d.DialContext(ctx, network, addr)
	}
}

func (p *Pipeline) claim(asset string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.busy[asset] {
		return false
	}
	p.busy[asset] = true
	return true
}

func (p *Pipeline) release(asset string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.busy, asset)
}

func refused(requestID string, seq uint64, r *authz.Refusal) authz.CollectorReply {
	return authz.CollectorReply{Contract: authz.ContractID, RequestID: requestID, Status: authz.ReplyRefused, Refusal: r, CollectorSeq: seq}
}

// asRefusal turns any decision error into a refusal: a C7 refusal as it is,
// a store failure as collector_state_unavailable, anything else as invalid.
func asRefusal(err error) *authz.Refusal {
	var r *authz.Refusal
	switch {
	case errors.As(err, &r):
		return r
	case errors.Is(err, ErrStateUnavailable):
		return &authz.Refusal{Code: authz.RefuseStateUnavailable, Detail: "collector state could not be read or written durably"}
	default:
		return &authz.Refusal{Code: authz.RefuseInvalid, Detail: err.Error()}
	}
}

// newUUID returns a random lowercase version 4 UUID.
func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("collector: no randomness: " + err.Error())
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
