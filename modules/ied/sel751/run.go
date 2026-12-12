package sel751

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"otsec.local/otsec/contracts/adapter"
	"otsec.local/otsec/contracts/asset"
	"otsec.local/otsec/contracts/config"
	"otsec.local/otsec/contracts/register"
	"otsec.local/otsec/modules/ied/telnet"
)

// AdapterID and Version name this build in every result (C2 adapter, A4
// EP-4).
const (
	AdapterID = "sel-751-ascii"
	Version   = "0.3.1" // 0.3.1: a read over C9 0.3's bounds fails as failed.config_unparsable (D4-25); 0.3.0: the configuration read, a register run (P4-A2); 0.2.0: the C1 path rule, DATE_F from SHO G, TIDLE after ok or partial (P3-A2)
)

// Timing the manual does not give, chosen here until a capture shows the
// relay's behaviour (H-13).
const (
	// promptQuiet is how long nothing may arrive after a prompt before the
	// adapter acts on it (C2: "the transport acts on a prompt only after a
	// short quiet interval").
	promptQuiet = 200 * time.Millisecond
	// wakeWait is how long the port may stay silent after connecting before
	// the one wake line end is sent.
	wakeWait = time.Second
	// closeAllowance is what the QUI reply may add to max_response_bytes, so
	// that a session stopped at the limit can still end with QUI (D18).
	closeAllowance = 4096
	// maxCommands bounds Telnet negotiation in one session.
	maxCommands = 64
)

// hooks changes timing and adds an egress refusal, for tests only.
type hooks struct {
	quiet, wakeWait time.Duration
	egress          func(ph adapter.Phase, line string) error
}

// ops are the register operations and runs this build can invoke.
var ops = map[string]bool{
	"sel.id": true, "sel.ser.read_all": true, "sel.settings.show_global": true, "sel.settings.show_port1": true,
	opConfig: true,
}

// Hosts reports whether this adapter can invoke the register operation or run
// with that ID. The collector holds every shipped profile to it, so a profile
// cannot name an operation no adapter hosts.
func Hosts(operationID string) bool { return ops[operationID] }

const (
	opID     = "sel.id"
	opSER    = "sel.ser.read_all"
	opConfig = "sel.config.read_all" // the configuration read: a register run (C3 0.3, D4-13)
)

// cfgForms are the steps this build can read in a configuration run: the SHO
// forms of C9's rule sel-751-sho/2 (S22 Table 7.67 p. 7.77), by the register's
// operation ID, and whether the relay may answer that the form is not
// available (a port or protocol not ordered). It is C9's MayBeAbsent, kept
// here because the adapter does not import the contract it is checked
// against; TestCfgFormsAreTheRule makes them agree.
var cfgForms = map[string]bool{
	"sel.settings.show_port1": false, "sel.settings.show_global": false,
	"sel.settings.show_group_1": false, "sel.settings.show_group_2": false,
	"sel.settings.show_group_3": false, "sel.settings.show_group_4": false,
	"sel.settings.show_logic_1": false, "sel.settings.show_logic_2": false,
	"sel.settings.show_logic_3": false, "sel.settings.show_logic_4": false,
	"sel.settings.show_port_f": false, "sel.settings.show_report": false, "sel.settings.show_front_panel": false,
	"sel.settings.show_port_2": true, "sel.settings.show_port_3": true, "sel.settings.show_port_4": true,
	"sel.settings.show_modbus": true, "sel.settings.show_iec103": true,
	"sel.settings.show_eip_1": true, "sel.settings.show_eip_2": true, "sel.settings.show_eip_3": true,
	"sel.settings.show_dnp_1": true, "sel.settings.show_dnp_2": true, "sel.settings.show_dnp_3": true,
}

// cfgNotAvailable is the reply that says a form does not exist on this relay
// (C9 decision 6; S22 p. 7.31 "Invalid Command"; the exact reply for an
// unordered option is documented-untested, H-13).
const cfgNotAvailable = "Invalid Command"

// serEmpty is the SER reply when the relay holds no records (S22 p. 7.75,
// "No Data Available"; the exact text is A6's transcription, H-13).
const serEmpty = "No Data Available"

// Identity attributes this build reads, and where (C1 names).
const (
	attrFID    = "firmware_id"   // ID at Level 0, before ACC
	attrSerial = "serial_number" // the SER header, at Level 1
	attrCID    = "sel.cid"       // ID; observed, never compared
	// The FID's product and version parts, as sub-spans of its bytes (C1
	// 0.3 §1.5); observed, never compared.
	attrModel   = asset.AttrModel
	attrVersion = asset.AttrFirmwareVersion
)

var (
	errTimeout  = errors.New("sel751: the step timed out")
	errDeadline = errors.New("sel751: the deadline passed")
	errSilent   = errors.New("sel751: nothing received on connect")
	errTooLarge = errors.New("sel751: max_response_bytes reached")
	errClosed   = errors.New("sel751: the connection ended")
)

// Run runs one invocation and reports it. It never returns a Go error:
// every outcome is a C2 Result, and the collector checks it with Validate,
// CheckLines and CheckAgainst before using it.
//
// The dialogue (ADR-0005; A3 §8.3; C2 dialogue.go):
//
//  1. Checks with no traffic: register, invocation, asset and profile,
//     declared FID and its allowlist, credential slot.
//  2. Connect. If the port prints nothing for wakeWait, one bare line end
//     wakes it. A first prompt of "=>" or "=>>" ends the session with nothing
//     sent; a first "Password: ?" ends it before even the wake.
//  3. Probe: QUI after "=", whose reply must match the C2 probe grammar
//     (D16), then ID, whose FID must equal the declared FID exactly.
//  4. Auth, for an operation above Level 0: the floor gate, ACC after "=",
//     the secret only into "Password: ?", and nothing more until "=>"
//     confirms it (C-19). "=>" straight after ACC is AP-23: no secret, QUI.
//  5. Operate: the reads the register's checks name (SHO P 1: LANG :=
//     ENGLISH, posture warnings, firmware branch conditions), then the
//     register's context reads for the operation (SHO G: DATE_F, before
//     SER; C3 0.2, D3-2), then the invocation's operation.
//  6. Close: QUI when the session reached Level 1 and a level prompt makes
//     it safe; after a prompted reply to QUI, the collector's half-close and
//     a read to the relay's EOF within QUI's step (C2 0.10); then the
//     session's counts and the TCP close.
//
// Every line goes through telnet.Conn.Send, whose egress check passes it
// only if it is the line this step means to send, the register permits it
// in the current phase, and, in the operate phase, it is the invocation's
// operation, a read a register check names, or a context read for the
// operation (C3, L4).
func Run(ctx context.Context, inv adapter.Invocation, cfg Config) adapter.Result {
	s := &session{ctx: ctx, inv: inv, cfg: cfg, level: -1}
	s.now = cfg.Now
	if s.now == nil {
		s.now = time.Now
	}
	s.h = hooks{quiet: promptQuiet, wakeWait: wakeWait}
	if cfg.hooks != nil {
		s.h = *cfg.hooks
	}
	s.started, s.wallStart = s.now(), time.Now()
	code := s.run()
	s.reportTIDLE(code)
	return s.result(code)
}

type found struct {
	value string
	span  adapter.Span
}

type session struct {
	ctx context.Context
	inv adapter.Invocation
	cfg Config
	h   hooks
	now func() time.Time

	m        *register.Matcher
	rule     *register.BranchRule
	op       *register.Operation
	cfgRun   *register.Run // the invocation's run (C3 0.3), when it names one; op is then nil
	steps    []string      // the run's operations, in order
	stepLine []string      // their lines
	opName   string        // the operation or run
	opLevel  string        // its access level (a run's is its highest step's)
	replyCap int64         // the register's max_reply_bytes for the step in flight, 0 for none
	expected map[string]string
	allowed  map[string]bool // operate lines: the operation, the reads the register's checks name, its context reads
	ctxReads []register.ContextRead
	target   asset.EvidenceClass
	regVer   uint64

	conn      *telnet.Conn
	nc        net.Conn
	started   time.Time // by Config.Now, for the result's times
	wallStart time.Time // by the wall clock, for timeouts
	deadline  time.Time
	step      time.Duration
	budget    int64 // max_response_bytes
	total     int64 // bytes received
	// stepEnd is when the last await's step ends. After QUI the close phase
	// ends there (C2 0.10).
	stepEnd time.Time

	rec      recorder
	facts    adapter.SessionFacts
	phase    adapter.Phase
	want     string // the line the current step sends; egress refuses any other
	reply    []byte // received since the last send
	replyAt  time.Time
	replyOff int64 // the last committed reply, in the transcript
	replyLen int64
	lastRead time.Time
	last     string // the prompt the last reply ended with, "" after a send
	level    int    // the highest level a prompt showed
	afterACC bool
	level1   bool // "=>" or "=>>" after ACC: QUI is safe after a timeout
	credSent bool
	dead     bool // the transport ended; nothing more can be sent

	fid, cid, serial *found
	items            []adapter.IdentityItem
	warnings         []adapter.Warning
	records          []adapter.Record
	mismatch         string // the attribute that differed
	detail           string
	settings         []adapter.Setting
	dateF            string        // DATE_F as read, when it is one of the register's values
	tidle            time.Duration // TIDLE from an English SHO P 1, reported after the run
	// after names what the awaited reply answers, for a failed step's
	// detail: "connecting", "the wake", a register line, or "the password".
	// Never device text (C2 error.detail).
	after string
}

func (s *session) run() adapter.Code {
	if code := s.check(); code != "" {
		return code
	}
	if code := s.connect(); code != "" {
		return code
	}
	defer s.nc.Close()
	stop := context.AfterFunc(s.ctx, func() { _ = s.nc.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	code := s.dialogue()
	if s.quitAfter(code) && !s.quit() {
		// The session must end with QUI, but the connection is gone: the
		// relay may stay at the level until TIDLE (S22 p. 7.16).
		s.detail = fmt.Sprintf("the connection closed before QUI could be sent (after %s)", orOK(code))
		code = adapter.FailedTransportClosed
	}
	s.commit()
	s.telnetFacts()
	return code
}

// telnetFacts fills session.telnet (C2 0.10) once the session's last write
// and read are done, before the deferred close: the transport's counts,
// whether the close phase ended at the relay's EOF, and the collector's
// retransmission count, read here and nowhere else. sent_digest (C2 0.11
// §3, §6.2) is read after the Rexmit seam returns, and set only beside its
// count and only when the transport has one: none after a write error.
func (s *session) telnetFacts() {
	n := s.conn.Counts()
	refusals, command := int64(n.Refusals), n.Wire-n.Received
	// QUI is sent only while the transport is up, so EOF after it is the
	// close phase's.
	eof := s.facts.QuitSent && s.conn.AtEOF()
	t := &adapter.TelnetFacts{Refusals: &refusals, CommandOctetsReceived: &command, ReadToEOF: &eof,
		RexmitUnknown: adapter.RexmitUnsupported}
	if s.cfg.Rexmit != nil {
		octets, unknown := s.cfg.Rexmit(s.nc)
		t.RexmitUnknown = unknown
		if unknown == "" {
			t.RexmitOctets = &octets
			if d, ok := s.conn.SentDigest(); ok {
				t.SentDigest = &d
			}
		}
	}
	s.facts.Telnet = t
}

// check refuses, with no traffic, anything that would make the session
// unsafe or its result unusable. The collector has run its own checks
// (role, device-observed refusal, FID gate, busy, floor; A3); these repeat
// the ones the adapter's correctness depends on.
func (s *session) check() adapter.Code {
	for _, ep := range s.cfg.Asset.Endpoints {
		if ep.ID == s.inv.EndpointID {
			s.target = ep.Target
		}
	}
	p := s.cfg.Register
	if p == nil || p.Validate() != nil || p.Family != s.cfg.Profile.ProductFamily {
		s.detail = "no valid register package for the profile's family"
		return adapter.RefusedRegisterUnverified
	}
	s.regVer = p.Revision
	m, err := register.NewMatcher(p)
	if err != nil {
		s.detail = "the register package does not compile"
		return adapter.RefusedRegisterUnverified
	}
	s.m = m
	if err := s.inv.ValidateWith(adapter.RegisterLookup{M: m}); err != nil {
		return coded(err, adapter.RefusedLimits)
	}
	if err := s.inv.CheckAgainst(s.cfg.Asset, s.cfg.Profile); err != nil {
		return coded(err, adapter.RefusedInvocationMismatch)
	}
	for _, ep := range s.cfg.Asset.Endpoints {
		if ep.ID == s.inv.EndpointID && ep.CheckPath() != nil {
			// Only a direct path's TIDLE bounds the failed-auth floor; a port
			// server, no path and a path this build does not know get no
			// session (D2-16, H-13; C1 0.2).
			s.detail = "the endpoint's path is not direct; no session is opened"
			return adapter.RefusedEndpointPath
		}
	}
	if !ops[s.inv.OperationID] {
		s.detail = "this adapter build has no reader for the operation"
		return adapter.RefusedNotInvocable
	}
	if run, ok := m.Run(s.inv.OperationID); ok {
		if code := s.checkRun(run); code != "" {
			return code
		}
	} else {
		s.op, _ = m.Operation(s.inv.OperationID)
		s.opName, s.opLevel = s.op.ID, s.op.AccessLevel
	}
	s.expected = map[string]string{}
	for _, e := range s.inv.Expected {
		if e.Name != attrFID && e.Name != attrSerial {
			s.detail = "expected identity names an attribute this adapter cannot read"
			return adapter.RefusedInvocationMismatch
		}
		s.expected[e.Name] = e.Value
	}
	fid, ok := s.expected[attrFID]
	if !ok {
		return adapter.RefusedFirmwareUndeclared
	}
	if s.rule, err = p.Firmware.Decide(fid); err != nil {
		return adapter.RefusedFirmwareNotAllowed
	}
	for _, c := range p.Preconditions {
		if c.Setting != "LANG" {
			s.detail = "a register precondition has no C2 code in this adapter build"
			return adapter.FailedInternal
		}
	}
	s.ctxReads = p.ContextFor(s.inv.OperationID)
	for _, c := range s.ctxReads {
		known := c.Setting == settingDateF && s.inv.OperationID == opSER
		for _, v := range c.Values {
			known = known && dateLayouts[v] != ""
		}
		if !known {
			s.detail = "a register context read has no reader in this adapter build"
			return adapter.FailedInternal
		}
	}
	elevated := s.opLevel != register.ProbeAccessLevel
	switch {
	case elevated && s.cfg.Secret == nil:
		return adapter.RefusedCredentialUnavailable
	case elevated && s.cfg.Floor == nil, !elevated && s.cfg.Secret != nil:
		s.detail = "the credential slot and the floor gate do not fit the operation's level"
		return adapter.FailedInternal
	case s.cfg.Dial == nil:
		s.detail = "no dialer"
		return adapter.FailedInternal
	}
	s.allowed = map[string]bool{}
	for _, id := range s.reads() {
		line, err := m.Render(id, nil)
		if err != nil {
			s.detail = "a register check's read does not render"
			return adapter.FailedInternal
		}
		s.allowed[line] = true
	}
	if s.cfgRun != nil {
		for _, l := range s.stepLine {
			s.allowed[l] = true
		}
		return ""
	}
	own, err := m.Render(s.inv.OperationID, s.inv.Params)
	if err != nil {
		return adapter.RefusedInvalidParams
	}
	s.allowed[own] = true
	return ""
}

// checkRun readies a configuration run (C3 0.3, D4-13): every step must be a
// form this build reads, and the whole run must render, since one step that
// does not makes the run not invocable. A run is Level 1 throughout (the
// register's rule), takes no parameters (ValidateWith), and sends its gate
// reads as its first steps, so the register's checks are applied to them as
// steps and not read a second time.
func (s *session) checkRun(run *register.Run) adapter.Code {
	if s.inv.OperationID != opConfig {
		s.detail = "this adapter build has no reader for the run"
		return adapter.RefusedNotInvocable
	}
	lines, err := s.m.RenderRun(run.ID)
	if err != nil {
		s.detail = "a step of the run does not render"
		return adapter.RefusedNotInvocable
	}
	for _, id := range run.Steps {
		if _, ok := cfgForms[id]; !ok {
			s.detail = "a step of the run has no reader in this adapter build"
			return adapter.RefusedNotInvocable
		}
	}
	s.cfgRun, s.steps, s.stepLine = run, run.Steps, lines
	s.opName, s.opLevel = run.ID, "1"
	return ""
}

// limits are the invocation's limits, held to the run's own when it names a
// run: the tighter of each decides (adapter.Limits.ForRun, D4-13).
func (s *session) limits() adapter.Limits {
	l := s.inv.Limits
	if s.cfgRun != nil {
		l.DeadlineMS = min(l.DeadlineMS, s.cfgRun.DeadlineMS)
		l.MaxResponseBytes = min(l.MaxResponseBytes, s.cfgRun.MaxTotalBytes)
	}
	return l
}

func coded(err error, fallback adapter.Code) adapter.Code {
	var ce *adapter.CodedError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return fallback
}

// reads lists, in order, the operations the register's checks are read
// with: preconditions, the firmware branch's conditions, posture warnings;
// then the context reads for the invocation's operation (C3 0.2). They run
// at Level 1, before the invocation's operation, so the language
// precondition is always read first (D16). Each is a line like any other:
// it passes egress, counts against the step timeout, the deadline and
// max_response_bytes, and is kept in the transcript (D3-2).
func (s *session) reads() []string {
	if s.opLevel == register.ProbeAccessLevel || s.cfgRun != nil {
		// A run's gate reads are its first steps, read once, as steps.
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(id string) {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	p := s.cfg.Register
	for _, c := range p.Preconditions {
		add(c.ReadBy)
	}
	if s.rule != nil {
		for _, c := range s.rule.Conditions {
			add(c.ReadBy)
		}
	}
	for _, w := range p.Warnings {
		add(w.ReadBy)
	}
	for _, c := range s.ctxReads {
		add(c.ReadBy)
	}
	return out
}

// connect dials the endpoint, retrying only before any byte is sent (D2).
func (s *session) connect() adapter.Code {
	var ep asset.Endpoint
	for _, e := range s.cfg.Asset.Endpoints {
		if e.ID == s.inv.EndpointID {
			ep = e
		}
	}
	if ep.Transport != asset.Telnet || ep.Host == "" || ep.Port <= 0 {
		s.detail = "the endpoint is not a Telnet endpoint with a host and port"
		return adapter.RefusedInvocationMismatch
	}
	l := s.limits()
	s.deadline = s.wallStart.Add(time.Duration(l.DeadlineMS) * time.Millisecond)
	if d, ok := s.ctx.Deadline(); ok && d.Before(s.deadline) {
		s.deadline = d
	}
	s.step = time.Duration(l.StepTimeoutMS) * time.Millisecond
	s.budget = l.MaxResponseBytes
	addr := net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port))
	var err error
	for try := 0; try <= l.ConnectRetries; try++ {
		ctx, cancel := context.WithTimeout(s.ctx, time.Duration(l.ConnectTimeoutMS)*time.Millisecond)
		s.nc, err = s.cfg.Dial(ctx, "tcp", addr)
		cancel()
		if err == nil {
			break
		}
		if s.ctx.Err() != nil {
			break
		}
	}
	if err != nil || s.nc == nil {
		s.detail = fmt.Sprintf("%d connection attempts failed", l.ConnectRetries+1)
		return adapter.FailedConnect
	}
	// The connection's own end and time, so the node can tie the flow the
	// sensor sees to this session (C2 0.9, AP-35). Without an IP address
	// the result could not say which flow is the platform's, so nothing is
	// sent.
	connectedAt, localAddr := s.now(), adapter.LocalAddrOf(s.nc.LocalAddr())
	if localAddr == "" {
		s.nc.Close()
		s.detail = "the connection has no IP local address"
		return adapter.FailedInternal
	}
	s.conn, err = telnet.New(s.nc, telnet.Config{
		MaxReceived: s.budget + closeAllowance, MaxCommands: maxCommands, Egress: s.egress,
	})
	if err != nil {
		s.nc.Close()
		s.detail = "the Telnet session could not start"
		return adapter.FailedInternal
	}
	s.facts = adapter.SessionFacts{Connected: true, LanguageProbe: adapter.ProbeNotRun,
		EchoScan: adapter.EchoScanNotApplicable, AccessLevel: "0", LocalAddr: localAddr, ConnectedAt: stamp(connectedAt)}
	s.phase = adapter.PhaseProbe
	return ""
}

// egress is the transport's check on every line (C3 Matcher.Permit, L4).
func (s *session) egress(line []byte) error {
	l := string(line)
	if s.want == "" || l != s.want {
		return errors.New("not the line this step sends")
	}
	if _, id, err := s.m.Permit(register.Phase(s.phase), l); err != nil {
		return fmt.Errorf("register: %v (%s)", err, id)
	}
	if s.phase == adapter.PhaseOperate && !s.allowed[l] {
		return errors.New("not the invocation's operation or a read the register names for it")
	}
	if s.h.egress != nil {
		return s.h.egress(s.phase, l)
	}
	return nil
}

func (s *session) dialogue() adapter.Code {
	// Connect: a session left elevated or inside the password prompt is
	// left alone (S22 p. 7.16, p. 7.33; A3 change 7).
	p, err := s.await(time.Now().Add(s.h.wakeWait), false)
	if err == errSilent {
		_ = s.conn.SetDeadline(time.Now().Add(s.step))
		if err := s.conn.SendWake(); err != nil {
			return s.sendFailed(err)
		}
		s.rec.add(adapter.Sent, adapter.PhaseProbe, []byte("\r\n"), s.now())
		s.facts.WakeSent = true
		s.after = "the wake"
		p, err = s.await(time.Time{}, false)
	}
	if err != nil {
		return s.stepFailed(err)
	}
	switch p {
	case promptLevel1, promptLevel2:
		return adapter.RefusedSessionElevated
	case promptPassword:
		if s.facts.WakeSent {
			// The floor should make this impossible: the wake landed in a
			// password prompt. Nothing more is sent.
			s.detail = "the wake was answered by the password prompt; nothing more sent"
			return adapter.FailedInternal
		}
		return adapter.RefusedSessionPendingPassword
	}

	// The language probe (ADR-0005, D16).
	if code := s.send(adapter.PhaseProbe, "QUI"); code != "" {
		return code
	}
	p, err = s.await(time.Time{}, false)
	rx := s.reply
	s.commit()
	if err != nil && p == "" && !errors.Is(err, errTooLarge) {
		// No prompt before the step timed out or the connection closed:
		// unanswered, which says nothing about the port's language. Nothing
		// more is sent (D16), but a slow link is not a language fault, so
		// the code is the timeout's or the close's (C2 0.4; A6, V-S12).
		s.facts.LanguageProbe = adapter.ProbeUnanswered
		code := s.stepFailed(err)
		s.detail = "no prompt after the QUI language probe; nothing more sent"
		return code
	}
	if !adapter.ProbeReplyAccepted(rx) {
		// Any other reply but the grammar's, one past the response budget
		// included, is a rejected probe: the port's commands are unknown,
		// so nothing more is sent (D16).
		s.facts.LanguageProbe = adapter.ProbeRejected
		return adapter.RefusedLanguageProbe
	}
	s.facts.LanguageProbe = adapter.ProbeAccepted
	if err != nil {
		// The reply fits the grammar, but no prompt the adapter acts on
		// followed it (the grammar ignores framing bytes; the prompt rule
		// does not), so nothing more is sent.
		return s.stepFailed(err)
	}

	// The FID gate (AP-27): ID at Level 0.
	idLine, err := s.m.Render(opID, nil)
	if err != nil {
		s.detail = "ID does not render"
		return adapter.FailedInternal
	}
	if code := s.send(adapter.PhaseProbe, idLine); code != "" {
		return code
	}
	if code := s.expect(promptLevel0); code != "" {
		return code
	}
	if code := s.identifyID(); code != "" {
		return code
	}
	if s.opName == opID {
		return ""
	}

	if code := s.authenticate(); code != "" {
		return code
	}
	for _, id := range s.reads() {
		if code := s.read(id); code != "" {
			return code
		}
	}
	if s.cfgRun != nil {
		return s.operateRun()
	}
	return s.operate()
}

// expect waits for the reply to the line just sent and commits it. A prompt
// other than want ends the session with the code that prompt means.
func (s *session) expect(want string) adapter.Code {
	p, err := s.await(time.Time{}, false)
	s.commit()
	if err != nil {
		return s.stepFailed(err)
	}
	if p == want {
		return ""
	}
	switch {
	case p == promptLevel0 && s.level >= 1:
		return adapter.FailedAccessLevelDropped
	case p == promptPassword && s.level >= 1 && s.phase == adapter.PhaseOperate:
		// Anything sent now would be a password attempt (C-19), so nothing
		// more is sent, not even QUI (C2 0.2, D2-14).
		return adapter.FailedUnexpectedPasswordPrompt
	case p == promptPassword:
		// Before ACC (the reply to ID): no code names this state, and QUI
		// would still be a password attempt, so nothing more is sent.
		s.detail = "an unexpected password prompt before ACC; nothing more sent"
		return adapter.FailedInternal
	default:
		return adapter.FailedUnexpectedLevel
	}
}

// identifyID reads the ID reply and checks the FID against the declared one.
// Only a FID that was read and differs is a mismatch, which suspends the
// asset. A reply with no readable FID compares nothing: it is a format this
// adapter does not know (no STX and ETX, a firmware or port setting), not
// evidence of another device, so it suspends nothing; ACC is still not sent
// (C2 0.3, A6 on #118).
func (s *session) identifyID() adapter.Code {
	off, rx := s.lastReply()
	exp := s.expected[attrFID]
	msg, err := frame(rx, off)
	if err != nil {
		s.detail = "the ID reply is not one message framed by STX and ETX; nothing compared"
		return adapter.FailedIdentityUnreadable
	}
	rep, err := parseID(msg)
	if err != nil {
		s.detail = "the ID reply prints a key twice; nothing compared"
		return adapter.FailedIdentityUnreadable
	}
	// An empty value has no span to point at (C2 spans are never empty), so
	// it is not read: an empty FID is no FID.
	if c, ok := rep.field("CID"); ok && c.value != "" {
		s.cid = &found{c.value, c.span}
	}
	if f, ok := rep.field("FID"); ok && f.value != "" {
		s.fid = &found{f.value, f.span}
		s.items = append(s.items, adapter.IdentityItem{Name: attrFID, Expected: exp, Observed: f.value, Span: f.span})
		if f.value == exp {
			return ""
		}
		s.mismatch = attrFID
		return adapter.RefusedIdentityMismatch
	}
	s.detail = "the ID reply has no FID line with a value; nothing compared"
	return adapter.FailedIdentityUnreadable
}

// authenticate runs the auth phase (HR-3, C-17, C-19, AP-23, D1-20).
func (s *session) authenticate() adapter.Code {
	if err := s.cfg.Floor.BeforeACC(s.ctx); err != nil {
		s.detail = "the failed-auth floor could not be recorded; ACC not sent"
		return adapter.FailedInternal
	}
	if code := s.send(adapter.PhaseAuth, "ACC"); code != "" {
		return code
	}
	s.afterACC = true
	p, err := s.await(time.Time{}, false)
	s.commit()
	if err != nil {
		return s.stepFailed(err) // an unanswered ACC: nothing more is sent
	}
	switch p {
	case promptPassword:
		s.facts.PasswordPrompt = true
	case promptLevel1:
		s.cfg.Floor.Confirmed(s.ctx)
		return adapter.RefusedPasswordPromptAbsent
	default:
		return adapter.FailedUnexpectedLevel
	}

	// The credential slot: ACC passed egress, the reply ended in "Password:
	// ?", and nothing has been sent since.
	wrote := false
	err = s.cfg.Secret.Use(func(secret []byte) error {
		_ = s.conn.SetDeadline(time.Now().Add(s.step))
		wrote = true
		return s.conn.SendSecret(secret)
	})
	if err != nil && (!wrote || errors.Is(err, telnet.ErrEgress)) {
		s.detail = "the credential could not be sent; nothing more sent"
		return adapter.FailedInternal
	}
	s.rec.credential(s.now())
	s.after = "the password"
	s.credSent = true
	s.facts.CredentialSent = true
	s.facts.EchoScan = adapter.EchoScanPerformed
	s.last = ""
	if err != nil {
		s.dead = true
		return adapter.FailedTransportClosed
	}
	p, err = s.await(time.Time{}, false)
	s.commit()
	if err != nil {
		return s.stepFailed(err) // unconfirmed: no QUI (C-19, D1-20)
	}
	switch p {
	case promptLevel1:
		s.cfg.Floor.Confirmed(s.ctx)
		return ""
	case promptLevel2:
		return adapter.FailedUnexpectedLevel
	default:
		// A second "Password: ?" (S22 p. 7.33), or "=": rejected. Nothing
		// more is sent, not even QUI, which would be a second attempt.
		return adapter.FailedAuthRejected
	}
}

// read sends one register check's read and applies every check it serves:
// preconditions first (D16), then posture warnings, then firmware branch
// conditions.
func (s *session) read(id string) adapter.Code {
	line, _ := s.m.Render(id, nil)
	if code := s.send(adapter.PhaseOperate, line); code != "" {
		return code
	}
	if code := s.expect(promptLevel1); code != "" {
		return code
	}
	return s.checkReply(id)
}

// checkReply applies every check the register serves with the read of id to
// the reply just received.
func (s *session) checkReply(id string) adapter.Code {
	off, rx := s.lastReply()
	msg, err := frame(rx, off)
	if err == nil && s.checks(id) && string(bytes.Trim(msg.text, " \r\n")) == cfgNotAvailable {
		// "Invalid Command" is an English reply, so it is a device error on
		// every form that serves a check, the language gate's included, and
		// never a refusal for language (B1 on #331).
		line, _ := s.m.Render(id, nil)
		s.detail = fmt.Sprintf("%s answered that it is not available, which a SEL-751 may not", line)
		return adapter.FailedDeviceError
	}
	var set map[string]setting
	if err == nil {
		set, err = parseSettings(msg)
	}
	if err != nil && !s.checks(id) {
		// Only context reads use this reply. One that does not parse leaves
		// their settings unknown, which refuses nothing: the operation's
		// parser reports what it cannot read (an unknown DATE_F leaves every
		// SER row unparsed; D3-2).
		return ""
	}
	p := s.cfg.Register
	for _, c := range p.Preconditions {
		if c.ReadBy != id {
			continue
		}
		// Only settings that parse as an English port's count (ADR-0005).
		if v, ok := set[c.Setting]; err != nil || !ok || v.value != c.Equals {
			return adapter.RefusedLanguageNotEnglish
		}
	}
	if err != nil {
		s.detail = "the settings reply does not parse"
		return adapter.FailedDeviceError
	}
	s.noteTIDLE(id, set)
	whole := adapter.Span{Offset: msg.off, Length: int64(len(msg.text))}
	for _, w := range p.Warnings {
		if w.ReadBy != id {
			continue
		}
		v, ok := set[w.Setting]
		switch {
		case !ok:
			s.warnings = append(s.warnings, adapter.Warning{Code: w.ID, Setting: w.Setting, Missing: true, Span: whole})
		case w.Raised(v.value):
			s.warnings = append(s.warnings, adapter.Warning{Code: w.ID, Setting: w.Setting, Observed: v.value, Span: v.span})
		}
	}
	for _, c := range s.rule.Conditions {
		if c.ReadBy != id {
			continue
		}
		if v, ok := set[c.Setting]; !ok || v.value != c.Equals {
			return adapter.RefusedFirmwareCondition
		}
	}
	s.readContext(id, set)
	return ""
}

// checks reports whether a precondition, posture warning or firmware branch
// condition is read with id.
func (s *session) checks(id string) bool {
	p := s.cfg.Register
	for _, c := range p.Preconditions {
		if c.ReadBy == id {
			return true
		}
	}
	for _, w := range p.Warnings {
		if w.ReadBy == id {
			return true
		}
	}
	for _, c := range s.rule.Conditions {
		if c.ReadBy == id {
			return true
		}
	}
	return false
}

// readContext keeps the settings the context reads served by id name, as
// printed, for the result (C2 0.5). DATE_F counts as the rows' order only
// when it is one of the register's values; any other value is still
// reported, and leaves the order unknown.
func (s *session) readContext(id string, set map[string]setting) {
	for _, c := range s.ctxReads {
		if c.ReadBy != id {
			continue
		}
		v, ok := set[c.Setting]
		if !ok || slices.ContainsFunc(s.settings, func(st adapter.Setting) bool { return st.Name == c.Setting }) {
			continue
		}
		s.settings = append(s.settings, adapter.Setting{Name: c.Setting, Value: v.value, Span: v.valueSpan})
		if c.Setting == settingDateF && slices.Contains(c.Values, v.value) {
			s.dateF = v.value
		}
	}
}

// noteTIDLE keeps the port's Telnet time-out from the reply to the read
// that serves the register's language precondition (SHO P 1), when it shows
// LANG := ENGLISH and TIDLE is 1 to 30 minutes, digits only (S22 Table
// 4.104). No other reply's TIDLE is taken, even when that one's is out of
// range (A6 on #175): a context read such as SHO G is not the port's.
func (s *session) noteTIDLE(id string, set map[string]setting) {
	if s.tidle != 0 || !s.english(id, set) {
		return
	}
	v, ok := set["TIDLE"]
	if !ok || len(v.value) == 0 || len(v.value) > 2 || strings.Trim(v.value, "0123456789") != "" {
		return
	}
	n, _ := strconv.Atoi(v.value)
	if n < 1 || n > 30 {
		return
	}
	s.tidle = time.Duration(n) * time.Minute
}

// reportTIDLE hands the kept TIDLE to the collector once the run is over,
// and only after an ok or partial run (P3-A2): a session that failed may
// have left the port in a state TIDLE does not describe. Run reaches a port
// only on a direct path (check), whose TIDLE it is (D2-16).
func (s *session) reportTIDLE(code adapter.Code) {
	if s.cfg.TIDLE == nil || s.tidle == 0 {
		return
	}
	if code == "" || code.Status() == adapter.StatusPartial {
		s.cfg.TIDLE(s.tidle)
	}
}

// english reports whether these settings, read with id, show LANG :=
// ENGLISH and the register makes that a precondition read with id
// (ADR-0005).
func (s *session) english(id string, set map[string]setting) bool {
	for _, c := range s.cfg.Register.Preconditions {
		if c.Setting == "LANG" && c.Equals == "ENGLISH" && c.ReadBy == id {
			v, ok := set["LANG"]
			return ok && v.value == "ENGLISH"
		}
	}
	return false
}

// operateRun runs a configuration run (C2 0.6, C3 0.3, D4-13): its steps in
// order, in the one session the dialogue has opened, each with its own
// register limits inside the invocation's. The run fails as a whole. On a
// step that fails, the code is that step's and nothing more is sent but QUI
// (quitAfter decides, as for a single operation): an unexpected prompt, a
// drop to Level 0 (the relay's TIDLE may be shorter than the run, so Level 1
// is never assumed to last), a timeout, a reply over its limit or the run's
// total, the deadline, or a reply that is not a settings section. The
// register's checks (the language precondition, posture warnings, firmware
// branch conditions) are applied to the steps that serve them, which come
// first (C3 0.3 validation), so a gate that refuses stops the run before any
// later form is sent.
func (s *session) operateRun() adapter.Code {
	base := s.step
	defer func() { s.step, s.replyCap = base, 0 }()
	for i, id := range s.steps {
		lim, ok := s.m.Limits(id)
		if !ok {
			s.detail = "a step of the run has no limits"
			return adapter.FailedInternal
		}
		s.step = min(base, time.Duration(lim.TimeoutMS)*time.Millisecond)
		s.replyCap = lim.MaxReplyBytes
		if code := s.send(adapter.PhaseOperate, s.stepLine[i]); code != "" {
			return code
		}
		if code := s.expect(promptLevel1); code != "" {
			return code
		}
		if code := s.checkReply(id); code != "" {
			return code
		}
		if code := s.section(id, s.stepLine[i]); code != "" {
			return code
		}
	}
	// A read that C9 could not hold as a snapshot ends the run as one it cannot
	// read (C9 0.3, D4-25): QUI, the bytes kept, no record and no snapshot.
	if err := config.RecordsFit(s.records); err != nil {
		s.detail = "the settings read are more than a snapshot can hold"
		return adapter.FailedConfigUnparsable
	}
	return ""
}

// section keeps the reply to one step as a configuration record: the whole
// message text as its span, and the settings the adapter reads from it by the
// rule sel-751-sho/2 (parseSection). A form that may be absent and answers
// that it is not available is an absent record. Any other reply that is not
// a settings section fails the run as a whole (failed.config_unparsable, B1's
// ruling on #279): QUI, the bytes kept, no record and no snapshot. A form that
// every relay has and answers "not available" is a device error, never an
// absent section.
func (s *session) section(id, line string) adapter.Code {
	off, rx := s.lastReply()
	msg, err := frame(rx, off)
	if err != nil || len(msg.text) == 0 {
		s.detail = fmt.Sprintf("the reply to %s has no single framed message", line)
		return adapter.FailedConfigUnparsable
	}
	span := adapter.Span{Offset: msg.off, Length: int64(len(msg.text))}
	if string(bytes.Trim(msg.text, " \r\n")) == cfgNotAvailable {
		if !cfgForms[id] {
			s.detail = fmt.Sprintf("%s answered that it is not available, which a SEL-751 may not", line)
			return adapter.FailedDeviceError
		}
		s.records = append(s.records, adapter.Record{Kind: adapter.RecordConfigAbsent, Span: span, ParseOK: true})
		return ""
	}
	rec := adapter.Record{Kind: adapter.RecordConfigSection, Span: span, ParseOK: true}
	set, err := parseSection(msg)
	if err != nil || len(set) == 0 {
		s.detail = fmt.Sprintf("the reply to %s is not a settings section; the read stops there", line)
		return adapter.FailedConfigUnparsable
	}
	for _, st := range set {
		rec.Fields = append(rec.Fields, adapter.Field{Name: st.name, Value: st.value})
	}
	s.records = append(s.records, rec)
	return ""
}

// operate runs the invocation's operation and reads its reply.
func (s *session) operate() adapter.Code {
	line, _ := s.m.Render(s.inv.OperationID, s.inv.Params)
	for _, id := range s.reads() {
		if id == s.inv.OperationID {
			return "" // already read, and its reply checked
		}
	}
	if code := s.send(adapter.PhaseOperate, line); code != "" {
		return code
	}
	if code := s.expect(promptLevel1); code != "" {
		return code
	}
	off, rx := s.lastReply()
	msg, err := frame(rx, off)
	if err != nil {
		s.detail = "the reply has no single framed message"
		return adapter.FailedDeviceError
	}
	if s.inv.OperationID != opSER {
		return ""
	}
	if string(bytes.TrimSpace(msg.text)) == serEmpty {
		// An empty buffer prints no report, so no header and no serial:
		// the FID read before ACC is the identity check (S22 p. 7.75).
		return ""
	}
	rep, err := parseSER(msg)
	if err != nil {
		s.detail = "the reply is not a SER report"
		return adapter.FailedDeviceError
	}
	if rep.serial != nil {
		s.serial = &found{rep.serial.value, rep.serial.span}
	}
	if exp, ok := s.expected[attrSerial]; ok {
		it := adapter.IdentityItem{Name: attrSerial, Expected: exp}
		if s.serial != nil {
			it.Observed, it.Span = s.serial.value, s.serial.span
		} else {
			it.Span = rep.context
			if it.Span.Length == 0 {
				it.Span = adapter.Span{Offset: msg.off, Length: int64(len(msg.text))}
			}
		}
		s.items = append(s.items, it)
		if it.Observed != exp {
			s.mismatch = attrSerial
			return adapter.FailedIdentityMismatchLate
		}
	}
	if limit := s.cfg.Profile.MaxReadRows; limit > 0 && len(rep.rows) > limit {
		s.detail = fmt.Sprintf("%d rows; profile %s max_read_rows is %d (D1-12)", len(rep.rows), s.cfg.Profile.ProfileID, limit)
		return adapter.PartialReadRowsExceeded
	}
	ctxSpan := rep.context
	code := adapter.Code("")
	// With a DATE_F context read in the register, a row is parsed only if
	// its date is a calendar date in the order DATE_F names. An order not
	// read, or not one of the register's values, leaves every row unparsed,
	// its bytes kept (D3-2: a parse error, never a skip or a guess).
	ordered, misfit := len(s.ctxReads) > 0, 0
	for _, r := range rep.rows {
		ok := r.ok
		if ok && ordered && !dateFits(s.dateF, r.fields[1]) {
			ok = false
			misfit++
		}
		rec := adapter.Record{Kind: "sel.ser.row", Span: r.span, ParseOK: ok}
		if ctxSpan.Length > 0 {
			sp := ctxSpan
			rec.ContextSpan = &sp
		}
		if ok {
			for i, name := range adapter.RecordFields["sel.ser.row"] {
				rec.Fields = append(rec.Fields, adapter.Field{Name: name, Value: r.fields[i]})
			}
		} else {
			code = adapter.PartialParseErrors
		}
		s.records = append(s.records, rec)
	}
	switch {
	case misfit == 0:
	case s.dateF == "":
		s.detail = "DATE_F was not read as one of the register's values; no row's date is parsed"
	default:
		s.detail = fmt.Sprintf("%d rows have a date that does not fit DATE_F %s", misfit, s.dateF)
	}
	return code
}

// quitAfter decides whether the session ends with QUI (D18, V-S13). Never
// after a rejected probe or a non-English port (D16), a session found
// elevated or at a password prompt, a password no prompt confirmed (C-19),
// or a level that already dropped.
func (s *session) quitAfter(code adapter.Code) bool {
	if !s.facts.Connected {
		return false
	}
	switch code {
	case adapter.RefusedLanguageNotEnglish, adapter.FailedAccessLevelDropped, adapter.FailedTransportClosed,
		adapter.FailedAuthRejected, adapter.RefusedSessionElevated, adapter.RefusedSessionPendingPassword,
		adapter.RefusedLanguageProbe:
		return false
	}
	if s.last == promptPassword {
		return false
	}
	_, levelPrompt := promptLevels[s.last]
	safe := levelPrompt && (!s.credSent || s.level1)
	if !levelPrompt && (code == adapter.FailedTimeout || code == adapter.FailedResponseTooLarge) {
		// A step ended without a prompt. QUI is safe only once a level
		// prompt confirmed ACC and the password (C2 dialogue rule).
		safe = s.level1
	}
	return safe && (s.level >= 1 || code == "" || code == adapter.FailedUnexpectedLevel)
}

// quit sends QUI in the close phase and reads its reply. The close may run
// one step past the deadline: a session at Level 1 must end with QUI.
func (s *session) quit() bool {
	if code := s.send(adapter.PhaseClose, "QUI"); code != "" {
		return false
	}
	s.facts.QuitSent = true
	s.budget += closeAllowance
	level, accessLevel := s.level, s.facts.AccessLevel
	_, err := s.await(time.Time{}, true)
	// The half-close (C2 0.10 §1.3, D4-102 item 5 (a)): only after QUI's
	// reply ended in a prompt, with no error and the transport up. It sends
	// a FIN and no octet, and the read after it ends by the end QUI's own
	// step already had, so the close phase is no longer than one step.
	if err == nil && !s.dead && s.cfg.HalfClose != nil && s.cfg.HalfClose(s.nc) == nil {
		n := len(s.reply)
		s.readToEnd(s.stepEnd)
		if len(s.reply) > n {
			// The prompt await saw is no longer the reply's suffix, so it
			// counts in neither access_level nor Validate (§1.3 condition
			// 4). commit notes the extended reply's suffix instead.
			s.level, s.facts.AccessLevel = level, accessLevel
		}
	}
	return true
}

// readToEnd reads after the half-close into the close phase's one reply, so
// that every octet the relay sends before its FIN is kept. It writes nothing
// and acts on no prompt or quiet interval. It ends at the first of EOF, any
// other error (the negotiation limit and a refusal that cannot be written
// among them), the response budget, the context, or end. It is not await:
// await would start a step of its own and return on the prompt QUI's reply
// already holds (D3's B2 on #671).
func (s *session) readToEnd(end time.Time) {
	buf := make([]byte, 4096)
	for s.ctx.Err() == nil && time.Now().Before(end) && s.total < s.budget {
		_ = s.conn.SetDeadline(end)
		n, err := s.conn.Read(buf[:min(int64(len(buf)), s.budget-s.total)])
		if n > 0 {
			if len(s.reply) == 0 {
				s.replyAt = s.now()
			}
			s.reply = append(s.reply, buf[:n]...)
			s.total += int64(n)
			continue
		}
		var ne net.Error
		if err != nil && !(errors.As(err, &ne) && ne.Timeout()) {
			s.dead = true
			return
		}
	}
}

func orOK(c adapter.Code) string {
	if c == "" {
		return "ok"
	}
	return string(c)
}

// send writes one line through the egress check and records it.
func (s *session) send(ph adapter.Phase, line string) adapter.Code {
	s.commit()
	if s.dead {
		return adapter.FailedTransportClosed
	}
	s.phase = ph
	s.want = line
	_ = s.conn.SetDeadline(time.Now().Add(s.step))
	err := s.conn.Send([]byte(line + "\r\n"))
	s.want = ""
	if err != nil {
		return s.sendFailed(err)
	}
	s.rec.add(adapter.Sent, ph, []byte(line+"\r\n"), s.now())
	s.last = ""
	s.after = line
	if line == "QUI" && ph == adapter.PhaseProbe {
		s.facts.LanguageProbe = adapter.ProbeRejected // until the reply is accepted
	}
	return ""
}

func (s *session) sendFailed(err error) adapter.Code {
	if errors.Is(err, telnet.ErrEgress) {
		s.detail = "a line failed the egress check and was not sent"
		return adapter.FailedEgressViolation
	}
	s.dead = true
	return adapter.FailedTransportClosed
}

// stepFailed is the code for a step that ended without a prompt. Its detail
// names the step, so a late device and a hung SER read differ in health
// (A6, V-S12); a detail set for the step already is kept.
func (s *session) stepFailed(err error) adapter.Code {
	after := s.after
	if after == "" {
		after = "connecting"
	}
	code, what := adapter.FailedTransportClosed, "the connection closed with no prompt after %s"
	switch {
	case errors.Is(err, errTimeout):
		code, what = adapter.FailedTimeout, "no prompt within the step timeout after %s"
	case errors.Is(err, errDeadline):
		code, what = adapter.FailedTimeout, "the invocation deadline passed with no prompt after %s"
	case errors.Is(err, errTooLarge):
		code, what = adapter.FailedResponseTooLarge, "max_response_bytes reached with no prompt after %s"
	default:
		s.dead = true
	}
	if d := fmt.Sprintf(what, after); s.detail == "" && len(d) <= adapter.MaxDetailLen {
		s.detail = d
	}
	return code
}

// await reads until the bytes received since the last send end in a prompt
// and nothing more arrives for the quiet interval. silentBy, when set, is
// when an empty reply counts as silence (errSilent). Otherwise it stops at
// the step timeout, the deadline (not in the close phase), the response
// budget, or the end of the connection.
func (s *session) await(silentBy time.Time, closing bool) (string, error) {
	start := time.Now()
	stepEnd := start.Add(s.step)
	s.stepEnd = stepEnd
	buf := make([]byte, 4096)
	for {
		now := time.Now()
		p := promptOf(s.reply)
		end, endErr := stepEnd, errTimeout
		if !closing && s.deadline.Before(end) {
			end, endErr = s.deadline, errDeadline
		}
		if !silentBy.IsZero() && len(s.reply) == 0 && silentBy.Before(end) {
			end, endErr = silentBy, errSilent
		}
		if p != "" {
			if q := s.lastRead.Add(s.h.quiet); !now.Before(q) {
				return s.saw(p), nil
			} else if q.Before(end) {
				end = q
			}
		}
		if s.ctx.Err() != nil {
			return "", errDeadline
		}
		if !now.Before(end) {
			return "", endErr
		}
		room := s.budget - s.total
		if s.replyCap > 0 {
			room = min(room, s.replyCap-int64(len(s.reply)))
		}
		if room <= 0 {
			return "", errTooLarge
		}
		_ = s.conn.SetDeadline(end)
		n, err := s.conn.Read(buf[:min(int64(len(buf)), room)])
		if n > 0 {
			if len(s.reply) == 0 {
				s.replyAt = s.now()
			}
			s.reply = append(s.reply, buf[:n]...)
			s.total += int64(n)
			s.lastRead = time.Now()
			continue
		}
		if err == nil {
			continue
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			continue
		}
		s.dead = true
		if p != "" {
			return s.saw(p), nil // nothing more can follow the prompt
		}
		return "", fmt.Errorf("%w: %v", errClosed, err)
	}
}

// saw records the prompt a reply ended with.
func (s *session) saw(p string) string {
	s.last = p
	if l, ok := promptLevels[p]; ok {
		s.noteLevel(l)
		if s.afterACC && l >= 1 {
			s.level1 = true
		}
	}
	return p
}

// noteLevel records a level a prompt showed. access_level is the highest
// level any reply's prompt showed by C2's rule, including a prompt the
// adapter did not act on (inside an open message, say), because Validate
// reads it from the bytes.
func (s *session) noteLevel(l int) {
	s.level = max(s.level, l)
	if s.level >= 0 {
		s.facts.AccessLevel = strconv.Itoa(s.level)
	}
}

// commit stores the reply received since the last send as one segment, with
// any echo of the secret redacted (C-A2-3), and starts a new reply.
func (s *session) commit() {
	if len(s.reply) == 0 {
		return
	}
	if l, ok := promptLevels[promptOf(s.reply)]; ok {
		s.noteLevel(l)
	}
	var echoes [][2]int
	if s.credSent {
		echoes = s.cfg.Secret.EchoSpans(s.reply)
	}
	s.replyOff = s.rec.received(s.phase, s.reply, echoes, s.replyAt)
	s.replyLen = int64(len(s.rec.t.Data)) - s.replyOff
	s.reply = nil
}

// lastReply returns the last committed reply as stored, and its offset.
func (s *session) lastReply() (int64, []byte) {
	return s.replyOff, s.rec.t.Data[s.replyOff : s.replyOff+s.replyLen]
}

// result builds the C2 result. Observations go to C1 only from a session
// that completed (ok or partial), or, for an identity mismatch, the value
// that differed, as the evidence for the suspension. Settings only from a
// session that completed. Posture warnings are reported whenever SHO P 1
// showed an English port. Records only with ok or partial.parse_errors.
func (s *session) result(code adapter.Code) adapter.Result {
	r := adapter.Result{
		Schema:          adapter.Contract,
		InvocationID:    s.inv.InvocationID,
		OperationID:     s.inv.OperationID,
		Adapter:         adapter.AdapterRef{ID: AdapterID, Version: Version},
		RegisterVersion: s.regVer,
		Target:          s.target,
		Status:          adapter.StatusOK,
		StartedAt:       stamp(s.started),
		EndedAt:         stamp(s.now()),
		Transcript:      s.rec.transcript(),
		Session:         s.facts,
		Identity:        adapter.IdentityCheck{Result: adapter.IdentityNotChecked},
	}
	if r.Target == "" {
		r.Target = asset.DeviceObserved // no endpoint: claim the stricter class
	}
	if !r.Session.Connected {
		r.Session = adapter.SessionFacts{LanguageProbe: adapter.ProbeNotRun, EchoScan: adapter.EchoScanNotApplicable}
	}
	if code != "" {
		r.Status = code.Status()
		r.Error = &adapter.Error{Code: code, Detail: s.detail}
	}
	if len(s.items) > 0 {
		r.Identity = adapter.IdentityCheck{Result: adapter.IdentityMatch, Items: s.items}
		if s.mismatch != "" {
			r.Identity.Result = adapter.IdentityMismatch
		}
	}
	// Each observation names the operation that printed it (C2 0.7): the
	// serial number is in the SER report's header, and everything else is in
	// the ID reply.
	obs := func(name string, f *found) {
		if f != nil && f.value != "" {
			read := &adapter.Read{Operation: opID}
			if name == attrSerial {
				read.Operation = opSER
			}
			r.Observations = append(r.Observations, adapter.Observation{Name: name, Value: f.value, Span: f.span, Read: read})
		}
	}
	switch {
	case r.Status == adapter.StatusOK || r.Status == adapter.StatusPartial:
		obs(attrFID, s.fid)
		model, version := fidParts(s.fid)
		obs(attrModel, model)
		obs(attrVersion, version)
		obs(attrCID, s.cid)
		obs(attrSerial, s.serial)
		r.Settings = s.settings
	case s.mismatch == attrFID:
		obs(attrFID, s.fid)
	case s.mismatch == attrSerial:
		obs(attrSerial, s.serial)
	}
	if code != adapter.RefusedLanguageNotEnglish {
		r.Warnings = s.warnings
	}
	if code == "" || code == adapter.PartialParseErrors {
		r.Records = s.records
	}
	return r
}
