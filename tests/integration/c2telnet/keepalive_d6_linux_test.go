//go:build linux

package c2telnet

// C2 0.11's test 10, its CI-Linux capture leg (docs/phase4/D2-c2-0.11-
// proposal.md §4, §6.3 and §9 test 10; brief P4-IED-C211). The collector
// dials a Telnet endpoint with TCP keep-alive off, so a run whose relay stays
// silent for 20 s inside one step of 30 s puts no to-device segment at
// snd.nxt − 1 in the silence. The run is a Level 0 sel.id request through the
// collector's Pipeline, so the session's socket is the one endpointDialer
// returns, and on through SEL751Runner. The control is the dialer on main, a
// zero net.Dialer, whose keep-alive Go turns on with a 15 s idle time. It is
// set through the runner's plan, so that no product file is patched, and its
// run must show the probe. Both legs read SO_KEEPALIVE on the session's
// socket, so the capture is tied to the setting.
//
// Like tests 8 and 10 of C2 0.10, they run only in a6-c2-netns, as root in a
// network namespace that holds only lo (netnsReady). The far end is D6's
// scripted relay on 127.0.0.1. Evidence class: CI-Linux, simulated.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"otsec.local/otsec/contracts/adapter"
	"otsec.local/otsec/contracts/asset"
	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/contracts/register"
	"otsec.local/otsec/modules/security/collector"
)

// The silence and the step of §9 test 10.
const (
	kaSilence = 20 * time.Second
	kaStep    = 30 * time.Second
)

// kaRunner runs the plan the pipeline built through the collector's
// SEL751Runner. dial, when set, replaces the plan's dialer: the control.
// Either way it reads SO_KEEPALIVE on each socket dialed.
type kaRunner struct {
	dial func(ctx context.Context, network, addr string) (net.Conn, error)
	rn   collector.SEL751Runner

	mu        sync.Mutex
	keepAlive []int
	readErr   []error
}

func (k *kaRunner) Run(ctx context.Context, plan collector.RunPlan) collector.RunReport {
	dial := plan.Dial
	if k.dial != nil {
		dial = k.dial
	}
	plan.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		v, rerr := soKeepAlive(c)
		k.mu.Lock()
		k.keepAlive = append(k.keepAlive, v)
		if rerr != nil {
			k.readErr = append(k.readErr, rerr)
		}
		k.mu.Unlock()
		return c, nil
	}
	return k.rn.Run(ctx, plan)
}

// soKeepAlive reads SO_KEEPALIVE on a TCP connection's socket.
func soKeepAlive(c net.Conn) (int, error) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return -1, fmt.Errorf("not a TCP connection: %T", c)
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return -1, err
	}
	v, gerr := -1, error(nil)
	if err := rc.Control(func(fd uintptr) { v, gerr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_KEEPALIVE) }); err != nil {
		return -1, err
	}
	return v, gerr
}

// kaAlarms holds what the pipeline raised.
type kaAlarms struct {
	mu  sync.Mutex
	got []error
}

func (a *kaAlarms) add(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.got = append(a.got, err)
}

func (a *kaAlarms) all() []error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]error(nil), a.got...)
}

// kaPipeline is the collector's pipeline for the simulated SEL-751, its one
// Telnet endpoint at f's address, every step's timeout at kaStep, and its
// register signed with a test key made here. It returns the pipeline and a
// Level 0 sel.id run request for the asset.
func kaPipeline(t *testing.T, f *farEnd, run collector.Runner, al *kaAlarms) (*collector.Pipeline, *authz.CollectorRequest) {
	t.Helper()
	dir := t.TempDir()
	statePath := filepath.Join(dir, "state.json")
	if err := collector.InitState(statePath, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	st, err := collector.OpenState(statePath, nil)
	if err != nil {
		t.Fatal(err)
	}
	a, err := asset.Decode(readFile(t, "modules/security/collector/testdata/sel-751-simulated.json"))
	if err != nil {
		t.Fatal(err)
	}
	host, port, err := net.SplitHostPort(f.addr)
	if err != nil {
		t.Fatal(err)
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	if a.Endpoints[0].Transport != asset.Telnet {
		t.Fatalf("the fixture's endpoint is %s, want telnet", a.Endpoints[0].Transport)
	}
	a.Endpoints[0].Host, a.Endpoints[0].Port = host, p
	credPath := filepath.Join(dir, "credentials.json")
	if err := collector.InitCredStore(credPath, string(a.NodeID), nil); err != nil {
		t.Fatal(err)
	}
	creds, err := collector.OpenCredStore(credPath, collector.CredStoreConfig{NodeID: string(a.NodeID), Generations: st})
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	regs := collector.NewRegisters(st, []authz.TrustAnchor{{KeyID: "d6-c211-test", PublicKey: pub, Status: authz.KeyActive}})
	payload := readFile(t, "modules/security/collector/testdata/register-sel-751.json")
	env, err := json.Marshal(register.Envelope{Contract: register.ContractID, Algorithm: "ed25519", KeyID: "d6-c211-test",
		Payload: payload, Signature: ed25519.Sign(priv, authz.RegisterSigningInput(payload))})
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := regs.Activate(env)
	if err != nil {
		t.Fatalf("activate the register: %v", err)
	}
	prof, err := asset.DecodeProfile(readFile(t, "modules/security/collector/testdata/profile-sel-751-ascii.json"))
	if err != nil {
		t.Fatal(err)
	}
	lim := collector.DefaultLimits
	lim.StepTimeoutMS = int64(kaStep / time.Millisecond)
	pipe, err := collector.NewPipeline(collector.PipelineConfig{
		NodeID: string(a.NodeID), PolicyVersion: 3,
		Assets: []collector.Enrolled{{Asset: a, Profile: prof}},
		State:  st, Creds: creds, Registers: regs, Runner: run, Limits: lim, Alarm: al.add,
	})
	if err != nil {
		t.Fatal(err)
	}
	return pipe, &authz.CollectorRequest{
		Contract: authz.ContractID, Kind: authz.KindRun, RequestID: "d6-c211-keepalive",
		OnBehalfOf:    authz.Principal{Type: authz.PrincipalSchedule, ID: "sch-d6-c211"},
		PolicyVersion: 3,
		Run:           &authz.RunBody{AssetID: a.AssetID, OperationID: "sel.id", Params: map[string]string{}, RegisterVersion: uint64(pkg.Revision)},
	}
}

// kaObs is what one run left.
type kaObs struct {
	r         adapter.Result
	rec       record
	keepAlive []int
	alarms    []error
	from, to  time.Time // the silence, as the far end kept it
	inSilence []seg     // the client's segments to the far end captured in it
	probes    []seg     // of those, each at snd.nxt − 1
}

// kaRun runs the request against a far end that, once it has read ID, stays
// silent for kaSilence before it answers. dial is nil for the collector's
// own dialer.
func kaRun(t *testing.T, dial func(ctx context.Context, network, addr string) (net.Conn, error)) kaObs {
	t.Helper()
	netnsReady(t)
	cp := startCapture(t)
	var mu sync.Mutex
	var from, to time.Time
	f := newFarEnd(t, script{onLine: func(l string) {
		if l != "ID" {
			return
		}
		mu.Lock()
		from = time.Now()
		mu.Unlock()
		time.Sleep(kaSilence)
		mu.Lock()
		to = time.Now()
		mu.Unlock()
	}})
	rn := &kaRunner{dial: dial}
	al := &kaAlarms{}
	pipe, req := kaPipeline(t, f, rn, al)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	reply, work := pipe.Handle(ctx, req)
	if !reply.Accepted() || work == nil {
		t.Fatalf("the run was refused: %+v", reply.Refusal)
	}
	out := work.Run(ctx)
	r, err := adapter.DecodeResult(out.Result)
	if err != nil {
		t.Fatalf("the run's result does not decode: %v", err)
	}
	if r.Session.Telnet == nil {
		t.Fatalf("a connected Telnet result without session.telnet: %+v", r.Session)
	}
	o := kaObs{r: r, rec: f.wait(t, 10*time.Second), alarms: al.all()}
	time.Sleep(50 * time.Millisecond)
	if err := cp.end(); err != nil {
		t.Fatal(err)
	}
	rn.mu.Lock()
	o.keepAlive = append([]int(nil), rn.keepAlive...)
	for _, err := range rn.readErr {
		t.Errorf("reading SO_KEEPALIVE: %v", err)
	}
	rn.mu.Unlock()
	mu.Lock()
	o.from, o.to = from, to
	mu.Unlock()
	client, sim, ok := ports(f)
	if !ok {
		t.Fatalf("the far end saw no connection")
	}
	segs := cp.from(client, sim)
	if len(segs) == 0 || segs[0].flags&flagSYN == 0 {
		t.Fatalf("the capture does not begin with the client's SYN")
	}
	o.inSilence, o.probes = silenceSegs(segs, o.from, o.to)
	t.Logf("code %s; SO_KEEPALIVE %v; silence %v; the client's segments in it: %d, at snd.nxt − 1: %d %s; alarms %v",
		code(r), o.keepAlive, o.to.Sub(o.from), len(o.inSilence), len(o.probes), describe(o.probes, o.from), o.alarms)
	return o
}

// silenceSegs returns the client's segments captured in (from, to), and of
// those the ones whose sequence number is snd.nxt − 1, where snd.nxt is the
// sequence number after the highest one the client's segments captured
// before had taken (a SYN and a FIN take one each). segs begin with the SYN
// and are in capture order, which on lo is the order sent.
func silenceSegs(segs []seg, from, to time.Time) (in, probes []seg) {
	isn := segs[0].seq
	var nxt int64
	for _, s := range segs {
		rel := int64(s.seq - isn)
		if s.at.After(from) && s.at.Before(to) {
			in = append(in, s)
			if rel == nxt-1 {
				probes = append(probes, s)
			}
		}
		end := rel + int64(max(s.payload, 0))
		if s.flags&(flagSYN|flagFIN) != 0 {
			end++
		}
		nxt = max(nxt, end)
	}
	return in, probes
}

func describe(segs []seg, t0 time.Time) string {
	out := "["
	for i, s := range segs {
		if i > 0 {
			out += " "
		}
		out += fmt.Sprintf("%v after the silence began, %d payload octets, flags %#02x", s.at.Sub(t0).Round(time.Millisecond), s.payload, s.flags)
	}
	return out + "]"
}

// setup lists what keeps a run from deciding test 10: the far end's silence
// shorter than kaSilence, the run not ok, or an alarm from the pipeline.
func (o kaObs) setup() []string {
	var bad []string
	if o.from.IsZero() || o.to.Sub(o.from) < kaSilence {
		bad = append(bad, fmt.Sprintf("the far end's silence lasted %v, want at least %v", o.to.Sub(o.from), kaSilence))
	}
	if code(o.r) != "ok" || !readToEOF(o.r) {
		bad = append(bad, fmt.Sprintf("code %s, read_to_eof %v: want an ok run that ends at the relay's EOF", code(o.r), readToEOF(o.r)))
	}
	for _, err := range o.alarms {
		bad = append(bad, fmt.Sprintf("the pipeline raised: %v", err))
	}
	return bad
}

// TestC2v11T10NoKeepAliveProbe: test 10's capture leg. Through the
// collector's own dialer, the session's socket reads SO_KEEPALIVE 0, and the
// capture shows no to-device segment at snd.nxt − 1 in the 20 s silence.
// The far end received nothing but the transcript's lines and refusals.
func TestC2v11T10NoKeepAliveProbe(t *testing.T) {
	o := kaRun(t, nil)
	for _, b := range o.setup() {
		t.Error(b)
	}
	if len(o.keepAlive) != 1 || o.keepAlive[0] != 0 {
		t.Errorf("SO_KEEPALIVE %v: want one socket, with keep-alive off", o.keepAlive)
	}
	passive(t, o.r, o.rec, true)
	if len(o.probes) != 0 {
		t.Errorf("%d to-device segments at snd.nxt − 1 in the silence: %s", len(o.probes), describe(o.probes, o.from))
	}
}

// TestC2v11T10KeepAliveOnControl: test 10's control. The same run through
// main's dialer, a zero net.Dialer: the socket reads SO_KEEPALIVE on, and
// test 10's pass condition must fail, with at least one to-device segment
// at snd.nxt − 1 in the silence. If it held, the leg could not tell the
// dialer on main from the collector's.
func TestC2v11T10KeepAliveOnControl(t *testing.T) {
	o := kaRun(t, func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	})
	for _, b := range o.setup() {
		t.Error(b)
	}
	if len(o.keepAlive) != 1 || o.keepAlive[0] == 0 {
		t.Errorf("SO_KEEPALIVE %v: want one socket, with keep-alive on", o.keepAlive)
	}
	if len(o.probes) == 0 {
		t.Errorf("test 10's pass condition held with keep-alive on: no to-device segment at snd.nxt − 1 in the silence (%d segments in it)", len(o.inSilence))
	}
}
