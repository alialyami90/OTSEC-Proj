package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The contract's names and bounds (C13 0.2 CH-1, CH-2, CH-4, CH-5; C13 0.3
// §1.1: the node's two messages stay at 0.2).
const (
	alpn            = "otsec.netobs/0"
	schema          = "otsec.netobs/0.3"
	nodeSchema      = "otsec.netobs/0.2"
	maxNodeMessage  = 1024
	maxChannelFrame = 64 * 1024
)

var (
	decFrom1 = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
	decFrom0 = regexp.MustCompile(`^(0|[1-9][0-9]{0,19})$`)
	uuidForm = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// The fields CH-6 and CH-9 list for each node message (CH-5).
	nodeFields = map[string][]string{
		"node-hello": {"schema", "type", "sensor_id", "generation", "taken"},
		"ack":        {"schema", "type", "run_counter", "run_id", "seq"},
		"taken":      {"run_counter", "run_id", "seq"},
	}
)

// run is one run the agent holds: its records, numbered from 1, and its
// trim cursor, the highest seq an ack covered (CH-19).
type run struct {
	Counter     uint64            `json:"counter"`
	RunID       string            `json:"run_id"`
	Current     bool              `json:"current"`
	PreviousEnd string            `json:"previous_end"`
	StartedBy   string            `json:"started_by"`
	Capture     string            `json:"capture"`
	Records     []json.RawMessage `json:"records"`
	trim        uint64
	drops       uint64
}

func (r *run) newest() uint64 { return uint64(len(r.Records)) }

// Faults are what the source puts on the wire on purpose, each for rows H,
// S and A of C13 0.2 §15 and the legs of §1.9 item 8 that need them.
type Faults struct {
	// Hello sets these fields of the sensor-hello, and removes each set
	// to null: H-1's binding, run-regressed, run-forked, prior and
	// pinned_by rows, the digest, and B-6's small buffer.
	Hello map[string]any `json:"hello,omitempty"`
	// HelloRaw is sent in place of the sensor-hello (H-1: not a hello).
	HelloRaw string `json:"hello_raw,omitempty"`
	// BeforeHello sends a tick before the hello; SecondHello sends the
	// hello twice (CH-10).
	BeforeHello bool `json:"before_hello,omitempty"`
	SecondHello bool `json:"second_hello,omitempty"`
	// Records maps a seq of the offered run to what is done with it:
	// other-run and other-sensor (S-1), duplicate (S-1), skip (a gap no
	// drops_channel covers: S-1, S-2), evicted (one it covers: S-2),
	// unreadable (S-5: skipped, and counted in drops_channel and in
	// sent_seq; its heartbeats are GT-PCAP's, so they state no
	// entries_unreadable), decode (S-5: bytes that are no
	// record) and too-large (M-2: a frame above 64 KiB).
	Records map[string]string `json:"records,omitempty"`
	// Ticks maps a tick's number on the connection, from 1, to fields set
	// in it: S-2's falling drops_channel, S-9's spans, CH-8's sensor_id.
	Ticks map[string]map[string]any `json:"ticks,omitempty"`
	// TickEvery, a Go duration, replaces the tick interval: below 5 s it
	// is CH-8's rate rule.
	TickEvery string `json:"tick_every,omitempty"`
	// ClockOffset, a Go duration, is added to sensor_utc in the hello and
	// every tick (T-2; §1.9 item 8 (f)).
	ClockOffset string `json:"clock_offset,omitempty"`
	// StopReading: after node-hello nothing more is read, and the receive
	// buffer is made small, so the node's writes block (D4-136 item 3.4).
	StopReading bool `json:"stop_reading,omitempty"`
	// CloseAfterHello closes cleanly after the hello and its tick (§1.9
	// item 8 (h)).
	CloseAfterHello bool `json:"close_after_hello,omitempty"`
}

// Config is one source: the agent's enrolment and runs, the node's pin,
// its faults and its clock.
type Config struct {
	SensorID    string
	Generation  uint64
	NodePin     string
	Runs        []*run
	Faults      Faults
	Digest      string
	PinnedBy    string
	BufferBytes uint64
	Tick        time.Duration // SensorTickInterval, 10 s
	Idle        time.Duration // IdleTimeout, 30 s
	Handshake   time.Duration // HandshakeTimeout and HelloTimeout, 10 s
	Event       func(map[string]any)
}

// Event is one line of what the source did.
type Event = map[string]any

// Peer is the source: one listener, at most one connection served at a
// time, a newer handshake superseding the older (CH-3).
type Peer struct {
	cfg  Config
	cert tls.Certificate
	Pin  string

	mu         sync.Mutex
	cur        net.Conn
	takenAhead uint64
	closes     map[string]uint64
}

// NewPeer makes the source and its key, in memory.
func NewPeer(cfg Config) (*Peer, error) {
	if cfg.Tick == 0 {
		cfg.Tick = 10 * time.Second
	}
	if cfg.Idle == 0 {
		cfg.Idle = 30 * time.Second
	}
	if cfg.Handshake == 0 {
		cfg.Handshake = 10 * time.Second
	}
	if cfg.Event == nil {
		cfg.Event = func(map[string]any) {}
	}
	cert, err := selfSigned()
	if err != nil {
		return nil, err
	}
	return &Peer{cfg: cfg, cert: cert, Pin: pinOf(cert.Leaf), closes: map[string]uint64{}}, nil
}

// selfSigned is a P-256 key and a certificate whose dates mean nothing,
// as the node's own is (CH-1: the dates are not checked).
func selfSigned() (tls.Certificate, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<35, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}, nil
}

// pinOf is a certificate's pin: "sha256:" and the hex SHA-256 of its DER
// SubjectPublicKeyInfo (SL-1, CH-1).
func pinOf(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256:" + hex.EncodeToString(h[:])
}

// Counts are the agent's counts the tests read (CH-43).
func (p *Peer) Counts() (closes map[string]uint64, takenAhead uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]uint64{}
	for k, v := range p.closes {
		out[k] = v
	}
	return out, p.takenAhead
}

func (p *Peer) tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		NextProtos:             []string{alpn},
		Certificates:           []tls.Certificate{p.cert},
		ClientAuth:             tls.RequireAnyClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.DidResume || cs.NegotiatedProtocol != alpn || len(cs.PeerCertificates) == 0 {
				return errors.New("c13peer: not TLS 1.3 with the link's ALPN and a certificate")
			}
			if got := pinOf(cs.PeerCertificates[0]); got != p.cfg.NodePin {
				return fmt.Errorf("c13peer: the node's key %s is not the pin %s", got, p.cfg.NodePin)
			}
			return nil
		},
	}
}

// Accept serves the listener's connections until ctx ends.
func (p *Peer) Accept(ctx context.Context, ln net.Listener) {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		p.cfg.Event(Event{"event": "accept", "from": c.RemoteAddr().String()})
		go p.handle(ctx, c)
	}
}

func (p *Peer) count(reason string) {
	p.mu.Lock()
	p.closes[reason]++
	p.mu.Unlock()
}

func (p *Peer) handle(ctx context.Context, raw net.Conn) {
	if p.cfg.Faults.StopReading {
		if tc, ok := raw.(*net.TCPConn); ok {
			_ = tc.SetReadBuffer(4096)
		}
	}
	c := tls.Server(raw, p.tlsConfig())
	hctx, cancel := context.WithTimeout(ctx, p.cfg.Handshake)
	err := c.HandshakeContext(hctx)
	cancel()
	if err != nil {
		p.count("handshake")
		p.cfg.Event(Event{"event": "close", "reason": "handshake", "error": err.Error()})
		_ = raw.Close()
		return
	}
	// The mutex guards counts and cursors only: every write and close is
	// made after it is released.
	p.mu.Lock()
	old := p.cur
	if old != nil {
		p.closes["superseded"]++
	}
	p.cur = c
	p.mu.Unlock()
	if old != nil {
		p.cfg.Event(Event{"event": "close", "reason": "superseded"})
		_ = old.Close()
	}
	s := &session{p: p, c: c, ctx: ctx}
	reason := s.serve()
	ev := Event{"event": "close", "reason": reason, "sent_seq": s.sentSeq}
	p.mu.Lock()
	if p.cur == c {
		p.cur = nil
	}
	if s.r != nil {
		ev["run"], ev["trim"] = s.r.Counter, s.r.trim
	}
	p.mu.Unlock()
	if reason != "" {
		p.count(reason)
	}
	p.cfg.Event(ev)
	_ = c.Close()
}

// session is one connection after its handshake.
type session struct {
	p       *Peer
	c       *tls.Conn
	ctx     context.Context
	r       *run
	first   uint64
	sentSeq uint64
	lastAck uint64
	ticks   int
	ahead   bool
}

type frame struct {
	b   []byte
	err error
	big bool
}

// readFrame reads one frame from the node, refusing a length above
// MaxNodeMessage before its body (CH-2).
func readFrame(r io.Reader) frame {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return frame{err: err}
	}
	size := binary.BigEndian.Uint32(n[:])
	if size > maxNodeMessage {
		return frame{big: true}
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return frame{err: err}
	}
	return frame{b: b}
}

func (s *session) write(b []byte) error {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	_ = s.c.SetWriteDeadline(time.Now().Add(s.p.cfg.Idle))
	_, err := s.c.Write(append(n[:], b...))
	return err
}

func (s *session) send(m map[string]any) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return s.write(b)
}

// nodeMessage reads a frame from the node as CH-5 asks of the agent. It
// returns the message's type, its fields and its taken, or the close
// reason: type for a frame that is no typed message or carries a field
// not listed, the type's own name for one whose values are not strings.
func nodeMessage(f frame) (string, map[string]string, map[string]string, string) {
	if f.big {
		return "", nil, nil, "frame-too-large"
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(f.b, &top) != nil {
		return "", nil, nil, "type"
	}
	var typ string
	if json.Unmarshal(top["type"], &typ) != nil || typ == "taken" || nodeFields[typ] == nil {
		return "", nil, nil, "type"
	}
	strs := func(group string, m map[string]json.RawMessage) (map[string]string, string) {
		out := map[string]string{}
		for k, v := range m {
			if !listed(group, k) {
				return nil, "type"
			}
			if k == "taken" {
				continue
			}
			var str string
			if json.Unmarshal(v, &str) != nil {
				return nil, typ
			}
			out[k] = str
		}
		return out, ""
	}
	fields, bad := strs(typ, top)
	if bad != "" {
		return "", nil, nil, bad
	}
	var taken map[string]string
	if raw, ok := top["taken"]; ok {
		var t map[string]json.RawMessage
		if json.Unmarshal(raw, &t) != nil {
			return "", nil, nil, typ
		}
		if taken, bad = strs("taken", t); bad != "" {
			return "", nil, nil, bad
		}
	}
	return typ, fields, taken, ""
}

func listed(typ, k string) bool {
	for _, f := range nodeFields[typ] {
		if f == k {
			return true
		}
	}
	return false
}

func dec(n uint64) string { return strconv.FormatUint(n, 10) }

func num(s string) uint64 {
	n, _ := strconv.ParseUint(s, 10, 64)
	return n
}

func (s *session) utc() string {
	off, _ := time.ParseDuration(s.p.cfg.Faults.ClockOffset)
	return time.Now().Add(off).UTC().Format("2006-01-02T15:04:05.000000000Z")
}

// serve runs one connection in CH-10's order, and returns the agent's
// close reason, or "" when the node closed it.
func (s *session) serve() string {
	_ = s.c.SetReadDeadline(time.Now().Add(s.p.cfg.Handshake))
	f := readFrame(s.c)
	if f.err != nil {
		if errors.Is(f.err, io.EOF) {
			return ""
		}
		return "node-hello-timeout"
	}
	typ, fields, taken, bad := nodeMessage(f)
	switch {
	case bad != "":
		return bad
	case typ != "node-hello":
		return "node-hello"
	case fields["schema"] != nodeSchema || !uuidForm.MatchString(fields["sensor_id"]) || !decFrom1.MatchString(fields["generation"]):
		return "node-hello"
	case taken != nil && (len(taken) != 3 || !decFrom1.MatchString(taken["run_counter"]) || !uuidForm.MatchString(taken["run_id"]) ||
		!decFrom0.MatchString(taken["seq"])):
		return "node-hello"
	case fields["sensor_id"] != s.p.cfg.SensorID || num(fields["generation"]) != s.p.cfg.Generation:
		return "binding"
	}
	hello := s.offer(taken)
	s.p.cfg.Event(Event{"event": "hello", "run": s.r.Counter, "first_seq": s.first, "newest_seq": s.r.newest(),
		"prior": hello["prior"] != nil, "taken_ahead": s.ahead})
	if s.p.cfg.Faults.BeforeHello {
		if err := s.tick(); err != nil {
			return ""
		}
	}
	for i := 0; i < 1+boolInt(s.p.cfg.Faults.SecondHello); i++ {
		var err error
		if s.p.cfg.Faults.HelloRaw != "" {
			err = s.write([]byte(s.p.cfg.Faults.HelloRaw))
		} else {
			err = s.send(hello)
		}
		if err != nil {
			return ""
		}
	}
	if err := s.tick(); err != nil {
		return ""
	}
	if s.p.cfg.Faults.CloseAfterHello {
		return "shutdown"
	}
	frames := make(chan frame, 64)
	if !s.p.cfg.Faults.StopReading {
		_ = s.c.SetReadDeadline(time.Time{})
		go func() {
			for {
				f := readFrame(s.c)
				frames <- f
				if f.err != nil || f.big {
					return
				}
			}
		}()
	}
	every := s.p.cfg.Tick
	if d, err := time.ParseDuration(s.p.cfg.Faults.TickEvery); err == nil && d > 0 {
		every = d
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	idle := time.NewTimer(s.p.cfg.Idle)
	defer idle.Stop()
	next := s.first
	for {
		for ; next <= s.r.newest(); next++ {
			if err := s.record(next); err != nil {
				return ""
			}
		}
		select {
		case f := <-frames:
			if f.err != nil {
				return ""
			}
			idle.Reset(s.p.cfg.Idle)
			if reason := s.fromNode(f); reason != "" {
				return reason
			}
		case <-tick.C:
			if err := s.tick(); err != nil {
				return ""
			}
		case <-idle.C:
			return "idle"
		case <-s.ctx.Done():
			return "shutdown"
		}
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// offer applies taken (CH-6) and chooses the run, its first_seq and its
// prior (CH-16). It returns the sensor-hello, with the faults' fields.
func (s *session) offer(taken map[string]string) map[string]any {
	p := s.p
	p.mu.Lock()
	defer p.mu.Unlock()
	var named *run
	if taken != nil {
		for _, r := range p.cfg.Runs {
			if dec(r.Counter) == taken["run_counter"] && r.RunID == taken["run_id"] {
				named = r
			}
		}
		if named != nil {
			if t := num(taken["seq"]); t > named.newest() {
				p.takenAhead++ // not applied (CH-6, D3 B2)
				s.ahead = true
			} else if t > named.trim {
				named.trim = t
			}
		}
	}
	r := p.cfg.Runs[len(p.cfg.Runs)-1]
	for _, x := range p.cfg.Runs {
		if x.trim < x.newest() {
			r = x
			break
		}
	}
	s.r, s.first = r, r.trim+1
	s.sentSeq = s.first - 1
	h := map[string]any{"schema": schema, "type": "sensor-hello", "sensor_id": p.cfg.SensorID,
		"generation": dec(p.cfg.Generation), "run_counter": dec(r.Counter), "run_id": r.RunID, "current": r.Current,
		"first_seq": dec(s.first), "newest_seq": dec(r.newest()), "drops_channel": dec(r.drops), "lost": []any{},
		"pinned_by": p.cfg.PinnedBy, "config_digest": p.cfg.Digest, "buffer_bytes": dec(p.cfg.BufferBytes),
		"sensor_utc": s.utc()}
	if named != r {
		var base uint64
		if taken != nil {
			base = num(taken["run_counter"])
		}
		skipped := uint64(0)
		if r.Counter > base+1 {
			skipped = r.Counter - base - 1
		}
		h["prior"] = map[string]any{"runs_skipped": dec(skipped), "records_lost": "0", "lost": []any{},
			"previous_end": r.PreviousEnd, "started_by": r.StartedBy}
	}
	setFields(h, p.cfg.Faults.Hello)
	return h
}

// setFields sets each field of over in m, a dotted path naming a nested
// field, and removes those set to nil.
func setFields(m map[string]any, over map[string]any) {
	for k, v := range over {
		at, path := m, strings.Split(k, ".")
		for _, part := range path[:len(path)-1] {
			next, ok := at[part].(map[string]any)
			if !ok {
				next = map[string]any{}
				at[part] = next
			}
			at = next
		}
		if v == nil {
			delete(at, path[len(path)-1])
		} else {
			at[path[len(path)-1]] = v
		}
	}
}

// record sends the offered run's record seq, as its fault says.
func (s *session) record(seq uint64) error {
	b := s.r.Records[seq-1]
	switch s.p.cfg.Faults.Records[dec(seq)] {
	case "skip":
		return nil
	case "evicted":
		s.r.drops++
		return nil
	case "unreadable":
		s.r.drops++
		s.sentSeq = seq
		return nil
	case "decode":
		b = []byte(`{"schema": "otsec.netobs/0.3", "type": "observation", "seq": "` + dec(seq) + `", this is not JSON`)
	case "too-large":
		b = append([]byte(`{"pad":"`), make([]byte, maxChannelFrame)...)
	case "other-run", "other-sensor":
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			return err
		}
		if s.p.cfg.Faults.Records[dec(seq)] == "other-run" {
			m["run_id"] = "00000000-0000-4000-8000-0000000000aa"
		} else {
			m["sensor_id"] = "00000000-0000-4000-8000-0000000000bb"
		}
		var err error
		if b, err = json.Marshal(m); err != nil {
			return err
		}
	case "duplicate":
		if err := s.write(b); err != nil {
			return err
		}
	}
	if err := s.write(b); err != nil {
		return err
	}
	s.sentSeq = seq
	return nil
}

// tick sends a tick, made now (CH-8), with the faults' fields.
func (s *session) tick() error {
	s.ticks++
	var buffered uint64
	s.p.mu.Lock()
	for _, r := range s.p.cfg.Runs {
		buffered += r.newest() - r.trim
	}
	s.p.mu.Unlock()
	t := map[string]any{"schema": schema, "type": "tick", "sensor_id": s.p.cfg.SensorID, "run_id": s.r.RunID,
		"sensor_utc": s.utc(), "newest_seq": dec(s.r.newest()), "sent_seq": dec(s.sentSeq),
		"drops_channel": dec(s.r.drops), "lost": []any{}, "buffered_records": dec(buffered),
		"buffered_bytes": dec(buffered * 512)}
	setFields(t, s.p.cfg.Faults.Ticks[strconv.Itoa(s.ticks)])
	return s.send(t)
}

// fromNode judges one frame after node-hello, as the agent does (CH-5,
// CH-9, CH-10), and returns the close reason, or "".
func (s *session) fromNode(f frame) string {
	typ, fields, _, bad := nodeMessage(f)
	switch {
	case bad != "":
		return bad
	case typ == "node-hello":
		return "node-hello"
	case fields["schema"] != nodeSchema || !decFrom1.MatchString(fields["run_counter"]) ||
		!uuidForm.MatchString(fields["run_id"]) || !decFrom0.MatchString(fields["seq"]):
		return "ack"
	}
	seq := num(fields["seq"])
	limit := s.first - 1
	if s.sentSeq > limit {
		limit = s.sentSeq
	}
	if fields["run_counter"] != dec(s.r.Counter) || fields["run_id"] != s.r.RunID || seq < s.lastAck || seq > limit {
		s.p.cfg.Event(Event{"event": "ack-refused", "seq": seq, "limit": limit, "last": s.lastAck})
		return "ack"
	}
	s.lastAck = seq
	s.p.mu.Lock()
	if seq > s.r.trim {
		s.r.trim = seq
	}
	done := !s.r.Current && s.r.trim >= s.r.newest()
	s.p.mu.Unlock()
	if done {
		return "run-complete"
	}
	return ""
}

// NeverTLS accepts TCP and never speaks: SL-T23 (b)'s address, and §1.9
// item 8 (b)'s peer. It reads and drops what arrives, and closes when the
// node does.
func NeverTLS(ctx context.Context, ln net.Listener, event func(Event)) {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		event(Event{"event": "accept", "from": c.RemoteAddr().String()})
		go func() {
			n, _ := io.Copy(io.Discard, c)
			event(Event{"event": "closed", "read": n})
			_ = c.Close()
		}()
	}
}
