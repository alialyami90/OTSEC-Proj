package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"otsec.local/otsec/contracts/asset"
	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/platform/sensorlink"
)

// P4-4-DE PR 2: the node hands the sensor link its enrolment (handEnrolment,
// linkEnrolment; section 1.3, "Enrolment" step 6), and the fold's rules of
// section 1.3 that the split places in PR 2. The link is unwired (F-027's
// gate): the test sets the manager's slinks, which nothing in the product
// sets, and serves a test connection over an in-memory pipe, with the
// cursor and the pins in memory, kept across a node restart as a sensor
// database is. Desk only: a test source in place of the sensor, no device.

// memCursor is a sensor database's source cursor; fail fails that many
// saves, as a kill before the save does.
type memCursor struct {
	mu   sync.Mutex
	b    []byte
	fail int
	// readErr, when set, fails every read, as a database whose cursor
	// cannot be read does.
	readErr bool
}

func (c *memCursor) SourceCursor(context.Context) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readErr {
		return nil, errors.New("test: the sensor database's cursor cannot be read")
	}
	return slices.Clone(c.b), nil
}

func (c *memCursor) SaveSourceCursor(_ context.Context, b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail > 0 {
		c.fail--
		return errors.New("test: killed before the save")
	}
	c.b = slices.Clone(b)
	return nil
}

func (c *memCursor) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.b)
}

type memPinStore struct {
	mu sync.Mutex
	m  map[uint64]string
}

func (p *memPinStore) PinnedBy(g uint64) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.m[g], nil
}

func (p *memPinStore) KeepPinnedBy(g uint64, v string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.m[g] = v
	return nil
}

// handOwed is one Owed write, with whether the cursor saved before it was
// still the one the hello replaces.
type handOwed struct {
	o      sensorlink.Owed
	before []byte
}

// handLink is the sensor's link that the manager hands its enrolments.
type handLink struct {
	t    *testing.T
	e    *enrolNode
	cs   *memCursor
	pins *memPinStore
	l    *sensorlink.Link
	mu   sync.Mutex
	owed []handOwed
	// owedErr fails each Owed write, as the health stream down does.
	owedErr error
	// refused: the link writes sensor.link_refused through the node's
	// writer (sensorrevoke.go).
	refused bool
	// opts, when set, changes the link's options at each make.
	opts func(*sensorlink.Options)
}

const (
	handDigest = "sha256:0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
	handRun5   = "0b9e4c6d-1a2f-4e3b-8c7d-5f6a7b8c9d0e"
	handRun6   = "1c9e4c6d-1a2f-4e3b-8c7d-5f6a7b8c9d0e"
)

func newHandLink(t *testing.T, e *enrolNode) *handLink {
	h := &handLink{t: t, e: e, cs: &memCursor{}, pins: &memPinStore{m: map[uint64]string{}}}
	h.make()
	return h
}

// newHandLinkRefused is newHandLink whose link writes sensor.link_refused
// through the node's writer (P4-4-DE PR 3).
func newHandLinkRefused(t *testing.T, e *enrolNode) *handLink {
	h := &handLink{t: t, e: e, cs: &memCursor{}, pins: &memPinStore{m: map[uint64]string{}}, refused: true}
	h.make()
	return h
}

// make makes the link over the node's current runtime and the kept cursor
// and pins, and gives it to the manager.
func (h *handLink) make() {
	h.t.Helper()
	r := h.e.r
	stream := NetObservationStream(sensorID)
	var refused func(context.Context, sensorlink.Refusal) error
	if h.refused {
		refused = r.writeLinkRefused
	}
	o := sensorlink.Options{Assets: r.cfg.assets, Store: liveAppender{r, stream}, Monotonic: r.opt.Mono, Received: r.received, Now: func() time.Time { return time.Now().UTC() },
		Cursor: h.cs, Pins: h.pins, Raise: func(string, string) {}, Owed: h.write,
		Timeouts: sensorlink.ConnTimeouts{Hello: 10 * time.Second, Idle: time.Hour}, Refused: refused}
	if h.opts != nil {
		h.opts(&o)
	}
	l, err := sensorlink.New(sensorlink.Config{NodeID: r.cfg.NodeID, SensorID: sensorID, EvidenceClass: asset.Simulated, OutageHours: 1,
		ObservationQuota: 64 << 20, Stream: stream}, o)
	if err != nil {
		h.t.Fatal(err)
	}
	h.l = l
	heldManager(r, func() { r.smgr.slinks = map[string]*sensorlink.Link{sensorID: l} })
}

func (h *handLink) write(_ context.Context, o sensorlink.Owed) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.owedErr != nil {
		return h.owedErr
	}
	h.owed = append(h.owed, handOwed{o: o, before: h.cs.bytes()})
	return nil
}

func (h *handLink) owedOf(run string) []handOwed {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []handOwed
	for _, w := range h.owed {
		if w.o.RunID == run {
			out = append(out, w)
		}
	}
	return out
}

// enrolment is what the manager hands the link now, with the hello's
// digest (the wiring's, CH-32).
func (e *enrolNode) enrolment(t *testing.T) sensorlink.Enrolment {
	t.Helper()
	var en sensorlink.Enrolment
	var ok bool
	heldManager(e.r, func() { en, ok = e.r.smgr.sstate.linkEnrolment(sensorID) })
	if !ok {
		t.Fatal("no live enrolment to hand the link")
	}
	en.ConfigDigest = handDigest
	return en
}

// handHello is a sensor-hello of run counter under gen from first to
// newest; with prior, a new run's.
func handHello(gen, counter uint64, run string, first, newest uint64, prior bool) *netobs.SensorHello {
	h := &netobs.SensorHello{Schema: netobs.Identifier02, Type: netobs.TypeSensorHello, SensorID: sensorID, Generation: strconv.FormatUint(gen, 10),
		RunCounter: strconv.FormatUint(counter, 10), RunID: run, Current: new(true), FirstSeq: strconv.FormatUint(first, 10),
		NewestSeq: strconv.FormatUint(newest, 10), DropsChannel: "0", Lost: []netobs.Span{}, PinnedBy: "signature",
		ConfigDigest: handDigest, BufferBytes: "2147483648", SensorUTC: time.Now().UTC().Format(time.RFC3339Nano)}
	if prior {
		h.Prior = &netobs.Prior{RunsSkipped: "0", RecordsLost: "0", Lost: []netobs.Span{}, PreviousEnd: "clean", StartedBy: "agent"}
	}
	return h
}

// handConn is the sensor's end of one connection.
type handConn struct {
	t    *testing.T
	c    net.Conn
	done chan string
}

// open serves one connection under en and sends hello; acked reports
// whether the node acknowledged it, which it does only on acceptance.
func (h *handLink) open(en sensorlink.Enrolment, hello *netobs.SensorHello) (c *handConn, acked bool) {
	h.t.Helper()
	a, b := net.Pipe()
	c = &handConn{t: h.t, c: a, done: make(chan string, 1)}
	l := h.l
	go func() { c.done <- l.ServeConn(bg, b, en) }()
	h.t.Cleanup(func() { a.Close() })
	bs, err := json.Marshal(hello)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := netobs.WriteFrame(a, bs); err != nil {
		return c, false
	}
	_ = a.SetReadDeadline(time.Now().Add(time.Minute))
	f, err := netobs.ReadFrame(a)
	if err != nil {
		return c, false
	}
	m, err := netobs.DecodeFromNode(f)
	return c, err == nil && m.Ack != nil
}

// end closes the sensor's end and returns the node's close reason.
func (c *handConn) end() string {
	c.c.Close()
	return c.wait()
}

// wait is the node's close reason, once it closes.
func (c *handConn) wait() string {
	select {
	case r := <-c.done:
		return r
	case <-time.After(time.Minute):
		c.t.Fatal("the node did not close the connection")
		return ""
	}
}

// serve is open then, when acked, end: "" for an accepted hello, the close
// reason otherwise.
func (h *handLink) serve(en sensorlink.Enrolment, hello *netobs.SensorHello) string {
	h.t.Helper()
	c, acked := h.open(en, hello)
	if acked {
		c.end()
		return ""
	}
	return c.wait()
}

// TestSensorEnrolHandsLink (section 1.3, "Enrolment" step 6): the
// manager hands each enrolment it applies to the sensor's link. A replace
// after a node restart writes the old generation's unsent tail from the
// cursor (CH-12; the link's H-11 is sensorlink's
// TestReplaceTailAcrossRestart): run 5's last hello stated newest_seq 120
// with T at 100, so 20. A new enrolment of a sensor never watched hands
// enrolled_at, the record's time, and the generation its position began
// at. Control: a manager that hands the link nothing, which writes no
// tail.
func TestSensorEnrolHandsLink(t *testing.T) {
	run := func() error {
		e := newEnrolNode(t, nil)
		h := newHandLink(t, e)
		if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
			return fmt.Errorf("the enrolment: %+v", p)
		}
		en := e.enrolment(t)
		rec := e.enrolled(t)
		if len(rec) != 1 || en.Generation != 1 || en.Began != 1 || en.EnrolledAt.Format("2006-01-02T15:04:05.000000Z") != rec[0].Time.UTC {
			return fmt.Errorf("handed %+v; the record %+v", en, rec)
		}
		if r := h.serve(en, handHello(1, 5, handRun5, 101, 120, true)); r != "" {
			return fmt.Errorf("run 5's hello closed %q", r)
		}
		e.restart(t)
		h.make()
		if p := e.decide(enrolDecision(41, "2", testPin("b"), authz.SensorEnrolReplace, e.pin)); p.state != partDone {
			return fmt.Errorf("the replace: %+v", p)
		}
		var tails []sensorlink.Owed
		for _, w := range h.owedOf(handRun5) {
			if w.o.Tail > 0 {
				tails = append(tails, w.o)
			}
		}
		if len(tails) != 1 || tails[0].Tail != 20 || tails[0].Generation != 1 || tails[0].RunCounter != 5 {
			return fmt.Errorf("the tails written %+v, want one of 20 for run 5 under generation 1", tails)
		}
		return nil
	}
	withControl(t, "enrolNoHand", &enrolNoHand, run)
}

// faultFold wraps the manager's fold so that the record at seq reads as
// bytes no reader parses, for the sensor fold only: the suspension fold
// reads the store itself (a record of the sensor fold's that it cannot
// parse, as section 1.3 has it).
func faultFold(t *testing.T, r *Runtime, seq c5.Seq) {
	t.Helper()
	heldManager(r, func() {
		f := r.smgr.sfold
		read := f.read
		f.read = func(ctx context.Context, after c5.Seq, max int) ([]c5.Stored, error) {
			got, err := read(ctx, after, max)
			for i := range got {
				if got[i].Key.Seq == seq {
					got[i].Event = []byte(`{"unparseable":`)
				}
			}
			return got, err
		}
	})
}

// lastAudit is the audit stream's last committed seq.
func lastAudit(t *testing.T, r *Runtime) c5.Seq {
	t.Helper()
	s, err := r.Store(AuditStream).LastCommitted(bg, AuditStream)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// runStored is runSent's check as an error: a scheduled run sent within
// 30 s that stores its SER rows.
func runStored(t *testing.T, r *Runtime) error {
	t.Helper()
	var seq uint64
	s := newScheduler(t, r, wireCollector(t, func(*authz.CollectorRequest) {}, &seq))
	done := make(chan Report, 1)
	go func() { done <- s.RunOnce(bg, 0) }()
	select {
	case rep := <-done:
		if !rep.Sent || rep.Outcome != "ok" || rep.Events == 0 {
			return fmt.Errorf("run: %+v", rep)
		}
		return nil
	case <-time.After(30 * time.Second):
		return errors.New("the run did not return within 30 s")
	}
}

// unreadAlarms are the standing sensor-state-unread alarms' details.
func unreadAlarms(e *enrolNode) []string {
	var out []string
	for _, a := range e.st.Snapshot("x").Alarms {
		if a.Code == alarmSensorStateUnread {
			out = append(out, a.Detail)
		}
	}
	return out
}

// TestSensorFoldErrorKeepsCollection (section 1.3, "Its own fold"): a
// record in the sensor fold that cannot be parsed makes only the sensor's
// state unknown: sensor-state-unread stands with cause fold-record, and a
// scheduled run is sent and stores its rows. Control: the sensor fold
// joined to the suspension fold, which holds every run.
func TestSensorFoldErrorKeepsCollection(t *testing.T) {
	run := func() error {
		e := newEnrolNode(t, nil)
		revokedRecord(t, e.r, testPin("c"))
		faultFold(t, e.r, lastAudit(t, e.r))
		sensorStep(t, e.r)
		if un := unreadAlarms(e); len(un) != 1 || !strings.Contains(un[0], "cause fold-record") {
			return fmt.Errorf("sensor-state-unread alarms %q", un)
		}
		return runStored(t, e.r)
	}
	withControl(t, "sensorFoldJoined", &sensorFoldJoined, run)
}

// TestSensorStateReadErrorRetried (section 1.3, "A read error and a bad
// record are not the same"): a fold whose read fails once stands with
// cause fold-read and holds its cursor; at the next step the read succeeds,
// the record after the cursor is folded (a revocation, its pin revoked),
// and the stream is intact. Control: the cursor moved on at once, which
// loses the record.
func TestSensorStateReadErrorRetried(t *testing.T) {
	run := func() error {
		e := newEnrolNode(t, nil)
		pin := testPin("r")
		revokedRecord(t, e.r, pin)
		last := lastAudit(t, e.r)
		fails := 1
		heldManager(e.r, func() {
			f := e.r.smgr.sfold
			read := f.read
			f.read = func(ctx context.Context, after c5.Seq, max int) ([]c5.Stored, error) {
				if fails > 0 {
					fails--
					return nil, errors.New("test: the audit database is busy")
				}
				return read(ctx, after, max)
			}
		})
		sensorStep(t, e.r)
		if un := unreadAlarms(e); len(un) != 1 || !strings.Contains(un[0], "cause fold-read") {
			return fmt.Errorf("sensor-state-unread alarms %q", un)
		}
		sensorStep(t, e.r)
		if st := e.state(); !slices.Contains(st.RevokedPins, pin) || st.ThroughSeq < uint64(last) {
			return fmt.Errorf("after the retry: revoked %v, through %d of %d: the revocation was not folded", st.RevokedPins, st.ThroughSeq, last)
		}
		if got, err := e.r.Store(AuditStream).Read(bg, AuditStream, last-1, 1); err != nil || len(got) != 1 {
			return fmt.Errorf("the record at %d is not in the stream: %v", last, err)
		}
		return nil
	}
	withControl(t, "foldReadSkips", &foldReadSkips, run)
}

// TestSensorCursorMovesAtFill (F8; section 1.3, "The cursor moves on"): a
// record the fold cannot parse holds its cursor while the audit class
// holds at most three quarters of its quota; past that, the revoked pins
// read are in sensors.json, the state is unknown, and the cursor moves
// past the record, so it never holds the audit class past that fill.
// Control: the cursor held, which holds the class whatever it holds.
func TestSensorCursorMovesAtFill(t *testing.T) {
	run := func() error {
		e := newEnrolNode(t, nil)
		pin := testPin("b")
		revokedRecord(t, e.r, pin)
		revokedRecord(t, e.r, testPin("c"))
		bad := lastAudit(t, e.r)
		faultFold(t, e.r, bad)
		sensorStep(t, e.r)
		sensorStep(t, e.r)
		var through c5.Seq
		heldManager(e.r, func() { through = e.r.smgr.sfold.through })
		if through != bad-1 {
			return fmt.Errorf("below the fill: the cursor at %d, want held at %d", through, bad-1)
		}
		q := e.r.cfg.Store.Quotas[string(c5.ClassAudit)]
		heldManager(e.r, func() {
			used, _ := e.r.Store(AuditStream).ClassBytes(bg, c5.ClassAudit)
			e.r.cfg.Store.Quotas[string(c5.ClassAudit)] = used * 5 / 4 // more than three quarters used
		})
		defer heldManager(e.r, func() { e.r.cfg.Store.Quotas[string(c5.ClassAudit)] = q })
		sensorStep(t, e.r)
		heldManager(e.r, func() { through = e.r.smgr.sfold.through })
		f := e.fileState(t)
		if through < bad || !f.Unknown || !slices.Contains(f.RevokedPins, pin) || f.ThroughSeq < uint64(bad)-1 {
			return fmt.Errorf("past the fill: the cursor at %d of bad %d, file unknown %v, revoked %v, through_seq %d", through, bad, f.Unknown, f.RevokedPins, f.ThroughSeq)
		}
		return nil
	}
	withControl(t, "sensorCursorHeldAtFill", &sensorCursorHeldAtFill, run)
}

// TestSensorUnparseableRecordDialsNothing, its close-and-alarm half (C13's
// M-10 node leg; section 1.3): a record in the fold that cannot be parsed
// while the sensor is live and connected: the open connection closes with
// state-unread, sensor-state-unread stands with cause fold-record, and
// runs go on. Control (section 1.3's): a parseable record arriving the
// same way, after which the connection stays open. Its "no dial" half is
// TestSensorUnparseableRecordNoDial (PR 6b).
func TestSensorUnparseableRecordDialsNothing(t *testing.T) {
	leg := func(t *testing.T, unparseable bool) (*enrolNode, *handConn) {
		e := newEnrolNode(t, nil)
		h := newHandLink(t, e)
		if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
			t.Fatalf("the enrolment: %+v", p)
		}
		c, acked := h.open(e.enrolment(t), handHello(1, 5, handRun5, 1, 20, true))
		if !acked {
			t.Fatalf("run 5's hello closed %q", c.wait())
		}
		revokedRecord(t, e.r, testPin("c"))
		if unparseable {
			faultFold(t, e.r, lastAudit(t, e.r))
		}
		sensorStep(t, e.r)
		return e, c
	}
	e, c := leg(t, true)
	if r := c.wait(); r != netobs.CloseStateUnread {
		t.Fatalf("the connection closed %q, want %s", r, netobs.CloseStateUnread)
	}
	if un := unreadAlarms(e); len(un) != 1 || !strings.Contains(un[0], "cause fold-record") {
		t.Fatalf("sensor-state-unread alarms %q", un)
	}
	runSent(t, e.r)
	t.Run("control: a parseable record", func(t *testing.T) {
		_, c := leg(t, false)
		select {
		case r := <-c.done:
			t.Fatalf("the connection closed %q at a parseable record", r)
		case <-time.After(time.Second):
		}
	})
}
