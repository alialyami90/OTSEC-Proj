package sensorlink

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// SL-30's dial limit in sensorrun.json (dialcount.go; P4-4-DE PR 6b), in
// process: SL-T23's legs that the run file decides, over a real loopback
// dialer, the test's network database as the sensor's database, and the
// run file in a temporary directory. "No SYN" is read at the sensor's end:
// its accept count does not move. Desk only: no sensor and no device.

// limitRig is one node's link, its sensorrun.json and health, and a dialer
// to the sensor's end, over stores that a restart keeps.
type limitRig struct {
	*rig
	path string
	file *RunFile
	h    *Health
	sink *memSink
	s    *sensorSide
	sv   *served
	key  *LinkKey
	tgt  atomic.Pointer[DialTarget]
	d    *Dialer
}

func newLimitRig(t *testing.T, s *sensorSide) *limitRig {
	lr := &limitRig{path: filepath.Join(t.TempDir(), "sensorrun.json"), s: s, sv: &served{}, key: dialKey(t), sink: &memSink{}}
	lr.openFile()
	lr.rig = newRig(t, func(o *Options) { o.Health = lr.h })
	lr.start()
	lr.target(2, s.addr(), s.pin)
	return lr
}

// openFile reads sensorrun.json and makes the sensor's Health over it, as a
// node start does.
func (lr *limitRig) openFile() {
	lr.file = OpenRunFile(lr.path)
	clk := &aclock{}
	lr.h = NewHealth(HealthConfig{SensorID: testSensor, Sink: lr.sink, Monotonic: clk.mono,
		Now: func() time.Time { return time.Date(2026, 11, 7, 10, 0, 0, 0, time.UTC) }, Raise: func(string, string) {}, File: lr.file})
}

// start applies the run file and makes the dialer, after the link.
func (lr *limitRig) start() {
	lr.t.Helper()
	if err := lr.file.Start(bg, lr.l); err != nil {
		lr.t.Logf("the run file's start: %v", err)
	}
	d, err := NewDialer(DialConfig{Key: lr.key, Target: &lr.tgt, Serve: lr.sv.serve,
		BeforeDial: func(ctx context.Context, t DialTarget) error { return lr.file.BeforeDial(ctx, lr.l, t) }})
	if err != nil {
		lr.t.Fatal(err)
	}
	lr.d = d
}

// restartNode is a node restart: the run file read again, a new link over
// the same database and a new dialer.
func (lr *limitRig) restartNode() {
	lr.t.Helper()
	lr.openFile()
	lr.restart()
	lr.start()
}

func (lr *limitRig) target(gen uint64, a netip.AddrPort, pin string) {
	lr.tgt.Store(&DialTarget{SensorID: testSensor, Generation: gen, Addr: a, Pin: pin})
}

// enrol is enrolment step 3 for the target in force: the first cursor,
// then the pair listed (create for a new pair).
func (lr *limitRig) enrol(create bool) {
	lr.t.Helper()
	t := lr.tgt.Load()
	if err := lr.l.SaveFirstCursor(bg); err != nil {
		lr.t.Fatal(err)
	}
	if err := lr.file.RegisterPair(bg, testSensor, t.Addr, t.Pin, create); err != nil {
		lr.t.Fatal(err)
	}
}

// dials makes n dials and returns how many reached a TCP connect (the
// dialer's count) and how many were refused by the limit.
func (lr *limitRig) dials(n int) (made, limited int) {
	before := lr.d.Stats().Dials
	for range n {
		if err := lr.d.Dial(bg); errors.Is(err, ErrDialLimit) {
			limited++
		}
	}
	return int(lr.d.Stats().Dials - before), limited
}

// accepted is the sensor's end's accept count: the SYNs that connected.
func (lr *limitRig) accepted() int {
	a, _, _ := lr.s.counts()
	return a
}

// closedPort is a loopback address with no listener: a dial is refused.
func closedPort(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddrPort(ln.Addr().String())
	_ = ln.Close()
	return a
}

// expect is an SL-T23 leg's verdict.
func expect(what string, made, want int) error {
	if made != want {
		return fmt.Errorf("%s: %d dials made, want %d", what, made, want)
	}
	return nil
}

// TestDialLimit (SL-30; SL-T23's in-process legs that the run file
// decides, on the node's side of section 1.1). Each leg is a check, then
// its control, which must make it fail:
//   - (a) an address that refuses the connection: three dials and then
//     none, the refusal counted. Control: a count taken after the dial,
//     with nothing saved first (dialCountAfter), which dials a fourth;
//   - (c) the node restarted between dials: three in all. Control: the
//     same, which dials past three after the restart;
//   - (d) a new pair for that sensor (a rekey): three more, then none.
//     Control: the pair read as new when not listed (dialUnlistedFresh)
//     makes no difference here, so (d)'s control is (a)'s;
//   - (h) sensorrun.json unreadable at a start: no SYN. Control: a pair
//     the file does not list read as three dials left (dialUnlistedFresh);
//   - (i) the count's write made to fail: no SYN. Control: a dial made
//     when the save failed (dialSaveErrIgnored);
//   - (k) the same address and pin enrolled under another sensor_id: one
//     count, so no SYN after three. Control: dialUnlistedFresh, with the
//     pair keyed apart for the second sensor_id as a count per sensor_id is;
//   - (m) a cursor of the live generation proves the pair, which dials past
//     three; a cursor of an earlier generation proves nothing. Control: a
//     cursor of any generation taken as proof (dialAnyCursorProves);
//   - (o) a run file that is behind (its copy from before the second dial
//     put back): no SYN. Control: the pairs of a file that is behind kept
//     (pairsKeptBehind), which dials twice more;
//   - (p) the sensor's database lost after two dials, with sensorrun.json
//     kept: no SYN, and a second restart keeps it spent (q). Control: a
//     lost database's pairs not marked spent (lostDBTrusted), which dials
//     once more.
func TestDialLimit(t *testing.T) {
	legs := []struct {
		name    string
		control *bool
		run     func(t *testing.T) error
	}{
		{"(a) refused", &dialCountAfter, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.target(2, closedPort(t), s.pin)
			lr.enrol(true)
			made, limited := lr.dials(4)
			if f := lr.d.Stats().Failures[DialConnect]; f != uint64(made) {
				return fmt.Errorf("%d connect failures for %d dials", f, made)
			}
			if err := expect("(a)", made, 3); err != nil {
				return err
			}
			if limited != 1 {
				return fmt.Errorf("(a): %d dials refused by the limit, want 1", limited)
			}
			return nil
		}},
		{"(c) restarted between dials", &dialCountAfter, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			made, _ := lr.dials(2)
			lr.restartNode()
			more, _ := lr.dials(3)
			return expect("(c)", made+more, 3)
		}},
		{"(d) a new pair", &dialCountAfter, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			made, _ := lr.dials(4)
			s2 := newSensorSide(t, nil) // the rekey's key, at another port
			lr.target(3, s2.addr(), s2.pin)
			lr.enrol(true)
			more, _ := lr.dials(4)
			if err := expect("(d) first pair", made, 3); err != nil {
				return err
			}
			return expect("(d) the rekey's pair", more, 3)
		}},
		{"(h) unreadable at a start", &dialUnlistedFresh, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			if err := os.WriteFile(lr.path, []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
			lr.restartNode()
			made, _ := lr.dials(1)
			if a := lr.accepted(); a != 0 {
				return fmt.Errorf("(h): %d SYNs at the sensor's end", a)
			}
			return expect("(h)", made, 0)
		}},
		{"(i) the count's write fails", &dialSaveErrIgnored, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			runFileFault = func() error { return errors.New("test: the disk is full") }
			defer func() { runFileFault = nil }()
			made, _ := lr.dials(1)
			if a := lr.accepted(); a != 0 {
				return fmt.Errorf("(i): %d SYNs at the sensor's end", a)
			}
			return expect("(i)", made, 0)
		}},
		{"(k) another sensor_id, the same pair", &dialUnlistedFresh, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			made, _ := lr.dials(3)
			if err := lr.file.RegisterPair(bg, otherSensor, s.addr(), s.pin, true); err != nil {
				t.Fatal(err)
			}
			if dialUnlistedFresh {
				// The control: a count kept for each sensor_id, read as a
				// pair the file does not list.
				lr.file.mu.Lock()
				delete(lr.file.doc.Pairs, pairKey(s.addr(), s.pin))
				lr.file.mu.Unlock()
			}
			more, _ := lr.dials(1)
			return expect("(k)", made+more, 3)
		}},
		{"(m) the live generation's cursor proves", &dialAnyCursorProves, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			c := &Cursor{Generation: 2, RunCounter: 5, RunID: testRun}
			if err := lr.l.saveStart(bg, c); err != nil {
				t.Fatal(err)
			}
			made, _ := lr.dials(5)
			if err := expect("(m) live", made, 5); err != nil {
				return err
			}
			if _, _, proven := lr.file.Dials(s.addr(), s.pin); !proven {
				return errors.New("(m): the proof is not kept in the file")
			}
			// An earlier generation's cursor proves nothing: a new pair whose
			// cursor still holds generation 2.
			s2 := newSensorSide(t, nil)
			lr.target(3, s2.addr(), s2.pin)
			lr.enrol(true)
			more, _ := lr.dials(4)
			return expect("(m) earlier generation", more, 3)
		}},
		{"(o) behind", &pairsKeptBehind, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.dials(1)
			old, err := os.ReadFile(lr.path)
			if err != nil {
				t.Fatal(err)
			}
			lr.dials(1)
			if err := os.WriteFile(lr.path, old, 0o600); err != nil {
				t.Fatal(err)
			}
			lr.restartNode()
			more, _ := lr.dials(3)
			return expect("(o)", more, 0)
		}},
		{"(p) the database lost, (q) across restarts", &lostDBTrusted, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.dials(2)
			// The database deleted: a new one with no cursor.
			lr.rig.s = openNet(t, 64<<20)
			lr.cs = &cursorStore{s: lr.rig.s}
			lr.restartNode()
			more, _ := lr.dials(2)
			if err := expect("(p)", more, 0); err != nil {
				return err
			}
			lr.restartNode()
			again, _ := lr.dials(2)
			return expect("(q)", again, 0)
		}},
	}
	for _, leg := range legs {
		t.Run(leg.name, func(t *testing.T) {
			if err := leg.run(t); err != nil {
				t.Fatal(err)
			}
			*leg.control = true
			defer func() { *leg.control = false }()
			if err := leg.run(t); err == nil {
				t.Fatal("the control passed")
			} else {
				t.Logf("the control fails as it should: %v", err)
			}
		})
	}
}

// TestRearmSpentSet (section 1.1, "The re-arm"; SL-T23 (l) and (o)'s
// request-file legs, the run file's part): a request is spent before its
// grant, so the same hash is refused after a restart; a request whose own
// time is before a rebuild of the spent set is refused, which a run file
// that is behind causes; a grant gives the pair three dials again.
// Control: a start that keeps the spent set of a file that is behind
// (rearmStartFresh), which takes the request put back.
func TestRearmSpentSet(t *testing.T) {
	run := func(t *testing.T) error {
		s := newSensorSide(t, nil)
		lr := newLimitRig(t, s)
		lr.enrol(true)
		lr.dials(4)
		at := time.Now().UTC()
		if err := lr.file.RearmSpend(bg, "h1", at); err != nil {
			return fmt.Errorf("the first spend: %v", err)
		}
		if err := lr.file.RearmGrant(bg, testSensor, s.addr(), s.pin); err != nil {
			t.Fatal(err)
		}
		if made, _ := lr.dials(4); made != 3 {
			return fmt.Errorf("%d dials after the grant, want 3", made)
		}
		before, err := os.ReadFile(lr.path)
		if err != nil {
			t.Fatal(err)
		}
		lr.restartNode()
		if err := lr.file.RearmSpend(bg, "h1", at); !errors.Is(err, ErrRearmRefused) {
			return fmt.Errorf("the same request after a restart: %v", err)
		}
		// The file put back from before a later write: behind.
		if err := lr.file.RearmSpend(bg, "h2", at); err != nil {
			return fmt.Errorf("a second act: %v", err)
		}
		lr.dials(1) // a write the restored copy is behind
		if err := os.WriteFile(lr.path, before, 0o600); err != nil {
			t.Fatal(err)
		}
		lr.restartNode()
		if err := lr.file.RearmSpend(bg, "h2", at); !errors.Is(err, ErrRearmRefused) {
			return fmt.Errorf("a request older than the rebuilt set: %v", err)
		}
		return nil
	}
	if err := run(t); err != nil {
		t.Fatal(err)
	}
	rearmStartFresh = true
	defer func() { rearmStartFresh = false }()
	if err := run(t); err == nil {
		t.Fatal("the control passed")
	}
}

// stuckConn is a dialled TCP connection whose writes, once stuck is set,
// block until its write deadline passes or it is closed, as a full send
// buffer to a sensor end that has stopped reading does. A loopback send
// buffer does not stay full for 5 s on every runner (the first form of
// this test, on #830's Windows job 141469670958), so the test holds it.
type stuckConn struct {
	net.Conn
	stuck    atomic.Bool
	closed   chan struct{}
	once     sync.Once
	mu       sync.Mutex
	deadline time.Time
}

func (c *stuckConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func (c *stuckConn) Write(b []byte) (int, error) {
	if !c.stuck.Load() {
		return c.Conn.Write(b)
	}
	c.mu.Lock()
	dl := c.deadline
	c.mu.Unlock()
	var timeout <-chan time.Time
	if !dl.IsZero() {
		timeout = time.After(time.Until(dl))
	}
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	case <-timeout:
		return 0, os.ErrDeadlineExceeded
	}
}

func (c *stuckConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// TestDialCloseBounded (D6's N6 on #828; D1's 7256749335 on #809): the
// close of a dialled connection whose writes are stuck, as a full send
// buffer to a sensor end that has stopped reading holds them, ends within
// CloseBound plus a margin, and the dial returns. Control: the close as
// tls.Conn.Close makes it (dialCloseUnbounded), which waits out
// close_notify's own 5 s write deadline.
func TestDialCloseBounded(t *testing.T) {
	var cur atomic.Pointer[stuckConn]
	rawConnSeam = func(c net.Conn) net.Conn {
		s := &stuckConn{Conn: c, closed: make(chan struct{})}
		cur.Store(s)
		return s
	}
	defer func() { rawConnSeam = nil }()
	run := func() (time.Duration, error) {
		s := newSensorSide(t, nil)
		filled := make(chan time.Time, 1)
		d, _ := dialFor(t, s, nil, func(c *DialConfig) {
			c.Serve = func(_ context.Context, _ Peer, _ io.ReadWriter) error {
				cur.Load().stuck.Store(true)
				filled <- time.Now()
				return errors.New("test: served")
			}
		})
		done := make(chan error, 1)
		go func() { done <- d.Dial(bg) }()
		var from time.Time
		select {
		case from = <-filled:
		case <-time.After(time.Minute):
			return 0, errors.New("the send buffer did not fill")
		}
		select {
		case <-done:
			return time.Since(from), nil
		case <-time.After(time.Minute):
			return 0, errors.New("the dial did not return")
		}
	}
	const margin = 2 * time.Second
	took, err := run()
	if err != nil {
		t.Fatal(err)
	}
	if took > CloseBound+margin {
		t.Fatalf("the close took %s, past %s", took, CloseBound+margin)
	}
	t.Logf("the close took %s", took)
	dialCloseUnbounded = true
	defer func() { dialCloseUnbounded = false }()
	took, err = run()
	if err != nil {
		t.Fatal(err)
	}
	if took <= CloseBound+margin {
		t.Fatalf("the control's close took %s, within %s: the leg does not reach close_notify's wait", took, CloseBound+margin)
	}
	t.Logf("the control's close took %s", took)
}

// TestCloseBoundedHelper: closeBounded returns once close does, and, when
// close blocks, closes raw at the bound, which ends it.
func TestCloseBoundedHelper(t *testing.T) {
	release := make(chan struct{})
	raw := closerFunc(func() error { close(release); return nil })
	start := time.Now()
	err := closeBounded(func() error { <-release; return nil }, raw, 50*time.Millisecond)
	if err != nil || time.Since(start) > 10*time.Second {
		t.Fatalf("closeBounded: %v after %s", err, time.Since(start))
	}
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }
