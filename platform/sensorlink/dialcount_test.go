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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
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
	if err := lr.file.SaveFirstCursor(bg, lr.l); err != nil {
		lr.t.Fatal(err)
	}
	if err := lr.file.RegisterPair(bg, testSensor, t.Addr, t.Pin, create); err != nil {
		lr.t.Fatal(err)
	}
}

// answered saves a cursor of generation gen, as a hello accepted under the
// target's enrolment does.
func (lr *limitRig) answered(gen uint64) {
	lr.t.Helper()
	if err := lr.l.saveStart(bg, &Cursor{Generation: gen, RunCounter: 5, RunID: testRun}); err != nil {
		lr.t.Fatal(err)
	}
}

// helloAccepted serves one connection under en whose hello h is accepted,
// then ends it from the sensor's side.
func (lr *limitRig) helloAccepted(en Enrolment, h *netobs.SensorHello) {
	lr.t.Helper()
	p := lr.rig.dial(en)
	p.send(h)
	p.ack(num(h.FirstSeq) - 1)
	p.end()
}

// unlist drops the pair from the file in memory, as a count kept under
// another key would leave it.
func (lr *limitRig) unlist(a netip.AddrPort, pin string) {
	lr.file.mu.Lock()
	defer lr.file.mu.Unlock()
	delete(lr.file.doc.Pairs, pairKey(a, pin))
}

// countPerGen is (f)'s control: a count kept for each generation.
var countPerGen bool

// unreadableRestart makes sensorrun.json unreadable, then restarts the node.
func (lr *limitRig) unreadableRestart() {
	lr.t.Helper()
	if err := os.WriteFile(lr.path, []byte("{not json"), 0o600); err != nil {
		lr.t.Fatal(err)
	}
	lr.restartNode()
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
//     when the save failed (dialSaveErrIgnored). Its second case, the
//     write number's commit in the sensor's database made to fail after
//     the file's write: no SYN. Control: a dial made when the commit failed
//     (dialCommitErrIgnored) (D6's N3 on #830);
//   - (k) the same address and pin enrolled under another sensor_id: one
//     count, so no SYN after three. Control: dialUnlistedFresh, with the
//     pair keyed apart for the second sensor_id as a count per sensor_id is;
//   - (m), each case with sensorrun.json unreadable at a start (SL-T23 (m);
//     D6's B1 and N4 on #830): with the cursor of the live generation, the
//     pair dials at the ordinary rule, past three, and the proof is in the
//     file as reopened. Control: the listing read before the proof
//     (proofNeedsListing), which dials nothing. After a replace naming
//     another address, with the previous generation's cursor: no SYN to the
//     new address; and after a rekey at the same address (a revocation's
//     sequel), with the earlier generation's cursor: no SYN. Control of
//     both: a cursor of any generation taken as proof (dialAnyCursorProves);
//   - (o) a run file that is behind (its copy from before the second dial
//     put back): no SYN. Control: the pairs of a file that is behind kept
//     (pairsKeptBehind), which dials twice more. The same with the file
//     deleted after two dials. Control: a pair the file does not list read
//     as three dials left (dialUnlistedFresh);
//   - (p) the sensor's database lost after two dials, with sensorrun.json
//     kept: no SYN, and a second restart keeps it spent (q). Control: a
//     lost database's pairs not marked spent (lostDBTrusted), which dials
//     once more. Its case with the start's write failing (D6's B2 on #830):
//     a dial attempt then commits no first cursor, so the file's copy from
//     before the second dial, put back, reads as behind at the next start:
//     no SYN. Control: a first cursor committed with no write of the file
//     first (firstCursorBeforeFile), which dials twice more. The same,
//     then a restart on the file as left, no copy put back: no SYN (D6's
//     N12 on #830). Control: the first cursor committed after the file's
//     write failed (firstCursorWriteErrIgnored), which dials once more.
//
// P4-4-DE PR 6c-1 adds:
//   - (b) an address that accepts TCP and never speaks TLS: three dials,
//     each ended at the handshake's bound, then none. Control: no count
//     (dialCountAfter), which dials a fourth. The case of an address that
//     drops every packet, and its SYN count, is a rig leg (D1's ruling
//     7264115762 on #809, item 3);
//   - (e) a sensor that answered on the first dial, then a node restart
//     during a cut: the node goes on redialling, past three. Control: a
//     proof kept in memory (proofMemOnly), which stops at three;
//   - (f) after a renew of that sensor, the redial goes on with no new
//     count. Control: a count kept for each generation (countPerGen, the
//     renew's generation unlisted), which dials nothing;
//   - (g) after a rekey, a new count of three. Control: a count keyed by
//     the address alone (pairByAddrOnly), which takes the old pair's proof
//     and dials past three;
//   - (n) a renew of a sensor that has answered. Run 1: sensorrun.json
//     unreadable at a start after the renew and before the first resume
//     under the new generation: no SYN. Control: a cursor of any
//     generation taken as proof (dialAnyCursorProves). The same with the
//     file lost before the renew is applied: no SYN. Control: a renew that
//     lists a pair the file does not list (pairCreateIgnored; D6's
//     accepted survivor on #830). Run 2: the first resume accepted and row
//     5b's save made, then the file unreadable at a start: the node
//     redials at the ordinary rule. Control: a resume that saves nothing
//     (resumeKeepsGen), which dials nothing.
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
		{"(b) accepts TCP, never speaks TLS", &dialCountAfter, func(t *testing.T) error {
			s := newSensorSide(t, func(s *sensorSide) { s.stall = true })
			lr := newLimitRig(t, s)
			lr.enrol(true)
			old := handshakeTimeout
			handshakeTimeout = 200 * time.Millisecond
			defer func() { handshakeTimeout = old }()
			made, limited := lr.dials(4)
			if f := lr.d.Stats().Failures[DialHandshakeTimeout]; f != uint64(made) {
				return fmt.Errorf("(b): %d handshake timeouts for %d dials", f, made)
			}
			if err := expect("(b)", made, 3); err != nil {
				return err
			}
			if a := lr.accepted(); a != 3 || limited != 1 {
				return fmt.Errorf("(b): %d accepted at the sensor's end and %d refused by the limit, want 3 and 1", a, limited)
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
		{"(e) answered, then restarted during a cut", &proofMemOnly, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			made, _ := lr.dials(1)
			lr.helloAccepted(enrolment(), hello02()) // the sensor answers under generation 2
			lr.restartNode()                         // the node restarted while the link is cut
			more, _ := lr.dials(5)
			return expect("(e)", made+more, 6)
		}},
		{"(f) a renew", &countPerGen, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.helloAccepted(enrolment(), hello02())
			made, _ := lr.dials(1)
			lr.target(3, s.addr(), s.pin) // the renew: same address and pin
			lr.enrol(false)
			if countPerGen {
				lr.unlist(s.addr(), s.pin) // the control: the renew's generation has no count
			}
			more, _ := lr.dials(4)
			if n, listed, proven := lr.file.Dials(s.addr(), s.pin); !countPerGen && (n != 0 || !listed || !proven) {
				return fmt.Errorf("(f): the pair holds %d dials, listed %v, proven %v; want 0, listed and proven", n, listed, proven)
			}
			return expect("(f)", made+more, 5)
		}},
		{"(g) a rekey", &pairByAddrOnly, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.helloAccepted(enrolment(), hello02())
			lr.dials(1)
			lr.target(3, s.addr(), "sha256:"+strings.Repeat("cd", 32)) // the rekey's key, same address
			lr.enrol(true)
			more, _ := lr.dials(5)
			return expect("(g)", more, 3)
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
		{"(i) the commit fails", &dialCommitErrIgnored, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			// The file's write saves the number too, and ignores a failure;
			// the commit's own save then fails.
			lr.cs.failNext(2)
			made, _ := lr.dials(1)
			if a := lr.accepted(); a != 0 {
				return fmt.Errorf("(i) commit: %d SYNs at the sensor's end", a)
			}
			return expect("(i) commit", made, 0)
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
		{"(m) the live generation's cursor, the file unreadable", &proofNeedsListing, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.answered(2)
			made, _ := lr.dials(1)
			lr.unreadableRestart()
			more, _ := lr.dials(4)
			if err := expect("(m) live", made+more, 5); err != nil {
				return err
			}
			if _, listed, proven := OpenRunFile(lr.path).Dials(s.addr(), s.pin); !listed || !proven {
				return errors.New("(m): the proof is not in sensorrun.json as reopened")
			}
			return nil
		}},
		{"(m) a replace, the previous generation's cursor", &dialAnyCursorProves, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.answered(2)
			s2 := newSensorSide(t, nil) // the replace's address and key
			lr.target(3, s2.addr(), s2.pin)
			lr.enrol(true)
			lr.unreadableRestart()
			made, _ := lr.dials(4)
			return expect("(m) replace", made, 0)
		}},
		{"(m) a rekey at the same address, the earlier generation's cursor", &dialAnyCursorProves, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.answered(2)
			lr.target(3, s.addr(), "sha256:"+strings.Repeat("ab", 32)) // the rekey's key
			lr.enrol(true)
			lr.unreadableRestart()
			made, _ := lr.dials(4)
			return expect("(m) rekey", made, 0)
		}},
		{"(n) run 1, the file unreadable before the first resume", &dialAnyCursorProves, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.helloAccepted(enrolment(), hello02())
			lr.dials(1)
			lr.target(3, s.addr(), s.pin)
			lr.enrol(false)
			lr.unreadableRestart()
			made, limited := lr.dials(2)
			if a := lr.accepted(); a != 1 || limited != 2 {
				return fmt.Errorf("(n) run 1: %d SYNs at the sensor's end, %d refused by the limit; want 1 and 2", a, limited)
			}
			return expect("(n) run 1", made, 0)
		}},
		{"(n) run 1, the file lost before the renew is applied", &pairCreateIgnored, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.helloAccepted(enrolment(), hello02())
			lr.dials(1)
			lr.unreadableRestart()
			lr.target(3, s.addr(), s.pin)
			lr.enrol(false)
			made, _ := lr.dials(2)
			return expect("(n) run 1, renew after the loss", made, 0)
		}},
		{"(n) run 2, the first resume saved", &resumeKeepsGen, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.helloAccepted(enrolment(), hello02())
			lr.dials(1)
			lr.target(3, s.addr(), s.pin)
			lr.enrol(false)
			en := enrolment()
			en.Generation = 3
			h := resume(1, 20)
			h.Generation = "3"
			lr.helloAccepted(en, h) // row 5b
			lr.unreadableRestart()
			more, _ := lr.dials(4)
			return expect("(n) run 2", more, 4)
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
		{"(o) deleted", &dialUnlistedFresh, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.dials(2)
			if err := os.Remove(lr.path); err != nil {
				t.Fatal(err)
			}
			lr.restartNode()
			more, _ := lr.dials(3)
			return expect("(o) deleted", more, 0)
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
		{"(p) the database lost, the start's write failing", &firstCursorBeforeFile, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.dials(1)
			old, err := os.ReadFile(lr.path)
			if err != nil {
				t.Fatal(err)
			}
			lr.dials(1)
			lr.rig.s = openNet(t, 64<<20)
			lr.cs = &cursorStore{s: lr.rig.s}
			runFileFault = func() error { return errors.New("test: the disk is full") }
			defer func() { runFileFault = nil }()
			lr.restartNode()
			made, limited := lr.dials(1)
			runFileFault = nil
			if made != 0 || limited != 1 {
				return fmt.Errorf("(p) write failing: %d dials made, %d refused by the limit, want 0 and 1", made, limited)
			}
			if err := os.WriteFile(lr.path, old, 0o600); err != nil {
				t.Fatal(err)
			}
			lr.restartNode()
			more, _ := lr.dials(3)
			return expect("(p) write failing, then the copy put back", more, 0)
		}},
		{"(p) the database lost, the start's write failing, the file as left", &firstCursorWriteErrIgnored, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.dials(2)
			lr.rig.s = openNet(t, 64<<20)
			lr.cs = &cursorStore{s: lr.rig.s}
			runFileFault = func() error { return errors.New("test: the disk is full") }
			defer func() { runFileFault = nil }()
			lr.restartNode()
			made, _ := lr.dials(1)
			runFileFault = nil
			lr.restartNode() // the file as the failing writes left it, no copy put back
			more, _ := lr.dials(3)
			return expect("(p) write failing, then the file as left", made+more, 0)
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
// close_notify's own 5 s write deadline. Its second leg (D6's N5 on #830):
// the close of the connection Serve is handed, which Serve makes itself,
// as the node's closeLive and ServeConn's defer do, is bounded the same.
// Control: Serve handed the TLS connection itself (dialServeBare).
func TestDialCloseBounded(t *testing.T) {
	var cur atomic.Pointer[stuckConn]
	rawConnSeam = func(c net.Conn) net.Conn {
		s := &stuckConn{Conn: c, closed: make(chan struct{})}
		cur.Store(s)
		return s
	}
	defer func() { rawConnSeam = nil }()
	// run times the dial's own deferred close, or, with inServe, the close
	// Serve makes of the connection it is handed.
	run := func(inServe bool) (time.Duration, error) {
		s := newSensorSide(t, nil)
		filled := make(chan time.Time, 1)
		closed := make(chan time.Duration, 1)
		d, _ := dialFor(t, s, nil, func(c *DialConfig) {
			c.Serve = func(_ context.Context, _ Peer, conn io.ReadWriter) error {
				cur.Load().stuck.Store(true)
				from := time.Now()
				filled <- from
				if inServe {
					_ = conn.(io.Closer).Close()
					closed <- time.Since(from)
				}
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
		if inServe {
			select {
			case took := <-closed:
				<-done
				return took, nil
			case <-time.After(time.Minute):
				return 0, errors.New("Serve's close did not return")
			}
		}
		select {
		case <-done:
			return time.Since(from), nil
		case <-time.After(time.Minute):
			return 0, errors.New("the dial did not return")
		}
	}
	const margin = 2 * time.Second
	for _, leg := range []struct {
		name    string
		inServe bool
		control *bool
	}{{"the dial's close", false, &dialCloseUnbounded}, {"Serve's close", true, &dialServeBare}} {
		t.Run(leg.name, func(t *testing.T) {
			took, err := run(leg.inServe)
			if err != nil {
				t.Fatal(err)
			}
			if took > CloseBound+margin {
				t.Fatalf("the close took %s, past %s", took, CloseBound+margin)
			}
			t.Logf("the close took %s", took)
			*leg.control = true
			defer func() { *leg.control = false }()
			took, err = run(leg.inServe)
			if err != nil {
				t.Fatal(err)
			}
			if took <= CloseBound+margin {
				t.Fatalf("the control's close took %s, within %s: the leg does not reach close_notify's wait", took, CloseBound+margin)
			}
			t.Logf("the control's close took %s", took)
		})
	}
}

// TestFirstCursorNewRunOwesNothing (D6's N6 on #830): a new run's hello
// over a first cursor (RunFile.SaveFirstCursor) is accepted, and nothing is
// owed for the first cursor's run: no gap alarm, no owed event, no
// health event and no state in sensorrun.json names noRun. Control: the
// first cursor read as a run replaced (firstCursorOwes).
func TestFirstCursorNewRunOwesNothing(t *testing.T) {
	run := func() error {
		s := newSensorSide(t, nil)
		lr := newLimitRig(t, s)
		lr.enrol(true)
		p := lr.dial(enrolment())
		p.send(hello02())
		p.ack(0)
		if c := cursorNow(t, lr.cs); c.RunID != testRun {
			return fmt.Errorf("the hello's cursor %+v", c)
		}
		lr.al.mu.Lock()
		al := strings.Join(lr.al.list, "\n")
		lr.al.mu.Unlock()
		if strings.Contains(al, noRun) {
			return fmt.Errorf("an alarm names the first cursor's run: %s", al)
		}
		lr.mu.Lock()
		owed := 0
		for _, w := range lr.owed {
			if w.RunID == noRun {
				owed++
			}
		}
		lr.mu.Unlock()
		if owed != 0 {
			return fmt.Errorf("%d owed events written for the first cursor's run", owed)
		}
		lr.sink.mu.Lock()
		ev := fmt.Sprint(lr.sink.events)
		lr.sink.mu.Unlock()
		if strings.Contains(ev, noRun) {
			return fmt.Errorf("a health event names the first cursor's run: %.300s", ev)
		}
		if b, err := os.ReadFile(lr.path); err != nil || strings.Contains(string(b), noRun) {
			return fmt.Errorf("sensorrun.json names the first cursor's run (%v)", err)
		}
		return nil
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	firstCursorOwes = true
	defer func() { firstCursorOwes = false }()
	if err := run(); err == nil {
		t.Fatal("the control passed")
	} else {
		t.Logf("the control fails as it should: %v", err)
	}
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
