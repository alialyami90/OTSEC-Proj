package sensorlink

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"otsec.local/otsec/contracts/asset"
	"otsec.local/otsec/contracts/netobs"
)

// P4-4-DE PR 6c-1 (D1's ruling 7264115762 on #809): SL-T23 (p), (q) and
// (r)'s legs that the run file decides, and H-9's link half, in process on
// limitRig (dialcount_test.go). Desk only: no sensor and no device.

// control is one control of a leg: the seams it sets together, and what
// it is.
type control struct {
	name  string
	seams []*bool
}

// withControls runs run, which must pass, then each control in turn, under
// which it must fail.
func withControls(t *testing.T, run func(t *testing.T) error, controls ...control) {
	t.Helper()
	if err := run(t); err != nil {
		t.Fatal(err)
	}
	for _, c := range controls {
		for _, s := range c.seams {
			*s = true
		}
		err := run(t)
		for _, s := range c.seams {
			*s = false
		}
		if err == nil {
			t.Fatalf("the control %s passed", c.name)
		}
		t.Logf("the control %s fails as it should: %v", c.name, err)
	}
}

// loseDatabase deletes the sensor's database: the next start finds a new
// one with no cursor.
func (lr *limitRig) loseDatabase() {
	lr.rig.s = openNet(lr.t, 64<<20)
	lr.cs = &cursorStore{s: lr.rig.s}
}

// fileNow reads sensorrun.json as it is on disk.
func (lr *limitRig) fileNow() []byte {
	lr.t.Helper()
	b, err := os.ReadFile(lr.path)
	if err != nil {
		lr.t.Fatal(err)
	}
	return b
}

func (lr *limitRig) putFile(b []byte) {
	lr.t.Helper()
	if err := os.WriteFile(lr.path, b, 0o600); err != nil {
		lr.t.Fatal(err)
	}
}

// TestDialLimitLostDatabase is SL-T23 (p)'s second and third cases (D6's
// B2 on #641; section 1.1): after two dials to a pair that has never
// answered, the node stopped and the sensor database deleted, with
// sensorrun.json replaced by its copy from before the second dial, and
// with it deleted too: no SYN at the next start. The first case, the file
// kept, is TestDialLimit's (p). Controls: a node that reads a missing
// database as a new node's and takes the file as it finds it
// (lostDBTrusted), which dials twice more in the second case; and, in the
// third, the same node reading the empty file as a new node's, whose pair
// has three dials left (lostDBTrusted with dialUnlistedFresh), which dials
// three times.
func TestDialLimitLostDatabase(t *testing.T) {
	t.Run("the copy from before the second dial", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.dials(1)
			old := lr.fileNow()
			lr.dials(1)
			lr.loseDatabase()
			lr.putFile(old)
			lr.restartNode()
			more, _ := lr.dials(3)
			if a := lr.accepted(); a != 2+more {
				return fmt.Errorf("(p) copy: %d SYNs at the sensor's end for %d dials", a, 2+more)
			}
			return expect("(p) copy", more, 0)
		}, control{"lostDBTrusted", []*bool{&lostDBTrusted}})
	})
	t.Run("the file deleted too", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.dials(2)
			lr.loseDatabase()
			if err := os.Remove(lr.path); err != nil {
				t.Fatal(err)
			}
			lr.restartNode()
			more, _ := lr.dials(3)
			return expect("(p) deleted", more, 0)
		}, control{"lostDBTrusted and dialUnlistedFresh", []*bool{&lostDBTrusted, &dialUnlistedFresh}})
	})
}

// TestDialLimitSpentAcrossRestarts is SL-T23 (q) (D3's rule 2; section
// 1.1, "Spent holds across any number of restarts"): after (p)'s first
// case, the node restarted twice with the run file replaced before each
// start by its copy from before the second dial, then a run in which the
// node is killed between the database's re-creation and its first commit
// (a database with no cursor, the copy put back): no SYN at any start,
// until a re-arm, which gives three. Controls: a node that marks nothing
// before it creates the database again (lostDBTrusted), which dials after
// a start; and a node that trusts the file while the database holds no
// write number (noCursorTrusted), which dials after the kill.
func TestDialLimitSpentAcrossRestarts(t *testing.T) {
	withControls(t, func(t *testing.T) error {
		s := newSensorSide(t, nil)
		lr := newLimitRig(t, s)
		lr.enrol(true)
		lr.dials(1)
		old := lr.fileNow()
		lr.dials(1)
		lr.loseDatabase()
		lr.restartNode() // (p)'s first case: the file kept
		total, _ := lr.dials(2)
		for i := range 2 {
			lr.putFile(old)
			lr.restartNode()
			n, _ := lr.dials(2)
			if n > 0 {
				return fmt.Errorf("(q): start %d: %d dials made, want 0", i+2, n)
			}
			total += n
		}
		// The kill between the re-creation and the first commit: a new
		// database with no cursor, and the copy put back.
		lr.loseDatabase()
		lr.putFile(old)
		lr.restartNode()
		n, _ := lr.dials(2)
		if err := expect("(q) after the kill", total+n, 0); err != nil {
			return err
		}
		if err := lr.file.RearmGrant(bg, testSensor, s.addr(), s.pin); err != nil {
			t.Fatal(err)
		}
		armed, _ := lr.dials(4)
		return expect("(q) after a re-arm", armed, 3)
	}, control{"lostDBTrusted", []*bool{&lostDBTrusted}}, control{"noCursorTrusted", []*bool{&noCursorTrusted}})
}

// enrolAtDial is TestRunFileFirstWriteKill's first control: a node that
// creates the database only at the first dial, so enrolment step 3 commits
// no first cursor.
var enrolAtDial bool

// TestRunFileFirstWriteKill is SL-T23 (r) (section 1.1, the write_no
// paragraph; D3's ruling (a) on #644), on a node with no run file and a
// new enrolment of a pair that has never answered:
//   - the node restarted before any dial: three dials, then none. Control:
//     a node that creates the database only at the first dial (enrolAtDial),
//     which reads it as absent at the restart and dials nothing. The
//     node's own step 3 (platform/node's enrolStep3) is P4-4-DE PR 6c-2's;
//   - killed after the first dial's file write and before the cursor's
//     commit (both of the commit's saves made to fail): the file is one
//     above the cursor, the next start reads it as current and the count
//     as one, two more dials, then none. Control, D3's clause in SL-T23
//     (r) (7263548472 on #830): a node that reads a file above the
//     database's write number as behind (aboveReadsBehind), which holds the
//     pair spent after the kill and dials nothing;
//   - the enrolment's record made to fail after the database's creation
//     (no target), the node restarted: no dial; once it is applied again,
//     three. Control: a node that reads the database the failed enrolment
//     left as a lost one (firstCursorReadsLost), which dials nothing once
//     it is applied again. The other control of this case, a node that
//     takes a database's existence for a live enrolment, is the manager's
//     (P4-4-DE PR 6c-2).
func TestRunFileFirstWriteKill(t *testing.T) {
	t.Run("restarted before any dial", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			if enrolAtDial {
				if err := lr.file.RegisterPair(bg, testSensor, s.addr(), s.pin, true); err != nil {
					t.Fatal(err)
				}
			} else {
				lr.enrol(true)
			}
			lr.restartNode()
			made, _ := lr.dials(4)
			return expect("(r) restart", made, 3)
		}, control{"enrolAtDial", []*bool{&enrolAtDial}})
	})
	t.Run("killed between the file's write and the commit", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.cs.failNext(2) // the write's own save of the number, then the commit
			if made, _ := lr.dials(1); made != 0 {
				return fmt.Errorf("(r) kill: %d dials made with the commit failed", made)
			}
			cur := cursorNow(t, lr.cs)
			if fw := OpenRunFile(lr.path).doc.WriteNo; cur == nil || fw != cur.WriteNo+1 {
				return fmt.Errorf("(r) kill: the file's write_no %d, the cursor %+v; want the file one above", fw, cur)
			}
			lr.restartNode()
			more, _ := lr.dials(3)
			if n, _, _ := lr.file.Dials(s.addr(), s.pin); n != 3 {
				return fmt.Errorf("(r) kill: %d dials counted, want 3", n)
			}
			return expect("(r) kill", more, 2)
		}, control{"aboveReadsBehind", []*bool{&aboveReadsBehind}})
	})
	t.Run("the enrolment's record failed", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.tgt.Store(nil) // the record failed: not live, nothing to dial
			lr.restartNode()
			if made, _ := lr.dials(2); made != 0 {
				return fmt.Errorf("(r) record failed: %d dials made while not live", made)
			}
			lr.target(2, s.addr(), s.pin) // applied again
			lr.enrol(true)
			made, _ := lr.dials(4)
			return expect("(r) applied again", made, 3)
		}, control{"firstCursorReadsLost", []*bool{&firstCursorReadsLost}})
	})
}

// agentRun is the test sensor's buffer for TestLostDatabaseHello: the one
// run it holds, and its answer to the node's node-hello under generation
// gen (CH-6): a resume of that run when taken names it, its true hello as a
// new run otherwise. Both declare 10 records the node never took and 2
// dropped, with one lost span.
type agentRun struct {
	counter uint64
	runID   string
	skipped string // prior.runs_skipped for its true hello
}

func (a agentRun) hello(nh *netobs.NodeHello, gen string) *netobs.SensorHello {
	h := hello02()
	h.Generation, h.RunCounter, h.RunID = gen, itoa(int(a.counter)), a.runID
	h.FirstSeq, h.NewestSeq, h.DropsChannel = "11", "20", "2"
	h.Lost = []netobs.Span{lspan("09:00:00", "09:01:00")}
	h.Prior.RunsSkipped = a.skipped
	if nh.Taken != nil && nh.Taken.RunID == a.runID {
		h.Prior = nil // a resume
	}
	return h
}

// outcome sends h on a new connection under en and returns "" once the
// hello's ack of seq 10 arrives, or the node's close reason.
func (lr *limitRig) outcome(en Enrolment, h *netobs.SensorHello) string {
	lr.t.Helper()
	p := lr.rig.dial(en)
	p.send(h)
	deadline := time.After(waitBound(lr.t))
	for {
		select {
		case a, ok := <-p.acks:
			if !ok {
				return p.closed()
			}
			if num(a.Seq) == 10 {
				p.end()
				return ""
			}
		case r := <-p.done:
			return "closed " + r
		case <-deadline:
			lr.t.Fatal("no ack and no close")
		}
	}
}

// lostHelloChecks is what every case of TestLostDatabaseHello shows: the
// hello's span opened one lost gap, and sensor-gap-undeclared was raised
// once (SL-T24 (f)).
func (lr *limitRig) lostHelloChecks(what string) error {
	if cs := lr.l.ConnStats(); cs.LostGaps != 1 {
		return fmt.Errorf("%s: %d lost gaps, want 1", what, cs.LostGaps)
	}
	if n := lr.al.count(AlarmGapUndeclared); n != 1 {
		return fmt.Errorf("%s: sensor-gap-undeclared raised %d times, want 1: %v", what, n, lr.al.list)
	}
	return nil
}

// lostPrior is the status line of section 1.4 for a position taken from
// the run file: a prior owed in the lost position may be lost.
const lostPrior = "a prior owed in the lost position"

// namesLost checks that status names run 5 as the position taken from the
// run file, and that a prior owed in it may be lost (section 1.4).
func (lr *limitRig) namesLost(what string) error {
	st := lr.h.Status()
	if st.PositionFromRunFile != testRun {
		return fmt.Errorf("%s: status names the position from the run file as %q, want %s", what, st.PositionFromRunFile, testRun)
	}
	if !slices.Contains(st.PossiblyLost, lostPrior) {
		return fmt.Errorf("%s: possibly lost %v, want %q", what, st.PossiblyLost, lostPrior)
	}
	return nil
}

// namesNothing checks that status names no position taken from the run
// file and no lost prior.
func (lr *limitRig) namesNothing(what string) error {
	if st := lr.h.Status(); st.PositionFromRunFile != "" || slices.Contains(st.PossiblyLost, lostPrior) {
		return fmt.Errorf("%s: status names %q from the run file, possibly lost %v; want neither", what, st.PositionFromRunFile, st.PossiblyLost)
	}
	return nil
}

// olderRun is a run below the copy's run 5 that the agent offers as new.
var olderRun = agentRun{3, fmt.Sprintf("1c9e4c6d-1a2f-4e3b-8c7d-%012x", 3), "0"}

// refusesOlder checks that node-hello under en names the copy's run 5 at
// seq 0, and that run 3, offered as new, closes as run-regressed: a lost
// database brings back no older run as new (SL-31).
func (lr *limitRig) refusesOlder(what string, en Enrolment) error {
	lr.t.Helper()
	nh, err := lr.l.NodeHello(bg, en)
	if err != nil {
		lr.t.Fatal(err)
	}
	var errs []error
	if nh.Taken == nil || nh.Taken.RunID != testRun || nh.Taken.Seq != "0" || nh.Taken.RunCounter != "5" {
		errs = append(errs, fmt.Errorf("%s: node-hello's taken %+v, want run 5 at seq 0", what, nh.Taken))
	}
	r := lr.outcome(en, olderRun.hello(nh, strconv.FormatUint(en.Generation, 10)))
	if r != netobs.CloseRunRegressed && r != "closed "+netobs.CloseRunRegressed {
		errs = append(errs, fmt.Errorf("%s: run 3 offered as new: %q (\"\" is accepted), want closed %s", what, r, netobs.CloseRunRegressed))
	}
	return errors.Join(errs...)
}

// otherSensor is a second sensor's link on lr's run file, over a database
// of its own whose cursor carries write number n.
func (lr *limitRig) otherSensor(n uint64) *Link {
	lr.t.Helper()
	s2 := openNet(lr.t, 64<<20)
	clk := &aclock{}
	quiet := func(string, string) {}
	h := NewHealth(HealthConfig{SensorID: secondSensor, Sink: lr.sink, Monotonic: clk.mono, Now: lr.now, Raise: quiet, File: lr.file})
	l, err := New(Config{NodeID: testNode, SensorID: secondSensor, EvidenceClass: asset.Simulated, OutageHours: 1,
		ObservationQuota: 64 << 20, Stream: obsStream},
		Options{Assets: testAssets(), Store: s2, Monotonic: clk.mono, Received: received, Cursor: &cursorStore{s: s2},
			Pins: newPins(), Now: lr.now, Raise: quiet, Health: h, Timeouts: ConnTimeouts{Hello: 10 * time.Second, Idle: rigIdle}})
	if err != nil {
		lr.t.Fatal(err)
	}
	if err := l.saveStart(bg, &Cursor{Generation: 2, RunCounter: 1, RunID: testRun2, WriteNo: n}); err != nil {
		lr.t.Fatal(err)
	}
	return l
}

// TestLostDatabaseHello is H-9, the lost-database hello (C13 0.2 §15;
// section 1.4, "A sensor database lost where a position existed"; SL-31;
// SL-T24 (f)), its link half. The run file keeps the run's second copy,
// written at each new run accepted. Each case loses the sensor's database:
//   - with a current run file holding the copy of run 5 under generation
//     2: no dial until a re-arm, status names the position as taken from
//     the run file, node-hello names the copy at seq 0, and the agent's
//     resume of run 5 is accepted. Controls: a node that reads the counts
//     from the unchecked file (lostDBTrusted), which dials without a
//     re-arm; a node that keeps the copy and names it in no taken
//     (copyNoTaken), under which the agent offers run 5 as new and the
//     node closes the hello as hello; and a status that does not say a
//     prior owed in the lost position may be lost (copyNoLostPrior);
//   - with the copy at exactly the generation the position began at, a new
//     enrolment's own run, the enrolment handed before the start: status
//     names the copy and its lost prior, node-hello names the copy, and
//     an older run 3 offered as new closes as run-regressed. Controls: a
//     copy at that generation read as none (copyAtBeganNone; D3's N1 and
//     D6's N2 on #831); status naming it only above Began
//     (copyStatusAboveOnly; D6's N11, M16);
//   - restarted once more after the refused dial committed the first
//     cursor, before the re-arm, and on a node of two sensors whose run
//     file is behind the other sensor's database: in each, status still
//     names the position and its lost prior, node-hello names the copy,
//     and run 3 offered as new closes as run-regressed. Control, for both:
//     #831's rule at 192cb15c, the copy taken only at a start that found
//     no cursor and read the sensor as not comparable (copyStartOnly; D3's
//     and D6's B1 on #831);
//   - with the database unreadable: the position unread, and status names
//     nothing from the run file. Control: copyStartOnly, under which it
//     does (D6's N1 on #831);
//   - with the start's read of the new database failed, then a read that
//     finds no position (the manager's PositionRead): status names the
//     copy and its lost prior at that read, before any dial, and after a
//     re-arm node-hello names it and run 3 closes as run-regressed; four
//     more reads name the lost prior still once. Controls: status naming
//     the copy only at a start (copyNamedAtStartOnly; D3's N4 on #831);
//     the copy named again at each read (nameCopyUnguarded; D6's N2 on
//     #833);
//   - with the copy from generation 1 and the position begun at generation
//     2 by a rekey: no taken, and the agent's run 1 is accepted as a new
//     run. Control: a copy taken whatever its generation (copyAnyGen),
//     under which node-hello names the copy. C13 0.2 §15 says this control
//     closes run 1 as run-regressed; in this build it does not, because
//     netobs.JudgeHello itself reads a position below the generation the
//     position began at as none (SL-R6), so the agent's run 1 is still
//     accepted and the control fails on the taken alone;
//     With the enrolment handed before the start, status names nothing
//     from the run file either, at the start or at the manager's
//     PositionRead after it. Its second control: status naming the copy
//     whatever its generation (copyStatusAnyGen; D6's N8 on #831); its
//     third, PositionRead at generation 0 (positionReadAtZero; D6's N1 on
//     #833);
//   - an ordinary restart, the database kept: status names nothing from
//     the run file. Control: any database read without error taken as
//     holding no position (noPosAnyRead, D6's M14 and N9 on #831);
//   - with sensorrun.json deleted too: no dial, no taken, and the agent's
//     run 5 is accepted as a new run. H-9 names no control of its own for
//     this case.
//
// In each, the hello's span opens a lost gap, and sensor-gap-undeclared is
// raised once. The node half (the manager's re-arm, then the dial that
// sends this hello) is platform/node's TestLostDatabaseHelloDialled.
func TestLostDatabaseHello(t *testing.T) {
	t.Run("a current run file", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.helloAccepted(enrolment(), hello02()) // run 5, new, under generation 2
			if e := OpenRunFile(lr.path).doc.Sensors[testSensor]; e == nil || e.Run == nil || *e.Run != (runCopy{2, 5, testRun}) {
				return fmt.Errorf("the run file's copy after run 5: %+v", e)
			}
			lr.loseDatabase()
			lr.restartNode()
			if err := lr.namesLost("current"); err != nil {
				return err
			}
			if made, _ := lr.dials(2); made != 0 {
				return fmt.Errorf("%d dials made before a re-arm", made)
			}
			if err := lr.file.RearmGrant(bg, testSensor, s.addr(), s.pin); err != nil {
				t.Fatal(err)
			}
			if made, _ := lr.dials(1); made != 1 {
				return fmt.Errorf("%d dials made after the re-arm, want 1", made)
			}
			nh, err := lr.l.NodeHello(bg, enrolment())
			if err != nil {
				t.Fatal(err)
			}
			if r := lr.outcome(enrolment(), agentRun{5, testRun, "4"}.hello(nh, "2")); r != "" {
				return fmt.Errorf("the agent's hello: %s, want accepted", r)
			}
			if nh.Taken == nil || nh.Taken.RunID != testRun || nh.Taken.Seq != "0" || nh.Taken.RunCounter != "5" {
				return fmt.Errorf("node-hello's taken %+v, want run 5 at seq 0", nh.Taken)
			}
			if c := cursorNow(t, lr.cs); c.RunCounter != 5 || c.RunID != testRun || c.Generation != 2 || c.Taken != 10 {
				return fmt.Errorf("the cursor after the resume: %+v", c)
			}
			return lr.lostHelloChecks("current")
		}, control{"lostDBTrusted", []*bool{&lostDBTrusted}}, control{"copyNoTaken", []*bool{&copyNoTaken}},
			control{"copyNoLostPrior", []*bool{&copyNoLostPrior}})
	})
	t.Run("the copy at the generation the position began at", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			en := enrolment()
			en.Began = 2 // a new enrolment's own run
			lr.helloAccepted(en, hello02())
			lr.loseDatabase()
			// The node's start, with the enrolment handed before it.
			lr.openFile()
			lr.restart()
			lr.l.SetEnrolment(en)
			lr.start()
			return errors.Join(lr.namesLost("at began"), lr.refusesOlder("at began", en))
		}, control{"copyAtBeganNone", []*bool{&copyAtBeganNone}}, control{"copyStatusAboveOnly", []*bool{&copyStatusAboveOnly}})
	})
	t.Run("restarted before the re-arm, its first cursor committed", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.helloAccepted(enrolment(), hello02())
			lr.loseDatabase()
			lr.restartNode()
			if made, _ := lr.dials(1); made != 0 {
				return fmt.Errorf("restarted: %d dials made before a re-arm", made)
			}
			if c := cursorNow(t, lr.cs); c == nil || !firstCursor(c) {
				return fmt.Errorf("restarted: the database after the refused dial holds %+v, want its first cursor", c)
			}
			lr.restartNode()
			if made, _ := lr.dials(1); made != 0 {
				return fmt.Errorf("restarted: %d dials made after the second start, before a re-arm", made)
			}
			return errors.Join(lr.namesLost("restarted"), lr.refusesOlder("restarted", enrolment()))
		}, control{"copyStartOnly", []*bool{&copyStartOnly}})
	})
	t.Run("the file behind another sensor's database", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.helloAccepted(enrolment(), hello02())
			fw := OpenRunFile(lr.path).doc.WriteNo
			lr.loseDatabase()
			lr.openFile()
			lr.restart()
			if err := lr.file.Start(bg, lr.l, lr.otherSensor(fw+3)); err != nil {
				t.Logf("the run file's start: %v", err)
			}
			if got := lr.h.Status().RunFile; got != "behind" {
				return fmt.Errorf("behind: the run file reads %q for the first sensor, want behind", got)
			}
			return errors.Join(lr.namesLost("behind"), lr.refusesOlder("behind", enrolment()))
		}, control{"copyStartOnly", []*bool{&copyStartOnly}})
	})
	t.Run("the database unreadable", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.helloAccepted(enrolment(), hello02())
			if err := lr.cs.SaveSourceCursor(bg, []byte("not a cursor")); err != nil {
				t.Fatal(err)
			}
			lr.restartNode()
			if err := lr.l.PositionRead(bg); err == nil {
				t.Fatal("unreadable: the position read, want the cursor's form refused")
			}
			if st := lr.h.Status(); st.PositionFromRunFile != "" || slices.Contains(st.PossiblyLost, lostPrior) {
				return fmt.Errorf("unreadable: status names %q from the run file, possibly lost %v; want neither, the position unread", st.PositionFromRunFile, st.PossiblyLost)
			}
			return nil
		}, control{"copyStartOnly", []*bool{&copyStartOnly}})
	})
	t.Run("the start's read failed, then a read finds no position", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.helloAccepted(enrolment(), hello02())
			lr.loseDatabase()
			lr.cs.failRead = 1 // the start's read of the new database fails
			lr.restartNode()
			if err := lr.namesNothing("at the start"); err != nil {
				t.Fatal(err) // the start read nothing: N1's rule
			}
			if err := lr.l.PositionRead(bg); err != nil {
				t.Fatalf("the later read: %v", err)
			}
			if err := lr.namesLost("the later read, before any dial"); err != nil {
				return err
			}
			for range 4 { // the manager reads the position at each step
				if err := lr.l.PositionRead(bg); err != nil {
					t.Fatalf("a later read: %v", err)
				}
			}
			if pl := lr.h.Status().PossiblyLost; len(slices.DeleteFunc(slices.Clone(pl), func(s string) bool { return s != lostPrior })) != 1 {
				return fmt.Errorf("after five reads: possibly lost %v, want %q once", pl, lostPrior)
			}
			if err := lr.file.RearmGrant(bg, testSensor, s.addr(), s.pin); err != nil {
				t.Fatal(err)
			}
			if made, _ := lr.dials(1); made != 1 {
				return fmt.Errorf("%d dials made after the re-arm, want 1", made)
			}
			return errors.Join(lr.namesLost("after the dial"), lr.refusesOlder("after the dial", enrolment()))
		}, control{"copyNamedAtStartOnly", []*bool{&copyNamedAtStartOnly}}, control{"nameCopyUnguarded", []*bool{&nameCopyUnguarded}})
	})
	t.Run("the copy below the generation the position began at", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.target(1, s.addr(), s.pin)
			lr.enrol(true)
			en1 := enrolment()
			en1.Generation = 1
			h := hello02()
			h.Generation = "1"
			lr.helloAccepted(en1, h) // run 5 under generation 1
			lr.target(2, s.addr(), "sha256:"+strings.Repeat("ef", 32))
			lr.enrol(true) // the rekey: the position begins at generation 2
			en2 := enrolment()
			en2.Began = 2
			lr.loseDatabase()
			// The node's start, with the enrolment handed before it.
			lr.openFile()
			lr.restart()
			lr.l.SetEnrolment(en2)
			lr.start()
			if err := lr.namesNothing("rekey"); err != nil {
				return err
			}
			if err := lr.l.PositionRead(bg); err != nil { // the manager's first step
				t.Fatal(err)
			}
			if err := lr.namesNothing("rekey, the manager's read"); err != nil {
				return err
			}
			nh, err := lr.l.NodeHello(bg, en2)
			if err != nil {
				t.Fatal(err)
			}
			if r := lr.outcome(en2, agentRun{1, testRun2, "0"}.hello(nh, "2")); r != "" {
				return fmt.Errorf("the agent's run 1: %s, want accepted as a new run", r)
			}
			if nh.Taken != nil {
				return fmt.Errorf("node-hello's taken %+v under a rekey, want none", nh.Taken)
			}
			return lr.lostHelloChecks("rekey")
		}, control{"copyAnyGen", []*bool{&copyAnyGen}}, control{"copyStatusAnyGen", []*bool{&copyStatusAnyGen}},
			control{"positionReadAtZero", []*bool{&positionReadAtZero}})
	})
	t.Run("an ordinary restart, the database kept", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.helloAccepted(enrolment(), hello02())
			lr.restartNode()
			return lr.namesNothing("ordinary restart")
		}, control{"noPosAnyRead", []*bool{&noPosAnyRead}})
	})
	t.Run("sensorrun.json deleted too", func(t *testing.T) {
		s := newSensorSide(t, nil)
		lr := newLimitRig(t, s)
		lr.enrol(true)
		lr.helloAccepted(enrolment(), hello02())
		lr.loseDatabase()
		if err := os.Remove(lr.path); err != nil {
			t.Fatal(err)
		}
		lr.restartNode()
		if made, limited := lr.dials(1); made != 0 || limited != 1 {
			t.Fatalf("%d dials made, %d refused by the limit; want 0 and 1", made, limited)
		}
		nh, err := lr.l.NodeHello(bg, enrolment())
		if err != nil {
			t.Fatal(err)
		}
		if nh.Taken != nil {
			t.Fatalf("node-hello's taken %+v with the run file deleted, want none", nh.Taken)
		}
		if r := lr.outcome(enrolment(), agentRun{5, testRun, "4"}.hello(nh, "2")); r != "" {
			t.Fatalf("the agent's run 5: %s, want accepted as a new run", r)
		}
		if err := lr.lostHelloChecks("deleted"); err != nil {
			t.Fatal(err)
		}
	})
}

// TestRunCopyWrites is SL-31's two rules for when the run's copy is
// written (section 1.4, "A second copy of the run"; D6's N3 and N4 on
// #831):
//   - never at a resume: run 5 accepted under generation 2, then a renew's
//     first resume of it under generation 3 (row 5b's save): the file's
//     copy stays run 5 under generation 2. Control: a copy written at every
//     hello accepted (copyAtResume);
//   - after the cursor's save: run 6 offered as new with the cursor's saves
//     made to fail closes as position-not-saved, and the copy stays run 5.
//     Control: a copy written before the save (copyBeforeSave), which
//     leaves in the file run 6, a run the node never accepted, above the
//     cursor's run 5.
func TestRunCopyWrites(t *testing.T) {
	copyIs := func(lr *limitRig, what string) error {
		e := OpenRunFile(lr.path).doc.Sensors[testSensor]
		if e == nil || e.Run == nil || *e.Run != (runCopy{2, 5, testRun}) {
			var got *runCopy
			if e != nil {
				got = e.Run
			}
			return fmt.Errorf("%s: the run file's copy %+v, want run 5 under generation 2", what, got)
		}
		return nil
	}
	t.Run("never at a resume", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.helloAccepted(enrolment(), hello02())
			lr.target(3, s.addr(), s.pin)
			lr.enrol(false)
			en := enrolment()
			en.Generation = 3
			h := resume(1, 20)
			h.Generation = "3"
			lr.helloAccepted(en, h) // row 5b
			if c := cursorNow(t, lr.cs); c.Generation != 3 || c.RunCounter != 5 {
				t.Fatalf("the cursor after the renew's resume: %+v, want run 5 under generation 3", c)
			}
			return copyIs(lr, "resume")
		}, control{"copyAtResume", []*bool{&copyAtResume}})
	})
	t.Run("after the cursor's save", func(t *testing.T) {
		withControls(t, func(t *testing.T) error {
			s := newSensorSide(t, nil)
			lr := newLimitRig(t, s)
			lr.enrol(true)
			lr.helloAccepted(enrolment(), hello02())
			lr.cs.failNext(1 << 10)
			p := lr.rig.dial(enrolment())
			p.send(run6())
			why := p.closed()
			lr.cs.failNext(0)
			if why != netobs.ClosePositionNotSaved {
				t.Fatalf("run 6 with the saves failing: closed %q, want %q", why, netobs.ClosePositionNotSaved)
			}
			if c := cursorNow(t, lr.cs); c.RunCounter != 5 {
				t.Fatalf("the cursor after the failed save: %+v, want run 5", c)
			}
			return copyIs(lr, "failed save")
		}, control{"copyBeforeSave", []*bool{&copyBeforeSave}})
	})
}

// TestRearmGrantWriteFails (D6's B4 on #833; section 1.1, "The re-arm"):
// a re-arm whose record is written and whose RearmGrant write fails. The
// grant stays in memory (the pair's count is 0); no dial is made while the
// file's writes fail, since BeforeDial writes the grant with the dial's
// count first; once a write succeeds, three dials follow and no more; and
// the stream names the grant once, a grant that was made. Control: a
// RearmGrant that puts the old count back when its write fails, as
// RearmSpend does (rearmGrantRollback; D6's M-R2), under which the stream
// names a grant that gives no dial.
func TestRearmGrantWriteFails(t *testing.T) {
	const hash = "7a1c2b3d"
	withControls(t, func(t *testing.T) error {
		s := newSensorSide(t, nil)
		lr := newLimitRig(t, s)
		lr.enrol(true)
		if made, _ := lr.dials(4); made != DialsBeforeAnswer {
			return fmt.Errorf("setup: %d dials, want %d", made, DialsBeforeAnswer)
		}
		if err := lr.file.RearmSpend(bg, hash, time.Now().UTC()); err != nil {
			return fmt.Errorf("the spend: %v", err)
		}
		if err := lr.h.Record(bg, EventRedialGranted, hash, map[string]string{"request_sha256": hash, "claimed_by": "test-admin"}); err != nil {
			return fmt.Errorf("the record: %v", err)
		}
		runFileFault = func() error { return errors.New("test: the disk is full") }
		defer func() { runFileFault = nil }()
		if err := lr.file.RearmGrant(bg, testSensor, s.addr(), s.pin); err == nil {
			return errors.New("RearmGrant's write did not fail")
		}
		var errs []error // each check's failure, so a control's log names them all
		if n, listed, _ := lr.file.Dials(s.addr(), s.pin); n != 0 || !listed {
			errs = append(errs, fmt.Errorf("after the failed write the pair's count is %d (listed %v), want the grant in memory, 0", n, listed))
		}
		if made, _ := lr.dials(2); made != 0 {
			errs = append(errs, fmt.Errorf("%d dials while the file's writes fail, want 0", made))
		}
		runFileFault = nil
		made, _ := lr.dials(4)
		granted := 0
		for _, d := range lr.sink.of(EventRedialGranted) {
			if d["request_sha256"] == hash {
				granted++
			}
		}
		if granted != 1 || made != DialsBeforeAnswer {
			errs = append(errs, fmt.Errorf("the stream names %d grants, and the grant gave %d dials, want 1 and %d", granted, made, DialsBeforeAnswer))
		}
		return errors.Join(errs...)
	}, control{"rearmGrantRollback", []*bool{&rearmGrantRollback}})
}
