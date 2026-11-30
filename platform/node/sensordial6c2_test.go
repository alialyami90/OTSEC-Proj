package node

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/platform/sensorlink"
)

// P4-4-DE PR 6c-2 (D1's 7267038402 on #809): the node's legs of #830's
// "Not built" list that need the manager, each with its control. The dial
// stays unwired (F-027's gate): the test fills sdials and slinks, and its
// serve function stands in for the wiring's (PR 8): node-hello for the
// enrolment the manager holds, then Link.ServeConn. The sensor's end is a
// TLS listener on 127.0.0.2 with a key made in memory, which speaks C13
// 0.2's hello (agent). Desk only: no sensor and no device.

// agent is the sensor's end of each connection: it reads node-hello and
// sends run 5's hello, a resume of it when node-hello names it in taken,
// and a new run otherwise; with beats, that many heartbeats after the
// hello's ack; with closeAfter, it then closes, so the node redials;
// otherwise it holds the connection until the node closes it.
type agent struct {
	mu         sync.Mutex
	nhs        []*netobs.NodeHello
	acked      atomic.Int32
	beats      atomic.Int32
	closeAfter atomic.Bool
	// silent reads node-hello and sends nothing, as an agent that closes
	// before its hello does when it also closes (closeAfter).
	silent atomic.Bool
	// onHello, when set, runs once node-hello is read and before the hello
	// is sent.
	onHello atomic.Pointer[func()]
	// forkIf, when set and true for a connection's accept number, sends a
	// second source's hello in place of the agent's own: run 5 as new under
	// another run_id (CH-13 row 4; sensorfork_test.go).
	forkIf atomic.Pointer[func(n int32) bool]
}

func sendFrame(c io.Writer, v any) bool {
	bs, err := json.Marshal(v)
	return err == nil && netobs.WriteFrame(c, bs) == nil
}

func (a *agent) script(n int32, c *tls.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Minute))
	f, err := netobs.ReadFrame(c)
	if err != nil {
		return
	}
	m, err := netobs.DecodeFromNode(f)
	if err != nil || m.Hello == nil {
		return
	}
	nh := m.Hello
	a.mu.Lock()
	a.nhs = append(a.nhs, nh)
	a.mu.Unlock()
	if f := a.onHello.Swap(nil); f != nil {
		(*f)()
	}
	if a.silent.Load() {
		if a.closeAfter.Load() {
			return
		}
		_ = c.SetDeadline(time.Time{})
		_, _ = io.Copy(io.Discard, c)
		return
	}
	gen, _ := strconv.ParseUint(nh.Generation, 10, 64)
	first := uint64(1)
	h := handHello(gen, 5, handRun5, 1, 0, true)
	if nh.Taken != nil && nh.Taken.RunID == handRun5 {
		seq, _ := strconv.ParseUint(nh.Taken.Seq, 10, 64)
		first = seq + 1
		h = handHello(gen, 5, handRun5, first, seq, false)
	}
	if f := a.forkIf.Load(); f != nil && (*f)(n) {
		h = handHello(gen, 5, handRun6, 1, 0, true)
	}
	if !sendFrame(c, h) {
		return
	}
	f, err = netobs.ReadFrame(c)
	if m, derr := netobs.DecodeFromNode(f); err != nil || derr != nil || m.Ack == nil {
		return
	}
	a.acked.Add(1)
	for i := range int(a.beats.Load()) {
		sendFrame(c, handBeat(int(first)+i, uint64(100*(i+1))))
	}
	if a.closeAfter.Load() {
		return
	}
	_ = c.SetDeadline(time.Time{})
	_, _ = io.Copy(io.Discard, c)
}

// lastHello is the last node-hello the agent read.
func (a *agent) lastHello() *netobs.NodeHello {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.nhs) == 0 {
		return nil
	}
	return a.nhs[len(a.nhs)-1]
}

// within waits, within a bound, for cond.
func within(what string, cond func() bool) error {
	for deadline := time.Now().Add(20 * time.Second); !cond(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			return fmt.Errorf("%s: not within 20 s", what)
		}
	}
	return nil
}

// newAgentLink is a dial to an agent, its serve function the node's half
// of a hello.
func newAgentLink(t *testing.T, e *enrolNode) (*dialLink, *agent) {
	s := newDialEnd(t, false)
	a := &agent{}
	s.script = a.script
	d := newDialLink(t, e, s)
	d.serveHellos()
	return d, a
}

// serveHellos makes d's serve function the node's half of a C13 0.2
// connection, as the wiring's will be: node-hello for the enrolment the
// test handed (setEn, the manager's own after each decision), then
// Link.ServeConn, whose close reason it sends on d.closes. It is set again
// after each make.
func (d *dialLink) serveHellos() {
	d.t.Helper()
	if d.closes == nil {
		d.closes = make(chan string, 256)
	}
	d.hellos = true
	heldManager(d.e.r, func() {
		d.sd.serve = func(ctx context.Context, _ sensorlink.Peer, conn io.ReadWriter) error {
			en := d.en.Load()
			c, ok := conn.(sensorlink.Conn)
			if en == nil || !ok {
				return errors.New("test: no enrolment handed, or not a connection")
			}
			nh, err := d.l.NodeHello(ctx, *en)
			if err != nil {
				return err
			}
			if !sendFrame(c, nh) {
				return errors.New("test: node-hello not sent")
			}
			r := d.l.ServeConn(ctx, c, *en)
			select {
			case d.closes <- r:
			default:
			}
			return errors.New("test: served, closed " + r)
		}
	})
}

// handEn hands the serve function the manager's live enrolment.
func (d *dialLink) handEn() {
	en := d.e.enrolment(d.t)
	d.en.Store(&en)
}

// restartNode restarts the node over the same files, and makes the link,
// the run file and the dial again, as the node's start will.
func (d *dialLink) restartNode() {
	d.t.Helper()
	d.e.restart(d.t)
	d.make()
	if d.hellos {
		d.serveHellos()
	}
}

// decide applies an enrolment of the sensor's end's address under gen
// with pin, and hands the serve function the enrolment.
func (d *dialLink) decide(seq uint64, gen, pin string, reason authz.SensorEnrolReason) {
	d.t.Helper()
	dec := enrolDecision(seq, gen, pin, reason, d.e.pin)
	dec.Body.SensorAddress = d.s.addr().String()
	if p := d.e.decide(dec); p.state != partDone {
		d.t.Fatalf("the %s at generation %s: %+v", reason, gen, p)
	}
	d.handEn()
}

// setEntryPin is the configuration's entry edited to pin, as an
// administrator edits it at a rekey.
func (d *dialLink) setEntryPin(pin string) {
	d.entryPin = pin
	heldManager(d.e.r, func() { d.sd.pin = pin })
}

// quiet checks that the dialer makes three more attempts (back-off sleeps)
// with the sensor's end's accept count staying want.
func (d *dialLink) quiet(what string, want int32) error {
	from := d.sleeps.Load()
	for deadline := time.Now().Add(20 * time.Second); d.sleeps.Load() < from+3; time.Sleep(time.Millisecond) {
		if n := d.s.n.Load(); n > want {
			return fmt.Errorf("%s: the sensor's end saw %d SYNs, want %d", what, n, want)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s: the dialer made no attempt", what)
		}
	}
	if n := d.s.n.Load(); n != want {
		return fmt.Errorf("%s: the sensor's end saw %d SYNs, want %d", what, n, want)
	}
	return nil
}

// limitAt waits for the dial limit to stand with want SYNs, then checks
// that none follows.
func (d *dialLink) limitAt(what string, want int32) error {
	if err := within(what+": the limit", func() bool { return d.sd.limit.Load() || d.s.n.Load() > want }); err != nil {
		return fmt.Errorf("%w, at %d SYNs", err, d.s.n.Load())
	}
	return d.quiet(what, want)
}

// limitAlarm checks, after limitAt, that sensor-dial-limit stands, raised
// once on this start (the manager's alarm half: D6's N6 on #831). The
// dialer raises it in the attempt that found the limit, before that
// attempt's back-off sleep, which limitAt has waited past.
func (d *dialLink) limitAlarm(what string) error {
	sensorStep(d.t, d.e.r)
	if n := countAlarms(d.e.st, sensorlink.AlarmDialLimit); n != 1 {
		return fmt.Errorf("%s: %d %s alarms, want 1", what, n, sensorlink.AlarmDialLimit)
	}
	return nil
}

// stopAtSYN clears the dialer's target at the sensor's end's nth accept,
// before that dial's handshake fails, so the dialer makes no further dial
// until a step sets the target again.
func (d *dialLink) stopAtSYN(n int32) {
	d.s.onAccept = func() {
		if d.s.n.Load() == n {
			d.sd.target.Store(nil)
		}
	}
}

// unreadableRunFile makes sensorrun.json unreadable at the next start.
func (d *dialLink) unreadableRunFile() {
	d.t.Helper()
	if err := os.WriteFile(d.path, []byte("not a run file"), 0o600); err != nil {
		d.t.Fatal(err)
	}
}

// cursorAtGen is the cursor b with its generation set to gen: a cursor the
// node never saved, of generation gen and holding b's position (the
// emulation of the controls below that need one; section 1.4's text form,
// the generation its first field).
func cursorAtGen(t *testing.T, b []byte, gen uint64) []byte {
	t.Helper()
	f := strings.Split(string(b), " ")
	if len(f) < 3 || f[0] != "sp3" {
		t.Fatalf("the cursor %q is not section 1.4's form", b)
	}
	f[1] = strconv.FormatUint(gen, 10)
	return []byte(strings.Join(f, " "))
}

// TestEditedEntryClosesShutdown (M-9's last leg, C13 0.2 section 15;
// section 1.1, "When it dials"): a dialled connection whose hello was
// accepted, then the node restarted with an edited entry: the old
// connection closes as shutdown, and the restarted node does not dial.
// Control: a node that dials an entry that no longer equals the enrolment
// (dialEntryUnchecked).
func TestEditedEntryClosesShutdown(t *testing.T) {
	withControl(t, "dialEntryUnchecked", &dialEntryUnchecked, func() error {
		e := newEnrolNode(t, nil)
		d, a := newAgentLink(t, e)
		d.enrol()
		d.handEn()
		sensorStep(t, e.r)
		if err := within("the hello accepted", func() bool { return a.acked.Load() == 1 }); err != nil {
			t.Fatal(err)
		}
		e.r.Close()
		select {
		case r := <-d.closes:
			if r != netobs.CloseShutdown {
				return fmt.Errorf("the old connection closed %q, want %s", r, netobs.CloseShutdown)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("the old connection did not close")
		}
		other := netip.AddrPortFrom(d.s.addr().Addr(), d.s.addr().Port()+1)
		d.entry = &other
		e.start(t)
		d.make()
		d.serveHellos()
		sensorStep(t, e.r)
		var tgt *sensorlink.DialTarget
		heldManager(e.r, func() { tgt = d.sd.target.Load() })
		if tgt != nil {
			_ = within("a SYN", func() bool { return d.s.n.Load() > 1 })
			return fmt.Errorf("the edited entry: the target is set, and the sensor's end saw %d SYNs", d.s.n.Load())
		}
		return d.quiet("the edited entry", 1)
	})
}

// TestLinkKeyPinSeenAtHandshake (NK-4; section 1.9 item 11): the sensor
// enrolled under link key version 1, and the key then replaced across a
// restart (its file holding version 1 retired and version 2 active), so
// the stored enrolment's node_spki is the old pin. Status's link key pin
// is then the pin of the key the dial offered, as the sensor's end saw it
// in the handshake, and that is version 2's (option 1 of D6's N3 on #833;
// D6's N2 on #839). Controls: section 11.4's named control, a status whose
// pin comes from the file and not the key (linkPinFirstEntry, the first
// entry's), which differs from the handshake's once the key is replaced
// (D3's N5 and D6's N3 on #833, recorded by D1 in D4-137 item 4.2); a
// status whose pin is the stored enrolment's node_spki
// (linkPinFromEnrolment, D6's M16b on #839); and a dial with another key
// than the one loaded (dialOtherKey), whose pin status does not show.
func TestLinkKeyPinSeenAtHandshake(t *testing.T) {
	other := testLinkKey(t, "site-a-node1")
	withControlsNode(t, func() error {
		nc, dir := enrolConfig(t, nil)
		h := &linkKeyHistory{dir: t.TempDir(), nodeID: nc.NodeID}
		e := &enrolNode{nc: nc, dir: dir, key: h.next(t)}
		e.pin = e.key.Pin()
		old := e.pin
		e.start(t)
		defer func() { e.r.Close() }()
		s := newDialEnd(t, false)
		d := newDialLink(t, e, s)
		d.enrol()
		e.key = h.next(t)
		if e.key.Pin() == old {
			t.Fatal("the replaced key's pin is the old one's")
		}
		e.restart(t)
		s.seen.Store(nil)
		d.make()
		heldManager(e.r, func() { d.sd.ctlKey = other })
		sensorStep(t, e.r)
		if err := within("the handshake after the replace", func() bool { return s.seen.Load() != nil }); err != nil {
			t.Fatal(err)
		}
		sensorStep(t, e.r)
		seen, got := *s.seen.Load(), linkPin(e.st)
		if en := e.state().Sensors[sensorID]; en == nil || en.NodeSPKI != old {
			t.Fatalf("the stored enrolment %+v, want node_spki %s, the old key's", en, old)
		}
		if got == "" || got != seen {
			return fmt.Errorf("status shows the link key pin %q; the handshake offered %q", got, seen)
		}
		return nil
	}, map[string]*bool{"linkPinFirstEntry": &linkPinFirstEntry, "linkPinFromEnrolment": &linkPinFromEnrolment, "dialOtherKey": &dialOtherKey})
}

// TestDialLimitEntryRemoved (SL-T23 (j); SL-30, "the count is the pair's"):
// after two dials to a pair that never answers, the entry removed, the node
// restarted, the entry restored and the node restarted: one more dial, and
// then none, with sensor-dial-limit standing. Control: a count kept with
// the entry, which begins afresh at the dialer the restored entry makes
// (dialCountWithEntry): three more.
func TestDialLimitEntryRemoved(t *testing.T) {
	withControl(t, "dialCountWithEntry", &dialCountWithEntry, func() error {
		e := newEnrolNode(t, nil)
		d := newDialLink(t, e, newDialEnd(t, true))
		d.stopAtSYN(2)
		d.enrol()
		sensorStep(t, e.r)
		if err := d.quiet("two dials", 2); err != nil {
			t.Fatal(err)
		}
		e.restart(t) // the entry removed: no dial for the sensor
		e.restart(t)
		d.make() // the entry restored
		sensorStep(t, e.r)
		if err := d.limitAt("restored", 3); err != nil {
			return err
		}
		if n, listed, _ := d.file.Dials(d.s.addr(), d.s.pin); !listed || n != 3 {
			return fmt.Errorf("the pair's count %d (listed %v), want 3", n, listed)
		}
		return d.limitAlarm("restored")
	})
}

// TestDialLimitAlarmStands is the manager's half of SL-T23's "and the alarm
// stands" (D6's N6 on #831), with sensor-dial-limit raised once at each
// start and no SYN:
//   - (p): two dials to a pair that never answers, then the node stopped and
//     the sensor's database deleted, the run file kept;
//   - (q): then two more starts, the run file replaced before each by its
//     copy from before the second dial;
//   - (n) run 1: a renew of a sensor that has answered, then sensorrun.json
//     unreadable at a start before the first resume under the renew.
//
// Control for each: the alarm not raised (dialLimitNoAlarm). The no-SYN
// halves are sensorlink's (TestDialLimitLostDatabase,
// TestDialLimitSpentAcrossRestarts, TestDialLimit (n)), whose controls are
// the run file's; here the manager dials through them.
func TestDialLimitAlarmStands(t *testing.T) {
	t.Run("(p) and (q)", func(t *testing.T) {
		withControl(t, "dialLimitNoAlarm", &dialLimitNoAlarm, func() error {
			e := newEnrolNode(t, nil)
			d := newDialLink(t, e, newDialEnd(t, true))
			var before []byte
			d.s.onAccept = func() {
				switch d.s.n.Load() {
				case 1:
					before, _ = os.ReadFile(d.path) // the count's write is before the connect
				case 2:
					d.sd.target.Store(nil)
				}
			}
			d.enrol()
			sensorStep(t, e.r)
			if err := d.quiet("two dials", 2); err != nil {
				t.Fatal(err)
			}
			e.r.Close()
			d.cs = &memCursor{} // the sensor's database deleted
			e.start(t)
			d.make()
			sensorStep(t, e.r)
			if err := d.limitAt("(p)", 2); err != nil {
				t.Fatal(err)
			}
			if err := d.limitAlarm("(p)"); err != nil {
				return err
			}
			for i := range 2 {
				e.r.Close()
				if err := os.WriteFile(d.path, before, 0o600); err != nil {
					t.Fatal(err)
				}
				e.start(t)
				d.make()
				sensorStep(t, e.r)
				what := fmt.Sprintf("(q) start %d", i+1)
				if err := d.limitAt(what, 2); err != nil {
					t.Fatal(err)
				}
				if err := d.limitAlarm(what); err != nil {
					return err
				}
			}
			return nil
		})
	})
	t.Run("(n) run 1", func(t *testing.T) {
		withControl(t, "dialLimitNoAlarm", &dialLimitNoAlarm, func() error {
			e := newEnrolNode(t, nil)
			d, a := newAgentLink(t, e)
			d.enrol()
			d.handEn()
			sensorStep(t, e.r)
			if err := within("run 5 accepted", func() bool { return a.acked.Load() == 1 }); err != nil {
				t.Fatal(err)
			}
			d.decide(41, "2", d.s.pin, authz.SensorEnrolRenew)
			e.r.Close() // before any step dials under the renew
			d.unreadableRunFile()
			e.start(t)
			d.make()
			d.serveHellos()
			sensorStep(t, e.r)
			if err := d.limitAt("(n) run 1", 1); err != nil {
				t.Fatal(err)
			}
			if a.acked.Load() != 1 {
				t.Fatalf("(n) run 1: %d hellos accepted, want 1", a.acked.Load())
			}
			return d.limitAlarm("(n) run 1")
		})
	})
}

// TestRenewAfterLostFileDialsNothing (SL-T23 (n) run 1's node half, "the
// file lost before the renew is applied"; D6's accepted survivor on #830, a
// renew that creates a pair): a sensor that has answered, its run file
// deleted, the node restarted, then a renew: the renew lists no pair, so
// the pair reads as spent and no dial is made. Control: a step 3 that lists
// the pair for a renew too (enrolRenewCreates), which dials.
func TestRenewAfterLostFileDialsNothing(t *testing.T) {
	withControl(t, "enrolRenewCreates", &enrolRenewCreates, func() error {
		e := newEnrolNode(t, nil)
		d, a := newAgentLink(t, e)
		d.enrol()
		d.handEn()
		sensorStep(t, e.r)
		if err := within("run 5 accepted", func() bool { return a.acked.Load() == 1 }); err != nil {
			t.Fatal(err)
		}
		e.r.Close()
		if err := os.Remove(d.path); err != nil {
			t.Fatal(err)
		}
		e.start(t)
		d.make()
		d.serveHellos()
		d.decide(41, "2", d.s.pin, authz.SensorEnrolRenew)
		sensorStep(t, e.r)
		if err := d.limitAt("the renew", 1); err != nil {
			return err
		}
		if _, listed, _ := d.file.Dials(d.s.addr(), d.s.pin); listed {
			return errors.New("the renew listed the pair")
		}
		return nil
	})
}

// TestRunFileFirstWriteKillNode is SL-T23 (r)'s node controls (#831's "Not
// built"; D6's accepted survivor on #830):
//   - case 1, a new enrolment of a pair that never answers, the node
//     restarted before any dial: three SYNs, then none. Control: step 3
//     without the first cursor (enrolNoFirstCursor), under which the start
//     reads the database as absent and holds the pair spent: none;
//   - case 3, the enrolment's record made to fail after the database's
//     creation, and the node restarted: no dial while it is not live, and
//     once it is applied again, three SYNs. Control: a node that takes the
//     database's existence for a live enrolment (dialDBExistsLive), which
//     dials before it is applied.
func TestRunFileFirstWriteKillNode(t *testing.T) {
	t.Run("case 1, restarted before any dial", func(t *testing.T) {
		withControl(t, "enrolNoFirstCursor", &enrolNoFirstCursor, func() error {
			e := newEnrolNode(t, nil)
			d := newDialLink(t, e, newDialEnd(t, true))
			d.enrol()
			if n := d.s.n.Load(); n != 0 {
				t.Fatalf("%d SYNs before the restart", n)
			}
			e.restart(t)
			d.make()
			sensorStep(t, e.r)
			return d.limitAt("case 1", 3)
		})
	})
	t.Run("case 3, the enrolment's record failed", func(t *testing.T) {
		withControl(t, "dialDBExistsLive", &dialDBExistsLive, func() error {
			e := newEnrolNode(t, nil)
			d := newDialLink(t, e, newDialEnd(t, true))
			dec := enrolDecision(40, "1", d.s.pin, authz.SensorEnrolNew, e.pin)
			dec.Body.SensorAddress = d.s.addr().String()
			on := auditOff(e.r)
			if p := e.decide(dec); p.state != partPending {
				t.Fatalf("with the record failing: %+v, want pending", p)
			}
			on()
			if len(d.cs.bytes()) == 0 {
				t.Fatal("step 3 created no database cursor")
			}
			e.restart(t)
			d.make()
			sensorStep(t, e.r)
			if err := d.quiet("not live", 0); err != nil {
				return err
			}
			if p := e.decide(dec); p.state != partDone {
				t.Fatalf("applied again: %+v", p)
			}
			sensorStep(t, e.r)
			return d.limitAt("applied again", 3)
		})
	})
}

// TestSensorUnreadAtStartDialsNothing (section 1.3, "A read error and a bad
// record are not the same"; C8-3's leg): a live, dialled sensor revoked,
// the revocation's sensors.json write failed (the file before it put back,
// as a write that failed leaves it), the node restarted, and the first fold
// read after the start failing: the state is the file's, which shows the
// enrolment live, and nothing is dialled until a fold has read the stream,
// with sensor-state-unread (fold-read) standing. Control: the node dials
// under the file (dialUnderFile), and the sensor's end sees the revoked
// pin's SYN.
func TestSensorUnreadAtStartDialsNothing(t *testing.T) {
	withControl(t, "dialUnderFile", &dialUnderFile, func() error {
		e := newEnrolNode(t, nil)
		d, a := newAgentLink(t, e)
		d.enrol()
		d.handEn()
		sensorStep(t, e.r)
		if err := within("run 5 accepted", func() bool { return a.acked.Load() == 1 }); err != nil {
			t.Fatal(err) // the pair is proven: a dial under the file is not held by the limit
		}
		live, err := os.ReadFile(e.r.sensorsPath())
		if err != nil {
			t.Fatal(err)
		}
		revokedRecord(t, e.r, d.s.pin)
		sensorStep(t, e.r)
		if st := e.state(); !strings.Contains(strings.Join(st.RevokedPins, " "), d.s.pin) {
			t.Fatalf("the revocation was not folded: %v", st.RevokedPins)
		}
		e.r.Close()
		if err := os.WriteFile(e.r.sensorsPath(), live, 0o600); err != nil {
			t.Fatal(err)
		}
		base := d.s.n.Load()
		e.start(t)
		d.make()
		d.serveHellos()
		// The start's first fold read fails: the state as the start leaves
		// it, loaded from the file and not yet read through the stream. The
		// manager's first step after Start read it, and wrote the file, so
		// the file is put back again here.
		heldManager(e.r, func() {
			if err := os.WriteFile(e.r.sensorsPath(), live, 0o600); err != nil {
				t.Fatal(err)
			}
			st := e.r.smgr.sstate
			st.loaded, st.read = false, false
			e.r.smgr.sfold.read = func(context.Context, c5.Seq, int) ([]c5.Stored, error) {
				return nil, errors.New("test: the audit database is busy")
			}
		})
		sensorStep(t, e.r)
		if un := unreadAlarms(e); len(un) == 0 || !strings.Contains(strings.Join(un, "\n"), "cause fold-read") {
			t.Fatalf("sensor-state-unread alarms %q, want one with cause fold-read", un)
		}
		var tgt *sensorlink.DialTarget
		heldManager(e.r, func() { tgt = d.sd.target.Load() })
		if tgt != nil {
			_ = within("a SYN", func() bool { return d.s.n.Load() > base })
			return fmt.Errorf("the state unread at the start: the target is set, and the sensor's end saw %d SYNs after the start", d.s.n.Load()-base)
		}
		return d.quiet("the state unread at the start", base)
	})
}

// cursorGen is the generation of the cursor in the sensor's database.
func (d *dialLink) cursorGen() string {
	if f := strings.Fields(string(d.cs.bytes())); len(f) > 1 {
		return f[1]
	}
	return ""
}

// redials checks that the node redials past three at the ordinary rule,
// with no dial limit: four SYNs after from.
func (d *dialLink) redials(what string, from int32) error {
	if err := within(what, func() bool { return d.s.n.Load() >= from+4 || d.sd.limit.Load() }); err != nil {
		return err
	}
	if d.sd.limit.Load() {
		return fmt.Errorf("%s: the link stopped at the dial limit after %d SYNs", what, d.s.n.Load()-from)
	}
	return nil
}

// TestRenewResumeProvesPair (C13 0.2 section 15's H-7, its renew leg; CH-13
// row 5b; SL-30): a renew with the pin unchanged closes the open
// connection, and the first hello under the new generation is a resume of
// run 5. With the cursor's save made to fail, the resume closes
// position-not-saved; at the redial it is accepted, and the cursor then
// holds the new generation. With sensorrun.json then unreadable at a start,
// that cursor proves the renewed pair, and the node redials past three at
// the ordinary rule. Control (emulated in the test, the save being
// sensorlink's): a node that saves nothing on a resume, whose cursor stays
// at generation 1, so the renewed pair reads as unproven and the link stops
// with sensor-dial-limit.
func TestRenewResumeProvesPair(t *testing.T) {
	var savesNothing bool
	withControl(t, "a node that saves nothing on a resume", &savesNothing, func() error {
		e := newEnrolNode(t, nil)
		d, a := newAgentLink(t, e)
		d.enrol()
		d.handEn()
		sensorStep(t, e.r)
		if err := within("run 5 accepted", func() bool { return a.acked.Load() == 1 }); err != nil {
			t.Fatal(err)
		}
		gen1 := d.cs.bytes()
		d.decide(41, "2", d.s.pin, authz.SensorEnrolRenew)
		failSave := func() { // the resume's save, after the dial's own commit
			d.cs.mu.Lock()
			d.cs.fail = 1
			d.cs.mu.Unlock()
		}
		a.onHello.Store(&failSave)
		sensorStep(t, e.r)
		var reasons []string
		if err := within("the failed save's close", func() bool {
			select {
			case r := <-d.closes:
				reasons = append(reasons, r)
			default:
			}
			return strings.Contains(strings.Join(reasons, " "), netobs.ClosePositionNotSaved)
		}); err != nil {
			t.Fatalf("%v: closes %q", err, reasons)
		}
		if err := within("the resume accepted at the redial", func() bool { return a.acked.Load() == 2 }); err != nil {
			t.Fatal(err)
		}
		if nh := a.lastHello(); nh == nil || nh.Generation != "2" || nh.Taken == nil || nh.Taken.RunID != handRun5 {
			t.Fatalf("node-hello under the renew %+v, want run 5 taken", nh)
		}
		if g := d.cursorGen(); g != "2" {
			t.Fatalf("the cursor after the resume is at generation %s, want 2", g)
		}
		e.r.Close()
		if savesNothing {
			d.cs.b = gen1
		}
		d.unreadableRunFile()
		a.closeAfter.Store(true)
		from := d.s.n.Load()
		d.restartNode()
		sensorStep(t, e.r)
		return d.redials("the run file unreadable", from)
	})
}

// TestCarryOverProofSavedWithRun is H-8 (iv) (C13 0.2 section 15; SL-T10's
// carry-over leg; #809's line table): generation 1 a new with a hello
// accepted, generation 2 a rekey under which no hello is accepted, then
// generation 3 a renew of generation 2's pin:
//   - the rekey's pair, unanswered, with sensorrun.json unreadable at a
//     start: no SYN, and the limit stands. Control (emulated): a reset
//     cursor written at the rekey, at generation 2 (cursorAtGen), which
//     reads the unanswered pair as proven and dials it;
//   - the renew: the first node-hello under generation 3 carries no taken,
//     the run is accepted as new, and the pair's proof is saved with that
//     run: with sensorrun.json unreadable at a start, the node redials past
//     three. Control (emulated): the new run's cursor not saved, the
//     database left at generation 1, under which the link stops at the
//     limit.
func TestCarryOverProofSavedWithRun(t *testing.T) {
	setup := func(t *testing.T) (*enrolNode, *dialLink, *agent, string) {
		e := newEnrolNode(t, nil)
		d, a := newAgentLink(t, e)
		d.enrol()
		d.handEn()
		sensorStep(t, e.r)
		if err := within("run 5 accepted under generation 1", func() bool { return a.acked.Load() == 1 }); err != nil {
			t.Fatal(err)
		}
		pinB := d.s.rekey(t)
		d.setEntryPin(pinB)
		d.decide(41, "2", pinB, authz.SensorEnrolRekey)
		return e, d, a, pinB
	}
	t.Run("the rekey's pair, unanswered", func(t *testing.T) {
		var resetAtRekey bool
		withControl(t, "a reset cursor written at the rekey", &resetAtRekey, func() error {
			e, d, _, _ := setup(t)
			e.r.Close()
			if resetAtRekey {
				d.cs.b = cursorAtGen(t, d.cs.bytes(), 2)
			}
			d.unreadableRunFile()
			from := d.s.n.Load()
			d.restartNode()
			sensorStep(t, e.r)
			return d.limitAt("the rekey's pair", from)
		})
	})
	t.Run("the renew's run", func(t *testing.T) {
		var notSaved bool
		withControl(t, "the new run's cursor not saved", &notSaved, func() error {
			e, d, a, pinB := setup(t)
			gen1 := d.cs.bytes()
			d.decide(42, "3", pinB, authz.SensorEnrolRenew)
			if en := d.en.Load(); en.Generation != 3 || en.Began != 2 {
				t.Fatalf("handed %+v, want generation 3 begun at 2", en)
			}
			sensorStep(t, e.r)
			if err := within("the run under generation 3", func() bool { return a.acked.Load() == 2 }); err != nil {
				t.Fatal(err)
			}
			if nh := a.lastHello(); nh == nil || nh.Generation != "3" || nh.Taken != nil {
				t.Fatalf("the first node-hello under generation 3 %+v, want no taken", nh)
			}
			if g := d.cursorGen(); g != "3" {
				t.Fatalf("the cursor after the new run is at generation %s, want 3", g)
			}
			e.r.Close()
			if notSaved {
				d.cs.b = gen1
			}
			d.unreadableRunFile()
			a.closeAfter.Store(true)
			from := d.s.n.Load()
			d.restartNode()
			sensorStep(t, e.r)
			return d.redials("the run file unreadable", from)
		})
	})
}

// TestGapHeldOpenDialLimitSpent is V-11's leg with the dial limit spent (C13
// 0.2 section 15; TestGapHeldOpen is the link's): a hold of the link's own
// (Link.Hold) while run 5's heartbeats are current writes a held gap open;
// then an enrolment with a new key whose end does not answer three dials,
// so the limit is spent; once the end answers, the link never comes up and
// the gap stays open. Control: a node that dials past the limit
// (dialLimitUnchecked), whose next dial brings the link up.
func TestGapHeldOpenDialLimitSpent(t *testing.T) {
	withControl(t, "dialLimitUnchecked", &dialLimitUnchecked, func() error {
		e := newEnrolNode(t, nil)
		d, a := newAgentLink(t, e)
		a.beats.Store(3)
		d.enrol()
		d.handEn()
		sensorStep(t, e.r)
		if err := within("run 5's heartbeats", func() bool { return a.acked.Load() == 1 && d.l.Stats().Heartbeats >= 3 }); err != nil {
			t.Fatal(err)
		}
		d.s.dropped.Store(true)
		d.l.Hold(bg)
		if open := d.sink.gaps(sensorlink.CauseHeld, "open"); len(open) != 1 {
			t.Fatalf("health records %v: want one held gap open at the hold", d.sink.all())
		}
		pinB := d.s.rekey(t)
		d.setEntryPin(pinB)
		d.decide(41, "2", pinB, authz.SensorEnrolRekey)
		from := d.s.n.Load()
		sensorStep(t, e.r)
		if err := within("the new key's three dials", func() bool { return d.sd.limit.Load() || d.s.n.Load() >= from+5 }); err != nil {
			t.Fatal(err)
		}
		d.s.dropped.Store(false)
		if err := d.quiet("the limit spent", d.s.n.Load()); err != nil {
			return err
		}
		if n, _, _ := d.file.Dials(d.s.addr(), pinB); n != 3 {
			return fmt.Errorf("the new pair's count %d, want 3", n)
		}
		if a.acked.Load() != 1 {
			return fmt.Errorf("%d hellos accepted, want 1: the link came up", a.acked.Load())
		}
		if closed := d.sink.gaps(sensorlink.CauseHeld, "closed"); len(closed) != 0 {
			return fmt.Errorf("the held gap closed: %v", closed)
		}
		return nil
	})
}

// withControlsNode runs run, which must pass, then once under each
// control, under which it must fail. Each control is reset with defer, so a
// t.Fatal inside run under it leaves no package-level seam set for the tests
// after it (D6's O1.2 on #809).
func withControlsNode(t *testing.T, run func() error, controls map[string]*bool) {
	t.Helper()
	if err := run(); err != nil {
		t.Fatal(err)
	}
	for name, c := range controls {
		err := func() error {
			*c = true
			defer func() { *c = false }()
			return run()
		}()
		if err == nil {
			t.Fatalf("control %s: the check passed", name)
		}
		t.Logf("control %s fails: %v", name, err)
	}
}

// adminNode is newEnrolNodeAdmin, whose own clean-up closes only its first
// runtime: the runtime a restart left is closed too, so the store's files
// are released before the test's directory is removed (Windows; #833's
// first Windows job).
func adminNode(t *testing.T) *enrolNode {
	t.Helper()
	e, _ := newEnrolNodeAdmin(t)
	t.Cleanup(func() { e.r.Close() })
	return e
}

// rearm writes a re-arm request naming the sensor's end's address and pin
// into admin_dir, as an administrator's elevated act does, and steps.
func (d *dialLink) rearm(name string) {
	d.t.Helper()
	b, err := json.Marshal(redialRequest{Schema: RedialRequestSchema, Address: d.s.addr().Addr().String(), Pin: d.s.pin,
		At: time.Now().UTC().Format(time.RFC3339Nano), By: "test-admin"})
	if err != nil {
		d.t.Fatal(err)
	}
	writeAdminBytes(d.t, d.e.nc, name, b)
	sensorStep(d.t, d.e.r)
}

// TestLostDatabaseHelloDialled is H-9's node half (C13 0.2 section 15;
// section 1.4, "A sensor database lost where a position existed"; SL-31;
// sensorlink's TestLostDatabaseHello is the link half): run 5 accepted over
// a dial, then the sensor's database deleted with the run file current and
// the node restarted. Status names the position as taken from the run
// file; no dial is made until a re-arm, with sensor-dial-limit standing;
// then the manager's re-arm grants, the dial sends node-hello naming the
// run file's copy at seq 0, and the agent's resume of run 5 is accepted
// over the dialled connection. Controls: a node that dials past the limit
// (dialLimitUnchecked), which dials before the re-arm; the alarm not raised
// (dialLimitNoAlarm). Elevated: admin_dir is locked.
func TestLostDatabaseHelloDialled(t *testing.T) {
	withControlsNode(t, func() error {
		e := adminNode(t)
		d, a := newAgentLink(t, e)
		d.enrol()
		d.handEn()
		sensorStep(t, e.r)
		if err := within("run 5 accepted", func() bool { return a.acked.Load() == 1 }); err != nil {
			t.Fatal(err)
		}
		e.r.Close()
		d.cs = &memCursor{} // the sensor's database deleted
		d.restartNode()
		if got := d.sd.health.Status().PositionFromRunFile; got != handRun5 {
			t.Fatalf("status names the position from the run file as %q, want run 5", got)
		}
		sensorStep(t, e.r)
		if err := d.limitAt("before the re-arm", 1); err != nil {
			return err
		}
		if err := d.limitAlarm("before the re-arm"); err != nil {
			return err
		}
		d.rearm("sensor-redial-1.json")
		if err := within("the resume over the dialled connection", func() bool { return a.acked.Load() == 2 }); err != nil {
			t.Fatal(err)
		}
		if nh := a.lastHello(); nh == nil || nh.Taken == nil || nh.Taken.RunID != handRun5 || nh.Taken.Seq != "0" || nh.Taken.RunCounter != "5" {
			t.Fatalf("node-hello after the re-arm %+v, want run 5 taken at seq 0", nh)
		}
		if g := d.cursorGen(); g != "1" {
			t.Fatalf("the cursor after the resume is at generation %q, want 1", g)
		}
		return nil
	}, map[string]*bool{"dialLimitUnchecked": &dialLimitUnchecked, "dialLimitNoAlarm": &dialLimitNoAlarm})
}

// TestLostDatabaseAndFileRearm is V-9's re-arm leg (C13 0.2 section 15,
// V-9's second case; #809's line table): run 5 accepted over a dial, then
// the sensor's database and sensorrun.json both deleted and the node
// restarted: no source port until a re-arm; after it, the dial is made,
// node-hello carries no taken, and the run is accepted. Control: a node
// that reads the missing file as a new node's and lists the pair afresh
// (dialUnlistedAsNew), which dials before the re-arm. Elevated.
func TestLostDatabaseAndFileRearm(t *testing.T) {
	withControl(t, "dialUnlistedAsNew", &dialUnlistedAsNew, func() error {
		e := adminNode(t)
		d, a := newAgentLink(t, e)
		d.enrol()
		d.handEn()
		sensorStep(t, e.r)
		if err := within("run 5 accepted", func() bool { return a.acked.Load() == 1 }); err != nil {
			t.Fatal(err)
		}
		e.r.Close()
		d.cs = &memCursor{}
		if err := os.Remove(d.path); err != nil {
			t.Fatal(err)
		}
		d.restartNode()
		sensorStep(t, e.r)
		if err := d.limitAt("both deleted", 1); err != nil {
			return err
		}
		d.rearm("sensor-redial-1.json")
		if err := within("the run after the re-arm", func() bool { return a.acked.Load() == 2 }); err != nil {
			t.Fatal(err)
		}
		if nh := a.lastHello(); nh == nil || nh.Taken != nil {
			t.Fatalf("node-hello after the re-arm %+v, want no taken", nh)
		}
		return nil
	})
}

// TestRedialGrantedUnderCeiling is F-027's F1 dial leg (section 1.9 item
// 5; #809's line table, "the platform ceiling's events that need
// sensor.redial-granted") and SL-T23 (l)'s case with the platform class at
// the sensor's ceiling (D1's ruling on #833): a re-arm's
// sensor.redial-granted goes under the ceiling: it is not written to the
// health stream, and health_held counts it; it is held in sensorrun.json,
// naming the request's hash, before the first granted dial; three dials
// follow, then none, with no sensor-redial-refused. With room again, the
// record is written once, naming the hash. Controls: the ceiling removed
// (ceilingOff), under which the record is written past it; a grant only
// once the record is written (rearmHeldRefused, #833 at d4122c35), under
// which nothing is dialled and the record is written later all the same
// (D3's N1, D6's B2 on #833). Elevated.
func TestRedialGrantedUnderCeiling(t *testing.T) {
	withControlsNode(t, func() error {
		e := adminNode(t)
		s := newDialEnd(t, true)
		d := &dialLink{t: t, e: e, s: s, cs: &memCursor{}, pins: &memPinStore{m: map[uint64]string{}},
			path: e.dir + string(os.PathSeparator) + "sensorrun.json", sink: &linkHealth{}, hsink: e.r.SensorHealthSink()}
		d.make()
		d.enrol()
		sensorStep(t, e.r)
		if err := d.limitAt("three dials", 3); err != nil {
			t.Fatal(err)
		}
		db := e.r.Store(HealthStream)
		var quota int64
		heldManager(e.r, func() {
			used, err := db.ClassBytes(bg, c5.ClassPlatform)
			if err != nil {
				t.Fatal(err)
			}
			col, _ := e.r.cfg.PlatformFloor()
			quota = e.r.cfg.Store.Quotas["platform"]
			e.r.cfg.Store.Quotas["platform"] = used + col + 1 // nothing fits beneath it
		})
		granted := func() (hashes []string) {
			recs, err := db.Read(bg, HealthStream, 0, 10000)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range recs {
				if ev, err := event.Decode(r.Event); err == nil && ev.Health != nil && ev.Health.Type == sensorlink.EventRedialGranted {
					hashes = append(hashes, ev.Health.Details["request_sha256"])
				}
			}
			return hashes
		}
		held := e.r.sensorHeld.Load()
		req, err := json.Marshal(redialRequest{Schema: RedialRequestSchema, Address: d.s.addr().Addr().String(), Pin: d.s.pin,
			At: time.Now().UTC().Format(time.RFC3339Nano), By: "test-admin"})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(req)
		hash := hex.EncodeToString(sum[:])
		var heldAtFirst atomic.Bool
		d.s.onAccept = func() {
			if d.s.n.Load() == 4 {
				b, _ := os.ReadFile(d.path)
				// The record held: its name, and the request's hash in its key
				// and its details, beside the spent set's.
				heldAtFirst.Store(strings.Count(string(b), hash) >= 3 && strings.Contains(string(b), sensorlink.EventRedialGranted))
			}
		}
		writeAdminBytes(t, e.nc, "sensor-redial-1.json", req)
		sensorStep(t, e.r)
		if g := granted(); len(g) != 0 {
			return fmt.Errorf("sensor.redial-granted written past the ceiling: %v", g)
		}
		if e.r.sensorHeld.Load() == held {
			return errors.New("health_held did not count the held record")
		}
		if err := d.limitAt("past the ceiling, the re-arm's dials", 6); err != nil {
			return err
		}
		if !heldAtFirst.Load() {
			return errors.New("sensorrun.json did not hold the re-arm's record at the first granted dial")
		}
		if n := countAlarms(e.st, AlarmSensorRedialRefused); n != 0 {
			return fmt.Errorf("%d %s alarms, want none", n, AlarmSensorRedialRefused)
		}
		heldManager(e.r, func() { e.r.cfg.Store.Quotas["platform"] = quota })
		if err := d.sd.health.Flush(bg); err != nil {
			return fmt.Errorf("with room again: %v", err)
		}
		if g := granted(); len(g) != 1 || g[0] != hash {
			return fmt.Errorf("with room again, sensor.redial-granted naming %v, want %s once", g, hash)
		}
		return nil
	}, map[string]*bool{"ceilingOff": &ceilingOff, "rearmHeldRefused": &rearmHeldRefused})
}

// TestRearmCapSpent is SL-T23 (l)'s case with the sensor's health-event
// cap spent (D1's ruling 7267677077 item 1 on #809; distinct from F1's
// platform ceiling, TestRedialGrantedUnderCeiling): the pool's hour for
// sensor.redial-granted spent, then a re-arm: its record waits in
// sensorrun.json, held durably, and the first granted dial comes only
// after it is there; three dials, then none. Control: a grant before the
// record, with none written, as a kill between them leaves it
// (rearmGrantBeforeRecord). Elevated.
func TestRearmCapSpent(t *testing.T) {
	withControl(t, "rearmGrantBeforeRecord", &rearmGrantBeforeRecord, func() error {
		e := adminNode(t)
		d := newDialLink(t, e, newDialEnd(t, true))
		d.enrol()
		sensorStep(t, e.r)
		if err := d.limitAt("three dials", 3); err != nil {
			t.Fatal(err)
		}
		for i := range sensorlink.PoolPerName {
			if err := d.sd.health.Event(bg, sensorlink.EventRedialGranted, map[string]string{"request_sha256": fmt.Sprint("spent-", i), "claimed_by": "test"}); err != nil {
				t.Fatal(err)
			}
		}
		written := len(d.sink.all())
		req, err := json.Marshal(redialRequest{Schema: RedialRequestSchema, Address: d.s.addr().Addr().String(), Pin: d.s.pin,
			At: time.Now().UTC().Format(time.RFC3339Nano), By: "test-admin"})
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(req)
		hash := hex.EncodeToString(sum[:])
		var heldAtFirst atomic.Bool
		d.s.onAccept = func() {
			if d.s.n.Load() == 4 {
				b, _ := os.ReadFile(d.path)
				// The record held: the event's name and the request's hash
				// in its details (the spent set names the hash too, so both).
				heldAtFirst.Store(strings.Count(string(b), hash) >= 2 && strings.Contains(string(b), sensorlink.EventRedialGranted))
			}
		}
		writeAdminBytes(t, e.nc, "sensor-redial-1.json", req)
		sensorStep(t, e.r)
		if err := d.limitAt("the re-arm's dials", 6); err != nil {
			return err
		}
		if !heldAtFirst.Load() {
			return errors.New("sensorrun.json did not hold the re-arm's record at the first granted dial")
		}
		if n := len(d.sink.all()); n != written {
			return fmt.Errorf("%d health records written past the cap, want none", n-written)
		}
		return nil
	})
}

// TestRearmPutBackAfterRestart is SL-T23 (l)'s case of the same act put
// back with the node restarted (D1's ruling 7267677077 item 1 on #809):
// three dials, a re-arm and its three, then the node restarted and the same
// request file put back: no SYN, and sensor-redial-refused. Control: a
// re-arm that is not spent before its dials (rearmUnspent): three more.
// Elevated.
func TestRearmPutBackAfterRestart(t *testing.T) {
	withControl(t, "rearmUnspent", &rearmUnspent, func() error {
		e := adminNode(t)
		d := newDialLink(t, e, newDialEnd(t, true))
		d.enrol()
		sensorStep(t, e.r)
		if err := d.limitAt("three dials", 3); err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(redialRequest{Schema: RedialRequestSchema, Address: d.s.addr().Addr().String(), Pin: d.s.pin,
			At: time.Now().UTC().Format(time.RFC3339Nano), By: "test-admin"})
		if err != nil {
			t.Fatal(err)
		}
		writeAdminBytes(t, e.nc, "sensor-redial-1.json", b)
		sensorStep(t, e.r)
		if err := d.limitAt("the re-arm's dials", 6); err != nil {
			t.Fatal(err)
		}
		d.restartNode()
		writeAdminBytes(t, e.nc, "sensor-redial-1.json", b) // the same act put back
		sensorStep(t, e.r)
		sensorStep(t, e.r)
		if err := d.limitAt("the act put back after the restart", 6); err != nil {
			return err
		}
		if n := countAlarms(e.st, AlarmSensorRedialRefused); n != 1 {
			return fmt.Errorf("%d %s alarms, want 1", n, AlarmSensorRedialRefused)
		}
		return nil
	})
}

// TestNoDialWithoutPositionCursor is TestNoDialWithoutPosition's cursor leg
// (section 1.1, "When it dials"; D6's accepted survivor on #830, "the
// manager's PositionRead check removed"): a sensor's database whose cursor
// cannot be read: the manager holds the target nil, naming the position as
// unread, with sensor-state-unread (cause position) standing, and no SYN.
// SL-30's BeforeDial refuses the dial too, so the leg reads the manager's
// own refusal. Control: the manager's check removed (dialPositionUnchecked),
// under which the target is set and no cause-position alarm is raised.
func TestNoDialWithoutPositionCursor(t *testing.T) {
	withControl(t, "dialPositionUnchecked", &dialPositionUnchecked, func() error {
		e := newEnrolNode(t, nil)
		d := newDialLink(t, e, newDialEnd(t, false))
		d.enrol()
		e.r.Close()
		d.cs.mu.Lock()
		d.cs.readErr = true
		d.cs.mu.Unlock()
		e.start(t)
		d.make()
		sensorStep(t, e.r)
		var tgt *sensorlink.DialTarget
		var why string
		heldManager(e.r, func() { tgt, why = d.sd.target.Load(), d.sd.why })
		if tgt != nil || why != "the position is unread" {
			return fmt.Errorf("the cursor unreadable: target %+v, reason %q; want none, the position unread", tgt, why)
		}
		if un := unreadAlarms(e); !strings.Contains(strings.Join(un, "\n"), "cause position: the sensor's cursor cannot be read") {
			return fmt.Errorf("sensor-state-unread alarms %q, want one naming the cursor", un)
		}
		return d.quiet("the cursor unreadable", 0)
	})
}

// TestFirstCursorProvesNoPair (D3's N6 on #830; SL-30): a sensor's
// database left by a creation whose audit write failed (its first cursor),
// then an enrolment of the same sensor with another pin: the pair is
// counted, not proven, and three dials to an end that never answers are
// all it gets. Control (emulated in the test): a first cursor carrying the
// request's generation as a position, as a step 3 that saved the
// enrolment's generation would leave it (cursorAtGen), under which the pair
// reads as proven and is dialled past three.
func TestFirstCursorProvesNoPair(t *testing.T) {
	var firstAsPosition bool
	withControl(t, "a first cursor at the request's generation", &firstAsPosition, func() error {
		e := newEnrolNode(t, nil)
		d := newDialLink(t, e, newDialEnd(t, true))
		dec := enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)
		dec.Body.SensorAddress = d.s.addr().String()
		on := auditOff(e.r)
		if p := e.decide(dec); p.state != partPending {
			t.Fatalf("with the record failing: %+v, want pending", p)
		}
		on()
		if firstAsPosition {
			d.cs.b = cursorAtGen(t, d.cs.bytes(), 1)
		}
		d.restartNode() // the node reads the database as the failed creation left it
		d.enrol()       // the end's own pin, at generation 1
		sensorStep(t, e.r)
		if err := d.limitAt("the second pin", 3); err != nil {
			return err
		}
		if n, listed, proven := d.file.Dials(d.s.addr(), d.s.pin); !listed || n != 3 || proven {
			return fmt.Errorf("the pair's count %d, listed %v, proven %v; want 3, listed, not proven", n, listed, proven)
		}
		return nil
	})
}
