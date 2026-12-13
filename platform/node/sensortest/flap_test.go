package sensortest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/platform/node"
	"otsec.local/otsec/platform/node/nodeconfigtest"
	"otsec.local/otsec/platform/sensorlink"
)

// stream is a sink past the node's ceiling: each sensor event appended to
// the health stream as a record of the size C and S reckon one at
// (SensorHealthRecordBytes), with no ceiling check (SL-T13's control 1,
// the ceiling removed, emulated here: this package cannot set
// platform/node's ceilingOff).
type stream struct{ r *node.Runtime }

func (s stream) WriteHealth(ctx context.Context, _ string, _ map[string]string) error {
	_, err := s.r.Log(node.HealthStream).Append(ctx, sized(node.SensorHealthRecordBytes-96))
	return err
}

// acked waits for an ack of seq, and reports false when the connection
// closes before it.
func acked(c *conn, seq uint64) bool {
	for {
		select {
		case n, ok := <-c.acks:
			if !ok {
				return false
			}
			if n == seq {
				return true
			}
		case <-time.After(waitBound(c.t)):
			return false
		}
	}
}

// flapDial is linkRig.dial whose reader reads past frames other than acks.
func (k *linkRig) flapDial() *conn {
	a, b := net.Pipe()
	c := &conn{t: k.t, c: a, done: make(chan string, 1), acks: make(chan uint64, 64)}
	l := k.l
	go func() {
		c.done <- l.ServeConn(bg, b, sensorlink.Enrolment{SensorID: sensorID, Generation: 2, Began: 1, ConfigDigest: digest})
	}()
	go func() {
		defer close(c.acks)
		for {
			f, err := netobs.ReadFrame(a)
			if err != nil {
				return
			}
			m, err := netobs.DecodeFromNode(f)
			if err != nil {
				k.t.Logf("frame %q: %v", f, err)
				continue
			}
			if m.Ack == nil {
				k.t.Logf("frame %q", f)
				continue
			}
			n, _ := strconv.ParseUint(m.Ack.Seq, 10, 64)
			c.acks <- n
		}
	}()
	k.t.Cleanup(func() { a.Close() })
	return c
}

// utc is t on the C13 0.2 wire's form.
func utc(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000Z") }

// TestGapFlapping is SL-T13 (e) (docs/phase4/D5-sensor-node.md section 1.9
// item 8; D1's ruling on #833): in process, on the test clock, over an
// unwired link (linkRig) served through ServeConn with the link started as
// the node's start does, for two hours of test clock: each connection
// sends its hello (a resume of the same run after the first) and one
// heartbeat, then 61 s of silence, and the link closes it idle (a real
// idle deadline of 300 ms stands in for IdleTimeout); the node's tick
// (CheckStep, then Flush) follows each, and the next connection follows
// that. The platform class is filled to just under its ceiling first, as
// TestSensorEventsUnderPlatformCeiling does. Pass conditions (item 8's,
// those this leg can show in process): every connection closes idle; no
// heartbeat follows another within HeartbeatGapMax, so the gap the start
// opened stands, joined by link, and the flaps add causes, not records
// (within the other causes' budget for two hours); the sensor's events
// stay beneath the ceiling, held and counted (health_held), so all of
// collection's C commits; appends to the health, listener and audit
// streams commit within 2 s throughout. The test makes each connection, so
// the dialer's redial is not in it: that is PR 8's, over the wired path
// (D3's N4 on #833). Control 1: the ceiling removed (emulated: a sink that
// appends past it, since this package cannot set platform/node's
// ceilingOff), under which, within 20 minutes of flapping, the sensor's
// events pass the ceiling.
func TestGapFlapping(t *testing.T) {
	run := func(noCeiling bool, d time.Duration) error {
		const h = 1
		col, sen := int64(12*2*node.SensorHealthRecordBytes*h), int64(node.SensorHealthEventsHour*node.SensorHealthRecordBytes*h)
		quota := col + sen + 256<<10
		g := newRig(t, func(nc *nodeconfigtest.Config) {
			nc.NetworkSensor["outage_hours"] = h
			nc.Store.Quotas["platform"] = quota
		})
		r, _ := g.start(node.SensorSeams{})
		defer r.Close()
		db := r.Store(node.HealthStream)
		used := func() int64 {
			n, err := db.ClassBytes(bg, c5.ClassPlatform)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
		for used()+3600 < quota-col-2500 {
			if _, err := r.Log(node.HealthStream).Append(bg, sized(3500)); err != nil {
				t.Fatal(err)
			}
		}
		k := newLinkRig(t, g, r)
		k.idle = 300 * time.Millisecond
		if noCeiling {
			k.sink.sink = stream{r: r}
		}
		k.restart()         // as the node's start does: the run file applied, what the cursor owes written
		var collected int64 // collection's bytes in the platform class, part of C
		seq, flaps, recs := 0, 0, 0
		for end := g.now().Add(d); g.now().Before(end); flaps++ {
			hl := hello()
			hl.SensorUTC = utc(g.now())
			if flaps > 0 {
				hl.Prior = nil // a resume of the same run
			}
			hl.FirstSeq, hl.NewestSeq = itoa(seq+1), itoa(seq+1) // the heartbeat it sends next
			c := k.flapDial()
			c.send(hl)
			if !acked(c, uint64(seq)) {
				return fmt.Errorf("flap %d: no ack of the hello at %d; closed %q", flaps, seq, <-c.done)
			}
			seq++
			g.advance(time.Second) // past the cursor save's spacing, so the heartbeat is saved and acked
			hb := heartbeat(seq, 0)
			hb.AtUTC = utc(g.now())
			c.send(hb)
			if !acked(c, uint64(seq)) {
				return fmt.Errorf("flap %d: no ack of heartbeat %d; closed %q", flaps, seq, <-c.done)
			}
			g.advance(61 * time.Second)
			select {
			case why := <-c.done:
				if why != netobs.CloseIdle {
					return fmt.Errorf("flap %d: the connection closed %q, want %q", flaps, why, netobs.CloseIdle)
				}
			case <-time.After(waitBound(t)):
				return fmt.Errorf("flap %d: the connection was not closed idle", flaps)
			}
			// The node's tick, as the manager makes it: the step check and
			// the gap model's due work, then what the pool holds written
			// while it has room (past the ceiling it stays held).
			k.l.CheckStep(bg)
			_ = k.h.Flush(bg) // past the ceiling, its error names what stays held
			if flaps%20 == 0 {
				b := used()
				collecting(t, r, flaps)
				collected += used() - b
				recs++ // its one append to the health stream
			}
		}
		gaps, hs, gs := len(healthEvents(t, r, sensorlink.EventCoverageGap)), k.h.Status(), k.l.GapStatus()
		t.Logf("%d flaps over %s: %d gap records written, the gap open %v with causes %q; health_held %d, waiting %d",
			flaps, d, gaps, gs.Open, gs.Causes, hs.HealthHeld, len(hs.Waiting))
		if u := used() - collected; u >= quota-col {
			return fmt.Errorf("after %d flaps the platform class holds %d bytes besides collection's, at or past the ceiling %d", flaps, u, quota-col)
		}
		// No heartbeat follows another within HeartbeatGapMax, so no chain
		// of current heartbeats shows capture, and the gap the start opened
		// stands, joined by each connection's end: the flaps add causes,
		// not records.
		if !gs.Open || !strings.Contains(gs.Causes, sensorlink.CauseLink) || gaps > 2*sensorlink.GapOtherPerHour {
			return fmt.Errorf("after %d flaps: the gap open %v, causes %q, %d records written; want it open, joined by link, within the budget",
				flaps, gs.Open, gs.Causes, gaps)
		}
		if !noCeiling && (hs.HealthHeld == 0 || len(hs.Waiting) == 0) {
			return errors.New("no sensor event was held at the ceiling: the leg did not reach it")
		}
		// C is reckoned in records of SensorHealthRecordBytes: collecting's
		// appends to the health stream are some of them, and the rest
		// commit now.
		for i := recs; i < int(col/node.SensorHealthRecordBytes); i++ {
			if _, err := r.Log(node.HealthStream).Append(bg, sized(node.SensorHealthRecordBytes-96)); err != nil {
				return fmt.Errorf("after %d flaps, collection's record %d of its need was refused: %v", flaps, i, err)
			}
		}
		return nil
	}
	if err := run(false, 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	err := run(true, 20*time.Minute)
	if err == nil {
		t.Fatal("control 1, the ceiling removed: the check passed")
	}
	t.Logf("control 1, the ceiling removed, fails: %v", err)
}
