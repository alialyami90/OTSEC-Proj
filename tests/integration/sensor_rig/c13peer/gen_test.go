package main

// The fixed-rate source's self-tests (D6, brief P4-4-SB-R2a; gen.go). The
// node's end reads every made record with the product's decoder at 0.3 and
// acks as it goes. Each test has a control that must not show what the test
// shows. Loopback only. Evidence class: CI-Linux and CI-Windows (ci.yml's go
// jobs) and the rig job of a6-sensor-rig.yml, simulated.

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
)

// made is what the node's end read past the run's own records.
type made struct {
	obs   []*netobs.Observation
	hbs   []*netobs.Heartbeat
	seqs  []uint64
	first time.Time
	last  time.Time
}

// readMade reads the current run (the only one in the source) from its
// first record, acking each, until until says so or limit passes, and
// returns the records past base.
func readMade(t *testing.T, j *judge, addr, pin string, base uint64, limit time.Duration, until func(*made) bool) *made {
	t.Helper()
	c, err := j.dial(addr, pin, wait)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	if err := writeJSON(c, nodeHello()); err != nil {
		t.Fatal(err)
	}
	m := &made{}
	var hello *netobs.SensorHello
	end := time.Now().Add(limit)
	for time.Now().Before(end) && !until(m) {
		_ = c.SetReadDeadline(end)
		b, err := netobs.ReadFrame(c)
		if err != nil {
			break
		}
		if hello == nil {
			f, err := netobs.DecodeFromSensor(b)
			if err != nil || f.Hello == nil {
				t.Fatalf("first frame is no hello: %v", err)
			}
			hello = f.Hello
			continue
		}
		f, err := netobs.DecodeFromSensorIn(b, hello.Schema)
		if err != nil {
			t.Fatalf("a record the decoder refused: %v: %s", err, b)
		}
		var seqStr string
		switch {
		case f.Tick != nil:
			continue
		case f.Heartbeat != nil:
			seqStr = f.Heartbeat.Seq
		default:
			seqStr = f.Observation.Seq
		}
		seq := num(seqStr)
		if seq > base {
			if f.Heartbeat != nil {
				m.hbs = append(m.hbs, f.Heartbeat)
			} else {
				m.obs = append(m.obs, f.Observation)
			}
			m.seqs = append(m.seqs, seq)
			if m.first.IsZero() {
				m.first = time.Now()
			}
			m.last = time.Now()
		}
		a := map[string]any{"schema": nodeSchema, "type": "ack", "run_counter": hello.RunCounter, "run_id": hello.RunID,
			"seq": strconv.FormatUint(seq, 10)}
		if err := writeJSON(c, a); err != nil {
			break
		}
	}
	return m
}

// genPeer is a source holding only the current run, with gen on it.
func genPeer(t *testing.T, j *judge, g *Gen) (*Peer, string, *events, uint64) {
	t.Helper()
	runs, _ := testRuns(t)
	cur := runs[len(runs)-1]
	p, addr, ev := startPeer(t, j, Faults{}, func(c *Config) {
		c.Runs, c.Gen = []*run{cur}, g
	})
	return p, addr, ev, uint64(len(cur.Records))
}

// At the link's full rate (Rate 0), the made flow starts are each a flow of
// their own, both to the asset's address and between two addresses no asset
// holds, numbered on from the run's own records with no gap, and read by the
// product's decoder; a heartbeat comes every HeartbeatEvery, each following
// the last. Control: a source without the generator sends nothing past the
// run's own records.
func TestGenFloodAtFullRate(t *testing.T) {
	j := newJudge(t)
	g := &Gen{Observations: true, HeartbeatEvery: 200 * time.Millisecond}
	p, addr, _, base := genPeer(t, j, g)
	m := readMade(t, j, addr, p.Pin, base, 10*time.Second, func(m *made) bool { return len(m.obs) >= 5000 && len(m.hbs) >= 3 })
	sports, resolved, unresolved := map[uint32]bool{}, 0, 0
	for _, o := range m.obs {
		if o.Flow == nil || o.Flow.Phase != "start" || o.IP == nil || o.IP.Sport == nil {
			t.Fatalf("a made observation that is no flow start: %+v", o)
		}
		sports[uint32(*o.IP.Sport)] = true
		switch {
		case o.IP.Dst == "192.0.2.20":
			resolved++
		case strings.HasPrefix(o.IP.Src, "198.18.") && strings.HasPrefix(o.IP.Dst, "198.19."):
			unresolved++
		default:
			t.Fatalf("a made flow between %s and %s", o.IP.Src, o.IP.Dst)
		}
	}
	for i, s := range m.seqs {
		if s != base+uint64(i)+1 {
			t.Fatalf("made record %d has seq %d, want %d: a gap", i, s, base+uint64(i)+1)
		}
	}
	for i := 1; i < len(m.hbs); i++ {
		if err := m.hbs[i].Follows(m.hbs[i-1]); err != nil {
			t.Fatalf("heartbeat %d: %v", i, err)
		}
	}
	rate := float64(len(m.obs)) / m.last.Sub(m.first).Seconds()
	t.Logf("MEASURED full rate on loopback: %d flow starts (%d to the asset's address, %d unresolved, %d source ports) and %d heartbeats in %s, %.0f a second",
		len(m.obs), resolved, unresolved, len(sports), len(m.hbs), m.last.Sub(m.first).Round(time.Millisecond), rate)
	if len(m.obs) < 5000 || resolved == 0 || unresolved == 0 || len(m.hbs) < 3 {
		t.Fatalf("made %d observations (%d resolved, %d unresolved) and %d heartbeats", len(m.obs), resolved, unresolved, len(m.hbs))
	}

	j2 := newJudge(t)
	p2, addr2, _, base2 := genPeer(t, j2, nil)
	m2 := readMade(t, j2, addr2, p2.Pin, base2, time.Second, func(*made) bool { return false })
	t.Logf("CONTROL no generator: %d records past the run's own %d in 1 s", len(m2.seqs), base2)
	if len(m2.seqs) != 0 {
		t.Fatalf("without the generator the source sent %d records past the run", len(m2.seqs))
	}
}

// A fixed rate is kept: over about two seconds, the made flow starts are
// within a fifth of Rate a second. Control: twice the rate makes about twice
// as many.
func TestGenFixedRate(t *testing.T) {
	count := func(rate float64) (int, time.Duration) {
		j := newJudge(t)
		p, addr, _, base := genPeer(t, j, &Gen{Rate: rate, Observations: true})
		start := time.Now()
		m := readMade(t, j, addr, p.Pin, base, 2*time.Second, func(*made) bool { return false })
		return len(m.obs), time.Since(start)
	}
	n1, d1 := count(500)
	n2, d2 := count(1000)
	r1, r2 := float64(n1)/d1.Seconds(), float64(n2)/d2.Seconds()
	t.Logf("MEASURED rate 500: %d in %s (%.0f a second); CONTROL rate 1000: %d in %s (%.0f a second)", n1, d1, r1, n2, d2, r2)
	if r1 < 400 || r1 > 600 {
		t.Fatalf("rate 500 sent %.0f a second", r1)
	}
	if r2 < 1.5*r1 {
		t.Fatalf("rate 1000 sent %.0f a second against %.0f at 500", r2, r1)
	}
}

// The labelled records are made once, in their order, at the next record
// after Mark, with the source's events naming their seqs and when each was
// sent; their times are the source's clock, not the capture's. Control:
// without Mark none is made.
func TestGenLabelledAtMark(t *testing.T) {
	runs, _ := testRuns(t)
	var lab []json.RawMessage
	for _, b := range runs[2].Records { // dnp3-sa-failed-master
		if !strings.Contains(string(b), `"type": "heartbeat"`) && !strings.Contains(string(b), `"type":"heartbeat"`) {
			lab = append(lab, b)
		}
	}
	j := newJudge(t)
	g := &Gen{Observations: true, Rate: 200, Labelled: lab}
	p, addr, ev, base := genPeer(t, j, g)
	go func() {
		time.Sleep(300 * time.Millisecond)
		g.Mark()
	}()
	m := readMade(t, j, addr, p.Pin, base, 5*time.Second, func(m *made) bool {
		n := 0
		for _, o := range m.obs {
			if o.Function != nil && o.Function.SA == "failed" {
				n++
			}
		}
		return n > 0 && len(m.obs) > 200
	})
	var failed []*netobs.Observation
	for _, o := range m.obs {
		if o.Function != nil && o.Function.SA == "failed" {
			failed = append(failed, o)
		}
	}
	madeEv, sentEv := ev.waitFor(t, "labelled-made", 1), ev.waitFor(t, "labelled-sent", len(lab))
	t.Logf("MEASURED mark: %d labelled records made at seqs %v to %v, %d sent; the SA failure's made_utc %s", len(lab),
		madeEv[0]["first_seq"], madeEv[0]["last_seq"], len(sentEv), failed[0].MadeUTC)
	if len(failed) != 1 || len(sentEv) != len(lab) || strings.HasPrefix(failed[0].MadeUTC, "2025-") {
		t.Fatalf("labelled: %d SA failures read, %d sent events, made_utc %s", len(failed), len(sentEv), failed[0].MadeUTC)
	}

	j2 := newJudge(t)
	g2 := &Gen{Observations: true, Rate: 200, Labelled: lab}
	p2, addr2, _, base2 := genPeer(t, j2, g2)
	m2 := readMade(t, j2, addr2, p2.Pin, base2, time.Second, func(*made) bool { return false })
	n := 0
	for _, o := range m2.obs {
		if o.Function != nil {
			n++
		}
	}
	t.Logf("CONTROL no mark: %d function records among %d made", n, len(m2.obs))
	if n != 0 {
		t.Fatalf("without a mark %d labelled records were made", n)
	}
}

// After Mark, the labelled records take the seq the session sends next,
// ahead of every made record not yet sent, which keep their order behind
// them; so only what is already on the link is ahead of the case (section
// 1.9 item 8 (a)). Control: with every made record sent, they come after
// the last, and none is moved.
func TestGenLabelledAheadOfUnsent(t *testing.T) {
	runs, _ := testRuns(t)
	var lab []json.RawMessage
	for _, b := range runs[2].Records { // dnp3-sa-failed-master
		if !strings.Contains(string(b), `"type": "heartbeat"`) && !strings.Contains(string(b), `"type":"heartbeat"`) {
			lab = append(lab, b)
		}
	}
	cur := runs[len(runs)-1]
	place := func(sent uint64) (*Gen, Event) {
		var made []Event
		g := &Gen{Observations: true, Labelled: lab, Event: func(e Event) { made = append(made, e) }}
		if err := g.attach(cur); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		g.begin(now)
		g.extend(now, g.base+1, true) // one batch made, none sent
		g.Mark()
		g.extend(now, g.base+1+sent, false)
		if len(made) != 1 {
			t.Fatalf("%d labelled-made events", len(made))
		}
		return g, made[0]
	}
	kinds := func(g *Gen) string {
		var b strings.Builder
		for _, e := range g.made {
			b.WriteByte(e.kind)
		}
		return b.String()
	}
	g, ev := place(10)
	ks := kinds(g)
	want := strings.Repeat("o", 10) + strings.Repeat("l", len(lab)) + strings.Repeat("o", 246)
	_, labelled, err := g.record(g.base + 11)
	t.Logf("MEASURED 10 of 256 made records sent at the mark: labelled-made %v", ev)
	if ks != want || ev["first_seq"] != g.base+11 || ev["moved_behind"] != uint64(246) || err != nil || !labelled {
		t.Fatalf("made %q, event %v, seq %d labelled %v (%v)", ks, ev, g.base+11, labelled, err)
	}
	for k, n := 0, uint64(0); k < len(g.made); k++ {
		if e := g.made[k]; e.kind == 'o' {
			if e.i != n {
				t.Fatalf("made record %d is flow start %d, want %d: the moved records changed order", k, e.i, n)
			}
			n++
		}
	}

	g2, ev2 := place(256)
	t.Logf("CONTROL every made record sent at the mark: labelled-made %v", ev2)
	if kinds(g2) != strings.Repeat("o", 256)+strings.Repeat("l", len(lab)) || ev2["first_seq"] != g2.base+257 || ev2["moved_behind"] != uint64(0) {
		t.Fatalf("control: made %q, event %v", kinds(g2), ev2)
	}
}

// A mark ends the batch the source is sending, so its labelled records go
// ahead of the batch's records not yet sent: up to 255 of a 256-record
// batch. Until the marks are made the reader takes a record a millisecond,
// and the records cite 8 full-size frames, so the source's writes wait
// mid-batch, at a point that differs from mark to mark; of five marks, at
// least one moves markMoves or more (each falls in a batch's last
// markMoves records with odds 1 in 16). Control: a fixed-rate source has
// no backlog, and moves only what it made since its last send, fewer than
// markMoves at each mark.
func TestGenMarkEndsBatch(t *testing.T) {
	const marks, markMoves = 5, 16
	runs, _ := testRuns(t)
	var lab []json.RawMessage
	for _, b := range runs[2].Records { // dnp3-sa-failed-master
		if !strings.Contains(string(b), `"type": "heartbeat"`) && !strings.Contains(string(b), `"type":"heartbeat"`) {
			lab = append(lab, b)
		}
	}
	moved := func(g *Gen, slow time.Duration) uint64 {
		j := newJudge(t)
		p, addr, ev, base := genPeer(t, j, g)
		var marked atomic.Bool
		go func() {
			// Each mark after the last one's records are made, so that no
			// two marks make one set.
			for k := 1; k <= marks; k++ {
				time.Sleep(300 * time.Millisecond)
				g.Mark()
				ev.waitFor(t, "labelled-made", k)
			}
			time.Sleep(200 * time.Millisecond)
			marked.Store(true)
		}()
		seen, n := 0, 0
		readMade(t, j, addr, p.Pin, base, 20*time.Second, func(m *made) bool {
			if !marked.Load() {
				time.Sleep(slow)
			}
			for ; n < len(m.obs); n++ {
				if m.obs[n].Function != nil && m.obs[n].Function.SA == "failed" {
					seen++
				}
			}
			return seen >= marks
		})
		var out []uint64
		for _, e := range ev.waitFor(t, "labelled-made", marks) {
			v, _ := e["moved_behind"].(uint64)
			out = append(out, v)
		}
		if seen < marks || len(out) != marks {
			t.Fatalf("%d SA failures read and %d labelled-made events, want %d of each", seen, len(out), marks)
		}
		return slices.Max(out)
	}
	full := moved(&Gen{Observations: true, Frames: 8, Labelled: lab}, time.Millisecond)
	fixed := moved(&Gen{Observations: true, Rate: 200, Labelled: lab}, 0)
	t.Logf("MEASURED at the link's full rate, the most made records moved behind a mark's: %d; CONTROL at 200 a second: %d", full, fixed)
	if full < markMoves || fixed >= markMoves {
		t.Fatalf("the most moved behind a mark: full rate %d, fixed rate %d, against %d", full, fixed, markMoves)
	}
}

// The made heartbeats' packets never rise on an interface in Flat, and
// rise on every other. Control: with Flat empty every interface rises.
func TestGenFlatInterfaces(t *testing.T) {
	rises := func(flat map[string]bool) map[string]bool {
		j := newJudge(t)
		p, addr, _, base := genPeer(t, j, &Gen{HeartbeatEvery: 50 * time.Millisecond, Flat: flat})
		m := readMade(t, j, addr, p.Pin, base, 5*time.Second, func(m *made) bool { return len(m.hbs) >= 3 })
		if len(m.hbs) < 3 || len(m.obs) != 0 {
			t.Fatalf("%d heartbeats and %d observations made", len(m.hbs), len(m.obs))
		}
		out := map[string]bool{}
		first, last := m.hbs[0], m.hbs[len(m.hbs)-1]
		for i, f := range last.Interfaces {
			out[f.Name] = f.Packets > first.Interfaces[i].Packets
		}
		return out
	}
	flat, ctl := rises(map[string]bool{"mon0": true}), rises(nil)
	t.Logf("MEASURED mon0 flat: rose %v; CONTROL none flat: rose %v", flat, ctl)
	if flat["mon0"] || !ctl["mon0"] {
		t.Fatalf("flat %v, control %v", flat, ctl)
	}
}

// SetFlat changes the flat interfaces from the next heartbeat made: mon0
// rises before it and not after. Control: the heartbeats made before it
// rose, so a SetFlat that changed nothing would not pass.
func TestGenSetFlat(t *testing.T) {
	j := newJudge(t)
	g := &Gen{HeartbeatEvery: 50 * time.Millisecond}
	p, addr, _, base := genPeer(t, j, g)
	go func() {
		time.Sleep(400 * time.Millisecond)
		g.SetFlat([]string{"mon0"})
	}()
	m := readMade(t, j, addr, p.Pin, base, 5*time.Second, func(m *made) bool { return len(m.hbs) >= 16 })
	var before, after []uint64
	for _, h := range m.hbs {
		if len(before) < 3 {
			before = append(before, h.Interfaces[0].Packets)
		}
	}
	for _, h := range m.hbs[len(m.hbs)-3:] {
		after = append(after, h.Interfaces[0].Packets)
	}
	for i := 1; i < len(m.hbs); i++ {
		if err := m.hbs[i].Follows(m.hbs[i-1]); err != nil {
			t.Fatalf("heartbeat %d after SetFlat: %v", i, err)
		}
	}
	t.Logf("MEASURED mon0's packets in the first heartbeats %v (CONTROL: rising) and in the last %v (flat, at the count it had)", before, after)
	if before[2] <= before[0] || after[2] != after[0] || after[0] < before[2] {
		t.Fatalf("before %v, after %v", before, after)
	}
}

// ResolvedDst replaces the destination of every other flow start, and of no
// other. Control: TestGenFloodAtFullRate, where it is empty and the run's own
// destination is kept.
func TestGenResolvedDst(t *testing.T) {
	j := newJudge(t)
	p, addr, _, base := genPeer(t, j, &Gen{Observations: true, ResolvedDst: "127.0.0.2"})
	m := readMade(t, j, addr, p.Pin, base, 5*time.Second, func(m *made) bool { return len(m.obs) >= 1000 })
	to := map[string]int{}
	for _, o := range m.obs {
		if strings.HasPrefix(o.IP.Dst, "198.19.") {
			to["unresolved"]++
		} else {
			to[o.IP.Dst]++
		}
	}
	t.Logf("MEASURED destinations of %d flow starts: %v", len(m.obs), to)
	if len(to) != 2 || to["127.0.0.2"] == 0 || to["unresolved"] == 0 {
		t.Fatalf("destinations %v", to)
	}
}

// With Frames set, each made flow start cites that many full-size frames,
// which the product's decoder hashes against their citation. Control: the
// template's one 69-octet frame without it (TestGenFloodAtFullRate).
func TestGenFrames(t *testing.T) {
	j := newJudge(t)
	p, addr, _, base := genPeer(t, j, &Gen{Observations: true, Frames: 8})
	m := readMade(t, j, addr, p.Pin, base, 5*time.Second, func(m *made) bool { return len(m.obs) >= 50 })
	for _, o := range m.obs {
		if len(o.Frames) != 8 || o.Citation.FramesTotal != 8 || o.Citation.Frames[7].CapturedLen != FrameBytes {
			t.Fatalf("a made flow start with %d frames: %+v", len(o.Frames), o.Citation)
		}
	}
	t.Logf("MEASURED %d made flow starts, each citing 8 frames of %d octets, read by the decoder", len(m.obs), FrameBytes)
}
