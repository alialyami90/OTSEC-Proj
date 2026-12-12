package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Gen is the fixed-rate record source on the current run (D6, brief
// P4-4-SB-R2a; D4-141 item 5.4): records made from the first hello that
// offers the current run, numbered after the run's own records, so that an
// ack trims them and a resume sends them again as a sensor's buffer does.
//
//   - Observations: a flow start a record, from the run's first flow start,
//     each a flow of its own (its own source port), every other one to
//     ResolvedDst, or the run's own destination when it is empty (in the
//     rig, an asset's address: it resolves), and the rest between two
//     benchmark addresses (RFC 2544, 198.18.0.0/15), which no asset holds.
//     With Frames set, each cites that many full-size frames of its own,
//     FrameBytes octets each (C13's at most MaxCited), in place of the
//     template's: bytes made here, hashed to their citation, not a capture. Rate is how many a second; 0 is
//     as fast as the link takes them: a batch is made whenever the source
//     has sent everything made (section 1.9 item 8 (a), "the link's full
//     rate").
//   - A heartbeat every HeartbeatEvery from the run's last heartbeat, its
//     packets rising on every interface but those in Flat, whose packets
//     never rise (section 1.9 item 8 (c)).
//   - The labelled records, made once after Mark as the next records sent:
//     ahead of every made record not yet sent, so only what is already on
//     the link is ahead of them. GT-PCAP labelled case's observations
//     (section 1.9 item 8 (a)'s case in the middle of the flood).
//
// Stop ends the observations; heartbeats go on. Each record's times are the
// source's clock when it was made, with the faults' ClockOffset. Its event
// says when the labelled records were made and when each was sent.
type Gen struct {
	Rate           float64
	Observations   bool
	HeartbeatEvery time.Duration
	Flat           map[string]bool
	Labelled       []json.RawMessage
	ResolvedDst    string
	Frames         int
	Offset         time.Duration
	Event          func(Event)

	mu      sync.Mutex
	started time.Time
	base    uint64 // the run's own records
	runID   string
	obs     map[string]any
	hb      map[string]any
	hbN     uint64 // heartbeats made
	lastHB  time.Time
	flood   uint64 // observations made
	stopped bool
	mark    bool
	made    []entry
	// The heartbeats' running counts: each interface's packets, in the
	// template's order, and the bytes.
	ifPackets []uint64
	bytes     uint64
}

// entry is one made record: its kind (o, h or l), its index among its kind,
// the source's clock when it was made, and a heartbeat's counts then.
type entry struct {
	kind  byte
	i     uint64
	at    time.Time
	ifp   []uint64
	bytes uint64
}

// attach ties g to run r: its templates from r's records, numbered after
// them. It fails when r has no flow start or no heartbeat to copy.
func (g *Gen) attach(r *run) error {
	g.base, g.runID = uint64(len(r.Records)), r.RunID
	for _, b := range r.Records {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			return err
		}
		if fl, ok := m["flow"].(map[string]any); ok && fl["phase"] == "start" && g.obs == nil {
			g.obs = m
		}
		if m["type"] == "heartbeat" {
			g.hb = m
		}
	}
	if g.obs == nil || g.hb == nil {
		return fmt.Errorf("c13peer: run %d has no flow start or no heartbeat to make records from", r.Counter)
	}
	ifs, _ := g.hb["interfaces"].([]any)
	for _, x := range ifs {
		g.ifPackets = append(g.ifPackets, num64(x.(map[string]any)["packets"]))
	}
	g.bytes = num64(g.hb["counters"].(map[string]any)["bytes"])
	return nil
}

// n is how many records g has made.
func (g *Gen) n() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return uint64(len(g.made))
}

// begin starts the clock at the first hello that offers the run.
func (g *Gen) begin(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.started.IsZero() {
		g.started, g.lastHB = now, now
	}
}

// Mark makes the labelled records the next records sent.
func (g *Gen) Mark() {
	g.mu.Lock()
	g.mark = true
	g.mu.Unlock()
}

// pending reports whether a Mark's records are still to be made. A nil g
// has none.
func (g *Gen) pending() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.mark
}

// SetFlat sets the interfaces whose packets never rise, from the next
// heartbeat made on: each keeps the count it has then.
func (g *Gen) SetFlat(names []string) {
	flat := map[string]bool{}
	for _, n := range names {
		if n != "" {
			flat[n] = true
		}
	}
	g.mu.Lock()
	g.Flat = flat
	g.mu.Unlock()
	g.Event(Event{"event": "flat", "interfaces": names})
}

// Stop ends the observations.
func (g *Gen) Stop() {
	g.mu.Lock()
	g.stopped = true
	g.mu.Unlock()
	g.Event(Event{"event": "flood-stopped", "made": g.n()})
}

// extend makes what is due at now: heartbeats, the labelled records, and
// observations at Rate, or, when caughtUp and Rate is 0, a batch of them.
// next is the seq the session sends next. The labelled records take it and
// the seqs after it, so a made record not yet sent moves behind them; no
// seq at or past next has been committed, since a session starts past the
// node's taken (offer).
func (g *Gen) extend(now time.Time, next uint64, caughtUp bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.started.IsZero() {
		return
	}
	if g.HeartbeatEvery > 0 && now.Sub(g.lastHB) >= g.HeartbeatEvery {
		// Each interface not flat rises by 10 packets, and bytes by 1000
		// when one does; counters.packets is their sum (C13 0.2).
		g.lastHB = now
		ifs, _ := g.hb["interfaces"].([]any)
		rose := false
		for i, x := range ifs {
			if !g.Flat[x.(map[string]any)["name"].(string)] {
				g.ifPackets[i] += 10
				rose = true
			}
		}
		if rose {
			g.bytes += 1000
		}
		g.made = append(g.made, entry{kind: 'h', i: g.hbN, at: now, ifp: append([]uint64(nil), g.ifPackets...), bytes: g.bytes})
		g.hbN++
	}
	if g.mark {
		g.mark = false
		at := uint64(0) // next's index in made
		if next > g.base {
			at = min(next-g.base-1, uint64(len(g.made)))
		}
		lab := make([]entry, len(g.Labelled))
		for j := range lab {
			lab[j] = entry{kind: 'l', i: uint64(j), at: now}
		}
		g.made = slices.Insert(g.made, int(at), lab...)
		first := g.base + at + 1
		g.Event(Event{"event": "labelled-made", "first_seq": first, "last_seq": first + uint64(len(g.Labelled)) - 1,
			"moved_behind": uint64(len(g.made)) - at - uint64(len(lab))})
	}
	if !g.Observations || g.stopped {
		return
	}
	var due uint64
	switch {
	case g.Rate > 0:
		if want := uint64(g.Rate * now.Sub(g.started).Seconds()); want > g.flood {
			due = want - g.flood
		}
	case caughtUp:
		due = 256
	}
	for range due {
		g.made = append(g.made, entry{kind: 'o', i: g.flood, at: now})
		g.flood++
	}
}

// record is the made record seq as bytes, and whether it is labelled.
func (g *Gen) record(seq uint64) ([]byte, bool, error) {
	g.mu.Lock()
	e := g.made[seq-g.base-1]
	g.mu.Unlock()
	t := e.at.Add(g.Offset).UTC().Format("2006-01-02T15:04:05.000000000Z")
	var m map[string]any
	switch e.kind {
	case 'o':
		m = clone(g.obs)
		ip := m["ip"].(map[string]any)
		ip["sport"] = 1024 + e.i%64000
		if e.i%2 == 0 && g.ResolvedDst != "" {
			ip["dst"] = g.ResolvedDst
		}
		if e.i%2 == 1 {
			k := e.i / 2
			ip["src"] = fmt.Sprintf("198.18.%d.%d", k/250%256, k%250+1)
			ip["dst"] = fmt.Sprintf("198.19.%d.%d", k/250%256, k%250+1)
		}
		m["first_utc"], m["last_utc"], m["made_utc"] = t, t, t
		if g.Frames > 0 {
			setFrames(m, e.i, g.Frames)
		}
	case 'h':
		m = clone(g.hb)
		c := m["counters"].(map[string]any)
		ifs, _ := m["interfaces"].([]any)
		var sum uint64
		for i, x := range ifs {
			x.(map[string]any)["packets"] = e.ifp[i]
			sum += e.ifp[i]
		}
		c["packets"], c["bytes"] = sum, e.bytes
		m["at_utc"] = t
	case 'l':
		if err := json.Unmarshal(g.Labelled[e.i], &m); err != nil {
			return nil, false, err
		}
		if _, ok := m["first_utc"]; ok {
			m["first_utc"], m["last_utc"], m["made_utc"] = t, t, t
		}
	}
	m["seq"], m["run_id"] = strconv.FormatUint(seq, 10), g.runID
	b, err := json.Marshal(m)
	return b, e.kind == 'l', err
}

// clone is a deep copy of a JSON object.
func clone(m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

// num64 is a count decoded from JSON (float64) or set here (uint64).
func num64(v any) uint64 {
	switch n := v.(type) {
	case float64:
		return uint64(n)
	case uint64:
		return n
	}
	return 0
}

// FrameBytes is each made frame's length: a full-size Ethernet frame.
const FrameBytes = 1514

// setFrames gives observation m n frames of FrameBytes made from i, each
// cited with its SHA-256, in place of the template's (C13 section 4.2:
// present on a first sight, one per cited frame, in citation order).
func setFrames(m map[string]any, i uint64, n int) {
	ts := m["frames"].([]any)[0].(map[string]any)["ts"]
	var frames, cited []any
	for k := 1; k <= n; k++ {
		b := make([]byte, FrameBytes)
		for j := 0; j < len(b); j += sha256.Size {
			var seed [16]byte
			binary.BigEndian.PutUint64(seed[:8], i)
			binary.BigEndian.PutUint64(seed[8:], uint64(k)<<32|uint64(j))
			h := sha256.Sum256(seed[:])
			copy(b[j:], h[:])
		}
		sum := sha256.Sum256(b)
		frames = append(frames, map[string]any{"n": k, "ts": ts, "data": base64.StdEncoding.EncodeToString(b)})
		cited = append(cited, map[string]any{"n": k, "captured_len": FrameBytes, "wire_len": FrameBytes, "sha256": hex.EncodeToString(sum[:])})
	}
	m["frames"] = frames
	c := m["citation"].(map[string]any)
	c["frames"], c["frames_total"] = cited, n
	if fl, ok := m["flow"].(map[string]any); ok {
		fl["packets"], fl["bytes"] = n, n*FrameBytes
	}
}
