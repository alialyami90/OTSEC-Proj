package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// ErrNoBatch: no whole counters batch carrying every socket holder's
// counts has been read yet, so no heartbeat can state the counts. Until
// one has, the agent writes no heartbeat; the node sees none and says so
// (CH-31's coverage unknown), and none states a count as 0 that is not
// known.
var ErrNoBatch = errors.New("agent: no whole counters batch with every socket holder's counts yet")

// ErrBatch ends the stream: an interface record that follows no stage
// record of its batch, or one of a slot the configuration does not name.
var ErrBatch = errors.New("agent: an interface record outside a counters batch, or of a slot not configured")

// batch is the frame stage's last whole counters batch. The stage writes
// one batch at a time (frames' Finish): its stage record, the first-sight
// counts, then one interface record for each slot. A heartbeat is built
// from a whole batch only, so counters.packets and every
// interfaces[].packets come from one moment of the stage and sum as CH-31
// requires. The first-sight counts are the batch's too (D6's N1 on
// #925): a batch that carries none keeps the last whole batch's, which
// never fall.
type batch struct {
	slots      []uint8
	open       bool
	stage      pipe3.Record
	counts     Counts
	in         map[uint8]pipe3.Record
	whole      bool
	lastSt     pipe3.Record
	lastCounts Counts
	lastIn     map[uint8]pipe3.Record
}

func (b *batch) take(r pipe3.Record) error {
	switch r.Kind {
	case pipe3.KindStage:
		b.open, b.stage, b.counts, b.in = true, r, b.lastCounts, map[uint8]pipe3.Record{}
	case pipe3.KindL2Counts:
		if b.open {
			b.counts.l2(r)
		}
	case pipe3.KindInterface:
		if !b.open || !slices.Contains(b.slots, r.Slot) {
			return ErrBatch
		}
		b.in[r.Slot] = r
		if len(b.in) == len(b.slots) {
			b.whole, b.lastSt, b.lastCounts, b.lastIn, b.open = true, b.stage, b.counts, b.in, false
		}
	}
	return nil
}

// EngineCounts are a heartbeat's counts that the engine's lines give,
// which S4 part 2's PR 3 maps, and two of the frame stage's that pipe 3
// does not carry yet (redactions and logins_not_placed, C13 0.2 CH-26;
// S3b part (2)). Until then the command leaves them 0.
type EngineCounts struct {
	DecoderErrors, SessionsUnparsed, TableEvictions, DNP3PendingOverflows, DNP3SeqReused uint64

	Redactions, LoginsNotPlaced uint64

	EngineLinesRefused, DNP3ResyncOverflow uint64
}

// Run is one run of the agent over pipe 3 (SL-14: any end of pipe 3 ends
// it). It dispatches each record to Pipe and to the counters batch, and
// builds the run's heartbeats.
type Run struct {
	SensorID, RunID string
	Coverage        netobs.Coverage // the run's statement; Heartbeat sets prp.lans_seen and degraded
	Pipe            Pipe
	Engine          EngineCounts

	// L2Read counts the layer-2 first sights read. Their records cite a
	// ring frame, which S4 part 2's PR 3 builds, so this code writes none.
	L2Read uint64

	batch batch
	prev  map[string]uint64 // the counts degraded compares, at the last heartbeat
}

// NewRun starts a run: slots[i] is cov.Interfaces[i]'s slot on pipe 3.
func NewRun(sensorID, runID string, cov netobs.Coverage, slots []uint8, j *Join) *Run {
	r := &Run{SensorID: sensorID, RunID: runID, Coverage: cov, Pipe: Pipe{Join: j}}
	r.batch.slots, r.prev = slots, map[string]uint64{}
	return r
}

// Take dispatches one record read from pipe 3. An error ends the stream.
func (r *Run) Take(rec pipe3.Record) error {
	if err := r.batch.take(rec); err != nil {
		return err
	}
	l2, err := r.Pipe.Take(rec)
	if l2 != nil {
		r.L2Read++
	}
	return err
}

func u64p(v uint64) *uint64 { return &v }

// lans is prp.lans_seen from the stage's LANsSeen bits.
func lans(w uint64) []string {
	out := []string{}
	if w&pipe3.LANA != 0 {
		out = append(out, "a")
	}
	if w&pipe3.LANB != 0 {
		out = append(out, "b")
	}
	return out
}

// Heartbeat builds the heartbeat numbered seq at time at, from the last
// whole counters batch, with interface_check check and carriers[i] the
// carrier of Coverage.Interfaces[i] (C13 §6, with 0.2 to 0.6's keys). The
// link's counts (closes, taken_ahead, sync_late, entries_unreadable,
// drops_channel) are 0: this code opens no link and keeps no buffer (S5).
// egress_check is never written: the agent holds no capability to read
// the egress rule (CH-27; W-6). ring_oldest_utc is not written: there is
// no ring yet (S3b part (3)). coverage.degraded names each count that
// rose since the previous heartbeat of the run, or since its start, and
// interface-bound while check is bound.
func (r *Run) Heartbeat(seq uint64, at time.Time, check string, carriers []string) (*netobs.Heartbeat, error) {
	if !r.batch.whole {
		return nil, ErrNoBatch
	}
	w, in, cnt := &r.batch.lastSt.W, r.batch.lastIn, r.batch.lastCounts
	var drv, hold, over, out uint64
	ifs := make([]netobs.InterfaceCount, len(r.batch.slots))
	for i, s := range r.batch.slots {
		x := in[s]
		if x.Flags&pipe3.FlagHolder == 0 {
			return nil, ErrNoBatch
		}
		drv += x.W[pipe3.IDropsDriver]
		hold += x.W[pipe3.IDropsHolder]
		over += x.W[pipe3.IFramesOverlong]
		out += x.W[pipe3.IFramesOutgoing]
		ifs[i] = netobs.InterfaceCount{Name: r.Coverage.Interfaces[i].Name, Carrier: carriers[i], Packets: x.W[pipe3.IPackets]}
	}
	e := r.Engine
	var k netobs.Counters
	k.Packets, k.Bytes, k.DropsDriver, k.DropsDecoder = w[pipe3.SPackets], w[pipe3.SBytes], u64p(drv), w[pipe3.SDropsDecoder]
	k.DecoderErrors, k.SessionsUnparsed, k.TableEvictions = e.DecoderErrors, e.SessionsUnparsed, e.TableEvictions
	k.DNP3PendingOverflows, k.DNP3SeqReused, k.PRPDiscards = e.DNP3PendingOverflows, e.DNP3SeqReused, w[pipe3.SPRPDiscards]
	k.Redactions, k.LoginsNotPlaced = e.Redactions, e.LoginsNotPlaced
	k.DropsHolder, k.FramesOverlong, k.FramesOutgoing = u64p(hold), u64p(over), u64p(out)
	k.PRPMismatched, k.PRPTableFull = u64p(w[pipe3.SPRPMismatched]), u64p(w[pipe3.SPRPTableFull])
	k.PRPTagDiffers, k.PRPWrongLAN = u64p(w[pipe3.SPRPTagDiffers]), u64p(w[pipe3.SPRPWrongLAN])
	k.EngineLinesRefused, k.PRPUnchecked = u64p(e.EngineLinesRefused), u64p(w[pipe3.SPRPUnchecked])
	// The counts coverage.degraded names by a rise (C13 0.1 §3.3, 0.6
	// CH-71), by their degraded value.
	now := map[string]uint64{"drops-driver": drv, "drops-decoder": k.DropsDecoder, "drops-channel": k.DropsChannel, "decoder-errors": k.DecoderErrors, "sessions-unparsed": k.SessionsUnparsed, "table-evictions": k.TableEvictions, "dnp3-pending-overflow": k.DNP3PendingOverflows, netobs.DegradedFirstSightsDeferred: cnt.Deferred()}
	cov := r.Coverage
	cov.PRP.LANsSeen = lans(w[pipe3.SLANsSeen])
	cov.Degraded = []string{}
	for _, d := range netobs.Degraded {
		if d == "interface-bound" {
			if check == CheckBound {
				cov.Degraded = append(cov.Degraded, d)
			}
		} else if now[d] > r.prev[d] {
			cov.Degraded = append(cov.Degraded, d)
		}
	}
	z := func() *uint64 { return new(uint64) }
	h := &netobs.Heartbeat{Schema: HeartbeatSchema, Type: netobs.TypeHeartbeat, SensorID: r.SensorID, RunID: r.RunID}
	h.Seq, h.AtUTC = strconv.FormatUint(seq, 10), at.UTC().Format("2006-01-02T15:04:05.000000000Z")
	h.Coverage, h.Counters, h.InterfaceCheck, h.Interfaces = cov, k, check, ifs
	a := &netobs.Agent{TakenAhead: z(), SyncLate: z(), EntriesUnreadable: z()}
	c := &a.Closes
	c.Handshake, c.NodeHello, c.NodeHelloTimeout, c.Binding, c.Ack, c.Type = z(), z(), z(), z(), z(), z()
	c.Idle, c.FrameTooLarge, c.Superseded, c.RunComplete, c.Shutdown = z(), z(), z(), z(), z()
	a.OverlapJoinRefused, a.OverlapUnjoined = u64p(r.Pipe.Join.Refused()), u64p(r.Pipe.Join.Unjoined())
	a.DNP3ResyncOverflow = u64p(e.DNP3ResyncOverflow)
	h.Agent = a
	h.FrameStage = &netobs.FrameStage{OverlapTableFull: u64p(w[pipe3.SOverlapTableFull])}
	cnt.Apply(h)
	r.prev = now
	return h, nil
}

// HeartbeatSchema is the minor the agent stamps and checks its heartbeats
// at: C13 0.7, pinned (D4-161 item 3). C13 0.8 requires its heartbeat's
// counters and CH-84's start check, which the agent does not write yet, so
// the agent writes 0.7 heartbeats, which a 0.8 node reads, until the agent
// PR that writes 0.8's counters and the start check moves this to
// netobs.SelfIdentifier(). Until then no build writes 0.8 without that
// check (C13 0.8 §1.4).
var HeartbeatSchema = netobs.SelfIdentifier()

// encodeHeartbeat is h as the agent writes it: its JSON, checked by the
// node's own decoder on the agent's own minor (HeartbeatSchema), so the
// agent never writes a record the node would refuse.
func encodeHeartbeat(h *netobs.Heartbeat) ([]byte, error) {
	b, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	if _, err := netobs.DecodeFromSensorIn(b, HeartbeatSchema); err != nil {
		return nil, fmt.Errorf("agent: a heartbeat the node would refuse: %w", err)
	}
	return b, nil
}

// CheckStart builds the heartbeat r would write from a batch of zero
// counts and checks it with encodeHeartbeat, so a configuration whose
// coverage statement the node would refuse (a setting outside C13's bounds, say)
// fails the start, not the run's first heartbeat (D6's N2 on #925). It
// changes nothing in r.
func (r *Run) CheckStart() error {
	p := &Run{SensorID: r.SensorID, RunID: r.RunID, Coverage: r.Coverage, Pipe: Pipe{Join: r.Pipe.Join}, prev: map[string]uint64{}}
	p.batch.slots, p.batch.whole, p.batch.lastIn = r.batch.slots, true, map[uint8]pipe3.Record{}
	carriers := make([]string, len(r.batch.slots))
	for i, s := range r.batch.slots {
		p.batch.lastIn[s] = pipe3.Record{Kind: pipe3.KindInterface, Slot: s, Flags: pipe3.FlagHolder}
		carriers[i] = "unknown"
	}
	h, err := p.Heartbeat(1, time.Now(), CheckUnknown, carriers)
	if err != nil {
		return err
	}
	_, err = encodeHeartbeat(h)
	return err
}

// Loop reads pipe 3 from in into r, and writes to out, as C13 channel
// frames, a heartbeat at each tick and one at the end of pipe 3. Each is
// checked by encodeHeartbeat before it is written; one the node would
// refuse ends the loop with nothing written.
// At each heartbeat host gives interface_check and the carriers (CH-27:
// at the start and at each heartbeat). A tick before a whole counters
// batch writes nothing. Loop returns nil at a clean end of pipe 3, and
// ErrNoBatch when pipe 3 ended before any whole batch.
func Loop(r *Run, in io.Reader, out io.Writer, tick <-chan time.Time, now func() time.Time, host Host) error {
	type item struct {
		rec pipe3.Record
		err error
	}
	// Unbuffered: once the reader has read a record, Loop has taken every
	// record two or more before it.
	ch := make(chan item)
	go func() {
		x := NewReader(in)
		for {
			rec, err := x.Next()
			ch <- item{rec, err}
			if err != nil {
				return
			}
		}
	}()
	var seq uint64
	names := make([]string, len(r.Coverage.Interfaces))
	for i, x := range r.Coverage.Interfaces {
		names[i] = x.Name
	}
	beat := func() error {
		carriers := make([]string, len(names))
		for i, n := range names {
			carriers[i] = host.Carrier(n)
		}
		h, err := r.Heartbeat(seq+1, now(), host.Check(names), carriers)
		if err != nil {
			return err
		}
		b, err := encodeHeartbeat(h)
		if err != nil {
			return err
		}
		if err := netobs.WriteFrame(out, b); err != nil {
			return err
		}
		seq++
		return nil
	}
	for {
		select {
		case it := <-ch:
			if it.err == io.EOF {
				return beat()
			}
			if it.err != nil {
				return it.err
			}
			if err := r.Take(it.rec); err != nil {
				return err
			}
		case <-tick:
			if err := beat(); err != nil && !errors.Is(err, ErrNoBatch) {
				return err
			}
		}
	}
}
