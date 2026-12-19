package frames

import (
	"errors"
	"fmt"
	"math"
	"time"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe1"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// SensorTickInterval is C13's 10 s (C13 0.2, CH-8): the longest the
// frame stage goes without writing a frame to the engine before it writes
// a clock frame (C13 0.4 section 2.4), and the longest it goes without writing
// its counters to the agent.
const SensorTickInterval = 10 * time.Second

// HolderTick is the socket holder's counters period
// (modules/telemetry/sensor/holder, Tick): the stage retries a clock frame
// it could not stamp after this long.
const HolderTick = time.Second

// StampMargin is subtracted from the time a pipe 1 was seen empty to give
// that interface's watermark (doc.go, "The clock frame's stamp"). It
// covers the kernel's path from the receive timestamp to the socket's
// queue, which this design assumes is shorter.
const StampMargin = 100 * time.Millisecond

// Slot is one capture interface's configuration.
type Slot struct {
	Slot uint8  // the socket holder's slot, which every pipe 1 record carries
	LAN  string // "a", "b", "single" or "unknown", as C13's interfaces[].lan
}

// Config is the stage's configuration.
type Config struct {
	Slots       []Slot
	PRPWindowMS int // prp_window_ms
	PRPEntries  int // prp_table_entries
	// ClockTick is SensorTickInterval in the frame stage's command. 0
	// writes no clock frame: the Q-16 runs use it for their arm without.
	ClockTick time.Duration
	// Overlap is CH-53's lists and flow_idle_s; with no list, no flow is
	// tracked.
	Overlap OverlapConfig
	// Redaction is the redactor's configuration, from the -redaction file.
	// Its zero value is the site's default.
	Redaction RedactConfig
}

// Validate refuses a configuration outside C13's bounds.
func (c *Config) Validate() error {
	if len(c.Slots) == 0 {
		return errors.New("frames: no interface")
	}
	seen := map[uint8]bool{}
	for _, s := range c.Slots {
		if seen[s.Slot] {
			return fmt.Errorf("frames: slot %d twice", s.Slot)
		}
		seen[s.Slot] = true
		switch s.LAN {
		case "a", "b", "single", "unknown":
		default:
			return fmt.Errorf("frames: slot %d: lan %q is not a, b, single or unknown", s.Slot, s.LAN)
		}
	}
	if c.PRPWindowMS < MinPRPWindowMS || c.PRPWindowMS > MaxPRPWindowMS {
		return fmt.Errorf("frames: prp_window_ms %d not in [%d, %d]", c.PRPWindowMS, MinPRPWindowMS, MaxPRPWindowMS)
	}
	if c.PRPEntries < MinPRPTable || c.PRPEntries > MaxPRPTable {
		return fmt.Errorf("frames: prp_table_entries %d not in [%d, %d]", c.PRPEntries, MinPRPTable, MaxPRPTable)
	}
	if c.ClockTick < 0 {
		return errors.New("frames: negative clock tick")
	}
	if err := c.Redaction.validate(); err != nil {
		return err
	}
	return c.Overlap.validate()
}

// Engine is the engine's pipe. Write writes one whole pcap record, or
// nothing when the pipe has no room for it (ok false), and never waits. An
// error ends the stage.
type Engine interface {
	Write(rec []byte) (ok bool, err error)
}

// Agent is the agent's pipe. Write waits until the whole record is
// written (SL-3: the frame stage never drops a record of this pipe). An
// error ends the stage.
type Agent interface {
	Write(b []byte) error
}

// ErrRefused wraps every refusal of a pipe 1 stream: the stream ends, and
// with it the stage.
var ErrRefused = errors.New("frames: pipe 1 refused")

func refused(slot uint8, why string, a ...any) error {
	return fmt.Errorf("%w: slot %d: %s", ErrRefused, slot, fmt.Sprintf(why, a...))
}

// input is one pipe 1's reader state.
type input struct {
	idx     int // its index in Config.Slots, the PRP discard's interface
	cfg     Slot
	asm     *pipe1.Assembler
	buf     []byte // octets read and not yet decoded
	started bool
	read    uint64 // octets read from the pipe so far
	// The watermark (doc.go): the stream offset at which the pipe was last
	// seen empty, and the time taken before that read; and the time of the
	// last empty read before the holder's last counters record began.
	emptyOff  uint64
	emptyAt   time.Time
	emptySet  bool
	before    time.Time
	beforeSet bool
	counters  *pipe1.Record // the holder's last counters record
	mark      int64         // every frame stamped at or before this was read, Unix ns; 0 none
	packets   uint64
	bytes     uint64
}

// Stage is the frame stage's work between its pipes (SL-3 item 2): the
// strict pipe 1 reader, the tag put back, the PRP discard, the engine's
// pcap stream with its clock frames, and the agent's counters. It is not
// safe for concurrent use. Its clock is now, which the command sets to
// time.Now; every capture time it compares is the kernel's.
type Stage struct {
	cfg    Config
	now    func() time.Time
	engine Engine
	agent  Agent
	in     map[uint8]*input
	slots  []uint8
	prp    *prp
	red    *Redactor
	ovl    *overlap // nil when no flow is tracked
	l2     *l2table // the layer-2 first sights (CH-70, CH-71)
	tagbuf []byte
	recbuf []byte
	p3     []byte
	// redacted, when set, is told each frame as the redactor left it, with
	// its number in the stage's count. Tests set it; part (3) writes the
	// ring from it.
	redacted func(n uint64, red []byte, reds []Redaction)

	packets, bytes, dropsDecoder, clockFrames, behindClock uint64
	lastFrameNS                                            uint64
	lastTS                                                 uint64 // the time of the last record written to the engine
	lastClockTS                                            uint64
	nextClock, nextCounters                                time.Time
	headerDone                                             bool
}

// NewStage makes a stage. cfg must pass Validate.
func NewStage(cfg Config, now func() time.Time, engine Engine, agent Agent) (*Stage, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	s := &Stage{cfg: cfg, now: now, engine: engine, agent: agent, in: map[uint8]*input{},
		prp:    newPRP(cfg.PRPWindowMS, cfg.PRPEntries, holds(cfg.Slots)),
		tagbuf: make([]byte, pipe1.MaxCapLen+TagLen),
		recbuf: make([]byte, pcapRecordLen+pipe1.MaxCapLen+TagLen),
		p3:     make([]byte, pipe3.RecordLen)}
	for i, sl := range cfg.Slots {
		s.in[sl.Slot] = &input{idx: i, cfg: sl}
		s.slots = append(s.slots, sl.Slot)
	}
	s.ovl = newOverlap(cfg.Overlap, s.overlapRecord)
	s.red = NewRedactor(cfg.Redaction)
	if s.ovl != nil {
		s.ovl.prompts = s.red.prompts
	}
	t := now()
	s.l2 = newL2Table(t)
	s.nextClock, s.nextCounters = t.Add(cfg.ClockTick), t
	return s, nil
}

// holds says which interfaces hold the PRP discard's expiry: those
// configured a or b.
func holds(slots []Slot) []bool {
	h := make([]bool, len(slots))
	for i, s := range slots {
		h[i] = s.LAN == "a" || s.LAN == "b"
	}
	return h
}

// Begin writes the engine's pcap header and the agent's start record. The
// engine's pipe is empty, so the header is written whole.
func (s *Stage) Begin() error {
	var st [pipe3.StartLen]byte
	if _, err := pipe3.EncodeStart(st[:]); err != nil {
		return err
	}
	if err := s.agent.Write(st[:]); err != nil {
		return err
	}
	ok, err := s.engine.Write(pcapHeader())
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("frames: no room for the pcap header in an empty pipe")
	}
	s.headerDone = true
	return nil
}

// Empty says that a read of slot's pipe 1 found it empty, and that at was
// taken before that read began. Every record read later was written after
// at.
func (s *Stage) Empty(slot uint8, at time.Time) {
	in := s.in[slot]
	in.emptyOff, in.emptyAt, in.emptySet = in.read, at, true
}

// Read takes the next octets read from slot's pipe 1. An error ends the
// stream and the stage.
func (s *Stage) Read(slot uint8, b []byte) error {
	in := s.in[slot]
	if in == nil {
		return fmt.Errorf("frames: no slot %d", slot)
	}
	in.read += uint64(len(b))
	in.buf = append(in.buf, b...)
	if !in.started {
		if len(in.buf) < pipe1.StartLen {
			return nil
		}
		st, err := pipe1.DecodeStart(in.buf)
		if err != nil {
			return refused(slot, "start record: %v", err)
		}
		if st.Slot != slot {
			return refused(slot, "the start record names slot %d", st.Slot)
		}
		in.asm, in.started = pipe1.NewAssembler(st), true
		in.buf = in.buf[pipe1.StartLen:]
	}
	off := 0
	for off < len(in.buf) {
		r, n, err := pipe1.Decode(in.buf[off:])
		if errors.Is(err, pipe1.ErrShort) {
			break
		}
		if err != nil {
			return refused(slot, "%v", err)
		}
		// The record's first octet's offset in the stream.
		at := in.read - uint64(len(in.buf)-off)
		off += n
		out, done, err := in.asm.Add(r)
		if err != nil {
			return refused(slot, "%v", err)
		}
		if !done {
			continue
		}
		if out.Kind == pipe1.KindCounters {
			if err := s.holderCounters(in, out, at); err != nil {
				return err
			}
			continue
		}
		if err := s.frame(in, &out); err != nil {
			return err
		}
	}
	in.buf = append(in.buf[:0], in.buf[off:]...)
	return nil
}

// End says that slot's pipe 1 reached end-of-input. A stream that ends
// inside a record, or before its start record, is refused. Either way the
// stage ends: the caller writes the last counters (Finish) and exits.
func (s *Stage) End(slot uint8) error {
	in := s.in[slot]
	if !in.started {
		return refused(slot, "end-of-input before the start record")
	}
	if len(in.buf) != 0 {
		return refused(slot, "end-of-input inside a record (%d octets)", len(in.buf))
	}
	return nil
}

// holderCounters takes a socket holder's counters record, which began at
// stream offset at. Its counts never fall within a stream. With the
// counters record before it, it can move the interface's watermark
// (doc.go): to the time of an empty read taken before that earlier record
// began, less StampMargin.
func (s *Stage) holderCounters(in *input, r pipe1.Record, at uint64) error {
	if p := in.counters; p != nil {
		if r.Received < p.Received || r.DropsHolder < p.DropsHolder || r.FramesOverlong < p.FramesOverlong ||
			r.FramesOutgoing < p.FramesOutgoing || r.DropsDriver < p.DropsDriver {
			return refused(in.cfg.Slot, "a holder count fell")
		}
		if r.Received == p.Received && in.beforeSet {
			if m := in.before.UnixNano() - StampMargin.Nanoseconds(); m > in.mark {
				in.mark = m
				s.prp.advance(in.idx, m)
			}
		}
	}
	c := r
	in.counters = &c
	in.before, in.beforeSet = in.emptyAt, in.emptySet && at >= in.emptyOff
	return nil
}

// frame takes one whole frame from pipe 1.
func (s *Stage) frame(in *input, r *pipe1.Record) error {
	if r.TimeNS/1e9 > math.MaxUint32 {
		return refused(in.cfg.Slot, "a receive time a pcap record cannot hold")
	}
	wl := wireLen(r)
	if wl > math.MaxUint32 {
		return refused(in.cfg.Slot, "a wire length of %d octets a pcap record cannot hold", wl)
	}
	f, ok := putTag(s.tagbuf, r, r.Data)
	if !ok {
		return refused(in.cfg.Slot, "a tagged frame of %d octets", len(r.Data))
	}
	in.packets++
	in.bytes += wl
	s.packets++
	s.bytes += wl
	s.lastFrameNS = max(s.lastFrameNS, r.TimeNS)
	s.prp.advance(in.idx, int64(r.TimeNS))
	if !s.prp.judge(f, int64(r.TimeNS), in.cfg.LAN) {
		return nil
	}
	// The frame as redaction leaves it, for each frame the discard passes
	// (D1's 7320822731 Q5), whether or not the engine's pipe takes it: the
	// redactor's flows follow the stream. The ring of S3b part (3) will hold
	// these octets.
	red, reds := s.red.Frame(f, min(len(f), pipe3.MaxCapturedLen), int64(r.TimeNS))
	if s.redacted != nil {
		s.redacted(s.packets, red, reds)
	}
	// A layer-2 first sight, from what pipe 1 carried after the discard,
	// whether or not the engine's pipe takes the frame (CH-70 section 3.1).
	if err := s.firstSight(in.cfg.Slot, r.TimeNS, f, red, wl); err != nil {
		return err
	}
	// The overlap records due at this frame, and its own, before the
	// frame is written (CH-53, "The order of a record and its end").
	if s.ovl != nil {
		us := int64(r.TimeNS / 1e3)
		if err := s.ovl.advance(us); err != nil {
			return err
		}
		if err := s.ovl.frame(f, us); err != nil {
			return err
		}
	}
	ok, err := s.write(r.TimeNS, wl, f)
	if err != nil {
		return err
	}
	if !ok {
		s.dropsDecoder++
		return nil
	}
	if r.TimeNS < s.lastClockTS {
		s.behindClock++ // a frame written behind a clock frame
	}
	s.lastTS = max(s.lastTS, r.TimeNS)
	s.nextClock = s.now().Add(s.cfg.ClockTick)
	return nil
}

// write writes one record to the engine. frame refuses a time or a length
// a pcap record cannot hold before it counts the frame, and a clock frame's
// stamp is a time this stage took, so pcapRecord's refusal is not a
// refusal of pipe 1: it would be this stage's fault, and ends the stage.
func (s *Stage) write(ns, orig uint64, data []byte) (bool, error) {
	n, ok := pcapRecord(s.recbuf, ns, orig, data)
	if !ok {
		return false, errors.New("frames: a pcap record the stage cannot write")
	}
	return s.engine.Write(s.recbuf[:n])
}

// Tick does what is due at now: a clock frame after ClockTick with no
// frame written (C13 0.4 section 2.4), and the counters to the agent at least
// once per HolderTick. It returns when it is next due.
func (s *Stage) Tick(now time.Time) (time.Time, error) {
	if s.cfg.ClockTick > 0 && !now.Before(s.nextClock) {
		if err := s.clock(now); err != nil {
			return time.Time{}, err
		}
	}
	if !now.Before(s.nextCounters) {
		if err := s.Finish(); err != nil {
			return time.Time{}, err
		}
		s.nextCounters = now.Add(HolderTick)
	}
	next := s.nextCounters
	if s.cfg.ClockTick > 0 && s.nextClock.Before(next) {
		next = s.nextClock
	}
	return next, nil
}

// clock writes a clock frame stamped with the lowest watermark over every
// interface, when that is later than the last time written (doc.go). With
// no such watermark, or no room in the engine's pipe, it writes none and
// tries again after HolderTick.
func (s *Stage) clock(now time.Time) error {
	s.nextClock = now.Add(HolderTick)
	var t int64
	for i, slot := range s.slots {
		m := s.in[slot].mark
		if i == 0 || m < t {
			t = m
		}
	}
	if t <= 0 || uint64(t) <= s.lastTS {
		return nil
	}
	// A clock frame moves the engine's clock as any frame does, so the
	// idle cuts due at its stamp are written before it.
	if s.ovl != nil {
		if err := s.ovl.advance(t / 1e3); err != nil {
			return err
		}
	}
	ok, err := s.write(uint64(t), uint64(len(clockFrame)), clockFrame)
	if err != nil || !ok {
		return err // a clock frame not written is not a frame lost: nothing counts it
	}
	s.clockFrames++
	s.lastTS, s.lastClockTS = uint64(t), uint64(t)
	s.nextClock = now.Add(s.cfg.ClockTick)
	return nil
}

// Finish writes the counters to the agent: the stage's record, then one
// for each interface. The command calls it at the end too, so the last
// counts reach the agent.
func (s *Stage) Finish() error {
	st := pipe3.Record{Kind: pipe3.KindStage}
	st.W[pipe3.SPackets], st.W[pipe3.SBytes], st.W[pipe3.SDropsDecoder] = s.packets, s.bytes, s.dropsDecoder
	p := &s.prp.prpCounts
	st.W[pipe3.SPRPDiscards], st.W[pipe3.SPRPMismatched], st.W[pipe3.SPRPTableFull] = p.Discards, p.Mismatched, p.TableFull
	st.W[pipe3.SPRPTagDiffers], st.W[pipe3.SPRPWrongLAN] = p.TagDiffers, p.WrongLAN
	st.W[pipe3.SClockFrames], st.W[pipe3.SBehindClock] = s.clockFrames, s.behindClock
	st.W[pipe3.SLANsSeen], st.W[pipe3.SLastFrameNS], st.W[pipe3.SPRPUnchecked] = p.LANsSeen, s.lastFrameNS, p.Unchecked
	if s.ovl != nil {
		st.W[pipe3.SOverlapTableFull] = s.ovl.TableFull
	}
	if err := s.send(&st); err != nil {
		return err
	}
	lc := pipe3.Record{Kind: pipe3.KindL2Counts}
	lc.W[pipe3.CEvictions], lc.W[pipe3.CDeferred] = s.l2.Evictions, s.l2.Deferred
	if err := s.send(&lc); err != nil {
		return err
	}
	for _, slot := range s.slots {
		in := s.in[slot]
		r := pipe3.Record{Kind: pipe3.KindInterface, Slot: slot}
		r.W[pipe3.IPackets], r.W[pipe3.IBytes] = in.packets, in.bytes
		if c := in.counters; c != nil {
			r.Flags = pipe3.FlagHolder
			r.W[pipe3.IReceived], r.W[pipe3.IDropsHolder], r.W[pipe3.IFramesOverlong] = c.Received, c.DropsHolder, c.FramesOverlong
			r.W[pipe3.IFramesOutgoing], r.W[pipe3.IDropsDriver] = c.FramesOutgoing, c.DropsDriver
		}
		if err := s.send(&r); err != nil {
			return err
		}
	}
	return nil
}

// overlapRecord writes one overlap record, with the counters immediately
// before it (SL-3, "The order").
func (s *Stage) overlapRecord(r overlapRecord) error {
	if err := s.Finish(); err != nil {
		return err
	}
	p := r.encode()
	return s.send(&p)
}

// Flush writes the record of every open portion, at the end of input
// (CH-53). The command calls it before its last Finish.
func (s *Stage) Flush() error {
	if s.ovl == nil {
		return nil
	}
	return s.ovl.flush()
}

func (s *Stage) send(r *pipe3.Record) error {
	n, err := r.Encode(s.p3)
	if err != nil {
		return err
	}
	return s.agent.Write(s.p3[:n])
}
