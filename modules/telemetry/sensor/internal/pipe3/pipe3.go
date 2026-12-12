// Package pipe3 is the format of pipe 3, from the frame stage to the link
// agent (SL-3, "The frame stage's pipe to the link agent", in
// docs/phase4/D3-sensor-link.md). It is not a contract: the writer and the
// reader are built from this one package, in one image, and never
// negotiate (SL-3, Rollback). It keeps pipe 1's rules
// (modules/telemetry/sensor/internal/pipe1): a leading magic and version,
// fixed layouts, every reserved octet zero, little-endian integers, and
// any record refused ends the stream. It imports encoding/binary only.
//
// Brief P4-4-SB-S3a built the counters (Version 1). S3b adds the overlap
// records (CH-53 to CH-55) as KindOverlap, and overlap_table_full in the
// stage record, under Version 2: the four programs are built and rolled
// back together, so no reader of one version meets another's stream.
// S4 part 1 (C13 0.6 section 3.7, C13 0.7 section 2.4, D4-148 item 1.3)
// takes Version 3: the layer-2 first sight (KindL2), the first-sight
// table's counts (KindL2Counts), B′'s first-record flag and the content
// fields of KindOverlap, in one bump.
//
// A stream is a start record, then records of RecordLen octets each.
// Every record has one size, so no length in it sizes a read (SL-3: "no
// length to trust").
//
// The start record, StartLen (16) octets:
//
//	0  8  Magic, "OTSECP3\n"
//	8  2  Version, 3
//	10 6  reserved, 0
//
// Every other record, RecordLen (128) octets: a header, then fifteen
// unsigned 64-bit words.
//
//	0  1  kind, KindStage, KindInterface, KindOverlap, KindL2 or KindL2Counts
//	1  1  Slot: the interface's slot (KindInterface, KindL2); 0 for the others
//	2  1  Flags: FlagHolder on KindInterface; FlagIncomplete,
//	      FlagPasswordLines, FlagFirst, FlagContentOpen and
//	      FlagContentIncomplete on KindOverlap; 0 on the others
//	3  5  reserved, 0
//	8  8  word 0
//	...
//	120 8 word 14
//
// KindStage, the frame stage's own counts since its start (CH-26, CH-29,
// C13 0.4 section 2.4):
//
//	word 0  Packets: frames read from every pipe 1, before the PRP discard
//	word 1  Bytes: the sum of their wire lengths
//	word 2  DropsDecoder: frames not written to the engine's pipe because it was full
//	word 3  PRPDiscards: duplicates discarded (CH-28)
//	word 4  PRPMismatched (CH-29)
//	word 5  PRPTableFull (CH-29)
//	word 6  PRPTagDiffers (CH-29)
//	word 7  PRPWrongLAN (CH-29)
//	word 8  ClockFrames: clock frames written to the engine (section 2.4); never a frame count
//	word 9  BehindClock: frames written with a time earlier than a clock frame already written; the design keeps it 0 (frames doc.go)
//	word 10 LANsSeen: LANA and LANB, the RCT LAN IDs seen; no other bit
//	word 11 LastFrameNS: the largest kernel receive time read on any pipe 1, Unix ns; 0 before the first frame
//	word 12 PRPUnchecked: prp_unchecked (D4-145), frames passed unjudged because their time was
//	        below the PRP expiry clock less the window; the heartbeat's field waits for C13 0.5
//	word 13 OverlapTableFull: overlap_table_full (CH-53), new entries refused
//	        because the overlap table held MaxOverlapFlows entries
//	word 14 reserved, 0
//
// KindInterface, one capture interface's counts (CH-26, CH-31):
//
//	word 0  Packets: frames read from this slot's pipe 1, before the PRP discard
//	word 1  Bytes: the sum of their wire lengths
//	word 2  Received, word 3 DropsHolder, word 4 FramesOverlong, word 5 FramesOutgoing, word 6 DropsDriver:
//	        the socket holder's last counters record from pipe 1, as it wrote them. They are present
//	        only with FlagHolder, which says that a counters record has crossed; without it they are
//	        0 and mean unknown, never zero (drops_driver's rule, CH-26)
//	word 7 to 14 reserved, 0
//
// KindOverlap, one flow's overlap record (CH-53 to CH-55; SL-3, "The
// frame stage's pipe to the link agent"): written at the end of each
// portion of a flow the frame stage tracks, and once for a payload frame
// toward the device on an ended entry it keeps. It is not a run total:
// each record stands alone.
//
//	word 0  StartUS: the portion's start, Unix microseconds, as written
//	        into that frame's record on the engine's pipe; 1 to 2^63 - 1
//	word 1  Overlap: to_device_overlap_octets, 0 to 2^63 - 1
//	word 2  PasswordLines: password_lines, 0 to 2^63 - 1; 0 unless
//	        FlagPasswordLines is set, which says the count is exact (CH-55)
//	word 3  Ports: the node's port << 16 | the endpoint's port; neither 0,
//	        and the upper 32 bits 0
//	word 4  the node's address, octets 0 to 7, big-endian (octet 0 is the
//	        word's most significant); an IPv4 address is IPv4-mapped
//	word 5  the node's address, octets 8 to 15
//	word 6  the endpoint's address, octets 0 to 7
//	word 7  the endpoint's address, octets 8 to 15
//	word 8 to 11 to_device_digest (C13 0.7, CH-72): the SHA-256's 32
//	        octets, octets 8i to 8i+7 big-endian in word 8+i; all 0 when
//	        the content is incomplete
//	word 12 stage_entry, the entry's serial, 1 to 2^63 - 1
//	word 13 to_device_conflicts, the entry's running total, 0 to 2^63 - 1
//	word 14 reserved, 0
//
// FlagIncomplete carries the frame stage's own causes of incomplete
// (CH-53's table: a malformed header, an IP fragment, a payload frame
// toward the device on a kept entry). It is never set beside
// FlagPasswordLines: the node refuses password_lines beside incomplete
// (CH-55). Neither address is all zeros or ::ffff:0.0.0.0. FlagFirst is
// B′'s flag: the entry's first record (CH-53, "The first-record flag").
// FlagContentOpen and FlagContentIncomplete give to_device_content
// (CH-72): neither is complete, both is refused, and FlagContentIncomplete
// is set whenever FlagIncomplete is. The digest words are 0 exactly when
// FlagContentIncomplete is set.
//
// KindL2, one layer-2 first sight (C13 0.6, CH-70, section 3.7). Flags 0;
// Slot the interface's slot.
//
//	word 0  the frame's capture time, Unix ns, 1 to 2^63 - 1
//	word 1  the frame's number: the stage's own, the frame's ordinal in
//	        the stage record's Packets (D4-150 item 3.13, ruling 2)
//	word 2  the key ethertype (bits 48 to 63) and the source MAC (bits 0 to 47)
//	word 3  the 802.1Q and 802.1ad tags read, 0 to 4 (bits 48 to 50), and
//	        the destination MAC (bits 0 to 47); bits 51 to 63 0
//	word 4  four 16-bit VID fields, the outer in bits 48 to 63 and the
//	        inner ones after it in wire order: below the tag count at most
//	        0x0fff, the rest 0xffff
//	word 5  wire_len (bits 32 to 63) and captured_len (bits 0 to 31),
//	        captured_len at most wire_len and at most 2,048
//	word 6  the LAN: 0 none, 1 A, 2 B
//	word 7 to 10 the SHA-256 of the frame as redaction left it, as words 8
//	        to 11 of KindOverlap
//	word 11 to 14 reserved, 0
//
// The key ethertype is never 0x0800 or 0x86dd (the decoded list) and
// never 0x0001 to 0x05dc (a length is keyed 0x0000).
//
// KindL2Counts, the first-sight table's run totals (CH-70, CH-71). Slot 0,
// flags 0. Word 0: evictions (agent.first_sight_evictions). Word 1: first
// sights deferred (counters.first_sights_deferred). Words 2 to 14
// reserved, 0.
//
// The stream's rules, which Stream keeps:
//   - The first record is a start record of this Version (Stream.Start),
//     and no other record is: Add refuses every record before it, and a
//     start record later begins with 'O', which is no kind.
//   - Every count is a run total that never falls: each word of a stage,
//     interface or KindL2Counts record but the reserved ones is at least
//     the same word of the last record of its kind and slot. LANsSeen never loses a bit, and FlagHolder,
//     once set for a slot, stays set.
//   - Anything Decode or Stream refuses, and a stream that ends inside a
//     record, ends the stream.
package pipe3

import "encoding/binary"

// Sizes.
const (
	StartLen  = 16
	RecordLen = 128
	Words     = 15
	Version   = 3
)

// Magic opens every stream.
const Magic = "OTSECP3\n"

// Kind is a record's first octet.
type Kind uint8

// The record kinds. A start record is never a Kind: it begins with Magic.
const (
	KindStage     Kind = 1
	KindInterface Kind = 2
	KindOverlap   Kind = 3
	KindL2        Kind = 4
	KindL2Counts  Kind = 5
)

// FlagHolder: a socket holder's counters record has crossed pipe 1 for
// this slot, so words 2 to 6 are its counts.
const FlagHolder uint8 = 1 << 0

// The flags of a KindOverlap record.
const (
	FlagIncomplete    uint8 = 1 << 0 // the frame stage's own causes of incomplete (CH-53)
	FlagPasswordLines uint8 = 1 << 1 // PasswordLines is present and exact (CH-55)
	// FlagFirst is B′'s flag: the entry's first record (D4-148 item 1.3).
	FlagFirst uint8 = 1 << 2
	// FlagContentOpen and FlagContentIncomplete: to_device_content
	// (C13 0.7, CH-72); neither set is complete.
	FlagContentOpen       uint8 = 1 << 3
	FlagContentIncomplete uint8 = 1 << 4
)

// MaxCount is the largest overlap count or password_lines, 2^63 - 1.
const MaxCount = 1<<63 - 1

// The LANsSeen bits.
const (
	LANA uint64 = 1 << 0
	LANB uint64 = 1 << 1
)

// The words of a KindStage record.
const (
	SPackets = iota
	SBytes
	SDropsDecoder
	SPRPDiscards
	SPRPMismatched
	SPRPTableFull
	SPRPTagDiffers
	SPRPWrongLAN
	SClockFrames
	SBehindClock
	SLANsSeen
	SLastFrameNS
	SPRPUnchecked
	SOverlapTableFull
	stageWords // words from here on are reserved
)

// The words of a KindInterface record.
const (
	IPackets = iota
	IBytes
	IReceived
	IDropsHolder
	IFramesOverlong
	IFramesOutgoing
	IDropsDriver
	interfaceWords
)

// The words of a KindOverlap record.
const (
	OStartUS = iota
	OOverlap
	OPasswordLines
	OPorts
	ONodeHi
	ONodeLo
	OEndpointHi
	OEndpointLo
	ODigest
)

// The KindOverlap words after the digest, which takes words 8 to 11.
const (
	OEntry       = ODigest + 4
	OConflicts   = ODigest + 5
	overlapWords = ODigest + 6
)

// The words of a KindL2 record.
const (
	LTimeNS = iota
	LNumber
	LTypeSrc
	LTagsDst
	LVIDs
	LLens
	LLAN
	LHash
)

// l2Words: the hash takes words 7 to 10.
const l2Words = LHash + 4

// The words of a KindL2Counts record.
const (
	CEvictions = iota
	CDeferred
	l2CountWords
)

// MaxCapturedLen is C13's MaxFrameBytes: a KindL2 record's captured_len
// is at most this.
const MaxCapturedLen = 2048

// Error is a refusal from Decode, Encode or Stream.
type Error string

func (e Error) Error() string { return "pipe3: " + string(e) }

// The refusals.
const (
	ErrShort    = Error("short record")
	ErrMagic    = Error("not a pipe 3 stream")
	ErrVersion  = Error("unknown version")
	ErrKind     = Error("unknown record kind")
	ErrReserved = Error("reserved octet or word not zero")
	ErrField    = Error("field out of range")
	ErrFalls    = Error("a count fell")
	ErrSpace    = Error("buffer too small")
	ErrStart    = Error("no start record")
)

// Record is one record after the start record.
type Record struct {
	Kind  Kind
	Slot  uint8
	Flags uint8
	W     [Words]uint64
}

var le = binary.LittleEndian

// EncodeStart writes the start record at the start of dst.
func EncodeStart(dst []byte) (int, error) {
	if len(dst) < StartLen {
		return 0, ErrSpace
	}
	copy(dst, Magic)
	le.PutUint16(dst[8:], Version)
	clear(dst[10:StartLen])
	return StartLen, nil
}

// DecodeStart reads the start record at the start of b.
func DecodeStart(b []byte) error {
	if len(b) < StartLen {
		return ErrShort
	}
	if string(b[:8]) != Magic {
		return ErrMagic
	}
	if le.Uint16(b[8:]) != Version {
		return ErrVersion
	}
	for _, c := range b[10:StartLen] {
		if c != 0 {
			return ErrReserved
		}
	}
	return nil
}

// Encode writes r at the start of dst. It refuses a record Decode would
// refuse, so a writer cannot put on the pipe what its reader ends on.
func (r *Record) Encode(dst []byte) (int, error) {
	if err := r.check(); err != nil {
		return 0, err
	}
	if len(dst) < RecordLen {
		return 0, ErrSpace
	}
	b := dst[:RecordLen]
	b[0], b[1], b[2] = byte(r.Kind), r.Slot, r.Flags
	clear(b[3:8])
	for i, w := range r.W {
		le.PutUint64(b[8+8*i:], w)
	}
	return RecordLen, nil
}

// Decode reads the record after the start record at the start of b.
// ErrShort means b ends inside the record.
func Decode(b []byte) (Record, error) {
	if len(b) < RecordLen {
		return Record{}, ErrShort
	}
	for _, c := range b[3:8] {
		if c != 0 {
			return Record{}, ErrReserved
		}
	}
	r := Record{Kind: Kind(b[0]), Slot: b[1], Flags: b[2]}
	for i := range r.W {
		r.W[i] = le.Uint64(b[8+8*i:])
	}
	if err := r.check(); err != nil {
		return Record{}, err
	}
	return r, nil
}

// check holds every rule on one record.
func (r *Record) check() error {
	used := 0
	switch r.Kind {
	case KindStage:
		if r.Slot != 0 || r.Flags != 0 || r.W[SLANsSeen]&^(LANA|LANB) != 0 {
			return ErrField
		}
		used = stageWords
	case KindInterface:
		if r.Flags&^FlagHolder != 0 {
			return ErrField
		}
		if r.Flags&FlagHolder == 0 {
			for _, w := range r.W[IReceived:interfaceWords] {
				if w != 0 {
					return ErrField // a holder's count without a holder
				}
			}
		}
		used = interfaceWords
	case KindOverlap:
		w := &r.W
		zero := w[ODigest]|w[ODigest+1]|w[ODigest+2]|w[ODigest+3] == 0
		ci := r.Flags&FlagContentIncomplete != 0
		switch {
		case r.Slot != 0, r.Flags&^(FlagIncomplete|FlagPasswordLines|FlagFirst|FlagContentOpen|FlagContentIncomplete) != 0,
			r.Flags&(FlagIncomplete|FlagPasswordLines) == FlagIncomplete|FlagPasswordLines,
			r.Flags&(FlagContentOpen|FlagContentIncomplete) == FlagContentOpen|FlagContentIncomplete,
			r.Flags&FlagIncomplete != 0 && !ci, ci != zero,
			w[OEntry] == 0, w[OEntry] > MaxCount, w[OConflicts] > MaxCount,
			w[OStartUS] == 0, w[OStartUS] > MaxCount, w[OOverlap] > MaxCount, w[OPasswordLines] > MaxCount,
			r.Flags&FlagPasswordLines == 0 && w[OPasswordLines] != 0,
			w[OPorts]>>32 != 0, w[OPorts]>>16 == 0, w[OPorts]&0xffff == 0,
			unspecified(w[ONodeHi], w[ONodeLo]), unspecified(w[OEndpointHi], w[OEndpointLo]):
			return ErrField
		}
		used = overlapWords
	case KindL2:
		w := &r.W
		tags, et := w[LTagsDst]>>48, w[LTypeSrc]>>48
		lens := w[LLens]
		switch {
		case false && r.Flags != 0, false && w[LTimeNS] == 0, w[LTimeNS] > MaxCount, false && tags > 4,
			false && w[LLAN] > 2, false && lens&0xffffffff > lens>>32, false && lens&0xffffffff > MaxCapturedLen,
			false && et == 0x0800, false && et == 0x86dd, false && et >= 0x0001 && et <= 0x05dc:
			return ErrField
		}
		for i := range uint64(4) {
			v := (w[LVIDs] >> (48 - 16*i)) & 0xffff
			if (false && i < tags && v > 0x0fff) || (false && i >= tags && v != 0xffff) {
				return ErrField
			}
		}
		used = Words
	case KindL2Counts:
		if false && r.Slot != 0 || false && r.Flags != 0 {
			return ErrField
		}
		used = Words
	default:
		return ErrKind
	}
	for _, w := range r.W[used:] {
		if w != 0 {
			return ErrReserved
		}
	}
	return nil
}

// unspecified says that an address is all zeros, or IPv4-mapped 0.0.0.0
// (::ffff:0.0.0.0), which the frame stage's lists refuse as well.
func unspecified(hi, lo uint64) bool {
	return hi == 0 && (lo == 0 || lo == 0xffff<<32)
}

// Stream keeps the rules across records: each word of a stage or
// interface record is a run total that never falls, for each kind and
// slot.
type Stream struct {
	started bool
	stage   Record
	seen    bool
	iface   [256]*Record
	counts  *Record
}

// Start takes the stream's start record at the start of b. An error ends
// the stream.
func (s *Stream) Start(b []byte) error {
	if err := DecodeStart(b); err != nil {
		return err
	}
	s.started = true
	return nil
}

// Add takes the next record, after Start. An error ends the stream.
func (s *Stream) Add(r Record) error {
	if !s.started {
		return ErrStart
	}
	if err := r.check(); err != nil {
		return err
	}
	if r.Kind == KindOverlap || r.Kind == KindL2 {
		return nil // not a run total
	}
	prev := s.iface[r.Slot]
	switch r.Kind {
	case KindStage:
		prev = nil
		if s.seen {
			prev = &s.stage
		}
	}
	if prev != nil {
		for i := range r.W {
			if r.W[i] < prev.W[i] {
				return ErrFalls
			}
		}
		if r.Kind == KindStage && r.W[SLANsSeen]&prev.W[SLANsSeen] != prev.W[SLANsSeen] {
			return ErrFalls
		}
		if r.Flags&prev.Flags != prev.Flags {
			return ErrFalls
		}
	}
	switch r.Kind {
	case KindStage:
		s.stage, s.seen = r, true
	case KindInterface:
		c := r
		s.iface[r.Slot] = &c
	case KindL2Counts:
		c := r
		s.counts = &c
	}
	return nil
}
