// Package pipe3 is the format of pipe 3, from the frame stage to the link
// agent (SL-3, "The frame stage's pipe to the link agent", in
// docs/phase4/D3-sensor-link.md). It is not a contract: the writer and the
// reader are built from this one package, in one image, and never
// negotiate (SL-3, Rollback). It keeps pipe 1's rules
// (modules/telemetry/sensor/internal/pipe1): a leading magic and version,
// fixed layouts, every reserved octet zero, little-endian integers, and
// any record refused ends the stream. It imports encoding/binary only.
//
// Brief P4-4-SB-S3a builds the counters only. S3b adds the overlap
// records (CH-53 to CH-55) as a new kind, under a new Version: the four
// programs are built and rolled back together, so no reader of one
// version meets another's stream.
//
// A stream is a start record, then records of RecordLen octets each.
// Every record has one size, so no length in it sizes a read (SL-3: "no
// length to trust").
//
// The start record, StartLen (16) octets:
//
//	0  8  Magic, "OTSECP3\n"
//	8  2  Version, 1
//	10 6  reserved, 0
//
// Every other record, RecordLen (128) octets: a header, then fifteen
// unsigned 64-bit words.
//
//	0  1  kind, KindStage or KindInterface
//	1  1  Slot: the interface's slot (KindInterface); 0 for KindStage
//	2  1  Flags: FlagHolder only, and only on KindInterface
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
//	word 13 and 14 reserved, 0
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
// The stream's rules, which Stream keeps:
//   - The first record is a start record of this Version (Stream.Start),
//     and no other record is: Add refuses every record before it, and a
//     start record later begins with 'O', which is no kind.
//   - Every count is a run total that never falls: each word of a record
//     but the reserved ones is at least the same word of the last record
//     of its kind and slot. LANsSeen never loses a bit, and FlagHolder,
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
	Version   = 1
)

// Magic opens every stream.
const Magic = "OTSECP3\n"

// Kind is a record's first octet.
type Kind uint8

// The record kinds. A start record is never a Kind: it begins with Magic.
const (
	KindStage     Kind = 1
	KindInterface Kind = 2
)

// FlagHolder: a socket holder's counters record has crossed pipe 1 for
// this slot, so words 2 to 6 are its counts.
const FlagHolder uint8 = 1 << 0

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

// Stream keeps the rules across records: each word is a run total that
// never falls, for each kind and slot.
type Stream struct {
	started bool
	stage   Record
	seen    bool
	iface   [256]*Record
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
	prev := s.iface[r.Slot]
	if r.Kind == KindStage {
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
	}
	return nil
}
