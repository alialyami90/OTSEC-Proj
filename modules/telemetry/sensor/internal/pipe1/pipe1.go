// Package pipe1 is the format of pipe 1, from the socket holder to the
// frame stage (SL-3 item 1 in docs/phase4/D3-sensor-link.md). It is not a
// contract: the writer and the reader are built from this one package, in
// one image, and never negotiate (SL-3, Rollback). D3 reviews every change
// to it. It imports encoding/binary only.
//
// A stream is a start record, then records of three kinds. All integers
// are little-endian. Every record is at most MaxRecord (PIPE_BUF, 4,096)
// octets, so the holder writes each with one write(2) on a pipe, which the
// kernel makes all or nothing: a record is never torn, by a full pipe or
// by a kill.
//
// The start record, StartLen (16) octets:
//
//	0  8  Magic, "OTSECP1\n"
//	8  2  Version, 1
//	10 1  Slot, the holder's configured interface slot
//	11 1  reserved, 0
//	12 4  MaxCap, the holder's buffer: no frame's CapLen exceeds it
//
// A frame record, FrameHeaderLen (28) octets and the frame's first chunk:
//
//	0  1  kind, KindFrame
//	1  1  PktType, the packet type of the frame's sockaddr_ll (0 to 7)
//	2  1  Flags, FlagVLAN and FlagTPID only
//	3  1  Slot
//	4  4  OrigLen, the kernel's tp_len: the frame's length, its stripped tag excluded
//	8  4  CapLen, the octets of the frame carried, 1 to MaxCapLen, at most OrigLen
//	12 2  VLANTCI, the stripped tag's TCI (0 unless FlagVLAN)
//	14 2  VLANTPID, the stripped tag's TPID (0 unless FlagTPID)
//	16 8  TimeNS, the kernel's receive time, Unix nanoseconds
//	24 2  chunk length, min(CapLen, MaxFirstChunk)
//	26 2  reserved, 0
//	28    the chunk
//
// A frame longer than MaxFirstChunk goes on in continuation records, in
// order, until CapLen octets are carried, ContHeaderLen (12) octets and a
// chunk:
//
//	0  1  kind, KindCont
//	1  3  reserved, 0
//	4  4  Offset, the octets of the frame before this chunk
//	8  2  chunk length, min(CapLen - Offset, MaxContChunk), at least 1
//	10 2  reserved, 0
//	12    the chunk
//
// A counters record, CountersLen (48) octets: the holder's cumulative
// counts since its start, which never fall within a stream.
//
//	0  1  kind, KindCounters
//	1  1  Slot
//	2  6  reserved, 0
//	8  8  Received: frames the holder read from the socket
//	16 8  DropsHolder: frames not written because pipe 1 was full
//	24 8  FramesOverlong: frames longer than the holder's buffer, not passed
//	32 8  FramesOutgoing: frames read with packet type PACKET_OUTGOING
//	40 8  DropsDriver: the kernel's tp_drops, summed over every read
//
// The stream's rules, which the frame stage's reader keeps (S3a):
//   - The first record is a start record of this Version, and no other
//     record is: a start record later in the stream begins with 'O', which
//     is no kind, and ends the stream like any unknown kind.
//   - A frame whose continuations do not all follow it was dropped by the
//     holder part-way and counted in DropsHolder: the reader discards it
//     and counts nothing. A holder killed part-way through a frame leaves
//     one that nobody counts; the new run marks the cut.
//   - Every frame record's Slot equals the start record's, and CapLen is at
//     most its MaxCap.
//
// Assembler keeps the rules on frames (D3's N12 on #865): a frame record
// whose CapLen is above the start record's MaxCap, or whose Slot differs,
// is refused; a continuation must follow its frame, at the next offset, and
// can never take the frame past its CapLen; and a frame or counters record
// that arrives while continuations are owed discards the frame in
// progress.
//   - Anything Decode refuses, and a stream that ends inside a record, ends
//     the stream.
package pipe1

import "encoding/binary"

// Sizes and limits.
const (
	MaxRecord      = 4096 // PIPE_BUF on Linux
	StartLen       = 16
	FrameHeaderLen = 28
	ContHeaderLen  = 12
	CountersLen    = 48
	MaxFirstChunk  = MaxRecord - FrameHeaderLen // 4,068
	MaxContChunk   = MaxRecord - ContHeaderLen  // 4,084
	MaxCapLen      = 1 << 16                    // a frame larger than this is never passed
	Version        = 1
)

// Magic opens every stream.
const Magic = "OTSECP1\n"

// Kind is a record's first octet.
type Kind uint8

// The record kinds. KindStart is never written as an octet: a start
// record begins with Magic.
const (
	KindStart    Kind = 0
	KindFrame    Kind = 1
	KindCont     Kind = 2
	KindCounters Kind = 3
)

// Frame flags: the kernel's TP_STATUS_VLAN_VALID and
// TP_STATUS_VLAN_TPID_VALID, as the holder read them from PACKET_AUXDATA.
const (
	FlagVLAN uint8 = 1 << 0
	FlagTPID uint8 = 1 << 1
)

// maxPktType is PACKET_KERNEL, the kernel's largest packet type.
const maxPktType = 7

// Error is a refusal from Decode or Encode.
type Error string

func (e Error) Error() string { return "pipe1: " + string(e) }

// The refusals.
const (
	ErrShort    = Error("short record")
	ErrMagic    = Error("not a pipe 1 stream")
	ErrVersion  = Error("unknown version")
	ErrKind     = Error("unknown record kind")
	ErrReserved = Error("reserved octet not zero")
	ErrField    = Error("field out of range")
	ErrSpace    = Error("buffer too small")
)

// Record is one record of pipe 1, of any kind. Only the fields of its Kind
// are used: Encode refuses a record whose other fields are set, and Decode
// leaves them zero. Data aliases the buffer given to Decode.
type Record struct {
	Kind Kind
	Slot uint8

	// KindStart.
	Version uint16
	MaxCap  uint32

	// KindFrame; Data and Offset also for KindCont.
	PktType  uint8
	Flags    uint8
	OrigLen  uint32
	CapLen   uint32
	VLANTCI  uint16
	VLANTPID uint16
	TimeNS   uint64
	Offset   uint32
	Data     []byte

	// KindCounters.
	Received, DropsHolder, FramesOverlong, FramesOutgoing, DropsDriver uint64
}

var le = binary.LittleEndian

// Size is the encoded length of r, or 0 if r's kind is unknown.
func (r *Record) Size() int {
	switch r.Kind {
	case KindStart:
		return StartLen
	case KindFrame:
		return FrameHeaderLen + len(r.Data)
	case KindCont:
		return ContHeaderLen + len(r.Data)
	case KindCounters:
		return CountersLen
	}
	return 0
}

// Encode writes r at the start of dst and returns its length. It refuses a
// record Decode would refuse, so a writer cannot put on the pipe what its
// reader ends the stream on. For a frame, Data may already sit at
// dst[FrameHeaderLen:]: the copy is then in place.
func (r *Record) Encode(dst []byte) (int, error) {
	if err := r.check(); err != nil {
		return 0, err
	}
	n := r.Size()
	if len(dst) < n {
		return 0, ErrSpace
	}
	b := dst[:n]
	switch r.Kind {
	case KindStart:
		copy(b, Magic)
		le.PutUint16(b[8:], r.Version)
		b[10], b[11] = r.Slot, 0
		le.PutUint32(b[12:], r.MaxCap)
	case KindFrame:
		copy(b[FrameHeaderLen:], r.Data)
		b[0], b[1], b[2], b[3] = byte(KindFrame), r.PktType, r.Flags, r.Slot
		le.PutUint32(b[4:], r.OrigLen)
		le.PutUint32(b[8:], r.CapLen)
		le.PutUint16(b[12:], r.VLANTCI)
		le.PutUint16(b[14:], r.VLANTPID)
		le.PutUint64(b[16:], r.TimeNS)
		le.PutUint16(b[24:], uint16(len(r.Data)))
		b[26], b[27] = 0, 0
	case KindCont:
		copy(b[ContHeaderLen:], r.Data)
		b[0], b[1], b[2], b[3] = byte(KindCont), 0, 0, 0
		le.PutUint32(b[4:], r.Offset)
		le.PutUint16(b[8:], uint16(len(r.Data)))
		b[10], b[11] = 0, 0
	case KindCounters:
		b[0], b[1] = byte(KindCounters), r.Slot
		for i := 2; i < 8; i++ {
			b[i] = 0
		}
		le.PutUint64(b[8:], r.Received)
		le.PutUint64(b[16:], r.DropsHolder)
		le.PutUint64(b[24:], r.FramesOverlong)
		le.PutUint64(b[32:], r.FramesOutgoing)
		le.PutUint64(b[40:], r.DropsDriver)
	}
	return n, nil
}

// check holds every rule on one record's fields.
func (r *Record) check() error {
	var own uint32 // the bits of scalars() that r's kind uses, Kind and Slot always
	switch r.Kind {
	case KindStart:
		if r.Version != Version {
			return ErrVersion
		}
		if r.MaxCap == 0 || r.MaxCap > MaxCapLen || len(r.Data) != 0 {
			return ErrField
		}
		own = 1<<2 | 1<<3
	case KindFrame:
		d := uint32(len(r.Data))
		if r.CapLen == 0 || r.CapLen > MaxCapLen || r.OrigLen < r.CapLen || d != min(r.CapLen, MaxFirstChunk) ||
			r.PktType > maxPktType || r.Flags&^(FlagVLAN|FlagTPID) != 0 || r.Flags == FlagTPID ||
			(r.Flags&FlagVLAN == 0 && r.VLANTCI != 0) || (r.Flags&FlagTPID == 0 && r.VLANTPID != 0) {
			return ErrField
		}
		own = 1<<4 | 1<<5 | 1<<6 | 1<<7 | 1<<8 | 1<<9 | 1<<10
	case KindCont:
		// Offset > MaxCapLen-d, never Offset+d > MaxCapLen, which wraps in
		// uint32 (D3's N1 on #865); d is 1 to MaxContChunk here.
		d := uint32(len(r.Data))
		if r.Offset < MaxFirstChunk || d == 0 || d > MaxContChunk || r.Offset > MaxCapLen-d || r.Slot != 0 {
			return ErrField
		}
		own = 1 << 11
	case KindCounters:
		if len(r.Data) != 0 {
			return ErrField // not from Decode: Encode's check
		}
		own = 1<<12 | 1<<13 | 1<<14 | 1<<15 | 1<<16
	default:
		return ErrKind // not from Decode: Encode's check
	}
	for i, v := range r.scalars() {
		if i > 1 && own&(1<<i) == 0 && v != 0 {
			return ErrField // a field of another kind is set; not from Decode: Encode's check
		}
	}
	return nil
}

// scalars lists every field but Data, in a fixed order that check's masks
// name by position.
func (r *Record) scalars() [17]uint64 {
	return [17]uint64{uint64(r.Kind), uint64(r.Slot), uint64(r.Version), uint64(r.MaxCap),
		uint64(r.PktType), uint64(r.Flags), uint64(r.OrigLen), uint64(r.CapLen), uint64(r.VLANTCI),
		uint64(r.VLANTPID), r.TimeNS, uint64(r.Offset),
		r.Received, r.DropsHolder, r.FramesOverlong, r.FramesOutgoing, r.DropsDriver}
}

// DecodeStart reads the start record at the start of b.
func DecodeStart(b []byte) (Record, error) {
	if len(b) < StartLen {
		return Record{}, ErrShort
	}
	if string(b[:8]) != Magic {
		return Record{}, ErrMagic
	}
	if b[11] != 0 {
		return Record{}, ErrReserved
	}
	r := Record{Kind: KindStart, Version: le.Uint16(b[8:]), Slot: b[10], MaxCap: le.Uint32(b[12:])}
	if err := r.check(); err != nil {
		return Record{}, err
	}
	return r, nil
}

// Decode reads the record after the start record at the start of b, and
// returns it with its length. ErrShort means b ends inside the record: a
// reader with more to read reads on, and a reader at end-of-input ends the
// stream. Every other error ends the stream.
func Decode(b []byte) (Record, int, error) {
	if len(b) == 0 {
		return Record{}, 0, ErrShort
	}
	var r Record
	switch Kind(b[0]) {
	case KindFrame:
		if len(b) < FrameHeaderLen {
			return Record{}, 0, ErrShort
		}
		if b[26] != 0 || b[27] != 0 {
			return Record{}, 0, ErrReserved
		}
		n := FrameHeaderLen + int(le.Uint16(b[24:]))
		if n > MaxRecord {
			return Record{}, 0, ErrField
		}
		if len(b) < n {
			return Record{}, 0, ErrShort
		}
		r = Record{Kind: KindFrame, PktType: b[1], Flags: b[2], Slot: b[3], OrigLen: le.Uint32(b[4:]),
			CapLen: le.Uint32(b[8:]), VLANTCI: le.Uint16(b[12:]), VLANTPID: le.Uint16(b[14:]),
			TimeNS: le.Uint64(b[16:]), Data: b[FrameHeaderLen:n:n]}
	case KindCont:
		if len(b) < ContHeaderLen {
			return Record{}, 0, ErrShort
		}
		if b[1] != 0 || b[2] != 0 || b[3] != 0 || b[10] != 0 || b[11] != 0 {
			return Record{}, 0, ErrReserved
		}
		n := ContHeaderLen + int(le.Uint16(b[8:]))
		if n > MaxRecord {
			return Record{}, 0, ErrField
		}
		if len(b) < n {
			return Record{}, 0, ErrShort
		}
		r = Record{Kind: KindCont, Offset: le.Uint32(b[4:]), Data: b[ContHeaderLen:n:n]}
	case KindCounters:
		if len(b) < CountersLen {
			return Record{}, 0, ErrShort
		}
		for _, c := range b[2:8] {
			if c != 0 {
				return Record{}, 0, ErrReserved
			}
		}
		r = Record{Kind: KindCounters, Slot: b[1], Received: le.Uint64(b[8:]), DropsHolder: le.Uint64(b[16:]),
			FramesOverlong: le.Uint64(b[24:]), FramesOutgoing: le.Uint64(b[32:]), DropsDriver: le.Uint64(b[40:])}
	default:
		return Record{}, 0, ErrKind
	}
	if err := r.check(); err != nil {
		return Record{}, 0, err
	}
	return r, r.Size(), nil
}

// Assembler rebuilds frames from the records after a start record. It
// holds one buffer of the start record's MaxCap, made once.
type Assembler struct {
	start     Record
	buf       []byte
	cur       Record // the frame in progress; Kind is KindFrame while one is
	have      uint32
	Discarded uint64 // frames discarded part-way, for tests: the holder counted each
}

// NewAssembler starts the frames of the stream that start (a start record
// from DecodeStart) opened.
func NewAssembler(start Record) *Assembler {
	return &Assembler{start: start, buf: make([]byte, start.MaxCap)}
}

// Add takes the next record. done is true when r completes a frame, which
// is then returned with Data holding the whole frame; Data is valid until
// the next Add. A counters record is returned as it is, with done true. An
// error ends the stream.
func (a *Assembler) Add(r Record) (out Record, done bool, err error) {
	switch r.Kind {
	case KindFrame:
		a.drop()
		if r.CapLen > a.start.MaxCap || r.Slot != a.start.Slot {
			return Record{}, false, ErrField
		}
		a.cur, a.have = r, uint32(copy(a.buf, r.Data))
		return a.finish()
	case KindCont:
		d := uint32(len(r.Data))
		if a.cur.Kind != KindFrame || r.Offset != a.have || d > a.cur.CapLen-a.have {
			return Record{}, false, ErrField
		}
		a.have += uint32(copy(a.buf[a.have:], r.Data))
		return a.finish()
	case KindCounters:
		a.drop()
		if r.Slot != a.start.Slot {
			return Record{}, false, ErrField
		}
		return r, true, nil
	}
	return Record{}, false, ErrKind // not from Decode: a start record passed to Add
}

func (a *Assembler) drop() {
	if a.cur.Kind == KindFrame {
		a.Discarded++
		a.cur = Record{}
	}
}

func (a *Assembler) finish() (Record, bool, error) {
	if a.have < a.cur.CapLen {
		return Record{}, false, nil
	}
	out := a.cur
	out.Data = a.buf[:a.have]
	a.cur = Record{}
	return out, true, nil
}
