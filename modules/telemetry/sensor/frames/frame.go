package frames

import (
	"encoding/binary"
	"math"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe1"
)

// TagLen is an 802.1Q or 802.1ad tag's length: TPID and TCI.
const TagLen = 4

// putTag returns the frame as it was on the wire: data, with the tag the
// kernel stripped put back after the source MAC (SL-3 item 2), as libpcap
// does. It writes into dst, which must hold len(data) + TagLen octets. The
// TPID is the kernel's when it gave one (FlagTPID), else 0x8100. ok is
// false for a tagged frame shorter than two MACs, which the kernel never
// strips a tag from: the reader refuses it.
func putTag(dst []byte, r *pipe1.Record, data []byte) (out []byte, ok bool) {
	if r.Flags&pipe1.FlagVLAN == 0 {
		return data, true
	}
	if len(data) < 12 {
		return nil, false
	}
	tpid := uint16(0x8100)
	if r.Flags&pipe1.FlagTPID != 0 {
		tpid = r.VLANTPID
	}
	out = dst[:len(data)+TagLen]
	copy(out, data[:12])
	binary.BigEndian.PutUint16(out[12:], tpid)
	binary.BigEndian.PutUint16(out[14:], r.VLANTCI)
	copy(out[16:], data[12:])
	return out, true
}

// wireLen is the frame's length on the wire: the kernel's original length,
// which excludes a tag it stripped, with that tag.
func wireLen(r *pipe1.Record) uint64 {
	if r.Flags&pipe1.FlagVLAN != 0 {
		return uint64(r.OrigLen) + TagLen
	}
	return uint64(r.OrigLen)
}

// The engine's pipe is a classic pcap stream (SL-3, "The precision"):
// microsecond timestamps, little-endian, Ethernet.
const (
	pcapHeaderLen = 24
	pcapRecordLen = 16
	pcapSnapLen   = 262144 // libpcap's default; above any frame pipe 1 carries with its tag
	linkEthernet  = 1
)

// pcapHeader is the stream's global header.
func pcapHeader() []byte {
	b := make([]byte, pcapHeaderLen)
	le := binary.LittleEndian
	le.PutUint32(b[0:], 0xa1b2c3d4)
	le.PutUint16(b[4:], 2)
	le.PutUint16(b[6:], 4)
	le.PutUint32(b[16:], pcapSnapLen)
	le.PutUint32(b[20:], linkEthernet)
	return b
}

// pcapRecord writes one record header and the frame into dst, which must
// hold pcapRecordLen + len(data). The time is the kernel's receive time in
// Unix nanoseconds, written in microseconds rounded down, so a time t
// written after a time u with t >= u never reads earlier. ok is false for
// a time a classic pcap cannot hold (after 2106).
func pcapRecord(dst []byte, ns uint64, orig uint64, data []byte) (int, bool) {
	sec, usec := ns/1e9, ns%1e9/1e3
	if sec > math.MaxUint32 || orig > math.MaxUint32 {
		return 0, false
	}
	le := binary.LittleEndian
	le.PutUint32(dst[0:], uint32(sec))
	le.PutUint32(dst[4:], uint32(usec))
	le.PutUint32(dst[8:], uint32(len(data)))
	le.PutUint32(dst[12:], uint32(orig))
	copy(dst[pcapRecordLen:], data)
	return pcapRecordLen + len(data), true
}

// clockFrame is the clock frame's bytes (C13 0.4 section 2.4): ethertype 0x88B5,
// IEEE's local experimental type, between two locally administered
// addresses, padded to 60 octets. It is the frame #849 measured
// (modules/telemetry/experiments/engine-stream/live.py, CLOCK_FRAME). The
// frame stage knows a clock frame because it wrote it, never by these
// bytes: a link frame of the same bytes is an ordinary frame.
var clockFrame = append([]byte{
	0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
	0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
	0x88, 0xb5,
}, make([]byte, 46)...)
