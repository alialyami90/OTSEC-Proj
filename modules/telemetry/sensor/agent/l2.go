package agent

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// Ring is the agent's view of the frame stage's ring (S3b): the frames
// it cites, by the stage's frame number. It is an assumption of this
// pull request, stated in its body: the ring is not built yet.
type Ring interface {
	// Frame is the stage's frame n as one ring state holds it, so that
	// its file, its number and its bytes cannot come from two states.
	Frame(n uint64) RingFrame
}

// RingFrame is one frame of the ring, read from one ring state.
type RingFrame struct {
	// File is the ring file that holds or held the frame: the <n> of the
	// citation's ring:<run_id>:<n>.
	File uint64

	// N is the frame's number within File, 1-based, as C13 §2 counts a
	// capture's frames. It is not the stage's run-wide number.
	N uint64

	// Data is the frame's bytes as redaction left them, with the
	// redactions applied to them; Held is false when the ring no longer
	// holds the frame.
	Data       []byte
	Redactions []netobs.Redaction
	Held       bool
}

// utcNS is a capture time in C13's form, with nine digits.
func utcNS(ns int64) string {
	return time.Unix(0, ns).UTC().Format("2006-01-02T15:04:05.000000000Z")
}

func macOf(w uint64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], w)
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[2], b[3], b[4], b[5], b[6], b[7])
}

// L2 maps a KindL2 record to its layer-2 first sight (C13 0.6 CH-70
// §3.4): kind undecoded, basis ethertype, packets 1, no ip, direction
// none, protocol unknown, l2 from the record alone (vlan the outer VID, 0
// when untagged) (the ring's bytes are
// never parsed for it), and the frame cited by its ring file and its
// number within that file, with the record's lengths, LAN and SHA-256. The record carries the frame's bytes and
// first_sight true only when the ring holds bytes that hash to the
// record's SHA-256; otherwise it is written once with first_sight false
// and its citation only. The envelope (schema, type, sensor, run, seq,
// coverage, made_utc) is the caller's.
func L2(r pipe3.Record, run string, ring Ring) *netobs.Observation {
	w := &r.W
	t := utcNS(int64(w[pipe3.LTimeNS]))
	tags := int(w[pipe3.LTagsDst] >> 48)
	l2 := netobs.L2{
		SrcMAC:    macOf(w[pipe3.LTypeSrc] & (1<<48 - 1)),
		DstMAC:    macOf(w[pipe3.LTagsDst] & (1<<48 - 1)),
		EtherType: fmt.Sprintf("0x%04x", w[pipe3.LTypeSrc]>>48),
	}
	// vlan is required on the channel from 0.2, 0 for an untagged frame
	// and for the null VID; the node decodes 0 to untagged (C13 0.3 §15.4).
	outer := 0
	l2.VLAN = &outer
	for i := range tags {
		v := int(w[pipe3.LVIDs] >> (48 - 16*i) & 0xffff)
		if i == 0 {
			outer = v
			continue
		}
		l2.InnerVLANs = append(l2.InnerVLANs, v)
	}
	var sum [32]byte
	for i := range 4 {
		binary.BigEndian.PutUint64(sum[8*i:], w[pipe3.LHash+i])
	}
	rf := ring.Frame(w[pipe3.LNumber])
	cf := netobs.CitedFrame{
		N:           int64(rf.N),
		CapturedLen: int(w[pipe3.LLens] & 0xffffffff),
		WireLen:     int(w[pipe3.LLens] >> 32),
		SHA256:      hex.EncodeToString(sum[:]),
		LAN:         [3]string{"", "a", "b"}[w[pipe3.LLAN]],
	}
	o := &netobs.Observation{
		Kind:         netobs.KindUndecoded,
		FirstUTC:     t,
		LastUTC:      t,
		ResolutionNS: 1,
		L2:           l2,
		Direction:    netobs.DirectionNone,
		Protocol:     "unknown",
		Undecoded:    &netobs.Undecoded{Basis: "ethertype", Packets: 1},
	}
	if rf.Held && len(rf.Data) == cf.CapturedLen {
		if h := sha256.Sum256(rf.Data); bytes.Equal(h[:], sum[:]) {
			cf.Redactions = rf.Redactions
			o.FirstSight = true
			o.Frames = []netobs.Frame{{N: cf.N, TS: t, Data: base64.StdEncoding.EncodeToString(rf.Data)}}
		}
	}
	o.Citation = &netobs.Citation{
		CaptureID:   "ring:" + run + ":" + strconv.FormatUint(rf.File, 10),
		Frames:      []netobs.CitedFrame{cf},
		FramesTotal: 1,
	}
	return o
}
