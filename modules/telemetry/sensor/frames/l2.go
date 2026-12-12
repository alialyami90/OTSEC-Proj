package frames

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"time"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The layer-2 first sight (C13 0.6, CH-70 and CH-71).
const (
	// FirstSightBudget is CH-71's N: first-sight records per
	// SensorTickInterval, counted in fixed intervals on the stage's own
	// clock, never on capture time.
	FirstSightBudget = 64
	// FirstSightTable bounds the first-sight table (CH-70 section 3.5):
	// a fixed bound equal to MaxOverlapFlows (D4-150 item 3.13, ruling 1).
	FirstSightTable = MaxOverlapFlows
	// maxTags is C13 0.3 section 15.4's bound: an outer tag and three inner.
	maxTags = 4
)

// l2key is a first sight's key: the key ethertype and the source MAC.
type l2key struct {
	et  uint16
	src [6]byte
}

// l2table is the first-sight table: bounded, evicting its oldest key when
// full (CH-70 section 3.5), with CH-71's budget.
type l2table struct {
	keys      map[l2key]bool
	order     []l2key // the keys, oldest first
	max       int
	t0        time.Time
	interval  int64 // the budget's current interval
	used      int   // records written in it
	Evictions uint64
	Deferred  uint64
}

func newL2Table(t0 time.Time) *l2table {
	return &l2table{keys: map[l2key]bool{}, max: FirstSightTable, t0: t0}
}

// spend takes one record from the interval's budget at now, on the stage's
// monotonic clock.
func (t *l2table) spend(now time.Time) bool {
	if i := int64(now.Sub(t.t0) / SensorTickInterval); i != t.interval {
		t.interval, t.used = i, 0
	}
	if t.used >= FirstSightBudget {
		return false
	}
	t.used++
	return true
}

// add enters a key, evicting the oldest when the table is full. An evicted
// key's next frame is a first sight again, so an eviction hides nothing.
func (t *l2table) add(k l2key) {
	if len(t.keys) >= t.max {
		delete(t.keys, t.order[0])
		t.order = t.order[1:]
		t.Evictions++
	}
	t.keys[k] = true
	t.order = append(t.order, k)
}

// l2Key reads a frame's key ethertype (CH-70 section 3.3): the type after
// up to four 802.1Q (0x8100) and 802.1ad (0x88a8) tags in any order. A
// fifth such tag's TPID is the key; an HSR tag (0x892f) and 0x9100 are not
// tags and end the read; a type field of 0x05dc or less is a length, keyed
// 0x0000. ok is false for a frame too short to hold the type.
func l2Key(f []byte) (et uint16, tags int, vids [maxTags]uint16, ok bool) {
	off := 12
	for {
		if len(f) < off+2 {
			return 0, 0, vids, false // cover: no room for the type
		}
		et = binary.BigEndian.Uint16(f[off:])
		if (et != 0x8100 && et != 0x88a8) || tags == maxTags {
			break
		}
		if len(f) < off+4 {
			return 0, 0, vids, false // cover: no room for the tag
		}
		vids[tags] = binary.BigEndian.Uint16(f[off+2:]) & 0x0fff
		tags++
		off += 4
	}
	if et <= 0x05dc {
		et = 0 // cover: a length, keyed 0x0000
	}
	return et, tags, vids, true
}

// decoded is the decoded list (CH-70 section 3.2): IPv4 and IPv6.
func decoded(et uint16) bool { return et == 0x0800 || et == 0x86dd || et == 0x88b8 }

// firstSight takes one frame read on pipe 1 and passed by the PRP discard
// (CH-70 section 3.1): a key not on the decoded list and not in the table
// is a first sight, written within the budget and counted beyond it.
func (s *Stage) firstSight(slot uint8, ns uint64, f []byte, wl uint64) error {
	et, tags, vids, ok := l2Key(f)
	if !ok || decoded(et) || ns == 0 || ns > pipe3.MaxCount {
		return nil
	}
	k := l2key{et: et, src: [6]byte(f[6:12])}
	if s.l2.keys[k] {
		return nil
	}
	if !s.l2.spend(s.now()) {
		s.l2.Deferred++ // not entered, so its next frame tries again
		return nil
	}
	s.l2.add(k)
	r := pipe3.Record{Kind: pipe3.KindL2, Slot: slot}
	r.W[pipe3.LTimeNS], r.W[pipe3.LNumber] = ns, s.packets
	r.W[pipe3.LTypeSrc] = uint64(et)<<48 | mac(f[6:12])
	r.W[pipe3.LTagsDst] = uint64(tags)<<48 | mac(f[0:6])
	for i := range maxTags {
		v := uint64(0xffff)
		if i < tags {
			v = uint64(vids[i])
		}
		r.W[pipe3.LVIDs] |= v << (48 - 16*i)
	}
	capt := min(len(f), pipe3.MaxCapturedLen)
	r.W[pipe3.LLens] = wl<<32 | uint64(capt)
	if rc, ok := findRCT(f); ok {
		r.W[pipe3.LLAN] = 1
		if rc.lan == lanB {
			r.W[pipe3.LLAN] = 2
		}
	}
	// The frame as redaction leaves it: an unlisted ethertype is covered
	// from the first octet after its last parsed header (C13 0.5 section
	// 3.1, slot-not-placed). No ethertype is listed until S3b part (2)
	// adds the closed list, so every first sight is covered so. This
	// 0x2A stand-in is interim and fails closed: a hash that does not
	// match the ring's frame reads as missing (D4-150 item 3.13, ruling
	// 2). Owed: the redactor's shared function, once it is on main.
	red := bytes.Clone(f[:capt])
	for i := min(14+4*tags, capt); i < capt; i++ {
		red[i] = 0x2A
	}
	h := sha256.Sum256(red)
	for i := range 4 {
		r.W[pipe3.LHash+i] = binary.BigEndian.Uint64(h[8*i:])
	}
	return s.send(&r) // cover: a first sight written
}

// mac is a MAC address in a word's low 48 bits.
func mac(b []byte) uint64 {
	return uint64(b[0])<<40 | uint64(b[1])<<32 | uint64(b[2])<<24 | uint64(b[3])<<16 | uint64(b[4])<<8 | uint64(b[5])
}
