package frames

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
)

// The frame stage's rules of CH-53 as corrected at 4bc0c395 (C13 0.3
// section 4, with C13 0.5 section 3.1), one test per section 9 row that D4
// writes: Y-14, Y-18 to Y-24 and Y-27 to Y-29. Each row's control is the code at 22566c2d, which
// fails it, and the mutants named in d4-sensor-holder-replay.yml's S3b list.
// In process, on the test clock; evidence class: simulated.

// The frames a test injects, built from a whole TCP frame f (Ethernet, then
// IPv4 or IPv6 with no extension header, then TCP).

// ipOf returns f's IP version and the offset of its TCP header.
func ipOf(f []byte) (v6 bool, tcpAt int) {
	if binary.BigEndian.Uint16(f[12:]) == 0x86DD {
		return true, 14 + 40
	}
	return false, 14 + 20
}

func addrsOf(f []byte) (src, dst netip.Addr) {
	if v6, _ := ipOf(f); v6 {
		return netip.AddrFrom16([16]byte(f[14+8 : 14+24])), netip.AddrFrom16([16]byte(f[14+24 : 14+40]))
	}
	return netip.AddrFrom4([4]byte(f[14+12 : 14+16])), netip.AddrFrom4([4]byte(f[14+16 : 14+20]))
}

// frags splits f's TCP segment into two fragments, the first holding the
// 20-octet TCP header and 4 octets (24, as in N-10), the second the rest.
// The first carries the ports; the second does not.
func frags(f []byte) (first, second []byte) {
	v6, at := ipOf(f)
	src, dst := addrsOf(f)
	tcpb := f[at:]
	if !v6 {
		first = ether(1, 2, 0x0800, append(ip4(src, dst, 6, 24, 0x2000), tcpb[:24]...))
		second = ether(1, 2, 0x0800, append(ip4(src, dst, 6, len(tcpb)-24, 3), tcpb[24:]...))
		return first, second
	}
	fh := func(off uint16, more bool) []byte {
		v := off << 3
		if more {
			v |= 1
		}
		return []byte{6, 0, byte(v >> 8), byte(v), 0, 0, 0, 9}
	}
	first = ether(1, 2, 0x86DD, append(append(ip6(src, dst, 44, 8+24), fh(0, true)...), tcpb[:24]...))
	second = ether(1, 2, 0x86DD, append(append(ip6(src, dst, 44, 8+len(tcpb)-24), fh(3, false)...), tcpb[24:]...))
	return first, second
}

// withOptions is f, IPv4, with 4 octets of IPv4 options (three NOPs and an
// EOL) before its TCP header, which the reader must skip by the IHL (CH-53,
// "Payload length ... options included"; D6's B1 on #891).
func withOptions(f []byte) []byte {
	_, at := ipOf(f)
	h := bytes.Clone(f[14:at])
	h[0] = 0x46
	binary.BigEndian.PutUint16(h[2:], binary.BigEndian.Uint16(h[2:])+4)
	return ether(1, 2, 0x0800, append(append(h, 1, 1, 1, 0), f[at:]...))
}

// withHopByHop is f, IPv6, with a Hop-by-Hop Options header (a PadN of 4
// octets) before its TCP header, which the reader must walk (D6's B1 on
// #891).
func withHopByHop(f []byte) []byte {
	_, at := ipOf(f)
	h := bytes.Clone(f[14:at])
	h[6] = 0
	binary.BigEndian.PutUint16(h[4:], binary.BigEndian.Uint16(h[4:])+8)
	return ether(1, 2, 0x86DD, append(append(h, 6, 0, 1, 4, 0, 0, 0, 0), f[at:]...))
}

// frags17 is frags' IPv6 pair with the later fragment's Fragment header
// naming Next Header 17, which a receiver ignores (RFC 8200 section 4.5:
// only the first fragment's is used), so it is still a fragment (CH-53, "IP
// fragments"; D6's B1 on #891).
func frags17(f []byte) (first, second []byte) {
	first, second = frags(f)
	second[14+40] = 17
	return first, second
}

// badDoff is f with a TCP data offset past the segment: the ports are read,
// the header is malformed.
func badDoff(f []byte) []byte {
	f = bytes.Clone(f)
	_, at := ipOf(f)
	f[at+12] = 15 << 4
	return f
}

// badLen is f with an IP length past the frame: malformed, the ports unread.
func badLen(f []byte) []byte {
	f = bytes.Clone(f)
	if v6, _ := ipOf(f); v6 {
		binary.BigEndian.PutUint16(f[14+4:], 1500)
	} else {
		binary.BigEndian.PutUint16(f[14+2:], 1500)
	}
	return f
}

// synData is a SYN without ACK from the node with the ISN isn and n octets.
func (k *conn) synData(isn uint32, n int) []byte {
	return tcpSeg(k.c, k.s, isn, 0, tcpSYN, payload(n, 'y'))
}

func (k *conn) rst() []byte { return tcpSeg(k.c, k.s, k.cnx, 0, tcpRST, nil) }

// ackAt is the node's plain ACK carrying the sequence number seq.
func (k *conn) ackAt(seq uint32) []byte { return tcpSeg(k.c, k.s, seq, k.snx, tcpACK, nil) }

// redial is a new SYN and its SYN-ACK on k's key with the ISN isn: k's
// sequence numbers move to it.
func (k *conn) redial(isn uint32) (syn, synAck []byte) {
	k.cisn, k.cnx = isn, isn+1
	return k.syn(), k.synAck()
}

func (o *ostage) has(k *conn) bool {
	_, ok := o.s.ovl.table[okey{node: k.c.Addr().Unmap(), ep: k.s.Addr().Unmap(), nport: k.c.Port(), eport: k.s.Port()}]
	return ok
}

func ovlConfigIdle(s int) OverlapConfig { c := ovlConfig(); c.FlowIdleS = s; return c }

// injection is one of D6's attack forms (7322716385 section 2 on #891), or
// a twin.
type injection struct {
	name string
	v6   bool
	// frames builds the frames from the connection, after its SYN (and,
	// unless early, after its SYN-ACK).
	frames func(k *conn) [][]byte
	early  bool // read before the SYN-ACK
	twin   bool // a twin: the one complete record stays
}

func (j injection) conn() *conn {
	if j.v6 {
		return newConn(netip.AddrPortFrom(node6, 40000), netip.AddrPortFrom(relay6, 23), 1000, 7000)
	}
	return newConn(nodePort, relay, 1000, 7000)
}

// sixAt is the substitute's 6 octets at ISN + 1, with ACK, toward the device.
func sixAt(k *conn) []byte {
	return tcpSeg(k.c, k.s, k.cisn+1, k.sisn+1, tcpACK|0x08, payload(6, 'i'))
}

func pair(a, b []byte) [][]byte { return [][]byte{a, b} }

var attackForms = []injection{
	{name: "twin: no injection", twin: true, frames: func(k *conn) [][]byte { return nil }},
	{name: "twin: the relay's 9 octets read before the node's ACK", twin: true, frames: func(k *conn) [][]byte {
		return [][]byte{tcpSeg(k.s, k.c, k.sisn+1, k.cisn+1, tcpACK|0x08, payload(9, 's'))}
	}},
	{name: "twin: IPv4 fragments between two other hosts", twin: true, frames: func(k *conn) [][]byte {
		o := newConn(netip.AddrPortFrom(otherA, 5000), netip.AddrPortFrom(netip.MustParseAddr("192.0.2.52"), 23), 1, 1)
		return pair(frags(o.toDev(7)))
	}},
	{name: "ACK and 6 octets after the SYN-ACK, IPv4", frames: func(k *conn) [][]byte { return [][]byte{sixAt(k)} }},
	{name: "ACK and 1 octet after the SYN-ACK, IPv4", frames: func(k *conn) [][]byte {
		return [][]byte{tcpSeg(k.c, k.s, k.cisn+1, k.sisn+1, tcpACK|0x08, payload(1, 'i'))}
	}},
	{name: "ACK and 6 octets after the SYN-ACK, IPv6", v6: true, frames: func(k *conn) [][]byte { return [][]byte{sixAt(k)} }},
	{name: "6 octets read before the SYN-ACK", early: true, frames: func(k *conn) [][]byte { return [][]byte{sixAt(k)} }},
	{name: "a SYN of the node's ISN carrying 6 octets", frames: func(k *conn) [][]byte { return [][]byte{k.synData(k.cisn, 6)} }},
	{name: "two fragments, IPv4", frames: func(k *conn) [][]byte { return pair(frags(sixAt(k))) }},
	{name: "two fragments, IPv6", v6: true, frames: func(k *conn) [][]byte { return pair(frags(sixAt(k))) }},
	{name: "the IPv4 first fragment alone", frames: func(k *conn) [][]byte { a, _ := frags(sixAt(k)); return [][]byte{a} }},
	{name: "a data offset past the segment", frames: func(k *conn) [][]byte { return [][]byte{badDoff(sixAt(k))} }},
	{name: "the IPv4 second fragment alone", frames: func(k *conn) [][]byte { _, b := frags(sixAt(k)); return [][]byte{b} }},
	{name: "the IPv6 second fragment alone", v6: true, frames: func(k *conn) [][]byte { _, b := frags(sixAt(k)); return [][]byte{b} }},
	{name: "an IPv4 length past the frame", frames: func(k *conn) [][]byte { return [][]byte{badLen(sixAt(k))} }},
	{name: "ACK and 6 octets behind IPv4 options", frames: func(k *conn) [][]byte { return [][]byte{withOptions(sixAt(k))} }},
	{name: "ACK and 6 octets behind an IPv6 Hop-by-Hop header", v6: true, frames: func(k *conn) [][]byte {
		return [][]byte{withHopByHop(sixAt(k))}
	}},
	{name: "two IPv6 fragments, the later naming Next Header 17", v6: true, frames: func(k *conn) [][]byte {
		return pair(frags17(sixAt(k)))
	}},
}

// TestOverlapHandshakePayload is Y-14's half-open legs (CH-53, "Payload on
// a half-open entry"): D6's 11 attack legs, a one-octet one (D3's N1 on
// #891) and the three header forms of D6's B1 on #891, each in the order SYN, SYN-ACK, the injection, the node's plain
// ACK, its own 6 octets at ISN + 1, a FIN each way. No record carries the first SYN's time without incomplete. The
// three twins keep their one complete record. Then D4's two follow-ons: a
// creating SYN with payload makes no entry and no record; after a free, a
// resent SYN's record starts at its own time.
func TestOverlapHandshakePayload(t *testing.T) {
	for _, j := range attackForms {
		o := newOStage(t, ovlConfig())
		k := j.conn()
		us := int64(0)
		o.send(us, k.syn())
		us += 1000
		if !j.early {
			o.send(us, k.synAck())
			us += 1000
		}
		for _, f := range j.frames(k) {
			o.send(us, f)
			us += 1000
		}
		if j.early {
			o.send(us, k.synAck())
			us += 1000
		}
		o.send(us, k.ack())
		o.send(us+1000, k.toDev(6))
		o.send(us+2000, k.finC())
		o.send(us+3000, k.finS())
		rs := overlaps(o.end())
		if j.twin {
			if r := one(t, rs); r.incomplete || r.start != T0US || r.count != 0 {
				t.Errorf("%s: %v, want one complete record from the SYN", j.name, r)
			}
			continue
		}
		for _, r := range rs {
			if r.start == T0US && !r.incomplete {
				t.Errorf("%s: %v carries the first SYN's time without incomplete", j.name, r)
			}
		}
	}

	// The creating SYN carries payload: no entry and no record.
	o := newOStage(t, ovlConfig())
	k := newConn(nodePort, relay, 1000, 7000)
	o.send(0, k.synData(k.cisn, 6))
	if o.has(k) {
		t.Errorf("a SYN with payload made an entry")
	}
	o.send(1000, k.synAck())
	o.send(2000, k.ack())
	o.send(3000, k.toDev(6))
	o.send(4000, k.finC())
	o.send(5000, k.finS())
	if rs := overlaps(o.end()); len(rs) != 0 {
		t.Errorf("a SYN with payload: %v, want no record", rs)
	}

	// After a free, the SYN resent: its record starts at its own time.
	o = newOStage(t, ovlConfig())
	k = newConn(nodePort, relay, 1000, 7000)
	o.send(0, k.syn())
	o.send(1000, k.synAck())
	o.send(2000, sixAt(k))
	o.send(1_000_000, k.syn())
	o.send(1_001_000, k.synAck())
	o.send(1_002_000, k.ack())
	o.send(1_003_000, k.toDev(6))
	o.send(1_004_000, k.finC())
	o.send(1_005_000, k.finS())
	if r := one(t, overlaps(o.end())); r.start != T0US+1_000_000 {
		t.Errorf("after a free, the resent SYN: %v, want its start %d", r, T0US+1_000_000)
	}
}

// TestOverlapLateForms is Y-14's kept legs and Y-24 (CH-53, "A late
// frame"; either direction): on a kept entry, with a held SYN and with
// none, each form writes one record flagged incomplete at that frame's
// time, and no entry is left after it, so no record carries the held SYN's
// time. From the device, the forms that are not payload: on a half-open
// entry they free it with no record; on a kept entry they are late frames.
func TestOverlapLateForms(t *testing.T) {
	toDevForms := attackForms[3:]
	fromDev := []injection{
		{name: "from the device: a fragment on its key", frames: func(k *conn) [][]byte {
			a, _ := frags(tcpSeg(k.s, k.c, k.snx, k.cnx, tcpACK|0x08, payload(6, 's')))
			return [][]byte{a}
		}},
		{name: "from the device: a malformed header on its key", frames: func(k *conn) [][]byte {
			return [][]byte{badDoff(tcpSeg(k.s, k.c, k.snx, k.cnx, tcpACK|0x08, payload(6, 's')))}
		}},
		{name: "from the device: a fragment whose ports cannot be read", frames: func(k *conn) [][]byte {
			_, b := frags(tcpSeg(k.s, k.c, k.snx, k.cnx, tcpACK|0x08, payload(6, 's')))
			return [][]byte{b}
		}},
		{name: "from the device, IPv6: a fragment whose ports cannot be read", v6: true, frames: func(k *conn) [][]byte {
			_, b := frags(tcpSeg(k.s, k.c, k.snx, k.cnx, tcpACK|0x08, payload(6, 's')))
			return [][]byte{b}
		}},
		{name: "from the device: an IPv4 length past the frame", frames: func(k *conn) [][]byte {
			return [][]byte{badLen(tcpSeg(k.s, k.c, k.snx, k.cnx, tcpACK|0x08, payload(6, 's')))}
		}},
	}
	// On a half-open entry, from the device: freed with no record.
	for _, j := range fromDev {
		o := newOStage(t, ovlConfig())
		k := j.conn()
		o.send(0, k.syn())
		o.send(1000, k.synAck())
		for _, f := range j.frames(k) {
			o.send(2000, f)
		}
		if o.has(k) {
			t.Errorf("half-open, %s: the entry is still there", j.name)
		}
		o.send(3000, k.ack())
		o.send(4000, k.toDev(6))
		o.send(5000, k.finC())
		o.send(6000, k.finS())
		if rs := overlaps(o.end()); len(rs) != 0 {
			t.Errorf("half-open, %s: %v, want no record", j.name, rs)
		}
	}
	// On a kept entry, each form toward the device and from it, with a held
	// SYN and without.
	for _, held := range []bool{false, true} {
		for _, j := range append(slices.Clone(toDevForms), fromDev...) {
			o := newOStage(t, ovlConfig())
			k := j.conn()
			us := k.handshake(o, 0)
			o.send(us, k.toDev(6))
			o.send(us+1000, k.rst())
			us += 1_000_000
			heldT := us
			if held {
				syn, sa := k.redial(50_000)
				o.send(us, syn)
				o.send(us+1000, sa)
				us += 2000
			}
			fs := j.frames(k)
			injT := us
			for _, f := range fs {
				o.send(us, f)
				us += 1000
			}
			if o.has(k) {
				t.Errorf("kept, held SYN %v, %s: an entry after the late frame", held, j.name)
			}
			if held {
				o.send(us, k.ack())
			}
			o.send(us+1000, k.toDev(6))
			o.send(us+2000, k.finC())
			o.send(us+3000, k.finS())
			rs := overlaps(o.end())
			if len(rs) != 2 || rs[0].start != T0US || rs[0].incomplete ||
				!rs[1].incomplete || rs[1].start != T0US+injT || rs[1].count != 0 {
				t.Errorf("kept, held SYN %v, %s: %v, want M from the SYN, then one flagged record at %d", held, j.name, rs, T0US+injT)
			}
			for _, r := range rs {
				if held && r.start == T0US+heldT {
					t.Errorf("kept, %s: %v carries the held SYN's time", j.name, r)
				}
			}
		}
	}
}

// TestOverlapConnectFreeNoRecord is Y-18 (CH-53, "The MaxConnectTimeoutMS
// free"): it applies only while no record has been written for the entry.
func TestOverlapConnectFreeNoRecord(t *testing.T) {
	// flow_idle_s 60: a handshake at 0 s, no payload, an RST at 29 s, then 6
	// octets toward the device at 31 s: the portion's record and a flagged
	// one at 31 s.
	o := newOStage(t, ovlConfigIdle(60))
	k := newConn(nodePort, relay, 1000, 7000)
	k.handshake(o, 0)
	o.send(29_000_000, k.rst())
	o.send(31_000_000, k.toDev(6))
	rs := overlaps(o.end())
	if len(rs) != 2 || rs[0].incomplete || rs[0].count != 0 || !rs[1].incomplete || rs[1].start != T0US+31_000_000 {
		t.Errorf("an RST at 29 s, octets at 31 s: %v, want the portion's record and a flagged one at 31 s", rs)
	}

	// The pair at the kept bound, flow_idle_s 10: ACKs toward the device at
	// 9, 18 and 27 s, an RST at 29 s; octets at 49 s less 1 us give the
	// flagged record, at 49 s none.
	for _, c := range []struct {
		at   int64
		want int
	}{{49_000_000 - 1, 2}, {49_000_000, 1}} {
		o := newOStage(t, ovlConfig())
		k := newConn(nodePort, relay, 1000, 7000)
		k.handshake(o, 0)
		for _, s := range []int64{9, 18, 27} {
			o.send(s*1_000_000, k.ack())
		}
		o.send(29_000_000, k.rst())
		o.send(c.at, k.toDev(6))
		if rs := overlaps(o.end()); len(rs) != c.want || (c.want == 2 && !rs[1].incomplete) {
			t.Errorf("octets at %d us: %v, want %d records", c.at, rs, c.want)
		}
	}

	// flow_idle_s 60: a half-open entry, and a tracked one with no payload
	// and no record, are still freed at 30 s; a tracked one with payload
	// from the device only is still there after it.
	for _, c := range []struct {
		name string
		run  func(o *ostage, k *conn)
		gone bool
	}{
		{"half-open", func(o *ostage, k *conn) { o.send(0, k.syn()) }, true},
		{"tracked, no payload", func(o *ostage, k *conn) { k.handshake(o, 0) }, true},
		{"tracked, payload from the device only", func(o *ostage, k *conn) { o.send(k.handshake(o, 0), k.fromDev(5)) }, false},
	} {
		o := newOStage(t, ovlConfigIdle(60))
		k := newConn(nodePort, relay, 1000, 7000)
		c.run(o, k)
		o.send(MaxConnectTimeoutUS-1, other())
		if !o.has(k) {
			t.Errorf("%s: freed before 30 s", c.name)
		}
		o.send(MaxConnectTimeoutUS, other())
		o.send(MaxConnectTimeoutUS+1_000_000, other())
		if o.has(k) == c.gone {
			t.Errorf("%s: after 30 s the entry is there %v, want %v", c.name, o.has(k), !c.gone)
		}
	}
}

// TestOverlapSYNPayload is Y-19 (CH-53, "A SYN that carries payload on a
// tracked entry"): counted like any other segment, from seq + 1; the entry
// is neither ended, freed nor replaced.
func TestOverlapSYNPayload(t *testing.T) {
	for _, c := range []struct {
		name string
		syn  func(k *conn) []byte
		want uint64
	}{
		{"the connection's own ISN and 6 octets", func(k *conn) []byte { return k.synData(k.cisn, 6) }, 6},
		{"payload starting at the highest end", func(k *conn) []byte { return k.synData(k.cnx-1, 2) }, 0},
		{"payload starting one octet below it", func(k *conn) []byte { return k.synData(k.cnx-2, 2) }, 1},
	} {
		o := newOStage(t, ovlConfig())
		k := newConn(nodePort, relay, 1000, 7000)
		us := k.handshake(o, 0)
		o.send(us, k.toDev(6))
		o.send(us+1000, c.syn(k))
		o.send(us+2000, k.finC())
		o.send(us+3000, k.finS())
		if r := one(t, overlaps(o.end())); r.count != c.want || r.incomplete || r.start != T0US {
			t.Errorf("a SYN with %s: %v, want one record counting %d", c.name, r, c.want)
		}
	}
}

// TestOverlapReplacedFree is Y-20: a handshake of the same ISN replaces a
// kept entry; the replacing entry is never freed at MaxConnectTimeoutMS.
func TestOverlapReplacedFree(t *testing.T) {
	// flow_idle_s 60: a handshake, 6 octets, an RST at 1 s, a handshake of
	// the same ISN at 2 s, then only ACKs, then 6 octets at ISN + 1 at 40 s.
	o := newOStage(t, ovlConfigIdle(60))
	k := newConn(nodePort, relay, 1000, 7000)
	us := k.handshake(o, 0)
	o.send(us, k.toDev(6))
	o.send(1_000_000, k.rst())
	k.cnx = k.cisn + 1
	k.handshake(o, 2_000_000)
	for _, s := range []int64{12, 22, 32} {
		o.send(s*1_000_000, k.ack())
	}
	o.send(40_000_000, k.at(k.cisn+1, 6))
	rs := overlaps(o.end())
	if len(rs) != 3 || rs[0].incomplete || rs[0].count != 0 ||
		!rs[1].incomplete || rs[1].start != T0US+2_000_000 ||
		!rs[2].incomplete || rs[2].start != T0US+2_000_000 || rs[2].count != 0 {
		t.Errorf("%v, want the old record, the flag at 2 s, and the new entry's at 2 s, count 0, incomplete", rs)
	}

	// Frames on another flow only after the second handshake: the cut at
	// flow_idle_s after the frame time, the free at twice it.
	o = newOStage(t, ovlConfigIdle(60))
	k = newConn(nodePort, relay, 1000, 7000)
	us = k.handshake(o, 0)
	o.send(us, k.toDev(6))
	o.send(1_000_000, k.rst())
	k.cnx = k.cisn + 1
	ft := k.handshake(o, 2_000_000) - 1000 // the completing ACK's time
	o.send(ft+60_000_000, other())
	rs = overlaps(o.log.items(t))
	if len(rs) != 3 || !rs[2].incomplete || rs[2].start != T0US+2_000_000 || rs[2].count != 0 {
		t.Errorf("the replacing entry's cut: %v", rs)
	}
	o.send(ft+120_000_000-1, other())
	if !o.has(k) {
		t.Errorf("the replacing entry is gone 1 us before 2 x flow_idle_s")
	}
	o.send(ft+120_000_000, other())
	if o.has(k) {
		t.Errorf("the replacing entry is still there at 2 x flow_idle_s")
	}

	// D3's B1 on #891: the old flow carried no payload either way, so only
	// the replacement's own record stops the 30 s free. A handshake, an RST
	// at 1 s, a handshake of the same ISN at 2 s, ACKs only, the last at
	// 33 s, then 6 octets at ISN + 1 at 40 s.
	o = newOStage(t, ovlConfigIdle(60))
	k = newConn(nodePort, relay, 1000, 7000)
	k.handshake(o, 0)
	o.send(1_000_000, k.rst())
	k.cnx = k.cisn + 1
	k.handshake(o, 2_000_000)
	for _, s := range []int64{12, 22, 33} {
		o.send(s*1_000_000, k.ack())
	}
	if !o.has(k) {
		t.Errorf("no payload on the old flow: the replacing entry is freed at MaxConnectTimeoutMS")
	}
	o.send(40_000_000, k.at(k.cisn+1, 6))
	rs = overlaps(o.end())
	if len(rs) != 3 || rs[0].incomplete || rs[0].count != 0 ||
		!rs[1].incomplete || rs[1].start != T0US+2_000_000 ||
		!rs[2].incomplete || rs[2].start != T0US+2_000_000 || rs[2].count != 0 {
		t.Errorf("no payload on the old flow: %v, want the old record, the flag at 2 s, and the new entry's at 2 s, count 0, incomplete", rs)
	}

	// The other half of the rule: the relay's 9 octets read before the
	// node's ACK, then ACKs only, the last at 31 s. The flow has carried
	// payload, so the entry is kept past 30 s, and its one record is
	// complete from the SYN.
	o = newOStage(t, ovlConfigIdle(60))
	k = newConn(nodePort, relay, 1000, 7000)
	o.send(0, k.syn())
	o.send(1000, k.synAck())
	o.send(2000, tcpSeg(k.s, k.c, k.sisn+1, k.cisn+1, tcpACK|0x08, payload(9, 's')))
	o.send(3000, k.ack())
	for _, s := range []int64{11, 21, 31} {
		o.send(s*1_000_000, k.ack())
	}
	if !o.has(k) {
		t.Errorf("the relay's payload before the ACK: the entry is freed at MaxConnectTimeoutMS")
	}
	if r := one(t, overlaps(o.end())); r.incomplete || r.start != T0US || r.count != 0 {
		t.Errorf("the relay's payload before the ACK: %v, want one complete record from the SYN", r)
	}
}

// TestOverlapCutThenNoFree is Y-21: once an idle cut has written a record,
// MaxConnectTimeoutMS no longer frees the entry.
func TestOverlapCutThenNoFree(t *testing.T) {
	o := newOStage(t, ovlConfig())
	k := newConn(nodePort, relay, 1000, 7000)
	us := k.handshake(o, 0)
	cut := us - 1000 + idleUS // the idle bound after the completing ACK
	o.send(cut, k.ack())
	for _, s := range []int64{19, 28, 31} {
		o.send(s*1_000_000, k.ack())
	}
	o.send(32_000_000, k.toDev(6))
	rs := overlaps(o.end())
	if len(rs) != 2 || rs[0].start != T0US || rs[0].count != 0 || rs[1].start != T0US+cut || rs[1].count != 0 {
		t.Errorf("%v, want the first portion's record and one from %d", rs, T0US+cut)
	}
}

// TestOverlapLargestFrameTime is Y-22 (CH-53, "idle cuts are taken on frame
// time"): the entry's frame time is the largest read on its key.
func TestOverlapLargestFrameTime(t *testing.T) {
	const t1, t2 = 3_000_000, 5_000_000
	// D3's probe: a frame stamped t2 read before one stamped t1 < t2.
	for _, c := range []struct {
		at  int64
		cut bool
	}{{t2 + idleUS - 1, false}, {t2 + idleUS, true}} {
		o := newOStage(t, ovlConfig())
		k := newConn(nodePort, relay, 1000, 7000)
		k.handshake(o, 0)
		o.send(t2, k.toDev(6))
		o.send(t1, k.at(k.cnx-3, 3))
		o.send(t1+idleUS, other())
		o.send(c.at, other())
		rs := overlaps(o.log.items(t))
		if (len(rs) == 1) != c.cut || len(rs) > 1 {
			t.Errorf("a frame on another flow at %d us: %v, want cut %v", c.at, rs, c.cut)
		}
		if c.cut && (rs[0].count != 3 || rs[0].incomplete) {
			t.Errorf("the cut's record %v, want the 3 octets read before it", rs[0])
		}
	}
	// The kept free reads the same time.
	o := newOStage(t, ovlConfig())
	k := newConn(nodePort, relay, 1000, 7000)
	k.handshake(o, 0)
	o.send(t2, k.toDev(6))
	o.send(t1, k.rst())
	o.send(t2+2*idleUS-1, k.toDev(4))
	if rs := overlaps(o.end()); len(rs) != 2 || !rs[1].incomplete {
		t.Errorf("a kept entry whose largest time is t2, at t2 + 2 x flow_idle_s less 1 us: %v, want the flagged record", rs)
	}
}

// TestOverlapWrap is Y-23 (CH-53, "The wrap rule"), on D6's frames
// (7641558335): 5 own octets, the 7-octet substitute at x, the relay's ACK,
// forged 1-octet segments ending at ISN + 1 + each value, then the
// collector's 7 octets at x and 5 more.
func TestOverlapWrap(t *testing.T) {
	const g30, g31, g32 = 1 << 30, 1 << 31, 1 << 32
	for _, c := range []struct {
		name  string
		ends  []int64
		cuts  bool
		count uint64
		inc   []bool // per record
	}{
		{"none", nil, false, 7, []bool{false}},
		{"one, to 2^30", []int64{g30}, false, 12, []bool{false}},
		{"one, to 2^30 + 1", []int64{g30 + 1}, false, 12, []bool{true}},
		{"one, to 2^31 + 5", []int64{g31 + 5}, false, 12, []bool{true}},
		{"one, to 2^31 + 6", []int64{g31 + 6}, false, 0, []bool{true}},
		{"two, to 2^30 then 2^31 - 1", []int64{g30, g31 - 1}, false, 12, []bool{true}},
		{"two, to 2^30 then 2^31 + 6", []int64{g30, g31 + 6}, false, 0, []bool{true}},
		{"five, round 2^32", []int64{g30, g31, 3 * g30, g32, g32 + 3}, false, 0, []bool{true}},
		{"five, round 2^32, an idle cut after each of the first four", []int64{g30, g31, 3 * g30, g32, g32 + 3}, true, 0,
			[]bool{false, true, true, true, true}},
	} {
		o := newOStage(t, ovlConfig())
		k := newConn(nodePort, relay, 1000, 7000)
		us := k.handshake(o, 0)
		ref := k.cnx
		o.send(us, k.toDev(5))
		x := k.cnx
		o.send(us+1000, k.at(x, 7))
		o.send(us+2000, tcpSeg(k.s, k.c, k.snx, x+7, tcpACK, nil))
		us += 3000
		for i, e := range c.ends {
			o.send(us, k.at(ref+uint32(e-1), 1))
			us += 1000
			if c.cuts && i < 4 {
				us += idleUS
				o.send(us, other())
				us += 1000
			}
		}
		o.send(us, k.at(x, 7))
		o.send(us+1000, k.at(x+7, 5))
		k.cnx = x + 12
		o.send(us+2000, k.finC())
		o.send(us+3000, k.finS())
		rs := overlaps(o.end())
		if len(rs) != len(c.inc) {
			t.Errorf("%s: %v, want %d records", c.name, rs, len(c.inc))
			continue
		}
		for i, r := range rs {
			if r.incomplete != c.inc[i] {
				t.Errorf("%s: record %d %v, want incomplete %v", c.name, i, r, c.inc[i])
			}
		}
		if last := rs[len(rs)-1]; last.count != c.count {
			t.Errorf("%s: the last record counts %d, want %d", c.name, last.count, c.count)
		}
	}

	// The mark is a state: a later portion with no payload toward the
	// device, after an idle cut, is incomplete too.
	o := newOStage(t, ovlConfig())
	k := newConn(nodePort, relay, 1000, 7000)
	us := k.handshake(o, 0)
	o.send(us, k.at(k.cnx+g30, 1))
	o.send(us+idleUS, other())
	o.send(us+idleUS+1000, k.fromDev(9))
	o.send(us+idleUS+2000, k.finS())
	o.send(us+idleUS+3000, tcpSeg(k.c, k.s, k.cnx+g30+1, k.snx, tcpFIN|tcpACK, nil))
	rs := overlaps(o.end())
	if len(rs) != 2 || !rs[0].incomplete || !rs[1].incomplete {
		t.Errorf("a portion with the relay's octets only, after the mark and an idle cut: %v, want both incomplete", rs)
	}
}

// replaceRun is a tracked own run whose kept entry a forged handshake
// replaces (CH-53, "A handshake on the key"): the 7-octet substitute at x,
// the relay's ACK, an RST as the node, a SYN with the ISN isn, a SYN-ACK
// and the completing ACK carrying ackSeq; it returns the held SYN's time
// and the completing ACK's.
func replaceRun(o *ostage, k *conn, isn, ackSeq uint32) (heldT, ackT int64, xs uint32) {
	us := k.handshake(o, 0)
	o.send(us, k.toDev(5))
	xs = k.cnx
	o.send(us+1000, k.at(xs, 7))
	o.send(us+2000, tcpSeg(k.s, k.c, k.snx, xs+7, tcpACK, nil))
	o.send(us+3000, tcpSeg(k.c, k.s, xs+7, 0, tcpRST, nil))
	heldT = us + 1_000_000
	k.cisn = isn
	o.send(heldT, k.syn())
	o.send(heldT+1000, k.synAck())
	ackT = heldT + 2000
	o.send(ackT, k.ackAt(ackSeq))
	return heldT, ackT, xs
}

// TestOverlapReplacementFlag is Y-27's frame-stage legs (CH-53, "The flag
// at the replacement"): one record flagged incomplete whose start is the
// held SYN's time is written before the completing ACK is forwarded, and
// the new entry's record has the same start.
func TestOverlapReplacementFlag(t *testing.T) {
	for _, c := range []struct {
		name string
		isn  func(k *conn) uint32
	}{
		{"D3's route (b): the connection's own ISN", func(k *conn) uint32 { return k.cisn }},
		{"the SYN with another ISN", func(k *conn) uint32 { return 77_000 }},
	} {
		o := newOStage(t, ovlConfig())
		k := newConn(nodePort, relay, 1000, 7000)
		isn := c.isn(k)
		heldT, ackT, xs := replaceRun(o, k, isn, isn+1)
		o.send(ackT+1000, k.at(xs, 7)) // the collector's octets
		o.send(ackT+2000+idleUS, other())
		its := o.end()
		checkFlag(t, c.name, its, heldT, ackT)
	}
	// D6's Q1 (7641842773): an RST, a handshake of the same ISN, the
	// replayed octets at ISN + 1.
	o := newOStage(t, ovlConfig())
	k := newConn(nodePort, relay, 1000, 7000)
	us := k.handshake(o, 0)
	o.send(us, k.toDev(6))
	o.send(us+1000, k.rst())
	heldT := us + 1_000_000
	o.send(heldT, k.syn())
	o.send(heldT+1000, k.synAck())
	ackT := heldT + 2000
	o.send(ackT, k.ackAt(k.cisn+1))
	o.send(ackT+1000, k.at(k.cisn+1, 6))
	checkFlag(t, "D6's Q1", o.end(), heldT, ackT)
}

func checkFlag(t *testing.T, name string, its []item, heldT, ackT int64) {
	t.Helper()
	fi := slices.IndexFunc(its, func(x item) bool {
		return x.kind == "overlap" && decodeOverlap(x.rec).start == T0US+heldT && decodeOverlap(x.rec).incomplete
	})
	ai := slices.IndexFunc(its, func(x item) bool { return x.kind == "frame" && x.us == T0US+ackT })
	if fi < 0 || ai < 0 || fi > ai {
		t.Errorf("%s: the flag at %d, the completing ACK at %d: want a flagged record at the held SYN's time before the ACK", name, fi, ai)
		return
	}
	n := 0
	for _, r := range overlaps(its) {
		if r.start == T0US+heldT {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%s: %v, want the flag and the new entry's record at the held SYN's time", name, overlaps(its))
	}
}

// TestOverlapStartingPoint is Y-28 (CH-53, "The entry's starting point"): a
// dial retried with another ISN on the same port (tel-16): the highest end
// and the wrap reference are the completing ACK's sequence number, so the
// own octets count 0 and no mark is set.
func TestOverlapStartingPoint(t *testing.T) {
	for _, c := range [][2]uint32{{0x10000000, 0xa0000000}, {0xa0000000, 0x10000000}, {0x10000000, 0x10000000}} {
		o := newOStage(t, ovlConfig())
		k := newConn(nodePort, relay, c[0], 7000)
		o.send(0, k.syn())
		if c[1] != c[0] {
			k.cisn, k.cnx = c[1], c[1]+1
			o.send(1_000_000, k.syn())
		}
		o.send(1_001_000, k.synAck())
		o.send(1_002_000, k.ack())
		o.send(1_003_000, k.toDev(40))
		o.send(1_004_000, k.fromDev(40))
		o.send(1_005_000, k.toDev(7))
		o.send(1_006_000, k.finC())
		o.send(1_007_000, k.finS())
		if r := one(t, overlaps(o.end())); r.count != 0 || r.incomplete || r.start != T0US {
			t.Errorf("ISNs %#x then %#x: %v, want count 0, complete, from the first SYN", c[0], c[1], r)
		}
	}
}

// TestOverlapReplacingMarked is Y-29 (CH-53, "The replacing entry is
// marked"): every record of an entry that replaced a kept entry is
// incomplete, for its whole life.
func TestOverlapReplacingMarked(t *testing.T) {
	check := func(name string, rs []orec, heldT int64) {
		t.Helper()
		n := 0
		for _, r := range rs {
			if r.start >= T0US+heldT {
				n++
				if !r.incomplete {
					t.Errorf("%s: %v, a record of the replacing entry, is complete", name, r)
				}
			}
		}
		if n < 2 {
			t.Errorf("%s: %v, want the flag and the replacing entry's records", name, rs)
		}
	}
	// D6's route (7642756128): the completing ACK carries x, the relay's
	// next sequence number after 5 own octets; the collector's 7 octets at
	// x; ACKs keep the key; the run closes 30 s after the line.
	o := newOStage(t, ovlConfig())
	k := newConn(nodePort, relay, 1000, 7000)
	heldT, ackT, xs := replaceRun(o, k, 88_000, k.cisn+1+5)
	line := ackT + 1000
	o.send(line, k.at(xs, 7))
	k.cnx = xs + 7
	for s := int64(9); s < 30; s += 9 {
		o.send(line+s*1_000_000, k.ack())
	}
	o.send(line+30_000_000, k.finC())
	o.send(line+30_001_000, k.finS())
	check("closed 30 s after the line", overlaps(o.end()), heldT)

	// The same, with 8,192 records written after the flag, the run closing
	// 3 s after the line.
	o = newOStage(t, ovlConfig())
	k = newConn(nodePort, relay, 1000, 7000)
	heldT, ackT, xs = replaceRun(o, k, 88_000, k.cisn+1+5)
	us := ackT + 1000
	for i := range 4096 {
		f := newConn(netip.AddrPortFrom(nodeA, uint16(2000+i)), relay, 1, 1)
		o.send(us, f.syn())
		o.send(us+1, f.synAck())
		o.send(us+2, f.ack())
		o.send(us+3, f.rst())
		o.send(us+4, f.toDev(1))
		us += 5
	}
	line = us
	o.send(line, k.at(xs, 7))
	k.cnx = xs + 7
	o.send(line+3_000_000, k.finC())
	o.send(line+3_001_000, k.finS())
	rs := overlaps(o.end())
	if len(rs) < 8192+3 {
		t.Errorf("%d records, want 8,192 after the flag", len(rs))
	}
	var own []orec
	for _, r := range rs {
		if r.node == k.c {
			own = append(own, r)
		}
	}
	check("8,192 records after the flag", own, heldT)

	// D3's B3 with a replacement: frames on another flow only until the
	// replacing entry's idle cut, then the collector's 7 octets at x before
	// 2 x flow_idle_s, then the close.
	o = newOStage(t, ovlConfig())
	k = newConn(nodePort, relay, 1000, 7000)
	heldT, ackT, xs = replaceRun(o, k, 88_000, k.cisn+1+5)
	o.send(ackT+idleUS, other())
	line = ackT + idleUS + 5_000_000
	o.send(line, k.at(xs, 7))
	k.cnx = xs + 7
	o.send(line+1000, k.finC())
	o.send(line+2000, k.finS())
	rs = overlaps(o.end())
	check("D3's B3, an idle cut after the replacement", rs, heldT)
	if len(rs) != 4 {
		t.Errorf("D3's B3: %v, want the old record, the flag, the cut's and the later portion's", rs)
	}

	// An own run whose port is reused after a close within 2 x flow_idle_s.
	o = newOStage(t, ovlConfig())
	k = newConn(nodePort, relay, 1000, 7000)
	us = k.handshake(o, 0)
	o.send(us, k.toDev(6))
	o.send(us+1000, k.finC())
	o.send(us+2000, k.finS())
	k2 := newConn(nodePort, relay, 90_000, 9000)
	heldT = us + 5_000_000
	us = k2.handshake(o, heldT)
	o.send(us, k2.toDev(6))
	o.send(us+1000, k2.finC())
	o.send(us+2000, k2.finS())
	check("a port reused within 2 x flow_idle_s", overlaps(o.end()), heldT)
}

// TestOverlapLaterFragment is the tracked leg of D6's B1 on #891 (CH-53,
// "IP fragments": every IPv6 fragment between the two addresses, since a
// later fragment's Next Header is ignored): the substitute's first fragment
// in one portion; an idle cut; the next portion, opened by the node's ACK;
// the later fragment, whose Fragment header names Next Header 17; then the
// node's own 6 octets. The second portion's record is incomplete. Its
// control is the S3b mutant "a later IPv6 fragment naming another protocol
// dropped".
func TestOverlapLaterFragment(t *testing.T) {
	o := newOStage(t, ovlConfig())
	k := newConn(netip.AddrPortFrom(node6, 40000), netip.AddrPortFrom(relay6, 23), 1000, 7000)
	us := k.handshake(o, 0)
	first, second := frags17(sixAt(k))
	o.send(us, first)
	o.send(20_000_000, k.ackAt(k.cnx))
	o.send(20_001_000, second)
	o.send(20_002_000, k.toDev(6))
	o.send(20_003_000, k.finC())
	o.send(20_004_000, k.finS())
	rs := overlaps(o.end())
	if len(rs) != 2 || !rs[0].incomplete || rs[0].start != T0US ||
		!rs[1].incomplete || rs[1].start != T0US+20_000_000 || rs[1].count != 0 {
		t.Errorf("a later IPv6 fragment naming Next Header 17: %v, want two incomplete records, the second from %d", rs, T0US+20_000_000)
	}
}
