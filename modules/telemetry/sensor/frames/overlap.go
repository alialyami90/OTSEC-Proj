package frames

import (
	"bufio"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The overlap table's sensor bounds (CH-53): its entries, half-open, tracked
// and kept together; and how long an entry whose flow has carried no
// payload is kept, a half-open one included.
const (
	MaxOverlapFlows     = 4096
	MaxConnectTimeoutUS = 30_000_000
)

// flow_idle_s's bounds and default (contracts/netobs: MinFlowIdleS,
// MaxFlowIdleS, DefaultFlowIdleS).
const (
	MinFlowIdleS     = 10
	MaxFlowIdleS     = 600
	DefaultFlowIdleS = 60
)

// MaxOverlapList bounds each of the two lists, so a configuration file
// cannot size the stage's memory.
const MaxOverlapList = 256

// OverlapConfig is CH-53's two lists, read at the stage's start, and
// flow_idle_s. With both lists empty no flow is tracked and no overlap
// record is written.
type OverlapConfig struct {
	Nodes     []netip.Addr     // the node's addresses
	Endpoints []netip.AddrPort // the collector endpoints: a relay's address and Telnet port
	FlowIdleS int              // flow_idle_s, the engine's tcp_inactivity_timeout
}

func (c *OverlapConfig) validate() error {
	if len(c.Nodes) == 0 && len(c.Endpoints) == 0 {
		return nil
	}
	if len(c.Nodes) == 0 || len(c.Endpoints) == 0 {
		return errors.New("frames: the overlap lists need a node address and an endpoint")
	}
	if len(c.Nodes) > MaxOverlapList || len(c.Endpoints) > MaxOverlapList {
		return fmt.Errorf("frames: more than %d entries in an overlap list", MaxOverlapList)
	}
	for _, a := range c.Nodes {
		if !a.IsValid() || a.Zone() != "" || a.Unmap().IsUnspecified() {
			return fmt.Errorf("frames: node address %v", a)
		}
	}
	for _, e := range c.Endpoints {
		if !e.Addr().IsValid() || e.Addr().Zone() != "" || e.Addr().Unmap().IsUnspecified() || e.Port() == 0 {
			return fmt.Errorf("frames: endpoint %v", e)
		}
	}
	if c.FlowIdleS < MinFlowIdleS || c.FlowIdleS > MaxFlowIdleS {
		return fmt.Errorf("frames: flow_idle_s %d not in [%d, %d]", c.FlowIdleS, MinFlowIdleS, MaxFlowIdleS)
	}
	return nil
}

// ReadOverlapConfig reads CH-53's two lists: lines "node <address>" and
// "endpoint <address> <port>", each line ended by a newline, with no other
// line, no duplicate and no zone. Anything else is refused, and the stage
// does not start.
func ReadOverlapConfig(r io.Reader) (OverlapConfig, error) {
	var c OverlapConfig
	seen := map[string]bool{}
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if seen[line] {
			return c, fmt.Errorf("frames: overlap line %d repeats a line", n)
		}
		seen[line] = true
		f := strings.Split(line, " ")
		switch {
		case len(f) == 2 && f[0] == "node":
			a, err := netip.ParseAddr(f[1])
			if err != nil {
				return c, fmt.Errorf("frames: overlap line %d: %w", n, err)
			}
			c.Nodes = append(c.Nodes, a)
		case len(f) == 3 && f[0] == "endpoint":
			a, err := netip.ParseAddr(f[1])
			if err != nil {
				return c, fmt.Errorf("frames: overlap line %d: %w", n, err)
			}
			p, err := strconv.ParseUint(f[2], 10, 16)
			if err != nil || f[2] != strconv.FormatUint(p, 10) {
				return c, fmt.Errorf("frames: overlap line %d: port %q", n, f[2])
			}
			c.Endpoints = append(c.Endpoints, netip.AddrPortFrom(a, uint16(p)))
		default:
			return c, fmt.Errorf("frames: overlap line %d is not node or endpoint", n)
		}
	}
	return c, sc.Err()
}

// okey is a tracked flow's key: the node's end and the endpoint's.
type okey struct {
	node, ep     netip.Addr // unmapped
	nport, eport uint16
}

func keyCmp(a, b okey) int {
	if c := a.node.Compare(b.node); c != 0 {
		return c
	}
	if c := a.ep.Compare(b.ep); c != 0 {
		return c
	}
	return cmp.Or(cmp.Compare(a.nport, b.nport), cmp.Compare(a.eport, b.eport))
}

type ostate uint8

const (
	half    ostate = iota + 1 // the node's SYN seen, the handshake not complete
	tracked                   // the handshake seen whole
	kept                      // ended by fin both ways or rst, kept for 2 x flow_idle_s
)

// oentry is one entry of the overlap table. Times are Unix microseconds,
// as written into the engine's pipe.
type oentry struct {
	state   ostate
	made    int64 // the first SYN's time: MaxConnectTimeoutUS runs from it
	last    int64 // the time of the last frame read on the key, either way
	payload bool  // the flow has carried payload either way

	// The handshake, on a half-open entry and on a kept one. synT is the
	// first SYN's time, which a retransmitted SYN does not replace.
	synT     int64
	synISN   uint32
	heldSyn  bool // a kept entry holds a SYN
	devISN   uint32
	devISNOK bool

	// A tracked entry's portion.
	open       bool  // a portion is open: false after an idle cut until the key's next frame
	start      int64 // the portion's start
	hi         int64 // the highest sequence end toward the device, unwrapped
	count      uint64
	incomplete bool
	fin        uint8 // 1: the node sent a FIN; 2: the endpoint did
}

// overlapRecord is one record for pipe 3.
type overlapRecord struct {
	key        okey
	start      int64
	count      uint64
	incomplete bool
}

// overlap is CH-53's table: the overlap count per portion of each tracked
// flow, from the IP and TCP headers alone.
type overlap struct {
	nodes     map[netip.Addr]bool
	eps       map[netip.AddrPort]bool
	idleS     int
	idleUS    int64
	max       int
	table     map[okey]*oentry
	next      int64 // no timer is due before this
	TableFull uint64
	emit      func(overlapRecord) error
}

func newOverlap(c OverlapConfig, emit func(overlapRecord) error) *overlap {
	if len(c.Nodes) == 0 {
		return nil
	}
	o := &overlap{nodes: map[netip.Addr]bool{}, eps: map[netip.AddrPort]bool{}, idleS: c.FlowIdleS,
		idleUS: int64(c.FlowIdleS) * 1e6, max: MaxOverlapFlows, table: map[okey]*oentry{}, emit: emit, next: 1<<63 - 1}
	for _, a := range c.Nodes {
		o.nodes[a.Unmap()] = true
	}
	for _, e := range c.Endpoints {
		o.eps[netip.AddrPortFrom(e.Addr().Unmap(), e.Port())] = true
	}
	return o
}

// usTime is a time in microseconds as the engine reads it: tv_sec +
// tv_usec / 1e6 in IEEE 754 double (CH-53, "A frame at exactly the bound
// cuts the flow, in both programs").
func usTime(us int64) float64 { return float64(us/1e6) + float64(us%1e6)/1e6 }

// idleDue says that a frame at t cuts a portion whose last frame was at
// last: last + flow_idle_s <= t, computed as the engine computes it.
func (o *overlap) idleDue(last, t int64) bool {
	return usTime(last)+float64(o.idleS) <= usTime(t)
}

// due lowers next to the entry's earliest timer.
func (o *overlap) due(e *oentry) {
	d := int64(1<<63 - 1)
	if e.state == tracked && e.open {
		d = e.last + o.idleUS - 1 // a lower bound: the cut itself is idleDue's
	}
	if !e.payload || e.state == half {
		d = min(d, e.made+MaxConnectTimeoutUS)
	}
	if e.state != half {
		d = min(d, e.last+2*o.idleUS)
	}
	o.next = min(o.next, d)
}

// advance takes the timers due at t, the time of the frame about to be
// written to the engine, before it is written (CH-53, "The order of a
// record and its end"): first the idle cuts, each writing its portion's
// record and keeping its entry, in the order of their last times; then the
// frees, which write nothing.
func (o *overlap) advance(t int64) error {
	if t < o.next {
		return nil
	}
	var cuts []okey
	for k, e := range o.table {
		if e.state == tracked && e.open && o.idleDue(e.last, t) {
			cuts = append(cuts, k)
		}
	}
	slices.SortFunc(cuts, func(a, b okey) int {
		return cmp.Or(cmp.Compare(o.table[a].last, o.table[b].last), keyCmp(a, b))
	})
	for _, k := range cuts {
		e := o.table[k]
		if err := o.write(k, e, e.start); err != nil {
			return err
		}
		e.open, e.fin = false, 0
	}
	o.next = 1<<63 - 1
	for k, e := range o.table {
		if ((!e.payload || e.state == half) && t-e.made >= MaxConnectTimeoutUS) || (e.state != half && t-e.last >= 2*o.idleUS) {
			delete(o.table, k)
			continue
		}
		o.due(e)
	}
	return nil
}

// write writes the portion's record and clears its counts.
func (o *overlap) write(k okey, e *oentry, start int64) error {
	err := o.emit(overlapRecord{key: k, start: start, count: e.count, incomplete: e.incomplete})
	e.count, e.incomplete = 0, false
	return err
}

// flush writes the record of every open portion, at the end of input.
func (o *overlap) flush() error {
	var ks []okey
	for k, e := range o.table {
		if e.state == tracked && e.open {
			ks = append(ks, k)
		}
	}
	slices.SortFunc(ks, func(a, b okey) int { return cmp.Or(cmp.Compare(o.table[a].start, o.table[b].start), keyCmp(a, b)) })
	for _, k := range ks {
		e := o.table[k]
		if err := o.write(k, e, e.start); err != nil {
			return err
		}
		e.open = false
	}
	return nil
}

// TCP flags.
const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

// The kinds of segment parse finds.
const (
	segNone      = iota // not TCP over IP, or not a fragment of it
	segTCP              // a whole TCP segment
	segFrag             // an IP fragment of a TCP segment (IPv4), or any IPv6 fragment
	segMalformed        // lengths inconsistent with each other or with the frame
)

// seg is what parse reads from a frame's IP and TCP headers. It reads no
// payload octet (C13 0.3 section 10).
type seg struct {
	kind     int
	src, dst netip.Addr
	addrs    bool // src and dst were read
	ports    bool // sport and dport were read
	sport    uint16
	dport    uint16
	seq, ack uint32
	flags    uint8
	plen     int // the payload length, from the IP and TCP lengths
}

// parse reads f, a frame with its tags put back: Ethernet, at most two
// 802.1Q or 802.1ad tags (headerLen), then IPv4 or IPv6. A PRP trailer or
// padding after the IP datagram is outside its length and ignored.
func parse(f []byte) seg {
	hdr, _, ok := headerLen(f)
	if !ok {
		return seg{}
	}
	b := f[hdr:]
	switch binary.BigEndian.Uint16(f[hdr-2:]) {
	case 0x0800:
		return parse4(b)
	case 0x86DD:
		return parse6(b)
	}
	return seg{}
}

func parse4(b []byte) seg {
	if len(b) < 20 || b[0]>>4 != 4 {
		return seg{}
	}
	s := seg{src: netip.AddrFrom4([4]byte(b[12:16])), dst: netip.AddrFrom4([4]byte(b[16:20])), addrs: true}
	ihl, total := int(b[0]&0xf)*4, int(binary.BigEndian.Uint16(b[2:]))
	proto := b[9]
	if proto != 6 {
		return seg{} // a fragment of another protocol cannot complete a TCP segment (RFC 791)
	}
	if ihl < 20 || total < ihl || total > len(b) {
		s.kind = segMalformed
		return s
	}
	mf, off := b[6]&0x20 != 0, int(binary.BigEndian.Uint16(b[6:])&0x1fff)
	if mf || off != 0 {
		s.kind = segFrag
		if off == 0 && total-ihl >= 4 {
			s.ports, s.sport, s.dport = true, binary.BigEndian.Uint16(b[ihl:]), binary.BigEndian.Uint16(b[ihl+2:])
		}
		return s
	}
	return tcp(s, b[ihl:total])
}

func parse6(b []byte) seg {
	if len(b) < 40 || b[0]>>4 != 6 {
		return seg{}
	}
	s := seg{src: netip.AddrFrom16([16]byte(b[8:24])), dst: netip.AddrFrom16([16]byte(b[24:40])), addrs: true}
	end := 40 + int(binary.BigEndian.Uint16(b[4:]))
	if end > len(b) {
		s.kind = segMalformed
		return s
	}
	next, off := b[6], 40
	frag, first := false, false
	for {
		switch next {
		case 0, 43, 60, 51: // hop-by-hop, routing, destination options, AH
			if off+2 > end {
				return bad6(s, frag)
			}
			n := (int(b[off+1]) + 1) * 8
			if next == 51 {
				n = (int(b[off+1]) + 2) * 4
			}
			next, off = b[off], off+n
		case 44: // a Fragment header: any marks the flow (CH-53, IP fragments)
			if off+8 > end {
				return bad6(s, frag)
			}
			frag, first = true, binary.BigEndian.Uint16(b[off+2:])>>3 == 0
			next, off = b[off], off+8
		case 6:
			if frag {
				s.kind = segFrag
				if first && off+4 <= end {
					s.ports, s.sport, s.dport = true, binary.BigEndian.Uint16(b[off:]), binary.BigEndian.Uint16(b[off+2:])
				}
				return s
			}
			return tcp(s, b[off:end])
		default:
			if frag {
				s.kind = segFrag
				return s
			}
			return seg{}
		}
		if off > end {
			return bad6(s, frag)
		}
	}
}

// bad6 is an IPv6 header chain that runs past the payload length.
func bad6(s seg, frag bool) seg {
	s.kind = segMalformed
	if frag {
		s.kind = segFrag
	}
	return s
}

// tcp reads the TCP header of a whole segment, t being its octets as the
// IP length gives them.
func tcp(s seg, t []byte) seg {
	if len(t) >= 4 {
		s.ports, s.sport, s.dport = true, binary.BigEndian.Uint16(t), binary.BigEndian.Uint16(t[2:])
	}
	if len(t) < 20 {
		s.kind = segMalformed
		return s
	}
	doff := int(t[12]>>4) * 4
	if doff < 20 || doff > len(t) {
		s.kind = segMalformed
		return s
	}
	s.kind = segTCP
	s.seq, s.ack, s.flags = binary.BigEndian.Uint32(t[4:]), binary.BigEndian.Uint32(t[8:]), t[13]
	s.plen = len(t) - doff
	return s
}

// key returns the frame's tracked key, and whether it goes toward the
// device. ok is false for a frame between no node address and no listed
// endpoint.
func (o *overlap) key(s *seg) (k okey, toDev, ok bool) {
	if s.sport == 0 || s.dport == 0 {
		return okey{}, false, false // pipe 3 carries no port 0
	}
	src, dst := s.src.Unmap(), s.dst.Unmap()
	if o.nodes[src] && o.eps[netip.AddrPortFrom(dst, s.dport)] {
		return okey{node: src, ep: dst, nport: s.sport, eport: s.dport}, true, true
	}
	if o.nodes[dst] && o.eps[netip.AddrPortFrom(src, s.sport)] {
		return okey{node: dst, ep: src, nport: s.dport, eport: s.sport}, false, true
	}
	return okey{}, false, false
}

// markBetween marks every tracked entry between two addresses, in either
// direction (a fragment or a malformed header whose ports cannot be read).
func (o *overlap) markBetween(a, b netip.Addr) {
	a, b = a.Unmap(), b.Unmap()
	for k, e := range o.table {
		if e.state == tracked && ((k.node == a && k.ep == b) || (k.node == b && k.ep == a)) {
			e.incomplete = true
		}
	}
}

// frame takes one frame at t, after advance(t) and before the frame is
// written to the engine.
func (o *overlap) frame(f []byte, t int64) error {
	if t < 1 {
		return nil // a time pipe 3 cannot carry as a start
	}
	s := parse(f)
	switch s.kind {
	case segNone:
		return nil
	case segFrag, segMalformed:
		if s.ports {
			if k, _, ok := o.key(&s); ok {
				if e := o.table[k]; e != nil && e.state == tracked {
					e.incomplete = true
					if s.kind == segMalformed {
						o.touch(e, t, false)
					}
				}
				return nil
			}
			if s.kind == segMalformed {
				return nil // a whole header on an untracked key
			}
		}
		if s.addrs {
			o.markBetween(s.src, s.dst)
		}
		return nil
	}
	k, toDev, ok := o.key(&s)
	if !ok {
		return nil
	}
	e := o.table[k]
	if e != nil {
		o.touch(e, t, s.plen > 0)
	}
	syn, ack := s.flags&tcpSYN != 0, s.flags&tcpACK != 0
	switch {
	case syn && !ack && toDev:
		switch {
		case e == nil:
			if len(o.table) >= o.max {
				o.TableFull++ // refused, never evicting (CH-53)
				return nil
			}
			e = &oentry{state: half, made: t, last: t, synT: t, synISN: s.seq}
			o.table[k] = e
			o.due(e)
		case e.state == kept && !e.heldSyn:
			e.heldSyn, e.synT, e.synISN, e.devISNOK = true, t, s.seq, false
		}
		return nil // a SYN neither ends, frees nor replaces an entry
	case e == nil:
		return nil
	case syn && ack && !toDev:
		if e.state != tracked {
			e.devISN, e.devISNOK = s.seq, true
		}
		return nil
	}
	plainACK := ack && s.flags&(tcpSYN|tcpFIN|tcpRST) == 0 && s.plen == 0
	if toDev && plainACK && e.devISNOK && s.ack == e.devISN+1 && (e.state == half || (e.state == kept && e.heldSyn)) {
		// The handshake is complete: a new tracked entry, whose first
		// portion starts at the first SYN's time (a kept entry's held one).
		*e = oentry{state: tracked, made: e.synT, last: t, open: true, start: e.synT, hi: int64(e.synISN) + 1}
		o.due(e)
		return nil
	}
	switch e.state {
	case tracked:
		if toDev && s.plen > 0 {
			seq := s.seq
			if syn {
				seq++
			}
			st := e.hi + int64(int32(seq-uint32(e.hi)))
			below := e.hi - st // the octets of the segment below the highest end
			ov := min(max(below, 0), int64(s.plen))
			if s.plen == 1 && below == 1 {
				ov = 0 // a keep-alive at the highest end - 1
			}
			e.count = min(e.count+uint64(ov), pipe3.MaxCount)
			e.hi = max(e.hi, st+int64(s.plen))
		}
		if s.flags&tcpFIN != 0 && toDev {
			e.fin |= 1
		} else if s.flags&tcpFIN != 0 {
			e.fin |= 2
		}
		if s.flags&tcpRST != 0 || e.fin == 3 {
			if err := o.write(k, e, e.start); err != nil {
				return err
			}
			e.state, e.open, e.fin, e.heldSyn, e.devISNOK = kept, false, 0, false, false
		}
	case kept:
		if toDev && s.plen > 0 {
			// A late frame: one flagged record, its start this frame's
			// time, then the entry is freed (CH-53, "A late frame").
			e.count, e.incomplete = 0, true
			if err := o.write(k, e, t); err != nil {
				return err
			}
			delete(o.table, k)
		}
	}
	return nil
}

// touch records a frame on the entry's key at t. After an idle cut, the
// key's next frame opens the next portion, at its own time.
func (o *overlap) touch(e *oentry, t int64, payload bool) {
	if e.state == tracked && !e.open {
		e.open, e.start = true, t
	}
	e.last = t
	e.payload = e.payload || payload
	o.due(e)
}

// encode is the record as pipe 3 carries it.
func (r *overlapRecord) encode() pipe3.Record {
	p := pipe3.Record{Kind: pipe3.KindOverlap}
	if r.incomplete {
		p.Flags = pipe3.FlagIncomplete
	}
	p.W[pipe3.OStartUS], p.W[pipe3.OOverlap] = uint64(r.start), r.count
	p.W[pipe3.OPorts] = uint64(r.key.nport)<<16 | uint64(r.key.eport)
	n, e := r.key.node.As16(), r.key.ep.As16()
	p.W[pipe3.ONodeHi], p.W[pipe3.ONodeLo] = binary.BigEndian.Uint64(n[:8]), binary.BigEndian.Uint64(n[8:])
	p.W[pipe3.OEndpointHi], p.W[pipe3.OEndpointLo] = binary.BigEndian.Uint64(e[:8]), binary.BigEndian.Uint64(e[8:])
	return p
}
