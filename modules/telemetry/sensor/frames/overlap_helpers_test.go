package frames

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The overlap tests' doubles and builders. Every test here runs on any OS,
// on the test clock; evidence class: desk.

// wlog is one log of the stage's writes to both of its outputs, in order,
// so a test can check the order of a record and a frame (SL-T25 (h)).
type wlog struct{ ev []wev }

type wev struct {
	engine bool
	b      []byte
}

type logEngine struct{ l *wlog }

func (e logEngine) Write(rec []byte) (bool, error) {
	e.l.ev = append(e.l.ev, wev{true, append([]byte{}, rec...)})
	return true, nil
}

type logAgent struct{ l *wlog }

func (a logAgent) Write(b []byte) error {
	a.l.ev = append(a.l.ev, wev{false, append([]byte{}, b...)})
	return nil
}

// item is one write, read back: a frame to the engine (with its time in
// microseconds, as written), a counters record, or an overlap record.
type item struct {
	kind string // "frame", "stage", "interface", "overlap", "l2", "l2counts", "header", "start"
	us   int64  // a frame's time
	data []byte // a frame's octets
	rec  pipe3.Record
}

// items reads the log back, checking pipe 3 with its decoder and stream
// rules.
func (l *wlog) items(t *testing.T) []item {
	t.Helper()
	var out []item
	var s pipe3.Stream
	le := binary.LittleEndian
	for _, e := range l.ev {
		switch {
		case e.engine && len(e.b) == pcapHeaderLen:
			out = append(out, item{kind: "header"})
		case e.engine:
			us := int64(le.Uint32(e.b))*1e6 + int64(le.Uint32(e.b[4:]))
			out = append(out, item{kind: "frame", us: us, data: e.b[pcapRecordLen:]})
		case len(e.b) == pipe3.StartLen:
			if err := s.Start(e.b); err != nil {
				t.Fatalf("pipe 3 start: %v", err)
			}
			out = append(out, item{kind: "start"})
		default:
			r, err := pipe3.Decode(e.b)
			if err != nil {
				t.Fatalf("pipe 3: %v", err)
			}
			if err := s.Add(r); err != nil {
				t.Fatalf("pipe 3 stream: %v", err)
			}
			// Part (1) places no slot, so no record may claim an exact
			// password_lines (CH-55; D3's B3 on #891) until part (2) replaces
			// this check.
			if r.Kind == pipe3.KindOverlap && r.Flags&pipe3.FlagPasswordLines != 0 {
				t.Fatalf("an overlap record claims password_lines %d: part (1) places no slot", r.W[pipe3.OPasswordLines])
			}
			k := map[pipe3.Kind]string{pipe3.KindStage: "stage", pipe3.KindInterface: "interface", pipe3.KindOverlap: "overlap",
				pipe3.KindL2: "l2", pipe3.KindL2Counts: "l2counts"}[r.Kind]
			out = append(out, item{kind: k, rec: r})
		}
	}
	return out
}

// orec is an overlap record read back.
type orec struct {
	node, ep     netip.AddrPort
	start        int64
	count        uint64
	incomplete   bool
	pwPresent    bool
	passwordLine uint64
}

func (o orec) String() string {
	return fmt.Sprintf("%v>%v start %d count %d incomplete %v", o.node, o.ep, o.start, o.count, o.incomplete)
}

func decodeOverlap(r pipe3.Record) orec {
	var n, e [16]byte
	binary.BigEndian.PutUint64(n[:8], r.W[pipe3.ONodeHi])
	binary.BigEndian.PutUint64(n[8:], r.W[pipe3.ONodeLo])
	binary.BigEndian.PutUint64(e[:8], r.W[pipe3.OEndpointHi])
	binary.BigEndian.PutUint64(e[8:], r.W[pipe3.OEndpointLo])
	p := r.W[pipe3.OPorts]
	return orec{node: netip.AddrPortFrom(netip.AddrFrom16(n).Unmap(), uint16(p>>16)),
		ep: netip.AddrPortFrom(netip.AddrFrom16(e).Unmap(), uint16(p)), start: int64(r.W[pipe3.OStartUS]),
		count: r.W[pipe3.OOverlap], incomplete: r.Flags&pipe3.FlagIncomplete != 0,
		pwPresent: r.Flags&pipe3.FlagPasswordLines != 0, passwordLine: r.W[pipe3.OPasswordLines]}
}

// overlaps returns the overlap records, in order.
func overlaps(its []item) []orec {
	var out []orec
	for _, it := range its {
		if it.kind == "overlap" {
			out = append(out, decodeOverlap(it.rec))
		}
	}
	return out
}

// The addresses: the node and the relay, as GT-PCAP's HR-24 cases name
// them, and a third host.
var (
	nodeA  = netip.MustParseAddr("192.0.2.10")
	relayA = netip.MustParseAddr("192.0.2.30")
	otherA = netip.MustParseAddr("192.0.2.51")
	node6  = netip.MustParseAddr("2001:db8::10")
	relay6 = netip.MustParseAddr("2001:db8::30")
	relay  = netip.AddrPortFrom(relayA, 23)
)

// ovlConfig is the lists the tests track, with flow_idle_s 10.
func ovlConfig() OverlapConfig {
	return OverlapConfig{Nodes: []netip.Addr{nodeA, node6},
		Endpoints: []netip.AddrPort{relay, netip.AddrPortFrom(relay6, 23)}, FlowIdleS: 10}
}

// ostage is a stage under test with one input, its log and its clock; or,
// with pb set, with a slot on each PRP LAN.
type ostage struct {
	t   *testing.T
	s   *Stage
	log *wlog
	p   *p1
	c   *clock
	pb  *p1    // slot 2, LAN B, when the stage has two
	rct uint16 // the last PRP sequence number sent
}

func newOStage(t *testing.T, oc OverlapConfig) *ostage {
	return newOStageWith(t, Config{Slots: []Slot{{1, "single"}}, PRPWindowMS: DefaultPRPWindow, PRPEntries: DefaultPRPEntries,
		Overlap: oc})
}

// newPRPOStage is a stage with slot 1 on LAN A and slot 2 on LAN B and a
// PRP table of entries: send puts each frame on both, with one RCT.
func newPRPOStage(t *testing.T, oc OverlapConfig, entries int) *ostage {
	o := newOStageWith(t, Config{Slots: []Slot{{1, "a"}, {2, "b"}}, PRPWindowMS: DefaultPRPWindow, PRPEntries: entries,
		Overlap: oc})
	o.pb = newP1(2)
	return o
}

func newOStageWith(t *testing.T, cfg Config) *ostage {
	t.Helper()
	l := &wlog{}
	c := &clock{t0}
	s, err := NewStage(cfg, c.now, logEngine{l}, logAgent{l})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Begin(); err != nil {
		t.Fatal(err)
	}
	return &ostage{t: t, s: s, log: l, p: newP1(1), c: c}
}

// send reads one frame at us microseconds after t0; on a PRP stage, its
// LAN A copy on slot 1, then its LAN B copy on slot 2.
func (o *ostage) send(us int64, f []byte) {
	o.t.Helper()
	if o.pb == nil {
		o.p.frame(t0.UnixNano()+us*1e3, f)
		mustRead(o.t, o.s, 1, o.p.take())
		return
	}
	o.rct++
	o.p.frame(t0.UnixNano()+us*1e3, withRCT(f, o.rct, lanA))
	mustRead(o.t, o.s, 1, o.p.take())
	o.pb.frame(t0.UnixNano()+us*1e3, withRCT(f, o.rct, lanB))
	mustRead(o.t, o.s, 2, o.pb.take())
}

// end ends the input: the open portions' records, then the last counts.
func (o *ostage) end() []item {
	o.t.Helper()
	if err := o.s.Flush(); err != nil {
		o.t.Fatal(err)
	}
	if err := o.s.Finish(); err != nil {
		o.t.Fatal(err)
	}
	return o.log.items(o.t)
}

// T0US is t0 in microseconds: a record's start is T0US plus the frame's
// offset.
var T0US = t0.UnixNano() / 1e3

// seg builds an Ethernet frame holding one TCP segment, IPv4 or IPv6 by
// the addresses.
func tcpSeg(src, dst netip.AddrPort, seq, ack uint32, flags uint8, pl []byte) []byte {
	th := make([]byte, 20)
	binary.BigEndian.PutUint16(th, src.Port())
	binary.BigEndian.PutUint16(th[2:], dst.Port())
	binary.BigEndian.PutUint32(th[4:], seq)
	binary.BigEndian.PutUint32(th[8:], ack)
	th[12], th[13] = 5<<4, flags
	binary.BigEndian.PutUint16(th[14:], 65535)
	seg := append(th, pl...)
	if src.Addr().Is4() {
		return ether(1, 2, 0x0800, append(ip4(src.Addr(), dst.Addr(), 6, len(seg), 0), seg...))
	}
	return ether(1, 2, 0x86DD, append(ip6(src.Addr(), dst.Addr(), 6, len(seg)), seg...))
}

// ip4 is an IPv4 header with no options; frag is the flags and fragment
// offset field.
func ip4(src, dst netip.Addr, proto byte, n int, frag uint16) []byte {
	h := make([]byte, 20)
	h[0], h[8], h[9] = 0x45, 64, proto
	binary.BigEndian.PutUint16(h[2:], uint16(20+n))
	binary.BigEndian.PutUint16(h[6:], frag)
	s, d := src.As4(), dst.As4()
	copy(h[12:], s[:])
	copy(h[16:], d[:])
	return h
}

func ip6(src, dst netip.Addr, next byte, n int) []byte {
	h := make([]byte, 40)
	h[0], h[6], h[7] = 0x60, next, 64
	binary.BigEndian.PutUint16(h[4:], uint16(n))
	s, d := src.As16(), dst.As16()
	copy(h[8:], s[:])
	copy(h[24:], d[:])
	return h
}

// conn is one TCP connection's two ends and their next sequence numbers.
type conn struct {
	c, s       netip.AddrPort
	cnx, snx   uint32
	cisn, sisn uint32
}

func newConn(c, s netip.AddrPort, cisn, sisn uint32) *conn {
	return &conn{c: c, s: s, cisn: cisn, sisn: sisn, cnx: cisn + 1, snx: sisn + 1}
}

func (k *conn) syn() []byte { return tcpSeg(k.c, k.s, k.cisn, 0, tcpSYN, nil) }
func (k *conn) synAck() []byte {
	return tcpSeg(k.s, k.c, k.sisn, k.cisn+1, tcpSYN|tcpACK, nil)
}
func (k *conn) ack() []byte { return tcpSeg(k.c, k.s, k.cnx, k.snx, tcpACK, nil) }

// handshake sends the three frames 1 ms apart from us, and returns the
// time after them.
func (k *conn) handshake(o *ostage, us int64) int64 {
	o.send(us, k.syn())
	o.send(us+1000, k.synAck())
	o.send(us+2000, k.ack())
	return us + 3000
}

// toDev is n octets from the node at its next sequence number.
func (k *conn) toDev(n int) []byte {
	f := tcpSeg(k.c, k.s, k.cnx, k.snx, tcpACK|0x08, payload(n, 'c'))
	k.cnx += uint32(n)
	return f
}

// at is n octets from the node at the sequence number seq.
func (k *conn) at(seq uint32, n int) []byte {
	return tcpSeg(k.c, k.s, seq, k.snx, tcpACK|0x08, payload(n, 'x'))
}

func (k *conn) fromDev(n int) []byte {
	f := tcpSeg(k.s, k.c, k.snx, k.cnx, tcpACK|0x08, payload(n, 's'))
	k.snx += uint32(n)
	return f
}

func (k *conn) finC() []byte {
	f := tcpSeg(k.c, k.s, k.cnx, k.snx, tcpFIN|tcpACK, nil)
	k.cnx++
	return f
}

func (k *conn) finS() []byte {
	f := tcpSeg(k.s, k.c, k.snx, k.cnx, tcpFIN|tcpACK, nil)
	k.snx++
	return f
}

// other is a frame on no tracked flow, which moves frame time.
func other() []byte {
	return tcpSeg(netip.AddrPortFrom(otherA, 5000), netip.AddrPortFrom(netip.MustParseAddr("192.0.2.52"), 5001), 1, 1, tcpACK, nil)
}

var nodePort = netip.AddrPortFrom(nodeA, 49152)
