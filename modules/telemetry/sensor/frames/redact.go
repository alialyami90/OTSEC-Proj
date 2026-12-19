package frames

import (
	"encoding/binary"
	"strings"
)

// The redactor (brief P4-4-SB-S3b-23, deliverable 1; D4-67; D4-68 ruling 13;
// D1's ruling 7321228210 on #891, Q2 to Q4). It places the credential slots
// of a frame by position, after reassembly where a slot needs it, and
// replaces each slot's octets with 0x2A. It fails closed: a frame passes
// uncovered only where the redactor can say its payload holds no slot, and
// where it cannot place a slot it covers that side's whole payload in the
// frame as one slot-not-placed entry (C13 section 3.2, as P4-4-CH53-COR
// widens it).
//
// What it reads, in the order it reads it:
//
//   - Ethernet, up to four 802.1Q or 802.1ad tags (l2Key). A frame too
//     short for its type is covered from the octet after the two MACs. A
//     type field of 1,500 or less (LLC) has no EtherType and its payload is
//     covered. An EtherType that is not IPv4 or IPv6 passes only on the
//     closed list in this file (ARP, GOOSE, LLDP), and only when the payload
//     parses as that protocol; the type alone never passes a frame.
//   - IPv4 and IPv6. A malformed header, a fragment of either family (the
//     first fragment too), a protocol that is not TCP or UDP, and a header
//     chain the redactor cannot walk are covered from the first octet after
//     the last header it parsed.
//   - TCP and UDP. A payload passes only when its port is on the closed
//     no-slot list in this file (Modbus on 502, DNP3 on 20000, IEC 104 on
//     2404) and it parses as that protocol, or when it is the payload of a
//     redaction port and no slot is placed in it. Port 102 is not on the
//     list. Every other payload is covered.
//   - The octets after the IP datagram or UDP datagram: zero octets, and a
//     PRP trailer after zero octets, pass. Any other octet there covers the
//     frame from its first payload octet to its end, since the redactor
//     cannot say what it holds (D1's 7641372549 on #891, left to this PR).
//
// The redaction ports are TCP 23, 21 and 80 and UDP 161 and 162, with the
// ports of the -redaction file's "port" lines added. A TCP flow on one of
// them is tracked in a table of RedactFlows entries: it takes a new flow
// only while it has room, never evicts a live one (a flow with no frame for
// five minutes of frame time is not live), and covers a flow it cannot
// track. Its state is per direction: the next sequence number, and the
// protocol's reader (Telnet, FTP or HTTP). There is no out-of-order
// buffer: a segment above the next sequence number is a gap, and a segment
// below it is a copy. A gap covers that frame and reads on from the next
// line end; a copy is covered as the slot it repeated when it lies in a
// recorded slot, and otherwise covered whole, since its bytes are not kept
// to compare.
//
// The first sight's hash is over the octets this returns (l2.go), and the
// ring of S3b part (3) will hold them.

// ReasonCredential and ReasonNotPlaced are C13's closed redaction reasons
// (contracts/netobs, ReasonCredential and ReasonSlotNotPlaced).
const (
	ReasonCredential = "credential"
	ReasonNotPlaced  = "slot-not-placed"
)

// MaxRedactions is C13's bound on the redactions of one frame
// (contracts/netobs MaxRedactions). A frame with more slots than that is
// covered as one slot-not-placed entry.
const MaxRedactions = 16

// RedactFlows is Q4's bound on the tracked flows, and RedactLine the line
// buffer of FTP and HTTP. A line past RedactLine is covered to its line end,
// counted, and reading resumes at the next line. The Telnet rule keeps no
// line (telrule.go): it reads each octet once, so it has no line to bound.
const (
	RedactFlows = 4096
	RedactLine  = 1024
)

// redactIdleNS is how long a flow may go without a frame, in frame time,
// before it is no longer live.
const redactIdleNS = int64(300) * 1_000_000_000

// RedactSlots are CH-32's closed slot names, in its order.
var RedactSlots = [...]string{"telnet-password", "ftp-pass", "snmp-community", "http-basic",
	"http-cookie", "http-set-cookie", "http-form-body"}

// The slots, as indexes of RedactSlots.
const (
	rsTelnet = iota
	rsFTP
	rsSNMP
	rsBasic
	rsCookie
	rsSetCookie
	rsForm
)

// rsGeneric is the slot of a payload covered for no slot: an unlisted port, a
// fragment, a header the redactor cannot read.
const rsGeneric = -1

// Redaction is one redacted range of a frame: Offset and Length in the
// frame's octets, and Reason, ReasonCredential or ReasonNotPlaced.
type Redaction struct {
	Offset int
	Length int
	Reason string
}

// RedactPort is a redaction port added by a "port" line: Proto is telnet,
// ftp or http.
type RedactPort struct {
	Proto string
	UDP   bool
	Port  uint16
}

// RedactConfig is the redactor's configuration, read once at start from the
// -redaction file (ReadRedactionConfig). The zero value is the site's
// default: every slot on, the default ports, no added port or prompt.
type RedactConfig struct {
	// Ports are the redaction ports added to the defaults.
	Ports []RedactPort
	// Prompts are the configured password prompts, added to the three
	// containment rules (Q3, for a prompt in another language).
	Prompts []string
	// off is the slots switched off, which only a test build can set
	// (redactcfg_off.go).
	off [len(RedactSlots)]bool
}

// RedactCounts are the redactor's own counts. They are not on pipe 3: its
// stage record has no word for them, and Version 3 is unchanged (the PR
// body says so). So the node cannot see them today: a mirror that keeps the
// FCS makes Covered rise on every frame with no signal (doc.go, "Redaction";
// D3's N5 on #974). They go on pipe 3 in part (3), and the stage is not
// wired before.
type RedactCounts struct {
	// Redactions is the credential entries written.
	Redactions uint64
	// NotPlaced is the frames covered whole because a slot could not be
	// placed, and Covered the frames covered whole for no slot: an
	// unlisted port, a fragment, a header the redactor cannot read.
	NotPlaced uint64
	Covered   uint64
	// FlowsRefused is the flows the table had no room for, and
	// LinesOverlong the FTP and HTTP lines past RedactLine.
	FlowsRefused  uint64
	LinesOverlong uint64
}

// Redactor is the stage's redactor. It is not safe for concurrent use. The
// octets Frame returns are valid until its next call.
type Redactor struct {
	// Counts are its counts so far.
	Counts RedactCounts

	cfg     RedactConfig
	ports   map[uint32]uint8
	flows   map[fkey]*rflow
	prompts [][]byte
	// sweepNS is the frame time of the last sweep of idle flows.
	sweepNS int64
	maxNS   int64

	// This frame's result.
	np     bool
	npSlot int
	lo     int
	end    int
	creds  []Redaction
	out    []byte
	reds   []Redaction
}

// The protocols of a redaction port.
const (
	pNone uint8 = iota
	pTelnet
	pFTP
	pHTTP
	pSNMP
)

// NewRedactor makes a redactor for cfg, which ReadRedactionConfig has
// checked.
func NewRedactor(cfg RedactConfig) *Redactor {
	r := &Redactor{cfg: cfg, ports: map[uint32]uint8{}, flows: map[fkey]*rflow{}}
	for _, p := range cfg.Prompts {
		r.prompts = append(r.prompts, []byte(strings.ToLower(p)))
	}
	r.ports[portKey(false, 23)] = pTelnet
	r.ports[portKey(false, 21)] = pFTP
	r.ports[portKey(false, 80)] = pHTTP
	r.ports[portKey(true, 161)] = pSNMP
	r.ports[portKey(true, 162)] = pSNMP
	for _, p := range cfg.Ports {
		switch p.Proto {
		case "telnet":
			r.ports[portKey(p.UDP, p.Port)] = pTelnet
		case "ftp":
			r.ports[portKey(p.UDP, p.Port)] = pFTP
		case "http":
			r.ports[portKey(p.UDP, p.Port)] = pHTTP
		}
	}
	return r
}

func portKey(udp bool, port uint16) uint32 {
	k := uint32(port)
	if udp {
		k |= 1 << 16
	}
	return k
}

func (r *Redactor) protoOf(udp bool, port uint16) uint8 {
	return r.ports[portKey(udp, port)]
}

// fail marks the frame's payload not placed for slot, or covered for no
// slot (rsGeneric). A slot that is off marks nothing.
func (r *Redactor) fail(slot int) {
	if slot >= 0 && r.cfg.isOff(slot) {
		return
	}
	if !r.np {
		r.np, r.npSlot = true, slot
	}
}

// mark records the credential octets [from, to) of the frame for slot.
func (r *Redactor) mark(slot, from, to int) {
	if r.cfg.isOff(slot) || from >= to {
		return
	}
	if n := len(r.creds); n > 0 && r.creds[n-1].Offset+r.creds[n-1].Length == from {
		r.creds[n-1].Length += to - from
		return
	}
	r.creds = append(r.creds, Redaction{Offset: from, Length: to - from, Reason: ReasonCredential})
}

// cover sets the side's payload to [lo, end) and marks it not placed, for
// no slot.
func (r *Redactor) cover(lo, end int) {
	r.lo, r.end = lo, end
	r.fail(rsGeneric)
}

// Frame redacts f, a frame with its tags put back (SL-3 item 2), read at
// ns on the frame time. It returns the first capt octets of f with each
// redaction applied, and the redactions that lie in them, in order and not
// overlapping. A slot-not-placed entry is the frame's only redaction.
func (r *Redactor) Frame(f []byte, capt int, ns int64) ([]byte, []Redaction) {
	capt = min(capt, len(f))
	r.maxNS = max(r.maxNS, ns)
	r.creds, r.np, r.npSlot = r.creds[:0], false, rsGeneric
	r.lo, r.end = len(f), len(f)
	r.layers(f)
	return r.finish(f, capt)
}

// layers walks the headers of f and sets what is covered.
func (r *Redactor) layers(f []byte) {
	et, tags, _, ok := l2Key(f)
	if !ok {
		r.cover(min(12, len(f)), len(f)) // cover: a frame too short for its type
		return
	}
	off := 14 + 4*tags
	switch et {
	case 0x0800:
		r.ipv4(f, off)
	case 0x86dd:
		r.ipv6(f, off)
	case 0x0806, 0x88b8, 0x88cc:
		if n, ok := listedL2(et, f[off:]); ok {
			r.lo, r.end = off+n, off+n
			return
		}
		r.cover(off, len(f)) // cover: a listed EtherType whose payload does not parse as it
	default:
		r.cover(off, len(f)) // cover: an EtherType that is not IP and not listed, or an LLC length
	}
}

func (r *Redactor) ipv4(f []byte, off int) {
	b := f[off:]
	if len(b) < 20 || b[0]>>4 != 4 {
		r.cover(off, len(f)) // cover: no IPv4 header
		return
	}
	ihl, total := int(b[0]&0xf)*4, int(binary.BigEndian.Uint16(b[2:]))
	if ihl < 20 || total < ihl || total > len(b) {
		r.cover(off, len(f)) // cover: an IPv4 length that is not the frame's
		return
	}
	pl, end := off+ihl, off+total
	if binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
		r.cover(pl, end) // cover: an IPv4 fragment, the first included
		return
	}
	var src, dst [16]byte
	src[10], src[11], dst[10], dst[11] = 0xff, 0xff, 0xff, 0xff
	copy(src[12:], b[12:16])
	copy(dst[12:], b[16:20])
	r.l4(f, pl, end, b[9], src, dst)
}

func (r *Redactor) ipv6(f []byte, off int) {
	b := f[off:]
	if len(b) < 40 || b[0]>>4 != 6 {
		r.cover(off, len(f)) // cover: no IPv6 header
		return
	}
	end := off + 40 + int(binary.BigEndian.Uint16(b[4:]))
	if end > len(f) {
		r.cover(off, len(f))
		return
	}
	var src, dst [16]byte
	copy(src[:], b[8:24])
	copy(dst[:], b[24:40])
	next, pos := b[6], off+40
	for {
		switch next {
		case 0, 43, 60, 51: // hop-by-hop, routing, destination options, AH
			if pos+8 > end {
				r.cover(pos, len(f)) // cover: an extension header past the payload
				return
			}
			n := (int(f[pos+1]) + 1) * 8
			if next == 51 {
				n = (int(f[pos+1]) + 2) * 4
			}
			if pos+n > end {
				r.cover(pos, len(f))
				return
			}
			next, pos = f[pos], pos+n
		case 44:
			// A fragment header: any fragment is covered.
			r.cover(min(pos+8, end), end) // cover: an IPv6 fragment
			return
		default:
			r.l4(f, pos, end, next, src, dst)
			return
		}
	}
}

// l4 reads the TCP or UDP header at pl, the datagram's payload being
// [pl, end).
func (r *Redactor) l4(f []byte, pl, end int, proto uint8, src, dst [16]byte) {
	switch proto {
	case 6:
		r.tcp(f, pl, end, src, dst)
	case 17:
		r.udp(f, pl, end)
	default:
		r.cover(pl, end) // cover: GRE, an ICMP error that quotes a segment, and every protocol but TCP and UDP
	}
}

func (r *Redactor) tcp(f []byte, pl, end int, src, dst [16]byte) {
	t := f[pl:end]
	if len(t) < 20 {
		r.cover(pl, end) // cover: a TCP header cut short
		return
	}
	doff := int(t[12]>>4) * 4
	if doff < 20 || doff > len(t) {
		r.cover(pl, end) // cover: a TCP data offset that is not the segment's
		return
	}
	po := pl + doff
	r.lo, r.end = po, end
	sport, dport := binary.BigEndian.Uint16(t), binary.BigEndian.Uint16(t[2:])
	ps, pd := r.protoOf(false, sport), r.protoOf(false, dport)
	switch {
	case ps == pNone && pd == pNone:
		if end > po && !noSlotTCP(f[po:end], sport, dport) {
			r.cover(po, end) // cover: a TCP payload on no redaction port and not on the closed list
		}
	case ps != pNone && pd != pNone:
		if end > po {
			r.cover(po, end) // cover: both ports are redaction ports, so which end is the server cannot be said
		}
	default:
		g := tseg{seq: binary.BigEndian.Uint32(t[4:]), ack: binary.BigEndian.Uint32(t[8:]), flags: t[13], pay: f[po:end], at: po}
		if ps != pNone {
			r.flowSeg(fkey{cli: dst, srv: src, cport: dport, sport: sport}, ps, false, g)
			return
		}
		r.flowSeg(fkey{cli: src, srv: dst, cport: sport, sport: dport}, pd, true, g)
	}
}

func (r *Redactor) udp(f []byte, pl, end int) {
	u := f[pl:end]
	if len(u) < 8 {
		r.cover(pl, end) // cover: a UDP header cut short
		return
	}
	ulen := int(binary.BigEndian.Uint16(u[4:]))
	if ulen < 8 || ulen > len(u) {
		r.cover(pl, end) // cover: a UDP length that is not the datagram's
		return
	}
	po, pe := pl+8, pl+ulen
	r.lo, r.end = po, pe
	if pe == po {
		return
	}
	sport, dport := binary.BigEndian.Uint16(u), binary.BigEndian.Uint16(u[2:])
	p := f[po:pe]
	switch {
	case r.protoOf(true, sport) == pSNMP || r.protoOf(true, dport) == pSNMP:
		from, to, ok := snmpSlot(p)
		if !ok {
			r.lo, r.end = po, pe
			r.fail(rsSNMP) // cover: an SNMP message that is not read
			return
		}
		r.mark(rsSNMP, po+from, po+to)
	case (sport == 20000 || dport == 20000) && dnp3OK(p):
	default:
		r.cover(po, pe) // cover: a UDP payload on no redaction port and not on the closed list
	}
}

// finish applies the frame's result to a copy of its first capt octets.
func (r *Redactor) finish(f []byte, capt int) ([]byte, []Redaction) {
	hi := r.end
	if !tailOK(f, r.end) {
		hi = len(f)
		r.fail(rsGeneric) // cover: octets after the datagram that are neither zero nor a PRP trailer
	}
	if !r.np && len(r.creds) > MaxRedactions {
		r.np, r.npSlot = true, rsGeneric // cover: more redactions than MaxRedactions
		hi = r.end
	}
	r.out = append(r.out[:0], f[:capt]...)
	r.reds = r.reds[:0]
	if r.np {
		if r.npSlot >= 0 {
			r.Counts.NotPlaced++
		} else {
			r.Counts.Covered++
		}
		if hi = min(hi, capt); r.lo < hi {
			r.reds = append(r.reds, Redaction{Offset: r.lo, Length: hi - r.lo, Reason: ReasonNotPlaced})
		}
	} else {
		for _, c := range r.creds {
			if c.Offset >= capt {
				break
			}
			c.Length = min(c.Length, capt-c.Offset)
			r.reds = append(r.reds, c)
		}
		r.Counts.Redactions += uint64(len(r.reds))
	}
	for _, c := range r.reds {
		for i := c.Offset; i < c.Offset+c.Length; i++ {
			r.out[i] = 0x2A
		}
	}
	return r.out, r.reds
}

// tailOK says whether the octets of f from end are zero, or a PRP trailer
// between and after zero octets (prp.go, findRCT). Anything else is not
// the redactor's to pass.
func tailOK(f []byte, end int) bool {
	if end >= len(f) {
		return true
	}
	if t, ok := findRCT(f); ok && t.end-rctLen >= end {
		lo := t.end - rctLen
		return allZero(f[end:lo]) && allZero(f[t.end:])
	}
	return allZero(f[end:])
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// listedL2 is the closed list of EtherTypes that hold no slot (D4-146 item
// 3.2): ARP, GOOSE and LLDP. p is the frame after the type. It returns the
// octets the protocol takes when p parses as it. LLDP passes only when
// every TLV up to the End TLV is of type 1 to 8: type 127, the
// organizationally specific one, can carry a credential (D2's B2 on #894).
// SEL's OT SDN discovery frame is not on the list, so it is covered.
func listedL2(et uint16, p []byte) (int, bool) {
	switch et {
	case 0x0806: // ARP over Ethernet and IPv4
		if len(p) < 28 || binary.BigEndian.Uint16(p) != 1 || binary.BigEndian.Uint16(p[2:]) != 0x0800 || p[4] != 6 || p[5] != 4 {
			return 0, false // cover: an ARP message that is not Ethernet and IPv4
		}
		if op := binary.BigEndian.Uint16(p[6:]); op != 1 && op != 2 {
			return 0, false
		}
		return 28, true
	case 0x88b8: // GOOSE: APPID, length, two reserved words, then one BER goosePdu
		if len(p) < 10 {
			return 0, false
		}
		n := int(binary.BigEndian.Uint16(p[2:]))
		if n < 10 || n > len(p) {
			return 0, false // cover: a GOOSE length that is not the frame's
		}
		vo, vl, ok := ber(p[:n], 8, 0x61)
		return n, ok && vo+vl == n
	case 0x88cc:
		for i := 0; ; {
			if i+2 > len(p) {
				return 0, false
			}
			h := binary.BigEndian.Uint16(p[i:])
			typ, l := h>>9, int(h&0x1ff)
			i += 2
			if typ == 0 {
				return i, l == 0
			}
			if typ > 8 {
				return 0, false // cover: an LLDP TLV of a type above 8
			}
			if i += l; i > len(p) {
				return 0, false
			}
		}
	}
	return 0, false
}

// ber reads the BER element with this tag at p[at]: the offset and length
// of its value. Lengths in the short form and in the long forms of one and
// two octets are read; anything else is not read.
func ber(p []byte, at int, tag byte) (vo, vl int, ok bool) {
	if at+2 > len(p) || p[at] != tag {
		return 0, 0, false
	}
	l, o := int(p[at+1]), at+2
	switch {
	case l == 0x81:
		if o+1 > len(p) {
			return 0, 0, false
		}
		l, o = int(p[o]), o+1
	case l == 0x82:
		if o+2 > len(p) {
			return 0, 0, false
		}
		l, o = int(p[o])<<8|int(p[o+1]), o+2
	case l >= 0x80:
		return 0, 0, false
	}
	if o+l > len(p) {
		return 0, 0, false
	}
	return o, l, true
}

// snmpSlot reads an SNMP message's version and community (D4-67, Q2 item
// 3): the community's octets of a version 1 or 2c message, in either
// direction. A version 3 message holds no slot, and from equals to for it.
// A message that does not read as exactly its datagram is not placed.
func snmpSlot(p []byte) (from, to int, ok bool) {
	vo, vl, ok := ber(p, 0, 0x30)
	if !ok || vo+vl != len(p) {
		return 0, 0, false
	}
	io, il, ok := ber(p, vo, 0x02)
	if !ok || il != 1 {
		return 0, 0, false
	}
	switch p[io] {
	case 3:
		return 0, 0, true
	case 0, 1:
	default:
		return 0, 0, false
	}
	co, cl, ok := ber(p, io+il, 0x04)
	if !ok {
		return 0, 0, false
	}
	return co, co + cl, true
}

// noSlotTCP says whether a TCP payload on a port that is not a redaction
// port parses as a protocol on the closed no-slot list (Q2 item 2): Modbus
// on 502 with public function codes only, DNP3 on 20000 without function 29
// (authenticate file), and IEC 104 on 2404. The list is in code and never
// in configuration; a port alone never passes a frame, so Telnet on 502 is
// covered, and port 102 is off the list (an MMS association request and
// S7comm can carry a password).
func noSlotTCP(p []byte, sport, dport uint16) bool {
	for _, port := range [2]uint16{dport, sport} {
		switch {
		case port == 502 && modbusOK(p), port == 20000 && dnp3OK(p), port == 2404 && iec104OK(p):
			return true
		}
	}
	return false
}

// modbusOK: p is whole Modbus/TCP ADUs, each with the protocol identifier
// 0, a length of 2 to 254 and a public function code, an exception
// response included.
func modbusOK(p []byte) bool {
	for len(p) > 0 {
		if len(p) < 8 || p[2] != 0 || p[3] != 0 {
			return false
		}
		l := int(p[4])<<8 | int(p[5])
		if l < 2 || l > 254 || 6+l > len(p) || !modbusPublic(p[7]) {
			return false
		}
		p = p[6+l:]
	}
	return true
}

// modbusPublic is the public function codes of the Modbus application
// protocol specification: 1 to 8, 11, 12, 15, 16, 17, 20 to 24 and 43.
func modbusPublic(fc byte) bool {
	switch fc &^ 0x80 {
	case 1, 2, 3, 4, 5, 6, 7, 8, 11, 12, 15, 16, 17, 20, 21, 22, 23, 24, 43:
		return true
	}
	return false
}

// dnp3OK: p is whole DNP3 link frames (start octets 0x05 0x64), each whose
// first octet of user data has FIR set, with a function code that is not
// 29. A link frame that continues an application fragment is covered,
// since the stage keeps no state for a no-slot port and cannot say which
// function it continues (a limit of this list).
func dnp3OK(p []byte) bool {
	for len(p) > 0 {
		if len(p) < 10 || p[0] != 0x05 || p[1] != 0x64 || p[2] < 5 {
			return false
		}
		data := int(p[2]) - 5
		blocks := (data + 15) / 16
		total := 10 + data + 2*blocks
		if total > len(p) {
			return false
		}
		if data > 0 && (data < 3 || p[10]&0x40 == 0 || p[12] == 29) {
			return false
		}
		p = p[total:]
	}
	return true
}

// iec104OK: p is whole IEC 60870-5-104 APDUs, each 0x68, a length of 4 to
// 253 and that many octets.
func iec104OK(p []byte) bool {
	for len(p) > 0 {
		if len(p) < 6 || p[0] != 0x68 || p[1] < 4 || p[1] > 253 || 2+int(p[1]) > len(p) {
			return false
		}
		p = p[2+int(p[1]):]
	}
	return true
}
