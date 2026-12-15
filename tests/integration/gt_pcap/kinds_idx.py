"""GT-PCAP's ring-index cases: the forms that P4-4-C13-08's measurement and
rows J-8 and J-14 need and that no other set holds (D6, brief P4-4-RIG-IDX,
first PR; D4-151 item 4; D1's ruling 7665992939 on #921; D6's r1 and r7 in
7665982476 there; D1's rulings 7667990801 on #924).

Each capture holds one form:
- a TCP PDU split over two segments, its function code in the first (Modbus
  and DNP3);
- a segment gap that a retransmission fills, the lost segment holding the
  item's function code, or a harmless request with the item beyond it;
- a DNP3 request left unanswered past sa_reply_timeout_ms, with the
  master's next request after it (TCP and UDP), and with another flow's
  frames between the timeout and the next request;
- a UDP datagram in two IPv4 fragments;
- one five-tuple on two VLANs;
- DNP3/TCP behind three and four tags, a lone 0x9100 tag, an MPLS label
  stack, a PPPoE session and GRE;
- a GRE frame on a plain session's five-tuple;
- two interfaces' frames written in the order they are read, so times go
  back;
- one DNP3 application fragment in three link frames, one per TCP segment;
- a DNP3 and a Modbus/TCP session that the device opens to the master, so
  the master's requests come from the TCP server (brief P4-4-GT-HR26C).

The captures ask what the engine and the ring index make of each form. None
of them says what the answer should be: C13 0.8 states that.

Stdlib only, as kinds.py, whose Capture, Flow and label columns it uses.
Every frame is synthesized, never recorded through a kernel and never sent,
from TEST-NET-1 (192.0.2.0/24, RFC 5737) and locally administered MACs. No
host is in an asset table. The labels are this builder's, from its
construction. The pinned tshark reads every row in a6-gt-pcap's kinds job
(kinds_idx_tshark.py).
"""

import struct

import dnp3
import dnp3_cases
import kinds
import pcapfile
import synth
from gtlabel import COLUMNS

T0 = 1_762_567_200_000_000_000  # 2025-11-08T02:00:00Z; each capture starts a minute after the one before
M, O, Q = "192.0.2.110", "192.0.2.120", "192.0.2.121"  # the master, its outstation and a Modbus server
M_FRAG, M_TIMEOUT = "192.0.2.111", "192.0.2.112"  # the masters of the two UDP sessions
GRE_A, GRE_B = "192.0.2.130", "192.0.2.131"  # the GRE tunnel's two ends
ROUTER_A, ROUTER_B, CONCENTRATOR = "02:00:00:00:00:82", "02:00:00:00:00:83", "02:00:00:00:00:86"
NAMES = {M: "M", M_FRAG: "M-frag", M_TIMEOUT: "M-timeout", O: "O (DNP3 link 120)", Q: "Q (Modbus/TCP, unit 1)",
         GRE_A: "GRE end A", GRE_B: "GRE end B"}
LINK_M, LINK_O = 110, 120
INTEGRITY, INTEGRITY_OBJECTS = dnp3_cases.INTEGRITY, "g60v1,g60v2,g60v3,g60v4"
SA_REPLY_TIMEOUT_MS = dnp3_cases.NET["sa_reply_timeout_ms"]  # C13's default, 5000
NEXT_AFTER_NS = 6_000_000_000  # the master's next request, past sa_reply_timeout_ms
RTO_NS = 200_000_000  # the lost segment's retransmission: Linux's minimum RTO
FRAGMENT_GAP_NS = 13_000  # a fragment's successor on the wire: 1514 octets at 1 Gb/s is about 12 us
# Where a PDU is cut, so that its function code is in the first segment:
# Modbus/TCP after the MBAP header (7 octets), the code and the start
# address; DNP3 after the link header (10 octets) and the first 8 octets of
# its first data block (transport, application control, function code and
# the object header).
CODE_OFFSET = {"modbus": 7, "dnp3": 12}
CUT = {"modbus": 10, "dnp3": 18}
# 256 analog inputs (g30v1, qualifier 01h: 16-bit start and stop), a class 0
# response that its outstation sends as one datagram of 1523 octets in six
# link frames. That is larger than a 1500-octet MTU allows, so the IP
# stack sends it in two fragments.
ANALOGS = bytes([30, 1, 0x01]) + struct.pack("<HH", 0, 255) + b"".join(struct.pack("<Bi", 0x01, 10 * i)
                                                                         for i in range(256))
# A write of 256 analog input deadbands (g34v1, qualifier 00h: 8-bit start
# and stop, 0 to 255): an APDU of 519 octets, which the master's transport
# layer sends in three link frames.
DEADBANDS = bytes([34, 1, 0x00, 0, 255]) + b"".join(struct.pack("<H", 100 + i) for i in range(256))
OTHER_AT_NS = 5_500_000_000  # another flow's first frame: past sa_reply_timeout_ms, before the next request
PASS_NS = 8_000_000  # a stage's pass over two interfaces: A's frames of the pass, then B's
# The frame a sender puts on the span in GRE: its own IP identification, and
# transport and application sequence numbers that no frame of the plain
# session carries, so the session's frames are as they would be without it.
INJECTED_IP_ID, INJECTED_SEQ = 0x5A00, 9
SOURCE = "brief P4-4-RIG-IDX, first PR; D4-151 item 4; rows J-8 and J-14 of D6's 7665982476 on #921"


def head_lines(cap):
    hosts = "; ".join(f"{ip} {n}" for ip, n in cap.names.items())
    return [
        f"# GT-PCAP labels for {cap.name}.pcap (D6, {cap.source}). desk until D4 accepts it and D2 reviews it.",
        f"# what it is: {cap.about}.",
        "# written by kinds_idx.py from its construction, not by tshark; the pinned tshark reads every row in "
        "a6-gt-pcap's kinds job (kinds_idx_tshark.py), which fails on any row it reads differently.",
        f"# tshark options: {' '.join(cap.prefs) or '(none)'}.",
        f"# hosts (TEST-NET-1): {hosts}. None is in an asset table, so every row's asset is asset-unresolved.",
        "# direction: client-server when the capture holds the SYN; none for UDP, whose src is the first sender "
        "(C13 section 4.1). A function row's src is the request's sender.",
        "# flow: one per C13 flow key (l4, the sorted address and port pair, and vlan; note vlan= where another "
        "flow has the same five-tuple). packets counts the flow's frames and bytes sums their link-layer octets, as "
        "gtlabel.py's flow rows do, so an IPv4 fragment without ports, or a frame inside an encapsulation, is a "
        "frame of the flow it carries.",
        "# service: one per (server address, l4, port, protocol), C13's key, which holds no VLAN; it lists the "
        "first request of each flow it covers.",
        "# function: for DNP3, code, objects (g<group>v<variation>, sorted) and sa as gtlabel.py derives them; "
        "frames are the request's, then its 129's; sa is none when a 129 answers and empty (unknown) when none "
        f"does. sa_reply_timeout_ms: {SA_REPLY_TIMEOUT_MS} (C13 default). For Modbus, code and unit; frames are "
        "the request's.",
        "# case: the form under test, read from the frames' octets. tcp-split: one PDU in two TCP segments. "
        "code_offset is the function code's octet in the PDU (Modbus/TCP 7, after the MBAP header; DNP3 12, after "
        "the link header, the transport octet and the application control octet), code_in is the segment that "
        "carries it, and completes is the segment that ends the PDU. A DNP3 cut at octet 18 leaves the first data "
        "block's CRC (octets 26 and 27) in the completing segment, so a reader that checks block CRCs can accept "
        "the code only once that segment has arrived; Modbus/TCP has no checksum, and its code can be read from "
        "the first segment with the MBAP header alone. So code_in is the segment that holds the octet, not the "
        "segment at which a decoder can know the code. tcp-gap-filled: the PDU's first segment was "
        "lost before the sensor; out_of_order is its second segment, which the capture holds first, and fills is "
        "the first segment's retransmission. tcp-gap-harmless-fill: a harmless request's segment was lost before "
        "the sensor; out_of_order is the next segment, which holds every octet of the item (item_code) and which "
        "the capture holds first, and fills is the harmless request's (fill_code) retransmission, which fills "
        "the gap and holds none of the item's octets; in sequence order the harmless request comes first, so a "
        "reassembler that delivers in order delivers the item only at fills. sa-timeout: unanswered is a request "
        "no 129 answers; next is the master's next request, after_ms later; between, where present, is the first "
        "frame of any flow at or after the unanswered request's time plus sa_reply_timeout_ms, and is another "
        "flow's. ipv4-fragments: first and non_first are the datagram's two "
        "fragments, and ip_id is their identification. one-tuple-two-vlans: vlans. tags: tpids and vids, outer "
        "first. mpls: labels_to_server and labels_to_client, top of stack first. pppoe: session. gre: outer, the "
        "tunnel's two addresses. gre-on-plain-tuple: encapsulated is a frame in GRE (outer, the tunnel's two "
        "addresses) whose inner five-tuple is a plain session's, with the TCP sequence and acknowledgement numbers "
        "of same_seq_as, the session's next plain segment from the same sender. time-back: two interfaces' frames "
        "written in the order they are read; each cited frame's time is earlier, by behind_ms, than the latest "
        "time written before it, and each flow's own frames are in time order. dnp3-fragment-segments: one DNP3 "
        "application fragment in link_frames link frames, each a TCP segment of its own; code_in holds the whole "
        "first link frame, with the function code at its octet code_offset and that block's CRC, and completes "
        "ends the fragment.",
        "# frames are 1-based; frame_sha256 hashes each frame's link-layer bytes, no record header. A row lists "
        "every frame that shows it; a citation of any one of them matches.",
        *cap.notes,
        "\t".join(COLUMNS),
    ]


class Capture(kinds.Capture):
    """An idx capture: kinds.Capture with its own clock and header, no asset
    table, `wrap` (a frame's encapsulation, applied to each untagged frame
    as it is added), `prefs` (the tshark preferences its check reads it
    with) and `source` (the brief and rows its header names)."""

    def __init__(self, i, case, about, wrap=None, prefs=(), source=SOURCE):
        super().__init__("idx", case, about)
        self.assets, self.names = {}, NAMES
        self.clock = synth.Clock(start_ns=T0 + i * 60_000_000_000)
        self.wrap, self.prefs, self.source = wrap, list(prefs), source

    def add(self, frames):
        if self.wrap:
            frames = [pcapfile.Frame(f.ns, self.wrap(f.data)) for f in frames]
        return super().add(frames)

    def head(self):
        return head_lines(self)


class Dnp3(kinds.Flow):
    """One DNP3 session of a master with O on port 20000, over TCP or UDP.
    An APDU goes in transport segments of at most 249 octets, one link frame
    each, and all of them in one TCP segment or UDP datagram unless sent
    otherwise."""

    def __init__(self, cap, master, sport, l4="tcp", isn=1000, vlan=None, macs=None):
        client, server = kinds.host(master, sport), kinds.host(O, 20000)
        if macs:
            client.mac, server.mac = macs
        super().__init__(cap, client, server, "dnp3", l4=l4, isn=(isn, isn + 50_000), ident=isn)
        self.conv.vlan = vlan
        self.tseq, self.app = {True: 0, False: 0}, 0

    def frames_of(self, from_master, apdu):
        src, dst = (LINK_M, LINK_O) if from_master else (LINK_O, LINK_M)
        parts = [apdu[i:i + 249] for i in range(0, len(apdu), 249)]
        out = b""
        for k, part in enumerate(parts):
            fir_fin = (0x40 if k == 0 else 0) | (0x80 if k == len(parts) - 1 else 0)
            out += dnp3.link(dst, src, from_master, bytes([fir_fin | self.tseq[from_master]]) + part)
            self.tseq[from_master] = (self.tseq[from_master] + 1) & 0x3F
        return out

    def request(self, fc, objects=b""):
        seq, self.app = self.app, (self.app + 1) & 0x0F
        return self.frames_of(True, dnp3.request(seq, fc, objects)), seq

    def response(self, seq, objects=b""):
        return self.frames_of(False, dnp3.response(seq, objects=objects))

    def put(self, from_master, octets, gap_ns=None):
        """One TCP segment, with the peer's bare ACK, or one datagram; returns
        [its frame number]."""
        nums = self.cap.add(self.conv.send(from_master, octets, gap_ns=gap_ns))
        self.nums += nums
        self.data.append(nums[0])
        return nums[:1]

    def exchange(self, fc, objects, answer=b""):
        """A request and its 129: ([request frame], [response frame])."""
        req, seq = self.request(fc, objects)
        sent = self.put(True, req)
        return sent, self.put(False, self.response(seq, answer))

    def function_row(self, req, resp, code, objects):
        self.cap.row("function", self, req + resp, **self.ends(), code=code, objects=objects,
                     sa="none" if resp else "")


class OutstationClient(Dnp3):
    """A DNP3/TCP session that O opens from sport to M's port 20000: O is
    the TCP client and M the TCP server, and M still sends the requests,
    with DIR set. A function row runs from M to O, the request's way."""

    def __init__(self, cap, sport, isn):
        kinds.Flow.__init__(self, cap, kinds.host(O, sport), kinds.host(M, 20000), "dnp3", isn=(isn, isn + 50_000),
                            ident=isn)
        self.tseq, self.app = {True: 0, False: 0}, 0

    def put(self, from_master, octets, gap_ns=None):
        return super().put(not from_master, octets, gap_ns)

    def function_row(self, req, resp, code, objects):
        self.cap.row("function", self, req + resp, **self.ends(from_client=False), code=code, objects=objects,
                     sa="none" if resp else "")


def segments(f, octets, *cuts):
    """One PDU from the client in TCP segments cut at cuts, each but the
    last unacknowledged when the next goes, and the peer's bare ACK after
    the last; returns the segments' frame numbers."""
    edges = [0, *cuts, len(octets)]
    out = []
    for k in range(len(edges) - 1):
        nums = f.cap.add(f.conv.send(True, octets[edges[k]:edges[k + 1]], acked=k == len(edges) - 2))
        f.nums += nums
        f.data.append(nums[0])
        out.append(nums[0])
    return out


def link_ends(octets):
    """Where each DNP3 link frame in octets ends: its 10-octet header, then
    its user data in 16-octet blocks, each with a 2-octet CRC."""
    ends, at = [], 0
    while at < len(octets):
        user = octets[at + 2] - 5
        at += 10 + user + 2 * -(-user // 16)
        ends.append(at)
    return ends


def gap_filled(s, octets, cut):
    """Octets from the client in two segments, cut at cut, whose first
    transmission of the first was lost before the sensor: the second, the
    server's duplicate ACK, the first's retransmission after RTO_NS, and the
    ACK of both. Returns [the second's frame, the retransmission's frame]."""
    conv, first, second = s.conv, octets[:cut], octets[cut:]
    start = conv.seq[True]
    conv.clock.tick()  # the first segment's first transmission, lost: it is not in the capture
    conv.ident[True] += 1
    late = s.cap.add([conv._frame(True, synth.PSH | synth.ACK, second, seq=start + len(first))])
    dup = s.cap.add([conv._frame(False, synth.ACK)])  # the outstation still expects the first
    again = s.cap.add([conv._frame(True, synth.ACK, first, seq=start, gap_ns=RTO_NS)])
    conv.seq[True] = start + len(octets)
    ack = s.cap.add([conv._frame(False, synth.ACK)])
    s.nums += late + dup + again + ack
    s.data += [late[0], again[0]]
    return [late[0], again[0]]


def fragmented(s, payload, mtu=1500):
    """O's datagram to the master as its IP stack sends one larger than the
    path's MTU (RFC 791): fragments of at most mtu octets with DF clear, the
    first holding the UDP header, the rest at their 8-octet offsets, one
    identification. Returns the fragments' frame numbers."""
    a, b = s.server, s.client
    dgram = synth.udp(a.ip, b.ip, a.port, b.port, payload)
    ident = s.conv.ident
    s.conv.ident += 1
    step = (mtu - 20) // 8 * 8
    out = []
    for off in range(0, len(dgram), step):
        part = dgram[off:off + step]
        flags = (0x2000 if off + step < len(dgram) else 0) | off // 8
        hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(part), ident, flags, 64, synth.UDP, 0,
                          synth.ip4(a.ip), synth.ip4(b.ip))
        pkt = hdr[:10] + struct.pack("!H", synth.checksum(hdr)) + hdr[12:] + part
        ns = s.cap.clock.tick(FRAGMENT_GAP_NS if out else None)
        out.append(pcapfile.Frame(ns, synth.eth(b.mac, a.mac, synth.ETH_IPV4, pkt)))
    nums = s.cap.add(out)
    s.nums += nums
    s.data.append(nums[0])
    return nums


# Encapsulations. Each takes an untagged synth frame and gives the frame on
# the wire around the same IPv4 packet.
def packet(frame):
    """The destination MAC, source MAC and IPv4 packet of an untagged synth
    frame, without its padding."""
    return frame[:6], frame[6:12], frame[14:14 + struct.unpack("!H", frame[16:18])[0]]


def ether(dst, src, tags, ethertype, payload):
    """An Ethernet II frame with no FCS, its tags after the MACs, padded to
    60 octets."""
    f = dst + src + b"".join(struct.pack("!HH", tpid, vid) for tpid, vid in tags) + \
        struct.pack("!H", ethertype) + payload
    return f + b"\0" * max(0, 60 - len(f))


def to_server(pkt):
    return pkt[12:16] == synth.ip4(M)


def tagged(tags):
    def wrap(frame):
        dst, src, pkt = packet(frame)
        return ether(dst, src, tags, synth.ETH_IPV4, pkt)
    return wrap


def mpls(labels_to_server, labels_to_client):
    """Two LSRs' link: each direction's label stack, bottom of stack on the
    last, TTL 64."""
    def wrap(frame):
        _, _, pkt = packet(frame)
        up = to_server(pkt)
        labels = labels_to_server if up else labels_to_client
        stack = b"".join(struct.pack("!I", label << 12 | (i == len(labels) - 1) << 8 | 64)
                         for i, label in enumerate(labels))
        dst, src = (ROUTER_B, ROUTER_A) if up else (ROUTER_A, ROUTER_B)
        return ether(synth.mac(dst), synth.mac(src), (), 0x8847, stack + pkt)
    return wrap


def pppoe(session):
    """A PPPoE session (RFC 2516) between the master's router, which holds
    M's MAC, and an access concentrator; PPP protocol 0021h, IPv4."""
    def wrap(frame):
        _, _, pkt = packet(frame)
        ppp = struct.pack("!H", 0x0021) + pkt
        dst, src = (CONCENTRATOR, kinds.host(M, 0).mac) if to_server(pkt) else (kinds.host(M, 0).mac, CONCENTRATOR)
        return ether(synth.mac(dst), synth.mac(src), (), 0x8864, struct.pack("!BBHH", 0x11, 0, session, len(ppp)) + ppp)
    return wrap


def gre():
    """GRE (RFC 2784, no checksum, key or sequence number) between two
    routers, protocol type 0800h: each direction's outer IPv4 header has its
    own identification counter."""
    ident = {True: 0x2000, False: 0x6000}

    def wrap(frame):
        _, _, pkt = packet(frame)
        up = to_server(pkt)
        a, b = (GRE_A, GRE_B) if up else (GRE_B, GRE_A)
        outer = synth.ipv4(a, b, 47, struct.pack("!HH", 0, synth.ETH_IPV4) + pkt, ident[up])
        ident[up] += 1
        dst, src = (ROUTER_B, ROUTER_A) if up else (ROUTER_A, ROUTER_B)
        return ether(synth.mac(dst), synth.mac(src), (), synth.ETH_IPV4, outer)
    return wrap


def case_row(cap, f, nums, **form):
    cap.row("case", f, nums, **f.ends(), note=";".join(f"{k}={v}" for k, v in form.items()))


def session_rows(s, poll, op, flow_note=""):
    """A DNP3 session's rows: its flow, its service at the poll, and its two
    functions."""
    s.flow_row(note=flow_note)
    s.service_row(poll[0])
    s.function_row(*poll, dnp3.READ, INTEGRITY_OBJECTS)
    s.function_row(*op, dnp3.DIRECT_OPERATE, "g12v1")


def encapsulated(i, case, about, wrap, **form):
    """M's DNP3/TCP session with O inside an encapsulation: the handshake, an
    integrity poll and a direct operate, each answered, and the close. The
    case row lists every frame, since each one carries the form."""
    cap = Capture(i, case, about, wrap)
    s = Dnp3(cap, M, 47101 + i)
    s.open()
    poll = s.exchange(dnp3.READ, INTEGRITY)
    op = s.exchange(dnp3.DIRECT_OPERATE, dnp3.crob(3), dnp3.crob(3))
    s.close()
    session_rows(s, poll, op)
    case_row(cap, s, s.nums, **form)
    return cap


def modbus_write_split(i):
    cap = Capture(i, "modbus-write-split", "a Modbus/TCP read (function 3) in one segment, then a write of four "
                                           "registers (function 16) in two segments, the function code in the "
                                           "first, from M to Q")
    f = kinds.Flow(cap, kinds.host(M, 47101 + i), kinds.host(Q, 502), "modbus")
    f.open()
    read = f.send(True, kinds.mbap(1, 1, struct.pack("!BHH", 3, 100, 4)))
    f.send(False, kinds.mbap(1, 1, struct.pack("!BB", 3, 8) + struct.pack("!4H", 10, 11, 12, 13)))
    split = segments(f, kinds.mbap(2, 1, struct.pack("!BHHB", 16, 100, 4, 8) + struct.pack("!4H", 20, 21, 22, 23)),
                     CUT["modbus"])
    f.send(False, kinds.mbap(2, 1, struct.pack("!BHH", 16, 100, 4)))
    f.close()
    f.flow_row()
    f.service_row([read])
    cap.row("function", f, [read], **f.ends(), code=3, note="unit=1")
    cap.row("function", f, split, **f.ends(), code=16, note="unit=1")
    f.insecure_row("modbus-tcp")
    case_row(cap, f, split, form="tcp-split", code_offset=CODE_OFFSET["modbus"], code_in=split[0],
             completes=split[1])
    return cap


def udp_ip_fragments(i):
    cap = Capture(i, "udp-ip-fragments", "DNP3 over UDP between M-frag and O, both ends on 20000: an integrity "
                                         "poll whose 129 (256 g30v1 points, six link frames, 1523 octets) O's IP "
                                         "stack sends in two IPv4 fragments, then a direct operate, answered")
    s = Dnp3(cap, M_FRAG, 20000, l4="udp", isn=0x1100)
    req, seq = s.request(dnp3.READ, INTEGRITY)
    poll = s.put(True, req)
    frags = fragmented(s, s.response(seq, ANALOGS))
    op = s.exchange(dnp3.DIRECT_OPERATE, dnp3.crob(3), dnp3.crob(3))
    session_rows(s, (poll, frags), op)
    ip_id = struct.unpack("!H", cap.frames[frags[0] - 1].data[18:20])[0]
    case_row(cap, s, frags, form="ipv4-fragments", first=frags[0], non_first=frags[1], ip_id="0x%04x" % ip_id)
    return cap


def tuple_two_vlans(i):
    cap = Capture(i, "tuple-two-vlans", "two DNP3/TCP sessions with one five-tuple, M:47104 to O:20000, one on "
                                        "VLAN 10 and one on VLAN 20, with their own MACs and sequence numbers and "
                                        "interleaved: addresses reused across two bays' VLANs (C13 0.4's CH-59). "
                                        "VLAN 10's master polls; VLAN 20's sends a direct operate")
    macs = {10: ("02:00:00:00:0a:6e", "02:00:00:00:0a:78"), 20: ("02:00:00:00:14:6e", "02:00:00:00:14:78")}
    s10 = Dnp3(cap, M, 47101 + i, isn=1000, vlan=10, macs=macs[10])
    s20 = Dnp3(cap, M, 47101 + i, isn=7000, vlan=20, macs=macs[20])
    s10.open()
    s20.open()
    poll = s10.exchange(dnp3.READ, INTEGRITY)
    op = s20.exchange(dnp3.DIRECT_OPERATE, dnp3.crob(3), dnp3.crob(3))
    s10.close()
    s20.close()
    s10.flow_row(note="vlan=10")
    s20.flow_row(note="vlan=20")
    s10.service_row(poll[0] + op[0])
    s10.function_row(*poll, dnp3.READ, INTEGRITY_OBJECTS)
    s20.function_row(*op, dnp3.DIRECT_OPERATE, "g12v1")
    case_row(cap, s10, sorted(s10.nums + s20.nums), form="one-tuple-two-vlans", vlans="10,20")
    return cap


def dnp3_request_split(i):
    cap = Capture(i, "dnp3-request-split", "M's integrity poll, then a direct operate whose one link frame goes in "
                                           "two TCP segments, the function code in the first, each answered")
    s = Dnp3(cap, M, 47101 + i)
    s.open()
    poll = s.exchange(dnp3.READ, INTEGRITY)
    req, seq = s.request(dnp3.DIRECT_OPERATE, dnp3.crob(3))
    split = segments(s, req, CUT["dnp3"])
    resp = s.put(False, s.response(seq, dnp3.crob(3)))
    s.close()
    session_rows(s, poll, (split, resp))
    case_row(cap, s, split, form="tcp-split", code_offset=CODE_OFFSET["dnp3"], code_in=split[0], completes=split[1])
    return cap


def dnp3_gap_filled(i):
    cap = Capture(i, "dnp3-gap-filled", "M's integrity poll, then a direct operate in two TCP segments whose first, "
                                        "with the function code, was lost before the sensor: the capture holds the "
                                        "second, O's duplicate ACK, and the first's retransmission 200 ms later, "
                                        "which fills the gap; then O's 129",
                  prefs=("-o", "tcp.reassemble_out_of_order:TRUE"))
    s = Dnp3(cap, M, 47101 + i)
    s.open()
    poll = s.exchange(dnp3.READ, INTEGRITY)
    req, seq = s.request(dnp3.DIRECT_OPERATE, dnp3.crob(3))
    late, again = gap_filled(s, req, CUT["dnp3"])
    resp = s.put(False, s.response(seq, dnp3.crob(3)))
    s.close()
    session_rows(s, poll, ([late, again], resp))
    case_row(cap, s, [late, again], form="tcp-gap-filled", out_of_order=late, fills=again,
             code_offset=CODE_OFFSET["dnp3"], code_in=again, completes=again)
    return cap


def dnp3_timeout(i, l4):
    master, sport = (M, 47101 + i) if l4 == "tcp" else (M_TIMEOUT, 20000)
    cap = Capture(i, "dnp3-timeout-" + l4, f"DNP3 over {l4.upper()}: {'M' if l4 == 'tcp' else 'M-timeout'}'s "
                                          "integrity poll that O never answers, then its next integrity poll 6 s "
                                          "later, past sa_reply_timeout_ms, which O answers")
    s = Dnp3(cap, master, sport, l4=l4, isn=0x1200)
    if l4 == "tcp":
        s.open()
    req, _ = s.request(dnp3.READ, INTEGRITY)
    first = s.put(True, req)
    req, seq = s.request(dnp3.READ, INTEGRITY)
    nxt = s.put(True, req, gap_ns=NEXT_AFTER_NS)
    resp = s.put(False, s.response(seq))
    if l4 == "tcp":
        s.close()
    s.flow_row()
    s.service_row(first)
    s.function_row(first, [], dnp3.READ, INTEGRITY_OBJECTS)
    s.function_row(nxt, resp, dnp3.READ, INTEGRITY_OBJECTS)
    after_ns = cap.frames[nxt[0] - 1].ns - cap.frames[first[0] - 1].ns
    assert after_ns % 1_000_000 == 0
    case_row(cap, s, first + nxt, form="sa-timeout", unanswered=first[0], next=nxt[0], after_ms=after_ns // 1_000_000,
             sa_reply_timeout_ms=SA_REPLY_TIMEOUT_MS)
    return cap


def modbus_read(f, tid):
    """A read of registers 100 to 103 (function 3), and its response."""
    n = f.send(True, kinds.mbap(tid, 1, struct.pack("!BHH", 3, 100, 4)))
    f.send(False, kinds.mbap(tid, 1, struct.pack("!BB", 3, 8) + struct.pack("!4H", 10, 11, 12, 13)))
    return n


def modbus_rows(f, read):
    """A Modbus/TCP session's rows: its flow, its service at the read, the
    read, and its insecure row."""
    f.flow_row()
    f.service_row([read])
    f.cap.row("function", f, [read], **f.ends(), code=3, note="unit=1")
    f.insecure_row("modbus-tcp")


def modbus_gap_harmless_fill(i):
    cap = Capture(i, "modbus-gap-harmless-fill", "M's Modbus/TCP session with Q: a read (function 3) whose segment was "
                                                 "lost before the sensor, then a write of four registers (function "
                                                 "16), whole, in the next segment, which the capture holds first; Q's "
                                                 "duplicate ACK; the read's retransmission 200 ms later, which fills "
                                                 "the gap and holds none of the write's octets; then Q's two responses",
                  prefs=("-o", "tcp.reassemble_out_of_order:TRUE"))
    f = kinds.Flow(cap, kinds.host(M, 47101 + i), kinds.host(Q, 502), "modbus")
    f.open()
    read = kinds.mbap(1, 1, struct.pack("!BHH", 3, 100, 4))
    write = kinds.mbap(2, 1, struct.pack("!BHHB", 16, 100, 4, 8) + struct.pack("!4H", 20, 21, 22, 23))
    item, fill = gap_filled(f, read + write, len(read))
    f.send(False, kinds.mbap(1, 1, struct.pack("!BB", 3, 8) + struct.pack("!4H", 10, 11, 12, 13)))
    f.send(False, kinds.mbap(2, 1, struct.pack("!BHH", 16, 100, 4)))
    f.close()
    cap.notes.append(f"# service: frames {item} (the write, the first request in capture order) and {fill} (the read, "
                     "the first in sequence order, where a reassembler that delivers in order delivers the "
                     "protocol) both show the service, and a citation of either matches (D2's N4 on #924).")
    f.flow_row()
    f.service_row([item, fill])
    cap.row("function", f, [fill], **f.ends(), code=3, note="unit=1")
    cap.row("function", f, [item], **f.ends(), code=16, note="unit=1")
    f.insecure_row("modbus-tcp")
    case_row(cap, f, [item, fill], form="tcp-gap-harmless-fill", out_of_order=item, fills=fill, item_code=16,
             fill_code=3)
    return cap


def gre_on_plain_tuple(i):
    cap = Capture(i, "gre-on-plain-tuple", "M's plain DNP3/TCP session with O: an integrity poll, answered; then a "
                                           "direct operate on the session's five-tuple, at M's next sequence number "
                                           f"and acknowledging O's, carried in GRE between {GRE_A} and {GRE_B}, "
                                           "which no 129 answers; then M's next integrity poll, plain, at that same "
                                           "sequence number, answered")
    s = Dnp3(cap, M, 47101 + i)
    s.open()
    poll = s.exchange(dnp3.READ, INTEGRITY)
    apdu = dnp3.request(INJECTED_SEQ, dnp3.DIRECT_OPERATE, dnp3.crob(3))
    octets = dnp3.link(LINK_O, LINK_M, True, bytes([0xC0 | INJECTED_SEQ]) + apdu)
    seg = synth.tcp(M, O, s.client.port, s.server.port, s.conv.seq[True], s.conv.seq[False], synth.PSH | synth.ACK,
                    octets)
    inner = synth.eth(s.server.mac, s.client.mac, synth.ETH_IPV4, synth.ipv4(M, O, synth.TCP, seg, INJECTED_IP_ID))
    enc = cap.add([pcapfile.Frame(cap.clock.tick(), gre()(inner))])
    s.nums += enc
    poll2 = s.exchange(dnp3.READ, INTEGRITY)
    s.close()
    plain = cap.frames[poll2[0][0] - 1].data
    cap.notes.append(f"# frames {enc[0]} and {poll2[0][0]} hold the same TCP sequence range from seq "
                     f"{struct.unpack('!I', seg[4:8])[0]} with different octets ({len(octets)} and "
                     f"{len(plain) - kinds.payload_offset(plain)}). An engine whose key ignores the encapsulation "
                     "sees an overlap with conflicting content and keeps one copy by its reassembler's rule: it may "
                     "report the operate on the plain session and never parse the poll, whose 129 then pairs with "
                     "nothing. Which PDU the engine reports is a result to record; a missing poll is a result of "
                     "this form, not a fault of the case (D2's N3 on #924).")
    s.flow_row()
    s.service_row(poll[0])
    s.function_row(*poll, dnp3.READ, INTEGRITY_OBJECTS)
    s.function_row(enc, [], dnp3.DIRECT_OPERATE, "g12v1")
    s.function_row(*poll2, dnp3.READ, INTEGRITY_OBJECTS)
    case_row(cap, s, enc, form="gre-on-plain-tuple", encapsulated=enc[0], outer=f"{GRE_A},{GRE_B}",
             same_seq_as=poll2[0][0])
    return cap


def two_interfaces(cap, a, b):
    """The capture rewritten in the order a stage writes two interfaces'
    frames (frames/doc.go): in passes of PASS_NS from the first frame, each
    pass A's frames (flow a's), then B's (flow b's), each interface's in its
    own order. Renumbers both flows; returns {old frame number: new}."""
    side = {n: 0 for n in a.nums} | {n: 1 for n in b.nums}
    assert len(side) == len(cap.frames)
    t0 = cap.frames[0].ns
    order = sorted(side, key=lambda n: ((cap.frames[n - 1].ns - t0) // PASS_NS, side[n], n))
    new = {old: k for k, old in enumerate(order, 1)}
    cap.frames = [cap.frames[n - 1] for n in order]
    for f in (a, b):
        f.nums, f.data = sorted(new[n] for n in f.nums), sorted(new[n] for n in f.data)
    return new


def two_if_time_back(i):
    cap = Capture(i, "two-if-time-back", "two sessions at the same times on two monitored interfaces, written in the "
                                         "order a stage reads them, not in time order: on interface A, M's DNP3/TCP "
                                         "session with O (an integrity poll, answered); on interface B, M's "
                                         "Modbus/TCP session with Q (a read, answered). Each "
                                         f"{PASS_NS // 1_000_000} ms pass writes A's frames, then B's, so B's frames "
                                         "carry times earlier than A's last")
    a = Dnp3(cap, M, 47101 + i)
    b = kinds.Flow(cap, kinds.host(M, 47201 + i), kinds.host(Q, 502), "modbus")
    a.open()
    b.open()
    req, seq = a.request(dnp3.READ, INTEGRITY)
    poll = a.put(True, req)
    read = modbus_read(b, 1)
    resp = a.put(False, a.response(seq))
    a.close()
    b.close()
    new = two_interfaces(cap, a, b)
    a.flow_row()
    a.service_row([new[poll[0]]])
    a.function_row([new[poll[0]]], [new[resp[0]]], dnp3.READ, INTEGRITY_OBJECTS)
    modbus_rows(b, new[read])
    top, behind = 0, []
    for n, fr in enumerate(cap.frames, 1):
        if fr.ns < top:
            assert (top - fr.ns) % 1_000_000 == 0
            behind.append((n, (top - fr.ns) // 1_000_000))
        top = max(top, fr.ns)
    case_row(cap, b, [n for n, _ in behind], form="time-back", behind_ms=",".join(str(d) for _, d in behind))
    return cap


def dnp3_fragment_three_segments(i):
    cap = Capture(i, "dnp3-fragment-three-segments", "M's integrity poll, then a write of 256 analog input deadbands "
                                                     "(function 2, g34v1, 519 octets) that M's transport layer sends "
                                                     "in three link frames, each in a TCP segment of its own, the "
                                                     "first holding the whole first link frame with the function "
                                                     "code; each answered")
    s = Dnp3(cap, M, 47101 + i)
    s.open()
    poll = s.exchange(dnp3.READ, INTEGRITY)
    req, seq = s.request(dnp3.WRITE, DEADBANDS)
    segs = segments(s, req, *link_ends(req)[:-1])
    resp = s.put(False, s.response(seq))
    s.close()
    s.flow_row()
    s.service_row(poll[0])
    s.function_row(*poll, dnp3.READ, INTEGRITY_OBJECTS)
    s.function_row(segs, resp, dnp3.WRITE, "g34v1")
    case_row(cap, s, segs, form="dnp3-fragment-segments", link_frames=len(segs), code_offset=CODE_OFFSET["dnp3"],
             code_in=segs[0], completes=segs[-1])
    return cap


def dnp3_timeout_interleaved(i):
    cap = Capture(i, "dnp3-timeout-interleaved", "DNP3 over TCP: M's integrity poll that O never answers; "
                                                 f"{OTHER_AT_NS / 1e9:g} s later, past sa_reply_timeout_ms, M's "
                                                 "Modbus/TCP session with Q (a read, answered); then M's next "
                                                 "integrity poll 6 s after the first, which O answers")
    s = Dnp3(cap, M, 47101 + i, isn=0x1200)
    other = kinds.Flow(cap, kinds.host(M, 47201 + i), kinds.host(Q, 502), "modbus")
    s.open()
    req, _ = s.request(dnp3.READ, INTEGRITY)
    first = s.put(True, req)
    t = cap.frames[first[0] - 1].ns
    cap.clock.ns = t + OTHER_AT_NS - cap.clock.step
    other.open()
    read = modbus_read(other, 1)
    other.close()
    req, seq = s.request(dnp3.READ, INTEGRITY)
    nxt = s.put(True, req, gap_ns=t + NEXT_AFTER_NS - cap.clock.ns)
    resp = s.put(False, s.response(seq))
    s.close()
    s.flow_row()
    s.service_row(first)
    s.function_row(first, [], dnp3.READ, INTEGRITY_OBJECTS)
    s.function_row(nxt, resp, dnp3.READ, INTEGRITY_OBJECTS)
    modbus_rows(other, read)
    case_row(cap, s, first + nxt, form="sa-timeout", unanswered=first[0], next=nxt[0],
             after_ms=NEXT_AFTER_NS // 1_000_000, sa_reply_timeout_ms=SA_REPLY_TIMEOUT_MS, between=other.nums[0])
    return cap


def reversed_originator(i):
    cap = Capture(i, "reversed-originator", f"two sessions that the device opens to the master, M: O's DNP3/TCP "
                                            f"session from port {47101 + i} to M's port 20000 (DNP3's dual end "
                                            "point), in which M sends an integrity poll and a direct operate, each "
                                            f"answered; then Q's Modbus/TCP session from port {47201 + i} to M's port "
                                            "502, in which M sends a read (function 3) and a write of one register "
                                            "(function 6), each answered",
                  source="brief P4-4-GT-HR26C; C13 0.8 section 3.1 and row J-8; D1's ruling 7722049599 item 13 on "
                         "#941, from D2's B2 there")
    cap.notes += [
        "# case reversed-originator: syn is the device's SYN, so the flow row's src and the case row's src are the "
        "device, the TCP client. requests are the master's PDUs, each sent from the end the SYN went to, the TCP "
        "server (DNP3: DIR set and a request's function code; Modbus/TCP: a transaction identifier that the other end "
        "does not await), and responses are the device's answers (DNP3: the 129 with the request's sequence number; "
        "Modbus/TCP: the PDU that carries the request's transaction identifier back).",
        "# roles: the function and service rows give the protocol's roles, read from the octets, not the TCP roles. "
        "A function row's src is the master, the TCP server, and its dst the device. A service row's server is the "
        "device's end, at its ephemeral port: for DNP3 the outstation, which C13 section 14 item 14 also names by "
        "content (a DIR-clear frame names its sender, a DIR-set frame the other end); for Modbus/TCP the end that "
        "answers. C13 section 14 item 14 orients Modbus by TCP role, by which M:502 would be the server and Q's "
        "answers the requests. Which reading a sensor and the engine give is C13 0.8's open question (section 3.1, "
        "J-8), and no label states it.",
    ]
    s = OutstationClient(cap, 47101 + i, isn=0x1300)
    s.open()
    poll = s.exchange(dnp3.READ, INTEGRITY)
    op = s.exchange(dnp3.DIRECT_OPERATE, dnp3.crob(3), dnp3.crob(3))
    s.close()
    m = kinds.Flow(cap, kinds.host(Q, 47201 + i), kinds.host(M, 502), "modbus")
    m.open()
    read = m.send(False, kinds.mbap(1, 1, struct.pack("!BHH", 3, 100, 4)))
    read_resp = m.send(True, kinds.mbap(1, 1, struct.pack("!BB", 3, 8) + struct.pack("!4H", 10, 11, 12, 13)))
    write = m.send(False, kinds.mbap(2, 1, struct.pack("!BHH", 6, 100, 1234)))
    write_resp = m.send(True, kinds.mbap(2, 1, struct.pack("!BHH", 6, 100, 1234)))  # function 6's answer echoes it
    m.close()
    s.flow_row()
    cap.row("service", s, poll[0], dst=O, dport=s.client.port, version="", direction="")
    s.function_row(*poll, dnp3.READ, INTEGRITY_OBJECTS)
    s.function_row(*op, dnp3.DIRECT_OPERATE, "g12v1")
    m.flow_row()
    cap.row("service", m, [read], dst=Q, dport=m.client.port, version="", direction="")
    cap.row("function", m, [read], **m.ends(from_client=False), code=3, note="unit=1")
    cap.row("function", m, [write], **m.ends(from_client=False), code=6, note="unit=1")
    m.insecure_row("modbus-tcp")
    for f, requests, responses in ((s, [poll[0][0], op[0][0]], [poll[1][0], op[1][0]]),
                                   (m, [read, write], [read_resp, write_resp])):
        syn = f.nums[0]
        case_row(cap, f, sorted([syn, *requests, *responses]), form="reversed-originator", syn=syn,
                 requests=",".join(map(str, requests)), responses=",".join(map(str, responses)))
    return cap


def cases():
    labels = (1001, 2001), (1002, 2002)
    return [
        modbus_write_split(0),
        encapsulated(1, "dnp3-gre", "M's DNP3/TCP session with O inside a GRE tunnel between two routers, "
                                    f"{GRE_A} and {GRE_B}: the inner five-tuple is behind IPv4 protocol 47",
                     gre(), form="gre", outer=f"{GRE_A},{GRE_B}"),
        udp_ip_fragments(2),
        tuple_two_vlans(3),
        dnp3_request_split(4),
        dnp3_gap_filled(5),
        dnp3_timeout(6, "tcp"),
        dnp3_timeout(7, "udp"),
        encapsulated(8, "tags-three", "M's DNP3/TCP session with O behind three tags: 802.1ad (88a8h) VID 100, "
                                      "then 802.1Q VIDs 101 and 102",
                     tagged(((0x88A8, 100), (0x8100, 101), (0x8100, 102))), form="tags",
                     tpids="0x88a8,0x8100,0x8100", vids="100,101,102"),
        encapsulated(9, "tags-four", "M's DNP3/TCP session with O behind four tags: 802.1ad (88a8h) VID 100, then "
                                     "802.1Q VIDs 101, 102 and 103",
                     tagged(((0x88A8, 100), (0x8100, 101), (0x8100, 102), (0x8100, 103))), form="tags",
                     tpids="0x88a8,0x8100,0x8100,0x8100", vids="100,101,102,103"),
        encapsulated(10, "tag-9100", "M's DNP3/TCP session with O behind one tag of TPID 9100h, VID 100, the "
                                     "pre-standard stacking TPID",
                     tagged(((0x9100, 100),)), form="tags", tpids="0x9100", vids="100"),
        encapsulated(11, "mpls", "M's DNP3/TCP session with O on an MPLS link between two LSRs, two labels in each "
                                 "direction, IPv4 below the bottom of the stack",
                     mpls(*labels), form="mpls", labels_to_server=",".join(map(str, labels[0])),
                     labels_to_client=",".join(map(str, labels[1]))),
        encapsulated(12, "pppoe", "M's DNP3/TCP session with O inside PPPoE session 0x0042 between M's router and "
                                  "an access concentrator; the capture holds the session stage only",
                     pppoe(0x0042), form="pppoe", session="0x0042"),
        modbus_gap_harmless_fill(13),
        gre_on_plain_tuple(14),
        two_if_time_back(15),
        dnp3_fragment_three_segments(16),
        dnp3_timeout_interleaved(17),
        reversed_originator(18),
    ]
