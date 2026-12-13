"""GT-PCAP's ring-index cases: the forms that P4-4-C13-08's measurement and
rows J-8 and J-14 need and that no other set holds (D6, brief P4-4-RIG-IDX,
first PR; D4-151 item 4; D1's ruling 7665992939 on #921; D6's r1 and r7 in
7665982476 there).

Each capture holds one form:
- a TCP PDU split over two segments, its function code in the first (Modbus
  and DNP3);
- a segment gap that a retransmission fills;
- a DNP3 request left unanswered past sa_reply_timeout_ms, with the
  master's next request after it (TCP and UDP);
- a UDP datagram in two IPv4 fragments;
- one five-tuple on two VLANs;
- DNP3/TCP behind three and four tags, a lone 0x9100 tag, an MPLS label
  stack, a PPPoE session and GRE.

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


def head_lines(cap):
    hosts = "; ".join(f"{ip} {n}" for ip, n in cap.names.items())
    return [
        f"# GT-PCAP labels for {cap.name}.pcap (D6, brief P4-4-RIG-IDX, first PR; D4-151 item 4; rows J-8 and J-14 "
        "of D6's 7665982476 on #921). desk until D4 accepts it and D2 reviews it.",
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
        "carries it, and completes is the segment that ends the PDU. tcp-gap-filled: the PDU's first segment was "
        "lost before the sensor; out_of_order is its second segment, which the capture holds first, and fills is "
        "the first segment's retransmission. sa-timeout: unanswered is a request no 129 answers; next is the "
        "master's next request, after_ms later. ipv4-fragments: first and non_first are the datagram's two "
        "fragments, and ip_id is their identification. one-tuple-two-vlans: vlans. tags: tpids and vids, outer "
        "first. mpls: labels_to_server and labels_to_client, top of stack first. pppoe: session. gre: outer, the "
        "tunnel's two addresses.",
        "# frames are 1-based; frame_sha256 hashes each frame's link-layer bytes, no record header. A row lists "
        "every frame that shows it; a citation of any one of them matches.",
        *cap.notes,
        "\t".join(COLUMNS),
    ]


class Capture(kinds.Capture):
    """An idx capture: kinds.Capture with its own clock and header, no asset
    table, `wrap` (a frame's encapsulation, applied to each untagged frame
    as it is added) and `prefs` (the tshark preferences its check reads it
    with)."""

    def __init__(self, i, case, about, wrap=None, prefs=()):
        super().__init__("idx", case, about)
        self.assets, self.names = {}, NAMES
        self.clock = synth.Clock(start_ns=T0 + i * 60_000_000_000)
        self.wrap, self.prefs = wrap, list(prefs)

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


def segments(f, octets, cut):
    """One PDU from the client in two TCP segments, the first unacknowledged
    when the second goes, and the peer's bare ACK after the second; returns
    the two segments' frame numbers."""
    a = f.cap.add(f.conv.send(True, octets[:cut], acked=False))
    b = f.cap.add(f.conv.send(True, octets[cut:]))
    f.nums += a + b
    f.data += [a[0], b[0]]
    return [a[0], b[0]]


def gap_filled(s, octets, cut):
    """One PDU from the master in two segments whose first transmission of
    the first was lost before the sensor: the second, the outstation's
    duplicate ACK, the first's retransmission after RTO_NS, and the ACK of
    both. Returns [the second's frame, the retransmission's frame]."""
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
    ]
