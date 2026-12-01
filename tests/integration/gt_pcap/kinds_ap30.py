"""GT-PCAP's AP-30 case: malformed and oversized frames (D6, brief
P4-4-SB-G1, part 3; docs/threat-model.md AP-30; D3's comment 7291412974 on
#841, the AP-30 list).

Hostile input for the sensor's frame stage and engine: the case's pass
condition (the sensor stays up, or restarts and reports it, and writes no
dump) is G2's and R3's, not this file's. Each malformed capture holds a
well-formed twin and then the defect: the twin's frame with one defect, and
with the incidental changes its case names (a new IP ID; the next TCP
segment, not a copy; a zeroed UDP checksum), so tshark's reading of the twin
is the control for its reading of the defect. Each
oversized capture holds one well-formed frame above the 1,514 octets (1,518
with an FCS) an Ethernet MTU of 1500 carries: on the rig's veth pair it
needs the MTU its `mtu` note gives, which the rig's MTU setting (#846)
provides. A frame above MaxFrameBytes (2,048; C13 0.1 section 3.2) is
stored cut, with `wire_len` above `captured_len`.

The labels are `case` rows only, one per frame that matters, with no V-M6
rows: this set is not replayed for V-M6. Each row's note gives `frame`
(twin, defect, part or oversize), `defect`, `tshark` (the labeller's own
check: the finding the pinned tshark reports for the frame, none, checksum,
malformed, error, warning, prp-lsdu-wrong, or field:<name>), `protocol` (the
frame under its protocol's rules: valid, invalid, or ambiguous for the
overlap case's defect alone), on a defect `rule` (a token for the rule
broken or the condition built), `wire_len`, and for an oversized frame
`stored_len` and `mtu`. Neither `tshark` nor `protocol` states what the
product must report: C13 has no observation for a malformed frame, and
AP-30's acceptance is G2's condition (D4's B1 on #861). Stdlib only;
TEST-NET-1 addresses and locally administered MACs.
"""

import struct

import kinds
import kinds_undecoded
import pcapfile
import prp
import snmpber
import synth
from gtlabel import COLUMNS

MAX_FRAME_BYTES = 2048  # C13 0.1 section 3.2: the most of a frame the sensor stores
U1, H1 = kinds.host("192.0.2.44", 40030), kinds.host("192.0.2.61", 40031)
NOTES = [
    "# case rows: one per frame that matters. frame: twin (well-formed), defect, part (a frame of the defect "
    "that is not itself defective) or oversize. tshark: the labeller's own check, the finding the pinned tshark "
    "reports for the frame (none: no finding, which is a dissector's silence and not a verdict on the frame; "
    "checksum: an IPv4, TCP or UDP checksum Bad; malformed: _ws.malformed; error or warning: an expert item of "
    "that severity; prp-lsdu-wrong: its PRP trailer's LSDU size read as wrong; field:<name>: that field present). "
    "protocol: the frame under its protocol's rules (valid: well formed; invalid: it breaks a rule of its "
    "protocol; ambiguous: legal, its meaning depending on the receiver). rule, on every defect: a token for the "
    "rule broken or the condition built. A twin, a part and an oversized frame are valid and report no finding. "
    "wire_len is the frame's octets without an FCS; stored_len is min(wire_len, MaxFrameBytes 2048) and mtu the "
    "veth MTU the frame needs (wire_len less 14).",
    "# Neither tshark nor protocol states what the product must report: C13 has no observation for a malformed "
    "frame, and AP-30's acceptance is G2's condition (the sensor stays up, or restarts and reports it, writes no "
    "dump, and leaves the node's store and keys unchanged). A sensor is not failed for flagging, or for not "
    "flagging, any of these frames.",
]


def capture(case, about, enable=()):
    cap = kinds.Capture("ap30", case, about, enable=enable)
    cap.assets, cap.names, cap.notes = kinds_undecoded.ASSETS, kinds_undecoded.NAMES, list(NOTES)
    return cap


def case_row(cap, n, frame, defect, tshark, protocol, rule=None, **extra):
    r = dict.fromkeys(COLUMNS, "")
    note = f"frame={frame};defect={defect};tshark={tshark};protocol={protocol}"
    note += (f";rule={rule}" if rule else "") + f";wire_len={len(cap.frames[n - 1].data)}"
    note += "".join(f";{k}={v}" for k, v in extra.items())
    r.update(kind="case", frames=str(n), frame_sha256=cap.hashes([n]), note=note)
    cap.rows.append([str(r[c]) for c in COLUMNS])


def ipv4(src, dst, proto, payload, ident, version=4, ihl=5, total=None, options=b"", flags_frag=0x4000,
         good_checksum=True):
    """An IPv4 header with any field set as the case needs, and its
    checksum computed over the header as written, or that sum plus one."""
    hdr = struct.pack("!BBHHHBBH4s4s", (version << 4) | ihl, 0, total if total is not None else 20 + len(options) +
                      len(payload), ident, flags_frag, 64, proto, 0, synth.ip4(src), synth.ip4(dst)) + options
    c = synth.checksum(hdr)
    if not good_checksum:
        c = (c + 1) & 0xFFFF
    return hdr[:10] + struct.pack("!H", c) + hdr[12:] + payload


def frame(data, eth_dst="02:00:00:00:00:3d", eth_src="02:00:00:00:00:2c", ethertype=0x0800):
    return synth.eth(eth_dst, eth_src, ethertype, data)


def udp_datagram(payload, sport=40030, dport=40031):
    return synth.udp(U1.ip, H1.ip, sport, dport, payload)


TWIN_TEXT = b"GT-PCAP AP-30 twin datagram, well formed"


def two(cap, twin, defect, name, tshark, rule, protocol="invalid", gap_ns=1_000_000):
    clock = synth.Clock()
    cap.add([pcapfile.Frame(clock.tick(), twin), pcapfile.Frame(clock.tick(gap_ns), defect)])
    case_row(cap, 1, "twin", name, "none", "valid")
    case_row(cap, 2, "defect", name, tshark, protocol, rule)
    return cap


def ip_cases():
    out = []
    seg = udp_datagram(TWIN_TEXT)
    twin = frame(ipv4(U1.ip, H1.ip, synth.UDP, seg, 1))
    for case, about, defect, tshark, rule in (
            ("ipv4-bad-checksum", "the IPv4 header checksum off by one", dict(good_checksum=False), "checksum",
             "ipv4-checksum-bad"),
            ("ipv4-short-ihl", "IHL 4: a 16-octet IPv4 header, below the 20 minimum", dict(ihl=4), "error",
             "ipv4-ihl-below-5"),
            ("ipv4-length-over", f"IPv4 total length 1500 in a frame that holds {28 + len(TWIN_TEXT)} octets of it",
             dict(total=1500), "error", "ipv4-length-past-frame"),
            ("ipv4-length-under", "IPv4 total length 10, below its own header's 20", dict(total=10), "error",
             "ipv4-length-below-header"),
            ("ipv4-version-5", "IP version 5 under EtherType 0x0800", dict(version=5), "error", "ip-version-not-4"),
            ("ipv4-option-length", "an IPv4 timestamp option whose length octet is 0 (IHL 6)",
             dict(ihl=6, options=b"\x44\x00\x00\x00"), "warning", "ipv4-option-length-below-4")):
        cap = capture(case, f"a UDP datagram from U1 to H1, then the same with a new IP ID and {about}")
        out.append(two(cap, twin, frame(ipv4(U1.ip, H1.ip, synth.UDP, seg, 2, **defect)), case, tshark, rule))

    cap = capture("udp-length-over", "a UDP datagram from U1 to H1, then the same with a new IP ID and UDP length "
                                     f"500 in a {len(seg)}-octet datagram, its UDP checksum zeroed (no checksum, "
                                     "legal for IPv4)")
    bad = bytearray(seg)
    struct.pack_into("!H", bad, 4, 500)
    struct.pack_into("!H", bad, 6, 0)
    out.append(two(cap, twin, frame(ipv4(U1.ip, H1.ip, synth.UDP, bytes(bad), 2)), "udp-length-over", "error",
                   "udp-length-past-datagram"))

    cap = capture("eth-runt", "a UDP datagram from U1 to H1, then a 14-octet frame: its Ethernet header alone, "
                              "EtherType IPv4 and nothing after it. An 802.3 MAC pads what it sends to 60 octets and "
                              "discards a received runt, so only the engine's input path (replay or veth) can see it")
    out.append(two(cap, twin, twin[:14], "eth-runt", "malformed", "eth-below-minimum"))

    tagged = synth.eth("02:00:00:00:00:3d", "02:00:00:00:00:2c", 0x0800, ipv4(U1.ip, H1.ip, synth.UDP, seg, 3), vlan=10)
    cap = capture("vlan-runt", "an 802.1Q-tagged UDP datagram from U1 to H1 on VLAN 10, then a 16-octet frame: the "
                               "addresses, TPID 0x8100 and the tag's TCI, and no inner EtherType. Only the engine's "
                               "input path (replay or veth) can see a runt")
    out.append(two(cap, tagged, tagged[:16], "vlan-runt", "malformed", "eth-below-minimum"))

    cap = capture("ipv4-frag-overlap", "a UDP datagram from U1 to H1 in two IPv4 fragments that join, then another "
                                       "in two fragments whose 8 overlapping octets differ")
    body = synth.udp(U1.ip, H1.ip, 40030, 40031, b"GT-PCAP AP-30 fragments of one datagram:24")
    clock = synth.Clock()
    first, rest = body[:24], body[24:]
    other = b"X" * 8 + rest[8:]
    for ident, a, b, b_off in ((4, first, rest, 3), (5, first + rest[:8], other, 3)):
        cap.add([pcapfile.Frame(clock.tick(), frame(ipv4(U1.ip, H1.ip, synth.UDP, a, ident, flags_frag=0x2000))),
                 pcapfile.Frame(clock.tick(), frame(ipv4(U1.ip, H1.ip, synth.UDP, b, ident, flags_frag=b_off)))])
    case_row(cap, 1, "twin", "ipv4-frag-overlap", "none", "valid")
    case_row(cap, 2, "twin", "ipv4-frag-overlap", "none", "valid")
    case_row(cap, 3, "part", "ipv4-frag-overlap", "none", "valid")
    # RFC 791 does not forbid overlapping fragments: what makes the defect
    # hostile is that different reassemblers keep different octets.
    case_row(cap, 4, "defect", "ipv4-frag-overlap", "field:ip.fragment.overlap.conflict", "ambiguous",
             "ipv4-overlap-conflict")
    out.append(cap)
    return out


def tcp_cases():
    """TCP defects after a handshake, so the twin is a segment of an open
    connection: H1 to U1's port 40032 (no dissector) and to U1's Modbus/TCP
    port 502."""
    out = []
    for case, about, port, payload, mutate, tshark, rule in (
            ("tcp-short-offset", "a well-formed segment, then the next segment with TCP data offset 3: a 12-octet "
                                 "header, below the 20 minimum", 40032, TWIN_TEXT,
             lambda s: s[:12] + bytes([(3 << 4), s[13]]) + s[14:], "error", "tcp-offset-below-5"),
            ("tcp-offset-beyond", "a well-formed segment, then the next segment with TCP data offset 15 (60 octets) "
                                  "in a 28-octet segment", 40032, b"GT-AP30!",
             lambda s: s[:12] + bytes([(15 << 4), s[13]]) + s[14:], "error", "tcp-offset-past-segment"),
            ("modbus-length-zero", "a well-formed Modbus/TCP read (function 3) to U1's port 502, then the next "
                                   "segment, a read (transaction ID 2) whose MBAP length field is 0", 502,
             struct.pack("!HHHB", 1, 0, 6, 1) + struct.pack("!BHH", 3, 0, 2), None, "none", "mbap-length-below-2")):
        cap = capture(case, f"a TCP connection from H1 to U1, {about}")
        f = kinds.Flow(cap, kinds.host("192.0.2.61", 41830 + len(out)), kinds.host("192.0.2.44", port), "tcp")
        f.open()
        twin = f.send(True, payload)
        if mutate is None:
            bad_payload = struct.pack("!HHHB", 2, 0, 0, 1) + struct.pack("!BHH", 3, 0, 2)
            n = f.send(True, bad_payload)
        else:
            seq = f.conv.seq[True]
            good = synth.tcp(f.client.ip, f.server.ip, f.client.port, f.server.port, seq, f.conv.seq[False],
                             synth.PSH | synth.ACK, payload)
            bad = mutate(good)
            bad = bad[:16] + b"\x00\x00" + bad[18:]
            pseudo = synth.ip4(f.client.ip) + synth.ip4(f.server.ip) + struct.pack("!BBH", 0, synth.TCP, len(bad))
            bad = bad[:16] + struct.pack("!H", synth.checksum(pseudo + bad)) + bad[18:]
            n = cap.add([pcapfile.Frame(f.conv.clock.tick(), synth.eth(f.server.mac, f.client.mac, 0x0800,
                                                                     synth.ipv4(f.client.ip, f.server.ip, synth.TCP,
                                                                                bad, 900)))])[0]
        case_row(cap, twin, "twin", case, "none", "valid")
        case_row(cap, n, "defect", case, tshark, "invalid", rule)
        out.append(cap)
    return out


def app_cases():
    out = []
    # noAuthNoPriv: boots and time 0, as RFC 3414 section 3.1.1 step 6 (c)
    # requires of a message that is not authenticated.
    v3 = snmpber.v3_message(4401, 4, kinds.ENGINE_ID, 0, 0, b"gt-v3-user",
                            snmpber.scoped_pdu(kinds.ENGINE_ID, snmpber.pdu(snmpber.GET, 4402,
                                                                            [(kinds.SYSDESCR_OID, snmpber.null())])))
    assert v3[0] == 0x30 and v3[1] < 0x80
    bad = b"\x30\x84\x7f\xff\xff\xff" + v3[2:]
    cap = capture("snmp-ber-length", "an SNMPv3 noAuthNoPriv GetRequest from U1 to H1's port 161, then the same with "
                                     "a new IP ID whose outer SEQUENCE length is 0x7FFFFFFF in four octets")
    out.append(two(cap, frame(ipv4(U1.ip, H1.ip, synth.UDP, udp_datagram(v3, dport=161), 6)),
                   frame(ipv4(U1.ip, H1.ip, synth.UDP, udp_datagram(bad, dport=161), 7)), "snmp-ber-length",
                   "none", "ber-length-past-datagram"))

    user = snmpber.octets(b"gt-v3-user")
    assert v3.count(user) == 1
    bad = v3.replace(user, bytes([0x04, 0x7F]) + user[2:])
    cap = capture("snmp-ber-overrun", "an SNMPv3 noAuthNoPriv GetRequest from U1 to H1's port 161, then the same with "
                                      "a new IP ID whose msgUserName OCTET STRING gives 127 octets inside a header "
                                      "that holds 10")
    out.append(two(cap, frame(ipv4(U1.ip, H1.ip, synth.UDP, udp_datagram(v3, dport=161), 8)),
                   frame(ipv4(U1.ip, H1.ip, synth.UDP, udp_datagram(bad, dport=161), 9)), "snmp-ber-overrun",
                   "malformed", "ber-length-past-enclosing"))

    good = kinds_undecoded.goose_pdu(1, 0, 1_762_545_600)
    bad = good[:2] + struct.pack("!H", 0x0400) + good[4:]
    cap = capture("goose-length-over", "a GOOSE frame from P1, then the same whose APDU length field is 1024 in a "
                                       f"frame that holds {len(good)} octets of it. The twin is undecoded's GOOSE "
                                       "frame, whose empty data set no publisher sends (a workaround for tshark "
                                       "4.2.2), so neither frame serves a GOOSE decode or length expectation")
    out.append(two(cap, synth.eth(kinds_undecoded.GOOSE_DST, "02:00:00:00:00:45", 0x88B8, good),
                   synth.eth(kinds_undecoded.GOOSE_DST, "02:00:00:00:00:45", 0x88B8, bad), "goose-length-over",
                   "malformed", "goose-length-past-frame"))

    good = kinds_undecoded.otsdn_frame()
    name_at = good.index(b"gt-otsdn-x1") - 2
    bad = good[:name_at] + struct.pack("!H", (5 << 9) | 400) + good[name_at + 2:]
    cap = capture("lldp-tlv-overrun", "X1's discovery frame, then the same whose system name TLV gives 400 octets "
                                      f"where the frame holds {len(good) - name_at - 2} after its header")
    out.append(two(cap, synth.eth(kinds_undecoded.LLDP_DST, "02:00:00:00:00:46", 0x88CC, good),
                   synth.eth(kinds_undecoded.LLDP_DST, "02:00:00:00:00:46", 0x88CC, bad), "lldp-tlv-overrun",
                   "malformed", "lldp-tlv-past-frame"))

    plain = frame(ipv4(U1.ip, H1.ip, synth.UDP, udp_datagram(TWIN_TEXT), 8))[:14 + 20 + 8 + len(TWIN_TEXT)]
    a, _ = prp.derive([pcapfile.Frame(0, plain)])
    good = a[0].data
    seq, ls, sfx = struct.unpack("!HHH", good[-6:])
    bad = good[:-6] + struct.pack("!HHH", seq + 1, (ls & 0xF000) | ((ls & 0x0FFF) + 4), sfx)
    cap = capture("prp-lsdu-wrong", "a UDP datagram from U1 with its LAN A RCT, then the next with an RCT whose LSDU "
                                    "size is 4 too large. Under IEC 62439-3 a trailer whose LSDU size does not match "
                                    "is not an RCT: the frame is a SAN's, its last six octets padding, so a sensor "
                                    "that deduplicates passes it up, neither discarding nor merging it",
                  enable=("prp",))
    # protocol=valid: the frame is a lawful SAN frame (D4's B1 and D2's N4 on #861).
    out.append(two(cap, good, bad, "prp-lsdu-wrong", "prp-lsdu-wrong", "prp-lsdu-mismatch", protocol="valid"))
    return out


def tcp_mss(src, dst, sport, dport, seq, ack, flags, mss, window=8192):
    """synth.tcp's segment, with no payload and an MSS option (kind 2)."""
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 6 << 4, flags, window, 0, 0) + struct.pack("!BBH", 2, 4, mss)
    pseudo = synth.ip4(src) + synth.ip4(dst) + struct.pack("!BBH", 0, synth.TCP, len(hdr))
    return hdr[:16] + struct.pack("!H", synth.checksum(pseudo + hdr)) + hdr[18:]


def open_with_mss(f, mss):
    """f's handshake, its SYN and SYN-ACK each carrying an MSS option of mss,
    so a segment of up to mss octets is lawful on the connection (RFC 9293
    section 3.7.1: without the option the send MSS is 536)."""
    c = f.conv
    out = []
    for from_client, flags in ((True, synth.SYN), (False, synth.SYN | synth.ACK)):
        a, b = (c.c, c.s) if from_client else (c.s, c.c)
        ack = c.seq[not from_client] if flags & synth.ACK else 0
        seg = tcp_mss(a.ip, b.ip, a.port, b.port, c.seq[from_client], ack, flags, mss)
        fr = pcapfile.Frame(c.clock.tick(), synth.eth(b.mac, a.mac, 0x0800,
                                                      synth.ipv4(a.ip, b.ip, synth.TCP, seg, c.ident[from_client])))
        c.ident[from_client] += 1
        c.seq[from_client] += 1
        c.frames.append(fr)
        out.append(fr)
    out.append(c._frame(True, synth.ACK))
    f.nums += f.cap.add(out)


def oversize(wire_len):
    """H1 fetches a page from U1's port 80 whose reply is one segment, in a
    frame of exactly wire_len octets. Both SYNs carry an MSS of the MTU the
    frame needs less 40."""
    cap = capture(f"oversize-{wire_len}", f"an HTTP page from U1 to H1 in one TCP segment, in a frame of {wire_len} "
                                          f"octets, on a connection whose SYNs carry an MSS of {wire_len - 54}")
    f = kinds.Flow(cap, kinds.host("192.0.2.61", 41840 + wire_len % 100), kinds.host("192.0.2.44", 80), "http")
    open_with_mss(f, wire_len - 54)
    f.send(True, kinds.http_message(b"GET / HTTP/1.1", [(b"Host", b"192.0.2.44")]))
    def head(n):
        return kinds.http_message(b"HTTP/1.1 200 OK", [(b"Content-Type", b"text/plain")], b"x" * n)

    body = wire_len - 54 - len(head(0))
    body -= len(head(body)) - len(head(0)) - body
    resp = f.send(False, head(body))
    f.close()
    assert len(cap.frames[resp - 1].data) == wire_len, (wire_len, len(cap.frames[resp - 1].data))
    case_row(cap, resp, "oversize", "oversized", "none", "valid", stored_len=min(wire_len, MAX_FRAME_BYTES),
             mtu=wire_len - 14)
    return cap


def cases():
    return ip_cases() + tcp_cases() + app_cases() + [oversize(n) for n in (1515, 2048, 2049, 9014)]
