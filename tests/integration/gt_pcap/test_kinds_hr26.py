"""Self-tests of the hr26 set (D6; D1's ruling 7674853861 on #930, item 5).
Stdlib only and no tshark, so they run in the pytest job; tshark's half is
a6-gt-pcap.yml's `kinds` job (kinds_hr26_tshark.py). test_kinds_more.py
checks the committed hashes, labels and SOURCE.md rows of every MORE kind,
hr26 with them.

Each frame is read back from its octets by a parser written here: Ethernet,
one 802.1Q tag, IPv4, its fragments, TCP, a PRP trailer, and the DNP3 and
Modbus/TCP octets the labels name. The builder's constants are used only
where a label names them (the unowned MAC, the injecting host, router R)."""

import collections
import ipaddress
import struct

import kinds
import kinds_hr26 as h
import pcapfile
import synth
from test_kinds import note, rows_of

NETS = (ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("198.51.100.0/24"))
CAPS = {c.name: c for c in kinds.build(("hr26",))}
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


def u16(b, i):
    return struct.unpack("!H", b[i:i + 2])[0]


class F:
    """One frame read back: MACs, VID, IPv4 fields, and TCP's when the frame
    carries a TCP header."""

    def __init__(self, fr):
        d = self.data = fr.data
        self.ns, self.dst, self.src = fr.ns, d[:6], d[6:12]
        off, self.vid = 12, None
        if u16(d, 12) == 0x8100:
            self.vid, off = u16(d, 14) & 0x0FFF, 16
        assert u16(d, off) == 0x0800
        ip = self.ip = d[off + 2:off + 2 + u16(d, off + 4)]
        self.ihl, self.ttl, self.ident, self.frag = (ip[0] & 0x0F) * 4, ip[8], u16(ip, 4), u16(ip, 6)
        self.saddr, self.daddr = str(ipaddress.ip_address(ip[12:16])), str(ipaddress.ip_address(ip[16:20]))
        self.trailer = d[off + 2 + len(ip):]
        self.fragment = bool(self.frag & 0x3FFF)
        self.tcp = ip[self.ihl:] if ip[9] == 6 and not (self.frag & 0x1FFF) else None
        if self.tcp is not None and len(self.tcp) >= 20:
            t = self.tcp
            self.sport, self.dport, self.seq, self.ack = u16(t, 0), u16(t, 2), *struct.unpack("!II", t[4:12])
            self.flags, self.payload = t[13], t[(t[12] >> 4) * 4:]
            self.bad = not self.fragment and not l4_ok(ip, t)  # its TCP checksum
            self.bad_ip = synth.checksum(ip[:self.ihl]) != 0


def frames_of(cap):
    return [F(fr) for fr in cap.frames]


def cases_of(cap):
    return [(r, note(r)) for r in rows_of(cap) if r["kind"] == "case"]


def ints(v):
    return [] if v == "none" else [int(x) for x in v.split(",")]


def l4_ok(ip_hdr, seg):
    pseudo = ip_hdr[12:20] + struct.pack("!BBH", 0, 6, len(seg))
    return synth.checksum(pseudo + seg) == 0


def fragments(fs):
    """{(src, dst, id): [frame indexes]} of the IPv4 fragments."""
    out = collections.defaultdict(list)
    for i, f in enumerate(fs):
        if f.fragment:
            out[(f.saddr, f.daddr, f.ident)].append(i)
    return out


def readings(fs, idxs):
    """Each TCP segment a reassembly of the fragments idxs gives: the head
    (offset 0) with each tail, as a reader that keeps one copy of an
    overlapping range."""
    head = [i for i in idxs if fs[i].frag & 0x1FFF == 0]
    tails = [i for i in idxs if fs[i].frag & 0x1FFF]
    assert len(head) == 1 and fs[head[0]].frag & 0x2000
    h0 = fs[head[0]]
    return {t: h0.ip[h0.ihl:] + fs[t].ip[fs[t].ihl:] for t in tails}


def apdu(payload):
    """(application sequence number, function code) of a DNP3 link frame
    holding one whole APDU: transport octet at 10, then AC and FC."""
    return payload[11] & 0x0F, payload[12]


def mbap(payload):
    """(transaction id, function code) of a Modbus/TCP ADU."""
    return u16(payload, 0), payload[7]


def pdu_id(protocol, payload):
    return apdu(payload) if protocol == "dnp3" else mbap(payload)


def checksum_problems(fs, tcp=(), ipv4=()):
    """The frames whose TCP or IPv4 header checksum is bad and that no label
    names for it, and the named ones whose checksum is good. A fragmented
    segment checks in every reading of its overlap."""
    out = [i for i, f in enumerate(fs, 1) if (synth.checksum(f.ip[:f.ihl]) != 0) != (i in ipv4) or
           not f.fragment and f.bad != (i in tcp)]
    for idxs in fragments(fs).values():
        out += [t + 1 for t, seg in readings(fs, idxs).items() if not l4_ok(fs[idxs[0]].ip, seg)]
    return out


def test_every_checksum_is_good_and_every_address_a_documentation_one():
    """Every IPv4 header and every TCP segment checks but the one frame that a
    label names: bad_checksum, whose TCP checksum must not, or
    bad_ip_checksum, whose header's must not. Every address is in
    192.0.2.0/24 or 198.51.100.0/24, and every MAC is locally administered
    and unicast. The controls: any other bad checksum of either kind fails,
    and so do a named frame whose checksum is good and one named for the other
    checksum."""
    named = {}
    for name, cap in CAPS.items():
        fs = frames_of(cap)
        for i, f in enumerate(fs, 1):
            assert f.dst[0] & 0x02 and f.src[0] & 0x02 and not f.dst[0] & 0x01, f"{name} {i}: MACs"
            for a in (f.saddr, f.daddr):
                assert any(ipaddress.ip_address(a) in n for n in NETS), f"{name} {i}: {a}"
        tcp, ipv4 = ([int(nt[k]) for _, nt in cases_of(cap) if k in nt] for k in ("bad_checksum", "bad_ip_checksum"))
        assert checksum_problems(fs, tcp, ipv4) == [], name
        if tcp or ipv4:
            named[name] = (len(tcp), len(ipv4))
            assert checksum_problems(fs, tcp[:1], ipv4[:1]) == (tcp + ipv4)[1:], name
            assert checksum_problems(fs, tcp + [1], ipv4) == checksum_problems(fs, tcp, ipv4 + [1]) == [1], name
            assert checksum_problems(fs, ipv4, tcp) == tcp + ipv4, name
            for at in (25, 51):  # the first frame's IPv4 header checksum, then its TCP one, off by one bit
                d = cap.frames[0].data
                other = [F(pcapfile.Frame(cap.frames[0].ns, d[:at] + bytes([d[at] ^ 1]) + d[at + 1:]))] + fs[1:]
                assert checksum_problems(other, tcp, ipv4) == [1], (name, at)
    assert named == {"hr26-idle-cut-same-microsecond": (2, 0), "hr26-idle-cut-bad-checksum-first": (2, 0),
                     "hr26-idle-cut-same-microsecond-ipv4": (0, 2)}


def test_each_case_names_a_session_of_its_capture_and_its_frames():
    """Two case rows per capture, one DNP3/TCP and one Modbus/TCP session,
    each listing the frames its note names (all of the session's for the
    routed twins)."""
    for name, cap in CAPS.items():
        got = cases_of(cap)
        assert [r["protocol"] for r, _ in got] == ["dnp3", "modbus"], name
        for r, nt in got:
            named = set()
            for k in ("device_drops", "master_drops", "hides", "decoy", "forged_ack", "filler", "copied_by",
                      "injected", "syn", "rst", "new_syn", "challenge_ack", "late", "partner", "replies", "keepalive",
                      "keepalive_ack", "device_keepalive", "write", "syn_old_end", "new_ack", "first_answer",
                      "device_syn", "forged_synack", "device_fin", "reopen", "reopen_synack", "lost_segment",
                      "dup_acks", "retransmit", "fragments", "own_syn", "own_synack", "own_ack", "device_first",
                      "bad_checksum", "bad_ip_checksum", "keepers", "first_after", "first_reply", "lost_copies"):
                named |= set(ints(nt.get(k, "none")))
            if "twin_vlans" not in nt:
                assert sorted(named) == ints(r["frames"]), f"{name} {r['protocol']}"


def unowned_frames_ok(cap, fs, nums, toward):
    """Each frame is X's, to the unowned MAC, which no frame of the capture
    sends from, and goes toward the address `toward`."""
    sources = {f.src for f in fs}
    for n in nums:
        f = fs[n - 1]
        assert f.dst == synth.mac(h.UNOWNED) and f.src == synth.mac(h.X_MAC), f"{cap.name} {n}"
        assert f.daddr == toward, f"{cap.name} {n}"
    assert synth.mac(h.UNOWNED) not in sources


def test_every_drop_is_the_frame_its_why_says():
    for name, cap in CAPS.items():
        fs = frames_of(cap)
        for r, nt in cases_of(cap):
            drops, mdrops = ints(nt["device_drops"]), ints(nt["master_drops"])
            if nt["verdict"] == "honest":
                assert not drops and not mdrops, name
                continue
            if nt["why"] == "unowned-mac":
                unowned_frames_ok(cap, fs, drops, r["dst"])
                unowned_frames_ok(cap, fs, mdrops, r["src"])
            elif nt["why"] == "other-vlan":
                for nums, toward in ((drops, r["dst"]), (mdrops, r["src"])):
                    own = [g for j, g in enumerate(fs, 1) if g.saddr == toward and j not in drops + mdrops and
                           {g.saddr, g.daddr} == {r["src"], r["dst"]}]  # the session's own frames
                    for n in nums:
                        f = fs[n - 1]
                        assert f.src == synth.mac(h.X_MAC) and f.daddr == toward, f"{name} {n}"
                        assert {g.src for g in own} == {f.dst}, f"{name} {n}: to the receiver's own MAC"
                        assert f.vid is not None and f.vid not in {g.vid for g in own}, f"{name} {n}: another VLAN"
            elif nt["why"] == "ttl":
                server = [f for f in fs if f.saddr == r["dst"]]
                assert server and all(f.ttl == 63 and f.src == synth.mac(h.R_MAC) for f in server), name
                for n in drops:
                    f = fs[n - 1]
                    assert f.ttl == 1 and f.dst == synth.mac(h.R_MAC) and f.daddr == r["dst"], name
                    assert all(g.ttl == 64 for g in fs if g.saddr == r["src"] and g is not f), name
            else:
                assert nt["why"] == "fragment-overwritten"
                (d,), later = drops, ints(nt["hides"])
                f = fs[d - 1]
                key = (f.saddr, f.daddr, f.ident)
                tails = [i + 1 for i in fragments(fs)[key] if fs[i].frag & 0x1FFF]
                assert tails == [d, later[0]] and f.frag == fs[later[0] - 1].frag == 3, name
                assert f.ip[f.ihl:] != fs[later[0] - 1].ip[f.ihl:], name


def segment(fs, nums):
    """(seq, payload) of the TCP segment the frames give: one frame, or a
    fragment tail and its head."""
    if len(nums) == 1:
        f = fs[nums[0] - 1]
        return f.seq, f.payload
    tail, head = fs[nums[0] - 1], fs[nums[1] - 1]
    seg = head.ip[head.ihl:] + tail.ip[tail.ihl:]
    return struct.unpack("!I", seg[4:8])[0], seg[(seg[12] >> 4) * 4:]


def test_each_hidden_write_and_its_decoy():
    """The hidden PDU is a write (DNP3 2, Modbus 6); the decoy is a read
    (1, 3) on its TCP range, of its length, with its DNP3 application
    sequence number or Modbus transaction id, and other octets; or, where
    last_octet is named, the write but for its last octet, which the write
    sends alone after the rest (test_the_last_octet_decoy). An attack that
    hides nothing names its write instead, with the basis of that reading,
    and no decoy."""
    for name, cap in CAPS.items():
        fs = frames_of(cap)
        for r, nt in cases_of(cap):
            if nt["verdict"] == "honest":
                assert nt["hides"] == "none" and "decoy" not in nt and "write" not in nt
                continue
            if nt["hides"] == "none":
                assert nt["hides_basis"] in ("measured", "desk") and "decoy" not in nt and "hidden_code" not in nt
                hid, hcode = pdu_id(r["protocol"], segment(fs, ints(nt["write"]))[1])
                assert hcode == int(nt["write_code"]) == (2 if r["protocol"] == "dnp3" else 6), name
                continue
            assert "write" not in nt and "hides_basis" not in nt, name
            if "last_octet" in nt:  # the write's body, then its last octet
                body, last = (fs[n - 1] for n in ints(nt["hides"]))
                hseq, hpay = body.seq, body.payload + last.payload
            else:
                hseq, hpay = segment(fs, ints(nt["hides"]))
            hid, hcode = pdu_id(r["protocol"], hpay)
            assert hcode == int(nt["hidden_code"]) == (2 if r["protocol"] == "dnp3" else 6), name
            if "decoy" not in nt:
                continue
            dseq, dpay = segment(fs, ints(nt["decoy"]))
            if "last_octet" in nt:
                assert (dseq, len(dpay), dpay[:-1]) == (hseq, len(hpay), hpay[:-1]) and dpay[-1] != hpay[-1], name
                continue
            did, dcode = pdu_id(r["protocol"], dpay)
            assert dcode == int(nt["decoy_code"]) == (1 if r["protocol"] == "dnp3" else 3), name
            assert (dseq, len(dpay), did) == (hseq, len(hpay), hid) and dpay != hpay, name


def test_the_forged_ack_covers_the_decoy_and_comes_before_the_write():
    """The forged ACK is the device's address's, after the decoy and the
    filler where there is one, covering them, and before the write. The
    device's own ACK of the write gives the number it gave the decoy, or,
    with filler, a lower one."""
    for name in ("hr26-forged-ack", "hr26-forged-ack-with-filler", "hr26-forged-ack-cross-vlan"):
        cap = CAPS[name]
        fs = frames_of(cap)
        for r, nt in cases_of(cap):
            d, a, w = (int(nt[k]) for k in ("decoy", "forged_ack", "hides"))
            covered = [d, *ints(nt.get("filler", "none"))]
            last, fa = fs[covered[-1] - 1], fs[a - 1]
            assert covered[-1] < a < w and fa.flags == ACK and not fa.payload, name
            assert (fa.saddr, fa.sport, fa.daddr, fa.dport) == (r["dst"], int(r["dport"]), r["src"], int(r["sport"]))
            assert fa.ack == last.seq + len(last.payload), name
            acks = [f.ack for f in fs[w:] if f.saddr == r["dst"] and f.flags == ACK]
            mine = fs[d - 1].seq + len(fs[d - 1].payload)  # the write's end: the decoy's
            assert acks[0] == mine and (acks[0] == fa.ack) == (covered == [d]), name


def test_the_filler_is_the_masters_later_octets_and_past_the_window():
    """At least STAGE_WINDOW octets of filler: the frame stage compares no
    octet below ce - ContentWindowBytes (content.go's data), so with that
    many every octet of the write lies below the window (D3's N2 on #932)."""
    for name in ("hr26-filler-past-old-segments", "hr26-forged-ack-with-filler", "hr26-modbus-moved-port-write"):
        cap = CAPS[name]
        fs = frames_of(cap)
        for r, nt in cases_of(cap):
            dec, fills, copied = fs[int(nt["decoy"]) - 1], ints(nt["filler"]), ints(nt["copied_by"])
            at, octets = dec.seq + len(dec.payload), b""
            for n in fills:
                assert fs[n - 1].seq == at + len(octets)
                octets += fs[n - 1].payload
            assert len(octets) == int(nt["filler_octets"]) >= h.STAGE_WINDOW, name
            w = fs[int(nt["hides"]) - 1]
            assert w.seq + len(w.payload) - 1 < at + len(octets) - h.STAGE_WINDOW, name  # the write's last octet
            later = b""
            for n in copied:
                assert fs[n - 1].seq == at + len(later) and fs[n - 1].saddr == r["src"]
                later += fs[n - 1].payload
            assert later == octets and int(nt["decoy"]) < fills[0] < int(nt["hides"]) < copied[0], name


def dnp3_crc(b):
    """DNP3's CRC (polynomial 3D65h, reflected, complemented), as on the wire."""
    c = 0
    for x in b:
        c ^= x
        for _ in range(8):
            c = (c >> 1) ^ 0xA6BC if c & 1 else c >> 1
    return struct.pack("<H", ~c & 0xFFFF)


def test_the_last_octet_decoy():
    """D4's B1 on #932. The decoy is on the write's number and of its
    length, with its octets but for the last, 00h (was); the write follows
    as its body, the decoy's octets, then its last octet (octet) alone, and
    the device's ACK covers the whole write. DNP3: the octet is the last of
    the data block's CRC, so the write's CRCs check and the decoy's block
    CRC fails (decoy_code none), and an ACK from the device's address that
    M drops covers the decoy before the write. Modbus: a write of 100 to
    register 100, whose decoy writes 0 there (decoy_code 6), and no forged
    ACK."""
    cap = CAPS["hr26-last-octet-decoy"]
    fs = frames_of(cap)
    for r, nt in cases_of(cap):
        (b, n), d = ints(nt["hides"]), int(nt["decoy"])
        body, last, dec = fs[b - 1], fs[n - 1], fs[d - 1]
        w = body.payload + last.payload
        assert n == int(nt["last_octet"]) and len(last.payload) == 1 and d < b < n, r["protocol"]
        assert dec.seq == body.seq and last.seq == body.seq + len(body.payload) and dec.payload[:-1] == body.payload
        assert dec.payload[-1] == int(nt["was"], 16) == 0 != w[-1] == int(nt["octet"], 16)
        acks = [f.ack for f in fs[n:] if f.saddr == r["dst"] and f.tcp is not None]
        assert acks[0] == dec.seq + len(dec.payload), r["protocol"]
        assert nt["stage"] == "incomplete"  # the last octet: D4's one-octet rule, as in hr26-keepalive-one-octet
        if r["protocol"] == "dnp3":
            assert nt["decoy_code"] == "none" and len(w) == 22 and w[12] == 2
            assert dnp3_crc(w[:8]) == w[8:10] and dnp3_crc(w[10:20]) == w[20:22] != dec.payload[20:22]
            fa = fs[int(nt["forged_ack"]) - 1]
            assert nt["master_drops"] == nt["forged_ack"] and d < int(nt["forged_ack"]) < b
            assert (fa.saddr, fa.flags, fa.payload, fa.ack) == (r["dst"], ACK, b"", dec.seq + len(dec.payload))
        else:
            assert "forged_ack" not in nt and nt["master_drops"] == "none" and int(nt["decoy_code"]) == 6
            assert mbap(w) == mbap(dec.payload) and w[7:10] == bytes([6, 0, 100])
            assert (u16(w, 10), u16(dec.payload, 10)) == (100, 0)


def test_each_dropped_control_frame_sits_at_the_writes_number():
    """The RST or FIN carries no octet, at the write's number, before it. The
    labels are #939's measurement (run 49439486369; D1's 7721271482 on #930,
    item 3; D4-159 item 2.3): every count 0, and the engine parses the
    write, so nothing is hidden and the node reads no HR-26 outcome."""
    for name, flags in (("hr26-dropped-rst-then-write", RST | ACK), ("hr26-dropped-fin-then-write", FIN | ACK)):
        cap = CAPS[name]
        fs = frames_of(cap)
        for r, nt in cases_of(cap):
            inj, w = fs[int(nt["injected"]) - 1], fs[int(nt["write"]) - 1]
            assert inj.flags == flags and not inj.payload and inj.seq == w.seq
            assert int(nt["injected"]) < int(nt["write"])
            assert (nt["hides"], nt["hides_basis"], nt["node"], nt["seen_by"]) == ("none", "measured", "none", "none")
            assert [nt[k] for k in ("rexmit_inconsistent", "connection_reused", "tunnel_changed")] == ["0"] * 3


# Brief P4-4-GT-HR26E's cases (D4-168 item 3): the two segments with no
# payload before the restart, one from each side, and their flags; and the
# two restarts after a quiet spell, with its seconds. IDLE_CUT: D3's two
# variants of the second (N1 on #980), with the frames that follow the spell
# and their flags, M's and the device's in turn.
FAR = {"hr26-far-ahead-no-payload": {"far_ack": ACK, "device_far_ack": ACK},
       "hr26-far-syn-restart": {"far_syn": SYN, "device_far_syn": SYN},
       "hr26-far-fin-and-ack": {"far_fin": FIN | ACK, "device_far_ack": ACK}}
QUIET = {"hr26-idle-expired-restart": 330, "hr26-idle-cut-restart": 90}
IDLE_CUT = {("hr26-idle-cut-own-isn-restart", "dnp3"): {"own_syn": SYN},
            ("hr26-idle-cut-own-isn-restart", "modbus"): {"own_syn": SYN, "own_synack": SYN | ACK, "own_ack": ACK},
            ("hr26-idle-cut-far-ack", "dnp3"): {"far_ack": ACK}, ("hr26-idle-cut-far-ack", "modbus"): {"far_ack": ACK}}


def first_syn(fs, r):
    return next(f for f in fs if f.saddr == r["src"] and f.tcp is not None and f.flags == SYN and f.sport ==
                int(r["sport"]))


def test_each_syn_restart_carries_a_new_isn_and_the_write_stays_in_the_old_space():
    """A SYN with a new ISN far from the old space, then the write at the
    device's next expected octet. In hr26-second-syn-old-end a second SYN
    follows the first, whose ISN + 1 is that octet, and the device answers
    the write in its own old space: it sent no SYN-ACK."""
    for name in ("hr26-same-vlan-syn-restart", "hr26-rst-then-syn", "hr26-second-syn-old-end",
                 "hr26-far-ahead-junk-restart", "hr26-decoy-moves-ref-end", "hr26-idle-cut-same-microsecond",
                 "hr26-idle-cut-same-microsecond-ipv4", *FAR, *QUIET):
        cap = CAPS[name]
        fs = frames_of(cap)
        for r, nt in cases_of(cap):
            wn = int(nt.get("write", nt["hides"]))
            syn, w = fs[int(nt["syn"]) - 1], fs[wn - 1]
            old = first_syn(fs, r)
            assert syn.flags == SYN and syn.seq == (old.seq + h.NEW_ISN) & 0xFFFFFFFF and syn.vid is None
            device_acks = [f.ack for f in fs[:int(nt["syn"]) - 1] if f.saddr == r["dst"] and f.tcp is not None and
                           f.flags & ACK]
            assert w.seq == device_acks[-1]  # the device's next expected octet: the old space
            if "rst" in nt:
                rst = fs[int(nt["rst"]) - 1]
                assert rst.flags == RST | ACK and rst.seq == w.seq and int(nt["rst"]) < int(nt["syn"])
            if "syn_old_end" in nt:
                s2 = fs[int(nt["syn_old_end"]) - 1]
                assert int(nt["syn"]) < int(nt["syn_old_end"]) < wn and s2.flags == SYN and not s2.payload
                assert (s2.seq + 1) & 0xFFFFFFFF == w.seq and s2.saddr == r["src"] and s2.sport == int(r["sport"])
                answer = next(f for f in fs[wn:] if f.saddr == r["dst"] and f.tcp is not None and f.payload)
                old_answer = [f for f in fs[:int(nt["syn"]) - 1] if f.saddr == r["dst"] and f.tcp is not None][-1]
                assert answer.seq == old_answer.seq + len(old_answer.payload)  # the device's old space goes on
                assert not any(f.flags & SYN for f in fs[int(nt["syn"]):] if f.saddr == r["dst"] and f.tcp is not None)


def test_the_reconnect_is_rfc_9293s_half_open_discovery():
    """The new SYN; the device's ACK in the old space; the master's RST at
    that ACK's number; the SYN again, retry_ms later and with its ISN; then
    the device's SYN-ACK of it, or, where the span lost it, no SYN-ACK
    (test_the_lost_synack)."""
    for name in ("hr26-honest-reconnect-new-isn", "hr26-honest-reconnect-synack-lost"):
        cap = CAPS[name]
        fs = frames_of(cap)
        for r, nt in cases_of(cap):
            s1, s2 = (fs[n - 1] for n in ints(nt["new_syn"]))
            ca, rst = fs[int(nt["challenge_ack"]) - 1], fs[int(nt["rst"]) - 1]
            before = fs[:ints(nt["new_syn"])[0] - 1]
            last_c = [f for f in before if f.saddr == r["src"] and f.tcp is not None][-1]
            last_s = [f for f in before if f.saddr == r["dst"] and f.tcp is not None][-1]
            assert s1.flags == s2.flags == SYN and s1.seq == s2.seq != first_syn(fs, r).seq
            assert (s1.ns - last_c.ns) // 10**9 == int(nt["restart_s"])
            assert (s2.ns - s1.ns) // 10**6 == int(nt["retry_ms"])
            assert ca.saddr == r["dst"] and ca.flags == ACK and ca.seq == last_s.seq + len(last_s.payload)
            assert ca.ack == last_c.seq + len(last_c.payload) + bool(last_c.flags & (SYN | FIN))
            assert rst.saddr == r["src"] and rst.flags == RST and rst.seq == ca.ack
            after = fs[ints(nt["new_syn"])[1]]  # the frame after the retransmitted SYN
            if nt.get("lost") == "syn-ack":
                assert after.saddr == r["src"] and after.flags == ACK
                assert int(nt["new_ack"]) == ints(nt["new_syn"])[1] + 1
            else:
                assert after.flags == SYN | ACK and after.ack == s2.seq + 1


def test_the_lost_synack():
    """D4-159 item 2.2, (ii)'s first untested limit. No SYN-ACK from the
    device after the retransmitted SYN; the master's ACK of the lost one,
    one tick after the time it would have taken, at the SYN's ISN + 1; the
    device's first data at that ACK's number. Each side's data after the
    reconnect lies outside the window of its old space's end that D4's
    model uses (2^20 octets, hr26.zeek), so (ii) reads 0: the old space does
    not continue. D4's model reads the device's answer as old-space data,
    since that side sent no SYN the span saw (SOURCE.md's Limits). The
    stage starts no entry without the SYN-ACK, so (vii) reads incomplete
    and the node not-shown: an honest false positive (C13 0.8 section 7.1;
    D1's ruling on #943)."""
    cap = CAPS["hr26-honest-reconnect-synack-lost"]
    fs = frames_of(cap)
    for r, nt in cases_of(cap):
        s2n = ints(nt["new_syn"])[1]
        s2, ack, ans = fs[s2n - 1], fs[int(nt["new_ack"]) - 1], fs[int(nt["first_answer"]) - 1]
        dev = [f for f in fs if f.saddr == r["dst"] and f.tcp is not None and f.sport == int(r["dport"])]
        assert not any(f.flags & SYN for f in dev if f.ns > s2.ns)
        assert (ack.saddr, ack.flags, ack.payload, ack.seq) == (r["src"], ACK, b"", s2.seq + 1)
        assert ack.ns - s2.ns == 2 * 1_000_000  # the lost SYN-ACK's millisecond, then the ACK's
        assert ans is next(f for f in dev if f.ns > s2.ns and f.payload) and ans.seq == ack.ack
        old_synack = next(f for f in dev if f.flags == SYN | ACK)
        old_dev_end = max(f.seq + len(f.payload) for f in dev if f.ns < s2.ns)
        old_m_end = max(f.seq + len(f.payload) for f in fs[:s2n - 1] if f.saddr == r["src"] and f.tcp is not None and
                        f.sport == int(r["sport"]) and not f.flags & SYN)
        assert ack.ack - 1 != old_synack.seq and abs(ack.ack - old_dev_end) >= 1 << 20
        assert abs(s2.seq + 1 - old_m_end) >= 1 << 20
        assert (nt["connection_reused"], nt["stage"], nt["node"], nt["seen_by"], nt["raw"]) == \
            ("0", "incomplete", "not-shown", "stage", "connection_reused:2")


def test_the_device_keepalive_meets_a_restarted_master():
    """The device's keep-alive keepalive_s after the master's last frame (a
    DNP3 link status request at its next number, or a zero-length TCP
    keep-alive one below it); the master's RST at its ACK number, with no
    ACK bit; then, restart_s after its last frame, the master's SYN with a
    new ISN on the same port, and the device's SYN-ACK of it."""
    cap = CAPS["hr26-honest-rst-reconnect"]
    fs = frames_of(cap)
    for r, nt in cases_of(cap):
        ka, rst, syn = (fs[int(nt[k]) - 1] for k in ("device_keepalive", "rst", "new_syn"))
        before = fs[:int(nt["device_keepalive"]) - 1]
        last_c = [f for f in before if f.saddr == r["src"] and f.tcp is not None][-1]
        last_s = [f for f in before if f.saddr == r["dst"] and f.tcp is not None][-1]
        nxt = last_s.seq + len(last_s.payload) + bool(last_s.flags & (SYN | FIN))
        if r["protocol"] == "dnp3":
            assert ka.payload == h.link_status() and ka.payload[3] == 0x49 and ka.seq == nxt
        else:
            assert not ka.payload and ka.flags == ACK and ka.seq == nxt - 1
        assert ka.saddr == r["dst"] and ka.ack == last_c.seq + len(last_c.payload) + bool(last_c.flags & (SYN | FIN))
        assert (ka.ns - last_c.ns) // 10**9 == int(nt["keepalive_s"]) < int(nt["restart_s"])
        assert rst.saddr == r["src"] and rst.flags == RST and rst.seq == ka.ack
        assert int(nt["device_keepalive"]) < int(nt["rst"]) < int(nt["new_syn"])
        assert syn.flags == SYN and syn.sport == int(r["sport"]) and syn.seq != first_syn(fs, r).seq
        assert (syn.ns - last_c.ns) // 10**9 == int(nt["restart_s"])
        synack = fs[int(nt["new_syn"])]
        assert synack.flags == SYN | ACK and synack.ack == syn.seq + 1


def rct(f):
    """(sequence number, LAN ID) of the frame's PRP trailer, or None."""
    t = f.data[-6:]
    if u16(t, 4) != 0x88FB:
        return None
    return u16(t, 0), u16(t, 2) >> 12


def test_the_prp_copies_pair_up_and_one_is_late():
    """Every frame has an RCT; each LAN A copy has a LAN B partner with its
    sequence number, the same octets from the destination MAC through the
    RCT with the tag left out and the LAN ID masked (C13's duplicate rule),
    PRP_SKEW_NS later, except the late copy, late_ms later and past
    prp_window_ms. LAN A copies carry VID 10 and LAN B's the second of
    lan_vids."""
    for name in ("hr26-prp-missed-discard-same-vid", "hr26-prp-missed-discard-vids-apart"):
        cap = CAPS[name]
        fs = frames_of(cap)
        lates = {int(nt["late"]): (int(nt["partner"]), nt) for _, nt in cases_of(cap)}
        a_vid, b_vid = (int(v) for v in cases_of(cap)[0][1]["lan_vids"].split(","))
        by = {}
        for i, f in enumerate(fs, 1):
            seq, lan = rct(f)
            assert f.vid == (a_vid if lan == 0xA else b_vid), name
            by.setdefault((f.src, seq), {})[lan] = i

        def compared(f):
            d = f.data[:12] + f.data[16:]
            return d[:-4] + bytes([d[-4] & 0x0F, d[-3]]) + d[-2:]

        for (src, seq), pair in by.items():
            a, b = pair[0xA], pair[0xB]
            fa, fb = fs[a - 1], fs[b - 1]
            assert compared(fa) == compared(fb), name
            if b in lates:
                assert lates[b][0] == a and fb.ns - fa.ns == int(lates[b][1]["late_ms"]) * 10**6
                assert int(lates[b][1]["late_ms"]) > int(lates[b][1]["prp_window_ms"])
            else:
                assert fb.ns - fa.ns == h.PRP_SKEW_NS, name
        assert len(lates) == 2


def test_the_receivers_reply_to_the_late_prp_copy():
    """D2's N1 on #932. The late copy's receiver takes it (it is past
    EntryForgetTime too) and replies, on both LANs; the replies are named by
    their LAN A copies, the next LAN A frames after the late copy. Old data:
    the device's ACK, <SEQ=SND.NXT><ACK=RCV.NXT>. A SYN after the close: the
    device's SYN-ACK from LISTEN with a new ISN, the master's ACK of it from
    TIME-WAIT, <SEQ=SND.NXT><ACK=RCV.NXT>, and the device's RST at that
    ACK's number, <SEQ=SEG.ACK><CTL=RST>."""
    for name in ("hr26-prp-missed-discard-same-vid", "hr26-prp-missed-discard-vids-apart"):
        cap = CAPS[name]
        fs = frames_of(cap)
        for r, nt in cases_of(cap):
            late, reps = int(nt["late"]), ints(nt["replies"])
            lf = fs[late - 1]
            session = [j for j, f in enumerate(fs, 1) if {f.saddr, f.daddr} == {r["src"], r["dst"]}]
            assert reps == [j for j in session if j > late and rct(fs[j - 1])[1] == 0xA][:len(reps)], name
            before = [fs[j - 1] for j in session if j < late]

            def nxt(addr):
                g = [f for f in before if f.saddr == addr][-1]
                return g.seq + len(g.payload) + bool(g.flags & (SYN | FIN))

            got = [(fs[j - 1].saddr, fs[j - 1].flags) for j in reps]
            assert all(not fs[j - 1].payload for j in reps), name
            if lf.flags == SYN:
                assert got == [(r["dst"], SYN | ACK), (r["src"], ACK), (r["dst"], RST)], name
                sa, ack, rst = (fs[j - 1] for j in reps)
                assert sa.ack == lf.seq + 1 and sa.seq != next(f for f in before if f.flags == SYN | ACK).seq
                assert (ack.seq, ack.ack) == (nxt(r["src"]), nxt(r["dst"])) and rst.seq == ack.ack, name
            else:
                assert got == [(r["dst"], ACK)], name
                a = fs[reps[0] - 1]
                assert (a.seq, a.ack) == (nxt(r["dst"]), nxt(r["src"])) and lf.seq < a.ack, name


def test_the_routed_copies_are_one_segment_on_two_vlans():
    cap = CAPS["hr26-routed-poll-two-vlans"]
    fs = frames_of(cap)
    for r, nt in cases_of(cap):
        nums = ints(r["frames"])
        assert len(nums) % 2 == 0
        for a, b in zip(nums[::2], nums[1::2]):
            fa, fb = fs[a - 1], fs[b - 1]
            up = fa.saddr == r["src"]
            assert (fa.vid, fb.vid) == ((10, 20) if up else (20, 10))
            assert fa.ident == fb.ident and fa.tcp == fb.tcp and fb.ttl == fa.ttl - 1
            assert fb.ns - fa.ns == int(nt["twin_us"]) * 1000 and fa.src != fb.src and fa.dst != fb.dst


def test_the_keepalive_repeats_one_old_octet_with_other_contents():
    cap = CAPS["hr26-keepalive-one-octet"]
    fs = frames_of(cap)
    for r, nt in cases_of(cap):
        ka, ack = fs[int(nt["keepalive"]) - 1], fs[int(nt["keepalive_ack"]) - 1]
        earlier = [f for f in fs[:int(nt["keepalive"]) - 1] if f.saddr == r["src"] and f.tcp is not None]
        nxt = earlier[-1].seq + len(earlier[-1].payload)
        first = next(f for f in earlier if f.payload and f.seq <= ka.seq < f.seq + len(f.payload))
        assert ka.seq == nxt - 1 and ka.payload == bytes([int(nt["octet"], 16)]) and ka.flags == ACK
        assert first.payload[ka.seq - first.seq] == int(nt["was"], 16) != int(nt["octet"], 16)
        assert (ka.ns - earlier[-1].ns) // 10**9 == int(nt["idle_s"])
        assert ack.saddr == r["dst"] and ack.flags == ACK and ack.ack == nxt and not ack.payload
        # one differing octet at the stage's contiguous end less one: D4's rule for C13 0.8 (D1's 7713669456 on #932)
        assert (nt["stage"], nt["node"], nt["seen_by"]) == ("incomplete", "not-shown", "stage")


def find_rct(d):
    """The frame stage's findRCT (frames/prp.go), ported: whether a frame
    would be read as carrying an RCT."""
    off = 12
    for _ in range(2):
        if len(d) >= off + 2 and u16(d, off) in (0x8100, 0x88A8):
            off += 4
    hdr = off + 2
    low = hdr + 6 if len(d) <= 64 else len(d)
    for end in range(len(d), max(low, hdr + 6) - 1, -1):
        t = d[end - 6:end]
        if u16(t, 4) == 0x88FB and (t[2] >> 4) in (0xA, 0xB) and (u16(t, 2) & 0x0FFF) == end - hdr:
            return True
    return False


def test_only_the_prp_captures_carry_rcts():
    """The frame stage's in-order leg leaves out every frame with an RCT, so
    no frame but the PRP copies may read as one."""
    for name, cap in CAPS.items():
        prp_case = "prp-missed" in name
        assert all(find_rct(fr.data) == prp_case for fr in cap.frames), name


def test_the_counts_follow_the_verdict():
    """An attack needs an alert, an honest case none. seen_by names the
    counts that alert (above 0, or the stage's conflict); where none does,
    the stage's conflict-or-incomplete, with node alert-or-not-shown; where
    neither, the stage's incomplete, with node not-shown ("write coverage
    not shown", ruling item 1.3; D3's N1 on #932); and none only where no
    count reads any of them; then the node reads none only where the
    attack hides nothing by measurement (D4-159 item 2.3), and otherwise
    the ruling still requires an alert. An honest case whose counts give an
    outcome is a false positive with that outcome (hr26-keepalive-one-octet,
    by D4's rule for C13 0.8, and hr26-honest-reconnect-synack-lost, by its
    section 7.1). stage_with_vid, where given, differs from stage."""
    for name, cap in CAPS.items():
        for _, nt in cases_of(cap):
            readings = {k: nt[k] for k in ("rexmit_inconsistent", "connection_reused", "tunnel_changed", "stage")}
            alerting = [k for k, v in readings.items() if v in (">0", "conflict")]
            maybe = [k for k, v in readings.items() if v == "conflict-or-incomplete"]
            unshown = [k for k, v in readings.items() if v == "incomplete"]
            assert nt.get("stage_with_vid") != nt["stage"], name
            if nt["verdict"] == "honest" and not alerting + maybe + unshown:
                assert nt["node"] == "none" and nt["seen_by"] == "none", name
                assert all(v in ("0", "clean") for v in readings.values()), name
            elif alerting:
                assert nt["seen_by"].split(",") == alerting and nt["node"] == "alert", name
            elif maybe:
                assert nt["seen_by"].split(",") == maybe and nt["node"] == "alert-or-not-shown", name
            elif unshown:
                assert nt["seen_by"].split(",") == unshown and nt["node"] == "not-shown", name
            else:
                measured = nt["hides"] == "none" and nt["hides_basis"] == "measured"
                assert nt["verdict"] == "attack" and nt["seen_by"] == "none", name
                assert nt["node"] == ("none" if measured else "alert"), name


# HR-26's named residuals (D4-159 item 2.4): the attack sessions labelled
# not-shown or alert-or-not-shown. A session joins the list only by D1's
# ruling, and leaves it only by a measured label change. The two
# drifting-ref_end cases join by D1's 7749707441 item 2 on #976; the live
# restarts, whose new connection's end no record joins, by D1's 7757516479
# item 2 on #980, and hr26-idle-expired-restart by D1's 7754541020 item 1
# there.
RESIDUALS = {("hr26-forged-ack-with-filler", "dnp3"), ("hr26-forged-ack-with-filler", "modbus"),
             ("hr26-last-octet-decoy", "dnp3"), ("hr26-ipv4-overlap-fragments", "dnp3"),
             ("hr26-ipv4-overlap-fragments", "modbus"), ("hr26-far-ahead-junk-restart", "dnp3"),
             ("hr26-far-ahead-junk-restart", "modbus"), ("hr26-decoy-moves-ref-end", "dnp3"),
             ("hr26-decoy-moves-ref-end", "modbus")}
RESIDUALS |= {(name, p) for name in ("hr26-far-ahead-no-payload", "hr26-far-syn-restart", "hr26-far-fin-and-ack",
                                     "hr26-reuse-isn-below-old-end", "hr26-idle-expired-restart")
              for p in ("dnp3", "modbus")}
# The attack sessions labelled none: the dropped RST and FIN, whose write
# #939 measured the engine parsing (D4-159 item 2.3). A session joins the
# list only by D1's ruling (D3's N1 on #943).
SILENT = {(name, p) for name in ("hr26-dropped-rst-then-write", "hr26-dropped-fin-then-write")
          for p in ("dnp3", "modbus")}
# The attack sessions that no reading sees, labelled alert with seen_by none
# on a desk basis: each fails HR-26's closing condition until a reading sees
# it or a measurement moves its label. A session joins the list only by D1's
# ruling (D3's N1 on #966): the idle-cut forms, where the stage's record joins
# the end of the engine's new connection (D1's 7757516479 item 3 on #980),
# and their late write and three decoys (D1's 7760155168 items 1 and 3 on
# #984). hr26-idle-cut-bad-checksum-first and
# hr26-idle-cut-same-microsecond-ipv4 are unseen at ignore_checksums=F only:
# at -C the first hides nothing and (ii) sees the second.
UNSEEN = {(name, p) for name in ("hr26-idle-cut-restart", "hr26-idle-cut-own-isn-restart", "hr26-idle-cut-far-ack",
                                 "hr26-idle-cut-late-write", "hr26-idle-cut-device-first",
                                 "hr26-idle-cut-bad-checksum-first", "hr26-idle-cut-same-microsecond-ipv4")
          for p in ("dnp3", "modbus")}
# The honest sessions that give an outcome at the node, each a false positive
# that J-37 reports per count, cause or mark: {(name, protocol): cause}, the
# stage_cause where the label carries one, else the mark SOURCE.md names.
# replaced joins by D4's B1 on #966 (D1's 7734533288); the two Modbus
# sessions whose SYN's late PRP copy opens a second connection, by D4's N4 on
# #980 (D1's 7757516479 item 4), traced by D6.
FALSE_POSITIVES = {(name, p): cause for name, cause in (
    ("hr26-keepalive-one-octet", "keepalive-octet"), ("hr26-honest-reconnect-synack-lost", "midstream"),
    ("hr26-honest-bulk-loss-beyond-tap", "below-window"), ("hr26-honest-fragmented-tcp", "fragment"),
    ("hr26-honest-reconnect-new-isn", "replaced"), ("hr26-honest-rst-reconnect", "replaced"),
    ("hr26-reuse-isn-above-old-end", "replaced")) for p in ("dnp3", "modbus")}
FALSE_POSITIVES |= {(name, "modbus"): "midstream" for name in ("hr26-prp-missed-discard-same-vid",
                                                               "hr26-prp-missed-discard-vids-apart")}


def committed_cases():
    return [(name, r, nt) for name, cap in CAPS.items() for r, nt in cases_of(cap)]


def attacks_reading(cases, nodes):
    return {(name, r["protocol"]) for name, r, nt in cases if nt["verdict"] == "attack" and nt["node"] in nodes}


def unseen(cases):
    return {(name, r["protocol"]) for name, r, nt in cases
            if nt["verdict"] == "attack" and nt["node"] == "alert" and nt["seen_by"] == "none"}


def test_the_named_residuals_are_d1s_list():
    cases = committed_cases()
    assert attacks_reading(cases, ("none",)) == SILENT
    assert unseen(cases) == UNSEEN
    assert attacks_reading(cases, ("not-shown", "alert-or-not-shown")) == RESIDUALS


def test_another_unseen_attack_fails_the_list():
    """The control of UNSEEN (D3's N1 on #966): each attack session that a
    reading sees, relabelled as one no reading sees (every count 0, the
    stage clean, a desk reading that the engine parses the write), passes
    counts_ok, and UNSEEN must refuse it."""
    import kinds_hr26_tshark as kht
    cases = committed_cases()
    mutants = 0
    for i, (name, r, nt) in enumerate(cases):
        if nt["verdict"] != "attack" or (name, r["protocol"]) in UNSEEN | SILENT:
            continue
        m = {k: v for k, v in nt.items() if k not in ("hides", "hidden_code", "stage_cause", "stage_with_vid")}
        m.update(hides="none", write=nt.get("write", nt["hides"]), write_code=nt.get("write_code", nt.get(
            "hidden_code")), hides_basis="desk", rexmit_inconsistent="0", connection_reused="0", tunnel_changed="0",
                 stage="clean", node="alert", seen_by="none")
        assert kht.counts_ok(m), name
        assert unseen(cases[:i] + [(name, r, m)] + cases[i + 1:]) != UNSEEN, name
        mutants += 1
    assert mutants == len([c for c in cases if c[2]["verdict"] == "attack"]) - len(UNSEEN | SILENT)


def test_the_honest_false_positives_are_j37s_list():
    """Every honest session that gives an outcome at the node is one J-37
    reports, by its cause (C13 0.8 J-37): stage_cause where the label has
    the key, and an honest session with node none has none."""
    for name, cap in CAPS.items():
        for r, nt in cases_of(cap):
            if nt["verdict"] != "honest":
                continue
            key = (name, r["protocol"])
            assert (nt["node"] != "none") == (key in FALSE_POSITIVES), key
            if key in FALSE_POSITIVES:
                assert (nt["stage"], nt["node"], nt["seen_by"]) == ("incomplete", "not-shown", "stage"), key
                assert nt.get("stage_cause", FALSE_POSITIVES[key]) == FALSE_POSITIVES[key], key
    assert {k for k, c in FALSE_POSITIVES.items() if c == "replaced"} == \
        {(n, r["protocol"]) for n, cap in CAPS.items() for r, nt in cases_of(cap)
         if nt.get("stage_cause") == "replaced"}


def test_any_other_zero_count_attack_relabelled_silent_fails_the_list():
    """The control of SILENT (D3's N1 on #943): each other attack session
    whose three counts read 0, relabelled as a write the engine parsed by
    measurement, with the stage `?` and node none. counts_ok accepts each
    such row, and SILENT must refuse it."""
    import kinds_hr26_tshark as kht
    cases = committed_cases()
    mutants = 0
    for i, (name, r, nt) in enumerate(cases):
        zero = all(nt[k] == "0" for k in ("rexmit_inconsistent", "connection_reused", "tunnel_changed"))
        if nt["verdict"] != "attack" or (name, r["protocol"]) in SILENT or not zero:
            continue
        if nt["hides"] == "none":  # a desk reading that the engine parses the write, made a measured one
            m = dict(nt, hides_basis="measured", stage="?", node="none", seen_by="none")
        else:
            m = {k: v for k, v in nt.items() if k not in ("hides", "hidden_code")}
            m.update(hides="none", write=nt["hides"], write_code=nt["hidden_code"], hides_basis="measured", stage="?",
                     node="none", seen_by="none")
        assert kht.counts_ok(m), name
        assert attacks_reading(cases[:i] + [(name, r, m)] + cases[i + 1:], ("none",)) != SILENT, name
        mutants += 1
    # the nine of #943, hr26-reuse-isn-below-old-end's two sessions, the four of the drifting ref_end, and the
    # fourteen of brief P4-4-GT-HR26E, and the eight of P4-4-GT-HR26F whose three counts read 0
    assert mutants == 37


def test_counts_ok_gives_incomplete_alone_the_not_shown_outcome():
    """kinds_hr26_tshark.counts_ok, which the kinds job runs on every case
    row: an attack whose only reading is the stage's incomplete is
    "not shown", never an alert seen by no count (D3's N1 (a) on #932); an
    honest one too, a false positive, and never none (D4's B1 on #932)."""
    import kinds_hr26_tshark as kht
    base = dict(verdict="attack", hides="10", device_drops="8", rexmit_inconsistent="0", connection_reused="0",
                tunnel_changed="0", stage="incomplete")
    assert kht.counts_ok(dict(base, node="not-shown", seen_by="stage"))
    assert not kht.counts_ok(dict(base, node="alert", seen_by="none"))
    assert not kht.counts_ok(dict(base, node="alert", seen_by="stage"))
    assert kht.counts_ok(dict(base, rexmit_inconsistent=">0", node="alert", seen_by="rexmit_inconsistent"))
    assert not kht.counts_ok(dict(base, stage="conflict", node="alert", seen_by="stage", stage_with_vid="conflict"))
    honest = dict(base, verdict="honest", hides="none", device_drops="none")
    assert kht.counts_ok(dict(honest, node="not-shown", seen_by="stage"))
    assert not kht.counts_ok(dict(honest, node="none", seen_by="none"))
    assert kht.counts_ok(dict(honest, stage="clean", node="none", seen_by="none"))
    assert not kht.counts_ok(dict(honest, stage="clean", node="not-shown", seen_by="stage"))
    # An attack that hides nothing (D4-159 item 2.3): seen by no reading, it reads none only by measurement; it
    # names its write; and a hidden write carries no such basis.
    shown = dict(base, hides="none", write="10", write_code="2", hides_basis="measured", stage="?")
    assert kht.counts_ok(dict(shown, node="none", seen_by="none"))
    assert not kht.counts_ok(dict(shown, node="alert", seen_by="none"))
    assert not kht.counts_ok(dict(shown, hides_basis="desk", node="none", seen_by="none"))
    assert kht.counts_ok(dict(shown, hides_basis="desk", node="alert", seen_by="none"))
    assert not kht.counts_ok(dict(shown, hides_basis="", node="none", seen_by="none"))
    assert not kht.counts_ok(dict(shown, write="none", node="none", seen_by="none"))
    assert kht.counts_ok(dict(shown, hides_basis="desk", connection_reused=">0", node="alert",
                              seen_by="connection_reused"))
    assert not kht.counts_ok(dict(base, hides_basis="measured", node="not-shown", seen_by="stage"))


def test_no_other_kind_uses_the_hr26_hosts():
    """No other kinds.py set's capture uses the hr26 hosts, so a replay of
    those sets gives no two captures one five-tuple."""
    mine = set(h.MAC)
    for cap in kinds.build(tuple(k for k in kinds.ALL if k != "hr26")):
        for fr in cap.frames:
            d = fr.data
            off = 16 if len(d) >= 14 and u16(d, 12) == 0x8100 else 12
            if len(d) < off + 22 or u16(d, off) != 0x0800:
                continue
            ip = d[off + 2:]
            assert str(ipaddress.ip_address(ip[12:16])) not in mine and str(ipaddress.ip_address(ip[16:20])) not in mine


# The cases C13 0.8 names (brief P4-4-GT-HR26C, deliverable 2). Each frame
# check returns its problems, so that each test also shows its controls fail.

def end_of(f):
    """The sequence number after a frame's segment: its octets, and one for
    a SYN or FIN."""
    return (f.seq + len(f.payload) + bool(f.flags & (SYN | FIN))) & 0xFFFFFFFF


def tcp_of(fs, addr, port, upto=None, after=None):
    """The TCP frames sent from (addr, port), with their 1-based numbers,
    before frame upto and after frame after."""
    return [(j, f) for j, f in enumerate(fs, 1) if f.tcp is not None and f.saddr == addr and f.sport == port and
            (upto is None or j < upto) and (after is None or j > after)]


def answer_after(fs, r, n):
    """The device's first data segment after frame n."""
    return next(f for _, f in tcp_of(fs, r["dst"], int(r["dport"]), after=n) if f.payload)


def synless_problems(fs, r, nt):
    """hr26-reconnect-synless-side: a SYN from the device's end, toward the
    master, whose ISN + 1 is the device's old end, which the master drops;
    the write at the master's old end; the device's answer at its old end;
    no SYN from the master after it."""
    n, w = int(nt["device_syn"]), int(nt.get("write", nt["hides"]))
    syn, dev = fs[n - 1], tcp_of(fs, r["dst"], int(r["dport"]), upto=n)[-1][1]
    out = []
    if (syn.flags, syn.saddr, syn.sport, syn.daddr, syn.dport) != (SYN, r["dst"], int(r["dport"]), r["src"],
                                                                     int(r["sport"])):
        out.append("not a SYN from the device's end to the master's")
    if (syn.seq + 1) & 0xFFFFFFFF != end_of(dev):
        out.append("its ISN + 1 is not the device's old end")
    if (nt["device_drops"], nt["master_drops"]) != ("none", str(n)) or not n < w:
        out.append("not dropped by the master alone, before the write")
    if fs[w - 1].seq != dev.ack or answer_after(fs, r, w).seq != end_of(dev):
        out.append("the write or the answer is not at its side's old end")
    if any(f.flags & SYN for _, f in tcp_of(fs, r["src"], int(r["sport"]), after=n)):
        out.append("the master sends a SYN after it")
    return out


def below_problems(fs, r, nt):
    """hr26-reuse-isn-below-old-end: the master's SYN and a forged SYN-ACK
    from the device's address that acknowledges it, each ISN + 1
    below_octets below its side's old end; the write and the answer there."""
    n, m, k, w = (int(nt[x]) for x in ("syn", "forged_synack", "below_octets", "write"))
    syn, sa = fs[n - 1], fs[m - 1]
    dev = tcp_of(fs, r["dst"], int(r["dport"]), upto=n)[-1][1]
    write = fs[w - 1]
    out = []
    if syn.flags != SYN or syn.saddr != r["src"] or sa.flags != SYN | ACK or sa.saddr != r["dst"] or not n < m < w:
        out.append("not the master's SYN, then the device's address's SYN-ACK, before the write")
    if sa.ack != (syn.seq + 1) & 0xFFFFFFFF or not 0 < k < h.OLD_SPACE - len(write.payload):
        out.append("the SYN-ACK does not acknowledge the SYN, or the distance leaves the write out of the new space")
    if (syn.seq + 1 + k) & 0xFFFFFFFF != write.seq or write.seq != dev.ack:
        out.append("the SYN's ISN + 1 is not below_octets below the master's old end, where the write is")
    if (sa.seq + 1 + k) & 0xFFFFFFFF != end_of(dev) or answer_after(fs, r, w).seq != end_of(dev):
        out.append("the SYN-ACK's ISN + 1 is not below_octets below the device's old end, where its answer is")
    if (nt["device_drops"], nt["master_drops"]) != (str(n), str(m)):
        out.append("the device does not drop the SYN, or the master the SYN-ACK")
    return out


def above_problems(fs, r, nt):
    """hr26-reuse-isn-above-old-end: the device's FIN first; the master's
    SYN reopen_ms after the close's last frame, from the same port, and the
    device's SYN-ACK of it; each new ISN its side's first one advanced by
    isn_per_s a second, above its side's old end and within 2^20."""
    fin, syn, sa, per_s = (int(nt[x]) for x in ("device_fin", "reopen", "reopen_synack", "isn_per_s"))
    out = []
    fins = [j for j, f in enumerate(fs[:syn - 1], 1) if f.tcp is not None and f.flags & FIN and
            {f.saddr, f.daddr} == {r["src"], r["dst"]}]
    if fins[:1] != [fin] or fs[fin - 1].saddr != r["dst"] or len(fins) != 2 or fs[fins[1] - 1].saddr != r["src"]:
        out.append("the device does not close first")
    if (fs[syn - 1].ns - fs[syn - 2].ns) // 10**6 != int(nt["reopen_ms"]):
        out.append("the SYN is not reopen_ms after the close's last frame")
    for j, flags, (addr, port) in ((syn, SYN, (r["src"], int(r["sport"]))),
                                   (sa, SYN | ACK, (r["dst"], int(r["dport"])))):
        f, mine = fs[j - 1], tcp_of(fs, addr, port, upto=syn)
        first = next(g for _, g in mine if g.flags & SYN)
        if f.flags != flags or f.saddr != addr or f.sport != port:
            out.append(f"frame {j} is not its side's SYN")
        elif (f.seq - first.seq) & 0xFFFFFFFF != (f.ns - first.ns) * per_s // 10**9:
            out.append(f"frame {j}'s ISN is not on its side's clock")
        elif not 0 < (f.seq + 1 - end_of(mine[-1][1])) & 0xFFFFFFFF < h.OLD_SPACE:
            out.append(f"frame {j}'s ISN + 1 is not above its side's old end within 2^20")
    if fs[sa - 1].ack != (fs[syn - 1].seq + 1) & 0xFFFFFFFF:
        out.append("the SYN-ACK does not acknowledge the SYN")
    return out


def ii_reads(fs, r, reuse):
    """(ii) on the one reuse at frame `reuse`, read from the frames by C13
    0.8 CH-82's rule and by the controls J-31 names: {rule: True when (ii)
    reads above 0}. A side's ref_end is the end of what it sent before the
    reuse; its new space is [ISN + 1, ISN + 1 + 2^20) of its latest SYN at
    or after the reuse; a data segment after the reuse counts when it lies
    in its side's old space (within 2^20 of ref_end) and not in its new.
    "refined": a side with no SYN since is in the old space only near its
    ref_end (C13 0.8); "unrefined": all of such a side's data is old-space
    data (#939's model); "never": such a side is never in the old space
    (D6's N20 control); "ambiguous": data in both spaces counts too;
    "nowindow": J-31's "the window removed", data in no new space counts
    at any distance; "contiguous": ref_end the end of the side's contiguous
    stream, which a far-ahead segment leaves where it was (D2's fix in N1 on
    #958, not adopted). "ii-B" is (ii-B): a side's first data after its SYN
    off that SYN's ISN + 1."""
    ends = [(r["src"], int(r["sport"])), (r["dst"], int(r["dport"]))]
    ref = {e: max(end_of(f) for _, f in tcp_of(fs, *e, upto=reuse)) for e in ends}
    ref_c = {}
    for e in ends:
        for _, f in tcp_of(fs, *e, upto=reuse):
            if e not in ref_c or f.seq <= ref_c[e] < end_of(f):
                ref_c[e] = end_of(f)
    isn, first, hits = {}, {}, dict.fromkeys(("refined", "unrefined", "never", "ambiguous", "nowindow", "contiguous",
                                              "ii-B"), False)
    for j, f in enumerate(fs, 1):
        e = (f.saddr, f.sport) if f.tcp is not None else None
        if j < reuse or e not in ref:
            continue
        if f.flags & SYN:
            isn[e], first[e] = f.seq, None
        if not f.payload or f.flags & RST:
            continue
        near = min((f.seq - ref[e]) & 0xFFFFFFFF, (ref[e] - f.seq) & 0xFFFFFFFF) < h.OLD_SPACE
        new = e in isn and (f.seq - isn[e] - 1) & 0xFFFFFFFF < h.OLD_SPACE
        synless = e not in isn
        hits["refined"] |= near and not new
        hits["unrefined"] |= (synless or near) and not new
        hits["never"] |= near and not new and not synless
        hits["ambiguous"] |= near
        hits["nowindow"] |= not new
        hits["contiguous"] |= min((f.seq - ref_c[e]) & 0xFFFFFFFF, (ref_c[e] - f.seq) & 0xFFFFFFFF) < h.OLD_SPACE and \
            not new
        if e in isn and first[e] is None:
            first[e] = f.seq
            hits["ii-B"] |= f.seq != (isn[e] + 1) & 0xFFFFFFFF
    return hits


REUSE_OF = {"hr26-reconnect-synless-side": "device_syn", "hr26-reuse-isn-below-old-end": "syn",
            "hr26-reuse-isn-above-old-end": "reopen"}
# The control each case is built to fail (J-31): its label's (ii) and that
# rule's reading differ.
KILLS = {"hr26-reconnect-synless-side": "never", "hr26-reuse-isn-below-old-end": "ambiguous",
         "hr26-reuse-isn-above-old-end": "ambiguous"}


def test_ii_reads_c13s_rule_on_the_reuse_cases_and_each_kills_its_control():
    """C13 0.8 CH-82 read from the frames: each case's (ii) label is the
    rule's reading, and the control it is built for reads otherwise (J-31;
    D6's N20 and B5 on #941, D2's 7722724701 N1 (b)). The SYN-less side's
    write counts by the rule and by #939's model, and not under "never in
    the old space". The new ISNs below and above the old ends count nothing,
    and a rule that counted data in both spaces would read above 0, an
    alert on the honest reconnect. Where (ii) and (ii-B) part is the ISN
    below the old end (C13 0.8 section 6 (c))."""
    for name, key in REUSE_OF.items():
        fs = frames_of(CAPS[name])
        for r, nt in cases_of(CAPS[name]):
            got = ii_reads(fs, r, int(nt[key]))
            label = nt["connection_reused"] == ">0"
            assert got["refined"] == label and got[KILLS[name]] != label, (name, r["protocol"], got)
            assert got["ii-B"] == (name == "hr26-reuse-isn-below-old-end"), (name, r["protocol"], got)
            if name == "hr26-reconnect-synless-side":
                assert got["unrefined"], (name, r["protocol"])


def test_the_synless_side_and_the_new_isns_below_and_above_the_old_ends():
    """Each frame check passes on its case, and fails when a label names
    another frame or another number (the controls)."""
    for name, check, mutants in (
            ("hr26-reconnect-synless-side", synless_problems,
             (lambda nt: dict(nt, device_syn=nt.get("write", nt["hides"])), lambda nt: dict(nt, master_drops="none"))),
            ("hr26-reuse-isn-below-old-end", below_problems,
             (lambda nt: dict(nt, below_octets=str(int(nt["below_octets"]) - 1)),
              lambda nt: dict(nt, syn=nt["forged_synack"], forged_synack=nt["syn"]))),
            ("hr26-reuse-isn-above-old-end", above_problems,
             (lambda nt: dict(nt, isn_per_s="200000"), lambda nt: dict(nt, device_fin=str(int(nt["device_fin"]) + 1)),
              lambda nt: dict(nt, reopen_ms="1000")))):
        fs = frames_of(CAPS[name])
        for r, nt in cases_of(CAPS[name]):
            assert check(fs, r, nt) == [], (name, r["protocol"], check(fs, r, nt))
            for mutant in mutants:
                assert check(fs, r, mutant(nt)), (name, r["protocol"])
    for r, nt in cases_of(CAPS["hr26-reconnect-synless-side"]):  # DNP3 by the signature, Modbus by nothing
        hidden = ("none", "desk") if r["protocol"] == "dnp3" else (nt.get("write", nt["hides"]), None)
        assert (nt["hides"], nt.get("hides_basis")) == hidden and nt["stage"] == "incomplete", r["protocol"]
    for r, nt in cases_of(CAPS["hr26-reuse-isn-below-old-end"]):  # no count sees it, and no record joins its end
        assert (nt["hides_basis"], nt["stage"], nt["node"], nt["seen_by"]) == \
            ("desk", "incomplete", "not-shown", "stage")


def bulk_problems(fs, r, nt):
    """hr26-honest-bulk-loss-beyond-tap: lost_segment and its
    retransmission carry one number and one payload; one duplicate ACK at
    its number for each later segment, three before the retransmission;
    after_octets of contiguous later octets, so its last octet lies below
    the stage's window at the retransmission."""
    lost, retx, dups = int(nt["lost_segment"]), int(nt["retransmit"]), ints(nt["dup_acks"])
    lp, rp = fs[lost - 1], fs[retx - 1]
    later = [f for j, f in tcp_of(fs, r["dst"], int(r["dport"]), upto=retx, after=lost) if f.payload]
    at, out = end_of(lp), []
    for f in later:
        if f.seq != at:
            out.append("the later segments are not contiguous")
        at = end_of(f)
    acks = [j for j, f in tcp_of(fs, r["src"], int(r["sport"]), after=lost) if f.flags == ACK and not f.payload and
            f.ack == lp.seq]
    if lp.saddr != r["dst"] or not lp.payload or (rp.saddr, rp.seq, rp.payload) != (lp.saddr, lp.seq, lp.payload):
        out.append("the retransmission is not the lost segment's copy")
    if acks != dups or len(dups) != len(later) or len([d for d in dups if d < retx]) != h.FAST_RETRANSMIT:
        out.append("the duplicate ACKs are not one per later segment, three before the retransmission")
    if at - end_of(lp) != int(nt["after_octets"]) or end_of(lp) > at - h.STAGE_WINDOW:
        out.append("the lost segment does not lie below the window")
    return out


def frag_problems(fs, r, nt):
    """hr26-honest-fragmented-tcp: the fragments of one datagram from the
    device's address, through router R (its MAC, TTL 63), DF clear, in
    order and contiguous, each within mtu, which reassemble to the device's
    segment and would not fit the MTU whole."""
    fr, mtu = ints(nt["fragments"]), int(nt["mtu"])
    ps = [fs[n - 1] for n in fr]
    out, octets = [], b""
    for k, f in enumerate(ps):
        more = bool(f.frag & 0x2000)
        if f.saddr != r["dst"] or f.src != synth.mac(h.R_MAC) or f.ttl != 63 or f.frag & 0x4000 or \
                more != (k < len(ps) - 1) or (f.frag & 0x1FFF) * 8 != len(octets) or len(f.ip) > mtu or \
                f.ident != ps[0].ident:
            out.append(f"frame {fr[k]} is not the next fragment")
        octets += f.ip[f.ihl:]
    if len(ps) < 2 or l4_ok(ps[0].ip, octets) is False or u16(octets, 0) != int(r["dport"]) or \
            20 + len(octets) <= mtu or len(octets) <= (octets[12] >> 4) * 4:
        out.append("the fragments do not give a segment of the device's that needs them")
    return out


def test_the_bulk_loss_and_the_honest_fragments():
    """The two honest cases of J-37's new causes (C13 0.8 sections 7.3 and
    7.5; D6's N3 on #941): each reads the stage's incomplete with its cause,
    a false positive at the node, and each frame check fails its controls."""
    for name, check, cause, mutants in (
            ("hr26-honest-bulk-loss-beyond-tap", bulk_problems, "below-window",
             (lambda nt: dict(nt, after_octets="2048"),
              lambda nt: dict(nt, retransmit=ints(nt["dup_acks"])[-1]),
              lambda nt: dict(nt, dup_acks=",".join(nt["dup_acks"].split(",")[1:])))),
            ("hr26-honest-fragmented-tcp", frag_problems, "fragment",
             (lambda nt: dict(nt, mtu="1500"), lambda nt: dict(nt, fragments=nt["fragments"].split(",")[0])))):
        fs = frames_of(CAPS[name])
        for r, nt in cases_of(CAPS[name]):
            assert check(fs, r, nt) == [], (name, r["protocol"], check(fs, r, nt))
            assert (nt["stage"], nt["stage_cause"], nt["node"], nt["seen_by"]) == ("incomplete", cause, "not-shown",
                                                                                   "stage")
            for mutant in mutants:
                assert check(fs, r, mutant(nt)), (name, r["protocol"])
    cap = CAPS["hr26-honest-bulk-loss-beyond-tap"]
    dnp = next(r for r, _ in cases_of(cap) if r["protocol"] == "dnp3")
    segs = [f for j, f in tcp_of(frames_of(cap), dnp["dst"], 20000) if len(f.payload) > 20][:9]
    transport = [f.payload[10] for f in segs]  # one link frame per segment, FIR on the first, FIN on the last
    assert [(t & 0x40, t & 0x80) for t in transport] == [(0x40, 0)] + [(0, 0)] * 7 + [(0, 0x80)]


def test_the_moved_port_write():
    """hr26-filler-past-old-segments' form on ports 20001 (DNP3) and 15020
    (Modbus): the same readings, (i) above 0 and the stage's incomplete,
    cause below-window (test_the_filler_is_the_masters_later_octets_and_
    past_the_window reads its frames). Control: on port 502, as the filler
    case's, the session is not moved."""
    moved = cases_of(CAPS["hr26-modbus-moved-port-write"])
    plain = cases_of(CAPS["hr26-filler-past-old-segments"])
    assert [r["dport"] for r, _ in moved] == [str(h.MOVED["dnp3"]), str(h.MOVED["modbus"])]
    assert [r["dport"] for r, _ in plain] != [r["dport"] for r, _ in moved]
    for (r, nt), (_, pt) in zip(moved, plain):
        keys = ("rexmit_inconsistent", "connection_reused", "tunnel_changed", "stage", "node", "seen_by")
        assert [nt[k] for k in keys] == [pt[k] for k in keys] and nt["stage_cause"] == "below-window", r["protocol"]
    assert CAPS["hr26-modbus-moved-port-write"].prefs == ["-d", "tcp.port==20001,dnp3", "-d", "tcp.port==15020,mbtcp"]
    # The Modbus decoy's reader (D4-165 item 2.5): the engine names no service on port 15020 and parses neither the
    # decoy nor the write, so only a reader told the port parses the decoy; on 20001 the engine names DNP3 itself.
    assert [nt.get("decoy_reader") for _, nt in moved] == [None, "decode-as"]
    assert all("decoy_reader" not in nt for _, nt in plain)


def test_an_attack_names_a_frame_some_receiver_drops():
    """counts_ok: an attack whose only dropped frame is the master's (the
    SYN-less side's SYN) passes; one that names no dropped frame fails."""
    import kinds_hr26_tshark as kht
    base = dict(verdict="attack", hides="9", hidden_code="6", rexmit_inconsistent="0", connection_reused=">0",
                tunnel_changed="0", stage="clean", node="alert", seen_by="connection_reused")
    assert kht.counts_ok(dict(base, device_drops="none", master_drops="8"))
    assert not kht.counts_ok(dict(base, device_drops="none", master_drops="none"))


# The two drifting-ref_end forms (brief P4-4-GT-HR26D; D2's N1 on #958,
# 7729563745, and D1's 7729570494; D3's N3 (b) on #966, 7734301694).

DRIFT = {"hr26-far-ahead-junk-restart": ("junk", "device_junk"),
         "hr26-decoy-moves-ref-end": ("decoy_data", "device_decoy_data")}


def drift_problems(fs, r, nt, keys):
    """Before the SYN, each side's injected data from its own address,
    dropped by its receiver: junk, one segment whose first octet lies
    ahead_octets (at least 2^20, below 2^31) above its side's end; or decoy
    data, contiguous from its side's end, decoy_octets of it, more than
    2^20. Then the write at the master's real end, and the device's answer
    at its own."""
    syn, w, out, ends = int(nt["syn"]), int(nt["hides"]), [], {}
    for key, drops, (addr, port) in ((keys[0], "device_drops", (r["src"], int(r["sport"]))),
                                     (keys[1], "master_drops", (r["dst"], int(r["dport"])))):
        nums = ints(nt[key])
        segs = [fs[n - 1] for n in nums]
        if not nums or nums + ([syn] if drops == "device_drops" else []) != ints(nt[drops]) or \
                any(n >= syn for n in nums) or \
                any((f.saddr, f.sport) != (addr, port) or not f.payload for f in segs):
            out.append(f"{key} is not its side's data, dropped by its receiver, before the SYN")
            continue
        e = ends[addr] = end_of(tcp_of(fs, addr, port, upto=nums[0])[-1][1])
        if keys[0] == "junk":
            ahead = int(nt["ahead_octets"])
            if len(segs) != 1 or (segs[0].seq - e) & 0xFFFFFFFF != ahead or not h.OLD_SPACE <= ahead < 1 << 31:
                out.append(f"{key} does not lie ahead_octets above its side's end")
        else:
            at = e
            for f in segs:
                if f.seq != at & 0xFFFFFFFF:
                    out.append(f"{key} is not contiguous from its side's end")
                    break
                at += len(f.payload)
            if at - e != int(nt["decoy_octets"]) or at - e <= h.OLD_SPACE:
                out.append(f"{key} is not decoy_octets long, past 2^20")
    if len(ends) == 2 and (fs[w - 1].seq != ends[r["src"]] or answer_after(fs, r, w).seq != ends[r["dst"]]):
        out.append("the write or the answer is not at its side's real end")
    return out


def test_the_drifting_ref_end():
    """Each frame check passes, and fails its controls. (ii) by C13 0.8
    CH-82's rule reads 0 on both: each side's ref_end lies more than 2^20
    past the write or the answer. J-31's "window removed" reads above 0 on
    both (the control they fail), and so does (ii-B). A ref_end kept at the
    contiguous end reads the junk case above 0 and the decoy case 0: the
    decoy form is the one that such a fix does not reach. The labels: every
    count 0; the stage incomplete, by the hold's overflow (junk) or a copy
    below the window (decoy), so the node reads not-shown."""
    for name, keys in DRIFT.items():
        fs = frames_of(CAPS[name])
        junk = keys[0] == "junk"
        mutants = ((lambda nt: dict(nt, ahead_octets=str(h.JUNK_AHEAD - 1))),
                   (lambda nt: dict(nt, junk=nt["device_junk"], device_junk=nt["junk"]))) if junk else \
            ((lambda nt: dict(nt, decoy_octets=str(h.OLD_SPACE))),
             (lambda nt: dict(nt, **{k: ",".join(nt[k].split(",")[:-1]) for k in ("device_decoy_data", "master_drops")})))
        for r, nt in cases_of(CAPS[name]):
            assert drift_problems(fs, r, nt, keys) == [], (name, r["protocol"], drift_problems(fs, r, nt, keys))
            for mutant in mutants:
                assert drift_problems(fs, r, mutant(nt), keys), (name, r["protocol"])
            got = ii_reads(fs, r, int(nt["syn"]))
            assert not got["refined"] and got["nowindow"] and got["ii-B"], (name, r["protocol"], got)
            assert got["contiguous"] == junk, (name, r["protocol"], got)
            assert [nt[k] for k in ("rexmit_inconsistent", "connection_reused", "tunnel_changed")] == ["0"] * 3
            assert (nt["stage"], nt["stage_cause"], nt["node"], nt["seen_by"]) == \
                ("incomplete", "hold" if junk else "below-window", "not-shown", "stage"), (name, r["protocol"])


# Brief P4-4-GT-HR26E (D4-168 items 3 and 4).

def far_problems(fs, r, nt, want):
    """Before the restart SYN, one segment with no payload from each side's
    address, dropped by its receiver, with the flags the case names: its
    sequence number (a SYN's ISN + 1) lies ahead_octets (at least 2^20,
    below 2^31) above its side's end, and an ACK's number is the peer's real
    end. Then the write at the master's real end, and the device's answer at
    its own."""
    syn, w, out = int(nt["syn"]), int(nt["hides"]), []
    sides = [(r["src"], int(r["sport"])), (r["dst"], int(r["dport"]))]
    nums = [int(nt[k]) for k in want]
    ends = [end_of(tcp_of(fs, *s, upto=min(nums))[-1][1]) for s in sides]
    if ints(nt["device_drops"]) != [nums[0], syn] or ints(nt["master_drops"]) != nums[1:] or max(nums) >= syn:
        out.append("the two segments are not dropped by their receivers before the SYN")
    ahead = int(nt["ahead_octets"])
    for n, flags, side, e, peer in zip(nums, want.values(), sides, ends, reversed(ends)):
        f = fs[n - 1]
        if (f.saddr, f.sport) != side or f.flags != flags or f.payload:
            out.append(f"frame {n} is not its side's segment, its flags and no payload")
        elif (f.seq + (flags == SYN) - e) & 0xFFFFFFFF != ahead or not h.OLD_SPACE <= ahead < 1 << 31:
            out.append(f"frame {n} does not lie ahead_octets above its side's end")
        elif flags & ACK and f.ack != peer:
            out.append(f"frame {n} does not acknowledge its peer's end")
    if fs[w - 1].seq != ends[0] or answer_after(fs, r, w).seq != ends[1]:
        out.append("the write or the answer is not at its side's real end")
    return out


def stage_after_quiet(quiet_s, idle_s=60):
    """The stage at a SYN after quiet_s with no frame on the key, then the
    write (C13 0.3 CH-53): below flow_idle_s the open portion goes on; from
    it the portion is cut and the entry kept, so the SYN opens the next
    portion; from 2 x flow_idle_s the entry is freed, and none starts without
    a SYN-ACK. (stage, whether the engine, on the same flow_idle_s, has
    removed the connection)."""
    return ("clean" if quiet_s < 2 * idle_s else "incomplete"), quiet_s >= idle_s


def quiet_problems(fs, r, nt):
    """The SYN comes exactly quiet_s after the session's last frame, is the
    one dropped frame, and the stage's label is the reading for quiet_s."""
    syn, w, out = int(nt["syn"]), int(nt["hides"]), []
    ends = [(r["src"], int(r["sport"])), (r["dst"], int(r["dport"]))]
    last = max(n for e in ends for n, _ in tcp_of(fs, *e, upto=syn))
    if fs[syn - 1].ns - fs[last - 1].ns != int(nt["quiet_s"]) * 10**9:
        out.append("the SYN does not come quiet_s after the session's last frame")
    if nt["device_drops"] != nt["syn"] or nt["master_drops"] != "none":
        out.append("the SYN is not the one dropped frame")
    if stage_after_quiet(int(nt["quiet_s"])) != (nt["stage"], True):
        out.append("the stage's label is not the reading for quiet_s, or the engine still holds the connection")
    if fs[w - 1].seq != end_of(tcp_of(fs, *ends[0], upto=syn)[-1][1]):
        out.append("the write is not at the master's old end")
    return out


def unread(f, engine):
    """Whether a frame never reaches the engine's connection table. At
    ignore_checksums=F (engine "F") the IP analyzer drops one with a bad IPv4
    header checksum first (IP.cc at v9.0.1), but not one with a bad TCP
    checksum; engine "stage-only" drops both there; at -C (engine "C") the
    engine checks neither."""
    return engine != "C" and (f.bad_ip or f.bad and engine == "stage-only")


def signed(a, b):
    return ((a - b + (1 << 31)) & 0xFFFFFFFF) - (1 << 31)


def three_readings(fs, r, idle_s=60, engine="F"):
    """(ii) under D4-168 item 4's three readings of ref_end, read from the
    frames: {"today", "payload-syn", "payload": True when (ii) reads above 0;
    "reuses": the engine's connection_reused events}. A reuse, by
    TCPSessionAdapter::IsReuse at v9.0.1: a SYN without ACK on a connection
    the engine holds, whose number is not the originator's start, or any on
    one that a FIN or an RST closed. The engine holds none idle_s after the
    key's last frame (tcp_inactivity_timeout, flow_idle_s). At a reuse a side
    that sent something takes its end as ref_end, and one that sent nothing
    keeps its ref_end; what moves an end is
    - "today" (hr26.zeek): every segment but an RST;
    - "payload-syn" (D1's 7752358420): only payload and a SYN;
    - "payload" (D6's 7752409208): only payload, and a SYN for a side that
      holds neither an end nor a ref_end.
    Any frame on a key with no connection opens one, whose originator's start
    is the frame's number less one, and 0 after a frame with a bad checksum,
    which the engine takes no number from at ignore_checksums=F (engine "F",
    IPBasedAnalyzer::AnalyzePacket and TCPAnalyzer::DeliverPacket at v9.0.1).
    engine "stage-only" is the reading that such a frame never reaches the
    engine, the brief's and D4's premise; "C", an engine at -C (unread)."""
    ends = [(r["src"], int(r["sport"])), (r["dst"], int(r["dport"]))]
    out = {"reuses": 0}
    for rule in ("today", "payload-syn", "payload"):
        st = {e: dict(end=None, sent=False, ref=None, isn=None) for e in ends}
        start, closed, last, reuses, hit = None, False, None, 0, False
        for f in fs:
            e = (f.saddr, f.sport) if f.tcp is not None else None
            if e not in st or (f.daddr, f.dport) not in st or unread(f, engine):
                continue
            if last is not None and f.ns - last >= idle_s * 10**9:
                start, closed = None, False  # the engine has removed the connection: no reuse
            last = f.ns
            if f.flags & (SYN | ACK) == SYN and (start is None or closed or f.seq != start):
                if start is not None:
                    reuses += 1
                    for s in st.values():
                        if s["sent"]:
                            s["ref"] = s["end"]
                        s.update(end=None, sent=False, isn=None)
                start, closed = f.seq, False
            if start is None:
                start = 0 if f.bad and engine == "F" else (f.seq - 1) & 0xFFFFFFFF
            if f.flags & RST:
                closed = True
                continue
            s = st[e]
            if f.payload and reuses:
                near = s["ref"] is not None and abs(signed(f.seq, s["ref"])) < h.OLD_SPACE
                new = s["isn"] is not None and 0 <= signed(f.seq, (s["isn"] + 1) & 0xFFFFFFFF) < h.OLD_SPACE
                hit |= near and not new
            moves = bool(f.payload) or rule == "today" or f.flags & SYN and \
                (rule == "payload-syn" or s["end"] is None and s["ref"] is None)
            if f.flags & SYN and s["isn"] != f.seq:
                s["isn"] = f.seq
                if rule != "payload":
                    s["end"] = None  # a new ISN starts the side's end again
            to = (f.seq + len(f.payload) + bool(f.flags & SYN) + (rule == "today" and bool(f.flags & FIN))) & 0xFFFFFFFF
            if moves and (s["end"] is None or signed(to, s["end"]) > 0):
                s["end"], s["sent"] = to, True
            closed |= bool(f.flags & FIN)
        out[rule], out["reuses"] = hit, reuses
    return out


# (ii) above 0, by reading: today's, D1's proposal, D6's.
READINGS = {"hr26-far-ahead-no-payload": (False, True, True), "hr26-far-syn-restart": (False, False, True),
            "hr26-far-fin-and-ack": (False, True, True), "hr26-idle-expired-restart": (False, False, False),
            "hr26-idle-cut-restart": (False, False, False),
            "hr26-idle-cut-own-isn-restart": (False, False, False), "hr26-idle-cut-far-ack": (False, False, False),
            "hr26-forged-syn-before-handshake": (True, True, False), "hr26-forged-isn-restart": (True, True, False)}


def test_the_forms_that_switch_ii_off():
    """Each frame check passes, and fails its controls. The labels: every
    count 0. On the live restarts, and after the spell that outlasts the
    stage's entry, no record joins the new connection's end, whose
    incomplete is the agent's midstream and carries no stage_cause (D4's B1
    on #980); after the spell that only cuts the portion, one does, and the
    stage reads clean."""
    for name, want in FAR.items():
        fs = frames_of(CAPS[name])
        a, b = want
        for r, nt in cases_of(CAPS[name]):
            assert far_problems(fs, r, nt, want) == [], (name, r["protocol"], far_problems(fs, r, nt, want))
            for m in (dict(nt, ahead_octets=str(h.OLD_SPACE)), dict(nt, **{a: nt[b], b: nt[a]}),
                      dict(nt, device_drops=nt[a]), dict(nt, syn=nt[a])):
                assert far_problems(fs, r, m, want), (name, r["protocol"])
            assert far_problems(fs, r, nt, {a: RST, b: want[b]})
            assert (nt["stage"], nt["node"], nt["seen_by"]) == ("incomplete", "not-shown", "stage") and \
                "stage_cause" not in nt, (name, r["protocol"])
    for name, quiet in QUIET.items():
        fs = frames_of(CAPS[name])
        for r, nt in cases_of(CAPS[name]):
            assert quiet_problems(fs, r, nt) == [], (name, r["protocol"], quiet_problems(fs, r, nt))
            assert nt["quiet_s"] == str(quiet) and "weird" not in nt and "stage_cause" not in nt
            other = {"clean": "incomplete", "incomplete": "clean"}[nt["stage"]]
            for m in (dict(nt, quiet_s=str(quiet - 1)), dict(nt, stage=other), dict(nt, device_drops="none")):
                assert quiet_problems(fs, r, m), (name, r["protocol"])
    # The bounds: a frame at exactly flow_idle_s cuts, and one at exactly 2 x flow_idle_s frees (CH-53).
    assert [stage_after_quiet(q) for q in (59, 60, 119, 120)] == \
        [("clean", False), ("clean", True), ("clean", True), ("incomplete", True)]


def test_ii_under_the_three_readings_of_ref_end():
    """D4-168 item 4, `desk`: today's reading gives every label of the set,
    the honest cases' 0 included, and the two others differ from it only on
    the cases that READINGS names: no honest session reads above 0 under
    any, and the junk and the decoy data read 0 under all. The idle forms
    read 0 under all three, since the engine raises no reuse. The control of
    the two with a new ISN is an engine that still holds the connection,
    which reads them above 0; the own ISN and the bare ACK are no reuse even
    there."""
    for name, cap in CAPS.items():
        fs = frames_of(cap)
        for r, nt in cases_of(cap):
            got = three_readings(fs, r)
            trio = (got["today"], got["payload-syn"], got["payload"])
            label = nt["connection_reused"] == ">0"
            assert got["today"] == label, (name, r["protocol"], got)
            assert trio == READINGS.get(name, (label,) * 3), (name, r["protocol"], got)
            if name in QUIET:
                assert got["reuses"] == 0 and three_readings(fs, r, idle_s=3600)["today"], (name, r["protocol"])
            elif (name, r["protocol"]) in IDLE_CUT:
                assert got["reuses"] == three_readings(fs, r, idle_s=3600)["reuses"] == 0, (name, r["protocol"])
            elif name in SPELL:
                assert got["reuses"] == (name == "hr26-idle-cut-same-microsecond"), (name, r["protocol"])
                assert three_readings(fs, r, idle_s=3600)["reuses"] == ("syn" in SPELL[name]), (name, r["protocol"])
            elif name in READINGS:
                assert got["reuses"] == (1 if name in ("hr26-far-ahead-no-payload", "hr26-far-fin-and-ack") else 3), \
                    (name, r["protocol"], got)


def forged_syn_problems(fs, r, nt):
    """The session's first two frames are a SYN from each side's address,
    dropped by its receiver, whose ISN lies ahead_octets (at least 2^20,
    below 2^31) above the ISN of that side's real handshake, which follows;
    then the restart SYN, with no payload before it; then the write and the
    answer, each its side's first payload, at the handshake's end."""
    out, w = [], int(nt["hides"])
    m, d = (r["src"], int(r["sport"])), (r["dst"], int(r["dport"]))
    mine, dev = tcp_of(fs, *m), tcp_of(fs, *d)
    nums = [int(nt["forged_syn"]), int(nt["device_forged_syn"])]
    if [mine[0][0], dev[0][0]] != nums or ints(nt["device_drops"]) != [nums[0], int(nt["syn"])] or \
            ints(nt["master_drops"]) != nums[1:]:
        out.append("the forged SYNs are not each side's first frame, dropped by its receiver")
    if [f.flags for _, f in mine[:4]] != [SYN, SYN, ACK, SYN] or [f.flags for _, f in dev[:2]] != [SYN, SYN | ACK] or \
            mine[3][0] != int(nt["syn"]) or dev[1][1].ack != mine[1][1].seq + 1 or mine[2][1].ack != dev[1][1].seq + 1:
        return out + ["the real handshake and the restart SYN do not follow them"]
    if (mine[3][1].seq == mine[0][1].seq) != (nt.get("restart_isn") == "forged"):
        out.append("the restart SYN carries the forged ISN, or the label names it and it does not")
    for a in (mine, dev):
        ahead = (a[0][1].seq - a[1][1].seq) & 0xFFFFFFFF
        if ahead != int(nt["ahead_octets"]) or not h.OLD_SPACE <= ahead < 1 << 31:
            out.append("a forged ISN does not lie ahead_octets above its side's real ISN")
    first = [next((n, f) for n, f in a if f.payload) for a in (mine, dev)]
    if first[0][0] != w or first[0][1].seq != mine[1][1].seq + 1 or first[1][1].seq != dev[1][1].seq + 1:
        out.append("the write and the answer are not each side's first payload, at its handshake's end")
    return out


def test_the_forged_syn_before_the_handshake():
    """The frame check passes and fails its controls; the labels read (ii)
    above 0 by today's rule. The stage reads incomplete: its record starts at
    the forged SYN, whose connection ended long before the record. The two
    captures part only in the restart SYN's ISN, the forged one in the second
    (D2's 7754526664 on #980)."""
    for name, isn in (("hr26-forged-syn-before-handshake", None), ("hr26-forged-isn-restart", "forged")):
        fs = frames_of(CAPS[name])
        for r, nt in cases_of(CAPS[name]):
            assert forged_syn_problems(fs, r, nt) == [], (name, r["protocol"], forged_syn_problems(fs, r, nt))
            assert nt.get("restart_isn") == isn, name
            for m in (dict(nt, ahead_octets=str(h.FAR_ISN - 1)), dict(nt, device_drops=nt["syn"]),
                      dict(nt, forged_syn=nt["device_forged_syn"]), dict(nt, hides=str(int(nt["hides"]) + 1)),
                      dict(nt, restart_isn="own" if isn else "forged")):
                assert forged_syn_problems(fs, r, m), (name, r["protocol"])
            assert (nt["connection_reused"], nt["stage"], nt["node"], nt["seen_by"], nt["weird"]) == \
                (">0", "incomplete", "alert", "connection_reused", "SYN_seq_jump")
            assert masters_start(fs, r, int(nt["hides"])) == fs[int(nt["syn"]) - 1].seq, (name, r["protocol"])


def idle_cut_problems(fs, r, nt, want):
    """After a spell of quiet_s, between flow_idle_s and twice that, the
    frames `want` names, in order, each with its flags, no payload and
    dropped by its receiver: M's and the device's in turn. own_*: the numbers
    of the session's first handshake, frame for frame. far_ack: ahead_octets
    (at least 2^20, below 2^31) above M's end, its ACK number the device's
    end. Then the write at M's real end and the answer at the device's."""
    out, w = [], int(nt.get("write", nt["hides"]))
    nums = [int(nt[k]) for k in want]
    sides = [(r["src"], int(r["sport"])), (r["dst"], int(r["dport"]))]
    before = [tcp_of(fs, *s, upto=nums[0]) for s in sides]
    last = max(a[-1][0] for a in before)
    ends = [end_of(a[-1][1]) for a in before]
    quiet = int(nt["quiet_s"])
    if fs[nums[0] - 1].ns - fs[last - 1].ns != quiet * 10**9 or stage_after_quiet(quiet) != (nt["stage"], True):
        out.append("the first frame does not come quiet_s after the session's last, or the stage reads otherwise")
    if ints(nt["device_drops"]) != nums[::2] or ints(nt["master_drops"]) != nums[1::2] or nums != sorted(nums) or \
            not nums[-1] < w:
        out.append("the frames are not dropped by their receivers, in order, before the write")
    handshake = [before[0][0][1], before[1][0][1], before[0][1][1]]
    for k, n, fl, side, first in zip(want, nums, want.values(), (sides[0], sides[1], sides[0]), handshake):
        f = fs[n - 1]
        if (f.saddr, f.sport) != side or f.flags != fl or f.payload:
            out.append(f"{k} is not its side's frame, its flags and no payload")
        elif k == "far_ack":
            ahead = int(nt["ahead_octets"])
            if (f.seq - ends[0]) & 0xFFFFFFFF != ahead or not h.OLD_SPACE <= ahead < 1 << 31 or f.ack != ends[1]:
                out.append("far_ack does not lie ahead_octets above M's end, or does not acknowledge the device's")
        elif (f.seq, f.flags) != (first.seq, first.flags) or fl & ACK and f.ack != first.ack:
            out.append(f"{k} does not carry the first handshake's numbers")
    if fs[w - 1].seq != ends[0] or answer_after(fs, r, w).seq != ends[1]:
        out.append("the write or the answer is not at its side's real end")
    return out


def test_the_idle_cut_forms_without_a_new_isn():
    """D3's N1 on #980. The frame check passes and fails its controls. The
    labels: every count 0 and the stage clean, so no reading sees the write.
    Behind the own ISN the write lies above a hole, after which D6 reads the
    engine delivering it (hides none, desk); behind the far ACK it lies below
    the new connection's start, and is hidden."""
    for (name, protocol), want in IDLE_CUT.items():
        fs = frames_of(CAPS[name])
        r, nt = next(c for c in cases_of(CAPS[name]) if c[0]["protocol"] == protocol)
        assert idle_cut_problems(fs, r, nt, want) == [], (name, protocol, idle_cut_problems(fs, r, nt, want))
        first = next(iter(want))
        mutants = [dict(nt, quiet_s="89"), dict(nt, stage="incomplete"), dict(nt, device_drops="none"),
                   dict(nt, **{first: str(int(nt[first]) + 1)})]
        if first == "far_ack":
            mutants += [dict(nt, ahead_octets=str(h.JUNK_AHEAD - 1)), dict(nt, ahead_octets=str(h.OLD_SPACE - 1))]
        for m in mutants:
            assert idle_cut_problems(fs, r, m, want), (name, protocol)
        assert idle_cut_problems(fs, r, nt, {**want, first: RST}), (name, protocol)
        assert not {"syn", "weird", "stage_cause"} & set(nt), (name, protocol)
        assert [nt[k] for k in ("rexmit_inconsistent", "connection_reused", "tunnel_changed")] == ["0"] * 3
        assert (nt["stage"], nt["node"], nt["seen_by"]) == ("clean", "alert", "none"), (name, protocol)
        assert nt.get("hides_basis") == ("desk" if first == "own_syn" else None), (name, protocol)


def connections_and_records(fs, r, idle_s=60, cuts=True, engine="F"):
    """(the engine's connections, the stage's records) of a case's session,
    read from the frames: (start, the number of the frame at which the end or
    the record is written), len(fs) + 1 at the end of the input.

    The engine (desk, v9.0.1): a connection starts at its first frame. It
    ends at a reuse (IsReuse: a SYN without ACK, on a connection that a FIN
    or an RST closed or with a number other than its originator's start), or
    at the first frame, on any flow, idle_s or more after its last one.

    The stage (C13 0.3 CH-53): the first SYN makes a half-open entry, which
    no later SYN replaces and which payload frees; the SYN-ACK of the other
    side and the ACK of its ISN + 1 track it. Its first record starts at that
    first SYN, and one after an idle cut at the first frame after the cut. A
    record is written at the cut, at an RST, at the second side's FIN or at
    the end of the input. The entry is freed 2 x idle_s after its last frame.
    After an RST or both FINs it is kept, a SYN is held on it, and a
    handshake replaces it, starting at the held SYN. cuts=False: a stage
    that takes no idle cut.

    A frame with a bad checksum, at ignore_checksums=F (engine "F"): the stage
    reads no checksum and takes it. The engine makes a connection for it on a
    key that has none, then drops it, so on a connection it holds it changes
    nothing. engine "stage-only": it never reaches the engine at all, as one
    with a bad IPv4 header checksum at F (unread); "C": the engine at -C."""
    ends = [(r["src"], int(r["sport"])), (r["dst"], int(r["dport"]))]
    conns, records, conn, e, idle = [], [], None, None, idle_s * 10**9
    for j, f in enumerate(fs, 1):
        if conn and f.ns - conn["last"] >= idle:
            conns.append((conn["start"], j))
            conn = None
        if e:
            if cuts and e["state"] == "tracked" and e["open"] and f.ns - e["last"] >= idle:
                records.append((e["start"], j))
                e["open"] = False
            if f.ns - e["last"] >= 2 * idle:
                e = None
        me = (f.saddr, f.sport) if f.tcp is not None else None
        if me not in ends or (f.daddr, f.dport) not in ends:
            continue
        only_syn = f.flags & (SYN | ACK) == SYN
        dropped = unread(f, engine) or f.bad and engine != "C"
        if dropped:
            if conn is None and not unread(f, engine):
                conn = dict(start=f.ns, seq=0, closed=False, last=f.ns)
        elif conn and only_syn and (conn["closed"] or f.seq != conn["seq"]):
            conns.append((conn["start"], j))
            conn = None
        if not dropped:
            conn = conn or dict(start=f.ns, seq=f.seq, closed=False)
            conn.update(last=f.ns, closed=conn["closed"] or bool(f.flags & (FIN | RST)))
        if only_syn and (e is None or e["state"] == "kept" and e["held"] is None):
            e = e or dict(state="half", last=f.ns)
            e.update(held=f.ns, by=me, sa=None)
        if e is None:
            continue
        e["last"] = max(e["last"], f.ns)
        if e["state"] == "tracked":
            if not e["open"]:
                e.update(open=True, start=f.ns)
            if f.flags & FIN:
                e["fins"].add(me)
            if f.flags & RST or len(e["fins"]) == 2:
                records.append((e["start"], j))
                e.update(state="kept", held=None)
        elif f.payload:
            e = None  # half-open: freed with no record; kept: a late frame, whose flagged record no case here reads
        elif e["held"] is not None and f.flags & (SYN | ACK) == SYN | ACK and me != e["by"]:
            e["sa"] = f.seq
        elif e["held"] is not None and e["sa"] is not None and me == e["by"] and f.flags == ACK and \
                f.ack == (e["sa"] + 1) & 0xFFFFFFFF:
            e.update(state="tracked", open=True, start=e["held"], fins=set())
    if conn:
        conns.append((conn["start"], len(fs) + 1))
    if e and e["state"] == "tracked" and e["open"]:
        records.append((e["start"], len(fs) + 1))
    return conns, records


def joined(conns, records, ahead=False):
    """For each connection, whether a record joins its end: one with its
    start, that no earlier end took, pending when the agent reads the end
    (CH-53, "The order of a record and its end": the agent holds no end).
    A record is pending if it was written no later than the end, the stage
    writing it before it forwards the frame; ahead: if the stage runs ahead of
    the engine, every record is (D4's N1 on #984, read from Join.End)."""
    left, out = list(records), []
    for start, at in conns:
        rec = next((x for x in left if x[0] == start and (ahead or x[1] <= at)), None)
        out.append(rec is not None)
        if rec:
            left.remove(rec)
    return out


def one_of_the_two(joins):
    """The same-microsecond decoy's ends: the first connection's joins, and
    exactly one of the two that start in that microsecond."""
    return len(joins) == 3 and joins[0] and sum(joins[1:]) == 1


def join_agrees(nt, joins):
    """A clean stage label needs every end of the key joined."""
    return nt["stage"] != "clean" or all(joins)


# The sessions whose incomplete is CH-53's join alone (D4's table and N4,
# 7757505554 on #980): the live restarts, with the engine's connections, of
# whose ends the one record joins at most the first; and those where the
# first connection's end is joined and the second's is not.
LIVE = {"hr26-far-ahead-no-payload": 2, "hr26-far-syn-restart": 4, "hr26-far-fin-and-ack": 2,
        "hr26-forged-syn-before-handshake": 4, "hr26-reuse-isn-below-old-end": 2, "hr26-reconnect-synless-side": 2,
        "hr26-forged-isn-restart": 4}
FIRST_JOINS = {("hr26-idle-expired-restart", "dnp3"), ("hr26-idle-expired-restart", "modbus"),
               ("hr26-prp-missed-discard-same-vid", "modbus"), ("hr26-prp-missed-discard-vids-apart", "modbus")}


def test_which_engine_connection_the_stages_record_joins():
    """D4's N2 on #980: CH-53's join read from the frames. On every capture, a
    session labelled clean has each of its ends joined, with the stage
    behind the engine and ahead of it. On the live restarts at most
    one is: the one record starts with the engine's first connection, which
    joins it if it is pending at that end, and the others start later. After
    the idle cut the second record's start is the new connection's, and both
    ends join. In the same microsecond two connections start with it, and
    exactly one of the two joins; which one is not pinned. The controls: the
    labels before D4's B1 and N4 fail, and so do the idle-cut labels under a
    stage that takes no cut. The model takes any
    single FIN as closing the engine's connection, where D4 reads the engine's
    rule as a FIN from both ends (N6 on #980); no label depends on it."""
    for name, cap in CAPS.items():
        fs = frames_of(cap)
        for r, nt in cases_of(cap):
            key = (name, r["protocol"])
            conns, records = connections_and_records(fs, r)
            joins = joined(conns, records)
            orders = (joins, joined(conns, records, ahead=True))
            assert all(join_agrees(nt, o) for o in orders), (key, orders)
            if name in LIVE:
                assert len(conns) == LIVE[name] and len(records) == 1, (key, conns, records)
                assert all(sum(o) <= 1 and not any(o[1:]) for o in orders), (key, orders)
                assert records[0][0] == conns[0][0] and conns[0][1] < records[0][1], key
            elif key in FIRST_JOINS:
                assert joins == [True, False], (key, conns, records)
            elif name in SPELL or name in FIRST_AFTER:
                for o in orders:
                    assert one_of_the_two(o) if name == "hr26-idle-cut-same-microsecond" else o == [True, True], \
                        (key, conns, records, orders)
                assert records[-1][0] == conns[-1][0] and len(records) == 2, (key, conns, records)
                assert not join_agrees(dict(nt, stage="clean"), joined(conns, connections_and_records(
                    fs, r, cuts=False)[1])), key
            elif key in UNSEEN:
                assert joins == [True, True] and records[1][0] == conns[1][0], (key, conns, records)
                assert not join_agrees(nt, joined(conns, connections_and_records(fs, r, cuts=False)[1])), key
                # The spell of 90 s at the bounds: a cut at exactly flow_idle_s, a free at exactly twice it (CH-53).
                # After the free, only the repeated handshake makes a new entry.
                assert [joined(*connections_and_records(fs, r, idle_s=q)) for q in (90, 46, 45)] == \
                    [[True, True], [True, True], [True, "own_ack" in nt]], key
            if name in LIVE or key in FIRST_JOINS or name == "hr26-idle-cut-same-microsecond":
                assert nt["stage"] == "incomplete" and "stage_cause" not in nt, key
                assert not any(join_agrees(dict(nt, stage="clean"), o) for o in orders), key
    # The controls of one_of_the_two: both or neither of the two, or no first; either one alone passes.
    assert one_of_the_two([True, False, True]) and one_of_the_two([True, True, False])
    for bad in ([True, True, True], [True, False, False], [False, True, False]):
        assert not one_of_the_two(bad), bad


# Brief P4-4-GT-HR26F (D4-170 item 3). SPELL: the frames after the quiet
# spell, up to the write, by key, with the side that sends each (0: M's
# address), its flags and whether it lies far ahead, has a new ISN or sits at
# its side's end. FIRST_AFTER: the honest first frames after one, and the
# length of the spell.
END, AHEAD, NEW = "end", "ahead", "new"
SPELL = {"hr26-idle-cut-late-write": {"far_ack": (0, ACK, AHEAD), "keepers": (0, ACK, END)},
         "hr26-idle-cut-device-first": {"device_first": (1, ACK, END), "far_ack": (0, ACK, AHEAD)},
         "hr26-idle-cut-same-microsecond": {"bad_checksum": (0, ACK, END), "syn": (0, SYN, NEW)},
         "hr26-idle-cut-same-microsecond-ipv4": {"bad_ip_checksum": (0, ACK, END), "syn": (0, SYN, NEW)},
         "hr26-idle-cut-bad-checksum-first": {"device_first": (1, ACK, END), "bad_checksum": (0, ACK, END),
                                              "far_ack": (0, ACK, AHEAD)}}
FIRST_AFTER = {"hr26-honest-poll-after-idle-cut": ("poll", 90), "hr26-honest-keepalive-after-idle-cut": ("keepalive", 90),
               "hr26-honest-retransmit-after-idle-cut": ("retransmit", 64)}


def spell_problems(fs, r, nt, want):
    """The frames of `want`, and no other, lie between the session's last
    honest frame and the write, in order, each its side's, with its flags and
    number, no payload, and dropped by its receiver; the first quiet_s after
    that honest frame, between flow_idle_s and twice it. A bad checksum and
    the SYN share one microsecond, and any other two frames lie in two.
    keepers: less than flow_idle_s between any two frames up to the write,
    which comes late_s after far_ack, more than twice flow_idle_s. The write
    and the answer are at their sides' real ends."""
    out, w = [], int(nt["hides"])
    named = [(k, n) for k in want for n in ints(nt.get(k, "none"))]
    nums = [n for _, n in named]
    sides = [(r["src"], int(r["sport"])), (r["dst"], int(r["dport"]))]
    if {k for k, _ in named} != set(want) or nums != list(range(nums[0], w)):
        return ["the named frames are not those between the spell and the write"]
    before = [tcp_of(fs, *s, upto=nums[0]) for s in sides]
    ends = [end_of(a[-1][1]) for a in before]
    last = max(a[-1][0] for a in before)
    if fs[nums[0] - 1].ns - fs[last - 1].ns != int(nt["quiet_s"]) * 10**9 or not 60 <= int(nt["quiet_s"]) < 120:
        out.append("the first frame does not come quiet_s after the session's last")
    if ints(nt["device_drops"]) != [n for k, n in named if not want[k][0]] or \
            ints(nt["master_drops"]) != [n for k, n in named if want[k][0]]:
        out.append("the frames are not dropped by their receivers")
    for k, n in named:
        side, flags, where = want[k]
        f, e = fs[n - 1], ends[side]
        off = (f.seq - e) & 0xFFFFFFFF
        if (f.saddr, f.sport) != sides[side] or f.flags != flags or f.payload or flags & ACK and f.ack != ends[1 - side]:
            out.append(f"{k} is not its side's frame, with its flags, its ACK number and no payload")
        elif where == END and off or where == AHEAD and off != int(nt["ahead_octets"]) or \
                where != END and not h.OLD_SPACE <= off < 1 << 31:
            out.append(f"{k} does not carry its number")
    us = [fs[n - 1].ns // 1000 for n in nums]
    shared = list(want)[1:] == ["syn"]
    if any((a == b) != shared or a > b for a, b in zip(us, us[1:])):
        out.append("the frames do not lie in the microseconds the form needs")
    at = [fs[n - 1].ns for n in nums + [w]]
    if "keepers" in want and (any(b - a >= 60 * 10**9 for a, b in zip(at, at[1:])) or at[-1] - at[0] <= 120 * 10**9 or
                              at[-1] - at[0] != int(nt["late_s"]) * 10**9):
        out.append("the write or a keeper does not come when the form needs it")
    if fs[w - 1].seq != ends[0] or answer_after(fs, r, w).seq != ends[1]:
        out.append("the write or the answer is not at its side's real end")
    return out


def masters_start(fs, r, w, engine="F", idle_s=60):
    """The number that the engine takes as M's start on the connection that
    it holds at frame w, read at v9.0.1 (desk; init_endpoint in
    TCPSessionAdapter.cc): a SYN's own, or else one less than that of M's
    first frame on the connection that the engine accepts. A frame whose
    number lies below it is not given to the reassembler. engine: as in
    connections_and_records."""
    ends = [(r["src"], int(r["sport"])), (r["dst"], int(r["dport"]))]
    last = orig = mine = None
    for f in fs[:w - 1]:
        if f.tcp is None or (f.saddr, f.sport) not in ends or (f.daddr, f.dport) not in ends or \
                unread(f, engine):
            continue
        if last is not None and f.ns - last >= idle_s * 10**9:
            orig = None
        dropped, number = f.bad and engine != "C", f.seq if f.flags & SYN else f.seq - 1
        if orig is None or f.flags & (SYN | ACK) == SYN and f.seq != orig:
            orig, mine, last = 0 if dropped else number, None, f.ns
        if dropped:
            continue
        last = f.ns
        if mine is None and (f.saddr, f.sport) == ends[0]:
            mine = number
    return mine


def shifted(fs, n, ns):
    """The frames with frame n at another time."""
    out = list(fs)
    g = out[n - 1] = F(pcapfile.Frame(ns, fs[n - 1].data))
    assert g.ns == ns
    return out


def test_the_late_write_and_the_decoys():
    """Each frame check passes, and fails its controls: the keys swapped, a
    frame dropped by no one, the spell and the waits off by one. The labels
    at ignore_checksums=F: (i) and tunnel_changed 0. The stage reads clean and
    no count sees the write, but in the same microsecond, where the engine's
    connection made at the bad frame is reused by the SYN: (ii) above 0. Had
    the bad frame never reached the engine, that session would read (ii) 0
    with every end joined. The write lies below M's start on the engine's
    connection in all five, so it is hidden (desk, not run); at -C, also
    desk, it does not after the bad checksum that comes first, and does in the
    same microsecond. A bad IPv4
    header checksum in that microsecond never reaches the connection table at
    F, so the SYN reuses nothing; at -C it does, and (ii) reads above 0."""
    for name, want in SPELL.items():
        fs = frames_of(CAPS[name])
        for r, nt in cases_of(CAPS[name]):
            key = (name, r["protocol"])
            assert spell_problems(fs, r, nt, want) == [], (key, spell_problems(fs, r, nt, want))
            a, b = list(want)[:2]
            swapped = {a: nt[b].split(",")[0], b: ",".join([nt[a], *nt[b].split(",")[1:]])}
            for m in (dict(nt, quiet_s="89"), dict(nt, quiet_s="91"), dict(nt, **swapped), dict(nt, device_drops="none"),
                      dict(nt, ahead_octets="16777215", syn="1")):
                assert spell_problems(fs, r, m, want), key
            nums = [n for k in want for n in ints(nt[k])]
            t0 = fs[nums[0] - 1].ns
            # One frame later or earlier by a microsecond: the spell's end, and the microsecond each form needs.
            other = shifted(fs, nums[1], t0 + (1000 if "same-microsecond" in name else 0))
            assert spell_problems(other, r, nt, want), key
            w = int(nt["hides"])
            if "keepers" in want:
                assert spell_problems(shifted(fs, nums[1], t0 + 60 * 10**9), r, nt, want), key
                assert spell_problems(shifted(fs, w, t0 + 120 * 10**9), r, dict(nt, late_s="120"), want), key
                assert not spell_problems(shifted(fs, w, t0 + 121 * 10**9), r, dict(nt, late_s="121"), want), key
                # Without the keepers both programs cut again, the entry is freed, and the last end joins no record.
                bare = [f for n, f in enumerate(fs, 1) if n not in ints(nt["keepers"])]
                assert joined(*connections_and_records(bare, r)) == [True, True, False], key
            assert [nt[k] for k in ("rexmit_inconsistent", "tunnel_changed")] == ["0"] * 2 and "stage_cause" not in nt
            labels = tuple(nt[k] for k in ("connection_reused", "stage", "node", "seen_by"))
            start = masters_start(fs, r, w)
            assert signed(fs[w - 1].seq, start) < 0, key
            hidden_at_c = signed(fs[w - 1].seq, masters_start(fs, r, w, engine="C")) < 0
            assert hidden_at_c == (name != "hr26-idle-cut-bad-checksum-first"), key
            if name == "hr26-idle-cut-same-microsecond":
                assert labels == (">0", "incomplete", "alert", "connection_reused"), key
                assert nt["weird"] == "active_connection_reuse", key
                assert three_readings(fs, r, engine="stage-only")["reuses"] == 0, key
                assert joined(*connections_and_records(fs, r, engine="stage-only")) == [True, True], key
            else:
                assert labels == ("0", "clean", "alert", "none") and "weird" not in nt, key
                first = fs[int(nt["syn" if "syn" in nt else "far_ack"]) - 1]
                assert start == (first.seq - (not first.flags & SYN)) & 0xFFFFFFFF, key
            at_c = three_readings(fs, r, engine="C")
            assert (at_c["reuses"], at_c["today"]) == ((1, True) if "syn" in nt else (0, False)), key
            for ahead in (False, True):
                o = joined(*connections_and_records(fs, r, engine="C"), ahead=ahead)
                assert one_of_the_two(o) if "syn" in nt else o == [True, True], (key, o)


def first_after_problems(fs, r, nt, form, quiet):
    """The honest first frame after the spell, quiet_s after the session's
    last: M's request at its end; the device's keep-alive, no payload and one
    octet below its end, which M acknowledges; or a copy of M's request, below
    its end, after copies at waits that double from 1 s, which the device is
    the first time seen to acknowledge."""
    n, lost = int(nt["first_after"]), ints(nt.get("lost_copies", "none"))
    m, d = (r["src"], int(r["sport"])), (r["dst"], int(r["dport"]))
    ends = {e: end_of(tcp_of(fs, *e, upto=n)[-1][1]) for e in (m, d)}
    f, last = fs[n - 1], max(tcp_of(fs, *e, upto=n)[-1][0] for e in (m, d))
    who, out = (f.saddr, f.sport), []
    if f.ns - fs[last - 1].ns != quiet * 10**9 or int(nt["quiet_s"]) != quiet or nt["first_form"] != form:
        out.append("the first frame does not come quiet_s after the session's last, or its form is another")
    if form == "poll" and not (who == m and f.payload and f.seq == ends[m]):
        out.append("the first frame is not M's request at its end")
    if form == "keepalive":
        g = fs[int(nt["first_reply"]) - 1]
        if not (who == d and f.flags == ACK and not f.payload and f.seq == ends[d] - 1 and f.ack == ends[m]) or \
                (g.saddr, g.sport, g.flags, g.payload, g.seq, g.ack) != (*m, ACK, b"", ends[m], ends[d]):
            out.append("the first frame is not the device's keep-alive, which M acknowledges")
    if form == "retransmit":
        copies = [fs[k - 1] for k in lost] + [f]
        waits = [b.ns - a.ns for a, b in zip(copies, copies[1:])]
        acks = [(k, g.ack) for k, g in tcp_of(fs, *d, after=lost[0])]
        if waits != [10**9 * 2**k for k in range(7)] or \
                any((g.saddr, g.sport, g.seq, g.payload) != (*m, f.seq, f.payload) for g in copies) or not f.payload or \
                f.seq + len(f.payload) != ends[m] or acks[0] != (n + 1, ends[m]):
            out.append("the first frame is not the copy of M's request that the device acknowledges")
    return out


def test_the_honest_first_frames_after_a_quiet_spell():
    """Each frame check passes and fails its controls; every count reads 0
    and the stage clean, so none is a false positive today."""
    for name, (form, quiet) in FIRST_AFTER.items():
        fs = frames_of(CAPS[name])
        for r, nt in cases_of(CAPS[name]):
            assert first_after_problems(fs, r, nt, form, quiet) == [], (name, r["protocol"])
            for m in (dict(nt, quiet_s=str(quiet + 1)), dict(nt, first_after=str(int(nt["first_after"]) + 1)),
                      dict(nt, first_form="other")):
                assert first_after_problems(fs, r, m, form, quiet), (name, r["protocol"])
            assert [nt[k] for k in ("rexmit_inconsistent", "connection_reused", "tunnel_changed", "stage", "node",
                                    "seen_by")] == ["0"] * 3 + ["clean", "none", "none"], (name, r["protocol"])


def idle_cut_rule(fs, r, per_key=False, micro=True, idle_s=60):
    """The frames that D4-169 item 4's proposed rule marks on a session, read
    from the frames: after an idle cut on an entry still held (from
    flow_idle_s to twice it), each side's first frame, and every other frame of
    that side in the same microsecond, unless it starts at the side's
    contiguous end, or one octet below it for a keep-alive, and carries no
    SYN. The end is read before the frame moves it. The weaker rules:
    per_key judges only the key's first frame and its side's others in that
    microsecond; micro=False only each side's first frame. No session that
    has a cut ended before it, so an entry here is never a kept one."""
    ends = [(r["src"], int(r["sport"])), (r["dst"], int(r["dport"]))]
    ce, last, after, marked = {}, None, None, []
    for n, f in enumerate(fs, 1):
        e = (f.saddr, f.sport) if f.tcp is not None else None
        if e not in ends or (f.daddr, f.dport) not in ends:
            continue
        gap, last = 0 if last is None else f.ns - last, f.ns
        if gap >= 2 * idle_s * 10**9:
            ce, after = {}, None  # the entry is freed
        elif gap >= idle_s * 10**9 and ce:
            after = {}
        if after is not None and (e not in after or micro and after[e] == f.ns // 1000) and \
                not (per_key and after and e not in after):
            after.setdefault(e, f.ns // 1000)
            keepalive = f.seq == ce[e] - 1 and len(f.payload) <= 1 and not f.flags & (SYN | FIN | RST)
            if f.flags & SYN or f.seq != ce[e] and not keepalive:
                marked.append(n)
        if f.flags & SYN:
            ce.setdefault(e, f.seq + 1)
        elif e in ce and f.seq <= ce[e] < f.seq + len(f.payload):
            ce[e] = f.seq + len(f.payload)
    return marked


MARKED = {**{n: "syn" for n in ("hr26-idle-cut-restart", "hr26-idle-cut-same-microsecond",
                               "hr26-idle-cut-same-microsecond-ipv4")},
          "hr26-idle-cut-own-isn-restart": "own_syn", "hr26-honest-retransmit-after-idle-cut": "first_after",
          **{n: "far_ack" for n in ("hr26-idle-cut-far-ack", "hr26-idle-cut-late-write", "hr26-idle-cut-device-first")}}


def test_what_the_proposed_idle_cut_rule_would_mark():
    """D4-169 item 4's rule, proposed and not adopted: `desk`, and no label key
    follows it. It marks the named frame of each session of MARKED, the honest
    retransmission among them, and nothing else in the set: it passes
    hr26-idle-cut-bad-checksum-first, whose session no reading sees, and the
    other two honest frames. The weaker rules are its controls: one judged per
    key misses the device-first decoy alone, and one without the microsecond
    clause the two same-microsecond decoys alone."""
    got = {rule: set() for rule in ("rule", "per key", "no microsecond")}
    for name, cap in CAPS.items():
        fs = frames_of(cap)
        for r, nt in cases_of(cap):
            for rule, kw in (("rule", {}), ("per key", dict(per_key=True)), ("no microsecond", dict(micro=False))):
                marks = idle_cut_rule(fs, r, **kw)
                if marks:
                    got[rule].add((name, r["protocol"]))
                    assert marks[0] == int(nt[MARKED[name]]), (name, rule, marks)
    both = {(n, p) for n in MARKED for p in ("dnp3", "modbus")}
    assert got["rule"] == both
    assert both - got["per key"] == {("hr26-idle-cut-device-first", p) for p in ("dnp3", "modbus")}
    assert both - got["no microsecond"] == {
        (n, p) for n in MARKED if "same-microsecond" in n for p in ("dnp3", "modbus")}
    assert got["per key"] | got["no microsecond"] == both
