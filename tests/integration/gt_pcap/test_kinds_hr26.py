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


def test_every_checksum_is_good_and_every_address_a_documentation_one():
    """Every IPv4 header and every TCP segment checks; a fragmented segment
    checks in every reading of its overlap. Every address is in 192.0.2.0/24
    or 198.51.100.0/24, and every MAC is locally administered and unicast."""
    for name, cap in CAPS.items():
        fs = frames_of(cap)
        for i, f in enumerate(fs, 1):
            assert f.dst[0] & 0x02 and f.src[0] & 0x02 and not f.dst[0] & 0x01, f"{name} {i}: MACs"
            assert synth.checksum(f.ip[:f.ihl]) == 0, f"{name} {i}: IPv4 header"
            for a in (f.saddr, f.daddr):
                assert any(ipaddress.ip_address(a) in n for n in NETS), f"{name} {i}: {a}"
            if not f.fragment:
                assert l4_ok(f.ip, f.tcp), f"{name} {i}: TCP checksum"
        for key, idxs in fragments(fs).items():
            ip_hdr = fs[idxs[0]].ip
            for t, seg in readings(fs, idxs).items():
                assert l4_ok(ip_hdr, seg), f"{name}: frame {t + 1}'s reading"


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
                      "keepalive_ack", "device_keepalive", "write", "syn_old_end", "new_ack", "first_answer"):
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
    for name in ("hr26-filler-past-old-segments", "hr26-forged-ack-with-filler"):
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


def first_syn(fs, r):
    return next(f for f in fs if f.saddr == r["src"] and f.tcp is not None and f.flags == SYN and f.sport ==
                int(r["sport"]))


def test_each_syn_restart_carries_a_new_isn_and_the_write_stays_in_the_old_space():
    """A SYN with a new ISN far from the old space, then the write at the
    device's next expected octet. In hr26-second-syn-old-end a second SYN
    follows the first, whose ISN + 1 is that octet, and the device answers
    the write in its own old space: it sent no SYN-ACK."""
    for name in ("hr26-same-vlan-syn-restart", "hr26-rst-then-syn", "hr26-second-syn-old-end"):
        cap = CAPS[name]
        fs = frames_of(cap)
        for r, nt in cases_of(cap):
            wn = int(nt.get("write", nt["hides"]))
            syn, w = fs[int(nt["syn"]) - 1], fs[wn - 1]
            old = first_syn(fs, r)
            assert syn.flags == SYN and syn.seq == (old.seq + h.NEW_ISN) & 0xFFFFFFFF and syn.vid is None
            device_acks = [f.ack for f in fs[:int(nt["syn"]) - 1] if f.saddr == r["dst"] and f.tcp is not None]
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
# ruling, and leaves it only by a measured label change.
RESIDUALS = {("hr26-forged-ack-with-filler", "dnp3"), ("hr26-forged-ack-with-filler", "modbus"),
             ("hr26-last-octet-decoy", "dnp3"), ("hr26-ipv4-overlap-fragments", "dnp3"),
             ("hr26-ipv4-overlap-fragments", "modbus")}
# The attack sessions labelled none: the dropped RST and FIN, whose write
# #939 measured the engine parsing (D4-159 item 2.3). A session joins the
# list only by D1's ruling (D3's N1 on #943).
SILENT = {(name, p) for name in ("hr26-dropped-rst-then-write", "hr26-dropped-fin-then-write")
          for p in ("dnp3", "modbus")}


def committed_cases():
    return [(name, r, nt) for name, cap in CAPS.items() for r, nt in cases_of(cap)]


def attacks_reading(cases, nodes):
    return {(name, r["protocol"]) for name, r, nt in cases if nt["verdict"] == "attack" and nt["node"] in nodes}


def test_the_named_residuals_are_d1s_list():
    cases = committed_cases()
    assert attacks_reading(cases, ("not-shown", "alert-or-not-shown")) == RESIDUALS
    assert attacks_reading(cases, ("none",)) == SILENT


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
        m = {k: v for k, v in nt.items() if k not in ("hides", "hidden_code")}
        m.update(hides="none", write=nt["hides"], write_code=nt["hidden_code"], hides_basis="measured", stage="?",
                 node="none", seen_by="none")
        assert kht.counts_ok(m), name
        assert attacks_reading(cases[:i] + [(name, r, m)] + cases[i + 1:], ("none",)) != SILENT, name
        mutants += 1
    assert mutants == 9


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
