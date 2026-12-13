"""Self-tests of the idx set (D6, brief P4-4-RIG-IDX). Stdlib only and no
tshark, so they run in the pytest job; tshark's half is a6-gt-pcap.yml's
`kinds` job (kinds_idx_tshark.py). test_kinds_more.py checks the committed
hashes, labels and SOURCE.md rows of every MORE kind, idx with them.

Each frame is read back from its octets by a parser written here, apart from
the builder's encapsulations: Ethernet, its tags, an MPLS stack, a PPPoE
session, IPv4, GRE and the IPv4 inside it."""

import collections
import ipaddress
import struct

import kinds
import kinds_idx
import synth
from test_kinds import note, rows_of

NET = ipaddress.ip_network("192.0.2.0/24")
CAPS = {c.name: c for c in kinds.build(("idx",))}


def u16(b, i):
    return struct.unpack("!H", b[i:i + 2])[0]


def decap(d):
    """A frame's tags [(TPID, VID)], MPLS labels, PPPoE session, outer IPv4
    header (GRE's) and the IPv4 packet it carries, from its octets."""
    off, tags = 12, []
    while u16(d, off) in (0x8100, 0x88A8, 0x9100):
        tags.append((u16(d, off), u16(d, off + 2) & 0x0FFF))
        off += 4
    et, off = u16(d, off), off + 2
    labels, session, outer = [], None, None
    if et == 0x8847:
        while True:
            e = struct.unpack("!I", d[off:off + 4])[0]
            labels.append(e >> 12)
            off += 4
            if e & 0x100:
                break
    elif et == 0x8864:
        vt, code, session, length = struct.unpack("!BBHH", d[off:off + 6])
        assert (vt, code, u16(d, off + 6)) == (0x11, 0, 0x0021) and length == u16(d, off + 10) + 2
        off += 8
    else:
        assert et == 0x0800
    ip = d[off:off + u16(d, off + 2)]
    if ip[9] == 47:
        ihl = (ip[0] & 0x0F) * 4
        outer, ip = ip[:ihl], ip[ihl:]
        assert ip[:4] == struct.pack("!HH", 0, 0x0800)
        ip = ip[4:4 + u16(ip, 6)]
    return tags, labels, session, outer, ip


def l4_sum_ok(ip, seg):
    pseudo = ip[12:20] + struct.pack("!BBH", 0, ip[9], len(seg))
    return synth.checksum(pseudo + seg) == 0


def test_every_checksum_is_good_and_every_address_a_test_one():
    """Every IPv4 header, outer and inner, and every TCP segment and UDP
    datagram, a fragmented one once reassembled, checks; every address is
    TEST-NET-1's and every MAC locally administered."""
    for name, cap in CAPS.items():
        parts = collections.defaultdict(dict)
        for i, fr in enumerate(cap.frames, 1):
            d = fr.data
            assert d[0] & 0x02 and d[6] & 0x02, f"{name} {i}: MACs"
            _, _, _, outer, ip = decap(d)
            for h in ([outer] if outer else []) + [ip[:(ip[0] & 0x0F) * 4]]:
                assert synth.checksum(h) == 0, f"{name} {i}: IPv4 header"
                for a in (h[12:16], h[16:20]):
                    assert ipaddress.ip_address(a) in NET, f"{name} {i}"
            ihl, flags = (ip[0] & 0x0F) * 4, u16(ip, 6)
            if flags & 0x3FFF:  # MF or an offset: a fragment
                parts[(ip[12:20], u16(ip, 4))][(flags & 0x1FFF) * 8] = (ip, flags & 0x2000)
            else:
                assert l4_sum_ok(ip, ip[ihl:]), f"{name} {i}: L4 checksum"
        for (_, ident), got in parts.items():
            offs = sorted(got)
            whole = b"".join(got[o][0][(got[o][0][0] & 0x0F) * 4:] for o in offs)
            assert offs[0] == 0 and not got[offs[-1]][1] and all(got[o][1] for o in offs[:-1]), name
            assert l4_sum_ok(got[0][0], whole), f"{name}: the reassembled datagram's checksum"


def tcp(cap, n):
    """(sender, seq, payload) of frame n's TCP segment."""
    ip = decap(cap.frames[n - 1].data)[4]
    t = ip[(ip[0] & 0x0F) * 4:]
    return ip[12:16], struct.unpack("!I", t[4:8])[0], t[(t[12] >> 4) * 4:]


def case_of(cap):
    return note(next(r for r in rows_of(cap) if r["kind"] == "case"))


def test_each_split_pdu_has_its_function_code_where_the_label_says():
    """tcp-split and tcp-gap-filled: the two segments are the client's, abut
    in sequence space, and code_in is the one holding the PDU's octet at
    code_offset, which is the function code (3 or 16; DNP3 5)."""
    for name in ("idx-modbus-write-split", "idx-dnp3-request-split", "idx-dnp3-gap-filled"):
        cap = CAPS[name]
        nt = case_of(cap)
        segs = sorted((tcp(cap, int(n)) + (int(n),) for n in next(r for r in rows_of(cap) if r["kind"] == "case")
                       ["frames"].split(",")), key=lambda s: s[1])
        (src_a, seq_a, pay_a, n_a), (src_b, seq_b, pay_b, n_b) = segs
        assert src_a == src_b and seq_a + len(pay_a) == seq_b, name
        off = int(nt["code_offset"])
        assert off == kinds_idx.CODE_OFFSET["modbus" if "modbus" in name else "dnp3"] and off < len(pay_a), name
        assert int(nt["code_in"]) == n_a and (pay_a + pay_b)[off] == (16 if "modbus" in name else 5), name
        assert int(nt["completes"]) == max(n_a, n_b), name
        if name == "idx-dnp3-gap-filled":
            assert (int(nt["out_of_order"]), int(nt["fills"])) == (n_b, n_a) and n_b < n_a


def test_each_unanswered_request_waits_past_the_timeout_for_the_next():
    for name in ("idx-dnp3-timeout-tcp", "idx-dnp3-timeout-udp"):
        cap = CAPS[name]
        nt = case_of(cap)
        gap = cap.frames[int(nt["next"]) - 1].ns - cap.frames[int(nt["unanswered"]) - 1].ns
        assert gap == int(nt["after_ms"]) * 1_000_000 > int(nt["sa_reply_timeout_ms"]) * 1_000_000, name
        functions = [r for r in rows_of(cap) if r["kind"] == "function"]
        assert [(r["frames"].split(",")[0], r["sa"]) for r in functions] == [(nt["unanswered"], ""), (nt["next"], "none")]


def test_the_fragments_and_the_encapsulations_are_the_octets_the_labels_state():
    nt = case_of(CAPS["idx-udp-ip-fragments"])
    first, rest = (decap(CAPS["idx-udp-ip-fragments"].frames[int(nt[k]) - 1].data)[4] for k in ("first", "non_first"))
    assert u16(first, 6) == 0x2000 and u16(rest, 6) & 0x2000 == 0 and u16(rest, 6) & 0x1FFF > 0
    assert u16(first, 4) == u16(rest, 4) == int(nt["ip_id"], 0) and len(first) == 1500
    for name, cap in CAPS.items():
        nt, server = case_of(cap), rows_of(cap)[0]["dst"]
        if nt["form"] not in ("tags", "mpls", "pppoe", "gre"):
            continue
        seen = set()
        for fr in cap.frames:
            tags, labels, session, outer, ip = decap(fr.data)
            up = str(ipaddress.ip_address(ip[16:20])) == server
            seen.add({"tags": lambda: (",".join("0x%04x" % t for t, _ in tags), ",".join(str(v) for _, v in tags)),
                      "mpls": lambda: (up, ",".join(map(str, labels))),
                      "pppoe": lambda: "0x%04x" % session,
                      "gre": lambda: ",".join(sorted(str(ipaddress.ip_address(a)) for a in (outer[12:16], outer[16:20])))}
                     [nt["form"]]())
        want = {"tags": {(nt.get("tpids"), nt.get("vids"))},
                "mpls": {(True, nt.get("labels_to_server")), (False, nt.get("labels_to_client"))},
                "pppoe": {nt.get("session")}, "gre": {nt.get("outer")}}[nt["form"]]
        assert seen == want, name


def test_the_two_vlans_hold_one_five_tuple_and_two_sessions():
    cap = CAPS["idx-tuple-two-vlans"]
    flows = [r for r in rows_of(cap) if r["kind"] == "flow"]
    assert [note(r)["vlan"] for r in flows] == ["10", "20"]
    assert len({(r["src"], r["sport"], r["dst"], r["dport"], r["l4"]) for r in flows}) == 1
    by_vlan = collections.defaultdict(set)
    for r in flows:
        for n in r["frames"].split(","):
            tags, _, _, _, _ = decap(cap.frames[int(n) - 1].data)
            by_vlan[note(r)["vlan"]].add((tags[0][1], cap.frames[int(n) - 1].data[6:12]))
    assert {v: {t for t, _ in s} for v, s in by_vlan.items()} == {"10": {10}, "20": {20}}
    assert not {m for _, m in by_vlan["10"]} & {m for _, m in by_vlan["20"]}


def test_no_frame_ends_in_a_prp_suffix():
    """The frame stage's legs leave out every frame with an RCT (findRCT), so
    none of these may end in PRP's suffix 88FBh by chance."""
    for name, cap in CAPS.items():
        assert not any(fr.data[-2:] == b"\x88\xfb" for fr in cap.frames), name
