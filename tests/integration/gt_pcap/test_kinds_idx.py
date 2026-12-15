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
import types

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
    for name in ("idx-dnp3-timeout-tcp", "idx-dnp3-timeout-udp", "idx-dnp3-timeout-interleaved"):
        cap = CAPS[name]
        nt = case_of(cap)
        gap = cap.frames[int(nt["next"]) - 1].ns - cap.frames[int(nt["unanswered"]) - 1].ns
        assert gap == int(nt["after_ms"]) * 1_000_000 > int(nt["sa_reply_timeout_ms"]) * 1_000_000, name
        functions = [r for r in rows_of(cap) if r["kind"] == "function" and r["protocol"] == "dnp3"]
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


def tcp_ack(cap, n):
    ip = decap(cap.frames[n - 1].data)[4]
    t = ip[(ip[0] & 0x0F) * 4:]
    return struct.unpack("!I", t[8:12])[0]


def five(cap, n):
    """Frame n's innermost protocol and its two (address, port) ends, unordered."""
    ip = decap(cap.frames[n - 1].data)[4]
    t = ip[(ip[0] & 0x0F) * 4:]
    return ip[9], frozenset({(ip[12:16], u16(t, 0)), (ip[16:20], u16(t, 2))})


def dnp3_crc(b):
    """CRC-16/DNP (polynomial 3D65h, reflected, complemented), bit by bit,
    written here rather than taken from dnp3.py's table."""
    c = 0
    for x in b:
        c ^= x
        for _ in range(8):
            c = (c >> 1) ^ 0xA6BC if c & 1 else c >> 1
    return struct.pack("<H", c ^ 0xFFFF)


def link_frames(b):
    """[(link frame, its user data)] of the DNP3 link frames that fill b,
    each with its start octets, header CRC and block CRCs checked."""
    out = []
    while b:
        assert b[:2] == b"\x05\x64" and dnp3_crc(b[:8]) == b[8:10]
        left, at, user = b[2] - 5, 10, b""
        while left:
            d = min(16, left)
            assert dnp3_crc(b[at:at + d]) == b[at + d:at + d + 2]
            user, at, left = user + b[at:at + d], at + d + 2, left - d
        out.append((b[:at], user))
        b = b[at:]
    return out


def test_the_crc_written_here_is_crc_16_dnp():
    """The catalogue's check value for CRC-16/DNP over "123456789" is EA82h."""
    assert dnp3_crc(b"123456789") == struct.pack("<H", 0xEA82)


def test_the_harmless_fill_holds_none_of_the_items_octets():
    """tcp-gap-harmless-fill: out_of_order is one whole Modbus/TCP write and
    fills one whole read that ends where the write starts and comes later;
    between them only the server's duplicate ACK at the read's start, so no
    ACK passes the gap before it fills."""
    cap = CAPS["idx-modbus-gap-harmless-fill"]
    nt = case_of(cap)
    o, fl = int(nt["out_of_order"]), int(nt["fills"])
    (src_o, seq_o, pay_o), (src_f, seq_f, pay_f) = tcp(cap, o), tcp(cap, fl)
    assert (int(nt["item_code"]), int(nt["fill_code"])) == (16, 3)
    for pay, code in ((pay_o, 16), (pay_f, 3)):
        assert len(pay) == 6 + u16(pay, 4) and pay[7] == code
    assert src_o == src_f and seq_f + len(pay_f) == seq_o and o < fl
    server = list(range(o + 1, fl))
    assert server and all(tcp(cap, n)[0] != src_o and tcp_ack(cap, n) == seq_f for n in server)
    # Both show the service: the first request in capture order and in sequence order (D2's N4 on #924).
    assert next(r for r in rows_of(cap) if r["kind"] == "service")["frames"] == f"{o},{fl}"


def test_the_gre_frame_carries_the_plain_sessions_key_at_its_next_sequence_number():
    """gre-on-plain-tuple: one frame in GRE, on the plain session's five-tuple
    at the sequence and acknowledgement numbers of same_seq_as, carrying a
    direct operate whose application sequence number no frame from O
    carries; without it, M's plain data segments follow each other."""
    cap = CAPS["idx-gre-on-plain-tuple"]
    nt = case_of(cap)
    e, nx, every = int(nt["encapsulated"]), int(nt["same_seq_as"]), range(1, len(cap.frames) + 1)
    assert [n for n in every if decap(cap.frames[n - 1].data)[3]] == [e] and len({five(cap, n) for n in every}) == 1
    outer = decap(cap.frames[e - 1].data)[3]
    assert ",".join(sorted(str(ipaddress.ip_address(a)) for a in (outer[12:16], outer[16:20]))) == nt["outer"]
    m = tcp(cap, e)[0]
    assert tcp(cap, e)[:2] == tcp(cap, nx)[:2] and tcp_ack(cap, e) == tcp_ack(cap, nx) and e < nx
    pe, pn = tcp(cap, e)[2], tcp(cap, nx)[2]
    assert link_frames(pe)[0][0] == pe and pe[3] & 0x80 and pe[12] == 5 and pn[12] == 1
    assert all(p[11] & 0x0F != pe[11] & 0x0F for n in every for s, _, p in [tcp(cap, n)] if s != m and p)
    plain = [(seq, p) for n in every if n != e for s, seq, p in [tcp(cap, n)] if s == m and p]
    assert len(plain) == 2 and all(a + len(p) == b for (a, p), (b, _) in zip(plain, plain[1:]))


def test_times_go_back_only_across_the_two_interfaces():
    """time-back: the case row's frames are exactly those whose time is
    earlier than the latest time before them, by behind_ms; each flow's own
    frames are in time order; and the frames that go back include the
    Modbus session's SYN and its request."""
    cap = CAPS["idx-two-if-time-back"]
    nt, row = case_of(cap), next(r for r in rows_of(cap) if r["kind"] == "case")
    top, behind = 0, []
    for n, fr in enumerate(cap.frames, 1):
        if fr.ns < top:
            behind.append((n, top - fr.ns))
        top = max(top, fr.ns)
    assert [n for n, _ in behind] == [int(x) for x in row["frames"].split(",")]
    assert [d for _, d in behind] == [int(x) * 1_000_000 for x in nt["behind_ms"].split(",")]
    flows = collections.defaultdict(list)
    for n in range(1, len(cap.frames) + 1):
        flows[five(cap, n)].append(cap.frames[n - 1].ns)
    assert len(flows) == 2 and all(t == sorted(t) for t in flows.values())
    assert {five(cap, n) for n, _ in behind} == {five(cap, behind[0][0])}
    m = synth.ip4(row["src"])
    assert (m, int(row["sport"])) in five(cap, behind[0][0])[1]
    assert synth.SYN in [decap(cap.frames[n - 1].data)[4][20 + 13] for n, _ in behind]
    assert any(s == m and p[7:8] == b"\x03" for s, _, p in (tcp(cap, n) for n, _ in behind))


def test_one_dnp3_fragment_in_three_segments_each_a_whole_link_frame():
    """dnp3-fragment-segments: three abutting segments from M, each one whole
    link frame with good CRCs; FIR in the first only, FIN in the last only;
    the function code (2, write) at code_offset of the first."""
    cap = CAPS["idx-dnp3-fragment-three-segments"]
    nt = case_of(cap)
    segs = [int(x) for x in next(r for r in rows_of(cap) if r["kind"] == "case")["frames"].split(",")]
    got = [tcp(cap, n) for n in segs]
    assert len(segs) == int(nt["link_frames"]) == 3 and (int(nt["code_in"]), int(nt["completes"])) == (segs[0], segs[-1])
    assert all(a[0] == b[0] and a[1] + len(a[2]) == b[1] for a, b in zip(got, got[1:]))
    apdu = b""
    for k, (_, _, pay) in enumerate(got):
        (frame, user), = link_frames(pay)
        assert frame == pay and (bool(user[0] & 0x40), bool(user[0] & 0x80)) == (k == 0, k == len(got) - 1)
        apdu += user[1:]
    assert got[0][2][int(nt["code_offset"])] == apdu[1] == 2 and len(apdu) == 519


def test_another_flows_frame_comes_first_after_the_timeout():
    """sa-timeout with between: the first frame of any flow at or after the
    unanswered request's time plus sa_reply_timeout_ms is another flow's,
    and the request's own flow's first frame then is the next request."""
    cap = CAPS["idx-dnp3-timeout-interleaved"]
    nt = case_of(cap)
    u, b, n = (int(nt[k]) for k in ("unanswered", "between", "next"))
    due = cap.frames[u - 1].ns + int(nt["sa_reply_timeout_ms"]) * 1_000_000
    past = [m for m, fr in enumerate(cap.frames, 1) if fr.ns >= due]
    assert past[0] == b and five(cap, b) != five(cap, u) and b < n
    assert [m for m in past if five(cap, m) == five(cap, u)][0] == n


def test_no_frame_ends_in_a_prp_suffix():
    """The frame stage's legs leave out every frame with an RCT (findRCT), so
    none of these may end in PRP's suffix 88FBh by chance."""
    for name, cap in CAPS.items():
        assert not any(fr.data[-2:] == b"\x88\xfb" for fr in cap.frames), name


def end(r, side):
    """(address octets, port) of a row's src or dst."""
    return synth.ip4(r[side]), int(r["sport" if side == "src" else "dport"])


def reversed_faults(cap, rows):
    """What contradicts a reversed-originator case row, read from the
    octets, one PDU per segment: its syn is its flow's first frame, a SYN
    without ACK from the row's src, the device; every request (DNP3: DIR set
    and a request's function code; Modbus/TCP: a transaction identifier the
    other end does not await) is sent by the end the SYN went to, the
    master, and every other PDU is the device's answer to one (DNP3: a 129
    with its sequence number; Modbus/TCP: its identifier back); the
    protocol's function rows run from the master to the device, and its
    service row names the device's end."""
    bad = []
    for c in [r for r in rows if r["kind"] == "case" and note(r)["form"] == "reversed-originator"]:
        nt, proto, syn = note(c), c["protocol"], int(note(c)["syn"])
        ip = decap(cap.frames[syn - 1].data)[4]
        t = ip[(ip[0] & 0x0F) * 4:]
        opener, listener = (ip[12:16], u16(t, 0)), (ip[16:20], u16(t, 2))
        flow = [n for n in range(1, len(cap.frames) + 1) if five(cap, n) == five(cap, syn)]
        if flow[0] != syn or t[13] & (synth.SYN | synth.ACK) != synth.SYN or opener != end(c, "src"):
            bad.append(f"{proto}: frame {syn} is not the flow's first frame, a SYN without ACK from src")
        reqs, answers, awaited = [], [], {}
        for n in flow:
            src, _, p = tcp(cap, n)
            if not p:
                continue
            snd = opener if src == opener[0] else listener
            if proto == "dnp3":
                (_, user), = link_frames(p)
                code, pair = user[2], user[1] & 0x0F
                is_req = bool(p[3] & 0x80) and code not in (0, 129, 130, 131)
            else:
                code, pair = p[7], u16(p, 0)
                is_req = awaited.get(pair) in (None, snd)
            if is_req:
                awaited[pair] = snd
                reqs.append((n, snd))
            else:
                asker = awaited.pop(pair, None)
                answers.append((n, snd, asker not in (None, snd) and (proto != "dnp3" or code == 129)))
        want_req, want_ans = ([int(x) for x in nt[k].split(",")] for k in ("requests", "responses"))
        if [n for n, _ in reqs] != want_req or any(s != listener for _, s in reqs):
            bad.append(f"{proto}: the requests are {reqs}")
        if [n for n, _, _ in answers] != want_ans or not all(s == opener and ok for _, s, ok in answers):
            bad.append(f"{proto}: the answers are {answers}")
        if [int(x) for x in c["frames"].split(",")] != sorted([syn, *want_req, *want_ans]):
            bad.append(f"{proto}: the case row's frames")
        for f in (r for r in rows if r["kind"] == "function" and r["protocol"] == proto):
            if (end(f, "src"), end(f, "dst")) != (listener, opener) or int(f["frames"].split(",")[0]) not in want_req:
                bad.append(f"{proto}: function {f['code']} runs {f['src']}:{f['sport']} to {f['dst']}:{f['dport']}")
        services = [end(r, "dst") for r in rows if r["kind"] == "service" and r["protocol"] == proto]
        if services != [opener]:
            bad.append(f"{proto}: the service rows name {services}")
    return bad


def test_the_device_opens_each_reversed_session_and_the_master_sends_every_request():
    """reversed-originator: one DNP3 session and one Modbus/TCP session,
    each opened by the device, and the labels give the protocol's roles."""
    rows = rows_of(CAPS["idx-reversed-originator"])
    assert sorted(r["protocol"] for r in rows if r["kind"] == "case") == ["dnp3", "modbus"]
    assert reversed_faults(CAPS["idx-reversed-originator"], rows) == []


def test_the_reversed_check_fails_on_the_tcp_roles():
    """Controls: the check above fails when a row reads the TCP roles as
    the protocol's: a function row from the device to the master's
    listening port, a service row at that port, and the device's answers
    named as the requests."""
    cap = CAPS["idx-reversed-originator"]
    rows = rows_of(cap)
    for proto in ("dnp3", "modbus"):
        at = {k: next(i for i, r in enumerate(rows) if r["kind"] == k and r["protocol"] == proto)
              for k in ("flow", "service", "function", "case")}
        flow, func, case = rows[at["flow"]], rows[at["function"]], rows[at["case"]]
        nt = note(case)
        swapped = ";".join(f"{k}={ {'requests': nt['responses'], 'responses': nt['requests']}.get(k, v)}"
                           for k, v in nt.items())
        for kind, new in (("function", dict(func, src=func["dst"], dst=func["src"], sport=func["dport"],
                                            dport=func["sport"])),
                          ("service", dict(rows[at["service"]], dst=flow["dst"], dport=flow["dport"])),
                          ("case", dict(case, note=swapped))):
            assert reversed_faults(cap, rows[:at[kind]] + [new] + rows[at[kind] + 1:]), (proto, kind)


def flip(cap, n, at, bits):
    """cap with octet `at` of frame n's TCP segment (its 20-octet header,
    then its payload) XORed with bits and, in a DNP3 link frame, that
    frame's CRCs written again, so link_frames still reads it. No IPv4 or
    TCP checksum is written: reversed_faults reads none."""
    d, ip = bytearray(cap.frames[n - 1].data), decap(cap.frames[n - 1].data)[4]
    seg = 14 + (ip[0] & 0x0F) * 4
    assert bytes(d[14:14 + len(ip)]) == ip and d[seg + 12] >> 4 == 5
    d[seg + at] ^= bits
    p = seg + 20
    if d[p:p + 2] == b"\x05\x64":
        d[p + 8:p + 10] = dnp3_crc(d[p:p + 8])
        i, left = p + 10, d[p + 2] - 5
        while left:
            k = min(16, left)
            d[i + k:i + k + 2] = dnp3_crc(d[i:i + k])
            i, left = i + k + 2, left - k
    frames = list(cap.frames)
    frames[n - 1] = types.SimpleNamespace(data=bytes(d))
    return types.SimpleNamespace(frames=frames)


def test_each_line_of_the_reversed_check_has_a_control():
    """Controls for D3's N1 on #949 and the lines found with it. Each
    comment names the line of reversed_faults that alone fails the control,
    so that without the line the control passes; three lines fail the echo
    named as the write. Frame numbers are the label's; a TCP payload's
    octet k is the segment's 20 + k."""
    cap = CAPS["idx-reversed-originator"]
    rows = rows_of(cap)
    cases = {r["protocol"]: r for r in rows if r["kind"] == "case"}
    write = next(r for r in rows if r["kind"] == "function" and r["protocol"] == "modbus" and r["code"] == "6")

    def edit(row, **kv):
        i = next(i for i, r in enumerate(rows) if r is row)
        return rows[:i] + [dict(row, **kv)] + rows[i + 1:]

    def noted(proto, **kv):
        return ";".join(f"{k}={v}" for k, v in dict(note(cases[proto]), **kv).items())

    controls = [
        # The master named as the SYN's sender: opener != end(c, "src").
        *((f"{p}: src and dst swapped", cap, edit(c, src=c["dst"], dst=c["src"], sport=c["dport"], dport=c["sport"]))
          for p, c in cases.items()),
        # The SYN with its ACK bit set: t[13] & (SYN | ACK) != SYN.
        ("dnp3: the SYN with ACK", flip(cap, 1, 13, 0x10), rows),
        # The device's handshake ACK made a second SYN and named as the
        # case's: flow[0] != syn.
        ("dnp3: a second SYN named", flip(cap, 3, 13, 0x12),
         edit(cases["dnp3"], frames="3,4,6,8,10", note=noted("dnp3", syn=3))),
        # The requests, then the answers, out of order: the request list's
        # comparison, then the answer list's.
        ("dnp3: requests out of order", cap, edit(cases["dnp3"], note=noted("dnp3", requests="8,4"))),
        ("dnp3: answers out of order", cap, edit(cases["dnp3"], note=noted("dnp3", responses="10,6"))),
        # The case row's frames without the SYN: the case frames' comparison.
        ("modbus: the case's frames without the SYN", cap, edit(cases["modbus"], frames="18,20,22,24")),
        # The write's function row citing its echo: a function row's first
        # frame among the requests.
        ("modbus: the write cited by its echo", cap, edit(write, frames="24")),
        # The function-6 echo (24) named as the write and the write (22) as
        # its answer. The octets are the same, and the identifiers' order
        # alone tells them apart; the request list, the answer list and the
        # function row's first frame each fail it.
        ("modbus: the echo named as the write", cap,
         edit(cases["modbus"], note=noted("modbus", requests="18,24", responses="20,22"))),
        # The echo's identifier made 3, which no request carries, so it is a
        # request from the device, and named as one: every request from the
        # listener.
        ("modbus: a request from the device", flip(cap, 24, 20 + 1, 0x01),
         edit(cases["modbus"], note=noted("modbus", requests="18,22,24", responses="20"))),
        # The poll's DIR bit cleared, as an outstation's frame has it: the
        # DIR-set test.
        ("dnp3: the poll with DIR clear", flip(cap, 4, 20 + 3, 0x80), rows),
        # The poll's answer given function 130 for 129: code == 129.
        ("dnp3: the poll answered by a 130", flip(cap, 6, 20 + 12, 0x03), rows),
        # The poll's answer given sequence number 2, which no request
        # awaits: an answer's request awaited by the other end.
        ("dnp3: an answer no request awaits", flip(cap, 6, 20 + 11, 0x02), rows),
    ]
    for what, c, rs in controls:
        assert reversed_faults(c, rs), what
