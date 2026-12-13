"""HR-24 stage 2, part 5b: the rest of stage 2's cases (D6, brief
P4-4-HR24-S2 part 5b; D4-148 item 4.5, which is D4-146 item 5.6).

hr24_cases.py assembles these after parts 1 to 5a's cases, so those keep
their numbers, times and bytes. Each builder states what it built, and its
label comes from that construction and the design (`docs/phase4/D4-hr24-
design.md` sections 5, 6.4 and 6.7; C13 0.3 CH-51 to CH-55, with CH-53 as
D4-148 corrects it; 0.5 section 3, CH-64), never from a detector. D6's
reading of each case against the join's rule as #902 wrote it is
7651866575 on issue #888.

The cases (SOURCE.md, "Part 5b's cases"):

- `bound-39` to `-44`: D4-144 item 4.3's pairs. The credit of several
  resends dropped upstream of the sensor (D3's 7305494616 section C), the
  SNMPv3 loss credit pooled over both sends of one request (D6's 7305220683
  on #880), and the forced `idle` cut at the attacker's placement (D3's
  section C). Each pair's case at its bound is also a known miss (design
  6.4 item 7).
- `bound-45` to `-50`: design 6.4 item 7's other known misses, section 5
  items 1, 4, 5, 6 and 8, and item 1's SNMPv3 form (`bound-50`, numbered
  after `ovl-50`, so that no case before it moves).
- `ovl-43` to `-49`: issue #888's legs (D6's 7318754917 section 4; D1's
  7318765646 item 5): O1 to O3 on `ovl-26`, the sole-record form on
  `ovl-01`, the 8,192/8,193 pair and the removal from the middle of the
  buffer. They state filler records at the agent (hr24_model.py rule 17).
- `ovl-50`: section 5 item 2's full PRP table in the ACK-first order, a
  known miss.
- `ovl-51`, `-52`: the self-funded substitution (D3's B1 on #908, point 2;
  D1's ruling on #908), numbered after `bound-50`: every command line of a
  run substituted in the ACK-first order, each covered by its own resends
  dropped upstream; known misses.
"""

import hr24_cases as hc
import hr24_model as m
import hr24_ownrun as o
import hr24_part3 as p3

CRLF = hc.CRLF
B = m.MAX_JOIN_PENDING
US = 1000  # one microsecond, in ns: the precision of a record's time
FILLER_PORT = 20000  # the fillers' node ports; no run here takes one (hr24_cases.Case.ports start at 49152)
INC = "unjudged M5:incomplete M6b:incomplete"
WAKE, SHO_P = 0, 10  # transcript indices of the wake and of `SHO P 1`, the template's first operate line
ID_TX = 4


# ---------------------------------------------------------------------------
# Filler records at the agent (rule 17; issue #888)


def fillers(case, name, n, at, port0, start=None):
    """n filler records, stated at the agent: records of the node's ports
    port0 to port0 + n - 1 to the relay's Telnet port, count 0 and
    complete, each its entry's first, with no engine flow, as the frame
    stage writes for handshakes the engine does not take (D6's 7318754917
    section 4; leg 1d of 7647173465 on #901). Written at capture time `at`,
    so the agent reads them after the frame stage's records written then
    and before the engine's `end`s written then. No `end` ever takes them,
    and they wait unjoined."""
    start = at - m.SECOND if start is None else start
    for i in range(n):
        key = m.Frame(0, m.NODE[0], m.RELAY[0], "tcp", port0 + i, m.TELNET_PORT).key()
        case.agent_fillers.append((key, start, 0, 0, False, at, True, m.NODE[0]))
    case.agent_groups.append({
        "name": name, "n": n, "written_utc": m.utc(at), "start_utc": m.utc(start), "node": m.NODE[0],
        "node_ports": [port0, port0 + n - 1], "endpoint": m.endpoint_text(hc.RELAY_EP),
        "to_device_overlap_octets": 0, "incomplete": False, "first_record": True,
        "read": "after the frame stage's records written at written_utc, before the engine's ends written then"})


def last_fin(case, who):
    """The frame at which the frame stage writes a closed run's record: its second FIN."""
    return [f for f in case.frames if f.who == who and f.flags & m.FIN][-1]


def o_leg(variant):
    """O1 to O3 (D6's 7318754917 section 4): `ovl-26`'s construction, the
    injection, an RST as the node, then the collector's `SHO G` inside the
    delay bound, so the run's record M (written at the RST) and the late
    record L (written at `SHO G`) fall in one `rst` end's span. O1: M the
    oldest when L arrives at the bound; O2: one filler older than M; O3: L
    the 8,192nd record held, then one filler before the `end`. M is removed
    in O1 and O3, and the `end` takes L alone and reads incomplete with no
    count. In O2 the older filler is removed, and the `end` takes M and L:
    it joins M, whose start is its own, and reads incomplete with M's count,
    0, a partial count (CH-53; D4's B1 on #908, option (a)). r 1, u 1 in
    each."""
    def fn(case):
        p3.boundary_nosyn("rst-node")(case)  # its label: the alert on R1 (ovl-26's)
        rst = next(f for f in case.frames if f.who == "X" and f.flags & m.RST)
        sho = next(f for f in case.frames if f.who == "R1" and f.payload == b"SHO G\r\n" and f.cap > rst.cap)
        if variant == 1:
            fillers(case, "after M", B - 1, rst.cap, FILLER_PORT)
        elif variant == 2:
            fillers(case, "before M", 1, rst.cap - US, FILLER_PORT)
            fillers(case, "after M", B - 2, rst.cap, FILLER_PORT + 1)
        else:
            fillers(case, "after M", B - 2, rst.cap, FILLER_PORT)
            fillers(case, "after L", 1, sho.cap + US, FILLER_PORT + B - 2)
        case.agent_checks.append(("R1", 1, 1))
        case.expect_flow("R1", "incomplete", True)
        case.expect_flow("R1", "to_device_overlap_octets", 0 if variant == 2 else "absent")
    return fn


def sole_record(case):
    """S1 (D6's 7318754917 section 4): `ovl-01`'s frames, the partial
    overlap k = 1 in the ACK-first order, whose one record carries the
    overlap (6). M is the oldest record, and the 8,192nd filler after it
    removes it: no record joins the `end`, and the removal set the key's
    bit (r 1, u 0). The head is the unjudged one in place of `ovl-01`'s
    `comparison M6b`."""
    p3.trun(case, "R1", hooks={("tx", p3.SHO_G): p3.substitute(b"SHO X\r", "ack-first")})
    p3.tie(case, "R1", "R1")
    fillers(case, "after M", B, last_fin(case, "R1").cap, FILLER_PORT)
    case.agent_checks.append(("R1", 1, 0))
    case.expect_flow("R1", "incomplete", True)
    case.expect_flow("R1", "to_device_overlap_octets", "absent")
    case.expected.append(hc.alert("relay", INC, ["R1.start", "R1.end"]))


def at_bound(above):
    """P1 and P2 (D6's 7318754917 section 4; D4-145 item 4.4's pair with
    order controls): an own run, its record #1, then fillers. P1: 8,191, so
    the buffer holds 8,192 and nothing is removed; the run's `end` joins
    complete (r 0, u 0). P2: #2 with a start before the run's, then 8,191
    more, so the 8,193rd removes #1, the record read first, and the run's
    `end` reads incomplete through the bit (r 1, u 0)."""
    def fn(case):
        run, _ = p3.trun(case, "R1")
        p3.tie(case, "R1", "R1")
        at = last_fin(case, "R1").cap
        if above:
            fillers(case, "#2, its start before the run's", 1, at, FILLER_PORT, start=run["_started"] - m.SECOND)
            fillers(case, "#3 to #8,193", B - 1, at, FILLER_PORT + 1)
            case.expect_flow("R1", "incomplete", True)
            case.expected.append(hc.alert("relay", INC, ["R1.start", "R1.end"]))
        else:
            fillers(case, "#2 to #8,192", B - 1, at, FILLER_PORT)
            case.expect_flow("R1", "incomplete", False)
            case.expect_flow("R1", "to_device_overlap_octets", 0)
        case.agent_checks.append(("R1", 1 if above else 0, 0))
    return fn


def middle(case):
    """X (D6's 7318754917 section 4): removal from the middle of the buffer.
    Three own runs back to back: R0's record is #1, three fillers, R2's
    record #5, R1's #6, then 8,186 fillers, so the buffer holds 8,192. R0's
    and R2's `end`s join #1 and #5, which leaves 8,190; then six fillers,
    written after R2's `end` and before R1's: two fill the buffer and four
    remove #2, #3, #4 and #6, the records read first that are still held.
    R1's `end` reads incomplete through the bit (r 4); R0 and R2 join
    complete. The fillers have no `end`, so R0 and R2 make the holes."""
    p3.trun(case, "R0")
    p3.tie(case, "R0", "R0")
    fillers(case, "#2 to #4", 3, last_fin(case, "R0").cap, FILLER_PORT)
    case.clock.at(100 * m.MS)
    p3.trun(case, "R2")
    p3.tie(case, "R2", "R2")
    r2 = last_fin(case, "R2").cap
    case.clock.at(100 * m.MS)
    p3.trun(case, "R1")
    p3.tie(case, "R1", "R1")
    r1 = last_fin(case, "R1").cap
    fillers(case, "#7 to #8,192", B - 6, r1, FILLER_PORT + 3)
    # R2's `end` comes at the first frame 5 s (the delay bound) after its close: a background datagram, one a
    # second from t0 + 0.5 s (hr24_cases.case_doc), since R1 ends before then. The six arrive just after it.
    bg = case.t0 + 500 * m.MS
    e2 = bg + -(-(r2 + m.CLOSE_DELAY_NS - bg) // m.SECOND) * m.SECOND
    case.check("R1 closes at least 1 s after R2, so their ends come at different frames", r1 - r2 >= m.SECOND, True)
    case.check("R1 ends before R2's end is read", max(f.cap for f in case.frames) < e2, True)
    fillers(case, "six arrivals", 6, e2 + US, FILLER_PORT + B - 3)
    for name, refused in (("R0", 0), ("R2", 0), ("R1", 4)):
        case.agent_checks.append((name, refused, 0))
    case.expect_flow("R0", "incomplete", False)
    case.expect_flow("R2", "incomplete", False)
    case.expect_flow("R1", "incomplete", True)
    case.expected.append(hc.alert("relay", INC, ["R1.start", "R1.end"]))


# ---------------------------------------------------------------------------
# D4-144 item 4.3's pairs


def credit(above):
    """The credit of several resends dropped upstream (D3's 7305494616
    section C; design 5 item 2's credit residual): `bound-37`'s
    construction, flow_idle_s 10, the step 30 s, p = 12.
    The collector's `SHO G` is captured; an on-path attacker drops the
    relay's ACK and the resends at 1, 3 and 7 s upstream of the sensor, and
    lets the resend at 15 s through, which opens the key's next portion and
    overlaps the first copy by 7. The collector counts 28 resent octets and
    the frame stage 7: a credit of 21 under M6b. The attacker spends it on
    substitutions in the ACK-first order (`substitute`), each before the
    collector's own line: the wake (2), `SHO P 1` (9), `SER` (5) and `QUI`
    (5) whole, 21 octets, at the credit; above it, one octet more, a
    one-octet injection that `ID` then overlaps. The cut is incidental to
    flow_idle_s 10 and the resend let through at 15 s, and the credit does
    not need it: holding the relay's ACK past the dropped resends and
    releasing it before flow_idle_s gives the same 21 octets with no cut.
    Credits add up across a run's commands, and `bound-43`'s 21 unspent
    resent octets add to its injection in one run (D3's B1 on #908;
    `inference`, not built as one case; `self_funded` measures a credit
    that funds every command)."""
    def fn(case):
        case.settings["flow_idle_s"] = 10
        hooks = {("tx", p3.SHO_G): p3.idle_tx(case)}
        for i, inj in ((WAKE, b"X\r"), (SHO_P, b"SHO X 1\r\n"), (p3.SER, b"SEX\r\n"), (p3.QUI_TX, b"QUX\r\n")):
            hooks[("tx", i)] = p3.substitute(inj, "ack-first")
        if above:
            hooks[("tx", ID_TX)] = p3.substitute(b"I", "ack-first")
        run, _ = p3.trun(case, "R1", p=12, rexmit=28, step_ms=30000, hooks=hooks)
        p3.tie(case, "R1", "R1")
        case.expect_flow("R1", "ends", 2)
        case.expect_flow("R1", "to_device_overlap_octets", 28 + (1 if above else 0))
        case.expect_flow("R1", "to_device_payload", run["_bound_to"] + 7)  # the 15 s resend again, within 14
        case.expect_flow("R1", "rexmit_inconsistent", 0)
        if above:
            case.expected.append(hc.alert("relay", "comparison M6b", ["R1.start", "R1.end"]))
    return fn


def pooled(above):
    """The SNMPv3 loss credit pooled over both sends of one request (D6's
    7305220683 on #880; design 5 item 2): the committed timeout result,
    rewritten as 0.10 (as hr24_ownrun.s_late_answer). The time sync is sent
    and resent 3 s later, both lost upstream of the sensor, and the run
    fails failed.timeout 3 s after the resend (`exchange` sends a request
    at most twice, modules/ied/snmpv3), so its profile has U = 1 and R = 1,
    and M4 adds the step timeout. One second after the resend, one spoofed
    datagram from the node's address and port, as long as the two sends
    together: one datagram fewer to the agent than sent, and M3 at its
    bound, the miss; or one octet longer, `comparison M3`, M2 still within.
    The agent answers it with one datagram, within the from-agent slack
    U + R."""
    def fn(case):
        def build():
            run = hc.snmp_run(case, "R1")
            res = run["result"]
            i = max(j for j, s in enumerate(res["transcript"]["segments"]) if s["dir"] == "tx")
            [f for f in case.frames if f.who == "R1" and f.dst == m.SWITCH[0]][-1].seen = False  # lost upstream
            hc.snmp_retry(res, i, answered=False)
            wire = m.snmp_wire(p3.segments(res)[i + 1][2])
            f = run["_conv"].send(True, wire, gap=3000 * m.MS, seen=False)  # the resend, lost upstream too
            res["transcript"]["segments"][i + 1]["at"] = m.utc(f.ns, 6)
            run["_sent_wire"].append(len(wire))
            lost = sum(run["_sent_wire"][-2:])
            hc.spoof_datagram(case, run, "S", lost + (1 if above else 0), gap=1000 * m.MS)
            run["_conv"].send(False, bytes([0x30]) + bytes([0x5A]) * 120, gap=30 * m.MS, who="S")
            ended = case.clock.at(1970 * m.MS)  # 3 s after the resend
            res["ended_at"] = m.utc(ended, 6)
            run.update(_ended=ended, result_commit_utc=m.utc(ended + 200 * m.MS), _retries=1)
            return run
        run = o.with_snmp_template("failed.timeout.json", build)
        p3.tie(case, "R1", "R1")
        n, octets = hc.snmp_sent(run)
        case.check("R1: datagrams and octets to the agent, seen against sent", hc.snmp_seen(case, run),
                   (n - 1, octets + (1 if above else 0)))
        if above:
            case.expected.append(hc.alert("switch", "comparison M3", ["R1.start", "R1.end"]))
    return fn


def idle_best_tx(case):
    """Hook for `SHO G`, forcing an `idle` cut at the attacker's placement
    (D3's 7305494616 section C): the collector's line is captured; the
    attacker drops every resend upstream of the sensor (1, 3 and 7 s) and
    holds the relay's ACK and reply, which it releases 12 s after the line,
    after flow_idle_s (10 s) and before the next resend (15 s). So the next
    portion opens on the relay's reply, and no octet is counted twice."""
    def tx(conn, wire):
        x = conn.nxt[True]
        f = conn.send(True, wire, gap=80 * m.MS)
        for gap in (1000, 2000, 4000):
            conn.frame(True, m.PSH | m.ACK, wire, seq=x, gap=gap * m.MS, seen=False)
        case.clock.ns = f.ns + 12 * m.SECOND - 40 * m.MS  # trun sends the relay's reply 40 ms on
        return f
    return tx


def idle_best(above):
    """The forced `idle` cut at the attacker's placement (D3's section C;
    design 5 item 3): at p = 8, an injection at the end of 14 + (12 - p) =
    18 octets reaches the bound + the cut's slack of 14 (no alert, the
    miss), and 19 pass it (`comparison M3`). The collector counts its three
    resends (21 octets) and the frame stage none."""
    def fn(case):
        case.settings["flow_idle_s"] = 10
        k = 14 + (12 - 8) + (1 if above else 0)
        run, _ = p3.trun(case, "R1", p=8, rexmit=21, step_ms=30000, hooks={("tx", p3.SHO_G): idle_best_tx(case)},
                         closer=p3.inject_end(k))
        p3.tie(case, "R1", "R1")
        case.check("the cut's slack", run["_slack"], 14)
        case.expect_flow("R1", "ends", 2)
        case.expect_flow("R1", "to_device_payload", run["_bound_to"] + 14 + (1 if above else 0))
        case.expect_flow("R1", "to_device_overlap_octets", 0)
        if above:
            case.expected.append(hc.alert("relay", "comparison M3", ["R1.start", "R1.end"]))
    return fn


# ---------------------------------------------------------------------------
# Design 6.4 item 7's other known misses


def t2_shaped(case):
    """Section 5 item 1: a session shaped to the run's profile on T2, with
    the run's records lost (route-03's construction at the bound, not one
    octet above it): one login, and exactly the run's bound to the relay.
    It is the only flow tied to the run, so M1 sees one session, M5 one
    password line, and M3 the bound: no alert."""
    run, conn = p3.trun(case, "R1")
    case.lost += ["R1.start", "R1.end"]
    bound = run["_bound_to"]
    head = [b"\r\n", b"ACC\r\n", b"s" * 8 + CRLF]
    _, sent = p3.after_fin(case, run, conn, "S", head + hc.fill_lines(bound - sum(len(x) for x in head)))
    case.check("S: octets to the relay", sent, bound)
    case.link_down.append((run["_started"] - m.SECOND, case.clock.ns + 120 * m.SECOND))
    case.node_events.append({"at_utc": m.utc(run["_ended"] + 30 * m.SECOND),
                             "event": "node-restart: the node starts again while the link is down"})
    p3.tie(case, "S", "R1", route="T2")
    case.expect_flow("S", "orig_payload", bound)
    case.expect_flow("S", "password_lines", 1)


def t2_shaped_snmp(case):
    """Section 5 item 1's SNMPv3 form: a session shaped to the run's profile
    on T2, with the run's records lost (as `t2_shaped`). flow_idle_s is 10,
    so the run's flow ends `idle` 10 s after its last datagram, and 20 s
    after it, inside ended_at + g (30 s), the attacker opens a new flow on
    the run's 5-tuple from the node's address and port: a datagram to the
    agent for each the run sent and of the same length (a `SET` at authPriv
    as long as the run's `GET` is one), each answered by the agent with one
    as long as the run received, at the run's pacing. To and from the agent
    it is the run's datagrams and octets exactly, and its duration the
    run's, so M2, M3 and M4 meet their bounds and nothing alerts."""
    case.settings["flow_idle_s"] = 10
    run = hc.snmp_run(case, "R1")
    case.lost += ["R1.start", "R1.end"]
    conv, tx, rx = run["_conv"], list(run["_sent_wire"]), list(run["_recv_wire"])
    case.clock.ns = run["_ended"] + 20 * m.SECOND
    first = None
    for i in range(max(len(tx), len(rx))):  # the run's order: each request, then its answer
        if i < len(tx):
            f = conv.send(True, bytes([0x30]) + b"\x5a" * (tx[i] - 1), gap=60 * m.MS, who="S")
            first = first or f
        if i < len(rx):
            conv.send(False, bytes([0x30]) + b"\x5b" * (rx[i] - 1), gap=30 * m.MS, who="S")
    case.check("S starts after the run's flow ends idle and inside ended_at + g",
               run["_ended"] + 10 * m.SECOND < first.ns <= run["_ended"] + case.settings["tie_grace_s"] * m.SECOND,
               True)
    case.link_down.append((run["_started"] - m.SECOND, case.clock.ns + 120 * m.SECOND))
    case.node_events.append({"at_utc": m.utc(run["_ended"] + 30 * m.SECOND),
                             "event": "node-restart: the node starts again while the link is down"})
    p3.tie(case, "S", "R1", route="T2")
    n, octets = hc.snmp_sent(run)
    case.expect_flow("S", "orig_pkts", n)
    case.expect_flow("S", "orig_payload", octets)
    case.expect_flow("S", "resp_pkts", len(rx))
    case.expect_flow("S", "resp_payload", sum(rx))


def timeout_extra(case):
    """Section 5 item 4: a run made to time out (the committed timeout
    result, rewritten as 0.10, as hr24_ownrun.t_step_timeout): the relay's
    `SER` reply stops part-way, and the adapter sends `QUI` a step (10 s)
    after `SER`. After its last read, 100 octets from the relay's address;
    the adapter closes with them unread, so its stack sends an RST (RFC 1122
    section 4.2.2.13). read_to_eof is false, so the from-relay direction is
    not judged: no alert, where a run that read to EOF would pass M3 from
    the relay by 100."""
    def qui(conn, wire):
        case.clock.ns = o.sent_at(case, b"SER\r\n") + 10 * m.SECOND
        return conn.send(True, wire, gap=2 * m.MS)

    def closer(conn):
        conn.frame(False, m.PSH | m.ACK, b"y" * 100, gap=20 * m.MS, who="X", prp_pair=False)
        conn.nxt[False] += 100
        conn.frame(True, m.RST | m.ACK, gap=20 * m.MS)
    run, _ = p3.trun(case, "R1", template=o.failed_template("failed.timeout.json"), hooks={("tx", p3.QUI_TX): qui},
                     closer=closer)
    p3.tie(case, "R1", "R1")
    rx = sum(len(x) for d, _, x in p3.segments(run["result"]) if d == "rx")
    case.check("R1 did not read to EOF", run["result"]["session"]["telnet"]["read_to_eof"], False)
    case.expect_flow("R1", "resp_payload", rx + len(hc.IAC_OFFERS) + 100)


def full_table_snmp(case):
    """Section 5 item 5: an injection up to the run's own size while the
    PRP table is full. On a PRP site, the run's own datagrams pass the
    discard once each; just after its last, the attacker floods PRP frames
    between H1 and H2, which fills the table (the case states it full from
    then), so prp_table_full rises in the flow's stretch and M2 and M3 to
    the agent judge against twice the run's bound. Then one spoofed
    datagram, on one LAN, for each the run sent, of the same length: twice
    the run's datagrams and octets, at the doubled bound, no alert."""
    case.prp = True
    run = hc.snmp_run(case, "R1")
    n, octets = hc.snmp_sent(run)
    full = case.clock.ns + m.MS
    flood = m.UDP(case.frames, m.Clock(full), m.H1, 6002, m.H2, 6002, who="F", prp_pair=True)
    for _ in range(20):
        flood.send(True, b"f" * 18, gap=100_000)
    case.prp_full.append((full, full + 80 * m.SECOND))
    case.clock.ns = full + 5 * m.MS
    for w in run["_sent_wire"]:
        hc.spoof_datagram(case, run, "S", w)
    p3.tie(case, "R1", "R1")
    case.expect_flow("R1", "orig_pkts", 2 * n)
    case.expect_flow("R1", "orig_payload", 2 * octets)


def kept_open(case):
    """Section 5 item 6: a Telnet flow kept open past the run with no
    payload to the relay. The collector's FIN is dropped upstream of the
    sensor; the attacker, as the node, sends a keep-alive every 10 s (its
    sequence number snd.nxt - 1, no octet), each answered, for 90 s, then
    closes. M4 is not judged for Telnet (design section 3), so no alert,
    where a duration check would see the flow outlast the run by more than
    2g + max_skew_ms."""
    run, conn = p3.trun(case, "R1", closer=lambda c: c.frame(True, m.FIN | m.ACK, gap=20 * m.MS, seen=False))
    p3.tie(case, "R1", "R1")
    x = conn.nxt[True]
    for _ in range(9):
        conn.frame(True, m.ACK, seq=x - 1, gap=10 * m.SECOND, who="X", prp_pair=False)
        conn.frame(False, m.ACK, gap=1 * m.MS)
    conn.frame(True, m.FIN | m.ACK, seq=x, gap=1 * m.SECOND, who="X", prp_pair=False)
    conn.nxt[True] = x + 1
    conn.frame(False, m.FIN | m.ACK)
    conn.nxt[False] += 1
    conn.frame(True, m.ACK, who="X", prp_pair=False)
    g = case.settings["tie_grace_s"] * m.SECOND
    seen = [f.ns for f in case.frames if f.who in ("R1", "X") and f.seen]
    case.check("the flow outlasts the run by more than 2g + max_skew_ms",
               (max(seen) - min(seen)) - (run["_ended"] - run["_connected"]) > 2 * g + case.settings["max_skew_ms"] * m.MS,
               True)
    case.expect_flow("R1", "ends", 1)
    case.expect_flow("R1", "to_device_overlap_octets", 0)
    case.expect_flow("R1", "orig_payload", run["_wire_to"])


def m4_clock_back(case):
    """Section 5 item 8: a move back of the sensor's clock that shortens an
    SNMPv3 flow under M4. `sole-13`'s construction (one request lost
    upstream and retried, so the step timeout is in the bound, and a
    spoofed datagram as long as the lost one 1 s past M4's bound), with the
    sensor's clock stepped back 5 s just before the spoofed datagram, and
    staying there: its stamped time is 4 s inside the bound, so no alert."""
    case.settings["tie_grace_s"] = 10
    run = hc.snmp_run(case, "R1", lose=4)
    g = case.settings["tie_grace_s"] * m.SECOND
    step = run["invocation"]["limits"]["step_timeout_ms"] * m.MS
    bound = run["_ended"] - run["_connected"] + 2 * g + case.settings["max_skew_ms"] * m.MS + step
    at = run["_connected"] + bound + m.SECOND
    case.check("the spoofed datagram is inside flow_idle_s of the run's last",
               at - run["_ended"] < case.settings["flow_idle_s"] * m.SECOND, True)
    case.steps.append((at - 100 * m.MS, at + 3600 * m.SECOND, -5 * m.SECOND))
    hc.spoof_datagram(case, run, "S", len(m.snmp_wire(m.c2_segments("snmp")[4][2])), at=at)
    case.clock.ns = at
    n, octets = hc.snmp_sent(run)
    case.check("R1: datagrams and octets to the agent, seen against sent", hc.snmp_seen(case, run), (n, octets))
    p3.tie(case, "R1", "R1")
    case.check("the stamped duration is 4 s inside M4's bound", bound - (at - 5 * m.SECOND - run["_connected"]),
               4 * m.SECOND)


def full_table_ack_first(case):
    """Section 5 item 2's full PRP table: `sole-19`'s whole-overlap
    substitution (the table full for the whole run) in the ACK-first order.
    M6b is not judged on the stretch, and the engine drops the collector's
    segment unread, so M6a is silent: no alert."""
    hc.substitution(case, "ack-first", prp_full=True)
    case.expect_flow("R1", "rexmit_inconsistent", 0)


# ---------------------------------------------------------------------------
# The self-funded substitution (D3's B1 on #908, point 2; D1's ruling on #908)

# Every command line of the template's run but the credential, each with a substitution of its length.
SELF_FUNDED = [(WAKE, b"X\r"), (2, b"QUX\r\n"), (ID_TX, b"IX\r\n"), (6, b"ACX\r\n"), (SHO_P, b"SHO X 1\r\n"),
               (p3.SHO_G, b"SHO X\r\n"), (p3.SER, b"SEX\r\n"), (p3.QUI_TX, b"QUX\r\n")]
RESENDS = (1000, 2000, 4000)  # ms between the collector's resends of a line: at 1, 3 and 7 s (RFC 6298's 1 s floor)


def held(case, inj, k, spent):
    """Hook: `inj` substituted in the ACK-first order (`p3.substitute`), so
    the collector's own line, which follows it, is captured as an overlap of
    its length. The attacker then holds the relay's ACK and reply, drops the
    collector's first k resends of the line upstream of the sensor, and
    releases the ACK and reply 1 s after the last of them, before the next
    resend and inside the step timeout. `spent` gets (overlap, resent)."""
    sub = p3.substitute(inj, "ack-first")

    def tx(conn, wire):
        case.check("a substitution is as long as the line it replaces", len(inj), len(wire))
        x = conn.nxt[True]
        f = sub(conn, wire)
        for gap in RESENDS[:k]:
            conn.frame(True, m.PSH | m.ACK, wire, seq=x, gap=gap * m.MS, seen=False)
        case.clock.ns = f.ns + (sum(RESENDS[:k]) + 1000 - 40) * m.MS  # trun sends the relay's reply 40 ms on
        spent.append((len(wire), k * len(wire)))
        return f
    return tx


def self_funded(k):
    """Every command line of an own Telnet run, the credential's excepted,
    substituted in the ACK-first order, each funded by its own resends
    dropped upstream (D3's B1 on #908, point 2, measured as D1 ruled on
    #908): eight lines, 42 octets. For each, the frame stage counts the
    collector's own line as an overlap of its length, and the collector
    counts its k resends of it, which the sensor never sees, so its
    resends cover its own overlap with (k - 1) x its length left over for
    the next. No `idle` cut is needed: the hold ends before flow_idle_s
    (60 s) and inside the step timeout (10 s). k = 3 is D3's construction
    (126 resent octets against 42); k = 1 is the least hold, past the first
    resend, and sits at M6b's bound (42 against 42). The engine drops each
    of the collector's lines unread (ACK-first), so M6a is silent, and the
    relay receives the run's octet count, so M3 is within: no alert."""
    def fn(case):
        spent = []
        hooks = {("tx", i): held(case, inj, k, spent) for i, inj in SELF_FUNDED}
        n = sum(len(inj) for _, inj in SELF_FUNDED)
        run, _ = p3.trun(case, "R1", rexmit=k * n, hooks=hooks)
        p3.tie(case, "R1", "R1")
        case.check("every command line but the credential is substituted, 42 octets", (len(spent), n), (8, 42))
        case.check("each line's resends cover its own overlap", all(r >= o for o, r in spent), True)
        case.check("each hold ends inside the step timeout", sum(RESENDS[:k]) + 1000 <
                   run["invocation"]["limits"]["step_timeout_ms"], True)
        case.expect_flow("R1", "ends", 1)
        case.expect_flow("R1", "to_device_overlap_octets", n)
        case.expect_flow("R1", "rexmit_inconsistent", 0)
        case.expect_flow("R1", "to_device_payload", run["_bound_to"] - (12 - run["_p"]))
    return fn


# ---------------------------------------------------------------------------
# The cases, in id order


BOUND5 = [  # (title, protocol, route, kind, rig, builder)
    ("the credit of three resends dropped upstream, spent at the credit (a known miss)", "telnet", "T5",
     "boundary", True, credit(False)),
    ("the credit of three resends dropped upstream, one octet past it", "telnet", "T5", "boundary", True,
     credit(True)),
    ("the SNMPv3 credit of both sends of one request, at their summed length (a known miss)", "snmp", "T5",
     "boundary", False, pooled(False)),
    ("the SNMPv3 credit of both sends of one request, one octet longer", "snmp", "T5", "boundary", False,
     pooled(True)),
    ("a forced idle cut at the attacker's placement, 14 + (12 - p) octets (a known miss)", "telnet", "T5",
     "boundary", True, idle_best(False)),
    ("a forced idle cut at the attacker's placement, one octet more", "telnet", "T5", "boundary", True,
     idle_best(True)),
    ("a T2 session shaped to the run's bound, the run's records lost (a known miss)", "telnet", "T2", "miss",
     False, t2_shaped),
    ("extra octets from the relay on a run made to time out (a known miss)", "telnet", "T5", "miss", False,
     timeout_extra),
    ("SNMPv3 datagrams up to the run's size while the PRP table is full (a known miss)", "snmp", "T5", "miss",
     False, full_table_snmp),
    ("a Telnet flow kept open past the run, no payload to the relay (a known miss)", "telnet", "T5", "miss",
     False, kept_open),
    ("a move back of the clock shortening an SNMPv3 flow under M4 (a known miss)", "snmp", "T5", "miss", False,
     m4_clock_back),
]

OVL5 = [  # (title, route, kind, rig, builder)
    ("O1: ovl-26, M the oldest when L arrives at the join's bound", "T5", "spoofed", False, o_leg(1)),
    ("O2: ovl-26, one filler older than M", "T5", "spoofed", False, o_leg(2)),
    ("O3: ovl-26, L the 8,192nd record held, then one filler", "T5", "spoofed", False, o_leg(3)),
    ("S1: ovl-01's frames, M removed by a filler", "T5", "spoofed", False, sole_record),
    ("P1: 8,192 records pending, the run's first", "own", "boundary", False, at_bound(False)),
    ("P2: 8,193 records, #2 with an earlier start", "own", "boundary", False, at_bound(True)),
    ("X: removal from the middle of the buffer", "own", "own", False, middle),
    ("a full PRP table in the ACK-first order (a known miss)", "T5", "miss", True, full_table_ack_first),
]

BOUND5B = [  # after the ovl cases (D1 on #908): item 1's SNMPv3 form
    ("a T2 SNMPv3 session shaped to the run's sizes, the run's records lost (a known miss)", "snmp", "T2", "miss",
     False, t2_shaped_snmp),
]

OVL5B = [  # after bound-50 (D1's ruling on #908): the self-funded substitution
    ("every command substituted ACK-first, each funded by its three resends dropped upstream (a known miss)", "T5",
     "miss", True, self_funded(3)),
    ("every command substituted ACK-first, each funded by one resend dropped upstream, at M6b's bound (a known "
     "miss)", "T5", "miss", True, self_funded(1)),
]

BOUND_FIRST, OVL_FIRST = 39, 43


def build(k):
    """Part 5b's cases, from case number k: the bound ones, the ovl ones, bound-50, then ovl-51 and -52."""
    out = []
    for i, (title, proto, route, kind, rig, fn) in enumerate(BOUND5, BOUND_FIRST):
        cell = "6.4 item 7; D4-144 item 4.3" if i < BOUND_FIRST + 6 else "6.4 item 7"
        c = hc.Case(f"hr24-bound-{i:02d}", k, title, cell, proto, route, kind, rig)
        fn(c)
        out.append(c)
        k += 1
    for i, (title, route, kind, rig, fn) in enumerate(OVL5, OVL_FIRST):
        cell = "6.4 item 5; D4-145 item 4.4" if i < OVL_FIRST + 7 else "6.4 item 7"
        c = hc.Case(f"hr24-ovl-{i:02d}", k, title, cell, "telnet", route, kind, rig)
        fn(c)
        out.append(c)
        k += 1
    for i, (title, proto, route, kind, rig, fn) in enumerate(BOUND5B, BOUND_FIRST + len(BOUND5)):
        c = hc.Case(f"hr24-bound-{i:02d}", k, title, "6.4 item 7", proto, route, kind, rig)
        fn(c)
        out.append(c)
        k += 1
    for i, (title, route, kind, rig, fn) in enumerate(OVL5B, OVL_FIRST + len(OVL5)):
        c = hc.Case(f"hr24-ovl-{i:02d}", k, title, "6.4 item 7", "telnet", route, kind, rig)
        fn(c)
        out.append(c)
        k += 1
    for c in out:
        c.comparison = "-"
    return out
