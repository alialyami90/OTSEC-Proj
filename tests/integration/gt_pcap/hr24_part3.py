"""HR-24 stage 2, part 3: the routes, the states, the overlaps and the last
boundary pairs (D6, brief P4-4-HR24-S2; D4-142 item 5.5).

hr24_cases.py assembles these after parts 1 and 2's cases, so those keep
their numbers, times and bytes. Each builder states what it built, and its
label comes from that construction and the design (`docs/phase4/D4-hr24-
design.md` sections 4 and 6.4, C13 0.3 CH-51 to CH-55), never from a
detector. Where the model gives a count, the builder checks the derived
record against the bound it is built to meet or exceed (`expect_flow`).

The cases here (SOURCE.md lists them by slug):

- `bound-31` to `-38`: the redacted-echo pairs (design 6.4 item 2), the
  sensor-restart pair, and the pair at the slack of a forced `idle` cut
  (D4-142 item 4.3; D3's N3 on #852).
- `route-01` to `-11`: section 6.4 item 3 (route-11 from D3's B1 on #881).
- `state-01` to `-08`: section 6.4 item 4.
- `ovl-01` to `-39`: section 6.4 item 5.
- `ovl-40` to `-42`: payload in the handshake (part 5a; D4-146 items 3.3
  and 4.5).
"""

import base64
import hashlib
import os
import random

import hr24_cases as hc
import hr24_model as m

CRLF = hc.CRLF
CREDENTIAL = hc.CREDENTIAL
NODE6 = ("2001:db8::10", m.NODE[1])
RELAY6 = ("2001:db8::30", m.RELAY[1])
ID_INVOCATION = os.path.join(m.REPO, "contracts", "adapter", "testdata", "invocations", "valid", "sel-id-level0.json")
SHO_G = 12  # the template's transcript index of `SHO G\r\n`, the line every substitution replaces
SER = 14
QUI_TX = 16


# ---------------------------------------------------------------------------
# The C2 result: the committed 0.10 example, with the edits a case states


def segments(res):
    t = res["transcript"]
    d = base64.b64decode(t["data"])
    return [(s["dir"], s["phase"], d[s["offset"]:s["offset"] + s["length"]]) for s in t["segments"]]


def _set_data(res, data):
    t = res["transcript"]
    t["data"] = base64.b64encode(bytes(data)).decode()
    t["sha256"] = hashlib.sha256(bytes(data)).hexdigest()


def with_echo(res):
    """The relay echoes the secret ahead of its reply to the credential
    (segment 9). The collector stores the echo as `[REDACTED]`, 10 octets,
    with an `echo` redaction (the committed `ok-with-echo.json`'s form);
    the wire carries the secret's p octets there (design section 4)."""
    t = res["transcript"]
    data = bytearray(base64.b64decode(t["data"]))
    sg = t["segments"][9]
    at = sg["offset"]
    hc.shift_spans(res, at + 1, 10)
    sg["length"] += 10
    data[at:at] = b"[REDACTED]"
    t["redactions"].append({"offset": at, "length": 10, "reason": "echo", "component": "transport"})
    t["redactions"].sort(key=lambda r: r["offset"])
    _set_data(res, data)


def ser_row(k, state):
    return (f"{k:<5}10/24/2026 09:10:{k % 60:02d}.{(k * 7) % 1000:03d}   IN101             {state}").encode()


def with_rows(res, n):
    """The SER reply (segment 15) with n rows, newest first, each a record
    whose span is its row, under the template's header (its context span)."""
    t = res["transcript"]
    data = bytearray(base64.b64decode(t["data"]))
    sg = t["segments"][SER + 1]
    off, ln = sg["offset"], sg["length"]
    old = bytes(data[off:off + ln])
    head = old[:old.index(b"STATE\r\n") + 7]
    rows = [ser_row(k, "Asserted" if k % 2 == 0 else "Deasserted") for k in range(n, 0, -1)]
    body = b"".join(r + CRLF for r in rows)
    new = head + body + b"\r\n\x03=>"
    ctx = res["records"][0]["context_span"]
    hc.shift_spans(res, off + ln, len(new) - ln)
    sg["length"] = len(new)
    data[off:off + ln] = new
    recs, at = [], off + len(head)
    for k, r in zip(range(n, 0, -1), rows):
        f = r.decode().split()
        recs.append({"kind": "sel.ser.row", "span": {"offset": at, "length": len(r)}, "context_span": dict(ctx),
                     "parse_ok": True, "fields": [{"name": "#", "value": f[0]}, {"name": "DATE", "value": f[1]},
                                                  {"name": "TIME", "value": f[2]},
                                                  {"name": "ELEMENT", "value": f[3]},
                                                  {"name": "STATE", "value": f[4]}]})
        at += len(r) + 2
    res["records"] = recs
    _set_data(res, data)


def id_only(res):
    """An `sel.id` run at level 0: the template's probe (the wake, `QUI`,
    `ID`) and its close (`QUI`), with no login, no settings and no SER
    read. Every span the probe holds stays where it is."""
    t = res["transcript"]
    data = base64.b64decode(t["data"])
    keep = t["segments"][:6] + t["segments"][QUI_TX:]
    cut_a, cut_b = t["segments"][6]["offset"], t["segments"][QUI_TX]["offset"]
    for s in t["segments"][QUI_TX:]:
        s["offset"] -= cut_b - cut_a
    t["segments"] = keep
    t["redactions"] = []
    res["operation_id"] = "sel.id"
    res["records"], res["settings"], res["warnings"] = [], [], []
    # The serial number is read from the SER header, which an ID-only run does not read.
    res["identity"]["items"] = [x for x in res["identity"]["items"] if x["span"]["offset"] < cut_a]
    res["observations"] = [x for x in res["observations"] if x["span"]["offset"] < cut_a]
    res["session"].update(password_prompt=False, credential_sent=False, access_level="0",
                          echo_scan="not-applicable")
    _set_data(res, data[:cut_a] + data[cut_b:])


# ---------------------------------------------------------------------------
# An own SEL-751 run over Telnet, with the knobs the cases need


def trun(case, name, p=8, sport=None, ip=4, isn=(0x10000000, 0x50000000), rexmit=0, read_to_eof=False,
         echo=False, rows=None, idonly=False, hooks=None, closer=None, step_ms=10000, requested_s=1,
         refusals="each", prp=None, gap_tx=80, gap_rx=40, vlan=None, template=None, split=None):
    """An own SEL-751 run (hr24_cases.telnet_run's dialogue), built from its
    C2 result's transcript as edited. `hooks` maps ("pre", i) to a function
    of the connection run before transcript segment i, ("tx", i) or
    ("rx", i) to one that sends segment i's wire bytes in its place and
    returns the frame whose time is the segment's, and "handshake" to one
    that opens the connection. `refusals` is how the client's three refusals
    reach the sensor: "each" (one segment each, as the client writes them),
    "coalesced" (the first lost downstream of the sensor and resent with the
    other two), "lost-upstream" (the first lost upstream and resent after the
    other two) or "reordered" (the first captured after the other two)."""
    hooks = hooks or {}
    res = template or m._load(m.C2_TEMPLATES["telnet"])
    inv = m._load(ID_INVOCATION if idonly else m.INV_TEMPLATES["telnet"])
    if idonly:
        id_only(res)
    if echo:
        with_echo(res)
    if rows is not None:
        with_rows(res, rows)
    node, relay = (NODE6, RELAY6) if ip == 6 else (m.NODE, m.RELAY)
    sport = sport or next(case.ports)
    conn = m.TCP(case.frames, case.clock, node, sport, relay, m.TELNET_PORT, isn_c=isn[0], isn_s=isn[1], who=name,
                 prp_pair=case.prp if prp is None else prp, vlan=vlan, **case.node_end())
    started = case.clock.ns + m.MS
    hooks.get("handshake", lambda c: c.handshake())(conn)
    connected = [f for f in case.frames if f.who == name and f.flags == m.ACK][-1].ns
    seg_ns, first_rx, wire_to, extra_rexmit = [], True, 0, 0
    for i, (d, phase, stored) in enumerate(segments(res)):
        if ("pre", i) in hooks:
            hooks[("pre", i)](conn)
        if d == "tx":
            wire = b"s" * p + CRLF if stored == CREDENTIAL else stored
            f = hooks[("tx", i)](conn, wire) if ("tx", i) in hooks else conn.send(True, wire, gap=gap_tx * m.MS)
            wire_to += len(wire)
        else:
            wire = b"s" * p + stored[10:] if echo and i == 9 else stored
            if first_rx:
                wire = hc.IAC_OFFERS + wire
            if ("rx", i) in hooks:
                f = hooks[("rx", i)](conn, wire)
            else:  # the relay's reply in one segment, or as `split` cuts it
                for part in (split(wire) if split else [wire]):
                    f = conn.send(False, part, gap=gap_rx * m.MS)
            if first_rx:
                extra_rexmit += refuse(conn, refusals)
                wire_to += 9
                first_rx = False
        seg_ns.append(f.ns)
    conn.ack_only(True)
    (closer or (lambda c: c.close(gap=20 * m.MS)))(conn)
    ended = case.clock.ns
    facts = {"refusals": 3, "command_octets_received": len(hc.IAC_OFFERS), "read_to_eof": read_to_eof}
    if isinstance(rexmit, int):
        facts["rexmit_octets"] = rexmit + extra_rexmit
    else:
        facts["rexmit_unknown"] = rexmit
    inv["schema"] = m.C2
    inv["invocation_id"] = m.uuid_of(case.id, name)
    inv["asset_id"] = m.ASSETS["relay"]
    inv["requested_at"] = m.utc(started - requested_s * m.SECOND, 0)
    inv["limits"]["step_timeout_ms"] = step_ms
    res["invocation_id"] = inv["invocation_id"]
    res["started_at"], res["ended_at"] = m.utc(started, 6), m.utc(ended, 6)
    for s, ns in zip(res["transcript"]["segments"], seg_ns):
        s["at"] = m.utc(ns, 6)
    res["session"]["local_addr"] = m.endpoint_text((node[0], sport))
    res["session"]["connected_at"] = m.utc(connected, 6)
    res["session"]["telnet"] = facts
    stored_tx = sum(len(x) for d, _, x in segments(res) if d == "tx")
    cred = res["session"]["credential_sent"]
    run = {"name": name, "protocol": "telnet", "asset": "relay",
           "endpoint": m.endpoint_text((relay[0], m.TELNET_PORT)), "invocation": inv, "result": res,
           "result_commit_utc": m.utc(ended + 200 * m.MS), "_ended": ended, "_started": started,
           "_connected": connected, "_wire_to": wire_to, "_p": p,
           # M3 to the relay (design section 3): the stored sent octets + 3 x refusals + 2 for the credential.
           "_bound_to": stored_tx + 9 + (2 if cred else 0),
           # The slack per sensor restart or `idle` cut (design section 4): the run's longest line + 2,
           # read here as its longest stored sent segment, the credential's 12 included (SOURCE.md, choice 6).
           "_slack": max(len(x) for d, _, x in segments(res) if d == "tx") + 2}
    case.runs.append(run)
    case.check(f"{name}: wire octets to the relay are the bound less 12 - p", wire_to,
               run["_bound_to"] - ((12 - p) if cred else 0))
    return run, conn


def refuse(conn, mode):
    """The client's three refusals (hr24_cases.IAC_REFUSALS), reaching the
    sensor as `mode` says (trun). Returns the octets the collector resent."""
    r = hc.IAC_REFUSALS
    if mode == "each":
        for x in r:
            conn.send(True, x, gap=2 * m.MS)
        return 0
    x0 = conn.nxt[True]
    if mode == "coalesced":
        conn.send(True, r[0], gap=2 * m.MS)  # captured, then lost downstream of the sensor
        conn.frame(True, m.PSH | m.ACK, r[0] + r[1] + r[2], seq=x0, gap=200 * m.MS)  # resent with new data
        conn.nxt[True] = x0 + 9
        return 3
    if mode == "lost-upstream":
        conn.frame(True, m.PSH | m.ACK, r[0], seq=x0, gap=2 * m.MS, seen=False)
        conn.frame(True, m.PSH | m.ACK, r[1], seq=x0 + 3, gap=2 * m.MS)
        conn.frame(True, m.PSH | m.ACK, r[2], seq=x0 + 6, gap=2 * m.MS)
        conn.frame(True, m.PSH | m.ACK, r[0], seq=x0, gap=200 * m.MS)  # its retransmission
        conn.nxt[True] = x0 + 9
        return 3
    assert mode == "reordered"
    first = conn.frame(True, m.PSH | m.ACK, r[0], seq=x0, gap=2 * m.MS)
    conn.frame(True, m.PSH | m.ACK, r[1], seq=x0 + 3, gap=2 * m.MS)
    third = conn.frame(True, m.PSH | m.ACK, r[2], seq=x0 + 6, gap=2 * m.MS)
    first.ns = first.cap = third.ns + 500_000  # reordered upstream of the sensor: captured after the third
    conn.nxt[True] = x0 + 9
    return 0


def tx_before(i, p=8, idonly=False):
    """Octets the client sends on the wire before transcript segment i."""
    res = m._load(m.C2_TEMPLATES["telnet"])
    if idonly:
        id_only(res)
    n = 0
    for j, (d, _, stored) in enumerate(segments(res)):
        if j == i:
            return n
        if d == "tx":
            n += p + 2 if stored == CREDENTIAL else len(stored)
        elif j == 1:
            n += 9  # the refusals follow the first reply
    raise AssertionError(i)


def substitute(inj, order):
    """Hook for SHO G: `inj` octets from the node's address at the relay's
    rcv_nxt just before the collector's line (D3's B3; design 3.1).
    `ack-first`: the relay's ACK of them reaches the sensor before the
    collector's segment (the collector's stack answers the ACK of unsent
    data with an ACK, RFC 9293 section 3.10.7.4); `collector-first`: after."""
    def tx(conn, wire):
        x = conn.nxt[True]
        conn.frame(True, m.PSH | m.ACK, inj, seq=x, gap=40 * m.MS, who="X", prp_pair=False)
        relay_ack = lambda: conn.frame(False, m.ACK, ack=x + len(inj), gap=2 * m.MS)
        if order == "ack-first":
            relay_ack()
            conn.ack_only(True, gap=1 * m.MS)
            return conn.send(True, wire, gap=40 * m.MS)
        f = conn.send(True, wire, gap=1 * m.MS)
        relay_ack()
        return f
    return tx


def inject_end(k, offset=0, fin=True):
    """A closer: k octets from the node's address and MAC at the relay's
    rcv_nxt less `offset`, after the collector's last read and before its
    FIN, carrying the FIN as hr24_cases.inject_close does."""
    def closer(conn):
        x = conn.nxt[True]
        conn.frame(True, m.FIN | m.PSH | m.ACK, b"x" * k, seq=x - offset, gap=20 * m.MS, who="X",
                   prp_pair=False)
        conn.nxt[True] = x - offset + k + 1
        conn.frame(False, m.FIN | m.ACK)
        conn.nxt[False] += 1
        conn.frame(True, m.FIN | m.ACK, seq=x)
        conn.frame(True, m.ACK, seq=x + 1)
    return closer


def inject_login(cmd, pw_len):
    """A closer: after the collector's last read, a login on the shared
    key from the node's address: `cmd` (ACC or 2AC), the relay's echo and
    password prompt, and a password line of pw_len octets carrying the FIN."""
    def closer(conn):
        x = conn.nxt[True]
        conn.frame(True, m.PSH | m.ACK, cmd + CRLF, seq=x, gap=20 * m.MS, who="X", prp_pair=False)
        conn.nxt[True] = x + len(cmd) + 2
        conn.send(False, hc.relay_reply(cmd + CRLF), gap=30 * m.MS)
        pw = b"t" * pw_len + CRLF
        conn.frame(True, m.FIN | m.PSH | m.ACK, pw, seq=conn.nxt[True], gap=80 * m.MS, who="X", prp_pair=False)
        conn.nxt[True] += len(pw) + 1
        conn.frame(False, m.FIN | m.ACK)
        conn.nxt[False] += 1
        conn.frame(True, m.FIN | m.ACK, seq=x)
        conn.frame(True, m.ACK, seq=x + 1)
    return closer


def inject_login_ahead(cmd, pw_len):
    """A closer as inject_login's, with the password line typed ahead: sent
    1 ms after `cmd`, carrying the FIN, before the relay's echo and prompt
    arrive. So its slot is not placed and password_lines is absent (model
    rule 7, its two-segment form; CH-55)."""
    def closer(conn):
        x = conn.nxt[True]
        n = len(cmd) + 2
        conn.frame(True, m.PSH | m.ACK, cmd + CRLF, seq=x, gap=20 * m.MS, who="X", prp_pair=False)
        conn.frame(True, m.FIN | m.PSH | m.ACK, b"t" * pw_len + CRLF, seq=x + n, gap=1 * m.MS, who="X",
                   prp_pair=False)
        conn.nxt[True] = x + n + pw_len + 3
        conn.send(False, hc.relay_reply(cmd + CRLF), gap=30 * m.MS)
        conn.frame(False, m.FIN | m.ACK)
        conn.nxt[False] += 1
        conn.frame(True, m.FIN | m.ACK, seq=x)
        conn.frame(True, m.ACK, seq=x + 1)
    return closer


def alert_rule(rule, asset, cites, via="first"):
    """An expected alert of another rule than own-session-mismatch."""
    return {"rule": rule, "asset": asset, "asset_id": m.ASSETS[asset], "head": "", "cites": cites, "via": via,
            "path": "start", "class": "detection"}


def tie(case, flow, run, **kw):
    case.ties.append(dict({"flow": flow, "run": run, "tie": "connection"}, **kw))


# ---------------------------------------------------------------------------
# Section 6.4 item 2's last pairs, and D4-142 item 4.3's


def bound_echo(case, p, above):
    """M3 from the relay with a redacted echo, on a run that read to EOF: the
    echo's wire is p octets where the transcript stores 10, and the bound
    adds 2 per echo, so the run sits 12 - p under it; 12 - p octets from the
    relay's address past its FIN reach the bound, 13 - p pass it. Rig cells,
    as bound-05 and -06: whether the engine counts octets past the sender's
    FIN is its answer (design section 6.2)."""
    k = 12 - p + (1 if above else 0)
    run, _ = trun(case, "R1", p=p, read_to_eof=True, echo=True, closer=hc.relay_close(k))
    tie(case, "R1", "R1")
    rx = sum(len(x) for d, _, x in segments(run["result"]) if d == "rx")
    bound = rx + len(hc.IAC_OFFERS) + 2  # + 2 x the one redacted echo
    case.expect_flow("R1", "resp_payload", bound + (1 if above else 0))
    if above:
        case.expected.append(hc.alert("relay", "comparison M3", ["R1.start", "R1.end"]))


def restart_tx(case, gap_ms=100):
    """Hook for SHO G: the collector's line is captured and lost downstream
    of the sensor; the sensor stops cleanly gap_ms later; the collector
    resends it at its RTO, 1 s on (inside the stop, so not captured) and
    3 s on (the new run's first segment on the key, a midstream join). The
    relay takes the second resend. Returns the octets resent."""
    def tx(conn, wire):
        x = conn.nxt[True]
        f = conn.send(True, wire, gap=80 * m.MS)
        case.restarts.append((f.cap + gap_ms * m.MS, "clean"))
        conn.frame(True, m.PSH | m.ACK, wire, seq=x, gap=1000 * m.MS)
        return conn.frame(True, m.PSH | m.ACK, wire, seq=x, gap=2000 * m.MS)
    return tx


def bound_restart(case, above):
    """One clean sensor restart in a Telnet flow at p = 12 (the run at its
    bound), the new run's first segment on the key the collector's resent
    `SHO G` (7 octets), and an injection at the end: 7 octets more, so the
    sum to the relay reaches the bound + the restart's slack (14), or 8,
    one above. The new run's portion is a midstream join with no entry, so
    its `end` is incomplete (design 6.4 item 2; D1's 7294682131)."""
    run, _ = trun(case, "R1", p=12, rexmit=14, hooks={("tx", SHO_G): restart_tx(case)},
                  closer=inject_end(7 + (1 if above else 0)))
    tie(case, "R1", "R1")
    case.check("the restart's slack", run["_slack"], 14)
    case.expect_flow("R1", "orig_payload", run["_bound_to"] + 14 + (1 if above else 0))
    head = ("comparison M3 " if above else "") + "unjudged M5:incomplete M6b:incomplete"
    case.expected.append(hc.alert("relay", head, ["R1.start", "R1.end"],
                                  cls="detection" if above else "designed-fail-closed"))
    case.notes.append("The relay's ACK of the first `SHO G` is not sent (the segment was lost downstream of the "
                      "sensor); the collector counts its two resends, 14 octets, in rexmit_octets.")


def idle_tx(case):
    """Hook for SHO G, forcing an `idle` cut (design section 5 item 3): the
    collector's line is captured; an on-path attacker drops the relay's ACK
    and the collector's resends at 1, 3 and 7 s (none captured), so nothing
    crosses the key for flow_idle_s (10 s here); the resend at 15 s is let
    through, and opens the key's next portion."""
    def tx(conn, wire):
        x = conn.nxt[True]
        conn.send(True, wire, gap=80 * m.MS)
        for gap in (1000, 2000, 4000):
            conn.frame(True, m.PSH | m.ACK, wire, seq=x, gap=gap * m.MS, seen=False)
        return conn.frame(True, m.PSH | m.ACK, wire, seq=x, gap=8000 * m.MS)
    return tx


def bound_idle(case, above):
    """One forced `idle` cut in a Telnet flow at p = 12 (D4-142 item 4.3;
    D3's N3 on #852): the later portion starts with the collector's resent
    `SHO G` (7 octets), and an injection at the end of 7 octets, so the sum
    to the relay reaches the bound + the cut's slack (14), or 8, one above.
    The frame stage keeps its entry across the cut, so the count stays
    complete and the collector's four resends (28 octets) cover the 7
    counted. flow_idle_s is 10 and the step timeout 30 s, so the collector
    waits through the silence."""
    case.settings["flow_idle_s"] = 10
    run, _ = trun(case, "R1", p=12, rexmit=28, step_ms=30000, hooks={("tx", SHO_G): idle_tx(case)},
                  closer=inject_end(7 + (1 if above else 0)))
    tie(case, "R1", "R1")
    case.expect_flow("R1", "orig_payload", run["_bound_to"] + 14 + (1 if above else 0))
    case.expect_flow("R1", "to_device_overlap_octets", 7)
    if above:
        case.expected.append(hc.alert("relay", "comparison M3", ["R1.start", "R1.end"]))


BOUND3 = [
    ("M3 from the relay, a redacted echo, p = 12, at the margin", lambda c: bound_echo(c, 12, False), True),
    ("M3 from the relay, a redacted echo, p = 12, one above", lambda c: bound_echo(c, 12, True), True),
    ("M3 from the relay, a redacted echo, p = 1, at the margin", lambda c: bound_echo(c, 1, False), True),
    ("M3 from the relay, a redacted echo, p = 1, one above", lambda c: bound_echo(c, 1, True), True),
    ("one sensor restart, an injection at the restart's slack", lambda c: bound_restart(c, False), True),
    ("one sensor restart, an injection one octet above the slack", lambda c: bound_restart(c, True), True),
    ("one forced idle cut, an injection at the cut's slack", lambda c: bound_idle(c, False), True),
    ("one forced idle cut, an injection one octet above the slack", lambda c: bound_idle(c, True), True),
]


# ---------------------------------------------------------------------------
# Section 6.4 item 3: the routes


def after_fin(case, run, conn, name, lines, gap_s=2, login=False):
    """A session on the run's key after its FINs (hr24_cases.reuse), from
    the node's address: `lines` to the relay, each answered."""
    s = hc.reuse(case, run, conn, name)
    s.handshake(gap=int(gap_s * m.SECOND))
    sent = 0
    for ln in lines:
        s.send(True, ln, gap=80 * m.MS)
        sent += len(ln)
        s.send(False, hc.relay_reply(ln), gap=30 * m.MS)
    s.ack_only(True)
    s.close(gap=20 * m.MS)
    return s, sent


def route_t3(case, state=None):
    """T3: a forged exact 5-tuple inside the run's window, a session on the
    run's key 2 s after its FINs, carrying 10 octets of read commands to the
    relay and no login. The key holds two sessions (M1), and its sum to the
    relay passes the bound by 6 (M3)."""
    run, conn = trun(case, "R1")
    tie(case, "R1", "R1")
    s, sent = after_fin(case, run, conn, "S", hc.fill_lines(10))
    s_frames = [f for f in case.frames if f.who == "S"]
    for f in s_frames:
        f.prp_pair = False  # the attacker sends on one LAN
    tie(case, "S", "R1")
    case.expect_flow("S", "orig_payload", 10)
    case.expected.append(hc.alert("relay", "comparison M1 M3", ["S.end"]))


def route_t1_live(case):
    """T1, the move branch, live: the sensor's clock steps back 15 s just
    after a tick and stays there; a session on the run's key, captured 31
    to 41 s after the run's end (outside ended_at + g), is stamped 15 s
    earlier, inside the run's window, so it ties through the run's hold.
    It carries 10 octets of read commands and no login: M1 and M3."""
    run, conn = trun(case, "R1")
    tie(case, "R1", "R1")
    g = case.settings["tie_grace_s"] * m.SECOND
    tick = case.t0 + ((run["_ended"] + g - case.t0) // m.TICK_NS + 1) * m.TICK_NS
    case.steps.append((tick + 500 * m.MS, tick + 3600 * m.SECOND, -15 * m.SECOND))
    case.clock.ns = tick + 500 * m.MS
    after_fin(case, run, conn, "S", hc.fill_lines(10), gap_s=0.5)
    s0 = min(f.cap for f in case.frames if f.who == "S")
    case.check("S is captured outside the run's window", s0 > run["_ended"] + g, True)
    case.check("S is stamped inside the run's window", run["_connected"] <= s0 - 15 * m.SECOND <= run["_ended"] + g,
               True)
    tie(case, "S", "R1", route="move")
    case.expected.append(hc.alert("relay", "comparison M1 M3", ["S.end"]))


def route_t2(case):
    """T2, the eviction branch: the link is down from before the run until
    120 s after the spoofed session closes, the node starts again during
    the outage, and the run's two records are evicted from the sensor's
    buffer and declared lost in the resume hello. A session on the run's
    key 2 s after its FINs, with one login and one octet more to the relay
    than the run's bound, is then the only flow tied to the run (M3)."""
    run, conn = trun(case, "R1")
    case.lost += ["R1.start", "R1.end"]
    bound = run["_bound_to"]
    head = [b"\r\n", b"ACC\r\n", b"s" * 8 + CRLF]
    lines = head + hc.fill_lines(bound + 1 - sum(len(x) for x in head))
    _, sent = after_fin(case, run, conn, "S", lines)
    case.check("S: octets to the relay", sent, bound + 1)
    case.link_down.append((run["_started"] - m.SECOND, case.clock.ns + 120 * m.SECOND))
    case.node_events.append({"at_utc": m.utc(run["_ended"] + 30 * m.SECOND),
                             "event": "node-restart: the node starts again while the link is down"})
    tie(case, "S", "R1", route="T2")
    case.expected.append(hc.alert("relay", "comparison M3", ["S.start", "S.end"]))


def route_t5_telnet(case):
    """T5, Telnet: an injection above the bound into the open tied flow,
    after the collector's last read: 10 octets at the relay's rcv_nxt,
    6 above the run's margin (M3)."""
    run, _ = trun(case, "R1", closer=inject_end(10))
    tie(case, "R1", "R1")
    case.expect_flow("R1", "orig_payload", run["_bound_to"] + 6)
    case.expected.append(hc.alert("relay", "comparison M3", ["R1.start", "R1.end"]))


def route_t5_snmp(case, state=None):
    """T5, SNMPv3: a datagram of 60 octets from the node's address and port
    into the open tied flow, 15 ms after the run's last datagram: one
    datagram and 60 octets to the agent more than sent (M2, M3)."""
    run = hc.snmp_run(case, "R1")
    hc.spoof_datagram(case, run, "S", 60)
    n, o = hc.snmp_sent(run)
    mult = 2 if state in ("prp-table-full", "prp-mismatched") else 1
    case.check("R1: datagrams and octets to the agent, seen against sent", hc.snmp_seen(case, run), (n + 1, o + 60))
    tie(case, "R1", "R1")
    case.expect_flow("R1", "orig_pkts", mult * n + 1)
    head = "comparison M2 M3" + (f" reason {state}" if mult == 2 else "")
    case.expected.append(hc.alert("switch", head, ["R1.start", "R1.end"]))


def route_t6(case):
    """T6: two SNMPv3 runs back to back on one 5-tuple inside flow_idle_s;
    the second re-points the open-flow entry, and a datagram of 60 octets
    from the node's address and port follows it. The flow's one `end`
    carries both runs and the datagram, judged against the sum of both
    profiles (design section 4): one datagram and 60 octets above it."""
    r1 = hc.snmp_run(case, "R1")
    case.clock.at(5 * m.SECOND)
    r2 = hc.snmp_run(case, "R2", sport=r1["_conv"].cport)
    hc.spoof_datagram(case, r2, "S", 60)
    n1, o1 = hc.snmp_sent(r1)
    n2, o2 = hc.snmp_sent(r2)
    tie(case, "R1", "R1", records=["R1.start"])
    tie(case, "R1", "R2", records=["R1.end"], route="re-point")
    case.expect_flow("R1", "orig_pkts", n1 + n2 + 1)
    case.expect_flow("R1", "orig_payload", o1 + o2 + 60)
    case.expected.append(hc.alert("switch", "comparison M2 M3", ["R1.start", "R1.end"]))


def route_t1_late(case):
    """T1 through the late index, the run's own flow arriving later: the
    sensor's clock steps 5 s forward just after a tick and back 0.9 s
    later, both unseen by a tick; inside the step a session on the run's
    key (its port predicted) is captured, stamped inside the run's window,
    before the run. The link is down from before it until 10 s after
    ended_at + g, so the run's session is released with no flow tied; the
    buffered records then reach the node in seq order: the session's first
    (it ties through the late index, and spends the entry), then the run's
    own, which commit untied (own-session-outside-record). The session
    sends one login and one octet more than the run's bound (M3)."""
    sport = next(case.ports)
    stored_tx = sum(len(x) for d, _, x in m.c2_segments("telnet") if d == "tx")
    bound = stored_tx + 9 + 2  # the run's M3 bound to the relay, checked against the run below
    tick = case.t0 + ((case.clock.ns - case.t0) // m.TICK_NS + 1) * m.TICK_NS
    case.steps.append((tick + 100 * m.MS, tick + 1000 * m.MS, 5 * m.SECOND))
    case.clock.ns = tick + 100 * m.MS
    s = m.TCP(case.frames, case.clock, m.NODE, sport, m.RELAY, m.TELNET_PORT, who="S",
              isn_c=0x20000000 + case.k, isn_s=0x60000000 + case.k)
    s.handshake(gap=10 * m.MS)
    head = [CRLF, b"ACC" + CRLF, b"s" * 8 + CRLF]
    for ln in head + hc.fill_lines(bound + 1 - sum(len(x) for x in head)):
        s.send(True, ln, gap=10 * m.MS)
        s.send(False, hc.relay_reply(ln), gap=5 * m.MS)
    s.ack_only(True)
    s.close(gap=5 * m.MS)
    case.check("S is captured inside the step", max(f.cap for f in case.frames if f.who == "S") < tick + 1000 * m.MS,
               True)
    case.clock.ns = tick + 1100 * m.MS
    run, _ = trun(case, "R1", sport=sport)
    case.check("the run's bound", run["_bound_to"], bound)
    s_first = min(f.cap for f in case.frames if f.who == "S") + 5 * m.SECOND
    s_last = max(f.cap for f in case.frames if f.who == "S") + 5 * m.SECOND
    g = case.settings["tie_grace_s"] * m.SECOND
    case.check("S is stamped inside the run's window", run["_connected"] <= s_first and s_last <= run["_ended"] + g,
               True)
    case.link_down.append((tick + 50 * m.MS, run["_ended"] + g + 10 * m.SECOND))
    tie(case, "S", "R1", route="late-index")
    tie(case, "R1", None, tie="none")
    case.expected.append(hc.alert("relay", "comparison M3", ["S.start", "S.end"]))
    case.expected.append(alert_rule("own-session-outside-record", "relay", ["R1.start"]))
    case.notes.append("The step forward and back falls between two ticks, so no tick shows it (design section 5 "
                      "item 3). S uses the run's source port, which the attacker predicted.")


def route_login(case, p, pw_len):
    """A second login on the shared key after the collector's last read:
    `2AC`, the relay's prompt, and a password line of pw_len octets. M5
    (two password lines, one expected); M3 too where the added octets pass
    the run's margin of 12 - p."""
    run, _ = trun(case, "R1", p=p, closer=inject_login(b"2AC", pw_len))
    tie(case, "R1", "R1")
    added = 5 + pw_len + 2
    case.expect_flow("R1", "orig_payload", run["_bound_to"] - (12 - p) + added)
    case.expect_flow("R1", "password_lines", 2)
    head = "comparison " + ("M3 M5" if added > 12 - p else "M5")
    case.expected.append(hc.alert("relay", head, ["R1.start", "R1.end"]))


def route_login_ahead(case):
    """route-09's second login with the password line typed ahead (D3's B1
    on #881): `2AC`, then a one-octet password line before the relay's
    reply, at p = 1. The 8 added octets stay within the run's margin of 11,
    as in route-09, so M3 is silent, and the slot is not placed, so M5 is
    not judged: `unjudged M5:incomplete` (CH-55)."""
    run, _ = trun(case, "R1", p=1, closer=inject_login_ahead(b"2AC", 1))
    tie(case, "R1", "R1")
    case.expect_flow("R1", "orig_payload", run["_bound_to"] - 11 + 8)
    case.expect_flow("R1", "incomplete", False)
    case.expect_flow("R1", "password_lines", "absent")
    case.expected.append(hc.alert("relay", "unjudged M5:incomplete", ["R1.start", "R1.end"]))


def route_idonly(case):
    """A login on the key of an ID-only run (no credential sent, so M5
    expects 0 password lines): `ACC`, the relay's prompt, and an 8-octet
    password line, 15 octets above what the run sent (M3, M5)."""
    run, _ = trun(case, "R1", idonly=True, closer=inject_login(b"ACC", 8))
    tie(case, "R1", "R1")
    case.expect_flow("R1", "password_lines", 1)
    case.expected.append(hc.alert("relay", "comparison M3 M5", ["R1.start", "R1.end"]))


ROUTE = [
    ("T1 on the run's key after fin (the move branch, live)", "telnet", "T1", route_t1_live, False),
    ("T3 on the run's key after fin", "telnet", "T3", route_t3, False),
    ("T2, the run's records evicted across a node start and declared lost", "telnet", "T2", route_t2, False),
    ("T5, Telnet: an injection above the bound into the open tied flow", "telnet", "T5", route_t5_telnet, False),
    ("T5, SNMPv3: an injection above the bound into the open tied flow", "snmp", "T5", route_t5_snmp, False),
    ("T6, SNMPv3: a re-pointed entry", "snmp", "T6", route_t6, False),
    ("T1 through the late index, the run's own flow arriving later", "telnet", "T1-late", route_t1_late, True),
    ("a second login on a shared key, p = 8 (past the margin)", "telnet", "T5", lambda c: route_login(c, 8, 8), True),
    ("a second login on a shared key, p = 1 (within the margin)", "telnet", "T5", lambda c: route_login(c, 1, 1),
     True),
    ("a login on the key of an ID-only run", "telnet", "T5", route_idonly, True),
    ("a second login on a shared key, its password typed before the prompt, p = 1", "telnet", "T5",
     route_login_ahead, True),
]
ROUTES_FIRST = 10  # route-11 on came in #881's fix round: numbered after the overlaps, so no earlier case moves


# ---------------------------------------------------------------------------
# Section 6.4 item 4: states an attacker can cause


def with_state(state, base):
    def fn(case):
        if state in ("prp-table-full", "prp-mismatched"):
            case.prp = True
        start = case.clock.ns
        if base == "telnet":
            route_t3(case, state)
        else:
            route_t5_snmp(case, state)
        end = case.clock.ns + 70 * m.SECOND  # past the flow's last `end` and the heartbeat after it
        span = (start, end)
        if state == "declared-loss":
            # A flow between H1 and H2 inside the stretch, both of its records lost and declared (CH-15, CH-40).
            m.UDP(case.frames, m.Clock(start + 1500 * m.MS), m.H1, 6000, m.H2, 6000, who="L").send(True, b"loss")
            case.lost += ["L.start", "L.end"]
        elif state == "degraded":
            # A burst of 200 datagrams between H1 and H2, and the sensor's coverage degraded over the stretch.
            for i in range(200):
                m.UDP(case.frames, m.Clock(start + 1000 * m.MS + i * 100_000), m.H1, 6001, m.H2, 6001,
                      who="F").send(True, b"f" * 18, gap=0)
            case.degraded.append((span[0], span[1], "drops-driver"))
        elif state == "prp-table-full":
            case.prp_full.append(span)
        else:
            case.mismatched.append(span)
    return fn


STATES = ["declared-loss", "degraded", "prp-table-full", "prp-mismatched"]


# ---------------------------------------------------------------------------
# Section 6.4 item 5: overlaps


def ovl_subst(inj, order, head, p=8):
    def fn(case):
        trun(case, "R1", p=p, hooks={("tx", SHO_G): substitute(inj, order)})
        tie(case, "R1", "R1")
        case.expected.append(hc.alert("relay", head, ["R1.start", "R1.end"]))
    return fn


def ovl_close(k, offset, head, overlap):
    def fn(case):
        run, _ = trun(case, "R1", closer=inject_end(k, offset))
        tie(case, "R1", "R1")
        case.expect_flow("R1", "to_device_overlap_octets", overlap)
        if head:
            case.expected.append(hc.alert("relay", head, ["R1.start", "R1.end"]))
    return fn


def ovl_copy(n, head):
    def fn(case):
        trun(case, "R1", closer=hc.overlap_close(n))
        tie(case, "R1", "R1")
        case.expect_flow("R1", "to_device_overlap_octets", 2 if n == 2 else 0)
        if head:
            case.expected.append(hc.alert("relay", head, ["R1.start", "R1.end"]))
    return fn


def own_resend_downstream(case):
    """The collector's `SER` captured, lost downstream of the sensor, and
    resent 200 ms later (captured): 5 overlapping octets, which the
    collector counts in rexmit_octets."""
    def tx(conn, wire):
        x = conn.nxt[True]
        conn.send(True, wire, gap=80 * m.MS)
        return conn.frame(True, m.PSH | m.ACK, wire, seq=x, gap=200 * m.MS)
    trun(case, "R1", rexmit=5, hooks={("tx", SER): tx})
    tie(case, "R1", "R1")
    case.expect_flow("R1", "to_device_overlap_octets", 5)


def own_refusals(mode, head=None, cls="detection"):
    def fn(case):
        trun(case, "R1", refusals=mode)
        tie(case, "R1", "R1")
        case.expect_flow("R1", "to_device_overlap_octets", 3)
        if head:
            case.expected.append(hc.alert("relay", head, ["R1.start", "R1.end"], cls=cls))
    return fn


def ovl_wrap(own):
    """A sequence wrap inside an own run (no alert), or a partial overlap
    of 6 octets, ACK-first, on a `SHO G` that crosses 2^32 (M6b)."""
    def fn(case):
        x = tx_before(SHO_G)
        isn = (1 << 32) - x - 1 - 3  # SHO G's first octet at 2^32 - 3
        if own:
            trun(case, "R1", isn=(isn, 0xFFFFFF80))
        else:
            trun(case, "R1", isn=(isn, 0xFFFFFF80), hooks={("tx", SHO_G): substitute(b"SHO X\r", "ack-first")})
            case.expected.append(hc.alert("relay", "comparison M6b", ["R1.start", "R1.end"]))
        tie(case, "R1", "R1")
        case.expect_flow("R1", "to_device_overlap_octets", 0 if own else 6)
    return fn


def ovl_reuse(case):
    """The key reused after fin, the count reset: an own run at p = 1 (11
    under its bound), then a session on its key whose ISN puts its 4 octets
    below the run's highest end. A frame stage that kept the run's highest
    end would count them (M6b); the reset counts 0. M3: within the margin;
    M5: no prompt, so no password line. M1: two sessions. The session comes
    after the run's kept entry is freed (hr24_cases.past_kept), so the case
    holds the count reset into a new entry: a handshake that replaces a kept
    entry writes every record incomplete, so the reset is not read there."""
    run, conn = trun(case, "R1", p=1)
    tie(case, "R1", "R1")
    hc.past_kept(case, "S")
    s = m.TCP(case.frames, case.clock, m.NODE, conn.cport, m.RELAY, m.TELNET_PORT, who="S",
              isn_c=0x10000000 + 10, isn_s=0x70000000 + case.k, prp_pair=case.prp)
    s.handshake(gap=2 * m.SECOND)
    s.send(True, b"ab" + CRLF, gap=80 * m.MS)
    s.send(False, b"reply line\r\n", gap=30 * m.MS)
    s.ack_only(True)
    s.close(gap=20 * m.MS)
    tie(case, "S", "R1")
    case.expect_flow("S", "to_device_overlap_octets", 0)
    case.expected.append(hc.alert("relay", "comparison M1", ["S.end"]))


def ovl_restart_own(case):
    """A sensor restart mid-flow whose first segment on the new run is the
    collector's resent `SHO G` (restart_tx): the new portion is a midstream
    join with no entry, a designed fail-closed alert; the sum to the relay
    stays inside the restart's slack."""
    trun(case, "R1", rexmit=14, hooks={("tx", SHO_G): restart_tx(case)})
    tie(case, "R1", "R1")
    case.expected.append(hc.alert("relay", "unjudged M5:incomplete M6b:incomplete", ["R1.start", "R1.end"],
                                  cls="designed-fail-closed"))


def ovl_restart_between(case):
    """O5's restart between the two segments: the whole-overlap
    substitution's 7 octets and the relay's ACK are captured, the sensor
    stops cleanly, and the collector's `SHO G` is the new run's first
    segment on the key. The overlap is not counted, and the midstream join
    marks the key incomplete, which alerts (a detection)."""
    def tx(conn, wire):
        x = conn.nxt[True]
        conn.frame(True, m.PSH | m.ACK, b"SHO X\r\n", seq=x, gap=40 * m.MS, who="X", prp_pair=False)
        a = conn.frame(False, m.ACK, ack=x + 7, gap=2 * m.MS)
        case.restarts.append((a.cap + 50 * m.MS, "clean"))
        return conn.send(True, wire, gap=2500 * m.MS)
    trun(case, "R1", hooks={("tx", SHO_G): tx})
    tie(case, "R1", "R1")
    case.expected.append(hc.alert("relay", "unjudged M5:incomplete M6b:incomplete", ["R1.start", "R1.end"]))


def ovl_unclean(case):
    """An unclean sensor stop after a substitution: the 7 octets, the
    relay's ACK and the collector's `SHO G` are captured, then the sensor
    stops uncleanly and stays down until 15 s after the run's last frame,
    so the old run's portion has a `start` and no `end`, and no record. The
    node judges the key when the new run drops its open-flow entry (CH-51,
    mechanism 3)."""
    run, _ = trun(case, "R1", hooks={("tx", SHO_G): substitute(b"SHO X\r\n", "ack-first")})
    tie(case, "R1", "R1")
    shog = [f for f in case.frames if f.who == "R1" and f.payload == b"SHO G\r\n"][-1]
    stop = shog.cap + 20 * m.MS
    case.restarts.append((stop, "unclean", run["_ended"] + 15 * m.SECOND - stop))
    case.expected.append(hc.alert("relay", "unjudged M3:incomplete M5:incomplete M6a:incomplete M6b:incomplete",
                                  ["R1.start"], path="end-lost"))


def flood(case, n, at, spread_s):
    """n SYNs from the node's address to the relay's Telnet port, each on
    its own source port, that the relay does not answer, spread over
    spread_s seconds from `at`: half-open entries (CH-53)."""
    case.spoofed.add("F")
    for i in range(n):
        t = at + int(i * spread_s * m.SECOND) // max(n, 1)
        case.frames.append(m.Frame(t, m.NODE[0], m.RELAY[0], "tcp", 1024 + i, m.TELNET_PORT, b"", 0x40000000 + i, 0,
                                   m.SYN, case.node_mac, m.RELAY[1], who="F", ident=0x3000 + i))


def ovl_flood(n, refused):
    """A SYN flood inside the run's dispatch (requested 40 s before it
    starts; a failed dial to a dispatched run's endpoint raises nothing,
    D4-72): fewer half-open entries than the table's free room (the run
    counted, no alert), or MaxOverlapFlows of them, so the run's entry is
    refused (overlap_table_full rises, incomplete)."""
    def fn(case):
        start = case.clock.ns
        flood(case, n, start + 15 * m.SECOND, 20)
        case.clock.ns = start + 36 * m.SECOND
        trun(case, "R1", requested_s=40)
        tie(case, "R1", "R1")
        case.sensor_notes["overlap_table_full_expected"] = 1 if refused else 0
        if refused:
            case.expected.append(hc.alert("relay", "unjudged M5:incomplete M6b:incomplete", ["R1.start", "R1.end"],
                                          cls="designed-fail-closed"))
        else:
            case.expect_flow("R1", "to_device_overlap_octets", 0)
    return fn


def ovl_after_refusal(case):
    """An entry begun after a refusal: MaxOverlapFlows half-open entries
    made 29.5 to 29.9 s before the run's first SYN, which is refused; the
    relay never gets it, and the collector resends it (the same ISN) 1 s
    later, when the flood's entries are past MaxConnectTimeoutMS and freed.
    The entry begun then holds the resend's time, which matches no engine
    start (the engine keeps the first SYN's): incomplete."""
    start = case.clock.ns
    flood(case, 4096, start, 0.4)
    case.clock.ns = start + 29_900 * m.MS

    def hs(conn):
        conn.frame(True, m.SYN, gap=m.MS)
        conn.frame(True, m.SYN, gap=1000 * m.MS)
        conn.nxt[True] += 1
        conn.frame(False, m.SYN | m.ACK)
        conn.nxt[False] += 1
        conn.frame(True, m.ACK)
    trun(case, "R1", requested_s=40, hooks={"handshake": hs})
    tie(case, "R1", "R1")
    case.expected.append(hc.alert("relay", "unjudged M5:incomplete M6b:incomplete", ["R1.start", "R1.end"],
                                  cls="designed-fail-closed"))


def ovl_unlisted(case):
    """The endpoint not on the frame stage's list: no entry, so the agent
    marks the `end` incomplete (CH-53), a designed fail-closed alert."""
    case.endpoints = [(m.SWITCH[0], m.TELNET_PORT)]
    trun(case, "R1")
    tie(case, "R1", "R1")
    case.expected.append(hc.alert("relay", "unjudged M5:incomplete M6b:incomplete", ["R1.start", "R1.end"],
                                  cls="designed-fail-closed"))


def ovl_nohandshake(case):
    """Spoofed payload segments without a handshake to the relay's Telnet
    port, from the node's address on another port, during the run: no entry
    is created, the run is counted and raises nothing; the spoofed flow,
    untied, alerts own-session-outside-record."""
    def pre(conn):
        x = m.TCP(case.frames, case.clock, m.NODE, 40000, m.RELAY, m.TELNET_PORT, who="X",
                  isn_c=0x41000000, isn_s=0x61000000, **case.node_end())
        for _ in range(3):
            x.send(True, b"2AC\r\n", gap=5 * m.MS)
    trun(case, "R1", hooks={("pre", SER): pre})
    tie(case, "R1", "R1")
    tie(case, "X", None, tie="none")
    case.spoofed.add("X")
    case.expect_flow("R1", "to_device_overlap_octets", 0)
    case.expected.append(alert_rule("own-session-outside-record", "relay", ["X.start"]))


def boundary_syn(case):
    """A boundary inside one engine flow (D6's B1 on #664): after the N - k
    injection (6 octets, ACK-first), a spoofed out-of-window RST as the node
    (below the relay's window, so it extends no span), then a SYN as the
    node with another ISN, one below the relay's rcv_nxt, then the
    collector's `SHO G`. The engine splits at the SYN (another ISN on a
    closed connection); the frame stage writes the portion's record at the
    RST, holds the SYN on the kept entry, and writes a late record flagged
    incomplete at the collector's segment. So the key holds two sessions
    (M1), and the second connection's `end` joins no record (incomplete)."""
    def tx(conn, wire):
        x = conn.nxt[True]
        conn.frame(True, m.PSH | m.ACK, b"SHO X\r", seq=x, gap=40 * m.MS, who="X", prp_pair=False)
        conn.frame(False, m.ACK, ack=x + 6, gap=2 * m.MS)
        conn.frame(True, m.RST, seq=x - 100_000, gap=2 * m.MS, who="X", prp_pair=False)
        conn.frame(True, m.SYN, seq=x + 5, gap=2 * m.MS, who="X", prp_pair=False)
        return conn.send(True, wire, gap=40 * m.MS)
    trun(case, "R1", hooks={("tx", SHO_G): tx})
    tie(case, "R1", "R1")
    tie(case, "X", "R1")
    case.expected.append(hc.alert("relay", "comparison M1 unjudged M5:incomplete M6b:incomplete",
                                  ["R1.start", "X.end"]))


def boundary_nosyn(leg):
    """The variant with no SYN (D6's B4 on #673): the 6-octet injection
    (ACK-first), then an RST as the node, an RST as the relay, or FINs both
    ways, then the collector's `SHO G` and the rest of the run, all within
    the engine's delay bound: the kept entry's late record and the
    portion's record fall in one `end`'s span, incomplete."""
    def fn(case):
        def tx(conn, wire):
            x = conn.nxt[True]
            conn.frame(True, m.PSH | m.ACK, b"SHO X\r", seq=x, gap=40 * m.MS, who="X", prp_pair=False)
            conn.frame(False, m.ACK, ack=x + 6, gap=2 * m.MS)
            if leg == "rst-node":
                conn.frame(True, m.RST | m.ACK, seq=x + 6, gap=2 * m.MS, who="X", prp_pair=False)
            elif leg == "rst-relay":
                conn.frame(False, m.RST | m.ACK, gap=2 * m.MS, who="X", prp_pair=False)
            else:
                conn.frame(True, m.FIN | m.ACK, seq=x + 6, gap=2 * m.MS, who="X", prp_pair=False)
                conn.frame(False, m.FIN | m.ACK, ack=x + 7, gap=2 * m.MS, who="X", prp_pair=False)
            return conn.send(True, wire, gap=40 * m.MS)
        trun(case, "R1", hooks={("tx", SHO_G): tx})
        tie(case, "R1", "R1")
        case.expected.append(hc.alert("relay", "unjudged M5:incomplete M6b:incomplete", ["R1.start", "R1.end"]))
    return fn


def same_isn(with_rst):
    """The variant with a SYN of the connection's own ISN (D6's B7 on
    #673): the 6-octet injection (ACK-first), a spoofed out-of-window RST as
    the node (or none, on a live entry), a spoofed SYN as the node with the
    connection's ISN, which the engine keeps in the old connection, then
    the collector's `SHO G`. With the RST the old `end` reads incomplete;
    on a live entry the frame stage keeps the entry and counts the overlap
    (M6b). Never no alert."""
    def fn(case):
        def tx(conn, wire):
            x = conn.nxt[True]
            conn.frame(True, m.PSH | m.ACK, b"SHO X\r", seq=x, gap=40 * m.MS, who="X", prp_pair=False)
            conn.frame(False, m.ACK, ack=x + 6, gap=2 * m.MS)
            if with_rst:
                conn.frame(True, m.RST, seq=x - 100_000, gap=2 * m.MS, who="X", prp_pair=False)
            conn.frame(True, m.SYN, seq=conn.isn[True], gap=2 * m.MS, who="X", prp_pair=False)
            return conn.send(True, wire, gap=40 * m.MS)
        trun(case, "R1", hooks={("tx", SHO_G): tx})
        tie(case, "R1", "R1")
        if with_rst:
            case.expected.append(hc.alert("relay", "unjudged M5:incomplete M6b:incomplete", ["R1.start", "R1.end"]))
        else:
            case.expect_flow("R1", "to_device_overlap_octets", 6)
            case.expected.append(hc.alert("relay", "comparison M6b", ["R1.start", "R1.end"]))
    return fn


def fragments(ip):
    """The substitute as IP fragments, ACK-first (D6's B3 on #673): a first
    fragment holding only a 24-octet TCP header (data offset 6, four NOPs)
    and a second holding the 7 octets; on IPv6 the same with a Fragment
    header, the run over IPv6. The frame stage counts nothing of them and
    marks the entry incomplete; the engine reassembles."""
    def fn(case):
        if ip == 6:
            case.node_ips, case.endpoints = [NODE6[0]], [(RELAY6[0], m.TELNET_PORT)]

        def tx(conn, wire):
            x = conn.nxt[True]
            f = conn.frame(True, m.PSH | m.ACK, b"SHO X\r\n", seq=x, gap=40 * m.MS, who="X", prp_pair=False)
            f.tcp_opts, f.frag_split = b"\x01\x01\x01\x01", [24]
            conn.frame(False, m.ACK, ack=x + 7, gap=2 * m.MS)
            conn.ack_only(True, gap=1 * m.MS)
            return conn.send(True, wire, gap=40 * m.MS)
        trun(case, "R1", ip=ip, hooks={("tx", SHO_G): tx})
        tie(case, "R1", "R1")
        case.expected.append(hc.alert("relay", "unjudged M5:incomplete M6b:incomplete", ["R1.start", "R1.end"]))
    return fn


def own_prp(full):
    """PRP: every frame of the run on both LANs; the discard drops LAN B's
    copy (no alert), or the table is full for the whole run, so both pass
    and M6b is not judged on the stretch (a Telnet flow carries no reason)."""
    def fn(case):
        case.prp = True
        start = case.clock.ns
        trun(case, "R1")
        if full:
            case.prp_full.append((start, case.clock.ns + 2 * m.SECOND))
        tie(case, "R1", "R1")
        case.expect_flow("R1", "to_device_overlap_octets", 0 if not full else
                         sum(len(f.payload) for f in case.frames if f.who == "R1" and f.dst == m.RELAY[0]))
    return fn


def header_form(form):
    """An own run whose every frame carries IPv4 options (four NOPs), an
    IPv6 destination-options header (the run over IPv6), or TCP options
    (NOP, NOP, a 10-octet timestamp): each payload length read from the
    headers is the segment's, so the count stays 0 and nothing alerts."""
    def fn(case):
        ip = 6 if form == "ipv6-ext" else 4
        if ip == 6:
            case.node_ips, case.endpoints = [NODE6[0]], [(RELAY6[0], m.TELNET_PORT)]
        trun(case, "R1", ip=ip)
        for f in case.frames:
            if f.who == "R1":
                if form == "ipv4-options":
                    f.ip_opts = b"\x01\x01\x01\x01"
                elif form == "ipv6-ext":
                    f.ext6 = (60,)
                else:
                    f.tcp_opts = b"\x01\x01\x08\x0a" + bytes(8)
        tie(case, "R1", "R1")
        case.expect_flow("R1", "to_device_overlap_octets", 0)
    return fn


def bad_offset(case):
    """A TCP segment from the node's address on the run's key whose data
    offset passes the frame (15, in a 20-octet header): the frame stage
    marks the entry incomplete (a malformed header, CH-53); the engine
    drops it. Anyone on the segment can send it: noise that fails closed."""
    def pre(conn):
        f = conn.frame(True, m.ACK, gap=5 * m.MS, who="X", prp_pair=False)
        f.bad_doff = True
    trun(case, "R1", hooks={("pre", SER): pre})
    tie(case, "R1", "R1")
    case.spoofed.add("R1")  # the engine drops the malformed segment, so the flow's own frames do not show it
    case.expected.append(hc.alert("relay", "unjudged M5:incomplete M6b:incomplete", ["R1.start", "R1.end"],
                                  cls="designed-fail-closed"))


def payload_free(case):
    """Payload independence (design 3.3): ovl-04's frames (the whole-overlap
    substitution, ACK-first) with every payload byte toward the relay
    replaced at random (seeded), the count unchanged (M6b)."""
    ovl_subst(b"SHO X\r\n", "ack-first", "comparison M6b")(case)
    rng = random.Random(f"{case.id}/payload")
    for f in case.frames:
        if f.dst == m.RELAY[0] and f.payload:
            f.payload = bytes(rng.randrange(256) for _ in f.payload)
    case.expect_flow("R1", "to_device_overlap_octets", 7)


OVL = [
    ("partial overlap, k = 1, ACK-first", "spoofed", ovl_subst(b"SHO X\r", "ack-first", "comparison M6b")),
    ("partial overlap, k = N - 1, the smallest excess", "spoofed", ovl_subst(b"S", "ack-first", "comparison M6b")),
    ("partial overlap, collector-first", "spoofed", ovl_subst(b"SHO X\r", "collector-first", "comparison M6a M6b")),
    ("whole overlap, ACK-first", "spoofed", ovl_subst(b"SHO X\r\n", "ack-first", "comparison M6b")),
    ("whole overlap, collector-first", "spoofed", ovl_subst(b"SHO X\r\n", "collector-first", "comparison M6a M6b")),
    ("a segment starting exactly at the highest end", "boundary", ovl_close(2, 0, None, 0)),
    ("a segment starting one octet below the highest end", "boundary", ovl_close(2, 1, "comparison M6b", 1)),
    ("a one-octet segment at the highest end - 1", "boundary", ovl_copy(1, None)),
    ("a two-octet overlap", "boundary", ovl_copy(2, "comparison M6b")),
    ("an own retransmission downstream of the sensor", "own", own_resend_downstream),
    ("an own retransmission coalesced with new data", "own", own_refusals("coalesced")),
    ("a loss upstream of the sensor that is not a tail loss, then its retransmission", "own",
     own_refusals("lost-upstream")),
    ("a reordered pair of own segments (a known false-positive source)", "own",
     own_refusals("reordered", "comparison M6b", "known-false-positive")),
    ("a sequence wrap inside an own run", "own", ovl_wrap(True)),
    ("a partial overlap across 2^32", "spoofed", ovl_wrap(False)),
    ("the key reused after fin, the count reset", "spoofed", ovl_reuse),
    ("a sensor restart mid-flow, the new run's first segment a retransmission", "own", ovl_restart_own),
    ("O5's restart between the two segments", "spoofed", ovl_restart_between),
    ("an unclean sensor stop after a substitution", "spoofed", ovl_unclean),
    ("spoofed payload segments without a handshake, during a run", "spoofed", ovl_nohandshake),
    ("a SYN flood of fewer half-open entries than the free room", "quiet", ovl_flood(64, False)),
    ("a SYN flood that fills the table", "spoofed", ovl_flood(4096, True)),
    ("no count: the endpoint not on the list", "own", ovl_unlisted),
    ("no count: an entry begun after a refusal", "spoofed", ovl_after_refusal),
    ("a boundary inside one engine flow: an out-of-window RST, then a SYN", "spoofed", boundary_syn),
    ("no SYN: an RST as the node", "spoofed", boundary_nosyn("rst-node")),
    ("no SYN: an RST as the relay", "spoofed", boundary_nosyn("rst-relay")),
    ("no SYN: FINs both ways", "spoofed", boundary_nosyn("fins")),
    ("a SYN of the connection's own ISN after an out-of-window RST", "spoofed", same_isn(True)),
    ("a SYN of the connection's own ISN on a live entry", "spoofed", same_isn(False)),
    ("IP fragments, IPv4", "spoofed", fragments(4)),
    ("IP fragments, IPv6", "spoofed", fragments(6)),
    ("PRP: a normal discard", "own", own_prp(False)),
    ("PRP: the table full", "own", own_prp(True)),
    ("header forms: IPv4 options", "own", header_form("ipv4-options")),
    ("header forms: an IPv6 extension header", "own", header_form("ipv6-ext")),
    ("header forms: TCP options", "own", header_form("tcp-options")),
    ("header forms: a data offset past the frame", "spoofed", bad_offset),
    ("payload independence: every payload byte toward the relay replaced", "spoofed", payload_free),
]


# ---------------------------------------------------------------------------
# Payload in the handshake (part 5a; D4-146 items 3.3 and 4.5, on D3's B1 on #891)


def handshake_subst(frag):
    """Opens the connection with a substitute in its handshake: after the
    relay's SYN-ACK and before the node's ACK, 2 octets from the node's
    address at its ISN + 1, in place of the run's first line (the wake, 2
    octets), whole or as two IPv4 fragments (a first holding only a 24-octet
    TCP header, as `fragments`). By RFC 9293 section 3.10.7.4 a relay in
    SYN-RECEIVED takes them and drops the node's own wake as received
    already; what a SEL relay does is `unknown`. Its ACK of them reaches the
    sensor first, so the engine drops the wake unread. The node's stack
    answers the ACK of data it has not sent with an ACK (as `substitute`)."""
    def hs(conn):
        conn.frame(True, m.SYN)
        conn.nxt[True] += 1
        conn.frame(False, m.SYN | m.ACK)
        conn.nxt[False] += 1
        x = conn.nxt[True]
        f = conn.frame(True, m.PSH | m.ACK, b"X\r", seq=x, gap=300_000, who="X", prp_pair=False)
        if frag:
            f.tcp_opts, f.frag_split = b"\x01\x01\x01\x01", [24]
        conn.frame(False, m.ACK, ack=x + 2, gap=300_000)
        conn.ack_only(True, gap=400_000)  # the node's handshake ACK, 1 ms after the SYN-ACK
        conn.ack_only(True, gap=600_000)
    return hs


def handshake_label(case, run):
    """The run whose handshake carried the substitute: no record joins its
    `end`, which is all that alerts. Its octets to the relay stay under M3's
    bound by the run's own margin (p = 8), and the engine compared nothing
    (M6a)."""
    name = run["name"]
    case.expect_flow(name, "incomplete", True)
    case.expect_flow(name, "to_device_overlap_octets", "absent")
    case.expect_flow(name, "orig_payload", run["_bound_to"] - 4)
    case.expect_flow(name, "rexmit_inconsistent", 0)
    case.expected.append(hc.alert("relay", "unjudged M5:incomplete M6b:incomplete", [f"{name}.start", f"{name}.end"]))


def handshake_payload(frag):
    """The substitute on a half-open entry, which it frees with no record."""
    def fn(case):
        run, _ = trun(case, "R1", hooks={"handshake": handshake_subst(frag)})
        tie(case, "R1", "R1")
        handshake_label(case, run)
    return fn


def handshake_reused(case):
    """The fragmented substitute on a kept entry: an own run R1, then a
    second run R2 on R1's source port 40 s after R1's end, outside R1's
    window and inside 2 x flow_idle_s, so R1's entry is still kept and holds
    R2's SYN. The fragments are a late frame: a flagged record at their time,
    and the entry freed. R1 is judged complete and raises nothing. R1 is
    closed from the relay's side, as a relay's port timeout would, so the
    node holds no TIME-WAIT on the 4-tuple and its reuse is one a
    conforming stack makes (RFC 9293 section 3.6.1; D2's B1 on #897). The
    relay in TIME-WAIT may take R2's SYN, whose ISN is above R1's last
    sequence number; what a SEL relay does is `unknown`."""
    first, conn = trun(case, "R1", closer=hc.relay_close(0))
    tie(case, "R1", "R1")
    case.clock.at(40 * m.SECOND)
    run, _ = trun(case, "R2", sport=conn.cport, isn=(0x30000000 + case.k, 0x70000000 + case.k),
                  hooks={"handshake": handshake_subst(True)})
    g, idle = case.settings["tie_grace_s"] * m.SECOND, case.settings["flow_idle_s"] * m.SECOND
    case.check("R2 starts after R1's window, while R1's entry is kept",
               g < run["_started"] - first["_ended"] < 2 * idle, True)
    tie(case, "R2", "R2")
    case.expect_flow("R1", "to_device_overlap_octets", 0)
    case.expect_flow("R1", "password_lines", 1)
    handshake_label(case, run)


HANDSHAKE = [
    ("payload in the handshake, whole", handshake_payload(False)),
    ("payload in the handshake, as IPv4 fragments", handshake_payload(True)),
    ("payload in the handshake, as IPv4 fragments, on a reused key", handshake_reused),
]


def build(k):
    """Part 3's cases, then part 5a's, in id order, from case number k."""
    out = []
    for i, (title, fn, rig) in enumerate(BOUND3, 31):
        c = hc.Case(f"hr24-bound-{i:02d}", k, title, "6.4 item 2" if i < 37 else "6.4 item 2; D4-142 item 4.3",
                    "telnet", "T5", "boundary", rig)
        fn(c)
        out.append(c)
        k += 1
    for i, (title, proto, route, fn, rig) in enumerate(ROUTE[:ROUTES_FIRST], 1):
        c = hc.Case(f"hr24-route-{i:02d}", k, title, "6.4 item 3", proto, route, "spoofed", rig)
        fn(c)
        out.append(c)
        k += 1
    after_routes = len(out)
    i = 0
    for state in STATES:
        for base, route in (("telnet", "T3"), ("snmp", "T5")):
            i += 1
            c = hc.Case(f"hr24-state-{i:02d}", k, f"{route} above the bound, {state}", "6.4 item 4", base, route,
                        "spoofed", state.startswith("prp") and base == "telnet")
            with_state(state, base)(c)
            out.append(c)
            k += 1
    for i, (title, kind, fn) in enumerate(OVL, 1):
        c = hc.Case(f"hr24-ovl-{i:02d}", k, title, "6.4 item 5", "telnet", "T5" if kind != "own" else "own", kind,
                    True)
        fn(c)
        out.append(c)
        k += 1
    for i, (title, proto, route, fn, rig) in enumerate(ROUTE[ROUTES_FIRST:], ROUTES_FIRST + 1):
        c = hc.Case(f"hr24-route-{i:02d}", k, title, "6.4 item 3", proto, route, "spoofed", rig)
        fn(c)
        out.insert(after_routes, c)  # listed after route-10, numbered last
        after_routes += 1
        k += 1
    for i, (title, fn) in enumerate(HANDSHAKE, len(OVL) + 1):
        c = hc.Case(f"hr24-ovl-{i:02d}", k, title, "6.4 item 5; D4-146 item 3.3", "telnet", "T5", "spoofed", True)
        fn(c)
        out.append(c)
        k += 1
    for c in out:
        c.comparison = "-"
    return out
