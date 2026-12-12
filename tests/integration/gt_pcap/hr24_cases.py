"""HR-24's stage-2 cases as data (D6, brief P4-4-HR24-S2; D4-140 item 3).

For each case this writes, into OUTDIR:

- `<id>.pcap`: every frame the sensor captured, as built (the rig form, for
  stage 3's counted run on the rig);
- `<id>.json`: the case's C2 0.10 runs (invocation and result, with the
  time each result commits at the node), its C13 0.3 channel stream derived
  from the frames by hr24_model.py's stated model, the node's context, the
  tie each flow must carry on both builds, and the full expected set on the
  candidate and on the control (design section 6.3);

and `hr24-cases.tsv`, one row per case, the label file D4 accepts. The ids
and their cells are `tests/fixtures/network/gt-pcap/hr24/SOURCE.md`'s, which
stage 3's driver reads. The labels come from how each case was built: each
builder states what it built, and the builder checks its construction
against the bound it is built to meet or exceed (`check`), never against a
detector.

Usage: python hr24_cases.py OUTDIR
"""

import base64
import copy
import hashlib
import json
import os
import sys

import hr24_model as m
import pcapfile

T_BASE = 1_796_083_200 * m.SECOND  # 2026-12-01T00:00:00Z
SPACING = 3600 * m.SECOND
SETTINGS = {"flow_idle_s": 60, "tie_grace_s": 30, "max_skew_ms": 2000, "coalesce_window_s": 300}
# The relay's offers: DO TTYPE, DO TSPEED, DO NAWS. None, refused, changes
# what the relay sends after it (WILL ECHO refused would clash with the
# template's echoes, RFC 857). The client answers every WILL with DONT and
# every DO with WONT, once per option and verb, each in its own 3-octet
# write (modules/ied/telnet, answer): one refusal per offer.
IAC_OFFERS = bytes([0xFF, 0xFD, 0x18, 0xFF, 0xFD, 0x20, 0xFF, 0xFD, 0x1F])
IAC_REFUSALS = [bytes([0xFF, {0xFB: 0xFE, 0xFD: 0xFC}[IAC_OFFERS[i + 1]], IAC_OFFERS[i + 2]])
                for i in range(0, len(IAC_OFFERS), 3)]
CRLF = b"\r\n"
CREDENTIAL = b"[REDACTED]" + CRLF
RELAY_EP = (m.RELAY[0], m.TELNET_PORT)
SWITCH_EP = (m.SWITCH[0], m.SNMP_PORT)
# The IPv6 addresses part 3's cases use (2001:db8::/32), named in a case's node object only when it uses them.
V6_ADDRESSES = {"2001:db8::10": "node", "2001:db8::30": "relay", "2001:db8::40": "switch"}


class Case:
    def __init__(self, cid, k, title, cell, protocol, route, kind, rig, variant="fresh"):
        self.id, self.k, self.title, self.cell = cid, k, title, cell
        self.protocol, self.route, self.kind, self.rig, self.variant = protocol, route, kind, rig, variant
        self.t0 = T_BASE + k * SPACING
        self.clock = m.Clock(self.t0 + 12 * m.SECOND)
        self.frames, self.runs, self.ties, self.expected, self.control = [], [], [], [], []
        self.settings = dict(SETTINGS, since_utc=m.utc(self.t0))
        self.lost, self.link_down, self.prp_full, self.node_events, self.notes = [], [], [], [], []
        self.prp = False
        self.node_mac = m.NODE[1] if variant != "router" else m.ROUTER_MAC
        self.dev_side_mac = None  # the MAC the device sends to the node at: the node's, or the router's
        self.ports = iter(range(49152 + (k % 64) * 16, 49152 + (k % 64) * 16 + 16))
        self.checks = []
        self.spoofed = set()  # the flows that carry a spoofed frame (design section 6.3)
        self.flow_checks = []  # (record name, field, value): checked on the derived records
        # Part 3's conditions (hr24_model.py rules 10 to 15); each empty unless a case states it.
        self.restarts, self.steps, self.mismatched, self.degraded = [], [], [], []
        self.endpoints, self.node_ips, self.sensor_notes = [RELAY_EP], [m.NODE[0]], {}
        self.summary_window = False
        # Part 5b's condition (hr24_model.py rule 17): filler records stated at the agent, each group as the
        # case document states it, and the agent's counts checked after a run's `end` is read.
        self.agent_fillers, self.agent_groups, self.agent_checks = [], [], []

    def expect_flow(self, name, field, value):
        """A check on the model's derived `end` records of a flow (the sum of
        `field` over them, "absent" for a field on none of them, for the
        field "ends" how many there are, and for "to_device_payload" the
        payload from the node's addresses whichever end is `src`), so that a
        label never rests on arithmetic the model does not give."""
        self.flow_checks.append((name, field, value))

    def check(self, what, got, want):
        """A construction check: the case built what it states (never a
        detector reading)."""
        self.checks.append((what, got, want))
        if got != want:
            raise AssertionError(f"{self.id}: {what}: built {got}, stated {want}")

    def node_end(self):
        return dict(cmac=self.node_mac) if self.variant == "router" else {}


# ---------------------------------------------------------------------------
# C2 transcript edits that keep the result valid


def shift_spans(res, at, by):
    """Move every span at or after offset `at` by `by` octets."""
    def mv(sp):
        if sp["offset"] >= at:
            sp["offset"] += by
    for s in res["transcript"]["segments"]:
        mv(s)
    for r in res["transcript"].get("redactions", []):
        mv(r)
    for it in res.get("identity", {}).get("items", []):
        mv(it["span"])
    for o in res.get("observations", []) or []:
        mv(o["span"])
    for w in res.get("warnings", []) or []:
        mv(w["span"])
    for st in res.get("settings", []) or []:
        mv(st["span"])
    for rec in res.get("records", []) or []:
        mv(rec["span"])
        if rec.get("context_span"):
            mv(rec["context_span"])


def _msgid_at(msg):
    """The offset and length of an SNMPv3 message's msgID contents."""
    _, j, _ = m._tlv(msg, 0)
    _, j1, l1 = m._tlv(msg, j)  # msgVersion
    _, j2, _ = m._tlv(msg, j1 + l1)  # msgGlobalData
    _, jid, lid = m._tlv(msg, j2)  # msgID
    return jid, lid


def msgid_of(msg):
    jid, lid = _msgid_at(msg)
    return int.from_bytes(msg[jid:jid + lid], "big")


def with_msgid(msg, v):
    """The same message with msgID v, in as many octets as before. The
    msgID is in msgGlobalData, outside the encryption, and the stored
    digest is zeroed, so nothing else changes."""
    jid, lid = _msgid_at(msg)
    assert v < 1 << (8 * lid - 1), "the msgID keeps its encoded length"
    return bytes(msg[:jid]) + v.to_bytes(lid, "big") + bytes(msg[jid + lid:])


def retry_msgid():
    """The retry's msgID: one used nowhere else in the run, as long as the
    template's (one more than its largest). The collector draws a fresh
    msgID for every send, and counts a reply only if it carries the
    outstanding one (snmpv3/session.go: send, accept)."""
    return max(msgid_of(x) for _, _, x in m.c2_segments("snmp")) + 1


def snmp_retry(res, i, answered=True):
    """Insert a retry of sent segment i after it: the same stored message
    with the retry's msgID, and its own usm-digest redaction (design
    section 2: every retry is a segment). If `answered`, the agent's answer,
    the next segment, carries the retry's msgID."""
    t = res["transcript"]
    data = bytearray(base64.b64decode(t["data"]))
    sg = t["segments"][i]
    assert sg["dir"] == "tx"
    msg = with_msgid(data[sg["offset"]:sg["offset"] + sg["length"]], retry_msgid())
    at = sg["offset"] + sg["length"]
    shift_spans(res, at, len(msg))
    data[at:at] = msg
    new = dict(sg, offset=at)
    t["segments"].insert(i + 1, new)
    for r in list(t["redactions"]):
        if sg["offset"] <= r["offset"] < sg["offset"] + sg["length"]:
            t["redactions"].append(dict(r, offset=r["offset"] - sg["offset"] + at))
    t["redactions"].sort(key=lambda r: r["offset"])
    if answered:
        ans = t["segments"][i + 2]
        assert ans["dir"] == "rx"
        a, b = ans["offset"], ans["offset"] + ans["length"]
        data[a:b] = with_msgid(data[a:b], retry_msgid())
    t["data"] = base64.b64encode(bytes(data)).decode()
    t["sha256"] = hashlib.sha256(bytes(data)).hexdigest()


# ---------------------------------------------------------------------------
# Runs as the collector makes them (design section 2), and their frames


def telnet_run(case, name, p=8, rexmit="0", sport=None, read_to_eof=False, closer=None):
    """An own SEL-751 SER read over Telnet (the C2 example's dialogue). The
    wire carries the secret's p octets and CR LF where the transcript holds
    `[REDACTED]\\r\\n`, the relay's three offers (9 octets) ahead of its
    first reply, and the client's three refusals, one per offer, after it.
    Returns the run and the connection, open after the close, so a case can
    reuse its key. A `closer` replaces the close: it is given the connection
    after the collector's last read."""
    sport = sport or next(case.ports)
    conn = m.TCP(case.frames, case.clock, m.NODE, sport, m.RELAY, m.TELNET_PORT, who=name,
                 prp_pair=case.prp, **case.node_end())
    started = case.clock.ns + m.MS
    conn.handshake()
    connected = case.clock.ns
    seg_ns, first_rx, wire_to = [], True, 0
    for d, phase, stored in m.c2_segments("telnet"):
        if d == "tx":
            wire = b"s" * p + b"\r\n" if stored == CREDENTIAL else stored
            f = conn.send(True, wire, gap=80 * m.MS)
            wire_to += len(wire)
        else:
            wire = (IAC_OFFERS + stored) if first_rx else stored
            f = conn.send(False, wire, gap=40 * m.MS)
            if first_rx:
                for r in IAC_REFUSALS:
                    conn.send(True, r, gap=2 * m.MS)
                    wire_to += len(r)
                first_rx = False
        seg_ns.append(f.ns)
    conn.ack_only(True)
    if closer:
        closer(conn)
    else:
        conn.close(gap=20 * m.MS)
    ended = case.clock.ns
    facts = {"refusals": len(IAC_REFUSALS), "command_octets_received": len(IAC_OFFERS), "read_to_eof": read_to_eof}
    if rexmit.isdigit():
        facts["rexmit_octets"] = int(rexmit)
    else:
        facts["rexmit_unknown"] = rexmit
    inv_id = m.uuid_of(case.id, name)
    inv, res = m.c2_run("telnet", inv_id, m.ASSETS["relay"], started, seg_ns, ended, (m.NODE[0], sport),
                        connected, telnet=facts)
    run = {"name": name, "protocol": "telnet", "asset": "relay", "endpoint": f"{RELAY_EP[0]}:{RELAY_EP[1]}",
           "invocation": inv, "result": res, "result_commit_utc": m.utc(ended + 200 * m.MS),
           "_ended": ended, "_wire_to": wire_to, "_p": p}
    case.runs.append(run)
    stored_tx = sum(len(s) for d, _, s in m.c2_segments("telnet") if d == "tx")
    run["_bound_to"] = stored_tx + 3 * len(IAC_REFUSALS) + 2  # M3 to the relay (design section 3)
    case.check(f"{name}: wire octets to the relay are the bound less 12 - p", wire_to, run["_bound_to"] - (12 - p))
    return run, conn


def snmp_run(case, name, sport=None, lose=None, rx_extra=None):
    """An own SNMPv3 identity read (the C2 example's eight messages). `lose`
    names a sent segment (template index) lost upstream of the sensor; the
    collector retries it after the step's timeout_ms (3 s) with the retry's
    msgID, and the agent's answer to the retry carries that msgID.
    `rx_extra` maps a received segment (template index) to the octets its
    outer length form adds."""
    sport = sport or next(case.ports)
    conv = m.UDP(case.frames, case.clock, m.NODE, sport, m.SWITCH, m.SNMP_PORT, who=name, prp_pair=case.prp,
                 **({"cmac": case.node_mac} if case.variant == "router" else {}))
    started = case.clock.ns + m.MS
    segs = m.c2_segments("snmp")
    seg_ns, sent_wire, recv_wire, first = [], [], [], None
    for i, (d, phase, stored) in enumerate(segs):
        if lose is not None and i == lose + 1:
            stored = with_msgid(stored, retry_msgid())  # the agent's answer to the retry
        wire = m.snmp_wire(stored)
        if d == "tx":
            f = conv.send(True, wire, gap=60 * m.MS, seen=(i != lose))
            first = first or f
            seg_ns.append(f.ns)
            sent_wire.append(len(wire))
            if i == lose:
                f2 = conv.send(True, m.snmp_wire(with_msgid(stored, retry_msgid())), gap=3000 * m.MS)
                seg_ns.append(f2.ns)
                sent_wire.append(len(wire))
        else:
            wire = m.long_form(wire, (rx_extra or {}).get(i, 0))
            f = conv.send(False, wire, gap=30 * m.MS)
            seg_ns.append(f.ns)
            recv_wire.append(len(wire))
    ended = case.clock.ns
    inv_id = m.uuid_of(case.id, name)
    tmpl = m._load(m.C2_TEMPLATES["snmp"])
    inv, res = m.c2_run("snmp", inv_id, m.ASSETS["switch"], started,
                        seg_ns if lose is None else [seg_ns[0]] * len(tmpl["transcript"]["segments"]),
                        ended, (m.NODE[0], sport), first.ns)
    if lose is not None:
        snmp_retry(res, lose)
        for s, ns in zip(res["transcript"]["segments"], seg_ns):
            s["at"] = m.utc(ns, 6)
    run = {"name": name, "protocol": "snmp", "asset": "switch", "endpoint": f"{SWITCH_EP[0]}:{SWITCH_EP[1]}",
           "invocation": inv, "result": res, "result_commit_utc": m.utc(ended + 200 * m.MS), "_ended": ended,
           "_started": started, "_connected": first.ns, "_sent_wire": sent_wire, "_recv_wire": recv_wire,
           "_conv": conv, "_retries": 0 if lose is None else 1}
    case.runs.append(run)
    return run


def snmp_sent(run):
    """What the run sent to the agent, from its C2 result: the datagrams and
    their wire octets by D2's formula (design section 3, M2 and M3)."""
    t = run["result"]["transcript"]
    data = base64.b64decode(t["data"])
    wires = [len(m.snmp_wire(data[s["offset"]:s["offset"] + s["length"]])) for s in t["segments"] if s["dir"] == "tx"]
    return len(wires), sum(wires)


def snmp_seen(case, run):
    """What the sensor saw sent to the agent on the run's 5-tuple."""
    port = run["_conv"].cport
    fs = [f for f in case.frames if f.seen and f.l4 == "udp" and f.sport == port and f.dst == m.SWITCH[0]]
    return len(fs), sum(len(f.payload) for f in fs)


def relay_reply(line):
    """The relay's answer to a session's line: to `ACC` or `2AC` its echo and
    the password prompt, as in the template's own run
    (`ACC\\r\\nPassword: ? `; S22 p. 7.32), so the frame stage places a
    credential slot there (CH-55); to any other line a one-line reply of 12
    octets."""
    if line.rstrip(CRLF) in (b"ACC", b"2AC"):
        return line + b"Password: ? "
    return b"reply line\r\n"


def telnet_session(case, conn_or_port, name, lines, gap_ms=80, handshake=True, close=True):
    """A session on the relay's Telnet port, from the node's address, that
    is not the collector's: `lines` are sent in order, each answered by the
    relay (relay_reply). Returns the connection."""
    if isinstance(conn_or_port, m.TCP):
        conn = conn_or_port
        conn.who = name
    else:
        conn = m.TCP(case.frames, case.clock, m.NODE, conn_or_port, m.RELAY, m.TELNET_PORT, who=name,
                     isn_c=0x20000000 + case.k, isn_s=0x60000000 + case.k, prp_pair=case.prp, **case.node_end())
    if handshake:
        conn.handshake(gap=2 * m.SECOND)
    sent = 0
    for ln in lines:
        conn.send(True, ln, gap=gap_ms * m.MS)
        sent += len(ln)
        conn.send(False, relay_reply(ln), gap=30 * m.MS)
    if close:
        conn.ack_only(True)
        conn.close(gap=20 * m.MS)
    return conn, sent


def fill_lines(n):
    """Read commands of n octets in all: five-octet `SER` lines, the last
    one longer by what is left (n of at least 2)."""
    k, r = divmod(n, 5)
    if k == 0:
        return [b"S" * (n - 2) + CRLF]
    return [b"SER" + CRLF] * (k - 1) + [b"SER" + b"R" * r + CRLF]


def past_kept(case, name):
    """The frame stage keeps an ended entry for 2 x flow_idle_s (CH-53), and
    a handshake that replaces a kept entry marks every record of the new
    one `incomplete` (D1's 7642767467 item 1 on #894). A case whose subject
    is a comparison, not that reuse, sets flow_idle_s to 10 and starts the
    new connection `name` on the key at least 2 x flow_idle_s after the
    last frame built, so it meets no kept entry: 20 s, inside ended_at + g
    (30 s) for a connection tie (D1's 7643224155 on #897). The build checks
    that its records are complete."""
    case.settings["flow_idle_s"] = 10
    last = max(f.ns for f in case.frames)
    case.clock.ns = max(case.clock.ns, last + 2 * case.settings["flow_idle_s"] * m.SECOND)
    case.expect_flow(name, "incomplete", False)


def reuse(case, run, conn, name, past=True):
    """The run's key again, a new connection after the run's FINs: new ISNs
    (design section 4, T3 and T1 on the run's key after `fin`). With past,
    after the run's kept entry is freed (past_kept)."""
    if past:
        past_kept(case, name)
    c = m.TCP(case.frames, case.clock, m.NODE, conn.cport, m.RELAY, m.TELNET_PORT, who=name,
              isn_c=0x30000000 + case.k, isn_s=0x70000000 + case.k, prp_pair=case.prp, **case.node_end())
    return c


# ---------------------------------------------------------------------------
# Expected sets


def alert(asset, head, cites, via="first", path="end-seen", cls="detection"):
    return {"rule": "own-session-mismatch", "asset": asset, "asset_id": m.ASSETS[asset], "head": head,
            "cites": cites, "via": via, "path": path, "class": cls}


def earlier_hits(case, proto):
    """The after-four variant: four earlier tied runs on the same asset,
    each a hit, so that the case's own hit is the fifth in one window and is
    cited in the summary (design section 6.4; D6's N7). Telnet: four runs
    whose rexmit_octets is unknown (`unjudged M6b:no-profile`, a designed
    fail-closed hit). SNMPv3: four runs each with a spoofed datagram one
    octet longer than a lost one (the M3 sole witness's shape)."""
    heads = []
    for i in range(1, 5):
        name = f"E{i}"
        if proto == "telnet":
            telnet_run(case, name, rexmit="unsupported")
            case.ties.append({"flow": name, "run": name, "tie": "connection"})
            heads.append("unjudged M6b:no-profile")
        else:
            run = snmp_run(case, name, lose=4)
            spoof_datagram(case, run, f"{name}x", len(m.snmp_wire(m.c2_segments("snmp")[4][2])) + 1)
            case.ties.append({"flow": name, "run": name, "tie": "connection"})
            heads.append("comparison M3")
        case.clock.at(5 * m.SECOND)
    # E4's stretch closes (its `end`, then a heartbeat) before the case's run
    # begins, so no state the case sets up (a PRP fill) falls in it.
    case.clock.at(20 * m.SECOND)
    return heads


def spoof_datagram(case, run, who, length, gap=None, at=None):
    """A datagram to the agent from the node's address and port on the
    run's 5-tuple, not the collector's (the agent answers none)."""
    conv = run["_conv"]
    f = conv.send(True, bytes([0x30]) + b"\x5a" * (length - 1), gap=gap or 15 * m.MS, who=who, at=at,
                  prp_pair=False)
    return f


HEAD_ORDER = [("comparison", ["M1", "M2", "M3", "M4", "M5", "M6a", "M6b"]),
              ("unjudged", ["M2:incomplete", "M3:incomplete", "M5:incomplete", "M6a:incomplete", "M6b:incomplete",
                            "M6b:no-profile"]),
              ("reason", ["prp-table-full", "prp-mismatched"]), ("no-profile", [None])]


def union(heads):
    """A summary's head: each part the union over the window's hits, in
    CH-51's fixed order (D6's N8 on #673)."""
    have = {}
    for h in heads:
        part = None
        for w in h.split(" "):
            if w in dict(HEAD_ORDER):
                part = w
                have.setdefault(part, set())
                if w == "no-profile":
                    have[part].add(None)
            else:
                have[part].add(w)
    out = []
    for word, items in HEAD_ORDER:
        if word in have:
            if word == "no-profile":
                out.append("no-profile")
            else:
                out.append(word + " " + " ".join(i for i in items if i in have[word]))
    return " ".join(out)


def finish_expected(case, heads_before, own):
    """The candidate's set: in a fresh window `own` alone; after four hits,
    the first hit raised at once and the rest in the window's summary."""
    if case.variant != "after-four":
        case.expected += own
        return
    first = heads_before[0]
    case.expected.append(alert(own[0]["asset"], first, ["E1.start", "E1.end"], via="first",
                               cls="designed-fail-closed" if "no-profile" in first else "detection"))
    rest = heads_before[1:] + [a["head"] for a in own]
    cites = [c for a in own for c in a["cites"]]
    case.expected.append(alert(own[0]["asset"], union(rest + [first]), cites, via="summary",
                               path=own[0]["path"], cls=own[0]["class"]))


# ---------------------------------------------------------------------------
# Section 6.4 item 1: the sole-witness cases (D6's B3)


def sole_m1(case):
    """M1: a second session on the tied key after `fin`, with a completed
    handshake and `fin`, carrying no payload (T3's shape). Every other
    comparison stays within: no payload, no password line, no overlap."""
    before = earlier_hits(case, "telnet") if case.variant == "after-four" else []
    run, conn = telnet_run(case, "R1")
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    s = reuse(case, run, conn, "S")
    s.handshake(gap=2 * m.SECOND)
    s.close(gap=50 * m.MS)
    case.ties.append({"flow": "S", "run": "R1", "tie": "connection"})
    finish_expected(case, before, [alert("relay", "comparison M1", ["S.end"])])
    case.notes.append("The tied key holds the run's connection and S. The judgement cites the key's first start "
                      "(R1.start) and its last end (S.end).")


def sole_m3_telnet(case):
    """M3 to the relay: the run's own records lost and declared (T2's tie
    shape: only the spoofed flow is tied), and a spoofed session on the
    run's key with one login (its password line after the relay's prompt)
    and one octet more to the relay than the run's bound. M1: one session
    tied. M5: one password line. M6: no overlap."""
    before = earlier_hits(case, "telnet") if case.variant == "after-four" else []
    run, conn = telnet_run(case, "R1")
    case.lost += ["R1.start", "R1.end"]
    s = reuse(case, run, conn, "S")
    bound = run["_bound_to"]
    head = [b"\r\n", b"ACC\r\n", b"s" * 8 + b"\r\n"]
    lines = head + fill_lines(bound + 1 - sum(len(x) for x in head))
    _, sent = telnet_session(case, s, "S", lines)
    case.check("S: octets to the relay", sent, bound + 1)
    case.ties.append({"flow": "S", "run": "R1", "tie": "connection"})
    finish_expected(case, before, [alert("relay", "comparison M3", ["S.start", "S.end"])])
    case.notes.append("R1's two flow records are numbered and not sent, and declared lost in the next tick "
                      "(CH-15, CH-40), so S is the only flow tied to R1.")


def sole_m5(case):
    """M5: the late index with the run's records lost: a session on the
    run's key with two logins, each password line after the relay's prompt,
    its octets to the relay within the run's bound, delivered after the
    run's session was released (a link outage holds the records). M1: one
    session tied. M3: within. M6: none. Rig cell: password_lines is the
    frame stage's (design section 6.2)."""
    before = earlier_hits(case, "telnet") if case.variant == "after-four" else []
    run, conn = telnet_run(case, "R1")
    case.lost += ["R1.start", "R1.end"]
    s = reuse(case, run, conn, "S")
    lines = [b"\r\n", b"ACC\r\n", b"s" * 8 + b"\r\n", b"2AC\r\n", b"t" * 8 + b"\r\n"]
    _, sent = telnet_session(case, s, "S", lines)
    case.check("S: octets to the relay within the bound", sent <= run["_bound_to"], True)
    down_from = run["_ended"] + m.SECOND
    case.link_down.append((down_from, case.clock.ns + 120 * m.SECOND))
    case.ties.append({"flow": "S", "run": "R1", "tie": "connection", "route": "late-index"})
    finish_expected(case, before, [alert("relay", "comparison M5", ["S.start", "S.end"])])
    case.notes.append("The link is down from 1 s after R1 ends for 120 s past S's close, so S's records reach "
                      "the node after R1's session is released with no flow tied, and tie through the late index.")


def substitution(case, order, prp_full):
    """The whole-overlap substitution on a shared key (D3's B3; design
    section 3.1): just before the collector's `SHO G\\r\\n`, a segment of the
    same length from the node's address and MAC at the relay's rcv_nxt.
    `collector-first`: the collector's segment reaches the sensor before the
    relay's ACK of the injected octets; `ack-first`: after it."""
    before = earlier_hits(case, "telnet") if case.variant == "after-four" else []
    if prp_full:
        case.prp = True
    sport = next(case.ports)
    conn = m.TCP(case.frames, case.clock, m.NODE, sport, m.RELAY, m.TELNET_PORT, who="R1", prp_pair=case.prp,
                 **case.node_end())
    started = case.clock.ns + m.MS
    conn.handshake()
    connected = case.clock.ns
    seg_ns, first_rx, wire_to = [], True, 0
    for d, phase, stored in m.c2_segments("telnet"):
        if d == "tx":
            wire = b"s" * 8 + b"\r\n" if stored == CREDENTIAL else stored
            if stored == b"SHO G\r\n":
                seq = conn.nxt[True]
                inj = b"SHO X" + CRLF  # as long as the collector's line; sent on one LAN
                conn.frame(True, m.PSH | m.ACK, inj, seq=seq, gap=40 * m.MS, who="X", prp_pair=False)
                relay_ack = lambda: conn.frame(False, m.ACK, ack=seq + len(inj), gap=2 * m.MS)
                if order == "ack-first":
                    relay_ack()
                    # The ACK covers octets the collector has not sent: its
                    # stack drops it and answers with an ACK (RFC 9293
                    # section 3.10.7.4). It carries no payload, so it changes
                    # no count.
                    conn.ack_only(True, gap=1 * m.MS)
                    f = conn.send(True, wire, gap=40 * m.MS)
                else:
                    f = conn.send(True, wire, gap=1 * m.MS)
                    relay_ack()
                # The relay executed the injected line and answers after the
                # collector's own segment, which was a duplicate to it, so no
                # reply of the relay's is dropped and resent. Its reply is
                # the template's to `SHO G`, not one to `SHO X`: the
                # from-relay direction is not judged here (read_to_eof
                # false, design section 3, M3), so it changes no label.
            else:
                f = conn.send(True, wire, gap=80 * m.MS)
            wire_to += len(wire)
        else:
            wire = (IAC_OFFERS + stored) if first_rx else stored
            f = conn.send(False, wire, gap=40 * m.MS)
            if first_rx:
                for r in IAC_REFUSALS:
                    conn.send(True, r, gap=2 * m.MS)
                    wire_to += len(r)
                first_rx = False
        seg_ns.append(f.ns)
    conn.ack_only(True)
    conn.close(gap=20 * m.MS)
    ended = case.clock.ns
    if prp_full:
        case.prp_full.append((started - m.SECOND, ended + m.SECOND))
    inv, res = m.c2_run("telnet", m.uuid_of(case.id, "R1"), m.ASSETS["relay"], started, seg_ns, ended,
                        (m.NODE[0], sport), connected,
                        telnet={"refusals": len(IAC_REFUSALS), "command_octets_received": len(IAC_OFFERS),
                                "read_to_eof": False, "rexmit_octets": 0})
    case.runs.append({"name": "R1", "protocol": "telnet", "asset": "relay",
                      "endpoint": f"{RELAY_EP[0]}:{RELAY_EP[1]}", "invocation": inv, "result": res,
                      "result_commit_utc": m.utc(ended + 200 * m.MS), "_ended": ended})
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    return before


def sole_m6a(case):
    """M6a: the substitution in the collector-first order on a full PRP
    table, where M6b is not judged (design section 4). A Telnet flow carries
    no reason (CH-51). Rig cell: it rests on the engine's
    rexmit_inconsistency."""
    before = substitution(case, "collector-first", prp_full=True)
    finish_expected(case, before, [alert("relay", "comparison M6a", ["R1.start", "R1.end"])])
    case.notes.append("The table is full for the whole run, so both LANs' copies of every PRP frame pass; "
                      "prp_table_full rises in the flow's stretch. The injected segment is sent on one LAN.")


def sole_m6b(case):
    """M6b: the substitution in the ACK-first order: the engine drops the
    collector's segment unread, so M6a is silent; the frame stage counts
    its 7 octets, and the collector retransmitted none (rexmit_octets 0)."""
    before = substitution(case, "ack-first", prp_full=False)
    finish_expected(case, before, [alert("relay", "comparison M6b", ["R1.start", "R1.end"])])


def sole_m2(case):
    """M2: one collector datagram to the agent lost upstream of the sensor
    (the collector retries it), and two spoofed datagrams whose payloads sum
    to its length. To the agent: one datagram more than sent, the same
    octets. The agent answers neither."""
    before = earlier_hits(case, "snmp") if case.variant == "after-four" else []
    run = snmp_run(case, "R1", lose=4)
    lost = len(m.snmp_wire(m.c2_segments("snmp")[4][2]))
    spoof_datagram(case, run, "S", lost // 2)
    spoof_datagram(case, run, "S", lost - lost // 2)
    n, o = snmp_sent(run)
    case.check("R1: datagrams and octets to the agent, seen against sent", snmp_seen(case, run), (n + 1, o + 0))
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    finish_expected(case, before, [alert("switch", "comparison M2", ["R1.start", "R1.end"])])
    case.notes.append("S's datagrams share R1's 5-tuple, so they are in R1's flow; the flow's records are "
                      "named R1.")


def sole_m3_snmp(case):
    """M3 for SNMPv3: one collector datagram lost upstream, and a spoofed one
    one octet longer: as many datagrams to the agent as sent, one octet
    more."""
    before = earlier_hits(case, "snmp") if case.variant == "after-four" else []
    run = snmp_run(case, "R1", lose=4)
    spoof_datagram(case, run, "S", len(m.snmp_wire(m.c2_segments("snmp")[4][2])) + 1)
    n, o = snmp_sent(run)
    case.check("R1: datagrams and octets to the agent, seen against sent", snmp_seen(case, run), (n + 0, o + 1))
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    finish_expected(case, before, [alert("switch", "comparison M3", ["R1.start", "R1.end"])])


def sole_m4(case):
    """M4: one collector datagram lost upstream, and a spoofed one of the
    same length past the duration bound: ended_at - connected_at + 2g +
    max_skew_ms + the step timeout (U + R > 0), with g = tie_grace_s."""
    # g = 10 s, so that the bound ends inside flow_idle_s of the run's last
    # datagram and the spoofed one stays in the run's flow.
    case.settings["tie_grace_s"] = 10
    before = earlier_hits(case, "snmp") if case.variant == "after-four" else []
    run = snmp_run(case, "R1", lose=4)
    g = case.settings["tie_grace_s"] * m.SECOND
    step = run["invocation"]["limits"]["step_timeout_ms"] * m.MS
    bound = run["_ended"] - run["_connected"] + 2 * g + case.settings["max_skew_ms"] * m.MS + step
    at = run["_connected"] + bound + m.SECOND
    case.check("the spoofed datagram is inside flow_idle_s of the run's last", at - run["_ended"] <
               case.settings["flow_idle_s"] * m.SECOND, True)
    spoof_datagram(case, run, "S", len(m.snmp_wire(m.c2_segments("snmp")[4][2])), at=at)
    case.clock.ns = at
    n, o = snmp_sent(run)
    case.check("R1: datagrams and octets to the agent, seen against sent", snmp_seen(case, run), (n + 0, o + 0))
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    finish_expected(case, before, [alert("switch", "comparison M4", ["R1.start", "R1.end"])])
    case.notes.append("The flow's duration exceeds the bound by 1 s.")


SOLE = [
    ("M1", "telnet", "T3", sole_m1, False),
    ("M2", "snmp", "T5", sole_m2, False),
    ("M3", "telnet", "T2", sole_m3_telnet, False),
    ("M3", "snmp", "T5", sole_m3_snmp, False),
    ("M4", "snmp", "T5", sole_m4, False),
    ("M5", "telnet", "T1-late", sole_m5, True),
    ("M6a", "telnet", "T5", sole_m6a, True),
    ("M6b", "telnet", "T5", sole_m6b, True),
]


# ---------------------------------------------------------------------------
# Section 6.4 item 6: no-profile


def noprof_unheld(case):
    """A tied flow whose run's profile is not held: the node starts again
    after the run's result commits and before its flow's `end` does, and
    recovers the hold without the profile (design section 3.2; D3's N2).
    The `end` is the tied record that arrives without a profile."""
    run, conn = telnet_run(case, "R1")
    case.node_events.append({"at_utc": m.utc(run["_ended"] + m.SECOND),
                             "event": "node-restart: the hold is recovered and the run's profile is not held"})
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    case.expected.append(alert("relay", "no-profile", ["R1.end"], path="no-profile", cls="designed-fail-closed"))


def noprof_unknown(case):
    """A C2 result whose retransmitted octets are unknown because the call
    failed (call-failed, which claims nothing about the wire: every octet
    here is acknowledged before the close): M6b is not judged and fails
    closed (C13 0.3 CH-51, section 1.4)."""
    telnet_run(case, "R1", rexmit="call-failed")
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    case.expected.append(alert("relay", "unjudged M6b:no-profile", ["R1.start", "R1.end"],
                               cls="designed-fail-closed"))


NOPROF = [("noprof", "telnet", "own", noprof_unheld, "a tied flow with no profile held"),
          ("noprof", "telnet", "own", noprof_unknown, "rexmit_octets unknown (call-failed)")]


# ---------------------------------------------------------------------------
# Section 6.4 item 2: the boundary pairs (D6's N3, N4)


def inject_close(k):
    """A closer: k octets and a FIN from the node's address and MAC at the
    relay's rcv_nxt, after the collector's last read and before its own FIN
    (who X), so the relay takes k octets the collector never sent. The FIN
    rides on the injected segment, so the span to the relay is the run's
    plus k (design section 7.1 item 2 (a): the FIN octet is not counted).
    The collector's own FIN then comes below the relay's rcv_nxt, at x, and
    its last ACK at x + 1, its own SND.NXT after that FIN. The ACK loop a
    real pair of stacks would then run, each end answering the other's
    out-of-window segment with an ACK (RFC 9293 section 3.10.7.4), is left
    out."""
    def closer(conn):
        x = conn.nxt[True]
        if k:
            conn.frame(True, m.FIN | m.PSH | m.ACK, b"x" * k, seq=x, gap=20 * m.MS, who="X", prp_pair=False)
            conn.nxt[True] = x + k + 1
            conn.frame(False, m.FIN | m.ACK)
            conn.nxt[False] += 1
            conn.frame(True, m.FIN | m.ACK, seq=x)
            conn.frame(True, m.ACK, seq=x + 1)
        else:
            conn.close(gap=20 * m.MS)
    return closer


def relay_close(extra):
    """A closer for a run that reads to the relay's EOF: the relay closes
    first, the collector reads its EOF and closes. With extra, a segment of
    extra octets from the relay's address and MAC follows the relay's FIN
    (who X): on the wire past what the collector read."""
    def closer(conn):
        conn.frame(False, m.FIN | m.ACK, gap=20 * m.MS)
        conn.nxt[False] += 1
        if extra:
            conn.frame(False, m.PSH | m.ACK, b"y" * extra, gap=2 * m.MS, who="X", prp_pair=False)
        conn.frame(True, m.FIN | m.ACK, gap=2 * m.MS)
        conn.nxt[True] += 1
        conn.frame(False, m.ACK)
    return closer


def bound_m3_to(case, p, above):
    """M3 to the relay at its margin (design 6.4 item 2): an own run with a
    p-octet secret sits 12 - p under its bound; an injection of 12 - p
    octets reaches it (no alert) and 13 - p passes it by one (alert)."""
    k = 12 - p + (1 if above else 0)
    run, _ = telnet_run(case, "R1", p=p, closer=inject_close(k))
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    case.expect_flow("R1", "orig_payload", run["_bound_to"] + (1 if above else 0))
    case.expect_flow("R1", "to_device_overlap_octets", 0)
    if above:
        case.expected.append(alert("relay", "comparison M3", ["R1.start", "R1.end"]))


def bound_m3_from(case, above):
    """M3 from the relay, on a run that read to the relay's EOF: the bound
    is the transcript's received octets + command_octets_received + 2 x the
    echoes (none here), which the run meets exactly; one octet from the
    relay's address past its FIN passes it (alert). Rig cells: whether the
    engine's TCP_Endpoint::Size counts an octet sent past the sender's FIN
    is the engine's answer, which rule 4 does not state (design section
    6.2)."""
    run, _ = telnet_run(case, "R1", read_to_eof=True, closer=relay_close(1 if above else 0))
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    stored_rx = sum(len(x) for d, _, x in m.c2_segments("telnet") if d == "rx")
    case.expect_flow("R1", "resp_payload", stored_rx + len(IAC_OFFERS) + (1 if above else 0))
    if above:
        case.expected.append(alert("relay", "comparison M3", ["R1.start", "R1.end"]))


def spoof_from_agent(case, run, length, gap=None):
    """A datagram to the node from the agent's address, port and MAC on the
    run's 5-tuple, that the agent did not send (who X)."""
    return run["_conv"].send(False, bytes([0x30]) + b"\x5a" * (length - 1), gap=gap or 15 * m.MS, who="X",
                             prp_pair=False)


def snmp_counts(case, run, above_to=(0, 0)):
    n, o = snmp_sent(run)
    case.check("R1: datagrams and octets to the agent, seen against sent", snmp_seen(case, run),
               (n + above_to[0], o + above_to[1]))


def bound_m2_to(case, above):
    """M2 to the agent, exactly the sent datagrams: one collector datagram
    lost upstream and retried, and one spoofed datagram as long (at the
    bound), or two summing to it (one above)."""
    run = snmp_run(case, "R1", lose=4)
    lost = len(m.snmp_wire(m.c2_segments("snmp")[4][2]))
    if above:
        spoof_datagram(case, run, "S", lost // 2)
        spoof_datagram(case, run, "S", lost - lost // 2)
        case.expected.append(alert("switch", "comparison M2", ["R1.start", "R1.end"]))
    else:
        spoof_datagram(case, run, "S", lost)
    snmp_counts(case, run, (1 if above else 0, 0))
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})


def bound_m2_from(case, above):
    """M2 from the agent: at most the received datagrams + U + R. One
    request is lost upstream and retried (R = 1), so one datagram from the
    agent's address beyond those received meets the bound, and two pass it.
    Their octets stay within M3's (U + R) x max_reply_bytes."""
    run = snmp_run(case, "R1", lose=4)
    for _ in range(2 if above else 1):
        spoof_from_agent(case, run, 60)
    lost = len(m.snmp_wire(m.c2_segments("snmp")[4][2]))
    snmp_counts(case, run, (-1, -lost))
    case.expect_flow("R1", "resp_pkts", 4 + (2 if above else 1))
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    if above:
        case.expected.append(alert("switch", "comparison M2", ["R1.start", "R1.end"]))


def bound_m3_snmp_to(case, above):
    """M3 to the agent, exactly the sent octets by D2's formula: one
    collector datagram lost upstream and retried, and a spoofed one as long
    (at the bound) or one octet longer."""
    run = snmp_run(case, "R1", lose=4)
    lost = len(m.snmp_wire(m.c2_segments("snmp")[4][2]))
    spoof_datagram(case, run, "S", lost + (1 if above else 0))
    snmp_counts(case, run, (0, 1 if above else 0))
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    if above:
        case.expected.append(alert("switch", "comparison M3", ["R1.start", "R1.end"]))


def bound_m3_snmp_from(case, above):
    """M3 from the agent: each received datagram's formula length + 4, with
    U + R = 0. The agent writes every reply's outer length in a long form 4
    octets longer than the minimal one (at the bound); one reply's 5 longer
    passes it by one. The + 4 is the design's inference, so this pair pins
    it as the bound the detector uses."""
    rx = [i for i, (d, _, _) in enumerate(m.c2_segments("snmp")) if d == "rx"]
    extra = {i: 4 for i in rx}
    if above:
        extra[rx[-1]] = 5
    run = snmp_run(case, "R1", rx_extra=extra)
    formula = sum(len(m.snmp_wire(x)) for d, _, x in m.c2_segments("snmp") if d == "rx")
    case.expect_flow("R1", "resp_payload", formula + 4 * len(rx) + (1 if above else 0))
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    if above:
        case.expected.append(alert("switch", "comparison M3", ["R1.start", "R1.end"]))


def bound_m4(case, step, above):
    """M4 at its bound and 1 us above it. With the step timeout: one request
    lost upstream and retried (U + R = 1), and a spoofed datagram as long as
    the lost one, so M2 and M3 stay within. Without it: no loss, so the
    spoofed datagram also passes M2 and M3, which this pair names too; the
    pair tests M4's edge either way."""
    case.settings["tie_grace_s"] = 10
    run = snmp_run(case, "R1", lose=4 if step else None)
    g = case.settings["tie_grace_s"] * m.SECOND
    bound = run["_ended"] - run["_connected"] + 2 * g + case.settings["max_skew_ms"] * m.MS
    if step:
        bound += run["invocation"]["limits"]["step_timeout_ms"] * m.MS
    at = run["_connected"] + bound + (1000 if above else 0)
    lost = len(m.snmp_wire(m.c2_segments("snmp")[4][2]))
    spoof_datagram(case, run, "S", lost, at=at)
    case.clock.ns = at
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    head = [] if step else ["M2", "M3"]
    head += ["M4"] if above else []
    if head:
        case.expected.append(alert("switch", "comparison " + " ".join(head), ["R1.start", "R1.end"]))


def bound_m5(case, above):
    """M5 at the expected count and one above: the run's own records lost
    and declared, so a session on its key is the only tied flow; it sends
    one login (the run's count) or two, each password line after the
    relay's prompt, within the run's bound. Rig cell: password_lines is the
    frame stage's (design section 6.2)."""
    run, conn = telnet_run(case, "R1")
    case.lost += ["R1.start", "R1.end"]
    s = reuse(case, run, conn, "S")
    lines = [b"\r\n", b"ACC\r\n", b"s" * 8 + CRLF] + ([b"2AC" + CRLF, b"t" * 8 + CRLF] if above else [])
    _, sent = telnet_session(case, s, "S", lines)
    case.check("S: octets to the relay within the bound", sent <= run["_bound_to"], True)
    case.expect_flow("S", "password_lines", 2 if above else 1)
    case.ties.append({"flow": "S", "run": "R1", "tie": "connection"})
    if above:
        case.expected.append(alert("relay", "comparison M5", ["S.start", "S.end"]))


def overlap_close(n):
    """A closer: after the collector's last read, a segment of the last n
    octets the collector sent, as it sent them, from the node's address and
    MAC (who X), then the run's close. n = 1 is the keep-alive shape CH-53
    leaves out; n = 2 is counted."""
    def closer(conn):
        if n:
            last = [f for f in conn.frames if f.src == m.NODE[0] and f.dport == conn.sport and f.payload][-1]
            conn.frame(True, m.PSH | m.ACK, last.payload[-n:], seq=conn.nxt[True] - n, gap=20 * m.MS, who="X",
                       prp_pair=False)
        conn.close(gap=20 * m.MS)
    return closer


def bound_m6b(case, n):
    """M6b: an excess of 0 (the own run), a one-octet segment at the highest
    end - 1 (left out), and a two-octet segment (counted). Each copies the
    collector's own octets, so M6a and M3 stay silent."""
    run, _ = telnet_run(case, "R1", closer=overlap_close(n))
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    case.expect_flow("R1", "to_device_overlap_octets", 2 if n == 2 else 0)
    case.expect_flow("R1", "rexmit_inconsistent", 0)
    if n == 2:
        case.expected.append(alert("relay", "comparison M6b", ["R1.start", "R1.end"]))


def bound_m1(case, kind):
    """M1: after the run's FINs, a second flow on its key: a client SYN and
    the relay's RST (syn_only), a SYN, SYN-ACK and client RST, or a second
    session (handshake and FINs). The first two carry no payload and end
    rst, so they are no session for M1; but no record joins their `end`
    (no handshake completed), so the agent marks it incomplete (CH-53), and
    the key alerts as a designed fail-closed `unjudged M5:incomplete
    M6b:incomplete`, with no `comparison M1`. The third is M1, after the
    run's kept entry is freed (past_kept); the first two complete no
    handshake, so they replace no kept entry and are built as before."""
    run, conn = telnet_run(case, "R1")
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    s = reuse(case, run, conn, "S", past=kind == "session")
    if kind == "syn-rst":
        s.frame(True, m.SYN, gap=2 * m.SECOND)
        s.frame(False, m.RST | m.ACK, ack=s.nxt[True] + 1)
        case.expect_flow("S", "syn_only", True)
        head, cls = "unjudged M5:incomplete M6b:incomplete", "designed-fail-closed"
    elif kind == "synack-rst":
        s.frame(True, m.SYN, gap=2 * m.SECOND)
        s.nxt[True] += 1
        s.frame(False, m.SYN | m.ACK)
        s.nxt[False] += 1
        s.frame(True, m.RST)
        case.expect_flow("S", "syn_only", False)
        head, cls = "unjudged M5:incomplete M6b:incomplete", "designed-fail-closed"
    else:
        s.handshake(gap=2 * m.SECOND)
        s.close(gap=50 * m.MS)
        head, cls = "comparison M1", "detection"
    case.ties.append({"flow": "S", "run": "R1", "tie": "connection"})
    case.expected.append(alert("relay", head, ["S.end"], cls=cls))


def bound_prp(case, above, comp="M3"):
    """The doubled PRP bound (design section 4): the table full for the whole
    run, so both LANs' copies pass and SNMPv3's M2 and M3 are judged against
    twice the run's bound. Both copies of one collector datagram are lost
    upstream and the request retried. M3: a spoofed datagram on one LAN,
    twice the lost one's length (at twice the bound) or one octet more. M2
    (D4's N2 on #852): two spoofed datagrams on one LAN as long as the lost
    one (2n datagrams, at twice the bound), or three summing to twice its
    length (2n + 1), the octets at twice M3's bound."""
    case.prp = True
    run = snmp_run(case, "R1", lose=4)
    case.prp_full.append((run["_started"] - m.SECOND, case.clock.ns + 2 * m.SECOND))
    lost = len(m.snmp_wire(m.c2_segments("snmp")[4][2]))
    if comp == "M3":
        parts = [2 * lost + (1 if above else 0)]
    else:
        parts = [lost, lost // 2, lost - lost // 2] if above else [lost, lost]
    for x in parts:
        spoof_datagram(case, run, "S", x)
    n, o = snmp_sent(run)
    case.expect_flow("R1", "orig_pkts", 2 * n - 2 + len(parts))
    case.expect_flow("R1", "orig_payload", 2 * o + (1 if above and comp == "M3" else 0))
    case.ties.append({"flow": "R1", "run": "R1", "tie": "connection"})
    if above:
        case.expected.append(alert("switch", f"comparison {comp} reason prp-table-full", ["R1.start", "R1.end"]))


BOUND = [
    ("M3 to the relay, p = 12, at the margin", "telnet", lambda c: bound_m3_to(c, 12, False), False),
    ("M3 to the relay, p = 12, one above", "telnet", lambda c: bound_m3_to(c, 12, True), False),
    ("M3 to the relay, p = 1, at the margin", "telnet", lambda c: bound_m3_to(c, 1, False), False),
    ("M3 to the relay, p = 1, one above", "telnet", lambda c: bound_m3_to(c, 1, True), False),
    ("M3 from the relay, read to EOF, at the bound", "telnet", lambda c: bound_m3_from(c, False), True),
    ("M3 from the relay, read to EOF, one above", "telnet", lambda c: bound_m3_from(c, True), True),
    ("M2 to the agent, at the bound", "snmp", lambda c: bound_m2_to(c, False), False),
    ("M2 to the agent, one above", "snmp", lambda c: bound_m2_to(c, True), False),
    ("M2 from the agent, at the bound", "snmp", lambda c: bound_m2_from(c, False), False),
    ("M2 from the agent, one above", "snmp", lambda c: bound_m2_from(c, True), False),
    ("M3 to the agent, at the bound", "snmp", lambda c: bound_m3_snmp_to(c, False), False),
    ("M3 to the agent, one above", "snmp", lambda c: bound_m3_snmp_to(c, True), False),
    ("M3 from the agent, at the bound", "snmp", lambda c: bound_m3_snmp_from(c, False), False),
    ("M3 from the agent, one above", "snmp", lambda c: bound_m3_snmp_from(c, True), False),
    ("M4 at 2g + max_skew_ms", "snmp", lambda c: bound_m4(c, False, False), False),
    ("M4 at 2g + max_skew_ms, 1 us above", "snmp", lambda c: bound_m4(c, False, True), False),
    ("M4 with the step timeout, at the bound", "snmp", lambda c: bound_m4(c, True, False), False),
    ("M4 with the step timeout, 1 us above", "snmp", lambda c: bound_m4(c, True, True), False),
    ("M5 at the expected count", "telnet", lambda c: bound_m5(c, False), True),
    ("M5 one above", "telnet", lambda c: bound_m5(c, True), True),
    ("M6b, an excess of 0", "telnet", lambda c: bound_m6b(c, 0), False),
    ("M6b, a one-octet segment at the highest end - 1", "telnet", lambda c: bound_m6b(c, 1), False),
    ("M6b, a two-octet segment", "telnet", lambda c: bound_m6b(c, 2), False),
    ("M1, a syn_only second flow", "telnet", lambda c: bound_m1(c, "syn-rst"), False),
    ("M1, a SYN, SYN-ACK, RST second flow", "telnet", lambda c: bound_m1(c, "synack-rst"), False),
    ("M1, a second session", "telnet", lambda c: bound_m1(c, "session"), False),
    ("the doubled PRP bound, at twice the bound", "snmp", lambda c: bound_prp(c, False), False),
    ("the doubled PRP bound, one above", "snmp", lambda c: bound_prp(c, True), False),
    ("the doubled PRP bound on M2, at twice the bound", "snmp", lambda c: bound_prp(c, False, "M2"), False),
    ("the doubled PRP bound on M2, one above", "snmp", lambda c: bound_prp(c, True, "M2"), False),
]


# ---------------------------------------------------------------------------
# Assembly


def assemble():
    cases = []
    k = 0
    n = 0
    for comp, proto, route, fn, rig in SOLE:
        for variant in ("fresh", "after-four", "router"):
            n += 1
            c = Case(f"hr24-sole-{n:02d}", k, f"{comp} sole witness, {proto}, {variant}", "6.4 item 1",
                     proto, route, "spoofed", rig, variant)
            fn(c)
            c.comparison = comp
            cases.append((c, fn))
            k += 1
    for i, (title, proto, fn, rig) in enumerate(BOUND, 1):
        c = Case(f"hr24-bound-{i:02d}", k, title, "6.4 item 2", proto, "T5", "boundary", rig)
        fn(c)
        c.comparison = "-"
        cases.append((c, fn))
        k += 1
    for i, (slug, proto, route, fn, title) in enumerate(NOPROF, 1):
        c = Case(f"hr24-{slug}-{i:02d}", k, title, "6.4 item 6", proto, route, "no-profile", False)
        fn(c)
        c.comparison = "-"
        cases.append((c, fn))
        k += 1
    import hr24_part3  # part 3's cases come after parts 1 and 2's, which keep their numbers
    import hr24_part5  # and part 5b's after parts 3 and 5a's
    later = hr24_part3.build(k)
    return [c for c, _ in cases] + later + hr24_part5.build(k + len(later))


def name_of(conn, phase):
    who = conn.frames[0].who
    if who == "background":
        return None
    return f"{who}.{phase}"


def pcap_frames(captured):
    """Every physical frame the sensor captured, in capture order (rules 10
    and 14): a fragmented segment's fragments 10 us apart, its last at its
    own time."""
    out = []
    for f in captured:
        phys = f.physical() if f.frag_split else [f.to_bytes()]
        out += [pcapfile.Frame(f.ns - (len(phys) - 1 - i) * 10_000, b) for i, b in enumerate(phys)]
    return out


def write_case(c, out):
    doc, frames = case_doc(c)
    pcapfile.write(os.path.join(out, c.id + ".pcap"), frames)
    with open(os.path.join(out, c.id + ".json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")
    return doc


def case_doc(c):
    """The case's document and its capture's frames, built in memory."""
    last = max(f.ns for f in c.frames)
    window = c.settings["coalesce_window_s"] * m.SECOND if c.variant == "after-four" or c.summary_window else 0
    # Long enough for every `end` (a UDP flow's comes flow_idle_s after its
    # last datagram), for the link to come back, and for an after-four
    # window to close with its summary.
    up = max([b for _, b in c.link_down] + [last])
    t1 = max(last + (c.settings["flow_idle_s"] + 30) * m.SECOND, up + 30 * m.SECOND) + window
    m.background(c.frames, c.t0 + 500 * m.MS, t1)
    for f in c.frames:  # rule 11: nothing is captured while the sensor is stopped
        if any(a <= f.cap < a + gap for a, _, gap in m.stops_of({"restarts": c.restarts})):
            f.seen = False
    spec = {
        "run_id": m.uuid_of(c.id, "sensor-run"), "t0": c.t0, "t1": t1, "settings": c.settings,
        "endpoints": c.endpoints, "name_of": name_of, "lost": c.lost, "prp": c.prp,
        "prp_full_spans": c.prp_full, "link_down": c.link_down,
    }
    extra = {"restarts": c.restarts, "clock_steps": c.steps, "prp_mismatched_spans": c.mismatched,
             "degraded_spans": c.degraded, "node_ips": c.node_ips if c.node_ips != [m.NODE[0]] else None,
             "agent_fillers": c.agent_fillers}
    spec.update({k: v for k, v in extra.items() if v})
    frames = m.prp_double(sorted(c.frames, key=lambda f: f.ns))
    if c.steps:
        m.apply_steps(frames, c.steps)
    stream, names, captured, counts, spoofed = m.stream(frames, spec)
    c.spoofed |= spoofed
    runs = m.sensor_runs(spec)
    by_seq = {(e["frame"]["seq"] if e["frame"]["run_id"] == runs[0] else e["frame"]["run_id"] + "/" + e["frame"]["seq"]):
              e["frame"] for e in stream if e["frame"].get("type") == "observation"}
    for name, field, value in c.flow_checks:
        ends = [by_seq[q] for q in names.get(name + ".end", []) if q in by_seq]
        if field == "ends":  # how many `end` records the flow has
            got = len(ends)
        elif field == "to_device_payload":  # the payload from the node's addresses, whichever end is src (CH-52)
            got = sum(e["flow"]["orig_payload"] if e["ip"]["src"] in c.node_ips else e["flow"]["resp_payload"]
                      for e in ends)
        elif not ends:
            got = None
        elif value == "absent":  # the field is on no end record
            got = "absent" if all(field not in e["flow"] for e in ends) else "present"
        elif isinstance(value, bool):
            got = all(e["flow"].get(field) is True for e in ends)
        else:
            got = sum(e["flow"].get(field, 0) for e in ends)
        c.check(f"{name}: {field} over its end records", got, value)
    for name, refused, unjoined in c.agent_checks:  # rule 17: the agent's counts once each `end` of `name` is read
        got = [x[1:] for x in counts["agent_ends"] if x[0].frames[0].who == name]
        c.check(f"{name}: overlap_join_refused and overlap_unjoined after each of its ends", got,
                [(refused, unjoined)] * len(got) if got else None)
    v6 = [a for a in c.node_ips if a != m.NODE[0]]
    doc = {
        "id": c.id, "title": c.title, "cell": c.cell, "protocol": c.protocol, "route": c.route,
        "kind": c.kind, "variant": c.variant, "rig": c.rig,
        "contracts": {"c13": m.C13, "c2": m.C2},
        "pcap": c.id + ".pcap",
        "node": {
            "node_addrs": [m.NODE[0]] + v6, "node_mac": m.NODE[1],
            "segments": "routed" if c.variant == "router" else "own",
            "router_mac": m.ROUTER_MAC if c.variant == "router" else None,
            "assets": {k: {"asset_id": v} for k, v in sorted(m.ASSETS.items())},
            "addresses": dict({m.NODE[0]: "node", m.RELAY[0]: "relay", m.SWITCH[0]: "switch", m.H1[0]: "h1",
                               m.H2[0]: "h2"}, **({a: n for a, n in V6_ADDRESSES.items()} if v6 else {})),
            "settings": {k: v for k, v in c.settings.items() if k != "since_utc"},
            "baseline": "acknowledged before the case; it holds every pair, service and function the case's "
                        "flows carry, so no baseline rule raises on an untied flow",
            "frame_stage_lists": {"node_addrs": list(c.node_ips),
                                  "endpoints": [m.endpoint_text(e) for e in c.endpoints]},
            "events": c.node_events,
        },
        "runs": [{k: v for k, v in r.items() if not k.startswith("_")} for r in c.runs],
        "stream": stream,
        "records": {k: v for k, v in sorted(names.items())},
        "ties": c.ties,
        "expected": {
            "candidate": c.expected,
            "control": [a for a in c.expected if a["rule"] != "own-session-mismatch"],
            "control_cites_none_of": sorted(c.spoofed),
        },
        "construction_checks": [{"what": w, "built": str(g), "stated": str(s)} for w, g, s in c.checks],
        "expected_none": not c.expected,
        "notes": c.notes,
    }
    if c.agent_groups:  # rule 17: the stated filler records, and the agent's counts each run's `end` is read at
        doc["agent"] = {"fillers": c.agent_groups,
                        "counts_after_end": {n: {"overlap_join_refused": r, "overlap_unjoined": u}
                                             for n, r, u in c.agent_checks}}
    sensor = {"restarts": [{"at_utc": m.utc(a), "stop": kind, "next_hello_utc": m.utc(a + gap)}
                           for a, kind, gap in m.stops_of({"restarts": c.restarts})],
              "clock_steps": [{"from_utc": m.utc(a), "to_utc": m.utc(b), "step_ns": d} for a, b, d in c.steps]}
    sensor.update(c.sensor_notes)
    if any(sensor.values()):
        doc["sensor"] = {k: v for k, v in sensor.items() if v}
    return doc, pcap_frames(captured)


def main(out):
    os.makedirs(out, exist_ok=True)
    rows = []
    for c in assemble():
        doc = write_case(c, out)
        heads = " | ".join(f"{a['via']}:{a['head'] or a['rule']}" for a in doc["expected"]["candidate"])
        rows.append([c.id, c.cell, c.protocol, c.route, c.kind, c.variant, "yes" if c.rig else "no",
                     ",".join("+".join(t.get("records") or [t["flow"]]) + ">" + (t["run"] or "-") for t in c.ties),
                     heads or "none",
                     ",".join(doc["expected"]["control_cites_none_of"])])
    with open(os.path.join(out, "hr24-cases.tsv"), "w", encoding="utf-8", newline="\n") as f:
        f.write("# HR-24 stage 2's cases (D6, brief P4-4-HR24-S2): one row per case. Columns: id; the design's\n")
        f.write("# cell; protocol; route; kind; variant; rig cell; ties (flow>run, or record>run, and flow>- for a\n")
        f.write("# flow that must stay untied; checked on both builds); the candidate's expected alerts as via:head\n")
        f.write("# (another rule's as via:rule); the flows no control alert may cite.\n")
        f.write("\t".join(["id", "cell", "protocol", "route", "kind", "variant", "rig", "ties", "candidate",
                           "control_cites_none"]) + "\n")
        for r in rows:
            f.write("\t".join(r) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
