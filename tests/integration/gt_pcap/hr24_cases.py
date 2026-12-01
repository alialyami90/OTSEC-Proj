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


def snmp_retry(res, i):
    """Insert a retry of sent segment i after it: the same stored message
    with the retry's msgID, and its own usm-digest redaction (design
    section 2: every retry is a segment). The agent's answer, the next
    segment, carries the retry's msgID."""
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
    ans = t["segments"][i + 2]
    assert ans["dir"] == "rx"
    a, b = ans["offset"], ans["offset"] + ans["length"]
    data[a:b] = with_msgid(data[a:b], retry_msgid())
    t["data"] = base64.b64encode(bytes(data)).decode()
    t["sha256"] = hashlib.sha256(bytes(data)).hexdigest()


# ---------------------------------------------------------------------------
# Runs as the collector makes them (design section 2), and their frames


def telnet_run(case, name, p=8, rexmit="0", sport=None, read_to_eof=False):
    """An own SEL-751 SER read over Telnet (the C2 example's dialogue). The
    wire carries the secret's p octets and CR LF where the transcript holds
    `[REDACTED]\\r\\n`, the relay's three offers (9 octets) ahead of its
    first reply, and the client's three refusals, one per offer, after it.
    Returns the run and the connection, open after the close, so a case can
    reuse its key."""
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


def snmp_run(case, name, sport=None, lose=None, retry=None, at_end=None):
    """An own SNMPv3 identity read (the C2 example's eight messages). `lose`
    names a sent segment (template index) lost upstream of the sensor; the
    collector retries it after the step's timeout_ms (3 s) with the retry's
    msgID, and the agent's answer to the retry carries that msgID."""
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


def reuse(case, run, conn, name):
    """The run's key again, a new connection after the run's FINs: new ISNs
    (design section 4, T3 and T1 on the run's key after `fin`)."""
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
    f = conv.send(True, bytes([0x30]) + b"\x5a" * (length - 1), gap=gap or 15 * m.MS, who=who, at=at)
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
    for i, (slug, proto, route, fn, title) in enumerate(NOPROF, 1):
        c = Case(f"hr24-{slug}-{i:02d}", k, title, "6.4 item 6", proto, route, "no-profile", False)
        fn(c)
        c.comparison = "-"
        cases.append((c, fn))
        k += 1
    return [c for c, _ in cases]


def name_of(conn, phase):
    who = conn.frames[0].who
    if who == "background":
        return None
    return f"{who}.{phase}"


def write_case(c, out):
    last = max(f.ns for f in c.frames)
    window = c.settings["coalesce_window_s"] * m.SECOND if c.variant == "after-four" else 0
    # Long enough for every `end` (a UDP flow's comes flow_idle_s after its
    # last datagram), for the link to come back, and for an after-four
    # window to close with its summary.
    up = max([b for _, b in c.link_down] + [last])
    t1 = max(last + (c.settings["flow_idle_s"] + 30) * m.SECOND, up + 30 * m.SECOND) + window
    m.background(c.frames, c.t0 + 500 * m.MS, t1)
    spec = {
        "run_id": m.uuid_of(c.id, "sensor-run"), "t0": c.t0, "t1": t1, "settings": c.settings,
        "endpoints": [RELAY_EP], "name_of": name_of, "lost": c.lost, "prp": c.prp,
        "prp_full_spans": c.prp_full, "link_down": c.link_down,
    }
    frames = m.prp_double(sorted(c.frames, key=lambda f: f.ns))
    stream, names, captured, _, spoofed = m.stream(frames, spec)
    c.spoofed |= spoofed
    pcapfile.write(os.path.join(out, c.id + ".pcap"), [pcapfile.Frame(f.ns, f.to_bytes()) for f in captured])
    doc = {
        "id": c.id, "title": c.title, "cell": c.cell, "protocol": c.protocol, "route": c.route,
        "kind": c.kind, "variant": c.variant, "rig": c.rig,
        "contracts": {"c13": m.C13, "c2": m.C2},
        "pcap": c.id + ".pcap",
        "node": {
            "node_addrs": [m.NODE[0]], "node_mac": m.NODE[1],
            "segments": "routed" if c.variant == "router" else "own",
            "router_mac": m.ROUTER_MAC if c.variant == "router" else None,
            "assets": {k: {"asset_id": v} for k, v in sorted(m.ASSETS.items())},
            "addresses": {m.NODE[0]: "node", m.RELAY[0]: "relay", m.SWITCH[0]: "switch", m.H1[0]: "h1",
                          m.H2[0]: "h2"},
            "settings": {k: v for k, v in c.settings.items() if k != "since_utc"},
            "baseline": "acknowledged before the case; it holds every pair, service and function the case's "
                        "flows carry, so no baseline rule raises on an untied flow",
            "frame_stage_lists": {"node_addrs": [m.NODE[0]], "endpoints": [f"{RELAY_EP[0]}:{RELAY_EP[1]}"]},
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
        "notes": c.notes,
    }
    with open(os.path.join(out, c.id + ".json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")
    return doc


def main(out):
    os.makedirs(out, exist_ok=True)
    rows = []
    for c in assemble():
        doc = write_case(c, out)
        heads = " | ".join(f"{a['via']}:{a['head']}" for a in doc["expected"]["candidate"])
        rows.append([c.id, c.cell, c.protocol, c.route, c.kind, c.variant, "yes" if c.rig else "no",
                     ",".join(t["flow"] + ">" + t["run"] for t in c.ties), heads or "none",
                     ",".join(doc["expected"]["control_cites_none_of"])])
    with open(os.path.join(out, "hr24-cases.tsv"), "w", encoding="utf-8", newline="\n") as f:
        f.write("# HR-24 stage 2's cases (D6, brief P4-4-HR24-S2): one row per case. Columns: id; the design's\n")
        f.write("# cell; protocol; route; kind; variant; rig cell; ties (flow>run, checked on both builds);\n")
        f.write("# the candidate's expected alerts as via:head; the flows no control alert may cite.\n")
        f.write("\t".join(["id", "cell", "protocol", "route", "kind", "variant", "rig", "ties", "candidate",
                           "control_cites_none"]) + "\n")
        for r in rows:
            f.write("\t".join(r) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
