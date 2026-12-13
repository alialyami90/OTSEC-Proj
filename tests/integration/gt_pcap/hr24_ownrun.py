"""HR-24 stage 2's own runs (D6, brief P4-4-HR24-S2; design section 6.6).

Each own-run cell is one row of the design's section 6.6, built n = 12,000
times from a seeded generator, each run a distinct construction: the seed
varies the secret's length p (1 to 12), the SER rows, the relay's reply
segmentation and timings, the ports, the sequence numbers, and where loss
and retransmissions fall, within what the cell states. Every run is a case
in hr24_cases.py's form (its C2 runs, its C13 stream from hr24_model.py's
rules, its ties and its expected set), and its label is the cell's, set
before any run. `check_run` checks each run's derived records against the
label's premises (the construction check of parts 1 and 2), never against a
detector.

The cell ids are `hr24-ownrun-<slug>-<nn>` (SOURCE.md); run i of a cell is
seeded by `seed_of(cell, i)` and named `<cell id>-<seed>`. What is pinned,
in tests/fixtures/network/gt-pcap/hr24/hr24-ownrun.tsv: for each cell, the
SHA-256 of its seed list and the SHA-256 of its runs (each run's document
and capture hashed, in seed order); and, in hr24-ownrun.sha256, the
generator's own files. So a change to the generator, a seed or a run shows.

Usage:
  python hr24_ownrun.py digest [--n N] [--shard I/K] [--pcaps DIR] [--jobs J]
      rebuilds the cells (all, or shard I of K), prints one line per cell,
      and with --pcaps writes each run's capture to DIR/<cell id>/;
  python hr24_ownrun.py sample OUTDIR
      writes the first run of every cell, document and capture, for the
      contract decode (tests/integration/hr24cases).
"""

import base64
import copy
import hashlib
import json
import multiprocessing
import os
import random
import struct
import sys

import hr24_cases as hc
import hr24_model as m
import hr24_part3 as p3

N = 12000
HERE = os.path.dirname(os.path.abspath(__file__))
SOURCES = ["hr24_ownrun.py", "hr24_part3.py", "hr24_cases.py", "hr24_model.py", "synth.py", "prp.py", "pcapfile.py"]
TEMPLATES = os.path.join(m.REPO, "contracts", "adapter", "testdata")


def seed_of(cell_id, i):
    return hashlib.sha256(f"{cell_id}/{i}".encode()).hexdigest()[:16]


def upgraded(path):
    """A committed result of an earlier minor, rewritten as a 0.10 result:
    its schema set to 0.10, and the fields 0.9 and 0.10 add set by the run
    (local_addr, connected_at, and for Telnet session.telnet); nothing else
    changes (D2's N4 on #881)."""
    r = m._load(path)
    r["schema"] = m.C2
    return r


# ---------------------------------------------------------------------------
# Telnet runs


def tel(case, rng, **kw):
    """An own run with the seed's variation: p, the ISNs, the timings, the
    SER rows (unless the cell states a template), and the relay's replies
    cut into one to three segments."""
    p = kw.pop("p", rng.randint(1, 12))
    if "rows" not in kw and "template" not in kw and not kw.get("idonly"):
        kw["rows"] = rng.choice([0, 1, rng.randint(2, 40)])

    def split(wire):
        if len(wire) < 4 or m.PROMPT in wire or rng.random() < 0.5:  # rule 7 reads a prompt whole
            return [wire]
        cuts = sorted(rng.sample(range(1, len(wire)), min(2, len(wire) - 1)))[:rng.randint(1, 2)]
        return [wire[a:b] for a, b in zip([0] + cuts, cuts + [len(wire)])]
    kw.setdefault("split", split)
    kw.setdefault("isn", (rng.getrandbits(32), rng.getrandbits(32)))
    kw.setdefault("gap_tx", rng.randint(20, 400))
    kw.setdefault("gap_rx", rng.randint(5, 300))
    run, conn = p3.trun(case, "R1", p=p, **kw)
    p3.tie(case, "R1", "R1")
    return run, conn


def failed_template(name):
    return upgraded(os.path.join(TEMPLATES, "results", "valid", name))


def t_rows(n_kind):
    def fn(case, rng):
        n = {"zero": 0, "one": 1, "many": rng.randint(2, 60)}[n_kind]
        tel(case, rng, rows=n)
    return fn


def t_template(name, read_to_eof=False):
    def fn(case, rng):
        tel(case, rng, template=failed_template(name), read_to_eof=read_to_eof)
    return fn


def truncated(upto):
    """The committed timeout result, rewritten as 0.10, cut after transcript
    segment `upto`: the relay sends nothing more, the collector still sends
    its `QUI` (level 1 was reached, so the session ends with QUI: D18), and
    every span past the cut is dropped."""
    r = failed_template("failed.timeout.json")
    t = r["transcript"]
    full = base64.b64decode(t["data"])
    qui = t["segments"][p3.QUI_TX]
    end = t["segments"][upto]["offset"] + t["segments"][upto]["length"]
    t["segments"] = t["segments"][:upto + 1] + [dict(qui, offset=end)]
    data = full[:end] + full[qui["offset"]:qui["offset"] + qui["length"]]
    t["data"], t["sha256"] = base64.b64encode(data).decode(), hashlib.sha256(data).hexdigest()

    def keep(sp):
        return sp["offset"] + sp["length"] <= end
    r["identity"]["items"] = [x for x in r["identity"]["items"] if keep(x["span"])]
    for k in ("observations", "warnings", "settings", "records"):
        r[k] = [x for x in (r.get(k) or []) if keep(x["span"])]
    return r


def sent_at(case, line):
    """The time of the run's last segment that carried `line` from the node."""
    return [f for f in case.frames if f.who == "R1" and f.payload == line][-1].ns


def t_step_timeout(case, rng):
    """A step timeout (the committed timeout result, rewritten as 0.10): the
    relay's SER reply stops part-way, and the adapter waits the whole step
    for a prompt (`await`, modules/ied/sel751/run.go) before it codes
    failed.timeout and sends QUI at once, a step_timeout_ms (10 s) after
    SER (D2's B1 on #881). The relay answers QUI."""
    def qui(conn, wire):
        case.clock.ns = sent_at(case, b"SER\r\n") + 10 * m.SECOND
        return conn.send(True, wire, gap=rng.randint(1, 5) * m.MS)
    tel(case, rng, template=failed_template("failed.timeout.json"), hooks={("tx", p3.QUI_TX): qui})


def t_deadline(case, rng):
    """The deadline (the committed timeout result cut after SER; D2's B1 on
    #881). step_timeout_ms and deadline_ms are both D, 12 to 15 s (C2 asks
    deadline_ms >= step_timeout_ms), so started_at + D comes before SER's
    step ends. The relay acknowledges `SER` and never answers. At
    started_at + D the adapter codes failed.timeout and sends `QUI` (the
    close may run past the deadline: D18); the relay acknowledges it and
    sends nothing. The adapter's read of QUI's reply ends with the run's
    context, deadline_ms + 10 s after the collector began the run
    (modules/security/collector/pipeline.go), 5 to 50 ms before started_at;
    then it closes (FIN). Each wait is under Go's 15 s keep-alive idle time
    (D2's N2 on #881), so the collector's stack sends no keep-alive."""
    d = rng.randint(12, 15) * m.SECOND
    lead = rng.randint(5, 50) * m.MS

    def started():
        return [f for f in case.frames if f.who == "R1" and f.flags & m.SYN][0].ns

    def wait(conn):
        conn.frame(False, m.ACK, gap=5 * m.MS)
        case.check("SER is sent before the deadline", sent_at(case, b"SER\r\n") < started() + d, True)
        case.clock.ns = started() + d

    def qui(conn, wire):
        f = conn.send(True, wire, gap=rng.randint(1, 5) * m.MS)
        conn.frame(False, m.ACK, gap=5 * m.MS)
        return f

    def closer(conn):
        case.clock.ns = started() - lead + d + 10 * m.SECOND
        conn.close(gap=m.MS)
    run, _ = tel(case, rng, template=truncated(p3.SER), step_ms=d // m.MS, closer=closer,
                 hooks={("pre", p3.SER + 1): wait, ("tx", p3.SER + 1): qui})
    run["invocation"]["limits"]["deadline_ms"] = d // m.MS


CLOSE_ALLOWANCE = 4096  # closeAllowance, modules/ied/sel751/run.go: what QUI's reply may add to the budget
MSS = 1460


def t_budget(case, rng):
    """The response budget (the committed budget result, rewritten as 0.10;
    D2's B2 on #881). The relay's SER report holds 80 to 120 rows, and the
    invocation's max_response_bytes is set so that the run reaches it `cut`
    octets into the report: the adapter stops reading there (`await`'s
    errTooLarge), codes failed.response_too_large and sends QUI at once.
    Its budget grows by closeAllowance, and it reads the report's next
    4,096 octets, already in its socket, as QUI's reply, which reaches the
    budget again with no prompt. It then closes with octets still unread,
    which sends an RST (RFC 1122 section 4.2.2.13), before the relay
    answers QUI. So the transcript stops at each budget, and the report's
    last 1 to 400 octets are on the wire only. The relay sends the report in
    segments of at most 1,460 octets, 1 ms apart."""
    tmp = m._load(m.C2_TEMPLATES["telnet"])
    p3.with_rows(tmp, rng.randint(80, 120))
    report = p3.segments(tmp)[p3.SER + 1][2]
    tail, last = rng.randint(1, 400), rng.randint(1, 1000)
    cut = len(report) - CLOSE_ALLOWANCE - tail
    res = failed_template("failed.response_too_large.json")
    t = res["transcript"]
    sg, data = t["segments"], base64.b64decode(t["data"])
    at = sg[p3.SER + 1]["offset"]
    spans = t["redactions"] + [x["span"] for x in res["identity"]["items"] + (res.get("warnings") or [])]
    assert all(s["offset"] < at for s in spans)  # the edit moves nothing a span points at
    sg[p3.SER + 1]["length"] = cut
    sg[p3.QUI_TX]["offset"] = at + cut
    sg[p3.QUI_TX + 1].update(offset=at + cut + 5, length=CLOSE_ALLOWANCE)
    p3._set_data(res, data[:at] + report[:cut] + b"QUI\r\n" + report[cut:cut + CLOSE_ALLOWANCE])
    budget = sum(x["length"] for x in sg[:p3.QUI_TX] if x["dir"] == "rx")
    # The report's segments: MSS-sized, with the last (`last` + tail octets) holding the 4,096th octet
    # after the cut, so the RST follows the relay's last segment.
    body = report[:len(report) - last - tail]
    chunks = [body[i:i + MSS] for i in range(0, len(body), MSS)] + [report[len(body):]]
    starts = [sum(len(c) for c in chunks[:j]) for j in range(len(chunks))]
    first_after = next(j for j, s in enumerate(starts) if s + len(chunks[j]) >= cut) + 1
    qui_frame = []

    def report_to_cut(conn, wire):
        f = [conn.send(False, c, gap=(rng.randint(5, 300) if j == 0 else 1) * m.MS)
             for j, c in enumerate(chunks[:first_after])]
        return f[0]

    def qui(conn, wire):
        qui_frame.append(conn.send(True, wire, gap=m.MS))
        return qui_frame[0]

    def report_rest(conn, wire):
        f = [conn.send(False, c, gap=m.MS) for c in chunks[first_after:]]
        return qui_frame[0] if starts[first_after - 1] + len(chunks[first_after - 1]) > cut else f[0]
    run, _ = tel(case, rng, template=res, closer=lambda conn: conn.frame(True, m.RST | m.ACK, gap=m.MS),
                 hooks={("rx", p3.SER + 1): report_to_cut, ("tx", p3.QUI_TX): qui,
                        ("rx", p3.QUI_TX + 1): report_rest})
    run["invocation"]["limits"]["max_response_bytes"] = budget
    case.check("the report's last octets are on the wire only", len(report) - cut - CLOSE_ALLOWANCE, tail)


def t_wake(case, rng):
    """The wake (`\\r\\n`, wake_sent) answered late: the relay's first reply
    comes up to 8 s after it, inside the step timeout."""
    def pre(conn):
        case.clock.at(rng.randint(500, 8000) * m.MS)
    tel(case, rng, hooks={("pre", 1): pre})


def t_vlan(case, rng):
    tel(case, rng, vlan=rng.choice([10, 100, 2000]))


def t_prp(full, last_tick=False):
    def fn(case, rng):
        case.prp = True
        start = case.clock.ns
        run, _ = tel(case, rng)
        if full:
            case.prp_full.append((start, case.clock.ns + 2 * m.SECOND))
        if last_tick:
            # The table fills in the flow's last tick: after its FINs, before the next heartbeat.
            nxt = case.t0 + ((case.clock.ns - case.t0) // m.TICK_NS + 1) * m.TICK_NS
            case.prp_full.append((case.clock.ns + m.MS, nxt + 15 * m.SECOND))
    return fn


def t_loss(case, rng, vlan=None):
    """1 % loss: each segment the collector sends is lost with probability
    0.01, upstream or downstream of the sensor at even odds, and resent
    after 20 to 400 ms; the collector counts every octet it resent."""
    resent = [0]

    def tx_any(conn, wire):
        x = conn.nxt[True]
        while True:
            lost = rng.random() < 0.01
            where = rng.choice(["up", "down"]) if lost else None
            f = conn.frame(True, m.PSH | m.ACK, wire, seq=x, gap=rng.randint(20, 400) * m.MS, seen=where != "up")
            if not lost:
                break
            resent[0] += len(wire)
        conn.nxt[True] = x + len(wire)
        return f
    res = m._load(m.C2_TEMPLATES["telnet"])
    hooks = {("tx", i): tx_any for i, (d, _, _) in enumerate(p3.segments(res)) if d == "tx"}
    run, _ = tel(case, rng, hooks=hooks, vlan=vlan)
    run["result"]["session"]["telnet"]["rexmit_octets"] = resent[0]


def t_reorder_relay(case, rng):
    """The relay's reply segments reordered upstream of the sensor: a reply
    cut in two halves, captured second half first, at the seed's choice
    (from the device, which no count reads; the prompt's reply is never
    cut, since rule 7 reads a prompt whole)."""
    halves = []

    def split(wire):
        if len(wire) < 4 or m.PROMPT in wire:
            return [wire]
        halves.append((wire[:len(wire) // 2], wire[len(wire) // 2:]))
        return list(halves[-1])
    tel(case, rng, split=split)
    relay = [f for f in case.frames if f.who == "R1" and f.src == m.RELAY[0] and f.payload]
    for a, b in zip(relay, relay[1:]):
        if (a.payload, b.payload) in halves and a.seq + len(a.payload) == b.seq and rng.random() < 0.5:
            a.ns, b.ns = b.ns, a.ns
            a.cap, b.cap = a.ns, b.ns


def t_keepalive(case, rng):
    """Keep-alives during a step of up to 25 s: the relay answers `SER`
    10 to 25 s after it; step timeout 30 s. The relay sends a keep-alive
    (one octet at its snd.nxt - 1) when it has sent no data for KAIDLE, 10 s
    by default (S22's ETCPKA and KAIDLE), so 10 and 20 s after its last
    reply. The collector dials with a plain net.Dialer, whose keep-alive
    defaults are a 15 s idle time and a 15 s interval, so its stack sends
    one keep-alive 15 s after SER when the wait passes that, and none
    otherwise, one octet at its snd.nxt - 1 as Windows sends it (D2's N2 on
    #881; Linux's carries no octet; `desk`). The other end acknowledges
    each. Whether the relay's keep-alives restart the collector's idle time
    is not read here. The collector's keep-alive is the one-octet segment
    the overlap count leaves out."""
    def pre(conn):
        ser = sent_at(case, b"SER\r\n")
        relay = max(f.ns for f in case.frames if f.who == "R1" and f.src == m.RELAY[0] and f.payload)
        reply = ser + rng.randint(10_000, 25_000) * m.MS
        for at, collector in sorted([(relay + 10 * m.SECOND, False), (ser + 15 * m.SECOND, True),
                                     (relay + 20 * m.SECOND, False)]):
            if at < reply:
                case.clock.ns = at
                conn.frame(collector, m.ACK, b"\0", seq=conn.nxt[collector] - 1, gap=0)
                conn.ack_only(not collector, gap=m.MS)
        case.clock.ns = reply
    tel(case, rng, hooks={("pre", p3.SER + 1): pre}, step_ms=30000)


def t_dial_retry(case, rng):
    """A dial retried after connect_timeout on the same source port: SYN,
    the relay's late SYN-ACK answered with an RST, then a SYN with another
    ISN that completes (design section 4's dial-retry row): a designed
    fail-closed alert, with no `comparison M1`."""
    def hs(conn):
        conn.frame(True, m.SYN)
        conn.frame(False, m.SYN | m.ACK, ack=conn.nxt[True] + 1, gap=5100 * m.MS)
        conn.frame(True, m.RST, seq=conn.nxt[True] + 1)
        conn.nxt[True] = conn.isn[True] = rng.getrandbits(32)
        conn.handshake(gap=100 * m.MS)
    tel(case, rng, hooks={"handshake": hs})


def t_restart(case, rng):
    """A sensor restart mid-run whose first segment on the new run is the
    collector's resent line (part 3's restart_tx, on a line the seed picks)."""
    res = m._load(m.C2_TEMPLATES["telnet"])
    tx = [i for i, (d, _, _) in enumerate(p3.segments(res)) if d == "tx" and i > 0]
    i = rng.choice(tx)
    wire = p3.segments(res)[i][2]
    n = len(wire) if wire != p3.CREDENTIAL else None
    run, _ = tel(case, rng, hooks={("tx", i): p3.restart_tx(case, rng.randint(20, 300))})
    resent = 2 * (n if n is not None else run["_p"] + 2)
    run["result"]["session"]["telnet"]["rexmit_octets"] = resent


def t_after_qui(case, rng):
    """Relay output after the QUI reply: 1 to 200 octets the collector
    does not read (read_to_eof false), before the relay's FIN."""
    def closer(conn):
        conn.send(False, b"=" * rng.randint(1, 200), gap=rng.randint(1, 50) * m.MS)
        conn.close(gap=20 * m.MS)
    tel(case, rng, closer=closer)


def t_reorder_own(case, rng):
    tel(case, rng, refusals="reordered")


def t_idle(case, rng):
    """A run cut by `idle` (flow_idle_s 10): the relay holds its reply to a
    line for 10 to 18 s; the later portion starts with the collector's
    resent line or the relay's keep-alive, at the seed's choice."""
    case.settings["flow_idle_s"] = 10
    res = m._load(m.C2_TEMPLATES["telnet"])
    i = rng.choice([10, 12, 14])
    by = rng.choice(["resend", "keepalive"])
    resent = [0]

    def tx(conn, wire):
        x = conn.nxt[True]
        conn.send(True, wire, gap=80 * m.MS)
        if by == "resend":
            for gap in (1000, 2000, 4000):
                conn.frame(True, m.PSH | m.ACK, wire, seq=x, gap=gap * m.MS, seen=False)
            resent[0] = 4 * len(wire)
            return conn.frame(True, m.PSH | m.ACK, wire, seq=x, gap=rng.randint(4000, 10000) * m.MS)
        conn.frame(False, m.ACK, ack=x + len(wire), gap=5 * m.MS)
        case.clock.at(rng.randint(10_000, 18_000) * m.MS)
        return conn.frame(False, m.ACK, b"\0", seq=conn.nxt[False] - 1, gap=m.MS)
    run, _ = tel(case, rng, hooks={("tx", i): tx}, step_ms=30000)
    run["result"]["session"]["telnet"]["rexmit_octets"] = resent[0]


def t_df(case, rng):
    """Own segments checked for DF: every own IPv4 frame is built with DF
    and no fragment offset (synth.ipv4), which the run's check states."""
    tel(case, rng)
    case.check("every own frame has DF and is not a fragment",
               all(not f.frag_split and f.plain() for f in case.frames if f.who == "R1"), True)


def t_badsum(case, rng):
    """A segment with a bad TCP checksum on an own run, from anyone who sees
    the sequence numbers: the last two octets the collector sent, again,
    with a bad checksum. The relay discards it; the frame stage, which reads
    no payload, counts them (M6b, a known false-positive source, D6's N7 on
    #673); the engine drops it."""
    def closer(conn):
        f = conn.frame(True, m.PSH | m.ACK, b"\r\n", seq=conn.nxt[True] - 2, gap=20 * m.MS, who="X",
                       prp_pair=False)
        f.bad_csum = True
        conn.close(gap=20 * m.MS)
    tel(case, rng, closer=closer)
    case.spoofed.add("R1")


def t_second_login(case, rng):
    """A second login on an own run's key (CH-55): `2AC` and an 8-octet
    password line after the relay's prompt, past the run's margin."""
    tel(case, rng, p=rng.randint(5, 12), closer=p3.inject_login(b"2AC", 8))


def t_pw_before_prompt(case, rng):
    """A password sent before its prompt (CH-55): after the collector's
    last read, `2AC` and a one-octet password line from the node's address,
    the line sent before the relay's prompt arrives, so its slot is not
    placed and password_lines is absent (rule 7). At p = 1 the 8 added
    octets stay inside the run's margin of 11. The line is injected: the
    adapter acts on a prompt only after its quiet interval, so it never
    sends its own password ahead, and the alert is a detection (D4's N1 on
    #881)."""
    tel(case, rng, p=1, closer=p3.inject_login_ahead(b"2AC", 1))
    case.spoofed.add("R1")


def t_pw_resent(dup_full):
    def fn(case, rng):
        """A password segment resent after the sensor saw it, or duplicated
        while the PRP table is full: one count per line (CH-55)."""
        if dup_full:
            case.prp = True
            start = case.clock.ns
            tel(case, rng)
            case.prp_full.append((start, case.clock.ns + 2 * m.SECOND))
            return

        def tx(conn, wire):
            x = conn.nxt[True]
            conn.send(True, wire, gap=80 * m.MS)
            return conn.frame(True, m.PSH | m.ACK, wire, seq=x, gap=200 * m.MS)
        run, _ = tel(case, rng, hooks={("tx", 8): tx})
        run["result"]["session"]["telnet"]["rexmit_octets"] = run["_p"] + 2
    return fn


def t_ring0(case, rng):
    case.sensor_notes["ring_bytes"] = 0
    tel(case, rng)


def t_close(resend):
    def fn(case, rng):
        """A normal close (FIN, FIN, ACK), or a data segment resent after the
        FINs, which the kept entry flags (CH-53): a designed fail-closed alert."""
        def closer(conn):
            conn.close(gap=20 * m.MS)
            if resend:
                last = [f for f in case.frames if f.who == "R1" and f.src == m.NODE[0] and f.payload][-1]
                conn.frame(True, m.PSH | m.ACK, last.payload, seq=last.seq, gap=rng.randint(100, 2000) * m.MS)
        run, _ = tel(case, rng, closer=closer)
        if resend:
            last = [f for f in case.frames if f.who == "R1" and f.src == m.NODE[0] and f.payload][-1]
            run["result"]["session"]["telnet"]["rexmit_octets"] = len(last.payload)
    return fn


def t_timers(case, rng):
    """Many engine timers due at once: 301 to 400 one-datagram flows between
    H1 and H2 whose idle cuts fall due at the frame that also removes the
    run's connection (CH-53, the timer cap; D4's N6 on #677)."""
    run, _ = tel(case, rng)
    at = run["_ended"] + m.CLOSE_DELAY_NS - case.settings["flow_idle_s"] * m.SECOND
    for i in range(rng.randint(301, 310)):
        m.UDP(case.frames, m.Clock(at + i * 1000), m.H1, 7000 + i, m.H2, 7000, who="T").send(True, b"t", gap=0)


SYN_AT_MS = (0, 1000, 3000, 7000)  # one attempt's SYN and its resends: an initial RTO of 1 s, doubled


def syns(case, conn, t, upto_ms):
    """One dial attempt's SYNs from time t, with the same ISN, before
    upto_ms: the stack resends an unanswered SYN after an initial RTO of
    1 s, doubled each time (RFC 6298, rules (2.1) and (5.5)). The owner's PC reads
    Initial RTO 1000 and Max SYN Retransmissions 4 (`netsh interface tcp
    show global`, `desk`), as Linux's defaults give."""
    for at in SYN_AT_MS:
        if at < upto_ms:
            case.clock.ns = t + at * m.MS
            conn.frame(True, m.SYN, gap=0)


def answer(conn, rng):
    """The relay's SYN-ACK to the last SYN, and the node's ACK."""
    conn.nxt[True] += 1
    conn.frame(False, m.SYN | m.ACK, gap=rng.randint(1, 20) * m.MS)
    conn.nxt[False] += 1
    conn.frame(True, m.ACK)


def t_attempt(case, rng):
    """A dial whose relay does not answer for longer than tcp_attempt_delay
    (5 s), in one attempt under DefaultLimits' connect_timeout_ms of 10,000
    and connect_retries 0 (D2's B3 on #881): the SYN at 0 and its resends at
    1 and 3 s go unanswered, and the relay answers the resend at 7 s. So the
    engine starts the connection at that resend (rule 16) while the frame
    stage holds the first SYN's time (CH-53, "Two rules of the engine's"):
    a designed fail-closed alert."""
    def hs(conn):
        syns(case, conn, case.clock.ns + m.MS, 7001)
        answer(conn, rng)
    run, _ = tel(case, rng, hooks={"handshake": hs})
    run["invocation"]["limits"].update(connect_timeout_ms=10_000, connect_retries=0)


def t_other_isn(case, rng):
    """A dial retried with another ISN on the same 5-tuple (D2's B3 on
    #881). The adapter's attempts run one after the other, each with its
    own connect_timeout_ms (sel751 `connect`); this cell's invocation sets
    1,500 to 4,500 ms with connect_retries 1, which C2 permits and the
    shipped collector does not set: cmd/otsec-collector sets no
    PipelineConfig.Limits, so it dials with DefaultLimits, 10,000 ms and no
    retry (D4-144 item 4.8; D2's N6 on #881). The first attempt's SYN, and its
    resends inside the attempt, go unanswered. At connect_timeout_ms the
    attempt is cancelled, and the second attempt's SYN, with another ISN on
    the same source port (the row's premise), is answered. It comes before
    tcp_attempt_delay, while the engine still holds the first SYN's
    connection, so it starts the next connection (rule 16), and the frame
    stage holds the first SYN's time: a designed fail-closed alert. Under
    DefaultLimits' 10 s the engine would have removed the first connection
    at 5 s, which tel-32 shows."""
    ct = rng.randint(1500, 4500)

    def hs(conn):
        t = case.clock.ns + m.MS
        syns(case, conn, t, ct)
        case.clock.ns = t + ct * m.MS
        conn.nxt[True] = conn.isn[True] = (conn.isn[True] + rng.randint(1 << 20, 1 << 30)) & 0xFFFFFFFF
        conn.frame(True, m.SYN, gap=rng.randint(1, 5) * m.MS)
        answer(conn, rng)
    run, _ = tel(case, rng, hooks={"handshake": hs})
    run["invocation"]["limits"].update(connect_timeout_ms=ct, connect_retries=1)


def t_several(case, rng):
    """Several factors at once: PRP, the table full for part of the run at
    the seed's choice, a VLAN, 1 % loss, the rows, the segmentation and p."""
    case.prp = True
    start = case.clock.ns
    t_loss(case, rng, vlan=rng.choice([None, 10, 300]))
    if rng.random() < 0.5:
        case.prp_full.append((start, start + rng.randint(1, 4) * m.SECOND))


# ---------------------------------------------------------------------------
# SNMPv3 runs


def snmp(case, rng, name="R1", sport=None, lose=None, rx_extra=None, ip=4):
    """An own SNMPv3 identity read (hr24_cases.snmp_run), on IPv4 or IPv6."""
    if ip == 6:
        saved = (m.NODE, m.SWITCH)
        m.NODE, m.SWITCH = p3.NODE6, ("2001:db8::40", m.SWITCH[1])
        try:
            run = hc.snmp_run(case, name, sport=sport, lose=lose, rx_extra=rx_extra)
        finally:
            m.NODE, m.SWITCH = saved
        run["result"]["session"]["local_addr"] = m.endpoint_text((p3.NODE6[0], run["_conv"].cport))
        run["endpoint"] = m.endpoint_text(("2001:db8::40", m.SNMP_PORT))
        return run
    return hc.snmp_run(case, name, sport=sport, lose=lose, rx_extra=rx_extra)


def s_steps(case, rng):
    """Discovery, time sync and the run's steps, at the seed's timings."""
    case.clock.at(rng.randint(0, 5000) * m.MS)
    snmp(case, rng)
    p3.tie(case, "R1", "R1")


def s_lost_response(case, rng):
    """A lost response and its retry: a request answered, its answer lost
    downstream of the sensor (captured) or upstream (not), the request
    resent with a fresh msgID and answered (R = 1)."""
    snmp(case, rng, lose=4)
    req = next(f for f in case.frames if f.who == "R1" and not f.seen)
    req.seen = True  # the request reached the agent; its answer is what was lost
    if rng.random() < 0.5:
        case.frames.append(m.Frame(req.ns + 30 * m.MS, m.SWITCH[0], m.NODE[0], "udp", m.SNMP_PORT, req.sport,
                                   bytes([0x30]) + bytes([0x5A]) * 150, smac=m.SWITCH[1], dmac=req.smac, who="R1"))
    p3.tie(case, "R1", "R1")


def s_late_answer(case, rng):
    """A late answer after the last step (the committed timeout result,
    rewritten as 0.10; D2's B1 on #881). The time sync goes unanswered: the
    adapter waits the step's timeout_ms (3 s), sends it again with a fresh
    msgID (`exchange` sends a request at most twice, modules/ied/snmpv3),
    waits 3 s more, and codes failed.timeout. The agent's answer comes 0.1
    to 2.9 s after that, on the wire and not in the transcript."""
    def build():
        run = snmp(case, rng)
        res = run["result"]
        i = max(j for j, s in enumerate(res["transcript"]["segments"]) if s["dir"] == "tx")
        hc.snmp_retry(res, i, answered=False)
        wire = m.snmp_wire(p3.segments(res)[i + 1][2])
        f = run["_conv"].send(True, wire, gap=3000 * m.MS)
        res["transcript"]["segments"][i + 1]["at"] = m.utc(f.ns, 6)
        ended = case.clock.at(3000 * m.MS)
        res["ended_at"] = m.utc(ended, 6)
        run.update(_ended=ended, result_commit_utc=m.utc(ended + 200 * m.MS), _retries=1)
        run["_sent_wire"].append(len(wire))
        return run
    run = with_snmp_template("failed.timeout.json", build)
    run["_conv"].send(False, bytes([0x30]) + bytes([0x5A]) * 120, gap=rng.randint(100, 2900) * m.MS,
                      prp_pair=False)
    p3.tie(case, "R1", "R1")


def s_fragmented(case, rng):
    """A reply fragmented on the wire: the agent's largest reply sent as two
    IPv4 fragments (rule 14); the engine reassembles it."""
    snmp(case, rng)
    big = max((f for f in case.frames if f.who == "R1" and f.src == m.SWITCH[0]), key=lambda f: len(f.payload))
    big.frag_split = [8 * rng.randint(2, (len(big.payload) + 8) // 8 - 1)]
    p3.tie(case, "R1", "R1")


def with_snmp_template(template, fn):
    """Build with a committed SNMPv3 result of an earlier minor as the run's
    transcript, rewritten as 0.10."""
    saved = m.C2_TEMPLATES["snmp"]
    m.C2_TEMPLATES["snmp"] = os.path.join(TEMPLATES, "snmp", "results", "valid", template)
    try:
        run = fn()
    finally:
        m.C2_TEMPLATES["snmp"] = saved
    run["result"]["schema"] = m.C2
    return run


def s_report(template):
    def fn(case, rng):
        """A run that ends at a Report: an engine ID mismatch (refused after
        discovery) or a time-window Report."""
        with_snmp_template(template, lambda: snmp(case, rng))
        p3.tie(case, "R1", "R1")
    return fn


def s_ipv6(case, rng):
    case.node_ips = [p3.NODE6[0]]
    snmp(case, rng, ip=6)
    p3.tie(case, "R1", "R1")


def s_long_forms(case, rng):
    """An agent that writes each reply's outer length in a 4-octet long
    form (3 or 4 octets above the minimal one, within the design's + 4)."""
    rx = [i for i, (d, _, _) in enumerate(m.c2_segments("snmp")) if d == "rx"]
    snmp(case, rng, rx_extra={i: 3 for i in rx})
    p3.tie(case, "R1", "R1")


def s_back_to_back(case, rng):
    r1 = snmp(case, rng)
    case.clock.at(rng.randint(1000, 50_000) * m.MS)
    snmp(case, rng, name="R2", sport=r1["_conv"].cport)
    p3.tie(case, "R1", "R1", records=["R1.start"])
    p3.tie(case, "R1", "R2", records=["R1.end"], route="re-point")


def s_step(case, rng):
    """A forward step of the sensor's clock mid-run, of 3 to 20 s, seen at
    the next tick (M4 adds the measured move)."""
    start = case.clock.ns
    snmp(case, rng)
    mid = (start + case.clock.ns) // 2
    case.steps.append((mid, mid + 3600 * m.SECOND, rng.randint(3, 20) * m.SECOND))
    p3.tie(case, "R1", "R1")


def s_several(case, rng):
    """Several factors at once: PRP and the table full for the run at the
    seed's choice, a lost request and its retry or none, and the timings."""
    case.prp = rng.random() < 0.5
    start = case.clock.ns
    snmp(case, rng, lose=rng.choice([None, 2, 4, 6]))
    if case.prp and rng.random() < 0.5:
        case.prp_full.append((start, case.clock.ns + 2 * m.SECOND))
    p3.tie(case, "R1", "R1")


# ---------------------------------------------------------------------------
# Both


def b_dup(proto):
    def fn(case, rng):
        """Duplicate capture: every frame of the run captured twice, 2 to
        50 us apart (two interfaces on one path). A known false-positive
        source (design section 4)."""
        if proto == "telnet":
            tel(case, rng)
        else:
            snmp(case, rng)
            p3.tie(case, "R1", "R1")
        for f in [f for f in case.frames if f.who == "R1"]:
            g = copy.copy(f)
            g.ns = g.cap = f.ns + rng.randint(2, 50) * 1000
            g._bytes = None
            case.frames.append(g)
    return fn


def b_recovered(proto):
    def fn(case, rng):
        """A node start with a recovered hold: the run's profile is not held
        (design 3.2; noprof-01's shape)."""
        run = tel(case, rng)[0] if proto == "telnet" else snmp(case, rng)
        if proto != "telnet":
            p3.tie(case, "R1", "R1")
        case.node_events.append({"at_utc": m.utc(run["_ended"] + m.SECOND),
                                 "event": "node-restart: the hold is recovered and the run's profile is not held"})
    return fn


def b_inflight(case, rng):
    """`unknown` retransmitted octets on a timeout path with data in flight:
    the relay never acknowledges `SER`; at the step timeout the collector
    sends `QUI`, also unacknowledged, and waits QUI's step for a reply that
    never comes. It then closes, and with no unread data its stack sends a
    FIN, queued behind SER and QUI (D2's N1 on #881: `Close`, and no
    SetLinger under modules/ied or modules/security/collector). The relay
    sends nothing more, so the flow ends `idle`. The stack's own resends
    of SER, QUI and the FIN are not built: M6b is not judged on this run,
    whose retransmitted octets are unknown, so they change no label."""
    def wait(conn):
        case.clock.at(10 * m.SECOND)

    def closer(conn):
        case.clock.at(10 * m.SECOND)
        conn.frame(True, m.FIN | m.ACK)
        conn.nxt[True] += 1
    tel(case, rng, template=truncated(p3.SER), rexmit="in-flight", hooks={("pre", p3.SER + 1): wait},
        closer=closer)


# ---------------------------------------------------------------------------
# The cells: (slug, design row, protocol, label class, head, rig, builder)

NONE, FC, FP, DET = "no-alert", "designed-fail-closed", "known-false-positive", "detection"
INC = "unjudged M5:incomplete M6b:incomplete"

CELLS = [
    ("tel", "SER collection, 0 rows", "telnet", NONE, None, False, t_rows("zero")),
    ("tel", "SER collection, 1 row", "telnet", NONE, None, False, t_rows("one")),
    ("tel", "SER collection, many rows", "telnet", NONE, None, False, t_rows("many")),
    ("tel", "an ID-only run", "telnet", NONE, None, False, lambda c, r: tel(c, r, idonly=True)),
    ("tel", "a refused login", "telnet", NONE, None, False, t_template("failed.auth_rejected.json")),
    ("tel", "a step timeout", "telnet", NONE, None, False, t_step_timeout),
    ("tel", "the deadline", "telnet", NONE, None, False, t_deadline),
    ("tel", "the response budget", "telnet", NONE, None, False, t_budget),
    ("tel", "a wake answered late", "telnet", NONE, None, False, t_wake),
    ("tel", "with a VLAN", "telnet", NONE, None, False, t_vlan),
    ("tel", "PRP duplicates", "telnet", NONE, None, True, t_prp(False)),
    ("tel", "the PRP table full", "telnet", NONE, None, True, t_prp(True)),
    ("tel", "1 % loss with retransmissions", "telnet", NONE, None, False, t_loss),
    ("tel", "reordering (the relay's segments)", "telnet", NONE, None, False, t_reorder_relay),
    ("tel", "keep-alives during a step of up to 25 s", "telnet", NONE, None, True, t_keepalive),
    ("tel", "a dial retry that reuses the source port", "telnet", FC, INC, False, t_dial_retry),
    ("tel", "a sensor restart mid-run, the new run's first segment a retransmission", "telnet", FC, INC, True,
     t_restart),
    ("tel", "relay output after the QUI reply", "telnet", NONE, None, False, t_after_qui),
    ("tel", "the PRP table filling in the flow's last tick", "telnet", NONE, None, True, t_prp(False, True)),
    ("tel", "own segments reordered", "telnet", FP, "comparison M6b", True, t_reorder_own),
    ("tel", "a run cut by idle, its later portion opened by a resend or a keep-alive", "telnet", NONE, None, True,
     t_idle),
    ("tel", "own segments checked for DF", "telnet", NONE, None, False, t_df),
    ("tel", "a segment with a bad TCP checksum", "telnet", FP, "comparison M6b", True, t_badsum),
    ("tel", "a second login on an own run's key", "telnet", DET, "comparison M3 M5", True, t_second_login),
    ("tel", "a password sent before its prompt", "telnet", DET, "unjudged M5:incomplete", True, t_pw_before_prompt),
    ("tel", "a password segment retransmitted", "telnet", NONE, None, True, t_pw_resent(False)),
    ("tel", "a password segment duplicated with the PRP table full", "telnet", NONE, None, True, t_pw_resent(True)),
    ("tel", "ring_bytes 0", "telnet", NONE, None, True, t_ring0),
    ("tel", "a normal close (FIN, FIN, ACK)", "telnet", NONE, None, False, t_close(False)),
    ("tel", "a data segment resent after the FINs", "telnet", FC, INC, False, t_close(True)),
    ("tel", "many engine timers due at once", "telnet", NONE, None, True, t_timers),
    ("tel", "a dial unanswered past tcp_attempt_delay", "telnet", FC, INC, True, t_attempt),
    ("tel", "a dial retried with another ISN on the same 5-tuple", "telnet", FC, INC, True, t_other_isn),
    ("tel", "several factors at once", "telnet", NONE, None, True, t_several),
    ("snmp", "discovery, time sync and the steps", "snmp", NONE, None, False, s_steps),
    ("snmp", "a lost response and its retry", "snmp", NONE, None, False, s_lost_response),
    ("snmp", "a late answer after the last step", "snmp", NONE, None, False, s_late_answer),
    ("snmp", "a reply fragmented on the wire", "snmp", NONE, None, True, s_fragmented),
    ("snmp", "an engine ID mismatch", "snmp", NONE, None, False, s_report("refused.engine_id_mismatch.json")),
    ("snmp", "a time-window Report", "snmp", NONE, None, False, s_report("failed.usm_not_in_time_window.json")),
    ("snmp", "IPv6", "snmp", NONE, None, False, s_ipv6),
    ("snmp", "an agent that writes 4-octet length forms", "snmp", NONE, None, True, s_long_forms),
    ("snmp", "two runs back to back on one 5-tuple inside flow_idle_s", "snmp", NONE, None, False, s_back_to_back),
    ("snmp", "a forward step of the sensor's clock mid-run", "snmp", NONE, None, False, s_step),
    ("snmp", "several factors at once", "snmp", NONE, None, False, s_several),
    ("both", "duplicate capture, Telnet", "telnet", FP, "comparison M6b", True, b_dup("telnet")),
    ("both", "duplicate capture, SNMPv3", "snmp", FP, "comparison M2 M3", True, b_dup("snmp")),
    ("both", "a node start with a recovered hold, Telnet", "telnet", FC, "no-profile", False, b_recovered("telnet")),
    ("both", "a node start with a recovered hold, SNMPv3", "snmp", FC, "no-profile", False, b_recovered("snmp")),
    ("both", "unknown retransmitted octets with data in flight", "telnet", FC, "unjudged M6b:no-profile", False,
     b_inflight),
]


def cells():
    """(id, slug, row, protocol, class, head, rig, builder), ids numbered per slug."""
    out, count = [], {}
    for slug, row, proto, cls, head, rig, fn in CELLS:
        count[slug] = count.get(slug, 0) + 1
        out.append((f"hr24-ownrun-{slug}-{count[slug]:02d}", slug, row, proto, cls, head, rig, fn))
    return out


def build_run(cell, seed):
    """One seeded run of a cell: its document and its capture, as bytes."""
    cid, slug, row, proto, cls, head, rig, fn = cell
    rng = random.Random(seed)
    k = int(seed[:6], 16) % 50_000
    c = hc.Case(f"{cid}-{seed}", k, row, "6.6", proto, "own", "own", rig)
    c.ports = iter(rng.sample(range(49152, 65536), 16))
    fn(c, rng)
    if head:
        asset = "relay" if proto == "telnet" else "switch"
        path = "no-profile" if head == "no-profile" else "end-seen"
        c.expected.append(hc.alert(asset, head, ["R1.start", "R1.end"] if head != "no-profile" else ["R1.end"],
                                   path=path, cls=cls))
    doc, frames = hc.case_doc(c)
    doc["ownrun"] = {"cell": cid, "seed": seed, "label": cls}
    check_run(c, doc, cls, head)
    js = (json.dumps(doc, indent=1, sort_keys=True) + "\n").encode()
    return js, pcap_bytes(frames)


def pcap_bytes(frames):
    out = [struct.pack("<4sHHiIII", b"\x4d\x3c\xb2\xa1", 2, 4, 0, 0, 262144, 1)]
    for fr in frames:
        sec, ns = divmod(fr.ns, 1_000_000_000)
        out.append(struct.pack("<IIII", sec, ns, len(fr.data), len(fr.data)) + fr.data)
    return b"".join(out)


def check_run(c, doc, cls, head):
    """The run's construction against its label's premise (never a
    detector): a no-alert Telnet run has every count complete, its overlap
    no larger than what the collector resent (unless a PRP count rose,
    where M6b is not judged), one password line per credential, and its sum
    to the relay within the bound and the slack of each later portion; a
    no-alert SNMPv3 run has no more datagrams toward the agent than sent
    (twice that where the PRP table is full). A fail-closed label has its
    cause, and a false-positive label its excess."""
    run0 = doc["stream"][0]["frame"]["run_id"]
    obs = {}
    for e in doc["stream"]:
        f = e["frame"]
        if f.get("type") == "observation":
            obs[f["seq"] if f["run_id"] == run0 else f["run_id"] + "/" + f["seq"]] = f
    ends = [obs[q] for q in doc["records"].get("R1.end", []) if q in obs]
    node = set(c.node_ips) | {m.NODE[0]}
    run = c.runs[0]
    if run["protocol"] == "telnet":
        tel_ = run["result"]["session"]["telnet"]
        inc = any(e["flow"].get("incomplete") for e in ends)
        ov = sum(e["flow"].get("to_device_overlap_octets", 0) for e in ends)
        rex = tel_.get("rexmit_octets")
        if cls == NONE:
            c.check("every portion's count complete", inc or not ends, False)
            if not c.prp_full:
                c.check("overlap within what the collector resent", ov <= rex, True)
            pw = sum(e["flow"].get("password_lines", 0) for e in ends)
            c.check("one password line per credential", pw, 1 if run["result"]["session"]["credential_sent"] else 0)
            to = sum(e["flow"]["orig_payload"] if e["ip"]["src"] in node else e["flow"]["resp_payload"] for e in ends)
            c.check("the sum to the relay within the bound and each later portion's slack",
                    to <= run["_bound_to"] + run["_slack"] * (len(ends) - 1), True)
        elif head and "M6b:incomplete" in head:
            c.check("a portion incomplete", inc or not ends, True)
        elif head == "unjudged M5:incomplete":
            c.check("a count complete without password_lines",
                    not inc and any("password_lines" not in e["flow"] for e in ends), True)
        elif cls == FP and "M6b" in head:
            c.check("overlap above what the collector resent", ov > (rex or 0), True)
    else:
        n, _ = hc.snmp_sent(run)
        seen = sum(e["flow"]["orig_pkts"] for e in ends)
        if cls == NONE and len(c.runs) == 1:
            c.check("to the agent, no more datagrams than sent", seen <= (2 if c.prp_full else 1) * n, True)
        elif cls == FP:
            c.check("duplicate capture doubles the datagrams to the agent", seen, 2 * n)


def _one(args):
    i, seed = args  # the cell by its index: a builder is not sent between processes
    js, pc = build_run(cells()[i], seed)
    return seed, hashlib.sha256(js).hexdigest(), hashlib.sha256(pc).hexdigest(), pc


def digest(n=N, shard=(0, 1), pcaps=None, jobs=None):
    """Rebuild each cell of the shard, n runs each, and print its pins."""
    lines = []
    todo = [(i, c) for i, c in enumerate(cells()) if i % shard[1] == shard[0]]
    with multiprocessing.Pool(jobs or os.cpu_count()) as pool:
        for ci, cell in todo:
            seeds = [seed_of(cell[0], i) for i in range(n)]
            runs = hashlib.sha256()
            built = 0
            if pcaps:
                os.makedirs(os.path.join(pcaps, cell[0]), exist_ok=True)
            seen = set()
            for seed, hj, hp, pc in pool.imap(_one, [(ci, s) for s in seeds], chunksize=64):
                runs.update(f"{hj}  {hp}  {seed}\n".encode())
                seen.add((hj, hp))
                built += 1
                if pcaps:
                    with open(os.path.join(pcaps, cell[0], f"{cell[0]}-{seed}.pcap"), "wb") as f:
                        f.write(pc)
            assert len(seen) == built, f"{cell[0]}: {built - len(seen)} runs repeat another"
            sh = hashlib.sha256("".join(s + "\n" for s in seeds).encode()).hexdigest()
            line = f"{cell[0]}\t{n}\t{sh}\t{runs.hexdigest()}"
            print(line, flush=True)
            lines.append(line)
    return lines


def sources():
    return [(hashlib.sha256(open(os.path.join(HERE, s), "rb").read().replace(b"\r\n", b"\n")).hexdigest(),
             "tests/integration/gt_pcap/" + s) for s in SOURCES]


def sample(out):
    os.makedirs(out, exist_ok=True)
    for cell in cells():
        seed = seed_of(cell[0], 0)
        js, pc = build_run(cell, seed)
        with open(os.path.join(out, f"{cell[0]}-{seed}.json"), "wb") as f:
            f.write(js)
        with open(os.path.join(out, f"{cell[0]}-{seed}.pcap"), "wb") as f:
            f.write(pc)


def labels(digest_file, out):
    """The label file D4 accepts: one row per cell, its label set before
    any run, and the pins `digest` printed for it."""
    pins = {}
    with open(digest_file, encoding="utf-8") as f:
        for ln in f:
            cid, n, seeds, runs = ln.rstrip("\n").split("\t")
            pins[cid] = (n, seeds, runs)
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write("# HR-24 stage 2's own-run cells (D6, brief P4-4-HR24-S2; design section 6.6): one row per cell,\n")
        f.write("# labelled before any run. Columns: id; the design's row; protocol; label (no-alert,\n")
        f.write("# designed-fail-closed, known-false-positive, or detection); the candidate's expected head, or none;\n")
        f.write("# rig cell; n; the SHA-256 of the cell's seed list; the SHA-256 of its runs (hr24_ownrun.py).\n")
        f.write("\t".join(["id", "row", "protocol", "label", "head", "rig", "n", "seeds_sha256", "runs_sha256"]) + "\n")
        for cid, slug, row, proto, cls, head, rig, _ in cells():
            n, seeds, runs = pins[cid]
            f.write("\t".join([cid, row, proto, cls, head or "none", "yes" if rig else "no", n, seeds, runs]) + "\n")


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[0] == "sample":
        sample(args[1])
    elif args[0] == "sources":
        for h, s in sources():
            print(f"{h}  {s}")
    elif args[0] == "labels":
        labels(args[1], args[2])
    else:
        opt = dict(zip(args[1::2], args[2::2]))
        sh = tuple(int(x) for x in opt.get("--shard", "0/1").split("/"))
        digest(int(opt.get("--n", N)), sh, opt.get("--pcaps"), int(opt["--jobs"]) if "--jobs" in opt else None)
