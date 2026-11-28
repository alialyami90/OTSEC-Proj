"""HR25-S5 (D4; design docs/phase4/D4-hr25-design.md section 2.10, D3's
S5): the cost per fragment of option A, measured on C2A with the shipped
script loaded, as D6's rows of tests/integration/gt_pcap/
resync-conditions.tsv state it: s5-inputs, s5-size, s5-metric, s5-runs,
s5-sensitivity, s5-report, s5-conclusion, val-ratio and builder-s5-7.

The captures are S5's measurements, not GT-PCAP cases. Every frame is made
by D6's builders in resync_cases.py (Flow.request and Flow.response for P,
W, Q, R and throw, s5_7_frame for input (7), the row builder-c1-udp-4 for
input (6)) or, for the 13-octet frames of inputs (2), (3), (4) and (8), by
dnp3.link as D6's tests of those rows make them; none is changed. Packing
and connections are s5-size's. Addresses are builder-msgs' (TEST-NET-1).

What a run did is read from its own output only, and only as causes,
counts and weird names (D4-132 items 3 and 5.1): the last resync row of
each end in otsec_probe.log, its budget rows, its fc rows as a count and a
hash of the sequence per end, weird.log's dnp3_ names, the rows of
otsec_viol.log as a count, loaded_scripts.log's script names (the proof
that the shipped script, viol.zeek with it, was loaded), and the two
`times` readings in-container.sh writes. No reason, message or payload text
is read. A run that did not end with exit 0 is read for its status and
duration only; on a run that did, a log line that does not parse refuses
the run (D1's ruling 7244660844 on #812, item 3).

The CPU time is the zeek -r process's, read inside its container after it
exits by its parent shell (in-container.sh's s5cpu, D1's ruling item 1):
the shell's `times` before and after the one child, whose second line is
the user and system time of its waited-for children. The difference covers
every thread of the process from its start to its exit, so the writers'
last rows, the managers' shutdown and the teardown after zeek_done are in
it. `times` counts in clock ticks (1/100 s on Linux).

Evidence class: the builds and the judge are `desk` until a run that D1
dispatches; its result is `simulated` (CI-Linux).

Usage: python -I hr25_s5.py write PCAPS        the captures and PCAPS/plan.json
       python -I hr25_s5.py names              the captures, in run order
       python -I hr25_s5.py runs | limit       s5-runs, and the time limit of one run (s)
       python -I hr25_s5.py reduce OUT META    one run's reading, as JSON, on stdout
       python -I hr25_s5.py ended READING      exit 0 when that run ended with exit 0
       python -I hr25_s5.py check PCAPS READINGS    the report; exit 0 only when S5 concludes
       python -I hr25_s5.py build RECORD       C2A's lines of build.sh's record; exit 1 if one is missing
       python -I hr25_s5.py mounts META        the mount check's search-path and hash-set lines over every run
"""
import hashlib
import json
import os
import re
import statistics
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "..", "..", "tests", "integration", "gt_pcap"))
sys.path.insert(0, HERE)
import dnp3  # noqa: E402
import hr25_unit  # noqa: E402
import pcapfile  # noqa: E402
import resync_cases as rc  # noqa: E402
import synth  # noqa: E402

COND = rc.CONDITIONS
SIZE = int(COND["s5-size"]["value"])
RUNS = int(COND["s5-runs"]["value"])
RATIO = float(COND["val-ratio"]["value"])
LEG = float(COND["s5-sensitivity"]["value"])
# The time the harness gives one run (s5-metric: "the time the harness gives
# each run, short of the job's"; D1's ruling 7244660844 on #812, item 2).
# Every one of the dispatch's 147 runs at this limit, plus each run's
# overhead (the container's check, start and removal, and its reading), the
# build, and the captures' writing, the check's controls and the report,
# fit the job's 330 minutes (test_hr25_s5.py, with the allowances it
# states). A cut run is judged above val-ratio, so a lower limit cannot
# understate a cost; it can judge above an input whose ratio a baseline
# slower than LIMIT_S / val-ratio would have allowed, which fails safe. The
# report gives each cut run's duration.
LIMIT_S = 100
UDP_MAX, TCP_MAX = 1472, 1460
CAUSES = hr25_unit.CAUSES
HEADER = "s5-header"
L4S = ("udp", "tcp")
DPD_BUFFER, DPD_PACKETS = 1024, 100   # test_hr25_unit.py's attachment check (#807)


def names():
    out = [f"s5-in{n}-{t}" for t in L4S for n in range(1, 9)]
    return out + [f"s5-base-{t}" for t in L4S] + [f"s5-leg-{t}" for t in L4S] + [HEADER]


# --- the frames ---------------------------------------------------------------

def flow(l4):
    """D6's flow, used for its frames only: its transport and application
    sequences run per end as builder-msgs states."""
    return rc.Flow(rc.Capture("s5", None, l4, 0, rc.FIRST_TCP_PORT), handshake=False)


def short(l4, t):
    """A 13-octet frame from m whose user data is one transport octet t."""
    return dnp3.link(rc.O1[3], rc.MASTER[l4][2], True, bytes([t & 0xFF]))


def bad_chunk(frame):
    """frame with its chunk CRC's first octet inverted."""
    return frame[:11] + bytes([frame[11] ^ 0xFF]) + frame[12:]


def p_r(f):
    q = f.request("P")
    r = f.response(q)
    return q, r


def input_units(n, l4, f, size):
    """Input n's units after its P R (none for (4)), as s5-inputs and s5-size
    build them, each a bytes object."""
    t = f.tseq["m"]
    if n == 1:
        return [f.request("throw").frames[0] for _ in range(size // 16)]
    if n == 2:
        out = []
        for k in range(size // 26):
            a = (t + 2 * k) % 64
            out.append(short(l4, 0x40 | a) + bad_chunk(short(l4, (a + 1) % 64)))
        return out
    if n in (3, 4):
        return [short(l4, (t + k) % 64) for k in range(size // 13)]
    if n == 5:
        return [b"\x05\x64"] * (size // 2)
    if n == 6:
        c1 = rc.pinned("builder-c1-udp-4")
        return [c1] * (size // len(c1))
    if n == 7:
        fr = rc.s5_7_frame(l4)
        return [fr] * (size // len(fr))
    if n == 8:
        out = []
        for k in range(size // 26):
            a = (t + 2 * k) % 64
            out.append(short(l4, 0x40 | a) + short(l4, (a + 2) % 64))
        return out
    raise ValueError(n)


def per_packet(n, l4):
    """Units in one datagram: as many as fit in 1,472 octets; (7) five."""
    return {1: 92, 2: 56, 3: 113, 4: 113, 5: 736, 6: 184, 7: 5, 8: 56}[n] if l4 == "udp" else None


def cut(units, l4, per=None):
    """One end's packets: whole units, `per` to a datagram on UDP, or the
    octets cut every 1,460 on TCP."""
    if l4 == "udp":
        return [b"".join(units[i:i + per]) for i in range(0, len(units), per)]
    s = b"".join(units)
    return [s[i:i + TCP_MAX] for i in range(0, len(s), TCP_MAX)]


def end_packets(units, l4):
    """A baseline end's packets, with the index of the last unit each
    touches: whole fragments, as many as fit in 1,472 octets (UDP), or the
    end's octets cut every 1,460 (TCP)."""
    out = []
    if l4 == "udp":
        cur, last = [], -1
        for i, u in enumerate(units):
            if cur and sum(map(len, cur)) + len(u) > UDP_MAX:
                out.append((b"".join(cur), last))
                cur = []
            cur.append(u)
            last = i
        if cur:
            out.append((b"".join(cur), last))
        return out
    ends, pos = [], 0
    for u in units:
        pos += len(u)
        ends.append(pos)
    s, i = b"".join(units), 0
    for a in range(0, len(s), TCP_MAX):
        b = min(a + TCP_MAX, len(s))
        while ends[i] < b:
            i += 1
        out.append((s[a:b], i))
    return out


def interleave(m_units, o_units, l4):
    """s5-size's order for a baseline: each end sends its own packets in
    order, and o's next packet goes as soon as m has sent the whole of every
    request it answers (unit k of o answers unit k of m), m's otherwise.
    Returns [(from m, octets)]."""
    mp, op = end_packets(m_units, l4), end_packets(o_units, l4)
    m_end, pos = [], 0
    for u in m_units:
        pos += len(u)
        m_end.append(pos)
    out, i, j, sent = [], 0, 0, 0
    while i < len(mp) or j < len(op):
        if j < len(op) and sent >= m_end[op[j][1]]:
            out.append((False, op[j][0]))
            j += 1
        else:
            out.append((True, mp[i][0]))
            sent += len(mp[i][0])
            i += 1
    return out


def fc_digest(codes):
    return [len(codes), hashlib.sha256(bytes(codes)).hexdigest()]


def conv(l4):
    clock = synth.Clock()
    mac, ip, _ = rc.MASTER[l4]
    port = rc.UDP_PORT if l4 == "udp" else rc.FIRST_TCP_PORT
    m, o = synth.Host(mac, ip, port), synth.Host(rc.O1[0], rc.O1[1], rc.O1[2])
    if l4 == "udp":
        return synth.UDPConv(m, o, clock)
    c = synth.TCPConv(m, o, clock)
    c.handshake()
    return c


def capture(packets, l4):
    """One connection, packets 1 ms apart (synth's clock), the TCP
    handshake first and the FIN exchange last; each TCP data packet is
    followed by the peer's bare ACK."""
    c = conv(l4)
    for from_m, data in packets:
        c.send(from_m, data)
    if l4 == "tcp":
        c.close()
    return c.frames


def build(name, size=SIZE):
    """(frames, plan) of one capture. The plan holds how it was built: the
    facts each validity check compares a run's counts with."""
    if name == HEADER:
        return [], dict(kind="header", counted=0)
    kind, l4 = name.split("-")[1], name.split("-")[2]
    f = flow(l4)
    if kind in ("base", "leg"):
        sessions = (size // 148) * (2 if kind == "leg" else 1)
        m_units, o_units, m_fc, o_fc = [], [], [], []
        for _ in range(sessions):
            for req in ("P", "W", "Q"):
                q = f.request(req)
                r = f.response(q)
                m_units.append(q.frames[0])
                o_units.append(r.frames[0])
                m_fc.append(q.apdu[1])
                o_fc.append(r.apdu[1])
        counted = sum(map(len, m_units)) + sum(map(len, o_units))
        return capture(interleave(m_units, o_units, l4), l4), dict(
            kind=kind, l4=l4, sessions=sessions, counted=counted, fc={"m": fc_digest(m_fc), "o": fc_digest(o_fc)})
    n = int(kind[2:])
    packets, fc = [], {"m": fc_digest([]), "o": fc_digest([])}
    if n != 4:
        q, r = p_r(f)
        packets += [(True, q.frames[0]), (False, r.frames[0])]
        fc = {"m": fc_digest([q.apdu[1]]), "o": fc_digest([r.apdu[1]])}
    units = input_units(n, l4, f, size)
    body = cut(units, l4, per_packet(n, l4))
    packets += [(True, p) for p in body]
    return capture(packets, l4), dict(
        kind="input", n=n, l4=l4, units=len(units), counted=sum(map(len, units)),
        runs=len(body) if l4 == "udp" else 1, fc_pr=fc)


def write(outdir, size=SIZE):
    plan = {}
    for name in names():
        frames, p = build(name, size)
        d = os.path.join(outdir, name)
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, name + ".pcap")
        pcapfile.write(path, frames)
        with open(path, "rb") as fh:
            p["sha256"] = hashlib.sha256(fh.read()).hexdigest()
        p["file_octets"] = os.path.getsize(path)
        p["packets"] = len(frames)
        plan[name] = p
    with open(os.path.join(outdir, "plan.json"), "w", encoding="utf-8") as fh:
        json.dump(plan, fh, indent=1, sort_keys=True)
    return plan


# --- reading a capture back -----------------------------------------------------

def payloads(path):
    """[(from m, payload)] of a capture's data packets, in file order: UDP
    datagrams, or TCP segments that carry data. m is builder-msgs' master."""
    out = []
    for fr in pcapfile.read(path):
        d = fr.data
        if struct.unpack("!H", d[12:14])[0] != synth.ETH_IPV4:
            continue
        ihl = (d[14] & 0x0F) * 4
        total = struct.unpack("!H", d[16:18])[0]
        proto, src = d[23], d[26:30]
        t = 14 + ihl
        from_m = src in (synth.ip4(rc.MASTER["udp"][1]), synth.ip4(rc.MASTER["tcp"][1]))
        if proto == synth.UDP:
            out.append((from_m, d[t + 8:14 + total]))
        elif proto == synth.TCP:
            p = d[t + (d[t + 12] >> 4) * 4:14 + total]
            if p:
                out.append((from_m, p))
    return out


def layout_ok(path, l4):
    """Input (7)'s layout read from its capture (D3's B3 on #810): m's octets
    after the P R, each datagram's on UDP and the stream's on TCP, cut every
    292 octets, are each builder-s5-7's frame."""
    fr = rc.s5_7_frame(l4)
    m = [p for from_m, p in payloads(path) if from_m][1:]
    parts = m if l4 == "udp" else [b"".join(m)]
    return bool(parts) and all(len(p) % 292 == 0 and all(p[i:i + 292] == fr for i in range(0, len(p), 292))
                               for p in parts)


def attach_ok(path):
    """#807's UDP attachment check, on a capture: a datagram that starts 05 64,
    with fewer than 100 datagrams and fewer than 1,024 octets before it."""
    ds = [p for _, p in payloads(path)]
    first = next((k for k, p in enumerate(ds) if p.startswith(b"\x05\x64")), None)
    return first is not None and first < DPD_PACKETS and sum(map(len, ds[:first])) < DPD_BUFFER


# --- one run's reading ----------------------------------------------------------

def jlines(path):
    """A log's JSON rows. ValueError when its last line is cut: it does not
    end in a newline, or does not parse (a cut write ends the file)."""
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as fh:
        lines = fh.readlines()
    if lines and not lines[-1].endswith("\n"):
        raise ValueError(f"{os.path.basename(path)}: its last line is cut")
    if lines and lines[-1].startswith("{"):
        json.loads(lines[-1])
    return [ln for ln in lines if ln.startswith("{")]


def text(path):
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as fh:
        return fh.read().strip()


TIMES = re.compile(r"(\d+)m\s*([0-9.]+)s")


def children_cpu(path):
    """The second line of a `times` reading, user plus system seconds of the
    shell's waited-for children (dash prints 0m1.230000s, bash 0m1.230s)."""
    t = text(path)
    v = [int(m) * 60 + float(s) for m, s in TIMES.findall(t or "")]
    return v[2] + v[3] if len(v) == 4 else None


def cpu_time(d):
    """The zeek -r process's CPU time: in-container.sh's reading after it
    exited less its reading before it started."""
    a, b = children_cpu(os.path.join(d, "times-before")), children_cpu(os.path.join(d, "times-after"))
    return None if a is None or b is None else b - a


def reduce(d, meta):
    """One run's reading: its end, its CPU time, its proof, and its counts.
    d is the run's output folder, meta the harness's record of it. A run that
    did not end with exit 0 is read for its status and duration only (its
    logs may end in a cut line); on one that did, a line that does not parse
    marks the run unreadable, which refuses it."""
    code = text(os.path.join(d, "exit-code"))
    if code is not None:
        status = code
    elif os.path.exists(os.path.join(meta, "killed")):
        status = "killed at the time limit"
    else:
        status = f"no exit code (container exit {text(os.path.join(meta, 'container-exit'))})"
    wall = text(os.path.join(meta, "wall-ms"))
    r = dict(status=status, wall_ms=int(wall) if wall and wall.isdigit() else None)
    if status != "0":
        return r
    try:
        return logs(d, r)
    except ValueError:
        return dict(r, proof=False, cpu=None, unreadable=True)


def logs(d, r):
    """An exit-0 run's reading from its logs; ValueError on a line that does
    not parse."""
    scripts = [json.loads(x).get("name", "").strip() for x in jlines(os.path.join(d, "loaded_scripts.log")) or []]
    r["proof"] = all(any(s.endswith(x) for s in scripts)
                     for x in ("/probe.zeek", "/zeek-patch/resync.zeek", "/zeek-patch/viol.zeek"))
    r["cpu"] = cpu_time(d)
    counts = {"m": [0] * len(CAUSES), "o": [0] * len(CAUSES)}
    scanned, fc, budget, rows = {"m": 0, "o": 0}, {"m": [], "o": []}, 0, 0
    for x in jlines(os.path.join(d, "otsec_probe.log")) or []:
        if '"kind":"fc"' not in x and '"kind":"resync"' not in x:
            continue
        row = json.loads(x)
        end = "m" if row.get("is_orig") else "o"
        if row.get("kind") == "fc":
            fc[end].append(row["fc"])
        elif row.get("kind") == "resync" and row.get("why") != "overflow":
            rows += 1
            budget += row.get("why") == "budget"
            counts[end] = list(row["counts"])
            scanned[end] = row["scanned_octets"]
    weirds = {}
    for x in jlines(os.path.join(d, "weird.log")) or []:
        n = json.loads(x).get("name", "")
        if n.startswith("dnp3_"):
            weirds[n] = weirds.get(n, 0) + 1
    r.update(counts=counts, scanned=scanned, budget_rows=budget, resync_rows=rows,
             fc={e: fc_digest(v) for e, v in fc.items()}, weirds=weirds,
             viol=len(jlines(os.path.join(d, "otsec_viol.log")) or []))
    return r


# --- validity ---------------------------------------------------------------------

def count(r, end, cause):
    return r["counts"][end][CAUSES.index(cause)]


def others_zero(r, named):
    """Every count of the closed set on both ends is 0 but those in named."""
    return all(v == 0 for e in ("m", "o") for c, v in zip(CAUSES, r["counts"][e]) if (e, c) not in named)


def valid_run(p, r, path):
    """'' when one run of a capture meets its validity (s5-inputs), else the
    counts that do not."""
    if p["kind"] in ("base", "leg"):
        bad = [f"{e} {c} {v}" for e in ("m", "o") for c, v in zip(CAUSES, r["counts"][e]) if v]
        if r["weirds"]:
            bad.append("dnp3_ weirds " + ", ".join(f"{k} {v}" for k, v in sorted(r["weirds"].items())))
        if r["viol"]:
            bad.append(f"violations {r['viol']}")
        for e in ("m", "o"):
            if r["fc"][e] != p["fc"][e]:
                bad.append(f"{e} fragments parsed {r['fc'][e][0]} of {p['fc'][e][0]} built, or not in their order")
        return "; ".join(bad)
    if p["kind"] != "input":
        return ""
    n, units = p["n"], p["units"]
    want = {1: [("app_parse",)], 2: [("chunk_crc",)], 3: [("first_chunk_missing",)], 4: [("first_chunk_missing",)],
            5: [("header_crc",)], 6: [("link_length",)], 7: [("chunk_crc",), ("embedded_header",)],
            8: [("transport_seq",)]}[n]
    target = p["runs"] if n in (5, 6) else units
    bad = [f"m {c} {count(r, 'm', c)} of {target}" for (c,) in want if count(r, "m", c) != target]
    named = {("m", c) for (c,) in want}
    if n in (2, 5, 6, 8) and not others_zero(r, named):
        bad.append("another count not 0: " + ", ".join(f"{e} {c} {v}" for e in ("m", "o")
                                                       for c, v in zip(CAUSES, r["counts"][e])
                                                       if v and (e, c) not in named))
    if n in (3, 4, 5, 6) and r["budget_rows"]:
        bad.append(f"budget rows {r['budget_rows']}")
    if n in (5, 6) and r["scanned"]["m"] != p["counted"] - 9 * p["runs"]:
        bad.append(f"m scanned_octets {r['scanned']['m']} of {p['counted'] - 9 * p['runs']}")
    if n == 2 and r["fc"] != p["fc_pr"]:
        bad.append("a fragment parsed after the P R")
    if n == 7 and not layout_ok(path, p["l4"]):
        bad.append("the capture's octets are not builder-s5-7's frames")
    return "; ".join(bad)


def capture_problems(p, path):
    """What makes a capture not the one built: its hash, and on UDP #807's
    attachment check."""
    out = []
    with open(path, "rb") as fh:
        if hashlib.sha256(fh.read()).hexdigest() != p["sha256"]:
            out.append("the capture's SHA-256 is not the one written")
    if p.get("l4") == "udp" and not attach_ok(path):
        out.append("no DNP3 analyzer would attach (#807's check)")
    return out


# --- the judge ----------------------------------------------------------------------

def median(xs):
    return statistics.median(xs)


def measure(p, runs, path):
    """One capture's measurement: {failed: (status, wall_ms) of its first run
    that did not end with exit 0, refused: runs without the proof or a CPU
    time, missing: runs not made, invalid: the first invalid run's counts,
    median: the median CPU time of its runs, or None}."""
    out = dict(failed=None, refused=0, missing=0, invalid="", median=None)
    probs = capture_problems(p, path)
    if probs:
        out["invalid"] = "; ".join(probs)
    cpus = []
    for k, r in enumerate(runs, 1):
        if r is None:
            out["missing"] += 1
            continue
        if r["status"] != "0":
            out["failed"] = out["failed"] or (r["status"], r["wall_ms"])
            continue
        if not r["proof"] or r["cpu"] is None:
            out["refused"] += 1
            continue
        v = valid_run(p, r, path)
        if v and not out["invalid"]:
            out["invalid"] = f"run {k}: {v}"
        cpus.append(r["cpu"])
    if not out["failed"] and not out["refused"] and not out["missing"] and len(cpus) == RUNS:
        out["median"] = median(cpus)
    return out


def net(m, header):
    return m["median"] - header["median"]


def judge(plan, readings, pcaps):
    """The verdicts: ({capture: measurement}, {(n, l4): verdict}, {l4: leg},
    [why no ratio is judged], concluded)."""
    ms = {c: measure(plan[c], readings.get(c, [None] * RUNS), os.path.join(pcaps, c, c + ".pcap")) for c in names()}
    hdr = ms[HEADER]
    unjudged = []
    if hdr["invalid"]:
        unjudged.append(f"{HEADER}: invalid ({hdr['invalid']})")
    for c in names():
        if c.startswith("s5-in"):
            continue
        m = ms[c]
        if m["failed"]:
            unjudged.append(f"{c}: a run did not end with exit 0 ({m['failed'][0]}), a harness fault")
        elif m["refused"] or m["missing"] or m["median"] is None:
            unjudged.append(f"{c}: {m['refused']} run(s) refused, {m['missing']} not made")
    legs = {}
    for t in L4S:
        b, g = ms[f"s5-base-{t}"], ms[f"s5-leg-{t}"]
        if g["invalid"]:
            unjudged.append(f"s5-leg-{t}: invalid")
        if b["median"] is None or g["median"] is None or hdr["median"] is None or b["invalid"] or g["invalid"]:
            legs[t] = None
            continue
        nb, ng = net(b, hdr), net(g, hdr)
        legs[t] = (nb, ng, ng / nb if nb > 0 else None)
        if nb <= 0 or ng <= 0:
            unjudged.append(f"{t}: a net median of a baseline is not above 0")
        elif ng < LEG * nb:
            unjudged.append(f"{t}: the sensitivity leg reads {ng / nb!r}, below {LEG}")
    for t in L4S:
        for n in range(1, 9):
            m = ms[f"s5-in{n}-{t}"]
            if (not m["failed"] and not m["invalid"] and m["median"] is not None and hdr["median"] is not None
                    and net(m, hdr) <= 0):
                unjudged.append(f"s5-in{n}-{t}: its net median is not above 0")
    verdicts, concluded = {}, not unjudged
    for t in L4S:
        b = ms[f"s5-base-{t}"]
        if b["invalid"]:
            concluded = False
        for n in range(1, 9):
            m = ms[f"s5-in{n}-{t}"]
            if m["failed"]:
                verdicts[n, t] = f"above val-ratio: a run did not end ({m['failed'][0]}); a crash or overload finding"
                continue
            if m["invalid"]:
                verdicts[n, t], concluded = "invalid: not judged", False
            elif m["median"] is None:
                verdicts[n, t], concluded = "not measured: not judged", False
            elif b["invalid"] or b["median"] is None:
                verdicts[n, t], concluded = "its baseline is invalid or not measured: not judged", False
            elif unjudged:
                verdicts[n, t] = "not judged (see below)"
            else:
                r = net(m, hdr) / net(b, hdr)
                verdicts[n, t] = f"{r!r}: " + ("within val-ratio" if r <= RATIO else "above val-ratio")
    return ms, verdicts, legs, unjudged, concluded and not unjudged


def secs(x):
    return "-" if x is None else f"{x:.6f}"


def shown_net(m, hdr):
    """A capture's net median as the report prints it: none for a capture
    that reads invalid (D3's N1 on #812), or that was not measured."""
    return None if m["invalid"] or m["median"] is None or hdr is None else m["median"] - hdr


def report(plan, readings, pcaps, env=None):
    env = os.environ if env is None else env
    ms, verdicts, legs, unjudged, concluded = judge(plan, readings, pcaps)
    h = ms[HEADER]
    hdr = h["median"]
    out = ["Each input's and each baseline's validity is read first, from every run's own output; a time is judged "
           "only after it. CPU time: user plus system of the zeek -r process, read after it exited by its parent "
           f"shell inside the container (in-container.sh's s5cpu). Each median is of {RUNS} fresh processes; the "
           f"header-only median is subtracted from each other median. Time limit per run: {LIMIT_S} s.", "",
           f"Runner: ImageOS {env.get('ImageOS', '-')}, ImageVersion {env.get('ImageVersion', '-')}; "
           f"C2A {env.get('HR25_C2A_IMAGE', '-')}", "",
           f"Header-only capture: {h['invalid'] or 'valid'}; median {secs(None if h['invalid'] else hdr)} s", "",
           "| input | transport | validity | net median (s) | baseline's net median (s) | ratio and verdict |",
           "| --- | --- | --- | --- | --- | --- |"]
    for t in L4S:
        nb = shown_net(ms[f"s5-base-{t}"], hdr)
        for n in range(1, 9):
            m = ms[f"s5-in{n}-{t}"]
            out.append(f"| ({n}) | {t} | {m['invalid'] or 'valid'} | {secs(shown_net(m, hdr))} | {secs(nb)} | "
                       f"{verdicts[n, t]} |")
    out += ["", "| baseline | validity | net median (s) |", "| --- | --- | --- |"]
    for c in (f"s5-{k}-{t}" for k in ("base", "leg") for t in L4S):
        m = ms[c]
        out.append(f"| {c} | {m['invalid'] or 'valid'} | {secs(shown_net(m, hdr))} |")
    out.append("")
    for t in L4S:
        leg = legs[t]
        out.append(f"Sensitivity leg, {t}: " + ("not measured, or a capture reads invalid" if leg is None else
                                                f"baseline {secs(leg[0])} s, twice its sessions {secs(leg[1])} s, "
                                                f"{leg[2]!r} (at least {LEG})"))
    out += ["", "| capture | SHA-256 | file octets | octets (s5-size) | packets |", "| --- | --- | --- | --- | --- |"]
    for c in names():
        p = plan[c]
        out.append(f"| {c} | {p['sha256']} | {p['file_octets']} | {p['counted']} | {p['packets']} |")
    out += ["", "Runs that did not end with exit 0:"]
    bad = [(c, k, r) for c in names() for k, r in enumerate(readings.get(c, []), 1) if r and r["status"] != "0"]
    out += [f"- {c} run {k}: {r['status']}, {r['wall_ms']} ms" for c, k, r in bad] or ["- none"]
    refused = [(c, ms[c]["refused"]) for c in names() if ms[c]["refused"]]
    out += ["", "Runs refused (no proof that the shipped script was loaded, no CPU time, or a log line that does not "
            "parse): "
            + (", ".join(f"{c} {k}" for c, k in refused) or "none")]
    out += ["", "No ratio of this dispatch is judged: " + "; ".join(unjudged) if unjudged else
            "", "S5 " + ("concludes." if concluded else "stays open (s5-conclusion).")]
    return "\n".join(out) + "\n", concluded


def record_lines(text_):
    """C2A's lines of build.sh's record (D7's N1 on #812): the tarball's,
    both patches', and the `## c2a` section's heading and zeek binary
    SHA-256. Returns (lines, what is missing)."""
    lines = text_.split("\n")
    out = [ln for ln in lines if ln.startswith(("tarball: ", "patch: "))]
    sec = False
    for ln in lines:
        if ln.startswith("## "):
            sec = ln.startswith("## c2a: ")
            if sec:
                out.append(ln)
        elif sec and ln.startswith("zeek binary sha256: "):
            out.append(ln)
    want = [("tarball: ", 1), ("patch: ", 2), ("## c2a: ", 1), ("zeek binary sha256: ", 1)]
    missing = [w for w, k in want if sum(ln.startswith(w) for ln in out) != k]
    return out, missing


MOUNT = re.compile(r"mount check, (/\S*): (.*)")
HASH_SET = re.compile(r"hash set (\S+) in (\d+) container\(s\)")


def mount_lines(texts):
    """The mount check's search-path lines and its hash set per mount
    destination, over every run's own record (D6's N4 on #812): each
    distinct search-path line with its runs, and each destination's
    distinct hash sets with their containers."""
    paths, sets = {}, {}
    for t in texts:
        for ln in t.split("\n"):
            if ln.startswith("mount check, search path from "):
                paths[ln] = paths.get(ln, 0) + 1
                continue
            m = MOUNT.fullmatch(ln)
            if m:
                s = sets.setdefault(m.group(1), {})
                for h, c in HASH_SET.findall(m.group(2)):
                    s[h] = s.get(h, 0) + int(c)
    return ([f"{ln}; in {n} run(s)" for ln, n in sorted(paths.items())]
            + [f"mount check, {dst}: " + "; ".join(f"hash set {h} in {c} container(s)" for h, c in sorted(s.items()))
               for dst, s in sorted(sets.items())])


def load_readings(d):
    out = {}
    for c in names():
        out[c] = []
        for k in range(1, RUNS + 1):
            p = os.path.join(d, f"{c}-s5-r{k}.json")
            if os.path.exists(p):
                with open(p, encoding="utf-8") as fh:
                    out[c].append(json.load(fh))
            else:
                out[c].append(None)
    return out


def main(argv):
    if argv[:1] == ["write"] and len(argv) == 2:
        write(argv[1])
    elif argv == ["names"]:
        print(" ".join(names()))
    elif argv == ["runs"]:
        print(RUNS)
    elif argv == ["limit"]:
        print(LIMIT_S)
    elif argv[:1] == ["reduce"] and len(argv) == 3:
        print(json.dumps(reduce(argv[1], argv[2]), sort_keys=True))
    elif argv[:1] == ["ended"] and len(argv) == 2:
        with open(argv[1], encoding="utf-8") as fh:
            return 0 if json.load(fh)["status"] == "0" else 1
    elif argv[:1] == ["check"] and len(argv) == 3:
        with open(os.path.join(argv[1], "plan.json"), encoding="utf-8") as fh:
            plan = json.load(fh)
        text_, concluded = report(plan, load_readings(argv[2]), argv[1])
        sys.stdout.write(text_)
        return 0 if concluded else 1
    elif argv[:1] == ["build"] and len(argv) == 2:
        lines, missing = record_lines(text(argv[1]) or "")
        print("C2A's build (zeek-build.txt):")
        print("\n".join(lines))
        if missing:
            print("the build record lacks: " + ", ".join(m.strip() for m in missing))
            return 1
    elif argv[:1] == ["mounts"] and len(argv) == 2:
        texts = []
        for c in sorted(os.listdir(argv[1])):
            for cfg in sorted(os.listdir(os.path.join(argv[1], c))):
                p = os.path.join(argv[1], c, cfg, "mount.txt")
                if os.path.exists(p):
                    texts.append(text(p))
        print("\n".join(mount_lines(texts)))
    else:
        sys.exit(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
