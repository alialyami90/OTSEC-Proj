"""P4-4-SB-S1 (D4): the engine's live form, measured on the pinned stock
image only (C13 0.2 section 14's [S2] clauses; plan v2 on #841, S1).

Usage: live.py WORK IMAGE PCAPS

PCAPS is bytes.sh's WORK/pcaps (GT-PCAP rebuilt and checked). Each arm
starts one container, with no network, that runs

    exec zeek -C -r - LogAscii::use_json=T probe.zeek viol.zeek stream.zeek \
        < /f/in > /f/out

so Zeek reads a kernel FIFO on its standard input, as the engine would read
the frame stage's pipe, and writes stream.zeek's lines to another, which
this script reads. This script writes the frames into the first FIFO itself,
paced where an arm says so, and stamps each frame written and each line read
on one monotonic clock. Where an arm is paced, each frame's time in the
capture is rewritten to the wall clock at its write, so the capture clock
runs with the wall clock, as on a live sensor. Nothing captures a network or
contacts a device. Writes WORK/live.md, and exits 1 only if an arm could not
run; the findings are read from the table, not from the exit code.
"""

import json
import os
import re
import struct
import subprocess
import sys
import threading
import time

FLOW_IDLE = 60.0  # probe.zeek's flow_idle, C13 0.1 section 10's flow_idle_s
SA_TIMEOUT = 5.0  # probe.zeek's sa_reply_timeout, sa_reply_timeout_ms
TICK = 10.0  # SensorTickInterval
CLOCK_FRAME = bytes.fromhex("020000000001" "020000000002" "88b5") + bytes(46)  # IEEE local experimental ethertype

MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
    b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1),
}


def frames(path):
    """The (ns, bytes) records of a classic pcap file."""
    raw = open(path, "rb").read()
    order, mul = MAGIC[raw[:4]]
    out, off = [], 24
    while off < len(raw):
        sec, frac, incl, _ = struct.unpack(order + "IIII", raw[off:off + 16])
        out.append((sec * 1_000_000_000 + frac * mul, raw[off + 16:off + 16 + incl]))
        off += 16 + incl
    return out


def record(ns, data):
    sec, frac = divmod(ns, 1_000_000_000)
    return struct.pack("<IIII", sec, frac, len(data), len(data)) + data


HEADER = struct.pack("<4sHHiIII", b"\x4d\x3c\xb2\xa1", 2, 4, 0, 0, 262144, 1)


class Arm:
    """One container, its two FIFOs, the frames written and the lines read."""

    def __init__(self, work, image, name):
        self.d = os.path.join(work, "live", name)
        self.name = f"otsec-sbs1-{name}-{os.getpid()}"
        f = os.path.join(self.d, "f")
        self.out = os.path.join(self.d, "out")
        os.makedirs(f)
        os.makedirs(self.out)
        os.mkfifo(os.path.join(f, "in"))
        os.mkfifo(os.path.join(f, "out"))
        here = os.path.dirname(os.path.abspath(__file__))
        el = os.path.join(os.path.dirname(here), "engine-linux")
        cmd = ("exec zeek -C -r - LogAscii::use_json=T /exp/probe.zeek /exp/zeek-patch/viol.zeek "
               "/stream/stream.zeek < /f/in > /f/out 2> /out/zeek.stderr")
        subprocess.run(["docker", "run", "-d", "--name", self.name, "--network", "none", "-w", "/out",
                        "-v", f"{f}:/f", "-v", f"{self.out}:/out", "-v", f"{el}:/exp:ro", "-v", f"{here}:/stream:ro",
                        image, "sh", "-c", cmd], check=True, stdout=subprocess.DEVNULL)
        self.lines, self.eof = [], None
        self.reader = threading.Thread(target=self._read, args=(os.path.join(f, "out"),))
        self.reader.start()
        self.w = open(os.path.join(f, "in"), "wb", buffering=0)
        self.w.write(HEADER)
        self.written = []  # (monotonic time, capture ns) of each frame
        self.closed = None

    def _read(self, path):
        with open(path, "rb") as r:
            for line in r:
                self.lines.append((time.monotonic(), line))
        self.eof = time.monotonic()

    def write(self, ns, data):
        t = time.monotonic()
        self.w.write(record(ns, data))
        self.written.append((t, ns))
        return t

    def close(self):
        self.closed = time.monotonic()
        self.w.close()

    def signal(self, sig):
        t = time.monotonic()
        subprocess.run(["docker", "kill", "-s", sig, self.name], check=True, stdout=subprocess.DEVNULL)
        return t

    def wait(self, timeout):
        """The exit code, or None if the container is still running after timeout s."""
        try:
            r = subprocess.run(["docker", "wait", self.name], capture_output=True, text=True, timeout=timeout)
            return int(r.stdout.strip())
        except subprocess.TimeoutExpired:
            return None

    def finish(self):
        if self.closed is None:
            self.close()
        rc = self.wait(60)
        if rc is None:
            self.signal("KILL")
            rc = self.wait(30)
        self.reader.join(30)
        subprocess.run(["docker", "rm", "-f", self.name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return rc

    def objs(self):
        """(arrival, object or None) for every line; None when it is not one JSON object."""
        out = []
        for t, line in self.lines:
            try:
                o = json.loads(line)
            except ValueError:
                o = None
            out.append((t, o if isinstance(o, dict) else None))
        return out

    def logs(self, path):
        return [(t, o) for t, o in self.objs() if o and o.get("kind") == "log" and o.get("path") == path]

    def frame_at(self, ts):
        """The write time of the frame whose capture time is ts (seconds)."""
        return min(self.written, key=lambda w: abs(w[1] / 1e9 - ts))[0]


def paced(arm, recs, gap):
    """Write recs gap s apart, each stamped with the wall clock at its write."""
    for _, data in recs:
        arm.write(time.time_ns(), data)
        time.sleep(gap)


def ms(x):
    return "none" if x is None else f"{x * 1000:.0f} ms"


def arm_start(work, image, pcaps, rows):
    """CH-21 and A6: is a flow's start line made at its first frame? Cold, the
    first frame is written as soon as the engine's input is open, while Zeek
    is still starting; settled, 5 s after that, once Zeek is running (D2's N1
    and D6's B2 on #849)."""
    for cap, settle in [(c, w) for w in (0, 5) for c in ("dnp3/dnp3-authorized-operate.pcap", "dnp3/dnp3-udp.pcap")]:
        a = Arm(work, image, f"start{settle}-" + os.path.basename(cap)[:-5])
        time.sleep(settle)
        paced(a, frames(os.path.join(pcaps, cap)), 0.5)
        time.sleep(2)
        rc = a.finish()
        starts = [(t, o) for t, o in a.objs() if o and o.get("kind") == "start"]
        sd = [t - a.frame_at(o["ts"]) for t, o in starts]
        fc = [(t, o) for t, o in a.logs("otsec_probe") if o["rec"].get("kind") in ("link", "fc", "obj")]
        fd = [t - a.frame_at(o["rec"]["ts"]) for t, o in fc]
        conn = a.logs("conn")
        before = sum(1 for t, _ in conn if t < a.closed)
        when = "cold (first frame at once)" if not settle else f"settled (first frame {settle} s after the input opened)"
        rows.append(("CH-21, A6", f"{cap}, paced 0.5 s, {when}, exit {rc}",
                     f"{len(starts)} start lines, latest {ms(max(sd, default=None))} after the flow's first frame; "
                     f"{len(fd)} probe rows (link, fc, obj), latest {ms(max(fd, default=None))} after their frame; "
                     f"{len(conn)} conn rows, {before} before the input closed and {len(conn) - before} after it"))


def dnp3_fc(data):
    """The DNP3 application function code of a TCP frame (IPv4, untagged), or None."""
    if len(data) < 34 or data[12:14] != b"\x08\x00" or data[23] != 6:
        return None
    ip = 14 + (data[14] & 0x0F) * 4
    tcp = ip + (data[ip + 12] >> 4) * 4
    d = data[tcp:]
    return d[12] if len(d) > 12 and d[:2] == b"\x05\x64" else None


def arm_quiet(work, image, pcaps, rows, clock):
    """CH-26 item 4 and W-7: do the engine's timers fire through a quiet spell?
    W-7's input: a request that the outstation challenges (function 131), with
    no reply to the challenge (dnp3-sa-failed-master up to its challenge; D6's
    N3 on #849)."""
    name = "clock" if clock else "quiet"
    a = Arm(work, image, name)
    recs = frames(os.path.join(pcaps, "dnp3/dnp3-sa-failed-master.pcap"))
    cut = next(i for i, (_, d) in enumerate(recs) if dnp3_fc(d) == 131)
    recs = recs[:cut + 1]
    paced(a, recs, 0.2)
    req = next(a.written[i][0] for i, (_, d) in enumerate(recs) if dnp3_fc(d) == 5)
    last = a.written[-1][0]
    end = last + 2 * FLOW_IDLE + TICK
    ticks = 0
    while time.monotonic() < end:
        time.sleep(min(TICK, max(0.0, end - time.monotonic())))
        if clock and time.monotonic() < end:
            a.write(time.time_ns(), CLOCK_FRAME)
            ticks += 1
    rc = a.finish()
    done = [t for t, o in a.logs("otsec_probe") if o["rec"].get("kind") == "done"]
    conn = [t for t, _ in a.logs("conn")]
    paths = sorted({o["path"] for _, o in a.objs() if o and o.get("kind") == "log"})
    starts = sum(1 for _, o in a.objs() if o and o.get("kind") == "start")
    rel = lambda ts, t0=req: None if not ts else round(ts[0] - t0, 1)
    w7 = (bool(done) and rel(done) <= SA_TIMEOUT + TICK and bool(conn) and rel(conn, last) <= FLOW_IDLE + TICK)
    rows.append(("CH-26 item 4, W-7" + (" (clock frames)" if clock else ""),
                 f"dnp3-sa-failed-master's first {len(recs)} frames (a direct operate, then the outstation's "
                 f"challenge, function 131, 0.2 s later; no reply to the challenge), then "
                 f"{2 * FLOW_IDLE + TICK:.0f} s with {'a clock frame every %.0f s (%d written)' % (TICK, ticks) if clock else 'nothing'}, "
                 f"then the input closed; exit {rc}",
                 f"the request's timeout row {rel(done) if done else 'never'} s after the request "
                 f"(bound {SA_TIMEOUT + TICK:.0f} s); the flow's conn row {rel(conn, last) if conn else 'never'} s after its "
                 f"last frame (bound {FLOW_IDLE + TICK:.0f} s); input closed at {a.closed - last:.1f} s after it; W-7's outcome "
                 f"{'met' if w7 else 'NOT met'}; logs written: {', '.join(paths)}; {starts} start lines"))


def arm_stop(work, image, pcaps, rows, how):
    """CH-12 and CH-42: is the end seen, and what marker does each stop leave?"""
    a = Arm(work, image, "stop-" + how.split(",")[0].lower() + ("-frame" if "frame" in how else ""))
    for ns, data in frames(os.path.join(pcaps, "dnp3/dnp3-authorized-operate.pcap")):
        a.write(ns, data)
    time.sleep(2)
    note = ""
    if how == "EOF":
        t0 = time.monotonic()
        a.close()
    elif how == "TERM, then one frame":
        a.signal("TERM")
        if a.wait(3) is None:
            t0 = a.write(time.time_ns(), CLOCK_FRAME)
            how = "TERM, Zeek still running 3 s later, then one frame"
            if a.wait(10) is None:
                note = "; the frame did not end Zeek within 10 s, so the input was then closed"
                a.close()
        else:
            t0 = time.monotonic()
            how = "TERM, which ended Zeek within 3 s with no frame"
    else:
        t0 = a.signal(how)
        if how == "TERM" and a.wait(10) is None:
            note = "; TERM did not end Zeek within 10 s with its input open, so the input was then closed"
            a.close()
    rc = a.finish()
    objs = a.objs()
    kinds = [o.get("kind") if o else None for _, o in objs]
    after = len(kinds) - 1 - kinds.index("done") if "done" in kinds else None
    eof = a.eof - t0 if a.eof else None
    result = f"{len(objs)} lines; done line " + (f"present {kinds.count('done')} time(s), {after} lines after the first"
                                                 if after is not None else "absent")
    last = "frame" if "one frame" in how else how
    result += f"; the stream ended {eof:.2f} s after the {last}" if eof is not None else "; the stream never ended"
    rows.append(("CH-12, CH-42", f"dnp3-authorized-operate, input left open, then {how}; exit {rc}", result + note))


def arm_vlan(work, image, pcaps, rows):
    """D2's note to section 14: is the VLAN part of the connection key for frames with an RCT?"""
    a = Arm(work, image, "vlan")
    for ns, data in frames(os.path.join(pcaps, "prp-pairs/prp-pairs.pcap")):
        a.write(ns, data)
    rc = a.finish()
    starts = [o for _, o in a.objs() if o and o.get("kind") == "start"]
    keys = {}
    for o in starts:
        i = o["id"]
        keys.setdefault(json.dumps(i, sort_keys=True), []).append(o.get("vlan", "none"))
    conn = a.logs("conn")
    rows.append(("Section 14, VLAN", f"prp-pairs (one UDP flow; its copies untagged, VID 10 and VID 20, each with an RCT); exit {rc}",
                 f"{len(starts)} start lines over {len(keys)} five-tuples; VLAN on each start line: "
                 + "; ".join(str(v) for v in keys.values()) + f"; {len(conn)} conn rows"))


KEYS = {"start": {"kind", "ts", "uid", "id"}, "log": {"kind", "stream", "path", "rec"}, "done": {"kind", "ts"}}


def flat(rec, pre=""):
    """A stream rec in the log writer's form: nested records joined with ".",
    a port {"port":N,"proto":P} as N."""
    out = {}
    for k, v in rec.items():
        if isinstance(v, dict) and set(v) == {"port", "proto"}:
            out[pre + k] = v["port"]
        elif isinstance(v, dict):
            out.update(flat(v, pre + k + "."))
        else:
            out[pre + k] = v
    return out


def norm(v):
    """Numbers to 6 decimal places, the log writer's precision for a time."""
    if isinstance(v, float):
        return round(v, 6)
    if isinstance(v, list):
        return [norm(x) for x in v]
    return v


# to_json writes an interval in Zeek's text form ("8.0 msecs 0.135422 usecs"),
# where the log writer writes seconds (run 46535355857).
UNITS = {"day": 86400, "hr": 3600, "min": 60, "sec": 1, "msec": 1e-3, "usec": 1e-6}
INTERVAL = re.compile(r"(-?[0-9.]+) (day|hr|min|sec|msec|usec)s?")


def seconds(text):
    """An interval's text form in seconds, or None if text is not one."""
    parts = text.split(" ")
    if len(parts) % 2 or not parts[0]:
        return None
    total = 0.0
    for i in range(0, len(parts), 2):
        m = INTERVAL.fullmatch(parts[i] + " " + parts[i + 1])
        if not m:
            return None
        total += float(m.group(1)) * UNITS[m.group(2)]
    return total


def row_diff(rec, row, counts=None):
    """The first field in which a stream rec, flattened, differs from its log
    row, or None. A stream string that is an interval's text form, where the
    log has a number, is read as seconds, and counted in counts."""
    x = {k: norm(v) for k, v in flat(rec).items()}
    y = {k: norm(v) for k, v in row.items()}
    for k, v in x.items():
        if isinstance(v, str) and isinstance(y.get(k), (int, float)) and seconds(v) is not None:
            x[k] = norm(seconds(v))
            if counts is not None:
                counts["intervals"] += 1
    return next((k for k in sorted(set(x) | set(y)) if x.get(k) != y.get(k)), None)


def stream_check(a, cap, rc, s):
    """What CH-34 asks of one engine's stream, added into s: every line valid
    UTF-8 and one JSON object of a known kind with its keys; done exactly once
    and last; each .log file's rows equal to the stream's log lines for its
    path, in number and, flattened, in content."""
    s["caps"] += 1
    for _, line in a.lines:
        s["lines"] += 1
        s["longest"] = max(s["longest"], len(line))
        try:
            line.decode("utf-8")
        except UnicodeDecodeError:
            s["not_utf8"] += 1
    objs = a.objs()
    s["not_obj"] += sum(1 for _, o in objs if o is None)
    s["unknown"] += sum(1 for _, o in objs if o is not None and set(o) != KEYS.get(o.get("kind"), set()) |
                        ({"vlan", "inner_vlan"} & set(o) if o.get("kind") == "start" else set()))
    kinds = [o.get("kind") if o else None for _, o in objs]
    if rc != 0 or kinds.count("done") != 1 or kinds[-1] != "done":
        s["done_bad"].append(f"{cap} (exit {rc}, {kinds.count('done')} done)")
    for f in sorted(os.listdir(a.out)):
        if not f.endswith(".log"):
            continue
        s["paths"].add(f[:-4])
        with open(os.path.join(a.out, f), "rb") as fh:
            log = [json.loads(x) for x in fh if x.strip()]
        st = [o["rec"] for _, o in a.logs(f[:-4])]
        if len(log) != len(st):
            s["count_bad"].append(f"{cap}: {f} {len(log)} rows, stream {len(st)}")
            continue
        for rec, row in zip(st, log):
            s["rows"] += 1
            k = row_diff(rec, row, s)
            if k is not None:
                s["content_bad"].append(f"{cap}: {f} field {k}")
                s["fields"][f"{f[:-4]}.{k}"] = s["fields"].get(f"{f[:-4]}.{k}", 0) + 1
                if len(s["examples"]) < 3:
                    s["examples"].append(f"{f} {k}: stream {json.dumps(flat(rec).get(k))}, log {json.dumps(row.get(k))}")
            if s["pair"] is None:
                s["pair"] = (rec, row)


def new_stats():
    return {"caps": 0, "lines": 0, "longest": 0, "not_utf8": 0, "not_obj": 0, "unknown": 0, "rows": 0,
            "done_bad": [], "count_bad": [], "content_bad": [], "paths": set(), "pair": None,
            "fields": {}, "examples": [], "intervals": 0}


def summary(s):
    def few(x):
        return f"{len(x)} ({'; '.join(x[:5]) + ('; ...' if len(x) > 5 else '') if x else 'none'})"
    return (f"{s['lines']} lines, {s['not_utf8']} not valid UTF-8, {s['not_obj']} not one JSON object, "
            f"{s['unknown']} not a known kind with its keys, longest {s['longest']} bytes; done not exactly once "
            f"and last in {few(s['done_bad'])}; log files whose row count differs from the stream's: "
            f"{few(s['count_bad'])}; of {s['rows']} rows compared field by field (the stream's rec flattened), "
            f"rows that differ: {few(s['content_bad'])}; interval fields read from Zeek's text form as seconds "
            f"(6 decimal places): {s['intervals']}; first field that differs, by log and field: "
            f"{', '.join(f'{k} {v}' for k, v in sorted(s['fields'].items())) or 'none'}; examples: "
            f"{'; '.join(s['examples']) or 'none'}; logs written: {', '.join(sorted(s['paths']))}")


def arm_lines(work, image, pcaps, rows):
    """CH-34: what is a line, and does the stream carry every row the logs
    hold, in number and in content? GT-PCAP's dnp3 set, prp-pairs, modbus and
    fp (D2's N4 on #849)."""
    caps = []
    for d in ("dnp3", "prp-pairs", "modbus", "fp"):
        caps += sorted(f"{d}/{n}" for n in os.listdir(os.path.join(pcaps, d)) if n.endswith(".pcap"))
    s = new_stats()
    for cap in caps:
        a = Arm(work, image, "lines-" + os.path.basename(cap)[:-5])
        for ns, data in frames(os.path.join(pcaps, cap)):
            a.write(ns, data)
        rc = a.finish()
        stream_check(a, cap, rc, s)
    # The content comparison's control: one field of one log row changed
    # must be found.
    found = "no row to change"
    if s["pair"]:
        rec, row = s["pair"]
        k = sorted(row)[0]
        changed = dict(row, **{k: "otsec-control" if row[k] != "otsec-control" else "x"})
        found = "found" if row_diff(rec, changed) == k else "NOT found"
    rows.append(("CH-34", f"{len(caps)} GT-PCAP captures (the dnp3 set, prp-pairs, modbus and fp), unpaced",
                 summary(s) + f"; control (one field of one log row changed): {found}"))


def ip_sum(h):
    t = sum(struct.unpack("!10H", h))
    t = (t >> 16) + (t & 0xFFFF)
    return ~(t + (t >> 16)) & 0xFFFF


# D3's B2 on #849: one DNS query whose logged name carries LF, CR, NUL, a
# quote, a backslash, invalid UTF-8 and the literal text {"kind":"done"}.
CRAFTED = [b'a\nb\rc\x00d"e\\f\xff\xfeg', b'{"kind":"done"}', b"example"]


def dns_query(labels):
    """One Ethernet, IPv4, UDP frame: a DNS query, 192.0.2.50:40000 to 192.0.2.53:53."""
    dns = struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0)
    dns += b"".join(bytes([len(x)]) + x for x in labels) + b"\x00" + struct.pack("!2H", 1, 1)
    udp = struct.pack("!4H", 40000, 53, 8 + len(dns), 0) + dns
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                     bytes([192, 0, 2, 50]), bytes([192, 0, 2, 53]))
    ip = ip[:10] + struct.pack("!H", ip_sum(ip)) + ip[12:]
    return bytes.fromhex("020000000053" "020000000050" "0800") + ip + udp


def arm_crafted(work, image, rows):
    """CH-34 as a trust boundary (D3's B2 on #849): can a logged string end a
    line, forge a kind, or break UTF-8?"""
    a = Arm(work, image, "crafted")
    a.write(time.time_ns(), dns_query(CRAFTED))
    rc = a.finish()
    s = new_stats()
    stream_check(a, "crafted", rc, s)
    raw = [line for _, line in a.lines if b'"path":"dns"' in line]
    q = raw[0][raw[0].find(b'"query":'):][:120].decode("utf-8", "backslashreplace") if raw else "no dns line"
    rows.append(("CH-34, crafted", "one DNS query, built in live.py, whose name carries LF, CR, NUL, a quote, a "
                 "backslash, invalid UTF-8 (0xFF 0xFE) and the text {\"kind\":\"done\"}; exit " + str(rc),
                 summary(s) + "; the dns line's query, as the stream wrote it: " + q))


def main(work, image, pcaps):
    rows = []
    arm_start(work, image, pcaps, rows)
    arm_quiet(work, image, pcaps, rows, clock=False)
    arm_quiet(work, image, pcaps, rows, clock=True)
    for how in ("EOF", "TERM", "TERM, then one frame", "KILL"):
        arm_stop(work, image, pcaps, rows, how)
    arm_vlan(work, image, pcaps, rows)
    arm_lines(work, image, pcaps, rows)
    arm_crafted(work, image, rows)
    with open(os.path.join(work, "live.md"), "w") as f:
        f.write(f"# P4-4-SB-S1: the engine's live form, on the stock image only ({image})\n\n")
        f.write("Zeek reads a kernel FIFO on its standard input (`zeek -r -`); stream.zeek's lines are read from "
                "another. Evidence class: simulated, CI-Linux.\n\n| Clause | Input | Result |\n| --- | --- | --- |\n")
        for r in rows:
            f.write("| " + " | ".join(x.replace("|", "/") for x in r) + " |\n")
    print(open(os.path.join(work, "live.md")).read())
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
