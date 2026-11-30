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
    """CH-21 and A6: is a flow's start line made at its first frame?"""
    for cap in ("dnp3/dnp3-authorized-operate.pcap", "dnp3/dnp3-udp.pcap"):
        a = Arm(work, image, "start-" + os.path.basename(cap)[:-5])
        paced(a, frames(os.path.join(pcaps, cap)), 0.5)
        time.sleep(2)
        rc = a.finish()
        starts = [(t, o) for t, o in a.objs() if o and o.get("kind") == "start"]
        sd = [t - a.frame_at(o["ts"]) for t, o in starts]
        fc = [(t, o) for t, o in a.logs("otsec_probe") if o["rec"].get("kind") in ("link", "fc", "obj")]
        fd = [t - a.frame_at(o["rec"]["ts"]) for t, o in fc]
        conn = a.logs("conn")
        before = sum(1 for t, _ in conn if t < a.closed)
        rows.append(("CH-21, A6", f"{cap}, paced 0.5 s, exit {rc}",
                     f"{len(starts)} start lines, latest {ms(max(sd, default=None))} after the flow's first frame; "
                     f"{len(fd)} probe rows (link, fc, obj), latest {ms(max(fd, default=None))} after their frame; "
                     f"{len(conn)} conn rows, {before} before the input closed and {len(conn) - before} after it"))


def arm_quiet(work, image, pcaps, rows, clock):
    """CH-26 item 4 and W-7: do the engine's timers fire through a quiet spell?"""
    name = "clock" if clock else "quiet"
    a = Arm(work, image, name)
    recs = frames(os.path.join(pcaps, "dnp3/dnp3-unauthorized-operate-no-response.pcap"))[:4]
    paced(a, recs, 0.2)
    req = a.written[-1][0]
    end = req + 2 * FLOW_IDLE + TICK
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
    rel = lambda ts: None if not ts else round(ts[0] - req, 1)
    w7 = (bool(done) and rel(done) <= SA_TIMEOUT + TICK and bool(conn) and rel(conn) <= FLOW_IDLE + TICK)
    rows.append(("CH-26 item 4, W-7" + (" (clock frames)" if clock else ""),
                 f"frames 1 to 4 of dnp3-unauthorized-operate-no-response (the request, no response), then "
                 f"{2 * FLOW_IDLE + TICK:.0f} s with {'a clock frame every %.0f s (%d written)' % (TICK, ticks) if clock else 'nothing'}, "
                 f"then the input closed; exit {rc}",
                 f"the request's timeout row {rel(done) if done else 'never'} s after the request "
                 f"(bound {SA_TIMEOUT + TICK:.0f} s); the flow's conn row {rel(conn) if conn else 'never'} s after it "
                 f"(bound {FLOW_IDLE + TICK:.0f} s); input closed at {a.closed - req:.1f} s; W-7's outcome "
                 f"{'met' if w7 else 'NOT met'}; logs written: {', '.join(paths)}; {starts} start lines"))


def arm_stop(work, image, pcaps, rows, how):
    """CH-12 and CH-42: is the end seen, and what marker does each stop leave?"""
    a = Arm(work, image, "stop-" + how.lower())
    for ns, data in frames(os.path.join(pcaps, "dnp3/dnp3-authorized-operate.pcap")):
        a.write(ns, data)
    time.sleep(2)
    note = ""
    if how == "EOF":
        t0 = time.monotonic()
        a.close()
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
    result = f"{len(objs)} lines; done line " + (f"present, {after} lines after it" if after is not None else "absent")
    result += f"; the stream ended {eof:.2f} s after the {how}" if eof is not None else "; the stream never ended"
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
        keys.setdefault((i["orig_h"], i["orig_p"], i["resp_h"], i["resp_p"]), []).append(o.get("vlan", "none"))
    conn = a.logs("conn")
    rows.append(("Section 14, VLAN", f"prp-pairs (one UDP flow; its copies untagged, VID 10 and VID 20, each with an RCT); exit {rc}",
                 f"{len(starts)} start lines over {len(keys)} five-tuples; VLAN on each start line: "
                 + "; ".join(str(v) for v in keys.values()) + f"; {len(conn)} conn rows"))


def arm_lines(work, image, pcaps, rows):
    """CH-34: what is a line, and does the stream carry every row the logs hold?"""
    caps = sorted("dnp3/" + n for n in os.listdir(os.path.join(pcaps, "dnp3")) if n.endswith(".pcap"))
    caps.append("prp-pairs/prp-pairs.pcap")
    n = bad = longest = 0
    missing, notlast = [], []
    for cap in caps:
        a = Arm(work, image, "lines-" + os.path.basename(cap)[:-5])
        for ns, data in frames(os.path.join(pcaps, cap)):
            a.write(ns, data)
        rc = a.finish()
        objs = a.objs()
        n += len(objs)
        bad += sum(1 for _, o in objs if o is None)
        longest = max([longest] + [len(line) for _, line in a.lines])
        if rc != 0 or not objs or objs[-1][1] is None or objs[-1][1].get("kind") != "done":
            notlast.append(f"{cap} (exit {rc})")
        for f in os.listdir(a.out):
            if f.endswith(".log"):
                with open(os.path.join(a.out, f), "rb") as fh:
                    k = sum(1 for _ in fh)
                if k != len(a.logs(f[:-4])):
                    missing.append(f"{cap}: {f} {k} rows, stream {len(a.logs(f[:-4]))}")
    rows.append(("CH-34", f"{len(caps)} GT-PCAP captures (the dnp3 set and prp-pairs), unpaced",
                 f"{n} lines, {bad} not one JSON object, longest {longest} bytes; done not last in "
                 f"{len(notlast)} ({'; '.join(notlast) or 'none'}); log files whose row count differs from the stream's: "
                 f"{len(missing)} ({'; '.join(missing) or 'none'})"))


def main(work, image, pcaps):
    rows = []
    arm_start(work, image, pcaps, rows)
    arm_quiet(work, image, pcaps, rows, clock=False)
    arm_quiet(work, image, pcaps, rows, clock=True)
    for how in ("EOF", "TERM", "KILL"):
        arm_stop(work, image, pcaps, rows, how)
    arm_vlan(work, image, pcaps, rows)
    arm_lines(work, image, pcaps, rows)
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
