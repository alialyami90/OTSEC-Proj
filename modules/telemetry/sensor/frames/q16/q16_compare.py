"""Q-16 leg (i)'s comparison (C13 0.4 section 9; D4, P4-4-SB-S3a).

Usage: q16_compare.py OUT A B LABEL --count N [--held] [--expect-differ]
                      [--only NAME] [--w7 NAME ...]

OUT holds in-container.sh's folders, OUT/<capture>/<config>/, as bytes.sh's
runs make them. For every capture, configurations A (no clock frame) and B
(clock frames) must both exit 0 and write the same set of log files, and
each log must hold the same rows, as a multiset of JSON objects, with one
mask: the "ts" of a row a timer fired. That is an otsec_probe row of kind
"done" whose "done" is "timeout": probe.zeek's sa_reply_timeout, the only
engine timer whose row carries the time it fired. Rows are compared as
sets because a timer that fires earlier writes its row earlier in the
file. packet_filter.log's "ts" is the wall clock at the engine's start and
is masked, as compare.py masks it. Every other field of every row is
compared. OUT must hold exactly N captures.

--w7 NAME: in that capture, W-7's bound in frame time. With clock frames
(B) its timeout row is at least sa_reply_timeout (5 s) and at most 5 s +
SensorTickInterval (10 s) + 1 s after the request (req_ts); with none (A)
it comes only at the input's end, which in a capture is its last frame,
earlier than 5 s after the request: the leg's first control (C13 0.4
section 9, Q-16 (i): "No clock frames, where the rows come only at the
input's end").

--expect-differ, with --only NAME: the control. The comparison must show a
difference in NAME's rows, from engines that both ran.

With --held (HR-23's cases, D4-112 item 1.3) no capture is named: counts
only. Prints one summary line; exits 0 when the leg (or the control) holds.
"""

import argparse
import json
import os
import sys

SA_TIMEOUT, TICK = 5.0, 10.0


def logs(d):
    return sorted(n for n in os.listdir(d) if n.endswith(".log"))


def rows(path, masked):
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            o = json.loads(line)
            name = os.path.basename(path)
            if name == "packet_filter.log" or (name == "otsec_probe.log" and o.get("kind") == "done" and o.get("done") == "timeout"):
                if name == "otsec_probe.log":
                    masked.append(o)
                o = dict(o, ts=None)
            out.append(json.dumps(o, sort_keys=True))
    return sorted(out)


def ran(d):
    p = os.path.join(d, "exit-code")
    return os.path.isfile(p) and open(p).read().strip() == "0"


def timeouts(d):
    p = os.path.join(d, "otsec_probe.log")
    if not os.path.isfile(p):
        return []
    with open(p, encoding="utf-8") as f:
        objs = [json.loads(line) for line in f]
    return [o["ts"] - o["req_ts"] for o in objs if o.get("kind") == "done" and o.get("done") == "timeout"]


def main(x):
    caps = sorted(os.listdir(x.out)) if os.path.isdir(x.out) else []
    equal, differ, not_run, nlogs, nrows, timer_rows, w7_bad = 0, [], 0, 0, 0, 0, []
    for c in caps:
        if x.only and c != x.only:
            continue
        da, db = os.path.join(x.out, c, x.a), os.path.join(x.out, c, x.b)
        if not (os.path.isdir(da) and os.path.isdir(db) and ran(da) and ran(db)):
            not_run += 1
            continue
        la, lb = logs(da), logs(db)
        nlogs += len(la)
        first = None if la == lb else "the log set"
        masked = []
        for n in la if first is None else []:
            ra, rb = rows(os.path.join(da, n), []), rows(os.path.join(db, n), masked)
            nrows += len(ra)
            if ra != rb:
                first = n
                break
        timer_rows += len(masked)
        if c in (x.w7 or []):
            a, b = timeouts(da), timeouts(db)
            if not (len(a) == 1 and len(b) == 1 and a[0] < SA_TIMEOUT and SA_TIMEOUT <= b[0] <= SA_TIMEOUT + TICK + 1):
                w7_bad.append(f"{c}: timeout row at {a} s without and {b} s with clock frames after the request")
        if first is None:
            equal += 1
        else:
            differ.append((c, first))
    n = 1 if x.only else len(caps)
    counted = len(caps) == x.count
    if x.expect_differ:
        ok = counted and not not_run and nlogs > 0 and len(differ) == 1
        verdict = "differs, from engines that ran: the control fails as it must" if ok else \
            "NOT a control that failed (an engine did not run, a capture is missing, or nothing differs)"
    else:
        ok = counted and not differ and not not_run and nlogs > 0 and equal == n and not w7_bad
        verdict = "PASS" if ok else "FAIL"
    line = (f"{x.label}: {x.a} against {x.b}: {len(caps)} captures of {x.count} in the hash file"
            f"{', only ' + x.only if x.only else ''}; {equal} equal, {len(differ)} differ, {not_run} not run; "
            f"{nlogs} log files, {nrows} rows compared, {timer_rows} timer rows with their ts masked")
    if x.w7:
        line += f"; W-7 in frame time on {', '.join(x.w7)}: {'met' if not w7_bad else 'NOT met'}"
    line += f": {verdict}"
    if not x.held:
        if differ:
            line += " (" + "; ".join(f"{c}: {f}" for c, f in differ) + ")"
        if w7_bad:
            line += " (" + "; ".join(w7_bad) + ")"
    print(line)
    return 0 if ok else 1


if __name__ == "__main__":
    p = argparse.ArgumentParser(usage=__doc__)
    p.add_argument("out")
    p.add_argument("a")
    p.add_argument("b")
    p.add_argument("label")
    p.add_argument("--count", type=int, required=True)
    p.add_argument("--held", action="store_true")
    p.add_argument("--expect-differ", action="store_true")
    p.add_argument("--only")
    p.add_argument("--w7", nargs="*")
    sys.exit(main(p.parse_args()))
