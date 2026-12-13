"""P4-4-SB-S1's byte-equal test (D4): the counted scripts' logs with and
without stream.zeek.

Usage: compare.py OUT A B LABEL --count N [--held] [--expect-differ]

OUT holds in-container.sh's folders, OUT/<capture>/<config>/. For every
capture, configurations A and B must both have exit code 0, the same set of
files other than zeek.stderr (which also carries the stream, and the
engine's own messages), and each such file byte for byte equal. A capture
whose engine did not exit 0 under either configuration is not judged and
fails the test, and so does a set with no log file at all. OUT must hold
exactly N captures, the count of the set's committed hash file, and each
must have both configurations: a capture that neither arm ran fails the
test (D6's N1 on #849). Exit 0 only when every capture is equal.

With --expect-differ (the controls, D6's B1 on #849), the comparison must
show a difference made by an engine that ran: exit 0 only when OUT holds N
captures, every capture ran to exit 0 under both configurations, there are
log files, and at least one capture differs. A control whose engine failed
on any capture is not a control that failed: it exits 1.

One exception, packet_filter.log: Zeek's base scripts write its one row at
start with the wall clock as its time, so two runs of one configuration
differ there (the determinism arm of run 46520296897). Its "ts" value is
masked before the comparison; every other byte of it is compared. No
counted judge reads packet_filter.log.

Prints one summary line. With --held (HR-23's cases, D4-112 item 1.3), it
names no capture and no file: counts only. Otherwise it names each capture
that differs, with the first file that does.
"""

import argparse
import os
import re
import sys

SKIP = {"zeek.stderr"}
WALL_TS = re.compile(rb'"ts":[0-9.eE+-]+')


def files(d):
    return sorted(n for n in os.listdir(d) if n not in SKIP and os.path.isfile(os.path.join(d, n)))


def read(p):
    with open(p, "rb") as f:
        return f.read()


def main(out, a, b, label, held, count=None, expect_differ=False):
    caps = sorted(os.listdir(out)) if os.path.isdir(out) else []
    equal, differ, not_run, logs, size = 0, [], 0, 0, 0
    for c in caps:
        da, db = os.path.join(out, c, a), os.path.join(out, c, b)
        if not (os.path.isdir(da) and os.path.isdir(db)):
            not_run += 1
            continue
        fa, fb = files(da), files(db)
        rc = [read(os.path.join(d, "exit-code")).strip() if "exit-code" in f else b"" for d, f in ((da, fa), (db, fb))]
        if rc != [b"0", b"0"]:
            not_run += 1
            continue
        logs += sum(1 for n in fa if n.endswith(".log"))
        first = None
        if fa != fb:
            first = "the file set"
        else:
            for n in fa:
                x, y = read(os.path.join(da, n)), read(os.path.join(db, n))
                if n == "packet_filter.log":
                    x, y = WALL_TS.sub(b'"ts":0', x), WALL_TS.sub(b'"ts":0', y)
                size += len(x)
                if x != y:
                    first = n
                    break
        if first is None:
            equal += 1
        else:
            differ.append((c, first))
    counted = count is None or len(caps) == count
    want = "" if count is None else f" of {count} in the hash file"
    if expect_differ:
        ok = counted and not not_run and logs > 0 and len(differ) > 0
        verdict = "differs, from engines that ran: the control fails as it must" if ok else \
            "NOT a control that failed (an engine did not run, a capture is missing, or nothing differs)"
    else:
        ok = counted and not differ and not not_run and logs > 0 and equal == len(caps)
        verdict = "PASS" if ok else "FAIL"
    line = (f"{label}: {a} against {b}: {len(caps)} captures{want}, {equal} byte-equal, {len(differ)} differ, "
            f"{not_run} not run; {logs} log files, {size} bytes compared: {verdict}")
    if differ and not held:
        line += " (" + "; ".join(f"{c}: {n}" for c, n in differ) + ")"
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
    x = p.parse_args()
    sys.exit(main(x.out, x.a, x.b, x.label, x.held, x.count, x.expect_differ))
