"""P4-4-SB-S1's byte-equal test (D4): the counted scripts' logs with and
without stream.zeek.

Usage: compare.py OUT A B LABEL [--held]

OUT holds in-container.sh's folders, OUT/<capture>/<config>/. For every
capture, configurations A and B must both have exit code 0, the same set of
files other than zeek.stderr (which also carries the stream, and the
engine's own messages), and each such file byte for byte equal. A capture
whose engine did not exit 0 under either configuration is not judged and
fails the test, and so does a set with no log file at all. Exit 0 only when
every capture is equal.

One exception, packet_filter.log: Zeek's base scripts write its one row at
start with the wall clock as its time, so two runs of one configuration
differ there (the determinism arm of run 46520296897). Its "ts" value is
masked before the comparison; every other byte of it is compared. No
counted judge reads packet_filter.log.

Prints one summary line. With --held (HR-23's cases, D4-112 item 1.3), it
names no capture and no file: counts only. Otherwise it names each capture
that differs, with the first file that does.
"""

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


def main(out, a, b, label, held):
    caps = sorted(os.listdir(out))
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
    ok = not differ and not not_run and logs > 0 and equal == len(caps)
    line = (f"{label}: {a} against {b}: {len(caps)} captures, {equal} byte-equal, {len(differ)} differ, "
            f"{not_run} not run; {logs} log files, {size} bytes compared: {'PASS' if ok else 'FAIL'}")
    if differ and not held:
        line += " (" + "; ".join(f"{c}: {n}" for c, n in differ) + ")"
    print(line)
    return 0 if ok else 1


if __name__ == "__main__":
    args = [x for x in sys.argv[1:] if x != "--held"]
    if len(args) != 4:
        sys.exit(__doc__)
    sys.exit(main(*args, held="--held" in sys.argv[1:]))
