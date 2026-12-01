"""The fuzz targets' coverage conditions (D3 section 4, AP-30; brief
P4-4-SB-S3a): every refusal site of the code a target guards is reached by
its corpus.

Usage: cover.py PROFILE SRC REGEX [SRC REGEX ...]

PROFILE is a Go coverage profile (go test -coverprofile, mode set or
count) made by running the target over its seeds and the corpus its fuzz
run found. Each SRC is a source file, and each of its lines that matches
REGEX is a site. A site is reached when a block of the profile that spans
its line has a count above 0. Prints one line per SRC with the count of
sites reached, and each site not reached by file and line. Exits 0 only
when every site of every SRC is reached and each SRC has at least one
site. A site is a line: Go's line coverage cannot tell which clause of a
compound condition on that line was taken.
"""

import os
import re
import sys


def blocks(profile):
    out = {}
    with open(profile, encoding="utf-8") as f:
        for line in f:
            if line.startswith("mode:"):
                continue
            m = re.match(r"(.+):(\d+)\.\d+,(\d+)\.\d+ \d+ (\d+)$", line.strip())
            if m:
                out.setdefault(m.group(1), []).append((int(m.group(2)), int(m.group(3)), int(m.group(4))))
    return out


def main(argv):
    prof = blocks(argv[1])
    ok = True
    for src, rx in zip(argv[2::2], argv[3::2]):
        name = src.replace(os.sep, "/")
        key = next((k for k in prof if name.endswith(k.split("/", 1)[-1]) or k.endswith("/" + name)), None)
        if key is None:
            print(f"coverage condition [{src}] not in the profile")
            ok = False
            continue
        with open(src, encoding="utf-8") as f:
            sites = [i for i, line in enumerate(f, 1) if re.search(rx, line)]
        missed = [i for i in sites if not any(a <= i <= b and n > 0 for a, b, n in prof[key])]
        # No ".go:" anywhere: setup-go's problem matcher reads "<file>.go: <text>"
        # as a Go error and annotates the run (runs 46657106200 and
        # 46660651288; D6's N1 on #884).
        print(f"coverage condition [{src}] {len(sites) - len(missed)} of {len(sites)} refusal sites reached"
              + (f"; not reached: {', '.join(f'line {i}' for i in missed)}" if missed else ""))
        ok = ok and sites and not missed
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
