"""What a rig leg's pytest run counted (D6, P4-4-SB-R1).

Usage: python rig_counts.py JUNIT_XML [--expect-unknown] [--legs FILE]

It prints every test's outcome and one line of counts: passed, failed and
unknown. In a rig leg a test may skip only for a measurement the runner
cannot make, and says so with "UNKNOWN": that is counted as unknown, and
shown as a warning, never as a pass. Any other skip fails here, as does a
failure, an error, or a run of no tests.

--expect-unknown is for the run with device-mapper hidden: every test must
then be a counted unknown, and a pass fails it.

--legs names the legs file of R2a's rehearsal (rig_rehearsal.record): a
test it marks `not-counted` (G2, D4-141 item 4.1.5) is left out of the
COUNTED line and listed on its own NOT-COUNTED line with its outcome; a
failure there still fails the run, since a rehearsal's failure is a
finding. Each leg's label is printed (G1). With --legs, a test that has no
line in the file has no G1 label: it is counted nowhere, and fails the
run (D3's N1 on #879).
"""

import json
import sys
import xml.etree.ElementTree as ET


def outcomes(path):
    """[(test name, outcome, message)], outcome one of passed, failed,
    unknown and skipped."""
    out = []
    for tc in ET.parse(path).getroot().iter("testcase"):
        name = f"{tc.get('classname', '')}::{tc.get('name', '')}"
        bad = tc.find("failure") if tc.find("failure") is not None else tc.find("error")
        skip = tc.find("skipped")
        if bad is not None:
            out.append((name, "failed", bad.get("message", "")))
        elif skip is not None:
            msg = skip.get("message", "")
            out.append((name, "unknown" if "UNKNOWN" in msg else "skipped", msg))
        else:
            out.append((name, "passed", ""))
    return out


def problems(results, expect_unknown=False):
    out = []
    if not results:
        out.append("no tests ran")
    for name, outcome, msg in results:
        if outcome == "failed":
            out.append(f"{name}: failed")
        elif outcome == "skipped":
            out.append(f"{name}: skipped without saying UNKNOWN: {msg}")
        elif outcome == "passed" and expect_unknown:
            out.append(f"{name}: passed where it should have been a counted unknown")
    return out


def legs(path):
    """{test name: its legs-file line}, the last line for a name."""
    out = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                d = json.loads(line)
                out[d["test"]] = d
    return out


def main(argv):
    results = outcomes(argv[1])
    labelled = "--legs" in argv
    marked = legs(argv[argv.index("--legs") + 1]) if labelled else {}
    counted, apart, unlabelled = [], [], []
    for name, outcome, msg in results:
        leg = marked.get(name.rsplit("::", 1)[-1])
        if labelled and not leg:
            unlabelled.append(name)
            print(f"UNLABELLED {outcome.upper()} {name}: no legs line, so no G1 label; counted nowhere")
            continue
        if leg:
            print(f"LABEL {leg['leg']} {name}: {leg['label']}")
        if leg and leg["not_counted"]:
            apart.append((name, outcome, msg))
            print(f"NOT-COUNTED {outcome.upper()} {leg['leg']} {name}" + (f": {msg}" if msg else ""))
            continue
        counted.append((name, outcome, msg))
        print(f"COUNT {outcome.upper()} {name}" + (f": {msg}" if msg else ""))
        if outcome == "unknown":
            print(f"::warning::UNKNOWN on this runner, not a pass: {name}: {msg}")
    n = {k: sum(1 for _, o, _ in counted if o == k) for k in ("passed", "failed", "unknown", "skipped")}
    print(f"COUNTED {n['passed']} passed, {n['failed']} failed, {n['unknown']} unknown, {n['skipped']} other skips")
    if marked:
        m = {k: sum(1 for _, o, _ in apart if o == k) for k in ("passed", "failed", "unknown", "skipped")}
        print(f"NOT-COUNTED {len(apart)} (G2): {m['passed']} passed, {m['failed']} failed, {m['unknown']} unknown, "
              f"{m['skipped']} other skips")
    bad = problems(results, "--expect-unknown" in argv[2:])
    bad += [f"{name}: no legs line under --legs, so no G1 label" for name in unlabelled]
    for p in bad:
        print(f"::error::{p}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
