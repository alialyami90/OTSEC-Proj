"""What a rig leg's pytest run counted (D6, P4-4-SB-R1).

Usage: python rig_counts.py JUNIT_XML [--expect-unknown]

It prints every test's outcome and one line of counts: passed, failed and
unknown. In a rig leg a test may skip only for a measurement the runner
cannot make, and says so with "UNKNOWN": that is counted as unknown, and
shown as a warning, never as a pass. Any other skip fails here, as does a
failure, an error, or a run of no tests.

--expect-unknown is for the run with device-mapper hidden: every test must
then be a counted unknown, and a pass fails it.
"""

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


def main(argv):
    results = outcomes(argv[1])
    for name, outcome, msg in results:
        print(f"COUNT {outcome.upper()} {name}" + (f": {msg}" if msg else ""))
        if outcome == "unknown":
            print(f"::warning::UNKNOWN on this runner, not a pass: {name}: {msg}")
    n = {k: sum(1 for _, o, _ in results if o == k) for k in ("passed", "failed", "unknown", "skipped")}
    print(f"COUNTED {n['passed']} passed, {n['failed']} failed, {n['unknown']} unknown, {n['skipped']} other skips")
    bad = problems(results, "--expect-unknown" in argv[2:])
    for p in bad:
        print(f"::error::{p}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
