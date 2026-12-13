"""A control's verdict on a rig leg (D6, brief P4-4-SB-R2a), on D4-85's four
conditions: the unmutated leg passes first, in the same job; a patch that
fails to apply or to build is an error, never a kill (the job's own step
stops on it before this runs); a kill is the named leg's own failure; and
ci.yml never applies a patch (a6-sensor-rig.yml's long-r2a-controls job
does).

Usage: python rig_control.py NAME UNMUTATED_XML MUTANT_XML WANT

The unmutated run must hold one test, passed. The mutant run is KILLED when
that test failed on its own leg condition ("LEG-CONDITION", raised by
test_rig_r2a_legs.finish) and the failure names a condition matching WANT,
a regular expression: the condition the control is meant to break. It
SURVIVED when the test passed, and is an ERROR otherwise (an error in
set-up, a failure on another condition alone). It exits 0 only on KILLED,
and prints the CONDITION line of conditions 1 and 3 it checked.
"""

import re
import sys

import rig_counts

# What each control is (D1's rulings on #879, 7305809109): (2) and (5) are
# owed at PR 8's head, and (h)'s own control stands in for (5) here. (1),
# ceiling-off, is owed at PR 8's head in a leg that binds the ceiling
# (D4-144 item 5.3), and no job here runs it.
WHAT = {
    "ceiling-off": "control (1), the platform class's ceiling removed",
    "obs-quota-off": "control (4), the observation class's quota check removed, on (a)",
    "refusal-cap-off": "control (3), sensor.link_refused's time cap removed, on (h)",
    "no-backoff": "(h)'s own control, no back-off between dials, standing in for control (5) "
                  "(the redial floor removed), which is owed at PR 8's head",
}


def verdict(unmutated, mutant, want):
    """(KILLED, SURVIVED or ERROR, why)."""
    if len(unmutated) != 1 or unmutated[0][1] != "passed":
        return "ERROR", f"condition 1: the unmutated leg did not pass first: {unmutated}"
    if len(mutant) != 1:
        return "ERROR", f"the mutant run held {len(mutant)} tests"
    _, outcome, msg = mutant[0]
    if outcome == "passed":
        return "SURVIVED", "the leg passed on the mutant"
    if outcome == "failed" and "LEG-CONDITION" in msg and re.search(want, msg):
        return "KILLED", msg
    return "ERROR", f"condition 3: not the leg's own failure on {want!r}: {outcome}: {msg}"


def main(argv):
    name, u, m, want = argv[1:5]
    v, why = verdict(rig_counts.outcomes(u), rig_counts.outcomes(m), want)
    if v != "ERROR" or not why.startswith("condition 1"):
        print("CONDITION 1 holds: the unmutated leg passed first, in this job")
    if v == "KILLED":
        print(f"CONDITION 3 holds: the kill is the named leg's own failure, on a condition matching {want!r}")
    print(f"CONTROL {name} ({WHAT.get(name, name)}) {v}: {why}")
    if v != "KILLED":
        print(f"::error::control {name} {v}: {why}")
    return 0 if v == "KILLED" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
