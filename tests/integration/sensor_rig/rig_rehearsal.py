"""The rehearsal's label and its `not-counted` marking (D6, brief
P4-4-SB-R2a; D4-141 item 4.1.5, G1 and G2).

G1: every result of a leg run on the test-built node reads "test-built node
(<its build tags>) at <commit>", simulated. The tags are read from the
binary itself, `go version -m`, whose `build -tags=` line a `go test -c`
build records; the commit is the head the rig built it from. A rehearsal
closes nothing.

G2: a leg that crosses readAdminFile's kind check, or the act hand-off, is
marked `not-counted` whenever the node it ran on carries build tags. The
legs are named by family (the part of a leg's ID before any "/"); these
four are the families G2 names:

  - sl-t4-node        SL-T4's node leg (D3-sensor-link.md section 12)
  - c7-5-end-to-end   C7-5, the collector's part, end to end
  - sl-t10            SL-T10, revocation over the real link, and its legs
  - d4-111-4.2        D4-111 item 4.2: the node acts on a sensor kind only
                      after a verified acceptance

The marking reads the binary, not a flag a test sets, so it cannot be
forgotten. Its control (test_rig_r2a_selftest.py) runs it over every leg
the rig knows, on the product binary (no tags: nothing marked) and on the
test-built one (exactly the four families marked).

Stdlib only. Used by no product code.
"""

import json
import os
import subprocess

HANDOFF_FAMILIES = ("sl-t4-node", "c7-5-end-to-end", "sl-t10", "d4-111-4.2")

# Every leg the rig knows, by ID: R2a's legs (section 1.9 item 8 and D4-136
# item 3.4), its self-tests (the enrolment's under C7-5's family, since it
# crosses the act hand-off: D3's N2 on #879), and the four G2 families,
# which run again on PR 8's head (D4-140 item 1.2 (a)). A leg's family is
# its ID up to any "/".
LEGS = {
    "8a-flood": "section 1.9 item 8 (a): the flood over the real link, with F3's lag condition",
    "8b-cut-stall": "section 1.9 item 8 (b): the cut and stall, with its drop-every-packet case",
    "8c-blind": "section 1.9 item 8 (c): the blind sensor, on one interface and on all",
    "8f-skew": "section 1.9 item 8 (f): a sensor_utc offset of 10 s across scheduled runs",
    "8h-close-loop": "section 1.9 item 8 (h): a source that closes cleanly after every hello",
    "sl-t10/revoke-close-unread": "D4-136 item 3.4: a revocation's close over the real link, the end not reading "
                                  "and the node's write held",
    "selftest/forwarding-pins": "R2a's self-test: every namespace the rig makes at the forwarding pins",
    "selftest/second-link": "R2a's self-test: the node reaches each sensor over its own link",
    "selftest/g2-marking": "R2a's self-test: G2's marking, on the test-built node and the product binary",
    "c7-5-end-to-end/selftest-enrol": "R2a's self-test: the enrolment through the relay and the collector, "
                                      "which crosses the act hand-off (a rig check, not C7-5 evidence)",
    "selftest/no-dial-before-enrol": "R2a's self-test's control: no dial before the enrolment",
    "sl-t4-node": "SL-T4's node leg (owed on PR 8's head)",
    "c7-5-end-to-end": "C7-5 end to end (owed on PR 8's head)",
    "d4-111-4.2": "D4-111 item 4.2 (owed on PR 8's head)",
}


def family(leg):
    return leg.split("/", 1)[0]


def build_tags(binary):
    """The build tags the binary records, from `go version -m`: [] for a
    build with none. A binary go cannot read is an error, never "no
    tags"."""
    p = subprocess.run(["go", "version", "-m", binary], capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(f"go version -m {binary}: exit {p.returncode}: {p.stderr.strip()}")
    for line in p.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "build" and parts[1].startswith("-tags="):
            return sorted(t for t in parts[1][len("-tags="):].split(",") if t)
    return []


def not_counted(legs, tags):
    """The legs G2 marks `not-counted` on a node built with tags."""
    return sorted(leg for leg in legs if tags and family(leg) in HANDOFF_FAMILIES)


def head_revision(repo):
    """The commit the rig built from: a pull request's head (the event's
    pull_request.head.sha, read from the event file; GITHUB_SHA is the
    merge commit there), else HEAD."""
    path = os.environ.get("GITHUB_EVENT_PATH", "")
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            sha = (json.load(f).get("pull_request") or {}).get("head", {}).get("sha")
        if sha:
            return sha
    p = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True)
    return p.stdout.strip() or "unknown"


def label(binary, revision):
    """G1's label for a result on the node at binary."""
    tags = build_tags(binary)
    if tags:
        return f"test-built node ({','.join(tags)}) at {revision}, simulated: a rehearsal that closes nothing"
    return f"node with no build tags at {revision}, simulated"


def record(test, leg, binary, revision, path=None):
    """Appends the leg's line for rig_counts.py --legs to the file
    OTSEC_RIG_LEGS names (or path): the test's name, the leg's ID, G1's
    label and G2's marking. Returns the line."""
    assert leg in LEGS, leg
    line = {"test": test, "leg": leg, "label": label(binary, revision),
            "not_counted": bool(not_counted([leg], build_tags(binary)))}
    path = path or os.environ.get("OTSEC_RIG_LEGS")
    if path:
        with open(path, "a", encoding="utf-8") as f:
            print(json.dumps(line), file=f)
    return line
