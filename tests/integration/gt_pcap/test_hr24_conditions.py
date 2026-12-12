"""HR-24's stage-2 pass conditions and labels are pinned (D6, brief P4-4-HR24-S2).

hr24-conditions.tsv and the labels hr24-cases.tsv and hr24-ownrun.tsv are
what HR-24's stage 3 is judged by, written before any stage-3 code exists
(design section 6.7). A later edit must be visible, so this test pins the
three files' SHA-256 (LF line endings, as Git stores them). It also checks what the pins must hold, each
check with a named control that must fail: the case ids have the brief's
form and their slugs are SOURCE.md's; every case the labels name is pinned
in hr24.sha256 as a case file and a capture, and nothing else is; every
expected head reads under CH-51's grammar; every condition row is whole,
and every slug a row names is SOURCE.md's; and every latency row has a bound.
"""

import csv
import hashlib
import os
import re

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "..", "..", "fixtures", "network", "gt-pcap", "hr24")
CONDITIONS = os.path.join(HERE, "hr24-conditions.tsv")
LABELS = os.path.join(FIX, "hr24-cases.tsv")
HASHES = os.path.join(FIX, "hr24.sha256")
OWNRUN = os.path.join(FIX, "hr24-ownrun.tsv")
SOURCE = os.path.join(FIX, "SOURCE.md")
SHA256 = {
    CONDITIONS: "c3e7e4857d4fab75aab64f56bf393dd31b2e5466973b07b80125a57f40418120",
    LABELS: "8447492c21cf0f44cef5f7141970468b20f06bd93281964257dcfc6d1bc55629",
    OWNRUN: "db5c5e0d4ebb1efb79665f2993d527095ebb05e02750fb9b431b3b567942b917",
}
ID_FORM = re.compile(r"^hr24-(?:ownrun-)?([a-z0-9]+(?:-[a-z0-9]+)*?)-(\d\d)$")


def content(path):
    with open(path, "rb") as f:
        return f.read().replace(b"\r\n", b"\n")


def rows(path):
    lines = [ln for ln in content(path).decode("utf-8").split("\n") if ln and not ln.startswith("#")]
    return list(csv.DictReader(lines, delimiter="\t", quoting=csv.QUOTE_NONE))


def slugs():
    """The slugs of SOURCE.md's table, "Case ids and their cells", each with
    whether it is an own-run slug: one whose row names the `hr24-ownrun-`
    form."""
    text = content(SOURCE).decode("utf-8")
    table = text.split("## Case ids and their cells", 1)[1].split("\n## ", 1)[0]
    out = {}
    for ln in table.split("\n"):
        if ln.startswith("| `"):
            for slug in re.findall(r"`([a-z0-9-]+)`", ln.split("|")[1]):
                out[slug] = "hr24-ownrun-" in ln
    return out


# CH-51's head grammar (C13 0.3 section 2), as a cheap first check; the Go
# test tests/integration/hr24cases checks each head through Alert.Validate.
PARTS = [("comparison", ["M1", "M2", "M3", "M4", "M5", "M6a", "M6b"]),
         ("unjudged", ["M2:incomplete", "M3:incomplete", "M5:incomplete", "M6a:incomplete", "M6b:incomplete",
                       "M6b:no-profile"]),
         ("reason", ["prp-table-full", "prp-mismatched"]),
         ("no-profile", None)]


def head_ok(head):
    words, i, last = head.split(" "), 0, -1
    if not head:
        return False
    while i < len(words):
        p = next((k for k, (w, _) in enumerate(PARTS) if w == words[i]), None)
        if p is None or p <= last:
            return False
        last, i, items = p, i + 1, PARTS[p][1]
        if items is None:
            continue
        n, at = 0, -1
        while i < len(words) and words[i] in items:
            j = items.index(words[i])
            if j <= at:
                return False
            at, n, i = j, n + 1, i + 1
        if n == 0:
            return False
    return True


def check_ids(ids, known):
    by_slug = {}
    for cid in ids:
        mt = ID_FORM.match(cid)
        assert mt, cid
        own = cid.startswith("hr24-ownrun-")
        assert known.get(mt.group(1)) == own, (cid, mt.group(1))
        slug = ("ownrun-" if own else "") + mt.group(1)
        by_slug.setdefault(slug, []).append(int(mt.group(2)))
    for slug, ns in by_slug.items():
        assert sorted(ns) == list(range(1, len(ns) + 1)) and len(ns) <= 99, (slug, ns)


def check_pinned(ids, hash_lines):
    names = sorted(ln.split("  ", 1)[1] for ln in hash_lines)
    assert names == sorted([i + ".json" for i in ids] + [i + ".pcap" for i in ids])


# Rules other than own-session-mismatch that a case may expect, written by name.
OTHER_RULES = {"own-session-outside-record"}


def check_heads(label_rows):
    for r in label_rows:
        if r["candidate"] == "none":  # a boundary case at its bound, an own run, a quiet attack, or a known miss
            assert r["kind"] in ("boundary", "own", "quiet", "miss"), r["id"]
            continue
        for part in r["candidate"].split(" | "):
            via, head = part.split(":", 1)
            assert via in ("first", "summary"), r["id"]
            assert head in OTHER_RULES or head_ok(head), (r["id"], head)


def check_ownrun(own_rows, known):
    """Every own-run cell: an own-run id of an own-run slug, a label of
    design 6.6's three classes or a detection, a head that reads under
    CH-51 (or none for no alert), n of at least 12,000, and two pins."""
    check_ids([r["id"] for r in own_rows], known)
    for r in own_rows:
        assert r["label"] in ("no-alert", "designed-fail-closed", "known-false-positive", "detection"), r["id"]
        assert (r["head"] == "none") == (r["label"] == "no-alert"), r["id"]
        assert r["head"] == "none" or head_ok(r["head"]), r["id"]
        assert int(r["n"]) >= 12000, r["id"]
        assert re.fullmatch(r"[0-9a-f]{64}", r["seeds_sha256"]) and re.fullmatch(r"[0-9a-f]{64}", r["runs_sha256"])


def test_the_files_are_the_pinned_ones():
    for path, digest in SHA256.items():
        assert hashlib.sha256(content(path)).hexdigest() == digest, os.path.basename(path)


def test_the_ids_have_the_briefs_form_and_sources_slugs():
    check_ids([r["id"] for r in rows(LABELS)], slugs())


def test_every_labelled_case_is_pinned_as_a_case_and_a_capture():
    hash_lines = [ln for ln in content(HASHES).decode("utf-8").split("\n") if ln]
    check_pinned([r["id"] for r in rows(LABELS)], hash_lines)


def test_every_expected_head_reads_under_ch51():
    check_heads(rows(LABELS))


def test_the_own_run_cells_are_whole():
    check_ownrun(rows(OWNRUN), slugs())


def test_the_conditions_are_whole_and_name_only_sources_slugs():
    rs = rows(CONDITIONS)
    assert list(rs[0]) == ["id", "subject", "op", "value", "rule"]
    ids = [r["id"] for r in rs]
    assert len(ids) == len(set(ids))
    known = slugs()
    for r in rs:
        assert None not in r and all(v is not None for v in r.values()) and r["rule"], r["id"]
        for slug in re.findall(r"slug ([a-z][a-z0-9-]*)", r["rule"]):
            assert slug in known, (r["id"], slug)
        if r["id"].startswith("lat-") and r["id"] != "lat-rig":
            assert r["op"] == "<=" and r["value"], r["id"]


# --- each check against its named control --------------------------------------

CONTROLS = {
    "id without two digits": lambda: check_ids(["hr24-sole-1"], {"sole": False}),
    "id of an unknown slug": lambda: check_ids(["hr24-nope-01"], {"sole": False}),
    "ids with a gap": lambda: check_ids(["hr24-sole-01", "hr24-sole-03"], {"sole": False}),
    "an own-run id of a case slug": lambda: check_ids(["hr24-ownrun-sole-01"], {"sole": False}),
    "a case id of an own-run slug": lambda: check_ids(["hr24-tel-01"], {"tel": True}),
    "a case pinned without its capture": lambda: check_pinned(["hr24-sole-01"], ["x  hr24-sole-01.json"]),
    "a head out of CH-51's order": lambda: check_heads([{"id": "x", "candidate": "first:comparison M6b M3"}]),
    "a head with a cause not in the set": lambda: check_heads([{"id": "x", "candidate": "first:unjudged M1:incomplete"}]),
    "no alert outside a boundary case": lambda: check_heads([{"id": "x", "kind": "spoofed", "candidate": "none"}]),
    "reason before unjudged": lambda: check_heads(
        [{"id": "x", "candidate": "first:reason prp-table-full unjudged M3:incomplete"}]),
    "an own run of n below 12,000": lambda: check_ownrun(
        [{"id": "hr24-ownrun-tel-01", "label": "no-alert", "head": "none", "n": "11999",
          "seeds_sha256": "0" * 64, "runs_sha256": "0" * 64}], {"tel": True}),
    "an own run labelled no alert with a head": lambda: check_ownrun(
        [{"id": "hr24-ownrun-tel-01", "label": "no-alert", "head": "comparison M6b", "n": "12000",
          "seeds_sha256": "0" * 64, "runs_sha256": "0" * 64}], {"tel": True}),
    "a rule that is not a rule": lambda: check_heads([{"id": "x", "kind": "spoofed", "candidate": "first:new-rule"}]),
}


@pytest.mark.parametrize("control", sorted(CONTROLS))
def test_each_check_fails_its_named_control(control):
    with pytest.raises(AssertionError):
        CONTROLS[control]()
