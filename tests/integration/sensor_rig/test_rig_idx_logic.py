"""The rules of the ring-index rig legs on any machine (D6, brief
P4-4-RIG-IDX, PR 2): the engine-pause and PRP checks of rig_chain.py, the
ring checks of rig_ring.py and the ARP probe of rig_netns.py, each shown
passing what it must pass and reporting each defect it is there to catch.
No socket, no namespace and no root. The legs themselves run in
test_rig_idx.py, as root, in a6-sensor-rig.yml's rig job.

The exact and rotation legs are marked here as waiting on the ring index
(S3b part (3)) and C13 0.8. They move to test_rig_idx.py when both land.
"""

import hashlib
import os
import struct
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "gt_pcap"))

import pcapfile  # noqa: E402
import prp  # noqa: E402
import prp_pairs  # noqa: E402
import rig_chain  # noqa: E402
import rig_netns  # noqa: E402
import rig_ring  # noqa: E402

ZERO_STAGE = dict.fromkeys(rig_chain.STAGE_WORDS, 0)


def numbered(i):
    return (bytes.fromhex("020000000c12020000000c11") + struct.pack("!HI", 0x88B5, i)).ljust(1000, b"\x5a")


CLOCK = (bytes.fromhex("ffffffffffff020000000c13") + struct.pack("!H", 0x88B5)).ljust(60, b"\0")


def pause_case():
    """An honest run: 10 frames sent, frames 4 to 6 dropped at the full
    pipe, one clock frame written."""
    sent = [numbered(i) for i in range(10)]
    engine = sent[:4] + [CLOCK] + sent[7:]
    stage = dict(ZERO_STAGE, packets=10, drops_decoder=3, clock_frames=1)
    ifaces = {1: {"drops_holder": 0}, 2: {"drops_holder": 0}}
    return sent, engine, stage, ifaces


def test_pause_check_passes_an_honest_run():
    sent, engine, stage, ifaces = pause_case()
    assert rig_chain.pause_problems(sent, engine, stage, ifaces, 8, 8) == []


@pytest.mark.parametrize("defect, want", [
    ("no-pause", "drops_decoder 0"),
    ("silent-loss", "a frame lost without a count"),
    ("twice", "twice or out of the order"),
    ("holder", "slot 2: drops_holder 5"),
    ("stalled", "the stage stalled"),
    ("not-sent", "not sent"),
])
def test_pause_check_reports_each_defect_and_only_it(defect, want):
    sent, engine, stage, ifaces = pause_case()
    paused = 8
    if defect == "no-pause":  # the control run: the engine never paused, so nothing dropped
        engine, stage = sent[:], dict(stage, drops_decoder=0, clock_frames=0)
    elif defect == "silent-loss":  # the planted loss of the leg's second control
        engine = engine[:-1]
    elif defect == "twice":
        engine = engine + [sent[0]]
        stage = dict(stage, drops_decoder=2)
    elif defect == "holder":
        ifaces = {1: {"drops_holder": 0}, 2: {"drops_holder": 5}}
    elif defect == "stalled":
        paused = 5
    elif defect == "not-sent":
        engine = engine + [numbered(99)]
    got = rig_chain.pause_problems(sent, engine, stage, ifaces, paused, 8)
    assert len(got) == 1 and want in got[0], got


def prp_case():
    """An honest run of GT-PCAP's seven pairs: what each label says."""
    pairs = prp_pairs.pairs()
    engine = []
    for _, ((_, a), (_, b)), claim in pairs:
        engine += [a] if claim["verdict"] == "second-discarded" else [a, b]
    stage = dict(ZERO_STAGE, prp_discards=5, prp_tag_differs=4, prp_mismatched=1, lans_seen=3)
    ifaces = {1: {"packets": 8}, 2: {"packets": 6}}
    return pairs, engine, stage, ifaces


def test_prp_check_passes_an_honest_run():
    assert rig_chain.prp_problems(*prp_case()) == []


def test_prp_labels_hold_five_discards_and_two_controls():
    pairs = prp_pairs.pairs()
    assert [c["verdict"] for _, _, c in pairs].count("second-discarded") == 5
    assert [lan for _, cs, _ in pairs for lan, _ in cs].count(prp.LAN_B) == 6


def test_prp_check_control_lan_b_on_the_first_interface():
    """The interface control's outcome: LAN B's copies come in on slot 1,
    where each is a wrong-LAN frame and still discarded."""
    pairs, engine, stage, _ = prp_case()
    got = rig_chain.prp_problems(pairs, engine, dict(stage, prp_wrong_lan=6), {1: {"packets": 14}, 2: {"packets": 0}})
    assert len(got) == 3, got
    assert got[0].startswith("prp_wrong_lan 6")
    assert got[1].startswith("slot 1 (mon0, LAN a) read 14 frames")
    assert got[2].startswith("slot 2 (mon1, LAN b) read 0 frames")


def test_prp_check_control_outside_the_window():
    """The window control's outcome: every second copy reaches the engine."""
    pairs, _, stage, ifaces = prp_case()
    engine = [f for _, cs, _ in pairs for _, f in cs]
    got = rig_chain.prp_problems(pairs, engine, dict(stage, prp_discards=0, prp_tag_differs=0), ifaces)
    named = sorted(p.split(":")[0] for p in got if p.startswith("pair "))
    want = sorted(f"pair {n}" for n, _, c in pairs if c["verdict"] == "second-discarded")
    assert named == want, got


def test_prp_check_reports_lan_b_kept_for_lan_a():
    pairs, engine, stage, ifaces = prp_case()
    (_, a), (_, b) = pairs[0][1]
    engine = [b if f == a else f for f in engine]
    got = rig_chain.prp_problems(pairs, engine, stage, ifaces)
    assert got == [f"pair {pairs[0][0]}: the engine read LAN A's copy 0 times and the second copy 1 times; "
                   f"its label says second-discarded"], got


def ring_file(tmp_path, k, frames):
    path = tmp_path / f"ring-{k}.pcap"
    pcapfile.write(str(path), [pcapfile.Frame(1_765_000_000_000_000_000 + i * 1000, f) for i, f in enumerate(frames)])
    return str(path)


def sha(f):
    return hashlib.sha256(f).hexdigest()


def test_ring_check_binds_the_position_to_the_bytes(tmp_path):
    fs = [numbered(i) for i in range(5)]
    ring = {1: ring_file(tmp_path, 1, fs)}
    assert rig_ring.ring_problems([(1, 1, sha(fs[0])), (1, 3, sha(fs[2]))], ring) == []
    # r2's control: frame 3's hash cited as frame 4, one off in the same
    # flow. The hash is one the label lists, so a check of the hash alone
    # (gt_checker._cites outside file: captures) passes it; the ring does not.
    off = [(1, 4, sha(fs[2]))]
    assert sha(fs[2]) in {sha(f) for f in fs}
    assert rig_ring.ring_problems(off, ring) == [
        f"frame 4 of ring file 1 hashes to {sha(fs[3])[:12]}, and its citation gives {sha(fs[2])[:12]}"]
    assert rig_ring.ring_problems([(1, 6, sha(fs[0]))], ring) == [
        "frame 6 of ring file 1 is cited, and the file holds 5 frames"]
    assert rig_ring.ring_problems([(2, 1, sha(fs[0]))], ring) == [
        "ring file 2 is cited and the rig holds no such file"]


def test_order_check_across_a_rotation():
    assert rig_ring.order_problems([(1, 7, "x"), (1, 9, "y"), (2, 1, "z")]) == []
    assert rig_ring.order_problems([(1, 9, "y"), (1, 7, "x")]) != []
    assert rig_ring.order_problems([(1, 7, "x"), (1, 7, "x")]) != []
    assert rig_ring.order_problems([(2, 1, "z"), (1, 9, "y")]) != []


def test_exact_check():
    fs = {n: numbered(n) for n in (3, 4, 7)}
    row = {"frames": "3,4,7", "frame_sha256": ",".join(sha(fs[n]) for n in (3, 4, 7))}
    good = [(1, n, sha(fs[n])) for n in (3, 4, 7)]
    assert rig_ring.exact_problems(good, row, 3) == []
    assert rig_ring.exact_problems(good, row, 12) == []
    assert rig_ring.exact_problems(good[:2], row, 2) == []
    assert rig_ring.exact_problems([(2, 3, sha(fs[3]))] + good[1:], row, 3) == [
        "frame 3 is cited from ring file 2; the exact leg's ring has one file"]
    off = [(1, 5, sha(fs[4]))] + good[2:]
    got = rig_ring.exact_problems(good[:1] + off, row, 3)
    assert "frame 5 is cited, and the label has that frame as 4" in got, got
    assert rig_ring.exact_problems(good[1:], row, 3) == [
        "the citation lists [4, 7]; the label's first 3 frames are [3, 4, 7]"]


def test_exact_check_cites_at_most_eight():
    """A flow of 10 frames cites its first 8: a ninth is reported, and so
    is a seventh short."""
    fs = {n: numbered(n) for n in range(1, 11)}
    row = {"frames": ",".join(map(str, fs)), "frame_sha256": ",".join(sha(f) for f in fs.values())}
    cite = [(1, n, sha(fs[n])) for n in fs]
    assert rig_ring.exact_problems(cite[:8], row, 10) == []
    assert rig_ring.exact_problems(cite[:9], row, 10) != []
    assert rig_ring.exact_problems(cite[:7], row, 10) != []
    assert rig_ring.exact_problems(cite[:7], row, 7) == []


def test_arp_probe():
    f = rig_netns.arp_probe("198.51.100.99")
    assert len(f) == 60 and rig_netns.classify(f) == "arp"
    assert f[:6] == b"\xff" * 6 and f[28:32] == b"\0\0\0\0" and f[38:42] == bytes([198, 51, 100, 99])


# The legs that wait on the index (brief P4-4-RIG-IDX, deliverable 2;
# rows r2 and r5 of D6's #921 comment). Each is marked, not built: the
# ring, its index and the citation's form across ring files are not on
# main.

@pytest.mark.skip(reason="waits on the ring index (S3b part (3)) and C13 0.8: the exact leg")
def test_exact_leg():
    """The ring one file larger than the replay, a GT-PCAP case with no
    PRP pair, the ring on: every engine-line citation passes
    rig_ring.ring_problems, order_problems and exact_problems against its
    label row. Control: a citation planted one frame off in the same flow,
    which only ring_problems catches. Run with the ring off too, where
    every engine-line observation takes the "no citable frame" form."""


@pytest.mark.skip(reason="waits on the ring index (S3b part (3)) and C13 0.8: the rotation leg")
def test_rotation_leg():
    """A small ring file, rotated inside a known flow: a conn end whose
    first 8 frames straddle files k and k+1, and a DNP3 request and its
    response on either side of a rotation, each cited in C13 0.8's form
    across the two files, passing ring_problems and order_problems.
    Control: one capture_id over both files."""
