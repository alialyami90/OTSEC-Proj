"""The rules of the ring-index rig legs on any machine (D6, brief
P4-4-RIG-IDX, PR 2): the engine-pause, PRP, holder-word and account checks
of rig_chain.py, the ring checks of rig_ring.py and the ARP probe of
rig_netns.py, each shown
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


def iface(packets=0, **words):
    """A slot's last interface record from pipe 3, its holder words 0 and
    FlagHolder set, with `words` over them."""
    return {**dict.fromkeys(rig_chain.IFACE_WORDS, 0), "packets": packets, "holder": True, **words}


def pause_case():
    """An honest run: 10 frames sent, frames 4 to 6 dropped at the full
    pipe, one clock frame written."""
    sent = [numbered(i) for i in range(10)]
    engine = sent[:4] + [CLOCK] + sent[7:]
    stage = dict(ZERO_STAGE, packets=10, drops_decoder=3, clock_frames=1)
    ifaces = {1: iface(10), 2: iface()}
    return sent, engine, stage, ifaces


def test_pause_check_passes_an_honest_run():
    sent, engine, stage, ifaces = pause_case()
    assert rig_chain.pause_problems(sent, engine, stage, ifaces, 8, 8) == []


@pytest.mark.parametrize("defect, want", [
    ("no-pause", "drops_decoder 0"),
    ("silent-loss", "a frame lost without a count"),
    ("twice", "twice or out of the order"),
    ("holder", "slot 2: drops_holder 5"),
    ("outgoing", "slot 1: frames_outgoing 2"),
    ("no-flag", "slot 2: no holder counts on pipe 3 (FlagHolder clear)"),
    ("no-record", "slot 2: no holder counts on pipe 3 (FlagHolder clear)"),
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
        ifaces = {1: iface(10), 2: iface(drops_holder=5)}
    elif defect == "outgoing":  # D3's N4 on #926
        ifaces = {1: iface(10, frames_outgoing=2), 2: iface()}
    elif defect == "no-flag":  # D4's N2 on #926: the words are 0, and without the flag 0 is unknown
        ifaces = {1: iface(10), 2: iface(holder=False)}
    elif defect == "no-record":
        ifaces = {1: iface(10)}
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
    ifaces = {1: iface(8), 2: iface(6)}
    return pairs, engine, stage, ifaces


def test_prp_check_passes_an_honest_run():
    assert rig_chain.prp_problems(*prp_case()) == []


@pytest.mark.parametrize("slot2, want", [
    (iface(6, frames_outgoing=1), "slot 2: frames_outgoing 1: the monitoring interface sent frames"),
    (iface(6, holder=False), "slot 2: no holder counts on pipe 3 (FlagHolder clear): frames_outgoing unknown"),
])
def test_prp_check_reads_frames_outgoing_under_the_holder_flag(slot2, want):
    """D3's N4 and D4's N2 on #926: a frame mon1 sent is reported, and so
    is a slot whose words are 0 without FlagHolder, where 0 means unknown."""
    pairs, engine, stage, ifaces = prp_case()
    assert rig_chain.prp_problems(pairs, engine, stage, {**ifaces, 2: slot2}) == [want]


def test_prp_labels_hold_five_discards_and_two_controls():
    pairs = prp_pairs.pairs()
    assert [c["verdict"] for _, _, c in pairs].count("second-discarded") == 5
    assert [lan for _, cs, _ in pairs for lan, _ in cs].count(prp.LAN_B) == 6


def test_prp_check_control_lan_b_on_the_first_interface():
    """The interface control's outcome: LAN B's copies come in on slot 1,
    where each is a wrong-LAN frame and still discarded."""
    pairs, engine, stage, _ = prp_case()
    got = rig_chain.prp_problems(pairs, engine, dict(stage, prp_wrong_lan=6), {1: iface(14), 2: iface(0)})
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
    # D4's N1 on #926: the label's frames 3 and 4 are byte-identical. Cited
    # correctly, it passes; swapped, the order check reports it; and a
    # number the label gives neither copy is reported against both.
    twin = numbered(3)
    row2 = {"frames": "3,4,7", "frame_sha256": ",".join(sha(f) for f in (twin, twin, fs[7]))}
    right = [(1, 3, sha(twin)), (1, 4, sha(twin)), (1, 7, sha(fs[7]))]
    assert rig_ring.exact_problems(right, row2, 3) == []
    assert rig_ring.exact_problems([right[1], right[0], right[2]], row2, 3) == [
        "the citation lists [4, 3, 7]; the label's first 3 frames are [3, 4, 7]"]
    assert "frame 7 is cited, and the label has that frame as 3 or 4" in rig_ring.exact_problems(
        right[:2] + [(1, 7, sha(twin))], row2, 3)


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


NS, OTHER_NS = (4, 4026532001), (4, 4026531840)
HELD = f"{rig_chain.HOLDER_CAPS:016x}"


def proc(uid=rig_chain.STAGE_UID, netns=NS, **sets):
    """A reading() of a process in NS under uid alone, holding no
    capability, with `sets` over it."""
    ids = "\t".join([str(uid)] * 4)
    return {"netns": netns, "Uid": ids, "Gid": ids, "Groups": "", **dict.fromkeys(rig_chain.CAP_SETS, "0" * 16),
            **sets}


def test_account_check_passes_each_process_as_its_unit_runs_it():
    """D3's N1 and N2 on #926: the stage and the engine in the stage's
    namespace as STAGE_UID with nothing; a holder as HOLDER_UID with GRANT's
    two capabilities at most."""
    assert rig_chain.HOLDER_CAPS == 0x2100  # CAP_SETPCAP (8) and CAP_NET_RAW (13)
    assert rig_chain.account_problems("engine", proc(), NS, rig_chain.STAGE_UID, 0) == []
    holder = proc(rig_chain.HOLDER_UID, CapInh=HELD, CapPrm=HELD, CapEff=HELD, CapBnd=HELD, CapAmb=HELD)
    assert rig_chain.account_problems("holder1", holder, NS, rig_chain.HOLDER_UID, rig_chain.HOLDER_CAPS) == []


@pytest.mark.parametrize("got, want", [
    (proc(netns=OTHER_NS), "engine: in network namespace 4026531840, not 4026532001"),
    (proc(uid=0), "engine: uid ['0', '0', '0', '0'], gid ['0', '0', '0', '0'], groups ''; want 64992 alone"),
    (dict(proc(), Groups="64991"), "engine: uid ['64992', '64992', '64992', '64992'], gid "
                                   "['64992', '64992', '64992', '64992'], groups '64991'; want 64992 alone"),
    (proc(CapEff=f"{1 << 24:016x}"), "engine: CapEff is 0000000001000000, outside its grant 0x0"),
    (proc(CapBnd=HELD), "engine: CapBnd is 0000000000002100, outside its grant 0x0"),
])
def test_account_check_reports_each_defect_and_only_it(got, want):
    """The engine in the runner's namespace (N1's defect), as root, with a
    group, holding CAP_SYS_RESOURCE, or with the holder's grant left in its
    bounding set (N2's)."""
    assert rig_chain.account_problems("engine", got, NS, rig_chain.STAGE_UID, 0) == [want]


def test_account_check_holds_a_holder_to_its_grant():
    got = proc(rig_chain.HOLDER_UID, CapPrm=f"{rig_chain.HOLDER_CAPS | 1 << 12:016x}")
    assert rig_chain.account_problems("holder2", got, NS, rig_chain.HOLDER_UID, rig_chain.HOLDER_CAPS) == [
        "holder2: CapPrm is 0000000000003100, outside its grant 0x2100"]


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
