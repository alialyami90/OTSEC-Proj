"""Self-tests of the rig for the real link, items 1 and 4 (D6, P4-4-SB-R1;
v2 section 1 R1 on #841): the second monitoring interface, LAN A and LAN
B, and the fault-injecting disk. Each fails when its rig is broken, and
each has a control that runs the same check on a rig broken on purpose
and must see it fail: a bridge that joins the two LANs, a misconfigured
second port, frames above the default MTU, a power cut that drops
nothing, a refusal that refuses nothing, a delay of nothing, a writer
whose files are off the disk, and a disk healed after a refusal but not
restarted.

They need Linux and root, so they run in a6-sensor-rig.yml's `rig` job,
where OTSEC_RIG_REQUIRED=1 turns a test that can't run into a failure.
Elsewhere they skip. A measurement the runner's kernel cannot make (no
device-mapper, no flakey or delay target, no bridge) is a counted skip that
says UNKNOWN, in required mode too: never a pass. Every interface is a
virtual one in a namespace made for the test, and the disk is a loop file.
No sensor exists: standin_sensor.py stands in for one on each port.
Evidence class when they pass in CI: CI-Linux, simulated.
"""

import errno
import hashlib
import os
import subprocess
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "gt_pcap"))

import dnp3_cases  # noqa: E402
import pcapfile  # noqa: E402
import prp  # noqa: E402
import prp_pairs  # noqa: E402
import rig_disk  # noqa: E402
import rig_netns  # noqa: E402
import rig_replay  # noqa: E402
from rig_netns import MON, MON_B, TAP, TAP_B  # noqa: E402

REQUIRED = os.environ.get("OTSEC_RIG_REQUIRED") == "1"


@pytest.fixture(autouse=True)
def need_rig():
    why = rig_netns.why_not()
    if why and REQUIRED:
        pytest.fail(f"OTSEC_RIG_REQUIRED=1, and {why}")
    if why:
        pytest.skip(why)


def unknown_on_this_runner(why):
    """A measurement this runner cannot make: a counted skip with its
    reason, in required mode too. It is never a pass."""
    pytest.skip(f"UNKNOWN on this runner, not measured: {why}")


# Item 1: LAN A and LAN B.

def prp_by_lan():
    """GT-PCAP's PRP pairs, each copy sent on the LAN its RCT names, and
    then P-2's case: LAN B's copy of the reference pair sent on the LAN A
    interface (GT-PCAP plan section 2C), which a classic pcap cannot place
    and the rig can."""
    sent = [(TAP if lan == prp.LAN_A else TAP_B, data) for _, copies, _ in prp_pairs.pairs() for lan, data in copies]
    wrong = next(copies for name, copies, _ in prp_pairs.pairs() if name == "identical")[1]
    assert wrong[0] == prp.LAN_B
    return sent + [(TAP, wrong[1])]


def test_two_lans_each_frame_reaches_its_own_monitoring_interface_and_no_other():
    sent = prp_by_lan()
    with rig_netns.Rig(lans=2) as rig:
        rig.up()
        time.sleep(0.3)
        seen = rig_netns.send_by_lan(rig, sent)
    problems = rig_netns.lan_problems(sent, seen)
    print(f"MEASURED two LANs: {sum(1 for t, _ in sent if t == TAP)} frames sent on {TAP}, "
          f"{sum(1 for t, _ in sent if t == TAP_B)} on {TAP_B}; {MON} received {len(seen[MON])}, {MON_B} "
          f"{len(seen[MON_B])}, {TAP} {len(seen[TAP])}, {TAP_B} {len(seen[TAP_B])}; problems: {problems}")
    assert problems == []
    assert sent[-1][1] in seen[MON], "LAN B's copy sent on the LAN A interface did not arrive there unchanged"


def test_two_lans_control_a_bridge_joining_the_lans_is_caught():
    """The rig broken on purpose: both monitoring interfaces made ports of
    one bridge, so a frame of one LAN leaves on the other. The same check
    must fail."""
    sent = prp_by_lan()
    try:
        with rig_netns.Rig(lans=2) as rig:
            rig.up()
            rig.bridge_lans()
            time.sleep(0.5)
            seen = rig_netns.send_by_lan(rig, sent)
    except rig_netns.Unavailable as e:
        unknown_on_this_runner(e)
    problems = rig_netns.lan_problems(sent, seen)
    print(f"CONTROL two LANs joined by a bridge: the check reports {problems}")
    assert problems, "a bridge between the LANs went unseen: the check cannot tell the LANs apart"
    assert any(p.startswith(TAP_B) for p in problems), problems


JUMBO = 9000


def jumbo_sent():
    """The two largest frames a pair at MTU 9000 carries, 9014 and 9018
    octets, on each LAN."""
    return [(TAP, d) for d in rig_netns.largest_frames(JUMBO)] + [(TAP_B, d) for d in rig_netns.largest_frames(JUMBO, b"B")]


def test_mtu_a_jumbo_mtu_carries_its_largest_frames_whole_on_both_lans():
    """D4's N1 on #846: the rig at MTU 9000 delivers frames far above 1518
    octets, tagged and untagged, byte for byte, each on its own LAN. The
    job's log also gets each monitoring interface's receive offloads."""
    sent = jumbo_sent()
    with rig_netns.Rig(lans=2, mtu=JUMBO) as rig:
        rig.up()
        time.sleep(0.3)
        seen = rig_netns.send_by_lan(rig, sent)
        offloads = rig.offloads()
    problems = rig_netns.lan_problems(sent, seen)
    print(f"MEASURED MTU {JUMBO}: frames of {[len(d) for _, d in sent]} octets sent; {MON} received "
          f"{[len(d) for d in seen[MON]]}, {MON_B} {[len(d) for d in seen[MON_B]]}; sends refused {seen['refused']}; "
          f"problems: {problems}")
    print(f"MEASURED receive offloads (ethtool -k): {offloads}")
    assert problems == [] and seen["refused"] == []


def test_mtu_control_the_default_mtu_refuses_the_same_frames():
    """The control: the same frames on a rig at the default MTU, 1500. The
    tap refuses each send, and the same check must fail on both LANs."""
    sent = jumbo_sent()
    with rig_netns.Rig(lans=2) as rig:
        rig.up()
        time.sleep(0.3)
        seen = rig_netns.send_by_lan(rig, sent)
    problems = rig_netns.lan_problems(sent, seen)
    print(f"CONTROL MTU 1500: the same frames: sends refused {seen['refused']}; the check reports {problems}")
    assert {p.split()[0] for p in problems} == {MON, MON_B}, problems
    assert len(seen["refused"]) == len(sent), seen["refused"]


RUNNING = []


@pytest.fixture(autouse=True)
def no_standin_outlives_its_test():
    yield
    while RUNNING:
        p = RUNNING.pop()
        if p.poll() is None:
            p.kill()
            p.wait()


def start_standin(rig, mon):
    p = subprocess.Popen([sys.executable, os.path.join(HERE, "standin_sensor.py"), rig.sensor_ns, mon, "drop"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    RUNNING.append(p)
    assert p.stdout.readline().strip() == "ready"
    return p


def stop_standin(p):
    out, _ = p.communicate(timeout=20)
    return int(dict(ln.split() for ln in out.splitlines())["frames"])


def gt_frames():
    return [f for _, frames, _ in dnp3_cases.cases() for f in frames]


def lan_b_frames():
    return [pcapfile.Frame(i * 1_000_000, data) for i, (tap, data) in enumerate(prp_by_lan()) if tap == TAP_B]


def test_c11_on_two_ports_quiet_interfaces_send_nothing():
    """C-11 on two ports (O-12 is open): the DNP3 cases on LAN A and the PRP
    copies on LAN B, a stand-in listening on each port, and each port's own
    end marker seen on its own LAN."""
    frames, frames_b, seen = gt_frames(), lan_b_frames(), {}
    with rig_netns.Rig(lans=2) as rig:
        got = rig_netns.c11(
            rig, frames, frames_b=frames_b,
            start_sensor=lambda: [start_standin(rig, MON), start_standin(rig, MON_B)],
            stop_sensor=lambda ps: seen.update(zip((MON, MON_B), map(stop_standin, ps))),
            replay=lambda sock, fr: rig_replay.replay(sock, fr, max_gap_ns=2_000_000))
    print(f"MEASURED C-11 on two ports: {len(frames)} frames replayed on LAN A and {len(frames_b)} on LAN B; "
          f"{seen.get(MON)} seen on {MON} and {seen.get(MON_B)} on {MON_B}; {len(got['from_mon0'])} sent from {MON}, "
          f"{len(got['from_mon1'])} from {MON_B}; end markers seen: {got['end_marker_seen']}")
    assert got["from_mon0"] == [] and got["from_mon1"] == [], got["kinds"]
    assert seen == {MON: len(frames), MON_B: len(frames_b)}
    assert len(got["replayed"]) == len(frames) + len(frames_b)
    assert got["end_marker_seen"], "a port's own marker was not seen once on its own LAN"


def test_c11_on_two_ports_control_a_misconfigured_second_port_is_seen_and_named():
    """The rig broken on purpose: mon1 given an address, IPv6 and ARP, and
    made to look for a neighbour and send a DHCP client's first message,
    while mon0 stays quiet. The frames must be seen, and put on mon1."""
    def chatter(rig):
        rig_netns.reach_neighbour(rig.sensor_ns, "203.0.113.1")
        rig_netns.dhcp_discover(rig.sensor_ns, MON_B)

    with rig_netns.Rig(lans=2, misconfigured=(MON_B,)) as rig:
        got = rig_netns.c11(rig, gt_frames()[:20], frames_b=lan_b_frames()[:4], start_sensor=lambda: chatter(rig),
                            settle_s=2.0)
    kinds = sorted({rig_netns.classify(d) for d in got["from_mon1"]})
    print(f"CONTROL C-11 on two ports, mon1 misconfigured: {len(got['from_mon1'])} frames from {MON_B}: {kinds}; "
          f"{len(got['from_mon0'])} from {MON}")
    assert got["from_mon1"], "the misconfigured second port sent nothing the rig could see"
    assert "arp" in kinds and "dhcp" in kinds and any(k.startswith("ipv6") for k in kinds), kinds
    assert got["from_mon0"] == [], "the quiet port was blamed for the other port's frames"


# Item 4: the fault-injecting disk.

@pytest.fixture
def disk_ready():
    why = rig_disk.why_not()
    if why:
        unknown_on_this_runner(why)


def power_cut_run(disk, cut):
    """Write and sync one file, write a second without a sync, cut, then
    write and sync a third and append to the first, and restart. Returns
    power_cut_problems()'s arguments."""
    synced, unsynced, after = {"synced": os.urandom(65536)}, {"unsynced": os.urandom(8192)}, {"after": os.urandom(16384)}
    path = lambda n: os.path.join(disk.mnt, n)  # noqa: E731
    rig_disk.write(path("synced"), synced["synced"])
    rig_disk.write(path("unsynced"), unsynced["unsynced"], sync=False)
    cut()
    rig_disk.write(path("after"), after["after"])
    fd = os.open(path("synced"), os.O_WRONLY | os.O_APPEND)
    try:
        os.write(fd, b"appended after the cut")
        os.fsync(fd)
    finally:
        os.close(fd)
    disk.restart()
    kept = {n: rig_disk.read(path(n)) for n in (*synced, *unsynced, *after)}
    return kept, synced, after, unsynced


def test_disk_a_power_cut_keeps_what_was_synced_and_nothing_after_it(disk_ready):
    try:
        with rig_disk.FaultDisk() as disk:
            got = power_cut_run(disk, disk.cut_power)
    except rig_netns.Unavailable as e:
        unknown_on_this_runner(e)
    problems = rig_disk.power_cut_problems(*got)
    kept = {n: None if d is None else len(d) for n, d in got[0].items()}
    print(f"MEASURED power cut: sizes after the restart {kept}; problems: {problems}")
    assert problems == []


def test_disk_control_a_power_cut_that_drops_nothing_is_caught(disk_ready):
    """The rig broken on purpose: the cut is a no-op, so the disk keeps
    every write. The same check must fail."""
    with rig_disk.FaultDisk() as disk:
        got = rig_disk.power_cut_problems(*power_cut_run(disk, lambda: None))
    print(f"CONTROL power cut that drops nothing: the check reports {got}")
    assert any("after the cut, and kept" in p for p in got), got


def attempt_write(path, data):
    try:
        rig_disk.write(path, data)
        return "accepted"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))


def refusal_run(disk, refuse):
    data = os.urandom(32768)
    rig_disk.write(os.path.join(disk.mnt, "before"), data)
    disk.restart()  # nothing of the file left in the page cache: the read below reaches the disk
    refuse()
    told = attempt_write(os.path.join(disk.mnt, "during"), os.urandom(4096))
    return told, rig_disk.read(os.path.join(disk.mnt, "before")) == data


def refusal_problems(told, read_ok):
    out = [] if told in ("EIO", "EROFS") else [f"a write was {told}, not refused"]
    return out + ([] if read_ok else ["a read failed while only writes were refused"])


def test_disk_refused_writes_fail_and_reads_still_work(disk_ready):
    try:
        with rig_disk.FaultDisk() as disk:
            got = refusal_run(disk, disk.refuse_writes)
    except rig_netns.Unavailable as e:
        unknown_on_this_runner(e)
    print(f"MEASURED refused writes: a write and its sync were told {got[0]}; a read of an earlier file "
          f"{'returned its bytes' if got[1] else 'failed'}")
    assert refusal_problems(*got) == []


def test_disk_control_a_refusal_that_refuses_nothing_is_caught(disk_ready):
    with rig_disk.FaultDisk() as disk:
        got = refusal_problems(*refusal_run(disk, lambda: None))
    print(f"CONTROL a refusal that refuses nothing: the check reports {got}")
    assert any("not refused" in p for p in got), got


SLOW_MS = 400


def timed_sync(disk):
    t = time.monotonic()
    rig_disk.write(os.path.join(disk.mnt, f"timed-{time.monotonic_ns()}"), os.urandom(4096))
    return time.monotonic() - t


def slow_problems(seconds, ms=SLOW_MS):
    return [] if seconds * 1000 >= ms else [f"a write and its sync took {seconds * 1000:.0f} ms, under {ms} ms"]


def test_disk_slow_writes_take_at_least_their_delay(disk_ready):
    try:
        with rig_disk.FaultDisk() as disk:
            disk.slow_writes(SLOW_MS)
            took = timed_sync(disk)
    except rig_netns.Unavailable as e:
        unknown_on_this_runner(e)
    print(f"MEASURED slow writes at {SLOW_MS} ms: a 4 KiB write and its sync took {took * 1000:.0f} ms")
    assert slow_problems(took) == []


def test_disk_control_a_delay_of_nothing_is_caught(disk_ready):
    try:
        with rig_disk.FaultDisk() as disk:
            disk.slow_writes(0)
            got = slow_problems(timed_sync(disk))
    except rig_netns.Unavailable as e:
        unknown_on_this_runner(e)
    print(f"CONTROL a delay of nothing: the check reports {got}")
    assert got, "a disk with no delay passed as slow"


class Writer:
    """rig_disk.py's `hold` writer: a process of its own, with one file held
    open in its directory. sync() writes new bytes over it and syncs, and
    returns what that was told, the milliseconds it took and the bytes'
    SHA-256."""

    def __init__(self, directory):
        self.p = subprocess.Popen([sys.executable, os.path.join(HERE, "rig_disk.py"), "hold", directory],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        RUNNING.append(self.p)
        self.pid, self.path = self.p.pid, os.path.join(directory, "held")
        assert self.p.stdout.readline().strip() == "ready"

    def sync(self):
        self.p.stdin.write("write\n")
        self.p.stdin.flush()
        told, ms, digest = self.p.stdout.readline().split()
        return told, int(ms), digest

    def close(self):
        self.p.stdin.close()
        self.p.wait(30)


FAULTS = {"power cut": lambda d: d.cut_power(), "refused writes": lambda d: d.refuse_writes(),
          "slow writes": lambda d: d.slow_writes(SLOW_MS)}


def fault_met(fault, told, ms, digest, kept):
    """Whether a fault met a writer: what its write and sync after the fault
    were told and took, and, for a power cut, whether the bytes it wrote
    then are what its file holds after the restart."""
    if fault == "power cut":
        return told == "accepted" and kept != digest
    if fault == "refused writes":
        return told in ("EIO", "EROFS")
    return told == "accepted" and ms >= SLOW_MS


@pytest.mark.parametrize("fault", sorted(FAULTS))
def test_disk_each_fault_meets_the_files_of_a_writer_on_the_disk_and_no_other(disk_ready, tmp_path, fault):
    """D5's N2 on #846: open_files(), the witness that a fault met the files
    the program under test writes. A writer holding its file on the disk
    is named as on it, with nothing off it, and its write after the fault
    shows the fault. The control: the same writer with its directory off
    the disk, at the same moment: the witness names its file as off the
    disk, and its write shows no fault."""
    try:
        with rig_disk.FaultDisk() as disk:
            writers = {"on": Writer(disk.mnt), "off": Writer(str(tmp_path))}
            try:
                for w in writers.values():
                    w.sync()
                FAULTS[fault](disk)
                files = {k: rig_disk.open_files(w.pid, disk.mnt) for k, w in writers.items()}
                after = {k: w.sync() for k, w in writers.items()}
            finally:
                for w in writers.values():
                    w.close()
            if fault == "power cut":
                disk.restart()
            kept = {k: hashlib.sha256(rig_disk.read(w.path) or b"").hexdigest() for k, w in writers.items()}
    except rig_netns.Unavailable as e:
        unknown_on_this_runner(e)
    met = {k: fault_met(fault, *after[k], kept[k]) for k in writers}
    print(f"MEASURED {fault}: the writer on the disk holds {files['on']}, and its write after the fault was told "
          f"{after['on'][0]} in {after['on'][1]} ms; fault met: {met['on']}")
    print(f"CONTROL {fault}, the writer off the disk: the witness names {files['off']} (on, off), and its write was "
          f"told {after['off'][0]} in {after['off'][1]} ms; fault met: {met['off']}")
    assert files["on"][0] and files["on"][1] == [], files["on"]
    assert files["off"][1] and files["off"][0] == [], "the witness did not name a file off the disk"
    assert met == {"on": True, "off": False}, met


def test_disk_after_a_refusal_heal_alone_leaves_ext4_read_only_and_restart_gives_it_back(disk_ready):
    """D5's N3 on #846: a refusal that meets a journal commit (here a sync of
    the file system while writes are refused) aborts ext4's journal. heal()
    gives back the device, and a write is still told EROFS: the check that
    a write is accepted fails on a healed disk. restart() gives back a
    writable file system, with what was synced before the refusal."""
    told, before = {}, os.urandom(32768)
    try:
        with rig_disk.FaultDisk() as disk:
            rig_disk.write(os.path.join(disk.mnt, "before"), before)
            disk.refuse_writes()
            told["refused"] = attempt_write(os.path.join(disk.mnt, "during"), os.urandom(4096))
            subprocess.run(["sync", "-f", disk.mnt], capture_output=True)
            disk.heal()
            told["healed"] = attempt_write(os.path.join(disk.mnt, "healed"), os.urandom(4096))
            disk.restart()
            told["restarted"] = attempt_write(os.path.join(disk.mnt, "restarted"), os.urandom(4096))
            kept = rig_disk.read(os.path.join(disk.mnt, "before")) == before
    except rig_netns.Unavailable as e:
        unknown_on_this_runner(e)
    print(f"MEASURED after a refusal and a sync under it: a write was told {told['refused']} while refused, "
          f"{told['healed']} after heal(), and {told['restarted']} after restart(); the file synced before "
          f"the refusal read back whole: {kept}")
    assert told["refused"] in ("EIO", "EROFS") and told["healed"] == "EROFS", told
    assert told["restarted"] == "accepted" and kept, told
