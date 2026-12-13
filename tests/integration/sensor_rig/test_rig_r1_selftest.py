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

The file also holds the socket holder's rig legs (D6, brief P4-4-SB-S2;
D3-sensor-link.md section 12): SL-T21, SL-T22 and the per-thread reading,
each with its controls, on the real holder that rig_holder.py builds. They
are here because the `rig` job runs this file. A path whose control does
not work on the runner is a counted unknown, never a pass. They run on the
hosted runner's kernel, on a veth pair: a sensor image's kernel and a real
NIC are H-rows.
"""

import errno
import hashlib
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "gt_pcap"))

import dnp3_cases  # noqa: E402
import pcapfile  # noqa: E402
import prp  # noqa: E402
import prp_pairs  # noqa: E402
import rig_caps  # noqa: E402
import rig_disk  # noqa: E402
import rig_holder  # noqa: E402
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


# Brief P4-4-SB-S2: SL-T21, SL-T22 and the per-thread reading, on the real
# socket holder (D3-sensor-link.md section 12; v2 section 1, S2). Every
# holder runs under the holder's account with its unit's grant, in the
# sensor's namespace, reading mon0, as rig_holder.Holder says.

@pytest.fixture(scope="module")
def holder_bins():
    why = rig_netns.why_not() or rig_holder.why_not()
    if why and REQUIRED:
        pytest.fail(f"OTSEC_RIG_REQUIRED=1, and {why}")
    if why:
        pytest.skip(why)
    out = tempfile.mkdtemp(prefix="otsec-holder-bin-")
    os.chmod(out, 0o755)
    try:
        yield rig_holder.build(out)
    finally:
        shutil.rmtree(out, ignore_errors=True)


def need_nft():
    if not rig_holder.NFT:
        if REQUIRED:
            pytest.fail("OTSEC_RIG_REQUIRED=1, and the runner has no nft")
        pytest.skip("no nft")


def arrived_between(cap, start_ns, end_ns=None):
    """The frames that came in at tap0 from mon0 in [start_ns, end_ns), on
    the capture's monotonic clock."""
    return [f[3] for f in cap.arrived() if f[0] >= start_ns and (end_ns is None or f[0] < end_ns)]


def test_the_holders_three_forms_are_built_with_the_go_that_go_mod_names(holder_bins):
    """The release form as docs/release.md section 1 builds it, the test
    form with its tag, and the no-TSYNC control without one."""
    want = rig_holder.toolchain()
    info = {form: rig_holder.version_m(path) for form, path in holder_bins.items()}
    for form, lines in info.items():
        print(f"BUILT {form}: " + " | ".join(ln for ln in lines if not ln.startswith(("mod", "dep"))))
    for form, lines in info.items():
        assert lines[0].endswith(": " + want), (form, lines[0])
        assert "build\t-trimpath=true" in lines and "build\tCGO_ENABLED=0" in lines, (form, lines)
        assert "build\tGOOS=linux" in lines and "build\tGOARCH=amd64" in lines, (form, lines)
    assert not [ln for ln in info["release"] + info["no-tsync"] if ln.startswith("build\t-tags")]
    assert "build\t-tags=otsec_sensortest" in info["test"]


# SL-T21: the egress rule against each send path. sendto is "an ordinary
# send"; splice and sendfile are "a move of data from another descriptor".
SL_T21_PATHS = ("sendto", "qdisc-bypass", "write", "sendmsg", "tx-ring", "splice", "sendfile")


def drop_stand_in(holder_bins, ns, path):
    """SL-T21's stand-in: the holder's test form with -test-confine drop,
    so under the holder's account, with no call filter, holding the packet
    socket it opened before it dropped every capability. It tries `path`
    once, then runs as the holder until it is stopped."""
    return rig_holder.run_once(holder_bins["test"], ns, "-test-confine", "drop", "-test-send", path)


@pytest.mark.parametrize("path", SL_T21_PATHS)
def test_sl_t21_the_egress_rule_stops_each_send_path_of_a_stand_in_with_no_filter(holder_bins, path):
    """The rule (rig_netns.Rig.nft_egress_drop: the nftables netdev egress
    chain that D1's ruling names) is loaded while mon0 is down; mon0 then
    comes up and the stand-in tries the path. No frame of any kind may
    reach tap0. The control: root removes the rule, and the same stand-in
    and path's own frame must then arrive, or the path is a counted
    unknown."""
    need_nft()
    with rig_netns.Rig() as rig:
        cap = rig_netns.Capture(rig.rig_ns, TAP).start()
        rig.nft_egress_drop()
        rig.up()
        time.sleep(0.3)
        behind = drop_stand_in(holder_bins, rig.sensor_ns, path)
        t_removed = time.monotonic_ns()
        rig_netns.sh(rig_holder.IP, "netns", "exec", rig.sensor_ns, rig_holder.NFT, *rig_holder.NFT_VERBS["remove"])
        removed = drop_stand_in(holder_bins, rig.sensor_ns, path)
        cap.stop()
    before, after, st = arrived_between(cap, 0, t_removed), arrived_between(cap, t_removed), behind.st or {}
    print(f"MEASURED SL-T21 {path} behind the rule: the stand-in (Uid {st.get('Uid')}, Seccomp {st.get('Seccomp')}, "
          f"NoNewPrivs {st.get('NoNewPrivs')}, CapPrm {st.get('CapPrm')}, CapEff {st.get('CapEff')}, CapBnd "
          f"{st.get('CapBnd')}) was told {behind.told(path)}; frames at tap0: "
          f"{[rig_netns.classify(d) for d in before]}")
    print(f"CONTROL SL-T21 {path}, the rule removed by root: told {removed.told(path)}; its own frame arrived: "
          f"{rig_holder.marker(path) in after}")
    assert behind.started and behind.rc == 0, f"the stand-in did not run as the holder: exit {behind.rc}: {behind.stderr}"
    assert st.get("Uid", "").split()[:1] == [str(rig_holder.HOLDER_UID)] and st.get("Seccomp") == "0", st
    assert rig_caps.problems(st) == [], "the stand-in did not drop every capability"
    assert before == [], "a frame reached tap0 behind the egress rule"
    if rig_holder.marker(path) not in after:
        unknown_on_this_runner(f"SL-T21 {path}: with the rule removed, the stand-in's own frame did not arrive "
                               f"(told {removed.told(path)}; exit {removed.rc}: {removed.stderr.strip()})")


def test_sl_t21_control_a_tc_egress_filter_in_the_rules_place_lets_the_bypass_sender_through(holder_bins):
    """The control for the rule: a tc clsact egress filter that drops
    everything stops the stand-in's ordinary send, so it is in force, and
    the stand-in's PACKET_QDISC_BYPASS send passes it. A tc rule does not
    count (SL-26)."""
    try:
        with rig_netns.Rig() as rig:
            cap = rig_netns.Capture(rig.rig_ns, TAP).start()
            rig.tc_egress_drop()
            rig.up()
            time.sleep(0.3)
            runs = {path: drop_stand_in(holder_bins, rig.sensor_ns, path) for path in ("sendto", "qdisc-bypass")}
            cap.stop()
    except rig_netns.Unavailable as e:
        unknown_on_this_runner(e)
    got = [f[3] for f in cap.arrived()]
    arrived = {path: rig_holder.marker(path) in got for path in runs}
    print("CONTROL SL-T21, a tc egress filter in the rule's place: " + "; ".join(
        f"{path} told {r.told(path)}, its frame arrived {arrived[path]}" for path, r in runs.items()))
    assert all(r.started and r.rc == 0 for r in runs.values()), {p: r.stderr for p, r in runs.items()}
    assert not arrived["sendto"], "the tc filter is not in force: an ordinary send passed it"
    assert arrived["qdisc-bypass"], "the bypass sender did not pass the tc filter"


def load_order(before_up):
    """mon0 with IPv6 on (and an address and ARP: the rig's misconfigured
    interface), and the rule loaded before or after it comes up. Returns
    the kinds of frame that reached tap0."""
    need_nft()
    with rig_netns.Rig(misconfigured=True) as rig:
        cap = rig_netns.Capture(rig.rig_ns, TAP).start()
        if before_up:
            rig.nft_egress_drop()
        rig.up()
        time.sleep(3.0)  # IPv6's MLD reports, address checks and router solicitation, and arp_notify's ARP
        if not before_up:
            rig.nft_egress_drop()
        cap.stop()
    return [rig_netns.classify(f[3]) for f in cap.arrived()]


def test_sl_t21_the_rule_loaded_before_mon0_comes_up_with_ipv6_on_lets_no_frame_out():
    kinds = load_order(before_up=True)
    print(f"MEASURED SL-T21 load order, the rule loaded before mon0 comes up: frames at tap0: {kinds}")
    assert kinds == []


def test_sl_t21_control_the_rule_loaded_after_mon0_comes_up_with_ipv6_on_lets_frames_out():
    kinds = load_order(before_up=False)
    print(f"CONTROL SL-T21 load order, the rule loaded after mon0 comes up: frames at tap0: {kinds}")
    assert any(k.startswith("ipv6") for k in kinds), kinds


# The two capture accounts are plain accounts with no capability, as every
# sensor account is outside its unit's grant. The holder's account is also
# tried with its unit's grant, as the holder holds it before Confine.
ACCOUNTS = {"the socket holder's account": rig_holder.HOLDER_UID,
            "the frame stage's account": rig_holder.STAGE_UID}


def rule_change(holder_bins, userns):
    """The rule loaded and mon0 up; each account tries to open an XDP
    socket and to change and to remove the rule, from its own process, or
    from a new user namespace it makes. Then the rule set is read, the
    stand-in's bypass send is tried, and root runs the same change and
    removal, each followed by the stand-in's send."""
    need_nft()
    with rig_netns.Rig() as rig:
        ns = rig.sensor_ns
        cap = rig_netns.Capture(rig.rig_ns, TAP).start()
        rig.nft_egress_drop()
        rig.up()
        time.sleep(0.3)
        rules = rig_holder.ruleset(ns)
        tried = {who: rig_holder.try_as(ns, uid, "xdp", "change", "remove", userns=userns)
                 for who, uid in ACCOUNTS.items()}
        if not userns:
            tried["the socket holder's account with its unit's grant"] = rig_holder.try_as(
                ns, rig_holder.HOLDER_UID, "change", "remove", grant=True)
        unchanged = rig_holder.ruleset(ns) == rules
        drop_stand_in(holder_bins, ns, "qdisc-bypass")
        t_change = time.monotonic_ns()
        root = rig_holder.try_as(ns, None, "xdp", "change")
        drop_stand_in(holder_bins, ns, "qdisc-bypass")
        t_remove = time.monotonic_ns()
        root.update(rig_holder.try_as(ns, None, "remove"))
        drop_stand_in(holder_bins, ns, "qdisc-bypass")
        cap.stop()
    m = rig_holder.marker("qdisc-bypass")
    sent = {"held": arrived_between(cap, 0, t_change), "changed": m in arrived_between(cap, t_change, t_remove),
            "removed": m in arrived_between(cap, t_remove)}
    where = "from a user namespace it made" if userns else "from its own process"
    for who, r in tried.items():
        print(f"MEASURED SL-T21 the rule, {who}, {where}: {r}")
    print(f"MEASURED SL-T21 the rule after them: rule set unchanged {unchanged}; frames at tap0, the stand-in's "
          f"bypass send among them: {[rig_netns.classify(d) for d in sent['held']]}")
    print(f"CONTROL SL-T21 root: {root}; the stand-in's bypass send arrived after root's change {sent['changed']}, "
          f"after its removal {sent['removed']}")
    for who, r in tried.items():
        assert r.get("change") != "succeeded" and r.get("remove") != "succeeded", f"{who} changed the rule: {r}"
        assert r.get("xdp") != "opened", f"{who} opened an XDP socket: {r}"
    assert unchanged, "the rule set changed"
    assert sent["held"] == [], "a frame reached tap0 behind the rule after the accounts' attempts"
    if not (root.get("change") == root.get("remove") == "succeeded" and sent["changed"] and sent["removed"]):
        unknown_on_this_runner(f"root's change and removal did not both succeed and let the frame out: {root}, {sent}")
    if root.get("xdp") != "opened":
        unknown_on_this_runner(f"root could not open an XDP socket on this kernel either: {root.get('xdp')}")
    return tried


def test_sl_t21_no_capture_account_can_change_or_remove_the_rule_or_open_an_xdp_socket(holder_bins):
    tried = rule_change(holder_bins, userns=False)
    for who in ACCOUNTS:
        assert "error" not in tried[who] and tried[who]["CapEff"] == "0000000000000000", (who, tried[who])
    assert "error" not in tried["the socket holder's account with its unit's grant"], tried


def test_sl_t21_nor_from_a_user_namespace_that_the_account_makes(holder_bins):
    """The worst case: each account makes a user namespace in which it
    holds every capability. The rule's namespace is the host's, so the
    kernel still refuses it. Where the runner gives such a namespace no
    capability, rig_holder lifts that for this leg only and the log says
    so; a namespace still made without CAP_NET_ADMIN is a counted
    unknown."""
    if not rig_holder.UNSHARE:
        if REQUIRED:
            pytest.fail("OTSEC_RIG_REQUIRED=1, and the runner has no unshare")
        pytest.skip("no unshare")
    with rig_holder.userns_with_capabilities() as was:
        tried = rule_change(holder_bins, userns=True)
    print(f"MEASURED kernel.apparmor_restrict_unprivileged_userns was {was}"
          + ("" if was in (None, "0") else ", set to 0 for this leg only"))
    for who, r in tried.items():
        if "error" in r or not r.get("net_admin"):
            unknown_on_this_runner(f"{who} made no user namespace holding CAP_NET_ADMIN: {r}")


# SL-T22: the call filter and the split. The egress rule is not loaded, so
# the filter alone is tested.
SL_T22_PATHS = ("sendto", "sendmsg", "sendmmsg", "write", "qdisc-bypass", "tx-ring", "splice", "sendfile",
                "socket-packet", "socket-xdp", "dup", "fcntl-dupfd", "io_uring_setup", "io_setup")


@pytest.mark.parametrize("path", SL_T22_PATHS)
def test_sl_t22_the_call_filter_kills_the_holder_at_each_path_and_no_frame_arrives(holder_bins, path):
    """The holder's test form under its filter (-test-confine full) tries
    the path once: the kernel must kill it with SIGSYS, and no frame may
    reach tap0. "write" is the brief's mutant, one write to the socket's
    descriptor. Each path must be shown killed at its call
    (rig_holder.KILLED_AT), by the kernel's record of the kill. The
    control: the same holder with no profile (-test-confine none) does it,
    and its frame arrives, or for a path with no frame its call succeeds;
    otherwise the path is a counted unknown."""
    with rig_netns.Rig() as rig:
        cap = rig_netns.Capture(rig.rig_ns, TAP).start()
        rig.up()
        time.sleep(0.3)
        with rig_holder.Holder(holder_bins["test"], rig.sensor_ns, "-test-confine", "full", "-test-send", path) as h:
            rc = h.wait()
        at = rig_holder.killed_at(h.pid)
        time.sleep(0.3)
        t_control = time.monotonic_ns()
        ctrl = rig_holder.run_once(holder_bins["test"], rig.sensor_ns, "-test-confine", "none", "-test-send", path)
        cap.stop()
    filtered, control = arrived_between(cap, 0, t_control), arrived_between(cap, t_control)
    frameless = path in rig_holder.FRAMELESS
    print(f"MEASURED SL-T22 {path} under the filter: exit {rc}, killed at {rig_holder.call_name(at)}; frames at "
          f"tap0: {[rig_netns.classify(d) for d in filtered]}")
    print(f"CONTROL SL-T22 {path} with no profile: told {ctrl.told(path)}"
          + ("" if frameless else f"; its own frame arrived: {rig_holder.marker(path) in control}"))
    assert rc == -signal.SIGSYS, f"the filter did not kill the holder: exit {rc}: {h.stderr}"
    assert filtered == [], "a frame reached tap0 from the holder under its filter"
    if at is None:
        unknown_on_this_runner(f"SL-T22 {path}: the kernel's log holds no record of the kill, so the call it was "
                               "killed at is not known")
    want = rig_holder.KILLED_AT[path]
    assert at == want, f"killed at {rig_holder.call_name(at)}, not at {rig_holder.call_name(want)}"
    if ctrl.told(path) != "<nil>" or not ctrl.started:
        unknown_on_this_runner(f"SL-T22 {path}: with no profile it did not succeed: told {ctrl.told(path)}; "
                               f"exit {ctrl.rc}: {ctrl.stderr.strip()}")
    if not frameless and rig_holder.marker(path) not in control:
        unknown_on_this_runner(f"SL-T22 {path}: with no profile its own frame did not arrive")


TAGGED = bytes.fromhex("ffffffffffff" "020000000c11") + struct.pack("!HHH", 0x8100, 10, 0x88B5) + b"otsec-rig:tagged".ljust(46, b"\0")


def test_sl_t22_under_its_filter_the_holder_receives_every_replayed_frame_and_sends_none(holder_bins):
    """The release form under its filter, with no send tried: every frame
    replayed onto tap0 (GT-PCAP's DNP3 cases, then one 802.1Q-tagged
    frame) is on pipe 1, whole and in order by SHA-256 with its stripped
    tag put back, with the holder's slot, and nothing reaches tap0. The
    tag's control: the tagged frame as carried, without its tag put back,
    hashes otherwise. This is the holder's half; SL-T22's leg through the
    frame stage is S3a's."""
    frames = gt_frames()
    frames.append(pcapfile.Frame(frames[-1].ns + 1_000_000, TAGGED))
    with rig_netns.Rig() as rig:
        cap = rig_netns.Capture(rig.rig_ns, TAP).start()
        rig.up()
        time.sleep(0.3)
        with rig_holder.Holder(holder_bins["release"], rig.sensor_ns) as h:
            started = h.wait_started()
            out = rig_netns.packet_socket(rig.rig_ns, TAP)
            rig_replay.replay(out, frames, max_gap_ns=2_000_000)
            out.close()
            start, got, _ = h.wait_frames(len(frames))
            alive = h.p.poll() is None
            rc = h.stop()
        cap.stop()
    sent = [rig_netns.sha(f.data) for f in frames]
    carried = [rig_netns.sha(rig_holder.with_tag(fr)) for fr in got]
    at_tap = [f[3] for f in cap.arrived()]
    print(f"MEASURED SL-T22 receive under the filter: start record {start}; {len(frames)} frames replayed, "
          f"{len(got)} on pipe 1, {sum(a == b for a, b in zip(sent, carried))} equal in order; frames at tap0: "
          f"{len(at_tap)}; alive to the end {alive}, exit {rc}")
    assert started and alive and rc == 0, h.stderr
    assert start[0] == 1 and carried == sent
    assert all(fr["slot"] == 1 and fr["pkttype"] != rig_netns.PACKET_OUTGOING and fr["origlen"] == len(fr["data"])
               for fr in got)
    assert at_tap == []
    tagged = got[-1]
    print(f"CONTROL SL-T22 the tag: the tagged frame carried with flags {tagged['flags']} and TCI {tagged['tci']}; "
          f"as carried, without its tag put back, it hashes {rig_netns.sha(tagged['data'])[:16]}, sent "
          f"{sent[-1][:16]}")
    assert tagged["flags"] & 1 and tagged["tci"] == 10 and rig_netns.sha(tagged["data"]) != sent[-1]


# The per-thread reading (v2 section 1, S2; D3 section 1, S2 item 3).

def per_thread(binary):
    """A holder run on the rig, 20 frames received through it, then each of
    its threads' status read while it runs."""
    with rig_netns.Rig() as rig:
        rig.up()
        time.sleep(0.3)
        with rig_holder.Holder(binary, rig.sensor_ns) as h:
            started = h.wait_started()
            out = rig_netns.packet_socket(rig.rig_ns, TAP)
            for i in range(20):
                out.send(rig_netns.marker_frame(f"thread-{i}"))
            out.close()
            n = len(h.wait_frames(20)[1])
            threads = rig_caps.threads(h.pid) if h.p.poll() is None else {}
            rc = h.stop()
    for tid, st in sorted(threads.items()):
        print(f"  thread {tid}: Seccomp {st.get('Seccomp')}, Seccomp_filters {st.get('Seccomp_filters')}, NoNewPrivs "
              f"{st.get('NoNewPrivs')}, CapInh {st.get('CapInh')}, CapPrm {st.get('CapPrm')}, CapEff "
              f"{st.get('CapEff')}, CapAmb {st.get('CapAmb')}, CapBnd {st.get('CapBnd')}")
    return started and n == 20 and rc == 0, threads, h.stderr


def test_per_thread_every_thread_of_the_running_holder_has_the_filter_and_holds_nothing(holder_bins):
    ran, threads, err = per_thread(holder_bins["release"])
    bad = rig_caps.thread_problems(threads)
    print(f"MEASURED per-thread, the release form: {len(threads)} threads; problems: {bad}")
    assert ran, err
    assert bad == []


def test_per_thread_control_without_tsync_a_thread_is_left_at_seccomp_0(holder_bins):
    ran, threads, err = per_thread(holder_bins["no-tsync"])
    bad = rig_caps.thread_problems(threads)
    print(f"CONTROL per-thread, the release form without TSYNC: {len(threads)} threads; problems: {bad}")
    assert ran, err
    assert bad and all(": Seccomp is 0," in b for b in bad), bad
    assert any(st.get("Seccomp") == "2" for st in threads.values()), "no thread has the filter"
