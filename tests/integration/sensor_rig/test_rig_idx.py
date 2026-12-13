"""The rig's legs for the ring index that need neither the index nor C13
0.8 (D6, brief P4-4-RIG-IDX, PR 2; D4-151 item 4.3; D6's comment
7665982476 on #921), and W-2's C-11 frames half (C13 0.2's W-2; D1's
rulings 7669458626 on #925).

- The second monitoring interface for PRP's LAN B (r4's frames half): the
  real holders and frame stage on mon0 (slot 1, LAN a) and mon1 (slot 2,
  LAN b), GT-PCAP's seven PRP pairs (prp_pairs.py) with each LAN B copy
  sent on tap1 5 ms after LAN A's on tap0. Controls: LAN B's copies sent on
  the first interface, and sent outside prp_window_ms.
- The engine paused mid-flow, to force drops_decoder (r3's frames half).
  Controls: the same run with no pause, and a frame removed from what the
  engine read.
- The chain's processes: each in its namespace and account, the engine in
  the stage's empty namespace (D3's N1 and N2 on #926), and the holder
  words read under FlagHolder (D3's N4, D4's N2). Controls: the engine in
  the runner's namespace, the engine as root, and a frame sent from each
  monitoring interface.
- W-2's C-11 frames half: each arrangement that W-2 reads as `bound` (an
  IPv4 address, ARP on, a bridge master, a VLAN sub-interface with an
  address, a macvlan) is shown sending frames from mon0, which the rig's
  capture on tap0 sees; restored, the same stimulus draws none. While a
  master or upper device is applied, mon0's own settings read quiet (D3's
  N3). The agent's half, `bound` and `ok`, is D4's (TestRigInterfaceCheck).

Owed, and not here: anything that reads the ring or its index (r2's exact
leg and r5's rotation leg, marked in test_rig_idx_logic.py), the
`frames_total` equals `flow.packets` assertion (C13 0.8), each leg run
with the ring off and on, the citation half of r3 and r4 (`lan: a`, no
cited frame dropped), and prp_table_full's half of r4.

They need Linux and root, so they run in a6-sensor-rig.yml's rig job,
where OTSEC_RIG_REQUIRED=1 turns a test that can't run into a failure. A
device type the runner's kernel lacks is a counted UNKNOWN, never a pass.
Every interface is a virtual one in a namespace made for the test, with
documentation addresses. No device or network is contacted. Evidence
class when they pass in CI: CI-Linux, simulated.
"""

import os
import struct
import subprocess
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "gt_pcap"))

import prp  # noqa: E402
import prp_pairs  # noqa: E402
import rig_chain  # noqa: E402
import rig_netns  # noqa: E402
from rig_holder import STAGE_UID  # noqa: E402
from rig_netns import MON, MON_B, MON_TEST_ADDR, TAP, TAP_B  # noqa: E402

REQUIRED = os.environ.get("OTSEC_RIG_REQUIRED") == "1"


@pytest.fixture(autouse=True)
def need_rig():
    why = rig_netns.why_not()
    if why and REQUIRED:
        pytest.fail(f"OTSEC_RIG_REQUIRED=1, and {why}")
    if why:
        pytest.skip(why)


def bins():
    b, why = rig_chain.binaries()
    if why and REQUIRED:
        pytest.fail(f"OTSEC_RIG_REQUIRED=1, and {why}")
    if why:
        pytest.skip(why)
    return b


# r4's frames half: PRP's LAN B on the second interface.

SKEW_S = 0.005  # LAN B's copy after LAN A's (r4)
OUTSIDE_S = 0.6  # above the default prp_window_ms, 400


def prp_run(b_tap=TAP_B, skew_s=SKEW_S):
    """GT-PCAP's PRP pairs through the chain: each pair's first copy on
    tap0, its second skew_s later on b_tap when its RCT names LAN B (on
    tap0 when it names LAN A, the same-lan control), pairs 50 ms apart.
    Returns (pairs, what the engine read, stage, interfaces)."""
    pairs = prp_pairs.pairs()
    with rig_netns.Rig(lans=2) as rig:
        rig.up()
        with rig_chain.Chain(rig, *bins()) as ch:
            socks = {t: rig_netns.packet_socket(rig.rig_ns, t) for t in (TAP, TAP_B)}
            try:
                for _, ((lan_a, a), (lan_x, b)), _ in pairs:
                    assert lan_a == prp.LAN_A
                    socks[TAP].send(a)
                    time.sleep(skew_s)
                    socks[b_tap if lan_x == prp.LAN_B else TAP].send(b)
                    time.sleep(0.05)
            finally:
                for s in socks.values():
                    s.close()
            ch.wait_packets(2 * len(pairs), "every copy")
            stage, ifaces = ch.stop()
            engine = ch.engine_frames()
    return pairs, engine, stage, ifaces


def test_prp_lan_b_on_the_second_interface():
    pairs, engine, stage, ifaces = prp_run()
    got = rig_chain.prp_problems(pairs, engine, stage, ifaces)
    print(f"MEASURED PRP on two interfaces: {len(pairs)} pairs, LAN B {SKEW_S * 1000:.0f} ms after LAN A; "
          f"slot 1 read {ifaces[1]['packets']}, slot 2 {ifaces[2]['packets']}; the engine read {len(engine)}; "
          f"discards {stage['prp_discards']}, tag_differs {stage['prp_tag_differs']}, mismatched "
          f"{stage['prp_mismatched']}, wrong_lan {stage['prp_wrong_lan']}, unchecked {stage['prp_unchecked']}, "
          f"drops_decoder {stage['drops_decoder']}; problems {got}")
    assert got == []


def test_prp_control_lan_b_copies_on_the_first_interface():
    """LAN B's copies sent on tap0: the leg must fail on the interfaces,
    and only there. Each copy is still judged by its RCT, so the pairs
    pass; slot 2 reads nothing and slot 1 takes every copy as wrong-LAN."""
    pairs, engine, stage, ifaces = prp_run(b_tap=TAP)
    got = rig_chain.prp_problems(pairs, engine, stage, ifaces)
    print(f"CONTROL LAN B's copies on {TAP}: the check reports {got}")
    assert [" ".join(p.split(" ")[:2]) for p in got] == ["prp_wrong_lan 6,", "slot 1", "slot 2"], got


def test_prp_control_lan_b_copies_outside_the_window():
    """LAN B's copies sent 600 ms after LAN A's: no pair is a duplicate,
    and the leg must fail on each pair its label discards."""
    pairs, engine, stage, ifaces = prp_run(skew_s=OUTSIDE_S)
    got = rig_chain.prp_problems(pairs, engine, stage, ifaces)
    print(f"CONTROL LAN B's copies {OUTSIDE_S * 1000:.0f} ms after LAN A's: the check reports {got}")
    named = sorted(p.split(":")[0] for p in got if p.startswith("pair "))
    assert named == sorted(f"pair {n}" for n, _, c in pairs if c["verdict"] == "second-discarded"), got
    assert not any(p.startswith("slot ") for p in got), got


# r3's frames half: the engine paused mid-flow.

BEFORE, DURING, AFTER = 100, 100, 100
PIPE2 = 16384  # pipe 2 at four pages: a paused engine fills it in about 16 frames


def numbered(i):
    """Frame i of 1,000 octets: a local experimental EtherType from a
    locally administered MAC, i in its first payload octets."""
    return (bytes.fromhex("020000000c12020000000c11") + struct.pack("!HI", 0x88B5, i)).ljust(1000, b"\x5a")


def pause_run(pause):
    """300 frames on LAN A, 2 ms apart; with `pause`, the engine is
    stopped after the first 100 and resumed 2.5 s after the second 100.
    Returns (sent, engine, stage, interfaces, the largest packets pipe 3
    showed while paused, the frames sent before the resume)."""
    sent = []
    with rig_netns.Rig(lans=2) as rig:
        rig.up()
        with rig_chain.Chain(rig, *bins(), args=["-engine-pipe-size", str(PIPE2)]) as ch:
            out = rig_netns.packet_socket(rig.rig_ns, TAP)
            try:
                for i in range(BEFORE + DURING + AFTER):
                    if i == BEFORE:
                        ch.wait_packets(i, "the frames before the pause")
                        t0 = time.monotonic_ns()
                        if pause:
                            ch.pause_engine()
                    if i == BEFORE + DURING:
                        ch.wait_packets(i, "the frames sent while the engine was paused")
                        time.sleep(2.5)  # two stage records at least, while paused
                        t1 = time.monotonic_ns()
                        if pause:
                            ch.resume_engine()
                    sent.append(numbered(i))
                    out.send(sent[-1])
                    time.sleep(0.002)
            finally:
                out.close()
            ch.p3.wait("every frame", lambda st, ifs: st.get("packets", 0) >= len(sent)
                       and ifs.get(1, {}).get("received", 0) >= len(sent), why=ch.status)
            with ch.p3.lock:
                during = max([pk for t, pk in ch.p3.stages if t0 <= t <= t1], default=0)
            stage, ifaces = ch.stop()
            engine = ch.engine_frames()
    return sent, engine, stage, ifaces, during, BEFORE + DURING


def test_engine_pause_forces_drops_decoder():
    """The paused engine's pipe fills, so the stage drops and counts in
    drops_decoder, while it keeps reading pipe 1 and writing pipe 3. Every
    frame read reaches the engine, in order, or is counted. Second
    control, on this run's data: one frame taken out of what the engine
    read must be reported as lost without a count, and nothing else."""
    sent, engine, stage, ifaces, during, upto = pause_run(pause=True)
    got = rig_chain.pause_problems(sent, engine, stage, ifaces, during, upto)
    ours = set(sent)
    data = [f for f in engine if f in ours]
    print(f"MEASURED engine paused: {len(sent)} frames sent, packets {stage['packets']}, drops_decoder "
          f"{stage['drops_decoder']}, the engine read {len(data)} and {stage['clock_frames']} clock frames, "
          f"drops_holder {ifaces[1]['drops_holder']} and {ifaces[2]['drops_holder']}; pipe 3 showed packets "
          f"{during} while paused, of {upto} sent by then; problems {got}")
    assert got == []
    planted = engine[:]
    planted.remove(data[-1])
    lost = rig_chain.pause_problems(sent, planted, stage, ifaces, during, upto)
    print(f"CONTROL one frame taken out of the engine's stream: the check reports {lost}")
    assert len(lost) == 1 and "a frame lost without a count" in lost[0], lost


def test_engine_pause_control_no_pause():
    """The same run with the engine never paused: nothing is dropped, and
    the leg must fail on drops_decoder 0 alone. So the drops of the leg
    come from the pause and from nothing else in the rig."""
    sent, engine, stage, ifaces, during, upto = pause_run(pause=False)
    got = rig_chain.pause_problems(sent, engine, stage, ifaces, during, upto)
    print(f"CONTROL engine not paused: drops_decoder {stage['drops_decoder']}; the check reports {got}")
    assert len(got) == 1 and got[0].startswith("drops_decoder 0"), got


# D3's N1, N2 and N4 on #926: each process of the chain in its namespace
# and account, and frames_outgoing read where the monitoring interfaces send.

def test_chain_namespaces_accounts_and_frames_outgoing():
    """Every leg's Chain refuses to start unless /proc shows each process
    in its own namespace and account; here the reading is printed, and the
    two checks are shown failing. N1's control: the engine started as
    before, in the runner's namespace, under its own account, is reported
    for its namespace alone. N2's control: the engine as root with every
    capability, in the stage's namespace, is reported for its account and
    capabilities, and not for its namespace. N4's control: one frame sent
    from mon0 and one from mon1 through the holders' interfaces, so the
    holder words that pause_problems and prp_problems read must report
    frames_outgoing 1 on each slot, and nothing else."""
    with rig_netns.Rig(lans=2) as rig:
        rig.up()
        with rig_chain.Chain(rig, *bins()) as ch:
            got, bad = ch.accounts()
            for name, r in got.items():
                print(f"MEASURED {name} ({ch.want[name][0]}): netns {r['netns'][1]}, uid {r['Uid'].split()}, "
                      f"gid {r['Gid'].split()}, groups {r['Groups']!r}, "
                      + ", ".join(f"{k} {r[k]}" for k in rig_chain.CAP_SETS))
            assert bad == []
            stage_ns = rig_chain.ns_id(ch.stage_ns)
            controls = {
                "N1": subprocess.Popen([*rig_chain.as_account(STAGE_UID, ""), ch.cat], env={}, stdin=subprocess.PIPE,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
                "N2": subprocess.Popen([ch.ip, "netns", "exec", ch.stage_ns, ch.cat], env={}, stdin=subprocess.PIPE,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL),
            }
            try:
                found = {k: rig_chain.account_problems("engine", rig_chain.reading(p.pid, ch.cat), stage_ns,
                                                       STAGE_UID, 0) for k, p in controls.items()}
            finally:
                for p in controls.values():
                    p.kill()
                    p.wait()
            for k, v in found.items():
                print(f"CONTROL {k}, the engine {'in the runner' if k == 'N1' else 'as root'}: the check reports {v}")
            assert [p.split(" network namespace ")[0] for p in found["N1"]] == ["engine: in"], found["N1"]
            assert found["N2"] and all(p.split(" ")[1] in ("uid", *rig_chain.CAP_SETS) for p in found["N2"]), found["N2"]
            assert any(p.startswith("engine: uid ") for p in found["N2"]), found["N2"]
            assert any(p.startswith("engine: CapEff ") for p in found["N2"]), found["N2"]
            _, before = ch.p3.snapshot()
            quiet = rig_chain.holder_problems(before, ("drops_holder", "frames_outgoing"))
            print(f"MEASURED holder words before any send: {quiet}")
            assert quiet == []
            for i, mon in enumerate((MON, MON_B)):
                s = rig_netns.packet_socket(rig.sensor_ns, mon)
                s.send(numbered(10_000 + i))
                s.close()
            _, after = ch.p3.wait("frames_outgoing on both slots", lambda st, ifs: all(
                ifs.get(s, {}).get("frames_outgoing", 0) for s in (1, 2)), why=ch.status)
            sent = rig_chain.holder_problems(after, ("drops_holder", "frames_outgoing"))
            print(f"CONTROL a frame sent from {MON} and from {MON_B}: the check reports {sent}")
            assert sent == [f"slot {s}: frames_outgoing 1: {rig_chain.WHY['frames_outgoing']}" for s in (1, 2)], sent
            ch.stop()


# W-2's C-11 frames half.

MGMT_IP = "198.51.100.99"  # TEST-NET-2: the sensor host's management address, here on lo
QUIET = {"ipv4_address": False, "ipv6_off": True, "arp_off": True}  # C-11's quiet mon0, as mon0_own_settings() reads it


def w2_arrangements(rig):
    """[(W-2's name, apply, restore, mon0's own settings while applied)].
    Each upper device or master gets an address, IPv6 and ARP, as a host's
    would, which is what makes it send; W-2's reading of `bound` needs only
    its presence. While a master or an upper device is applied, mon0's own
    settings still read quiet (D3's N3 on #926): a check of mon0's address,
    ARP and IPv6 alone would read `ok` while it sends, which is why CH-27
    has its master and upper-device checks. The read's control is the two
    arrangements on mon0 itself, where it must show the one setting each
    changes."""
    ns = rig.sensor_ns
    ip = lambda *a: rig_netns.sh("ip", "-n", ns, *a)  # noqa: E731
    return [
        ("an IPv4 address", lambda: ip("addr", "add", MON_TEST_ADDR, "dev", MON),
         lambda: ip("addr", "del", MON_TEST_ADDR, "dev", MON), dict(QUIET, ipv4_address=True)),
        ("ARP on", lambda: ip("link", "set", MON, "arp", "on"), lambda: ip("link", "set", MON, "arp", "off"),
         dict(QUIET, arp_off=False)),
        ("a bridge master", rig.enslave_to_bridge, lambda: ip("link", "del", "br0"), QUIET),
        ("a VLAN sub-interface with an address", rig.stack_vlan, lambda: ip("link", "del", "monv10"), QUIET),
        ("a macvlan", rig.stack_macvlan, lambda: ip("link", "del", "mv0"), QUIET),
    ]


def w2_stimulus(rig):
    """What draws a frame from an arrangement that can send, and from the
    quiet mon0 draws none: the host reaching a neighbour on 192.0.2.0/24
    (no route when nothing holds MON_TEST_ADDR), and an ARP probe for the
    management address from the monitoring LAN."""
    def go():
        try:
            rig_netns.reach_neighbour(rig.sensor_ns)
        except OSError:
            pass  # no route: nothing in the namespace holds an address on 192.0.2.0/24
        s = rig_netns.packet_socket(rig.rig_ns, TAP)
        s.send(rig_netns.arp_probe(MGMT_IP))
        s.close()
    return go


def test_w2_c11_frames_each_bound_arrangement_sends_and_restored_sends_nothing():
    results, bad = [], []
    with rig_netns.Rig() as rig:
        rig.up()
        ns = rig.sensor_ns
        rig_netns.sh("ip", "-n", ns, "link", "set", "lo", "up")
        rig_netns.sh("ip", "-n", ns, "addr", "add", MGMT_IP + "/32", "dev", "lo")
        # The kernel's default, pinned as rig_netns pins forwarding: a new
        # namespace copies the runner's conf/all. At 1 or more, ARP on
        # would answer only for an address on mon0 itself.
        for conf in ("all", MON):
            rig_netns.sysctl(ns, f"net.ipv4.conf.{conf}.arp_ignore", 0)
        go = w2_stimulus(rig)
        time.sleep(0.5)
        quiet, seen = rig_netns.from_mon0(rig, go)
        results.append(("quiet, before any", len(quiet), [], seen, ""))
        if quiet or not seen:
            bad.append(f"the quiet mon0 sent {len(quiet)} frames under the stimulus, marker seen {seen}")
        for name, apply, restore, want in w2_arrangements(rig):
            try:
                apply()
            except rig_netns.Unavailable as e:
                results.append((name, "UNKNOWN", str(e), False, ""))
                bad.append(f"UNKNOWN {name}: {e}")
                continue
            time.sleep(0.5)
            sent, seen = rig_netns.from_mon0(rig, go)
            during = rig.mon0_own_settings()
            kinds = sorted({rig_netns.classify(d) for d in sent})
            results.append((name, len(sent), kinds, seen, f"; mon0's own settings while applied {during}"
                            + ("" if want == QUIET else " (the read's control)")))
            if not sent or not seen:
                bad.append(f"{name}: {len(sent)} frames from mon0, marker seen {seen}: C-11's negative control "
                           "sees nothing")
            if during != want:
                bad.append(f"{name}: mon0's own settings read {during} while applied, want {want}")
            restore()
            time.sleep(0.5)
            after, seen = rig_netns.from_mon0(rig, go)
            results.append((name + ", restored", len(after), sorted({rig_netns.classify(d) for d in after}), seen, ""))
            if after or not seen:
                bad.append(f"{name}, restored: {len(after)} frames from mon0, marker seen {seen}")
        own = rig.mon0_own_settings()
    for r in results:
        print(f"MEASURED W-2 {r[0]}: {r[1]} frames from mon0 {r[2]}, end marker seen {r[3]}{r[4]}")
    print(f"MEASURED mon0's own settings at the end: {own}")
    unknown = [b for b in bad if b.startswith("UNKNOWN")]
    assert [b for b in bad if not b.startswith("UNKNOWN")] == []
    assert own == QUIET
    if unknown:
        pytest.skip("UNKNOWN on this runner, not measured: " + "; ".join(unknown))
