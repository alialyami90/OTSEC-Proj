"""Self-test of the rig for the real link, item 3 (D6, P4-4-SB-R1; v2
section 1 R1 on #841): the node's namespace, with the slice in it.

The node, the collector, the simulator, the RELP receiver and the Syslog
senders run in a namespace of the node's own, joined to the sensor's
namespace by the link (rig_node.py), as V-M8's paired runs start them
under `unshare -n`. The test shows that the slice works there: the node
collects SER from the simulator through the collector on its schedule,
and receives Syslog over UDP and TCP from the device's address, and
forwards both. And it shows that the arrangement is what it claims:

  - every process of the slice is in the node's namespace, read from the
    kernel (/proc/<pid>/ns/net); control: a process started outside it is
    named by the same check;
  - the node's namespace holds lo and the link and nothing else, and has
    no route but the link's: a connection to an address off the link fails
    at once, and one to the sensor's end of the link is accepted;
  - a Syslog message sent to the same address and port from outside the
    namespace never arrives (the control on the senders' side);
  - a restart, as a restart leg makes it: the node killed and started
    again through NodeNamespace.respawn, in the namespace, forwarding what
    it receives there; control: the same call with its way into the
    namespace broken is refused, and names the pid that escaped.

No sensor is in it, and nothing dials one: the node runs with no
`network_sensor` section, as F-027's gate holds every configuration
outside the tests. It is a long leg (about four minutes, the first SER
session being a minute after the node starts), so a6-sensor-rig.yml runs it
in its `long` job, under the `full-ci` label. Linux and root; OTSEC_RIG_REQUIRED=1
turns a test that can't run into a failure. Evidence class: CI-Linux,
simulated.
"""

import contextlib
import errno
import os
import shutil
import socket
import subprocess
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "slice"))

import harness  # noqa: E402
import rig_netns  # noqa: E402
import rig_node  # noqa: E402
from slicerun import Slice  # noqa: E402

REQUIRED = os.environ.get("OTSEC_RIG_REQUIRED") == "1"
BIN = os.environ.get("OTSEC_RIG_BIN")  # binaries built before the test, as the runner's user; else it builds them
DEVICE = "127.0.0.2"  # the SEL-751 asset's Syslog sender address (slicehelper)
LIMIT = 150  # the first session is a minute after the node starts


@pytest.fixture(autouse=True)
def need_rig():
    why = rig_netns.why_not() or ("" if BIN or shutil.which("go") else "go is not on PATH, to build the binaries")
    if why and REQUIRED:
        pytest.fail(f"OTSEC_RIG_REQUIRED=1, and {why}")
    if why:
        pytest.skip(why)


def send_syslog(layout, tag):
    """One message over UDP and one octet-counted over TCP, from the
    device's address. Returns the two texts."""
    sent = []
    host, port = layout["syslog_udp"].rsplit(":", 1)
    m = f"<13>otsec-rig node namespace udp {tag}".encode()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((DEVICE, 0))
        s.sendto(m, (host, int(port)))
    sent.append(m)
    host, port = layout["syslog_tcp"].rsplit(":", 1)
    m = f"<13>otsec-rig node namespace tcp {tag}".encode()
    with socket.create_connection((host, int(port)), timeout=10, source_address=(DEVICE, 0)) as s:
        s.sendall(str(len(m)).encode() + b" " + m)
    sent.append(m)
    return sent


def resend_until_received(s, tag, limit):
    """After a restart: send the pair until both are forwarded. The node's
    listeners come up in their own time, and the status file that health
    reads still shows the killed process's, so the messages are the
    signal. True when both arrived within limit seconds."""
    end = time.monotonic() + limit
    while time.monotonic() < end:
        try:
            sent = send_syslog(s.layout, tag)
        except OSError:  # the TCP listener is not up yet
            time.sleep(1)
            continue
        if harness.wait_for(lambda: all(any(m in r for r in s.received()) for m in sent), 5, step=0.5):
            return True
    return False


def connect_errno(addr, port, timeout=5):
    """0 when a TCP connection to addr:port is accepted, else its errno."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((addr, port))
            return 0
        except socket.timeout:
            return errno.ETIMEDOUT
        except OSError as e:
            return e.errno


def test_the_slice_runs_in_the_nodes_namespace_and_collects_ser_and_syslog_there(tmp_path):
    s = Slice(str(tmp_path / "slice"), bin_dir=BIN)
    if not BIN:
        s.build()  # outside every namespace: the build may fetch modules
    got = {}
    with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node:
        # The control's process: started here, outside the node's namespace.
        stray = subprocess.Popen(["sleep", "600"])
        try:
            with rig_netns.in_ns(rig.sensor_ns):
                far = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                far.bind((rig_node.SENSOR_ADDR, 0))
                far.listen(1)
            with node.inside():
                udp, tcp = harness.free_port(udp=True), harness.free_port()
                s.start(setup_extra=("-syslog-udp", str(udp), "-syslog-tcp", str(tcp)))
                ok = harness.wait_for(lambda: "listener a6-udp" in s.health() and "listener a6-tcp" in s.health(),
                                      60, step=1.0)
                assert ok, s.health() + s.text("node")
                sent = send_syslog(s.layout, "inside")
                got["link"] = connect_errno(rig_node.SENSOR_ADDR, far.getsockname()[1])
                got["off_link"] = connect_errno("192.0.2.1", 9)  # TEST-NET-1: off the link, and routed nowhere
            # The same datagram, to the same address and port, from outside.
            outsider = b"<13>otsec-rig node namespace udp outside"
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as o:
                o.sendto(outsider, ("127.0.0.1", udp))
            got["collected"] = harness.wait_for(
                lambda: s.sessions_closed() >= 1 and len(s.runs_reported()) >= 1 and len(s.ser_received()) >= 1
                and all(any(m in r for r in s.received()) for m in sent), LIMIT, step=1.0)
            got["outsider_arrived"] = any(outsider in r for r in s.received())
            got["pids"] = {name: p.pid for name, p in s.procs.items() if p.poll() is None}
            got["outside"] = rig_node.outside(node.name, got["pids"].values())
            got["control"] = rig_node.outside(node.name, [stray.pid])
            got["interfaces"], got["routes"] = node.interfaces(), node.routes()
            got["sessions"], got["ser"] = s.sessions_closed(), len(s.ser_received())
            # A restart leg's restart (D5's N1 on #846): the node killed and
            # started again through NodeNamespace.respawn, then serving in
            # the namespace: what it receives there it forwards.
            s.kill("node")
            got["restarted"] = node.respawn(s, "node").pid
            with node.inside():
                got["after_restart"] = resend_until_received(s, "after the restart", 60)
            got["outside_after_restart"] = rig_node.outside(
                node.name, [p.pid for p in s.procs.values() if p.poll() is None])
            far.close()
        finally:
            s.stop()
            stray.kill()
            stray.wait()
    print(f"MEASURED node namespace: processes {sorted(got['pids'])}, outside it {got['outside']}; interfaces "
          f"{got['interfaces']}; routes {got['routes']}; {got['sessions']} SER sessions closed, {got['ser']} SER "
          f"records forwarded, Syslog over UDP and TCP forwarded: {bool(got['collected'])}; connect to the sensor's "
          f"end of the link: {errno.errorcode.get(got['link'], 'accepted')}; to an address off the link: "
          f"{errno.errorcode.get(got['off_link'], 'accepted')}")
    print(f"CONTROL a process started outside the node's namespace: the check names {got['control']}; "
          f"a datagram sent from outside it arrived: {got['outsider_arrived']}")
    print(f"MEASURED a restart: the node killed (pid {got['pids'].get('node')}) and started again through "
          f"NodeNamespace.respawn as pid {got['restarted']}; Syslog sent in the namespace after it forwarded: "
          f"{got['after_restart']}; processes outside the namespace after it: {got['outside_after_restart']}")
    assert got["collected"], f"the slice did not collect in the node's namespace:\n{s.health()}\n{s.text('node')[-3000:]}"
    assert {"node", "collector", "simulator", "receiver"} <= set(got["pids"]), got["pids"]
    assert got["outside"] == [], "a process of the slice ran outside the node's namespace"
    assert got["control"] == [stray.pid], "the check did not name a process outside the node's namespace"
    assert got["interfaces"] == ["lnk1", "lo"], got["interfaces"]
    assert got["routes"] and all(" dev lnk1 " in r and not r.startswith("default") for r in got["routes"]), got["routes"]
    assert got["link"] == 0, "the node's namespace could not reach the sensor's end of the link"
    assert got["off_link"] == errno.ENETUNREACH, "an address off the link was not unreachable at once"
    assert not got["outsider_arrived"], "a datagram from outside the node's namespace reached its listener"
    assert got["restarted"] != got["pids"]["node"], "the node was not started again"
    assert got["after_restart"], f"the restarted node did not forward from its namespace:\n{s.text('node')[-3000:]}"
    assert got["outside_after_restart"] == [], "a process ran outside the node's namespace after the restart"


class Sleeper:
    """A stand-in with Slice.respawn's shape, for the control below: each
    respawn starts a process that sleeps, in the calling thread's network
    namespace, as Slice.respawn does."""

    def __init__(self):
        self.procs = []

    def respawn(self, name):
        self.procs.append(subprocess.Popen(["sleep", "600"]))
        return self.procs[-1]


def test_a_restart_that_escapes_the_nodes_namespace_is_refused_and_named(monkeypatch):
    """The control of the restart above (D5's N1 on #846): NodeNamespace.respawn
    with its way into the namespace broken, so the process starts in the
    runner's. The check must raise and name the pid. The same call
    unbroken passes, so the raise is the escape's and not the call's."""
    fake = Sleeper()
    try:
        with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node:
            kept = node.respawn(fake, "node").pid
            monkeypatch.setattr(node, "inside", contextlib.nullcontext)
            with pytest.raises(RuntimeError) as refused:
                node.respawn(fake, "node")
            escaped = fake.procs[-1].pid
    finally:
        for p in fake.procs:
            p.kill()
            p.wait()
    print(f"CONTROL a restart outside the node's namespace: refused with {refused.value}; "
          f"the same restart inside it passed, as pid {kept}")
    assert str(escaped) in str(refused.value)
