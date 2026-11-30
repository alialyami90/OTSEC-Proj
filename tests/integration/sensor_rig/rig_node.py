"""The node's namespace, and the link between it and the sensor's (D6,
P4-4-SB-R1 item 3; v2 section 1 R1).

A third network namespace for the node, beside the rig's and the sensor's
(rig_netns.Rig), joined to the sensor's by a veth pair of its own, the
link: `lnk0` in the sensor's namespace and `lnk1` in the node's, on
TEST-NET-2 addresses. The node, the collector, the simulator, the RELP
receiver and the Syslog senders are started inside it (`inside()`), as
V-M8's paired runs start them inside `unshare -n`, so every address the
slice uses, 127.0.0.1 and the device's 127.0.0.2 included, is the
namespace's own.

    rig ns           sensor ns                       node ns
    tap0 ========== mon0                             lo: the slice
    tap1 ========== mon1   lnk0 198.51.100.2 ====== lnk1 198.51.100.1

The link's faults (item 2) are on the link alone, at both of its ends:
`cut()` takes the sensor's end down, so the node's end loses its carrier;
`stall(s)` holds every packet s seconds each way with netem's delay, the
link up and nothing lost; `drop()` drops every packet each way with
netem's loss; `clear()` ends any of them. netem sits in the queueing layer
at each end's egress, so a packet it drops never reaches that end's
packet taps either.

The node's namespace has no route but the link's, so nothing it sends can
reach the runner's network. IPv6 is off on the link, so the link carries
only what the two ends send over IPv4. Forwarding is off in every
namespace (the kernel's default for a new one), so the sensor's namespace
joins nothing to anything.

Linux and root only. Stdlib only. Used by no product code.
"""

import os
import subprocess
import time

from rig_netns import in_ns, need, sh, sysctl

LINK_SENSOR, LINK_NODE = "lnk0", "lnk1"
SENSOR_ADDR, NODE_ADDR = "198.51.100.2", "198.51.100.1"  # TEST-NET-2
PREFIX = 24


class NodeNamespace:
    """The node's namespace and the link, made beside a Rig and removed
    before it. `name` is the namespace's name."""

    def __init__(self, rig):
        self.rig = rig
        self.name = rig.sensor_ns.replace("otsec-sen-", "otsec-node-")

    def __enter__(self):
        try:
            return self._make()
        except BaseException:
            self.__exit__()
            raise

    def _make(self):
        sh("ip", "netns", "add", self.name)
        sysctl(self.name, "net.ipv6.conf.all.disable_ipv6", 1)
        sysctl(self.name, "net.ipv6.conf.default.disable_ipv6", 1)
        sh("ip", "-n", self.name, "link", "set", "lo", "up")
        sh("ip", "-n", self.name, "link", "add", LINK_NODE, "type", "veth", "peer", "name", LINK_SENSOR,
           "netns", self.rig.sensor_ns)
        for ns, dev, addr in ((self.name, LINK_NODE, NODE_ADDR), (self.rig.sensor_ns, LINK_SENSOR, SENSOR_ADDR)):
            sysctl(ns, f"net.ipv6.conf.{dev}.disable_ipv6", 1)
            sh("ip", "-n", ns, "addr", "add", f"{addr}/{PREFIX}", "dev", dev)
            sh("ip", "-n", ns, "link", "set", dev, "up")
        deadline = time.monotonic() + 5
        while "LOWER_UP" not in sh("ip", "-n", self.name, "link", "show", LINK_NODE):
            if time.monotonic() > deadline:
                raise RuntimeError(f"{LINK_NODE} never came up")
            time.sleep(0.02)
        return self

    def __exit__(self, *exc):
        # The pair goes with the namespace, lnk0 with it.
        subprocess.run(["ip", "netns", "del", self.name], capture_output=True)

    def ends(self):
        return ((self.rig.sensor_ns, LINK_SENSOR), (self.name, LINK_NODE))

    def cut(self):
        sh("ip", "-n", self.rig.sensor_ns, "link", "set", LINK_SENSOR, "down")

    def stall(self, seconds):
        for ns, dev in self.ends():
            need("tc", "-n", ns, "qdisc", "replace", "dev", dev, "root", "netem", "delay", f"{round(seconds * 1000)}ms")

    def drop(self):
        for ns, dev in self.ends():
            need("tc", "-n", ns, "qdisc", "replace", "dev", dev, "root", "netem", "loss", "100%")

    def clear(self):
        for ns, dev in self.ends():
            subprocess.run(["tc", "-n", ns, "qdisc", "del", "dev", dev, "root"], capture_output=True)
        sh("ip", "-n", self.rig.sensor_ns, "link", "set", LINK_SENSOR, "up")
        deadline = time.monotonic() + 5
        while "LOWER_UP" not in sh("ip", "-n", self.name, "link", "show", LINK_NODE):
            if time.monotonic() > deadline:
                raise RuntimeError(f"{LINK_NODE} never came back up")
            time.sleep(0.02)

    def inside(self):
        """A context in which this thread, and every process it starts, is
        in the node's namespace."""
        return in_ns(self.name)

    def interfaces(self):
        lines = sh("ip", "-n", self.name, "-o", "link", "show").splitlines()
        return sorted(ln.split(":")[1].strip().split("@")[0] for ln in lines)

    def routes(self):
        return [ln.strip() for ln in sh("ip", "-n", self.name, "route", "show").splitlines() if ln.strip()]


def netns_inode(pid):
    return os.stat(f"/proc/{pid}/ns/net").st_ino


def outside(ns_name, pids):
    """The pids of `pids` that are not in the named namespace: item 3's
    check that every process of the slice runs in the node's namespace."""
    want = os.stat(f"/run/netns/{ns_name}").st_ino
    return [p for p in pids if netns_inode(p) != want]
