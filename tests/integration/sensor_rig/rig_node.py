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
packet taps either. Its queue is set to hold 100,000 packets, not its
default 1,000, so a stall under load delays traffic and drops none (D5's
N1 on #851). `fault_counts()` reads netem's own counts at both ends while
a fault is on, so a leg can show that its traffic met the fault (D5's
N4).

Each end holds a permanent neighbour entry for the other, as a WAN path's
next hop is not re-resolved when the path fails. A fresh dial across a
fault then ends at the dialer's own bound, as the node's dial would on a
cut or a black hole, and not on the kernel's failed ARP, EHOSTUNREACH
after about 3 s (D5's B1 on #851). `forget_neighbours()` takes the
entries away, for the control that shows the difference.

The node's namespace has no route but the link's, so nothing it sends can
reach the runner's network. IPv6 is off on the link, so the link carries
only what the two ends send over IPv4. Forwarding is off and reverse-path
filtering strict in every namespace, pinned and checked
(rig_netns.pin_forwarding; D4-142 item 4.8), so the sensor's namespace
joins nothing to anything. A new namespace would otherwise take the
runner's values, not the kernel's defaults.

SecondSensor is a second sensor's namespace and its own link to the node,
`lnk2` in it and `lnk3` in the node's, on TEST-NET-3: section 1.9 item 8
(g)'s second sensor (D4-141 item 5.4).

Linux and root only. Stdlib only. Used by no product code.
"""

import os
import re
import subprocess
import time

from rig_netns import check_forwarding, in_ns, need, pin_forwarding, sh, sysctl

LINK_SENSOR, LINK_NODE = "lnk0", "lnk1"
SENSOR_ADDR, NODE_ADDR = "198.51.100.2", "198.51.100.1"  # TEST-NET-2
PREFIX = 24
NETEM_LIMIT = 100000  # packets netem holds; its default is 1000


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
        pin_forwarding(self.name)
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
        self.permanent_neighbours()
        for ns in (self.name, self.rig.sensor_ns):
            pin_forwarding(ns)
        check_forwarding(self.name, self.rig.sensor_ns)
        return self

    def _neighbours(self):
        """(namespace, device, the other end's address, the other end's MAC)
        for each end."""
        mac = {dev: sh("ip", "-n", ns, "-o", "link", "show", "dev", dev).split("link/ether ")[1].split()[0]
               for ns, dev in self.ends()}
        return ((self.rig.sensor_ns, LINK_SENSOR, NODE_ADDR, mac[LINK_NODE]),
                (self.name, LINK_NODE, SENSOR_ADDR, mac[LINK_SENSOR]))

    def permanent_neighbours(self):
        """Each end's entry for the other end, permanent: a carrier loss
        does not flush it, and no fault makes the kernel resolve it."""
        for ns, dev, addr, mac in self._neighbours():
            sh("ip", "-n", ns, "neigh", "replace", addr, "lladdr", mac, "nud", "permanent", "dev", dev)

    def forget_neighbours(self):
        """The control's link: both entries taken away, so the next packet
        each way waits for ARP."""
        for ns, dev, addr, _ in self._neighbours():
            subprocess.run(["ip", "-n", ns, "neigh", "del", addr, "dev", dev], capture_output=True)

    def __exit__(self, *exc):
        # The pair goes with the namespace, lnk0 with it.
        subprocess.run(["ip", "netns", "del", self.name], capture_output=True)

    def ends(self):
        return ((self.rig.sensor_ns, LINK_SENSOR), (self.name, LINK_NODE))

    def cut(self):
        sh("ip", "-n", self.rig.sensor_ns, "link", "set", LINK_SENSOR, "down")

    def stall(self, seconds, limit=NETEM_LIMIT):
        for ns, dev in self.ends():
            need("tc", "-n", ns, "qdisc", "replace", "dev", dev, "root", "netem", "limit", str(limit),
                 "delay", f"{round(seconds * 1000)}ms")

    def drop(self):
        for ns, dev in self.ends():
            need("tc", "-n", ns, "qdisc", "replace", "dev", dev, "root", "netem", "limit", str(NETEM_LIMIT),
                 "loss", "100%")

    def fault_counts(self):
        """netem's own counts at each end, {device: {"netem": bool, "sent":
        packets, "dropped": packets}}, from `tc -s qdisc`: what met the
        fault since it was put on. Read before clear(), which takes the
        queue and its counts away. An end with no netem counts nothing."""
        out = {}
        for ns, dev in self.ends():
            m = re.search(r"qdisc netem [^\n]*\n\s*Sent \d+ bytes (\d+) pkt \(dropped (\d+)",
                          sh("tc", "-n", ns, "-s", "qdisc", "show", "dev", dev))
            out[dev] = {"netem": bool(m), "sent": int(m.group(1)) if m else 0, "dropped": int(m.group(2)) if m else 0}
        return out

    def clear(self):
        for ns, dev in self.ends():
            subprocess.run(["tc", "-n", ns, "qdisc", "del", "dev", dev, "root"], capture_output=True)
        sh("ip", "-n", self.rig.sensor_ns, "link", "set", LINK_SENSOR, "up")
        deadline = time.monotonic() + 5
        while "LOWER_UP" not in sh("ip", "-n", self.name, "link", "show", LINK_NODE):
            if time.monotonic() > deadline:
                raise RuntimeError(f"{LINK_NODE} never came back up")
            time.sleep(0.02)
        # Taking lnk0 down flushed its entries, the permanent one included
        # (D5's re-review of #851, 7296160634): put both back.
        self.permanent_neighbours()

    def neighbour_states(self):
        """{device: the state of its entry for the other end, or None when
        it has none}, from `ip neigh show`."""
        out = {}
        for ns, dev, addr, _ in self._neighbours():
            words = sh("ip", "-n", ns, "neigh", "show", addr, "dev", dev).split()
            out[dev] = words[-1] if words else None
        return out

    def inside(self):
        """A context in which this thread, and every process it starts, is
        in the node's namespace."""
        return in_ns(self.name)

    def respawn(self, slice_, name):
        """slice_.respawn(name) inside the node's namespace, checked: the
        restarted process is in it, read from the kernel, or this raises
        and names the pid. Slice.respawn starts the process in whatever
        namespace the calling thread is in, so a restart leg calls this,
        never Slice.respawn alone (D5's N1 on #846)."""
        with self.inside():
            p = slice_.respawn(name)
        stray = outside(self.name, [p.pid])
        if stray:
            raise RuntimeError(f"{name} restarted outside the node's namespace {self.name}: pid {stray}")
        return p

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


LINK_B_SENSOR, LINK_B_NODE = "lnk2", "lnk3"
SENSOR_B_ADDR, NODE_B_ADDR = "203.0.113.2", "203.0.113.1"  # TEST-NET-3


class SecondSensor:
    """A second sensor's namespace, made beside a NodeNamespace and removed
    before it, and its link to the node: `lnk2` here, `lnk3` in the node's
    namespace (section 1.9 item 8 (g); D4-141 item 5.4). Set like the first
    link: IPv6 off, forwarding pinned, a permanent neighbour entry at each
    end. `name` is the namespace's name."""

    def __init__(self, node):
        self.node = node
        self.name = node.name.replace("otsec-node-", "otsec-senb-")

    def __enter__(self):
        try:
            return self._make()
        except BaseException:
            self.__exit__()
            raise

    def _make(self):
        sh("ip", "netns", "add", self.name)
        pin_forwarding(self.name)
        sysctl(self.name, "net.ipv6.conf.all.disable_ipv6", 1)
        sysctl(self.name, "net.ipv6.conf.default.disable_ipv6", 1)
        sh("ip", "-n", self.name, "link", "set", "lo", "up")
        sh("ip", "-n", self.node.name, "link", "add", LINK_B_NODE, "type", "veth", "peer", "name", LINK_B_SENSOR,
           "netns", self.name)
        for ns, dev, addr in ((self.node.name, LINK_B_NODE, NODE_B_ADDR), (self.name, LINK_B_SENSOR, SENSOR_B_ADDR)):
            sysctl(ns, f"net.ipv6.conf.{dev}.disable_ipv6", 1)
            sh("ip", "-n", ns, "addr", "add", f"{addr}/{PREFIX}", "dev", dev)
            sh("ip", "-n", ns, "link", "set", dev, "up")
        deadline = time.monotonic() + 5
        while "LOWER_UP" not in sh("ip", "-n", self.node.name, "link", "show", LINK_B_NODE):
            if time.monotonic() > deadline:
                raise RuntimeError(f"{LINK_B_NODE} never came up")
            time.sleep(0.02)
        mac = {dev: sh("ip", "-n", ns, "-o", "link", "show", "dev", dev).split("link/ether ")[1].split()[0]
               for ns, dev in ((self.name, LINK_B_SENSOR), (self.node.name, LINK_B_NODE))}
        for ns, dev, addr, other in ((self.name, LINK_B_SENSOR, NODE_B_ADDR, LINK_B_NODE),
                                     (self.node.name, LINK_B_NODE, SENSOR_B_ADDR, LINK_B_SENSOR)):
            sh("ip", "-n", ns, "neigh", "replace", addr, "lladdr", mac[other], "nud", "permanent", "dev", dev)
        for ns in (self.name, self.node.name):
            pin_forwarding(ns)
        check_forwarding(self.name, self.node.name)
        return self

    def __exit__(self, *exc):
        # lnk3 goes with lnk2, which goes with the namespace.
        subprocess.run(["ip", "netns", "del", self.name], capture_output=True)

    def inside(self):
        return in_ns(self.name)
