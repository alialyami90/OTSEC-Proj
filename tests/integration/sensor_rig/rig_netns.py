"""The veth rig for the sensor's tests (D6, P4-4-R1; GT-PCAP plan sections 5 and 6).

Two network namespaces and one veth pair, made for a test and removed after
it. `tap0` is the rig's end and `mon0` is the sensor's monitoring interface,
each in a namespace of its own, so nothing here touches the runner's real
NIC, and no host daemon sees either end. Every frame comes from a file or
from this module. Nothing captures a real network and nothing scans.

    rig namespace                      sensor namespace
    replayer -> tap0 ================= mon0 -> the sensor (or a stand-in)
    capture  <- tap0  (every frame mon0 transmits arrives here)

With two LANs (P4-4-SB-R1 item 1), a second pair `tap1` and `mon1` is LAN B,
made and set the same way: two monitoring interfaces, as PRP and O-12 need.

C-11 asks for zero frames sourced from the monitoring interface. A packet
socket on `tap0` receives each frame with its packet type: a frame the rig
itself sent on `tap0` is PACKET_OUTGOING, and anything else arrived from
`mon0`. So "sourced from mon0" is read from the kernel, not inferred from a
list of what the replay sent.

Linux and root only. Stdlib only. Used by no product code.
"""

import contextlib
import errno
import hashlib
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_QDISC_BYPASS = 20
PACKET_STATISTICS = 6
PACKET_AUXDATA = 8
PACKET_OUTGOING = 4
TP_STATUS_VLAN_VALID, TP_STATUS_VLAN_TPID_VALID = 0x10, 0x40
AUXDATA = struct.Struct("IIIHHHH")  # struct tpacket_auxdata
TAP, MON = "tap0", "mon0"
TAP_B, MON_B = "tap1", "mon1"  # LAN B
MON_TEST_ADDR = "192.0.2.99/24"  # TEST-NET-1; only the misconfigured control gets an address
MON_B_TEST_ADDR = "203.0.113.99/24"  # TEST-NET-3, for mon1 in the same control
OFFLOADS = ("generic-receive-offload", "large-receive-offload", "rx-vlan-offload", "rx-vlan-filter")


def why_not():
    """Why the rig can't run here, or '' if it can."""
    if not sys.platform.startswith("linux"):
        return "the rig needs Linux network namespaces"
    if os.geteuid() != 0:
        return "the rig needs root, to make namespaces and open packet sockets"
    if not shutil.which("ip") or not hasattr(os, "setns"):
        return "the rig needs iproute2's ip and os.setns (Python 3.12)"
    return ""


def sh(*args):
    p = subprocess.run(args, capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(f"{' '.join(args)}: exit {p.returncode}: {p.stderr.strip()}")
    return p.stdout


class Unavailable(RuntimeError):
    """The runner's kernel lacks what a measurement needs, such as a module
    for a queueing discipline or a device type. The result is then unknown
    on that runner. It is never a pass."""


def need(*args):
    """Run a command that may fail only because the kernel lacks a module.
    That failure is Unavailable; any other failure is an error."""
    p = subprocess.run(args, capture_output=True, text=True)
    if p.returncode:
        msg = f"{' '.join(args)}: exit {p.returncode}: {p.stderr.strip()}"
        missing = ("unknown", "not found", "not supported", "no such file", "failed to load")
        raise (Unavailable if any(m in p.stderr.lower() for m in missing) else RuntimeError)(msg)
    return p.stdout


@contextlib.contextmanager
def in_ns(name):
    """Run the body with this thread in the named network namespace. A
    socket opened inside stays in that namespace after the body ends."""
    here = os.open("/proc/thread-self/ns/net", os.O_RDONLY)
    there = os.open(f"/run/netns/{name}", os.O_RDONLY)
    try:
        os.setns(there, os.CLONE_NEWNET)
        yield
    finally:
        os.setns(here, os.CLONE_NEWNET)
        os.close(here)
        os.close(there)


def sysctl(ns, key, value):
    with in_ns(ns), open("/proc/sys/" + key.replace(".", "/"), "w") as f:
        f.write(str(value))


# Forwarding and reverse-path filtering, pinned in every namespace the rig
# makes (D4-142 item 4.8; D6's 7298345706). A new namespace does not start
# at the kernel's defaults: with net.core.devconf_inherit_init_net at 0, its
# IPv4 conf/all and conf/default are copied from the runner's own, so
# ip_forward and rp_filter would be whatever the runner has (a runner with
# Docker forwards). Strict reverse-path filtering holds for every flow the
# rig makes, since each namespace has one route for each subnet it reaches.
FORWARDING, RP_FILTER = 0, 1


def _conf_dir(ns):
    with in_ns(ns):
        return sorted(os.listdir("/proc/sys/net/ipv4/conf"))


def pin_forwarding(ns):
    """ip_forward and every conf entry's forwarding and rp_filter in ns, set
    to FORWARDING and RP_FILTER: all, default, lo and each interface there
    now. Call it again after adding an interface."""
    sysctl(ns, "net.ipv4.ip_forward", FORWARDING)
    for conf in _conf_dir(ns):
        sysctl(ns, f"net.ipv4.conf.{conf}.forwarding", FORWARDING)
        sysctl(ns, f"net.ipv4.conf.{conf}.rp_filter", RP_FILTER)


def forwarding_state(ns=None):
    """{key: value} of ip_forward and of every conf entry's forwarding and
    rp_filter, read in ns, or in this thread's namespace with None."""
    def read():
        def get(key):
            with open("/proc/sys/" + key.replace(".", "/")) as f:
                return int(f.read())
        out = {"net.ipv4.ip_forward": get("net.ipv4.ip_forward")}
        for conf in sorted(os.listdir("/proc/sys/net/ipv4/conf")):
            for k in ("forwarding", "rp_filter"):
                out[f"net.ipv4.conf.{conf}.{k}"] = get(f"net.ipv4.conf.{conf}.{k}")
        return out
    if ns is None:
        return read()
    with in_ns(ns):
        return read()


def forwarding_problems(state):
    """Each value of state, a forwarding_state(), that is not its pin."""
    return [f"{k} is {v}, not {RP_FILTER if k.endswith('rp_filter') else FORWARDING}"
            for k, v in sorted(state.items()) if v != (RP_FILTER if k.endswith("rp_filter") else FORWARDING)]


def check_forwarding(*namespaces):
    """Raises, naming each value, when a namespace is not at its pins."""
    bad = [f"{ns}: {p}" for ns in namespaces for p in forwarding_problems(forwarding_state(ns))]
    if bad:
        raise RuntimeError("a namespace is not at the rig's forwarding pins: " + "; ".join(bad))


def packet_socket(ns, ifname, bypass=False):
    """A raw packet socket on the interface, opened in the namespace. With
    bypass, its sends skip the queueing layer (PACKET_QDISC_BYPASS), and so
    whatever is attached there."""
    with in_ns(ns):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        s.bind((ifname, 0))
    if bypass:
        s.setsockopt(SOL_PACKET, PACKET_QDISC_BYPASS, 1)
    return s


class Capture:
    """Everything a packet socket on one interface sees, from start() to
    stop(): (monotonic ns at receipt, wall ns at receipt, packet type,
    frame bytes).

    The kernel takes a received frame's 802.1Q or 802.1ad tag out of the
    frame before a packet socket sees it, and gives it beside the frame in
    PACKET_AUXDATA (measured on the rig: item 1's first run, where every
    tagged PRP copy arrived without its tag). The capture puts the tag back
    where it was, as libpcap does, so that a frame is compared with what
    was sent byte for byte, tag included."""

    def __init__(self, ns, ifname):
        self.sock = packet_socket(ns, ifname)
        self.sock.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
        self.sock.settimeout(0.05)
        self.frames, self._stop, self.error = [], threading.Event(), None
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def _loop(self):
        while not self._stop.is_set():
            try:
                data, anc, _, addr = self.sock.recvmsg(65535, socket.CMSG_SPACE(AUXDATA.size))
            except socket.timeout:
                continue
            except OSError as e:
                # A socket bound while its interface was down reports that
                # once, and receives from the moment the interface is up.
                if e.errno == errno.ENETDOWN:
                    continue
                self.error = e  # raised by stop(): a dead capture must not read as zero frames
                return
            self.frames.append((time.monotonic_ns(), time.time_ns(), addr[2], with_tag(data, anc)))

    def start(self):
        self._thread.start()
        return self

    def stop(self, settle_s=0.3):
        time.sleep(settle_s)  # let the last frames cross the pair
        self._stop.set()
        self._thread.join()
        # The kernel's own count of frames this socket had no room for. A
        # full buffer is the one way a frame can be missed, so it fails the
        # run: a missed frame must not read as a frame that was never sent.
        _, dropped = struct.unpack("II", self.sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))
        self.sock.close()
        if self.error:
            raise self.error
        if dropped:
            raise RuntimeError(f"the capture socket dropped {dropped} frames")
        return self

    def arrived(self):
        """Frames that came in from the peer: not the ones this end sent."""
        return [f for f in self.frames if f[2] != PACKET_OUTGOING]

    def sent(self):
        return [f for f in self.frames if f[2] == PACKET_OUTGOING]


class Rig:
    """The two namespaces and the pair. `misconfigured` is C-11's negative
    control: the monitoring interface with IPv6 on, an IPv4 address and ARP,
    which must be seen to transmit. Otherwise `mon0` is set as a sensor's
    installer must set it: no IPv4 address, IPv6 off, ARP off, promiscuous.

    Both ends are made down. Open the capture, then call up(), so the frames
    an interface sends as it comes up are in the capture.

    lans=2 adds LAN B, `tap1` and `mon1`. `misconfigured` is True for every
    monitoring interface, or the names of the ones to misconfigure.

    mtu sets both ends of every pair (D4's N1 on #846). At the default,
    1500, the largest frame a pair carries is 1514 octets, or 1518 with a
    VLAN tag: a larger send is refused on the tap with EMSGSIZE, and veth
    drops a larger frame at the monitoring interface. A jumbo mirror
    port's frames, or a frame longer than the sensor's snap length, need a
    larger MTU.
    """

    def __init__(self, misconfigured=False, lans=1, mtu=None):
        tag = f"{os.getpid()}-{time.monotonic_ns() % 100000}"
        self.rig_ns, self.sensor_ns, self.misconfigured = f"otsec-rig-{tag}", f"otsec-sen-{tag}", misconfigured
        self.pairs = [(TAP, MON), (TAP_B, MON_B)][:lans]
        self.mtu = mtu
        mons = {m for _, m in self.pairs}
        self.noisy = mons if misconfigured is True else set(misconfigured or ())

    def __enter__(self):
        try:
            return self._make()
        except BaseException:
            self.__exit__()  # a set-up that failed part-way leaves no namespace behind
            raise

    def _make(self):
        sh("ip", "netns", "add", self.rig_ns)
        sh("ip", "netns", "add", self.sensor_ns)
        for ns in (self.rig_ns, self.sensor_ns):
            pin_forwarding(ns)  # before the pairs, so each takes conf/default's pins
        # Set before the pair exists, so each end starts with the setting.
        every = self.noisy == {m for _, m in self.pairs}
        for ns, off in ((self.rig_ns, 1), (self.sensor_ns, 0 if every else 1)):
            for scope in ("all", "default"):
                sysctl(ns, f"net.ipv6.conf.{scope}.disable_ipv6", off)
        for tap, mon in self.pairs:
            sh("ip", "-n", self.rig_ns, "link", "add", tap, "type", "veth", "peer", "name", mon, "netns", self.sensor_ns)
            sh("ip", "-n", self.rig_ns, "link", "set", tap, "arp", "off", "promisc", "on")
            if self.mtu:
                sh("ip", "-n", self.rig_ns, "link", "set", tap, "mtu", str(self.mtu))
                sh("ip", "-n", self.sensor_ns, "link", "set", mon, "mtu", str(self.mtu))
            if mon in self.noisy:
                if not every:
                    sysctl(self.sensor_ns, f"net.ipv6.conf.{mon}.disable_ipv6", 0)
                sysctl(self.sensor_ns, f"net.ipv4.conf.{mon}.arp_notify", 1)
                sh("ip", "-n", self.sensor_ns, "addr", "add", MON_TEST_ADDR if mon == MON else MON_B_TEST_ADDR, "dev", mon)
            else:
                sh("ip", "-n", self.sensor_ns, "link", "set", mon, "arp", "off", "promisc", "on")
        for ns in (self.rig_ns, self.sensor_ns):
            pin_forwarding(ns)
        check_forwarding(self.rig_ns, self.sensor_ns)
        return self

    def up(self):
        for tap, mon in self.pairs:
            sh("ip", "-n", self.rig_ns, "link", "set", tap, "up")
            sh("ip", "-n", self.sensor_ns, "link", "set", mon, "up")
        deadline = time.monotonic() + 5
        for _, mon in self.pairs:
            while "LOWER_UP" not in sh("ip", "-n", self.sensor_ns, "link", "show", mon):
                if time.monotonic() > deadline:
                    raise RuntimeError(f"{mon} never came up")
                time.sleep(0.02)

    def __exit__(self, *exc):
        for ns in (self.rig_ns, self.sensor_ns):
            subprocess.run(["ip", "netns", "del", ns], capture_output=True)

    def offloads(self):
        """Each monitoring interface's receive offloads as `ethtool -k`
        reports them, for the job's log beside the package versions (D4's
        N1 on #846): {interface: {feature: state}}, or why none could be
        read. A NIC's GRO or LRO merges segments before a packet socket
        sees them, which a veth pair does not show (H-30, S6)."""
        if not shutil.which("ethtool"):
            return "ethtool is not installed"
        out = {}
        for _, mon in self.pairs:
            text = sh("ip", "netns", "exec", self.sensor_ns, "ethtool", "-k", mon)
            out[mon] = dict(ln.strip().split(": ", 1) for ln in text.splitlines()
                            if ln.strip().split(": ", 1)[0] in OFFLOADS)
        return out

    def tc_egress_drop(self):
        """A clsact queueing discipline on mon0 with one egress filter that
        drops everything: the `tc` form of a host rule against sending. It
        sits in the queueing layer's egress hook, a different point from
        nftables' netdev egress hook, so it is measured on its own."""
        need("tc", "-n", self.sensor_ns, "qdisc", "add", "dev", MON, "clsact")
        need("tc", "-n", self.sensor_ns, "filter", "add", "dev", MON, "egress", "matchall", "action", "drop")

    def enslave_to_bridge(self, name="br0"):
        """Make mon0 a port of a bridge that has what mon0 itself lacks:
        IPv6, ARP and an IPv4 address. Nothing is changed on mon0 but its
        master. Call after up()."""
        ns = self.sensor_ns
        need("ip", "-n", ns, "link", "add", name, "type", "bridge")
        sysctl(ns, f"net.ipv6.conf.{name}.disable_ipv6", 0)
        sh("ip", "-n", ns, "addr", "add", MON_TEST_ADDR, "dev", name)
        sh("ip", "-n", ns, "link", "set", MON, "master", name)
        sh("ip", "-n", ns, "link", "set", name, "up")

    def stack_vlan(self, name="monv10", vid="10"):
        """Stack a VLAN device on mon0 that has what mon0 itself lacks:
        IPv6, ARP and an IPv4 address. Nothing is changed on mon0. Call
        after up(): an upper device comes up only on a lower one that is."""
        ns = self.sensor_ns
        need("ip", "-n", ns, "link", "add", "link", MON, "name", name, "type", "vlan", "id", vid)
        sysctl(ns, f"net.ipv6.conf.{name}.disable_ipv6", 0)
        sh("ip", "-n", ns, "addr", "add", MON_TEST_ADDR, "dev", name)
        sh("ip", "-n", ns, "link", "set", name, "arp", "on", "up")

    def stack_macvlan(self, name="mv0"):
        """Stack a macvlan on mon0 that has what mon0 itself lacks: IPv6,
        ARP and an IPv4 address, as stack_vlan() does. Nothing is changed
        on mon0. Call after up()."""
        ns = self.sensor_ns
        need("ip", "-n", ns, "link", "add", "link", MON, "name", name, "type", "macvlan")
        sysctl(ns, f"net.ipv6.conf.{name}.disable_ipv6", 0)
        sh("ip", "-n", ns, "addr", "add", MON_TEST_ADDR, "dev", name)
        sh("ip", "-n", ns, "link", "set", name, "arp", "on", "up")

    def bridge_lans(self, name="brlans"):
        """The broken rig of item 1's control: both monitoring interfaces
        made ports of one bridge, with no address, which carries a frame
        from one LAN into the other. Call after up()."""
        ns = self.sensor_ns
        need("ip", "-n", ns, "link", "add", name, "type", "bridge")
        for _, mon in self.pairs:
            sh("ip", "-n", ns, "link", "set", mon, "master", name)
        sh("ip", "-n", ns, "link", "set", name, "up")

    def mon0_own_settings(self):
        """mon0's own settings, the ones C-11's quiet arrangement sets: no
        IPv4 address, IPv6 off, ARP off. A master or an upper device leaves
        all three as they were."""
        ns = self.sensor_ns
        with in_ns(ns), open(f"/proc/sys/net/ipv6/conf/{MON}/disable_ipv6") as f:
            ipv6_off = f.read().strip() == "1"
        return {"ipv4_address": bool(sh("ip", "-n", ns, "-o", "-4", "addr", "show", "dev", MON).strip()),
                "ipv6_off": ipv6_off, "arp_off": "NOARP" in sh("ip", "-n", ns, "link", "show", MON)}

    def qdisc_drop_all(self):
        """A queue on mon0 that holds nothing, so the queueing layer drops
        every frame handed to it. It is the control for the bypass sender:
        a send that still leaves has skipped that layer."""
        sh("tc", "-n", self.sensor_ns, "qdisc", "replace", "dev", MON, "root", "pfifo", "limit", "0")

    def nft_egress_drop(self):
        """A netdev egress chain on mon0 that drops everything, as a host
        rule against sending would be written. Needs the nft binary."""
        rules = (f'table netdev c11 {{\n  chain out {{\n    type filter hook egress device "{MON}" priority 0; '
                 'policy drop;\n  }\n}\n')
        p = subprocess.run(["ip", "netns", "exec", self.sensor_ns, "nft", "-f", "-"], input=rules,
                           capture_output=True, text=True)
        if p.returncode:
            raise RuntimeError(f"nft: exit {p.returncode}: {p.stderr.strip()}")


def with_tag(data, anc):
    """The frame with the VLAN tag the kernel gave in PACKET_AUXDATA put
    back after the source MAC."""
    for level, kind, value in anc:
        if level == SOL_PACKET and kind == PACKET_AUXDATA and len(value) >= AUXDATA.size:
            status, _, _, _, _, tci, tpid = AUXDATA.unpack(value[:AUXDATA.size])
            if status & TP_STATUS_VLAN_VALID:
                tpid = tpid if status & TP_STATUS_VLAN_TPID_VALID else 0x8100
                return data[:12] + struct.pack("!HH", tpid, tci) + data[12:]
    return data


def marker_frame(tag):
    """A frame no protocol stack sends: a local experimental EtherType
    (0x88B5) from a locally administered MAC, carrying the tag."""
    body = b"otsec-rig:" + tag.encode()
    return bytes.fromhex("ffffffffffff" "020000000c11") + struct.pack("!H", 0x88B5) + body.ljust(46, b"\0")


def dhcp_discover(ns, ifname):
    """What a DHCP client left on the interface would send: one DISCOVER,
    through the host's own UDP stack. The negative control's stand-in for
    a client, since the runner need not have one installed."""
    pkt = struct.pack("!BBBBIHH4s4s4s4s16s192s4s", 1, 1, 6, 0, 0x0C110C11, 0, 0x8000, b"\0" * 4, b"\0" * 4, b"\0" * 4,
                      b"\0" * 4, bytes.fromhex("020000000c11"), b"", bytes([99, 130, 83, 99])) + bytes([53, 1, 1, 255])
    with in_ns(ns):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifname.encode())
        s.bind(("0.0.0.0", 68))
        s.sendto(pkt, ("255.255.255.255", 67))


def reach_neighbour(ns, addr="192.0.2.1"):
    """What any host with an address does: try to reach a neighbour, so
    the stack asks for it with ARP. One datagram to the discard port."""
    with in_ns(ns):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with s:
        s.sendto(b"otsec-rig", (addr, 9))


def arp_probe(target, src_mac="020000000c11"):
    """An ARP probe for `target` (RFC 5227: sender IP 0.0.0.0), broadcast
    from a locally administered MAC and padded to 60 octets. A Linux host
    answers it for any address it holds, on any interface that has ARP on
    (arp_ignore 0, the default)."""
    mac = bytes.fromhex(src_mac)
    arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, mac, b"\0" * 4, b"\0" * 6, socket.inet_aton(target))
    return (b"\xff" * 6 + mac + struct.pack("!H", 0x0806) + arp).ljust(60, b"\0")


def from_mon0(rig, stimulus, settle_s=1.0, tag="w2-end"):
    """What mon0 sends while `stimulus()` runs: a capture on tap0, the
    stimulus, a settle, then the rig's own marker from mon0, which the same
    capture must see once (as c11() does). Returns (the frames that arrived
    from mon0 but the marker, whether the marker was seen once). Call after
    up()."""
    cap = Capture(rig.rig_ns, TAP).start()
    time.sleep(0.2)
    stimulus()
    time.sleep(settle_s)
    marker = marker_frame(tag)
    end = packet_socket(rig.sensor_ns, MON)
    end.send(marker)
    end.close()
    cap.stop()
    arrived = [f[3] for f in cap.arrived()]
    return [d for d in arrived if d != marker], arrived.count(marker) == 1


def classify(frame):
    """A name for a frame the monitoring interface sent, for the report,
    read after any VLAN tags."""
    while struct.unpack("!H", frame[12:14])[0] in (0x8100, 0x88A8):
        frame = frame[:12] + frame[16:]
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype == 0x0806:
        return "arp"
    if ethertype == 0x86DD:
        return {135: "ipv6-neighbour-solicitation", 133: "ipv6-router-solicitation",
                143: "ipv6-mld-report"}.get(_icmp6_type(frame), "ipv6")
    if ethertype == 0x0800 and frame[23] == 17 and struct.unpack("!HH", frame[34:38]) == (68, 67):
        return "dhcp"
    return f"ethertype-0x{ethertype:04x}"


def _icmp6_type(frame):
    nxt, off = frame[20], 54
    if nxt == 0 and len(frame) > off + 8:  # hop-by-hop options, as MLD carries
        nxt, off = frame[off], off + 8 + frame[off + 1] * 8
    return frame[off] if nxt == 58 and len(frame) > off else -1


def c11(rig, frames, start_sensor=None, stop_sensor=None, replay=None, settle_s=1.0, frames_b=()):
    """One C-11 run (plan section 6): capture on tap0, bring both ends up,
    start the sensor, replay `frames` onto tap0, stop the sensor, and only
    then stop the capture. Returns what mon0 sent and what the replay sent.
    The verdict is the caller's: C-11 passes only on zero frames from mon0.

    The run ends with one marker frame that the rig itself sends from mon0,
    after the sensor has stopped. It is not counted in `from_mon0`, and
    `end_marker_seen` says whether the capture saw it: a zero count means
    something only if the same capture, in the same run, could see a frame
    from mon0 (D3 on #626).

    On a rig with two LANs the same holds for each port (item 1): tap1 is
    captured too, `frames_b` is replayed onto it after `frames`, mon1 sends
    its own marker, `from_mon1` is what mon1 sent, and `end_marker_seen`
    needs each marker, once, on its own LAN's tap.
    """
    caps = {tap: Capture(rig.rig_ns, tap).start() for tap, _ in rig.pairs}
    rig.up()
    handle = start_sensor() if start_sensor else None
    time.sleep(settle_s)  # what an interface sends on coming up, and a sensor on starting
    log = []
    for (tap, _), fr in zip(rig.pairs, (frames, frames_b)):
        out = packet_socket(rig.rig_ns, tap)
        log += replay(out, fr) if replay else [out.send(f.data) for f in fr]
        out.close()
    if stop_sensor:
        stop_sensor(handle)
    time.sleep(settle_s)
    markers = {mon: marker_frame("c11-end" if mon == MON else f"c11-end-{mon}") for _, mon in rig.pairs}
    for _, mon in rig.pairs:
        end = packet_socket(rig.sensor_ns, mon)
        end.send(markers[mon])
        end.close()
    for cap in caps.values():
        cap.stop()
    got = {"replayed": [f[3] for tap, _ in rig.pairs for f in caps[tap].sent()], "log": log, "kinds": set(),
           "end_marker_seen": True}
    for tap, mon in rig.pairs:
        arrived = [f[3] for f in caps[tap].arrived()]
        got[f"from_{mon}"] = [d for d in arrived if d != markers[mon]]
        got["kinds"] |= {classify(d) for d in got[f"from_{mon}"]}
        got["end_marker_seen"] &= arrived.count(markers[mon]) == 1
    got["kinds"] = sorted(got["kinds"])
    return got


def lan_problems(sent, seen):
    """Item 1's check on a rig with two LANs. `sent` is [(tap, frame bytes)]
    in send order; `seen` is {interface: [frame bytes that arrived there]},
    for both monitoring interfaces and both taps. Each monitoring interface
    must receive exactly what its own LAN's tap sent, in order and
    unchanged, and no tap may receive anything: a frame at a tap left a
    monitoring interface, whether it was sent there or crossed from the
    other LAN. Returns the problems; [] passes."""
    out = []
    for tap, mon in ((TAP, MON), (TAP_B, MON_B)):
        want = [d for t, d in sent if t == tap]
        got = seen.get(mon, [])
        if got != want:
            extra = [d for d in got if d not in want]
            missing = [d for d in want if d not in got]
            out.append(f"{mon} received {len(got)} frames for the {len(want)} {tap} sent: {len(missing)} missing, "
                       f"{len(extra)} not sent on its LAN" + ("" if extra or missing else ", out of order"))
        if seen.get(tap):
            out.append(f"{tap} received {len(seen[tap])} frames: a monitoring interface sent them, "
                       f"or they crossed from the other LAN")
    return out


def send_by_lan(rig, sent, settle_s=0.5):
    """Send each (tap, frame) of `sent` on its tap, in order, with a capture
    on every monitoring interface and every tap. Returns `seen` for
    lan_problems(), with `seen["refused"]` [(tap, octets, errno name)] for
    each send the kernel refused: lan_problems() then finds the frame
    missing. Call after up()."""
    caps = {mon: Capture(rig.sensor_ns, mon).start() for _, mon in rig.pairs}
    caps.update({tap: Capture(rig.rig_ns, tap).start() for tap, _ in rig.pairs})
    time.sleep(settle_s)
    socks = {tap: packet_socket(rig.rig_ns, tap) for tap, _ in rig.pairs}
    refused = []
    for tap, data in sent:
        try:
            socks[tap].send(data)
        except OSError as e:
            refused.append((tap, len(data), errno.errorcode.get(e.errno, str(e.errno))))
    for s in socks.values():
        s.close()
    for cap in caps.values():
        cap.stop(settle_s)
    seen = {name: [f[3] for f in cap.arrived()] for name, cap in caps.items()}
    seen["refused"] = refused
    return seen


def largest_frames(mtu, fill=b"A"):
    """The two largest frames a pair at this MTU carries: untagged, the MTU
    and the 14-octet header; and 802.1Q-tagged, 4 octets more. A local
    experimental EtherType, as marker_frame()."""
    head = bytes.fromhex("ffffffffffff" "020000000c11")
    return [head + struct.pack("!H", 0x88B5) + fill * mtu,
            head + struct.pack("!HHH", 0x8100, 10, 0x88B5) + fill * mtu]


def sha(data):
    return hashlib.sha256(data).hexdigest()
