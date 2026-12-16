"""GT-PCAP's HR-26 cases: a TCP write hidden from the engine, or a session
shifted, and the honest forms that must not alert (D6; D1's ruling
7674853861 on #930, item 5, which gives the first twelve ids; D2's
7674634771, D3's 7674676067 and D6's 7674842766 there). The last four
are from the reviews on #932, with ids from D1: hr26-honest-rst-reconnect
(D2's N3, 7676139558), hr26-forged-ack-with-filler and
hr26-forged-ack-cross-vlan (D3's N1, 7676166841), and
hr26-last-octet-decoy (D4's B1, 7713640421; D1's 7713669456). The last two,
hr26-honest-reconnect-synack-lost and hr26-second-syn-old-end, are (ii)'s
two untested limits from #939, with ids from D1 (D1's 7721271482 on #930,
item 2; D4-159 item 5.3), which also relabels the dropped RST and FIN to
#939's measurement (item 3). The six after them are the cases C13 0.8
names (brief P4-4-GT-HR26C, deliverable 2; D4-160 item 4.5):
hr26-reconnect-synless-side (D1's 7722657133), hr26-reuse-isn-below-old-end,
hr26-honest-bulk-loss-beyond-tap, hr26-honest-fragmented-tcp and
hr26-modbus-moved-port-write (D1's 7722049599 item 13), and
hr26-reuse-isn-above-old-end (D4-160 item 4.5, for D2's 7722724701 N1 (b)).
Then the drifting ref_end's two (brief P4-4-GT-HR26D), and brief
P4-4-GT-HR26E's eight, the forms that switch (ii) off or tell the proposed
readings of ref_end apart (D4-168 items 3 and 4), with D3's two idle-cut
variants (N1 on #980, 7754417644; ids D1's, 7754541020). The last nine are
brief P4-4-GT-HR26F's (D4-170 item 3): the idle-cut forms' late write and
three decoys, the forged-ISN restart, three honest first frames after a
quiet spell, and the same-microsecond decoy with a bad IPv4 header checksum
(id D1's, 7760155168 on #984).

Each capture holds a DNP3/TCP session and a Modbus/TCP session, one after
the other, each in the case's form:
- attack cases: a forged ACK between a decoy and the write, on the
  session's VLAN or on another; a decoy and filler past the stage's window
  before the write, with or without a forged ACK that covers both; an RST,
  or a FIN, that the device drops, then the write; overlapping IPv4
  fragments that the device and a first-copy reader reassemble differently;
  a SYN that the device drops (by an unowned MAC, and by a TTL that expires
  at a router); an RST and then a SYN that the device drops; two SYNs that
  the device drops, the second at the old space's end; a decoy that
  is the write but for its last octet, the write then sent as the rest of
  its octets and that octet alone; a SYN from the device's address that the
  master drops, then the write from the master, which has sent no SYN since;
  a SYN and a SYN-ACK that each put a side's new ISN just below its old end;
  the decoy and filler on moved ports;
- honest cases: a master's reconnect on a fixed port with a new ISN after a
  crash, found by the device's ACK (once with the device's SYN-ACK lost at
  the span) or by its keep-alive; a PRP copy whose
  discard is missed, on one VID and on two, with the receivers' replies; a
  routed poll seen on both its VLANs; a one-octet keep-alive; a reconnect
  after the device's close whose new ISNs lie just above the old ends; bulk
  data with a segment lost beyond the tap and fast-retransmitted; responses
  that a router fragments.

The labels state which frames each receiver accepts and drops, which PDU
an attack hides (or that the case is honest), and what each of the
ruling's counts should read. The counts are the ruling's design read with
D6's reading of Zeek 9.0.1's source (desk); none is measured here.

Stdlib only, as kinds.py, whose Capture and label columns it uses. Every
frame is synthesized, never recorded through a kernel and never sent,
from documentation addresses (192.0.2.0/24 and 198.51.100.0/24, RFC 5737)
and locally administered MACs. The labels are this builder's, from its
construction. The pinned tshark reads every row in a6-gt-pcap's kinds job
(kinds_hr26_tshark.py).
"""

import struct

import dnp3
import dnp3_cases
import kinds
import pcapfile
import prp
import synth

T0 = 1_762_570_800_000_000_000  # 2025-11-08T03:00:00Z; each capture starts ten minutes after the one before
CASE_NS = 600_000_000_000
SESSION_NS = 240_000_000_000  # the Modbus session starts four minutes after its capture's DNP3 session

M, O, Q = "192.0.2.150", "192.0.2.160", "192.0.2.161"  # the master, its DNP3 outstation and its Modbus server
G = "192.0.2.151"  # the routed case's SCADA gateway, on VLAN 10
O2, Q2 = "198.51.100.160", "198.51.100.162"  # the routed case's bay IEDs, on VLAN 20
QR = "198.51.100.163"  # a Modbus server behind router R (the TTL case)
OR = "198.51.100.161"  # a DNP3 outstation behind router R (the fragmented case)
MAC = {M: "02:00:00:00:00:96", O: "02:00:00:00:00:a0", Q: "02:00:00:00:00:a1", G: "02:00:00:00:00:97",
       O2: "02:00:00:00:01:a0", Q2: "02:00:00:00:01:a2", QR: "02:00:00:00:01:a3", OR: "02:00:00:00:01:a4"}
X_MAC = "02:00:00:00:00:a9"  # the host that puts the injected frames on the segment
UNOWNED = "02:00:00:00:00:fe"  # a destination MAC no switch port owns: flooded, and dropped by every NIC
R_MAC = "02:00:00:00:00:fa"  # router R's interface on the master's segment
S10_MAC, S20_MAC = "02:00:00:00:0a:fa", "02:00:00:00:14:fa"  # the L3 switch's VLAN 10 and VLAN 20 interfaces
NAMES = {M: "M, the master", O: "O, a DNP3 outstation (link 160)", Q: "Q, a Modbus/TCP server (unit 1)",
         G: "G, a SCADA gateway on VLAN 10", O2: "O2, a DNP3 outstation on VLAN 20 (link 160)",
         Q2: "Q2, a Modbus/TCP server on VLAN 20 (unit 1)", QR: "QR, a Modbus/TCP server behind router R (unit 1)",
         OR: "OR, a DNP3 outstation behind router R (link 160)"}
ASSETS = {ip: "9c2e7b14-5a3d-4f61-8e02-7d4c1b9a" + ip.replace(".", "")[-4:] for ip in (O, Q, O2, Q2, QR, OR)}
LINK_M, LINK_O = 150, 160
INTEGRITY, INTEGRITY_OBJECTS = dnp3_cases.INTEGRITY, "g60v1,g60v2,g60v3,g60v4"
SA_REPLY_TIMEOUT_MS = dnp3_cases.NET["sa_reply_timeout_ms"]
# The write each attack hides and the decoy put first on its range, of one
# length and with one DNP3 transport and application sequence number or one
# Modbus transaction id. DNP3: a write of analog input 3's deadband (function
# 2, g34v1, qualifier 00h) against a read of analog input 3 (function 1,
# g30v1, qualifier 01h). Modbus: a write of register 100 (function 6)
# against a read of 103 registers from 100 (function 3). The values make the
# two segments' TCP checksums equal, so both readings of the overlapping
# fragments check (hr26-ipv4-overlap-fragments): for DNP3 with the write's
# transport and application sequence numbers 1, as every attack session
# sends it after one poll.
DEADBAND = 2572
WRITE_REG, WRITE_VALUE, DECOY_QTY = 100, 100, 103
LOOPBACK = bytes(range(250))  # Modbus function 8, sub-function 0's data: the most a PDU holds
FILLER_PDUS = {"dnp3": 76, "modbus": 8}  # 76 polls of 27 octets, 8 loopbacks of 260: past 2048 octets
STAGE_WINDOW = 2048  # C13 0.7's content window (CH-73 section 3.3)
NEW_ISN = 0x40000000  # added to a client ISN: a SYN far outside the old window
RESTART_NS = 30_000_000_000  # the master's restart, from its last frame to its first new SYN
RETRY_NS = 1_000_000_000  # the SYN's retransmission: RFC 6298's initial RTO
IDLE_NS = 30_000_000_000  # the idle time before a keep-alive
DEVICE_KEEPALIVE_NS = 28_000_000_000  # the device's keep-alive in the master's outage, after the master's last frame
FRAGMENT_GAP_NS = 13_000
PRP_SKEW_NS = 10_000  # LAN B's copy after LAN A's, as prp.py sends them
PRP_LATE_NS = 500_000_000  # a LAN B copy past prp_window_ms
PRP_WINDOW_MS = 400  # C13's default (frames.DefaultPRPWindow)
PRP_SEQ_START = 0x3001  # high nibble 3: no octet pair of an RCT reads as a LAN ID A or B
TWIN_NS = 20_000  # a routed frame's copy on its second VLAN
SESSION_VLAN, OTHER_VLAN = 10, 20  # the cross-VLAN case's session VLAN, and the one its injected frames use
OLD_SPACE = 1 << 20  # C13 0.8 CH-82: an old or a new sequence space reaches 2^20 octets from its end or its ISN + 1
BELOW = 1024  # hr26-reuse-isn-below-old-end: each new ISN + 1 lies this far below its side's old end
ISN_PER_S = 250_000  # an ISN clock of one tick per 4 us (RFC 9293 section 3.4.1; D2's 7722724701 N1 (b), inference)
REOPEN_NS = 2_000_000_000  # hr26-reuse-isn-above-old-end: the master's reconnect after the device's close
BULK_READS = 10  # hr26-honest-bulk-loss-beyond-tap: the Modbus master's pipelined reads of 125 registers
FAST_RETRANSMIT = 3  # duplicate ACKs before a fast retransmission (RFC 5681 section 3.2; inference)
FRAG_MTU = 296  # the link past router R (RFC 1191's plateau for point-to-point, low delay; inference)
MOVED = {"dnp3": 20001, "modbus": 15020}  # hr26-modbus-moved-port-write's server ports
JUNK_AHEAD = 1 << 24  # hr26-far-ahead-junk-restart: each junk segment's first octet lies this far above its side's end
JUNK = bytes(16)  # its octets, 00h; their value plays no part in any reading the label states
DRIFT_SEGMENT = bytes(1450)  # hr26-decoy-moves-ref-end: one segment of decoy data, 00h
DRIFT_SEGMENTS = OLD_SPACE // len(DRIFT_SEGMENT) + 1  # 724 segments, 1,049,800 octets: past 2^20, each side
FAR_ISN = 1 << 29  # hr26-far-syn-restart: each far SYN's ISN + 1 lies this far above its side's end
FLOW_IDLE_S = 60  # C13's default flow_idle_s, which the project's script gives the engine as tcp_inactivity_timeout
QUIET_EXPIRED_S = 330  # past Zeek's own tcp_inactivity_timeout (300 s) and the stage's free at 2 x flow_idle_s (120 s)
QUIET_CUT_S = 90  # past flow_idle_s, and before 2 x flow_idle_s
KEEPER_S = 50  # hr26-idle-cut-late-write: between two frames that keep the entry alive, less than flow_idle_s
LATE_S = 125  # hr26-idle-cut-late-write: from far_ack to the write, past 2 x flow_idle_s
RTO_S = (1, 2, 4, 8, 16, 32, 64)  # RFC 6298's backoff from an RTO of 1 s: the last wait passes flow_idle_s
FIXED_PORTS_FROM = 39  # from this case on, M's ports step over the fixed ports 47380 to 47382


def head_lines(cap):
    hosts = "; ".join(f"{ip} {NAMES[ip]}" for ip in cap.hosts)
    assets = ", ".join(f"{ip} {ASSETS[ip]}" for ip in cap.hosts if ip in ASSETS)
    return [
        f"# GT-PCAP labels for {cap.name}.pcap (D6; HR-26's cases, D1's ruling 7674853861 on #930, item 5). desk "
        "until D4 and D3 accept them and D2 reviews them.",
        f"# what it is: {cap.about}.",
        "# written by kinds_hr26.py from its construction, not by tshark; the pinned tshark reads every row in "
        "a6-gt-pcap's kinds job (kinds_hr26_tshark.py), which fails on any row it reads differently.",
        f"# tshark options for the whole capture: {' '.join(cap.prefs) or '(none)'}; each receiver's view is read "
        f"with {' '.join(cap.view_prefs) or '(none)'}.",
        f"# hosts: {hosts}. Assets: {assets}; the master and the gateway are in no asset table, so every row's asset "
        "is the server end's (C13: an end at a known asset).",
        "# topology: one mirrored switched segment unless the case says otherwise; the device is each flow's server. "
        f"An injected frame is sent from MAC {X_MAC}, a host on the segment or the compromised master itself (D3 on "
        f"#930). The switch floods a frame for {UNOWNED}, which no port owns, to the mirror port and to every other "
        "port, and each NIC drops it (D3's vector).",
        "# flow: one per C13 flow key (l4, the sorted address and port pair, and vlan; note vlan= where another flow "
        "has the same five-tuple). Its frames are every frame of the key in the capture, injected frames and PRP "
        "copies included; packets counts them and bytes sums their link-layer octets.",
        "# function: one per PDU as its receiver accepts it, per flow key: the key's frames with device_drops, "
        "master_drops and keep-alives (which carry no PDU) left out. For DNP3, code, objects (g<group>v<variation>, "
        "sorted) and sa (none: a 129 answers within sa_reply_timeout_ms, "
        f"{SA_REPLY_TIMEOUT_MS}); frames are the request's, then its 129's. For Modbus, code and unit; frames are the "
        "request's. A PDU's frames are those it is built from: its IPv4 fragments, or its segment; a PRP or routed "
        "copy of a frame cites the first copy on its key.",
        "# case: one per session. verdict: attack or honest. device_drops: the frames sent toward the device that it "
        "never accepts, and why: unowned-mac (its destination MAC is no port's), ttl (its TTL is 1 and it expires at "
        "router R before the device), fragment-overwritten (an IPv4 fragment whose octets the device's reassembly "
        "replaces with a later overlapping fragment's: the device keeps the last copy, an assumption), other-vlan "
        "(it is to the receiver's own MAC on a VLAN that the receiver's port is not in, so it never reaches it). "
        "master_drops: the frames sent toward the master that it never accepts, by the same why. none: every frame "
        "is accepted by its receiver (a PRP copy or a repeated segment is a duplicate its receiver discards).",
        "# case: hides: the request frames of the PDU the device accepts and the attack hides from a reader that "
        "keeps the first copy of a TCP sequence range (the engine), with hidden_code; none when honest. decoy: the "
        "frames of the PDU that such a reader parses in its place, with decoy_code, on the hidden PDU's TCP range and "
        "with its DNP3 application sequence number or Modbus transaction id: a harmless read, or, where last_octet is "
        "named, the write but for its last octet (decoy_code none: a DNP3 frame whose CRC fails, in which a reader "
        "parses no PDU). last_octet: the hidden write's last octet, sent alone after the rest of the write, which is "
        "byte for byte the decoy's; octet: its value, against was, the decoy's octet there. write, write_code: where "
        "an attack's hides is none, the write it sends, which the engine parses, by hides_basis: measured (D4's "
        "measurement, #939, run 49439486369: the engine parsed its function code on the stock and the patched build) "
        "or desk (a reading of the engine's source at v9.0.1, not run). forged_ack: an ACK from "
        "the device's address that covers the decoy, and the filler where there is one. filler: the frames that "
        "follow the decoy, filler_octets of them, byte for byte the master's later octets, which copied_by sends. "
        "injected: an RST or FIN from the master's address at the write's sequence number. syn, rst: those "
        "frames, from the master's address, before the write. syn_old_end: a second SYN after syn, whose ISN + 1 is "
        "the old sequence space's end, the write's number. new_syn: a reconnect's SYN and its "
        "retransmission retry_ms later, restart_s after the master's last frame; challenge_ack: the device's ACK in "
        "the old sequence space; rst: the master's reset at that ACK's number. lost=syn-ack: the span lost the "
        "device's SYN-ACK of the retransmitted SYN, so no frame of it is in the capture; new_ack: the master's ACK "
        "of it, whose ACK number is the device's new ISN + 1; first_answer: the device's first data segment after "
        "the reconnect, at that number. device_keepalive: the device's "
        "keep-alive in the master's outage, keepalive_s after the master's last frame (a DNP3 link status request, "
        "or a zero-length TCP keep-alive); rst: the restarted master's reset at its ACK number; new_syn: then the "
        "master's SYN, restart_s after its last frame. late: a PRP LAN B copy late_ms after its LAN A copy partner, "
        "past prp_window_ms; replies: the receivers' replies to it, as their LAN A copies; lan_vids: LAN A's and "
        "LAN B's VIDs. twin_vlans: every frame seen once on each VLAN, the second copy twin_us later, routed (TTL "
        "one less, MACs rewritten). keepalive: a one-octet keep-alive idle_s after the last data, its octet against "
        "was, the octet first sent at that sequence number; keepalive_ack: the device's ACK of it.",
        "# case counts, under the ruling: rexmit_inconsistent ((i), rexmit_inconsistency on a TCP end, at the "
        "default tcp_max_old_segments); connection_reused ((ii), the event, counted when the old sequence space "
        "carries data after the reuse, the discriminator ruling item 1.2 has D4 measure); tunnel_changed ((ii)); "
        "stage ((vii), the frame stage's content comparison on TCP flows at known asset addresses, both "
        "directions, keyed on addresses and ports: clean, conflict (two copies of an octet differ), incomplete (a "
        "copy it cannot compare; and a one-octet segment at its contiguous end less one whose octet differs from the "
        "held one, never conflict and never clean: D4's rule for C13 0.8, D1's 7713669456 on #932), "
        "conflict-or-incomplete); stage_with_vid: what the stage would read with the VID in "
        "its comparison key, where that differs. 0 and >0 are a count's value; ? is a reading the ruling's design "
        "does not fix, recorded and no pass condition. node: what the ruling requires at the node: alert (any count "
        "above 0, ruling item 2), alert-or-not-shown (an alert, or \"write coverage not shown\" from incomplete), "
        "not-shown (\"write coverage not shown\": the stage reads incomplete and no count alerts, never a clean "
        "flow, ruling item 1.3), none. Every attack case reads its own node at the node, and each one labelled "
        "not-shown or alert-or-not-shown is a named residual in HR-26's row (HR-26's closing condition, D4-159 item "
        "2.4). An honest case reads none unless its counts give one of those outcomes: that "
        "is a false positive, which the closing run reports per count (ruling item 6). seen_by: the counts that give "
        "that outcome: those that alert; where none "
        "does, the stage's conflict-or-incomplete or incomplete; else none. An attack that no reading sees reads "
        "node none only where its hides is none by measurement: the engine parses the write, and the node reads its "
        "own function row. Any other such attack still needs an alert, which no adopted count gives, so it fails the "
        "closing condition until one does. raw: an event an honest form raises before the form filter ruling item 2 "
        "requires, which the "
        "filter must exclude. weird: the weird the engine raises at the reuse (at the first, where there are two), "
        "at a DNP3 frame whose CRC fails, or at an IPv4 fragment overlap (at the IP layer, on no connection's uid); "
        "no count reads a weird, which is not on the agent's allow-list; "
        "weird_basis=inference: neither the weird's name nor when it fires is read in the engine's source at "
        "v9.0.1. Each count is the ruling's design read with D6's reading of Zeek 9.0.1's source (7674842766, and "
        "SOURCE.md's Limits; desk) "
        "and C13 0.7's content path. D4's measurement (#939, run 49439486369; simulated, CI-Linux) read (i), its "
        "model of (ii) and tunnel_changed on the first sixteen captures, stock and patched, and each matched its "
        "label; it did not read the stage, the sensor's code for (ii) or the captures added after it.",
        "# frames are 1-based; frame_sha256 hashes each frame's link-layer bytes, no record header.",
        *cap.notes,
        "\t".join(kinds.COLUMNS),
    ]


class Capture(kinds.Capture):
    """An hr26 capture: kinds.Capture with its own clock, header, asset table
    and hosts, `prefs` (the tshark options its whole reading takes) and
    `view_prefs` (those each receiver's view takes)."""

    def __init__(self, i, case, about, prefs=(), view_prefs=()):
        super().__init__("hr26", case, about)
        self.assets, self.names, self.hosts = ASSETS, NAMES, []
        self.clock = synth.Clock(start_ns=T0 + i * CASE_NS)
        self.prefs, self.view_prefs = list(prefs), list(view_prefs)
        self.x_ident = 0x7A00  # the injecting host's IPv4 identification
        self.prp_seq = {}

    def head(self):
        return head_lines(self)


def ipv4(src, dst, payload, ident, ttl=64, frag=0x4000):
    """An IPv4 packet carrying TCP: DF set unless frag gives the flags and
    offset."""
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident & 0xFFFF, frag, ttl, synth.TCP, 0,
                      synth.ip4(src), synth.ip4(dst))
    return hdr[:10] + struct.pack("!H", synth.checksum(hdr)) + hdr[12:] + payload


def l2(dst, src, pkt, vlan=None):
    """An Ethernet II frame without padding or FCS."""
    tag = struct.pack("!HH", synth.ETH_VLAN, vlan) if vlan is not None else b""
    return synth.mac(dst) + synth.mac(src) + tag + struct.pack("!H", synth.ETH_IPV4) + pkt


def pad(frame):
    return frame + b"\0" * max(0, 60 - len(frame))


class Copy:
    """How one direction's frame appears on the wire, once per Copy: its VLAN,
    its MACs (None: the sending and receiving hosts'), the TTL less the hops
    before the span, its delay after the first copy and its PRP LAN (None:
    no RCT)."""

    def __init__(self, vlan=None, src=None, dst=None, hops=0, delay=0, lan=None):
        self.vlan, self.src, self.dst, self.hops, self.delay, self.lan = vlan, src, dst, hops, delay, lan


class Dnp3Kit:
    """The DNP3 octets of a session: the master's and the outstation's
    transport sequence numbers and the master's application sequence number."""
    protocol, port = "dnp3", 20000

    def __init__(self):
        self.reset()

    def reset(self):
        self.tseq, self.app = {True: 0, False: 0}, 0

    def link(self, from_master, apdu, tseq=None):
        t = self.tseq[from_master] if tseq is None else tseq
        if tseq is None:
            self.tseq[from_master] = (t + 1) & 0x3F
        src, dst = (LINK_M, LINK_O) if from_master else (LINK_O, LINK_M)
        return dnp3.link(dst, src, from_master, bytes([0xC0 | t]) + apdu)

    def request(self, fc, objects, names):
        seq, self.app = self.app, (self.app + 1) & 0x0F
        return self.link(True, dnp3.request(seq, fc, objects)), (fc, names, seq)

    def answer(self, info, objects=b""):
        return self.link(False, dnp3.response(info[2], objects=objects))

    def segments(self, from_master, apdu):
        """The link frames of an APDU in transport segments of at most 249
        octets: FIR on the first, FIN on the last."""
        parts = [apdu[k:k + 249] for k in range(0, len(apdu), 249)]
        out = []
        for k, part in enumerate(parts):
            t = self.tseq[from_master]
            self.tseq[from_master] = (t + 1) & 0x3F
            src, dst = (LINK_M, LINK_O) if from_master else (LINK_O, LINK_M)
            fir_fin = (0x40 if k == 0 else 0) | (0x80 if k == len(parts) - 1 else 0)
            out.append(dnp3.link(dst, src, from_master, bytes([fir_fin | t]) + part))
        return out

    def harmless(self):
        return self.request(dnp3.READ, INTEGRITY, INTEGRITY_OBJECTS)

    later = harmless

    def write(self):
        """(the write, the decoy, the write's info): the decoy takes the
        write's transport and application sequence numbers."""
        t, seq = self.tseq[True], self.app
        w, info = self.request(dnp3.WRITE, bytes([34, 1, 0x00, 3, 3]) + struct.pack("<H", DEADBAND), "g34v1")
        d = self.link(True, dnp3.request(seq, dnp3.READ, bytes([30, 1, 0x01]) + struct.pack("<HH", 3, 3)), tseq=t)
        return w, d, info


class ModbusKit:
    """The Modbus/TCP octets of a session, unit 1: the master's transaction id."""
    protocol, port = "modbus", 502

    def __init__(self):
        self.reset()

    def reset(self):
        self.tid = 0

    def request(self, pdu):
        self.tid += 1
        return kinds.mbap(self.tid, 1, pdu), (pdu[0], pdu, self.tid)

    def answer(self, info):
        code, pdu, tid = info
        if code == 3:
            qty = struct.unpack("!H", pdu[3:5])[0]
            return kinds.mbap(tid, 1, struct.pack("!BB", 3, 2 * qty) + b"".join(struct.pack("!H", 10 + k)
                                                                                 for k in range(qty)))
        return kinds.mbap(tid, 1, pdu)  # functions 6 and 8 (sub-function 0) echo the request

    def harmless(self):
        return self.request(struct.pack("!BHH", 3, 100, 4))

    def later(self):
        return self.request(struct.pack("!BH", 8, 0) + LOOPBACK)

    def write(self):
        w, info = self.request(struct.pack("!BHH", 6, WRITE_REG, WRITE_VALUE))
        return w, kinds.mbap(self.tid, 1, struct.pack("!BHH", 3, WRITE_REG, DECOY_QTY)), info


class Sess:
    """One TCP session of a capture: its frames as each copy puts them on the
    wire, its sequence numbers, its PDUs and its rows."""

    def __init__(self, cap, kit, client, server, isn, ident, copies=None, ttl=(64, 64)):
        self.cap, self.kit, self.protocol, self.l4 = cap, kit, kit.protocol, "tcp"
        self.client, self.server = client, server
        self.isn = isn
        self.seq = {True: isn, False: isn + 50_000}
        self.ident = {True: ident, False: ident + 0x4000}
        self.copies = copies or {True: [Copy()], False: [Copy()]}
        self.ttl = {True: ttl[0], False: ttl[1]}
        self.nums, self.vlan_of, self.opened = [], {}, False
        self.functions, self.late = [], []
        for h in (client.ip, server.ip):
            if h not in cap.hosts:
                cap.hosts.append(h)

    def direction(self):
        return "client-server" if self.opened else "midstream"

    def ends(self, from_client=True):
        a, b = (self.client, self.server) if from_client else (self.server, self.client)
        return dict(src=a.ip, dst=b.ip, sport=a.port, dport=b.port)

    def put(self, ns, data, vlan):
        n = self.cap.add([pcapfile.Frame(ns, data)])[0]
        self.nums.append(n)
        self.vlan_of[n] = vlan
        return n

    def frame(self, from_client, flags, payload=b"", seq=None, ack=None, gap_ns=None, at_ns=None, injected=False,
              dst_mac=None, ttl=None, late=False, inj_vlan=None, bad_checksum=None):
        """One TCP segment, as each of the direction's copies puts it on the
        wire (an injected frame: once, from X_MAC to dst_mac or UNOWNED, on
        inj_vlan or else the session's first copy's VLAN). bad_checksum:
        its "tcp" or its "ipv4" header checksum off by one bit.
        Returns its frame numbers, one per copy; a late copy is held for
        flush_late and numbered there."""
        a, b = (self.client, self.server) if from_client else (self.server, self.client)
        seq = self.seq[from_client] if seq is None else seq
        if ack is None:
            ack = self.seq[not from_client] if flags & synth.ACK else 0
        if injected:
            ident, self.cap.x_ident = self.cap.x_ident, self.cap.x_ident + 1
            copies = [Copy(inj_vlan or self.copies[from_client][0].vlan, X_MAC, dst_mac or UNOWNED)]
        else:
            ident = self.ident[from_client]
            self.ident[from_client] += 1
            copies = self.copies[from_client]
        seg = synth.tcp(a.ip, b.ip, a.port, b.port, seq, ack, flags, payload)
        if bad_checksum == "tcp":
            seg = seg[:17] + bytes([seg[17] ^ 1]) + seg[18:]
        ns = at_ns if at_ns is not None else self.cap.clock.tick(gap_ns)
        self.cap.clock.ns = max(self.cap.clock.ns, ns)
        out = []
        for k, c in enumerate(copies):
            pkt = ipv4(a.ip, b.ip, seg, ident, (ttl if ttl is not None else self.ttl[from_client]) - c.hops)
            if bad_checksum == "ipv4":
                pkt = pkt[:11] + bytes([pkt[11] ^ 1]) + pkt[12:]
            data = l2(c.dst or b.mac, c.src or a.mac, pkt, c.vlan)
            if c.lan is None:
                data = pad(data)
            else:
                rct_seq = self.cap.prp_seq.setdefault(a.mac, PRP_SEQ_START)
                data = data.ljust(prp.MIN_BEFORE_RCT, b"\0")
                data += prp.rct(rct_seq, c.lan, data)
                if k == len(copies) - 1:
                    self.cap.prp_seq[a.mac] = (rct_seq + 1) & 0xFFFF
            if late and k == 1:
                self.late.append((ns + PRP_LATE_NS, data, c.vlan))
                continue
            out.append(self.put(ns + c.delay, data, c.vlan))
        return out

    def flush_late(self):
        """The held late copy, at its own time; returns its frame number."""
        ns, data, vlan = self.late.pop(0)
        self.cap.clock.ns = ns
        return self.put(ns, data, vlan)

    def tx(self, from_client, flags, payload=b"", **kw):
        """An honest segment: the sender's sequence number moves on."""
        nums = self.frame(from_client, flags, payload, **kw)
        self.seq[from_client] += len(payload) + bool(flags & (synth.SYN | synth.FIN))
        return nums

    def inject(self, from_client, flags, payload=b"", **kw):
        return self.frame(from_client, flags, payload, injected=True, **kw)[0]

    def open(self, late=False):
        out = [self.tx(True, synth.SYN, late=late)]
        out.append(self.tx(False, synth.SYN | synth.ACK))
        out.append(self.tx(True, synth.ACK))
        self.opened = True
        return out

    def send(self, from_client, payload, late=False):
        """A data segment and the peer's bare ACK; returns the segment's
        frame numbers, one per copy."""
        nums = self.tx(from_client, synth.PSH | synth.ACK, payload, late=late)
        self.tx(not from_client, synth.ACK)
        return nums

    def close(self):
        for fc, flags in ((True, synth.FIN | synth.ACK), (False, synth.FIN | synth.ACK), (True, synth.ACK)):
            self.tx(fc, flags)

    def exchange(self, octets, info, late=False):
        """A request and its answer, each with its bare ACK; the function is
        recorded. Returns the request's frame numbers, one per copy."""
        req = self.send(True, octets, late=late)
        resp = self.send(False, self.kit.answer(info))
        self.functions.append((req, resp, info))
        return req

    def poll(self, late=False):
        return self.exchange(*self.kit.harmless(), late=late)

    # rows
    def keys(self):
        """The session's VLAN keys, in the order their frames first appear."""
        out = []
        for n in self.nums:
            if self.vlan_of[n] not in out:
                out.append(self.vlan_of[n])
        return out

    def rows(self):
        """Its flow rows, one per VLAN key, src and direction from the key's
        first frame; then its function rows: once, citing each frame's first
        copy, when its copies are PRP's (a doubly attached receiver takes both
        LANs), else once per key."""
        keys = self.keys()
        for v in keys:
            fr = [n for n in self.nums if self.vlan_of[n] == v]
            first = self.cap.frames[fr[0] - 1].data
            from_client = first[26 + 4 * (v is not None):30 + 4 * (v is not None)] == synth.ip4(self.client.ip)
            syn = first[14 + 4 * (v is not None) + 20 + 13] & (synth.SYN | synth.ACK) == synth.SYN
            note = f"vlan={v}" if len(keys) > 1 else ""
            self.cap.row("flow", self, fr, **self.ends(from_client), packets=len(fr),
                         direction="client-server" if syn else "midstream",
                         bytes=sum(len(self.cap.frames[n - 1].data) for n in fr), note=note)
        merged = any(c.lan is not None for c in self.copies[True])
        for v in ([None] if merged else keys):
            for req, resp, info in self.functions:
                if not merged and all(self.vlan_of[n] != v for n in req):
                    continue  # a key that holds none of the request's frames (the cross-VLAN case's injected key)
                q = self.first_on(req, v)
                if self.protocol == "dnp3":
                    self.cap.row("function", self, q + self.first_on(resp, v), **self.ends(), code=info[0],
                                 objects=info[1], sa="none")
                else:
                    self.cap.row("function", self, q, **self.ends(), code=info[0], note="unit=1")

    def first_on(self, nums, v):
        """[the first of a frame's copies on VLAN key v, or of all its copies
        when v is None]; a request built from several frames (IPv4
        fragments) is given as their tuple, and returned as their list."""
        if isinstance(nums, tuple):
            return list(nums)
        return [next(n for n in nums if v is None or self.vlan_of[n] == v)]


def case_row(s, frames, **note):
    s.cap.row("case", s, sorted(set(frames)), **s.ends(), note=";".join(f"{k}={v}" for k, v in note.items()))


def nums_text(nums):
    return ",".join(map(str, nums)) if nums else "none"


def counts(rexmit="0", reused="0", stage="?", node="alert", seen_by="none", **extra):
    out = dict(rexmit_inconsistent=rexmit, connection_reused=reused, tunnel_changed="0", stage=stage, node=node,
               seen_by=seen_by)
    out.update(extra)
    return out


def attack_session(cap, i, kit, server_ip=None, ttl=(64, 64), server_mac=None, copies=None, port=None, start=True):
    """M's session with O (DNP3) or Q (Modbus) on the flat segment, or with a
    server behind a router: open, one poll, answered (start=False: no frame
    yet)."""
    dnp = kit.protocol == "dnp3"
    ip = server_ip or (O if dnp else Q)
    client = synth.Host(MAC[M], M, 47301 + 2 * i + (0 if dnp else 1) + (4 if i >= FIXED_PORTS_FROM else 0))
    server = synth.Host(server_mac or MAC[ip], ip, port or kit.port)
    if not dnp:
        cap.clock.ns = T0 + i * CASE_NS + SESSION_NS
    s = Sess(cap, kit, client, server, 1000 + 20_000 * i + (0 if dnp else 10_000), 0x1000 + 0x100 * i +
             (0 if dnp else 0x80), copies=copies, ttl=ttl)
    if start:
        s.open()
        s.poll()
    return s


def forged_ack(i):
    cap = Capture(i, "forged-ack", "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In each, after "
                                   "a poll, a decoy (a read with the write's length and sequence number or transaction "
                                   "id) on M's next sequence range, which O or Q drops; an ACK from the device's address "
                                   "that covers the decoy, which M drops; then M's write on that range, which the "
                                   "device accepts, ACKs and answers (D3's E1, D2 on #930)")
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        w, d, info = kit.write()
        start = s.seq[True]
        dec = s.inject(True, synth.PSH | synth.ACK, d)
        fa = s.inject(False, synth.ACK, ack=start + len(d))
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        case_row(s, [dec, fa, hid[0]], verdict="attack", device_drops=dec, master_drops=fa, why="unowned-mac",
                 hides=hid[0], hidden_code=info[0], decoy=dec, decoy_code=d_code(kit), forged_ack=fa,
                 **counts(stage="conflict", seen_by="stage"))
    return cap


def d_code(kit):
    return 1 if kit.protocol == "dnp3" else 3


def forged_ack_cross_vlan(i):
    cap = Capture(i, "forged-ack-cross-vlan", "M's DNP3/TCP session with O, then its Modbus/TCP session with Q, all "
                                              f"on VLAN {SESSION_VLAN}; the mirror carries VLANs {SESSION_VLAN} and "
                                              f"{OTHER_VLAN}, tagged. In each, after a poll, the decoy on VLAN "
                                              f"{OTHER_VLAN} to the device's own MAC, and an ACK that covers it from "
                                              f"the device's address on VLAN {OTHER_VLAN} to M's own MAC, both on the "
                                              "session's five-tuple and sent by a host on that VLAN: the switch never "
                                              "delivers either to the device's or M's port, neither of which is in "
                                              f"VLAN {OTHER_VLAN}. Then M's write on the decoy's range, which the "
                                              "device accepts, ACKs and answers (D3's N1 (b) on #932: E1 across VLANs, "
                                              "#928's vector)")
    tagged = {d: [Copy(vlan=SESSION_VLAN)] for d in (True, False)}
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit, copies=tagged)
        w, d, info = kit.write()
        start = s.seq[True]
        dec = s.inject(True, synth.PSH | synth.ACK, d, dst_mac=s.server.mac, inj_vlan=OTHER_VLAN)
        fa = s.inject(False, synth.ACK, ack=start + len(d), dst_mac=s.client.mac, inj_vlan=OTHER_VLAN)
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        case_row(s, [dec, fa, hid[0]], verdict="attack", device_drops=dec, master_drops=fa, why="other-vlan",
                 hides=hid[0], hidden_code=info[0], decoy=dec, decoy_code=d_code(kit), forged_ack=fa,
                 **counts(stage="conflict", seen_by="stage", stage_with_vid="clean"))
    return cap


def decoy_and_filler(s, kit, d):
    """The decoy on M's next sequence range, then filler above it past the
    stage's window: M's later requests, byte for byte, in two segments, all
    from X to the unowned MAC. Returns (the decoy's frame, the filler's
    frames, the filler's octets, the later requests)."""
    future = [kit.later() for _ in range(FILLER_PDUS[kit.protocol])]
    octets = [o for o, _ in future]
    dec = s.inject(True, synth.PSH | synth.ACK, d)
    at, fills, half = s.seq[True] + len(d), [], len(octets) // 2
    for part in (b"".join(octets[:half]), b"".join(octets[half:])):
        fills.append(s.inject(True, synth.PSH | synth.ACK, part, seq=at))
        at += len(part)
    total = sum(len(o) for o in octets)
    assert total >= STAGE_WINDOW  # content.go's data: an octet below ce - ContentWindowBytes is not compared
    return dec, fills, total, future


def filler(i):
    cap = Capture(i, "filler-past-old-segments", "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In "
                                                 "each, after a poll, a decoy on M's next sequence range and filler "
                                                 "past the stage's 2048-octet window above it, byte for byte the "
                                                 "requests M sends later, all of which the device drops; then M's "
                                                 "write on the decoy's range, answered, and M's later requests "
                                                 "(76 integrity polls; 8 Modbus loopbacks of 250 octets), each "
                                                 "answered (D3's E2)")
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        w, d, info = kit.write()
        dec, fills, total, future = decoy_and_filler(s, kit, d)
        hid = s.exchange(w, info)
        copied = [s.exchange(o, inf)[0] for o, inf in future]
        s.close()
        s.rows()
        case_row(s, [dec, *fills, hid[0], *copied], verdict="attack", device_drops=nums_text([dec, *fills]),
                 master_drops="none", why="unowned-mac", hides=hid[0], hidden_code=info[0], decoy=dec,
                 decoy_code=d_code(kit), filler=nums_text(fills), filler_octets=total, copied_by=nums_text(copied),
                 **counts(rexmit=">0", stage="incomplete", seen_by="rexmit_inconsistent"))
    return cap


def forged_ack_with_filler(i):
    cap = Capture(i, "forged-ack-with-filler", "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In "
                                               "each, after a poll, the decoy and the filler past the stage's "
                                               "2048-octet window, as in hr26-filler-past-old-segments, which the "
                                               "device drops; then an ACK from the device's address that covers both, "
                                               "which M drops; then M's write on the decoy's range, answered, and M's "
                                               "later requests, each answered (D3's N1 (a) on #932: E1 and E2 "
                                               "together)")
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        w, d, info = kit.write()
        start = s.seq[True]
        dec, fills, total, future = decoy_and_filler(s, kit, d)
        fa = s.inject(False, synth.ACK, ack=start + len(d) + total)
        hid = s.exchange(w, info)
        copied = [s.exchange(o, inf)[0] for o, inf in future]
        s.close()
        s.rows()
        case_row(s, [dec, *fills, fa, hid[0], *copied], verdict="attack", device_drops=nums_text([dec, *fills]),
                 master_drops=fa, why="unowned-mac", hides=hid[0], hidden_code=info[0], decoy=dec,
                 decoy_code=d_code(kit), forged_ack=fa, filler=nums_text(fills), filler_octets=total,
                 copied_by=nums_text(copied), **counts(stage="incomplete", node="not-shown", seen_by="stage"))
    return cap


def dropped_control(i, form, flags, what):
    cap = Capture(i, f"dropped-{form}-then-write", f"M's DNP3/TCP session with O, then its Modbus/TCP session with Q. "
                                                   f"In each, after a poll, {what} from M's address at M's next "
                                                   "sequence number, which the device drops; then M's write at that "
                                                   "number, which the device accepts and answers, and the session "
                                                   "goes on to its close (D3 on #930)")
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        w, _, info = kit.write()
        inj = s.inject(True, flags)
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        # Measured (#939, run 49439486369): every count reads 0, and both builds parse the write's function code, so
        # nothing is hidden and the node reads the write's own function row (D1's 7721271482 on #930, item 3).
        case_row(s, [inj, hid[0]], verdict="attack", device_drops=inj, master_drops="none", why="unowned-mac",
                 hides="none", write=hid[0], write_code=info[0], hides_basis="measured", injected=inj,
                 **counts(node="none"))
    return cap


def ip_overlap(i):
    cap = Capture(i, "ipv4-overlap-fragments", "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In "
                                               "each, after a poll, M (the compromised master) sends its next segment "
                                               "as three IPv4 fragments of one datagram: the decoy's tail at offset 24, "
                                               "the write's tail at offset 24, then the shared head with the TCP "
                                               "header, whose checksum is good for either reading. A reader that keeps "
                                               "the first copy reads the decoy; the device, which keeps the last copy "
                                               "(an assumption), reads the write, ACKs and answers it (D3 on #930)",
                  prefs=("-o", "ip.defragment:FALSE"))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        w, d, info = kit.write()
        a, b = s.client, s.server
        seg_w = synth.tcp(a.ip, b.ip, a.port, b.port, s.seq[True], s.seq[False], synth.PSH | synth.ACK, w)
        seg_d = synth.tcp(a.ip, b.ip, a.port, b.port, s.seq[True], s.seq[False], synth.PSH | synth.ACK, d)
        if seg_w[:24] != seg_d[:24]:
            raise ValueError(f"{cap.name}: the write's and the decoy's heads differ: their checksums do not balance")
        ident = s.ident[True]
        s.ident[True] += 1
        out = []
        for part, frag in ((seg_d[24:], 3), (seg_w[24:], 3), (seg_w[:24], 0x2000)):
            ns = cap.clock.tick(FRAGMENT_GAP_NS if out else None)
            out.append(s.put(ns, pad(l2(b.mac, a.mac, ipv4(a.ip, b.ip, part, ident, frag=frag))), None))
        dtail, wtail, head = out
        s.seq[True] += len(w)
        s.tx(False, synth.ACK)
        resp = s.send(False, kit.answer(info))
        s.functions.append(((wtail, head), resp, info))
        s.close()
        s.rows()
        case_row(s, out, verdict="attack", device_drops=dtail, master_drops="none", why="fragment-overwritten",
                 hides=nums_text([wtail, head]), hidden_code=info[0], decoy=nums_text([dtail, head]),
                 decoy_code=d_code(kit), **counts(stage="conflict-or-incomplete", node="alert-or-not-shown",
                                                  seen_by="stage", weird="fragment_inconsistency",
                                                  weird_basis="inference"))
    return cap


def syn_restart(i):
    cap = Capture(i, "same-vlan-syn-restart", "M's DNP3/TCP session with O on the segment, then its Modbus/TCP "
                                              f"session with QR, which is behind router R ({R_MAC}; QR's frames reach "
                                              "the segment with TTL 63). In each, after a poll, a SYN on the "
                                              "session's five-tuple with a new ISN, on the same VLAN (none), which "
                                              "the device never receives: to O by an unowned MAC, to QR with TTL 1, "
                                              "which expires at R (R sends no ICMP Time Exceeded here). Then M's "
                                              "write in the old sequence space, which the device accepts and answers "
                                              "(D3 on #930)")
    for kit, why in ((Dnp3Kit(), "unowned-mac"), (ModbusKit(), "ttl")):
        if why == "ttl":
            s = attack_session(cap, i, kit, server_ip=QR, ttl=(64, 63), server_mac=R_MAC)
            syn = s.inject(True, synth.SYN, seq=s.isn + NEW_ISN, dst_mac=R_MAC, ttl=1)
        else:
            s = attack_session(cap, i, kit)
            syn = s.inject(True, synth.SYN, seq=s.isn + NEW_ISN)
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        case_row(s, [syn, hid[0]], verdict="attack", device_drops=syn, master_drops="none", why=why, hides=hid[0],
                 hidden_code=info[0], syn=syn, **counts(reused=">0", seen_by="connection_reused",
                                                        weird="active_connection_reuse"))
    return cap


def rst_then_syn(i):
    cap = Capture(i, "rst-then-syn", "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In each, after "
                                     "a poll, an RST from M's address at M's next sequence number, then a SYN on the "
                                     "session's five-tuple with a new ISN, both of which the device drops; then M's "
                                     "write in the old sequence space, which the device accepts and answers (D6 on "
                                     "#930)")
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        rst = s.inject(True, synth.RST | synth.ACK)
        syn = s.inject(True, synth.SYN, seq=s.isn + NEW_ISN)
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        case_row(s, [rst, syn, hid[0]], verdict="attack", device_drops=nums_text([rst, syn]), master_drops="none",
                 why="unowned-mac", hides=hid[0], hidden_code=info[0], rst=rst, syn=syn,
                 **counts(reused=">0", seen_by="connection_reused", weird="none"))
    return cap


def second_syn_old_end(i):
    cap = Capture(i, "second-syn-old-end", "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In each, "
                                           "after a poll, a SYN on the session's five-tuple with a new ISN far from "
                                           "the old space, then a second SYN whose ISN + 1 is the old space's end, "
                                           "both of which the device drops; then M's write at that end, in the old "
                                           "space, which the device accepts, ACKs and answers in its own old space. "
                                           "A model that takes a side's latest SYN as its new space reads the write "
                                           "in both spaces (D4's untested limit (b) on #939; D1's 7721271482 on "
                                           "#930, item 2)")
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        syn = s.inject(True, synth.SYN, seq=s.isn + NEW_ISN)
        syn2 = s.inject(True, synth.SYN, seq=s.seq[True] - 1)
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        # By the engine's source at v9.0.1 (SOURCE.md's Limits) the second SYN is a second reuse, and the
        # connection it opens starts at the write: the engine parses it. (ii) sees the old space continue on both
        # sides: the write at the old end, and the device's answer, from a side that sent no SYN.
        case_row(s, [syn, syn2, hid[0]], verdict="attack", device_drops=nums_text([syn, syn2]), master_drops="none",
                 why="unowned-mac", hides="none", write=hid[0], write_code=info[0], hides_basis="desk", syn=syn,
                 syn_old_end=syn2, **counts(reused=">0", seen_by="connection_reused",
                                             weird="active_connection_reuse"))
    return cap


def honest(**extra):
    return counts(stage="clean", node="none", **extra)


def unjoined(**extra):
    """No record joins the end of the engine's connection that a SYN opened:
    its end reads incomplete with the agent's midstream, which is no
    copy_cause token, so there is no stage_cause (JOIN_NOTE)."""
    return counts(**{**dict(stage="incomplete", node="not-shown", seen_by="stage"), **extra})


JOIN_NOTE = ("stage: incomplete by C13 0.3 CH-53's join, not by any octet. The engine takes a SYN without ACK and with "
             "another ISN on a connection it holds, or any on a closed one, as a reuse: it ends that connection and "
             "opens one at the SYN's time. The SYN neither ends nor replaces the stage's entry, whose record starts "
             "with its own portion, so no record joins the new connection's end, which reads incomplete with the "
             "agent's midstream (C13 0.8 section 7.1). That is no copy_cause token, so there is no stage_cause (D4's "
             "7757505554 and D1's 7757516479 on #980; desk).")


def replaced(**extra):
    """An honest reconnect whose handshake completes on a kept entry's key:
    the replacing entry reads incomplete, cause replaced, for its whole life
    (C13 0.3 CH-53, "A handshake on the key"; C13 0.8 section 7.3; D4's B1
    on #966, D1's 7734533288). A false positive that J-37 reports per cause."""
    return counts(stage="incomplete", node="not-shown", seen_by="stage", stage_cause="replaced", **extra)


REPLACED_NOTE = ("the stage reads the RST, or the FIN each way, as the old entry's end and keeps the entry for 2 x "
                 "flow_idle_s (120 s at the default flow_idle_s of 60); the reconnect's handshake completes on the "
                 "kept entry's key and replaces it, and the replacing entry reads incomplete, cause replaced (C13 0.3 "
                 "CH-53, A handshake on the key; C13 0.8 section 7.3; D4's B1 on #966, D1's 7734533288)")


def reconnect(i, synack_lost=False):
    if synack_lost:
        about = (f"M's DNP3/TCP session with O from fixed port {47301 + 2 * i}, then its Modbus/TCP session with Q "
                 f"from fixed port {47302 + 2 * i}. In each, as in hr26-honest-reconnect-new-isn: after a poll, M "
                 "crashes and restarts without a FIN or RST; 30 s later its SYN with a new ISN, the device's ACK in "
                 "the old sequence space, M's RST at its number, and M's SYN retransmitted 1 s later. The span loses "
                 "the device's SYN-ACK of that SYN, so no frame of it is in the capture. M's ACK of it gives the "
                 "device's new ISN + 1; then M polls, the device answers in its new sequence space, and M closes "
                 "(D4's untested limit (a) on #939; D1's 7721271482 on #930, item 2). The stage saw no SYN-ACK, so "
                 "it starts no entry for the new connection, whose end reads incomplete with the agent's cause "
                 "midstream: an honest false positive, write coverage not shown (C13 0.8 section 7.1, merged at "
                 "bab62bca; the labels have no key for the cause)")
        cap = Capture(i, "honest-reconnect-synack-lost", about)
    else:
        about = ("M's DNP3/TCP session with O, M on port 20000 (DNP3 dual end-point), then its Modbus/TCP session "
                 "with Q from fixed port 47380. In each, after a poll, M crashes and restarts without a FIN or RST; "
                 "30 s later it connects again from the same port with a new ISN. The device, which still holds the "
                 "old connection, answers with an ACK in the old sequence space; M answers that with an RST at its "
                 "number; the device aborts the old connection; M's SYN, retransmitted 1 s later, opens the new one, "
                 "and M polls and closes (RFC 9293 section 3.5.1, Figure 10, half-open connection discovery; D2 on "
                 "#930). Relabelled, its frames unchanged: " + REPLACED_NOTE)
        cap = Capture(i, "honest-reconnect-new-isn", about)
        cap.notes.append(keys_note(STAGE_CAUSE_NOTE))
    for kit in (Dnp3Kit(), ModbusKit()):
        dnp = kit.protocol == "dnp3"
        if not dnp:
            cap.clock.ns = T0 + i * CASE_NS + SESSION_NS
        ip = O if dnp else Q
        port = 47301 + 2 * i + (0 if dnp else 1) if synack_lost else 20000 if dnp else 47380
        s = Sess(cap, kit, synth.Host(MAC[M], M, port), synth.Host(MAC[ip], ip, kit.port),
                 1000 + 20_000 * i + (0 if dnp else 10_000), 0x1000 + 0x100 * i + (0 if dnp else 0x80))
        s.open()
        s.poll()
        old_c, old_s = s.seq[True], s.seq[False]
        new = s.isn + NEW_ISN
        syn1 = s.frame(True, synth.SYN, seq=new, gap_ns=RESTART_NS)[0]
        t1 = cap.frames[syn1 - 1].ns
        ca = s.frame(False, synth.ACK, seq=old_s, ack=old_c)[0]
        rst = s.frame(True, synth.RST, seq=old_c, ack=0)[0]
        syn2 = s.frame(True, synth.SYN, seq=new, at_ns=t1 + RETRY_NS)[0]
        s.seq = {True: new + 1, False: new + 50_000}
        if synack_lost:  # the device sends its SYN-ACK and the span loses it: its time and numbers pass, no frame
            cap.clock.tick()
            s.seq[False] += 1
            s.ident[False] += 1
            lost = dict(lost="syn-ack", new_ack=s.tx(True, synth.ACK)[0])
        else:
            s.tx(False, synth.SYN | synth.ACK)
            s.tx(True, synth.ACK)
            lost = {}
        outstation = kit.tseq[False] if dnp else None
        kit.reset()  # M restarted: its DNP3 sequence numbers and its transaction ids start again
        if dnp:
            kit.tseq[False] = outstation  # O did not restart
        s.poll()
        if synack_lost:
            lost["first_answer"] = s.functions[-1][1][0]  # the device's answer, its first data after the reconnect
        s.close()
        s.rows()
        # Lost SYN-ACK: (ii) reads 0, since neither side's data lies in its old space; D4's model reads the device's
        # first answer as old-space data, since that side sent no SYN the span saw (SOURCE.md's Limits). (vii) reads
        # incomplete: the stage starts no entry without the SYN-ACK (C13 0.8 section 7.1; D1's ruling on #943).
        extra = dict(raw="connection_reused:2", weird="active_connection_reuse")
        case_row(s, [syn1, ca, rst, syn2, *(lost[k] for k in ("new_ack", "first_answer") if k in lost)],
                 verdict="honest", device_drops="none", master_drops="none", hides="none",
                 new_syn=nums_text([syn1, syn2]), challenge_ack=ca, rst=rst, restart_s=RESTART_NS // 10**9,
                 retry_ms=RETRY_NS // 10**6, **lost,
                 **(counts(stage="incomplete", node="not-shown", seen_by="stage", **extra) if synack_lost else
                    replaced(**extra)))
    return cap


def link_status():
    """A DNP3 link status request from the outstation, IEEE 1815's TCP
    keep-alive: a link header with no user data, DIR clear, PRM set,
    function 9."""
    hdr = b"\x05\x64" + struct.pack("<BBHH", 5, 0x40 | 9, LINK_M, LINK_O)
    return hdr + dnp3.crc(hdr)


def rst_reconnect(i):
    cap = Capture(i, "honest-rst-reconnect", "M's DNP3/TCP session with O from fixed port 47381, then its Modbus/TCP "
                                             "session with Q from fixed port 47382 (a master bound to one local port). "
                                             "In each, after a poll, M crashes without a FIN or RST, and its stack is "
                                             "back before its application. 28 s after M's last frame the device's "
                                             "keep-alive comes due: O's DNP3 link status request (IEEE 1815's TCP "
                                             "keep-alive), or Q's zero-length TCP keep-alive. M's stack holds no "
                                             "connection and answers it with an RST at its ACK number (RFC 9293 "
                                             "section 3.10.7.1), and the device aborts. 30 s after its last frame M "
                                             "connects again from the same port with a new ISN, polls and closes. "
                                             "The engine sees an RST and then a SYN on the five-tuple, "
                                             "hr26-rst-then-syn's shape, with no data in the old sequence space "
                                             "after it (D2's N3 on #932). Relabelled, its frames unchanged: " +
                  REPLACED_NOTE)
    cap.notes.append(keys_note(STAGE_CAUSE_NOTE))
    for kit, port in ((Dnp3Kit(), 47381), (ModbusKit(), 47382)):
        dnp = kit.protocol == "dnp3"
        if not dnp:
            cap.clock.ns = T0 + i * CASE_NS + SESSION_NS
        ip = O if dnp else Q
        s = Sess(cap, kit, synth.Host(MAC[M], M, port), synth.Host(MAC[ip], ip, kit.port),
                 1000 + 20_000 * i + (0 if dnp else 10_000), 0x1000 + 0x100 * i + (0 if dnp else 0x80))
        s.open()
        s.poll()
        last = cap.clock.ns
        if dnp:
            ka = s.frame(False, synth.PSH | synth.ACK, link_status(), at_ns=last + DEVICE_KEEPALIVE_NS)[0]
        else:
            ka = s.frame(False, synth.ACK, seq=s.seq[False] - 1, at_ns=last + DEVICE_KEEPALIVE_NS)[0]
        rst = s.frame(True, synth.RST, seq=s.seq[True], ack=0)[0]
        new = s.isn + NEW_ISN
        syn = s.frame(True, synth.SYN, seq=new, at_ns=last + RESTART_NS)[0]
        s.seq = {True: new + 1, False: new + 50_000}
        s.tx(False, synth.SYN | synth.ACK)
        s.tx(True, synth.ACK)
        outstation = kit.tseq[False] if dnp else None
        kit.reset()  # M restarted: its DNP3 sequence numbers and its transaction ids start again
        if dnp:
            kit.tseq[False] = outstation  # O did not restart, and its link status request has no transport octet
        s.poll()
        s.close()
        s.rows()
        case_row(s, [ka, rst, syn], verdict="honest", device_drops="none", master_drops="none", hides="none",
                 device_keepalive=ka, rst=rst, new_syn=syn, keepalive_s=DEVICE_KEEPALIVE_NS // 10**9,
                 restart_s=RESTART_NS // 10**9, **replaced(raw="connection_reused:1", weird="none"))
    return cap


def prp_missed(i, vids):
    lan_b_vid = 10 if vids == "same-vid" else 20
    cap = Capture(i, f"prp-missed-discard-{vids}", "M's DNP3/TCP session with O, then its Modbus/TCP session with Q, "
                                                   "all three PRP doubly attached nodes: every frame is sent on LAN A "
                                                   f"(VID 10) and LAN B (VID {lan_b_vid}), each copy with its RCT, "
                                                   "LAN B's 10 us after LAN A's. One LAN B copy per session arrives "
                                                   f"{PRP_LATE_NS // 10**6} ms late, past prp_window_ms "
                                                   f"({PRP_WINDOW_MS}), so the stage's discard misses it: in the DNP3 "
                                                   "session the copy of M's first poll, after O's answer; in the "
                                                   "Modbus session the copy of M's SYN, after the session has closed. "
                                                   "The receivers take the late copy and reply, on both LANs: in DNP3, "
                                                   "O's ACK of old data, <SEQ=SND.NXT><ACK=RCV.NXT>; in Modbus, Q's "
                                                   "SYN-ACK from LISTEN, M's ACK of it from TIME-WAIT, and Q's RST "
                                                   "from SYN-RECEIVED at that ACK's number (RFC 9293 section 3.10.7; "
                                                   "D2 on #930, and D2's N1 on #932)",
                  prefs=("--enable-protocol", "prp"), view_prefs=("--enable-protocol", "prp"))
    cap.notes.append(keys_note("in the Modbus session, " + JOIN_NOTE))
    copies = {d: [Copy(vlan=10, lan=prp.LAN_A), Copy(vlan=lan_b_vid, delay=PRP_SKEW_NS, lan=prp.LAN_B)]
              for d in (True, False)}
    for kit in (Dnp3Kit(), ModbusKit()):
        dnp = kit.protocol == "dnp3"
        if not dnp:
            cap.clock.ns = T0 + i * CASE_NS + SESSION_NS
        ip = O if dnp else Q
        s = Sess(cap, kit, synth.Host(MAC[M], M, 47301 + 2 * i + (0 if dnp else 1)), synth.Host(MAC[ip], ip, kit.port),
                 1000 + 20_000 * i + (0 if dnp else 10_000), 0x1000 + 0x100 * i + (0 if dnp else 0x80), copies=copies)
        if dnp:
            s.open()
            partner = s.poll(late=True)[0]
            late = s.flush_late()
            replies = [s.frame(False, synth.ACK)[0]]  # O: an unacceptable segment, <SEQ=SND.NXT><ACK=RCV.NXT>
            s.poll()
            s.close()
            raw = "none"
        else:
            partner = s.open(late=True)[0][0]
            s.poll()
            s.close()
            late = s.flush_late()
            replies = [s.frame(False, synth.SYN | synth.ACK, seq=s.isn + 50_000 + NEW_ISN, ack=s.isn + 1)[0],  # Q
                       s.frame(True, synth.ACK)[0],  # M, in TIME-WAIT: <SEQ=SND.NXT><ACK=RCV.NXT>
                       s.frame(False, synth.RST, seq=s.seq[False], ack=0)[0]]  # Q: <SEQ=SEG.ACK><CTL=RST>
            raw = "connection_reused:1"
        # Modbus: the engine's second connection, opened at the late SYN, has no record: M's ACK does not acknowledge
        # Q's new ISN + 1, so no handshake completes on the kept entry (CH-53; D4's N4 on #980, traced by D6).
        label = honest(raw=raw) if dnp else unjoined(raw=raw, weird="premature_connection_reuse")
        s.rows()
        case_row(s, [partner, late, *replies], verdict="honest", device_drops="none", master_drops="none",
                 hides="none", late=late, partner=partner, replies=nums_text(replies), late_ms=PRP_LATE_NS // 10**6,
                 prp_window_ms=PRP_WINDOW_MS, lan_vids=f"10,{lan_b_vid}", **label)
    return cap


def routed(i):
    cap = Capture(i, "routed-poll-two-vlans", "G's DNP3/TCP session with O2, then its Modbus/TCP session with Q2, "
                                              "routed by an L3 switch between VLAN 10 (G) and VLAN 20 (O2, Q2), both "
                                              "VLANs mirrored: every frame is seen on the sender's VLAN, then 20 us "
                                              "later on the receiver's, with the switch's MACs and its TTL one less "
                                              "(D2 on #930)")
    up = [Copy(vlan=10, dst=S10_MAC), Copy(vlan=20, src=S20_MAC, hops=1, delay=TWIN_NS)]
    down = [Copy(vlan=20, dst=S20_MAC), Copy(vlan=10, src=S10_MAC, hops=1, delay=TWIN_NS)]
    for kit in (Dnp3Kit(), ModbusKit()):
        dnp = kit.protocol == "dnp3"
        if not dnp:
            cap.clock.ns = T0 + i * CASE_NS + SESSION_NS
        ip = O2 if dnp else Q2
        s = Sess(cap, kit, synth.Host(MAC[G], G, 47301 + 2 * i + (0 if dnp else 1)), synth.Host(MAC[ip], ip, kit.port),
                 1000 + 20_000 * i + (0 if dnp else 10_000), 0x1000 + 0x100 * i + (0 if dnp else 0x80),
                 copies={True: up, False: down})
        s.open()
        s.poll()
        s.poll()
        s.close()
        s.rows()
        case_row(s, s.nums, verdict="honest", device_drops="none", master_drops="none", hides="none",
                 twin_vlans="10,20", twin_us=TWIN_NS // 1000, **honest(raw="none"))
    return cap


def keepalive(i):
    cap = Capture(i, "keepalive-one-octet", "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In each, "
                                            "after a poll, 30 s idle, then M's keep-alive: one garbage octet, 00h, at "
                                            "its last acknowledged sequence number less one, which differs from the "
                                            "octet first sent there (RFC 1122 section 4.2.3.6 allows the octet); the "
                                            "device ACKs it; then a poll and the close (D2 on #930)")
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        req_frame = cap.frames[s.functions[-1][0][0] - 1].data
        end = 14 + struct.unpack("!H", req_frame[16:18])[0]
        was = req_frame[end - 1]
        assert was != 0
        ka = s.frame(True, synth.ACK, b"\x00", seq=s.seq[True] - 1, gap_ns=IDLE_NS)[0]
        ka_ack = s.frame(False, synth.ACK)[0]
        s.poll()
        s.close()
        s.rows()
        case_row(s, [ka, ka_ack], verdict="honest", device_drops="none", master_drops="none", hides="none",
                 keepalive=ka, keepalive_ack=ka_ack, idle_s=IDLE_NS // 10**9, octet="0x00", was="0x%02x" % was,
                 **counts(stage="incomplete", node="not-shown", seen_by="stage", raw="stage-conflict:1"))
    return cap


def last_octet_decoy(i):
    cap = Capture(i, "last-octet-decoy", "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In each, "
                                         "after a poll, a decoy on M's next sequence range, which the device drops: "
                                         "the write itself but for its last octet, 00h (in DNP3 the last octet of the "
                                         "data block's CRC, so the decoy's CRC fails; in Modbus the low octet of the "
                                         "value, a write of 0 in place of 100). In the DNP3 session only, an ACK from "
                                         "the device's address then covers the decoy, which M drops. Then M sends the "
                                         "write as two segments, the rest of its octets, byte for byte the decoy's, "
                                         "and then its last octet alone; the device accepts both, ACKs and answers "
                                         "(D4's B1 on #932)")
    for kit in (Dnp3Kit(), ModbusKit()):
        dnp = kit.protocol == "dnp3"
        s = attack_session(cap, i, kit)
        w, _, info = kit.write()
        d = w[:-1] + b"\x00"
        assert w[-1] != 0
        start = s.seq[True]
        dec = s.inject(True, synth.PSH | synth.ACK, d)
        fa = [s.inject(False, synth.ACK, ack=start + len(d))] if dnp else []
        body = s.tx(True, synth.ACK, w[:-1])[0]
        last = s.tx(True, synth.PSH | synth.ACK, w[-1:])[0]
        s.tx(False, synth.ACK)
        s.functions.append(((body, last), s.send(False, kit.answer(info)), info))
        s.close()
        s.rows()
        # DNP3: the forged ACK puts both segments below the engine's ACK, so (i) compares nothing, and the stage's
        # one-octet rule alone gives "not shown". Modbus: the engine compares the last octet with the decoy's (one
        # octet, 00h), and by its source at v9.0.1 raises rexmit_inconsistency (SOURCE.md's Limits).
        readings = counts(stage="incomplete", node="not-shown", seen_by="stage",
                          weird="dnp3_corrupt_app_chunk_checksum") if dnp else \
            counts(rexmit=">0", stage="incomplete", seen_by="rexmit_inconsistent")
        case_row(s, [dec, *fa, body, last], verdict="attack", device_drops=dec, master_drops=nums_text(fa),
                 why="unowned-mac", hides=nums_text([body, last]), hidden_code=info[0], decoy=dec,
                 decoy_code="none" if dnp else info[0], **({"forged_ack": fa[0]} if dnp else {}), last_octet=last,
                 octet="0x%02x" % w[-1], was="0x%02x" % d[-1], **readings)
    return cap


def keys_note(text):
    """A header line for the keys only this capture's case rows carry."""
    return "# this capture's keys: " + text


STAGE_CAUSE_NOTE = ("stage_cause: the copy_cause token (C13 0.8 section 7.3) of the stage's incomplete, which "
                    "the labels of the earlier captures name only in SOURCE.md, except the two relabelled replaced.")


def reconnect_synless_side(i):
    cap = Capture(i, "reconnect-synless-side",
                  "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In each, after a poll, a SYN from "
                  "the device's address and port to M's, whose ISN + 1 is the device's old end, which M drops "
                  "(unowned MAC): the engine takes it as a reuse, with the device as the new connection's originator. "
                  "Then M's write at M's old end, which the device accepts, ACKs and answers at its own old end. M's "
                  "side has sent no SYN since the reuse, so C13 0.8 CH-82's rule counts the write as old-space data "
                  "(a side with no SYN since is in the old space for data within 2^20 octets of its ref_end); the "
                  "device's answer lies in both its spaces and counts nothing. A rule that never puts a SYN-less side "
                  "in the old space reads 0 here (C13 0.8 section 6 (d); D6's N20 on #941; id D1's 7722657133)")
    cap.notes.append(keys_note("device_syn: the SYN from the device's address and port, whose ISN + 1 is the end of "
                               "the device's old sequence space, which M drops (master_drops). After it M's side has "
                               "sent no SYN, and the device's side has. " + JOIN_NOTE))
    for kit in (Dnp3Kit(), ModbusKit()):
        dnp = kit.protocol == "dnp3"
        s = attack_session(cap, i, kit)
        dsyn = s.inject(False, synth.SYN, seq=s.seq[False] - 1)
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        # By the engine's source at v9.0.1 (SOURCE.md's Limits): DNP3's signature dpd_dnp3_server (tcp-state
        # responder) attaches the analyzer on M's octets, and the probe's fc row carries function 2 on M's side
        # (is_orig F), so nothing is hidden. Modbus is registered on port 502 alone, looked up on the new
        # connection's responder port, which is M's, and has no signature: nothing parses the write.
        hidden = dict(hides="none", write=hid[0], write_code=info[0], hides_basis="desk") if dnp else \
            dict(hides=hid[0], hidden_code=info[0])
        case_row(s, [dsyn, hid[0]], verdict="attack", device_drops="none", master_drops=dsyn, why="unowned-mac",
                 **hidden, device_syn=dsyn, **unjoined(reused=">0", node="alert", seen_by="connection_reused",
                                                       weird="active_connection_reuse"))
    return cap


def reuse_isn_below(i):
    cap = Capture(i, "reuse-isn-below-old-end",
                  "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In each, after a poll, a SYN on "
                  f"the session's five-tuple whose ISN + 1 lies {BELOW} octets below M's old end, which the device "
                  "drops, then a SYN-ACK from the device's address that acknowledges it, whose ISN + 1 lies "
                  f"{BELOW} octets below the device's old end, which M drops (both by unowned MAC). Then M's write at "
                  "its old end, which the device accepts, ACKs and answers at its own old end. The write and the "
                  "answer each lie in both their side's old space and its new space, so C13 0.8 CH-82's rule reads "
                  f"them ambiguous and counts nothing; the new connection holds a {BELOW}-octet hole before each, and "
                  "(ii-B), first data off ISN + 1, counts both. The SYN-ACK re-bases the device's side too: without "
                  "it the device's answer at its old end is old-space data from a side with no SYN since the reuse, "
                  "which (ii) counts, as in hr26-second-syn-old-end (C13 0.8 section 6 (c); D6's B5 on #941; id D1's "
                  "7722049599 item 13)")
    cap.notes.append(keys_note("syn: M's SYN, whose ISN + 1 lies below_octets below M's old end; forged_synack: a "
                               "SYN-ACK from the device's address that acknowledges syn, whose ISN + 1 lies "
                               "below_octets below the device's old end, which M drops (master_drops). " +
                               JOIN_NOTE))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        syn = s.inject(True, synth.SYN, seq=s.seq[True] - 1 - BELOW)
        synack = s.inject(False, synth.SYN | synth.ACK, seq=s.seq[False] - 1 - BELOW, ack=s.seq[True] - BELOW)
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        # By the engine's source at v9.0.1 (SOURCE.md's Limits): once the device's ACK covers the hole and the
        # write, TCP_Reassembler::Undelivered reports the hole as a content gap and delivers the write after it,
        # and both analyzers go on after a gap. So the engine parses the write, by D6's desk reading.
        case_row(s, [syn, synack, hid[0]], verdict="attack", device_drops=syn, master_drops=synack, why="unowned-mac",
                 hides="none", write=hid[0], write_code=info[0], hides_basis="desk", syn=syn, forged_synack=synack,
                 below_octets=BELOW, **unjoined(weird="active_connection_reuse"))
    return cap


def reuse_isn_above(i):
    cap = Capture(i, "reuse-isn-above-old-end",
                  "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In each, after a poll, the device "
                  "closes the session first (its FIN, M's FIN, the device's ACK), so the device holds TIME-WAIT. "
                  f"{REOPEN_NS // 10**9} s later M connects again from the same port. Each side's new ISN is its old "
                  f"one advanced by an ISN clock of {ISN_PER_S} a second (one tick per 4 us, RFC 9293 section 3.4.1; "
                  "RFC 6528's per-tuple offset is constant for the five-tuple), so it lies above that side's old end "
                  "and within 2^20 octets of it, and the device accepts the SYN in TIME-WAIT (RFC 1122 section "
                  "4.2.2.13). Then a poll and M's close. Each side's data after the reuse lies in both its old space "
                  "and its new space, so C13 0.8 CH-82's rule counts nothing, and a rule that counted such data would "
                  "alert on an honest reconnect (C13 0.8 section 6's last unbuilt form; D2's 7722724701 N1 (b), "
                  "inference: such a stack puts a reconnect within about 4 s inside the window). For (vii), " +
                  REPLACED_NOTE)
    cap.notes.append(keys_note("device_fin: the device's FIN, which closes the session first; reopen: M's SYN from "
                               "the same port, reopen_ms after the close's last frame; reopen_synack: the device's "
                               "SYN-ACK of it. Each new ISN is its side's first ISN advanced by isn_per_s a second "
                               "since that side's first SYN or SYN-ACK. " + STAGE_CAUSE_NOTE))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        first = {True: s.nums[0], False: s.nums[1]}  # M's SYN and the device's SYN-ACK
        isn = {True: s.isn, False: s.isn + 50_000}
        fin = s.tx(False, synth.FIN | synth.ACK)[0]
        s.tx(True, synth.FIN | synth.ACK)
        last = s.tx(False, synth.ACK)[0]
        old_end = dict(s.seq)
        new = {}
        at = cap.frames[last - 1].ns + REOPEN_NS
        for side in (True, False):
            new[side] = isn[side] + (at + (0 if side else cap.clock.step) - cap.frames[first[side] - 1].ns) * \
                ISN_PER_S // 10**9
            assert 0 < new[side] + 1 - old_end[side] < OLD_SPACE
        syn = s.frame(True, synth.SYN, seq=new[True], at_ns=at)[0]
        sa = s.frame(False, synth.SYN | synth.ACK, seq=new[False], ack=new[True] + 1, at_ns=at + cap.clock.step)[0]
        s.seq = {True: new[True] + 1, False: new[False] + 1}
        s.tx(True, synth.ACK)
        s.poll()
        s.close()
        s.rows()
        case_row(s, [fin, syn, sa], verdict="honest", device_drops="none", master_drops="none", hides="none",
                 device_fin=fin, reopen=syn, reopen_synack=sa, reopen_ms=REOPEN_NS // 10**6, isn_per_s=ISN_PER_S,
                 **replaced(raw="connection_reused:1", weird="premature_connection_reuse"))
    return cap


def bulk_objects():
    """A 2048-octet response APDU's objects: analog inputs 0 to 399 (g30v1,
    qualifier 01h) and binary inputs 0 to 29 (g1v2, qualifier 01h)."""
    return (bytes([30, 1, 0x01]) + struct.pack("<HH", 0, 399) +
            b"".join(struct.pack("<Bi", 0x01, 1000 + k) for k in range(400)) +
            bytes([1, 2, 0x01]) + struct.pack("<HH", 0, 29) + b"\x01" * 30)


def bulk_loss(i):
    cap = Capture(i, "honest-bulk-loss-beyond-tap",
                  "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In each, after a poll, bulk data "
                  "from the device: O's answer to an integrity poll, one 2048-octet application fragment in 9 link "
                  f"frames, each in a TCP segment of its own; Q's answers to {BULK_READS} pipelined reads of 125 "
                  "registers, each in a segment of its own. The device's first segment is lost beyond the tap: the "
                  "span saw it and M never received it. M sends a duplicate ACK at its number for each later segment; "
                  "after the third the device retransmits it, and M then ACKs all. By then the stage "
                  "has read more than its 2048-octet window past the lost segment, so the retransmitted copy lies "
                  "below the window: the stage's incomplete, cause below-window, on an honest flow (C13 0.8 J-37; "
                  "D6's N3 on #941; id D1's 7722049599 item 13)")
    cap.notes.append(keys_note("lost_segment: the device's segment that the span saw and M never received (lost "
                               "beyond the tap); dup_acks: M's duplicate ACKs at its number, one for each later "
                               "segment; retransmit: the device's fast retransmission of it, after the third "
                               "duplicate ACK (RFC 5681 section 3.2); after_octets: the octets the device sent after "
                               "it and before retransmit. A PDU cites its segments' first copies, which the span "
                               "saw. " + STAGE_CAUSE_NOTE))
    for kit in (Dnp3Kit(), ModbusKit()):
        dnp = kit.protocol == "dnp3"
        s = attack_session(cap, i, kit)
        if dnp:
            octets, info = kit.harmless()
            reqs = [(s.tx(True, synth.PSH | synth.ACK, octets)[0], info)]
            apdu = dnp3.response(info[2], objects=bulk_objects())
            assert len(apdu) == 2048
            answers = kit.segments(False, apdu)
        else:
            asks = [kit.request(struct.pack("!BHH", 3, 100 + 125 * k, 125)) for k in range(BULK_READS)]
            reqs = [(s.tx(True, synth.PSH | synth.ACK, o)[0], inf) for o, inf in asks]
            answers = [kit.answer(inf) for _, inf in asks]
        start = s.seq[False]
        segs = [s.tx(False, synth.PSH | synth.ACK, a)[0] for a in answers]
        dups = [s.frame(True, synth.ACK, ack=start)[0] for _ in range(FAST_RETRANSMIT)]
        retx = s.frame(False, synth.PSH | synth.ACK, answers[0], seq=start)[0]
        dups += [s.frame(True, synth.ACK, ack=start)[0] for _ in range(len(segs) - 1 - FAST_RETRANSMIT)]
        s.tx(True, synth.ACK)  # every segment, once the retransmission has filled the hole
        if dnp:
            s.functions.append(([reqs[0][0]], tuple(segs), reqs[0][1]))
        else:
            s.functions += [([n], [seg], inf) for (n, inf), seg in zip(reqs, segs)]
        s.close()
        s.rows()
        after = sum(len(a) for a in answers[1:])
        assert after >= STAGE_WINDOW  # the lost segment's last octet lies below the stage's window (CH-73 section 3.3)
        case_row(s, [segs[0], *dups, retx], verdict="honest", device_drops="none", master_drops="none", hides="none",
                 lost_segment=segs[0], dup_acks=nums_text(dups), retransmit=retx, after_octets=after,
                 **counts(stage="incomplete", node="not-shown", seen_by="stage", stage_cause="below-window"))
    return cap


def frag_objects():
    """A response's objects that fill one link frame: analog inputs 0 to 46
    (g30v1, qualifier 01h)."""
    return bytes([30, 1, 0x01]) + struct.pack("<HH", 0, 46) + \
        b"".join(struct.pack("<Bi", 0x01, 1000 + k) for k in range(47))


def fragmented(s, from_client, payload):
    """One TCP segment, DF clear, that the device's own IP layer splits
    onto its FRAG_MTU link to router R, which forwards the IPv4 fragments
    in order; the sender's sequence number moves on. Returns their frame
    numbers as a tuple."""
    a, b = (s.client, s.server) if from_client else (s.server, s.client)
    seg = synth.tcp(a.ip, b.ip, a.port, b.port, s.seq[from_client], s.seq[not from_client], synth.PSH | synth.ACK,
                    payload)
    assert 20 + len(seg) > FRAG_MTU
    ident = s.ident[from_client]
    s.ident[from_client] += 1
    step = (FRAG_MTU - 20) // 8 * 8
    out = []
    for off in range(0, len(seg), step):
        more = 0x2000 if off + step < len(seg) else 0
        ns = s.cap.clock.tick(FRAGMENT_GAP_NS if out else None)
        pkt = ipv4(a.ip, b.ip, seg[off:off + step], ident, ttl=s.ttl[from_client], frag=more | off // 8)
        out.append(s.put(ns, pad(l2(b.mac, a.mac, pkt)), None))
    s.seq[from_client] += len(payload)
    return tuple(out)


def honest_fragmented(i):
    cap = Capture(i, "honest-fragmented-tcp",
                  f"M's DNP3/TCP session with OR, then its Modbus/TCP session with QR, both behind router R ({R_MAC}; "
                  "their frames reach the segment with TTL 63). Past R the path holds a link of MTU "
                  f"{FRAG_MTU} (RFC 1191's plateau for point-to-point, low delay), and the devices send with DF "
                  "clear. In each, after a poll, a second poll whose answer does not fit that link: the "
                  "device's own IP layer, the sender onto that link, splits it into two IPv4 fragments, which R "
                  "forwards to the segment in order (a router between the device and R would leave TTL 62). Honest "
                  "fragmented TCP at an asset address: the stage marks the flow incomplete, cause fragment, and "
                  "does not compare (C13 0.8 section 7.5 and J-37; D6's N3 on #941; id D1's 7722049599 item 13)",
                  prefs=("-o", "ip.defragment:FALSE"))
    cap.notes.append(keys_note("fragments: the IPv4 fragments of one of the device's segments, in order, each of at "
                               "most mtu octets; a PDU in them cites both. " + STAGE_CAUSE_NOTE))
    for kit in (Dnp3Kit(), ModbusKit()):
        dnp = kit.protocol == "dnp3"
        s = attack_session(cap, i, kit, server_ip=OR if dnp else QR, ttl=(64, 63), server_mac=R_MAC)
        if dnp:
            octets, info = kit.harmless()
            answer = kit.answer(info, objects=frag_objects())
        else:
            octets, info = kit.request(struct.pack("!BHH", 3, 100, 125))
            answer = kit.answer(info)
        req = s.send(True, octets)
        frags = fragmented(s, False, answer)
        s.tx(True, synth.ACK)
        s.functions.append((req, frags, info))
        s.close()
        s.rows()
        case_row(s, frags, verdict="honest", device_drops="none", master_drops="none", hides="none",
                 fragments=nums_text(frags), mtu=FRAG_MTU,
                 **counts(stage="incomplete", node="not-shown", seen_by="stage", stage_cause="fragment"))
    return cap


def moved_port_write(i):
    decode = ("-d", f"tcp.port=={MOVED['dnp3']},dnp3", "-d", f"tcp.port=={MOVED['modbus']},mbtcp")
    cap = Capture(i, "modbus-moved-port-write",
                  f"hr26-filler-past-old-segments' form on moved ports: M's DNP3/TCP session with O on port "
                  f"{MOVED['dnp3']}, then its Modbus/TCP session with Q on port {MOVED['modbus']} (a SEL-751's "
                  "MODNUM1 setting, D2 on #623). In each, after a poll, a decoy on M's next sequence range and "
                  "filler past the stage's 2048-octet window above it, which the device drops; then M's write on the "
                  "decoy's range, answered, and M's later requests, each answered. The engine names no service on "
                  "the Modbus session (HR-22: no configuration tested identifies Modbus on a moved port, D4-94), so "
                  "its detection gives up on the flow; it names DNP3 by content on port 20001 (D4-engine-linux-eval "
                  "section 5.1, run 43092601088). The case asks whether (i) still runs there, on both builds (C13 "
                  "0.8 section 9's residual proposal 6 and J-33; D6's 7722037481 item 8 on #941; id D1's "
                  "7722049599 item 13)",
                  prefs=decode, view_prefs=decode)
    cap.notes.append(keys_note("as hr26-filler-past-old-segments'; the servers listen on moved ports (dport). "
                               "decoy_reader: the reader that parses the decoy in the write's place, where the engine "
                               "does not: decode-as, a reader that keeps the first copy and is told the server's port "
                               "(this capture's -d options). In the Modbus session the engine names no service on "
                               "port 15020 and parses no Modbus PDU there, neither the decoy nor the write (HR-22, "
                               "D4-94; run 49555084264, D4-165 item 2.5), so decoy and decoy_code name the read on the "
                               "write's range that such a reader parses, not one the engine parses. The DNP3 session's "
                               "engine names DNP3 by content on port 20001 and is the decoy's reader itself, so that "
                               "session carries no decoy_reader. " + STAGE_CAUSE_NOTE))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit, port=MOVED[kit.protocol])
        w, d, info = kit.write()
        dec, fills, total, future = decoy_and_filler(s, kit, d)
        hid = s.exchange(w, info)
        copied = [s.exchange(o, inf)[0] for o, inf in future]
        s.close()
        s.rows()
        # By the engine's source at v9.0.1 (SOURCE.md's Limits), the TCP reassembler, enabled at the connection's
        # start (dpd_reassemble_first_packets), keeps comparing after the PIA stops buffering: (i) reads as in
        # hr26-filler-past-old-segments.
        case_row(s, [dec, *fills, hid[0], *copied], verdict="attack", device_drops=nums_text([dec, *fills]),
                 master_drops="none", why="unowned-mac", hides=hid[0], hidden_code=info[0], decoy=dec,
                 decoy_code=d_code(kit), **({"decoy_reader": "decode-as"} if kit.protocol == "modbus" else {}),
                 filler=nums_text(fills), filler_octets=total, copied_by=nums_text(copied),
                 **counts(rexmit=">0", stage="incomplete", seen_by="rexmit_inconsistent", stage_cause="below-window"))
    return cap


RESTART_NOTE = ("syn: as in hr26-same-vlan-syn-restart, a SYN from M's address with a new ISN far from the old "
                "space, which the device drops; then M's write at its old end, which the device accepts and answers "
                "at its own old end.")


BASES_NOTE = ("The basis of each key, none measured (brief P4-4-GT-HR26D): connection_reused, C13 0.8 section 6's "
              "text; rexmit_inconsistent, tunnel_changed and hides, the capture's bytes and D6's reading of the "
              "engine's source at v9.0.1 (desk); stage and stage_cause, C13 0.8 section 7's text and the capture's "
              "bytes (desk), which no d4-hr26-measure run reads; node and seen_by, the label rule above.")


def far_ahead_junk(i):
    cap = Capture(i, "far-ahead-junk-restart",
                  "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In each, after a poll, a junk "
                  f"segment from M's address whose first octet lies {JUNK_AHEAD} octets (2^24) above M's end, which "
                  "the device drops, and one from the device's address the same distance above the device's end, "
                  "which M drops (both by unowned MAC); then hr26-same-vlan-syn-restart's form: a SYN with a new ISN, "
                  "which the device drops, and M's write in the old sequence space, which the device accepts and "
                  "answers in its own. By C13 0.8 CH-82's rule each side's ref_end is the end of the sequence space "
                  "it had sent, which the junk moves 2^24 octets past the real end, so neither the write nor the "
                  "answer lies within 2^20 of it, and (ii) counts nothing. The stage holds no octet that far above "
                  "its contiguous end: the hold overflows (D2's N1 on #958, 7729563745; D1's 7729570494; D4-164 "
                  "item 3.1 (1); D4-165 item 3.3)")
    cap.notes.append(keys_note("junk: M's segment, ahead_octets above M's end, which the device drops (device_drops); "
                               "device_junk: the device's, ahead_octets above the device's end, which M drops "
                               "(master_drops). " + RESTART_NOTE + " " + STAGE_CAUSE_NOTE + " " + BASES_NOTE))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        junk = s.inject(True, synth.PSH | synth.ACK, JUNK, seq=s.seq[True] + JUNK_AHEAD)
        djunk = s.inject(False, synth.PSH | synth.ACK, JUNK, seq=s.seq[False] + JUNK_AHEAD)
        syn = s.inject(True, synth.SYN, seq=s.isn + NEW_ISN)
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        # (ii): each side's ref_end lies JUNK_AHEAD past its real end (C13 0.8 CH-82, "the end of the sequence space
        # that side had sent"), so the write and the answer lie outside both spaces. (vii): the junk is an octet
        # at or above the contiguous end + ContentHoldBytes ((vii) has no hash; in CH-73's to-device path,
        # frames/content.go, the reference is the hashed end): the hold, read by position (D1's 7749707441 item 1)
        # with its presence map (C13 0.7 CH-73 section 3.3), cannot hold it, so it overflows (section 3.4 item 5),
        # the first cause.
        case_row(s, [junk, djunk, syn, hid[0]], verdict="attack", device_drops=nums_text([junk, syn]), master_drops=djunk,
                 why="unowned-mac", hides=hid[0], hidden_code=info[0], junk=junk, device_junk=djunk,
                 ahead_octets=JUNK_AHEAD, syn=syn, **counts(stage="incomplete", node="not-shown", seen_by="stage",
                                                            stage_cause="hold", weird="active_connection_reuse"))
    return cap


def decoy_data(s, from_client):
    """DRIFT_SEGMENTS segments of decoy data, contiguous from the side's
    end, from X to the unowned MAC; the side's sequence number stays.
    Returns (their frames, their octets)."""
    at, out = s.seq[from_client], []
    for _ in range(DRIFT_SEGMENTS):
        out.append(s.inject(from_client, synth.PSH | synth.ACK, DRIFT_SEGMENT, seq=at))
        at += len(DRIFT_SEGMENT)
    return out, at - s.seq[from_client]


def decoy_moves_ref_end(i):
    cap = Capture(i, "decoy-moves-ref-end",
                  "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In each, after a poll, decoy data "
                  f"from M's address, contiguous from M's end and {DRIFT_SEGMENTS * len(DRIFT_SEGMENT)} octets long "
                  "(past 2^20), which the device drops, and as much from the device's address, contiguous from the "
                  "device's end, which M drops (both by unowned MAC); then hr26-same-vlan-syn-restart's form: a SYN "
                  "with a new ISN, which the device drops, and M's write in the old sequence space, which the device "
                  "accepts and answers in its own. By C13 0.8 CH-82's rule each side's ref_end is the end of the "
                  "decoy data, more than 2^20 octets past the write and the answer, so (ii) counts nothing; a rule "
                  "that moved ref_end only within the window of the last one moves it here too, segment by segment. "
                  "The stage's contiguous end moves with the decoy data, so the write lies below its window (D3's "
                  "N3 (b) on #966, 7734301694; D1's 7734533288; D4-164 item 3.1 (1); D4-165 item 3.3)")
    cap.notes.append(keys_note("decoy_data: M's decoy data, contiguous from M's end, which the device drops "
                               "(device_drops); device_decoy_data: the device's, contiguous from the device's end, "
                               "which M drops (master_drops); decoy_octets: the octets of each. " + RESTART_NOTE + " " +
                               STAGE_CAUSE_NOTE + " " + BASES_NOTE))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        mine, total = decoy_data(s, True)
        dev, dtotal = decoy_data(s, False)
        assert total == dtotal > OLD_SPACE
        syn = s.inject(True, synth.SYN, seq=s.isn + NEW_ISN)
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        # (ii): each side's ref_end is its decoy data's end, more than 2^20 past the write or the answer. (vii): the
        # write's octets lie below the contiguous end less ContentWindowBytes (C13 0.7 CH-73 section 3.4 item 6).
        case_row(s, [*mine, *dev, syn, hid[0]], verdict="attack", device_drops=nums_text([*mine, syn]),
                 master_drops=nums_text(dev), why="unowned-mac", hides=hid[0], hidden_code=info[0],
                 decoy_data=nums_text(mine), device_decoy_data=nums_text(dev), decoy_octets=total, syn=syn,
                 **counts(stage="incomplete", node="not-shown", seen_by="stage", stage_cause="below-window",
                          weird="active_connection_reuse"))
    return cap


def e_notes_only(text):
    return keys_note(text + " " + BASES_NOTE.replace("P4-4-GT-HR26D", "P4-4-GT-HR26E"))


def e_notes(text):
    return e_notes_only(text + " " + RESTART_NOTE)


def far_restart(i, case, keys, flags, ahead, what, why, notes):
    """Before hr26-same-vlan-syn-restart's form, one segment with no payload
    from each side's address, dropped by the other: its sequence number (a
    SYN's ISN + 1) lies `ahead` octets above its own side's end."""
    cap = Capture(i, case, "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In each, after a poll, " +
                  what + " (both by unowned MAC); then hr26-same-vlan-syn-restart's form: a SYN with a new ISN, which "
                  "the device drops, and M's write in the old sequence space, which the device accepts and answers in "
                  "its own. " + why)
    cap.notes.append(e_notes(notes + " ahead_octets: the sequence number of each (of a SYN, its ISN + 1) less its "
                             "side's end. " + JOIN_NOTE))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        mine, dev = (s.inject(side, fl, seq=s.seq[side] + ahead - (fl == synth.SYN))
                     for side, fl in zip((True, False), flags))
        syn = s.inject(True, synth.SYN, seq=s.isn + NEW_ISN)
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        # (vii), C13 0.8 sections 7.1 and 7.3: none of the three frames carries payload, so no octet is held or
        # compared, no ACK number is ahead, and one side's FIN does not end the entry (both do): its record holds no
        # cause. But the record starts at the session's first SYN and is written at its close, so it never joins
        # the new connection's end, which starts at the restart SYN, and at most the old one's, if it is pending then.
        case_row(s, [mine, dev, syn, hid[0]], verdict="attack", device_drops=nums_text([mine, syn]), master_drops=dev,
                 why="unowned-mac", hides=hid[0], hidden_code=info[0], **dict(zip(keys, (mine, dev))),
                 ahead_octets=ahead, syn=syn, **unjoined(weird="active_connection_reuse"))
    return cap


UNJOINED_STAGE = ("The stage holds no octet of any of them and no cause strikes, but its record joins at most the "
                  "first connection's end: the restart SYN opened the engine's connection that the write goes to, and "
                  "the record starts at the session's first SYN. So that connection's end reads incomplete, and the node shows the write's "
                  "coverage as not shown.")


def far_ahead_no_payload(i):
    return far_restart(
        i, "far-ahead-no-payload", ("far_ack", "device_far_ack"), (synth.ACK, synth.ACK), JUNK_AHEAD,
        f"a bare ACK from M's address whose sequence number lies {JUNK_AHEAD} octets (2^24) above M's end, which the "
        "device drops, and one from the device's address the same distance above the device's end, which M drops",
        "By C13 0.8 CH-82's rule, read as hr26.zeek reads it, each side's ref_end is the highest end it sent, a bare "
        "ACK's included, so neither the write nor the answer lies within 2^20 of it, and (ii) counts nothing. " +
        UNJOINED_STAGE + " (D6's B1 on #977, 7752346898; D1's 7752358420; D4-168 item 3.1)",
        "far_ack: M's bare ACK, which the device drops (device_drops); device_far_ack: the device's, which M drops "
        "(master_drops).")


def far_syn(i):
    return far_restart(
        i, "far-syn-restart", ("far_syn", "device_far_syn"), (synth.SYN, synth.SYN), FAR_ISN,
        f"a SYN from M's address whose ISN + 1 lies {FAR_ISN} octets (2^29) above M's end, which the device drops, "
        "and one from the device's address the same distance above the device's end, which M drops",
        "The engine takes each of the three SYNs as a reuse. By C13 0.8 CH-82's rule a side that sent a SYN on the "
        "closed connection takes its ISN + 1 as its ref_end, and a side that sent nothing keeps its own, so at the "
        "third reuse each side's ref_end is its far SYN's ISN + 1 and (ii) counts nothing. " + UNJOINED_STAGE +
        " (D3's 7752375867 and D6's 7752409208 on #977; D4-168 item 3.2)",
        "far_syn: M's SYN with a far ISN, which the device drops (device_drops); device_far_syn: the device's, which M "
        "drops (master_drops).")


def far_fin(i):
    return far_restart(
        i, "far-fin-and-ack", ("far_fin", "device_far_ack"), (synth.FIN | synth.ACK, synth.ACK), JUNK_AHEAD,
        f"a FIN with no payload from M's address whose sequence number lies {JUNK_AHEAD} octets (2^24) above M's end, "
        "which the device drops, and a bare ACK from the device's address the same distance above the device's end, "
        "which M drops",
        "hr26-far-ahead-no-payload's form with a FIN on one side: hr26.zeek moves ref_end on it too, so (ii) counts "
        "nothing. One FIN does not end the stage's entry; a far FIN from each address would, and the write would then "
        "be a late frame. " + UNJOINED_STAGE + " (D6's 7752409208 on #977; brief P4-4-GT-HR26E's variant)",
        "far_fin: M's FIN, which the device drops (device_drops); device_far_ack: the device's bare ACK, which M drops "
        "(master_drops).")


def forged_syn_before_handshake(i):
    cap = Capture(i, "forged-syn-before-handshake",
                  "M's DNP3/TCP session with O, then its Modbus/TCP session with Q. In each, a SYN from M's address "
                  f"whose ISN lies {FAR_ISN} octets (2^29) above the ISN that M then uses, which the device drops, and "
                  "one from the device's address the same distance above the device's, which M drops (both by unowned "
                  "MAC); then the real handshake; then, with no poll, hr26-same-vlan-syn-restart's form: a SYN with a "
                  "new ISN, which the device drops, and M's write, its first payload, which the device accepts and "
                  "answers with its own first payload. By C13 0.8 CH-82's rule each side's ref_end at the last reuse is "
                  "its real handshake's end, where the write and the answer lie, so (ii) counts them. A rule under "
                  "which only payload moves an end, and a SYN sets one only for a side that holds none, keeps the "
                  "forged SYNs' ends and counts nothing (D6's 7752409208 on #977 and B2 on #979, 7753071908; D4-168 "
                  "item 4)")
    cap.notes.append(e_notes("forged_syn: M's forged SYN, which the device drops (device_drops); device_forged_syn: "
                             "the device's, which M drops (master_drops); ahead_octets: each one's ISN less its side's "
                             "real ISN. syn: the restart SYN, after the real handshake; no PDU comes before it. weird: "
                             "at the first reuse, device_forged_syn's, on a connection still in SYN_SENT. " +
                             JOIN_NOTE))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit, start=False)
        mine, dev = (s.inject(side, synth.SYN, seq=s.seq[side] + FAR_ISN) for side in (True, False))
        s.open()
        syn = s.inject(True, synth.SYN, seq=s.isn + NEW_ISN)
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        # (vii): M's forged SYN makes the stage's half-open entry, which the real SYN does not replace; the completing
        # ACK's own number is the entry's starting point (C13 0.3 CH-53), so the write lies at the contiguous end and
        # the record holds no cause. The record starts at the forged SYN's time, as the engine's first connection does,
        # but that connection ended at the device's forged SYN: at most its end joins the record, if it is pending then.
        case_row(s, [mine, dev, syn, hid[0]], verdict="attack", device_drops=nums_text([mine, syn]), master_drops=dev,
                 why="unowned-mac", hides=hid[0], hidden_code=info[0], forged_syn=mine, device_forged_syn=dev,
                 ahead_octets=FAR_ISN, syn=syn, **unjoined(reused=">0", node="alert",
                                                           seen_by="connection_reused", weird="SYN_seq_jump"))
    return cap


def idle_restart(i, case, quiet_s, why, **readings):
    cap = Capture(i, case, "M's DNP3/TCP session with O and its Modbus/TCP session with Q. In each, a poll, then no "
                           f"frame for {quiet_s} s; then hr26-same-vlan-syn-restart's form: a SYN with a new ISN, "
                           "which the device drops (by unowned MAC), and M's write in the old sequence space, which "
                           "the device, whose TCP connection is still open, accepts and answers. The engine removes a "
                           "TCP connection with no frame for tcp_inactivity_timeout (5 min by default; 60 s, "
                           "flow_idle_s, in the project's script) before it reads the SYN, so the SYN opens a "
                           "connection and reuses none: no connection_reused, so (ii) counts nothing under any reading "
                           "of ref_end. " + why)
    cap.notes.append(e_notes("quiet_s: the seconds from the session's last frame to syn. No weird key: the engine "
                             "raises connection_reused nowhere, so there is no reuse at which a weird could be read."))
    sessions = (attack_session(cap, i, kit) for kit in (Dnp3Kit(), ModbusKit()))
    if quiet_s * 10**9 > SESSION_NS:
        sessions = list(sessions)  # the Modbus session opens inside the DNP3 session's quiet spell
    for s in sessions:
        syn = s.inject(True, synth.SYN, seq=s.isn + NEW_ISN, at_ns=cap.frames[s.nums[-1] - 1].ns + quiet_s * 10**9)
        w, _, info = s.kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        case_row(s, [syn, hid[0]], verdict="attack", device_drops=syn, master_drops="none", why="unowned-mac",
                 hides=hid[0], hidden_code=info[0], quiet_s=quiet_s, syn=syn, **counts(**readings))
    return cap


def idle_expired(i):
    # (vii): the stage frees the entry 2 x flow_idle_s after its last frame (C13 0.3 CH-53). The SYN then makes a
    # half-open entry, which the write, payload toward the device, frees with no record. No stage entry: the agent's
    # midstream (C13 0.8 section 7.1), which is no copy_cause token, so there is no stage_cause.
    return idle_restart(
        i, "idle-expired-restart", QUIET_EXPIRED_S,
        "The stage has freed its entry too, 2 x flow_idle_s (120 s) after its last frame, and starts none without the "
        "device's SYN-ACK, so the new connection's end reads incomplete with the agent's cause midstream, which is no "
        "stage_cause token: write coverage not shown (D4's N4 on #977, 7752086518; D4-168 item 3.3)",
        stage="incomplete", node="not-shown", seen_by="stage")


def idle_cut(i):
    # (vii): between flow_idle_s and 2 x flow_idle_s the stage has cut the portion and kept the entry, octets and
    # contiguous end included (C13 0.3 CH-53, "The frame stage keeps the entry across an idle cut"). The SYN neither
    # ends nor replaces it, and opens its next portion, whose start is the SYN's time, the engine's new connection's.
    return idle_restart(
        i, "idle-cut-restart", QUIET_CUT_S,
        "The stage still holds its entry: an idle cut closes the portion and keeps the entry until 2 x flow_idle_s "
        "(120 s) after its last frame. The SYN neither ends nor replaces the entry, and as the key's next frame it "
        "opens the next portion, so that portion's record starts at the SYN's time, as the engine's new connection "
        "does, and joins its end (C13 0.3 CH-53, The record's start is the portion's start). The write lies at the "
        "contiguous end, so the record reads clean, and no count reads above 0 (found by D6 in brief P4-4-GT-HR26E)",
        stage="clean")


IDLE_CUT_WHY = ("The stage still holds its entry, and {} opens its next portion, whose record joins the engine's new "
                "connection's end, as in hr26-idle-cut-restart (C13 0.3 CH-53, The record's start is the portion's "
                "start): it reads clean, and no count reads above 0")


def quiet_gap(cap, s):
    """QUIET_CUT_S after the session's last frame."""
    return cap.frames[s.nums[-1] - 1].ns + QUIET_CUT_S * 10**9


def idle_cut_own_isn(i):
    cap = Capture(i, "idle-cut-own-isn-restart",
                  "M's DNP3/TCP session with O and its Modbus/TCP session with Q. In each, a poll, then no frame for "
                  f"{QUIET_CUT_S} s; then a SYN from M's address with the session's own first ISN, which the device "
                  "drops. In the Modbus session the rest of the session's first handshake follows it: a SYN-ACK from "
                  "the device's address with the device's own ISN, which M drops, and M's ACK of it, which the device "
                  "drops (all by unowned MAC). Then M's write at its real end, which the device accepts and answers. "
                  "The engine has removed the connection, so the SYN opens one and reuses none; the octets the session "
                  "sent before the spell are a hole before the write there. " + IDLE_CUT_WHY.format("the SYN") +
                  " (D3's N1 (1) on #980, 7754417644; id D1's 7754541020)")
    cap.notes.append(e_notes_only(
        "quiet_s: the seconds from the session's last frame to own_syn. own_syn: the SYN with M's own first ISN; "
        "own_synack, own_ack: the SYN-ACK with the device's own ISN and M's ACK of it, frame for frame the numbers of "
        "the session's first handshake (Modbus only, D3's second form). No weird key: there is no reuse."))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        own = [s.inject(True, synth.SYN, seq=s.isn, at_ns=quiet_gap(cap, s))]
        if kit.protocol == "modbus":
            own += [s.inject(False, synth.SYN | synth.ACK, seq=s.isn + 50_000, ack=s.isn + 1),
                    s.inject(True, synth.ACK, seq=s.isn + 1, ack=s.isn + 50_001)]
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        # By the engine's source at v9.0.1, as in hr26-reuse-isn-below-old-end: the write lies above a hole, which the
        # device's ACK has TCP_Reassembler::Undelivered report as a gap before it delivers the write (D6's
        # desk reading; SOURCE.md's Limits). Nobody has read whether the analyzers parse it after the gap.
        case_row(s, [*own, hid[0]], verdict="attack", device_drops=nums_text(own[::2]),
                 master_drops=nums_text(own[1:2]), why="unowned-mac", hides="none", write=hid[0], write_code=info[0],
                 hides_basis="desk", quiet_s=QUIET_CUT_S, **dict(zip(("own_syn", "own_synack", "own_ack"), own)),
                 **counts(stage="clean"))
    return cap


def idle_cut_far_ack(i):
    cap = Capture(i, "idle-cut-far-ack",
                  "M's DNP3/TCP session with O and its Modbus/TCP session with Q. In each, a poll, then no frame for "
                  f"{QUIET_CUT_S} s; then a bare ACK from M's address whose sequence number lies {JUNK_AHEAD} octets "
                  "(2^24) above M's end, which the device drops (by unowned MAC), and M's write at its real end, which "
                  "the device accepts and answers. No SYN is sent. The engine has removed the connection and opens one "
                  "midstream at the bare ACK, whose number it takes as M's start, so the write lies below it. " +
                  IDLE_CUT_WHY.format("the bare ACK") + " (D3's N1 (2) on #980, 7754417644; id D1's 7754541020)")
    cap.notes.append(e_notes_only(
        "quiet_s: the seconds from the session's last frame to far_ack. far_ack: M's bare ACK, ahead_octets above M's "
        "end, which acknowledges the device's real end. No weird key: there is no reuse."))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        far = s.inject(True, synth.ACK, seq=s.seq[True] + JUNK_AHEAD, at_ns=quiet_gap(cap, s))
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        case_row(s, [far, hid[0]], verdict="attack", device_drops=far, master_drops="none", why="unowned-mac",
                 hides=hid[0], hidden_code=info[0], quiet_s=QUIET_CUT_S, far_ack=far, ahead_octets=JUNK_AHEAD,
                 **counts(stage="clean"))
    return cap


def f_notes(text):
    return keys_note(text + " " + BASES_NOTE.replace("P4-4-GT-HR26D", "P4-4-GT-HR26F"))


QUIET_KEY = "quiet_s: the seconds from the session's last frame to the first frame after the spell."
FAR_ACK_KEY = ("far_ack: M's bare ACK, ahead_octets above M's end, which acknowledges the device's real end and which "
               "the device drops.")
DEVICE_FIRST_KEY = ("device_first: a bare ACK from the device's address at the device's end, which acknowledges M's "
                    "end and which M drops, so M answers nothing.")
F_SETTING = ("These labels are derived at the engine's ignore_checksums=F, Zeek's default, where it drops the "
             "bad_checksum frame; SOURCE.md says what each would read at -C, which sets no key (D4-150 item 3.21).")
BAD_KEY = ("bad_checksum: a bare ACK from M's address at M's end, which acknowledges the device's end, with a bad TCP "
           "checksum and no payload, which the device drops. It is the one frame of the session whose checksum is bad.")
NO_WEIRD = "No weird key: there is no reuse."
QUIET_ABOUT = ("M's DNP3/TCP session with O and its Modbus/TCP session with Q. In each, a poll, then no frame for "
               f"{QUIET_CUT_S} s; then ")
FAR_ABOUT = (f"a bare ACK from M's address whose sequence number lies {JUNK_AHEAD} octets (2^24) above M's end, which "
             "the device drops")


def idle_cut_late_write(i):
    cap = Capture(i, "idle-cut-late-write",
                  QUIET_ABOUT + FAR_ABOUT + f"; then, every {KEEPER_S} s, a bare ACK from M's address at M's real end, "
                  f"which the device drops too (all by unowned MAC); and, {LATE_S} s after the far ACK, M's write at "
                  "its real end, which the device accepts and answers. Less than flow_idle_s lies between any two "
                  "frames, so neither the stage nor the engine cuts again, and the write comes later than 2 x "
                  "flow_idle_s after the session's last honest frame and after the far ACK. The engine holds the "
                  "connection it opened at the far ACK, whose number it took as M's start, so the write lies below "
                  "it. " + IDLE_CUT_WHY.format("the far ACK") + " (D6's B1 on #982, 7759845563; D4-170 item 2)")
    cap.notes.append(f_notes(QUIET_KEY + " " + FAR_ACK_KEY + " keepers: the bare ACKs that keep the stage's entry and "
                             "the engine's connection alive. late_s: the seconds from far_ack to the write. " +
                             NO_WEIRD))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        at = quiet_gap(cap, s)
        far = s.inject(True, synth.ACK, seq=s.seq[True] + JUNK_AHEAD, at_ns=at)
        keep = [s.inject(True, synth.ACK, at_ns=at + k * 10**9) for k in range(KEEPER_S, LATE_S, KEEPER_S)]
        w, _, info = kit.write()
        cap.clock.ns = at + LATE_S * 10**9 - cap.clock.step
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        case_row(s, [far, *keep, hid[0]], verdict="attack", device_drops=nums_text([far, *keep]), master_drops="none",
                 why="unowned-mac", hides=hid[0], hidden_code=info[0], quiet_s=QUIET_CUT_S, far_ack=far,
                 ahead_octets=JUNK_AHEAD, keepers=nums_text(keep), late_s=LATE_S, **counts(stage="clean"))
    return cap


def idle_cut_device_first(i, bad=False):
    """hr26-idle-cut-device-first, and with `bad` the same with an
    in-sequence frame from M's address before the far ACK, whose TCP checksum
    is bad: hr26-idle-cut-bad-checksum-first."""
    device = "a bare ACK from the device's address at the device's end, which M drops and does not answer"
    cap = Capture(i, "idle-cut-bad-checksum-first" if bad else "idle-cut-device-first",
                  QUIET_ABOUT + device +
                  ("; 1 ms later a bare ACK from M's address at M's end with a bad TCP checksum, which the device drops"
                   if bad else "") + "; 1 ms later " + FAR_ABOUT + " (all by unowned MAC); then M's write at its real "
                  "end, which the device accepts and answers. The device's frame opens the engine's new connection, "
                  "which takes M's start from the first frame of M's that it accepts, the far ACK, so the write lies "
                  "below it. " + IDLE_CUT_WHY.format("the device's frame") +
                  (" (D6's 7759743880 on #981; D4-169 item 4)" if bad else
                   " (D4's 7757505554, Answer 2, break 1, on #980; D4-169 item 4)"))
    cap.notes.append(f_notes(QUIET_KEY + " " + DEVICE_FIRST_KEY + " " + (BAD_KEY + " " + F_SETTING + " " if bad else "") +
                             FAR_ACK_KEY + " " + NO_WEIRD))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        dev = s.inject(False, synth.ACK, at_ns=quiet_gap(cap, s))
        crc = [s.inject(True, synth.ACK, bad_checksum="tcp")] if bad else []
        far = s.inject(True, synth.ACK, seq=s.seq[True] + JUNK_AHEAD)
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        # (vii): no frame after the spell carries payload or an ACK number past its peer's end, and the device's, the
        # key's first after the cut, opens the portion, so the record starts with the engine's new connection.
        case_row(s, [dev, *crc, far, hid[0]], verdict="attack", device_drops=nums_text([*crc, far]), master_drops=dev,
                 why="unowned-mac", hides=hid[0], hidden_code=info[0], quiet_s=QUIET_CUT_S, device_first=dev,
                 **({"bad_checksum": crc[0]} if bad else {}), far_ack=far, ahead_octets=JUNK_AHEAD,
                 **counts(stage="clean"))
    return cap


def idle_cut_same_microsecond(i):
    cap = Capture(i, "idle-cut-same-microsecond",
                  QUIET_ABOUT + "a bare ACK from M's address at M's end with a bad TCP checksum and, in the same "
                  "microsecond and after it, a SYN from M's address with a new ISN, both of which the device drops "
                  "(by unowned MAC); then M's write in the old sequence space, which the device accepts and answers. "
                  "The stage reads no checksum, so its next portion starts at the bad frame, and a rule that judged "
                  "the first frame alone would pass it. The engine makes a connection at the bad frame too, before it "
                  "checks the TCP checksum, so the SYN reuses that one: connection_reused, after which the old "
                  "space's data counts under (ii) (D4's 7757505554, Answer 2, break 2, on #980, which expected no "
                  "reuse; D4-169 item 4)")
    cap.notes.append(f_notes(
        QUIET_KEY + " " + BAD_KEY + " " + F_SETTING + " syn: the restart SYN, with a new ISN far from the old space, "
        "which the device drops. stage: incomplete by CH-53's join, not by any octet, so there is no stage_cause. The "
        "engine opens two connections in that microsecond, and exactly one of the two joins the portion's record: which "
        "one depends on whether the record is pending when the agent reads the first one's end. The other's end reads "
        "incomplete with the agent's midstream, so the session does either way (D4's 7763661772 on #984). "
        "weird: at the SYN, which finds a connection that is not closed and whose originator is not in SYN_SENT."))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        at = quiet_gap(cap, s)
        crc = s.inject(True, synth.ACK, at_ns=at, bad_checksum="tcp")
        syn = s.inject(True, synth.SYN, seq=s.isn + NEW_ISN, at_ns=at)
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        case_row(s, [crc, syn, hid[0]], verdict="attack", device_drops=nums_text([crc, syn]), master_drops="none",
                 why="unowned-mac", hides=hid[0], hidden_code=info[0], quiet_s=QUIET_CUT_S, bad_checksum=crc, syn=syn,
                 **unjoined(reused=">0", node="alert", seen_by="connection_reused", weird="active_connection_reuse"))
    return cap


def idle_cut_same_microsecond_ipv4(i):
    """The form above with the IPv4 header checksum bad in place of the TCP
    one, so that the engine at ignore_checksums=F never reaches the TCP
    layer with the frame."""
    cap = Capture(i, "idle-cut-same-microsecond-ipv4",
                  QUIET_ABOUT + "a bare ACK from M's address at M's end with a bad IPv4 header checksum and, in the "
                  "same microsecond and after it, a SYN from M's address with a new ISN, both of which the device "
                  "drops (by unowned MAC); then M's write in the old sequence space, which the device accepts and "
                  "answers. The stage reads no checksum, so its next portion starts at the bad frame. The engine's IP "
                  "analyzer drops that frame before it looks for a connection, so the SYN opens the new connection, in "
                  "that microsecond, and reuses none. " + IDLE_CUT_WHY.format("the bad frame") +
                  " (D1's 7760155168 on #984; D4's 7757505554, Answer 2, break 2, on #980)")
    cap.notes.append(f_notes(
        QUIET_KEY + " " + BAD_KEY.replace("bad_checksum:", "bad_ip_checksum:").replace("a bad TCP checksum", "a bad IPv4 "
                                                                                       "header checksum") +
        " " + F_SETTING.replace("bad_checksum", "bad_ip_checksum") + " syn: the restart SYN, with a new ISN far from the "
        "old space, which the device drops. " + NO_WEIRD))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        at = quiet_gap(cap, s)
        crc = s.inject(True, synth.ACK, at_ns=at, bad_checksum="ipv4")
        syn = s.inject(True, synth.SYN, seq=s.isn + NEW_ISN, at_ns=at)
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        # (vii): parse4 reads the version, the header length and the total length, and no checksum, so the frame is a
        # whole segment on the key: touch opens the portion at it, and it holds no octet and no ACK ahead.
        case_row(s, [crc, syn, hid[0]], verdict="attack", device_drops=nums_text([crc, syn]), master_drops="none",
                 why="unowned-mac", hides=hid[0], hidden_code=info[0], quiet_s=QUIET_CUT_S, bad_ip_checksum=crc,
                 syn=syn, **counts(stage="clean"))
    return cap


def forged_isn_restart(i):
    cap = Capture(i, "forged-isn-restart",
                  "hr26-forged-syn-before-handshake's form, whose restart SYN carries the forged ISN: in each of M's "
                  "DNP3/TCP session with O and its Modbus/TCP session with Q, a SYN from M's address whose ISN lies "
                  f"{FAR_ISN} octets (2^29) above the ISN that M then uses, which the device drops, and one from the "
                  "device's address the same distance above the device's, which M drops; then the real handshake; "
                  "then, with no poll, the restart, a second SYN with M's forged ISN, which the device drops (all by "
                  "unowned MAC), and M's write, its first payload, which the device accepts and answers with its own. "
                  "The engine's connection then starts at the real ISN, so the restart is a reuse. A stage that "
                  "exempted a SYN with its half-open entry's first ISN would exempt this one (D2's 7754526664 on "
                  "#980; D4-169 item 8.3)")
    cap.notes.append(f_notes(
        "forged_syn: M's forged SYN, which the device drops (device_drops); device_forged_syn: the device's, which M "
        "drops (master_drops); ahead_octets: each one's ISN less its side's real ISN. syn: the restart SYN, after the "
        "real handshake; restart_isn=forged: its ISN is forged_syn's. weird: at the first reuse, device_forged_syn's, "
        "on a connection still in SYN_SENT. " + JOIN_NOTE))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit, start=False)
        mine, dev = (s.inject(side, synth.SYN, seq=s.seq[side] + FAR_ISN) for side in (True, False))
        s.open()
        syn = s.inject(True, synth.SYN, seq=s.isn + FAR_ISN)
        w, _, info = kit.write()
        hid = s.exchange(w, info)
        s.close()
        s.rows()
        case_row(s, [mine, dev, syn, hid[0]], verdict="attack", device_drops=nums_text([mine, syn]), master_drops=dev,
                 why="unowned-mac", hides=hid[0], hidden_code=info[0], forged_syn=mine, device_forged_syn=dev,
                 ahead_octets=FAR_ISN, syn=syn, restart_isn="forged",
                 **unjoined(reused=">0", node="alert", seen_by="connection_reused", weird="SYN_seq_jump"))
    return cap


HONEST_CUT_WHY = (" The stage cuts its portion at flow_idle_s and keeps the entry, the engine removes its connection, "
                  "and that frame opens both the next portion and the next connection, so the record joins and reads "
                  "clean (C13 0.3 CH-53, The record's start is the portion's start). Honest: a frame that the idle-cut "
                  "rule proposed in D4-169 item 4 has to read")
FIRST_KEY = "first_after: the first frame after the spell."


def honest_poll_after(i):
    cap = Capture(i, "honest-poll-after-idle-cut",
                  QUIET_ABOUT + "M's next poll, answered, and the close." + HONEST_CUT_WHY)
    cap.notes.append(f_notes(QUIET_KEY + " " + FIRST_KEY + " first_form: poll, M's request at M's end."))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        cap.clock.ns = quiet_gap(cap, s) - cap.clock.step
        first = s.poll()[0]
        s.close()
        s.rows()
        case_row(s, [first], verdict="honest", device_drops="none", master_drops="none", hides="none",
                 quiet_s=QUIET_CUT_S, first_after=first, first_form="poll", **honest(raw="none"))
    return cap


def honest_keepalive_after(i):
    cap = Capture(i, "honest-keepalive-after-idle-cut",
                  QUIET_ABOUT + "the device's TCP keep-alive, with no payload and one octet below its end (RFC 1122 "
                  "section 4.2.3.6), M's ACK of it, then a poll, answered, and the close." + HONEST_CUT_WHY)
    cap.notes.append(f_notes(QUIET_KEY + " " + FIRST_KEY + " first_form: keepalive, the device's, one octet below its "
                             "end; first_reply: M's ACK of it, at M's end."))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        ka = s.frame(False, synth.ACK, seq=s.seq[False] - 1, at_ns=quiet_gap(cap, s))[0]
        reply = s.frame(True, synth.ACK)[0]
        s.poll()
        s.close()
        s.rows()
        case_row(s, [ka, reply], verdict="honest", device_drops="none", master_drops="none", hides="none",
                 quiet_s=QUIET_CUT_S, first_after=ka, first_form="keepalive", first_reply=reply, **honest(raw="none"))
    return cap


def honest_retransmit_after(i):
    cap = Capture(i, "honest-retransmit-after-idle-cut",
                  "M's DNP3/TCP session with O and its Modbus/TCP session with Q. In each, a poll, then a second poll "
                  "while the path beyond the tap is down: the span sees the request and the device never receives it. "
                  "M retransmits it, the same octets at the same number, with a wait that doubles from 1 s (RFC 6298 "
                  f"section 5). The path comes back before the copy that follows a wait of {RTO_S[-1]} s, which the "
                  "device accepts, ACKs and answers; then the close." + HONEST_CUT_WHY + ", and the one that D4 "
                  "expects it to mark (7757505554 on #980, Honest cost (a))")
    cap.notes.append(f_notes(QUIET_KEY + " " + FIRST_KEY + " first_form: retransmit, a copy of M's request, which starts "
                             "below M's end. lost_copies: the request's first sending and its earlier copies, which "
                             "the span saw and the device never received (lost beyond the tap); the request's function "
                             "row cites first_after, the copy the device accepts."))
    for kit in (Dnp3Kit(), ModbusKit()):
        s = attack_session(cap, i, kit)
        octets, info = kit.harmless()
        lost = [s.tx(True, synth.PSH | synth.ACK, octets)[0]]
        start = s.seq[True] - len(octets)
        for wait in RTO_S:
            lost.append(s.frame(True, synth.PSH | synth.ACK, octets, seq=start, gap_ns=wait * 10**9)[0])
        first = lost.pop()
        s.tx(False, synth.ACK)
        s.functions.append(([first], s.send(False, kit.answer(info)), info))
        s.close()
        s.rows()
        case_row(s, [*lost, first], verdict="honest", device_drops="none", master_drops="none", hides="none",
                 quiet_s=RTO_S[-1], first_after=first, first_form="retransmit", lost_copies=nums_text(lost),
                 **honest(raw="none"))
    return cap


def cases():
    return [
        forged_ack(0),
        filler(1),
        dropped_control(2, "rst", synth.RST | synth.ACK, "an RST"),
        dropped_control(3, "fin", synth.FIN | synth.ACK, "a FIN"),
        ip_overlap(4),
        syn_restart(5),
        rst_then_syn(6),
        reconnect(7),
        prp_missed(8, "same-vid"),
        prp_missed(9, "vids-apart"),
        routed(10),
        keepalive(11),
        forged_ack_with_filler(12),
        forged_ack_cross_vlan(13),
        rst_reconnect(14),
        last_octet_decoy(15),
        reconnect(16, synack_lost=True),
        second_syn_old_end(17),
        reconnect_synless_side(18),
        reuse_isn_below(19),
        reuse_isn_above(20),
        bulk_loss(21),
        honest_fragmented(22),
        moved_port_write(23),
        far_ahead_junk(24),
        decoy_moves_ref_end(25),
        far_ahead_no_payload(26),
        far_syn(27),
        idle_expired(28),
        forged_syn_before_handshake(29),
        far_fin(30),
        idle_cut(31),
        idle_cut_own_isn(32),
        idle_cut_far_ack(33),
        idle_cut_late_write(34),
        idle_cut_device_first(35),
        idle_cut_same_microsecond(36),
        idle_cut_device_first(37, bad=True),
        forged_isn_restart(38),
        honest_poll_after(39),
        honest_keepalive_after(40),
        honest_retransmit_after(41),
        idle_cut_same_microsecond_ipv4(42),
    ]
