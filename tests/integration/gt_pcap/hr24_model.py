"""HR-24 stage 2's frame model (D6, brief P4-4-HR24-S2; D4-140 item 3).

Stdlib only, and shared with no product code: the cases' C13 records must
come from how the frames were built, never from the sensor, the engine or
the detector (brief P4-4-HR24, stage 2). This module holds the stated model
that turns built frames into the C13 0.3 records a sensor would send, and
the C2 0.10 run each case's tie points at. hr24_cases.py builds the cases
on it. Every choice the contract leaves to the model is stated here, in one
place, so that D4 can accept or correct it against C13.

The model, rule by rule (design section 6.2; C13 0.3 CH-52 to CH-55):

1. Frames. Each frame is built field by field (synth.py's functions), never
   captured, and never sent. A frame records which end sent it and whether
   the sensor sees it: a frame lost upstream of the sensor is built, counted
   by the collector, and left out of the capture.
2. PRP. On a PRP case every frame between the node and a device is sent on
   both LANs with one RCT sequence number (prp.py's trailer). The discard
   stage drops LAN B's copy, except while the case states the table full;
   then both pass, and prp_table_full rises by the copies that passed.
3. Engine connections (Zeek 9.0.1, as the design reads it; `desk`). A TCP
   connection starts at the first frame on a key; after FINs both ways or
   an RST it is removed at the first frame, on any flow, at or after
   tcp_close_delay (5 s) past the close, or at a SYN on its key with
   another ISN, which starts the next connection. A SYN with the
   connection's own ISN stays in it (CH-53, "A SYN on a key whose entry is
   tracked or kept"). Every `end` is written on frame time (CH-57).
   A UDP conversation ends `idle` at the first frame at or after its last
   frame plus flow_idle_s. A background datagram every second keeps frame
   time moving, as traffic on a site does.
4. CH-52. orig is the record's src: the SYN's sender, or a midstream
   portion's first sender. TCP payload is Zeek's TCP_Endpoint::Size(): the
   larger of the highest sequence end sent (a SYN and a FIN each take one)
   and the highest acknowledgement the peer sent, less the start, less the
   SYN octet and a FIN octet. UDP payload is the sum of the datagrams'
   payloads. Packets per direction count frames after the PRP discard.
5. CH-53. The frame stage tracks a TCP key from a node address to a listed
   endpoint once it saw the node's SYN, the device's SYN-ACK, and the
   node's plain ACK (no SYN, FIN or RST, no payload) of the device's ISN +
   1; its start is the first SYN's time. The count is, for each segment
   toward the device, its payload octets at or below the highest end seen
   before it, less a one-octet segment at the highest end - 1. A SYN's
   payload, on a tracked entry, starts at its seq + 1 and is counted as any
   other (D1's 7641335760 item 2 on #894). A SYN on a kept entry neither
   ends nor replaces it; a completed handshake replaces it, with the held
   SYN's time, after a record flagged incomplete whose start is the held
   SYN's time (D1's 7642098092 item 1), and the replacing entry writes
   every record incomplete, a state for its whole life (D1's 7642767467
   item 1). A handshake can carry payload (RFC 9293 section 3.10.7.3; RFC
   7413), so three kinds of frame end an entry that is not tracked (D4-146
   item 3.3): one toward the device that carries payload, a SYN or the
   handshake's third segment included; an IP fragment between its two
   addresses (over IPv4, of protocol 6 only); and one on its key with a
   malformed header. A half-open entry is freed with no record, so the
   handshake that completes next finds no entry. On a kept entry the frame
   is a late frame: it writes a record flagged incomplete, its start that
   frame's time, and frees the entry. A SYN toward the device that carries
   payload makes no entry. The entry's starting point, its highest end at
   tracking and the wrap rule's reference, is the seq of the node's
   completing ACK, never a SYN's (D1's 7642098092 item 2). Once the highest
   end is more than 2^30 octets above it, every later record of the entry
   is incomplete (D1's 7641853410 item 3). The stage cuts a portion at the
   first frame, on any flow, at or after the largest frame time read on its
   key plus flow_idle_s (7641853410 item 2), and the next portion starts at
   the next frame on the key (CH-53, "The record's start is the portion's
   start"). An `end` that no record joined carries `incomplete`, and no
   count. The model frees a kept entry, with no record, at the first frame
   at or after its largest frame time + 2 x flow_idle_s (CH-53, "An ended
   entry is kept for 2 x flow_idle_s"; D1's 7643224155 on #897). It frees
   no other entry at a timer: neither a half-open entry, nor a tracked one
   whose flow carried no payload, at MaxConnectTimeoutMS (30 s), which
   holds only while no record has been written for the entry nor for a kept
   one it replaced (D1's 7641414763 item 1 on #894), nor a half-open or
   tracked entry after 2 x flow_idle_s with no frame on its key. A case
   whose frames on such an entry's key would reach either timer fails its
   build.
6. CH-54. Per direction the engine holds the bytes not yet acknowledged by
   the peer. A segment wholly at or below the peer's acknowledgement is
   dropped unread; one that overlaps held bytes with different content
   raises one rexmit_inconsistency. Both directions are summed.
7. CH-55. On a tracked entry, a segment from the device that carries the
   SEL-751's password prompt `Password: ?` (S22 p. 7.32) opens a credential
   slot, and the client's next line, up to its line end, is a password
   line. password_lines counts those lines, once each however many copies
   carry them, on a joined record without `incomplete`. A prompt the
   client does not answer adds nothing. After the client's `ACC` or
   `2AC` line, client data that comes before the relay has answered it
   is a password sent before its prompt: its slot is not placed
   (`slot-not-placed`, 0.1 section 3.2), and the record carries no
   password_lines (CH-55, B-i); part 3 added this.
   This rule is a shortcut, not CH-55 itself: it finds the prompt within
   one segment, and takes the client's next data segment as the password
   line, where CH-55 places the slots on the stream after reassembly
   (C13 0.1 section 3.2's `credential` slot). The two agree on every case
   built here, because each prompt and each password line sits whole in
   one segment, with no client data between them. A later case that
   splits a prompt or a line across segments, or puts a refusal or other
   client data between the prompt and the line, is not labelled by this
   rule until the rule reads the reassembled stream.
8. Records. A `start` is emitted at its connection's first frame and an
   `end` when the connection is removed (rule 3). A TCP `end`'s last_utc
   is its last frame time while one end has not closed: the engine stops
   moving it once both ends sent a FIN or an RST, so after FINs both ways
   it is the second FIN's time (CH-53, "An `end`'s span", its Why). A key's
   first `start` in a sensor run is a first sight and carries its first
   frame's bytes. Every record cites frames by their number in the case's
   capture. Heartbeats and ticks come every SensorTickInterval (10 s) of
   sensor time.
9. The C2 run. A run's result is a committed C2 0.10 example
   (contracts/adapter/testdata) with its invocation, its times, its local
   address and its Telnet counts set by the case, so it decodes under
   contracts/adapter. An SNMPv3 invocation's limits are the collector's
   (snmpLimits, modules/security/collector/snmp.go): step_timeout_ms the
   longest timeout_ms of the run's steps, and deadline_ms and
   max_response_bytes the run's, from the committed register example. Its
   wire form follows the design's section 3: the
   stored credential `[REDACTED]\\r\\n` is p octets of secret and CR LF on
   the wire, each refusal is 3 octets, the relay's commands are
   command_octets_received octets in its first reply, and an SNMPv3
   message at authPriv is its stored form re-wrapped by D2's formula.

Rules 10 to 15 were added in part 3 (D6, brief P4-4-HR24-S2). Each applies
only to a case that states the condition it names, so a case that states
none is built exactly as under rules 1 to 9.

10. Capture order and the sensor's clock. Each frame has the time it was
    captured (`cap`) and the time the sensor stamps on it (`ns`). They are
    equal unless the case states a step of the sensor's clock: a frame
    captured inside a stated span is stamped `cap` + the step. Frames are
    taken in capture order; the engine, the frame stage and every record
    read the stamped time. The node receives each message at the capture
    time of the frame that made it; the message's own times are stamped.
11. Sensor runs. A case may state sensor stops at given capture times,
    each clean or unclean; frames the case marks unseen fill the gap. At a
    clean stop the engine writes an `end` with cause `sensor-stop` for each
    connection still open, and the frame stage writes each tracked entry's
    record (the end of input, CH-53), so they join. At an unclean stop
    neither writes anything. The next run has a new run_id, its own seq
    from 1, its own frame numbers, a fresh engine and a fresh frame stage,
    so a flow still open is a midstream join with no entry (CH-53), and
    the agent marks its `end` incomplete. The new run opens with a
    sensor-hello whose prior.previous_end is the stop's.
12. The frame stage's table. It holds at most MaxOverlapFlows (4,096)
    entries, half-open ones included, and refuses a new one at the bound,
    counted in frame_stage.overlap_table_full; it never evicts. Before it
    refuses, it frees each entry due at MaxConnectTimeoutMS (30 s; rule 5),
    with no record (CH-53). Rule 5's build check still fails any frame that meets
    an entry past a timer.
13. Frames the engine does not take. A TCP segment whose checksum is bad,
    and one whose data offset passes the frame, are captured, counted in
    the heartbeat, and taken by the frame stage, which reads no payload
    byte: a bad checksum is counted as any segment is; a data offset past
    the frame marks a tracked entry incomplete (CH-53, a malformed header)
    and ends one that is not tracked (rule 5). The engine drops both
    before its TCP analyzer (Zeek 9.0.1 at the default ignore_checksums;
    `desk`), so neither moves a connection, its span, its packet counts or
    its last time.
14. IP fragments and header forms. A segment sent as IP fragments is
    captured as its fragments, the last one carrying the segment's time.
    The frame stage does not reassemble: a fragment marks every tracked
    entry between its two addresses incomplete, ends every one there that
    is not tracked (rule 5), and its octets are not counted (CH-53, IP
    fragments). A late record is at the segment's time here, where the
    frame stage's is at its first fragment's; no `end` starts at either.
    The engine reassembles, and takes the segment whole at its last
    fragment. IPv4 options, IPv6 extension headers and TCP options
    change no payload length: each is read from the headers (CH-53).
15. PRP counts. Inside a span the case states prp_mismatched, LAN B's
    copies pass the discard as they do while the table is full (design
    section 4), and are counted in prp_mismatched, not prp_table_full.
16. The engine's handshake (CH-53, "Two rules of the engine's"; Zeek
    9.0.1 as C13 0.3 reads it, `desk`). A TCP connection whose responder
    has sent nothing is removed at the first frame at or after its first
    frame + tcp_attempt_delay (5 s), and a SYN with another ISN on a
    connection whose originator has not yet sent an ACK starts the next
    connection; each such `end` carries the cause `idle`, the C13 cause
    nearest to a removal by timer.

Rule 17 was added in part 5b (D6, brief P4-4-HR24-S2 part 5b; D4-148 item
1). It replaces the join rule 5 used to end with, and it gives the same
`end`s on every case and own run that parts 1 to 5a pinned.

17. The link agent's join (C13 0.3 CH-53 as D4-148 corrects it: "How a
    pending record leaves the agent's buffer", "The backward half", "The
    first-record flag", "A record can leave before its `end` arrives" and
    "The key bit"; 0.5 section 3, CH-64). Within one sensor run the agent
    reads, in one order: at each frame the frame stage reads, the frame
    time it carries (the largest frame time read, which the frame stage's
    counters record before each overlap record and at least once a second
    carries, so it never falls); then the frame stage's records in write
    order, with any filler records a case states where it places them;
    then each engine `end` written at that frame. It holds at most
    MaxOverlapJoinPending (8,192) records, in read order. A record that
    arrives at the bound removes the one read first, counted under
    overlap_join_refused only. A record also leaves once the frame-time
    steps read after it, each counted at most flow_idle_s, sum to more
    than 2 x flow_idle_s + the engine's delay bound (5 s), counted under
    overlap_unjoined. A record that leaves either way sets its key's bit.
    A TCP `end` takes every pending record of its key that started before
    it (the backward half), and those its span holds: for a `fin` or `rst`
    end every one whose start is at or after its own, for any other end
    every one whose start lies in its own times. It joins one whose start
    equals its own to the microsecond, except that an entry's first
    record, which the frame stage flags, joins only an `end` the engine
    began at the node's SYN (`client-server`, with the record's node
    address as `src`). Every other record it takes leaves unjoined,
    counted under overlap_unjoined. Then, if its key's bit is set, the
    `end` reads incomplete and the bit is cleared. An `end` that took
    exactly one record and joined it carries that record's count, with
    `incomplete` where the record or the bit says so (a partial count);
    any other `end` carries `incomplete` and no count. Where an `end`
    took more than one record, C13 has it join the one whose start equals
    its own and read incomplete, a partial count; the model writes no
    count there, its form since part 3, and both read as not complete
    (CH-53, "How a reader takes the two fields"). The two counts reach
    the heartbeat's `agent` object only in a case that states filler
    records; every other case keeps them 0, as parts 1 to 5a did
    (SOURCE.md, choice 14).

Addresses are TEST-NET-1 (and, for IPv6, 2001:db8::/32) and MACs locally
administered. Nothing here sends a packet or reads session content beyond
the bytes this module wrote.
"""

import base64
import copy
import hashlib
import ipaddress
import json
import os
import struct
import time

import pcapfile
import prp
import synth

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
C2_TEMPLATES = {
    "telnet": os.path.join(REPO, "contracts", "adapter", "testdata", "results", "valid", "ok-0.10.json"),
    "snmp": os.path.join(REPO, "contracts", "adapter", "testdata", "snmp", "results", "valid", "ok-0.10.json"),
}
INV_TEMPLATES = {
    "telnet": os.path.join(REPO, "contracts", "adapter", "testdata", "invocations", "valid", "sel-ser-read.json"),
    "snmp": os.path.join(REPO, "contracts", "adapter", "testdata", "snmp", "invocation.json"),
}
SNMP_REGISTER = os.path.join(REPO, "contracts", "adapter", "testdata", "snmp", "register.json")

C13 = "otsec.netobs/0.3"
C2 = "otsec.adapter/0.10"

# Hosts: (address, MAC). The node runs the collector; the relay is a
# SEL-751 on Telnet; the switch an SEL-2731 on SNMPv3; H1 and H2 carry the
# background datagrams.
NODE = ("192.0.2.10", "02:00:00:00:24:10")
RELAY = ("192.0.2.30", "02:00:00:00:24:30")
SWITCH = ("192.0.2.40", "02:00:00:00:24:40")
ROUTER_MAC = "02:00:00:00:24:fe"
H1 = ("192.0.2.51", "02:00:00:00:24:51")
H2 = ("192.0.2.52", "02:00:00:00:24:52")
TELNET_PORT, SNMP_PORT, BG_PORT = 23, 161, 5000

ASSETS = {
    "node": "3c1a5e27-6b0d-4f2a-8e91-24a0d6b1c710",
    "relay": "3c1a5e27-6b0d-4f2a-8e91-24a0d6b1c730",
    "switch": "3c1a5e27-6b0d-4f2a-8e91-24a0d6b1c740",
    "h1": "3c1a5e27-6b0d-4f2a-8e91-24a0d6b1c751",
    "h2": "3c1a5e27-6b0d-4f2a-8e91-24a0d6b1c752",
}
SENSOR_ID = "3c1a5e27-6b0d-4f2a-8e91-24a0d6b1c7f0"
DIGEST = "sha256:" + hashlib.sha256(b"hr24 stage 2 sensor configuration").hexdigest()

TICK_NS = 10_000_000_000  # C13's SensorTickInterval
CLOSE_DELAY_NS = 5_000_000_000  # Zeek's tcp_close_delay
ATTEMPT_NS = 5_000_000_000  # Zeek's tcp_attempt_delay (rule 16)
SECOND = 1_000_000_000
MS = 1_000_000
MAX_CONNECT_NS = 30 * SECOND  # CH-53's MaxConnectTimeoutMS
LOGIN_LINES = (b"ACC\r\n", b"2AC\r\n")  # rule 7: the lines a prompt answers
PROMPT = b"Password: ?"  # the SEL-751's password prompt (S22 p. 7.32)

FIN, SYN, RST, PSH, ACK = synth.FIN, synth.SYN, synth.RST, synth.PSH, synth.ACK


def uuid_of(*parts):
    """A deterministic version-4-shaped UUID from parts."""
    h = hashlib.sha256("/".join(str(p) for p in parts).encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-4{h[13:16]}-{'89ab'[int(h[16], 16) % 4]}{h[17:20]}-{h[20:32]}"


def utc(ns, digits=6):
    """RFC 3339 UTC with `digits` fractional digits (C13: microseconds)."""
    sec, frac = divmod(ns, SECOND)
    base = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(sec))
    if digits == 0:
        return base + "Z"
    return base + "." + str(frac).zfill(9)[:digits] + "Z"


# ---------------------------------------------------------------------------
# Frames (rule 1)


class Frame:
    """One built frame: who sent it, its fields, and whether the sensor sees it."""

    def __init__(self, ns, src, dst, l4, sport, dport, payload=b"", seq=0, ack=0, flags=0, smac=None, dmac=None,
                 vlan=None, seen=True, who="own", ident=1, prp_pair=False):
        self.ns, self.src, self.dst, self.l4 = ns, src, dst, l4
        self.sport, self.dport, self.payload = sport, dport, bytes(payload)
        self.seq, self.ack, self.flags = seq, ack, flags
        self.smac, self.dmac, self.vlan = smac, dmac, vlan
        self.seen, self.who, self.ident = seen, who, ident
        self.prp_pair = prp_pair
        self.lan = None  # set on PRP copies: "A" or "B"
        self.rct_seq = None
        self.cap = ns  # rule 10: the capture time; ns is the stamped time
        # Rules 13 and 14, each off unless a case sets it.
        self.ip_opts, self.tcp_opts, self.ext6 = b"", b"", ()
        self.bad_csum = self.bad_doff = False
        self.frag_split = None  # octet offsets into the IP payload, each a multiple of 8
        self._bytes = None

    def key(self):
        a, b = (self.src, self.sport), (self.dst, self.dport)
        return (self.l4,) + tuple(sorted([a, b])) + (self.vlan,)

    def plain(self):
        """Built exactly as under rules 1 to 9."""
        return not (self.ip_opts or self.tcp_opts or self.ext6 or self.bad_csum or self.bad_doff
                    or self.frag_split or ":" in self.src)

    def engine_takes(self):
        """Rule 13: the engine drops a bad checksum and a data offset past the frame."""
        return not (self.bad_csum or self.bad_doff)

    def _l4(self):
        if self.l4 == "tcp":
            opts = self.tcp_opts + b"\x01" * (-len(self.tcp_opts) % 4)  # NOPs to a 4-octet boundary
            doff = 15 if self.bad_doff else (20 + len(opts)) // 4
            hdr = struct.pack("!HHIIBBHHH", self.sport, self.dport, self.seq & 0xFFFFFFFF, self.ack & 0xFFFFFFFF,
                              doff << 4, self.flags, 8192, 0, 0) + opts
            c = _l4_checksum(self.src, self.dst, synth.TCP, hdr + self.payload)
            if self.bad_csum:
                c ^= 0x5A5A
            return synth.TCP, hdr[:16] + struct.pack("!H", c) + hdr[18:] + self.payload
        hdr = struct.pack("!HHHH", self.sport, self.dport, 8 + len(self.payload), 0)
        c = _l4_checksum(self.src, self.dst, synth.UDP, hdr + self.payload) or 0xFFFF
        return synth.UDP, hdr[:6] + struct.pack("!H", c) + self.payload

    def _eth(self, pkt, v6):
        data = synth.eth(self.dmac, self.smac, 0x86DD if v6 else synth.ETH_IPV4, pkt, self.vlan)
        if self.lan is not None:
            data = data.ljust(prp.MIN_BEFORE_RCT, b"\0")
            data += prp.rct(self.rct_seq, prp.LAN_A if self.lan == "A" else prp.LAN_B, data)
        return data

    def physical(self):
        """The frames the sensor captures for this one (rule 14: a
        fragmented segment is several), each as bytes."""
        if not self.frag_split:
            return [self.to_bytes()]
        proto, seg = self._l4()
        v6 = ":" in self.src
        cuts = [0] + list(self.frag_split) + [len(seg)]
        out = []
        for i in range(len(cuts) - 1):
            a, b = cuts[i], cuts[i + 1]
            more = i < len(cuts) - 2
            if v6:
                fh = struct.pack("!BBHI", proto, 0, (a // 8) << 3 | (1 if more else 0), 0x2400 + self.ident)
                pkt = _ip6(self.src, self.dst, 44, fh + seg[a:b])
            else:
                pkt = _ip4(self.src, self.dst, proto, seg[a:b], self.ident, b"", (0x2000 if more else 0) | (a // 8))
            out.append(self._eth(pkt, v6))
        return out

    def to_bytes(self):
        """The frame's bytes; for a fragmented segment, its last fragment."""
        if self._bytes is not None:
            return self._bytes
        if self.frag_split:
            self._bytes = self.physical()[-1]
            return self._bytes
        if self.plain():
            if self.l4 == "tcp":
                seg = synth.tcp(self.src, self.dst, self.sport, self.dport, self.seq, self.ack, self.flags,
                                self.payload)
                pkt = synth.ipv4(self.src, self.dst, synth.TCP, seg, self.ident)
            else:
                pkt = synth.ipv4(self.src, self.dst, synth.UDP,
                                 synth.udp(self.src, self.dst, self.sport, self.dport, self.payload), self.ident)
            self._bytes = self._eth(pkt, False)
            return self._bytes
        proto, seg = self._l4()
        if ":" in self.src:
            chain = list(self.ext6)
            body = b"".join(struct.pack("!BB", chain[i + 1] if i + 1 < len(chain) else proto, 0) +
                            b"\x01\x04\x00\x00\x00\x00" for i in range(len(chain)))  # PadN, 8 octets each
            pkt = _ip6(self.src, self.dst, chain[0] if chain else proto, body + seg)
            self._bytes = self._eth(pkt, True)
        else:
            self._bytes = self._eth(_ip4(self.src, self.dst, proto, seg, self.ident, self.ip_opts, 0x4000), False)
        return self._bytes


def _packed(addr):
    return ipaddress.ip_address(addr).packed


def _l4_checksum(src, dst, proto, seg):
    if ":" in src:
        pseudo = _packed(src) + _packed(dst) + struct.pack("!I3xB", len(seg), proto)
    else:
        pseudo = _packed(src) + _packed(dst) + struct.pack("!BBH", 0, proto, len(seg))
    return synth.checksum(pseudo + seg)


def _ip4(src, dst, proto, payload, ident, opts, flags_off):
    """IPv4 with options (padded with end-of-list to 4 octets) and the
    flags and fragment offset given; DF unless a fragment."""
    opts = opts + b"\x00" * (-len(opts) % 4)
    ihl = 5 + len(opts) // 4
    hdr = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, 4 * ihl + len(payload), ident & 0xFFFF, flags_off, 64, proto,
                      0, _packed(src), _packed(dst)) + opts
    return hdr[:10] + struct.pack("!H", synth.checksum(hdr)) + hdr[12:] + payload


def _ip6(src, dst, nh, payload):
    return struct.pack("!IHBB", 0x60000000, len(payload), nh, 64) + _packed(src) + _packed(dst) + payload


def prp_double(frames, skew_ns=prp.SKEW_NS):
    """Every frame marked prp_pair as two copies with one RCT sequence number
    per source MAC (rule 2); other frames unchanged."""
    out, seqs = [], {}
    for f in frames:
        if not f.prp_pair:
            out.append(f)
            continue
        s = seqs.get(f.smac, prp.SEQ_START)
        seqs[f.smac] = (s + 1) & 0xFFFF
        for lan, dt in (("A", 0), ("B", skew_ns)):
            c = copy.copy(f)
            c.lan, c.rct_seq, c.ns, c.cap, c._bytes = lan, s, f.ns + dt, f.cap + dt, None
            out.append(c)
    return out


def discard(frames, full_spans, mismatched_spans=()):
    """The PRP discard stage (rules 2 and 15): LAN B's copy is dropped
    unless its time falls in a span where the case states the table full
    or PRP mismatched. Returns the passed frames and the counts (discarded,
    passed while full)."""
    out, dropped, full = [], 0, 0
    for f in frames:
        if f.lan == "B":
            if any(a <= f.ns < b for a, b in full_spans):
                full += 1
            elif not any(a <= f.ns < b for a, b in mismatched_spans):
                dropped += 1
                continue
        out.append(f)
    return out, dropped, full


# ---------------------------------------------------------------------------
# TCP and UDP conversations that build frames


class Clock:
    def __init__(self, ns):
        self.ns = ns

    def at(self, gap_ns=MS):
        self.ns += gap_ns
        return self.ns


class TCP:
    """A TCP connection between a client end and a server end, built frame by
    frame. Sequence numbers are explicit, so a case can inject, overlap,
    retransmit or lose any segment."""

    def __init__(self, frames, clock, client, cport, server, sport, isn_c=0x10000000, isn_s=0x50000000,
                 cmac=None, smac=None, who="own", vlan=None, prp_pair=False):
        self.frames, self.clock = frames, clock
        self.c, self.cport, self.s, self.sport = client, cport, server, sport
        self.cmac, self.smac = cmac or client[1], smac or server[1]
        self.nxt = {True: isn_c, False: isn_s}
        self.isn = {True: isn_c, False: isn_s}
        self.ident = {True: 0x1000 + (cport & 0xFFF), False: 0x9000 + (cport & 0xFFF)}
        self.who, self.vlan, self.prp_pair = who, vlan, prp_pair

    def frame(self, client, flags, payload=b"", seq=None, ack=None, gap=MS, seen=True, who=None, smac=None,
              prp_pair=None):
        a, b = (self.c, self.s) if client else (self.s, self.c)
        ap, bp = (self.cport, self.sport) if client else (self.sport, self.cport)
        am, bm = (self.cmac, self.smac) if client else (self.smac, self.cmac)
        s = self.nxt[client] if seq is None else seq
        k = self.nxt[not client] if ack is None else ack
        f = Frame(self.clock.at(gap), a[0], b[0], "tcp", ap, bp, payload, s & 0xFFFFFFFF,
                  (k & 0xFFFFFFFF) if flags & ACK else 0, flags, smac or am, bm, self.vlan, seen,
                  who or self.who, self.ident[client], self.prp_pair if prp_pair is None else prp_pair)
        self.ident[client] += 1
        self.frames.append(f)
        return f

    def handshake(self, gap=MS):
        self.frame(True, SYN, gap=gap)
        self.nxt[True] += 1
        self.frame(False, SYN | ACK)
        self.nxt[False] += 1
        self.frame(True, ACK)

    def send(self, client, data, gap=MS, seen=True, who=None):
        f = self.frame(client, PSH | ACK, data, gap=gap, seen=seen, who=who)
        self.nxt[client] += len(data)
        return f

    def ack_only(self, client, gap=MS):
        return self.frame(client, ACK, gap=gap)

    def close(self, gap=MS):
        """The client's FIN, the server's FIN, the client's last ACK."""
        self.frame(True, FIN | ACK, gap=gap)
        self.nxt[True] += 1
        self.frame(False, FIN | ACK)
        self.nxt[False] += 1
        self.frame(True, ACK)


class UDP:
    def __init__(self, frames, clock, client, cport, server, sport, cmac=None, smac=None, who="own", prp_pair=False):
        self.frames, self.clock = frames, clock
        self.c, self.cport, self.s, self.sport = client, cport, server, sport
        self.cmac, self.smac, self.who, self.prp_pair = cmac or client[1], smac or server[1], who, prp_pair
        self.ident = 0x2000 + (cport & 0xFFF)

    def send(self, client, data, gap=MS, seen=True, who=None, smac=None, at=None, prp_pair=None):
        a, b = (self.c, self.s) if client else (self.s, self.c)
        ap, bp = (self.cport, self.sport) if client else (self.sport, self.cport)
        am, bm = (self.cmac, self.smac) if client else (self.smac, self.cmac)
        ns = self.clock.at(gap) if at is None else at
        f = Frame(ns, a[0], b[0], "udp", ap, bp, data, smac=smac or am, dmac=bm, seen=seen, who=who or self.who,
                  ident=self.ident, prp_pair=self.prp_pair if prp_pair is None else prp_pair)
        self.ident += 1
        self.frames.append(f)
        return f


def background(frames, t0, t1):
    """H1's datagram to H2 every second from t0 to t1 (rule 3)."""
    ns, i = t0, 0
    while ns <= t1:
        frames.append(Frame(ns, H1[0], H2[0], "udp", BG_PORT, BG_PORT, b"bg" + struct.pack("!I", i), smac=H1[1],
                            dmac=H2[1], who="background", ident=0x7000 + i))
        ns += SECOND
        i += 1


# ---------------------------------------------------------------------------
# The C2 runs (rule 9)


def _load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def c2_segments(proto):
    """The template result's transcript as (dir, phase, stored bytes)."""
    r = _load(C2_TEMPLATES[proto])
    data = base64.b64decode(r["transcript"]["data"])
    return [(s["dir"], s["phase"], data[s["offset"]:s["offset"] + s["length"]]) for s in r["transcript"]["segments"]]


def c2_run(proto, inv_id, asset_id, started_ns, seg_ns, ended_ns, local, connected_ns, telnet=None, step_ms=10000,
           requested_ns=None):
    """The (invocation, result) pair of one run, from the committed C2
    examples: ids, times, the local address and the Telnet counts set by the
    case. seg_ns gives each transcript segment's time, in template order."""
    inv = _load(INV_TEMPLATES[proto])
    inv["schema"] = C2
    inv["invocation_id"] = inv_id
    inv["asset_id"] = asset_id
    inv["requested_at"] = utc((requested_ns or started_ns - SECOND), 0)
    if proto == "snmp":
        # snmpLimits: the longest step timeout, and the run's deadline and bytes, from the register.
        reg = _load(SNMP_REGISTER)
        ops = {o["id"]: o for o in reg["snmp_operations"]}
        run = next(r for r in reg["runs"] if r["id"] == inv["operation_id"])
        inv["limits"].update(step_timeout_ms=max(ops[s]["limits"]["timeout_ms"] for s in run["steps"]),
                             deadline_ms=run["deadline_ms"], max_response_bytes=run["max_total_bytes"])
    else:
        inv["limits"]["step_timeout_ms"] = step_ms
    res = _load(C2_TEMPLATES[proto])
    res["invocation_id"] = inv_id
    res["started_at"] = utc(started_ns, 6)
    res["ended_at"] = utc(ended_ns, 6)
    segs = res["transcript"]["segments"]
    assert len(segs) == len(seg_ns), (len(segs), len(seg_ns))
    for s, ns in zip(segs, seg_ns):
        s["at"] = utc(ns, 6)
    res["session"]["local_addr"] = f"{local[0]}:{local[1]}"
    res["session"]["connected_at"] = utc(connected_ns, 6)
    if proto == "telnet":
        res["session"]["telnet"] = dict(telnet)
    return inv, res


# SNMPv3 stored form to wire form (design section 3, M3; D2's formula).

def _ber_len(n):
    return 1 if n < 0x80 else 1 + (n.bit_length() + 7) // 8


def _tlv(b, i):
    tag, l, j = b[i], b[i + 1], i + 2
    if l & 0x80:
        n = l & 0x7F
        l, j = int.from_bytes(b[j:j + n], "big"), j + n
    return tag, j, l


def _ber(tag, content):
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(lb)]) + lb + content


def long_form(wire, extra):
    """The message with its outer SEQUENCE's length written in a long form
    `extra` octets longer than the minimal one (BER allows it, RFC 3417
    section 8; design section 3, M3's + 4)."""
    if not extra:
        return wire
    _, j, n = _tlv(wire, 0)
    m_oct = extra if n < 0x80 else extra + 1
    return bytes([wire[0], 0x80 | m_oct]) + n.to_bytes(m_oct, "big") + wire[j:]


def snmp_wire(stored):
    """The message as sent: at authPriv (msgFlags bit 2) the stored
    plaintext scoped PDU is wrapped as encryptedPDU, an OCTET STRING of the
    same length (AES-128-CFB adds no padding, RFC 3826 section 3.1), and the
    outer SEQUENCE's length grows by 1 + L(N). The ciphertext here is the
    plaintext XOR 0x5a: a stand-in of the right length, not a cipher."""
    _, j, outer = _tlv(stored, 0)
    t1, j1, l1 = _tlv(stored, j)
    t2, j2, l2 = _tlv(stored, j1 + l1)
    k = j2
    for _ in range(2):
        _, kk, ll = _tlv(stored, k)
        k = kk + ll
    _, kf, lf = _tlv(stored, k)
    flags = stored[kf]
    if not flags & 0x02:
        return stored
    t3, j3, l3 = _tlv(stored, j2 + l2)
    pdu_at = j3 + l3
    scoped = stored[pdu_at:]
    head = stored[j:pdu_at]
    wire = _ber(0x30, head + _ber(0x04, bytes(x ^ 0x5A for x in scoped)))
    n = len(scoped)
    assert len(wire) == len(stored) - (1 + _ber_len(outer)) + (1 + _ber_len(outer + 1 + _ber_len(n))) + 1 + _ber_len(n)
    return wire


# ---------------------------------------------------------------------------
# Records (rules 3 to 8)


def coverage(settings, prp_on, degraded=()):
    cv = {
        "sensor_version": "0.1.0", "engine": {"name": "zeek", "version": "9.0.1"},
        "interfaces": [{"name": "eth1", "attachment": "span", "lan": "single"}],
        "prp": {"lans_seen": ["a", "b"] if prp_on else [], "duplicates_discarded": bool(prp_on)},
        "hsr": "not-decoded", "vlans_seen": [], "vlans_overflow": False, "untagged_seen": True,
        "decodes": ["dnp3", "modbus", "snmp", "telnet"], "degraded": sorted(degraded),
        "settings": {"sa_reply_timeout_ms": 5000, "max_pending_dnp3": 4096, "flow_idle_s": settings["flow_idle_s"],
                     "prp_window_ms": 400},
        "since_utc": settings["since_utc"], "config_digest": DIGEST,
    }
    return cv


class Conn:
    """One engine connection on a key (rule 3), and what its `end` carries."""

    def __init__(self, key, first):
        self.key, self.frames = key, [first]
        self.syn = first.l4 == "tcp" and first.flags & SYN and not first.flags & ACK
        self.client = (first.src, first.sport)
        self.isn = first.seq if self.syn else None
        self.fin = {}
        self.closed_by = set()  # the ends that sent a FIN or an RST (rule 8)
        self.responded = self.acked = False  # rule 16: the responder has sent; the originator has ACKed
        self.last_ns = first.ns
        self.closed_ns = None
        self.end_reason = None
        self.end_ns = None


def _span(frames, c_end):
    """CH-52's TCP payload per direction for one connection (rule 4)."""
    out = {}
    for end in (True, False):  # True: the connection's src
        mine = [f for f in frames if ((f.src, f.sport) == c_end) == end]
        peer = [f for f in frames if ((f.src, f.sport) == c_end) != end]
        if not mine:
            out[end] = 0
            continue
        # Unwrap against the first sequence number seen.
        base32 = mine[0].seq
        def unwrap(x, ref=base32):
            d = (x - ref) & 0xFFFFFFFF
            return d - (1 << 32) if d >= 1 << 31 else d
        syn_f = [f for f in mine if f.flags & SYN]
        start = unwrap(syn_f[0].seq) + 1 if syn_f else unwrap(mine[0].seq)
        hi = max(unwrap(f.seq) + len(f.payload) + (1 if f.flags & (SYN | FIN) else 0) for f in mine)
        acks = [unwrap(f.ack) for f in peer if f.flags & ACK]
        top = max([hi] + acks)
        size = max(0, top - start)
        if any(f.flags & FIN for f in mine) and size:
            size -= 1
        out[end] = size
    return out


def _rexmit_inconsistent(frames):
    """CH-54's count over both directions (rule 6)."""
    held = {True: {}, False: {}}
    acked = {True: None, False: None}
    first = frames[0]
    c_end = (first.src, first.sport)
    n = 0
    for f in frames:
        d = (f.src, f.sport) == c_end
        if f.flags & ACK:
            a = f.ack
            peer = not d
            acked[peer] = a if acked[peer] is None or ((a - acked[peer]) & 0xFFFFFFFF) < 1 << 31 else acked[peer]
            for s in [s for s in held[peer] if ((acked[peer] - s - 1) & 0xFFFFFFFF) < 1 << 31]:
                del held[peer][s]
        if not f.payload:
            continue
        if acked[d] is not None and ((acked[d] - (f.seq + len(f.payload))) & 0xFFFFFFFF) < 1 << 31:
            continue  # wholly at or below the peer's acknowledgement: dropped unread
        differ = False
        for i, byte in enumerate(f.payload):
            s = (f.seq + i) & 0xFFFFFFFF
            if s in held[d]:
                differ = differ or held[d][s] != byte
            else:
                held[d][s] = byte
        n += differ
    return n


class FrameStage:
    """CH-53's entries for TCP keys from a node address to a listed endpoint
    (rule 5), with CH-55's password lines (rule 7). Records are
    (key, start_ns, overlap, password_lines, incomplete, capture time
    written, first, the node's address): `first` is the flag on an entry's
    first record, and the node's address is the one the agent's flag test
    reads (rule 17)."""

    def __init__(self, node_ips, endpoints, idle_ns=60 * SECOND, max_flows=4096):
        self.node_ips, self.endpoints = set(node_ips), set(endpoints)
        self.entries, self.records = {}, []
        self.idle_ns = idle_ns
        self.max_flows = max_flows
        self.refused = []  # rule 12: the capture time of each refusal
        self.now = None  # the capture time of the frame in hand, which each record carries

    def _admit(self, f):
        """Rule 12: room for a new entry, after freeing the entries due at
        MaxConnectTimeoutMS; False at the bound."""
        if len(self.entries) < self.max_flows:
            return True
        for k in [k for k, e in self.entries.items() if self._connect_due(e, f.ns)]:
            del self.entries[k]
        if len(self.entries) < self.max_flows:
            return True
        self.refused.append(f.cap)
        return False

    def fragment(self, f):
        """Rule 14: a fragment marks every tracked entry between its two
        addresses incomplete, ends each one that is not tracked (rule 5),
        and nothing of it is counted."""
        for k, e in list(self.entries.items()):
            if {f.src, f.dst} != {k[1][0], k[2][0]} or (f.l4 != "tcp" and ":" not in f.src):
                continue
            if e["state"] == "tracked":
                e["incomplete"] = True
            else:
                self._end_untracked(k, e, f)

    def _end_untracked(self, key, e, f):
        """Rule 5: payload toward the device, a fragment or a malformed header
        on an entry that is not tracked. A half-open entry is freed with no
        record; a kept one first writes its late record, at this frame's time."""
        self._within_timers(key, e, f)
        if e["state"] == "kept":
            e["start"], e["incomplete"] = f.ns, True
            self._write(e, key)
        del self.entries[key]

    def _within_timers(self, key, e, f):
        """Rule 5's limits: the model frees only a kept entry at a timer
        (advance), so a frame that would meet another freed entry fails the
        build, unlabelled."""
        if f.ns - e["last"] >= 2 * self.idle_ns or self._connect_due(e, f.ns):
            raise AssertionError(f"rule 5: a frame at {f.ns} on {key} after a timer the model does not apply")

    def _connect_due(self, e, ns):
        """CH-53's free at MaxConnectTimeoutMS: a half-open entry, whatever it
        carried, or one whose flow carried no payload; never once a record was
        written for it or for the kept entry it replaced."""
        return (e["state"] == "half" or not e["payload"]) and not e["recorded"] and ns - e["made"] >= MAX_CONNECT_NS

    def flush(self):
        """Rule 11: at a clean stop, each tracked entry's record (the end of input)."""
        for k, e in self.entries.items():
            if e["state"] == "tracked" and e["start"] is not None:
                self._write(e, k)

    def _tracked_key(self, f):
        if f.src in self.node_ips and (f.dst, f.dport) in self.endpoints:
            return f.key(), True
        if f.dst in self.node_ips and (f.src, f.sport) in self.endpoints:
            return f.key(), False
        return None, None

    def _write(self, e, key):
        # D1's 7641853410 item 3 and 7642767467 item 1: each mark is a state, in every later portion
        inc = e["incomplete"] or e.get("wrapped", False) or e.get("replaced", False)
        pw = None if inc or e.get("unplaced") else e["pw"]
        # D4-148 item 1.3: the frame stage flags each entry's first record on pipe 3 (rule 17)
        self.records.append((key, e["start"], e["count"], pw, inc, self.now, e.get("first", False), e.get("node")))
        e["count"], e["pw"], e["incomplete"], e["unplaced"], e["recorded"] = 0, 0, False, False, True
        e["first"] = False

    def frame(self, f):
        self.now = f.cap
        if f.frag_split:
            self.fragment(f)
            return
        key, to_dev = self._tracked_key(f)
        if key is None or f.l4 != "tcp":
            return
        e = self.entries.get(key)
        if f.bad_doff:
            if e is not None and e["state"] == "tracked":
                e["incomplete"], e["last"] = True, max(e["last"], f.ns)  # rule 13: a malformed header
            elif e is not None:
                self._end_untracked(key, e, f)
            return
        if e is not None:
            if e["state"] != "tracked" and to_dev and f.payload:
                self._end_untracked(key, e, f)
                return
            self._within_timers(key, e, f)
            e["last"] = max(e["last"], f.ns)  # the largest frame time read on the key (D1's 7641853410 item 2)
            e["payload"] = e["payload"] or bool(f.payload)
            if e["start"] is None:
                e["start"] = f.ns  # the portion after an idle cut starts at the key's next frame
        syn = f.flags & SYN and not f.flags & ACK
        if to_dev and syn and not (f.payload and e is not None):  # with payload: on a tracked entry, counted below
            if e is None:
                if not f.payload and self._admit(f):
                    self.entries[key] = {"state": "half", "start": f.ns, "dev_isn": None,
                                         "made": f.ns, "last": f.ns, "payload": False, "recorded": False}
            elif e["state"] == "kept" and e.get("held_syn") is None:
                e["held_syn"] = f.ns
            return
        if e is None:
            return
        if not to_dev and f.flags & SYN and f.flags & ACK:
            e["dev_isn"] = f.seq
            return
        plain_ack = f.flags & ACK and not f.flags & (SYN | FIN | RST) and not f.payload
        if e["state"] in ("half", "kept") and to_dev and plain_ack and e.get("dev_isn") is not None \
                and f.ack == (e["dev_isn"] + 1) & 0xFFFFFFFF:
            if e["state"] == "kept" and e.get("held_syn") is None:
                return
            start = e["start"] if e["state"] == "half" else e["held_syn"]
            if e["state"] == "kept":  # D1's 7642098092 item 1: a flagged record, at the held SYN's time
                e["start"], e["incomplete"] = e["held_syn"], True
                self._write(e, key)
            # D1's 7642098092 item 2: the starting point is the completing ACK's seq, never a SYN's;
            # 7642767467 item 1: an entry that replaced a kept one writes every record incomplete.
            self.entries[key] = {"state": "tracked", "start": start, "hi": f.seq, "count": 0, "pw": 0,
                                 "incomplete": False, "slot": None, "fin": set(), "dev_isn": None,
                                 "made": start, "last": f.ns, "payload": False, "recorded": e["recorded"],
                                 "span": 0, "wrapped": False, "replaced": e["state"] == "kept",
                                 "first": True, "node": f.src}
            return
        if e["state"] == "tracked":
            if not to_dev and f.payload:
                e["await"] = False  # rule 7: the relay has answered the login line
            if not to_dev and PROMPT in f.payload:
                e["slot"] = "prompt"  # rule 7: a credential slot opens
            if to_dev and f.payload and e.get("await") and f.payload not in LOGIN_LINES:
                e["unplaced"], e["await"] = True, False  # rule 7: client data before the relay's prompt
            if to_dev and f.payload in LOGIN_LINES:
                e["await"] = True
            if to_dev and f.payload:
                hi = e["hi"]
                seq = f.seq + (1 if f.flags & SYN else 0)  # a SYN takes one sequence number
                d = (hi - seq) & 0xFFFFFFFF
                d = d - (1 << 32) if d >= 1 << 31 else d  # octets of the segment at or below hi
                ov = max(0, min(d, len(f.payload)))
                if len(f.payload) == 1 and d == 1:
                    ov = 0  # the keep-alive exclusion
                e["count"] += ov
                end = seq + len(f.payload)
                if ((end - hi) & 0xFFFFFFFF) < 1 << 31:
                    e["hi"] = end & 0xFFFFFFFF
                    e["span"] += (end - hi) & 0xFFFFFFFF  # the highest end, less the starting point, unwrapped
                    e["wrapped"] = e["wrapped"] or e["span"] > 1 << 30
                if e["slot"] == "prompt":  # the client's next line after the prompt: one password line
                    e["pw"], e["slot"] = e["pw"] + 1, "line"
                if e["slot"] == "line" and (b"\r" in f.payload or b"\n" in f.payload):
                    e["slot"] = None  # its line end closes the slot, so a copy adds nothing
            if f.flags & FIN:
                e["fin"].add(to_dev)
            if f.flags & RST or e["fin"] == {True, False}:
                self._write(e, key)
                e["state"], e["held_syn"], e["dev_isn"] = "kept", None, None
            return

    def advance(self, f):
        """Rule 5's timers, before the frame in hand: the idle cut of each
        tracked entry whose portion is open and whose largest frame time
        read on its key is flow_idle_s or more before this frame's; then the
        free, with no record, of each kept entry whose largest frame time is
        2 x flow_idle_s or more before it (CH-53, "MaxOverlapFlows")."""
        self.now = f.cap
        for k in sorted((k for k, e in self.entries.items() if e["state"] == "tracked" and e["start"] is not None
                         and f.ns >= e["last"] + self.idle_ns), key=lambda k: self.entries[k]["last"]):
            self.idle_cut(k)
        for k in [k for k, e in self.entries.items() if e["state"] == "kept" and f.ns >= e["last"] + 2 * self.idle_ns]:
            del self.entries[k]

    def idle_cut(self, key):
        e = self.entries.get(key)
        if e and e["state"] == "tracked":
            self._write(e, key)
            e["start"] = None  # set at the key's next frame (rule 5)


def citation(run_id, frames, total, n_of):
    """A record cites the first min(total, 8) frames of its connection by
    their number in the capture (C13 section 3.2; rule 8)."""
    out = []
    for f in frames[:8]:
        b = f.to_bytes()
        cf = {"n": n_of[id(f)], "captured_len": len(b), "wire_len": len(b), "sha256": hashlib.sha256(b).hexdigest()}
        if f.lan:
            cf["lan"] = f.lan.lower()
        out.append(cf)
    return {"capture_id": f"ring:{run_id}:1", "frames": out, "frames_total": total}


def derive(frames, case):
    """The C13 0.3 stream of one case: (emit_cap, order, phase, conn,
    record, run, emit_ns) tuples in emission order, the captured frames,
    and the PRP counts. Rules 3 to 8, and 10 to 15 where the case states
    their conditions."""
    settings = case["settings"]
    idle_ns = settings["flow_idle_s"] * SECOND
    stops = stops_of(case)
    run_ids = sensor_runs(case)
    captured = sorted((f for f in frames if f.seen), key=lambda f: f.cap)
    # Rule 10 and 11: frames are numbered in capture order within their run,
    # the physical frames of a fragmented segment each taking a number.
    n_of, by_run = {}, [[] for _ in run_ids]
    for f in captured:
        by_run[sum(1 for s, _, _ in stops if s <= f.cap)].append(f)
    for run_frames in by_run:
        n = 0
        for f in run_frames:
            n += len(f.physical()) if f.frag_split else 1
            n_of[id(f)] = n
    endpoints = case["endpoints"]
    node_ips = case.get("node_ips", [NODE[0]])
    mismatched = [(a, b) for a, b in case.get("prp_mismatched_spans", [])]
    recs, dropped, full, refusals, agent_logs, agent_ends = [], 0, 0, [], [], []

    def cv(ns):
        return coverage(settings, bool(case.get("prp")),
                        [d for a, b, d in case.get("degraded_spans", []) if a <= ns < b])

    for r, run_frames in enumerate(by_run):
        passed, d, fl = discard(run_frames, case.get("prp_full_spans", []), mismatched)
        dropped, full = dropped + d, full + fl
        stage = FrameStage(node_ips, endpoints, idle_ns)
        conns, live, last_on = [], {}, {}

        def end_conn(c, f_cap, ns, reason):
            c.end_reason, c.end_ns, c.end_cap = reason, ns, f_cap
            live.pop(c.key, None)

        for f in passed:
            # Frame time: remove closed connections past the close delay, and cut idle ones (rule 3).
            for k, c in list(live.items()):
                if c.closed_ns is not None and f.ns >= c.closed_ns + CLOSE_DELAY_NS:
                    end_conn(c, f.cap, f.ns, c.end_reason_pending)
                elif f.ns >= last_on[k] + idle_ns:
                    end_conn(c, f.cap, f.ns, "idle")
                elif c.syn and not c.responded and f.ns >= c.frames[0].ns + ATTEMPT_NS:
                    end_conn(c, f.cap, f.ns, "idle")  # rule 16: the engine's attempt timer
            stage.advance(f)
            stage.frame(f)
            if not f.engine_takes():
                continue  # rule 13
            k = f.key()
            c = live.get(k)
            syn = f.l4 == "tcp" and f.flags & SYN and not f.flags & ACK
            if c is not None and syn and c.closed_ns is not None and f.seq != c.isn:
                end_conn(c, f.cap, f.ns, c.end_reason_pending)
                c = None
            elif c is not None and syn and c.syn and not c.acked and f.seq != c.isn:
                end_conn(c, f.cap, f.ns, "idle")  # rule 16: another ISN in the handshake is a reuse
                c = None
            if c is None:
                c = Conn(k, f)
                live[k] = c
                conns.append(c)
            else:
                c.frames.append(f)
            if (f.src, f.sport) != c.client:
                c.responded = True
            elif f.flags & ACK:
                c.acked = True
            last_on[k] = f.ns
            if len(c.closed_by) < 2:
                c.last_ns = f.ns
            if f.l4 == "tcp" and f.flags & (FIN | RST):
                c.closed_by.add((f.src, f.sport))
            if f.l4 == "tcp" and c.closed_ns is None:
                if f.flags & RST:
                    c.closed_ns, c.end_reason_pending = f.ns, "rst"
                elif f.flags & FIN:
                    c.fin[(f.src, f.sport)] = True
                    if len(c.fin) == 2:
                        c.closed_ns, c.end_reason_pending = f.ns, "fin"
        refusals += stage.refused
        stop = stops[r] if r < len(stops) else None  # (cap, kind, gap)
        for c in list(live.values()):
            if stop is not None and stop[1] == "clean":
                end_conn(c, stop[0], stamped(case, stop[0]), "sensor-stop")
            else:
                c.end_ns, c.end_reason = None, None  # still open when the run ends uncleanly or the case ends: no `end`
        if stop is not None and stop[1] == "clean":
            stage.now = stop[0]
            stage.flush()
        fts = [(f.cap, f.ns) for f in run_frames]  # rule 17: the frame time at each frame the stage reads
        fillers = [(x[5], x) for x in case.get("agent_fillers", [])] if r == 0 else []
        got, agent = _records(conns, stage, run_ids[r], r, n_of, cv, idle_ns, fts, fillers)
        recs += got
        agent_logs.append(agent.log)
        agent_ends += agent.ends
    return recs, captured, {"prp_discards": dropped, "prp_table_full": full, "refusals": refusals,
                            "agent": agent_logs, "agent_ends": agent_ends}


def endpoint_text(ep):
    return f"[{ep[0]}]:{ep[1]}" if ":" in ep[0] else f"{ep[0]}:{ep[1]}"


def stamped(case, cap):
    """Rule 10: the sensor's time for a capture time."""
    return cap + sum(d for a, b, d in case.get("clock_steps", []) if a <= cap < b)


def apply_steps(frames, steps):
    """Rule 10: stamp each frame captured inside a step's span with the step."""
    for f in frames:
        f.ns = f.cap + sum(d for a, b, d in steps if a <= f.cap < b)


def stops_of(case):
    """Rule 11: each stop as (capture time, clean or unclean, ns until the next run's hello)."""
    return sorted((x[0], x[1], x[2] if len(x) > 2 else RESTART_NS) for x in case.get("restarts", []))


def sensor_runs(case):
    """Rule 11: the run_id of each sensor run, the first the case's own."""
    return [case["run_id"]] + [uuid_of(case["run_id"], i) for i in range(1, len(case.get("restarts", [])) + 1)]


MAX_JOIN_PENDING = 8192  # CH-53's MaxOverlapJoinPending (rule 17)


class Agent:
    """The link agent's join within one sensor run (rule 17): its buffer of
    pending records in read order, the bit of each key, its frame time, and
    its two counts. `log` holds (capture time, overlap_join_refused,
    overlap_unjoined) after each change, for the heartbeat."""

    bound = MAX_JOIN_PENDING

    def __init__(self, idle_ns):
        self.idle_ns, self.leave_ns = idle_ns, 2 * idle_ns + CLOSE_DELAY_NS
        self.pending, self.bits, self.ft = [], set(), None
        self.refused = self.unjoined = 0
        self.log, self.ends = [], []

    def _count(self, cap, refused=0, unjoined=0):
        if refused or unjoined:
            self.refused, self.unjoined = self.refused + refused, self.unjoined + unjoined
            self.log.append((cap, self.refused, self.unjoined))

    def frame_time(self, ns, cap):
        """A frame time read: each pending record's wait grows by the step,
        counted at most flow_idle_s; one past the leave age leaves unheld."""
        if self.ft is not None and ns <= self.ft:
            return
        step = 0 if self.ft is None else min(ns - self.ft, self.idle_ns)
        self.ft = ns
        keep = []
        for x in self.pending:
            x["wait"] += step
            if x["wait"] > self.leave_ns:
                self.leave(x, cap)
            else:
                keep.append(x)
        self.pending = keep

    def leave(self, x, cap):
        self.bits.add(x["key"])
        self._count(cap, unjoined=1)

    def remove(self, cap):
        """At the bound: the record read first leaves, counted only as a removal."""
        x = self.pending.pop(0)
        self.bits.add(x["key"])
        self._count(cap, refused=1)

    def record(self, r, cap):
        if len(self.pending) >= self.bound:
            self.remove(cap)
        self.pending.append({"key": r[0], "start": r[1], "count": r[2], "pw": r[3], "inc": r[4],
                             "first": r[6], "node": r[7], "wait": 0})

    def takes(self, x, c, lo, hi):
        """The `end`'s backward half (a start before its own) and its span
        (CH-53, "An `end`'s span": from its start on, for a `fin` or `rst`
        end, else to its last frame time)."""
        us = x["start"] // 1000
        return x["key"] == c.key and (us < lo or hi is None or us <= hi)

    def joins(self, x, c, lo):
        """A record whose start equals the `end`'s; an entry's first record
        only to an `end` the engine began at the node's SYN."""
        return x["start"] // 1000 == lo and (not x["first"] or (bool(c.syn) and c.client[0] == x["node"]))

    def end(self, c, fl, cap):
        lo, hi = c.frames[0].ns // 1000, (None if c.end_reason in ("fin", "rst") else c.last_ns // 1000)
        took = [x for x in self.pending if self.takes(x, c, lo, hi)]
        self.pending = [x for x in self.pending if not any(x is t for t in took)]
        match = [x for x in took if self.joins(x, c, lo)]
        self._count(cap, unjoined=len(took) - (1 if match else 0))
        bit = self.mark(c.key)
        self.ends.append((c, self.refused, self.unjoined))
        if not match:
            fl["incomplete"] = True
            return
        x = match[0]  # with others taken, a partial count (choice 16)
        fl["to_device_overlap_octets"] = x["count"]
        if len(took) != 1 or x["inc"] or bit:
            fl["incomplete"] = True
        elif x["pw"] is not None:
            fl["password_lines"] = x["pw"]

    def mark(self, key):
        """The key's bit, read and cleared at its next TCP `end`."""
        bit = key in self.bits
        self.bits.discard(key)
        return bit


def _records(conns, stage, run_id, r, n_of, cv, idle_ns, fts=(), fillers=()):
    seen_keys = set()
    recs = []
    for c in conns:
        f0 = c.frames[0]
        first_sight = c.key not in seen_keys
        seen_keys.add(c.key)
        if f0.l4 == "tcp":
            direction = "client-server" if c.syn else "midstream"
        else:
            direction = "none"
        src = c.client
        dst = (f0.dst, f0.dport) if (f0.src, f0.sport) == src else (f0.src, f0.sport)
        proto = {TELNET_PORT: "telnet", SNMP_PORT: "snmp"}.get(dst[1], "unknown")
        base = {
            "schema": C13, "type": "observation", "sensor_id": SENSOR_ID, "run_id": run_id, "seq": None,
            "kind": "flow", "first_sight": first_sight, "resolution_ns": 1000,
            "l2": {"src_mac": f0.smac if (f0.src, f0.sport) == src else f0.dmac,
                   "dst_mac": f0.dmac if (f0.src, f0.sport) == src else f0.smac,
                   "vlan": f0.vlan or 0, "ethertype": "0x86dd" if ":" in f0.src else "0x0800"},
            "ip": {"src": src[0], "dst": dst[0], "l4": f0.l4, "sport": src[1], "dport": dst[1]},
            "direction": direction, "protocol": proto,
        }
        n0 = n_of[id(f0)]
        start = dict(base, first_utc=utc(f0.ns), last_utc=utc(f0.ns), coverage=cv(f0.ns),
                     citation=citation(run_id, [f0], 1, n_of),
                     flow={"phase": "start", "packets": 1, "bytes": len(f0.to_bytes())})
        if first_sight:
            start["frames"] = [{"n": n0, "ts": utc(f0.ns, 9), "data": base64.b64encode(f0.to_bytes()).decode()}]
        recs.append((f0.cap, 1, "start", c, start, r, f0.ns))
        if c.end_ns is None:
            continue
        flow = {"phase": "end", "packets": len(c.frames), "bytes": sum(len(f.to_bytes()) for f in c.frames),
                "end": c.end_reason}
        if f0.l4 == "tcp":
            flow["syn_only"] = all((f.flags & SYN and not f.flags & ACK and not f.payload and (f.src, f.sport) == src)
                                   or (f.flags & RST and not f.flags & SYN and not f.payload and (f.src, f.sport) != src)
                                   for f in c.frames) and any(f.flags & SYN for f in c.frames)
            sp = _span(c.frames, src)
            flow["orig_payload"], flow["resp_payload"] = sp[True], sp[False]
        else:
            flow["orig_payload"] = sum(len(f.payload) for f in c.frames if (f.src, f.sport) == src)
            flow["resp_payload"] = sum(len(f.payload) for f in c.frames if (f.src, f.sport) != src)
        flow["orig_pkts"] = sum(1 for f in c.frames if (f.src, f.sport) == src)
        flow["resp_pkts"] = len(c.frames) - flow["orig_pkts"]
        if f0.l4 == "tcp":
            flow["rexmit_inconsistent"] = _rexmit_inconsistent(c.frames)
        end = dict(base, first_sight=False, first_utc=utc(f0.ns), last_utc=utc(c.last_ns), coverage=cv(c.end_ns),
                   citation=citation(run_id, c.frames, len(c.frames), n_of), flow=flow)
        recs.append((c.end_cap, 0, "end", c, end, r, c.end_ns))

    # The agent's join (rule 17): the frame times, the frame stage's records
    # (and a case's stated fillers) and the engine's TCP `end`s, in the order
    # the agent reads them.
    ends = sorted((x for x in recs if x[2] == "end" and x[4]["ip"]["l4"] == "tcp"), key=lambda x: (x[0], x[1]))
    events = [(cap, 0, i, ("ft", ns)) for i, (cap, ns) in enumerate(fts)]
    events += [(x[5], 1, i, ("rec", x)) for i, x in enumerate(stage.records)]
    events += [(cap, 1, len(stage.records) + i, ("rec", x)) for i, (cap, x) in enumerate(fillers)]
    events += [(x[0], 2, i, ("end", x)) for i, x in enumerate(ends)]
    events.sort(key=lambda e: e[:3])
    agent = Agent(idle_ns)
    for cap, _, _, (what, x) in events:
        if what == "ft":
            agent.frame_time(x, cap)
        elif what == "rec":
            agent.record(x, cap)
        else:
            _, _, _, c, rec, _, _ = x
            agent.end(c, rec["flow"], cap)
    return recs, agent


def _heartbeat(case, seq, ns, counts, degraded, run_id=None, table_full=0, agent=(0, 0)):
    pk, by, disc, full, drops = counts[:5]
    mis = counts[5] if len(counts) > 5 else 0
    return {
        "schema": C13, "type": "heartbeat", "sensor_id": SENSOR_ID, "run_id": run_id or case["run_id"],
        "seq": str(seq), "at_utc": utc(ns), "coverage": coverage(case["settings"], bool(case.get("prp")), degraded),
        "counters": {"packets": pk, "bytes": by, "drops_driver": 0, "drops_decoder": 0, "drops_channel": drops,
                     "decoder_errors": 0, "sessions_unparsed": 0, "table_evictions": 0,
                     "dnp3_pending_overflows": 0, "dnp3_seq_reused": 0, "prp_discards": disc, "redactions": 0,
                     "logins_not_placed": 0, "drops_holder": 0, "frames_overlong": 0, "frames_outgoing": 0,
                     "prp_mismatched": mis, "prp_table_full": full, "prp_tag_differs": 0, "prp_wrong_lan": 0,
                     "engine_lines_refused": 0},
        "ring_oldest_utc": utc(case["t0"]), "interface_check": "ok",
        "interfaces": [{"name": "eth1", "carrier": "up", "packets": pk}],
        "agent": {"closes": {k: 0 for k in ("handshake", "node-hello", "node-hello-timeout", "binding", "ack",
                                            "type", "idle", "frame-too-large", "superseded", "run-complete",
                                            "shutdown")},
                  "taken_ahead": 0, "sync_late": 0, "entries_unreadable": 0, "overlap_join_refused": agent[0],
                  "overlap_unjoined": agent[1]},
        "egress_check": "ok", "frame_stage": {"overlap_table_full": table_full},
    }


def _hello(case, ns, newest, drops, lost, resume, run_id=None, counter=1, previous_end="clean"):
    h = {
        "schema": C13, "type": "sensor-hello", "sensor_id": SENSOR_ID, "generation": "1",
        "run_counter": str(counter), "run_id": run_id or case["run_id"], "current": True, "first_seq": "1",
        "newest_seq": str(newest), "drops_channel": str(drops), "lost": list(lost), "pinned_by": "signature",
        "config_digest": DIGEST, "buffer_bytes": "2147483648", "sensor_utc": utc(ns, 0),
    }
    if not resume:
        h["prior"] = {"runs_skipped": "0", "records_lost": "0", "lost": [], "previous_end": previous_end,
                      "started_by": "agent"}
    return h


RESTART_NS = 2 * SECOND  # rule 11: from a stop to the next run's hello


def stream(frames, case):
    """The whole channel stream (rule 8): the sensor-hello, then records,
    heartbeats and ticks in the order the agent sends them, each as
    {"at_utc": the node's receive time, "frame": the message}. A heartbeat
    and a tick come every TICK_NS of sensor time. Records the case states
    lost are numbered and not sent, and are declared in drops_channel and
    the next tick's lost list (CH-15, CH-40). While the case states the link
    down nothing is sent; at its end the agent sends a resume hello and then
    every record it buffered, in seq order (CH-13 row 5). At each stop of
    the sensor (rule 11) the next run's hello follows RESTART_NS later, and
    its seq, counters and lost spans start afresh. A record of a run after
    the first is named by its run_id and seq, `<run_id>/<seq>`."""
    recs, captured, prp_counts = derive(frames, case)
    t0, t1 = case["t0"], case["t1"]
    stops = stops_of(case)
    run_ids = sensor_runs(case)
    for s, _, gap in stops:
        if any(s <= f.cap < s + gap for f in captured):
            raise AssertionError(f"rule 11: a frame captured while the sensor was stopped at {s}")
    events = [(cap, order, "rec", (phase, c, rec, r, ns)) for cap, order, phase, c, rec, r, ns in recs]
    hb = t0 + TICK_NS
    while hb <= t1:
        events.append((hb, 2, "hb", None))
        hb += TICK_NS
    for i, (s, kind, gap) in enumerate(stops):
        events.append((s + gap, -1, "hello", (i + 1, kind)))
    events.sort(key=lambda e: (e[0], e[1]))
    lost_names = set(case.get("lost", []))
    down = case.get("link_down", [])
    full_spans = case.get("prp_full_spans", [])
    mis_spans = case.get("prp_mismatched_spans", [])
    out = [{"at_utc": utc(t0), "frame": _hello(case, stamped(case, t0), 0, 0, [], False)}]
    seq, names, buffered, spoofed = 0, {}, [], set()
    pk = by = disc = full = drops = mis = 0
    lost_spans, pending_lost, ci = [], [], 0
    was_down, run, run_start = False, 0, t0

    def send(cap, frame):
        out.append({"at_utc": utc(cap), "frame": frame})

    for cap, order, what, data in events:
        ns = stamped(case, cap)
        is_down = any(a <= cap < b for a, b in down)
        if was_down and not is_down:
            up = max(b for a, b in down if a <= cap or b <= cap)
            send(up, _hello(case, stamped(case, up), seq, drops, lost_spans, True, run_ids[run], run + 1))
            for f in buffered:
                send(up, f)
            buffered = []
        was_down = is_down
        if what == "hello":
            run, kind = data
            run_start, seq, pk, by, disc, full, drops, mis = cap, 0, 0, 0, 0, 0, 0, 0
            lost_spans, pending_lost = [], []
            while ci < len(captured) and captured[ci].cap < cap:
                ci += 1
            send(cap, _hello(case, ns, 0, 0, [], False, run_ids[run], run + 1, kind))
            continue
        if what == "rec":
            phase, c, rec, r, made = data
            seq += 1
            rec = dict(rec, seq=str(seq), made_utc=utc(made))
            name = case["name_of"](c, phase)
            if name:
                names.setdefault(name, []).append(str(seq) if r == 0 else f"{run_ids[r]}/{seq}")
                if any(f.who != c.frames[0].who for f in c.frames) or c.frames[0].who.startswith("S"):
                    spoofed.add(name.split(".")[0])
            if name in lost_names:
                drops += 1
                pending_lost.append(made)
            elif is_down:
                buffered.append(rec)
            else:
                send(cap, rec)
            continue
        while ci < len(captured) and captured[ci].cap <= cap:
            f = captured[ci]
            for b in (f.physical() if f.frag_split else [f.to_bytes()]):
                pk, by = pk + 1, by + len(b)
            if f.lan == "B":
                if any(a <= f.ns < b for a, b in full_spans):
                    full += 1
                elif any(a <= f.ns < b for a, b in mis_spans):
                    mis += 1
                else:
                    disc += 1
            ci += 1
        seq += 1
        degraded = [d for a, b, d in case.get("degraded_spans", []) if a <= ns < b]
        refused = sum(1 for x in prp_counts["refusals"] if run_start <= x <= cap)
        # Rule 17: the agent's counts, in a case that states filler records only (SOURCE.md, choice 14).
        log = [x for x in prp_counts["agent"][run] if x[0] <= cap] if case.get("agent_fillers") else []
        h = _heartbeat(case, seq, ns, (pk, by, disc, full, drops, mis), degraded, run_ids[run], refused,
                       log[-1][1:] if log else (0, 0))
        if pending_lost:
            lost_spans.append({"from_utc": utc(min(pending_lost)), "to_utc": utc(max(pending_lost))})
            pending_lost = []
        if is_down:
            buffered.append(h)
            continue
        send(cap, h)
        send(cap, {"schema": C13, "type": "tick", "sensor_id": SENSOR_ID, "run_id": run_ids[run],
                   "sensor_utc": utc(ns, 0), "newest_seq": str(seq), "sent_seq": str(seq),
                   "drops_channel": str(drops), "lost": list(lost_spans), "buffered_records": "0",
                   "buffered_bytes": "0"})
    return out, names, captured, prp_counts, spoofed
