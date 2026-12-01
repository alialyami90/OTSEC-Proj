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
   before it, less a one-octet segment at the highest end - 1. A SYN on a
   kept entry neither ends nor replaces it; a completed handshake replaces
   it, with the held SYN's time. After an `idle` cut the next portion
   starts at the next frame on the key (CH-53, "The record's start is the
   portion's start"). An `end` that no record joined carries `incomplete`,
   and no count. The model frees no entry at a timer: neither an entry
   whose flow carried no payload at MaxConnectTimeoutMS (30 s), a
   half-open one included, nor any entry after 2 x flow_idle_s with no
   frame on its key (CH-53, "An ended entry is kept for 2 x flow_idle_s").
   A case whose frames on a key would reach either timer fails its build.
6. CH-54. Per direction the engine holds the bytes not yet acknowledged by
   the peer. A segment wholly at or below the peer's acknowledgement is
   dropped unread; one that overlaps held bytes with different content
   raises one rexmit_inconsistency. Both directions are summed.
7. CH-55. On a tracked entry, a segment from the device that carries the
   SEL-751's password prompt `Password: ?` (S22 p. 7.32) opens a credential
   slot, and the client's next line, up to its line end, is a password
   line. password_lines counts those lines, once each however many copies
   carry them, on a joined record without `incomplete`. A prompt the
   client does not answer adds nothing. The model writes no
   `slot-not-placed`: no case sends a password before its prompt.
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

Addresses are TEST-NET-1 and MACs locally administered. Nothing here sends
a packet or reads session content beyond the bytes this module wrote.
"""

import base64
import copy
import hashlib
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
SECOND = 1_000_000_000
MS = 1_000_000
MAX_CONNECT_NS = 30 * SECOND  # CH-53's MaxConnectTimeoutMS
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

    def key(self):
        a, b = (self.src, self.sport), (self.dst, self.dport)
        return (self.l4,) + tuple(sorted([a, b])) + (self.vlan,)

    def to_bytes(self):
        if self.l4 == "tcp":
            seg = synth.tcp(self.src, self.dst, self.sport, self.dport, self.seq, self.ack, self.flags, self.payload)
            pkt = synth.ipv4(self.src, self.dst, synth.TCP, seg, self.ident)
        else:
            pkt = synth.ipv4(self.src, self.dst, synth.UDP,
                             synth.udp(self.src, self.dst, self.sport, self.dport, self.payload), self.ident)
        data = synth.eth(self.dmac, self.smac, synth.ETH_IPV4, pkt, self.vlan)
        if self.lan is not None:
            data = data.ljust(prp.MIN_BEFORE_RCT, b"\0")
            data += prp.rct(self.rct_seq, prp.LAN_A if self.lan == "A" else prp.LAN_B, data)
        return data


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
            c.lan, c.rct_seq, c.ns = lan, s, f.ns + dt
            out.append(c)
    return out


def discard(frames, full_spans):
    """The PRP discard stage (rule 2): LAN B's copy is dropped unless its
    time falls in a span where the case states the table full. Returns the
    passed frames and the counts (discarded, passed while full)."""
    out, dropped, full = [], 0, 0
    for f in frames:
        if f.lan == "B":
            if any(a <= f.ns < b for a, b in full_spans):
                full += 1
            else:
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
    (key, start_ns, overlap, password_lines, incomplete)."""

    def __init__(self, node_ips, endpoints, idle_ns=60 * SECOND):
        self.node_ips, self.endpoints = set(node_ips), set(endpoints)
        self.entries, self.records = {}, []
        self.idle_ns = idle_ns

    def _tracked_key(self, f):
        if f.src in self.node_ips and (f.dst, f.dport) in self.endpoints:
            return f.key(), True
        if f.dst in self.node_ips and (f.src, f.sport) in self.endpoints:
            return f.key(), False
        return None, None

    def _write(self, e, key):
        pw = None if e["incomplete"] else e["pw"]
        self.records.append((key, e["start"], e["count"], pw, e["incomplete"]))
        e["count"], e["pw"], e["incomplete"] = 0, 0, False

    def frame(self, f):
        key, to_dev = self._tracked_key(f)
        if key is None or f.l4 != "tcp":
            return
        e = self.entries.get(key)
        if e is not None:
            # Rule 5's limits: the model frees no entry at a timer, so a frame
            # that would meet a freed entry fails the build, unlabelled.
            if f.ns - e["last"] >= 2 * self.idle_ns or (not e["payload"] and f.ns - e["made"] >= MAX_CONNECT_NS):
                raise AssertionError(f"rule 5: a frame at {f.ns} on {key} after a timer the model does not apply")
            e["last"] = f.ns
            e["payload"] = e["payload"] or bool(f.payload)
            if e["start"] is None:
                e["start"] = f.ns  # the portion after an idle cut starts at the key's next frame
        syn = f.flags & SYN and not f.flags & ACK
        if to_dev and syn:
            if e is None:
                self.entries[key] = {"state": "half", "start": f.ns, "isn": f.seq, "dev_isn": None, "made": f.ns,
                                     "last": f.ns, "payload": False}
            elif e["state"] == "kept" and e.get("held_syn") is None:
                e["held_syn"], e["isn_next"] = f.ns, f.seq
            return
        if e is None:
            return
        if not to_dev and f.flags & SYN and f.flags & ACK:
            e["dev_isn"] = f.seq
            return
        plain_ack = f.flags & ACK and not f.flags & (SYN | FIN | RST) and not f.payload
        if e["state"] in ("half", "kept") and to_dev and plain_ack and e.get("dev_isn") is not None \
                and f.ack == (e["dev_isn"] + 1) & 0xFFFFFFFF:
            isn = e["isn"] if e["state"] == "half" else e.get("isn_next")
            if e["state"] == "kept" and e.get("held_syn") is None:
                return
            start = e["start"] if e["state"] == "half" else e["held_syn"]
            self.entries[key] = {"state": "tracked", "start": start, "hi": isn + 1, "count": 0, "pw": 0,
                                 "incomplete": False, "slot": None, "fin": set(), "dev_isn": None,
                                 "made": start, "last": f.ns, "payload": False}
            return
        if e["state"] == "tracked":
            if not to_dev and PROMPT in f.payload:
                e["slot"] = "prompt"  # rule 7: a credential slot opens
            if to_dev and f.payload:
                hi = e["hi"]
                d = (hi - f.seq) & 0xFFFFFFFF
                d = d - (1 << 32) if d >= 1 << 31 else d  # octets of the segment at or below hi
                ov = max(0, min(d, len(f.payload)))
                if len(f.payload) == 1 and d == 1:
                    ov = 0  # the keep-alive exclusion
                e["count"] += ov
                end = f.seq + len(f.payload)
                if ((end - hi) & 0xFFFFFFFF) < 1 << 31:
                    e["hi"] = end & 0xFFFFFFFF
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
        if e["state"] == "kept" and to_dev and f.payload:
            e["incomplete"] = True
            self._write(e, key)
            del self.entries[key]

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
    """The C13 0.3 stream of one case: (emit_ns, record) pairs in emission
    order, the per-connection details for the labels, and the counts."""
    settings = case["settings"]
    idle_ns = settings["flow_idle_s"] * SECOND
    n_of = {}
    passed, dropped, full = discard(sorted((f for f in frames if f.seen), key=lambda f: f.ns),
                                    case.get("prp_full_spans", []))
    # Number every frame the sensor captured (before the discard) for citations.
    captured = sorted((f for f in frames if f.seen), key=lambda f: f.ns)
    for i, f in enumerate(captured, 1):
        n_of[id(f)] = i
    stage = FrameStage([NODE[0]], case["endpoints"], idle_ns)
    conns, live, last_on = [], {}, {}

    def end_conn(c, ns, reason):
        c.end_reason, c.end_ns = reason, ns
        live.pop(c.key, None)

    for f in passed:
        # Frame time: remove closed connections past the close delay, and cut idle ones (rule 3).
        for k, c in list(live.items()):
            if c.closed_ns is not None and f.ns >= c.closed_ns + CLOSE_DELAY_NS:
                end_conn(c, f.ns, c.end_reason_pending)
            elif f.ns >= last_on[k] + idle_ns:
                end_conn(c, f.ns, "idle")
                stage.idle_cut(k)
        k = f.key()
        c = live.get(k)
        syn = f.l4 == "tcp" and f.flags & SYN and not f.flags & ACK
        if c is not None and syn and c.closed_ns is not None and f.seq != c.isn:
            end_conn(c, f.ns, c.end_reason_pending)
            c = None
        if c is None:
            c = Conn(k, f)
            live[k] = c
            conns.append(c)
        else:
            c.frames.append(f)
        last_on[k] = f.ns
        if len(c.closed_by) < 2:
            c.last_ns = f.ns
        if f.l4 == "tcp" and f.flags & (FIN | RST):
            c.closed_by.add((f.src, f.sport))
        stage.frame(f)
        if f.l4 == "tcp" and c.closed_ns is None:
            if f.flags & RST:
                c.closed_ns, c.end_reason_pending = f.ns, "rst"
            elif f.flags & FIN:
                c.fin[(f.src, f.sport)] = True
                if len(c.fin) == 2:
                    c.closed_ns, c.end_reason_pending = f.ns, "fin"
    for c in live.values():
        c.end_ns, c.end_reason = None, None  # still open when the case ends: no `end`

    run_id = case["run_id"]

    def cv(ns):
        return coverage(settings, bool(case.get("prp")),
                        [d for a, b, d in case.get("degraded_spans", []) if a <= ns < b])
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
                   "vlan": f0.vlan or 0, "ethertype": "0x0800"},
            "ip": {"src": src[0], "dst": dst[0], "l4": f0.l4, "sport": src[1], "dport": dst[1]},
            "direction": direction, "protocol": proto,
        }
        n0 = n_of[id(f0)]
        start = dict(base, first_utc=utc(f0.ns), last_utc=utc(f0.ns), coverage=cv(f0.ns),
                     citation=citation(run_id, [f0], 1, n_of),
                     flow={"phase": "start", "packets": 1, "bytes": len(f0.to_bytes())})
        if first_sight:
            start["frames"] = [{"n": n0, "ts": utc(f0.ns, 9), "data": base64.b64encode(f0.to_bytes()).decode()}]
        recs.append((f0.ns, 1, "start", c, start))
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
        recs.append((c.end_ns, 0, "end", c, end))

    # The agent's join (rule 5): each TCP end takes the record of its key
    # whose start equals the connection's first frame time to the microsecond.
    by_key = {}
    for r in stage.records:
        by_key.setdefault(r[0], []).append(r)
    for ns, _, phase, c, rec in recs:
        if phase != "end" or rec["ip"]["l4"] != "tcp":
            continue
        f0 = c.frames[0]
        cands = [r for r in by_key.get(c.key, []) if r[1] // 1000 == f0.ns // 1000]
        fl = rec["flow"]
        if len(cands) != 1:
            fl["incomplete"] = True
            continue
        _, _, count, pw, inc = cands[0]
        if inc:
            fl["incomplete"] = True
            fl["to_device_overlap_octets"] = count
        else:
            fl["to_device_overlap_octets"] = count
            if pw is not None:
                fl["password_lines"] = pw
    return recs, captured, {"prp_discards": dropped, "prp_table_full": full}


def _heartbeat(case, seq, ns, counts, degraded):
    pk, by, disc, full, drops = counts
    return {
        "schema": C13, "type": "heartbeat", "sensor_id": SENSOR_ID, "run_id": case["run_id"], "seq": str(seq),
        "at_utc": utc(ns), "coverage": coverage(case["settings"], bool(case.get("prp")), degraded),
        "counters": {"packets": pk, "bytes": by, "drops_driver": 0, "drops_decoder": 0, "drops_channel": drops,
                     "decoder_errors": 0, "sessions_unparsed": 0, "table_evictions": 0,
                     "dnp3_pending_overflows": 0, "dnp3_seq_reused": 0, "prp_discards": disc, "redactions": 0,
                     "logins_not_placed": 0, "drops_holder": 0, "frames_overlong": 0, "frames_outgoing": 0,
                     "prp_mismatched": 0, "prp_table_full": full, "prp_tag_differs": 0, "prp_wrong_lan": 0,
                     "engine_lines_refused": 0},
        "ring_oldest_utc": utc(case["t0"]), "interface_check": "ok",
        "interfaces": [{"name": "eth1", "carrier": "up", "packets": pk}],
        "agent": {"closes": {k: 0 for k in ("handshake", "node-hello", "node-hello-timeout", "binding", "ack",
                                            "type", "idle", "frame-too-large", "superseded", "run-complete",
                                            "shutdown")},
                  "taken_ahead": 0, "sync_late": 0, "entries_unreadable": 0, "overlap_join_refused": 0,
                  "overlap_unjoined": 0},
        "egress_check": "ok", "frame_stage": {"overlap_table_full": 0},
    }


def _hello(case, ns, newest, drops, lost, resume):
    h = {
        "schema": C13, "type": "sensor-hello", "sensor_id": SENSOR_ID, "generation": "1", "run_counter": "1",
        "run_id": case["run_id"], "current": True, "first_seq": "1", "newest_seq": str(newest),
        "drops_channel": str(drops), "lost": list(lost), "pinned_by": "signature", "config_digest": DIGEST,
        "buffer_bytes": "2147483648", "sensor_utc": utc(ns, 0),
    }
    if not resume:
        h["prior"] = {"runs_skipped": "0", "records_lost": "0", "lost": [], "previous_end": "clean",
                      "started_by": "agent"}
    return h


def stream(frames, case):
    """The whole channel stream (rule 8): the sensor-hello, then records,
    heartbeats and ticks in the order the agent sends them, each as
    {"at_utc": the node's receive time, "frame": the message}. A heartbeat
    and a tick come every TICK_NS of sensor time. Records the case states
    lost are numbered and not sent, and are declared in drops_channel and
    the next tick's lost list (CH-15, CH-40). While the case states the link
    down nothing is sent; at its end the agent sends a resume hello and then
    every record it buffered, in seq order (CH-13 row 5)."""
    recs, captured, prp_counts = derive(frames, case)
    t0, t1 = case["t0"], case["t1"]
    events = [(ns, order, "rec", (phase, c, rec)) for ns, order, phase, c, rec in recs]
    hb = t0 + TICK_NS
    while hb <= t1:
        events.append((hb, 2, "hb", None))
        hb += TICK_NS
    events.sort(key=lambda e: (e[0], e[1]))
    lost_names = set(case.get("lost", []))
    down = case.get("link_down", [])
    full_spans = case.get("prp_full_spans", [])
    out = [{"at_utc": utc(t0), "frame": _hello(case, t0, 0, 0, [], False)}]
    seq, names, buffered, spoofed = 0, {}, [], set()
    pk = by = disc = full = drops = 0
    lost_spans, pending_lost, ci = [], [], 0
    was_down = False

    def send(ns, frame):
        out.append({"at_utc": utc(ns), "frame": frame})

    for ns, order, what, data in events:
        is_down = any(a <= ns < b for a, b in down)
        if was_down and not is_down:
            up = max(b for a, b in down if a <= ns or b <= ns)
            send(up, _hello(case, up, seq, drops, lost_spans, True))
            for f in buffered:
                send(up, f)
            buffered = []
        was_down = is_down
        if what == "rec":
            phase, c, rec = data
            seq += 1
            rec = dict(rec, seq=str(seq), made_utc=utc(ns))
            name = case["name_of"](c, phase)
            if name:
                names.setdefault(name, []).append(str(seq))
                if any(f.who != c.frames[0].who for f in c.frames) or c.frames[0].who.startswith("S"):
                    spoofed.add(name.split(".")[0])
            if name in lost_names:
                drops += 1
                pending_lost.append(ns)
            elif is_down:
                buffered.append(rec)
            else:
                send(ns, rec)
            continue
        while ci < len(captured) and captured[ci].ns <= ns:
            f = captured[ci]
            pk, by = pk + 1, by + len(f.to_bytes())
            if f.lan == "B":
                if any(a <= f.ns < b for a, b in full_spans):
                    full += 1
                else:
                    disc += 1
            ci += 1
        seq += 1
        degraded = [d for a, b, d in case.get("degraded_spans", []) if a <= ns < b]
        h = _heartbeat(case, seq, ns, (pk, by, disc, full, drops), degraded)
        if pending_lost:
            lost_spans.append({"from_utc": utc(min(pending_lost)), "to_utc": utc(max(pending_lost))})
            pending_lost = []
        if is_down:
            buffered.append(h)
            continue
        send(ns, h)
        send(ns, {"schema": C13, "type": "tick", "sensor_id": SENSOR_ID, "run_id": case["run_id"],
                  "sensor_utc": utc(ns, 0), "newest_seq": str(seq), "sent_seq": str(seq),
                  "drops_channel": str(drops), "lost": list(lost_spans), "buffered_records": "0",
                  "buffered_bytes": "0"})
    return out, names, captured, prp_counts, spoofed
