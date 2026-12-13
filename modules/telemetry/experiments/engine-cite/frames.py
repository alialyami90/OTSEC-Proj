"""Two readings of a capture's frames, for P4-4-C13-08's measurement (D4).

Stdlib only. It reads GT-PCAP's classic pcap files with the GT-PCAP reader
(tests/integration/gt_pcap/pcapfile.py) and gives each frame:

- `index`, the key the ring index can hold: the frame stage's layer-2 read
  (frames/l2.go's l2Key: up to four 0x8100 or 0x88a8 tags, and 0x9100,
  MPLS, PPPoE and any other type end the read), then the outer IPv4 or
  IPv6 header. TCP and UDP take their ports only in a datagram's first
  fragment (C13 0.5 section 3.2: a non-first fragment carries no
  five-tuple). Any other protocol, GRE among them, is keyed by its
  protocol and addresses, with no ports. This is the measurement's model
  of S3b part (3)'s index, which is not written yet: an `inference` from
  l2.go and C13, not the index writer's code.
- `deep`, the frame's five-tuple read through every encapsulation in the
  idx set (0x8100, 0x88a8 and 0x9100 tags, MPLS, PPPoE session, GRE), with
  a non-first IPv4 fragment given its first fragment's ports by (src, dst,
  protocol, identification). This is the reading GT-PCAP's labels use, and
  test_cite.py checks it against every labelled flow row.

A key is (protocol, low end, high end), the two ends (address, port)
sorted, so it has no direction: CH-53's unordered five-tuple.
"""

import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GT = os.path.join(HERE, "..", "..", "..", "..", "tests", "integration", "gt_pcap")
sys.path.insert(0, os.path.abspath(GT))
import pcapfile  # noqa: E402

TAGS_STAGE = (0x8100, 0x88A8)
MAX_TAGS_STAGE = 4  # frames/l2.go maxTags
TAGS_DEEP = (0x8100, 0x88A8, 0x9100)
MPLS = 0x8847
PPPOE_SESSION = 0x8864
IPV4, IPV6 = 0x0800, 0x86DD
TCP, UDP, GRE = 6, 17, 47


def u16(b, o):
    return struct.unpack_from(">H", b, o)[0]


def ip4(b, o):
    return "%d.%d.%d.%d" % tuple(b[o:o + 4])


def key(proto, a, ap, b, bp):
    x, y = (a, ap), (b, bp)
    return (proto,) + ((x, y) if x <= y else (y, x))


class Frame:
    __slots__ = ("n", "ns", "us", "data", "index", "index_why", "deep", "src", "paylen",
                 "encaps", "vids", "frag")

    def __init__(self, n, ns, data):
        self.n, self.ns, self.us, self.data = n, ns, ns // 1000, data
        self.index, self.index_why, self.deep, self.src = None, "", None, None
        self.paylen, self.encaps, self.vids, self.frag = None, [], [], None


def _ipv4(b, o):
    """Reads an IPv4 header at o. Returns (proto, src, dst, l4 offset,
    payload length, fragment offset, MF, identification)."""
    ihl = (b[o] & 0x0F) * 4
    tot = u16(b, o + 2)
    ident = u16(b, o + 4)
    ff = u16(b, o + 6)
    return b[o + 9], ip4(b, o + 12), ip4(b, o + 16), o + ihl, tot - ihl, (ff & 0x1FFF) * 8, bool(ff & 0x2000), ident


def _stage(f):
    b = f.data
    off, tags = 12, 0
    et = u16(b, off)
    while et in TAGS_STAGE and tags < MAX_TAGS_STAGE:
        off += 4
        tags += 1
        et = u16(b, off)
    if et != IPV4:
        f.index_why = "ethertype 0x%04x after %d tags" % (et, tags)
        return
    proto, s, d, l4, plen, fo, mf, _ = _ipv4(b, off + 2)
    if proto in (TCP, UDP):
        if fo:
            f.index_why = "non-first fragment"
            return
        f.index = key(proto, s, u16(b, l4), d, u16(b, l4 + 2))
    else:
        f.index = key(proto, s, 0, d, 0)
        f.index_why = "protocol %d, no ports" % proto


def _deep(f, firsts):
    b = f.data
    off = 12
    et = u16(b, off)
    while et in TAGS_DEEP:
        f.vids.append((et, u16(b, off + 2) & 0x0FFF))
        off += 4
        et = u16(b, off)
    o = off + 2
    if et == MPLS:
        f.encaps.append("mpls")
        while True:
            w = struct.unpack_from(">I", b, o)[0]
            o += 4
            if w & 0x100:
                break
        et = IPV4 if b[o] >> 4 == 4 else IPV6
    elif et == PPPOE_SESSION:
        f.encaps.append("pppoe")
        ppp = u16(b, o + 6)
        o += 8
        et = IPV4 if ppp == 0x0021 else 0
    if et != IPV4:
        return
    proto, s, d, l4, plen, fo, mf, ident = _ipv4(b, o)
    if proto == GRE:
        f.encaps.append("gre %s-%s" % (s, d))
        flags = u16(b, l4)
        hl = 4 + 4 * (bool(flags & 0x8000) + bool(flags & 0x2000) + bool(flags & 0x1000))
        if u16(b, l4 + 2) != IPV4:
            return
        proto, s, d, l4, plen, fo, mf, ident = _ipv4(b, l4 + hl)
    if proto not in (TCP, UDP):
        f.deep = key(proto, s, 0, d, 0)
        return
    fk = (s, d, proto, ident)
    if fo == 0:
        sp, dp = u16(b, l4), u16(b, l4 + 2)
        if mf:
            firsts[fk] = (sp, dp)
            f.frag = "first id=%d" % ident
        hdr = (b[l4 + 12] >> 4) * 4 if proto == TCP else 8
        f.paylen = plen - hdr
    else:
        if fk not in firsts:
            f.frag = "non-first id=%d, no first seen" % ident
            return
        sp, dp = firsts[fk]
        f.frag = "non-first id=%d" % ident
        f.paylen = plen
    f.deep = key(proto, s, sp, d, dp)
    f.src = (s, sp)


def read(path):
    """The capture's frames, 1-based, with both readings."""
    firsts = {}
    out = []
    for i, fr in enumerate(pcapfile.read(path), 1):
        f = Frame(i, fr.ns, fr.data)
        _stage(f)
        _deep(f, firsts)
        out.append(f)
    return out
