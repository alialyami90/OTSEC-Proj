"""HR-25's sanitizer fuzz run: the seed conversion (brief HR25-B3; docs/
phase4/D4-hr25-design.md, section 5; row fuzz-seeds). Pinned by its SHA-256
in hr25_fuzz.env, and its output by the corpus hash there. HR-23's seeds.py
is a separate file and unchanged.

It turns captures into FuzzBuffer inputs, the format of Zeek 9.0.1's
src/fuzzers/FuzzBuffer.h as HR-25's harness patch leaves it: each chunk is
PKT_MAGIC ("\\x01PKT"), one flag octet, then the chunk's octets up to the next
PKT_MAGIC. In the flag octet, bit 0 is is_orig and bit 7 (GAP) the gap flag.

- Every 5-tuple of a capture is one input, named <capture>@<port>-<port>
  (the two ports, sorted). Its chunks are the flow's TCP or UDP payloads, one
  chunk each, in capture order; is_orig is set on a chunk its first packet's
  sender sent. Each input goes to both targets, dnp3_tcp and dnp3_udp.
- Zeek's choice of originator (D2's B1 on #823): when Zeek creates a
  connection it makes the first packet's receiver the originator in the
  cases of `TCPAnalyzer::WantConnection` and `UDPAnalyzer::WantConnection`
  (src/packet_analysis/protocol/tcp/TCP.cc and udp/UDP.cc at Zeek 9.0.1,
  read at the tarball build.env pins): UDP, when the first sender's port is
  in likely_server_ports and the receiver's is not; TCP, unless the first
  packet is a SYN without ACK, when the first sender's port is in the set
  and the receiver's is not, or both are and the first packet has no SYN
  and the sender's port is the lower. Such a 5-tuple is not converted, and
  is listed with that reason, so that no input gives its chunks the roles
  the engine would not give them. The set is hr23_cases.py's LIKELY (C0's,
  as printed on the runner). A later change of roles inside Zeek is not
  modelled.
- A TCP hole: when a segment's sequence number is past the octets its sender
  has sent, or the peer acknowledges past them, the missing octets are one
  chunk of that many zero octets with GAP set, at that place. The TCP target
  passes it to Undelivered with its length; the UDP target ignores the flag.
  Nothing else sets GAP.
- Zeek's dnp3_tcp corpus: each input unchanged, named zeek-<name>, to both
  targets.
- An input of more than MAX_CHUNKS (64) chunks or more than --max-len octets
  is not converted, and is listed with its reason, never cut (row
  fuzz-max-len); so is a capture whose octets hold PKT_MAGIC, or whose TCP
  stream overlaps or goes back. A capture with a frame that is not IPv4 TCP
  or UDP, or with an IP fragment, is listed whole under its own name (D2's
  N1). Zeek's corpus entries are checked for the same chunk limit, counted
  as FuzzBuffer::ChunkCount counts (D2's N2).

Writes OUT/<target>/<name>.pkt; OUT/manifest.sha256 ("sha256  target/name"
lines, sorted), whose own SHA-256 is the corpus hash; and OUT/
not-converted.txt ("name<TAB>reason" lines, sorted). Prints counts and the
names not converted. Stdlib only; reads captures with GT-PCAP's pcapfile.py.

Usage: python -I hr25_seeds.py --max-len N --zeek-corpus ZIP OUT CAPDIR...
"""
import argparse
import hashlib
import os
import struct
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "..", "..", "..", "tests", "integration", "gt_pcap"))
import pcapfile  # noqa: E402
from hr23_cases import LIKELY  # noqa: E402

MAGIC = b"\x01PKT"
MAX_CHUNKS = 64
GAP = 0x80
TARGETS = ("dnp3_tcp", "dnp3_udp")
SYN, FIN, ACK = 0x02, 0x01, 0x10


class NotConverted(Exception):
    pass


def packets(path):
    """Each IPv4 TCP or UDP packet of a capture, as a dict."""
    out = []
    for fr in pcapfile.read(path):
        d = fr.data
        off, etype = 14, struct.unpack("!H", d[12:14])[0]
        if etype == 0x8100:
            off, etype = 18, struct.unpack("!H", d[16:18])[0]
        ip = d[off:]
        if etype != 0x0800 or len(ip) < 20 or ip[0] >> 4 != 4:
            raise NotConverted("a frame that is not IPv4")
        if struct.unpack("!H", ip[6:8])[0] & 0x3FFF:
            raise NotConverted("an IP fragment")
        ihl = (ip[0] & 0x0F) * 4
        ip = ip[:struct.unpack("!H", ip[2:4])[0]]
        proto = ip[9]
        if proto not in (6, 17):
            raise NotConverted("a frame that is not TCP or UDP")
        sport, dport = struct.unpack("!HH", ip[ihl:ihl + 4])
        p = {"proto": proto, "src": (ip[12:16], sport), "dst": (ip[16:20], dport)}
        if proto == 6:
            p["seq"], p["ack"] = struct.unpack("!II", ip[ihl + 4:ihl + 12])
            p["flags"] = ip[ihl + 13]
            p["payload"] = bytes(ip[ihl + (ip[ihl + 12] >> 4) * 4:])
        else:
            p["payload"] = bytes(ip[ihl + 8:])
        p["key"] = (proto,) + tuple(sorted((p["src"], p["dst"])))
        out.append(p)
    return out


def flipped(p):
    """Whether Zeek makes the receiver of a flow's first packet p its
    originator (the module's docstring)."""
    likely = LIKELY["tcp" if p["proto"] == 6 else "udp"]
    s, d = p["src"][1] in likely, p["dst"][1] in likely
    if p["proto"] == 17:
        return s and not d
    if p["flags"] & SYN and not p["flags"] & ACK:
        return False
    return s and (not d or (not p["flags"] & SYN and p["src"][1] < p["dst"][1]))


def ahead(a, b):
    """a is after b in 32-bit sequence space."""
    return 0 < (a - b) & 0xFFFFFFFF < 0x80000000


def tcp_chunks(flow, max_len):
    """(is_orig, gap, octets) of one TCP flow, with a GAP chunk per hole."""
    first = flow[0]["src"]
    nxt, out = {}, []

    def hole(sender, upto):
        n = (upto - nxt[sender]) & 0xFFFFFFFF
        if n > max_len:
            raise NotConverted(f"a hole of {n} octets, above {max_len}")
        out.append((sender == first, True, b"\x00" * n))
        nxt[sender] = upto

    for p in flow:
        s, data = p["src"], p["payload"]
        if p["flags"] & SYN:
            nxt[s] = (p["seq"] + 1) & 0xFFFFFFFF
        elif s not in nxt and data:
            nxt[s] = p["seq"]
        if data:
            if ahead(p["seq"], nxt[s]):
                hole(s, p["seq"])
            if p["seq"] != nxt[s]:
                raise NotConverted("a TCP segment overlaps or goes back")
            out.append((s == first, False, data))
            nxt[s] = (nxt[s] + len(data)) & 0xFFFFFFFF
        if p["flags"] & FIN and s in nxt:
            nxt[s] = (nxt[s] + 1) & 0xFFFFFFFF
        peer = p["dst"]
        if p["flags"] & ACK and peer in nxt and ahead(p["ack"], nxt[peer]):
            hole(peer, p["ack"])
    return out


def udp_chunks(flow):
    first = flow[0]["src"]
    return [(p["src"] == first, False, p["payload"]) for p in flow if p["payload"]]


def fuzzbuffer(chunks, max_len):
    """The FuzzBuffer input of (is_orig, gap, octets) chunks; NotConverted
    if it does not fit whole."""
    if len(chunks) > MAX_CHUNKS:
        raise NotConverted(f"{len(chunks)} chunks, above {MAX_CHUNKS}")
    out = b""
    for is_orig, gap, data in chunks:
        if MAGIC in data:
            raise NotConverted("a chunk holds PKT_MAGIC")
        out += MAGIC + bytes([(1 if is_orig else 0) | (GAP if gap else 0)]) + data
    if len(out) > max_len:
        raise NotConverted(f"{len(out)} octets, above {max_len}")
    return out


def convert(path, max_len):
    """{input name: input or NotConverted} for one capture, one per 5-tuple."""
    stem = os.path.basename(path)[:-len(".pcap")]
    flows = {}
    try:
        pkts = packets(path)
    except NotConverted as e:
        return {stem: e}
    for p in pkts:
        flows.setdefault(p["key"], []).append(p)
    out = {}
    for key, flow in flows.items():
        name = f"{stem}@{key[1][1]}-{key[2][1]}"
        try:
            if flipped(flow[0]):
                raise NotConverted("Zeek makes the first packet's receiver the originator")
            chunks = tcp_chunks(flow, max_len) if key[0] == 6 else udp_chunks(flow)
            if not chunks:
                continue
            out[name] = fuzzbuffer(chunks, max_len)
        except NotConverted as e:
            out[name] = e
    return out


def chunk_count(data):
    """The chunks of a FuzzBuffer input, as FuzzBuffer::ChunkCount counts
    them: each PKT_MAGIC found from the end of the last one's flag octet."""
    n, pos = 0, data.find(MAGIC)
    while pos != -1:
        n += 1
        pos = data.find(MAGIC, pos + len(MAGIC) + 1)
    return n


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-len", type=int, required=True)
    ap.add_argument("--zeek-corpus", required=True)
    ap.add_argument("out")
    ap.add_argument("capdirs", nargs="+")
    a = ap.parse_args(argv)
    seeds, missed, caps = {}, {}, 0
    for cd in a.capdirs:
        for name in sorted(os.listdir(cd)):
            if not name.endswith(".pcap"):
                continue
            caps += 1
            for n, data in convert(os.path.join(cd, name), a.max_len).items():
                if n in seeds or n in missed:
                    raise ValueError(f"two inputs named {n}")
                if isinstance(data, NotConverted):
                    missed[n] = str(data)
                else:
                    seeds[n] = data
    with zipfile.ZipFile(a.zeek_corpus) as z:
        for zn in sorted(z.namelist()):
            n = "zeek-" + os.path.splitext(os.path.basename(zn))[0]
            data = z.read(zn)
            if n in seeds or n in missed:
                raise ValueError(f"two inputs named {n}")
            if len(data) > a.max_len:
                missed[n] = f"{len(data)} octets, above {a.max_len}"
            elif chunk_count(data) > MAX_CHUNKS:
                missed[n] = f"{chunk_count(data)} chunks, above {MAX_CHUNKS}"
            else:
                seeds[n] = data
    lines = []
    for t in TARGETS:
        os.makedirs(os.path.join(a.out, t), exist_ok=True)
        for n, data in seeds.items():
            with open(os.path.join(a.out, t, n + ".pkt"), "wb") as fh:
                fh.write(data)
            lines.append(f"{hashlib.sha256(data).hexdigest()}  {t}/{n}.pkt\n")
    with open(os.path.join(a.out, "manifest.sha256"), "w", encoding="ascii", newline="\n") as fh:
        fh.writelines(sorted(lines, key=lambda x: x.split("  ", 1)[1]))
    with open(os.path.join(a.out, "not-converted.txt"), "w", encoding="ascii", newline="\n") as fh:
        fh.writelines(f"{n}\t{missed[n]}\n" for n in sorted(missed))
    print(f"hr25_seeds.py: {caps} captures; {len(seeds)} inputs to each of {', '.join(TARGETS)}; "
          f"{len(missed)} not converted")
    for n in sorted(missed):
        print(f"not converted: {n}: {missed[n]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
