"""Z-21's engine leg (C13 0.6 section 3.2 and section 9; D4, P4-4-SB-S4
part 1; D1's ruling 2 of 7661791326 on #917).

write OUTDIR: one capture per case, every frame synthesized with GT-PCAP's
own writers (tests/integration/gt_pcap, synth and pcapfile), from
192.0.2.0/24, 2001:db8::/32 and locally administered MACs. None is a
device's, and nothing is sent.

- v4-tN-q: a TCP connection (handshake, one data segment each way, the
  close) and one UDP datagram, behind N 802.1Q tags (0x8100), N = 0 to 4.
- v4-tN-ad: the same behind N tags whose outer one is 802.1ad (0x88a8),
  N = 3 and 4.
- v6-tN-q: one IPv6 UDP datagram behind N 802.1Q tags, N = 0, 3 and 4.
- v4-ospf: an IPv4 OSPF Hello (protocol 89), untagged: an IPv4 protocol
  for which the engine makes no connection (C13 0.6 section 3.2's limit).
- v4-bad-version, v4-bad-ihl, v4-trunc, v4-bad-sum: v4-t0-q's frames with
  every IPv4 header broken one way, the IP-typed frames the engine may
  discard (C13 0.6 section 3.2's second limit; D6's N7, and D6's N3 on
  #917): a version nibble of 6, an IHL of 4, the header cut to 10 octets,
  and a bad header checksum. The stage's half is TestFirstSightDecodedList,
  with the same four forms.
- ctl-arp: an ARP request, the leg's control: no IP, so no connection.

judge ZDIR: reads each case's engine output (in-container.sh's
ZDIR/<case>/z21/) and prints, as Markdown, the conn.log lines (protocol
and history), weird.log's names, and the other logs the engine wrote.
It exits 1 when the leg cannot tell a record from silence (ctl-arp has a
connection, or an untagged or one- or two-tag case has none) or when IP
behind three or four tags is silent, which is S4's stop (C13 0.6 section
3.2: S4 brings it to D1 before merging).

Usage: python z21.py write OUTDIR | judge ZDIR
"""

import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GT = os.path.normpath(os.path.join(HERE, "..", "..", "..", "..", "..", "tests", "integration", "gt_pcap"))

CFG = "z21"
TAG_Q, TAG_AD = 0x8100, 0x88A8


def tagged(frame, n, outer):
    """frame with n tags after its MACs, VIDs 101, 102, ...; the outer tag
    typed outer, the rest 0x8100."""
    tags = b"".join(struct.pack("!HH", outer if i == 0 else TAG_Q, 101 + i) for i in range(n))
    return frame[:12] + tags + frame[12:]


def v4_frames(synth, pcapfile):
    clock = synth.Clock()
    c = synth.Host("02:00:00:00:21:01", "192.0.2.21", 40021)
    s = synth.Host("02:00:00:00:21:02", "192.0.2.22", 20000)
    t = synth.TCPConv(c, s, clock)
    t.handshake()
    t.send(True, b"z21 request")
    t.send(False, b"z21 reply")
    t.close()
    u = synth.UDPConv(synth.Host(c.mac, c.ip, 40022), synth.Host(s.mac, s.ip, 20001), clock)
    u.send(True, b"z21 datagram")
    return t.frames + u.frames


def v6_frames(synth, pcapfile):
    src = bytes.fromhex("20010db8000000000000000000000021")
    dst = bytes.fromhex("20010db8000000000000000000000022")
    data = b"z21 datagram"
    hdr = struct.pack("!HHHH", 40023, 20002, 8 + len(data), 0)
    pseudo = src + dst + struct.pack("!IxxxB", len(hdr) + len(data), synth.UDP)
    ck = synth.checksum(pseudo + hdr + data) or 0xFFFF
    seg = hdr[:6] + struct.pack("!H", ck) + data
    ip6 = struct.pack("!IHBB", 6 << 28, len(seg), synth.UDP, 64) + src + dst + seg
    eth = synth.mac("02:00:00:00:21:02") + synth.mac("02:00:00:00:21:01") + struct.pack("!H", 0x86DD) + ip6
    return [pcapfile.Frame(synth.Clock().tick(), eth)]


def ospf_frames(synth, pcapfile):
    # OSPFv2 Hello (RFC 2328 A.3.1, A.3.2), no authentication, to
    # AllSPFRouters with TTL 1.
    rid = synth.ip4("192.0.2.21")
    body = synth.ip4("255.255.255.0") + struct.pack("!HBBI", 10, 0x02, 1, 40) + bytes(8)
    hdr = struct.pack("!BBH4s4sHHQ", 2, 1, 24 + len(body), rid, bytes(4), 0, 0, 0)
    pkt = hdr + body
    pkt = pkt[:12] + struct.pack("!H", synth.checksum(pkt)) + pkt[14:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0xC0, 20 + len(pkt), 1, 0, 1, 89, 0, rid, synth.ip4("224.0.0.5"))
    ip = ip[:10] + struct.pack("!H", synth.checksum(ip)) + ip[12:] + pkt
    eth = synth.mac("01:00:5e:00:00:05") + synth.mac("02:00:00:00:21:01") + struct.pack("!H", 0x0800) + ip
    return [pcapfile.Frame(synth.Clock().tick(), eth + b"\0" * max(0, 60 - len(eth)))]


def arp_frames(synth, pcapfile):
    arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + synth.mac("02:00:00:00:21:01") + synth.ip4("192.0.2.21") + bytes(6) + synth.ip4("192.0.2.22")
    eth = b"\xff" * 6 + synth.mac("02:00:00:00:21:01") + struct.pack("!H", 0x0806) + arp
    return [pcapfile.Frame(synth.Clock().tick(), eth + b"\0" * max(0, 60 - len(eth)))]


def broken(form):
    """v4_frames with every IPv4 header broken by form."""
    def build(synth, pcapfile):
        out = []
        for f in v4_frames(synth, pcapfile):
            d = bytearray(f.data)
            ip = 14
            if form == "version":
                d[ip] = 0x65
            elif form == "ihl":
                d[ip] = 0x44
            elif form == "trunc":
                d = d[:ip + 10]
            else:
                d[ip + 10] ^= 0xFF
            out.append(pcapfile.Frame(f.ns, bytes(d)))
        return out
    return build


def cases():
    """(name, builder, tags, outer, want): want is "record" (the leg's own
    check), "measure" (the outcome recorded; silence is S4's stop),
    "recorded" (the outcome recorded) or "silent" (the control)."""
    out = [(f"v4-t{n}-q", v4_frames, n, TAG_Q, "record" if n < 3 else "measure") for n in range(5)]
    out += [(f"v4-t{n}-ad", v4_frames, n, TAG_AD, "measure") for n in (3, 4)]
    out += [(f"v6-t{n}-q", v6_frames, n, TAG_Q, "record" if n < 3 else "measure") for n in (0, 3, 4)]
    out += [("v4-ospf", ospf_frames, 0, TAG_Q, "recorded")]
    out += [(f"v4-{n}", broken(form), 0, TAG_Q, "recorded")
            for n, form in (("bad-version", "version"), ("bad-ihl", "ihl"), ("trunc", "trunc"), ("bad-sum", "sum"))]
    out += [("ctl-arp", arp_frames, 0, TAG_Q, "silent")]
    return out


def write(outdir):
    sys.path.insert(0, GT)
    import pcapfile  # noqa: E402
    import synth  # noqa: E402

    os.makedirs(outdir, exist_ok=True)
    for name, build, n, outer, _ in cases():
        frames = [pcapfile.Frame(f.ns, tagged(f.data, n, outer)) for f in build(synth, pcapfile)]
        pcapfile.write(os.path.join(outdir, name + ".pcap"), frames)
    print(f"z21: {len(cases())} captures written")
    return 0


def lines(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip() and not x.startswith("#")]


def judge(zdir):
    rc = 0
    print("## Z-21's engine leg (C13 0.6 section 3.2)")
    print()
    print("| Case | Exit | conn.log (proto, history) | weird.log | Other logs | Outcome |")
    print("| --- | --- | --- | --- | --- | --- |")
    for name, _, _, _, want in cases():
        d = os.path.join(zdir, name, CFG)
        try:
            with open(os.path.join(d, "exit-code"), encoding="utf-8") as f:
                ex = f.read().strip()
        except OSError:
            ex = "not run"
        conn = lines(os.path.join(d, "conn.log"))
        weird = sorted({w.get("name", "?") for w in lines(os.path.join(d, "weird.log"))})
        logs = sorted(x for x in (os.listdir(d) if os.path.isdir(d) else []) if x.endswith(".log") and x not in ("conn.log", "weird.log"))
        got = "record" if conn else "silent"
        bad = ex != "0"
        if want == "record" and not conn:
            bad = True
        if want == "silent" and conn:
            bad = True
        if want == "measure" and not conn:
            got = "silent: S4 stops (C13 0.6 section 3.2)"
            bad = True
        rc |= bad
        cl = "; ".join(f"{c.get('proto')} {c.get('history', '-')}" for c in conn) or "none"
        print(f"| {name} | {ex} | {cl} | {', '.join(weird) or 'none'} | {', '.join(logs) or 'none'} | {got}{' (FAIL)' if bad else ''} |")
    print()
    print("Z-21's engine leg: " + ("FAIL" if rc else "PASS: IP behind three and four tags gives engine records, and the control is silent"))
    return rc


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("write", "judge"):
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        sys.exit(2)
    sys.exit(write(sys.argv[2]) if sys.argv[1] == "write" else judge(sys.argv[2]))
