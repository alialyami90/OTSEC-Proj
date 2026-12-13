"""The pinned tshark's reading of every label row kinds.py writes (D6, brief
P4-4-SB-G1; GT-PCAP plan section 1).

kinds.py and its later parts' modules write their labels from their own
construction. This script is the independent decoder's check of each row:
it reads each capture with the pinned tshark (PDML, with the IPv4, TCP and
UDP checksums checked) and the capture's bytes with pcapfile.py, and fails
on any row tshark reads differently. Content is taken from the frame's
bytes at the range tshark gives a field, so no check rests on how tshark
prints a string. A row belongs to the conversation that holds its first
frame. What each row kind must show:

- every frame: good IPv4, TCP or UDP checksums, and nothing malformed;
- `flow`: tshark's frames for that address and port pair, in order, their
  count and the sum of frame.len (with PRP copies, one copy of each: the
  LAN A copy, by tshark's PRP trailer); `client-server` when the first frame
  is the client's SYN without ACK, and for UDP the first datagram is `src`'s.
  Every conversation tshark reads has a flow row;
- `service`, `insecure`, `encrypted`: tshark decodes the row's protocol in the
  row's frames (`mbtcp` for modbus). A service's version is the banner line
  (the first telnet.data line of an opened flow's first server frame, or
  ftp.response.arg after 220), http.server, snmp.version (v1, v2c) or
  snmp.msgVersion (v3), or ServerHello's supported_version, else its
  handshake version;
- `insecure`: the reason's protocol (snmp-v1 and snmp-v2c by snmp.version; for
  http-plain no TLS in the flow); `attempts` is the password lines tshark's
  fields show (a telnet line after "Password: ?", FTP PASS, an Authorization
  Basic), and `login` is not-placed where a telnet line cannot be placed;
  `user` is USER's argument or the Basic value's user; `redirect_only` holds
  when every response is a 301, 302, 303, 307 or 308 to an https:// Location
  and no request carries a credential;
- `encrypted`: TLS's version and SNI from the handshake, with no `sni` when
  the ClientHello has no server_name extension; SNMPv3's engine ID and user
  from the USM header and the level from msgFlags, the same in every frame,
  with snmp.encryptedPDU present exactly at authPriv, and boots and time
  from the agent's frames (the server end's: RFC 3414 section 3.1.1 step 6
  puts zeros in a request that is not authenticated);
- `identity`: every cited frame is the server end's (C13 0.1 section 4.3: a
  value read in clear from the server end), and tshark places the value in
  each (a telnet.data line holding "FID=<value>" and the like, or the SER
  report's "FID = <value>", the banner, http.server, the sysDescr varbind,
  msgAuthoritativeEngineID), a repeated segment (a retransmission or a PRP
  copy, which tshark does not dissect again) through its first copy;
- `function`: modbus.func_code and mbtcp.unit_id in a frame to the server;
- `secret-slot`: the set of slots in the capture, each (frame, offset,
  length, slot, reason), equals the set tshark's fields give, so no slot is
  unlabelled and none is placed wrong (slots_seen below);
- `case` (the own Telnet runs): each to-device marker is a password slot's
  bytes, and the from-device marker is in the cited frames from the relay
  and in no frame to it.

The idx set's rows (P4-4-RIG-IDX) are read by kinds_idx_tshark.py, and the
hr26 set's (HR-26's cases) by kinds_hr26_tshark.py, which this calls for
those kinds, and their controls run with these.

It writes OUTDIR/kinds-tshark.tsv, one line per row with what tshark read.

Its controls (`--controls`) mutate one committed row at a time as a wrong
label would read, and each must fail the check (CONTROLS below).

Usage: python kinds_tshark.py OUTDIR KIND...   (reads OUTDIR/<kind>/*.pcap
and *.tsv; exits 1 on any disagreement or a different tshark)
       python kinds_tshark.py OUTDIR --controls   (exits 1 if any control
passes)
"""

import base64
import collections
import csv
import functools
import os
import subprocess
import sys
import xml.etree.ElementTree as ET

import kinds
import pcapfile
import prp_check
from gtlabel import TSHARK

PROTO = {"telnet": "telnet", "ftp": "ftp", "http": "http", "tls": "tls", "snmp": "snmp", "modbus": "mbtcp",
         "iec104": "iec60870_104", "mms": "mms", "goose": "goose", "lldp": "lldp"}
PI_ERROR, PI_WARN = 0x00800000, 0x00600000  # tshark's expert severities, as _ws.expert.severity shows them
SNMP_VERSIONS = {0: "v1", 1: "v2c", 3: "v3"}
REDIRECTS = {301, 302, 303, 307, 308}
LINE_ENDS = (b"\r\n", b"\r\x00", b"\n", b"\r", b"")
PROMPT = b"Password: ?"
MAX_REDACTIONS = 16  # C13 0.1 section 14: a frame with more slots fails closed as one slot-not-placed
MAX_FRAME_BYTES = 2048  # C13 0.1 section 3.2: the most of a frame the sensor stores
CREDENTIAL_HEADERS = (b"cookie:", b"set-cookie:", b"authorization:")


class Packet:
    """One PDML packet: its protocol names, its fields by name (each a dict
    of the PDML attributes), and its frame bytes from the pcap."""

    def __init__(self, el, data):
        self.data = data
        self.protos = {p.get("name") for p in el.iter("proto")}
        self.fields = collections.defaultdict(list)
        for p in el.iter("proto"):
            self.fields[p.get("name")].append(p.attrib)
        for f in el.iter("field"):
            self.fields[f.get("name")].append(f.attrib)

    def shows(self, name):
        return [f.get("show", "") for f in self.fields.get(name, [])]

    def ints(self, name):
        return [int(s, 0) for s in self.shows(name) if s]

    def ranges(self, name):
        """(pos, size) of each occurrence of name with a size."""
        return [(int(f["pos"]), int(f["size"])) for f in self.fields.get(name, []) if f.get("size", "0") != "0"]

    def bytes_of(self, name):
        return [self.data[p:p + s] for p, s in self.ranges(name)]

    def flag(self, name):
        return any(s in ("1", "True") for s in self.shows(name))


def read(path, decode, enable=()):
    opts = ["-o", "ip.check_checksum:TRUE", "-o", "tcp.check_checksum:TRUE", "-o", "udp.check_checksum:TRUE"]
    for e in enable:
        opts += ["--enable-protocol", e]
    for d in decode:
        opts += ["-d", d]
    xml = subprocess.run(["tshark", *opts, "-r", path, "-T", "pdml"], check=True, capture_output=True).stdout
    frames = pcapfile.read(path)
    pkts = [Packet(el, frames[i].data) for i, el in enumerate(ET.fromstring(xml).iter("packet"))]
    if len(pkts) != len(frames):
        raise SystemExit(f"{path}: tshark read {len(pkts)} packets, the file has {len(frames)}")
    return pkts


def ends(p):
    l4 = "tcp" if "tcp" in p.protos else "udp" if "udp" in p.protos else ""
    if not l4:
        return None
    return (l4, p.shows("ip.src")[0], p.ints(l4 + ".srcport")[0], p.shows("ip.dst")[0], p.ints(l4 + ".dstport")[0])


def conv_key(e):
    return (e[0],) + tuple(sorted([(e[1], e[2]), (e[3], e[4])]))


def payload_range(p):
    """(offset, length) of the frame's TCP or UDP payload, from where tshark
    puts the IPv4 header and the header lengths it reads."""
    if "ip" not in p.fields:
        return 0, 0
    at = int(p.fields["ip"][0]["pos"]) + p.ints("ip.hdr_len")[0]
    if "tcp" in p.protos:
        return at + p.ints("tcp.hdr_len")[0], p.ints("tcp.len")[0]
    if "udp" in p.protos:
        return at + 8, p.ints("udp.length")[0] - 8
    return 0, 0


@functools.lru_cache(maxsize=None)
def prp_lan_field():
    return prp_check.prp_fields()[0]


def prp_trailer(p):
    """(LAN, sequence number) of a frame's PRP RCT, as tshark's PRP dissector reads it."""
    pick = prp_lan_field()
    lan, seq = p.ints(pick["lan"]), p.ints(pick["seq"])
    return (lan[0] if lan else None, seq[0] if seq else None)


class Conv:
    """One conversation tshark reads, and its flow row's ends: its frames in
    order, its client, server and protocol, whether the capture holds its
    SYN, and each frame whose TCP segment repeats an earlier one's (the same
    sender, sequence number and payload: a retransmission or a PRP copy),
    mapped to that earlier frame."""

    def __init__(self, frames, row, pkts):
        self.frames = frames
        self.client = (row["src"], int(row["sport"]))
        self.server = (row["dst"], int(row["dport"]))
        self.proto = PROTO.get(row["protocol"], row["protocol"])
        first = pkts[frames[0] - 1] if frames else None
        self.opened = bool(first and first.flag("tcp.flags.syn") and not first.flag("tcp.flags.ack"))
        self.dup, seen = {}, {}
        for n in frames:
            p = pkts[n - 1]
            off, ln = payload_range(p)
            if "tcp" not in p.protos or not ln:
                continue
            key = (ends(p)[1:3], p.ints("tcp.seq_raw")[0], p.data[off:off + ln])
            if key in seen:
                self.dup[n] = seen[key]
            else:
                seen[key] = n

    def from_client(self, p):
        return ends(p)[1:3] == self.client


def label_rows(path):
    csv.field_size_limit(1 << 24)  # a long series' flow row lists thousands of frames and their hashes
    with open(path, encoding="utf-8") as f:
        lines = [ln for ln in f.read().split("\n") if ln and not ln.startswith("#")]
    return list(csv.DictReader(lines, delimiter="\t", quoting=csv.QUOTE_NONE))


def note(r):
    return dict(kv.split("=", 1) for kv in r["note"].split(";") if "=" in kv)


def nums(r):
    return [int(n) for n in r["frames"].split(",") if n]


def strip_end(b):
    for e in LINE_ENDS:
        if e and b.endswith(e):
            return b[:-len(e)]
    return b


def snmp_version(p):
    """The message version: snmp.version in v1 and v2c, snmp.msgVersion in v3."""
    v = p.ints("snmp.version") or p.ints("snmp.msgVersion")
    return v[0] if v else None


def first_line(p):
    """The first telnet.data line in a frame that is not empty."""
    for line in p.bytes_of("telnet.data"):
        if strip_end(line):
            return strip_end(line).decode()
    return ""


def line_end(data, start, stop):
    found = [i for i in (data.find(b"\r\n", start, stop), data.find(b"\r\x00", start, stop),
                         data.find(b"\n", start, stop)) if i >= 0]
    return min(found) if found else stop


def outside(data, start, end, text):
    """The first octet of [start, end) that is in no telnet.data range and is
    not one of an escaped 0xFF's two octets, or None."""
    i = start
    while i < end:
        if any(pos <= i < pos + size for pos, size in text):
            i += 1
        elif i + 2 <= end and data[i:i + 2] == b"\xff\xff":
            i += 2
        else:
            return i
    return None


def telnet_slots(pkts, c):
    """A Telnet flow's password slots, as (frame, offset, length, slot,
    reason), the password lines placed, and any problem, from tshark's
    telnet.data ranges. A password line is the client's text after the
    server's last data ended with "Password: ?", up to its line end, across
    frames; its octets that are no telnet.data are escaped 0xFFs (option
    bytes before it are not in it). Server text while the line is open is
    the relay's echo of it, a slot of its own. A client frame fails closed
    (slot-not-placed over its payload) when it is a line sent after ACC
    before any server reply (a password before its prompt), or when the
    capture holds no SYN and no server data has been seen (a login joined
    midstream). Repeated segments (Conv.dup) are skipped here."""
    out, bad, lines = [], [], 0
    waiting = line_open = after_acc = server_seen = False
    for n in c.frames:
        p = pkts[n - 1]
        off, ln = payload_range(p)
        if not ln or n in c.dup:
            continue
        text = p.ranges("telnet.data")
        if c.from_client(p):
            if waiting:
                start = text[0][0] if text else off
                end = line_end(p.data, start, off + ln)
                gap = outside(p.data, start, end, text)
                if gap is not None:
                    bad.append(f"frame {n}: octet {gap} of the password line is neither telnet.data nor an escaped 0xFF")
                if end > start:
                    out.append((n, start, end - start, "telnet-password", "credential"))
                if end < off + ln:
                    lines += 1
                    waiting = line_open = False
                else:
                    line_open = True
            elif after_acc or not (c.opened or server_seen):
                out.append((n, off, ln, "telnet-password", "slot-not-placed"))
                after_acc = False
            else:
                after_acc = strip_end(b"".join(p.bytes_of("telnet.data"))).upper() == b"ACC"
        elif line_open:
            for pos, size in text:
                v = strip_end(p.data[pos:pos + size])
                if v:
                    out.append((n, pos, len(v), "telnet-password", "credential"))
        else:
            server_seen, after_acc = True, False
            if text:
                waiting = strip_end(p.data[text[-1][0]:sum(text[-1])]).endswith(PROMPT)
    return out, lines, bad


def bursts(pkts, c):
    """The flow's payload frames as runs from one side, in order, each
    (from_client, frames); bare ACKs and repeated segments are skipped."""
    out = []
    for n in c.frames:
        p = pkts[n - 1]
        if not payload_range(p)[1] or n in c.dup:
            continue
        side = c.from_client(p)
        if not out or out[-1][0] != side:
            out.append((side, []))
        out[-1][1].append(n)
    return out


def joined(pkts, burst):
    data, cuts = b"", []
    for n in burst:
        off, ln = payload_range(pkts[n - 1])
        data += pkts[n - 1].data[off:off + ln]
        cuts.append(len(data))
    return data, cuts[:-1]


def unplaceable(pkts, burst):
    """Why an HTTP message's slots cannot be placed, or '': a segment lost
    before one of its frames (tcp.analysis.lost_segment); a credential header
    line split across the segments tshark reassembles it from (tcp.segment);
    or a form body sent chunked (Transfer-Encoding in http.request.line)."""
    if any(pkts[n - 1].fields.get("tcp.analysis.lost_segment") for n in burst):
        return "lost segment"
    data, cuts = joined(pkts, burst)
    if any(len(set(pkts[n - 1].ints("tcp.segment"))) > 1 for n in burst):
        pos = 0
        for line in data.split(b"\r\n"):
            start, pos = pos, pos + len(line) + 2
            if line.lower().startswith(CREDENTIAL_HEADERS) and any(start < cut < pos for cut in cuts):
                return "header line split"
    for n in burst:
        lines = [b.lower() for b in pkts[n - 1].bytes_of("http.request.line")]
        if any(ln.startswith(b"transfer-encoding:") and b"chunked" in ln for ln in lines) and \
                any(ln.startswith(b"content-type:") and (b"x-www-form-urlencoded" in ln or b"multipart/form-data" in ln)
                    for ln in lines):
            return "chunked form body"
    return ""


def burst_slot(data, from_client):
    d = data.lower()
    if not from_client:
        return "http-set-cookie"
    if b"x-www-form-urlencoded" in d or b"multipart/form-data" in d:
        return "http-form-body"
    return "http-cookie" if b"\r\ncookie:" in d else "http-basic"


def field_slots(p, n):
    """The credential slots tshark's fields show in one frame: FTP PASS's
    argument, an SNMPv1 or v2c community, the Basic value, each cookie_pair's
    value, each Set-Cookie value, and a form POST's file_data."""
    out = []
    if "PASS" in p.shows("ftp.request.command"):
        out += [(n, pos, size, "ftp-pass") for pos, size in p.ranges("ftp.request.arg")]
    if snmp_version(p) in (0, 1):
        out += [(n, pos, size, "snmp-community") for pos, size in p.ranges("snmp.community")]
    for pos, size in p.ranges("http.authorization"):
        line = p.data[pos:pos + size]
        at = line.find(b"Basic ")
        if at >= 0:
            value = strip_end(line[at + 6:])
            out.append((n, pos + at + 6, len(value), "http-basic"))
    for pos, size in p.ranges("http.cookie_pair"):
        pair = p.data[pos:pos + size]
        eq = pair.index(b"=")
        out.append((n, pos + eq + 1, len(pair) - eq - 1, "http-cookie"))
    for pos, size in p.ranges("http.set_cookie"):
        line = p.data[pos:pos + size]
        colon = line.find(b": ")
        start = colon + 2 if line[:colon].lower() == b"set-cookie" else 0
        eq = line.index(b"=", start)
        end = min(i for i in (line.find(b";", eq), len(strip_end(line))) if i >= 0)
        out.append((n, pos + eq + 1, end - eq - 1, "http-set-cookie"))
    ctype = b"".join(p.bytes_of("http.content_type")).lower()
    if b"x-www-form-urlencoded" in ctype or b"multipart/form-data" in ctype:
        out += [(n, pos, size, "http-form-body") for pos, size in p.ranges("http.file_data")]
    return [s + ("credential",) for s in out]


def slots_seen(pkts, c):
    """Every slot tshark's fields show in a conversation, as (frame, offset,
    length, slot, reason): what the labels must hold, no more and no less,
    and any problem found placing them. An HTTP message whose slots cannot be
    placed (unplaceable) fails closed over its side's payload in each of its
    frames; a frame with more than MAX_REDACTIONS slots fails closed over its
    side's payload. A repeated segment carries its first copy's slots."""
    out, bad, skip = [], [], set()
    if any("telnet" in pkts[n - 1].protos for n in c.frames):
        out, _, bad = telnet_slots(pkts, c)
    if any("http" in pkts[n - 1].protos for n in c.frames):
        for side, burst in bursts(pkts, c):
            if unplaceable(pkts, burst):
                name = burst_slot(joined(pkts, burst)[0], side)
                out += [(n, *payload_range(pkts[n - 1]), name, "slot-not-placed") for n in burst]
                skip.update(burst)
    for n in c.frames:
        if n in c.dup or n in skip:
            continue
        p = pkts[n - 1]
        found = field_slots(p, n)
        if len(found) > MAX_REDACTIONS:
            found = [(n, *payload_range(p), found[0][3], "slot-not-placed")]
        out += found
    for m, n in c.dup.items():
        shift = payload_range(pkts[m - 1])[0] - payload_range(pkts[n - 1])[0]
        out += [(m, o + shift, ln, s, why) for k, o, ln, s, why in list(out) if k == n]
    return sorted(out), bad


def findings(p):
    """What tshark reports wrong with a frame: a Bad IPv4, TCP or UDP
    checksum, _ws.malformed, an expert item at error or warning severity, and
    a PRP trailer whose LSDU size it reads as wrong."""
    out = set()
    for name in ("ip.checksum.status", "tcp.checksum.status", "udp.checksum.status"):
        if any(s in ("0", "Bad") for s in p.shows(name)):
            out.add("checksum")
    if "_ws.malformed" in p.protos:
        out.add("malformed")
    for s in p.shows("_ws.expert.severity"):
        v = int(s, 0) if s[:1].isdigit() else {"Error": PI_ERROR, "Warning": PI_WARN}.get(s, 0)
        out |= {"error"} if v == PI_ERROR else {"warning"} if v == PI_WARN else set()
    if any(n.startswith("prp.trailer.") and "WRONG" in f.get("showname", "") for n, fs in p.fields.items()
           for f in fs):
        out.add("prp-lsdu-wrong")
    return out


def check_ap30(cap, d, log):
    """AP-30's case rows: a twin, a part or an oversized frame reports no
    finding; a defect reports the finding its label names (or, for
    field:<name>, carries that field); every row's wire_len is tshark's
    frame.len; an oversized frame's stored_len and mtu follow from it."""
    pkts = read(os.path.join(d, "ap30", cap.name + ".pcap"), cap.decode, cap.enable)
    bad = []
    for r in label_rows(os.path.join(d, "ap30", cap.name + ".tsv")):
        nt, n = note(r), nums(r)[0]
        p = pkts[n - 1]
        found, want = findings(p), nt["tshark"]
        wire = int(p.shows("frame.len")[0])
        if r["kind"] != "case":
            ok = False
        elif nt["frame"] in ("twin", "part", "oversize"):
            ok = want == "none" and not found
        elif want.startswith("field:"):
            ok = want[6:] in p.fields
        else:
            ok = want in found or (want == "none" and not found)
        if not ok:
            bad.append(f"{cap.name}: frame {n}: labelled {nt['frame']} {want}, tshark reports {sorted(found) or 'nothing'}")
        if str(wire) != nt["wire_len"] or len(p.data) != wire:
            bad.append(f"{cap.name}: frame {n}: wire_len {nt['wire_len']}, tshark's frame.len {wire}")
        if nt["frame"] == "oversize" and (nt["stored_len"] != str(min(wire, MAX_FRAME_BYTES)) or nt["mtu"] != str(wire - 14)):
            bad.append(f"{cap.name}: frame {n}: stored_len {nt['stored_len']} and mtu {nt['mtu']} for {wire} octets")
        log.append([cap.name, r["kind"], r["frames"], f"{sorted(found) or 'none'}; frame.len {wire}; "
                    f"frame.protocols {''.join(p.shows('frame.protocols')[:1])}; " +
                    "; ".join(sorted({f.get('showname', '') for f in p.fields.get('_ws.expert.message', [])}))[:300]])
    return bad


def check_l2(r, nt, pkts, ip_frames, fail):
    """A layer-2 seen-not-decoded row: every frame of its source MAC and
    EtherType that tshark decodes as its protocol, and no other."""
    want = [i for i, p in enumerate(pkts, 1) if i not in ip_frames and p.shows("eth.src")[:1] == [r["src"]]
            and p.ints("eth.type")[:1] == [int(nt["ethertype"], 16)]]
    if want != nums(r):
        fail(r, f"tshark reads the frames {want} from {r['src']} with EtherType {nt['ethertype']}")
    for n in nums(r):
        p = pkts[n - 1]
        if PROTO[r["protocol"]] not in p.protos or p.shows("eth.dst")[:1] != [r["dst"]]:
            fail(r, f"frame {n}: tshark decodes {sorted(p.protos)} to {p.shows('eth.dst')}")
    if nt.get("basis") != "ethertype":
        fail(r, f"basis {nt.get('basis')!r} for a layer-2 key")
    return f"frames {len(want)}"


def check_capture(kind, cap, d, log):
    if kind == "ap30":
        return check_ap30(cap, d, log)
    if kind == "idx":
        import kinds_idx_tshark  # the idx set's own check (P4-4-RIG-IDX); it imports this module
        return kinds_idx_tshark.check(cap, d, log)
    if kind == "hr26":
        import kinds_hr26_tshark  # the hr26 set's own check (HR-26's cases); it imports this module
        return kinds_hr26_tshark.check(cap, d, log)
    path = os.path.join(d, kind, cap.name + ".pcap")
    pkts = read(path, cap.decode, cap.enable)
    rows = label_rows(os.path.join(d, kind, cap.name + ".tsv"))
    bad = []

    def fail(r, msg):
        bad.append(f"{cap.name}: {r['kind']} {r['frames'][:40]}: {msg}")

    for i, p in enumerate(pkts, 1):
        for name in ("ip.checksum.status", "tcp.checksum.status", "udp.checksum.status"):
            for s in p.shows(name):
                if s not in ("1", "Good"):
                    bad.append(f"{cap.name}: frame {i}: {name} {s!r}")
        if "_ws.malformed" in p.protos:
            bad.append(f"{cap.name}: frame {i}: tshark reads it as malformed")
    if cap.prp:
        bad += [f"{cap.name}: {b}" for b in prp_pairs(pkts)]
    frames_of, conv_of = collections.OrderedDict(), {}
    for i, p in enumerate(pkts, 1):
        e = ends(p)
        if e:
            frames_of.setdefault(conv_key(e), []).append(i)
            conv_of[i] = conv_key(e)
    flow_rows = {conv_key((r["l4"], r["src"], int(r["sport"]), r["dst"], int(r["dport"]))): r
                 for r in rows if r["kind"] == "flow"}
    for k in frames_of:
        if k not in flow_rows:
            bad.append(f"{cap.name}: tshark reads a conversation {k} that no flow row holds")
    convs = {k: Conv(frames_of.get(k, []), r, pkts) for k, r in flow_rows.items()}

    for r in rows:
        nt, ns, got = note(r), nums(r), ""
        if r["kind"] == "seen-not-decoded" and not r["l4"]:
            log.append([cap.name, r["kind"], r["frames"][:60], check_l2(r, nt, pkts, conv_of, fail)])
            continue
        c = convs.get(conv_of.get(ns[0])) if ns else None
        if c is None:
            fail(r, "its first frame is in no conversation a flow row holds")
            log.append([cap.name, r["kind"], r["frames"][:60], "no conversation"])
            continue

        def has_proto():
            if not any(c.proto in pkts[n - 1].protos for n in ns):
                fail(r, f"tshark decodes no {c.proto} in the row's frames")

        if r["kind"] == "flow":
            fr = c.frames
            kept = [n for n in fr if not cap.prp or prp_trailer(pkts[n - 1])[0] == 0xA]
            size = sum(int(pkts[n - 1].shows("frame.len")[0]) for n in kept)
            got = f"frames {len(fr)}, kept {len(kept)}, bytes {size}"
            if fr != ns or str(len(kept)) != r["packets"] or str(size) != r["bytes"]:
                fail(r, f"tshark reads {got} with frames {fr}")
            first = pkts[fr[0] - 1] if fr else None
            if first and ends(first)[1:3] != (r["src"], int(r["sport"])):
                fail(r, f"the first frame is {ends(first)[1:3]}'s, not src's")
            if (r["direction"] == "client-server") != c.opened or (r["l4"] == "udp") != (r["direction"] == "none"):
                fail(r, f"direction {r['direction']}, but the first frame's SYN-without-ACK is {c.opened}")
            has_proto()
        elif r["kind"] == "service":
            has_proto()
            if (r["dst"], int(r["dport"])) != c.server:
                fail(r, f"the server is {c.server}")
            got = service_version(r, pkts, c)
            if got != r["version"]:
                fail(r, f"tshark reads version {got!r}")
        elif r["kind"] == "identity":
            got = identity(r, nt, pkts, c)
            if got != nt["value"]:
                fail(r, f"tshark reads {nt['attribute']} {got!r}")
        elif r["kind"] == "insecure":
            has_proto()
            got = insecure(nt, pkts, c)
            want = {k: nt[k] for k in ("reason", "login", "attempts", "user", "redirect_only") if k in nt}
            if got != want:
                fail(r, f"tshark reads {got}")
        elif r["kind"] == "encrypted":
            has_proto()
            got = encrypted(nt, pkts, c.frames, c.server)
            if got != nt:
                fail(r, f"tshark reads {got}")
        elif r["kind"] == "function":
            p = pkts[ns[0] - 1]
            got = f"code {p.ints('modbus.func_code')}, unit {p.ints('mbtcp.unit_id')}"
            if p.ints("modbus.func_code")[:1] != [int(r["code"])] or p.ints("mbtcp.unit_id")[:1] != [int(nt["unit"])] \
                    or (ends(p)[3], ends(p)[4]) != c.server:
                fail(r, f"tshark reads {got}")
        elif r["kind"] == "seen-not-decoded":
            want = [n for n in c.frames if c.proto in pkts[n - 1].protos]
            got = f"{c.proto} in frames {want}"
            if ns != want or (r["src"], int(r["sport"])) != c.client or (r["dst"], int(r["dport"])) != c.server \
                    or nt.get("basis") != "none":
                fail(r, f"tshark decodes {c.proto} in {want} from {c.client} to {c.server}; basis {nt.get('basis')!r}")
        elif r["kind"] == "secret-slot":
            got = f"{nt['slot']} {nt['reason']} at {nt['offset']}+{nt['length']}"
        elif r["kind"] == "case" and "markers_to_device" in nt:
            got = case(r, nt, pkts, c, rows, fail)
        elif r["kind"] == "case":
            got = r6_case(r, nt, pkts, c, fail)
        else:
            fail(r, "a row kind this checker does not know")
        log.append([cap.name, r["kind"], r["frames"][:60], got])
    l2 = {n for r in rows if r["kind"] == "seen-not-decoded" and not r["l4"] for n in nums(r)}
    stray = [i for i in range(1, len(pkts) + 1) if i not in conv_of and i not in l2]
    if stray:
        bad.append(f"{cap.name}: frames {stray} are in no conversation and in no layer-2 row")
    labelled = sorted((n, int(note(r)["offset"]), int(note(r)["length"]), note(r)["slot"], note(r)["reason"])
                      for r in rows if r["kind"] == "secret-slot" for n in nums(r))
    seen = []
    for c in convs.values():
        found, problems = slots_seen(pkts, c)
        seen += found
        bad += [f"{cap.name}: {b}" for b in problems]
    if labelled != sorted(seen):
        bad.append(f"{cap.name}: tshark places the slots {sorted(seen)}, the label {labelled}")
    return bad


def prp_pairs(pkts):
    """Every frame is one of a pair: a LAN A copy, then a LAN B copy with the
    same RCT sequence number and the same octets before the RCT."""
    bad = []
    if len(pkts) % 2:
        return [f"{len(pkts)} frames: not pairs"]
    for i in range(0, len(pkts), 2):
        a, b = pkts[i], pkts[i + 1]
        (la, sa), (lb, sb) = prp_trailer(a), prp_trailer(b)
        if (la, lb) != (0xA, 0xB) or sa is None or sa != sb or a.data[:-6] != b.data[:-6]:
            bad.append(f"frames {i + 1} and {i + 2}: tshark's PRP trailers read ({la}, {sa}) and ({lb}, {sb})")
    return bad


def service_version(r, pkts, c):
    for n in nums(r):
        p = pkts[n - 1]
        if c.proto == "telnet":
            first = next((m for m in c.frames if payload_range(pkts[m - 1])[1] and not c.from_client(pkts[m - 1])), 0)
            return first_line(p) if c.opened and n == first else ""
        if c.proto == "ftp":
            return b"".join(p.bytes_of("ftp.response.arg")).decode() if 220 in p.ints("ftp.response.code") else ""
        if c.proto == "http":
            return b"".join(p.bytes_of("http.server")).decode().split(": ", 1)[-1].strip()
        if c.proto == "snmp":
            return SNMP_VERSIONS.get(snmp_version(p), "?")
        if c.proto == "tls":
            v = p.ints("tls.handshake.extensions.supported_version") or p.ints("tls.handshake.version")
            return "0x%04x" % v[0] if v else ""
    return ""


def identity(r, nt, pkts, c):
    """The value tshark places in each cited frame, when every one is the
    server end's and all agree; else what was read instead. A repeated
    segment (Conv.dup: a retransmission or a PRP copy, which tshark does not
    dissect again) carries its first copy's value."""
    got = set()
    for n in nums(r):
        if ends(pkts[n - 1])[1:3] != c.server:
            return f"frame {n}, which is not the server end's"
        got.add(identity_in(pkts[c.dup.get(n, n) - 1], nt["attribute"]))
    return got.pop() if len(got) == 1 else f"values {sorted(got)}"


def identity_in(p, a):
    if a in ("fid", "devid", "partno"):
        key = b'"' + a.upper().encode() + b"="
        for line in p.bytes_of("telnet.data"):
            if line.startswith(key):
                return line[len(key):line.index(b'"', len(key))].decode()
            if a == "fid" and line.startswith(b"FID = "):  # the SER report's header (Figure 10.16)
                return line[6:].split()[0].decode()
        return ""
    if a == "banner":
        if "ftp" in p.protos:
            return b"".join(p.bytes_of("ftp.response.arg")).decode()
        return first_line(p)
    if a == "http-server":
        return b"".join(p.bytes_of("http.server")).decode().split(": ", 1)[-1].strip()
    if a == "snmp-sysdescr":
        if "1.3.6.1.2.1.1.1.0" not in p.shows("snmp.name"):
            return ""
        return b"".join(p.bytes_of("snmp.value.octets")).decode()
    if a == "engine-id":
        return b"".join(p.bytes_of("snmp.msgAuthoritativeEngineID")).hex()
    return ""


def insecure(nt, pkts, c):
    ps = [pkts[n - 1] for n in c.frames]
    reason = nt["reason"]
    if reason.startswith("snmp-"):
        versions = {SNMP_VERSIONS.get(snmp_version(p)) for p in ps if "snmp" in p.protos}
        got = {"reason": "snmp-" + versions.pop() if len(versions) == 1 else f"snmp versions {versions}"}
    elif reason == "http-plain":
        got = {"reason": "http-plain" if any("http" in p.protos for p in ps) and not any("tls" in p.protos for p in ps)
               else "not plain http"}
    else:
        want = {"telnet": "telnet", "ftp": "ftp", "modbus-tcp": "mbtcp"}[reason]
        got = {"reason": reason if any(want in p.protos for p in ps) else f"no {want}"}
    if reason == "telnet":
        slots, lines, _ = telnet_slots(pkts, c)
        if any(why == "slot-not-placed" for *_, why in slots):
            got["login"] = "not-placed"
        elif lines:
            got["attempts"] = str(lines)
    elif reason == "ftp":
        passes = sum(p.shows("ftp.request.command").count("PASS") for p in ps)
        if passes:
            got["attempts"] = str(passes)
            for p in ps:
                if "USER" in p.shows("ftp.request.command"):
                    got["user"] = b"".join(p.bytes_of("ftp.request.arg")).decode()
    elif reason == "http-plain":
        basics = [strip_end(b[b.find(b"Basic ") + 6:]) for p in ps for b in p.bytes_of("http.authorization")
                  if b"Basic " in b]
        if basics:
            got["attempts"] = str(len(basics))
            got["user"] = base64.b64decode(basics[0]).split(b":", 1)[0].decode()
        codes = [c_ for p in ps for c_ in p.ints("http.response.code")]
        locations = [b"".join(p.bytes_of("http.location")) for p in ps if p.ints("http.response.code")]
        credential = any(p.fields.get(f) for p in ps for f in ("http.authorization", "http.cookie", "http.file_data"))
        if codes and all(c_ in REDIRECTS for c_ in codes) and all(b"https://" in loc for loc in locations) \
                and not credential:
            got["redirect_only"] = "true"
    if "attempts" in got:
        got["login"] = "placed"
    return {k: got[k] for k in ("reason", "login", "attempts", "user", "redirect_only") if k in got}


def encrypted(nt, pkts, flow_frames, server):
    ps = [pkts[n - 1] for n in flow_frames]
    if nt["scheme"] == "tls":
        got = {"scheme": "tls"}
        for p in ps:
            if 2 in p.ints("tls.handshake.type"):
                v = p.ints("tls.handshake.extensions.supported_version") or p.ints("tls.handshake.version")
                got["version"] = "0x%04x" % v[0]
            if 1 in p.ints("tls.handshake.type") and 0 in p.ints("tls.handshake.extension.type"):
                got["sni"] = b"".join(p.bytes_of("tls.handshake.extensions_server_name")).decode()
        return got
    got = {"scheme": "snmpv3"}
    seen, clock = set(), set()
    for p in ps:
        flags = b"".join(p.bytes_of("snmp.msgFlags"))
        level = {0: "noAuthNoPriv", 1: "authNoPriv", 3: "authPriv"}.get(flags[0] & 3, "?") if flags else "?"
        if ("snmp.encryptedPDU" in p.fields) != (level == "authPriv"):
            level = "encryptedPDU against msgFlags"
        seen.add((b"".join(p.bytes_of("snmp.msgAuthoritativeEngineID")).hex(),
                  b"".join(p.bytes_of("snmp.msgUserName")).decode(), level))
        if ends(p)[1:3] == server:
            clock.add((str(p.ints("snmp.msgAuthoritativeEngineBoots")[0]),
                       str(p.ints("snmp.msgAuthoritativeEngineTime")[0])))
    if len(seen) != 1 or len(clock) != 1:
        return {"scheme": "snmpv3", "headers": str(sorted(seen)), "agent's boots and time": str(sorted(clock))}
    got.update(zip(("engine_id", "user", "level"), seen.pop()))
    got.update(zip(("boots", "time"), clock.pop()))
    return got


def case(r, nt, pkts, c, rows, fail):
    """The own Telnet runs' markers (SL-T25 (b))."""
    passwords = {bytes(pkts[int(s["frames"]) - 1].data[int(note(s)["offset"]):int(note(s)["offset"]) + int(note(s)["length"])])
                 for s in rows if s["kind"] == "secret-slot"}
    for m in nt["markers_to_device"].split(","):
        if m.encode() not in passwords:
            fail(r, f"to-device marker {m} is not a password slot's bytes")
    marker = nt["marker_from_device"].encode()
    for n in c.frames:
        p = pkts[n - 1]
        sent_by_client = c.from_client(p)
        in_data = any(marker in b for b in p.bytes_of("telnet.data"))
        if sent_by_client and marker in p.data:
            fail(r, f"the from-device marker is in frame {n}, to the relay")
        if n in nums(r) and not sent_by_client and not in_data:
            fail(r, f"tshark's telnet.data in cited frame {n} holds no from-device marker")
    return f"password_lines {telnet_slots(pkts, c)[1]}"


def epoch_ns(p):
    sec, _, frac = p.shows("frame.time_epoch")[0].partition(".")
    return int(sec) * 1_000_000_000 + int((frac + "000000000")[:9])


def r6_case(r, nt, pkts, c, fail):
    """An R6 case row (an own session's window, or an R6.3 sample): its
    frames are its flow's; where the note says so, the flow's frames lie in
    the window as `in_window` states (all, start or none), its first frame
    carries `src_mac` and `vlan` (empty: untagged), a cited frame to the
    server sends Modbus function `code`, and no frame of the capture goes to
    `absent`'s address and port."""
    ns = nums(r)
    if any(n not in c.frames for n in ns):
        fail(r, f"a cited frame is not in its flow's frames {c.frames[:6]}...")
    first, got = pkts[c.frames[0] - 1], []
    if "window" in nt:
        lo, hi = (int(x) for x in nt["window"].split("-"))
        times = [epoch_ns(pkts[n - 1]) for n in c.frames]
        where = "all" if all(lo <= t <= hi for t in times) else "start" if lo <= times[0] <= hi else "none"
        got.append(f"in_window {where}")
        if where != nt["in_window"]:
            fail(r, f"the flow's frames are {where} in the window, the label says {nt['in_window']}")
    if "src_mac" in nt and first.shows("eth.src")[:1] != [nt["src_mac"]]:
        fail(r, f"the flow's first frame is from {first.shows('eth.src')}")
    if "vlan" in nt and [str(v) for v in first.ints("vlan.id")[:1]] != ([nt["vlan"]] if nt["vlan"] else []):
        fail(r, f"the flow's first frame is on VLAN {first.ints('vlan.id')}")
    if "code" in nt:
        codes = [p.ints("modbus.func_code")[:1] for p in (pkts[n - 1] for n in ns) if c.from_client(p)]
        got.append(f"codes {codes}")
        if [int(nt["code"])] not in codes:
            fail(r, f"tshark reads the function codes {codes} in the cited frames to the server")
    if "absent" in nt:
        src, _, rest = nt["absent"].partition(">")
        dst, _, port = rest.partition(":")
        port, l4 = port.split("/")
        hits = [i for i, p in enumerate(pkts, 1) if ends(p) and ends(p)[0] == l4 and ends(p)[1] == src
                and ends(p)[3] == dst and ends(p)[4] == int(port)]
        if hits:
            fail(r, f"frames {hits} go to {nt['absent']}")
    return "; ".join(got) or "frames in the flow"


# The controls: each mutates one committed row as a wrong label would read,
# and the check must fail on it. (kind, capture, the row's start, old, new);
# new None drops the row.
CONTROLS = [
    ("ftp", "ftp-login", "secret-slot", None, None),
    ("http", "http-login-basic", "secret-slot", ";offset=", ";offset=1"),
    ("http", "http-login-form", "secret-slot", "slot=http-cookie;reason=credential;offset=1",
     "slot=http-cookie;reason=credential;offset=2"),
    ("http", "http-redirect-only", "insecure", ";redirect_only=true", ""),
    ("tls", "tls-1.3", "service", "0x0304", "0x0303"),
    ("tls", "tls-1.2", "encrypted", "sni=gw1.example.test", "sni=gw2.example.test"),
    ("snmp", "snmp-v3-authpriv", "encrypted", "level=authPriv", "level=noAuthNoPriv"),
    ("snmp", "snmp-v2c-get", "insecure", "reason=snmp-v2c", "reason=snmp-v1"),
    ("snmp", "snmp-v2c-get", "identity", "GT-PCAP test SNMP agent S1", "GT-PCAP test SNMP agent S2"),
    ("telnet", "telnet-own-run-3lines", "insecure", "attempts=3", "attempts=2"),
    ("telnet", "telnet-own-run", "identity", "value=SEL-751-R301", "value=SEL-751-R302"),
    ("modbus", "modbus-tcp", "function", "\t6\t", "\t5\t"),
    ("modbus", "modbus-tcp", "flow", "\tclient-server\t", "\tmidstream\t"),
    # The secret set (part 2): each wrong reading of plan section 2D a
    # redaction could make.
    ("secret", "secret-telnet-byte-per-frame", "secret-slot", None, None),
    ("secret", "secret-telnet-iac", "secret-slot", "length=13", "length=11"),
    ("secret", "secret-telnet-iac", "secret-slot", "offset=63;length=13", "offset=54;length=22"),
    ("secret", "secret-telnet-retransmit", "secret-slot", "\t10,11\t", "\t10\t"),
    ("secret", "secret-telnet-prp", "flow", "\t20\t1420\t", "\t40\t1420\t"),
    ("secret", "secret-telnet-echo", "secret-slot", "\t192.0.2.40\t192.0.2.60\t", None),
    ("secret", "secret-telnet-midstream", "insecure", "login=not-placed", "login=placed;attempts=1"),
    ("secret", "secret-telnet-before-prompt", "secret-slot", "reason=slot-not-placed", "reason=credential"),
    ("secret", "secret-http-chunked", "secret-slot", "slot=http-form-body", "slot=http-cookie"),
    ("secret", "secret-http-lost-segment", "secret-slot", None, None),
    ("secret", "secret-http-cookie-split", "secret-slot", "reason=slot-not-placed", "reason=credential"),
    ("secret", "secret-http-cookies-16", "secret-slot", None, None),
    ("secret", "secret-http-cookies-17", "secret-slot", "reason=slot-not-placed", "reason=credential"),
    ("secret", "secret-http-set-cookies-17", "secret-slot", None, None),
    ("secret", "secret-http-set-cookie-lost", "secret-slot", "slot=http-set-cookie", "slot=http-cookie"),
    # The seen-not-decoded labels (part 3): a key's frames, its EtherType,
    # its MAC and its basis, and a layer-2 key left unlabelled.
    ("undecoded", "undecoded-mms", "seen-not-decoded", "\t8,10,12,14\t", "\t10,12,14\t"),
    ("undecoded", "undecoded-iec104", "seen-not-decoded", "basis=none", "basis=port"),
    ("undecoded", "undecoded-goose", "seen-not-decoded", "ethertype=0x88b8", "ethertype=0x88ba"),
    ("undecoded", "undecoded-otsdn-discovery", "seen-not-decoded", "\t02:00:00:00:00:46\t", "\t02:00:00:00:00:47\t"),
    ("undecoded", "undecoded-otsdn-discovery", "seen-not-decoded", None, None),
    # AP-30 (part 3): a twin given a finding, a defect given none or another
    # finding, and an oversized frame's lengths.
    ("ap30", "ap30-ipv4-bad-checksum", "case", "frame=twin;defect=ipv4-bad-checksum;tshark=none",
     "frame=twin;defect=ipv4-bad-checksum;tshark=checksum"),
    ("ap30", "ap30-ipv4-bad-checksum", "case", "tshark=checksum", "tshark=none"),
    ("ap30", "ap30-eth-runt", "case", "tshark=malformed", "tshark=checksum"),
    ("ap30", "ap30-ipv4-frag-overlap", "case", "frame=twin;defect=ipv4-frag-overlap;tshark=none",
     "frame=defect;defect=ipv4-frag-overlap;tshark=field:ip.fragment.overlap.conflict"),
    ("ap30", "ap30-prp-lsdu-wrong", "case", "tshark=prp-lsdu-wrong", "tshark=malformed"),
    ("ap30", "ap30-oversize-2049", "case", "stored_len=2048", "stored_len=2049"),
    ("ap30", "ap30-oversize-9014", "case", "wire_len=9014", "wire_len=9000"),
    # R6.2's series and R6.3's samples (part 4): a window, a function code, a
    # password slot, a MAC, a VLAN and an absent session as a wrong label
    # would give them. The rules a sample expects are D4's to review, not
    # tshark's to read.
    ("r6-benign", "r6-benign-train", "case", "in_window=all", "in_window=none"),
    ("r6-benign", "r6-benign-heldout", "function", "\t16\t", "\t15\t"),
    ("r6-benign", "r6-benign-heldout", "secret-slot", None, None),
    ("r6-pairs", "r6-pairs-modbus-reader-writes", "case", "code=16", "code=15"),
    ("r6-pairs", "r6-pairs-node-spoofed-mac", "case", "src_mac=02:00:00:00:00:99", "src_mac=02:00:00:00:00:05"),
    ("r6-pairs", "r6-pairs-node-beyond-router", "case", "vlan=20", "vlan="),
    ("r6-pairs", "r6-pairs-own-unseen", "case", "absent=192.0.2.5>192.0.2.40:23/tcp",
     "absent=192.0.2.60>192.0.2.40:80/tcp"),
    ("r6-pairs", "r6-pairs-own-telnet-second", "case", "in_window=all", "in_window=none"),
    # The fix round on #856: an engine ID cited on the manager's request, the
    # request's zero boots and time read as the agent's, and an SNI stated
    # where the ClientHello has no server_name extension.
    ("snmp", "snmp-v3-authpriv", "identity", "\t2\t", "\t1\t"),
    ("snmp", "snmp-v3-noauthnopriv", "encrypted", "boots=7;time=123456", "boots=0;time=0"),
    ("modbus", "modbus-tls", "encrypted", "version=0x0303", "version=0x0303;sni="),
    # A repeated segment is read through its first copy (the PRP banner's
    # LAN B copy); a server frame that is no copy and holds no value, the
    # server's bare ACK, is still refused.
    ("secret", "secret-telnet-prp", "identity", "\t7,8\t", "\t7,13\t"),
]


def controls(d):
    """Each control's mutated label must fail check_capture: CONTROLS, the
    idx set's (kinds_idx_tshark.CONTROLS) and the hr26 set's
    (kinds_hr26_tshark.CONTROLS)."""
    import shutil
    import tempfile
    import kinds_hr26_tshark
    import kinds_idx_tshark
    bad = []
    for kind, name, start, old, new in CONTROLS + kinds_idx_tshark.CONTROLS + kinds_hr26_tshark.CONTROLS:
        cap = next(c for c in kinds.builder(kind)() if c.name == name)
        with tempfile.TemporaryDirectory() as t:
            shutil.copytree(os.path.join(d, kind), os.path.join(t, kind))
            path = os.path.join(t, kind, name + ".tsv")
            with open(path, encoding="utf-8") as f:
                lines = f.read().split("\n")
            i = next(i for i, ln in enumerate(lines) if ln.startswith(start + "\t") and (old is None or old in ln))
            if new is None:
                del lines[i]
            else:
                lines[i] = lines[i].replace(old, new, 1)
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(lines))
            problems = check_capture(kind, cap, t, [])
        verdict = f"fails ({problems[0]})" if problems else "PASSES: the check does not bite"
        print(f"kinds_tshark: control {name} {start} {old!r} -> {new!r}: {verdict}")
        if not problems:
            bad.append(name)
    return bad


def main(d, wanted):
    version = subprocess.run(["tshark", "-v"], capture_output=True, text=True).stdout.splitlines()[0]
    if version != TSHARK:
        print(f"kinds_tshark: tshark is {version!r}; the pinned labeller is {TSHARK!r}")
        return 1
    if wanted == ["--controls"]:
        return 1 if controls(d) else 0
    bad, log = [], [["capture", "kind", "frames", "tshark reads"]]
    for kind in wanted:
        for cap in kinds.builder(kind)():
            problems = check_capture(kind, cap, d, log)
            bad += problems
            print(f"kinds_tshark: {cap.name}: {'ok' if not problems else f'{len(problems)} problems'}")
    with open(os.path.join(d, "kinds-tshark.tsv"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join("\t".join(map(str, ln)) for ln in log) + "\n")
    for b in bad:
        print(f"kinds_tshark: FAIL {b}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2:]))
