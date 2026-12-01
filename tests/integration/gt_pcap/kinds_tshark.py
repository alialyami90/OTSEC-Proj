"""The pinned tshark's reading of every label row kinds.py writes (D6, brief
P4-4-SB-G1; GT-PCAP plan section 1).

kinds.py writes its labels from its own construction. This script is the
independent decoder's check of each row: it reads each capture with the
pinned tshark (PDML, with the IPv4, TCP and UDP checksums checked) and the
capture's bytes with pcapfile.py, and fails on any row tshark reads
differently. Content is taken from the frame's bytes at the range tshark
gives a field, so no check rests on how tshark prints a string. What each
row kind must show:

- every frame: good IPv4, TCP or UDP checksums, and nothing malformed;
- `flow`: tshark's frames for that address and port pair, in order, their
  count and the sum of frame.len; `client-server` when the first frame is the
  client's SYN without ACK, and for UDP the first datagram is `src`'s. Every
  conversation tshark reads has a flow row;
- `service`, `insecure`, `encrypted`: tshark decodes the row's protocol in the
  row's frames (`mbtcp` for modbus). A service's version is the banner line
  (telnet.data, or ftp.response.arg after 220), http.server, snmp.version
  (v1, v2c) or snmp.msgVersion (v3),
  or ServerHello's supported_version, else its handshake version;
- `insecure`: the reason's protocol (snmp-v1 and snmp-v2c by snmp.version; for
  http-plain no TLS in the flow); `attempts` is the password lines tshark's
  fields show (a telnet line after "Password: ?", FTP PASS, an Authorization
  Basic); `user` is USER's argument or the Basic value's user;
  `redirect_only` holds when every response is a 301, 302, 303, 307 or 308
  to an https:// Location and no request carries a credential;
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
  msgAuthoritativeEngineID);
- `function`: modbus.func_code and mbtcp.unit_id in a frame to the server;
- `secret-slot`: the slot's offset and length are the range tshark gives the
  slot's field (telnet.data less its line end, ftp.request.arg after PASS,
  snmp.community, the Basic value in http.authorization, a cookie_pair's
  value, a Set-Cookie value, http.file_data), and the set of slots tshark's
  fields show equals the label's, so no slot is unlabelled;
- `case` (the own Telnet runs): each to-device marker is a password slot's
  bytes, and the from-device marker is in the cited frames from the relay
  and in no frame to it.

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
import os
import subprocess
import sys
import xml.etree.ElementTree as ET

import kinds
import pcapfile
from gtlabel import TSHARK

PROTO = {"telnet": "telnet", "ftp": "ftp", "http": "http", "tls": "tls", "snmp": "snmp", "modbus": "mbtcp"}
SNMP_VERSIONS = {0: "v1", 1: "v2c", 3: "v3"}
REDIRECTS = {301, 302, 303, 307, 308}
LINE_ENDS = (b"\r\n", b"\r\x00", b"\n", b"\r", b"")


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


def read(path, decode):
    opts = ["-o", "ip.check_checksum:TRUE", "-o", "tcp.check_checksum:TRUE", "-o", "udp.check_checksum:TRUE"]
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


def label_rows(path):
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


def password_lines(pkts, flow_frames, client):
    """Telnet lines the client sent after the server's "Password: ?", as
    (frame, offset, length), from tshark's telnet.data ranges."""
    out, waiting = [], False
    for n in flow_frames:
        p = pkts[n - 1]
        e = ends(p)
        lines = p.ranges("telnet.data")
        if not lines:
            continue
        if (e[1], e[2]) != client:
            waiting = strip_end(p.data[lines[-1][0]:sum(lines[-1])]).endswith(b"Password: ?")
            continue
        for pos, size in lines:
            if waiting:
                out.append((n, pos, len(strip_end(p.data[pos:pos + size]))))
                waiting = False
    return out


def slots_seen(pkts, flow_frames, client):
    """Every credential slot tshark's fields show in a flow, as (frame,
    offset, length, slot): what the labels must hold, no more and no less."""
    out = [(n, o, ln, "telnet-password") for n, o, ln in password_lines(pkts, flow_frames, client)]
    for n in flow_frames:
        p = pkts[n - 1]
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
    return sorted(out)


def check_capture(kind, cap, d, log):
    path = os.path.join(d, kind, cap.name + ".pcap")
    pkts = read(path, cap.decode)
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
    convs = collections.OrderedDict()
    for i, p in enumerate(pkts, 1):
        e = ends(p)
        if e:
            convs.setdefault(conv_key(e), []).append(i)
    flow_rows = [r for r in rows if r["kind"] == "flow"]
    row_keys = {conv_key((r["l4"], r["src"], int(r["sport"]), r["dst"], int(r["dport"]))): r for r in flow_rows}
    for k in convs:
        if k not in row_keys:
            bad.append(f"{cap.name}: tshark reads a conversation {k} that no flow row holds")
    the_flow = flow_rows[0]
    flow_frames = convs.get(conv_key((the_flow["l4"], the_flow["src"], int(the_flow["sport"]), the_flow["dst"],
                                      int(the_flow["dport"]))), [])
    client = (the_flow["src"], int(the_flow["sport"]))
    server = (the_flow["dst"], int(the_flow["dport"]))
    proto = PROTO[the_flow["protocol"]]

    def has_proto(r):
        if not any(proto in pkts[n - 1].protos for n in nums(r)):
            fail(r, f"tshark decodes no {proto} in the row's frames")

    for r in rows:
        nt, ns, got = note(r), nums(r), ""
        if r["kind"] == "flow":
            k = conv_key((r["l4"], r["src"], int(r["sport"]), r["dst"], int(r["dport"])))
            fr = convs.get(k, [])
            size = sum(int(pkts[n - 1].shows("frame.len")[0]) for n in fr)
            got = f"frames {len(fr)}, bytes {size}"
            if fr != ns or str(len(fr)) != r["packets"] or str(size) != r["bytes"]:
                fail(r, f"tshark reads {got} with frames {fr}")
            first = pkts[fr[0] - 1] if fr else None
            if first and ends(first)[1:3] != (r["src"], int(r["sport"])):
                fail(r, f"the first frame is {ends(first)[1:3]}'s, not src's")
            syn = first and first.flag("tcp.flags.syn") and not first.flag("tcp.flags.ack")
            if (r["direction"] == "client-server") != bool(syn) or (r["l4"] == "udp") != (r["direction"] == "none"):
                fail(r, f"direction {r['direction']}, but the first frame's SYN-without-ACK is {bool(syn)}")
            has_proto(r)
        elif r["kind"] == "service":
            has_proto(r)
            if (r["dst"], int(r["dport"])) != server:
                fail(r, f"the server is {server}")
            got = service_version(r, pkts, proto)
            if got != r["version"]:
                fail(r, f"tshark reads version {got!r}")
        elif r["kind"] == "identity":
            got = identity(r, nt, pkts, server)
            if got != nt["value"]:
                fail(r, f"tshark reads {nt['attribute']} {got!r}")
        elif r["kind"] == "insecure":
            has_proto(r)
            got = insecure(nt, pkts, flow_frames, client)
            want = {k: nt[k] for k in ("reason", "login", "attempts", "user", "redirect_only") if k in nt}
            if got != want:
                fail(r, f"tshark reads {got}")
        elif r["kind"] == "encrypted":
            has_proto(r)
            got = encrypted(nt, pkts, flow_frames, server)
            if got != nt:
                fail(r, f"tshark reads {got}")
        elif r["kind"] == "function":
            p = pkts[ns[0] - 1]
            got = f"code {p.ints('modbus.func_code')}, unit {p.ints('mbtcp.unit_id')}"
            if p.ints("modbus.func_code")[:1] != [int(r["code"])] or p.ints("mbtcp.unit_id")[:1] != [int(nt["unit"])] \
                    or (ends(p)[3], ends(p)[4]) != server:
                fail(r, f"tshark reads {got}")
        elif r["kind"] == "secret-slot":
            got = f"{nt['slot']} at {nt['offset']}+{nt['length']}"
        elif r["kind"] == "case":
            got = case(r, nt, pkts, flow_frames, client, rows, fail)
        else:
            fail(r, "a row kind this checker does not know")
        log.append([cap.name, r["kind"], r["frames"][:60], got])
    labelled = sorted((nums(r)[0], int(note(r)["offset"]), int(note(r)["length"]), note(r)["slot"])
                      for r in rows if r["kind"] == "secret-slot")
    seen = slots_seen(pkts, flow_frames, client)
    if labelled != seen:
        bad.append(f"{cap.name}: tshark places the slots {seen}, the label {labelled}")
    return bad


def service_version(r, pkts, proto):
    for n in nums(r):
        p = pkts[n - 1]
        if proto == "telnet":
            return first_line(p)
        if proto == "ftp":
            return b"".join(p.bytes_of("ftp.response.arg")).decode() if 220 in p.ints("ftp.response.code") else ""
        if proto == "http":
            return b"".join(p.bytes_of("http.server")).decode().split(": ", 1)[-1].strip()
        if proto == "snmp":
            return SNMP_VERSIONS.get(snmp_version(p), "?")
        if proto == "tls":
            v = p.ints("tls.handshake.extensions.supported_version") or p.ints("tls.handshake.version")
            return "0x%04x" % v[0] if v else ""
    return ""


def identity(r, nt, pkts, server):
    """The value tshark places in each cited frame, when every one is the
    server end's and all agree; else what was read instead."""
    got = set()
    for n in nums(r):
        p = pkts[n - 1]
        if ends(p)[1:3] != server:
            return f"frame {n}, which is not the server end's"
        got.add(identity_in(p, nt["attribute"]))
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


def insecure(nt, pkts, flow_frames, client):
    ps = [pkts[n - 1] for n in flow_frames]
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
        lines = password_lines(pkts, flow_frames, client)
        if lines:
            got["attempts"] = str(len(lines))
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
        codes = [c for p in ps for c in p.ints("http.response.code")]
        locations = [b"".join(p.bytes_of("http.location")) for p in ps if p.ints("http.response.code")]
        credential = any(p.fields.get(f) for p in ps for f in ("http.authorization", "http.cookie", "http.file_data"))
        if codes and all(c in REDIRECTS for c in codes) and all(b"https://" in loc for loc in locations) \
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


def case(r, nt, pkts, flow_frames, client, rows, fail):
    """The own Telnet runs' markers (SL-T25 (b))."""
    passwords = {bytes(pkts[int(s["frames"]) - 1].data[int(note(s)["offset"]):int(note(s)["offset"]) + int(note(s)["length"])])
                 for s in rows if s["kind"] == "secret-slot"}
    for m in nt["markers_to_device"].split(","):
        if m.encode() not in passwords:
            fail(r, f"to-device marker {m} is not a password slot's bytes")
    marker = nt["marker_from_device"].encode()
    for n in flow_frames:
        p = pkts[n - 1]
        sent_by_client = ends(p)[1:3] == client
        in_data = any(marker in b for b in p.bytes_of("telnet.data"))
        if sent_by_client and marker in p.data:
            fail(r, f"the from-device marker is in frame {n}, to the relay")
        if n in nums(r) and not sent_by_client and not in_data:
            fail(r, f"tshark's telnet.data in cited frame {n} holds no from-device marker")
    return f"password_lines {len(password_lines(pkts, flow_frames, client))}"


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
    # The fix round on #856: an engine ID cited on the manager's request, the
    # request's zero boots and time read as the agent's, and an SNI stated
    # where the ClientHello has no server_name extension.
    ("snmp", "snmp-v3-authpriv", "identity", "\t2\t", "\t1\t"),
    ("snmp", "snmp-v3-noauthnopriv", "encrypted", "boots=7;time=123456", "boots=0;time=0"),
    ("modbus", "modbus-tls", "encrypted", "version=0x0303", "version=0x0303;sni="),
]


def controls(d):
    """Each control's mutated label must fail check_capture."""
    import shutil
    import tempfile
    bad = []
    for kind, name, start, old, new in CONTROLS:
        cap = next(c for c in kinds.BUILDERS[kind]() if c.name == name)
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
        for cap in kinds.BUILDERS[kind]():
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
