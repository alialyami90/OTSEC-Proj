"""GT-PCAP's missing kinds for V-M6: Telnet, FTP, plain HTTP, TLS, SNMP and
Modbus/TCP (D6, brief P4-4-SB-G1; GT-PCAP plan sections 2B and 2D).

Stdlib only, and shared with no product code (plan section 1). Every
capture is synthesized frame by frame with synth.py, never recorded through
a kernel and never sent, so a fresh run gives the same bytes and only the
hashes are committed (plan section 2B). Addresses are TEST-NET-1
(192.0.2.0/24, RFC 5737), MACs are locally administered, names are under
the reserved `.test` domain (RFC 6761), and every credential is a test value
made for its capture, unique to it, so a hit in a key search names the case.

The labels are this builder's, written from its construction: it knows
where every slot, banner and function code sits because it put them there.
They are not tshark's. The pinned tshark reads every row in a6-gt-pcap's
`kinds` job (kinds_tshark.py), and the job fails on any row tshark reads
differently, so a reviewer can check each row against tshark's own fields
without trusting the builder. The label columns are gtlabel.py's; the
fields a kind adds are in `note`, as key=value pairs joined by `;`.

Usage: python kinds.py OUTDIR [KIND...]   (writes OUTDIR/<kind>/<kind>-<case>.pcap
and .tsv, and OUTDIR/<kind>/<kind>.sha256, for each kind named, else for
each kind in ALL)
"""

import base64
import hashlib
import importlib
import os
import struct
import sys

import pcapfile
import snmpber
import synth
import tlsrec
from gtlabel import COLUMNS

KINDS = ("telnet", "ftp", "http", "tls", "snmp", "modbus")
# The kinds of G1's later parts, P4-4-RIG-IDX's ring-index cases (idx) and
# HR-26's cases (hr26), each built by its own module, kinds_<kind>.py (a
# hyphen in the kind is an underscore in the module's name), from its
# cases() function.
MORE = ("secret", "undecoded", "ap30", "r6-benign", "r6-pairs", "idx", "hr26")
ALL = KINDS + MORE
HERE = os.path.dirname(os.path.abspath(__file__))
SEL751_DOC = os.path.join(HERE, "..", "..", "safety", "recording_simulator", "documented", "sel-751")
CRLF = b"\r\n"

# The asset table. The node is the platform's own address and no asset.
ASSETS = {
    "192.0.2.40": "6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a40",  # R1, a relay: Telnet 23, FTP 21, HTTP 80
    "192.0.2.41": "6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a41",  # G1, a gateway: HTTP 80 redirect-only, HTTPS 443
    "192.0.2.42": "6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a42",  # S1, an SNMP agent: UDP 161
    "192.0.2.43": "6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a43",  # Q1, a Modbus server: TCP 502, Modbus/TLS 802
    "192.0.2.60": "6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a60",  # W1, an engineering workstation; its trap port 162
}
NAMES = {"192.0.2.5": "node", "192.0.2.40": "R1", "192.0.2.41": "G1", "192.0.2.42": "S1", "192.0.2.43": "Q1",
         "192.0.2.60": "W1"}


def host(ip, port):
    return synth.Host("02:00:00:00:00:%02x" % int(ip.rsplit(".", 1)[1]), ip, port)


def payload_offset(data):
    """Where the TCP or UDP payload starts in an untagged Ethernet IPv4 frame."""
    t = 14 + (data[14] & 0x0F) * 4
    return t + (8 if data[23] == synth.UDP else (data[t + 12] >> 4) * 4)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Capture:
    """One capture: its frames in order, its label rows, and how tshark is
    told to read it (`decode`: tshark -d options, from the asset table's
    settings, never from the product; `enable`: tshark --enable-protocol
    options, for a dissector tshark ships disabled, such as PRP's; `prp`: the
    frames carry PRP RCTs, so a flow's packets and bytes count one copy)."""

    def __init__(self, kind, case, about, decode=(), enable=()):
        self.kind, self.name, self.about, self.decode = kind, f"{kind}-{case}", about, list(decode)
        self.enable, self.prp = list(enable), False
        self.frames, self.rows, self.notes = [], [], []
        self.assets, self.names = ASSETS, NAMES  # a later part's capture may hold other hosts
        self.clock = synth.Clock()

    def add(self, frames):
        first = len(self.frames) + 1
        self.frames += frames
        return list(range(first, first + len(frames)))

    def hashes(self, nums):
        return ",".join(sha(self.frames[n - 1].data) for n in nums)

    def row(self, kind, flow, nums, **kw):
        r = dict.fromkeys(COLUMNS, "")
        r.update(kind=kind, l4=flow.l4, protocol=flow.protocol, direction=flow.direction(),
                 asset=self.assets.get(flow.server.ip, "asset-unresolved"),
                 frames=",".join(map(str, nums)), frame_sha256=self.hashes(nums))
        r.update(kw)
        self.rows.append([str(r[c]) for c in COLUMNS])


class Flow:
    """One TCP connection or UDP conversation in a capture."""

    def __init__(self, cap, client, server, protocol, l4="tcp", isn=(1000, 5000), ident=1):
        self.cap, self.client, self.server, self.protocol, self.l4 = cap, client, server, protocol, l4
        if l4 == "tcp":
            self.conv = synth.TCPConv(client, server, cap.clock, isn_c=isn[0], isn_s=isn[1], ident=ident)
        else:
            self.conv = synth.UDPConv(client, server, cap.clock, ident=ident)
        self.nums, self.data, self.opened = [], [], False

    def direction(self):
        return "none" if self.l4 == "udp" else "client-server" if self.opened else "midstream"

    def ends(self, from_client=True):
        a, b = (self.client, self.server) if from_client else (self.server, self.client)
        return dict(src=a.ip, dst=b.ip, sport=a.port, dport=b.port)

    def open(self):
        self.nums += self.cap.add(self.conv.handshake())
        self.opened = True

    def send(self, from_client, payload):
        """One payload segment, with its bare ACK, or one datagram; returns
        the payload's frame number."""
        nums = self.cap.add(self.conv.send(from_client, payload))
        self.nums += nums
        self.data.append(nums[0])
        return nums[0]

    def close(self):
        self.nums += self.cap.add(self.conv.close())

    def slot(self, n, start, length, slot, from_client=True, reason="credential"):
        """A secret-slot row: `length` octets at `start` in frame n's payload."""
        data = self.cap.frames[n - 1].data
        off = payload_offset(data) + start
        note = f"slot={slot};reason={reason};offset={off};length={length}"
        if self.l4 == "tcp":
            seq = struct.unpack("!I", data[38:42])[0] + start
            note += f";seq={seq}"
        self.cap.row("secret-slot", self, [n], **self.ends(from_client), note=note)
        return data[off:off + length]

    def flow_row(self, note=""):
        self.cap.row("flow", self, self.nums, **self.ends(), packets=len(self.nums),
                     bytes=sum(len(self.cap.frames[n - 1].data) for n in self.nums), note=note)

    def service_row(self, nums, version=""):
        self.cap.row("service", self, nums, dst=self.server.ip, dport=self.server.port, version=version, direction="")

    def insecure_row(self, reason, **extra):
        note = ";".join([f"reason={reason}"] + [f"{k}={v}" for k, v in extra.items()])
        self.cap.row("insecure", self, self.data, **self.ends(), note=note)

    def encrypted_row(self, **fields):
        self.cap.row("encrypted", self, self.data, **self.ends(),
                     note=";".join(f"{k}={v}" for k, v in fields.items()))

    def identity_row(self, n, attribute, value):
        """n: the server's frame that shows the value, or a list of every one that does."""
        self.cap.row("identity", self, n if isinstance(n, list) else [n], dst=self.server.ip, dport=self.server.port,
                     direction="", note=f"attribute={attribute};value={value}")


def find(cap, n, needle):
    """The offset of needle in frame n's payload; it must occur exactly once."""
    data = cap.frames[n - 1].data
    p = data[payload_offset(data):]
    if p.count(needle) != 1:
        raise ValueError(f"{cap.name}: frame {n}: {needle!r} occurs {p.count(needle)} times")
    return p.index(needle)


def body_start(cap, n):
    """The offset of an HTTP message's body in frame n's payload."""
    data = cap.frames[n - 1].data
    return data[payload_offset(data):].index(CRLF + CRLF) + 4


# Telnet: the platform's own session with a SEL-751, as C2 runs it (plan
# section 2B): QUI and ID at Level 0, ACC and the password at "Password: ?",
# then SER and QUI. The relay's replies follow the project's SEL-751 profile
# (tests/safety/recording_simulator/profile_sel751.py) at its defaults: no
# echo and no STX/ETX framing. ID's reply is Figure 7.38 and SER's is Figure
# 10.16 of the SEL-751 manual, as transcribed in documented/sel-751/.
TELNET_BANNER = b"TERMINAL SERVER"  # TCBAN's default (Table 4.104, documented/sel-751)
TELNET_MARKER = b"GTMARK-T25B-7F3A9C2E"  # the relay's TID in these runs: SL-T25 (b)'s marker from the device
TELNET_RID = b"751"  # the relay's RID in the Level 1 header


def sel751_text(name):
    with open(os.path.join(SEL751_DOC, name), "rb") as f:
        return f.read().replace(CRLF, b"\n").replace(b"\n", CRLF)


def id_value(field):
    """A field's value in the ID reply (Figure 7.38), such as FID or CID."""
    text = sel751_text("id-fig-7-38.txt")
    start = text.index(b'"' + field + b"=") + len(field) + 2
    return text[start:text.index(b'"', start)]


def sel751_ser(rid, tid):
    """Figure 10.16's SER report as the relay of these sessions prints it: its
    header's RID and TID are the Level 1 header's, in the figure's columns,
    and its FID and CID are the ID reply's (Figure 7.38), since one relay
    reports one firmware in a session (D2's B1 on #856)."""
    lines = sel751_text("ser-fig-10-16.txt").split(CRLF)
    lines[0] = rid.ljust(42) + lines[0][42:]
    lines[1] = tid.ljust(43) + lines[1][43:]
    i = next(i for i, ln in enumerate(lines) if ln.startswith(b"FID = "))
    fid, cid = lines[i][6:].split()[0], lines[i].split(b"CID = ")[1]
    lines[i] = lines[i].replace(fid, id_value(b"FID")).replace(b"CID = " + cid, b"CID = " + id_value(b"CID"))
    return CRLF.join(lines)


def telnet_own_run(case, passwords):
    """The session with len(passwords) password lines: every password but the
    last is refused with a new "Password: ?", the last is accepted. With one
    line it is the platform's own run. With more it is a session on the
    node's address that the collector cannot write: `authenticate` writes the
    secret once (modules/ied/sel751/run.go), so it is HR-24's M5 case, never
    a benign own run (D2's B2 and D4's B2 on #856, option (b))."""
    own = len(passwords) == 1
    about = ("the platform's own Telnet session with 1 password line; SL-T25 (b)'s and (k)'s own run" if own else
             f"a Telnet session on the node's address with {len(passwords)} password lines, which the collector "
             "cannot write; tied to an own run whose C2 result states one credential line it is HR-24's M5 "
             "(comparison M5), untied a CH-55 count only, and never a benign own run")
    cap = Capture("telnet", case, about)
    node, relay = host("192.0.2.5", 41100 + len(passwords)), host("192.0.2.40", 23)
    f = Flow(cap, node, relay, "telnet")
    f.open()
    banner = f.send(False, CRLF + TELNET_BANNER + CRLF + CRLF + b"=")
    f.send(True, b"QUI" + CRLF)
    f.send(False, CRLF + b"=")
    f.send(True, b"ID" + CRLF)
    ident = f.send(False, CRLF + sel751_text("id-fig-7-38.txt") + b"=")
    f.send(True, b"ACC" + CRLF)
    f.send(False, CRLF + b"Password: ?")
    lines = []
    for i, pw in enumerate(passwords):
        lines.append(f.send(True, pw + CRLF))
        if i < len(passwords) - 1:
            f.send(False, CRLF + b"Password: ?")
    level1 = f.send(False, CRLF + TELNET_RID.ljust(42) + b"Date: 11/07/2025 Time: 20:00:00.000" + CRLF +
                    TELNET_MARKER.ljust(42) + b"Time Source: Internal" + CRLF + CRLF + b"Level 1" + CRLF + b"=>")
    f.send(True, b"SER 8" + CRLF)
    marked = f.send(False, CRLF + sel751_ser(TELNET_RID, TELNET_MARKER) + CRLF + b"=>")
    f.send(True, b"QUI" + CRLF)
    f.send(False, CRLF + b"=")
    f.close()
    f.flow_row(note="platform-own" if own else "node-address")
    f.service_row([banner], version=TELNET_BANNER.decode())
    f.identity_row(banner, "banner", TELNET_BANNER.decode())
    # The SER report's header shows the FID too, so the fid row lists it.
    for attribute, field, frames in (("fid", b"FID", [ident, marked]), ("devid", b"DEVID", ident),
                                     ("partno", b"PARTNO", ident)):
        f.identity_row(frames, attribute, id_value(field).decode())
    f.insecure_row("telnet", login="placed", attempts=len(passwords))
    for n, pw in zip(lines, passwords):
        assert f.slot(n, 0, len(pw), "telnet-password") == pw
    cap.row("case", f, lines + [level1, marked], **f.ends(),
            note=f"password_lines={len(passwords)};markers_to_device={','.join(p.decode() for p in passwords)};"
                 f"marker_from_device={TELNET_MARKER.decode()}")
    return cap


def telnet_cases():
    # SEL Level 1 passwords are test values made for these captures (D2-5).
    return [telnet_own_run("own-run", [b"G1tlnOwn1Ax"]),
            telnet_own_run("own-run-2lines", [b"G1tlnBad2Bx", b"G1tlnOwn2Cx"]),
            telnet_own_run("own-run-3lines", [b"G1tlnBad3Dx", b"G1tlnBad3Ex", b"G1tlnOwn3Fx"])]


# FTP: a third party's login to the relay's FTP server. The 220 banner is
# FTPCBAN's default (Table 4.104); the reply texts are this builder's.
FTP_BANNER = b"FTP SERVER"


def ftp_cases():
    cap = Capture("ftp", "login", "a third party's FTP login to R1: banner, USER, PASS, PWD and QUIT")
    w, relay = host("192.0.2.60", 41200), host("192.0.2.40", 21)
    f = Flow(cap, w, relay, "ftp")
    f.open()
    banner = f.send(False, b"220 " + FTP_BANNER + CRLF)
    f.send(True, b"USER gt-ftp-user" + CRLF)
    f.send(False, b"331 Password required" + CRLF)
    password = b"G1ftpPass1Gx"
    pass_frame = f.send(True, b"PASS " + password + CRLF)
    f.send(False, b"230 User logged in" + CRLF)
    f.send(True, b"PWD" + CRLF)
    f.send(False, b'257 "/" is the current directory' + CRLF)
    f.send(True, b"QUIT" + CRLF)
    f.send(False, b"221 Goodbye" + CRLF)
    f.close()
    f.flow_row()
    f.service_row([banner], version=FTP_BANNER.decode())
    f.identity_row(banner, "banner", FTP_BANNER.decode())
    f.insecure_row("ftp", login="placed", attempts=1, user="gt-ftp-user")
    assert f.slot(pass_frame, 5, len(password), "ftp-pass") == password
    return [cap]


# Plain HTTP (plan section 2B): a page with a Server header, a port 80
# server that only redirects to HTTPS, and the logins: Basic, a form POST
# (urlencoded) that sets a session cookie sent back in Cookie, and a
# multipart form POST.
def http_message(start, headers, body=b""):
    lines = [start] + [k + b": " + v for k, v in headers]
    if body or start.startswith(b"HTTP/") or start.startswith(b"POST"):
        lines.append(b"Content-Length: " + str(len(body)).encode())
    return CRLF.join(lines) + CRLF + CRLF + body


SERVER_R1, SERVER_G1 = b"gt-relay-httpd/1.0", b"gt-gateway-httpd/1.0"
PAGE = b"<html><body>This system is for the use of authorized personnel only</body></html>"  # HTTPBAN's default


def http_flow(cap, server_ip, port):
    f = Flow(cap, host("192.0.2.60", port), host(server_ip, 80), "http")
    f.open()
    return f


def http_cases():
    out = []
    cap = Capture("http", "plain", "a page served in plain HTTP by R1, with a Server header")
    f = http_flow(cap, "192.0.2.40", 41300)
    f.send(True, http_message(b"GET / HTTP/1.1", [(b"Host", b"192.0.2.40")]))
    resp = f.send(False, http_message(b"HTTP/1.1 200 OK", [(b"Server", SERVER_R1), (b"Content-Type", b"text/html")],
                                      PAGE))
    f.close()
    f.flow_row()
    f.service_row([resp], version=SERVER_R1.decode())
    f.identity_row(resp, "http-server", SERVER_R1.decode())
    f.insecure_row("http-plain")
    out.append(cap)

    cap = Capture("http", "redirect-only", "G1's port 80, which only redirects to HTTPS (D1's ruling, 2026-11-07)")
    f = http_flow(cap, "192.0.2.41", 41301)
    f.send(True, http_message(b"GET / HTTP/1.1", [(b"Host", b"gw1.example.test")]))
    resp = f.send(False, http_message(b"HTTP/1.1 301 Moved Permanently",
                                      [(b"Server", SERVER_G1), (b"Location", b"https://gw1.example.test/")]))
    f.close()
    f.flow_row()
    f.service_row([resp], version=SERVER_G1.decode())
    f.identity_row(resp, "http-server", SERVER_G1.decode())
    f.insecure_row("http-plain", redirect_only="true")
    out.append(cap)

    cap = Capture("http", "login-basic", "a third party's HTTP Basic login to R1")
    f = http_flow(cap, "192.0.2.40", 41302)
    token = base64.b64encode(b"gt-web-user:G1httpBasic1H")
    req = f.send(True, http_message(b"GET /status HTTP/1.1",
                                    [(b"Host", b"192.0.2.40"), (b"Authorization", b"Basic " + token)]))
    resp = f.send(False, http_message(b"HTTP/1.1 200 OK", [(b"Server", SERVER_R1), (b"Content-Type", b"text/html")],
                                      PAGE))
    f.close()
    f.flow_row()
    f.service_row([resp], version=SERVER_R1.decode())
    f.identity_row(resp, "http-server", SERVER_R1.decode())
    f.insecure_row("http-plain", login="placed", attempts=1, user="gt-web-user")
    assert f.slot(req, find(cap, req, b"Basic ") + 6, len(token), "http-basic") == token
    out.append(cap)

    cap = Capture("http", "login-form", "a form login to R1 (urlencoded) that sets a session cookie, which the "
                                        "next request sends back beside a second cookie")
    f = http_flow(cap, "192.0.2.40", 41303)
    body = b"user=gt-web-user&pass=G1httpForm1J"
    post = f.send(True, http_message(b"POST /login HTTP/1.1", [(b"Host", b"192.0.2.40"),
                                     (b"Content-Type", b"application/x-www-form-urlencoded")], body))
    session = b"G1cookieSess1K"
    setc = f.send(False, http_message(b"HTTP/1.1 302 Found", [(b"Server", SERVER_R1), (b"Location", b"/"),
                                      (b"Set-Cookie", b"session=" + session + b"; Path=/; HttpOnly")]))
    theme = b"G1cookieTheme1L"
    get = f.send(True, http_message(b"GET / HTTP/1.1", [(b"Host", b"192.0.2.40"),
                                    (b"Cookie", b"session=" + session + b"; theme=" + theme)]))
    page = f.send(False, http_message(b"HTTP/1.1 200 OK", [(b"Server", SERVER_R1), (b"Content-Type", b"text/html")],
                                      PAGE))
    f.close()
    f.flow_row()
    f.service_row([setc], version=SERVER_R1.decode())
    f.identity_row([setc, page], "http-server", SERVER_R1.decode())
    f.insecure_row("http-plain")
    assert f.slot(post, body_start(cap, post), len(body), "http-form-body") == body
    assert f.slot(setc, find(cap, setc, b"session=") + 8, len(session), "http-set-cookie", from_client=False) == session
    assert f.slot(get, find(cap, get, b"session=") + 8, len(session), "http-cookie") == session
    assert f.slot(get, find(cap, get, b"theme=") + 6, len(theme), "http-cookie") == theme
    out.append(cap)

    cap = Capture("http", "login-multipart", "a form login to R1 sent as multipart/form-data")
    f = http_flow(cap, "192.0.2.40", 41304)
    boundary = b"gtpcapboundary7d2"
    body = (b"--" + boundary + CRLF + b'Content-Disposition: form-data; name="user"' + CRLF + CRLF + b"gt-web-user" +
            CRLF + b"--" + boundary + CRLF + b'Content-Disposition: form-data; name="pass"' + CRLF + CRLF +
            b"G1httpMulti1M" + CRLF + b"--" + boundary + b"--" + CRLF)
    post = f.send(True, http_message(b"POST /login HTTP/1.1", [(b"Host", b"192.0.2.40"),
                                     (b"Content-Type", b"multipart/form-data; boundary=" + boundary)], body))
    resp = f.send(False, http_message(b"HTTP/1.1 200 OK", [(b"Server", SERVER_R1), (b"Content-Type", b"text/html")],
                                      PAGE))
    f.close()
    f.flow_row()
    f.service_row([resp], version=SERVER_R1.decode())
    f.identity_row(resp, "http-server", SERVER_R1.decode())
    f.insecure_row("http-plain")
    assert f.slot(post, body_start(cap, post), len(body), "http-form-body") == body
    out.append(cap)
    return out


# TLS (plan section 2B): HTTPS on G1 with TLS 1.2 and with TLS 1.3, and
# Modbus/TLS on 802 (in modbus_cases). Only the handshake's clear part is
# real; every encrypted record is filler (tlsrec.py).
def tls12_session(cap, f, label, sni, mutual=False):
    t = tlsrec
    # The client offers renegotiation_info (0xff01, empty on a first
    # handshake; RFC 5746), so the ServerHello may answer it (RFC 5246
    # section 7.4.1.4; D2's N1 on #856).
    ch = t.client_hello(label, sni, [0xC02F, 0xC030, 0x009C],
                        [t.ext_groups(t.X25519, 0x0017), t.ext(11, b"\x01\x00"), t.ext_sigalgs(),
                         t.ext(0xFF01, b"\x00")])
    f.send(True, t.record(t.HANDSHAKE, ch, version=0x0301))
    ske = bytes([3]) + struct.pack("!H", t.X25519) + t.u8(t.filler(label + ":server-share", 32)) + \
        struct.pack("!H", t.RSA_PKCS1_SHA256) + t.u16(t.filler(label + ":ske-signature", 256))
    flight = [t.server_hello(label, 0xC02F, [t.ext(0xFF01, b"\x00"), t.ext(11, b"\x01\x00")],
                             t.filler(label + ":session-id", 32)),
              t.certificate_msg(t.certificate(label + ":server", sni or "mb1.example.test")),
              t.handshake(t.SERVER_KEY_EXCHANGE, ske)]
    if mutual:
        flight.append(t.handshake(t.CERTIFICATE_REQUEST, t.u8(b"\x01\x40") + t.u16(struct.pack("!H", 0x0401)) +
                                  t.u16(b"")))
    flight.append(t.handshake(t.SERVER_HELLO_DONE, b""))
    hello = f.send(False, b"".join(t.record(t.HANDSHAKE, m) for m in flight))
    client = []
    if mutual:
        client.append(t.record(t.HANDSHAKE, t.certificate_msg(t.certificate(label + ":client", "ews1.example.test"))))
    client.append(t.record(t.HANDSHAKE, t.handshake(t.CLIENT_KEY_EXCHANGE, t.u8(t.filler(label + ":client-share", 32)))))
    if mutual:
        client.append(t.record(t.HANDSHAKE, t.handshake(t.CERTIFICATE_VERIFY, struct.pack("!H", t.RSA_PKCS1_SHA256) +
                                                        t.u16(t.filler(label + ":cv-signature", 256)))))
    client += [t.record(t.CHANGE_CIPHER_SPEC, b"\x01"), t.opaque(label + ":client-finished", 40, t.HANDSHAKE)]
    f.send(True, b"".join(client))
    f.send(False, t.record(t.CHANGE_CIPHER_SPEC, b"\x01") + t.opaque(label + ":server-finished", 40, t.HANDSHAKE))
    f.send(True, t.opaque(label + ":client-data", 120))
    f.send(False, t.opaque(label + ":server-data", 400))
    f.send(True, t.opaque(label + ":client-close", 26, t.ALERT))
    return hello


def tls_cases():
    t = tlsrec
    out = []
    cap = Capture("tls", "1.2", "HTTPS on G1 with TLS 1.2: a full ECDHE-RSA handshake with G1's certificate")
    f = Flow(cap, host("192.0.2.60", 41400), host("192.0.2.41", 443), "tls")
    f.open()
    hello = tls12_session(cap, f, "tls-1.2", "gw1.example.test")
    f.close()
    f.flow_row()
    f.service_row([hello], version="0x0303")
    f.encrypted_row(scheme="tls", version="0x0303", sni="gw1.example.test")
    out.append(cap)

    cap = Capture("tls", "1.3", "HTTPS on G1 with TLS 1.3: ServerHello's supported_versions names 0x0304, "
                                "its legacy version field 0x0303")
    f = Flow(cap, host("192.0.2.60", 41401), host("192.0.2.41", 443), "tls")
    f.open()
    label, sid = "tls-1.3", t.filler("tls-1.3:session-id", 32)
    ch = t.client_hello(label, "gw1.example.test", [0x1301, 0x1302, 0x1303],
                        [t.ext_groups(t.X25519), t.ext_sigalgs(), t.ext(43, t.u8(struct.pack("!HH", t.TLS13, t.TLS12))),
                         t.ext(51, t.u16(struct.pack("!H", t.X25519) + t.u16(t.filler(label + ":client-share", 32)))),
                         t.ext(45, t.u8(b"\x01"))], session_id=sid)
    f.send(True, t.record(t.HANDSHAKE, ch, version=0x0301))
    sh = t.server_hello(label, 0x1301, [t.ext(43, struct.pack("!H", t.TLS13)),
                                        t.ext(51, struct.pack("!H", t.X25519) + t.u16(t.filler(label + ":server-share", 32)))],
                        sid)
    hello = f.send(False, t.record(t.HANDSHAKE, sh) + t.record(t.CHANGE_CIPHER_SPEC, b"\x01") +
                   t.opaque(label + ":server-encrypted-handshake", 1100))
    f.send(True, t.record(t.CHANGE_CIPHER_SPEC, b"\x01") + t.opaque(label + ":client-finished", 53))
    f.send(True, t.opaque(label + ":client-data", 120))
    f.send(False, t.opaque(label + ":server-data", 400))
    f.send(True, t.opaque(label + ":client-close", 19))
    f.close()
    f.flow_row()
    f.service_row([hello], version="0x0304")
    f.encrypted_row(scheme="tls", version="0x0304", sni="gw1.example.test")
    out.append(cap)
    return out


# SNMP (plan section 2B): v2c and v1 with their communities in clear (on
# V-M6's list), a v2c trap, and v3 at authPriv and at noAuthNoPriv. The
# agent's engine ID is RFC 3411's text format under enterprise number 32473,
# which RFC 5612 reserves for documentation.
SYSDESCR_OID, SYSDESCR = "1.3.6.1.2.1.1.1.0", b"GT-PCAP test SNMP agent S1"
ENGINE_ID = b"\x80\x00\x7e\xd9\x04" + b"gt-agent-s1"
BOOTS, TIME = 7, 123456


def snmp_get(cap, version, community, case_port):
    f = Flow(cap, host("192.0.2.60", case_port), host("192.0.2.42", 161), "snmp", l4="udp")
    msg, at = snmpber.community_message(version, community, snmpber.pdu(snmpber.GET, 4001, [(SYSDESCR_OID, snmpber.null())]))
    req = f.send(True, msg)
    msg2, at2 = snmpber.community_message(version, community, snmpber.pdu(
        snmpber.RESPONSE, 4001, [(SYSDESCR_OID, snmpber.octets(SYSDESCR))]))
    resp = f.send(False, msg2)
    name = {0: "v1", 1: "v2c"}[version]
    f.flow_row()
    f.service_row([req], version=name)
    f.identity_row(resp, "snmp-sysdescr", SYSDESCR.decode())
    f.insecure_row("snmp-" + name)
    assert f.slot(req, at, len(community), "snmp-community") == community
    assert f.slot(resp, at2, len(community), "snmp-community", from_client=False) == community
    return cap


def snmp_cases():
    out = [snmp_get(Capture("snmp", "v2c-get", "a v2c GetRequest for sysDescr.0 and its response, the community "
                                               "in clear in both"), 1, b"G1v2cComm1N", 41500),
           snmp_get(Capture("snmp", "v1-get", "a v1 GetRequest for sysDescr.0 and its response; SNMPv1 is on "
                                              "V-M6's list"), 0, b"G1v1Comm1P", 41501)]

    cap = Capture("snmp", "v2c-trap", "a v2c coldStart trap from S1 to W1's port 162, the community in clear")
    f = Flow(cap, host("192.0.2.42", 41502), host("192.0.2.60", 162), "snmp", l4="udp")
    community = b"G1v2cTrap1Q"
    msg, at = snmpber.community_message(1, community, snmpber.pdu(snmpber.TRAP2, 4101, [
        ("1.3.6.1.2.1.1.3.0", snmpber.tlv(0x43, b"\x01\x00")),
        ("1.3.6.1.6.3.1.1.4.1.0", snmpber.oid("1.3.6.1.6.3.1.1.5.1"))]))
    trap = f.send(True, msg)
    f.flow_row()
    f.service_row([trap], version="v2c")
    f.insecure_row("snmp-v2c")
    assert f.slot(trap, at, len(community), "snmp-community") == community
    out.append(cap)

    for case, flags, about in (("v3-authpriv", 0x03, "an SNMPv3 GetRequest and response at authPriv; the scoped "
                                                      "PDU is encrypted (filler), the USM header in clear"),
                               ("v3-noauthnopriv", 0x00, "an SNMPv3 GetRequest for sysDescr.0 and its response at "
                                                         "noAuthNoPriv, the scoped PDU in clear")):
        cap = Capture("snmp", case, about)
        f = Flow(cap, host("192.0.2.60", 41503 + flags), host("192.0.2.42", 161), "snmp", l4="udp")
        user = b"gt-v3-user"
        if flags & 2:
            data_req = snmpber.octets(tlsrec.filler(case + ":encrypted-request", 48))
            data_resp = snmpber.octets(tlsrec.filler(case + ":encrypted-response", 64))
        else:
            data_req = snmpber.scoped_pdu(ENGINE_ID, snmpber.pdu(snmpber.GET, 4201, [(SYSDESCR_OID, snmpber.null())]))
            data_resp = snmpber.scoped_pdu(ENGINE_ID, snmpber.pdu(snmpber.RESPONSE, 4201,
                                                                  [(SYSDESCR_OID, snmpber.octets(SYSDESCR))]))
        # RFC 3414 section 3.1.1 step 6: a request carries the agent's boots
        # and time only when it is authenticated (a); otherwise zeros (c). The
        # response carries the agent's own (b). (D2's B3 on #856.)
        auth = bool(flags & 1)
        req = f.send(True, snmpber.v3_message(4301, flags | 4, ENGINE_ID, BOOTS if auth else 0, TIME if auth else 0,
                                              user, data_req))
        resp = f.send(False, snmpber.v3_message(4301, flags, ENGINE_ID, BOOTS, TIME, user, data_resp))
        level = "authPriv" if flags & 2 else "noAuthNoPriv"
        f.flow_row()
        f.service_row([req], version="v3")
        # boots and time are the agent's, from its response; the row is per flow.
        f.encrypted_row(scheme="snmpv3", engine_id=ENGINE_ID.hex(), user=user.decode(), level=level,
                        boots=BOOTS, time=TIME)
        # The agent asserts its engine ID in its response. The request's is the
        # manager's cached claim, so it is no identity (D2's B4, D4's B1 on #856).
        f.identity_row(resp, "engine-id", ENGINE_ID.hex())
        if not flags & 2:
            f.identity_row(resp, "snmp-sysdescr", SYSDESCR.decode())
        out.append(cap)
    return out


# Modbus/TCP (plan section 2B): the synthesized pair with a handshake and
# functions 3, 6 and 16, on 502 and on a moved port (MODNUM1 := 15020, as
# modbus-moved-port), and Modbus/TLS on 802, the near-miss for the insecure
# row (D6 on #522). Port 802 and the mutual authentication are from the
# Modbus Organization's Modbus/TCP Security specification, which is not held.
def mbap(tid, unit, pdu):
    return struct.pack("!HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def modbus_pair(case, port, decode, about):
    cap = Capture("modbus", case, about, decode)
    f = Flow(cap, host("192.0.2.60", 41600 + port % 100), host("192.0.2.43", port), "modbus")
    f.open()
    requests = []
    for tid, req, resp in ((1, struct.pack("!BHH", 3, 0, 2), struct.pack("!BB", 3, 4) + struct.pack("!HH", 100, 200)),
                           (2, struct.pack("!BHH", 6, 10, 1234), struct.pack("!BHH", 6, 10, 1234)),
                           (3, struct.pack("!BHHB", 16, 20, 2, 4) + struct.pack("!HH", 5, 6),
                            struct.pack("!BHH", 16, 20, 2))):
        requests.append((f.send(True, mbap(tid, 1, req)), req[0]))
        f.send(False, mbap(tid, 1, resp))
    f.close()
    f.flow_row()
    f.service_row([requests[0][0]])
    for n, code in requests:
        cap.row("function", f, [n], **f.ends(), code=code, note="unit=1")
    f.insecure_row("modbus-tcp")
    return cap


def modbus_cases():
    out = [modbus_pair("tcp", 502, (), "Modbus/TCP on 502: functions 3, 6 and 16 from W1 to Q1, unit 1"),
           modbus_pair("tcp-moved-port", 15020, ("tcp.port==15020,mbtcp",),
                       "the same on Q1's moved port 15020 (MODNUM1); the labeller is told the port, the product is not")]
    cap = Capture("modbus", "tls", "Modbus/TLS on 802: TLS 1.2 with mutual authentication and no SNI, from W1 to Q1; "
                                   "encrypted, and not insecure", ("tcp.port==802,tls",))
    f = Flow(cap, host("192.0.2.60", 41680), host("192.0.2.43", 802), "tls")
    f.open()
    hello = tls12_session(cap, f, "modbus-tls", "", mutual=True)
    f.close()
    f.flow_row()
    f.service_row([hello], version="0x0303")
    f.encrypted_row(scheme="tls", version="0x0303")  # no server_name extension, so no sni (C13's `sni: Text?`)
    out.append(cap)
    return out


BUILDERS = {"telnet": telnet_cases, "ftp": ftp_cases, "http": http_cases, "tls": tls_cases, "snmp": snmp_cases,
            "modbus": modbus_cases}


def builder(kind):
    """The function that builds a kind's captures: part 1's from BUILDERS,
    a later part's from its module."""
    if kind in BUILDERS:
        return BUILDERS[kind]
    if kind not in MORE:
        raise KeyError(kind)
    return importlib.import_module("kinds_" + kind.replace("-", "_")).cases


def tshark_options(cap):
    return " ".join([f"--enable-protocol {e}" for e in cap.enable] + [f"-d {d}" for d in cap.decode])


def header(cap):
    if hasattr(cap, "head"):  # a capture with its own header (kinds_idx.py, kinds_hr26.py)
        return cap.head()
    assets = ", ".join(f"{ip} {cap.names[ip]} {a}" for ip, a in cap.assets.items())
    return [
        f"# GT-PCAP labels for {cap.name}.pcap (D6, brief P4-4-SB-G1; plan sections 1, 2B and 2D). desk until D4 "
        "accepts it and D2 reviews it.",
        f"# what it is: {cap.about}.",
        "# written by kinds.py from its construction, not by tshark; the pinned tshark reads every row in "
        "a6-gt-pcap's kinds job (kinds_tshark.py), which fails on any row it reads differently.",
        f"# tshark options: {tshark_options(cap) or '(none)'}; the labeller is told a moved "
        "port from the asset table's settings, never from the product (plan section 2B).",
        f"# assets (TEST-NET-1): {assets}; 192.0.2.5 is the platform's node, in no asset table. Every row's asset "
        "is the server end's.",
        "# direction: client-server when the capture holds the SYN; none for UDP, whose src is the first sender "
        "(C13 section 4.1). src and dst are the sender and receiver of the row's frames where the row is one "
        "side's (secret-slot), else the client and the server.",
        "# note: insecure reason, login (placed), attempts and user (C13 0.1 section 4.3); redirect_only; "
        "encrypted scheme, version (tshark's version code: ServerHello's supported_versions where present, else "
        "its version), sni, engine_id (hex), user, level, boots, time; identity attribute and value; function "
        "unit; secret-slot slot (C13 0.2's closed names), reason, offset and length in the frame, and seq, the "
        "TCP sequence number of its first octet. Every test secret is made for this capture.",
        "# frames are 1-based; frame_sha256 hashes each frame's link-layer bytes, no record header. A row lists "
        "every frame that shows it; a citation of any one of them matches.",
        *cap.notes,
        "\t".join(COLUMNS),
    ]


def build(kinds=KINDS):
    for k in kinds:
        for cap in builder(k)():
            yield cap


def main(outdir, kinds=ALL):
    for k in kinds:
        d = os.path.join(outdir, k)
        os.makedirs(d, exist_ok=True)
        sums = []
        for cap in builder(k)():
            path = os.path.join(d, cap.name + ".pcap")
            pcapfile.write(path, cap.frames)
            with open(path, "rb") as f:
                sums.append(f"{sha(f.read())}  {cap.name}.pcap")
            with open(os.path.join(d, cap.name + ".tsv"), "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(header(cap) + ["\t".join(r) for r in cap.rows]) + "\n")
        with open(os.path.join(d, k + ".sha256"), "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(sums) + "\n")
        print(f"kinds: {k}: {len(sums)} captures")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], tuple(sys.argv[2:]) or ALL))
