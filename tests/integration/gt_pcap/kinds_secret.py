"""GT-PCAP's secret-slot cases (D6, brief P4-4-SB-G1, part 2; GT-PCAP plan
section 2D).

The cases D4-67 and D4-68 name that part 1 (kinds.py) does not already
hold: a third party's Telnet login; a password one byte per frame; Telnet
option bytes and an escaped 0xFF in the password's segment; a retransmitted
password segment; the password frames as PRP copies; a server that echoes
each character; a login joined midstream and a password sent before its
prompt, which must fail closed; the plain-HTTP fail-closed cases on the
client's side (a chunked form body, a body cut by a lost segment, a Cookie
line split across segments) and the server's (a Set-Cookie line split
across segments, a segment lost before Set-Cookie); and the 16-slot bound
(C13 0.1 section 14, MaxRedactions). Part 1 already holds the SNMP
community in either direction and in a trap, the FTP and HTTP Basic
logins, and the cookie and form logins.

Stdlib only, as kinds.py, whose Capture and Flow it uses: every frame is
synthesized, TEST-NET-1 addresses, locally administered MACs, and every
credential a test value made for its capture and unique to it. A
`secret-slot` row's reason is `credential` for a slot placed, or
`slot-not-placed` for the whole payload of one side in a frame where a slot
cannot be placed (C13 0.1 section 3.2). Where the same segment arrives twice
(a retransmission, a PRP copy) the row lists both frames, at one offset.
The pinned tshark reads every row in a6-gt-pcap's kinds job
(kinds_tshark.py).
"""

import struct

import kinds
import pcapfile
import prp
from gtlabel import COLUMNS
from synth import ACK, PSH

CRLF = kinds.CRLF
IAC, SB, SE = 0xFF, 0xFA, 0xF0
NAWS = 31
PROMPT = CRLF + b"Password: ?"
LEVEL1 = (CRLF + b"751".ljust(42) + b"Date: 11/07/2025 Time: 20:00:00.000" + CRLF + b"GT-PCAP R1".ljust(42) +
          b"Time Source: Internal" + CRLF + CRLF + b"Level 1" + CRLF + b"=>")

NOTES = [
    "# secret-slot reason: credential, a slot placed; slot-not-placed, the whole payload of one side in a frame "
    "where a slot cannot be placed (C13 0.1 section 3.2), its offset and length that payload's. A row lists every "
    "copy of its frame (a retransmission, a PRP copy), each at the same offset.",
    "# insecure login: placed, with attempts the password lines placed; not-placed where a password line could not "
    "be placed, with attempts, user and why left unlabelled (C13 0.3 section 15: user only with placed, why a token).",
]


def capture(case, about, enable=()):
    cap = kinds.Capture("secret", case, about, enable=enable)
    cap.notes = list(NOTES)
    return cap


def slot(f, nums, start, length, name, from_client=True, reason="credential"):
    """One secret-slot row over the frames nums, each a copy of the first:
    `length` octets at `start` in the payload."""
    cap = f.cap
    d = cap.frames[nums[0] - 1].data
    off = kinds.payload_offset(d) + start
    for n in nums[1:]:
        e = cap.frames[n - 1].data
        assert kinds.payload_offset(e) + start == off and e[off:off + length] == d[off:off + length]
    seq = struct.unpack("!I", d[38:42])[0] + start
    cap.row("secret-slot", f, nums, **f.ends(from_client),
            note=f"slot={name};reason={reason};offset={off};length={length};seq={seq}")
    return d[off:off + length]


def payload(f, n):
    d = f.cap.frames[n - 1].data
    return d[kinds.payload_offset(d):14 + struct.unpack("!H", d[16:18])[0]]


def unplaced(f, n, name, from_client=True):
    """slot-not-placed over the whole payload of frame n."""
    slot(f, [n], 0, len(payload(f, n)), name, from_client, reason="slot-not-placed")


def send_one(f, from_client, data, acked=False):
    """One data segment; its peer's bare ACK only if acked."""
    nums = f.cap.add(f.conv.send(from_client, data, acked=acked))
    f.nums += nums
    f.data.append(nums[0])
    return nums[0]


# Telnet: a third party (W1, 192.0.2.60) logs in to R1's Level 1 as an
# engineer would with a SEL-751: the banner and the Level 0 prompt, ACC, the
# relay's "Password: ?" (S22 p. 7.33), the password, the Level 1 reply and
# QUI. The relay's replies are kinds.py's, with R1's own TID.
def telnet(case, about, port, opened=True):
    cap = capture(case, about)
    f = kinds.Flow(cap, kinds.host("192.0.2.60", port), kinds.host("192.0.2.40", 23), "telnet")
    banner = None
    if opened:
        f.open()
        banner = f.send(False, CRLF + kinds.TELNET_BANNER + CRLF + CRLF + b"=")
    return cap, f, banner


def telnet_rows(f, banner, **login):
    f.flow_row()
    first_server = next(n for n in f.data if f.cap.frames[n - 1].data[26:30] == bytes([192, 0, 2, 40]))
    f.service_row([first_server], version=kinds.TELNET_BANNER.decode() if banner else "")
    if banner:
        f.identity_row(banner, "banner", kinds.TELNET_BANNER.decode())
    f.insecure_row("telnet", **login)


def finish_telnet(f):
    f.send(False, LEVEL1)
    f.send(True, b"QUI" + CRLF)
    f.send(False, CRLF + b"=")
    f.close()


def telnet_cases():
    out = []

    cap, f, banner = telnet("telnet-third-party", "a third party's Telnet login to R1's Level 1 from W1", 41700)
    f.send(True, b"ACC" + CRLF)
    f.send(False, PROMPT)
    pw = b"G1sTelThird1a"
    line = f.send(True, pw + CRLF)
    finish_telnet(f)
    telnet_rows(f, banner, login="placed", attempts=1)
    assert slot(f, [line], 0, len(pw), "telnet-password") == pw
    out.append(cap)

    cap, f, banner = telnet("telnet-byte-per-frame", "a third party's Telnet password sent one byte per frame, each "
                                                     "acknowledged, then the line end in a frame of its own (D3)", 41701)
    f.send(True, b"ACC" + CRLF)
    f.send(False, PROMPT)
    pw = b"G1sTelByte2b"
    frames = [f.send(True, bytes([c])) for c in pw]
    f.send(True, CRLF)
    finish_telnet(f)
    telnet_rows(f, banner, login="placed", attempts=1)
    for n, c in zip(frames, pw):
        assert slot(f, [n], 0, 1, "telnet-password") == bytes([c])
    out.append(cap)

    cap, f, banner = telnet("telnet-iac", "a third party's Telnet password in one segment with a window-size "
                                          "subnegotiation before it (IAC SB NAWS 80 24 IAC SE) and an escaped 0xFF "
                                          "(IAC IAC) after it, so the slot is the password and the escaped octet's two "
                                          "wire octets, and not the option bytes (D2). The subnegotiation is sent "
                                          "without the NAWS negotiation RFC 1073 requires first (IAC WILL NAWS, IAC DO "
                                          "NAWS). R1's replies are reused from the SEL-751's text, but a SEL-751 Level 1 "
                                          "password is printable ASCII: the device that accepts this line is a third "
                                          "party's (D3's weak device), not a SEL-751", 41702)
    f.send(True, b"ACC" + CRLF)
    f.send(False, PROMPT)
    pw = b"G1sTelIac3c"
    naws = bytes([IAC, SB, NAWS, 0, 80, 0, 24, IAC, SE])
    line = f.send(True, naws + pw + bytes([IAC, IAC]) + CRLF)
    finish_telnet(f)
    telnet_rows(f, banner, login="placed", attempts=1)
    assert slot(f, [line], len(naws), len(pw) + 2, "telnet-password") == pw + bytes([IAC, IAC])
    out.append(cap)

    cap, f, banner = telnet("telnet-retransmit", "a third party's Telnet password segment sent, not acknowledged, "
                                                 "and retransmitted 200 ms later with the same sequence number (D4)",
                            41703)
    f.send(True, b"ACC" + CRLF)
    f.send(False, PROMPT)
    pw = b"G1sTelRetx4d"
    seq = f.conv.seq[True]
    first = send_one(f, True, pw + CRLF)
    again = cap.add([f.conv._frame(True, PSH | ACK, pw + CRLF, seq=seq, gap_ns=200_000_000)])[0]
    f.nums.append(again)
    f.data.append(again)
    f.nums += cap.add([f.conv._frame(False, ACK)])
    finish_telnet(f)
    telnet_rows(f, banner, login="placed", attempts=1)
    assert slot(f, [first, again], 0, len(pw), "telnet-password") == pw
    out.append(cap)

    out.append(telnet_prp())

    cap, f, banner = telnet("telnet-echo", "a third party's Telnet password typed one character per frame, and a "
                                           "relay that echoes each character back before the next, so a slot that ends "
                                           "at the server's first reply ends after one octet (D3). The echo is not "
                                           "negotiated (no IAC WILL ECHO, IAC DO ECHO; RFC 857). R1's replies are reused "
                                           "from the SEL-751's text, but the echoing device is a third party's (D3's weak "
                                           "device): no held source shows a SEL relay echoing a password", 41705)
    f.send(True, b"ACC" + CRLF)
    f.send(False, PROMPT)
    pw = b"G1sTelEcho6f"
    typed = []
    for c in pw:
        typed.append((send_one(f, True, bytes([c])), send_one(f, False, bytes([c]))))
    f.send(True, CRLF)
    finish_telnet(f)
    telnet_rows(f, banner, login="placed", attempts=1)
    for (n, e), c in zip(typed, pw):
        assert slot(f, [n], 0, 1, "telnet-password") == bytes([c])
        assert slot(f, [e], 0, 1, "telnet-password", from_client=False) == bytes([c])
    out.append(cap)

    cap, f, _ = telnet("telnet-midstream", "a third party's Telnet login joined midstream: the capture starts at the "
                                           "password line, after the prompt, so no slot can be placed and the line's "
                                           "frame fails closed", 41706, opened=False)
    pw = b"G1sTelMid7g"
    line = f.send(True, pw + CRLF)
    f.send(False, LEVEL1)
    f.close()
    telnet_rows(f, None, login="not-placed")
    unplaced(f, line, "telnet-password")
    out.append(cap)

    cap, f, banner = telnet("telnet-before-prompt", "a third party's Telnet password typed ahead, sent after ACC and "
                                                    "before the relay's prompt, which then arrives and is answered; the "
                                                    "next line, QUI, follows the Level 1 prompt and is not a password. "
                                                    "The typed-ahead line's frame fails closed", 41707)
    f.send(True, b"ACC" + CRLF)
    pw = b"G1sTelEarly8h"
    line = f.send(True, pw + CRLF)
    f.send(False, PROMPT)
    finish_telnet(f)
    telnet_rows(f, banner, login="not-placed")
    unplaced(f, line, "telnet-password")
    out.append(cap)
    return out


def strip_padding(fr):
    d = fr.data
    return pcapfile.Frame(fr.ns, d[:14 + struct.unpack("!H", d[16:18])[0]])


def telnet_prp():
    """The third party's login with every frame sent as a PRP doubly attached
    node sends it (prp.py): LAN A's copy, then LAN B's 10 us later, each with
    its RCT. Every row lists both copies; the flow's packets and bytes count
    one copy of each (C13: after the PRP discard)."""
    src, f, banner = telnet("telnet-prp", "", 41704)
    f.send(True, b"ACC" + CRLF)
    f.send(False, PROMPT)
    pw = b"G1sTelPrp5e"
    line = f.send(True, pw + CRLF)
    finish_telnet(f)
    telnet_rows(f, banner, login="placed", attempts=1)
    slot(f, [line], 0, len(pw), "telnet-password")
    cap = capture("telnet-prp", "the third-party login of telnet-third-party's form, every frame sent on LAN A and "
                                "LAN B as a PRP doubly attached node sends it, so each password frame arrives twice (D4)",
                  enable=("prp",))
    cap.prp = True
    ab, a = prp.derive([strip_padding(fr) for fr in src.frames])
    cap.frames = ab
    for r in src.rows:
        row = dict(zip(COLUMNS, r))
        old = [int(n) for n in row["frames"].split(",")]
        nums = [m for n in old for m in (2 * n - 1, 2 * n)]
        row["frames"], row["frame_sha256"] = ",".join(map(str, nums)), cap.hashes(nums)
        if row["kind"] == "flow":
            row["bytes"] = str(sum(len(a[n - 1].data) for n in old))
        cap.rows.append([row[c] for c in COLUMNS])
    return cap


# Plain HTTP on R1's port 80 from W1: the fail-closed cases and the 16-slot
# bound. Each capture's first response carries R1's Server header in one
# segment, for its service and identity rows.
def http(case, about, port):
    cap = capture(case, about)
    return cap, kinds.http_flow(cap, "192.0.2.40", port)


def ok():
    return kinds.http_message(b"HTTP/1.1 200 OK", [(b"Server", kinds.SERVER_R1), (b"Content-Type", b"text/html")],
                              kinds.PAGE)


def first_exchange(f):
    f.send(True, kinds.http_message(b"GET / HTTP/1.1", [(b"Host", b"192.0.2.40")]))
    return f.send(False, ok())


def http_rows(f, served):
    f.flow_row()
    f.service_row([served], version=kinds.SERVER_R1.decode())
    f.identity_row(served, "http-server", kinds.SERVER_R1.decode())
    f.insecure_row("http-plain")


def form_post(body):
    return kinds.http_message(b"POST /login HTTP/1.1", [(b"Host", b"192.0.2.40"),
                              (b"Content-Type", b"application/x-www-form-urlencoded")], body)


def found(cookie):
    return kinds.http_message(b"HTTP/1.1 302 Found", [(b"Server", kinds.SERVER_R1), (b"Location", b"/"),
                              (b"Set-Cookie", b"session=" + cookie + b"; Path=/; HttpOnly")])


def get_with(cookies):
    return kinds.http_message(b"GET /status HTTP/1.1", [(b"Host", b"192.0.2.40"),
                              (b"Cookie", b"; ".join(b"c%02d=%s" % (i, v) for i, v in cookies))])


def get_session(cookie):
    """The next request, returning the cookie under the name it was set
    (RFC 6265 section 5.4)."""
    return kinds.http_message(b"GET /status HTTP/1.1", [(b"Host", b"192.0.2.40"), (b"Cookie", b"session=" + cookie)])


def placed_session(f, n, cookie):
    at = kinds.find(f.cap, n, b"session=") + len(b"session=")
    assert slot(f, [n], at, len(cookie), "http-cookie") == cookie


def placed_cookies(f, n, cookies):
    for i, v in cookies:
        at = kinds.find(f.cap, n, b"c%02d=" % i) + 4
        assert slot(f, [n], at, len(v), "http-cookie") == v


def http_cases():
    out = []

    cap, f = http("http-chunked", "a form login to R1 whose urlencoded body is sent chunked, with no Content-Length, "
                                  "so its boundary cannot be placed and the request's payload fails closed", 41710)
    body = b"user=gt-web-user&pass=G1sHttpChunk9i"
    post = f.send(True, b"POST /login HTTP/1.1" + CRLF + b"Host: 192.0.2.40" + CRLF +
                  b"Content-Type: application/x-www-form-urlencoded" + CRLF + b"Transfer-Encoding: chunked" + CRLF +
                  CRLF + b"%x" % len(body) + CRLF + body + CRLF + b"0" + CRLF + CRLF)
    resp = f.send(False, kinds.http_message(b"HTTP/1.1 302 Found", [(b"Server", kinds.SERVER_R1),
                                                                    (b"Location", b"/")]))
    f.close()
    http_rows(f, resp)
    unplaced(f, post, "http-form-body")
    out.append(cap)

    cap, f = http("http-lost-segment", "a form login to R1 whose body's first segment was lost before the sensor, so "
                                       "the body cannot be placed and both of the request's frames fail closed", 41711)
    body = b"user=gt-web-user&pass=G1sHttpLost10j"
    head = form_post(body)[:-len(body)]
    hdr = f.send(True, head)
    lost = f.conv.send(True, body[:16])
    f.nums += f.cap.add(lost[1:])  # the server's ACK of the lost segment is captured; the segment is not
    rest = f.send(True, body[16:])
    resp = f.send(False, ok())
    f.close()
    http_rows(f, resp)
    unplaced(f, hdr, "http-form-body")
    unplaced(f, rest, "http-form-body")
    out.append(cap)

    cap, f = http("http-cookie-split", "a request to R1 whose Cookie line is split across two segments inside the "
                                       "session value, so neither frame's slot can be placed and both fail closed",
                  41712)
    served = first_exchange(f)
    session = b"G1sCkSplitK11"
    req = get_with([(1, session), (2, b"G1sCkThemeL12")])
    cut = req.index(session) + 6
    a = f.send(True, req[:cut])
    b = f.send(True, req[cut:])
    f.send(False, ok())
    f.close()
    http_rows(f, served)
    unplaced(f, a, "http-cookie")
    unplaced(f, b, "http-cookie")
    out.append(cap)

    cap, f = http("http-set-cookie-split", "a form login to R1 whose 302 reply is split across two segments inside the "
                                           "Set-Cookie value, so both of the reply's frames fail closed on the server's "
                                           "side; the next request sends the cookie back, placed (D1, 2026-11-07)",
                  41713)
    served = first_exchange(f)
    body = b"user=gt-web-user&pass=G1sHttpSplM13"
    post = f.send(True, form_post(body))
    cookie = b"G1sCkSetSplN14"
    reply = found(cookie)
    cut = reply.index(cookie) + 5
    sa = f.send(False, reply[:cut])
    sb = f.send(False, reply[cut:])
    get = f.send(True, get_session(cookie))
    f.send(False, ok())
    f.close()
    http_rows(f, served)
    assert slot(f, [post], kinds.body_start(cap, post), len(body), "http-form-body") == body
    unplaced(f, sa, "http-set-cookie", from_client=False)
    unplaced(f, sb, "http-set-cookie", from_client=False)
    placed_session(f, get, cookie)
    out.append(cap)

    cap, f = http("http-set-cookie-lost", "a form login to R1 whose 302 reply's first segment, the status line and "
                                          "the headers before Set-Cookie, was lost before the sensor, so the next "
                                          "segment's Set-Cookie cannot be placed and its frame fails closed; the next "
                                          "request sends the cookie back, placed (D1, 2026-11-07)", 41714)
    served = first_exchange(f)
    body = b"user=gt-web-user&pass=G1sHttpLostP15"
    post = f.send(True, form_post(body))
    cookie = b"G1sCkSetLostQ16"
    reply = found(cookie)
    cut = reply.index(b"Set-Cookie")
    lost = f.conv.send(False, reply[:cut])
    f.nums += f.cap.add(lost[1:])
    sb = f.send(False, reply[cut:])
    get = f.send(True, get_session(cookie))
    f.send(False, ok())
    f.close()
    http_rows(f, served)
    assert slot(f, [post], kinds.body_start(cap, post), len(body), "http-form-body") == body
    unplaced(f, sb, "http-set-cookie", from_client=False)
    placed_session(f, get, cookie)
    out.append(cap)

    cap, f = http("http-cookies-16", "a request to R1 with 16 cookie values in one frame: 16 credential redactions, "
                                     "MaxRedactions exactly (C13 0.1 section 14)", 41715)
    cookies = [(i, b"G1sCkSixteen%02dR" % i) for i in range(1, 17)]
    get = f.send(True, get_with(cookies))
    resp = f.send(False, ok())
    f.close()
    http_rows(f, resp)
    placed_cookies(f, get, cookies)
    out.append(cap)

    cap, f = http("http-cookies-17", "a request to R1 with 17 cookie values in one frame: one slot-not-placed over the "
                                     "client's payload in that frame, never per-slot entries beside it (C13 0.1 section "
                                     "14)", 41716)
    get = f.send(True, get_with([(i, b"G1sCkSeventeen%02dS" % i) for i in range(1, 18)]))
    resp = f.send(False, ok())
    f.close()
    http_rows(f, resp)
    unplaced(f, get, "http-cookie")
    out.append(cap)

    cap, f = http("http-cookies-17-split", "two requests to R1 holding 17 cookie values between them, 8 in the first "
                                           "frame and 9 in the second: every one placed", 41717)
    cookies = [(i, b"G1sCkSplitTwo%02dT" % i) for i in range(1, 18)]
    first = f.send(True, get_with(cookies[:8]))
    resp = f.send(False, ok())
    second = f.send(True, get_with(cookies[8:]))
    f.send(False, ok())
    f.close()
    http_rows(f, resp)
    placed_cookies(f, first, cookies[:8])
    placed_cookies(f, second, cookies[8:])
    out.append(cap)

    cap, f = http("http-set-cookies-17", "a reply from R1 setting 17 cookies in one frame: one slot-not-placed over "
                                         "the server's payload in that frame (C13 0.1 section 14)", 41718)
    f.send(True, kinds.http_message(b"GET /login HTTP/1.1", [(b"Host", b"192.0.2.40")]))
    headers = [(b"Server", kinds.SERVER_R1), (b"Content-Type", b"text/html")] + \
        [(b"Set-Cookie", b"s%02d=G1sSetSeventeen%02dU; Path=/" % (i, i)) for i in range(1, 18)]
    resp = f.send(False, kinds.http_message(b"HTTP/1.1 200 OK", headers, kinds.PAGE))
    f.close()
    http_rows(f, resp)
    unplaced(f, resp, "http-set-cookie", from_client=False)
    out.append(cap)
    return out


def cases():
    return telnet_cases() + http_cases()
