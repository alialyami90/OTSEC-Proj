"""GT-PCAP's R6.2 held-out benign set (D6, brief P4-4-SB-G1, part 4; GT-PCAP
plan section 3).

R6.2 learns a baseline from benign traffic and replays held-out benign
traffic from the same network, with zero alerts as the target. The DNP3 half
of that network is dnp3_cases.py's `dnp3-train` (seed 1) and `dnp3-heldout`
(seed 2). These two series are the rest of the same network over the same
two windows (dnp3_cases.SERIES): Modbus/TCP reads and an authorized writer's
writes, a talker no asset table holds, an engineer's plain-HTTP status
reads, and the platform's own Telnet and SNMPv3 sessions at their scheduled
times. R6.2's series are each window's two captures merged by time. The
seed varies only what varies on a real network: poll jitter, the order of
reads within a cycle, TCP and UDP source ports, and the session windows.

Stdlib only, as kinds.py; TEST-NET-1 addresses and locally administered
MACs; every credential a test value made for its capture. The hosts are the
DNP3 network's and kinds.py's, in one asset table (ASSETS); 192.0.2.62 (H2)
is in none, and 192.0.2.5 is the platform's node. kinds_r6_pairs.py writes
R6.3's samples on the same network.
"""

import random
import struct

import dnp3_cases
import kinds
import snmpber
import synth
import tlsrec

CRLF = kinds.CRLF
NODE_MAC, ROUTER_MAC = "02:00:00:00:00:05", "02:00:00:00:00:fe"
ASSETS = {**{h["ip"]: h["asset"] for h in [dnp3_cases.NET["outstation"], *dnp3_cases.NET["outstations"].values(),
                                          *dnp3_cases.NET["masters"].values()] if h["asset"]},
          **{ip: kinds.ASSETS[ip] for ip in ("192.0.2.40", "192.0.2.42", "192.0.2.43", "192.0.2.60")}}
NAMES = {**{h["ip"]: name for name, h in dnp3_cases.NET["masters"].items()},
         dnp3_cases.NET["outstation"]["ip"]: "O1", **{h["ip"]: n for n, h in dnp3_cases.NET["outstations"].items()},
         **{ip: kinds.NAMES[ip] for ip in ("192.0.2.40", "192.0.2.42", "192.0.2.43", "192.0.2.60")}}
# Who may write to or control whom (the baseline's authorized_writers, set by
# a person, never learned; D4's baseline note section 2.3), for the Modbus
# server Q1. The DNP3 entries are dnp3_cases.NET's.
AUTHORIZED = [("W1", "Q1", "write"), ("W1", "Q1", "control")]
NOTES = [
    "# the network: the DNP3 set's (dnp3_cases.NET) and kinds.py's hosts, one asset table; 192.0.2.62 (H2) is in "
    "none. authorized_writers for Q1: (W1, Q1, write), (W1, Q1, control); for O1 and O2, dnp3-cases.json's.",
    "# case rows: an own session's window (context own-session-window), or an R6.3 sample. rules lists every rule "
    "expected to fire on the flow the row cites, empty for a near-miss; context says what the node holds. note: "
    "window=<start_ns>-<end_ns> (the node's record, on the capture clock) and in_window (all: every frame of the "
    "cited flow inside it; start: its first frame only; none), local (the node's end), endpoint, connected; "
    "src_mac and vlan of the cited flow's first frame; code, a Modbus function the cited frames send; absent, an "
    "address and port no frame of the capture goes to.",
]


def capture(kind, case, about):
    cap = kinds.Capture(kind, case, about)
    cap.assets, cap.names, cap.notes = ASSETS, NAMES, list(NOTES)
    return cap


def host(ip, port, mac=None):
    h = kinds.host(ip, port)
    if mac:
        h.mac = mac
    return h


def payload_at(d):
    """Where a frame's TCP or UDP payload starts, tagged or not."""
    base = 18 if d[12:14] == b"\x81\x00" else 14
    t = base + (d[base] & 0x0F) * 4
    return t + (8 if d[base + 9] == synth.UDP else (d[t + 12] >> 4) * 4)


def slot(f, n, start, length, name, from_client=True):
    d = f.cap.frames[n - 1].data
    off = payload_at(d) + start
    base = 18 if d[12:14] == b"\x81\x00" else 14
    tcp = base + (d[base] & 0x0F) * 4
    seq = struct.unpack("!I", d[tcp + 4:tcp + 8])[0] + start
    f.cap.row("secret-slot", f, [n], **f.ends(from_client),
              note=f"slot={name};reason=credential;offset={off};length={length};seq={seq}")
    return d[off:off + length]


def case_row(cap, f, nums, rules, context, **note):
    cap.row("case", f, nums, **f.ends(), rules=",".join(rules), context=context,
            note=";".join(f"{k}={v}" for k, v in note.items()))


def window_of(cap, f, before_ns=200_000_000, after_ns=200_000_000):
    """The node's record of an own session: from just before its first frame
    to just after its last, on the capture clock."""
    return f"{cap.frames[f.nums[0] - 1].ns - before_ns}-{cap.frames[f.nums[-1] - 1].ns + after_ns}"


# The platform's own Telnet session with R1 (192.0.2.40:23), as C2 runs it
# and as kinds.py's own runs are built: QUI and ID at Level 0, ACC, the
# password at "Password: ?", SER 8 and QUI. R1's TID is GT-PCAP R1.
def own_telnet(cap, client, password, vlan=None):
    f = kinds.Flow(cap, client, kinds.host("192.0.2.40", 23), "telnet")
    f.conv.vlan = vlan
    f.open()
    out = {"banner": f.send(False, CRLF + kinds.TELNET_BANNER + CRLF + CRLF + b"=")}
    f.send(True, b"QUI" + CRLF)
    f.send(False, CRLF + b"=")
    f.send(True, b"ID" + CRLF)
    out["ident"] = f.send(False, CRLF + kinds.sel751_text("id-fig-7-38.txt") + b"=")
    f.send(True, b"ACC" + CRLF)
    f.send(False, CRLF + b"Password: ?")
    out["pw"] = f.send(True, password + CRLF)
    f.send(False, CRLF + b"751".ljust(42) + b"Date: 11/07/2025 Time: 20:00:00.000" + CRLF + b"GT-PCAP R1".ljust(42) +
           b"Time Source: Internal" + CRLF + CRLF + b"Level 1" + CRLF + b"=>")
    f.send(True, b"SER 8" + CRLF)
    # The SER report's header is this session's: one relay, one firmware (D2's B1 on #856).
    out["ser"] = f.send(False, CRLF + kinds.sel751_ser(b"751", b"GT-PCAP R1") + CRLF + b"=>")
    f.send(True, b"QUI" + CRLF)
    f.send(False, CRLF + b"=")
    f.close()
    out["flow"] = f
    return out


def telnet_rows(cap, t, password, first, own=True):
    """A Telnet flow's rows: flow (marked platform-own when it is the
    node's own session), service and identity at the capture's first Telnet
    session, insecure and the password's slot."""
    f = t["flow"]
    f.flow_row(note="platform-own" if own else "")
    if first:
        f.service_row([t["banner"]], version=kinds.TELNET_BANNER.decode())
        f.identity_row(t["banner"], "banner", kinds.TELNET_BANNER.decode())
        # The SER report's header shows the FID too, so the fid row lists it.
        for attribute, field, frames in (("fid", b"FID", [t["ident"], t["ser"]]), ("devid", b"DEVID", t["ident"]),
                                         ("partno", b"PARTNO", t["ident"])):
            f.identity_row(frames, attribute, kinds.id_value(field).decode())
    f.insecure_row("telnet", login="placed", attempts=1)
    assert slot(f, t["pw"], 0, len(password), "telnet-password") == password


# The platform's own SNMPv3 run on S1 (192.0.2.42:161): one GetRequest for
# sysDescr.0 and its response at authPriv, from a new node port each run, as
# kinds.py's snmp-v3-authpriv is built. S1's engine time advances with the
# capture clock (RFC 3414 section 2.2.2): kinds.TIME at the clock's origin,
# where part 1's SNMPv3 captures lie, and one more each second, in the
# request and in the response alike (D2's N1 on #862). The authentication
# parameters are kinds.py's 12 filler octets, a placeholder, not an HMAC.
CLOCK_ORIGIN_NS = synth.Clock().ns


def engine_time(cap):
    """S1's msgAuthoritativeEngineTime in the next frame the capture adds."""
    return kinds.TIME + (cap.clock.ns + cap.clock.step - CLOCK_ORIGIN_NS) // 1_000_000_000


def own_snmp(cap, port, label):
    f = kinds.Flow(cap, kinds.host("192.0.2.5", port), kinds.host("192.0.2.42", 161), "snmp", l4="udp")
    req = f.send(True, snmpber.v3_message(port, 7, kinds.ENGINE_ID, kinds.BOOTS, engine_time(cap), b"gt-v3-user",
                                          snmpber.octets(tlsrec.filler(label + ":request", 48))))
    agent_time = engine_time(cap)
    f.send(False, snmpber.v3_message(port, 3, kinds.ENGINE_ID, kinds.BOOTS, agent_time, b"gt-v3-user",
                                     snmpber.octets(tlsrec.filler(label + ":response", 64))))
    return f, req, agent_time


def snmp_rows(f, req, agent_time, first):
    f.flow_row(note="platform-own")
    if first:
        f.service_row([req], version="v3")
        # The engine ID is the agent's, from its response, f.data[1] (D4's B1 on #856).
        f.identity_row(f.data[1], "engine-id", kinds.ENGINE_ID.hex())
    f.encrypted_row(scheme="snmpv3", engine_id=kinds.ENGINE_ID.hex(), user="gt-v3-user", level="authPriv",
                    boots=kinds.BOOTS, time=agent_time)


def mbap(tid, unit, pdu):
    return struct.pack("!HHHB", tid, 0, len(pdu) + 1, unit) + pdu


READS = {3: (struct.pack("!BHH", 3, 0, 2), struct.pack("!BB", 3, 4) + struct.pack("!HH", 100, 200)),
         4: (struct.pack("!BHH", 4, 0, 2), struct.pack("!BB", 4, 4) + struct.pack("!HH", 300, 400)),
         "3b": (struct.pack("!BHH", 3, 40, 2), struct.pack("!BB", 3, 4) + struct.pack("!HH", 500, 600))}
WRITES = {6: (struct.pack("!BHH", 6, 10, 1234), struct.pack("!BHH", 6, 10, 1234)),
          16: (struct.pack("!BHHB", 16, 20, 2, 4) + struct.pack("!HH", 5, 6), struct.pack("!BHH", 16, 20, 2)),
          # 7Dh as a SEL-751 builds it (S22 Table E.30 and E.32): the control
          # word 0x0000, no control action (D4's choice on #862), and the
          # embedded 7Eh NOP with no data; the response's status word is FAST
          # STATUS 0, register 2100h (bit 3 of the control word, "Return Status
          # 0/1", is 0; Table E.35), its value 0x0000 the builder's.
          125: (bytes([0x7D, 0x00, 0x00, 0x7E]), bytes([0x7D, 0x00, 0x00, 0x7E]))}


class Modbus:
    """One Modbus/TCP connection to Q1, its transactions numbered from 1."""

    def __init__(self, cap, client, sport, isn=1000):
        self.f = kinds.Flow(cap, kinds.host(client, sport), kinds.host("192.0.2.43", 502), "modbus", isn=(isn, isn + 7))
        self.f.open()
        self.tid, self.first = 0, {}

    def call(self, code):
        req, resp = {**READS, **WRITES}[code]
        self.tid += 1
        n = self.f.send(True, mbap(self.tid, 1, req))
        self.f.send(False, mbap(self.tid, 1, resp))
        self.first.setdefault(req[0], n)
        return n

    def rows(self, service=False):
        f = self.f
        f.flow_row()
        if service:
            f.service_row([min(self.first.values())])
        for code, n in sorted(self.first.items(), key=lambda kv: kv[1]):
            f.cap.row("function", f, [n], **f.ends(), code=code, note="unit=1")
        f.insecure_row("modbus-tcp")


def http_status(cap, port):
    f = kinds.Flow(cap, kinds.host("192.0.2.60", port), kinds.host("192.0.2.40", 80), "http")
    f.open()
    f.send(True, kinds.http_message(b"GET /status HTTP/1.1", [(b"Host", b"192.0.2.40")]))
    resp = f.send(False, kinds.http_message(b"HTTP/1.1 200 OK", [(b"Server", kinds.SERVER_R1),
                                                                (b"Content-Type", b"text/html")], kinds.PAGE))
    f.close()
    return f, resp


def http_rows(f, resp, first):
    f.flow_row()
    if first:
        f.service_row([resp], version=kinds.SERVER_R1.decode())
        f.identity_row(resp, "http-server", kinds.SERVER_R1.decode())
    f.insecure_row("http-plain")


def series(name, seed, start_ns, seconds):
    """One series. Periods: W1 reads Q1 every 20 s (two blocks of function 3,
    in an order the seed sets), writes with 6 every 300 s and 16 every 600 s;
    M2 reads Q1 with 3 every 30 s and H2 with 4 every 60 s, each on one
    connection held all through; W1 reads R1's status page every 600 s on a
    new connection; the node runs its Telnet session on R1 every 900 s and
    its SNMPv3 run on S1 every 300 s, each on a new port."""
    rnd = random.Random(seed)
    cap = capture("r6-benign", name.split("-", 2)[2], f"the network's non-DNP3 benign traffic over "
                  f"{name.replace('r6-benign', 'dnp3')}'s window ({seconds} s from {start_ns}), seed {seed}")
    cap.clock = synth.Clock(start_ns=start_ns)
    events = []
    for actor, period, first in (("W1", 20, 1.0), ("M2", 30, 2.0), ("H2", 60, 3.0)):
        t = first + rnd.uniform(0, 1)
        events.append((t - 0.5, actor, "open"))
        while t < seconds - 5:
            events.append((t, actor, "read"))
            t += period + rnd.uniform(-0.5, 0.5)
    for k in range(1, int(seconds // 300)):
        events.append((k * 300 + 20 + rnd.uniform(0, 2), "W1", "write6"))
    for k in range(1, int(seconds // 600)):
        events.append((k * 600 + 170 + rnd.uniform(0, 2), "W1", "write16"))
        events.append((k * 600 + 50 + rnd.uniform(0, 5), "W1", "http"))
    for k in range(int(seconds // 900)):
        events.append((k * 900 + 100 + rnd.uniform(-30, 30), "node", "telnet"))
    for k in range(int(seconds // 300)):
        events.append((k * 300 + 60 + rnd.uniform(-5, 5), "node", "snmp"))
    events.sort(key=lambda e: e[0])
    held, own_t, own_s, webs, password = {}, [], [], [], b"G1r6Telnet" + name.split("-")[-1].encode()
    order = ["3", "3b"]
    for t, actor, what in events:
        cap.clock.ns = max(cap.clock.ns, start_ns + int(t * 1e9))
        if what == "open":
            ip = {"W1": "192.0.2.60", "M2": "192.0.2.11", "H2": "192.0.2.62"}[actor]
            held[actor] = Modbus(cap, ip, rnd.randrange(49152, 65535), isn=rnd.randrange(1, 1 << 30))
        elif what == "read" and actor == "W1":
            rnd.shuffle(order)
            for code in order:
                held["W1"].call(3 if code == "3" else "3b")
        elif what == "read":
            held[actor].call(3 if actor == "M2" else 4)
        elif what == "write6":
            held["W1"].call(6)
        elif what == "write16":
            held["W1"].call(16)
        elif what == "http":
            webs.append(http_status(cap, rnd.randrange(49152, 65535)))
        elif what == "telnet":
            own_t.append(own_telnet(cap, kinds.host("192.0.2.5", rnd.randrange(49152, 65535)), password))
        elif what == "snmp":
            port = rnd.randrange(49152, 65535)
            own_s.append(own_snmp(cap, port, f"{name}:{len(own_s)}") + (port,))
    for actor, m in held.items():
        m.f.close()
    for i, actor in enumerate(("W1", "M2", "H2")):
        held[actor].rows(service=i == 0)
    for i, (f, resp) in enumerate(webs):
        http_rows(f, resp, i == 0)
    for i, t in enumerate(own_t):
        telnet_rows(cap, t, password, i == 0)
    for i, (f, req, agent_time, port) in enumerate(own_s):
        snmp_rows(f, req, agent_time, i == 0)
    for t in own_t:
        f = t["flow"]
        case_row(cap, f, f.nums, [], "own-session-window", window=window_of(cap, f), in_window="all",
                 local=f"192.0.2.5:{f.client.port}", endpoint="192.0.2.40:23/tcp", connected="true")
    for f, req, _, port in own_s:
        case_row(cap, f, f.nums, [], "own-session-window", window=window_of(cap, f), in_window="all",
                 local=f"192.0.2.5:{port}", endpoint="192.0.2.42:161/udp", connected="true")
    return cap


def cases():
    return [series(f"r6-benign-{n.split('-')[1]}", seed, start, secs)
            for n, (seed, start, secs) in dnp3_cases.SERIES.items()]
