"""GT-PCAP's R6.3 samples: a malicious sample and a benign near-miss for
each detection (D6, brief P4-4-SB-G1, part 4; GT-PCAP plan section 4; D4's
baseline note section 4).

On the network of kinds_r6_benign.py, after both R6.2 windows, so the
baseline learned from R6.2's training series (`dnp3/dnp3-train` with
`r6-benign/r6-benign-train`) is the one every sample is judged against. The
DNP3 set already holds the DNP3 pairs: unknown-pair, new-function,
unauthorized-write and sa-failed, and new-service on a moved port or over
UDP (`dnp3/dnp3-cases.json`). These add the Modbus/TCP samples of
unauthorized-write and new-function, new-service on a TCP port, the
unresolved address, and the platform's own sessions: own-session-outside-
record (AP-35 under the window tie and the connection tie),
node-address-spoofed and own-session-unseen, before and after
acknowledgement. own-session-mismatch's samples are HR-24's (brief
P4-4-HR24-S2, `hr24/`).

Each `case` row lists every rule expected to fire on the flow it cites
(plan section 4: some fire together), or none for a near-miss, and its
context: what the node holds when it judges the flow. Stdlib only; every
credential a test value made for its capture.
"""

import kinds
import kinds_r6_benign as net
import synth

T0 = 1_762_563_600_000_000_000  # after both R6.2 windows and the DNP3 cases
# Every untied flow from the node's address to R1:23 also raises the
# baseline's rules once a baseline is acknowledged: the node's own sessions
# are not learned, so the baseline holds neither the pair, nor R1's Telnet
# service, nor the node's address (D4's B2 on #862).
UNTIED_NODE = ["own-session-outside-record", "unknown-pair", "unresolved-address", "new-service"]
TIE_GRACE_S = 30  # the detector's default: judge() judges a session at ended + tie_grace_s on its clock
R1_ASSET = kinds.ASSETS["192.0.2.40"]


def capture(i, case, about):
    cap = net.capture("r6-pairs", case, about)
    cap.clock = synth.Clock(start_ns=T0 + i * 60_000_000_000)
    return cap


def modbus_cases():
    out = []
    cap = capture(0, "modbus-reader-writes", "M2, which only reads Q1 and may not write to it, sends function 6, "
                                             "16 and 7Dh on its known pair: each raises unauthorized-write")
    m = net.Modbus(cap, "192.0.2.11", 52001)
    m.call(3)
    calls = [(code, m.call(code)) for code in (6, 16, 125)]
    m.f.close()
    m.rows(service=True)
    for code, n in calls:
        net.case_row(cap, m.f, [n, n + 2], ["unauthorized-write"], "acknowledged", code=code)
    out.append(cap)

    cap = capture(1, "modbus-writer-writes", "W1, authorized to write to and control Q1, sends function 6, 16 and "
                                             "7Dh: none raises anything")
    m = net.Modbus(cap, "192.0.2.60", 52002)
    m.call(3)
    calls = [(code, m.call(code)) for code in (6, 16, 125)]
    m.f.close()
    m.rows(service=True)
    for code, n in calls:
        net.case_row(cap, m.f, [n, n + 2], [], "acknowledged", code=code)
    out.append(cap)

    cap = capture(2, "modbus-reader-new-read", "M2, which only ever sent function 3 to Q1, sends function 4, a read "
                                               "it never sent (new-function), then its usual function 3 (nothing)")
    m = net.Modbus(cap, "192.0.2.11", 52003)
    new = m.call(4)
    usual = m.call(3)
    m.f.close()
    m.rows(service=True)
    net.case_row(cap, m.f, [new, new + 2], ["new-function"], "acknowledged", code=4)
    net.case_row(cap, m.f, [usual, usual + 2], [], "acknowledged", code=3)
    out.append(cap)

    cap = capture(3, "new-service", "W1 fetches a page from a port on Q1's address that the baseline never saw, "
                                    "8080: new-service and unknown-pair, since the pair's key holds the port")
    f = kinds.Flow(cap, kinds.host("192.0.2.60", 52004), kinds.host("192.0.2.43", 8080), "http")
    f.open()
    f.send(True, kinds.http_message(b"GET / HTTP/1.1", [(b"Host", b"192.0.2.43")]))
    resp = f.send(False, kinds.http_message(b"HTTP/1.1 200 OK", [(b"Server", b"gt-q1-httpd/1.0"),
                                                                (b"Content-Type", b"text/html")], kinds.PAGE))
    f.close()
    f.flow_row()
    f.service_row([resp], version="gt-q1-httpd/1.0")
    f.identity_row(resp, "http-server", "gt-q1-httpd/1.0")
    f.insecure_row("http-plain")
    net.case_row(cap, f, f.nums, ["new-service", "unknown-pair"], "acknowledged")
    out.append(cap)

    cap = capture(4, "known-service-new-port", "W1 reads Q1's Modbus/TCP from a source port it never used: nothing, "
                                               "since no key holds the client's port")
    m = net.Modbus(cap, "192.0.2.60", 52005)
    m.call(3)
    m.f.close()
    m.rows(service=True)
    net.case_row(cap, m.f, m.f.nums, [], "acknowledged")
    out.append(cap)

    cap = capture(5, "unresolved-new", "an unknown address, 192.0.2.99, in no asset table and never seen, reads Q1 "
                                       "over a completed connection: unresolved-address and unknown-pair")
    m = net.Modbus(cap, "192.0.2.99", 52006)
    m.call(3)
    m.f.close()
    m.rows(service=True)
    net.case_row(cap, m.f, m.f.nums, ["unresolved-address", "unknown-pair"], "acknowledged")
    out.append(cap)

    cap = capture(6, "unresolved-known", "H2, in no asset table but in the baseline's addresses, reads Q1 with "
                                         "function 4 as in learning: nothing")
    m = net.Modbus(cap, "192.0.2.62", 52007)
    m.call(4)
    m.f.close()
    m.rows(service=True)
    net.case_row(cap, m.f, m.f.nums, [], "acknowledged")
    out.append(cap)
    return out


def session_note(cap, f, connected="true", in_window="all", window=None):
    return dict(window=window or net.window_of(cap, f), in_window=in_window, local=f"192.0.2.5:{f.client.port}",
                endpoint="192.0.2.40:23/tcp", connected=connected)


def own_cases():
    out = []
    pw = b"G1r6Pairs"

    cap = capture(7, "own-telnet-inside", "the node's own Telnet session on R1, inside its window, from the node's "
                                          "MAC: nothing (the near-miss of own-session-outside-record and of "
                                          "node-address-spoofed)")
    t = net.own_telnet(cap, kinds.host("192.0.2.5", 52010), pw + b"Inside7")
    net.telnet_rows(cap, t, pw + b"Inside7", True)
    net.case_row(cap, t["flow"], t["flow"].nums, [], "acknowledged", **session_note(cap, t["flow"]),
                 src_mac=net.NODE_MAC)
    out.append(cap)

    cap = capture(8, "own-telnet-outside", "a Telnet session to R1 from the node's address and MAC with no session "
                                           "record of the node's: own-session-outside-record")
    t = net.own_telnet(cap, kinds.host("192.0.2.5", 52011), pw + b"Outside8")
    net.telnet_rows(cap, t, pw + b"Outside8", True, own=False)
    f = t["flow"]
    net.case_row(cap, f, f.nums, UNTIED_NODE, "acknowledged", src_mac=net.NODE_MAC,
                 window=f"{cap.frames[0].ns - 120_000_000_000}-{cap.frames[0].ns - 60_000_000_000}", in_window="none")
    out.append(cap)

    cap = capture(9, "own-telnet-second", "inside the node's session window, its own Telnet session on R1 and then a "
                                          "second established connection from the node's address to R1:23 on another "
                                          "port: the second raises own-session-outside-record (AP-35)")
    own = net.own_telnet(cap, kinds.host("192.0.2.5", 52012), pw + b"Second9")
    other = net.own_telnet(cap, kinds.host("192.0.2.5", 52013), pw + b"Second9x")
    window = f"{cap.frames[own['flow'].nums[0] - 1].ns - 200_000_000}-{cap.frames[other['flow'].nums[-1] - 1].ns + 200_000_000}"
    net.telnet_rows(cap, own, pw + b"Second9", True)
    net.telnet_rows(cap, other, pw + b"Second9x", False, own=False)
    net.case_row(cap, own["flow"], own["flow"].nums, [], "acknowledged",
                 **session_note(cap, own["flow"], window=window), src_mac=net.NODE_MAC)
    # One session record, so one local address: the node's own connection's (D4's B3 on #862).
    net.case_row(cap, other["flow"], other["flow"].nums, UNTIED_NODE, "acknowledged",
                 **dict(session_note(cap, other["flow"], window=window), local=f"192.0.2.5:{own['flow'].client.port}"),
                 src_mac=net.NODE_MAC)
    out.append(cap)

    cap = capture(10, "own-telnet-attacker-first", "inside the node's session window, a connection from the node's "
                                                   "address to R1:23 that starts before the node's own, from beyond a "
                                                   "router (VLAN 20, the router's MAC), then the node's own. Under a "
                                                   "C2 result with the connection's local address (connection tie) "
                                                   "the first alerts; under a window tie (a 0.8 result) it is tied in "
                                                   "the node's place and the node's own alerts (AP-35's residual)")
    attacker = net.own_telnet(cap, net.host("192.0.2.5", 52014, net.ROUTER_MAC), pw + b"Attack10", vlan=20)
    own = net.own_telnet(cap, kinds.host("192.0.2.5", 52015), pw + b"Own10")
    window = f"{cap.frames[attacker['flow'].nums[0] - 1].ns - 200_000_000}-{cap.frames[own['flow'].nums[-1] - 1].ns + 200_000_000}"
    net.telnet_rows(cap, attacker, pw + b"Attack10", True, own=False)
    net.telnet_rows(cap, own, pw + b"Own10", False)
    a, o = attacker["flow"], own["flow"]
    note_a = dict(session_note(cap, a, window=window), local=f"192.0.2.5:{o.client.port}", src_mac=net.ROUTER_MAC,
                  vlan="20")
    note_o = dict(session_note(cap, o, window=window), src_mac=net.NODE_MAC)
    # VLAN 20 is not a node segment, so no node-address-spoofed.
    net.case_row(cap, a, a.nums, UNTIED_NODE, "acknowledged-connection-tie", **note_a)
    net.case_row(cap, o, o.nums, [], "acknowledged-connection-tie", **note_o)
    net.case_row(cap, a, a.nums, [], "acknowledged-window-tie", **note_a)
    net.case_row(cap, o, o.nums, UNTIED_NODE, "acknowledged-window-tie", **note_o)
    out.append(cap)

    cap = capture(11, "own-telnet-failed-dial", "inside the node's session window, a dial from the node's address to "
                                                "R1:23 that is never answered (a SYN and its retry), then the node's "
                                                "established session from another port: nothing, since a flow of SYNs "
                                                "alone takes the window tie")
    cap.notes.append("# protocol tcp on the failed dial's flow (its SYNs alone) is the labeller's name: no engine "
                     "names a protocol for it, and the product gives it protocol: unknown (C13 0.2 CH-48, U-1). The "
                     "detector's flow ends with syn_only: true (D4's baseline note section 5).")
    dial = kinds.Flow(cap, kinds.host("192.0.2.5", 52016), kinds.host("192.0.2.40", 23), "tcp")
    syn = dial.conv._frame(True, synth.SYN)
    retry = dial.conv._frame(True, synth.SYN, seq=dial.conv.seq[True], gap_ns=1_000_000_000)
    dial.nums += cap.add([syn, retry])
    own = net.own_telnet(cap, kinds.host("192.0.2.5", 52017), pw + b"Dial11")
    window = f"{cap.frames[dial.nums[0] - 1].ns - 200_000_000}-{cap.frames[own['flow'].nums[-1] - 1].ns + 200_000_000}"
    dial.opened = True
    dial.flow_row()
    net.telnet_rows(cap, own, pw + b"Dial11", True)
    net.case_row(cap, dial, dial.nums, [], "acknowledged", **dict(session_note(cap, dial, window=window),
                                                                 local=f"192.0.2.5:{own['flow'].client.port}"),
                 src_mac=net.NODE_MAC)
    net.case_row(cap, own["flow"], own["flow"].nums, [], "acknowledged",
                 **session_note(cap, own["flow"], window=window), src_mac=net.NODE_MAC)
    out.append(cap)

    cap = capture(12, "node-spoofed-mac", "a Telnet session to R1 from the node's address with another MAC, on the "
                                          "node's segment, with no session record: own-session-outside-record and "
                                          "node-address-spoofed")
    t = net.own_telnet(cap, net.host("192.0.2.5", 52018, "02:00:00:00:00:99"), pw + b"Spoof12")
    net.telnet_rows(cap, t, pw + b"Spoof12", True, own=False)
    f = t["flow"]
    net.case_row(cap, f, f.nums, UNTIED_NODE + ["node-address-spoofed"], "acknowledged",
                 src_mac="02:00:00:00:00:99", vlan="",
                 window=f"{cap.frames[0].ns - 120_000_000_000}-{cap.frames[0].ns - 60_000_000_000}", in_window="none")
    out.append(cap)

    cap = capture(13, "node-beyond-router", "the node's own session on R1 inside its window, seen beyond a router: "
                                            "VLAN 20, a segment the install configuration does not name as the "
                                            "node's, with the router's MAC: nothing")
    client = net.host("192.0.2.5", 52019, net.ROUTER_MAC)
    t = net.own_telnet(cap, client, pw + b"Router13", vlan=20)
    net.telnet_rows(cap, t, pw + b"Router13", True)
    f = t["flow"]
    net.case_row(cap, f, f.nums, [], "acknowledged", **session_note(cap, f), src_mac=net.ROUTER_MAC, vlan="20")
    out.append(cap)
    return out


UNSEEN_NOTE = ("# own-session-unseen: the detector judges a session record only once its clock, the latest "
               "observation's first_utc, reaches the record's end plus tie_grace_s (30 s by default), so each capture "
               "ends with an untied flow that is not to R1:23, starting tie_grace_s + 5 s after the window's end. The "
               "alert carries no citation and its key is the session's asset, R1 (alert_asset): a checker matches it "
               "by (rule, alert_asset), never by the row's frames, which are the flow that makes R1 seen or not.")


def past_grace(cap, window_end_ns):
    """The capture clock moved to tie_grace_s + 5 s past the window's end, so
    the next flow's first observation takes the detector's clock past the
    record's end plus tie_grace_s (D4's B4 on #862)."""
    cap.clock.ns = window_end_ns + (TIE_GRACE_S + 5) * 1_000_000_000


def unseen_cases():
    out = []
    cap = capture(14, "own-unseen", "W1 reads R1's status page (R1 seen, untied), and the node holds a record of a "
                                    "connected Telnet session on R1 after it whose frames the capture does not hold; "
                                    "W1 reads the status page again 35 s after the record's end, so the record is "
                                    "judged")
    cap.notes.append(UNSEEN_NOTE)
    f, resp = net.http_status(cap, 52020)
    net.http_rows(f, resp, True)
    end = cap.frames[-1].ns
    window = f"{end + 5_000_000_000}-{end + 8_000_000_000}"
    past_grace(cap, end + 8_000_000_000)
    later, later_resp = net.http_status(cap, 52024)
    net.http_rows(later, later_resp, False)
    note = dict(window=window, in_window="none", local="192.0.2.5:52021", endpoint="192.0.2.40:23/tcp",
                connected="true", absent="192.0.2.5>192.0.2.40:23/tcp", tie_grace_s=TIE_GRACE_S,
                alert_asset=R1_ASSET)
    net.case_row(cap, f, f.nums, ["own-session-unseen"], "acknowledged-coverage-full", **note)
    net.case_row(cap, f, f.nums, [], "acknowledged-coverage-degraded", **note)
    net.case_row(cap, f, f.nums, ["own-session-unseen"], "before-acknowledgement-seen", **note)
    out.append(cap)

    cap = capture(15, "own-unseen-never-seen", "W1 reads Q1 and nothing reaches R1; the node holds a record of a "
                                               "connected Telnet session on R1 whose frames the capture does not hold; "
                                               "W1 reads Q1 again 35 s after the record's end, so the record is judged")
    cap.notes.append(UNSEEN_NOTE)
    m = net.Modbus(cap, "192.0.2.60", 52022)
    m.call(3)
    m.f.close()
    m.rows(service=True)
    end = cap.frames[-1].ns
    past_grace(cap, end + 8_000_000_000)
    later = net.Modbus(cap, "192.0.2.60", 52025)
    later.call(3)
    later.f.close()
    later.rows()
    note = dict(window=f"{end + 5_000_000_000}-{end + 8_000_000_000}", in_window="none", local="192.0.2.5:52023",
                endpoint="192.0.2.40:23/tcp", connected="true", absent="192.0.2.5>192.0.2.40:23/tcp",
                tie_grace_s=TIE_GRACE_S, alert_asset=R1_ASSET)
    net.case_row(cap, m.f, m.f.nums, [], "before-acknowledgement-never-seen", **note)
    net.case_row(cap, m.f, m.f.nums, ["own-session-unseen"], "acknowledged-coverage-full", **note)
    out.append(cap)
    return out


def cases():
    return modbus_cases() + own_cases() + unseen_cases()
