"""GT-PCAP's `seen-not-decoded` labels (D6, brief P4-4-SB-G1, part 3; GT-PCAP
plan sections 2A and 2C; D1 on #856, recorded in D4-141).

Traffic the first sensor is not expected to decode, so that R6.1's
statement of what it decodes is checked against traffic (C13 0.1's kind
`undecoded`; C13 0.2's CH-48 and its test U-1): IEC 60870-5-104, MMS (IEC
61850 client-server over ISO on TCP 102), GOOSE (IEC 61850, EtherType
0x88B8) and the OT SDN discovery frame an uncommissioned SEL-2731 or
SEL-2741 publishes (LLDP-structured, EtherType 0x88CC; S30 p. 5).

Synthesized here, as kinds.py's sets are, on documentation addresses only
(RFC 5737) and locally administered MACs, and from no public capture: the
public IEC 104, MMS and GOOSE captures would bring their own addresses into
the labels (D1 on #856). Every frame is built from the standards' layouts
as this file states them; IEC 60870-5-104, IEC 61850-8-1 and ISO 8823 are
not held, so each layout is `inference` checked only by tshark's dissectors
(a6-gt-pcap's kinds job), which must read every frame as its protocol with
nothing malformed.

The rows: a `flow` per IP conversation, and one `seen-not-decoded` row per
key C13 0.1 section 4.1 gives `undecoded`: for IP, the server's address,
`l4` and port, with `basis=none` (CH-48: the agent infers no protocol from a
port); for layer 2, the source MAC and the EtherType, with
`basis=ethertype`. A seen-not-decoded row lists every frame of its key that
tshark decodes as the protocol. No `service` row: plan section 2A keeps
these out of `service` until a decoder is briefed. The `protocol` column
(iec104, mms, goose, lldp) is the labeller's name, read by tshark, not the
token the product must give: a correct first sensor gives each IP flow here
`protocol: unknown` and one `undecoded` record with `basis: none` (CH-48,
U-1), and the GOOSE and OT SDN frames an `undecoded` record keyed by
EtherType (D4's N1 on #861).
"""

import struct

import kinds
import snmpber
import synth
from gtlabel import COLUMNS

tlv = snmpber.tlv

ASSETS = {
    "192.0.2.44": "6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a44",  # U1, an RTU: IEC 104 on 2404
    "192.0.2.45": "6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a45",  # P1, an IEC 61850 IED: MMS on 102, a GOOSE publisher
    "192.0.2.46": "6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a46",  # X1, an OT SDN switch, not commissioned
    "192.0.2.61": "6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a61",  # H1, an HMI: IEC 104 and MMS client
}
NAMES = {"192.0.2.44": "U1", "192.0.2.45": "P1", "192.0.2.46": "X1", "192.0.2.61": "H1"}
MAC_OWNER = {"02:00:00:00:00:45": "192.0.2.45", "02:00:00:00:00:46": "192.0.2.46"}
NOTES = [
    "# seen-not-decoded: one row per C13 0.1 section 4.1 undecoded key. IP: src and dst are the client and the "
    "server, the key the server's address, l4 and port, basis=none (C13 0.2 CH-48). Layer 2: src and dst are the "
    "MACs, l4 empty, the key the source MAC and the ethertype, basis=ethertype; its asset is the source MAC's owner "
    "in this table (C1 holds no MAC). frames: every frame of the key tshark decodes as the protocol. No service "
    "rows (plan section 2A).",
    "# protocol (iec104, mms, goose, lldp) is the labeller's name, read by tshark, not the token the product must "
    "give: a correct first sensor gives each IP flow here protocol: unknown and one undecoded record with basis: "
    "none (C13 0.2 CH-48, U-1), and the GOOSE and OT SDN frames an undecoded record keyed by EtherType.",
]


def capture(case, about):
    cap = kinds.Capture("undecoded", case, about)
    cap.assets, cap.names, cap.notes = ASSETS, NAMES, list(NOTES)
    return cap


def undecoded_row(f, nums):
    f.cap.row("seen-not-decoded", f, nums, **f.ends(), note="basis=none")


def l2_row(cap, nums, src, dst, protocol, ethertype):
    r = dict.fromkeys(COLUMNS, "")
    r.update(kind="seen-not-decoded", src=src, dst=dst, protocol=protocol, asset=ASSETS[MAC_OWNER[src]],
             frames=",".join(map(str, nums)), frame_sha256=cap.hashes(nums),
             note=f"ethertype=0x{ethertype:04x};basis=ethertype")
    cap.rows.append([str(r[c]) for c in COLUMNS])


# IEC 60870-5-104 on TCP 2404: H1 starts data transfer on U1, sends a
# general interrogation, and U1 confirms it, sends one short floating-point
# measurement and terminates it; H1 acknowledges. The APCI, ASDU header (COT
# two octets, common address two, IOA three) and the type IDs are the
# standard's defaults as tshark reads them; the standard is not held.
def apci_i(ns, nr, asdu):
    return bytes([0x68, 4 + len(asdu)]) + struct.pack("<HH", ns << 1, nr << 1) + asdu


def asdu(type_id, cot, ioa, element):
    return bytes([type_id, 1]) + struct.pack("<BBH", cot, 0, 1) + ioa.to_bytes(3, "little") + element


def iec104():
    cap = capture("iec104", "IEC 60870-5-104 on TCP 2404 from H1 to U1: STARTDT, a general interrogation, its "
                            "confirmation, one measured value (M_ME_NC_1), its termination and an S-format ack")
    f = kinds.Flow(cap, kinds.host("192.0.2.61", 41800), kinds.host("192.0.2.44", 2404), "iec104")
    f.open()
    sent = [f.send(True, b"\x68\x04\x07\x00\x00\x00"),  # STARTDT act
            f.send(False, b"\x68\x04\x0b\x00\x00\x00"),  # STARTDT con
            f.send(True, apci_i(0, 0, asdu(100, 6, 0, b"\x14"))),  # C_IC_NA_1, act, QOI 20
            f.send(False, apci_i(0, 1, asdu(100, 7, 0, b"\x14"))),  # actcon
            f.send(False, apci_i(1, 1, asdu(13, 20, 1, struct.pack("<f", 1.0) + b"\x00"))),  # M_ME_NC_1, inrogen
            f.send(False, apci_i(2, 1, asdu(100, 10, 0, b"\x14"))),  # actterm
            f.send(True, b"\x68\x04\x01\x00\x06\x00")]  # S-format, N(R) 3
    f.close()
    f.flow_row()
    undecoded_row(f, sent)
    return cap


# MMS on TCP 102: H1 connects to P1 through TPKT (RFC 1006), COTP class 0,
# an ISO session CONNECT and ACCEPT, presentation CP and CPA, and ACSE AARQ
# and AARE carrying MMS initiate-Request and initiate-Response; then one
# Identify request and its response in session data transfer. The OIDs are
# MMS's abstract syntax 1.0.9506.2.1 and application context 1.0.9506.2.3,
# ACSE's 2.2.1.0.1 and BER's 2.1.1; the AP titles are 1.1.1.999 forms.
def tpkt(cotp):
    return struct.pack("!BBH", 3, 0, 4 + len(cotp)) + cotp


COTP_CR = bytes.fromhex("11e00000000100c0010dc2020001c1020001")
COTP_CC = bytes.fromhex("11d00001000100c0010dc2020001c1020001")
COTP_DT = b"\x02\xf0\x80"
INIT_DETAIL = bytes.fromhex("800300fde8" "810105" "820105" "83010a") + \
    tlv(0xA4, bytes.fromhex("800101") + bytes.fromhex("810305f100") + bytes.fromhex("820c03ee1c00000408000079ef18"))
MMS_CTX = bytes.fromhex("28ca220203")
TRANSFER = tlv(0x30, snmpber.oid("2.1.1"))


def external(pdu):
    return tlv(0xBE, tlv(0x28, snmpber.integer(3) + tlv(0xA0, pdu)))


def fully_encoded(ctx, pdu):
    return tlv(0x61, tlv(0x30, snmpber.integer(ctx) + tlv(0xA0, pdu)))


def mms():
    cap = capture("mms", "MMS on TCP 102 from H1 to P1: COTP connection, session CONNECT and ACCEPT with presentation "
                         "CP and CPA, ACSE AARQ and AARE with MMS initiate-Request and initiate-Response, then an "
                         "Identify request and response")
    f = kinds.Flow(cap, kinds.host("192.0.2.61", 41801), kinds.host("192.0.2.45", 102), "mms")
    f.open()
    aarq = tlv(0x60, tlv(0xA1, tlv(0x06, MMS_CTX)) + tlv(0xA2, snmpber.oid("1.1.1.999.1")) +
               tlv(0xA3, snmpber.integer(12)) + tlv(0xA6, snmpber.oid("1.1.1.999")) + tlv(0xA7, snmpber.integer(12)) +
               external(tlv(0xA8, INIT_DETAIL)))
    cp = tlv(0x31, tlv(0xA0, b"\x80\x01\x01") + tlv(0xA2, tlv(0x81, b"\x00\x00\x00\x01") + tlv(0x82, b"\x00\x00\x00\x01") +
             tlv(0xA4, tlv(0x30, snmpber.integer(1) + snmpber.oid("2.2.1.0.1") + TRANSFER) +
                 tlv(0x30, snmpber.integer(3) + snmpber.oid("1.0.9506.2.1") + TRANSFER)) +
             fully_encoded(1, aarq)))
    cn = b"\x05\x06\x13\x01\x00\x16\x01\x02" + b"\x14\x02\x00\x02" + b"\x33\x02\x00\x01" + b"\x34\x02\x00\x01" + \
        bytes([0xC1, len(cp)]) + cp
    aare = tlv(0x61, tlv(0xA1, tlv(0x06, MMS_CTX)) + tlv(0xA2, snmpber.integer(0)) +
               tlv(0xA3, tlv(0xA1, snmpber.integer(0))) + tlv(0xA4, snmpber.oid("1.1.1.999")) +
               tlv(0xA5, snmpber.integer(12)) + external(tlv(0xA9, INIT_DETAIL)))
    result = tlv(0x30, b"\x80\x01\x00" + tlv(0x81, bytes.fromhex("5101")))
    cpa = tlv(0x31, tlv(0xA0, b"\x80\x01\x01") + tlv(0xA2, tlv(0x83, b"\x00\x00\x00\x01") +
              tlv(0xA5, result + result) + fully_encoded(1, aare)))
    ac = b"\x05\x06\x13\x01\x00\x16\x01\x02" + b"\x14\x02\x00\x02" + b"\x34\x02\x00\x01" + bytes([0xC1, len(cpa)]) + cpa
    identify = tlv(0xA0, snmpber.integer(1) + b"\x82\x00")
    ident = tlv(0xA1, snmpber.integer(1) + tlv(0xA2, tlv(0x80, b"GT-PCAP test vendor") + tlv(0x81, b"GT-IED-P1") +
                                                tlv(0x82, b"1.0")))
    dt = b"\x01\x00\x01\x00"  # session Give Tokens and Data Transfer, each with no parameters
    sent = [f.send(True, tpkt(COTP_CR)), f.send(False, tpkt(COTP_CC)),
            f.send(True, tpkt(COTP_DT + bytes([0x0D, len(cn)]) + cn)),
            f.send(False, tpkt(COTP_DT + bytes([0x0E, len(ac)]) + ac)),
            f.send(True, tpkt(COTP_DT + dt + fully_encoded(3, identify))),
            f.send(False, tpkt(COTP_DT + dt + fully_encoded(3, ident)))]
    f.close()
    f.flow_row()
    undecoded_row(f, sent[2:])
    return cap


# GOOSE: P1 publishes to 01:0C:CD:01:00:01, an address in IEC 61850-8-1's
# GOOSE multicast range: a state change (stNum 1) repeated twice, then a
# second change (stNum 2) with its own `t`, untagged. The data set is empty
# (numDatSetEntries 0), which no publisher sends: it is a workaround for the
# pinned tshark 4.2.2, whose GOOSE dissector fails an assertion
# (packet-goose.c:717, "recursion_depth <= 100") on the first element of a
# valid data set of two booleans, so it could read no frame whole
# (a6-gt-pcap's kinds job on #861 at 945abf3f). The frames serve only the
# (source MAC, EtherType) key, never a GOOSE decode or length expectation.
GOOSE_DST = "01:0c:cd:01:00:01"


def goose_pdu(st, sq, t_s, t_ns=0):
    """t is the time of the last state change, t_s seconds and t_ns
    nanoseconds, in UtcTime's 24-bit fraction, with quality 0x0a."""
    utc = struct.pack("!I", t_s) + (t_ns * (1 << 24) // 1_000_000_000).to_bytes(3, "big") + b"\x0a"
    pdu = tlv(0x61, tlv(0x80, b"GTP1LD0/LLN0$GO$gcb01") + tlv(0x81, b"\x07\xd0") + tlv(0x82, b"GTP1LD0/LLN0$GooseDS") +
              tlv(0x83, b"GTP1_GOOSE1") + tlv(0x84, utc) + tlv(0x85, bytes([st])) + tlv(0x86, bytes([sq])) +
              tlv(0x87, b"\x00") + tlv(0x88, b"\x01") + tlv(0x89, b"\x00") + tlv(0x8A, b"\x00") + tlv(0xAB, b""))
    return struct.pack("!HHHH", 1, 8 + len(pdu), 0, 0) + pdu


def goose():
    cap = capture("goose", "GOOSE from P1 to 01:0C:CD:01:00:01: a state change, two repetitions, a second change "
                           "with its own t. The data set is empty, which no publisher sends: a workaround for tshark "
                           "4.2.2's assertion on a valid two-boolean data set (945abf3f). The frames serve only the "
                           "(source MAC, EtherType) key")
    clock = synth.Clock()
    t = 1_762_545_600
    # Each change is 1 ms before its first frame: the clock's default step
    # puts the first frame at 1 ms, and the gaps the second change's at 507 ms.
    for st, sq, gap, t_ns in ((1, 0, None, 0), (1, 1, 2_000_000, 0), (1, 2, 4_000_000, 0),
                              (2, 0, 500_000_000, 506_000_000)):
        cap.add([kinds.pcapfile.Frame(clock.tick(gap), synth.eth(GOOSE_DST, "02:00:00:00:00:45", 0x88B8,
                                                                goose_pdu(st, sq, t, t_ns)))])
    l2_row(cap, [1, 2, 3, 4], "02:00:00:00:00:45", GOOSE_DST, "goose", 0x88B8)
    return cap


# The OT SDN discovery frame. S30 p. 5 says only that an uncommissioned OT SDN
# switch publishes an OpenFlow discovery packet every few seconds, structured
# by LLDP, announcing the switch and giving its default IP address (in
# 192.168.0.0/16 on the in-band ports). Its TLVs are not documented, so this
# is LLDP's three mandatory TLVs, a system name and one management address
# TLV, with 192.0.2.46 standing in for the default address; three frames 3 s
# apart, to LLDP's nearest-bridge address.
LLDP_DST = "01:80:c2:00:00:0e"


def lldp_tlv(t, value):
    return struct.pack("!H", (t << 9) | len(value)) + value


def otsdn_frame():
    return (lldp_tlv(1, b"\x04" + synth.mac("02:00:00:00:00:46")) + lldp_tlv(2, b"\x071") +
            lldp_tlv(3, b"\x00\x78") + lldp_tlv(5, b"gt-otsdn-x1") +
            lldp_tlv(8, b"\x05\x01" + synth.ip4("192.0.2.46") + b"\x02" + struct.pack("!I", 1) + b"\x00") +
            lldp_tlv(0, b""))


def otsdn():
    cap = capture("otsdn-discovery", "the discovery frame an uncommissioned OT SDN switch, X1, publishes: LLDP with "
                                     "a management address standing in for its default IP (S30 p. 5); three frames "
                                     "3 s apart")
    clock = synth.Clock()
    for i in range(3):
        cap.add([kinds.pcapfile.Frame(clock.tick(None if i == 0 else 3_000_000_000),
                                      synth.eth(LLDP_DST, "02:00:00:00:00:46", 0x88CC, otsdn_frame()))])
    l2_row(cap, [1, 2, 3], "02:00:00:00:00:46", LLDP_DST, "lldp", 0x88CC)
    return cap


def cases():
    return [iec104(), mms(), goose(), otsdn()]
