"""BER encoding of SNMP messages for GT-PCAP's snmp/ cases (D6, P4-4-SB-G1).

Stdlib only, and shared with no product code (GT-PCAP plan section 1). It
writes SNMPv1 and v2c messages (RFC 1157, RFC 3416) and SNMPv3 messages
with the User-based Security Model's header (RFC 3412 section 6, RFC 3414
section 2.4). Nothing here authenticates or encrypts: an SNMPv3 message's
authentication and privacy parameters and its encrypted PDU are filler
bytes, so only the header a passive sensor reads in clear is real (plan
section 2B). Every function returns the encoded bytes and, where a caller
needs to place a slot, the offset of a value inside them.
"""

import struct

GET, RESPONSE, TRAP2, REPORT = 0xA0, 0xA2, 0xA7, 0xA8


def tlv(tag, content):
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = bytes([0x81, n])
    else:
        length = bytes([0x82]) + struct.pack("!H", n)
    return bytes([tag]) + length + content


def integer(v):
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True)
    return tlv(0x02, b)


def octets(b):
    return tlv(0x04, b)


def null():
    return b"\x05\x00"


def oid(dotted):
    parts = [int(x) for x in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


def seq(*parts):
    return tlv(0x30, b"".join(parts))


def pdu(tag, request_id, varbinds):
    """A PDU with error-status and error-index 0. varbinds: (oid, encoded value)."""
    return tlv(tag, integer(request_id) + integer(0) + integer(0) +
               seq(*[seq(oid(o), v) for o, v in varbinds]))


def community_message(version, community, the_pdu):
    """An SNMPv1 (version 0) or v2c (version 1) message, and the offset of
    the community's first octet in it."""
    head = integer(version)
    c = octets(community)
    body = head + c + the_pdu
    msg = seq(body)
    return msg, (len(msg) - len(body)) + len(head) + (len(c) - len(community))


def v3_message(msg_id, flags, engine_id, boots, time_, user, data):
    """An SNMPv3 message with the USM's security parameters, as RFC 3414
    section 2.4 lays them out. flags: msgFlags (bit 0 auth, bit 1 priv, bit
    2 reportable). data: the encoded msgData, a ScopedPDU in clear or an
    OCTET STRING of encrypted bytes. The authentication parameters are 12
    filler octets when the auth bit is set, else empty; the privacy
    parameters 8 filler octets when the priv bit is set, else empty."""
    auth = b"\xa5" * 12 if flags & 1 else b""
    priv = b"\x5a" * 8 if flags & 2 else b""
    usm = seq(octets(engine_id), integer(boots), integer(time_), octets(user), octets(auth), octets(priv))
    header = seq(integer(msg_id), integer(65507), octets(bytes([flags])), integer(3))
    return seq(integer(3), header, octets(usm), data)


def scoped_pdu(engine_id, the_pdu):
    return seq(octets(engine_id), octets(b""), the_pdu)
