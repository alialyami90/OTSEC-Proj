"""TLS records and a test certificate for GT-PCAP's tls/ and modbus/ cases
(D6, P4-4-SB-G1).

Stdlib only, and shared with no product code (GT-PCAP plan section 1). A
passive sensor reads a TLS session's handshake up to the point where
encryption starts, and nothing after it (V-M6: "an encrypted session records
only what its handshake shows"). So these functions write the clear part
byte for byte as RFC 5246 (TLS 1.2) and RFC 8446 (TLS 1.3) lay it out, and
every encrypted part is filler: no key exists, nothing is encrypted, and no
signature verifies. The certificate is DER that a parser reads, signed with
filler, for a name under the reserved `.test` domain (RFC 6761), and it
belongs to no CA. Filler bytes come from SHA-256 over a fixed label, so the
bytes are the same on every run.
"""

import hashlib
import struct

CHANGE_CIPHER_SPEC, ALERT, HANDSHAKE, APPLICATION_DATA = 20, 21, 22, 23
CLIENT_HELLO, SERVER_HELLO, CERTIFICATE, SERVER_KEY_EXCHANGE = 1, 2, 11, 12
CERTIFICATE_REQUEST, SERVER_HELLO_DONE, CERTIFICATE_VERIFY, CLIENT_KEY_EXCHANGE = 13, 14, 15, 16
TLS12, TLS13 = 0x0303, 0x0304
X25519 = 0x001D
RSA_PKCS1_SHA256 = 0x0401


def filler(label, n):
    """n deterministic bytes from SHA-256 over label and a counter."""
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(f"{label}:{i}".encode()).digest()
        i += 1
    return out[:n]


def u8(b):
    return struct.pack("!B", len(b)) + b


def u16(b):
    return struct.pack("!H", len(b)) + b


def u24(b):
    return len(b).to_bytes(3, "big") + b


def record(ctype, body, version=TLS12):
    return struct.pack("!BHH", ctype, version, len(body)) + body


def handshake(htype, body):
    return bytes([htype]) + u24(body)


def ext(etype, data):
    return struct.pack("!HH", etype, len(data)) + data


def ext_sni(name):
    n = name.encode("ascii")
    return ext(0, u16(b"\x00" + u16(n)))


def ext_groups(*groups):
    return ext(10, u16(b"".join(struct.pack("!H", g) for g in groups)))


def ext_sigalgs():
    return ext(13, u16(struct.pack("!HHH", 0x0403, 0x0804, RSA_PKCS1_SHA256)))


def client_hello(label, sni, suites, extensions, session_id=b""):
    """A ClientHello. With sni empty it carries no server_name extension:
    RFC 6066 section 3's HostName is opaque<1..2^16-1>, so an empty name is
    no SNI on the wire, not an SNI of length 0."""
    body = (struct.pack("!H", TLS12) + filler(label + ":client-random", 32) + u8(session_id) +
            u16(b"".join(struct.pack("!H", s) for s in suites)) + u8(b"\x00") +
            u16((ext_sni(sni) if sni else b"") + b"".join(extensions)))
    return handshake(CLIENT_HELLO, body)


def server_hello(label, suite, extensions, session_id):
    body = (struct.pack("!H", TLS12) + filler(label + ":server-random", 32) + u8(session_id) +
            struct.pack("!H", suite) + b"\x00" + u16(b"".join(extensions)))
    return handshake(SERVER_HELLO, body)


# DER, for the certificate (X.690). Only the forms the certificate uses.
def der(tag, content):
    n = len(content)
    if n < 0x80:
        length = bytes([n])
    elif n < 0x100:
        length = bytes([0x81, n])
    else:
        length = bytes([0x82]) + struct.pack("!H", n)
    return bytes([tag]) + length + content


def der_seq(*parts):
    return der(0x30, b"".join(parts))


def der_oid(dotted):
    parts = [int(x) for x in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return der(0x06, bytes(out))


def der_uint(b):
    """A positive INTEGER from big-endian bytes."""
    b = b.lstrip(b"\x00") or b"\x00"
    return der(0x02, (b"\x00" + b) if b[0] & 0x80 else b)


def der_name(cn):
    return der_seq(der(0x31, der_seq(der_oid("2.5.4.3"), der(0x0C, cn.encode("ascii")))))


def certificate(label, subject, issuer="GT-PCAP test issuer, no CA"):
    """A DER X.509 v3 certificate for subject, with an RSA key and a
    signature that are filler (a 2048-bit modulus with its top bit set and
    odd, exponent 65537), valid 2026-01-01 to 2027-01-01, with subject as
    its CN and its one subjectAltName dNSName."""
    sha256_rsa = der_seq(der_oid("1.2.840.113549.1.1.11"), b"\x05\x00")
    modulus = bytearray(filler(label + ":modulus", 256))
    modulus[0] |= 0x80
    modulus[-1] |= 0x01
    spki = der_seq(der_seq(der_oid("1.2.840.113549.1.1.1"), b"\x05\x00"),
                   der(0x03, b"\x00" + der_seq(der_uint(bytes(modulus)), der_uint(b"\x01\x00\x01"))))
    san = der_seq(der_oid("2.5.29.17"), der(0x04, der_seq(der(0x82, subject.encode("ascii")))))
    tbs = der_seq(der(0xA0, der(0x02, b"\x02")), der_uint(filler(label + ":serial", 8)), sha256_rsa,
                  der_name(issuer), der_seq(der(0x17, b"260101000000Z"), der(0x17, b"270101000000Z")),
                  der_name(subject), spki, der(0xA3, der_seq(san)))
    return der_seq(tbs, sha256_rsa, der(0x03, b"\x00" + filler(label + ":signature", 256)))


def certificate_msg(*certs):
    return handshake(CERTIFICATE, u24(b"".join(u24(c) for c in certs)))


def opaque(label, n, ctype=APPLICATION_DATA, version=TLS12):
    """A record of n filler bytes, as an encrypted record shows on the wire."""
    return record(ctype, filler(label, n), version)
