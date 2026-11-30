# GT-PCAP: Modbus/TCP and Modbus/TLS, synthesized (D6, brief P4-4-SB-G1)

This file covers the captures `modbus.sha256` pins. `modbus-moved-port`, derived from a public capture, is described in `../SOURCE.md` and checked by its own job.

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| `modbus-tcp.pcap`, `modbus-tcp-moved-port.pcap` and `modbus-tls.pcap`, pinned by `modbus.sha256` | Written by D6, 2026-12-01, with `tests/integration/gt_pcap/kinds.py` and `tlsrec.py` (stdlib only: `synth.py`, `pcapfile.py`) | Synthesized frame by frame, never recorded through a kernel and never sent. TEST-NET-1 addresses (RFC 5737), locally administered MACs, and names under `.test` (RFC 6761) | This project's own. Not committed: `kinds.py` rebuilds them byte for byte |
| `<capture>.tsv` for each | `kinds.py`'s labels, written from its construction. The pinned tshark 4.2.2 reads every row in `a6-gt-pcap.yml`'s `kinds` job (`kinds_tshark.py`), which fails on any row it reads differently | `flow`, `service`, `function`, `insecure` and `encrypted` rows | `desk` until D4 accepts each label file and D2 reviews it. Every result on them is `simulated` |

**What they hold** (plan §2B), from W1, 192.0.2.60, to Q1, a Modbus server at 192.0.2.43:
- **`modbus-tcp`:** the synthesized pair on 502, with a handshake: function 3 (read two holding registers), 6 (write one register) and 16 (write two registers), each answered, unit 1, then a close.
- **`modbus-tcp-moved-port`:** the same pair with Q1's port at 15020 (`MODNUM1`, 1 to 65534; S22 Table 4.104, p. 4.250). The labeller is told the port with `-d tcp.port==15020,mbtcp`, as for `modbus-moved-port`; the product is not. **Added beyond G1's list:** plan §2B names this leg as still owed once GT-PCAP had a Modbus/TCP writer, and HR-22 stands open at the gate. D1 may drop it.
- **`modbus-tls`:** Modbus/TLS on 802: a TLS 1.2 handshake with mutual authentication (CertificateRequest, the client's certificate and CertificateVerify) and no SNI, then application data. The near-miss for the `modbus-tcp` insecure row (D6 on #522): `encrypted`, and not `insecure`.

**Labels.** One `flow` and one `service` each. `modbus-tcp` and `modbus-tcp-moved-port` carry a `function` row for each request (code, `unit=1` in `note`; C13 0.1 §4.3) and an `insecure` row, `reason=modbus-tcp`. `modbus-tls` carries an `encrypted` row, `scheme=tls`, version `0x0303` and no SNI.

**`inference`:** port 802 and the mutual authentication come from the Modbus Organization's Modbus/TCP Security specification, which is not in `reference/`. As in `../tls/`, every encrypted record, key and signature is filler, and both certificates (`mb1.example.test`, `ews1.example.test`) are DER issued by "GT-PCAP test issuer, no CA". The register values are arbitrary. Function codes 8, 43 and 7Dh (plan §2B's later rows) are not here. Q1 is `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a43` and W1 `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a60`.
