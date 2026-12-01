# GT-PCAP: TLS (D6, brief P4-4-SB-G1)

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| `tls-1.2.pcap` and `tls-1.3.pcap`, pinned by `tls.sha256` | Written by D6, 2026-12-01, with `tests/integration/gt_pcap/kinds.py` and `tlsrec.py` (stdlib only: `synth.py`, `pcapfile.py`) | Synthesized frame by frame, never recorded through a kernel and never sent. TEST-NET-1 addresses (RFC 5737), locally administered MACs, and names under `.test` (RFC 6761) | This project's own. Not committed: `kinds.py` rebuilds them byte for byte |
| `<capture>.tsv` for each | `kinds.py`'s labels, written from its construction. The pinned tshark 4.2.2 reads every row in `a6-gt-pcap.yml`'s `kinds` job (`kinds_tshark.py`), which fails on any row it reads differently | `flow`, `service` and `encrypted` rows | `desk` until D4 accepts each label file and D2 reviews it. Every result on them is `simulated` |

**What they hold.** HTTPS from W1, 192.0.2.60, to G1, 192.0.2.41:443, with the SNI `gw1.example.test` (plan §2B):
- **`tls-1.2`:** a full ECDHE-RSA handshake (`0xc02f`): ClientHello, offering an empty `renegotiation_info` (RFC 5746) that the ServerHello answers (RFC 5246 §7.4.1.4; D2's N1 on #856); ServerHello, G1's certificate, ServerKeyExchange and ServerHelloDone; ClientKeyExchange, ChangeCipherSpec and Finished; the server's ChangeCipherSpec and Finished; one application data record each way; the client's close_notify.
- **`tls-1.3`:** ClientHello with `supported_versions` (0x0304, 0x0303) and an X25519 key share; ServerHello whose `supported_versions` names 0x0304 while its legacy version field says 0x0303, then ChangeCipherSpec and the encrypted handshake; the client's ChangeCipherSpec and Finished; application data each way.

**Only the clear part is real** (V-M6: "an encrypted session records only what its handshake shows"). Every encrypted record, every key share and every signature is filler from SHA-256 over a fixed label (`tlsrec.py`). No key exists and nothing verifies. G1's certificate is DER for `gw1.example.test`, issued by "GT-PCAP test issuer, no CA", with a filler RSA key and signature.

**Labels.** One `flow`, one `service` with the version as its `version`, and one `encrypted` row: `scheme=tls`, the version and the SNI. The version is tshark's code: ServerHello's `supported_versions` where present, else its version field (C13 0.1 §4.3, D2 on #527), so `0x0303` and `0x0304`. The mapping to C13's version token is the checker's (P4-4-SB-G2). Neither is `insecure`.

**Not here:** a HelloRetryRequest (C13 takes the last ServerHello), session resumption, and a TLS 1.0 or 1.1 server. G1 is `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a41` and W1 `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a60`. Modbus/TLS on 802 is in `../modbus/`.
