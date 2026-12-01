# GT-PCAP: SNMP (D6, brief P4-4-SB-G1)

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| `snmp-v2c-get.pcap`, `snmp-v1-get.pcap`, `snmp-v2c-trap.pcap`, `snmp-v3-authpriv.pcap` and `snmp-v3-noauthnopriv.pcap`, pinned by `snmp.sha256` | Written by D6, 2026-12-01, with `tests/integration/gt_pcap/kinds.py` and `snmpber.py` (stdlib only: `synth.py`, `pcapfile.py`) | Synthesized frame by frame, never recorded through a kernel and never sent. TEST-NET-1 addresses (RFC 5737) and locally administered MACs | This project's own. Not committed: `kinds.py` rebuilds them byte for byte |
| `<capture>.tsv` for each | `kinds.py`'s labels, written from its construction. The pinned tshark 4.2.2 reads every row in `a6-gt-pcap.yml`'s `kinds` job (`kinds_tshark.py`), which fails on any row it reads differently | `flow`, `service`, `identity`, `insecure`, `encrypted` and `secret-slot` rows | `desk` until D4 accepts each label file and D2 reviews it. Every result on them is `simulated` |

**What they hold** (plan §2B), between W1, 192.0.2.60, and S1, an SNMP agent at 192.0.2.42:161:
- **`snmp-v2c-get`:** a v2c `GetRequest` for `sysDescr.0` and its response, the community in clear in both.
- **`snmp-v1-get`:** the same in SNMPv1. **Added beyond G1's list,** because V-M6's insecure list names SNMPv1 and v2c, and recall per protocol needs a v1 case. D1 may drop it.
- **`snmp-v2c-trap`:** a v2c `coldStart` trap from S1 to W1's port 162, the community in clear. The server of that flow is W1's trap port.
- **`snmp-v3-authpriv`:** a v3 `GetRequest` and its response at authPriv. The USM header is in clear and the scoped PDU is encrypted (filler). No engine discovery comes first: the manager is taken to know S1's engine ID, boots and time, so the flow holds one level.
- **`snmp-v3-noauthnopriv`:** a v3 `GetRequest` for `sysDescr.0` and its response at noAuthNoPriv, the scoped PDU in clear: the default of a new SEL-2488 v3 profile (S26 Table 19.1, D2 on #528). The request's `msgAuthoritativeEngineBoots` and `msgAuthoritativeEngineTime` are 0, as RFC 3414 §3.1.1 step 6 (c) has it for a request that is not authenticated; the response carries the agent's (step 6 (b)). The authPriv request carries the agent's (step 6 (a)) (D2's B3 on #856).

**Labels.** One `flow` each (UDP: `direction` none, `src` the first sender; C13 0.1 §4.1), one `service` with the message version as `version` (`v1`, `v2c`, `v3`). v1 and v2c are `insecure` (`snmp-v1`, `snmp-v2c`), with a `secret-slot` over every community, in either direction (D4-67). v3 is `encrypted`, `scheme=snmpv3`, with the engine ID, user, level (from `msgFlags`), and the agent's boots and time from its response, and not `insecure`: noAuthNoPriv is recorded with its level and is not on the list (C13 0.1 §4.3). `identity` rows: `snmp-sysdescr` where the response shows it in clear, and `engine-id` on v3 from the agent's response alone. An identity is a value read in clear from the server end (C13 0.1 §4.3), and a request's `msgAuthoritativeEngineID` is the manager's cached claim (D2's B4 and D4's B1 on #856).

**Synthetic at header level.** The v3 authentication parameters (12 octets), privacy parameters (8 octets) and encrypted PDUs are filler; no key exists and nothing verifies. The engine ID is RFC 3411's text format under enterprise number 32473, which RFC 5612 reserves for documentation: `80007ed904` then `gt-agent-s1`. Every community is a test value made for its capture.

S1 is `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a42` and W1 `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a60`.
