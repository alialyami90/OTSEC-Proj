# GT-PCAP: R6.2's held-out benign set (D6, brief P4-4-SB-G1, part 4)

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| `r6-benign-train.pcap` (seed 1) and `r6-benign-heldout.pcap` (seed 2), pinned by `r6-benign.sha256` | Written by D6, 2026-12-01, with `tests/integration/gt_pcap/kinds_r6_benign.py` on `kinds.py` and `dnp3_cases.py`'s network (stdlib only: `synth.py`, `snmpber.py`, `tlsrec.py`, `pcapfile.py`) | Synthesized frame by frame, never recorded through a kernel and never sent. TEST-NET-1 addresses (RFC 5737) and locally administered MACs. 3,600 s each | This project's own. Not committed: `kinds.py r6-benign` rebuilds them byte for byte |
| `<capture>.tsv` for each | The builder's labels, written from its construction. The pinned tshark 4.2.2 reads every row in `a6-gt-pcap.yml`'s `kinds` job (`kinds_tshark.py`) | `flow`, `service`, `identity`, `function`, `insecure`, `encrypted`, `secret-slot` and `case` rows | `desk` until D4 accepts each label file and D2 reviews it. Every result on them is `simulated` |

**What R6.2 needs** (plan §3): a baseline learned from benign traffic, then held-out benign traffic from the same network, with zero alerts as the target. The DNP3 half of that network is `../dnp3/dnp3-train` (seed 1) and `../dnp3/dnp3-heldout` (seed 2). These two series are **the rest of the same network over the same two windows** (`dnp3_cases.SERIES`: 3,600 s from 2025-11-07T20:00:00Z, and 3,600 s from 22:00:00Z). **R6.2's training series is `dnp3-train` and `r6-benign-train` merged by time, and its held-out series `dnp3-heldout` and `r6-benign-heldout`.** The held-out series is recorded after the training one and is as long. The public captures are not used (plan §3).

## The network

One asset table: the DNP3 set's hosts (O1, O2, M1 to M5; `../SOURCE.md`) and part 1's R1 (192.0.2.40, a relay: Telnet 23, HTTP 80), S1 (192.0.2.42, an SNMP agent), Q1 (192.0.2.43, a generic Modbus/TCP server on 502; only `../r6-pairs/`'s 7Dh cases have it answer as a SEL-751 would) and W1 (192.0.2.60, an engineering workstation). H2 (192.0.2.62) is in no asset table: a talker that only vendor-neutral coverage would see. 192.0.2.5 is the platform's node. **`authorized_writers` for Q1** (set by a person, never learned; D4's baseline note §2.3): (W1, Q1, write) and (W1, Q1, control). For O1 and O2, `dnp3-cases.json`'s.

## What each series holds

| Talker | What it sends | Period |
| --- | --- | --- |
| W1 to Q1:502, one connection held all through | Two reads of function 3 (two register blocks, in an order the seed sets); function 6; function 16 | 20 s; 300 s; 600 s |
| M2 to Q1:502, one connection | Function 3 | 30 s |
| H2 to Q1:502, one connection | Function 4 | 60 s |
| W1 to R1:80, a new connection each time | `GET /status` and R1's page with its `Server` header: plain HTTP, no credential | 600 s |
| The node to R1:23, a new connection each time | The platform's own Telnet session as C2 runs it, as part 1's `telnet-own-run`: `QUI`, `ID`, `ACC`, the password, `SER 8`, `QUI` | 900 s |
| The node to S1:161, a new source port each run | The platform's own SNMPv3 run: a GetRequest at authPriv and its response, as part 1's `snmp-v3-authpriv`, with S1's engine time advancing with the clock (below) | 300 s |

**S1's engine time** (D2's N1 on #862; RFC 3414 §2.2.2, §3.2 step 7). S1 keeps boots 7, and its `msgAuthoritativeEngineTime` is 123,456 at the capture clock's origin, 2025-11-07T20:00:00Z, where part 1's SNMPv3 captures lie, and one more each second after it, in the request and in the response alike. So no run is outside the 150 s time window, and each run's `encrypted` row gives the agent's time in its response. The 12 authentication-parameter octets (`A5`) in every message are a placeholder, not an HMAC.

Each period has seeded jitter. **The seed varies only what varies on a real network** (plan §3): the jitter, the order of W1's two reads, and every TCP and UDP source port. The two series have the same talkers, functions and session counts.

**R1 is seen untied.** W1's status reads put R1's address in the baseline's `addresses` from traffic not tied to the node, because observations tied to the node's own sessions are not learned (D4's note §2.1). Without them `own-session-unseen` could never cover R1, and R6.3's unseen sample would test nothing.

## Labels

- One `flow` per connection or conversation, the node's own marked `platform-own`. One `service` and one `identity` per (server, attribute) at its first occurrence in the series. One `function` per (flow, code) at its first occurrence (C13 0.1 §4.2). One `insecure` per Modbus/TCP, plain-HTTP and Telnet flow. One `encrypted` per SNMPv3 conversation. One `secret-slot` per Telnet password: the series' password is a test value made for it.
- **One `case` row per own session, `context=own-session-window`, with no rules:** the node's record of the session, `window` (from 200 ms before its first frame to 200 ms after its last, on the capture clock), `in_window=all`, `local` (the node's address and port), `endpoint` and `connected=true`. R3 gives these to the node as its C2 results, so the node's own sessions tie and raise nothing.

## How the pinned tshark reads them

Every row as part 1's are read (`kinds_tshark.py`), each against the conversation that holds its first frame; for a `case` row, that every frame of the session lies in its `window`. The controls: an own session's window called `none`; W1's function 16 called 15; a password slot dropped. `test_kinds_more.py` checks, without tshark, that the training series holds every pair, service and function the held-out one uses (plan §3), that each series lies in its DNP3 series' window, and that the held-out one is the later.

## `inference`, and D4's and D2's answers

**D4's answers** (D4 on #862, 7297010741):

- The four Telnet and twelve SNMPv3 `case` rows per series are the node's records, as written.
- `own-session-mismatch` (HR-24) judges these sessions too. R3 gives each C2 result the counts the captured session shows, from HR-24's model (`hr24/`), so it raises nothing. Any alert on the held-out pair counts as a false positive.
- R6.2's pass value is zero alerts. The false-positive rate's denominator is the held-out flows of `dnp3-heldout` and `r6-benign-heldout` together: confirmed.

**D2's answer** (D2 on #862, 7296854552): Q1's register use (functions 6 to register 10, 16 to registers 20 and 21, 4 from H2) is the builder's, and no device's register map is used. That is fine for a generic Modbus/TCP server, which Q1 is here. Only `../r6-pairs/`'s 7Dh cases tie Q1 to a SEL-751.
