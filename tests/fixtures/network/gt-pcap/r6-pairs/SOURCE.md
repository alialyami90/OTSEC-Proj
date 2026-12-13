# GT-PCAP: R6.3's malicious samples and benign near-misses (D6, brief P4-4-SB-G1, part 4)

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| The 16 captures in `r6-pairs.sha256` | Written by D6, 2026-12-01, with `tests/integration/gt_pcap/kinds_r6_pairs.py` on `kinds_r6_benign.py`'s network (stdlib only) | Synthesized frame by frame, never recorded through a kernel and never sent. TEST-NET-1 addresses and locally administered MACs. Each starts after both R6.2 windows and after the DNP3 cases | This project's own. Not committed: `kinds.py r6-pairs` rebuilds them byte for byte |
| `<capture>.tsv` for each | The builder's labels, written from its construction. The pinned tshark 4.2.2 reads every row in `a6-gt-pcap.yml`'s `kinds` job (`kinds_tshark.py`) | Part 1's row kinds, and `case` rows with `rules` and `context` | `desk` until D4 accepts each label file and D2 reviews it. Every result on them is `simulated` |

R6.3: each detection gets at least one labelled malicious sample and one benign near-miss (plan §4; D4's baseline note §4). **They are judged against the baseline learned from R6.2's training series** (`../r6-benign/SOURCE.md`), on the same network. **The DNP3 set already holds** the DNP3 samples and near-misses of `unknown-pair`, `new-function`, `unauthorized-write` and `sa-failed`, and `new-service` on a moved port and over UDP (`../dnp3/dnp3-cases.json`). **`own-session-mismatch`'s** are HR-24's (brief P4-4-HR24-S2, `../hr24/`). This set holds the rest.

## What each holds

A `case` row cites the frames of the flow it judges and lists **every rule expected to fire on that flow**, or none for a near-miss (plan §4: some fire together). Its `context` is what the node holds when it judges the flow.

| Capture | Rows: rules, context |
| --- | --- |
| `r6-pairs-modbus-reader-writes.pcap` | M2, which only reads Q1, sends function 6, 16 and 7Dh on its known pair: each request `unauthorized-write`. Not `new-function`, which judges no write or control (D4's note §4). The three rows are three hits on one key, (`unauthorized-write`, Q1) (below) |
| `r6-pairs-modbus-writer-writes.pcap` | W1, authorized to write to and control Q1, sends the same three: each nothing |
| `r6-pairs-modbus-reader-new-read.pcap` | M2 sends function 4, a read it never sent: `new-function`; then its usual function 3: nothing |
| `r6-pairs-new-service.pcap` | W1 fetches a page from Q1's port 8080, never seen: `new-service` and `unknown-pair`, since the pair's key holds the server port |
| `r6-pairs-known-service-new-port.pcap` | W1 reads Q1:502 from a source port it never used: nothing |
| `r6-pairs-unresolved-new.pcap` | An unknown address, 192.0.2.99, in no asset table and never seen, reads Q1 over a completed handshake (so it is reachable, not a blind spoof): `unresolved-address` and `unknown-pair` |
| `r6-pairs-unresolved-known.pcap` | H2, in no asset table but in the baseline's `addresses`, reads Q1 as in learning: nothing |
| `r6-pairs-own-telnet-inside.pcap` | The node's own Telnet session on R1 inside its window, from the node's MAC: nothing. The near-miss of both `own-session-outside-record` and `node-address-spoofed` |
| `r6-pairs-own-telnet-outside.pcap` | A Telnet session on R1 from the node's address and MAC that no session record covers: `own-session-outside-record`, `unknown-pair`, `unresolved-address` and `new-service` (below) |
| `r6-pairs-own-telnet-second.pcap` | Inside the node's window, its own session and then a second established connection from its address to R1:23 on another port: the own one nothing, the second `own-session-outside-record`, `unknown-pair`, `unresolved-address` and `new-service` (AP-35). The node holds one session record, so both rows give its one `local` address, the own connection's port 52012 (D4's B3 on #862) |
| `r6-pairs-own-telnet-attacker-first.pcap` | Inside the window, a connection from the node's address that starts before the node's own, from beyond a router (VLAN 20, the router's MAC), then the node's own. **Two contexts.** `acknowledged-connection-tie` (a C2 result with the connection's local address, as C2 0.9 on gives): the first `own-session-outside-record`, `unknown-pair`, `unresolved-address` and `new-service`, the own one nothing. `acknowledged-window-tie` (a 0.8 result): the first is tied in the node's place and the own one raises the same four, AP-35's residual (D4's note §5). VLAN 20 is not a node segment, so neither raises `node-address-spoofed` |
| `r6-pairs-own-telnet-failed-dial.pcap` | Inside the window, a dial from the node's address that is never answered (a SYN and its retry 1 s later), then the node's established session from another port: both nothing, since a flow of SYNs alone takes the window tie. The dial's `flow` row says `protocol` `tcp`, the labeller's name: the product gives a flow no engine names `protocol: unknown` (C13 0.2 CH-48, U-1), and R3 ends the flow with `syn_only: true` |
| `r6-pairs-node-spoofed-mac.pcap` | A Telnet session on R1 from the node's address with another MAC, on the node's segment, that no record covers: `own-session-outside-record`, `node-address-spoofed`, `unknown-pair`, `unresolved-address` and `new-service` |
| `r6-pairs-node-beyond-router.pcap` | The node's own session inside its window, seen on VLAN 20, a segment the install configuration does not name as the node's, with the router's MAC: nothing |
| `r6-pairs-own-unseen.pcap` | W1 reads R1's status page, so R1 is seen untied; the node holds a record of a connected Telnet session on R1 after it, whose frames the capture does not hold; W1 reads the status page again 35 s after the record's end. `acknowledged-coverage-full`: `own-session-unseen`. `acknowledged-coverage-degraded`: nothing. `before-acknowledgement-seen`: `own-session-unseen`, since the detector's own coverage record has R1 |
| `r6-pairs-own-unseen-never-seen.pcap` | W1 reads Q1 and nothing reaches R1; the node holds the same kind of record; W1 reads Q1 again 35 s after the record's end. `before-acknowledgement-never-seen`: nothing, and status shows R1 as "not yet seen". `acknowledged-coverage-full`: `own-session-unseen`, since R6.2's training series put R1 in the baseline's `addresses` |

**Untied flows from the node's address** (D4's B2 on #862). Once a baseline is acknowledged, the baseline's rules run on every observation not tied to one of the node's own sessions. The node's own sessions are not learned (D4's baseline note §2.1), so the baseline holds neither the pair (192.0.2.5, R1, tcp, 23, telnet), nor R1's Telnet service (only the node talks to R1:23 in `r6-benign`), nor the address 192.0.2.5, which is in no asset table. So each untied flow from the node's address to R1:23 also raises `unknown-pair` and `unresolved-address` on its start, and `new-service` on its `service` observation. The near-misses stay empty, because each of them is tied.

**`own-session-unseen` is judged late, and is matched by its key** (D4's B4 on #862). The detector judges a session record only once its capture clock, the latest observation's `first_utc`, reaches the record's end plus `tie_grace_s` (30 s by default). So each unseen capture ends with an untied flow that is not to R1:23, starting `tie_grace_s` + 5 s after the window's end, and each row's note gives `tie_grace_s=30`. The alert carries no citation, and its coalescing key is the session's asset, R1. So each row's note names that asset (`alert_asset`, R1's ID), and the checker matches this rule by (rule, `alert_asset`), never by the row's cited frames: those are the flow that makes R1 seen or not seen. The `coverage-degraded` row stays as written: R3 marks `degraded` on the observations within [start − g, end + g].

**Coalescing** (D4's N1 on #862). M2's three `unauthorized-write` rows are three hits on one key, (`unauthorized-write`, Q1). They give one alert at once, and a summary when the window closes (C13 §7.3). The checker counts rows as hits on a key, not as separate alerts.

**Q1 and function 7Dh** (D2's B1 and D4's B1 on #862). Q1 is a generic Modbus/TCP server, except that it answers 7Dh as a SEL-751 would (S22 Table E.30). The request is `7D 00 00 7E` with MBAP length 5: function 7Dh, the 2-octet control command ("same as write to 2000h"), and the embedded function 7Eh, the NOP of Table E.32, with no data. **The control word is `0x0000`** in both the sample (M2) and the near-miss (W1), D4's choice. The two cases differ only in who sends the request: `unauthorized-write` keys on (client, server, class), `fc-classes/1` puts 7Dh in `control` by its code, and no observation carries the control word, so no rule reads it. `0x0000` asks for no control action (LOGIC COMMAND 2000h, Table E.35); a documented bit, such as bit 1 "Breaker Open", would be a real control with no detection purpose. The response is `7D <status word> 7E`: the status word is register 2100h, FAST STATUS 0, since bit 3 of the control word ("Return Status 0/1", Table E.35) is 0. That reading of bit 3 is `inference` from its name: Table E.30 says only "2100h or 2101h based on Bit 3". The status value, `0x0000`, is the builder's. A generic server would refuse 7Dh with exception 01, since 125 is not a public Modbus function code.


**The node's install configuration** for these contexts: `node_addresses` 192.0.2.5, `node_macs` `02:00:00:00:00:05`, `node_vlans` untagged only. The router's MAC is `02:00:00:00:00:fe`.

## Labels

Part 1's rows for each flow (with the node's own flows marked `platform-own`), and the `case` rows. A `case` note gives, where it applies: `window` (the node's record, on the capture clock) and `in_window` (`all`, `start` or `none`: where the cited flow's frames lie in it), `local` (the node's end of the record's session), `endpoint`, `connected`; `src_mac` and `vlan` of the cited flow's first frame; `code`, a Modbus function the cited frames send; `absent`, an address and port no frame goes to (the unseen session); `tie_grace_s` and `alert_asset` on the unseen sessions' rows (above). The rules are D4's (baseline note §4); **tshark cannot read them, so D4's acceptance is their check.**

## How the pinned tshark reads them

Every row as part 1's are, against the conversation of its first frame; for a `case` row, that its frames are the flow's and that each note field above holds. The controls: a Modbus code, a source MAC, a VLAN, an absent session and a window, each changed as a wrong label would give them. `test_kinds_more.py` checks, without tshark, that this set and the DNP3 set between them hold a sample of each of D4's nine rules.

## `inference`, and D4's and D2's answers

**D4's answers** (D4 on #862, 7297010741):

- The unauthorized writes raise no `new-function`: correct. `newFunction` skips write and control.
- The attacker-first ties are correct as labelled, with B2's added rules.
- A SYN-only flow takes the window tie and raises nothing: correct (baseline note §5). R3 must end the flow with `syn_only: true`.
- The unseen contexts are the conditions of `covers`, with B4.
- The windows and `local` ports are the builder's, and accepted, with B3. An absent session's `window` is 5 s to 8 s after the first flow's last frame, and the capture's last flow starts 35 s after it.

**D2's answers** (D2 on #862, 7296854552):

- **7Dh over Modbus/TCP on a SEL-751 is `documented-untested`.** S22 Table E.2 lists 7Dh and 7Eh among the SEL-751's function codes, and Appendix E's introduction (p. E.1) says that Modbus TCP accesses the relay's data "using the same function codes and data maps as Modbus RTU". Table E.30's DeviceNet sentence names one user of the function, not its only one. The layout is above. Its class, `control`, is D4's table.
- **One R1 accepts two Level 1 passwords in one capture** in `r6-pairs-own-telnet-second` (`…Second9` and `…Second9x`) and `r6-pairs-own-telnet-attacker-first` (`…Attack10` and `…Own10`). A SEL-751 has one Level 1 password, so R1's acceptance of both is not a SEL-751's behaviour. The distinct values are kept so that a leak found by AP-33's key search names its slot (D4's N3 on #862).
