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
| `r6-pairs-modbus-reader-writes.pcap` | M2, which only reads Q1, sends function 6, 16 and 7Dh on its known pair: each request `unauthorized-write`. Not `new-function`, which judges no write or control (D4's note §4) |
| `r6-pairs-modbus-writer-writes.pcap` | W1, authorized to write to and control Q1, sends the same three: each nothing |
| `r6-pairs-modbus-reader-new-read.pcap` | M2 sends function 4, a read it never sent: `new-function`; then its usual function 3: nothing |
| `r6-pairs-new-service.pcap` | W1 fetches a page from Q1's port 8080, never seen: `new-service` and `unknown-pair`, since the pair's key holds the server port |
| `r6-pairs-known-service-new-port.pcap` | W1 reads Q1:502 from a source port it never used: nothing |
| `r6-pairs-unresolved-spoofed.pcap` | 192.0.2.99, in no asset table and never seen, reads Q1: `unresolved-address` and `unknown-pair` |
| `r6-pairs-unresolved-known.pcap` | H2, in no asset table but in the baseline's `addresses`, reads Q1 as in learning: nothing |
| `r6-pairs-own-telnet-inside.pcap` | The node's own Telnet session on R1 inside its window, from the node's MAC: nothing. The near-miss of both `own-session-outside-record` and `node-address-spoofed` |
| `r6-pairs-own-telnet-outside.pcap` | A Telnet session on R1 from the node's address and MAC that no session record covers: `own-session-outside-record` |
| `r6-pairs-own-telnet-second.pcap` | Inside the node's window, its own session and then a second established connection from its address to R1:23 on another port: the own one nothing, the second `own-session-outside-record` (AP-35) |
| `r6-pairs-own-telnet-attacker-first.pcap` | Inside the window, a connection from the node's address that starts before the node's own, from beyond a router (VLAN 20, the router's MAC), then the node's own. **Two contexts.** `acknowledged-connection-tie` (a C2 result with the connection's local address, as C2 0.9 on gives): the first `own-session-outside-record`, the own one nothing. `acknowledged-window-tie` (a 0.8 result): the first is tied in the node's place and the own one alerts, AP-35's residual (D4's note §5) |
| `r6-pairs-own-telnet-failed-dial.pcap` | Inside the window, a dial from the node's address that is never answered (a SYN and its retry 1 s later), then the node's established session from another port: both nothing, since a flow of SYNs alone takes the window tie |
| `r6-pairs-node-spoofed-mac.pcap` | A Telnet session on R1 from the node's address with another MAC, on the node's segment, that no record covers: `own-session-outside-record` and `node-address-spoofed` |
| `r6-pairs-node-beyond-router.pcap` | The node's own session inside its window, seen on VLAN 20, a segment the install configuration does not name as the node's, with the router's MAC: nothing |
| `r6-pairs-own-unseen.pcap` | W1 reads R1's status page, so R1 is seen untied; the node holds a record of a connected Telnet session on R1 after it, whose frames the capture does not hold. `acknowledged-coverage-full`: `own-session-unseen`. `acknowledged-coverage-degraded`: nothing. `before-acknowledgement-seen`: `own-session-unseen`, since the detector's own coverage record has R1 |
| `r6-pairs-own-unseen-never-seen.pcap` | W1 reads Q1 and nothing reaches R1; the node holds the same kind of record. `before-acknowledgement-never-seen`: nothing, and status shows R1 as "not yet seen". `acknowledged-coverage-full`: `own-session-unseen`, since R6.2's training series put R1 in the baseline's `addresses` |

**The node's install configuration** for these contexts: `node_addresses` 192.0.2.5, `node_macs` `02:00:00:00:00:05`, `node_vlans` untagged only. The router's MAC is `02:00:00:00:00:fe`.

## Labels

Part 1's rows for each flow (with the node's own flows marked `platform-own`), and the `case` rows. A `case` note gives, where it applies: `window` (the node's record, on the capture clock) and `in_window` (`all`, `start` or `none`: where the cited flow's frames lie in it), `local` (the node's end of the record's session), `endpoint`, `connected`; `src_mac` and `vlan` of the cited flow's first frame; `code`, a Modbus function the cited frames send; `absent`, an address and port no frame goes to (the unseen session). The rules are D4's (baseline note §4); **tshark cannot read them, so D4's acceptance is their check.**

## How the pinned tshark reads them

Every row as part 1's are, against the conversation of its first frame; for a `case` row, that its frames are the flow's and that each note field above holds. The controls: a Modbus code, a source MAC, a VLAN, an absent session and a window, each changed as a wrong label would give them. `test_kinds_more.py` checks, without tshark, that this set and the DNP3 set between them hold a sample of each of D4's nine rules.

## `inference`, and points for D4 and D2

- **D4:** the rules each row lists. In particular: the unauthorized writes raise no `new-function`; the attacker-first case under each tie; that a flow of SYNs alone takes the window tie and raises nothing; and that the unseen session's `context` rows are the conditions D4's note §5 states.
- **D4:** the `window` of an absent session (5 s to 8 s after the capture's last frame) and the `local` port a connected result would carry are this builder's; R3 builds the node's C2 results from them.
- **D2:** Modbus function 7Dh's request here is this builder's: function 125, a two-octet length of 4, and a 7Eh no-operation with three zero octets; S22 Table E.30 is the DeviceNet card's, so whether a SEL-751 accepts it over Modbus/TCP is `unknown` (plan §2B). Its class, `control`, is D4's table.
