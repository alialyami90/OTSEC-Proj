# GT-PCAP sources (D6)

GT-PCAP is the labelled capture set for V-M6 and R6.1 to R6.5. The plan is `docs/phase4/D6-gt-pcap-plan.md`. Every result on it is `simulated`.

## PRP derived captures (plan section 2C)

| Output | Input | Transform | Terms |
| --- | --- | --- | --- |
| `<stem>-prp-ab.pcap` and `<stem>-prp-a.pcap`, for each stem in `prp-derived.sha256` | The public capture `<stem>.pcap` in `../public-ot-captures/MANIFEST.tsv`, fetched at its pinned SHA-256 | `tests/integration/gt_pcap/prp.py`: every frame twice, with an IEC 62439-3 RCT carrying one sequence number on LAN A and LAN B copies (`-ab`), and the LAN A copies alone (`-a`) | Not vendored, as their inputs state no redistribution terms. `prp.py` rebuilds them byte for byte, and `prp-derived.sha256` pins the result. |

**Limits** (D2 on #529):

- Every source becomes a doubly attached node (DANP). A real PRP LAN also has singly attached nodes that send no RCT. A mixed SAN and DANP case, and PRP supervision frames, come separately (plan section 2C).
- A frame under 54 octets is zero-padded to 54 before its RCT, as a PRP-1 sender pads, so the trailer stays last in a 60-octet frame. None of the nine inputs has one: their shortest frame is 54 octets. A frame that carries an 802.1ad (0x88A8) tag is refused.
- If an input frame ended with its FCS, the RCT would follow the FCS. `pcapfile` can't tell, and these inputs aren't known to carry one.

`.github/workflows/a6-gt-pcap.yml` rebuilds them, checks the hashes, has tshark's PRP dissector read every trailer, and writes flow labels as a job artifact. The labels are committed here only after D4 and D2 review them (plan section 1).

## PRP pairs for the discard stage's comparison (plan section 2C; P4-D6-GT2)

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| `prp-pairs.pcap`, pinned with `prp-pairs.json` by `prp-pairs/prp-pairs.sha256` | Written by D6, 2026-11-13, with `tests/integration/gt_pcap/prp_pairs.py` (stdlib only: `synth.py`, `dnp3.py`, `prp.py`, `pcapfile.py`) | Synthesized, never sent. Seven pairs, 14 frames, each a datagram of the DNP3 network below from M5 to O1 on UDP 20000, sent twice with one RCT sequence number: `identical`; `tag-vid` (VID 10 and 20); `tag-absent` (untagged and VID 10); `priority` (PCP 4 and 0 on VID 10); `padding` (a 62-octet frame tagged on LAN A, and on LAN B with the tag stripped and two octets of padding after the RCT); and two controls, `one-octet` (LAN B's IPv4 TTL 63 for 64) and `same-lan` (one frame twice on LAN A) | This project's own. Not committed: `prp_pairs.py` rebuilds it byte for byte. |
| `prp-pairs/prp-pairs.tsv` | `tests/integration/gt_pcap/prp_pairs_label.py` over the output, with the pinned tshark 4.2.2 and `--enable-protocol prp` | A `frame` row per frame (its LAN, tag, RCT and what tshark's PRP dissector reads of it), a `pair` row per pair with CH-28's outcome and the counters it moves, and a `total` row. The labeller places the tag from tshark's `vlan.id` and the RCT after the IPv4 packet from tshark's `ip.len`, and fails if the writer's claim for any pair differs from CH-28 on the bytes | `desk` until D4 (labels against C13) and D2 (protocol reading) review it. These are the pass conditions of C13 0.2's test P-2 on the pairs, and `test_prp_pairs.py` pins the file's SHA-256. |

- **The rule is C13 0.2's CH-28 and CH-29,** in `docs/phase4/D4-c13-0.2-proposal.md`, which is a proposal and not approved (D4-90). If the approved text differs, the labels change in a reviewed PR before any discard stage is judged on them.
- **Why the controls.** A check that ignored the frame's content would pass the five discarded pairs; `one-octet` fails it. `same-lan` shows a repeat on one LAN is passed and not counted. `test_prp_pairs.py` shows that each of six wrong readings of CH-28 changes the outcome of at least one pair: the tag compared, the octets after the RCT compared, the LAN ID left unmasked, the content not compared, the VID alone taken as the tag, and the RCT taken as the last six octets.
- **What tshark reads.** Its PRP dissector reads a PRP-1 trailer only as a frame's last six octets, so it reads none on the padded copy, frame 10. The label says so, and the labeller requires it.
- **Not here.** A LAN B RCT arriving on the LAN A interface (`prp_wrong_lan`) needs the interface a frame came in on, which a classic pcap does not carry; it stays with the rig. So does the window: every second copy is 10 µs after its first.
- **Drafted without tshark,** as the DNP3 labels were. The label counts only once the `prp-pairs` job of `a6-gt-pcap.yml` is green on it.

## Modbus/TCP on a moved port, derived (plan sections 2B and 2C; D1 on #623)

| Output | Input | Transform | Terms |
| --- | --- | --- | --- |
| `modbus-moved-port.pcap`, pinned by `modbus/modbus-moved-port.sha256` | The public capture `modbus.pcap` in `../public-ot-captures/MANIFEST.tsv`, fetched at its pinned SHA-256 (`9e055a2d15a8e447be131002137341ae5f8f8b91b64576cd2fdbd854e141373e`) | `tests/integration/gt_pcap/movedport.py`, added by D6 on 2026-11-11: every TCP segment to or from port 502 is to or from port 15020 instead. Only the two port octets and the TCP checksum change, and the checksum is adjusted by the same difference (RFC 1624), so a checksum's verdict is the source's. Frame order, times, addresses, sequence numbers and payload are the source's. The output is written as a nanosecond classic pcap. | Not vendored, as its input states no redistribution terms. `movedport.py` rebuilds it byte for byte. |
| `modbus/modbus-moved-port.tsv` | `tests/integration/gt_pcap/modbus_label.py` over the output, with the pinned tshark 4.2.2 and `-d tcp.port==15020,mbtcp` | Labels: one `flow`, one `service`, one `function` (function 3, unit 1) and one `insecure` row (`reason=modbus-tcp`). The labeller first checks the output against its source: the same frames, the same TCP checksum verdict on each, nothing malformed. | `desk` until D4 and D2 review it. The label holds addresses, ports, counts and frame hashes, and no capture bytes. Every result on it is `simulated`. |

- **Why derived.** GT-PCAP has no Modbus/TCP writer, and ADR-0009 names Modbus on a moved port as something that would turn the engine choice. A SEL-751's Modbus/TCP port is a setting (`MODNUM1`, 1 to 65534, 502 by default; S22 Table 4.104, p. 4.250), so a server off 502 is a documented configuration. Port 15020 is a value it accepts: it is none of a relay's fixed ports and repeats no other port setting (p. 4.251, and Table 4.105, p. 4.252; D2 on #623).
- **What it is, and is not.** It is a public Modbus/TCP capture of unknown origin, from a device that is not known to be a SEL relay, with its server port moved to a value a SEL-751 accepts for `MODNUM1`. It is not a relay's traffic. It tests one thing: whether Modbus/TCP is found by its content off port 502. `inference` (D2): Modbus/TCP has a weaker content signature than DNP3, a protocol identifier of 0 and a consistent length field against DNP3's `05 64` start, so this case may separate engines more sharply than the DNP3 one.
- **What the source holds** (`desk`, D6's reading with a stand-in parser): 102 frames, one TCP conversation between 192.168.110.131:2074 and 192.168.110.138:502, with no handshake, so the flow is `midstream`. It has no asset table, so every row is `asset-unresolved`.
- **Addresses: a deliberate exception.** The label carries 192.168.110.131 and 192.168.110.138. They are the public capture's own private-range addresses, already published with it, and belong to no device or network of this project or its owner. Every other GT-PCAP file uses 192.0.2.0/24. They are kept because the derived capture must differ from its source in the port alone: that is what lets the source on port 502 serve as the control, and what the labeller checks frame by frame. Rewriting the addresses would be a second change to every frame.
- **The label was drafted without tshark,** as the two new DNP3 labels were, and no committed Modbus label exists to check the stand-in against. It counts as a label only once the `modbus-moved-port` job of `a6-gt-pcap.yml` is green on it.
- **Limits.** One conversation, one function code, one unit, no handshake. D2 did not check the Modbus frame bytes, because the source is not in the checkout: tshark's run in the `modbus-moved-port` job is that check. The synthesized Modbus pair of the plan's section 2B is still owed.

## DNP3 sources (plan sections 2B, 2C, 3 and 4)

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| `dnp3/<name>.pcap` for each name in `dnp3/dnp3.sha256`: 23 labelled cases, and the R6.2 series `dnp3-train` (seed 1) and `dnp3-heldout` (seed 2), each 3600 s | Written by D6, 2026-11-07, with `tests/integration/gt_pcap/dnp3_cases.py` (stdlib only: `synth.py`, `dnp3.py`, `pcapfile.py`). `dnp3-moved-port` and `dnp3-udp` were added on 2026-11-11 (P4-4-R1), `dnp3-udp-moved-port`, `dnp3-udp-temp-port` and `dnp3-udp-req-port` on 2026-11-13 (P4-D6-GT2), and `dnp3-udp-unsolicited` the same day (P4-D6-GT3); each time the earlier captures stayed byte for byte as they were. | Synthesized frame by frame, never recorded through a kernel and never sent. The network is TEST-NET-1 (192.0.2.0/24) with locally administered MACs. O1 is the outstation of every capture but two, link address 10 on port 20000 (TCP, and UDP in the `dnp3-udp` cases). Masters: M1 (.10, authorized to write and control), M2 (.11, reads), M3 (.12, reads and does the reconnect sequence), and M4 (.13, unenrolled). Group 120 objects are synthetic at header level, because no SA specification or SA capture is held (plan section 2B, D2 on #542). | This project's own. Not committed: `dnp3_cases.py` rebuilds them byte for byte, and `dnp3/dnp3.sha256` pins them and `dnp3-cases.json`. |
| `dnp3/<name>.tsv` | `tests/integration/gt_pcap/gtlabel.py` over the outputs above, with the pinned tshark 4.2.2 | Labels: `flow`, `service`, `function` (with `sa` as C13 §4 derives it), `counter` (`dnp3_seq_reused`), and `case` rows that list every rule expected to fire and their context. `gtlabel.py` first fails on any IP or TCP checksum, DNP3 CRC or malformed frame tshark reports, and on any case whose `sa` disagrees with tshark's reading. | `desk` until D4 (labels) and D2 (protocol reading) review them. Every result on them is `simulated`. |

**The C1 records the replay enrolls** (D1 on #548). C1 has no DNP3 transport, so a host resolves to its asset only through a direct endpoint on its IP that C1 does have. Each enrolled host therefore gets one, and no capture here holds a session on it. The records are in `dnp3-cases.json` under `net`, as `c1_endpoint`.

| Host | IP | Asset ID | C1 endpoint |
| --- | --- | --- | --- |
| O1 (outstation) | 192.0.2.20 | `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a20` | Telnet 23, path `direct` |
| M1 (authorized writer) | 192.0.2.10 | `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a10` | SSH 22, path `direct` |
| M2 (reads) | 192.0.2.11 | `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a11` | SSH 22, path `direct` |
| M3 (reads, reconnect sequence) | 192.0.2.12 | `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a12` | SSH 22, path `direct` |
| M4 | 192.0.2.13 | none: enrolled nowhere | none |
| M5 (O1's and O2's UDP sessions, authorized to control both) | 192.0.2.14 | `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a14` | SSH 22, path `direct` |
| O2 (outstation on a moved port) | 192.0.2.21 | `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a21` | Telnet 23, path `direct` |

**The moved port and UDP** (plan section 2B, P4-4-R1). A relay has one DNP3 port for TCP and UDP, and a transport for each master's session (`DNPNUM`, 1 to 65534, default 20000; `DNPTRn`, UDP or TCP; S22 Table D.7, p. D.11). So each case adds a host that the R6.2 series never shows:

- **`dnp3-moved-port`:** M1 polls a second relay, O2, whose `DNPNUM` is 20001, and sends it one direct operate. No frame uses port 20000. The labeller is told the port from this table, with tshark's `-d tcp.port==20001,dnp3`, and the label's header says so. The product is not told: a `service` it finds there by port alone fails (C13 §11).
- **`dnp3-udp`:** a fifth master, M5, holds O1's UDP session and sends the same poll and operate, one link frame in each datagram. M5 sends from UDP 20000 to O1's `DNPNUM` 20000, and O1's responses go to M5's port 20000 (`DNPUDPn`, REQ or 1–65534, default 20000; S22 Table D.7, p. D.11, and settings sheet SET.75). That the relay sends them from its `DNPNUM`, and that the master sends from 20000, are `inference`: S22 does not say which port either end sends from, and IEEE 1815 is not held. H-23 in `docs/verification.md` settles it (D2 on #623). A UDP flow's `direction` is `none`, and its `src` is the first datagram's sender (C13 §4.1).
- **Rules.** The baseline has seen neither service nor pair, so each case's first row expects `new-service` and `unknown-pair`, once for the flow. `authorized_writers` gains (M1, O2, control) and (M5, O1, control), so the operate raises nothing more. Those two entries change no other case: no other capture holds O2 or M5.
- **The label files of these two cases were drafted without tshark,** on a machine that has none, by running `gtlabel.py` over a stand-in that parses only what `dnp3_cases.py` writes. The stand-in reproduces the 19 committed label files byte for byte. They count as labels only once the `dnp3` job of `a6-gt-pcap.yml` is green on them, because that job relabels every capture with the pinned tshark and fails on any difference.

**DNP3 over UDP: three more arrangements** (P4-D6-GT2; D1 on #637, D4-87). Each is `dnp3-udp`'s poll and direct operate from M5, with no SA. The relay's `DNPUDPn` takes REQ or 1 to 65534 (S22 Table D.7, p. D.11; SET.75). Which port each end sends from, and what REQ does, are `inference` that H-23 settles.

- **`dnp3-udp-moved-port`:** M5 holds O2's UDP session. O2's `DNPNUM` is 20001 and that session's `DNPUDPn` is 20001, so both ends are on 20001 and no frame uses 20000. `dnp3-udp`'s pass may have come from the registered port 20000 (D2's note 1 on #637). By D2's reading of Zeek's source, its UDP analyzer is enabled by content on any port, so this case is expected to pass if the first datagram starts `05 64`; that is a reading, and the case is what shows it. The labeller is told the port with `-d udp.port==20001,dnp3`.
- **`dnp3-udp-temp-port`:** M5 sends from temporary port 41017 while O1's `DNPUDPn` stays 20000, so O1's responses go to M5's port 20000. That is two 5-tuples: the requests' flow, and the responses' flow, whose first datagram is the outstation's. A response pairs with its request by (master, outstation, application sequence number), not by flow (C13 §4.3), so both functions read `sa: none`. The case's rows expect `unknown-pair` for each flow and `new-service` for 192.0.2.20 udp/20000, never for the master's port 20000.
- **`dnp3-udp-req-port`:** O1's `DNPUDPn` is REQ, so O1 answers to the port the request came from, 41018: one 5-tuple.
- **Who sent a frame.** From these cases on, `gtlabel.py` takes the sender's role from the DNP3 link header's DIR bit (`dnp3.ctl.dir`, set by the master), never from which end of a flow sent first, and a `service` row's server is the outstation's end. The 21 earlier label files keep every row; their headers gain the field and the sentence that says so. Without the change, `dnp3-udp-temp-port` gets `sa` unknown on its first request and a service at the master: two scratch mutants of `gtlabel.py`, each run through the stand-in, each fail only on that case.
- **`authorized_writers` gains (M5, O2, control).** No other capture holds M5 with O2.
- **Drafted without tshark,** by the same stand-in, which still reproduces the 21 earlier label files' rows exactly. They count as labels only once the `dnp3` job is green on them.

**DNP3 over UDP: a flow the outstation starts** (P4-D6-GT3; D4-94; D6's N1 on #652; HR-23; plan section 2B, (3)).

- **`dnp3-udp-unsolicited`:** M5's session on O1, both ends on 20000 as in `dnp3-udp`, with unsolicited reporting on (`UNSOLn := Y`, `PUNSOLn := Y`). Over UDP a SEL-751 sends unsolicited messages on its own (S22 p. D.6). Frame 1, the flow's first datagram, is O1's unsolicited response: function 130 with CON and UNS set, carrying one binary input event (g2v2, qualifier 17h; S22 Table D.9, p. D.15). Frame 2 is M5's Application Confirm (function 0 with UNS set; S22 p. D.7 names the message). Then, on the same 5-tuple, M5 sends `dnp3-udp`'s poll and direct operate, and a deadband write (function 2, g34v1, qualifier 00h; S22 Table D.9, p. D.17), each answered. Tshark 4.2.3 reads frame 1 as "Unsolicited Response" with CON and UNS set, and frame 2 as "Confirm" with UNS set (`desk`, the draft below); `test_dnp3_gt.py` checks those octets, and IEEE 1815 is not held.
- **Labels.** One `flow` whose `src` is O1, 192.0.2.20:20000, its first sender (C13 §4.1; C13 0.2's CH-49). One `service`, 192.0.2.20 udp/20000, from the DIR bit. Three `function` rows (1, 5 and 2), each oriented by its request, from M5 to O1, whichever end of the flow sent first: `gtlabel.py` now takes a function row's `src` from the request's sender (C13 0.1 §14 item 14). On every earlier capture the request's sender was the flow's first sender, so the 24 earlier label files keep every row, and their headers gain the sentence that says so. The 130 and the confirm are not functions.
- **Rules.** The poll expects `new-service` and `unknown-pair` for the flow, as `dnp3-udp`'s does; the operate expects nothing more, since M5 may control O1; the write expects `unauthorized-write`, since `authorized_writers` holds (M5, O1, control) and not (M5, O1, write). So HR-23's false negative of `unauthorized-write` is a labelled sample. `authorized_writers` is unchanged.
- **Why M5, and no new master.** M5 already holds O1's UDP session. A SEL-751 has at most five DNP sessions (`EDNP`, 0 to 5; SET.74), and O1 already answers five masters: M1, M2, M3 and M5 by their sessions, and M4 in `dnp3-new-master`, which takes a fifth (one naming M4's address, or 0.0.0.0, which accepts any; S22 Table D.7, footnote b, p. D.12). A new master would need a sixth.
- **`inference`:** which port the relay sends an unsolicited response from and to, and which port the master sends from; H-23 and H-24 settle them. The event's index, flags and time, the deadband's value, and the unsolicited response's sequence number (0, the same number as the poll's) are arbitrary.
- **Drafted with tshark 4.2.3** on the owner's PC, not the pinned 4.2.2, through a scratch run of `gtlabel.py` with its version check bypassed. Before the change, that run reproduced the 24 committed label files, the 24 captures' hashes and `dnp3-cases.json` byte for byte. They count as labels only once the `dnp3` job is green on them.

**Counters.** A `counter` row is the difference between the heartbeats that bracket the capture's replay, not a value since the sensor started (D1 on #548).

**`dnp3-unauthorized-operate-no-response`** removes the response and its ACK, and renumbers every later frame: the outstation's sequence numbers and the master's acknowledgements come down by the 37 octets removed, and the TCP checksums are recomputed. So the request reads as unanswered, not as a capture gap (D1 on #548). A capture-gap case, if one is wanted, gets its own row and label.

`.github/workflows/a6-gt-pcap.yml`'s `dnp3` job rebuilds the captures, checks the hashes, relabels them with the pinned tshark, and fails on any difference from the committed labels. `test_dnp3_gt.py` checks the writer without tshark: determinism, checksums, a bitwise CRC, TEST-NET addresses, the case rows, the removed response, the g120 headers and the TCP sequence numbers.

## HR-25's dnp3-resync-* captures (brief P4-4-HR25, deliverable 3)

`resync/` holds the SHA-256s and the builder's labels of the 358 captures that `tests/integration/gt_pcap/resync_cases.py` writes for `resync-cases.tsv`. `resync/SOURCE.md` describes them.

## HR-23's stage-2 cases, its malformed set, and the false-positive set (brief P4-4-HR2325S, deliverable 1)

`hr23/` holds the SHA-256s and the builder's labels of the 81 captures that `tests/integration/gt_pcap/hr23_cases.py` writes for `hr23-cases.tsv` and `hr23-malformed.tsv`, and the sort of every rerun capture's DNP3 flows by side. `fp/` holds those of the false-positive set that `fp_set.py` writes once for HR-23 and HR-25. `hr23/SOURCE.md` and `fp/SOURCE.md` describe them.

## The idx set: the ring-index cases (brief P4-4-RIG-IDX, first PR)

`idx/` holds the SHA-256s and the builder's labels of the 19 captures that `tests/integration/gt_pcap/kinds_idx.py` writes, as a MORE kind of `kinds.py`. They are for P4-4-C13-08's measurement and for rows J-8 and J-14 (D4-151 item 4). `idx/SOURCE.md` describes them.

## The hr26 set: HR-26's cases (D1's ruling 7674853861 on #930, item 5)

`hr26/` holds the SHA-256s and the builder's labels of the 42 captures that `tests/integration/gt_pcap/kinds_hr26.py` writes, as a MORE kind of `kinds.py`, six of them the cases C13 0.8 names (brief P4-4-GT-HR26C), two the drifting-`ref_end` forms (brief P4-4-GT-HR26D) eight the forms that switch (ii) off or tell the proposed `ref_end` rules apart (brief P4-4-GT-HR26E), and the last eight the idle-cut forms' late write and decoys, the forged-ISN restart and three honest first frames after a quiet spell (brief P4-4-GT-HR26F). They are for D4's measurement of HR-26's counts and for the counted run that closes HR-26. `hr26/SOURCE.md` describes them.
