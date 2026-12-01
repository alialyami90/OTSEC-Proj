# GT-PCAP: HR-24's stage-2 cases (D6, brief P4-4-HR24-S2)

These are the cases HR-24's stage 3 is measured on (brief P4-4-HR24, stage 2; `docs/phase4/D4-hr24-design.md` section 6; D4-140 item 3). They were written from the brief, the design's sections 6.1 to 6.7, C13 0.3 (`docs/phase4/D4-c13-0.3-proposal.md`, `contracts/netobs`) and C2 0.10 (`contracts/adapter`) on `main` at `4a51c653`. No D6 instance read stage-3 code, a rehearsal or a run; none exists. Every result on these cases is `simulated`.

The pass conditions are `tests/integration/gt_pcap/hr24-conditions.tsv`, pinned by `test_hr24_conditions.py`. Stage 3's driver reads the ids and their cells from the table below.

## What each case is

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| `<id>.json` for each `.json` in `hr24.sha256` | Written by D6 with `tests/integration/gt_pcap/hr24_cases.py` on `hr24_model.py` (stdlib only: `synth.py`, `prp.py`, `pcapfile.py`) | One case: its C2 runs (each an invocation and a result, with the time the result commits at the node), its C13 channel stream (the sensor-hello, then records, heartbeats and ticks, each with the time the node receives it), the node's context, the tie each flow must carry, and the full expected set on the candidate and on the control. The stream is derived from the frames by `hr24_model.py`'s stated model, rules 1 to 9; each result is a committed C2 0.10 example (`contracts/adapter/testdata`) with its ids, times, local address and Telnet counts set by the case | This project's own. Not committed: the builder rebuilds them byte for byte, `hr24.sha256` pins them, and `tests/integration/hr24cases` decodes every run and every stream frame under C2 0.10 and C13 0.3 |
| `<id>.pcap` for each `.pcap` in `hr24.sha256` | The same run of `hr24_cases.py` | Every frame the sensor captured, as built, in capture order: the rig form, which stage 3's counted run replays where the case is a rig cell | Not committed, as above |
| `hr24-cases.tsv` | The same run; committed here | One row per case: its cell, protocol, route, kind, variant, whether it is a rig cell, its ties, its expected alerts as `via:head`, and the flows no control alert may cite. The label file D4 accepts | `desk` until D4 (labels against C13's records) and D3 (labels against HR-24's routes) pass them, and D2 the C2 results' shape |

Hosts are TEST-NET-1 and MACs locally administered: the node and collector 192.0.2.10, the relay (an SEL-751 on Telnet, 23) 192.0.2.30, the switch (an SEL-2731 on SNMPv3, 161) 192.0.2.40, and H1 192.0.2.51 to H2 192.0.2.52, whose datagram every second keeps frame time moving. The router MAC `02:00:00:00:24:fe` stands in for the node's on the router variant. Case k starts at 2026-12-01T00:00:00Z plus k hours. Nothing was sent.

## Case ids and their cells

Each case is `hr24-<slug>-<nn>`, `<nn>` from 01; an own-run cell is `hr24-ownrun-<slug>-<nn>`, and a seeded run is named by its cell's id and its seed. A cell splits into several slugs so that none passes 99. The slugs:

| Slug | Cell (design) | In | Count |
| --- | --- | --- | --- |
| `sole` | Section 6.4 item 1, the sole-witness cases: M1 (Telnet), M2 (SNMPv3), M3 (Telnet, then SNMPv3), M4 (SNMPv3), M5 (Telnet), M6a and M6b (Telnet, rig cells), in that order, each as three variants in that order: `fresh` (a fresh alert window), `after-four` (after four earlier hits on the same asset, so the spoofed flow is cited in the window's summary) and `router` (the node's frames carry a router's MAC, across a router) | Part 1 (#848) | 24 |
| `noprof` | Section 6.4 item 6: a tied flow with no profile held (01), and a C2 result whose retransmitted octets are unknown (02) | Part 1 (#848) | 2 |
| `bound` | Section 6.4 item 2, the boundary pairs, each at its bound then one unit above: M3 to the relay at p = 12 and p = 1 (01 to 04), M3 from the relay on a run that read to EOF (05, 06), M2 to and from the agent (07 to 10), M3 to and from the agent (11 to 14), M4 without and with the step timeout (15 to 18), M5 (19, 20), M6b at 0, one octet and two (21 to 23), M1's syn_only flow, SYN, SYN-ACK and RST flow, and second session (24 to 26), the doubled PRP bound on M3 (27, 28) and on M2 (29, 30). The redacted-echo pairs and the sensor-restart pair follow with item 5, which builds the restart and the echo | Part 2 | 30 |
| `route` | Section 6.4 item 3, the routes | A later PR | |
| `state` | Section 6.4 item 4, states an attacker can cause | A later PR | |
| `ovl` | Section 6.4 item 5, the overlap cases | A later PR | |
| `miss` | Section 6.4 item 7, the known misses | A later PR | |
| `tel`, `snmp`, `both` | Section 6.6, the own-run cells, each at *n* = 12,000 seeded runs, with ids `hr24-ownrun-<slug>-<nn>` | A later PR | |

The control and the tie (section 6.3) are conditions on every case, not cases (`hr24-conditions.tsv`, `cfg-control`, `tie-both`, `control-none`). The mutants (section 6.5) are conditions too, each naming the cases that kill it.

## The sole-witness cases (section 6.4 item 1)

Each is built so that every other comparison stays within its bound, and `hr24_cases.py` checks its construction against the bound it is built to meet or exceed (each case's `construction_checks`). The spoofed frames carry the node's address and, on the node's own segments, its MAC, so `node-address-spoofed` stays silent on the control.

- **M1** (`sole-01` to `-03`). After the run's FINs, a second connection on the run's key: a completed handshake and FINs, no payload. The key holds two sessions.
- **M2** (`sole-04` to `-06`). One collector datagram to the agent (the template's first operate request) lost upstream of the sensor; the collector retries it after the step's `timeout_ms` (3 s) with a msgID used nowhere else in the run, the agent's answer to the retry carries that msgID, and the transcript holds both sends. That is *R* = 1 and *U* = 0, as D4 ruled (D1's ruling 7294448382 item 3). Two datagrams from the node's address and port whose payloads sum to the lost one's: one datagram more than sent, the same octets. The agent answers neither.
- **M3, Telnet** (`sole-07` to `-09`). The run's two flow records are numbered and not sent, and declared lost (CH-15, CH-40), so a session on the run's key 2 s after its FINs is the only tied flow (the shape of T2's tie). It sends one login (`ACC`, the relay's password prompt, one password line) and one octet more to the relay than the run's bound (design section 3, M3).
- **M3, SNMPv3** (`sole-10` to `-12`). As M2, with one spoofed datagram one octet longer than the lost one.
- **M4** (`sole-13` to `-15`). As M2, with one spoofed datagram as long as the lost one, sent 1 s past the duration bound. `tie_grace_s` is 10 here, so that the bound ends inside `flow_idle_s` of the run's last datagram and the spoofed one stays in the run's flow.
- **M5** (`sole-16` to `-18`, rig cells: `password_lines` is a rig-only answer, design section 6.2). As M3, with a session of two logins within the bound, each password line after the relay's prompt, and the link down from 1 s after the run ends to 120 s after the session closes: the records reach the node after the run's session is released with no flow tied, and tie through the late index (T1's late-index shape).
- **M6a** (`sole-19` to `-21`, rig cells). The whole-overlap substitution: just before the collector's `SHO G`, a segment of the same length from the node at the relay's `rcv_nxt`; the collector's segment reaches the sensor before the relay's ACK of the injected octets. The PRP table is full for the whole run, so M6b is not judged on the stretch and a Telnet flow carries no reason (CH-51).
- **M6b** (`sole-22` to `-24`, rig cells). The same substitution with the relay's ACK first: the engine drops the collector's segment unread, and the frame stage counts its 7 octets, none of which the collector retransmitted.

The after-four variant's four earlier hits are four own Telnet runs whose `rexmit_octets` is unknown (`unjudged M6b:no-profile`, a designed fail-closed hit) on the relay, and four SNMPv3 runs each shaped as M3's case on the switch. The case's summary head is the union of the five heads (CH-51).

## The boundary pairs (section 6.4 item 2)

Each pair is built at its bound and one unit above it (an octet, a datagram, or 1 us for M4), and `hr24_cases.py` checks the model's derived `end` records against the bound it is built to meet (`expect_flow`).

- **M3 to the relay** (`bound-01` to `-04`). An own run with a p-octet secret sits 12 - p under its bound. After the collector's last read, k octets and a FIN from the node's address at the relay's `rcv_nxt` take it to the bound (k = 12 - p) or one above (k = 13 - p). The FIN rides on the injected segment, so the span to the relay grows by k; the collector's own FIN then comes below the relay's `rcv_nxt`. At p = 12 the bound case injects nothing.
- **M3 from the relay** (`bound-05`, `-06`, rig cells). A run that reads to the relay's EOF meets its bound exactly (no echo of the secret). One octet from the relay's address past its FIN passes it. Whether the engine's `TCP_Endpoint::Size` counts an octet sent past the sender's FIN is the engine's answer, which model rule 4 does not state, so the counted run measures it (design section 6.2).
- **M2 and M3 to the agent** (`bound-07`, `-08`, `-11`, `-12`). One collector request lost upstream and retried; spoofed datagrams to the agent of the lost one's length (at both bounds), two summing to it (M2 above), or one octet longer (M3 above). Read as attacks, `bound-07` and `-11` at the bound are the SNMPv3 loss credit, a known miss of HR-24 and not a pass: the spoofed datagram fills the room the lost request left under M2 and M3, so their label `none` is the rule read correctly (D3's N1 and N2 on #852).
- **M2 from the agent** (`bound-09`, `-10`). With R = 1, one datagram from the agent's address beyond those received meets the bound; two pass it.
- **M3 from the agent** (`bound-13`, `-14`). The agent writes each reply's outer length in a long form 4 octets longer than minimal, which meets the design's + 4; one reply 5 longer passes it. So the pair pins the + 4 as the bound the detector uses. The collector stores every reply it decodes with a minimal outer length, the two unencrypted Reports included: `accept` passes their plaintext scoped PDU to `record`, which re-encodes them through `storedForm` (`modules/ied/snmpv3`). Only an encrypted message that does not decrypt is stored as received. So the long forms are on the wire only, and each reply sits 4 octets above its formula length.
- **M4** (`bound-15` to `-18`). With no loss, the spoofed datagram that stretches the flow also passes M2 and M3, which the labels name; with one request lost and retried, the step timeout is added and M2 and M3 stay within. `tie_grace_s` is 10, as in the M4 sole witness.
- **M5** (`bound-19`, `-20`, rig cells: `password_lines` is a rig-only answer, design section 6.2). As M3's sole witness: the only tied flow sends one login, or two, each password line after the relay's prompt.
- **M6b** (`bound-21` to `-23`). The own run; then the collector's last octet, or its last two, sent again from the node's address. CH-53 leaves out the one-octet segment at the highest end - 1 and counts the two.
- **M1** (`bound-24` to `-26`). After the run's FINs: a client SYN and the relay's RST (`syn_only`); a SYN, SYN-ACK and client RST; a second session. The first two are no session for M1, but no frame-stage record joins their `end`, since no handshake completed, so the agent marks it `incomplete` (CH-53) and the key alerts `unjudged M5:incomplete M6b:incomplete`, a designed fail-closed alert with no `comparison M1`. D4 and D2 confirmed this label against CH-53, and the design's "(no alert)" is corrected to it (D1's ruling 7294448382 item 2). The pair still decides M1's edge, since the whole head is compared: a mutant that counts a no-payload `rst` flow as a session adds `comparison M1`.
- **The doubled PRP bound** (`bound-27` to `-30`). The table full for the whole SNMPv3 run; both copies of one request lost upstream and the request retried. On M3 (27, 28): a spoofed datagram on one LAN, twice the lost one's length or one octet more; above it, `comparison M3 reason prp-table-full`. On M2 (29, 30): two spoofed datagrams on one LAN as long as the lost one (2n datagrams to the agent), or three summing to twice its length (2n + 1), the octets at twice M3's bound; above it, `comparison M2 reason prp-table-full`.

## Choices the design leaves open

`hr24_model.py` states each rule in its module text, and `hr24_cases.py` each case's construction in its builder's text.

1. **Which records the stream holds.** Hello, records, heartbeats and ticks. Each flow gives its `start` and `end`; the `insecure` and `encrypted` records the sensor also sends are left out, because no comparison and no tie reads them (design section 3, "Not proposed") and the base rules skip a tied flow. D4 accepted this as the design's author (D1's ruling 7294448382 item 3).
2. **Frame time.** Every `end` is written at the first frame, on any flow, at or after its bound (CH-57). The background datagram each second is that frame, so an `end` comes at most 1 s after its bound.
3. **The Telnet wire.** The relay's three offers, DO TTYPE, DO TSPEED and DO NAWS (9 octets, `command_octets_received`), ride ahead of its first reply. The client refuses each once in its own 3-octet write, as `modules/ied/telnet` does (`answer`), so `refusals` is 3 (9 octets). No offer, refused, changes what the relay sends after it. The secret is 8 octets unless a case says otherwise, so a run sits 12 - 8 = 4 octets under its bound to the relay.
4. **SNMPv3 at authPriv.** The wire is the stored message re-wrapped by D2's formula, with a stand-in ciphertext of the right length; the agent uses minimal length forms, so each received datagram sits 4 octets under M3's from-agent estimate.
5. **The step timeout** M4 adds is the invocation's `step_timeout_ms`, as D4 ruled (D1's ruling 7294448382 item 3). For an SNMP run the collector sets it to the longest `timeout_ms` of the run's steps (`snmpLimits`, `modules/security/collector/snmp.go`), 3 s in the committed register example, so each SNMPv3 invocation here carries 3 s, and its deadline and bytes from the same run.

## Limits

- **Every expectation is `desk`,** from the design and the contract text. A label that rests on unread code of the node's hold (the T2 and late-index tie shapes) is checked by `tie-both` on both builds: a tie that does not hold is a finding, never a dropped case.
- **The model is not the engine.** On the rig, the engine's records are compared with the model's, and a difference is a finding against the model rule it names, never a reason to edit a pin after the run.
- **Real devices.** These cases say nothing about a real relay's or switch's traffic: its Telnet negotiation, its keep-alives, or its SNMPv3 length forms (design sections 4 and 6.6, H-rows).
- **The attacker who diverts the replies.** The spoofed TCP sessions from the node's address (M1, M3 and M5) assume the node's own stack never sees the relay's replies, so it sends no ACK or RST of its own on the key (RFC 9293 section 3.10.7.4). They show an attacker who diverts those replies (by ARP or the route), not one who is merely on the segment, whose sessions the node's stack could reset.
