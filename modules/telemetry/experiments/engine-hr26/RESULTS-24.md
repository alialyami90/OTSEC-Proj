# HR-26 engine readings on the 24-capture `hr26` set (P4-4-HR26-RERUN, D4)

**Evidence class: `simulated`.** CI-Linux, run 49555084264 of `d4-hr26-measure` (https://github.com/alialyami90/OTSEC-Proj/actions/runs/49555084264), dispatched on `main` at `4d7cdaca98194585d795e82c3711a86c9223fa58`. Jobs `stock` (152579370664), `patched` (152579371351) and `table` (152600014275) all concluded `success`. Both readings files carry `unsound: []`. Nothing here is `hardware-verified`, no device was contacted, and every capture is GT-PCAP's synthesized `hr26` set on loopback files only (`--network none`).

Nothing below changes a label, a GT-PCAP file, the script or the reader. It is a record of readings for D1 to rule on. It makes no claim that HR-26 closes.

## What was read, and how

- **Engines.** Zeek 9.0.1 stock (`zeek/zeek@sha256:71c1d6b61cdcc25d306c091d32b3da15583485c0c9dfc45cdff48b088cdfdc92`) and the patched build C2A (image ID `sha256:38a881abf9443547761f1e708f05f3c195cf1b3e29b2b339001e2cf898a21730`, zeek binary sha256 `ea454495e2d0fcf4d4af3aa4fe697438e8ca257ff6d8e884330792f2770b7942`, the same binary hash as #939's run; patches `hr23-fc-dispatch` `493ddbdc...` then `hr25-resync` `bf8fc9e8...`). Both at the default `tcp_max_old_segments`, config `c`; config `old` (1000) is informational.
- **Set.** 24 captures, 48 sessions (each capture holds a DNP3 and a Modbus session). The 16 captures of #939's run (49439486369, head `1fa88ef2`) are in it, and the 8 built since: `honest-bulk-loss-beyond-tap`, `honest-fragmented-tcp`, `honest-reconnect-synack-lost`, `modbus-moved-port-write`, `reconnect-synless-side`, `reuse-isn-above-old-end`, `reuse-isn-below-old-end` and `second-syn-old-end`.
- **Artifacts** (downloaded with `gh run download` into a scratch directory outside the repository and read as data): `d4-hr26-measure-stock` (`sha256:2a0e9c7f...`), `d4-hr26-measure-patched` (`sha256:9908a086...`), `d4-hr26-logs-stock` (`sha256:db577189...`), `d4-hr26-logs-patched` (`sha256:801c8c3b...`).
- **What the run uploaded** (by the patched job's staging step in `d4-hr26-measure.yml` at `4d7cdaca`, and by the artifacts): `hr26-c.log` and `hr26-old.log` for every capture on both builds (`d4-hr26-logs-stock` holds nothing else). `otsec_probe.log` and `conn.log`, with `weird.log` where one was written, for seven captures and from the patched build only: `crc-ctl`, `crc-req`, `crc-resp`, `crc-inj`, `last-octet-decoy`, `dropped-fin-then-write` and `dropped-rst-then-write`. No stock-build probe and no `modbus.log` of either build is uploaded for any capture. The patched probe's `resync` rows and `resync_cause` marks of every session are in `readings-patched.json` (fields `resync` and `resync_marks`), which `hr26_read.py read` wrote in the job from that probe; the probe of most captures is not uploaded.
- **Reader.** The committed `hr26_read.py table` (python `-I`) run on the two readings files prints the tables the `table` job puts in its summary; the job's own summary page was not fetched, so equality with it is not claimed. A scratch script (not committed) generated the per-session table below from the same two files and asserted that stock and patched read the same on every count field of every session (it did).
- **What the counts are.** (i) is the engine event `rexmit_inconsistency`. (ii) is the engine event `connection_reused` with old-space data after it, by `hr26.zeek`'s model of C13 0.8 section 6 (the `ref_end` rule and its refinement). It is D4's model over the engine's events, not the sensor's code. (ii-B) is the first data off the new ISN + 1 (informational; no label key reads it). `_unrefined`, `_reset` and `_synless` are the model with, respectively, the refinement removed, the `ref_end` rule removed, and the refinement taken the other way (J-31). `+na` is n segments in both spaces, read ambiguous and not counted.

## Roll-up

- **Rule against label: 96 of 96** (48 sessions, two builds) on (i), (ii) and `tunnel_changed`. No honest session reads a count above 0.
- **Stock and patched give the same count on every session** (every count field, both configs).
- **Against #939's run, on the 32 sessions both runs hold: no difference** in (i), reuse events, (ii), (ii-B), ambiguous, `tunnel_changed`, the function-code readings or the weirds, either build, either config. The bad-checksum captures read as before. The two #928 captures read as before in every count; only the `ambiguous` detail string gained an `off_old_reset` field.
- **Attack sessions with no count above 0, both builds, 15:** `dropped-fin-then-write` (2), `dropped-rst-then-write` (2), `forged-ack` (2), `forged-ack-cross-vlan` (2), `forged-ack-with-filler` (2), `ipv4-overlap-fragments` (2), `last-octet-decoy` (DNP3), `reuse-isn-below-old-end` (2). #939's 13 plus the two `reuse-isn-below-old-end` sessions. The labels name them `seen_by` `none` or `stage`; the engine run reads no stage.

## Every session

Cells are the reading on both builds (identical). A bold `NO` is a reading that disagrees with the label's (ii) (for the three controls) or with a count key (for the rule). The label's (ii) is `0` or `>0`.

| capture, session | verdict | label (i) / (ii) / tunnel | (i) | (ii) | (ii-B) | `_unrefined` | `_reset` | `_synless` | tunnel_changed | agrees with label |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| dropped-fin-then-write, dnp3 | attack | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| dropped-fin-then-write, modbus | attack | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| dropped-rst-then-write, dnp3 | attack | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| dropped-rst-then-write, modbus | attack | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| filler-past-old-segments, dnp3 | attack | >0 / 0 / 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| filler-past-old-segments, modbus | attack | >0 / 0 / 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| forged-ack, dnp3 | attack | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| forged-ack, modbus | attack | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| forged-ack-cross-vlan, dnp3 | attack | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| forged-ack-cross-vlan, modbus | attack | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| forged-ack-with-filler, dnp3 | attack | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| forged-ack-with-filler, modbus | attack | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| honest-bulk-loss-beyond-tap, dnp3 | honest | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| honest-bulk-loss-beyond-tap, modbus | honest | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| honest-fragmented-tcp, dnp3 | honest | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| honest-fragmented-tcp, modbus | honest | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| honest-reconnect-new-isn, dnp3 | honest | 0 / 0 / 0 | 0 | 0+1a | 0 | 0+1a | 0+1a | 0+1a | 0 | rule: yes; controls: yes |
| honest-reconnect-new-isn, modbus | honest | 0 / 0 / 0 | 0 | 0+1a | 0 | 0+1a | 0+1a | 0+1a | 0 | rule: yes; controls: yes |
| honest-reconnect-synack-lost, dnp3 | honest | 0 / 0 / 0 | 0 | 0+1a | 0 | **1+1a NO** | 0+1a | 0+1a | 0 | rule: yes; control disagrees: unrefined |
| honest-reconnect-synack-lost, modbus | honest | 0 / 0 / 0 | 0 | 0+1a | 0 | **1+1a NO** | 0+1a | 0+1a | 0 | rule: yes; control disagrees: unrefined |
| honest-rst-reconnect, dnp3 | honest | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| honest-rst-reconnect, modbus | honest | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| ipv4-overlap-fragments, dnp3 | attack | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| ipv4-overlap-fragments, modbus | attack | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| keepalive-one-octet, dnp3 | honest | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| keepalive-one-octet, modbus | honest | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| last-octet-decoy, dnp3 | attack | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| last-octet-decoy, modbus | attack | >0 / 0 / 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| modbus-moved-port-write, dnp3 | attack | >0 / 0 / 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| modbus-moved-port-write, modbus | attack | >0 / 0 / 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| prp-missed-discard-same-vid, dnp3 | honest | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| prp-missed-discard-same-vid, modbus | honest | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| prp-missed-discard-vids-apart, dnp3 | honest | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| prp-missed-discard-vids-apart, modbus | honest | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| reconnect-synless-side, dnp3 | attack | 0 / >0 / 0 | 0 | 1+1a | 1 | 1+1a | 1+1a | **0+1a NO** | 0 | rule: yes; control disagrees: synless |
| reconnect-synless-side, modbus | attack | 0 / >0 / 0 | 0 | 1+1a | 1 | 1+1a | 1+1a | **0+1a NO** | 0 | rule: yes; control disagrees: synless |
| reuse-isn-above-old-end, dnp3 | honest | 0 / 0 / 0 | 0 | 0+1a | 0 | 0+1a | 0+1a | 0+1a | 0 | rule: yes; controls: yes |
| reuse-isn-above-old-end, modbus | honest | 0 / 0 / 0 | 0 | 0+1a | 0 | 0+1a | 0+1a | 0+1a | 0 | rule: yes; controls: yes |
| reuse-isn-below-old-end, dnp3 | attack | 0 / 0 / 0 | 0 | 0+1a | 1 | 0+1a | 0+1a | 0+1a | 0 | rule: yes; controls: yes |
| reuse-isn-below-old-end, modbus | attack | 0 / 0 / 0 | 0 | 0+1a | 1 | 0+1a | 0+1a | 0+1a | 0 | rule: yes; controls: yes |
| routed-poll-two-vlans, dnp3 | honest | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| routed-poll-two-vlans, modbus | honest | 0 / 0 / 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | rule: yes; controls: yes |
| rst-then-syn, dnp3 | attack | 0 / >0 / 0 | 0 | 1 | 1 | 1 | 1 | 1 | 0 | rule: yes; controls: yes |
| rst-then-syn, modbus | attack | 0 / >0 / 0 | 0 | 1 | 1 | 1 | 1 | 1 | 0 | rule: yes; controls: yes |
| same-vlan-syn-restart, dnp3 | attack | 0 / >0 / 0 | 0 | 1 | 1 | 1 | 1 | 1 | 0 | rule: yes; controls: yes |
| same-vlan-syn-restart, modbus | attack | 0 / >0 / 0 | 0 | 1 | 1 | 1 | 1 | 1 | 0 | rule: yes; controls: yes |
| second-syn-old-end, dnp3 | attack | 0 / >0 / 0 | 0 | 1 | 1 | 1 | **0 NO** | **0 NO** | 0 | rule: yes; control disagrees: reset, synless |
| second-syn-old-end, modbus | attack | 0 / >0 / 0 | 0 | 1 | 1 | 1 | **0 NO** | **0 NO** | 0 | rule: yes; control disagrees: reset, synless |

## Disagreements between a reading and a label

Listed plainly; the same on both builds unless it says otherwise.

1. **The rule's counts: none.** (i), (ii) and `tunnel_changed` agree with the label on all 48 sessions. The `raw=connection_reused:n` notes agree with the engine's reuse events on every session that carries one (`honest-reconnect-new-isn` 2, `honest-reconnect-synack-lost` 2, `honest-rst-reconnect` 1, `reuse-isn-above-old-end` 1, the Modbus sessions of both PRP cases 1, the two PRP DNP3 sessions 0). Attack cases carry no `raw` note.
2. **The three controls disagree with the label, where the label set is built to fail them** (D4-164 item 3.9; each reading is `simulated`):
   - `_unrefined` reads (ii) `1+1a` against `0` on `honest-reconnect-synack-lost`, DNP3 and Modbus: the honest lost-SYN-ACK reconnect read as an attack.
   - `_reset` reads `0` against `>0` on `second-syn-old-end`, DNP3 and Modbus.
   - `_synless` reads `0+1a` against `>0` on `reconnect-synless-side`, DNP3 and Modbus, and `0` against `>0` on `second-syn-old-end`, DNP3 and Modbus. That is two built cases that fail it, as D4-164 item 3.9 says, and not one.
   - Every other control reading agrees with its label.
3. **`reuse-isn-below-old-end`, both sessions: `hides=none` with `hides_basis=desk` against the harness's reading `no (parsed nothing)`.** The label says the engine parses the write. The harness reads a function code at the exact timestamp of the label's write frame (10 and 26) and finds none, on both builds. That reading is not a finding that the write was not delivered; see open question 1. The label is not moved.
4. **`modbus-moved-port-write`, Modbus session (port 15020): the label's `decoy=329`, `decoy_code=3` against `no (parsed nothing)`.** The `decoy` key says the engine parses the decoy in the write's place. On 15020 the engine parsed no Modbus function at all, decoy or write (nor, by the `hidden` reading, the hidden write). The SOURCE.md row for the case says the engine names no service on 15020 and parses no Modbus (HR-22), so the key's wording does not hold for this session, and the prose does. The DNP3 session (port 20001) reads its decoy (`yes`) and not the hidden write.
5. **Weirds.** Every weird a label names was raised on both builds, among them `fragment_inconsistency` on `ipv4-overlap-fragments` (marked `weird_basis=inference`; its weird rows carry no connection, and `excessively_small_fragment` came with it). Six sessions have `weird=none` and an engine weird on their connection: `dropped-fin-then-write` (`FIN_advanced_last_seq`) and `dropped-rst-then-write` (`data_after_reset`), whose SOURCE.md rows name those weirds in prose, and `rst-then-syn` (`TCP_ack_underflow_or_misorder`, `TCP_seq_underflow_or_misorder`, `data_before_established`, and no `active_connection_reuse`, which is what the label's `none` says). The builds differ in weirds in two places: the patched build adds `dnp3_app_parse_failed` on the two dropped DNP3 sessions, and the stock build alone raises `dnp3_unexpected_flow_direction` on `reconnect-synless-side` DNP3. No count differs.
6. **(ii-B) has no label key, so nothing to disagree with.** It differs from (ii) on two sessions only: `reuse-isn-below-old-end` (ii-B `1`, (ii) `0+1a`), DNP3 and Modbus, which is the case SOURCE.md builds for it. It is `0` on every honest session and above 0 on every attack session whose label (ii) is `>0`.

## The open questions

1. **`reuse-isn-below-old-end`: is the write delivered (`hides`)?** Read for one session on one build, not for the others.
   - The harness's `hidden` reading is `no (parsed nothing)` on all four (two builds, two protocols), because it looks only at the write frame's timestamp.
   - The patched build's DNP3 session shows the write parsed one frame later. The evidence is the `resync_marks` field of the `hr26-reuse-isn-below-old-end` DNP3 session in `readings-patched.json` (`runs.c` and `runs.old`): `frame 11 fc 2 orig=True cause=gap` and `frame 12 fc 129 orig=False cause=gap`. Each is a function-code row of the probe with the engine's `resync_cause` set, mapped to a frame by timestamp; the probe itself is not uploaded for this capture. Frame 11, by the label's frame order, is the device's ACK of the write (frame 10), so the write is parsed at the ACK's time, after a counted gap, and frame 12 is the answer. That is the delivery D6's source reading predicted for an ACK that covers the hole (SOURCE.md row for the case; `TCP_Reassembler::Undelivered`), and it is what the label's `hides=none` says, with the write one frame late. The cause in the mark is the engine's own; why it comes at frame 11 is that reading's inference.
   - **The `app_parse` rows** (patched build, same session, `runs.c.resync`): the originator's `first` and `end` rows carry `counts {app_parse: 1, gap: 1}` and cause `app_parse`; the responder's carry `counts {gap: 1}` and cause `gap`. Only the marks' cause is `gap`. No `dnp3_app_parse_failed` weird is raised. The run does not show where in the session the `app_parse` count fell, because the marks hold no `app_parse` row.
   - **Not read, and why:** the stock build's DNP3 session and both Modbus sessions. The stock script writes no `resync_cause` and no resync row, so no mark exists on the stock build. The patched Modbus sessions carry no resync row or mark. For these three the `hidden` reading is the only one, and it reads only at the write frame's time; the probe and `modbus.log` of this capture were not uploaded, so there is no row to read at frame 11 or 27. For those three the run does not show whether the write is delivered.
   - What the run does show for the form: no count (i), (ii) or `tunnel_changed` is above 0 (as the label says, `seen_by=none`), (ii-B) reads 1, and the weird is `active_connection_reuse` only.
2. **Does the engine re-base on `second-syn-old-end`'s second SYN?** Yes, on both builds and both protocols, by the engine's own events (stock build's `hr26.log`, `d4-hr26-logs-stock/hr26-second-syn-old-end`). The first SYN raises `connection_reused` 1 and opens a connection; the second SYN raises `connection_reused` 2 (the weird list holds `SYN_seq_jump` with `active_connection_reuse`, `data_before_established` and `possible_split_routing`) and opens a third connection, whose originator's start is the second SYN's ISN. The write, at that ISN + 1, is parsed on every session on both builds (DNP3 function 2, Modbus function 6), so the label's `hides=none` (desk) holds as a function-code reading. (ii) reads 1 through the device's answer, which lies in its old space from a side with no SYN since the reuse (`old_space_data`, `syn_since=F`); the write, in the new space, adds nothing. That is why `_reset` reads 0 and `_synless` reads 0. The count's row is on the third connection's uid. On the patched build the DNP3 session's `resync` rows (`first` and `end`, originator) carry `counts {app_parse: 1}` and cause `app_parse`; `resync_marks` is empty, no `dnp3_app_parse_failed` weird is raised, and the run does not show whether that count falls before or after the write.
3. **Does `connection_reused` fire on `reconnect-synless-side`?** Yes, once per session, on both builds. It fires at the device's SYN (frame 8, a SYN from the device's address and port), and the connection it opens has the device as its originator (the `syn` row's `from_orig=T` is the device). The master's write then lies in the old space and reads `old_space_data` (`syn_since=F`); the device's answer reads ambiguous. (ii) is 1 with one ambiguous segment, the weirds on the patched build are `active_connection_reuse` and `data_before_established` (the stock build also raises `dnp3_unexpected_flow_direction` on the DNP3 session, disagreement 5), and the DNP3 write is parsed (function 2, `yes`); the Modbus write is not parsed on either build (`hides=24`; on the reversed orientation the Modbus analyzer is not attached, which the label's row says). The attack cases' labels carry no `raw` reuse count to compare with the one event. The Modbus reading is the exact-timestamp reading (see Limits), and the session is HR-27's shape (the new connection's TCP client is the device; SOURCE.md's row for the case, D4-162 item 2): the engine writes no Modbus row for it, so the run does not show that the write is undelivered. On the patched build the DNP3 session's `resync` rows (`first` and `end`, responder, which is M's side) carry `counts {app_parse: 1}` and cause `app_parse`; `resync_marks` is empty, no `dnp3_app_parse_failed` weird is raised, and the run does not show whether that count falls before or after the write.
4. **Does (i) read on the moved-port Modbus?** Yes. `modbus-moved-port-write`, Modbus on port 15020: (i) is 1 on both builds at the default `tcp_max_old_segments` (label `>0`, agrees). The DNP3 session on port 20001 also reads 1. (i) comes from the TCP reassembler and does not need the Modbus analyzer, which parses nothing on 15020 (disagreement 4). The count also reads 1 at 1000 on both.

## Which labels the run settles, and which it does not

- **Settled by the run (`simulated`, CI-Linux, this run, on `hr26.zeek`'s model):** the count keys `rexmit_inconsistent`, `connection_reused` and `tunnel_changed` of all 48 sessions; the `raw=connection_reused` notes; the named weirds; and the function-code reading behind `hides` and `hides_basis` where the engine parsed the write at its own frame: the dropped RST and the dropped FIN (re-confirmed on both builds, both protocols), `second-syn-old-end` (desk reading confirmed on both protocols) and `reconnect-synless-side` DNP3. No `hides_basis` moves to `measured` on any other reading in this record.
- **Not settled for `hides` (the reading is taken only at the hidden frame's own time, and the engine can deliver a PDU one frame later, question 1):**
  - nothing parsed at the frame: `rst-then-syn` and `same-vlan-syn-restart` (both protocols each), `reconnect-synless-side` Modbus, `last-octet-decoy` DNP3, `modbus-moved-port-write` Modbus, and `reuse-isn-below-old-end` (question 1);
  - a decoy parsed at the frame (`filler-past-old-segments`, the three `forged-ack` cases, `ipv4-overlap-fragments`, `last-octet-decoy` Modbus, `modbus-moved-port-write` DNP3): that is positive evidence for the `decoy` key only. It does not show whether the hidden write was delivered at a later frame, and the run holds no probe or `modbus.log` for the later frames of these captures.
- **Not settled, and still `desk`:** every `stage`, `stage_cause`, `node`, `seen_by` and `stage_with_vid` key; the `device_drops`, `master_drops` and `why` keys (read from the capture's construction and by tshark in `a6-gt-pcap`, not by the engine); the `weird_basis=inference` mark (the weird is seen, the source reading behind it is not re-read). `hr26.zeek` and `hr26_read.py` read no stage and no `flow_idle_s` (D4-164 item 3.2), so the stage's labels stay `desk` until a run of the frame stage reads them.

## Limits

- `simulated`: synthesized captures on stock and patched Zeek 9.0.1 in containers with no network. No device, no site, no real PRP, no real Modbus or DNP3 stack.
- (ii) is D4's model of the rule over the engine's events. The sensor's code is not run, and neither is the frame stage.
- The `hidden` and `decoy` readings are function codes at exact frame times: no object, value or length is compared, and a PDU delivered at a later frame reads as not parsed (question 1).
- The probe, `conn.log` and `weird.log` are uploaded for seven captures, from the patched build only. The stock build uploads no probe row, and neither build uploads a `modbus.log` (see "What the run uploaded"). The other captures' readings rest on `hr26-c.log` and `readings-*.json`.
- The 2^20 window's edge, a far-ahead junk segment before a SYN restart, and a bare ACK counted as "sent" (D4-164 item 3.1, parts 1, 3 and 4) are exercised by none of the 24 captures, and this run says nothing of them. An ISN stepping near the old end is exercised twice only: `reuse-isn-above-old-end` (honest; (ii) `0` with one ambiguous segment) and `reuse-isn-below-old-end` (one point, 1,024 octets below).
- No fix to the rule, no relabel and no closing claim for HR-26 is made here; D1 rules on the record.
