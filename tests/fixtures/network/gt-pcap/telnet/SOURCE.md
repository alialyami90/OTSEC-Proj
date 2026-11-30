# GT-PCAP: Telnet (D6, brief P4-4-SB-G1)

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| `telnet-own-run.pcap`, `telnet-own-run-2lines.pcap` and `telnet-own-run-3lines.pcap`, pinned by `telnet.sha256` | Written by D6, 2026-12-01, with `tests/integration/gt_pcap/kinds.py` (stdlib only: `synth.py`, `pcapfile.py`) | Synthesized frame by frame, never recorded through a kernel and never sent. TEST-NET-1 addresses (RFC 5737) and locally administered MACs | This project's own. Not committed: `kinds.py` rebuilds them byte for byte |
| `<capture>.tsv` for each | `kinds.py`'s labels, written from its construction. The pinned tshark 4.2.2 reads every row in `a6-gt-pcap.yml`'s `kinds` job (`kinds_tshark.py`), which fails on any row it reads differently | `flow`, `service`, `identity`, `insecure`, `secret-slot` and `case` rows | `desk` until D4 accepts each label file and D2 reviews it. Every result on them is `simulated` |

**What they hold.** The platform's own Telnet session with a SEL-751, as C2 runs it (plan §2B): the node, 192.0.2.5, connects to R1, 192.0.2.40:23; R1 sends its banner and the Level 0 prompt; the node sends `QUI` and `ID` at Level 0, then `ACC`, the password at `Password: ?`, `SER 8`, and `QUI`, and closes. The three captures differ only in the password lines: one accepted line; one refused and one accepted; two refused and one accepted. So they give `password_lines` 1, 2 and 3 (C13 0.3's CH-55; SL-T25 (k); N-6 leg (2)), and `login.attempts` the same (C13 0.1 §4.3).

**The markers (SL-T25 (b)).** The to-device markers are the password lines, each a test value made for its capture and in no other capture. The from-device marker is `GTMARK-T25B-7F3A9C2E`, R1's TID in these runs, so it is in the Level 1 header and the SER report and in no frame to R1. The `case` row names both and cites the frames. **HR-24 stage 2's own runs (`hr24-ownrun-*`) are not built.** When they are, they may cite these captures (D1, for this brief).

**What the relay sends** follows the project's SEL-751 profile at its defaults (`tests/safety/recording_simulator/profile_sel751.py`): no echo, and no STX/ETX framing. The `ID` reply is Figure 7.38 and the `SER 8` reply Figure 10.16 of the SEL-751 manual, as transcribed in `tests/safety/recording_simulator/documented/sel-751/` (manual examples, not device output); the SER report's TID is set to the marker. The banner is `TCBAN`'s default, `TERMINAL SERVER` (Table 4.104 there).

**Labels.** One `flow` marked `platform-own`; one `service` with the banner as its `version`; `identity` rows for the banner and for `fid`, `devid` and `partno` from the `ID` reply (C13 0.1 §4.3); one `insecure` row, `reason=telnet`, `login=placed`, with no user, because SEL Level 1 has none; and one `secret-slot` per password line.

**`inference`, and points for D4 and D2:**
- That R1 sends its banner and then the Level 0 prompt on connect, and negotiates no Telnet option.
- The slot is the password's octets without the line end. C13 0.1 §3.2 places it "after the password prompt up to the line end", which this reads as not covering the CR LF. D4 confirms or corrects that before any redaction is judged on it.
- A refused password gives a new `Password: ?` (the profile; S22 p. 7.33).
- The asset table: R1 is `6a1f3c2e-0d4b-4e8a-9c71-2b5d8e0f1a40`. The node is in no asset table. A replay that resolves R1 needs a C1 record with a direct endpoint on 192.0.2.40, as the DNP3 set's are (`../SOURCE.md`).
- The secret-slot cases of plan §2D (a third party's login, one byte per frame, IAC beside the password, retransmission, PRP copies, echo, midstream, a password before its prompt) are not here. They belong to the `secret` set.
