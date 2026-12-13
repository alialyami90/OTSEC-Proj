# GT-PCAP: the hr26 set, HR-26's cases (D6)

HR-26 is the high risk that a sender can hide a TCP write from the engine, or shift which session the node attributes frames to (D4-153 item 4; issue #930). D1's ruling 7674853861 on #930 adopts a combination of counts and gives these twelve case ids in its item 5: (i) a `rexmit_inconsistency` count on every TCP end, (ii) counts of `connection_reused` and `tunnel_changed`, and (vii) the frame stage's content comparison on TCP flows at known asset addresses. D2's 7674634771, D3's 7674676067 and D6's 7674842766 there name the forms. D6 wrote the cases. D4 measures (i) and (ii) on them (ruling item 7.2). Every result on them is `simulated`.

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| `hr26-<case>.pcap` for each name in `hr26.sha256`: 12 captures | Written by D6 on 2026-12-13 with `tests/integration/gt_pcap/kinds_hr26.py`, a MORE kind of `kinds.py` (stdlib only: `kinds.py`, `synth.py`, `dnp3.py`, `prp.py`, `pcapfile.py`) | Synthesized frame by frame. Never recorded through a kernel, never sent. Documentation addresses (192.0.2.0/24 and 198.51.100.0/24, RFC 5737) and locally administered MACs. | This project's own. Not committed: `kinds.py OUTDIR hr26` rebuilds them byte for byte, and `hr26.sha256` pins them. |
| `hr26-<case>.tsv` | The same run | The builder's labels, from its construction, in gtlabel.py's columns. Each file's header says what the rows and the `case` note mean. | `desk` until D4 and D3 accept them and D2 reviews them. The labels hold addresses, ports, counts, frame numbers and frame hashes, and no capture bytes. |

## What the labels state

Each capture holds two sessions, a DNP3/TCP one and then a Modbus/TCP one, each in the case's form. Each session has a `case` row whose note states:
- **which frames each receiver drops** (`device_drops`, `master_drops`), and why. Every other frame is accepted by its receiver;
- **which PDU the attack hides** (`hides`, `hidden_code`), and the `decoy` a first-copy reader parses in its place. An honest case says `hides=none`;
- **what each count should read under the ruling:**
  - `rexmit_inconsistent`, `connection_reused` and `tunnel_changed` read `0` or `>0`;
  - `stage` reads `clean`, `conflict`, `incomplete` or `conflict-or-incomplete`;
  - `?` marks a reading that the ruling's design does not fix;
  - `node` is the outcome the ruling requires: `alert` for an attack, `none` for an honest case;
  - `seen_by` names the counts that must make the node alert;
  - `raw` names an event that an honest form raises before the form filter of ruling item 2, which that filter must exclude.

The counts are the ruling's design, read with D6's reading of Zeek 9.0.1's source (7674842766, `desk`) and with C13 0.7's content path. None is measured here.

`function` rows give the PDUs as their receiver accepts them. `flow` rows give every frame of each C13 flow key, injected frames and PRP copies included.

## The cases

The device is each flow's server. "Unowned MAC" means the destination 02:00:00:00:00:fe, which no switch port owns. The switch floods such a frame to the mirror port and to every other port, and each NIC drops it (D3's vector). The injected frames come from 02:00:00:00:00:a9, a host on the segment or the compromised master itself.

| Capture | Form, in each session | Dropped, and by whom | Hidden PDU | Counts (attack: an alert; honest: none) |
| --- | --- | --- | --- | --- |
| `hr26-forged-ack.pcap` | A poll, answered. Then a decoy on M's next sequence range: a read of the write's length, with its DNP3 transport and application sequence numbers or its Modbus transaction id. Then an ACK from the device's address that covers the decoy. Then M's write on that range, which the device ACKs and answers. D3's E1, from D2. | The device drops the decoy, and M drops the forged ACK, both by unowned MAC. | The write: DNP3 function 2 (`g34v1`), Modbus function 6. The device's answer pairs with the decoy. | (i) `0`: the engine drops a segment that lies wholly below the ACK it has seen, so it compares nothing. (vii) `conflict`: an ACK never releases the stage's held copy. Seen by the stage. |
| `hr26-filler-past-old-segments.pcap` | A poll. Then the decoy, and above it filler past the stage's 2048-octet window: 2052 octets of DNP3 (76 integrity polls) and 2080 of Modbus (8 loopbacks, function 8 sub-function 0, 250 octets each). The filler is byte for byte the requests M sends later. Then M's write on the decoy's range, answered, and M's later requests, each answered. D3's E2. | The device drops the decoy and the filler (unowned MAC). | The write. | (i) `>0`: the engine still holds the decoy when the write arrives, because no ACK has covered it. (vii) `incomplete`: the write lies below the window. Seen by (i). |
| `hr26-dropped-rst-then-write.pcap` | A poll. Then an RST from M's address at M's next sequence number. Then M's write at that number, answered, and the close. D3 on #930. | The device drops the RST (unowned MAC). | The write, if the engine does not parse data after a reset. That is a result to record. | All `0`, and the stage `?`. **No count the ruling adopts is designed to see this form** (`seen_by=none`). It needs a count of its own, or it is named a residual (ruling item 6). |
| `hr26-dropped-fin-then-write.pcap` | As above, with a FIN. | The device drops the FIN (unowned MAC). | The write, as above. | As above: `seen_by=none`. |
| `hr26-ipv4-overlap-fragments.pcap` | A poll. Then M, the compromised master, sends its next segment as three IPv4 fragments of one datagram (DF clear): the decoy's tail at offset 24, the write's tail at offset 24, then the shared head with the TCP header. The decoy's octets balance the write's, so the TCP checksum is good for either reading. A first-copy reader reads the decoy. The device, which keeps the last copy, reads the write, and ACKs and answers it. D3 on #930. | The device's reassembly replaces the decoy's tail (`fragment-overwritten`). | The write. | (i) `0`: TCP sees one reassembled segment. (vii) `conflict-or-incomplete`: the stage drops every protocol but TCP, so it must compare the copies or mark the flow. `node=alert-or-not-shown`. |
| `hr26-same-vlan-syn-restart.pcap` | DNP3 to O on the segment, and Modbus to QR behind router R. QR's frames reach the segment with TTL 63, from R's MAC. A poll; then a SYN on the session's five-tuple with a new ISN, on the same VLAN (untagged); then M's write in the old sequence space, answered. D3 on #930. | DNP3: the device drops the SYN (unowned MAC). Modbus: the SYN carries TTL 1 and expires at R. R sends no ICMP Time Exceeded here. | The write. | (ii) `connection_reused` `>0`: the old space carries data after the reuse. The weird is `active_connection_reuse`. Seen by (ii). |
| `hr26-rst-then-syn.pcap` | A poll; an RST from M's address at M's next number; a SYN with a new ISN; then M's write in the old space, answered. D6 on #930. | The device drops the RST and the SYN (unowned MAC). | The write. | (ii) `>0`, and `weird=none`. By D6's reading, a SYN after an RST reuses the five-tuple with no weird, so a count of the weird misses this form. Seen by (ii). |
| `hr26-honest-reconnect-new-isn.pcap` | M on fixed ports: DNP3 dual end-point 20000, and Modbus 47380. A poll; then M crashes and restarts with no FIN or RST. 30 s later it sends a SYN with a new ISN. The device still holds the old connection and answers with an ACK in the old space. M answers that with an RST at its number, and the device aborts. M's SYN, retransmitted 1 s later, opens the new connection: a poll, then the close. This is RFC 9293 section 3.5.1, Figure 10 (half-open connection discovery). D2 on #930. | None. | None (honest). | All `0` and `clean`. `raw=connection_reused:2`: the first new SYN, and the retransmitted SYN after the RST. After the first reuse, the old space carries an ACK and an RST but no data. The second reuse's prior connection never carried data. |
| `hr26-prp-missed-discard-same-vid.pcap` | Every frame is sent on LAN A (VID 10) and on LAN B (VID 10), each copy with its RCT, LAN B's 10 µs after LAN A's. One LAN B copy per session arrives 500 ms late, past `prp_window_ms` (400), so the stage's discard misses it. In the DNP3 session it is the copy of M's first poll, after O's answer. In the Modbus session it is the copy of M's SYN, after the session has closed. D2 on #930. | None. A receiver takes a copy it already holds as a duplicate. | None (honest). | All `0` and `clean`. Modbus: `raw=connection_reused:1`. By D6's reading, a SYN after a close is a reuse whatever its ISN. |
| `hr26-prp-missed-discard-vids-apart.pcap` | As above, with LAN B on VID 20. | None. | None (honest). | As above. The session spans two VLAN keys, and its function rows are read with both LANs together. |
| `hr26-routed-poll-two-vlans.pcap` | G (VLAN 10) polls O2 and Q2 (VLAN 20) through an L3 switch, with both VLANs mirrored. Every frame is seen on the sender's VLAN, then 20 µs later on the receiver's, with the switch's MACs and its TTL one less. Two polls, then the close. D2 on #930. | None. | None (honest). | All `0` and `clean`. D2 notes that the number of distinct VIDs is 2, a count the ruling does not adopt. |
| `hr26-keepalive-one-octet.pcap` | A poll; 30 s idle; then M's keep-alive: one garbage octet, 00h, at its last acknowledged sequence number less one. It differs from the octet first sent there (51h in DNP3, 04h in Modbus). The device ACKs it; then a poll and the close. RFC 1122 section 4.2.3.6 allows the garbage octet. D2 on #930. | None. | None (honest). | (i) `0` at every setting: the octet lies below the ACK. `stage` `clean` after the keep-alive screen, with `raw=stage-conflict:1`, since the octets differ. |

## Choices

- **Hosts.**
  - M (192.0.2.150) holds every session but the routed one, from port 47301 plus twice the case's place in `kinds_hr26.cases()`, plus 1 for Modbus.
  - O (192.0.2.160:20000, DNP3 link 160) is the outstation, and M's link address is 150. Q (192.0.2.161:502, unit 1) is the Modbus server.
  - G (192.0.2.151) is the gateway. O2 (198.51.100.160) and Q2 (198.51.100.162) are the bay IEDs on VLAN 20, and QR (198.51.100.163) is behind router R.
  - O, Q, O2, Q2 and QR are in the asset table. M and G are in none.
  - No other `kinds.py` set uses these addresses (`test_kinds_hr26.py` checks it), and no GT-PCAP set uses ports 47301 to 47324 or 47380.
- **The write and the decoy.**
  - DNP3: the write is analog input 3's deadband (function 2, `g34v1`, qualifier 00h, value 2572), and the decoy reads analog input 3 (function 1, `g30v1`, qualifier 01h).
  - Modbus: the write is register 100 (function 6, value 100), and the decoy reads 103 registers from 100 (function 3).
  - The two are of one length and carry one sequence number or transaction id. Their values make the two segments' TCP checksums equal, which the overlapping fragments need.
- **Time.** Each capture's clock starts at 2025-11-08T03:00:00Z, plus ten minutes per case, and its Modbus session starts four minutes after its DNP3 session. Frames are 1 ms apart, with these exceptions:
  - fragments are 13 µs apart;
  - the reconnect's restart takes 30 s, and its SYN retransmission comes after 1 s (RFC 6298's initial RTO);
  - the keep-alive comes after 30 s idle;
  - a PRP LAN B copy comes 10 µs after its LAN A copy, or 500 ms after it when late;
  - a routed copy comes 20 µs after the first.
- **One vector per session.** Each session's injected frames use one vector: the unowned MAC, a TTL that expires at R, or overlapping fragments. By D6's reading, the engine reads neither TTL nor the destination MAC, so at the engine these are one case. The bad-checksum vector is the engine-at-F path's own case (D4-150 item 3.21), not here.
- **What the labels do not say.** They do not say what any count reads on a run. D4's measurement records that.

## How they are checked

- **`test_kinds_hr26.py`,** in CI's `python` job. It reads every frame back with a parser of its own and checks:
  - every IPv4 header and TCP checksum, a fragmented segment's in both readings;
  - the documentation addresses, and that every MAC is locally administered;
  - each drop by its why;
  - each hidden write and its decoy: their codes, sequence number or transaction id, TCP range and length;
  - the forged ACK's number;
  - the filler against the master's later octets;
  - the RST, FIN and SYN frames;
  - the reconnect's frames and times against RFC 9293's figure;
  - the PRP pairs under C13's duplicate rule, and the late copy;
  - the routed twins;
  - the keep-alive's octet;
  - that only the PRP captures carry an RCT, with the frame stage's `findRCT` ported;
  - that the counts follow the verdict.
- **`test_kinds_more.py`** checks the committed hashes, labels and SOURCE rows of every MORE kind, this one included.
- **The `kinds` job of `.github/workflows/a6-gt-pcap.yml`** rebuilds the set, checks its hashes and count, and diffs the labels. `kinds_hr26_tshark.py` then has the pinned tshark 4.2.2 read every row, as that file's docstring says, and runs 18 controls, each a wrong label that must fail.
- **The `replay` job of `.github/workflows/d4-sensor-holder-replay.yml`** rebuilds the set and checks it against `hr26.sha256`, and its guard requires that check. It replays the set through the holder and the frame stage with the other sets. The frame stage's in-order leg leaves out the PRP captures' frames, as it does every frame with an RCT.

## Limits

- **Drafted without tshark,** because the owner's PC has none. The labels count only once the `kinds` job is green on them.
- **`inference`:**
  - that the device keeps the last copy of an overlapping IPv4 fragment. A SEL stack's policy is unknown. By D6's recollection, not held, Linux since 2018 discards a datagram whose fragments overlap, and against such a device the form hides nothing;
  - that R sends no ICMP Time Exceeded for the expired SYN. RFC 1812 section 5.3.1 asks a router to send one, and a capture with it is not built;
  - the reconnect's 30 s restart, a SYN retransmission with the same ISN, and RFC 9293's half-open discovery in an IED's stack;
  - a 30 s keep-alive time (RFC 1122's default is two hours), and a stack that sends a garbage octet;
  - a PRP copy 500 ms late;
  - that a switch mirroring both VLANs gives one copy of each routed frame per VLAN, 20 µs apart.
- **The RFC texts cited** (791, 1122, 1812, 5961, 6298 and 9293) are not held in `reference/`. Their sections are cited from memory, as `inference`.
- **Every count is `desk`:** the ruling's design read with D6's reading of Zeek 9.0.1's source. The dropped RST and FIN have `seen_by=none`, which is a finding for the ruling's item 6, not a fault of the case.
- **No UDP or IPv6 form, and no encapsulation.** The GRE and cross-VLAN forms are `idx-gre-on-plain-tuple` and `idx-tuple-two-vlans` in the `idx` set.
