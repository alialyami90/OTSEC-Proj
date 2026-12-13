# GT-PCAP: the idx set, the ring-index cases (D6, brief P4-4-RIG-IDX, first PR)

D4-151 item 4 adopts option A on #921: the frame stage writes a ring index beside each ring file, and the agent looks up an engine line's frames in it. D1's ruling 7665992939 binds the lookup rules to a measurement of Zeek 9.0.1 over GT-PCAP (P4-4-C13-08). D6's rows r1 and r7 in 7665982476 name the forms the measurement needs, and they become J-8 and J-14 in C13 0.8's table. These captures are the forms that no set on `main` held at `65c80a45`. D1 gave out their ids. D1's rulings 7667990801 on #924 added the last five, from D3's B1 and B2 and D2's N2 on that PR. Every result on them is `simulated`.

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| `idx-<case>.pcap` for each name in `idx.sha256`: 18 captures | Written by D6 on 2026-12-13 with `tests/integration/gt_pcap/kinds_idx.py`, a MORE kind of `kinds.py` (stdlib only: `kinds.py`, `synth.py`, `dnp3.py`, `pcapfile.py`) | Synthesized frame by frame. Never recorded through a kernel, never sent. TEST-NET-1 (192.0.2.0/24) addresses and locally administered MACs. No host is in an asset table. | This project's own. Not committed: `kinds.py OUTDIR idx` rebuilds them byte for byte, and `idx.sha256` pins them. |
| `idx-<case>.tsv` | The same run | The builder's labels, from its construction, in gtlabel.py's columns. Each file's header says what the rows and the `case` note mean. | `desk` until D4 (labels against C13) and D2 (protocol reading) review them. The labels hold addresses, ports, counts, frame numbers and frame hashes, and no capture bytes. |

## The cases

| Capture | Form | Row | Why no other set serves |
| --- | --- | --- | --- |
| `idx-modbus-write-split.pcap` | Modbus/TCP. Function 3 goes in one segment. Function 16 (four registers) goes in two segments, cut after the MBAP header, the function code and the start address, so the code is in the first. | J-8 | No Modbus PDU in GT-PCAP spans two segments. |
| `idx-dnp3-request-split.pcap` | DNP3/TCP. A direct operate's one link frame goes in two segments, cut at octet 18, so the function code (octet 12) is in the first. The cut leaves the first data block's CRC (octets 26 and 27) in the completing segment, so a reader that checks block CRCs, as a DNP3 link layer must, can accept the code only once segment 2 has arrived. Modbus/TCP has no checksum, so `idx-modbus-write-split`'s code can be read from its first segment with the MBAP header alone. `code_in` is therefore the segment that holds the octet, not the segment at which a decoder can know the code, and a measurement reports the two protocols apart. | J-8 | `resync`'s `split-header-1` to `-9` cut inside the 10-octet link header, so their code is always in the completing segment. Their labels are HR-25's, not C13 rows. |
| `idx-dnp3-gap-filled.pcap` | DNP3/TCP. The same operate in two segments. The first segment's first transmission, which holds the code, was lost before the sensor. The capture holds the second segment, the outstation's duplicate ACK, and 200 ms later the first segment's retransmission, which fills the gap. | J-8 | `secret-telnet-retransmit` repeats a segment the capture already holds. The gaps in `resync`'s `gap-*` and in `secret-http-lost-segment` are never filled. |
| `idx-dnp3-timeout-tcp.pcap`, `idx-dnp3-timeout-udp.pcap` | DNP3 over TCP and over UDP. An integrity poll that no 129 answers, then the master's next poll 6 s later (past `sa_reply_timeout_ms`, 5000), which is answered. | J-8 | `dnp3-unauthorized-operate-no-response` closes its connection 1 ms after its request, and no UDP case leaves a request unanswered. |
| `idx-udp-ip-fragments.pcap` | DNP3 over UDP. An integrity poll whose 129 (256 `g30v1` points in six link frames, 1523 octets) the outstation's IP stack sends as two IPv4 fragments of 1480 and 51 octets, DF clear. A direct operate follows, answered. | J-14 | GT-PCAP's only other fragments are AP-30's overlap defect and HR-24's TCP segments sent as fragments (`hr24-ovl-31`, `-41`, `-42`). |
| `idx-tuple-two-vlans.pcap` | Two DNP3/TCP sessions with one five-tuple, one on VLAN 10 and one on VLAN 20, with their own MACs and sequence numbers, interleaved. This is the "addresses reused across VLANs" limit of C13 0.4's CH-59. VLAN 10's master polls, and VLAN 20's sends a direct operate. | J-14 | `prp-pairs` carries one flow on VIDs 10 and 20 as PRP copies, which the stage discards. These are two sessions. |
| `idx-tags-three.pcap`, `idx-tags-four.pcap` | A DNP3/TCP session behind three and four tags: 802.1ad (88A8h) VID 100, then 802.1Q VIDs 101 to 103. | J-14 ("three and four tags, extending Z-21") | `z21.py` writes Z-21's frames at run time, unlabelled and outside GT-PCAP. |
| `idx-tag-9100.pcap` | A DNP3/TCP session behind one tag with TPID 9100h, VID 100. | Measurement | None in GT-PCAP. |
| `idx-mpls.pcap` | A DNP3/TCP session on an MPLS link between two LSRs, with two labels each way (1001 and 2001 to the server, 1002 and 2002 to the client), TTL 64. | Measurement | None in GT-PCAP. |
| `idx-pppoe.pcap` | A DNP3/TCP session inside PPPoE session 0042h (RFC 2516, PPP protocol 0021h) between the master's router and an access concentrator. Only the session stage is captured. | Measurement | None in GT-PCAP. |
| `idx-dnp3-gre.pcap` | A DNP3/TCP session inside GRE (RFC 2784: no checksum, key or sequence number) between routers 192.0.2.130 and 192.0.2.131. Each direction's outer header has its own identification. | J-14 and the measurement | None in GT-PCAP. |
| `idx-modbus-gap-harmless-fill.pcap` | Modbus/TCP, D3's A4 form (D3's B1 on #924). A read (function 3) whose segment was lost before the sensor; a write of four registers (function 16), whole, in the next segment, which the capture holds first; Q's duplicate ACK; and 200 ms later the read's retransmission, which fills the gap. The write's octets are all in the out-of-order frame, and the filling frame holds none of them. In sequence order the read comes first, so a reassembler that delivers in order delivers the write only at the filling frame. The pinned tshark does: it reads both PDUs there. The `service` row lists both frame 4 (the first request in capture order) and frame 6 (the first in sequence order), so a citation of either matches (D2's N4 on #924). | J-8 | `idx-dnp3-gap-filled` loses the item's own first segment, so its filling frame carries part of the item. |
| `idx-gre-on-plain-tuple.pcap` | DNP3/TCP, D3's A5 form (D3's B2 on #924). A plain session, M to O: a poll, answered. Then one frame in GRE between 192.0.2.130 and 192.0.2.131 carries a direct operate on the session's inner five-tuple, at M's next sequence number and acknowledging O's, so it is in the window. No 129 answers it. M's next poll follows, plain, at that same sequence number, and is answered. So frames 8 and 9 hold the same TCP sequence range from seq 1028 with different octets (35 and 27). An engine whose key ignores the encapsulation sees an overlap with conflicting content, and keeps one copy by its reassembler's rule (`inference`: Zeek keeps the first, D2's N3 on #924). It may then report the operate on the plain session and never parse the second poll, whose 129 then pairs with nothing. The measurement records which PDU the engine reports, as well as whether its conn key counts the encapsulation. A missing second poll is a result of this form, not a fault of the case. | J-14 and the measurement: whether the engine's conn key counts the encapsulation | `idx-dnp3-gre` carries its whole session in GRE, so no plain frame has the key. |
| `idx-two-if-time-back.pcap` | Two sessions at the same times, each seen on its own monitored interface, written in the order a stage reads them (`frames/doc.go`, D2's item 1.4 on #921). Interface A carries M's DNP3/TCP poll session with O. Interface B carries M's Modbus/TCP read session with Q. Each 8 ms pass writes A's frames, then B's. So seven of B's frames, its SYN and its read and response among them, carry times 2 to 7 ms earlier than A's latest. Each session's own frames are in time order. | D2's N2 (a) on #924 | Every other GT-PCAP capture is in time order. |
| `idx-dnp3-fragment-three-segments.pcap` | DNP3/TCP. A write of 256 analog input deadbands (function 2, `g34v1`, an APDU of 519 octets) in three link frames. Each link frame is a TCP segment of its own. Segment 1 holds the whole first link frame, with the function code at octet 12 and that block's CRC, so it does not depend on the CRC point above. | D2's N2 (b) on #924 (its A6 on #921) | Every other DNP3 request in GT-PCAP is one link frame. |
| `idx-dnp3-timeout-interleaved.pcap` | DNP3/TCP. An integrity poll that no 129 answers. 5.5 s later, past `sa_reply_timeout_ms`, M's Modbus/TCP read session with Q comes and goes. Then M's next poll, 6 s after the first, is answered. The first frame of any flow after the timeout is the other flow's SYN, and the poll's own flow's first frame then is the next poll. | D2's N2 (c) on #924 | In `idx-dnp3-timeout-tcp` and `-udp` the only frame after the timeout is the next poll on the same key, so "the key's next frame" and "any flow's next frame" are one frame. |

`idx-tag-9100`, `idx-mpls`, `idx-pppoe`, `idx-dnp3-gre` and `idx-udp-ip-fragments` are the five forms P4-4-C13-08's measurement lists as giving a five-tuple the index never holds (deliverable 1). The ruling's item 2 counts them, and D4-146 item 4.8 tracks them under HR-24.

**Reused, not rebuilt.** J-8's and J-14's other items are already in GT-PCAP:
- a retry with the same sequence number: `dnp3/dnp3-reused-seq`;
- U-3's citation on two keys (CH-50): `dnp3/dnp3-udp-temp-port`;
- a Telnet login: `telnet/telnet-own-run` and the `secret-telnet-*` captures;
- SNMP: the `snmp/` set.

## Choices

- **Hosts.** M is 192.0.2.110 and holds every TCP session, from ports 47101 to 47118, one per case. A case's second session (`idx-two-if-time-back`, `idx-dnp3-timeout-interleaved`) is M's to Q, from port 47201 plus the case's place in `kinds_idx.cases()`, so 47216 and 47218. The UDP sessions are M-frag (192.0.2.111) and M-timeout (192.0.2.112), both on port 20000. O, the outstation, is 192.0.2.120:20000, and Q, the Modbus server, is 192.0.2.121:502. The DNP3 link addresses are 110 and 120. No other GT-PCAP capture uses these addresses or the ports 47000 to 47299, so a replay of every set gives no two captures the same five-tuple. The one exception is `idx-tuple-two-vlans`, whose two sessions share one on purpose. The GRE routers' pair, 192.0.2.130 and 192.0.2.131 (protocol 47, no ports), is in both `idx-dnp3-gre` and `idx-gre-on-plain-tuple`.
- **Time.** Each capture's clock starts at 2025-11-08T02:00:00Z, plus one minute per case in `kinds_idx.cases()` order. Frames are 1 ms apart, with these exceptions:
  - the retransmission comes 200 ms after the duplicate ACK (Linux's minimum RTO);
  - the next request comes 6 s after the frame before it, or, in `idx-dnp3-timeout-interleaved`, 6 s after the unanswered request;
  - in `idx-dnp3-timeout-interleaved`, the other session's SYN comes 5.5 s after the unanswered request;
  - the second fragment comes 13 µs after the first (about one 1514-octet frame at 1 Gb/s);
  - in `idx-two-if-time-back`, the frames are written in the stage's order, so times go back between interfaces (above).
- **The frame in GRE** (`idx-gre-on-plain-tuple`) is a sender's on the span, not M's. Its inner IPv4 identification (5A00h) and its transport and application sequence numbers (9) are its own, and no frame of the plain session carries them. So M's frames are as they would be without it, and no 129 in the capture can be read as its answer.
- **Pipelined Modbus/TCP** (`idx-modbus-gap-harmless-fill`): the write goes while the read is unanswered, with its own transaction ID (2). Modbus/TCP allows this, and a sender on the span chooses it.
- **DNP3.** An APDU goes in transport segments of at most 249 octets, one link frame each. Every link frame of one APDU is in one TCP segment or UDP datagram unless a case says otherwise.
- **Rows.** Rows follow C13's keys. The flow key holds the VLAN, so `idx-tuple-two-vlans` has two flow rows, each with its `vlan` in the note. The service key holds none, so it has one service row, which lists both sessions' first requests. `packets` counts frames and `bytes` sums their link-layer octets, as gtlabel.py's flow rows do. So a fragment without ports, and a frame inside an encapsulation, count as frames of the flow they carry.
- **What the labels do not say.** They state each form from the octets. They do not state what the frame stage, the index or the engine should do with it. C13 0.8 says that, from the measurement.

## How they are checked

- **`test_kinds_idx.py`,** in CI's `python` job. It reads every frame back with a parser of its own (tags, MPLS, PPPoE, IPv4, GRE) and checks:
  - every IPv4 header, outer and inner, and every TCP and UDP checksum, a fragmented datagram's once reassembled;
  - that every address is a test address;
  - each split PDU's segments, and the octet at `code_offset`;
  - the timeouts' times, and the first frame after the timeout where `between` names it;
  - the fragments' flags and identification;
  - each encapsulation's tags, labels, session and outer addresses;
  - the two sessions' VLANs and MACs;
  - the harmless fill: the write whole in the out-of-order frame, the read whole in the filling frame, and no ACK past the gap before it fills;
  - the GRE frame: the plain session's five-tuple, sequence and acknowledgement numbers, and an application sequence number no 129 carries;
  - the frames that go back, by how much, and each session in time order;
  - the three segments: one whole link frame each, every link CRC good, FIR and FIN, and the code at octet 12 of the first. The CRC is written in the test, and checked against CRC-16/DNP's catalogue value, EA82h over "123456789";
  - that no frame ends in PRP's suffix by chance.
- **`test_kinds_more.py`** checks the committed hashes, labels and SOURCE rows of every MORE kind, this one included.
- **The `kinds` job of `.github/workflows/a6-gt-pcap.yml`** rebuilds the set, checks its hashes and count, and diffs the labels. `kinds_idx_tshark.py` then has the pinned tshark 4.2.2 read every row, as that file's docstring says, and runs 27 controls, each a wrong label that must fail.
- **The `replay` job of `.github/workflows/d4-sensor-holder-replay.yml`** rebuilds the set and checks it against `idx.sha256`. Its guard requires that check. It replays the set through the holder and the frame stage with the other sets.

## Limits

- **Drafted without tshark,** because the owner's PC has none. The labels count only once the `kinds` job is green on them.
- **`inference`:**
  - that a SEL relay's DNP3 map would fill a 129 with 256 analog points, or that a master would write 256 deadbands in one request;
  - that MPLS, PPPoE, GRE or a 9100h tag reaches a substation sensor's span (a WAN or uplink port, not a station bus);
  - the RTO, and the 13 µs between fragments;
  - the 8 ms pass of `idx-two-if-time-back`. `frames/doc.go` bounds the step back by one pass's backlog and gives no number.
- **`idx-two-if-time-back`'s times go back in the file only.** An engine that reads the file sees them. The holder and frame-stage legs replay every capture onto one interface, where the kernel stamps each frame as it arrives, so there they are in time order.
- Each encapsulation carries DNP3/TCP only. None carries UDP or Modbus, and there is no IPv6 form.
