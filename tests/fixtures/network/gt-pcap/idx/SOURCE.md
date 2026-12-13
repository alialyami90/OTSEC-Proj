# GT-PCAP: the idx set, the ring-index cases (D6, brief P4-4-RIG-IDX, first PR)

D4-151 item 4 adopts option A on #921: the frame stage writes a ring index beside each ring file, and the agent looks up an engine line's frames in it. D1's ruling 7665992939 binds the lookup rules to a measurement of Zeek 9.0.1 over GT-PCAP (P4-4-C13-08). D6's rows r1 and r7 in 7665982476 name the forms the measurement needs, and they become J-8 and J-14 in C13 0.8's table. These captures are the forms that no set on `main` held at `65c80a45`. D1 gave out their ids. Every result on them is `simulated`.

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| `idx-<case>.pcap` for each name in `idx.sha256`: 13 captures | Written by D6 on 2026-12-13 with `tests/integration/gt_pcap/kinds_idx.py`, a MORE kind of `kinds.py` (stdlib only: `kinds.py`, `synth.py`, `dnp3.py`, `pcapfile.py`) | Synthesized frame by frame. Never recorded through a kernel, never sent. TEST-NET-1 (192.0.2.0/24) addresses and locally administered MACs. No host is in an asset table. | This project's own. Not committed: `kinds.py OUTDIR idx` rebuilds them byte for byte, and `idx.sha256` pins them. |
| `idx-<case>.tsv` | The same run | The builder's labels, from its construction, in gtlabel.py's columns. Each file's header says what the rows and the `case` note mean. | `desk` until D4 (labels against C13) and D2 (protocol reading) review them. The labels hold addresses, ports, counts, frame numbers and frame hashes, and no capture bytes. |

## The cases

| Capture | Form | Row | Why no other set serves |
| --- | --- | --- | --- |
| `idx-modbus-write-split.pcap` | Modbus/TCP. Function 3 goes in one segment. Function 16 (four registers) goes in two segments, cut after the MBAP header, the function code and the start address, so the code is in the first. | J-8 | No Modbus PDU in GT-PCAP spans two segments. |
| `idx-dnp3-request-split.pcap` | DNP3/TCP. A direct operate's one link frame goes in two segments, cut at octet 18, so the function code (octet 12) is in the first. | J-8 | `resync`'s `split-header-1` to `-9` cut inside the 10-octet link header, so their code is always in the completing segment. Their labels are HR-25's, not C13 rows. |
| `idx-dnp3-gap-filled.pcap` | DNP3/TCP. The same operate in two segments. The first segment's first transmission, which holds the code, was lost before the sensor. The capture holds the second segment, the outstation's duplicate ACK, and 200 ms later the first segment's retransmission, which fills the gap. | J-8 | `secret-telnet-retransmit` repeats a segment the capture already holds. The gaps in `resync`'s `gap-*` and in `secret-http-lost-segment` are never filled. |
| `idx-dnp3-timeout-tcp.pcap`, `idx-dnp3-timeout-udp.pcap` | DNP3 over TCP and over UDP. An integrity poll that no 129 answers, then the master's next poll 6 s later (past `sa_reply_timeout_ms`, 5000), which is answered. | J-8 | `dnp3-unauthorized-operate-no-response` closes its connection 1 ms after its request, and no UDP case leaves a request unanswered. |
| `idx-udp-ip-fragments.pcap` | DNP3 over UDP. An integrity poll whose 129 (256 `g30v1` points in six link frames, 1523 octets) the outstation's IP stack sends as two IPv4 fragments of 1480 and 51 octets, DF clear. A direct operate follows, answered. | J-14 | GT-PCAP's only other fragments are AP-30's overlap defect and HR-24's TCP segments sent as fragments (`hr24-ovl-31`, `-41`, `-42`). |
| `idx-tuple-two-vlans.pcap` | Two DNP3/TCP sessions with one five-tuple, one on VLAN 10 and one on VLAN 20, with their own MACs and sequence numbers, interleaved. This is the "addresses reused across VLANs" limit of C13 0.4's CH-59. VLAN 10's master polls, and VLAN 20's sends a direct operate. | J-14 | `prp-pairs` carries one flow on VIDs 10 and 20 as PRP copies, which the stage discards. These are two sessions. |
| `idx-tags-three.pcap`, `idx-tags-four.pcap` | A DNP3/TCP session behind three and four tags: 802.1ad (88A8h) VID 100, then 802.1Q VIDs 101 to 103. | J-14 ("three and four tags, extending Z-21") | `z21.py` writes Z-21's frames at run time, unlabelled and outside GT-PCAP. |
| `idx-tag-9100.pcap` | A DNP3/TCP session behind one tag with TPID 9100h, VID 100. | Measurement | None in GT-PCAP. |
| `idx-mpls.pcap` | A DNP3/TCP session on an MPLS link between two LSRs, with two labels each way (1001 and 2001 to the server, 1002 and 2002 to the client), TTL 64. | Measurement | None in GT-PCAP. |
| `idx-pppoe.pcap` | A DNP3/TCP session inside PPPoE session 0042h (RFC 2516, PPP protocol 0021h) between the master's router and an access concentrator. Only the session stage is captured. | Measurement | None in GT-PCAP. |
| `idx-dnp3-gre.pcap` | A DNP3/TCP session inside GRE (RFC 2784: no checksum, key or sequence number) between routers 192.0.2.130 and 192.0.2.131. Each direction's outer header has its own identification. | J-14 and the measurement | None in GT-PCAP. |

The last five forms are those P4-4-C13-08's measurement lists as giving a five-tuple the index never holds (deliverable 1). The ruling's item 2 counts them, and D4-146 item 4.8 tracks them under HR-24.

**Reused, not rebuilt.** J-8's and J-14's other items are already in GT-PCAP:
- a retry with the same sequence number: `dnp3/dnp3-reused-seq`;
- U-3's citation on two keys (CH-50): `dnp3/dnp3-udp-temp-port`;
- a Telnet login: `telnet/telnet-own-run` and the `secret-telnet-*` captures;
- SNMP: the `snmp/` set.

## Choices

- **Hosts.** M is 192.0.2.110 and holds every TCP session, from ports 47101 to 47113, one per case. The UDP sessions are M-frag (192.0.2.111) and M-timeout (192.0.2.112), both on port 20000. O, the outstation, is 192.0.2.120:20000, and Q, the Modbus server, is 192.0.2.121:502. The DNP3 link addresses are 110 and 120. No other GT-PCAP capture uses these addresses or the ports 47000 to 47299, so a replay of every set gives no two captures the same five-tuple. The one exception is `idx-tuple-two-vlans`, whose two sessions share one on purpose.
- **Time.** Each capture's clock starts at 2025-11-08T02:00:00Z, plus one minute per case in `kinds_idx.cases()` order. Frames are 1 ms apart, with these exceptions:
  - the retransmission comes 200 ms after the duplicate ACK (Linux's minimum RTO);
  - the next request comes 6 s after the frame before it;
  - the second fragment comes 13 µs after the first (about one 1514-octet frame at 1 Gb/s).
- **DNP3.** An APDU goes in transport segments of at most 249 octets, one link frame each. Every link frame of one APDU is in one TCP segment or UDP datagram unless a case says otherwise.
- **Rows.** Rows follow C13's keys. The flow key holds the VLAN, so `idx-tuple-two-vlans` has two flow rows, each with its `vlan` in the note. The service key holds none, so it has one service row, which lists both sessions' first requests. `packets` counts frames and `bytes` sums their link-layer octets, as gtlabel.py's flow rows do. So a fragment without ports, and a frame inside an encapsulation, count as frames of the flow they carry.
- **What the labels do not say.** They state each form from the octets. They do not state what the frame stage, the index or the engine should do with it. C13 0.8 says that, from the measurement.

## How they are checked

- **`test_kinds_idx.py`,** in CI's `python` job. It reads every frame back with a parser of its own (tags, MPLS, PPPoE, IPv4, GRE) and checks:
  - every IPv4 header, outer and inner, and every TCP and UDP checksum, a fragmented datagram's once reassembled;
  - that every address is a test address;
  - each split PDU's segments, and the octet at `code_offset`;
  - the timeouts' times;
  - the fragments' flags and identification;
  - each encapsulation's tags, labels, session and outer addresses;
  - the two sessions' VLANs and MACs;
  - that no frame ends in PRP's suffix by chance.
- **`test_kinds_more.py`** checks the committed hashes, labels and SOURCE rows of every MORE kind, this one included.
- **The `kinds` job of `.github/workflows/a6-gt-pcap.yml`** rebuilds the set, checks its hashes and count, and diffs the labels. `kinds_idx_tshark.py` then has the pinned tshark 4.2.2 read every row, as that file's docstring says, and runs 16 controls, each a wrong label that must fail.
- **The `replay` job of `.github/workflows/d4-sensor-holder-replay.yml`** rebuilds the set and checks it against `idx.sha256`. Its guard requires that check. It replays the set through the holder and the frame stage with the other sets.

## Limits

- **Drafted without tshark,** because the owner's PC has none. The labels count only once the `kinds` job is green on them.
- **`inference`:**
  - that a SEL relay's DNP3 map would fill a 129 with 256 analog points;
  - that MPLS, PPPoE, GRE or a 9100h tag reaches a substation sensor's span (a WAN or uplink port, not a station bus);
  - the RTO, and the 13 µs between fragments.
- Each encapsulation carries DNP3/TCP only. None carries UDP or Modbus, and there is no IPv6 form.
