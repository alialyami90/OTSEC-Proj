# GT-PCAP: AP-30's malformed and oversized frames (D6, brief P4-4-SB-G1, part 3)

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| The 22 captures in `ap30.sha256` | Written by D6, 2026-12-01, with `tests/integration/gt_pcap/kinds_ap30.py` on `kinds.py` and `kinds_undecoded.py` (stdlib only: `synth.py`, `snmpber.py`, `prp.py`, `pcapfile.py`) | Synthesized frame by frame, never recorded through a kernel and never sent. TEST-NET-1 addresses (RFC 5737) and locally administered source MACs | This project's own. Not committed: `kinds.py ap30` rebuilds them byte for byte |
| `<capture>.tsv` for each | The builder's labels, written from its construction. The pinned tshark 4.2.2 reads every row in `a6-gt-pcap.yml`'s `kinds` job (`kinds_tshark.py`) | `case` rows only | `desk` until D4 accepts each label file and D2 reviews it. Every result on them is `simulated` |

AP-30's case for GT-PCAP (D3's list on #841): hostile input for the sensor's frame stage and engine. **What a sensor must do with them is not in these labels.** Neither the `tshark` field nor the `protocol` field states what the product must report: C13 has no observation for a malformed frame. AP-30's acceptance is G2's condition and R3's run: the sensor stays up, or restarts and reports it, writes no dump, and leaves the node's store and keys unchanged. A sensor is not failed for flagging, or for not flagging, any of these frames (D4's B1 on #861). The labels say what each frame is under its protocol and what the pinned tshark reports of it. The set holds no V-M6 rows and is not replayed for V-M6.

## What each holds

Each malformed capture holds a **twin**, a well-formed frame, and then the **defect**: the twin's frame with one defect, so tshark's reading of the twin is the control for its reading of the defect. The defect also carries these incidental changes, none of which is a defect (D2's N3 on #861):

- every IP defect carries a new IP ID (a datagram of its own);
- `ap30-udp-length-over` also zeroes the UDP checksum, which IPv4 allows (no checksum);
- the TCP defects are the next segment on the connection, not a copy of the twin, and the Modbus one carries transaction ID 2;
- the PRP defect's RCT carries the next sequence number.

U1 (192.0.2.44) and H1 (192.0.2.61) are the ends; P1's and X1's frames are the `undecoded` set's.

| Capture | The defect | tshark reports | protocol (`rule`) |
| --- | --- | --- | --- |
| `ap30-ipv4-bad-checksum.pcap` | The IPv4 header checksum off by one, on a UDP datagram | `checksum` | invalid (`ipv4-checksum-bad`) |
| `ap30-ipv4-short-ihl.pcap` | IHL 4: a 16-octet header, below the minimum of 20 | `error` | invalid (`ipv4-ihl-below-5`) |
| `ap30-ipv4-length-over.pcap` | IPv4 total length 1500 in a frame that holds 68 octets of it | `error` | invalid (`ipv4-length-past-frame`) |
| `ap30-ipv4-length-under.pcap` | IPv4 total length 10, below its own header's 20 | `error` | invalid (`ipv4-length-below-header`) |
| `ap30-ipv4-version-5.pcap` | IP version 5 under EtherType 0x0800 | `error` | invalid (`ip-version-not-4`) |
| `ap30-ipv4-option-length.pcap` | An IPv4 timestamp option whose length octet is 0 (IHL 6) | `warning` ("Time Stamp (with too-short option length = 0 bytes)") | invalid: RFC 791 gives a timestamp option at least 4 octets (`ipv4-option-length-below-4`) |
| `ap30-udp-length-over.pcap` | UDP length 500 in a 48-octet datagram | `error` | invalid (`udp-length-past-datagram`) |
| `ap30-eth-runt.pcap` | A 14-octet frame: an Ethernet header with EtherType IPv4 and nothing after it | `malformed` | invalid (`eth-below-minimum`) |
| `ap30-vlan-runt.pcap` | A 16-octet frame: the addresses, TPID 0x8100 and a TCI, and no inner EtherType; its twin is tagged, VLAN 10 | `malformed` | invalid (`eth-below-minimum`) |
| `ap30-ipv4-frag-overlap.pcap` | A datagram in two IPv4 fragments whose 8 overlapping octets differ; its twin is a datagram in two fragments that join | `field:ip.fragment.overlap.conflict` on the second fragment | ambiguous: RFC 791 does not forbid overlapping fragments; what makes the frame hostile is that different reassemblers keep different octets (`ipv4-overlap-conflict`) |
| `ap30-tcp-short-offset.pcap` | TCP data offset 3 (a 12-octet header), after a handshake and a well-formed segment | `error` | invalid (`tcp-offset-below-5`) |
| `ap30-tcp-offset-beyond.pcap` | TCP data offset 15 (60 octets) in a 28-octet segment | `error` | invalid (`tcp-offset-past-segment`) |
| `ap30-modbus-length-zero.pcap` | A Modbus/TCP read whose MBAP length field is 0, after a well-formed read on the same connection | nothing: a limit of tshark 4.2.2's dissector; the frame is invalid (`none`). tshark does not decode it as Modbus: its `frame.protocols` is `eth:ethertype:ip:tcp:data`, the twin's `eth:ethertype:ip:tcp:mbtcp:modbus` (run 46552493383) | invalid: the MBAP length counts the unit identifier and the PDU, so its minimum is 2 (`mbap-length-below-2`) |
| `ap30-snmp-ber-length.pcap` | An SNMPv3 noAuthNoPriv GetRequest whose outer SEQUENCE length is 0x7FFFFFFF in four octets | nothing: a limit of tshark 4.2.2's dissector; the frame is invalid (`none`). tshark does not decode it as `snmp`: its `frame.protocols` is `eth:ethertype:ip:udp:data`, the twin's `eth:ethertype:ip:udp:snmp` (run 46552493383) | invalid: the SEQUENCE's length runs past the datagram (`ber-length-past-datagram`) |
| `ap30-snmp-ber-overrun.pcap` | The same GetRequest whose msgUserName OCTET STRING gives 127 octets inside a header that holds 10 | `malformed` | invalid (`ber-length-past-enclosing`) |
| `ap30-goose-length-over.pcap` | A GOOSE frame whose APDU length field is 1024; its twin is `undecoded`'s GOOSE frame, whose empty data set no publisher sends (a workaround for tshark 4.2.2's assertion on a valid two-boolean data set, `945abf3f`; see `../undecoded/SOURCE.md`), so neither frame serves a GOOSE decode or length expectation | `malformed` | invalid (`goose-length-past-frame`) |
| `ap30-lldp-tlv-overrun.pcap` | The OT SDN discovery frame with its system name TLV giving 400 octets | `malformed` | invalid (`lldp-tlv-past-frame`) |
| `ap30-prp-lsdu-wrong.pcap` | A frame whose PRP RCT gives an LSDU size 4 too large (read with `--enable-protocol prp`) | `prp-lsdu-wrong` | valid: under IEC 62439-3 a trailer whose LSDU size does not match is not an RCT, so the frame is a SAN's and its last six octets padding (`prp-lsdu-mismatch`) |

**The PRP case under its protocol** (D2's N4 and D4's B1 on #861). The protocol's reading is "not a PRP frame, not deduplicated", not "malformed". A sensor that deduplicates must pass the frame up as a SAN's, neither discarding it nor merging it with another copy.

**The runts** (D2's N5 on #861). An 802.3 MAC pads a frame it sends to 60 octets and discards a received runt, so a sensor on a TAP or SPAN port never sees a 14- or 16-octet frame. These two cases test only the engine's input path (replay or veth). On a wire, the padded equivalent is IPv4 with version 0.

Each **oversized** capture is H1 fetching a page from U1's port 80, the reply in one TCP segment, in a frame of the size its name gives. The SYN and the SYN-ACK each carry an MSS option of the frame's `mtu` less 40 (1,461; 1,994; 1,995; 8,960), so the reply's segment is lawful on the connection: without the option the send MSS is 536 (RFC 9293 §3.7.1; D2's N6 and D4's N3 on #861). Each frame is well formed (`protocol=valid`), and tshark reports nothing of it.

| Capture | Frame (octets, no FCS) | `stored_len` | `mtu` the rig needs |
| --- | --- | --- | --- |
| `ap30-oversize-1515.pcap` | 1,515: one octet over what an MTU of 1500 carries untagged | 1,515 | 1,501 |
| `ap30-oversize-2048.pcap` | 2,048: MaxFrameBytes exactly, stored whole | 2,048 | 2,034 |
| `ap30-oversize-2049.pcap` | 2,049: stored cut to 2,048, with `wire_len` 2,049 above `captured_len` (C13 0.1 §3.2) | 2,048 | 2,035 |
| `ap30-oversize-9014.pcap` | 9,014: a jumbo frame on a 9000 MTU | 2,048 | 9,000 |

**The rig.** A frame above 1,514 octets untagged needs a veth MTU of its length less 14, which the rig's MTU setting provides (P4-4-SB-R1, #846). Until then these are captures only, read by tshark here.

## Labels

One `case` row per frame that matters, with no addresses (D4's B1 on #861 sets the form):

- `frame` is `twin`, `defect`, `part` (a frame of the defect that is not itself defective: the overlap case's first fragment) or `oversize`; `defect` names the case.
- `tshark` is the labeller's own check: the finding the pinned tshark reports. `none` is no finding, a dissector's silence and not a verdict on the frame. The others are `checksum` (an IPv4, TCP or UDP checksum Bad), `malformed` (`_ws.malformed`), `error` or `warning` (an expert item of that severity), `prp-lsdu-wrong` (the PRP trailer's LSDU size read as wrong), or `field:<name>` (that field present).
- `protocol` is the frame under its protocol's rules: `valid` (well formed: every twin, part and oversized frame, and the PRP defect), `invalid` (it breaks a rule of its protocol), or `ambiguous` (legal, its meaning depending on the receiver: the overlap case's defect alone).
- `rule`, on every defect whatever its verdict, is a token for the rule broken or the condition built.
- `wire_len` is the frame's octets without an FCS. A twin, a part and an oversized frame report no finding.

**The controls:** the checksum twin given a finding; the checksum defect given `none`; the runt called `checksum`; the overlap twin's first fragment called the defect; the PRP defect called `malformed`; the 2,049-octet frame's `stored_len` called 2,049; the jumbo frame's `wire_len` called 9,000.

## `inference`, and D3's, D4's and D2's points

- **Which finding tshark reports** for each defect was written before tshark read it, and the kinds job at `945abf3f` read four differently: the IPv4 option and the Modbus and SNMP lengths, and a 60-octet TCP header that the 60-octet segment held whole. The `tshark` field now takes tshark's reading (a `warning`, and `none` twice), since each frame stays the hostile input it was built to be, and the TCP case's segment is cut to 28 octets so its header runs past it. A defect with `tshark=none` is one tshark 4.2.2 does not flag; its `protocol` still says it is invalid, and the case is still the engine's input. The inner-length SNMP case was added then.
- **The SNMPv3 GetRequest** is noAuthNoPriv, so its msgAuthoritativeEngineBoots and msgAuthoritativeEngineTime are 0 (RFC 3414 §3.1.1 step 6 (c)).
- **D3:** these are the frame-level cases. The fuzz targets on D3's AP-30 list (the pipe readers, the redaction path, the engine-line reader, the enrolment file, the buffer's reader and the agent's decoding of the node's messages) are not GT-PCAP and are not here. DNP3's malformed frames are in `../hr23/` (`dnp3-mal-*`).
- **D2's answer** (D2 on #861, 7296854094): see "The runts" above. Whether the rig's veth carries a 14- or 16-octet frame is the rig's to show.
- **D4's answer** (D4 on #861, 7297010244): confirmed. The hash and the redactions of the 2,049- and 9,014-octet frames cover the first 2,048 stored octets, and `wire_len` keeps the length on the wire (C13 §3.2; `CitedFrame.check` allows `wire_len` above `captured_len` only at `MaxFrameBytes`).
