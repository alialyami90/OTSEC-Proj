# GT-PCAP: AP-30's malformed and oversized frames (D6, brief P4-4-SB-G1, part 3)

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| The 22 captures in `ap30.sha256` | Written by D6, 2026-12-01, with `tests/integration/gt_pcap/kinds_ap30.py` on `kinds.py` and `kinds_undecoded.py` (stdlib only: `synth.py`, `snmpber.py`, `prp.py`, `pcapfile.py`) | Synthesized frame by frame, never recorded through a kernel and never sent. TEST-NET-1 addresses (RFC 5737) and locally administered source MACs | This project's own. Not committed: `kinds.py ap30` rebuilds them byte for byte |
| `<capture>.tsv` for each | The builder's labels, written from its construction. The pinned tshark 4.2.2 reads every row in `a6-gt-pcap.yml`'s `kinds` job (`kinds_tshark.py`) | `case` rows only | `desk` until D4 accepts each label file and D2 reviews it. Every result on them is `simulated` |

AP-30's case for GT-PCAP (D3's list on #841): hostile input for the sensor's frame stage and engine. **What a sensor must do with them is not in these labels**: "it stays up, or restarts and reports it, and writes no dump" is G2's condition and R3's run. The labels say what each frame is and what the pinned tshark reports of it. The set holds no V-M6 rows and is not replayed for V-M6.

## What each holds

Each malformed capture holds a **twin**, a well-formed frame, and then the **defect**, the same frame with one defect, so tshark's reading of the twin is the control for its reading of the defect. U1 (192.0.2.44) and H1 (192.0.2.61) are the ends; P1's and X1's frames are the `undecoded` set's.

| Capture | The defect | tshark must report |
| --- | --- | --- |
| `ap30-ipv4-bad-checksum.pcap` | The IPv4 header checksum off by one, on a UDP datagram | `checksum` |
| `ap30-ipv4-short-ihl.pcap` | IHL 4: a 16-octet header, below the minimum of 20 | `error` |
| `ap30-ipv4-length-over.pcap` | IPv4 total length 1500 in a frame that holds 68 octets of it | `error` |
| `ap30-ipv4-length-under.pcap` | IPv4 total length 10, below its own header's 20 | `error` |
| `ap30-ipv4-version-5.pcap` | IP version 5 under EtherType 0x0800 | `error` |
| `ap30-ipv4-option-length.pcap` | An IPv4 timestamp option whose length octet is 0 (IHL 6) | `warning` ("Time Stamp (with too-short option length = 0 bytes)") |
| `ap30-udp-length-over.pcap` | UDP length 500 in a 48-octet datagram | `error` |
| `ap30-eth-runt.pcap` | A 14-octet frame: an Ethernet header with EtherType IPv4 and nothing after it | `malformed` |
| `ap30-vlan-runt.pcap` | A 16-octet frame: the addresses, TPID 0x8100 and a TCI, and no inner EtherType; its twin is tagged, VLAN 10 | `malformed` |
| `ap30-ipv4-frag-overlap.pcap` | A datagram in two IPv4 fragments whose 8 overlapping octets differ; its twin is a datagram in two fragments that join | `field:ip.fragment.overlap.conflict` on the second fragment |
| `ap30-tcp-short-offset.pcap` | TCP data offset 3 (a 12-octet header), after a handshake and a well-formed segment | `error` |
| `ap30-tcp-offset-beyond.pcap` | TCP data offset 15 (60 octets) in a 28-octet segment | `error` |
| `ap30-modbus-length-zero.pcap` | A Modbus/TCP read whose MBAP length field is 0, after a well-formed read on the same connection | `clean`: tshark 4.2.2 reports nothing of it |
| `ap30-snmp-ber-length.pcap` | An SNMPv3 noAuthNoPriv GetRequest whose outer SEQUENCE length is 0x7FFFFFFF in four octets | `clean`: tshark 4.2.2 reports nothing of it |
| `ap30-snmp-ber-overrun.pcap` | The same GetRequest whose msgUserName OCTET STRING gives 127 octets inside a header that holds 10 | `malformed` |
| `ap30-goose-length-over.pcap` | A GOOSE frame whose APDU length field is 1024; its twin is `undecoded`'s GOOSE frame, with an empty data set | `malformed` |
| `ap30-lldp-tlv-overrun.pcap` | The OT SDN discovery frame with its system name TLV giving 400 octets | `malformed` |
| `ap30-prp-lsdu-wrong.pcap` | A frame whose PRP RCT gives an LSDU size 4 too large (read with `--enable-protocol prp`) | `prp-lsdu-wrong` |

Each **oversized** capture is H1 fetching a page from U1's port 80, the reply in one TCP segment, in a frame of the size its name gives. Each frame is well formed, and tshark must report nothing of it.

| Capture | Frame (octets, no FCS) | `stored_len` | `mtu` the rig needs |
| --- | --- | --- | --- |
| `ap30-oversize-1515.pcap` | 1,515: one octet over what an MTU of 1500 carries untagged | 1,515 | 1,501 |
| `ap30-oversize-2048.pcap` | 2,048: MaxFrameBytes exactly, stored whole | 2,048 | 2,034 |
| `ap30-oversize-2049.pcap` | 2,049: stored cut to 2,048, with `wire_len` 2,049 above `captured_len` (C13 0.1 §3.2) | 2,048 | 2,035 |
| `ap30-oversize-9014.pcap` | 9,014: a jumbo frame on a 9000 MTU | 2,048 | 9,000 |

**The rig.** A frame above 1,514 octets untagged needs a veth MTU of its length less 14, which the rig's MTU setting provides (P4-4-SB-R1, #846). Until then these are captures only, read by tshark here.

## Labels

One `case` row per frame that matters, with no addresses: `frame` is `twin`, `defect`, `part` (a frame of the defect that is not itself defective: the overlap case's first fragment) or `oversize`; `defect` names the case; `tshark` the finding tshark must report: `clean` (none), `checksum` (an IPv4, TCP or UDP checksum Bad), `malformed` (`_ws.malformed`), `error` or `warning` (an expert item of that severity), `prp-lsdu-wrong` (the PRP trailer's LSDU size read as wrong), or `field:<name>` (that field present). `wire_len` is the frame's octets without an FCS. A twin, a part and an oversized frame must report no finding.

**The controls:** the checksum twin given a finding; the checksum defect called `clean`; the runt called `checksum`; the overlap twin's first fragment called the defect; the PRP defect called `malformed`; the 2,049-octet frame's `stored_len` called 2,049; the jumbo frame's `wire_len` called 9,000.

## `inference`, and points for D3, D4 and D2

- **Which finding tshark reports** for each defect was written before tshark read it, and the kinds job at `945abf3f` read four differently: the IPv4 option and the Modbus and SNMP lengths, and a 60-octet TCP header that the 60-octet segment held whole. The labels now take tshark's reading (a `warning`, and `clean` twice), since each frame stays the hostile input it was built to be, and the TCP case's segment is cut to 28 octets so its header runs past it. A defect labelled `clean` is one tshark 4.2.2 does not flag; the case is still the engine's input. The inner-length SNMP case was added then.
- **D3:** these are the frame-level cases. The fuzz targets on D3's AP-30 list (the pipe readers, the redaction path, the engine-line reader, the enrolment file, the buffer's reader and the agent's decoding of the node's messages) are not GT-PCAP and are not here. DNP3's malformed frames are in `../hr23/` (`dnp3-mal-*`).
- **D2:** a frame under 60 octets is a runt that a NIC discards; whether the rig's veth carries a 14- or 16-octet frame is the rig's to show.
- **D4:** an oversized frame's `stored_len` and its hash cover the stored octets only (C13 0.1 §3.2), so a citation of the 2,049- and 9,014-octet frames hashes their first 2,048.
