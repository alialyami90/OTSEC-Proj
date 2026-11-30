# GT-PCAP: the secret-slot cases (D6, brief P4-4-SB-G1, part 2)

| Output | Origin | Nature | Terms |
| --- | --- | --- | --- |
| The 17 captures in `secret.sha256` | Written by D6, 2026-12-01, with `tests/integration/gt_pcap/kinds_secret.py` on `kinds.py` (stdlib only: `synth.py`, `prp.py`, `pcapfile.py`) | Synthesized frame by frame, never recorded through a kernel and never sent. TEST-NET-1 addresses (RFC 5737) and locally administered MACs | This project's own. Not committed: `kinds.py secret` rebuilds them byte for byte |
| `<capture>.tsv` for each | The builder's labels, written from its construction. The pinned tshark 4.2.2 reads every row in `a6-gt-pcap.yml`'s `kinds` job (`kinds_tshark.py`), which fails on any row it reads differently | `flow`, `service`, `identity`, `insecure` and `secret-slot` rows | `desk` until D4 accepts each label file and D2 reviews it. Every result on them is `simulated` |

These are the cases of plan §2D that part 1 does not hold. Part 1 already holds the SNMPv1 and v2c community in a request, in the agent's response and in a trap (`../snmp/`), a third party's FTP login (`../ftp/`) and HTTP Basic login, and the cookie and form logins (`../http/`).

## What each holds

W1, 192.0.2.60, is the client of every capture. R1, 192.0.2.40, is the server: a SEL-751's Telnet on 23 and a web server on 80. Each password, cookie value and form password is a test value made for its capture and in no other capture, so a hit in AP-33's key search names the case. The Telnet sessions are a third party's: W1 logs in to Level 1 as an engineer would, with R1's banner and Level 0 prompt, `ACC`, R1's `Password: ?` (S22 p. 7.33), the password, the Level 1 reply and `QUI`, in R1's replies as part 1 writes them.

| Capture | What it is | Its slots |
| --- | --- | --- |
| `secret-telnet-third-party.pcap` | A third party's Telnet login | One `credential`: the password's octets, without the line end |
| `secret-telnet-byte-per-frame.pcap` | The password one octet per frame, each acknowledged, then the line end in its own frame (D3) | One `credential` per octet, each in its own frame |
| `secret-telnet-iac.pcap` | In the password's segment, a window-size subnegotiation before it (`IAC SB NAWS 0 80 0 24 IAC SE`) and an escaped 0xFF (`IAC IAC`) after it (D2) | One `credential` over the password and the escaped octet's two wire octets: the line on the Telnet data stream after IAC unescaping, mapped back to the wire. The option bytes are outside it |
| `secret-telnet-retransmit.pcap` | The password's segment unacknowledged, then sent again 200 ms later with the same sequence number (D4) | One `credential` row listing both frames, at one offset |
| `secret-telnet-prp.pcap` | `secret-telnet-third-party`'s form, with every frame sent on LAN A and LAN B as a PRP doubly attached node sends it (`prp.py`, after the synthesizer's padding is removed) (D4) | One `credential` row listing both copies. Every row lists both copies; the `flow` row's `packets` and `bytes` count one copy of each, as after the PRP discard (C13 §4.3) |
| `secret-telnet-echo.pcap` | The password typed one character per frame, and R1 echoing each character back before the next, so a slot that ended at the server's first reply would end after one octet (D3) | One `credential` per typed octet, and one per echoed octet, from R1 to W1: a server's echo of a slot is part of its slot (C13 0.2's closed slot names, `telnet-password`) |
| `secret-telnet-midstream.pcap` | A login joined midstream: the capture starts at the password line, after the prompt, with no SYN, then R1's Level 1 reply and the close | One `slot-not-placed` over the password frame's whole payload: before any server data is seen, no line can be placed |
| `secret-telnet-before-prompt.pcap` | The password typed ahead, after `ACC` and before R1's prompt, which then arrives and is answered with the Level 1 reply; W1's next line, `QUI`, follows the Level 1 prompt | One `slot-not-placed` over the typed-ahead frame's payload. `QUI` is not a slot: the last server text before it ends `=>`, not `Password: ?`. A redactor that takes the first client line after `Password: ?` as the password redacts `QUI` and stores the password |
| `secret-http-chunked.pcap` | A urlencoded form login sent `Transfer-Encoding: chunked`, with no `Content-Length` | One `slot-not-placed` over the request's payload (`http-form-body`) |
| `secret-http-lost-segment.pcap` | A form login whose body's first segment was lost before the sensor: its ACK is captured, its data is not | One `slot-not-placed` over each of the request's two captured frames (`http-form-body`) |
| `secret-http-cookie-split.pcap` | After a plain exchange, a request whose `Cookie` line is split across two segments inside the session value | One `slot-not-placed` over each of the two frames (`http-cookie`) |
| `secret-http-set-cookie-split.pcap` | After a plain exchange, a form login (placed) whose 302 reply is split across two segments inside the `Set-Cookie` value; the next request sends the cookie back (placed) | The form body and the returned cookie are `credential`; each of the reply's two frames is one `slot-not-placed` on the server's side (`http-set-cookie`) (D1, 2026-11-07) |
| `secret-http-set-cookie-lost.pcap` | As above, but the reply's first segment (status line, `Server`, `Location`) was lost before the sensor and the `Set-Cookie` line arrives in the next | The form body and the returned cookie are `credential`; the reply's captured frame is one `slot-not-placed` on the server's side |
| `secret-http-cookies-16.pcap` | 16 cookie values in one request frame | 16 `credential`: `MaxRedactions` exactly (C13 0.1 §14) |
| `secret-http-cookies-17.pcap` | 17 cookie values in one request frame | One `slot-not-placed` over the client's payload in that frame, and no per-slot entry beside it (C13 0.1 §3.2, §14) |
| `secret-http-cookies-17-split.pcap` | 17 cookie values over two requests, 8 in the first frame and 9 in the second | 17 `credential` |
| `secret-http-set-cookies-17.pcap` | A reply setting 17 cookies in one frame | One `slot-not-placed` over the server's payload in that frame |

## Labels

- **`secret-slot`.** `slot` is one of C13 0.2's closed names; `reason` is `credential` for a slot placed, or `slot-not-placed` for the whole payload of one side in one frame. `offset` and `length` are in the frame, and `seq` is the TCP sequence number of the first octet. A row lists every copy of its frame, each at the same offset.
- **`insecure`.** Telnet: `login=placed` with `attempts=1`, or `login=not-placed` where the password line could not be placed, with `attempts`, `user` and `why` left unlabelled (C13 0.3 §15: `user` only with `placed`; `why` is a token C13 does not close). HTTP: `reason=http-plain`, with no login, as part 1's cookie and form captures.
- **`service` and `identity`.** The Telnet banner where the capture holds it; the midstream capture's `service` has no `version`. HTTP: R1's `Server` from a reply in one segment.

## How the pinned tshark reads them (`kinds_tshark.py`)

The set of slots a capture's labels hold must equal the set tshark's fields give, as (frame, offset, length, slot, reason):

- **Telnet** (`telnet_slots`): a password line is the client's `telnet.data` after the server's last text ended `Password: ?`, up to its line end and across frames, and any octet of it outside `telnet.data` must be an escaped 0xFF's two octets. Server text while that line is open is an echo. A client frame fails closed when its line follows `ACC` before any server reply, or when the capture holds no SYN and no server text has been seen.
- **HTTP** (`slots_seen`): each one-sided run of frames (a message) fails closed over its payload in every frame when tshark reports `tcp.analysis.lost_segment` in it; when tshark reassembles it from several segments (`tcp.segment`) and a `Cookie`, `Set-Cookie` or `Authorization` line crosses a segment boundary; or when its `http.request.line` fields show `Transfer-Encoding: chunked` with a form content type. Otherwise the slots are part 1's, from `http.cookie_pair`, `http.set_cookie`, `http.authorization` and `http.file_data`. A frame with more than 16 fails closed over its payload.
- **Copies.** A segment that repeats an earlier one's sender, sequence number (`tcp.seq_raw`) and payload carries the first copy's slots. For the PRP capture, tshark's PRP trailer (with `--enable-protocol prp`) must read each pair as LAN A then LAN B with one sequence number, and the flow counts the LAN A copies.

**The controls** (`kinds_tshark.py --controls`), each a one-row change to a committed label, each of which must fail: a byte-per-frame slot dropped; the IAC case's slot without the escaped octet, and widened over the option bytes; the retransmitted slot citing one copy; the PRP flow counting both copies; an echoed slot dropped; the midstream login called placed; the typed-ahead slot called `credential`; the chunked slot named `http-cookie`; the lost-segment case's header frame dropped; the split cookie called `credential`; a 16-cookie slot dropped; the 17-cookie slot called `credential`; the 17-`Set-Cookie` slot dropped; the lost `Set-Cookie` slot named `http-cookie`.

## `inference`, and points for D4 and D2

- **D4:** the fail-closed extent. Each `slot-not-placed` row covers the payload of the frames this set says, and no more: the midstream capture holds no client frame after the password's; in `secret-telnet-before-prompt` the frames after the typed-ahead one carry no slot; in the HTTP cases, the frames of the one message that cannot be placed. C13 0.1 §3.2 gives the extent as "the whole client payload of each such frame"; a product that covers more fails these labels, and D4 confirms or corrects them before any redaction is judged on them.
- **D4:** the escaped 0xFF is in the slot, both wire octets, since it is a data octet of the line after unescaping. A SEL password is printable ASCII, so this is a third party's line, not a SEL one.
- **D2:** that a SEL-751 answers a typed-ahead password with its Level 1 reply after the prompt (the order on the wire here), and that a relay that echoes a password exists at all: D3's case is a weak device, and the SEL-751 profile does not echo.
- **D2:** the Telnet window-size subnegotiation mid-session (RFC 1073) as a client sends it after a resize.
- **The lost segments** are shown by their absence: the peer's ACK of the lost octets is in the capture, its data frame is not.
