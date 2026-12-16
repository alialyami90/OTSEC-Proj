// Package frames is the sensor's frame stage (SL-3 item 2 in
// docs/phase4/D3-sensor-link.md; brief P4-4-SB-S3a). It holds no socket.
// It reads each socket holder's pipe 1, and writes the engine's pcap
// stream on pipe 2 and its counters on pipe 3
// (modules/telemetry/sensor/internal/pipe3). Redaction and the overlap
// records are S3b parts (2) and (1); the ring is part (3). It is not wired:
// no unit starts it yet.
//
// # What happens to a frame, in order
//
//  1. The strict reader. Pipe 1's rules (internal/pipe1's package comment)
//     are kept: a start record first, of this version and of the slot this
//     pipe is configured for; records through pipe1's Assembler; anything
//     Decode or the Assembler refuses, a holder count that falls, and an
//     end-of-input inside a record, end the stream. A tagged frame shorter
//     than two MACs, which the kernel never strips a tag from, and a time
//     a pcap record cannot hold, are refused too. The end of any pipe 1
//     ends the stage, so the engine and the agent read end-of-input and a
//     new run begins (SL-3, "Each stage ends when its input ends").
//  2. The tag put back. A tag the kernel stripped goes back after the
//     source MAC, with the kernel's TPID when it gave one and 0x8100
//     otherwise, so the frame is as it was on the wire (SL-3 item 2). Its
//     wire length is the kernel's original length and that tag.
//  3. The counts. Every frame read counts in packets and bytes, and in its
//     interface's, before the PRP discard (CH-26, CH-31).
//  4. The PRP discard (CH-28, CH-29; D4-145, option (a)), on the capture
//     clock: the kernel's receive time, never the time this stage read the
//     frame. A duplicate is a frame whose source MAC and RCT sequence
//     number equal those of a frame whose own time is within prp_window_ms
//     of its own, whose RCT LAN ID differs, and which
//     is identical from the destination MAC through the RCT with its tags
//     left out, the LAN ID masked and any octets after the RCT ignored. It
//     is discarded, and counted in prp_tag_differs when its tags differed.
//     A copy that differs is passed and counted in prp_mismatched; a
//     repeat on one LAN is passed and not counted; a frame whose LAN ID is
//     not its interface's configured lan counts in prp_wrong_lan and is
//     handled as any other; and a frame that finds the table full is
//     passed unchecked and counted in prp_table_full. The comparison is
//     held as a SHA-256 of the compared octets. An entry expires on the
//     expiry clock: the lowest progress over the interfaces configured a or
//     b (with none, the largest over all), where an interface's progress is
//     the later of the last capture time read from it and its watermark
//     (below). So a LAN read late, after a stall or behind another's
//     backlog, still finds its pairs, and a quiet LAN's watermark keeps the
//     table emptying. A frame below the expiry clock less the window, which
//     only a backward clock step or a breach of the margin's assumption
//     gives, is passed, enters nothing, and counts in prp_unchecked; so
//     does a frame below the expiry clock itself that finds no entry,
//     whose partner's entry may have expired (D3's N7 on #884), except
//     under the fallback, where a slower interface lags routinely (pipe
//     3's stage record; the heartbeat's field waits for C13 0.5). During a
//     backward step the expiry clock holds still, so every PRP frame is
//     unchecked until the clock passes the old times again. A forward step
//     expires entries early: CH-28's silent case, for at most one window.
//     A stalled holder holds the expiry clock, the table fills, and
//     prp_table_full counts. The expiry order holds at most
//     prp_table_entries live entries.
//  5. The engine's pipe. Each frame passed is written as one classic pcap
//     record, with its kernel time in microseconds, rounded down, and its
//     wire length. A record goes in whole or not at all, and the write
//     never waits: a frame the pipe has no room for is dropped and counted
//     in drops_decoder (CH-26), and pipe 1 keeps being read. A record
//     longer than PIPE_BUF (a frame above 4,080 octets) is written only
//     into an empty pipe, so a jumbo frame is dropped while the engine has
//     anything unread (run_linux.go, fifoEngine).
//
// # Clock frames (C13 0.4 section 2.4, D4-142 item 4.4)
//
// The engine reads pipe 2 as an offline source, so its clock moves only
// by frame times. After SensorTickInterval (10 s) in which the stage wrote
// no frame to the engine, it writes a clock frame: the 60 octets of
// clockFrame, ethertype 0x88B5. It knows a clock frame because it wrote
// it, never by its bytes: a link frame of those bytes is an ordinary frame
// in every count, in the PRP discard and to the engine. A clock frame is
// in no frame count; the stage counts the clock frames it writes apart
// (pipe 3's ClockFrames).
//
// The clock frame's stamp. section 2.4 asks that a clock frame's time be never
// earlier than the last time written to the engine, nor later than the
// time of any frame written after it. The second half is the hard one (D2's
// N2 on #849): a frame the kernel stamped before the clock frame was
// written, but still in the socket's queue or in pipe 1, would arrive
// later with an earlier time, and could find its timer already fired. The
// stamp is therefore not the clock now. It is a watermark below which
// every frame of every interface has already been read:
//
//   - The socket holder reads its socket without pause and writes a
//     counters record at least every second (holder.Tick), counting in
//     Received every frame it takes from the socket before it writes the
//     frame. It writes a counters record only before a receive
//     (holder.Run), so every frame queued to the socket before a counters
//     record C1 was written is either in pipe 1 ahead of C1, or is taken
//     by the receive after C1 and moves Received. So if C1 and the next
//     counters record C2 carry the same Received, every frame queued
//     before C1 was written is in pipe 1 ahead of C1.
//   - The stage reads each pipe 1 without blocking. When a read finds the
//     pipe empty, every record read after it was written after the time
//     taken just before that read (Empty).
//   - So when C1 begins after such a read, taken at time e, and C2 carries
//     C1's Received, every frame queued before e has already been read
//     from pipe 1 when C2 is read, or was dropped and counted by the
//     holder. The interface's watermark becomes e - StampMargin (100 ms).
//     It is taken from the empty read before C1, not before C2 (D6's B1
//     on #884): a frame queued after the holder's last empty receive and
//     before it writes C2 is in neither count, so the gap between that
//     receive and C2, which is the holder's scheduling, is not assumed.
//     The cost is about one HolderTick more lag.
//   - The margin is the assumption: that the kernel queues a frame to the
//     socket within 100 ms of its receive timestamp (both are taken in its
//     receive path). The timestamp is SO_TIMESTAMPNS, a software stamp on
//     CLOCK_REALTIME, and e is Go's wall clock, the same clock. Three
//     things break the assumption as surely as a slow kernel path: a
//     backward step of the sensor host's realtime clock by more than
//     100 ms (an NTP or PTP step, or a step at start), which shows in
//     BehindClock while the watermarks, which only rise, hold clock frames
//     back until the clock passes them again; hardware receive timestamps
//     (a NIC's clock) adopted later, unless that clock is the realtime
//     clock's source; and a kernel path slower than the margin.
//   - A clock frame is stamped with the lowest watermark over every
//     interface, and is written only if that stamp is later than the last
//     time written to the engine. With no watermark yet, or one that has
//     not moved past the last time written, no clock frame is written,
//     and the stage tries again after a second. A stalled holder, or a
//     busy one, writes no such pair, so its interface's watermark holds
//     still, and the engine's timers wait for the next frame as they did
//     before clock frames: late, never early.
//
// So no frame written after a clock frame carries an earlier time, under
// the margin's assumption. If the assumption fails, the frame is still
// written with its own time and counted in pipe 3's BehindClock, so a
// breach shows; the Q-16 tests hold it at 0. A clock frame does not wait
// for pipe 2's room: one that does not fit is not written, and is not a
// frame dropped.
//
// The limits of the stamp:
//   - Anyone on a monitored segment can withhold clock frames: a frame
//     longer than the holder's MaxCap is counted in Received and never
//     passed (frames_overlong), so one such frame a second keeps that
//     interface's watermark still (D3's N2 on #884). The engine's timers
//     then run late, never early, and frames_overlong rising shows it;
//     W-7's bound does not hold while it lasts.
//   - Frames from two interfaces are written in the order they are read,
//     not in capture-time order. A frame can therefore be written with a
//     time earlier than the last frame written from another interface, by
//     up to one pass's backlog (D2's N3 on #884). BehindClock counts only a
//     frame behind a clock frame. For two interfaces that are not a PRP
//     pair (two SPAN ports that each see one side of an exchange), a reply
//     read after the other interface's later frames can find the engine's
//     timer already fired. What Zeek 9.0.1 does with a frame time that
//     goes back has not been checked.
//
// # The counters (pipe 3)
//
// The stage writes its counters to the agent at least once a second, and
// once more when it ends: its own record, then one for each interface with
// the socket holder's last counts from pipe 1 (CH-26). It waits on pipe 3
// and never drops a record of it (SL-3).
//
// # Redaction
//
// Each frame the PRP discard passes goes through the redactor
// (redact.go and redact_flow.go), whether or not the engine's pipe takes
// it. The engine is given the frame as it was read, since it decodes the
// unredacted bytes (SL-22); the octets the redactor returns, with every slot
// replaced by 0x2A, are what the ring will hold, and what a layer-2 first
// sight's SHA-256 is taken over (l2.go). The redactor fails closed: where it
// cannot place a slot it covers that side's whole payload in the frame.
//
// The Telnet rule (telrule.go; D3's version 2 on #974, 7760638307, with D1's
// 7760651975, its amendment 1, 7764562567, and its amendment 2, 7771721683),
// in plain words. A client
// line is kept only when the sensor can show that the client typed it after
// reading the device's text up to its end, after the last line it sent was answered by a device line end (CR,
// LF, STX or ETX), and that no password prompt is waiting. A line that
// follows a password prompt the rule knows, in step, is the password: each of
// its octets is covered as it is read, through its CR LF. A line that follows
// a prompt the rule does not know (the device offered to echo after the
// client had typed, the last line was an access command, or the device's
// stream has a gap) is not placed, and so is a prompt that came after one
// the last line spent. A line out of step, typed ahead, or empty while a
// prompt is armed is not placed; a password line that is not CR LF, or has an
// octet outside 0x20 to 0x7E, is not placed; a line that is stored keeps its
// octets 0x80 to 0xFF, and is not placed from the octet that starts PAS or
// is a control octet (a NUL included), or a Telnet command from 0xEC to
// 0xF9 (an erase typed: its letters cannot be trusted). What follows a gap
// or any client subnegotiation is not placed either. A line that is not
// placed is covered whole in the redactor, and makes the content incomplete
// in the digest (CH-73 section 3.4 item 8); the device's frames are covered
// from the first octet of such a line until the next line that is kept (an
// empty line leaves the cover as it was), since the device may echo it.
//
// The amendment's rows, each with its test in redact_v2_test.go and
// redact_amend_test.go and its mutant in d4-sensor-holder-replay.yml (A1 to
// A12; telrule.go's table has them in order):
//   - A WILL ECHO that the device sends while a known prompt is armed makes
//     the prompt, when it disarms, an unknown one. A device STX or ETX is
//     kept out of the prompt's line only while the prompt is armed, so that a
//     framed prompt after a framed prompt has its edge.
//   - An access command is read from the first three letters of a line,
//     whether or not it was stored. A line that held a control octet, a
//     Telnet command from 0xEC to 0xF9, or was cut by a gap in the client's
//     stream, reads as an access command at its end; an access command that
//     ends while a prompt is armed makes that prompt, when it disarms, an
//     unknown one. A NUL in a line that is not stored is no letter.
//   - A line that is in step, after one that spent a prompt, with an unknown
//     prompt armed, is stored when the device's last line is one of SEL's
//     level prompts ("=", "=>", "=>>", "==>"): a banner that holds "pass"
//     (the 751 prints its relay and terminal identifiers in it) arms a
//     prompt that is not one. A gap in the device's stream empties the tail
//     the rule reads that line from.
//   - A device segment that acknowledges client octets the stage has not read
//     sets that client data is owed, so a WILL ECHO in it arms an unknown
//     prompt even when the capture read the answer before the first line
//     (A11).
//   - A line that reads as an access command does not count as one that spent
//     a prompt for the rule above: its reply may be the password prompt, and
//     the level prompt still on the screen is the old one (A12).
//   - On the content path, a segment that has no data octet other than CR,
//     LF and NUL does not make the digest incomplete when it acknowledges
//     device octets the stage has not read; a segment above a gap is decoded
//     from state 0; a segment toward the device with data and no ACK flag
//     makes the content incomplete.
//   - The flow table makes no flow for a segment with no payload and no SYN.
//   - HTTP: a client header line that begins with a blank, a second or an
//     unreadable Content-Length, any Transfer-Encoding, and a value of
//     Content-Type, Content-Length or Transfer-Encoding that is longer than
//     96 octets send the rest of the client's direction to hRest (covered
//     whole), as a chunked body does.
//     FTP: a client line that begins with a blank, holds an octet outside
//     0x20 to 0x7E other than its CR LF, or holds a CR that no LF follows, is
//     not placed.
//
// The device's FIN is not counted in the device octets read, nor in step, so
// a client line sent after it is out of step and covered (a limit, A9).
//
// Negotiation is not typed text. The relay's negotiation octets raise the
// client's ACK, so a line sent after reading only negotiation is not typed
// ahead; the collector's refusals (IAC WONT or DONT, in segments of their
// own) are in its sent_digest, are hashed by the stage, and are never lines
// (D2's N-b on #974). A client segment that holds no data octet is not
// counted as having read ahead (C0).
//
// This is not a promise that no credential is ever stored. In each case
// below a credential is stored in a client frame, or hashed into a digest
// that is not marked incomplete, with no mark: no passive rule can tell the
// line from a command, or the rule does not read what it would need. AP-33
// gives the sizes. Nothing here is hardware-verified.
//   - A known prompt, other device text, then the answer, on a login with
//     neither an access command nor a WILL ECHO after the client's first data
//     (R1). After an access command, and after a rejected password, it is
//     closed.
//   - An unknown prompt (another language or wording) with neither an access
//     command nor a WILL ECHO after the client's first data. A bare line end
//     is no client data. With either, only the first attempt is covered: the
//     second attempt at the same unknown prompt, after a rejection, is stored
//     (D6's R1 on #974), and its digest is incomplete because the first
//     attempt's line was not placed.
//   - A WILL ECHO sent only at connect, or after nothing but a wake, then an
//     unknown prompt (F1i): the whole credential.
//   - A password line that ends before its prompt has arrived (T1), and the
//     octets typed before a prompt armed (B3b, B3c). A script that does not
//     wait for each reply is exposed; the collector waits.
//   - Forged or missing text (R4): a device segment never captured, or read
//     only after a later one; a retransmission or late segment whose first
//     copy was not captured; one forged client segment whose ACK is above the
//     device octets read; the echo of a stored line; and a device line that is
//     exactly a level prompt while the relay waits for a password, at a relay
//     whose text holds "pass" (BAN6).
//   - The echo of a covered line with an alarm line inside it (E6a): 5
//     octets of the echo, on the device side.
//   - A prompt with more than 128 octets on its line, or a control sequence
//     between its letters (M1, M2).
//   - An access command typed in step while text that holds "pass", with no
//     line end after it, keeps a prompt armed: it takes the slot, and an
//     unknown prompt after it is read as none. A relay that answers a rejected
//     password with a line end, or with an alarm and no new prompt: the next
//     password is stored. PAS 1 <new>, then a relay that asks the new
//     password at an unknown prompt: stored; the digest is incomplete.
//   - A mistyped command that carries a password (PSA 1 <new> for PAS 1
//     <new>) is stored and hashed (D6's R3).
//   - Other protocols: FTP SITE PSWD; a userinfo in an HTTP request line; a
//     flow that stops being HTTP after a 101 or a 2xx to CONNECT, which the
//     reader goes on reading as HTTP; a login in a query string, in a body of
//     another form or in a custom header; cleartext HTTP/2.
//   - Wording the rule has not been given: a prompt in a language or wording
//     the site has not named is unknown to it (the first two cases).
//
// Some honest sessions are marked incomplete and have lines covered, with no
// credential at risk: a relay whose password is disabled (the line after the
// access command is covered, and a second access command typed at once covers
// one more, A12); a prompt with no line end before it; a banner whose last
// line is not a level prompt; an access command typed with a correction; a
// gap in the client's stream; a client's subnegotiation; a password line that
// ends in CR NUL or a bare CR (covered whole); and a capture that reads the
// two directions out of step, which marks most sessions and covers client
// lines (A11 covers one more where the device's WILL ECHO is read before the
// wake it answers). The device's reply to a covered line is covered whole
// frame, a multipart Content-Type of 97 octets or more covers the rest of
// that connection's client side (H4), and a device text with no CR, LF, STX or
// ETX costs time for each octet (TestRedactTelnetWorstCost measures it).
//
// What H-13 would have to show, and nothing here has: whether a SEL relay
// frames its prompts in STX and ETX, how it echoes a typed password, what it
// prints when an unsolicited message arrives at its password prompt, and its
// reply to an access command when no password is asked. The earlier sentence
// here, that a credential is never shown, was false and is withdrawn (D6's B2
// (b) on #974).
//
// The redactor's refusal and cover counts (RedactCounts: NotPlaced, Covered,
// FlowsRefused, LinesOverlong) are not on pipe 3 and are invisible to the
// node today. That matters: a mirror that keeps the 4-octet Ethernet FCS
// puts non-zero octets after every datagram, so the stage covers every
// payload with no signal, and a flood of lines typed ahead or of segments in
// a gap covers real logins the same way. The stage is not wired while these
// counts are invisible (D1's open choice (f) on #974): they go on pipe 3 in
// part (3), with their C13 key in 0.9 and a node alarm once per run on a
// rise (P5).
//
// # What is not here
//
// The ring and its index (S3b part (3)); GRO and LRO's fail-closed rule at
// bring-up (S4); the units, the accounts and the empty network namespace
// (S6). The stage assumes, and SL-T2's rig leg checks, that it holds no
// socket and runs in a namespace with no interface but loopback.
//
// A requirement recorded here for the agent and the node (brief
// P4-4-SB-S3b; D4-142 item 4.5, D3's 7296580858): an overlong engine line
// that the agent refuses hides its row, and only engine_lines_refused
// rises. An attacker can force that refusal, so a rise must not be silent:
// the node raises an alarm once per run on a rise (P5), and its status
// shows the count. The node's half is owed by S5 or by PR 8's node side.
package frames
