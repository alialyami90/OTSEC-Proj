// Package frames is the sensor's frame stage (SL-3 item 2 in
// docs/phase4/D3-sensor-link.md; brief P4-4-SB-S3a). It holds no socket.
// It reads each socket holder's pipe 1, and writes the engine's pcap
// stream on pipe 2 and its counters on pipe 3
// (modules/telemetry/sensor/internal/pipe3). Redaction, the ring and the
// overlap records are S3b's. It is not wired: no unit starts it yet.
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
//  4. The PRP discard (CH-28, CH-29), on the capture clock: the kernel's
//     receive time, never the time this stage read the frame. A duplicate
//     is a frame whose source MAC and RCT sequence number equal those of a
//     frame seen within prp_window_ms, whose RCT LAN ID differs, and which
//     is identical from the destination MAC through the RCT with its tags
//     left out, the LAN ID masked and any octets after the RCT ignored. It
//     is discarded, and counted in prp_tag_differs when its tags differed.
//     A copy that differs is passed and counted in prp_mismatched; a
//     repeat on one LAN is passed and not counted; a frame whose LAN ID is
//     not its interface's configured lan counts in prp_wrong_lan and is
//     handled as any other; and a frame that finds the table full is
//     passed unchecked and counted in prp_table_full. The comparison is
//     held as a SHA-256 of the compared octets.
//  5. The engine's pipe. Each frame passed is written as one classic pcap
//     record, with its kernel time in microseconds, rounded down, and its
//     wire length. A record goes in whole or not at all, and the write
//     never waits: a frame the pipe has no room for is dropped and counted
//     in drops_decoder (CH-26), and pipe 1 keeps being read.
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
//     frame. So if two counters records C1 and C2 of one pipe 1 carry the
//     same Received, the holder took nothing from its socket between
//     writing them: its queue was empty after C1 was written, and no frame
//     was queued until C2 was written.
//   - The stage reads each pipe 1 without blocking. When a read finds the
//     pipe empty, every record read after it was written after the time
//     taken just before that read (Empty).
//   - So when C2 begins after such a read, taken at time e, and carries
//     C1's Received, every frame the kernel queued to the socket before C2
//     was written, so every frame queued before e, has already been read
//     from pipe 1, or was dropped and counted by the holder. The
//     interface's watermark becomes e - StampMargin (100 ms). The margin
//     is the assumption: that the kernel queues a frame to the socket
//     within 100 ms of its receive timestamp (both are taken in its
//     receive path).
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
// # The counters (pipe 3)
//
// The stage writes its counters to the agent at least once a second, and
// once more when it ends: its own record, then one for each interface with
// the socket holder's last counts from pipe 1 (CH-26). It waits on pipe 3
// and never drops a record of it (SL-3).
//
// # What is not here
//
// Redaction, the ring and the overlap records (S3b); GRO and LRO's
// fail-closed rule at bring-up (S4); the units, the accounts and the empty
// network namespace (S6). The stage assumes, and SL-T2's rig leg checks,
// that it holds no socket and runs in a namespace with no interface but
// loopback.
package frames
