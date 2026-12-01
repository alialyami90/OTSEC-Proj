// Package holder is the sensor's socket holder (SL-3 item 1 in
// docs/phase4/D3-sensor-link.md; brief P4-4-SB-S2). It opens one packet
// socket on one monitoring interface, confines itself with
// modules/security/sensorconfine, and copies each frame whole, with the
// kernel's own metadata for it, into pipe 1. It parses nothing. The holder
// is Linux-only; on other systems this package holds only this text.
//
// # The pipe and FIFO handoff
//
// This is the design that D3's B3 on #841 (7291412974) asks of S2: how the
// sensor's pipes are made and handed across the four accounts (socket
// holder, frame stage, engine, link agent), and the FIFO's mode. S2 builds
// only the holder's end of it. S6 builds the rest and tests it.
//
// What is handed. Four one-way streams, each with one writing account and
// one reading account:
//   - P1, holder to frame stage: frames and the holder's counts (pipe 1's
//     format, modules/telemetry/sensor/internal/pipe1). One P1 per
//     monitoring interface, each with its own holder process, all under the
//     holder's account; the frame stage reads each.
//   - P2, frame stage to engine: the pcap stream.
//   - P3, frame stage to agent: counters and overlap records (SL-3, "The
//     frame stage's pipe to the link agent").
//   - E, engine to agent: the engine's lines (S1 settles their form).
//
// The mechanism: named FIFOs, never anonymous pipes handed down by a parent
// and never sockets. An anonymous pipe shared by two accounts needs one
// parent that makes it and keeps running as root to hand the ends on, or a
// service manager that holds both ends. A socket is ruled out for the frame
// stage and the engine, which hold none (SL-3).
//
// Where they are made. The host's set-up, running as root before any of
// the four units starts (S6), makes each FIFO in one directory on a
// memory-backed filesystem, under /run. The directory is owned by root,
// mode 0711, and none of the four accounts can write it, so no account can
// remove, rename, replace or plant a FIFO there.
//
// The FIFO's mode. Each FIFO is owned by root:root, and its permissions are
// a POSIX ACL: user::rw-, user:<writer>:-w-, user:<reader>:r--, group::---,
// mask::rw-, other::---. ls -l shows prw-rw----+. Exactly one account can
// open it for writing and exactly one for reading; the writer cannot read
// it, the reader cannot write it, and no other account can open it. Root
// owns it, so neither account can change its mode or its ACL. A set-up that
// cannot set the ACL (a filesystem without POSIX ACLs) stops, and does not
// fall back to wider bits. That /run's filesystem holds the ACL on the
// sensor's kernel is an assumption S6 measures.
//
// Who opens each end. Each program opens its own ends by path, itself, with
// open(2): O_WRONLY for a writer, O_RDONLY for a reader, both blocking and
// O_CLOEXEC. No unit names a FIFO in a directive that makes the service
// manager open it: no ListenFIFO=, OpenFile=, or StandardInput= or
// StandardOutput= with file: or fd:. So the manager never holds an end,
// and the stray write end of B3 cannot exist by construction. Whether
// ListenFIFO= would hold one is S6's control, not this design's input.
//
// The order of the opens. A blocking open of a FIFO waits for its peer's
// open of the same FIFO. Every program opens its ends in one order, P1,
// P3, P2, E, so no open waits in a cycle:
//   - holder: P1 (write);
//   - frame stage: P1 (read), P3 (write), P2 (write);
//   - engine: P2 (read), E (write);
//   - agent: P3 (read), E (read).
//
// The holder's end. The holder opens the packet socket, then its P1 end.
// It checks that end before it confines itself: it is a FIFO, owned by
// root, with no permission bit for other; otherwise it refuses to start.
// It places the socket on descriptor 3 and the P1 end on descriptor 4, the
// fixed numbers the call filter compares (SL-3 item 1), and refuses to
// start if either number is already held. It sets the end's pipe size
// (1 MiB by default, which needs no capability) and O_NONBLOCK, then calls
// signal.Notify, then sensorconfine.Confine. After that it can open
// nothing: open is refused by the filter, so a holder cannot reach a
// second P1 either.
//
// End of input. Each FIFO has one writing process. The manager holds no
// end, no other account can open one, every end is O_CLOEXEC, and no
// stage starts a program. So when a writer ends, for any reason, its
// reader reads end-of-input, and SL-3's rule holds: each stage ends when
// its input ends. A writer whose reader has ended gets EPIPE on its next
// write, and ends too: the holder exits on EPIPE, so the chain restarts
// from its start and the agent opens a new run.
//
// A holder that restarts while the old frame stage still reads. A new
// holder's open succeeds while an old reader holds the FIFO open, and its
// records would follow the old holder's in one stream, so the old frame
// stage would never read end-of-input. Two rules close this:
//  1. In pipe 1's format, a stream begins with a start record whose first
//     octet is no record kind, and every record is at most PIPE_BUF (4,096)
//     octets, written by one write(2), so a record is written whole or not
//     at all and a killed holder leaves only whole records. A reader that
//     meets a start record after the first ends the stream, as it does at
//     any unknown kind. So the old frame stage's stream ends exactly where
//     the old holder's records end, and it reads none of the new holder's.
//  2. S6's units stop the frame stage when the holder stops (BindsTo=), and
//     the holder's restart delay (AP-30 (3)) is longer than that stop.
//
// Rule 1 holds without rule 2. Rule 2 makes the restart one clean cycle.
//
// What S6 tests (B3 item 1). From every other account, opening each FIFO
// for reading and for writing fails; each stage reads end-of-input when its
// writer is killed. Controls: an ACL that admits a test account lets it
// write a line the agent takes; a manager that keeps a write end leaves
// SL-T22's kill leg with no new run.
package holder
