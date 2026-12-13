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
// holder, frame stage, engine, link agent), and the FIFO's mode. It is
// revised for D3's review 7297875905 on #865 (B1, B2, N1 to N10). S2
// builds only the holder's end of it. S6 builds the rest and tests it.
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
// mode 0700, with an ACL entry --x for each of the four accounts and none
// for any other (N9): no account other than the four can list it or
// read a FIFO's times from it (the four can stat a FIFO by its known name,
// and already see the traffic; D3's N11), and none of the four can remove,
// rename, replace or plant a FIFO in it. S6 makes it with
// a root-owned entry: no RuntimeDirectory= and no tmpfiles entry owned by
// a stage's account, either of which would give that account the
// directory. The engine, under its RootDirectory=, reaches its two FIFOs
// through a bind mount (BindPaths=), which holds no end. No unit grants
// CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH or CAP_FOWNER, each of which goes
// past the ACL.
//
// The FIFO's mode. Each FIFO is owned by root:root, and its permissions are
// a POSIX ACL: user::rw-, user:<writer>:-w-, user:<reader>:r--, group::---,
// mask::rw-, other::---. ls -l shows prw-rw----+. Exactly one account can
// open it for writing and exactly one for reading; the writer cannot read
// it, the reader cannot write it, no account can open it read-write, and
// no other account can open it. Root owns it, so neither account can
// change its mode or its ACL. A set-up that cannot set the ACL (a
// filesystem without POSIX ACLs) stops, and does not fall back to wider
// bits. That /run's filesystem holds the ACL on the sensor's kernel is an
// assumption S6 measures (N10, below).
//
// The ACL limits accounts, not processes (B1). A second process under the
// writer's account could open the writer's end too; for P1 that is every
// holder, since all run under one account. What keeps each end to one
// process is the units:
//   - One unit per FIFO end and its account: one holder unit per
//     monitoring interface, and one unit each for the frame stage, the
//     engine and the agent. Each has KillMode=control-group, systemd's
//     default (process, mixed and none are ruled out), so when a stage's
//     main process ends the manager ends every descendant it left, and with
//     them any end they held.
//   - Each program opens its own ends by path, itself, with raw calls
//     (unix.Open, unix.Socket, unix.Dup3, unix.Close), blocking and
//     O_CLOEXEC; never os.OpenFile or os.NewFile (N4). os.OpenFile
//     registers a FIFO with the runtime's netpoll, and a dropped os.File's
//     finalizer calls close, which the holder's filter refuses, so a
//     garbage collection after Confine would kill the holder. The holder
//     closes the originals after dup3 before Confine.
//   - No unit names a FIFO in a directive that makes the service manager
//     open it: no ListenFIFO=, OpenFile=, or StandardInput= or
//     StandardOutput= with file: or fd:. So the manager never holds an end.
//     Whether ListenFIFO= would hold one is S6's control, not this
//     design's input.
//   - The project's three programs start no program. The engine is Zeek,
//     whose own code decides two things this design needs and cannot
//     claim: that it opens P2 and E with close-on-exec, and that it starts
//     no program holding either (Zeek's system function, a log rotation
//     post-processor). Both are assumptions, which S1 (the engine's live
//     form) and S6 (on the running host) measure. S6 also measures whether
//     the engine's call-filter profile can refuse execve and execveat once
//     the engine runs; until it does, B2's /proc leg below is the check,
//     and KillMode=control-group ends any child the engine left when it
//     stops.
//
// The order of the opens. A blocking open of a FIFO waits for its peer's
// open of the same FIFO. Every program opens its ends in one order, P1,
// P3, P2, E, so no open waits in a cycle:
//   - holder: P1 (write), then its packet socket;
//   - frame stage: P1 (read), P3 (write), P2 (write);
//   - engine: P2 (read), E (write);
//   - agent: P3 (read), E (read).
//
// A stalled open must show (N8). A blocking open waits forever: if one
// interface's holder never starts, the frame stage waits on that P1 and
// never opens P3, and the agent waits on P3. The agent opens and reads its
// two inputs apart from the link to the node, so a stall leaves the link
// up with no packets, and the node sees it through CH-31's blind rule.
//
// The holder's end. The holder opens P1 first, then the packet socket
// (N6): the window in which it holds a socket that can send, with its
// capability and no filter, is then its own straight-line code, never the
// frame stage's start-up. It places the socket on descriptor 3 and P1 on
// descriptor 4, the fixed numbers the call filter compares (SL-3 item 1),
// and refuses to start if either number is already held. It checks P1: a
// FIFO, owned by root, with no permission bit for other. That check is a
// cheap guard and reads no ACL (N3); the ACL is S6's leg. It sets the
// end's pipe size (1 MiB by default, which needs no capability) and
// O_NONBLOCK, calls signal.Notify for SIGTERM, SIGINT and SIGHUP and
// signal.Ignore for SIGPIPE (N5), then sensorconfine.Confine. After that it
// can open nothing: open is refused by the filter, so a holder cannot reach
// a second P1 either.
//
// Which interface a P1 carries (N2). Every P1 admits every holder, so a
// unit that named the wrong path would put one interface's frames in
// another's pipe. S6 derives each holder unit's interface, slot and P1 path
// from the unit's instance name, with no free setting. The start record
// carries the holder's slot, and the frame stage, configured with the slot
// of each P1 it reads, refuses a start record whose slot differs.
//
// End of input. With one process per end, when a writer ends, for any
// reason, its reader reads end-of-input, and SL-3's rule holds: each stage
// ends when its input ends. A writer whose reader has ended gets EPIPE on
// its next write, and ends too: the holder ignores SIGPIPE, so the write
// returns EPIPE, and the holder exits with ExitPipe, by exit and never by a
// SIGSYS kill (N5). The chain then restarts from its start and the agent
// opens a new run.
//
// A holder that restarts while the old frame stage still reads. A new
// holder's open succeeds while an old reader holds the FIFO open, and its
// records would follow the old holder's in one stream, so the old frame
// stage would never read end-of-input. Two rules close this:
//  1. In pipe 1's format, a stream begins with a start record whose first
//     octet is no record kind, and every record is at most PIPE_BUF (4,096)
//     octets, written by one write(2), so a record is written whole or not
//     at all and a killed holder leaves only whole records. A reader ends
//     the stream at a start record after the first, as at any unknown kind,
//     and at a first record that is not a start record (N1), so a reader
//     that opened after a stream began takes none of it. So the old frame
//     stage's stream ends exactly where the old holder's records end, and
//     it reads none of the new holder's.
//  2. S6's units stop the frame stage when the holder stops (BindsTo=), and
//     the holder's restart delay (AP-30 (3)) is longer than that stop.
//
// Rule 1 holds without rule 2. Rule 2 makes the restart one clean cycle.
//
// A frame larger than a record (N7). A frame is never split across a
// write: it goes out as a frame record and continuation records, each a
// whole record of at most PIPE_BUF octets written by its own write(2). If
// the pipe has no room for one of them, the holder writes no more of that
// frame and counts it once under drops_holder; the frame stage discards a
// frame whose continuations stop, and counts nothing. A jumbo frame is
// therefore carried whole or dropped and counted, never cut. A holder
// killed part-way through a frame leaves a frame that nobody counts: the
// new run that follows marks the cut (D3's N12). Pipe 1's Assembler bounds
// the reassembly: a frame declared above the start record's MaxCap is
// refused, no continuation takes a frame past its declared length, and a
// frame or counters record that arrives while continuations are owed
// discards the frame in progress.
//
// What the holder cannot see. The kernel drops some frames before any
// packet socket sees them, and none of the counters the holder reports
// counts them (received, drops_holder, and drops_driver, the socket's
// PACKET_STATISTICS drops); the interface's own counters were not read.
//   - Measured (CI-Linux, simulated; kernel 7.0.0-1020-azure, Ubuntu 24.04):
//     a 16-octet 802.1Q runt, GT-PCAP's ap30-vlan-runt.pcap frame 2, which
//     TestRigGTPCAP names by hash and requires never to arrive. The drop is
//     the kernel's, and a sensor host's kernel may differ.
//   - The class, by D4's reading of the kernel source (desk):
//     __netif_receive_skb_core calls skb_vlan_untag before the packet taps,
//     and skb_vlan_untag frees the frame when it cannot pull the tag and the
//     two octets after it, so any 802.1Q or 802.1ad frame under 20 octets.
//
// A real 802.3 MAC discards runts anyway, so only a replay or a veth
// carries one. It is a limit of AP-30's malformed-frame coverage (D1's
// ruling 7301564247 on #872).
//
// What S6 tests. Each leg runs on the running host, with its control:
//   - From every other account, opening each FIFO for reading and for
//     writing fails; and from every account, the FIFO's own writer and
//     reader included, opening it read-write fails (B2 item 1).
//   - One process per end, read directly (B2 item 2): a scan of /proc/*/fd
//     finds each FIFO's inode open for writing in exactly one process and
//     for reading in exactly one, and /proc/<pid>/fdinfo shows O_CLOEXEC on
//     each of the engine's two ends. Controls: a unit with ListenFIFO= on a
//     copy of one FIFO shows PID 1 holding it; a child left behind by a
//     test engine shows a second writer.
//   - Each stage reads end-of-input when its writer is killed (B3). Controls:
//     an ACL that admits a test account lets it write a line the agent
//     takes; a manager that keeps a write end leaves SL-T22's kill leg with
//     no new run.
//   - Rule 1 without rule 2 (B2 item 3): the holder killed and restarted
//     while the old frame stage still reads, with BindsTo= removed and no
//     restart delay; the old frame stage takes none of the new holder's
//     records. Control: a reader that does not end at a second start record
//     takes them. It runs with S3a's reader under S6's units.
//   - The ACL's assumption (N10): the set-up on a filesystem with no POSIX
//     ACLs (ramfs) stops, and leaves no FIFO with wider bits.
package holder
