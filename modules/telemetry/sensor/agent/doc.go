// Package agent is the sensor's link agent (SL-3 item 4 in
// docs/phase4/D3-sensor-link.md; brief P4-4-SB-S4 part 2). It reads the
// frame stage's pipe 3 and the engine's lines, maps them to C13
// (contracts/netobs) records, and writes them. It opens no network: the
// link to the node is S5's. It is not wired: no unit starts it yet.
//
// Part 2 is built in several pull requests. PRs 1, 2 and 4 hold the
// agent's pipe 3 half, its engine-line reader and the parts that cite no
// frame:
//
//   - Reader: pipe 3 read strictly through internal/pipe3's Stream. Any
//     record the stream refuses, and an end of input inside a record,
//     ends the stream (SL-3, "How the agent reads it").
//   - Join: the overlap join of C13 0.3 CH-53 as corrected in D4-148
//     (option (iii)), with CH-64's removal of the oldest at
//     MaxOverlapJoinPending, the key bit and its bound of MaxJoinPairs
//     pairs, the first-record flag (B′), and C13 0.7's four content
//     fields copied from the joined record (CH-72 §2.2).
//   - L2: the layer-2 first sight's record (C13 0.6 CH-70 §3.4), from a
//     KindL2 record and the ring's bytes.
//   - Counts: the frame stage's run totals as the heartbeat carries them;
//     here the first-sight table's two (CH-70 §3.5, CH-71).
//   - Pipe: the dispatch of each record read to the three above. A
//     layer-2 record never enters the join (C13 0.6 §3.6).
//   - Lines: the engine's stream read strictly (C13 0.4 §2.6, CH-34),
//     with the allow-list of streams and fields (SL-22); a refused line
//     is counted in engine_lines_refused and never ends the stream.
//
//   - Run and Loop: the run's heartbeats (C13 §6 with 0.2 to 0.6's keys),
//     each from one whole counters batch of pipe 3, checked by the node's
//     decoder before it is written; no egress_check (CH-27, W-6).
//   - Host: interface_check (ok, bound or unknown, CH-27) and each
//     interface's carrier (CH-31), read through sysfs, procfs and
//     rtnetlink with no capability.
//   - Config, Manifest and Digest: the agent's configuration, the manifest
//     M and config_digest (C13 0.2 CH-32).
//
// cmd/otsec-sensor-agent runs them over pipe 3 and writes heartbeats to a
// file. The mapping of engine lines to C13 records, with their frame
// citations, comes in part 2's PR 3.
package agent
