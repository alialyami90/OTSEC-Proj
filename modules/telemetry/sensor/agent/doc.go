// Package agent is the sensor's link agent (SL-3 item 4 in
// docs/phase4/D3-sensor-link.md; brief P4-4-SB-S4 part 2). It reads the
// frame stage's pipe 3 and the engine's lines, maps them to C13
// (contracts/netobs) records, and writes them. It opens no network: the
// link to the node is S5's. It is not wired: no unit starts it yet.
//
// Part 2 is built in several pull requests. The first two hold the
// agent's pipe 3 half and its engine-line reader:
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
//
//   - Lines: the engine's stream read strictly (C13 0.4 §2.6, CH-34),
//     with the allow-list of streams and fields (SL-22); a refused line
//     is counted in engine_lines_refused and never ends the stream.
//
// The mapping of engine lines, heartbeats, bound, carrier, egress_check,
// the manifest and the command come in the later pull requests of part
// 2.
package agent
