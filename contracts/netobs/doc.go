// Package netobs is contract C13, otsec.netobs/0.8 with its 0.1 channel kept (below): what the passive
// network sensor hands the node, and the records the node builds from it.
// It is owned by D4. The text is docs/phase4/D4-c13-netobs.md, approved in
// D4-68, with the coding gaps of §14 agreed in D4-69 (#543); the baseline,
// the rules and the platform's own traffic are in
// docs/phase4/D4-network-baseline.md. Everything here is desk: no sensor
// exists, and no record has been produced from real traffic.
//
// # What it covers
//
//   - The channel (C13 §1): ReadFrame and WriteFrame frame one JSON record
//     with a 4-byte big-endian length, at most MaxChannelFrame; a longer
//     length is ErrFrameTooLarge and closes the channel. DecodeChannel
//     reads one record strictly: an unknown or duplicate key, a key in
//     another case, a minor other than 0.1, or an unknown closed-enum value
//     refuses it, and a type other than observation or heartbeat is
//     CodeType, so a sensor can never write an alert (AP-34). A sensor
//     body that carries node is refused (C13 §14 item 5, D4-69).
//   - Observations (C13 §4): seven kinds, each with its body; Text for
//     every value read from the wire (§3.1); the packet citation with its
//     redactions (§3.2), at most MaxRedactions per frame; the coverage
//     statement (§3.3) with coverage.settings bounded. A first sight
//     carries its frames' bytes, each checked against its hash and every
//     redacted byte checked as 0x2a.
//   - The stored observation (C13 §5): the node's object, checked against
//     the body, including function_class with function_table and
//     dnp3_no_sa set exactly on a DNP3 write, control or session-setup
//     function with sa none. DecodeStored reads a C4 event's netobs, and
//     ObservationFromEvent checks the event's asset is the destination.
//   - Heartbeats (C13 §6), and Follows for the node's per-run checks.
//   - Alerts (C13 §7): the nine rules, the four that run before
//     acknowledgement (BaselineFree), and the C4 telemetry-health form
//     (Health, AlertFromHealth, AlertFromEvent), with the coverage
//     statement flattened as coverage.* details.
//   - The network baseline document (C13 §8), otsec.netbaseline/0.2 (0.1 read), in
//     canonical encoding: Encode, DecodeBaseline, IsCanonical, Digest and
//     SortBaseline, so the same observations folded in any order give the
//     same bytes.
//
// The learner's and the detector's checkpoint documents come with
// modules/detection, which defines the state they hold.
//
// # C13 0.2
//
// otsec.netobs/0.2 (docs/phase4/D4-c13-0.2-proposal.md, approved in D4-92;
// coded under P4-4-CC) is the channel over the network link. This package
// carries it beside 0.1:
//
//   - The 0.1 channel stays as main's intake reads it (D4-103 ruling 2):
//     Identifier is still otsec.netobs/0.1, and DecodeChannel,
//     Observation.Validate and Heartbeat.Validate read 0.1 only, refusing
//     every field 0.2 adds. The C13 0.2 intake brief moves the channel.
//   - The 0.2 channel (link.go): Identifier02; the four messages
//     (NodeHello, Ack, SensorHello, Tick) with DecodeFromNode, which names
//     the agent's close reason, and DecodeFromSensor, which also reads the
//     0.2 heartbeat and observation with every field 0.2 requires.
//   - The pure checks (judge.go): JudgeHello (CH-13), JudgeTick (CH-8),
//     AckValid (CH-9) and PlaceRecord (CH-14), the first two with CH-40's
//     span check. No product code calls them yet (F-027's gate, D4-96).
//   - The new fields of §1 and §11: made_utc; node.late, backlog, skewed
//     and lost; coverage.config_digest and settings.prp_window_ms; the
//     heartbeat's interfaces, agent, egress_check and eight counters; and
//     CH-47's aggregate keys with assets and assets_total. Each is refused
//     in a record below 0.2, required on the 0.2 channel, and optional in
//     a stored record.
//   - The stored readers read 0.1 and 0.2 strictly and a later minor
//     forward.
//
// # C13 0.3
//
// otsec.netobs/0.3 (docs/phase4/D4-c13-0.3-proposal.md, approved in
// D4-102; coded under P4-4-CC) adds the counts HR-24's rule reads:
//
//   - CH-51: the rule own-session-mismatch, baseline-free with no params,
//     refused in an alert below 0.3, and its observation matched whole
//     against the head grammar. The judgement is HR-24's stage 3.
//   - CH-52 to CH-55: on a flow end, orig_payload, resp_payload, orig_pkts,
//     resp_pkts, to_device_overlap_octets, incomplete, rexmit_inconsistent
//     and password_lines, each a pointer so that absent, 0 and false stay
//     apart. Refused below 0.3, required on the 0.3 channel as §3 to §6
//     place them, and optional in a stored record.
//   - CH-53: the heartbeat's frame_stage.overlap_table_full and the agent's
//     overlap_join_refused and overlap_unjoined, required at 0.3 and never
//     in counters.
//   - The channel (CH-36): a hello of 0.2 or 0.3 opens a connection
//     (DecodeFromSensor), and every later frame must carry its minor
//     (DecodeFromSensorIn). The node's two messages keep Identifier02.
//   - The stored readers read 0.1, 0.2 and 0.3 strictly and a later minor
//     forward; the bridge's unknown degraded value is read from 0.4 on.
//   - At judging (C4 0.6, docs/phase4/D4-c4-0.6-proposal.md §3.1 and
//     §3.2; no C13 minor): DecodeStored refuses a stored observation of a
//     later minor than self, and ObservationFromEvent a network-observation
//     event of a later C4 minor (CheckEventMinor). Each refusal is an
//     *Error with CodeSchema and Field schema, alone and never joined, for
//     which errors.Is(err, ErrLaterMinor) holds, and the observation
//     returned is nil. ObservationFromEvent prefixes "netobs." to each
//     Field of the body's errors (netobs.schema), except the whole-body
//     Field netobs. A stored alert and a baseline of a later minor are
//     still read forward.
//   - The checkpoints: see C13 0.4 below.
//
// # C13 0.4
//
// otsec.netobs/0.4 (docs/phase4/D4-c13-0.4-proposal.md, approved in
// D4-143 item 2.2; coded under P4-4-C13-04-CODE) is the one minor before
// S4. The merge that moves self to 0.4 accepts every 0.4 form; a later key
// or value takes 0.5 (§1.2):
//
//   - CH-62: the heartbeat agent's dnp3_resync_overflow, required at 0.4,
//     status only and never in counters. CH-58's overlong engine lines are
//     counted in counters.engine_lines_refused, as since 0.2 (D4-144).
//   - CH-60: node.would_tie on a stored untied flow start (§4.2's rules).
//   - CH-61: nine new insecure.reason values, each on its placement, goose
//     on layer 2 with no ip (InsecureReasons04).
//   - CH-62: a flow record with phase resync and dnp3_resync, HR-25's
//     per-end failure counts: no packets, bytes, end or syn_only, never a
//     first sight, protocol dnp3. The detector and the learner take its
//     seq and read nothing else of it.
//   - §1.2: a new key is refused as decode below 0.4 by its presence,
//     whatever its value, and a new value of a 0.3 key (phase resync, each
//     new reason) as form. The channel lists 0.2, 0.3 and 0.4.
//   - The checkpoints: CheckpointIdentifier is otsec.netcheckpoint/0.5,
//     which this code always writes and which holds C13 0.4 records and
//     adds no field. The decoders read 0.4 (G4's, holding C13 0.3
//     records), 0.3, 0.2 and 0.1 strictly (CheckpointIdentifier04 to
//     CheckpointIdentifier01).
//
// # C13 0.5
//
// otsec.netobs/0.5 (docs/phase4/D4-c13-0.5-proposal.md, approved in
// D4-146 item 2.2; coded under P4-4-C13-05-CODE) adds one key and no key
// or value to any record or alert. No later merge adds a key or a value
// under 0.5; one that does takes 0.6 (§1.2):
//
//   - CH-63: the heartbeat's counters.prp_unchecked, frames with a valid
//     RCT that the PRP discard passed unjudged. A run total, required at
//     0.5 and checked by Follows. It is carried to C4 0.7's
//     sensor.counters as diff.prp_unchecked; the detector reads no rise
//     of it (§2.2).
//   - §1.2: the key is refused as decode below 0.5 by its presence,
//     whatever its value. The channel lists 0.2, 0.3, 0.4 and 0.5.
//   - The checkpoints: CheckpointIdentifier stays otsec.netcheckpoint/0.5,
//     which holds C13 0.4 and 0.5 records, whose forms are equal.
//   - CH-64 to CH-68 change text only, with no value: the overlap join's
//     removal of the oldest at its bound, CH-51 mechanism 3, direction on
//     a resync record, snmp-v3-noauth's discovery exclusion and the later
//     why: budget rule.
//
// # C13 0.6
//
// otsec.netobs/0.6 (docs/phase4/D4-c13-0.6-proposal.md, approved in
// D4-149; coded under P4-4-C13-06-CODE). No later merge adds a key or a
// value under 0.6; one that does takes 0.7 (§1.2):
//
//   - CH-69: the rule dnp3-decode-stopped (RuleDNP3DecodeStopped),
//     baseline-free with no params, refused in an alert below 0.6. Its
//     detector logic is the node-detector brief's.
//   - CH-70: the heartbeat agent's first_sight_evictions, the frame
//     stage's layer-2 first-sight table's evictions, status only, with no
//     degraded value; and an l2.ethertype from 0x0001 to 0x05dc refused as
//     form in a record of 0.6 or later (an IEEE 802.3 length is keyed
//     0x0000). An HSR tag ends the type's read (option (a)).
//   - CH-71: the heartbeat's counters.first_sights_deferred, carried to C4
//     0.8's sensor.counters as diff.first_sights_deferred, and its degraded
//     value first-sights-deferred, refused as form below 0.6. The hold, the
//     own-session check and the learner ignore it (DegradesIP).
//   - §1.2: each new key is refused as decode below 0.6 by its presence,
//     whatever its value. The channel lists 0.2 to 0.6. DetectorWindow.Alert
//     stamps an alert of the rule, or one whose coverage carries the new
//     value, 0.6.
//   - The checkpoints: CheckpointIdentifier is otsec.netcheckpoint/0.6,
//     which this code always writes, holding C13 0.4 to 0.6 records, its
//     windows judged as alerts of 0.6. The decoders read 0.5
//     (CheckpointIdentifier05, holding C13 0.4 and 0.5 records) and the
//     earlier ones strictly.
//
// # C13 0.7
//
// otsec.netobs/0.7 (docs/phase4/D4-c13-0.7-proposal.md, approved in
// D4-150; coded under P4-4-C13-07-CODE, the contract half). No later merge
// adds a key or a value under 0.7; one that does takes 0.8 (§1.2):
//
//   - CH-72: a TCP end that carries to_device_overlap_octets carries
//     to_device_content, to_device_conflicts and stage_entry together,
//     and on the channel to_device_digest exactly beside complete or open;
//     an incomplete end that carries them carries content incomplete, and
//     one that carries none is accepted. Each key is refused as decode
//     below 0.7 by its presence, whatever its value.
//   - CH-75: the stored form never holds to_device_digest, at any minor
//     (form); the node's strip at intake is platform/sensorlink's. A stored
//     tied TCP end with content complete or open may carry node.sent_match,
//     match or mismatch, refused as form anywhere else and below 0.7. The
//     verdict's edit is the node-detector brief's.
//   - CH-76: M7, M7:incomplete and M7:no-profile in own-session-mismatch's
//     head, refused as form in an alert below 0.7. DetectorWindow.Alert
//     stamps an alert whose head lists one 0.7.
//   - CH-77: a coverage interface name of a record or heartbeat stamped
//     0.7 or later is at most MaxInterfaceName (15) octets, refused as
//     range above it.
//   - The checkpoints: CheckpointIdentifier is otsec.netcheckpoint/0.7,
//     which this code always writes, holding C13 0.4 to 0.7 records, its
//     windows judged as alerts of 0.7. The decoders read 0.6
//     (CheckpointIdentifier06) and the earlier ones strictly.
//
// # C13 0.8
//
// otsec.netobs/0.8 (docs/phase4/D4-c13-0.8-proposal.md, approved in
// D4-160 item 2; coded under P4-4-C13-08-CODE, the contract half, in one
// merge with otsec.netbaseline/0.2 and otsec.netcheckpoint/0.8, D4-161
// item 2). No later merge adds a key or a value under 0.8; one that does
// takes 0.9 (§1.2):
//
//   - CH-81: an observation carries exactly one of citation and
//     citation_none (one of CitationNoneCauses) from 0.8, and citation
//     below it; Observation.Citation is a *Citation, read through
//     CitedFrames and CitedCaptureID. A citation may carry continues, true
//     only, beside a list shorter than MaxCitedFrames and a frames_total
//     above it. An alert's flow carries cite.<i> or uncited.<i> (Cite.Uncited);
//     with every flow uncited it has no capture and no frames_missing.
//   - CH-82 to CH-84: a TCP end's reuse_old_space, tunnel_changed,
//     copy_conflicts, copy_content, copy_cause and agent_cause. A 0.8
//     channel TCP end carries the three engine counts, or is incomplete
//     with an agent_cause of counts-missing or engine-factory (Flow.check08).
//   - CH-80, CH-81, CH-84, CH-86: the heartbeat agent's seventeen counters,
//     required at 0.8, and flow_counts, at most MaxFlowCounts entries
//     (FlowCount), one for each connection.
//   - CH-84, CH-85: the degraded value engine-counts, which DegradesIP
//     exempts as it does first-sights-deferred, and the rule
//     tcp-session-conflict (RuleTCPSessionConflict), baseline-free with no
//     params; its head grammar is the node-detector brief's.
//   - CH-85 (5): the node's flow-high table's record type
//     (FlowHighCheckpoint, half flowhigh), with its bounds. The C5 series
//     that stores it is a later minor of C5's; this package writes nothing.
//   - CH-86: VID 4095 in l2.vlan, l2.inner_vlans and coverage.vlans_seen at
//     0.8, in addresses[].vlans of an otsec.netbaseline/0.2 document
//     (BaselineIdentifier), and in the checkpoint's endpoints[].vlans.
//   - §1.2: each new key is refused as decode below 0.8 by its presence,
//     whatever its value, and each new value as form. The channel lists 0.2
//     to 0.8. DetectorWindow.Alert stamps an alert of the rule, with the
//     degraded value, with an uncited flow or with VID 4095 in its
//     coverage's vlans_seen, 0.8.
//   - The checkpoints: CheckpointIdentifier is otsec.netcheckpoint/0.8,
//     which this code always writes, holding C13 0.4 to 0.8 records, its
//     windows judged as alerts of 0.8. The decoders read 0.7
//     (CheckpointIdentifier07) and the earlier ones strictly.
//
// # Bounds
//
// The worst cases are pinned by TestWorstObservationFits (the channel
// record), TestWorstStoredObservationFits (C4's MaxNetobsBytes, and the
// stored C4 event marshaled plus its capture under C5's smallest record
// cap) and TestWorstAlertFits (MaxAlertBytes, and the alert's event plus
// its capture under the same cap).
package netobs
