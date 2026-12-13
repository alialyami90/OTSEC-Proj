// Package adapter is contract C2, otsec.adapter/0.11: how the collector is
// asked to do one approved thing to one device, and how it reports exactly
// what happened.
//
// # What it covers
//
//   - Invocation: asset and endpoint (C1), one register operation ID (C3)
//     with validated parameters, a credential reference (C7), the identity
//     the device must report (C1 declared values), and limits on time, size,
//     retries and rate. Invocations are strict: an unknown field rejects the
//     whole message (contracts/README.md; AP-7, HR-1). The collector builds
//     the invocation itself from an accepted C7 run, the C1 asset (endpoint,
//     binding and its pre_credential attributes) and the profile; it is never
//     received from the main process. A C7 refusal means no invocation
//     exists. A refused.* result means the run was accepted and the collector
//     then declined it. Invocation.ValidateWith checks the operation against
//     the register (RegisterLookup over a verified C3 package), and
//     CheckAgainst checks the invocation against the C1 asset and profile:
//     its endpoint, the binding's declared values as expected identity, a
//     credential only where asset.CredentialAllowed permits one, and limits
//     no looser than the profile's session_limits (D1-18). An address-only
//     binding compares nothing, so no C2 session runs on it.
//   - Result: status and one error code from a closed taxonomy; the whole
//     session transcript as bytes, cut into send and receive segments that
//     cover every byte exactly once, each with its transport phase and time;
//     redaction markers for the password and any echo of it; what the
//     session established (language probe, password prompt, access level,
//     QUI); the identity check; posture warnings; identity observations,
//     parsed records and, from 0.5, the device settings a consumer needs to
//     read them, each pointing at its bytes.
//   - The language-probe reply grammar (probe.go), so the transport and A6's
//     tests use one definition (ADR-0005, A6 F-007).
//   - SEL framing. The SEL-751 sends every message as <STX>, the lines with
//     CRLF, then <ETX> (S22 p. 7.28). The transcript keeps both bytes. Prompt
//     detection and the probe grammar ignore them, as they ignore XON, XOFF
//     and NUL; no span of an observation, warning or record may include
//     them. That the prompt follows ETX is assumed: no capture exists (A6
//     H-13).
//
// # Rules the types enforce
//
// Result.Validate checks these against the transcript bytes, not against the
// session facts, which must agree with the bytes (dialogue.go; A3 and A6 C2
// reviews). Result.CheckLines checks every sent line against the register
// package and the invocation, and is the oracle for "no unauthorized write".
//
//   - A refusal before connecting has an empty transcript: nothing was sent.
//     From 0.5 that includes refused.endpoint_path, for an endpoint whose C1
//     path is not direct (D2-16, H-13).
//   - Every line follows a prompt, and a prompt counts only at the start of a
//     line: first in the received bytes, or after CR, LF, STX or ETX. Probe
//     lines and ACC follow "=", operate lines "=>", and the close-phase QUI
//     any level prompt. The Phase 2 transport acts on a prompt only after a
//     short quiet interval with no byte received.
//   - One exception: after failed.timeout or failed.response_too_large, QUI
//     may be sent with no prompt before it, because a session at Level 1
//     must end with QUI (D18, V-S13) and the step ended without one. It
//     needs Level 1 confirmed by a prompt first, so it is never the first
//     send after the password and never follows an unanswered ACC.
//   - If the device prints nothing on connect, one bare line end may wake
//     it: first, once, and only into silence. A session that ended without
//     QUI can leave the relay elevated or inside "Password: ?" until TIDLE
//     expires (S22 p. 7.16, p. 7.33), so the wake is allowed only after the
//     failed-auth floor (C7). A first prompt of "=>" or "=>>" ends the
//     session with nothing more sent (refused.session_elevated), and a first
//     "Password: ?" with nothing sent at all (refused.session_pending_password).
//   - The auth phase is ACC once, after "=", after an accepted language probe
//     and after a matching identity item read in the probe phase (AP-27).
//   - A probe reply that ends in a prompt is accepted or rejected by the
//     grammar, and a rejected one is refused.language_probe_rejected, which
//     suspends the asset. From 0.4, a probe with no prompt after it, because
//     the step timed out or the connection closed, is unanswered: the code
//     is failed.timeout or failed.transport_closed, which suspend nothing,
//     and the QUI probe is still the last line sent (D16; A6, V-S12). Up to
//     0.3 a timeout could only be reported as a rejected probe (A6 C2
//     review note).
//   - An ID reply that cannot be read (no frame, no FID line or an empty
//     FID) compares nothing: failed.identity_unreadable, from 0.3, with
//     identity not-checked and ID the last line sent. It suspends nothing.
//     refused.identity_mismatch is kept for a FID that was read and differs
//     (A6 on #118).
//   - The credential slot: the password prompt received after ACC, then one
//     segment that is exactly the redaction marker and one line end
//     (HR-3, C-17). password_prompt says whether the prompt was received.
//   - Nothing is sent after the password until a level prompt confirms it:
//     "=>", or "=>>" for failed.unexpected_access_level. A rejected password
//     is answered by a second "Password: ?" (S22 p. 7.33), and after it, or
//     after no answer, nothing more is sent, not even QUI, which would be the
//     second attempt (C-19, D1-20).
//   - The password is in the transcript only as the redaction marker. An
//     echo of it is redacted wherever it is received after the password,
//     and an echo scan is recorded whenever one was sent (C-A2-3; mandatory
//     until a capture shows the SEL-751 does not echo).
//   - access_level is the highest level the received prompts showed.
//   - The credential is suspended (C7) only for codes where the password was
//     sent: Result.SuspendsCredential, which is Code.SuspendsCredential on a
//     line session and nothing on an SNMP one (0.7). The asset is suspended
//     (C1) by Code.Suspends.
//   - A session that reached Level 1 ends with QUI in the close phase (V-S13,
//     D18), and the close phase sends nothing else. The exceptions are a
//     closed connection, a level that already dropped, a port that is not
//     English (D16), a session found elevated, and, from 0.2 (D2-14), a
//     rejected probe whose reply showed a level prompt (D16) and a
//     "Password: ?" at Level 1 (failed.unexpected_password_prompt), where
//     QUI would be a password attempt (C-19).
//   - A session-control or unknown operation can never be invoked (C-A2-1),
//     and a level 0 operation never carries a credential (C7-A2-5).
//   - Records, observations and settings point into received bytes only,
//     never into a redaction. A setting's span selects exactly its value,
//     which is printable ASCII with no space at either end, and a setting
//     is reported at most once. CheckLines also checks where a setting came
//     from: a context read for the operation names it, and its span lies in
//     the reply to that read's line (A4 on #164).
//   - error.detail is the collector's own words: at most 256 bytes of
//     printable ASCII, never device text.
//   - An unknown error code reads as failed.unknown, a failure. A code
//     carries the minor that added it (Code.Since), and a result of an
//     earlier minor cannot carry it.
//
// # Versions
//
//   - 0.1 (#51): the first contract.
//   - 0.2 (D2-14): failed.unexpected_password_prompt, and the QUI exemption
//     for refused.language_probe_rejected. Results of 0.1 read unchanged.
//   - 0.3 (A6 on #118): failed.identity_unreadable. Results of 0.1 and 0.2
//     read unchanged; a 0.2 adapter reports an unreadable ID reply as
//     refused.identity_mismatch.
//   - 0.4 (A6, V-S12): the unanswered language probe. Earlier results read
//     unchanged; a 0.3 adapter reports an unanswered probe as
//     refused.language_probe_rejected.
//   - 0.5 (P3-A2): refused.endpoint_path, and Result.settings. Earlier
//     results read unchanged; they carry no settings, so a consumer reads
//     every setting as unknown (for DATE_F, the normalizer keeps its MDY
//     assumption and its flag).
//   - 0.6 (P4-A2, D4-13): the configuration read. A register run (C3 0.3)
//     is invocable under its own ID, with no parameters, and the result's
//     records are one sel.config.section or sel.config.absent per step, in
//     the run's order (RecordConfigSection, RecordConfigAbsent). The run is
//     one session with one ACC: it fails as a whole on the first step that
//     fails, the adapter sends QUI (unless the level dropped) and keeps the
//     bytes, and a failed run reports no record. A run's result has exactly
//     two shapes (CheckLines): ok, with every step sent once and in order and
//     one parsed record per step in step order; or not ok, with a prefix of
//     the steps and no record. So partial is not a run outcome, and a record
//     that did not parse is not a valid configuration record. Limits.ForRun
//     gives an invocation the run's limits; each step is also held to its own
//     register limits. A reply the rule cannot read, or a read too big for a C9
//     snapshot (config.RecordsFit, D4-25), ends the run with the new
//     failed.config_unparsable (QUI, bytes kept, no record, no snapshot); SER
//     keeps partial.parse_errors. Earlier results read unchanged.
//   - 0.7 (D4-53; docs/phase4/C2-c1-0.3-c3-0.4.md §2.4 and
//     docs/phase4/C2-adapter-0.7-snmp-results.md, approved by C1 on #445):
//     the SNMPv3 session (snmp.go). session.snmp {engine_id, authenticated}
//     marks one, and its rules replace the SEL ones: the SEL facts are
//     fixed, there is no dialogue, QUI, close phase or STX and ETX rule, and
//     each segment is one SNMPv3 message in its stored form, with the digest
//     zeroed in place under the new usm-digest redaction (24 or 48 octets
//     when sent). Every authenticated message sent carries exactly one,
//     discovery none, and authenticated needs an answer that carried one.
//     Every value but the discovery engine ID is read from a received
//     operate message that carried one (C3 and C6 on #445). Nine SNMP codes, none of which suspends anything (D4-53),
//     and the codes that need a prompt or a SEL line are refused on an SNMP
//     result, and the SNMP codes on a line result. The identity starts with
//     snmp_engine_id, read at discovery, and an auth or operate message is
//     sent only after it matched (AP-27 for SNMP); the FID is compared after
//     authentication, and failed.identity_mismatch then suspends the asset
//     but not the credential (C1 on #445). Every observation of a 0.7 result
//     carries read {operation, oid|header}, which modules/asset copies into
//     C1 0.3's Source.read: CheckLines finds a line read in the reply to its
//     operation's line, and CheckSNMP, which takes CheckLines' place for an
//     SNMP result, finds an SNMP read in an operation the invocation ran and
//     its OID in that operation's oids or subtree. Earlier results read
//     unchanged.
//   - 0.8 (D4-54, C1 on the GT-MIB case table): two more SNMP codes, both
//     SNMP-only, suspending nothing, with the bytes kept.
//     failed.snmp_unexpected_report ends a session on a Report out of the
//     expected order, at any stage after connecting.
//     failed.snmp_scoped_pdu_unreadable ends one on an authenticated,
//     decrypted message whose ScopedPDU does not decode. Earlier results
//     read unchanged.
//   - 0.9 (D4-68, docs/phase4/D2-c2-0.9.md, approved by D1): the session's
//     connection, so the node can tie a flow the sensor sees to the session
//     (AP-35). session.local_addr is the collector's end of the one
//     connection, an IP address and port in canonical form, unmapped and
//     without a zone (LocalAddrOf, ValidLocalAddr); session.connected_at is
//     when it was made, no earlier than started_at and no later than the
//     first segment or ended_at, and for SNMPv3 the at of the first datagram
//     sent. Both are present exactly when connected is, and a 0.8 result
//     carries neither. failed.snmp_varbinds_mismatch (D4-60): an
//     authenticated noError Response to a Get or GetNext whose binding count
//     differs from the request's, checked before any of its bindings is
//     kept. From 0.9 every result's times, of any minor, have at most nine
//     fractional digits (D4-61). Earlier results read unchanged otherwise.
//   - 0.10 (D4-102, docs/phase4/D2-c2-0.10-proposal.md, approved by D1):
//     session.telnet (TelnetFacts), a connected Telnet session's counts for
//     HR-24's own-session profile. refusals, command_octets_received and
//     read_to_eof are required, the counts from 0 to 2^53 - 1, with
//     command_octets_received at least 3 x refusals and read_to_eof true
//     only with quit_sent. Exactly one of rexmit_octets and rexmit_unknown,
//     a closed token at this minor (RexmitUnknowns) and any token of the
//     same form in a later one, which a reader takes as unknown. A connected
//     session that is not SNMPv3 carries session.telnet in a result of 0.10
//     up to this package's minor; a later minor is not held to that, and an
//     earlier one cannot carry it. Earlier results read unchanged.
//   - 0.11 (D4-150, docs/phase4/D2-c2-0.11-proposal.md, approved by D1
//     on #911): session.telnet.sent_digest, the SHA-256 of the
//     octets the collector's socket accepted toward the device, raw and in
//     the order written, with the credential line (the secret and CR LF)
//     left out, for M7's comparison with the sensor's digest. It is
//     optional, 64 lowercase hexadecimal characters, present only beside
//     rexmit_octets, and an earlier result cannot carry it; a later
//     minor's is held to the form and to rexmit_octets too. The collector
//     dials Telnet with TCP keep-alive off. Earlier results read unchanged.
//
// # For the consumers of a result
//
//   - Records: RecordFields names the fields of each kind. A record was
//     received at Transcript.ReceivedAt(record.Span).
//   - Settings: Result.Setting(name). For sel.ser.read_all the SEL-751
//     adapter reports DATE_F (MDY, YMD or DMY, S22 Table 4.84), the order of
//     the DATE field in every sel.ser.row. A value outside the three is
//     reported as printed, never replaced by a default. A row whose date
//     the adapter cannot read in the reported order is a parse error
//     (parse_ok false, bytes kept), never a skip (D3-2).
//   - Clock: C2 0.1 carries times only. The producer takes C4 received
//     resolution_ns and clock.sync from the node's clock status at ended_at
//     (A4 C2 review change 4).
//   - Audit: the C8 record written at the end of the device session carries
//     transcript_sha256, the transcript's sha256, so a stored transcript can
//     be checked against the audit chain (A3 change 10, D1-25; the field is
//     C8's). The sha256 here detects corruption; the chain detects
//     tampering.
//
// # What it leaves out
//
//   - The Telnet driver, prompt detection, parsers and the egress check
//     (Phase 2). Record types here are envelopes: kind, span and verbatim
//     fields.
//   - Operation and parameter definitions (C3), principals and credential
//     storage (C7), event schema (C4), audit records (C8). C2 uses C3's
//     matcher, C7's principal ID syntax and a copy of its credential
//     reference ID syntax (kept equal by a test).
//   - Session limits per family. They are on the C1 capability profile
//     (session_limits, D1-18); C2 holds only the ceilings they must sit in.
//
// # Serves
//
// R5.1 to R5.7, R4.2, R4.4, R1.8, P1, P2, P5; A3 §8.3, HR-3, AP-23, AP-27;
// A4 EP-1 to EP-4; A6 C-17, C-19, V-S7, V-S8, V-S10, V-S13; C-A2-1, C-A2-3.
package adapter
