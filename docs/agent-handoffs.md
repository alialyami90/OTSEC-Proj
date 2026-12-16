# Task Briefs

Maintained by D1. This file holds the task brief for every bounded piece of work, by phase, with the newest at the end. Where the work stands now is in [CLAUDE.md](../CLAUDE.md), "Current state". Older briefs keep the role names of their time: read A*n*, B*n* and C*n* as the role D*n* holds now.

## Task brief template

D1 issues a brief before assigning significant work.

```
### Task <ID>: <short title>
- Objective and rationale: (the requirement, by its number)
- Owner, and the reviewers (CLAUDE.md §5.6):
- Required inputs and dependencies: (files by section)
- Files or modules each role may modify: (every path the work needs has a named owner)
- Expected interfaces: (the approved contract and version)
- Deliverable: (PRs in order; no intermediate main may weaken a guarantee)
- Acceptance tests: (each with its control; evidence as the self-check list's item 7)
- Owed: (any test this brief cannot run, by name, and the brief that owes it)
- Explicit exclusions:
- Uncertainty or safety risks:
- Scratch files: <role>-<brief>-*
- Waiting (D4-155): no step waits longer than about 4 minutes, and longer runs are checked in steps; after the last push, report the head and end, unless the next step needs a run's result.
```

### Self-check before asking for review (D4-97)

Drawn from the defects D6's reviews found most often. The implementer runs it and says in the PR which items apply. Items 4, 5 and 8 are written for Go code and the sensor's work; elsewhere, their equivalent applies.

1. Every new rule has a test, and a control (a named mutation) shown failing, with its diff, the command, where it ran, its evidence class and its output.
2. **Boundaries:** an off-by-one mutant on every comparison of a count, a sequence number or a time is killed by a test.
3. **Failure paths:** every read, load or open that can fail has a test in which it fails, and no failed read is taken as success.
4. **Locks:** no lock is held across a store call or any call that can block, and a lock that a `recover` can reach is released with `defer`.
5. **Clocks:** code that runs on the test clock is tested on it, and no rule reads the wall clock by mistake.
6. **Alarms and records:** each is raised once per condition, not once per retry, and the last state is always written; no held change is left unwritten.
7. **Evidence:** each new test shows a named pass, not a skip, in the jobs that run it (both `go` jobs for Go), cited by job URL (by the primary reviewer, or for D6's own tests the owner of the code they test, when the runs had not finished at the implementer's last push, D4-155); for a job that prints no names, such as `python`, its pass and count. The `integration-long` legs' result comes after D1 adds `full-ci`, before the merge; a PR that changes the slice, its harness or `sensor_rig` asks D1 for the label early (CLAUDE.md, "Testing and merging").
8. **Gates:** owed tests are listed by name, F-027's merge-check greps are shown, and no approved bound changes.
9. **Claims:** every rate, bound and "never" in the PR body or a note is what the code does, and is tested.
10. **Encoding (D4-119):** the diff has no unintended non-ASCII change; files are read and written as UTF-8.
11. **Contract minors (D4-119):** a PR that changes a contract's minor, or merges a `main` that does, greps the tree for every literal of the old and next minor and lists each hit with why it is or isn't affected.

The review pairs are in CLAUDE.md section 5.6.

## Phase 0 task briefs (issued 2026-10-23)

Issued by A1 on 2026-10-23 for Phase 0. Common rules for every Phase 0 brief:

- **No contact with operational equipment.** No scanning, no connections to any real IED, network, or credential. Research uses public OEM documentation, standards, open-source code, and local experiments in the container only. Anything that would touch equipment, networks, credentials, or security policy needs the owner's explicit authorization through A1.
- **No fabricated evidence.** A sample output copied from an OEM manual is a `documented-untested` example, not a device capture. Never write a fixture by hand and present it as device output. Every fixture needs a `SOURCE.md` (see `tests/fixtures/README.md`).
- **Write only to owned paths.** Each agent may additionally create one findings file, `docs/phase0/<agent>-<topic>.md`, which it owns. `docs/architecture.md`, `docs/requirements.md`, `docs/agent-handoffs.md`, `docs/decisions/`, and `contracts/` are edited by A1 only. Proposals for those go in your findings file and A1 transfers them.
- **No contracts in Phase 0.** Schema and interface proposals are drafts in findings files. They become contracts in Phase 1 after review by affected owners.
- **No toolchain choice by stealth.** Experiments may use any language available in the container, but nothing outside a findings experiment directory commits the project to a language until the toolchain ADR exists.
- **Branch.** Work on your own branch (`agent/<area>-phase0` per CLAUDE.md 5.3, or your session's assigned branch if the environment fixes one) and tell A1 the branch name. Open a PR against `main`; A1 reviews and integrates.
- **Finish with a handoff** to A1 in the template below. Mark every factual claim with its evidence class or source.

### Task P0-A1: Architecture boundary, alternatives, and exit gate
- Objective and rationale: define the system boundary and candidate architectures so Phase 0 findings land in one place, and decide whether the Phase 0 exit gate is met.
- Owner agent: A1.
- Required inputs and dependencies: handoffs P0-A2 to P0-A6.
- Files or modules the agent may modify: `docs/architecture.md`, `docs/requirements.md`, `docs/agent-handoffs.md`, `docs/decisions/`, `contracts/README.md`, `README.md`.
- Expected interfaces: list of contracts required for the first slice, with owners and reviewers.
- Deliverable: system boundary, architecture alternatives with a provisional choice, critical dependency map, five architecture-critical risks, selected slice scenario, required contract list, list of unsupported assumptions, exit gate decision.
- Acceptance tests: every exit gate item in `docs/architecture.md` is either checked with a pointer to evidence or explicitly left open with a reason.
- Explicit exclusions: no implementation code; no contract text beyond scope and ownership.
- Uncertainty or safety risks: no lab hardware is known to exist, so every device claim in Phase 0 is at best `documented-untested`.

### Task P0-A2: Device feasibility for the first slice
- Objective and rationale: pick the IED family the first slice targets and establish, from primary documentation, how to identify it and retrieve SER read-only. Answers Q2 and Q5.
- Owner agent: A2.
- Required inputs and dependencies: public OEM manuals and protocol documentation. Owner confirmation of any lab hardware (A1 is asking).
- Files or modules the agent may modify: `docs/device-capabilities.md`, `docs/phase0/A2-*.md`, `tests/fixtures/ied/` (only with provenance).
- Expected interfaces: a draft of what an adapter needs to receive (target, credential reference, command id, parameters, limits) and return (raw transcript, parsed records, errors). Draft only.
- Deliverable: (1) two or three candidate IED families ranked against the selection criteria in `docs/device-capabilities.md`, one recommended primary and one contrasting second family to keep the adapter model honest; (2) a capability matrix for the primary family with every row classified; (3) a draft approved command register for identification and SER retrieval, each command classified read-only or state-changing with the documentary evidence, the access level it needs, and its pagination and prompt behavior; (4) whether SSH is actually a native transport for the primary family or whether Telnet, serial, or a gateway is the realistic path (the brief's SSH example is an assumption to test); (5) device-specific OT safety risks of the collection method (session limits, CPU impact, access-level escalation, lockout); (6) the native SER record format with timestamp precision and time-quality fields.
- Acceptance tests: each capability row cites a document and section or is marked `unknown`; each command in the register has a classification source; no hand-written fixture is presented as device output.
- Explicit exclusions: no connection to any device; no state-changing commands in the register except to document that they exist and must be blocked; no adapter code beyond a parsing experiment against documented examples.
- Uncertainty or safety risks: documented examples may differ from real firmware output. Access-level commands on some relays can elevate to settings-change levels; flag any such path.

### Task P0-A3: Threat model v0 and engineering access feasibility
- Objective and rationale: establish trust boundaries and minimum safe behavior before any collection path exists. Answers Q1 and Q7.
- Owner agent: A3.
- Required inputs and dependencies: P0-A2 transports and access levels (to judge insecure downstream links); P0-A5 runtime shape (to place boundaries).
- Files or modules the agent may modify: `docs/threat-model.md`, `docs/phase0/A3-*.md`.
- Expected interfaces: draft authorization boundary for collection (who may invoke which adapter operation class), draft credential reference model (how an adapter obtains a device credential without it being visible to monitoring users or logs), draft audit event minimum fields.
- Deliverable: (1) threat model v0 with trust boundaries for single-server and central-plus-collector deployments, actors, and the Q7 attack-path table with a proposed mitigation and a test idea for each; (2) Q1 comparison of protocol-level proxying vs controlled remote engineering workstations vs per-application gateways, with what evidence would settle it; (3) minimum safe behavior for the first slice (credentials, read-only enforcement point, audit, handling of insecure downstream transports such as Telnet or serial); (4) the standards anchors (IEC 62443-3-3 SRs, IEC 62351 parts, NIST SP 800-82r3, ATT&CK for ICS technique IDs) that each control aligns to, labeled alignment not certification.
- Acceptance tests: every Q7 attack path has a mitigation and a falsifiable test; every control states where it is enforced.
- Explicit exclusions: no implementation of authentication; no choice of identity provider.
- Uncertainty or safety risks: read-only enforcement that lives only in the adapter is one bug away from a write. Say where defense in depth is needed.

### Task P0-A4: Telemetry feasibility and draft event schema
- Objective and rationale: decide what the event schema must carry so normalization loses nothing, and evaluate detection engines before any detection work. Answers Q3 and Q4.
- Owner agent: A4.
- Required inputs and dependencies: P0-A2 native SER formats (A4 should also survey at least two vendors' SER and Syslog formats independently from documentation).
- Files or modules the agent may modify: `docs/phase0/A4-*.md`, `tests/fixtures/network/` (only with provenance), throwaway experiments under `modules/telemetry/experiments/`.
- Expected interfaces: draft event schema; draft Syslog forwarding profile.
- Deliverable: (1) draft event schema that keeps the native record byte-exact beside normalized fields, and models device timestamp, its precision, time source and quality, time zone or offset (including "unknown"), and collector receive time separately; (2) a duplicate-detection key proposal and how it behaves when a device re-sends SER history; (3) Syslog forwarding profile: RFC 5424 over TLS (RFC 5425) vs alternatives, framing, structured data, size limits, what happens to records larger than the collector accepts; (4) Zeek vs Suricata vs protocol libraries for OT protocol coverage relevant to substations (DNP3, Modbus, IEC 61850 MMS and GOOSE, IEC 60870-5-104, vendor engineering protocols), with sources; (5) Q4 visibility limits (PRP duplicates, encryption, SPAN vs TAP, process bus).
- Acceptance tests: the schema draft can represent every field of the A2 SER example without loss (show the mapping); every engine claim cites a source.
- Explicit exclusions: no IDS implementation; no ML; no Syslog code beyond a throwaway experiment.
- Uncertainty or safety risks: normalization that rounds timestamps or drops vendor fields violates R4.4.

### Task P0-A5: Runtime shape, toolchain, and persistence
- Objective and rationale: propose the minimal deployable runtime that serves single-server and central-plus-collector deployments from one codebase. Answers Q6.
- Owner agent: A5.
- Required inputs and dependencies: none blocking. Coordinate with A3 on node trust and with A4 on event buffering.
- Files or modules the agent may modify: `docs/phase0/A5-*.md`, throwaway experiments under `platform/experiments/`.
- Expected interfaces: draft local store and forward (outbox) semantics: at-least-once delivery, ordering, idempotency key, behavior when storage is full.
- Deliverable: (1) comparison of modular monolith plus edge collector vs service-per-module vs hybrid against R7 and R8, with a recommendation; (2) toolchain recommendation (language, build, test runner, lint) with reasons tied to requirements: deployability on site hardware, SSH and Telnet client libraries, parser testability, memory safety, supportability; also the UI stack decision deferred to you in `PRODUCT.md`; (3) persistence and buffering recommendation with crash-recovery semantics, backed by one small experiment (for example kill -9 during writes to the candidate store, then check for loss or duplication); (4) site-to-central transport and enrollment outline (mTLS, who initiates, what the central side can and cannot instruct a site node to do).
- Acceptance tests: the recommendation states which R7/R8 rows it satisfies and which it defers; the experiment is reproducible from committed scripts with recorded output.
- Explicit exclusions: no production runtime code; no UI; no orchestration platform unless justified against P8.
- Uncertainty or safety risks: a central server able to instruct site nodes is a Q7 attack path; coordinate the command surface with A3.

### Task P0-A6: Verification matrix and assumption challenge
- Objective and rationale: make acceptance objective before implementation and attack the plan's weakest assumptions.
- Owner agent: A6.
- Required inputs and dependencies: requirements; drafts from A2 to A5 as they appear.
- Files or modules the agent may modify: `docs/verification.md`, `docs/phase0/A6-*.md`, `tests/integration/`, `tests/security/`, `tests/safety/`.
- Expected interfaces: none; A6 consumes contracts and tests them.
- Deliverable: (1) measurable acceptance criteria for V-S1 to V-S8, each stating the test, the pass threshold, the ground truth, and whether it needs hardware, simulator, or fixtures; (2) the R-level verification matrix filled for R4, R5, and R8 at minimum; (3) a method to prove "no write operations" independent of the adapter's own claims (for example a recording device simulator that logs every byte received and checks it against the approved register); (4) a challenge list of at least five assumptions in the brief or in other agents' drafts that you think are wrong or unproven, with what would disprove each; (5) safety and security blockers, if any.
- Acceptance tests: every V-S criterion has a numeric or binary pass condition and named ground truth.
- Explicit exclusions: do not review your own work; do not accept implementing agents' claims as evidence.
- Uncertainty or safety risks: with no lab IED, the strongest available evidence is simulator plus documentation; criteria must say what remains unverified.


## Handoffs

### Handoff P0-A6 — A6 — 2026-10-23
Full text: `docs/phase0/A6-handoff.md` on branch `claude/project-thread-u7odvk`. Summary:
**Completed:** V-S1 to V-S15 with binary or numeric pass conditions, named ground truth, and separate simulator-proves and hardware-dependent columns; R1–R8 and P1–P10 verification matrix; recording SSH simulator plus register checker for V-S7; challenges C-01 to C-12; hardware-only tests H-01 to H-10; blockers B-01 to B-06; experiment E-01.
**Evidence:** E-01 (TLS syslog writes succeed while 100 of 150 frames are lost, 5/5 trials) and the recording simulator self-test (8/8), both `simulated`.
**Interfaces:** none; proposes that A2's command register be machine-readable and map onto the checker's register format.
**Limitations:** no implementation to test yet; vendor facts in C-01/C-02 are recalled, pending A2 confirmation.
**Risks:** parser and simulator both derive from OEM documents, so a documentation error passes every simulated test.
**Dependencies:** A2 (C-01, C-02, C-06, C-12, B-02), A3 (B-04, B-05, C-07, C-08), A4 (C-04, C-05, C-08, B-03), A5 (C-04, V-S9, R8.7).
**Reviewer(s) and outcome:** A1 integration review, 2026-10-23: accepted for Phase 0. A1 independently re-ran E-01 (5/5 trials, 100 of 150 frames lost, `ConnectionResetError` on a later write) and the self-test (8/8 pass, asyncssh 2.24.1 in a clean venv); both reproduce. Decisions below.

#### A1 decisions on P0-A6 (2026-10-23)
- **Criteria.** V-S1 to V-S15 and the R/P matrix are the Phase 0 baseline. Thresholds marked *(proposed)* stay proposed until the owning agent confirms or replaces them in Phase 1 (A5 for the 72 h partition and 100-iteration crash loop, A4 and A5 for the 60 s health-event latency, A3 for the 5 s revocation).
- **B-06.** Approved. Verification tooling under `tests/` may use Python 3 with pinned dependencies (currently asyncssh 2.24.1) regardless of the implementation toolchain. Oracle independence comes from the no-import rule, not the language; a different language is welcome where it helps.
- **`documented-example` fixture class.** Approved; `tests/fixtures/README.md` updated by A1. Such fixtures support `simulated` or `documented-untested` claims only.
- **B-03 and B-05** are entry conditions for Phase 1 contract approval: the forwarding contract must define the confirmed position, replay, de-duplication key, and unconfirmed window; the asset identity contract must bind reported attributes to a transport identity and fail closed on change, with no trust-on-first-use.

### Handoff P0-A3 — A3 — 2026-10-23
Full text: section 8 of `docs/phase0/A3-security-feasibility.md` on branch `claude/project-thread-qj1j9d` (PR #1). Summary:
**Completed:** threat model v0 (10 trust boundaries, 11 actors, 20 Q7 attack paths each with mitigation, enforcement point, falsifiable test, and ATT&CK for ICS IDs; 18 controls aligned to IEC 62443-3-3 and IEC 62351; HR-1 to HR-7). Q1 comparison (P-tcp, P-aware, W, G) with settling experiments X1–X4. Drafts: role and operation matrix, `CredentialRef`, read-only layers L1–L7, audit minimum fields, `downstream_security` label, failure behaviour. Experiment E1.
**Evidence:** ABB 1MRS758280 rev C; Siemens SSA-899560; SEL-3620 documentation; ATT&CK for ICS (retrieved 2026-10-23); E1 (`simulated`, 9/9).
**Answers:** Q7 yes, by construction. Q1: transparent proxying of arbitrary tools rejected; hybrid proposed for Phase 4, unsettled until X1–X4.
**Dependencies:** A2 access-level and transport facts (HR-2, L5); A4 forwarding rules (AP-20) and HR-3; A5 site-to-central rules; A6 cross-review.
**Reviewer(s) and outcome:** A1 integration review, 2026-10-23: accepted for Phase 0. A1 re-ran E1 (OpenSSH 9.6p1, loopback): 9 pass, 0 fail, reproducing the recorded result. Review note: T4's refusal comes from the account's `nologin` shell, not from an sshd restriction, so a production gateway must not rely on the shell alone (add `ForceCommand`/`PermitTTY no` or equivalent and test with a real shell). A6 (security) and A2 (IED compatibility) reviews pending.

#### A1 rulings on P0-A3 (2026-10-23)
- **R8.5 (HR-5).** Rotation means platform-owned credentials only; IED credential rotation is a device write outside slice 1. Recorded in `docs/requirements.md`.
- **HR-3 (evidence vs secrecy).** The session transcript keeps every byte *received* from the device, including banners and prompts during login. Bytes the platform *sends* during authentication are replaced by a redaction marker recording position, length, and that a secret was sent. After login, every sent byte is preserved. Evidence hashes (V-S8) cover the redacted transcript as stored, and the redaction rule is part of the evidence format so it is reproducible.
- **Plaintext-only devices and B-05.** Provisional: slice 1 collects only over `encrypted-authenticated` transports with a host key pinned out of band. If A2 shows the primary family cannot be collected that way, A1 will not accept plaintext credentials on the station LAN on the team's authority; it goes to the project owner as a security-policy decision, with A3's per-device acknowledgement model as the proposed control.
- **No human-triggered device I/O in slice 1** (A3 4.1, collector identity only): accepted as a slice constraint.
- **Section 7 proposals** transferred to `docs/architecture.md` (Q1, Q7 status; ADR candidates) at consolidation.

### Handoff P0-A2 — A2 — 2026-10-23
Full text: section 14 of `docs/phase0/A2-device-feasibility.md` on branch `claude/project-thread-8k8qrr` (PR #2), with `docs/phase0/A2-command-register-draft.json` and `docs/device-capabilities.md`. Summary:
**Completed:** candidate ranking (primary: SEL ASCII relays, reference SEL-751; contrast: an IEC 61850 MMS server keeping SOE in a log, SIPROTEC 5 or Relion 615 to be fixed); SEL-751 capability matrix; machine-readable draft command register (4 allowed exact lines `ACC`, `QUI`, `ID`, `SER`; 29 documented deny patterns; deny by default); SSH feasibility; device risks D1–D14; native SER format; Q2; Q5 with a draft adapter envelope; simulator source list for A6.
**Evidence:** sources S1–S15 (OEM documents and open-source code). The SEL-751 manual body is blocked by the egress policy, so most command tables are "section located, content not read". Every row is at best `documented-untested`. No fixtures added (correctly: nothing could be transcribed verbatim).
**Answers:** Q2 no, not all configuration, and not with one mechanism. Q5 plausibly yes, if the common layer is the envelope plus enforcement and session drivers stay per family.
**Key findings:** SSH is not a documented native transport for SEL relays (only on SEL-3620/RTAC gateways); Access Level 1 is not read-only (`TRI`, elevation, possibly clears); three bad passwords pulse the ALARM contact (SEL-300G); SER is a 1,024-entry ring buffer with no sequence counter found; binary Fast Operate messages may share the ASCII port.
**Reviewer(s) and outcome:** A1 integration review, 2026-10-23: accepted for Phase 0. Integration check: A1 loaded A2's register into A6's `check.py` (branch `claude/project-thread-u7odvk`) without changes. Exact `ACC`, `QUI`, `ID`, `SER` classify read-only; `SER C`, `SER 1 10`, `TRI`, `2AC`, `OPE`, and a 0xA5-prefixed line classify state-changing; lower-case, abbreviated, space-padded, and unregistered lines (`ser`, `SE C`, `ACC `, `SHO`) are violations; a NUL is caught as control bytes. The two drafts are compatible. Gap carried to A6: non-ASCII detection currently depends on the register pattern and on latin-1 decoding; the checker should flag any byte outside 0x20–0x7E plus CR/LF itself. A6 (safety, correctness) and A3 (security) reviews pending.

#### A1 decisions on P0-A2 (2026-10-23)
- **Primary family accepted:** SEL ASCII relays, reference SEL-751, `ID` and `SER` at Level 1. SEL-400 series excluded from slice 1 (D6 transparent connections).
- **Contrast family:** kept as a paper exercise for the Q5 envelope test in Phase 1; reference device fixed when its manual is readable. Not in slice 1.
- **Transport:** SEL relays offer no documented SSH, which triggers the ruling recorded under P0-A3. Put to the project owner as a security-policy decision on 2026-10-23; pending.
- **Register file location:** keep the JSON under `docs/phase0/` for Phase 0. In Phase 1 the approved register moves to `contracts/` (A1-owned format, A2-owned content) so the adapter and A6's checker read the same file.
- **Manual access:** reading SEL-751 Tables 7.8, 7.24, 7.39, 7.40, 4.84, 10.1 and Figures 3.5, 10.17 is the single largest evidence gap. Needs the owner to upload the manual or allow `selinc.com`.
- **DNP3 event polling** stays rejected as a collection mechanism until the DNP3 device profile is read (a second master may consume SCADA's events).

### Cross-review P0-A2 and P0-A3 — A6 — 2026-10-23
Full record: `docs/phase0/A6-cross-review.md` on branch `claude/project-thread-u7odvk` (commit 89745c6). Both drafts accepted for Phase 0 by A6. Findings: read-only layers L2–L4 and the checker all derive from the register, L5 fails for SEL Level 1, L6 is the same port, so the only non-derived check is A6's independent deny corpus; kill is not revocation (T9: the same key reconnects); SEL in-band `ACC`/password breaks "inject credentials below the recorder"; TB5 "accept nothing back" conflicts with acknowledged delivery (B-03); AP-17 detection window equals WAN outage; ATT&CK IDs verified. A2's register passes A6's 61-line deny corpus (0 classified read-only) and 4/4 allow corpus. Per-row SER dedup would drop legitimate identical rows (C-13). V-S14 is not applicable to Telnet families. Checker now flags 0x80–0xFF itself; simulator has a Telnet front end; self-test 13/13 over 3 runs. New blocker B-07: SEL manual bodies unreadable (proxy 403 on selinc.com).

#### A1 rulings on the A6 cross-review (2026-10-23)
- **Register independence.** Accepted. A6's deny corpus is an independent gate: no register change merges unless the corpus still classifies 0 deny lines as read-only, and the corpus is owned by A6, not A2. L4 checks the final bytes handed to the socket, after Telnet encoding.
- **Credential injection.** The credential slot opens only when the session driver has matched the documented password prompt, and only once per session. The transcript redaction rule (HR-3 ruling) applies to that slot.
- **Revocation.** Revocation means the credential or key is invalidated, not only the process killed. A6's tightened R2.5 criterion stands; it applies from Phase 4.
- **TB5 vs acknowledged delivery.** Provisional, to be fixed in the Phase 1 forwarding contract with A3, A4, A5: TB5 becomes "accept no instructions or data from upstream; accept only transport acknowledgements in a fixed grammar, parsed by a minimal parser that drops the connection on anything else". Where the upstream collector supports an acknowledging transport, use it; otherwise the contract states the unconfirmed window and the replay rule.
- **AP-17.** Recorded as a known limitation: tampering with a disconnected node's audit chain is detectable only after reconnection.
- **C-13.** Routed to A4: dedup by aligning overlapping SER snapshots, not by per-row keys.
- **V-S14 for Telnet.** Marked not applicable for plaintext families; device identity for them rests on `ID` output plus address, which is spoofable. Recorded as residual risk in the transport decision.
- **B-07.** Folded into the single owner request in the Phase 0 exit report.

### Handoff P0-A5 — A5 — 2026-10-23
Full text: last section of `docs/phase0/A5-platform-feasibility.md` on branch `claude/project-thread-xni3ff` (PR #3); experiments in `platform/experiments/phase0/`. Summary:
**Completed:** runtime shape (modular monolith, one Go binary, roles by configuration; collector and IDS engines out of process); toolchain and UI stack (Go 1.26 pinned, server-rendered HTML); persistence and delivery semantics (SQLite WAL, `(node_id, stream, seq)`, storage-full policy); site-to-central transport and central instruction allowlist (aligned with A3); node runtime, upgrades, observability; experiments E-A5-1 to E-A5-5.
**Answers:** Q6 yes, under four invariants (only sites talk to IEDs; sites are system of record; site-initiated connections; central loss never stops a site).
**Reviewer(s) and outcome:** A1 integration review, 2026-10-23: accepted for Phase 0. A1 rebuilt the experiment binary and re-ran E-A5-1 (25 kills per mode, 4 modes, 0 failures), E-A5-3 (default WAL wedges; bounded WAL with reserve and 50-event pruning recovers: 4,160 pruned, 5,440 more accepted, integrity ok), and E-A5-4 (3 runs per scenario, loss in 3/3; acked transport 0 missing, 1 duplicate). All reproduce the recorded results. Proposals transferred to ADR-0002, ADR-0003, ADR-0004 (status proposed). A6 (reliability) and A3 (trust boundaries) reviews pending.

#### A1 decisions on P0-A5 (2026-10-23)
- **R7.1 deviation accepted** in ADR-0002: modules are released together as one signed artifact; the owner may override.
- **Privilege-separated collector process** adopted in ADR-0002, consistent with A3's credential model.
- **Owner questions** (site hardware/OS, WAN outage durations, central direct IED access) go into the exit report; until answered, the design assumes Linux amd64/arm64, a 72 h outage floor, and never.

### Owner-supplied evidence — 2026-10-23
The project owner supplied six SEL data sheets (SEL-751 date code 20260910, SEL-311L, SEL-400G, SEL-411L, SEL-451, SEL-787-2/-3/-4). Copies, text extractions, and A1's reading notes: `reference/datasheets-SEL/` (`README-A1.md`). Class: OEM document, `documented-untested`. They are data sheets, not instruction manuals, so B-07 (command tables and example outputs) stays open. A2 and A6 read the PDFs themselves rather than relying on A1's notes. Items for A6: SEL-751 SER time-stamp resolution 1 ms, accuracy ±1 ms to the time source (event reports ±5 ms) for V-S3; SEL-311L single Telnet host session for V-S13; possible Spanish-language serial output for V-S2/V-S15.

### Cross-review P0-A5 — A6 — 2026-10-23
Record: section "A5 findings" of `docs/phase0/A6-cross-review.md` (commit 827fffc). Accepted for Phase 0. E-02 (strace): NORMAL left 1,011 of 1,016 acks unsynced, FULL 0 of 680, so E-A5-1 is R8.7 evidence for FULL only; new hardware test H-11 (power cut). E-03: after a crash at full disk, reads and draining work (6/6) but pruning fails (6/6) until space is freed. C-18: "prune only confirmed" plus "RFC 5425 never confirms" stops SER polling permanently. A6 also re-checked A3's follow-up (E1 14/14 over 3 runs, revocation proven; R-A3-1, 2, 3, 5 closed) and A2's follow-up (both corpora pass; snapshot dedup including ambiguous offset).
**A1 rulings:** folded into ADR-0004 (still proposed): required vs best-effort targets with a replay-window retirement rule (C-18); FULL for every cursor- or delivery-advancing stream; reserve release and pruning at startup.

### Handoff P0-A4 — A4 — 2026-10-23
Full text: in a working file that was not kept; findings in `docs/phase0/A4-telemetry-feasibility.md` and `docs/phase0/A4-event-schema-draft.md` on branch `claude/project-thread-ix2tu3` (PR #4). Summary:
**Completed:** telemetry feasibility and engine evaluation; draft event schema `otsec.event/0.1-draft`, snapshot-alignment duplicate handling, forwarding profile `otsec-syslog/0.1` (mode A RELP/TLS, mode B RFC 5425 with replay window), evidence-preservation rules EP-1 to EP-9; experiments E-A4-01 (engine coverage, GOOSE checks), E-A4-02 (syslog framing), E-A4-03 (RELP ack vs storage), schema mapping and alignment tests.
**Answers:** Q3 structurally yes, semantically no without per-device mapping tables. Q4 only per site with stated placement; stock Zeek 8.0.4 and Suricata 7.0.3 decode none of IEC 61850 MMS, GOOSE, or IEC 104.
**Reviewer(s) and outcome:** A1 integration review, 2026-10-23: accepted for Phase 0. A1 re-ran with rsyslog 8.2312.0: E-A4-02 reproduces (naive newline framing forges 1 message in each of the LF and CRLF cases; the profile forges 0 in all 10 cases and recovers device bytes); E-A4-03 reproduces (default queues: 1,476 of 1,500 acknowledged messages not stored; Direct queues: 0); alignment tests 10/10. E-A4-01 not re-run (needs Zeek container and capture downloads). A6 (detection accuracy) and A2 (protocol interpretation) reviews requested.

#### A1 rulings on P0-A4 (2026-10-23)
- **Forwarding mode policy.** Mode A (RELP over TLS, receiver configuration documented and tested, ack-only parser that can only advance the forwarding cursor) is the only mode that may be a `required` target. Mode B (RFC 5425 with replay window W and `event_id` dedup) is allowed only as a `best-effort` target (ADR-0004). A3 and A4 agree.
- **TB5 wording:** as in the A6 cross-review ruling; A4's schema draft §5 wording is accepted.
- **HR-3 amendment (A4 conditions):** the redaction marker carries no derivative of the secret (no hash); if the device echoes password characters, those received bytes are redacted too, with a marker. Every other received byte is preserved.
- **SD-ID:** the slice uses the documentation PEN 32473 (RFC 5612) in structured-data IDs; registering a real IANA PEN is an owner action before any production use.
- **Licences:** recorded in ADR-0003 (libiec61850 and lib60870 not linked without a licence decision).
- **IDS engine:** Zeek as a separate process is the provisional direction for Phase 4; no ADR until R6 work starts.

### Owner scope change — 2026-10-23
The owner widened scope to all OT device classes with SEL as the only vendor for vendor-specific support until the SEL product is complete. Recorded in ADR-0006, `docs/requirements.md` R1.6/R1.7, the scope update section of `CLAUDE.md`, `PRODUCT.md`, and `docs/architecture.md` "Device coverage and vendor strategy". Effects on Phase 1 briefs: A2 organizes candidates and capability matrices by SEL product family and device class and confirms A1's SEL product list; the Q5 contrast exercise uses an SEL RTAC instead of SIPROTEC/Relion; A3 adds network-device and host credentials and any host agent to the threat model; A4 makes the schema accept non-SER native records (switch/gateway Syslog, Windows events, clock status); A6 states support per SEL family and device class. The first slice (ADR-0005) is unchanged.

### Owner-supplied SEL manuals — 2026-10-23
The owner supplied 15 SEL instruction manuals and user's guides (SEL-751 IM date code 20260910, SEL-787-2/-3/-4, SEL-311L/-6, SEL-400G, SEL-411L, SEL-451-5, SEL-2488, SEL-2731, SEL-2741, SEL-3355-2, acSELerator RTAC SEL-5033, SEL-5056, Programming Reference, RSTP User's Guide, SDN User's Guide) and two more data sheets (SEL-2488, SEL-3355-2). PDFs and text extractions: `reference/manuals-SEL/`. Class: OEM document, `documented-untested`. **B-07 is unblocked for SEL-751.**

A1 spot-read of the SEL-751 IM (A2 and A6 must read and cite the source themselves):
- Table 7.43: `ID` is Access Level 0; Figure 7.38 prints an example ID response (candidate `documented-example` fixture).
- Table 7.63: `SER` is Level 1 ("as many as 1024 rows", row 1 most recent); **`SER C` or `SER R` clears the SER records at Level 1**; argument forms `row1`, `row1 row2`, `date1`, `date1 date2` (dates follow `DATE_F`). `SER D` lists automatically removed chattering elements (Table 7.64).
- Table 7.17 and following text: `ACC` (0→1), `2AC` (1→2), `CAL` (2→C); three incorrect passwords pulse `SALARM` for one second; `SALARM` also pulses after successful Level 2 or C access or a denied access. Factory example logic includes `OUT101 := HALARM OR SALARM` and `SER4 := SALARM`, so failed logins can drive the alarm output and appear in the SER.
- Port settings: `ETELNET`, `TPORT`, `TIDLE` (1–30 min, default 15), Telnet `LANG` English or Spanish; factory default Ethernet enables only Telnet, HTTP, and PING. No SSH, Syslog, or TLS in the manual.
- Consequence for risk 1: the collector's own access level can destroy the evidence it collects. The exact-line register and egress check are the only platform-side barriers; this is now `documented-untested`, not inferred.

Missing for the ADR-0006 table: SEL-3620/-3622 gateway, RTAC hardware (SEL-3530/-3555/-3505), SEL-735, SEL-3610, SEL-ICON, SEL-2401/-2407, and the SEL Fast Message protocol documentation (for A2 D5).

### Open owner items — 2026-10-23
**Decision posted to the owner (A3 raised):** whether deployment guidance should recommend, require, or omit `MAXACC := 1` on the SEL-751 port the collector uses (factory default on the Ethernet port is 2; `FASTOP := N` default; FTP has its own `FTPACC`, default 2). **Owner chose "Recommend and check" (2026-10-23), recorded in ADR-0005.** The deployment guide recommends it and the platform reads port settings at Level 1 and warns when the collection port allows Level 2. It does not stop `SER C`/`SER R` (Level 1); the register and egress check remain the platform barrier. A3 also notes the relay's password-bypass jumper as a physical-access risk for the threat model.

**Consolidated document and fact request to the owner (A2, A3, A5):**
1. SEL Fast Message protocol documentation (A2, register and D5).
1a. SEL Compressed ASCII documentation, including the CSE command format (A2, parser design for machine-readable SER).
2. SEL-3620 / SEL-3622 security gateway and SEL-2730M switch manuals (A3, engineering-access path and network-device credentials).
3. RTAC hardware manual: SEL-3530, SEL-3555, or SEL-3505 (A2 Q5 contrast; A5 site computer option).
4. SEL application note on SSD lifetime / write endurance for SEL-3355 class computers (A5, SQLite WAL sizing).
5. SEL-735 meter, SEL-3610 port server, SEL-2401/2407 clocks manuals (A2, device classes in ADR-0006).
6. Facts: site computer model and OS (A5 proposes SEL-3355-2: TPM, mirrored SSD, AMT disabled or kept off the WAN, ~17 s/day drift without a time source); expected WAN outage duration; whether central may reach IEDs directly; the upstream Syslog collector product; the HMI and historian software in use on Windows hosts.

**Integration note (A1):** non-SEL second-family references in A2, A4 and A6 Phase 0 documents (SIPROTEC/Relion contrast, second-vendor fixture requests) are out of scope per ADR-0006; A1 removes or marks them superseded when merging those branches.

#### A1 rulings on A2 manual findings (PR #2 fe0fd7b, 9278a2d) — 2026-10-23
Checked against SEL-751 IM Table 7.67 (SHOW command, all forms Access Level 1) and SEL-400 series IM Table 14.50 (CSE, Levels 1, B, P, A, O, 2).
1. **`SHO G` and `SHO P 1`: approved** for the C3 register as exact lines with no `s` setting-name argument, classified read-only, Level 1. Conditions: (a) A2 cites the table showing Port 1 is the Ethernet port on the SEL-751 (A1 named Table 2.5 in error; the correct source is Table 7.1, verified by A1); (b) the output is stored as configuration evidence and treated as sensitive (it contains addresses and `FTPUSER`), and A2 confirms from the manual that no password value is printed; (c) A6 adds the `s`-argument and other-port variants to the deny corpus. What the collector does when MAXACC on the collection port is above 1 waits for the owner's MAXACC decision; per the owner's decision it records and warns, it does not refuse.
2. **`CSE` (400 series): deferred.** The first slice is SEL-751 only and 400-series register entries belong to that family's Phase 4 expansion. Keep `CSE` as a candidate, `documented-untested`, with D25 (Figure 9.17 checksums) recorded. The Compressed ASCII documentation is on the owner request list.
3. **RTAC as the Q5 contrast: accepted** with A2's corrected reason; ADR-0006 item 6 and `docs/architecture.md` Q5 updated.
4. **D18–D25:** accepted into A2's risk list; A1 will fold the ones that affect the slice into `docs/architecture.md` at integration.

#### A1 rulings on A6 SEL-751 notes (b354d01) and A5 follow-up (9f14154, 5465af5) — 2026-10-23
- **C-19 accepted** into ADR-0005: after a failed password the adapter closes the connection without sending `QUI`; if `ACC` reaches Level 1 with no prompt, the credential is not sent. A2 implements this in the session driver; A6's simulator profile is the test.
- **C-20 accepted:** manual figures are `documented-example`, not byte-level ground truth; parsers must not depend on figure checksums being self-consistent, and each fixture records which checksums verify.
- **`TAR R` (Level 1, p. 7.82)** is state-changing (target reset) and must stay out of the register; A6 confirms it is in the deny corpus.
- **B-03 / C-18 (delivery and retirement):** already ruled in ADR-0004 item 6 (required vs best-effort targets, replay-window retirement, audited admin retirement); A5's per-consumer `required` flag implements it. B-03 closes when C5/C6 contract text carries these semantics in Phase 1.
- **R-A3-4 (ack channel):** already ruled: mode A only for `required` targets, with an ack-only parser that can advance only the forwarding cursor (TB5 wording per A6/A4). Closes with C6 contract text.
- **A5 durability changes:** ADR-0004 item 8 amended with `auto_vacuum=INCREMENTAL` at creation and the startup recovery order; items 6 and 7 already match A5's (1) and (3).
- **A5 §12:** SEL-3355-2 as candidate site node noted (`documented-untested`); AMT isolation and RTC drift recorded; site computer choice is on the owner request list.
- **Support gate** in docs/verification.md (per SEL family and device class) accepted for Phase 1.
- **A3 follow-up (bd29be1, PR #1):** AC-12 physical access and AP-23 password-bypass jumper accepted; ADR-0005 now says an `ACC` that reaches Level 1 without a prompt closes the connection and raises a security alarm (test: bypass-enabled simulator, zero credential bytes). AP-22 (spoofed or relayed UDP Syslog from SEL-2488, RTAC, switches) accepted: the C4 event contract in Phase 1 must carry an `origin_auth` field and separate sender (transport peer) from subject (asset the event is about). Recorded for the A4 Phase 1 brief.
- **A4 follow-up (74ae579, PR #4):** rulings recorded in the schema draft; `kind` is an open set (adds `soe-log`, `device-log`, `host-event`, `device-status`); `source.sender` and `source.origin_auth` added per AP-22. Proposal to split `tls-pinned` into `tls-server-only` and `tls-mutual` (SEL-5056 documents server-side trust only) is accepted as input to the Phase 1 C4/C6 briefs, with A3 as required reviewer. C4–C6 text held until Phase 1 briefs.
- **Decision posted to the owner (A3 raised), 2026-10-23:** how to collect Windows server, historian and HMI events: host push (sites configure forwarding, platform holds no Windows credentials and installs no agent; silent-host alerting), platform pull with a read-only event-reader account, or a platform-installed agent. A1 and A3 recommend host push.
- **PR status:** A3 accepted PR #3; all Phase 0 PRs wait only on the owner's merge approval.
- **A2 follow-up (bb6f850, PR #2):** conditions met. A1 checked IM Table 7.1 (Port 1 is the rear Ethernet port, ordering options 1–4). A2 reports no `:=` setting carries a password (passwords only via `PAS`, Table 7.52) and the manual prints no example `SHO G`/`SHO P` output, so the simulator has no documented example for these lines. `CSE` is a denied deferred candidate; non-SEL contrast references are marked superseded; D26 (password disabled: the secret would be executed as a command) is covered by ADR-0005's no-prompt rule.
- **A6 follow-up (PR #6), 2026-10-23:** TAR R and SER D are in the deny corpus; 27 SHO variants denied, A2 bb6f850 passes, read-only set equals A6's 6-line allow corpus; V-S16 (MAXACC warning) written, simulator serves `SHO P 1`. D25 independently confirmed (7 of 9 checksums fail). Rulings: (1) FTPACC/HTTPACC warning added to ADR-0005; (2) **LANG ≠ ENGLISH refuses collection** (ADR-0005; A1 verified the Spanish column of the Command Summary: `SER D o R` clears SER); (3) R-A5-5 added to ADR-0004 item 8 (prune boundary from persisted consumer cursors). The adapter result needs a `warnings` field and a refusal reason for posture checks: input to the Phase 1 C2 brief.
- **A2 language probe (9bdb98d):** accepted into ADR-0005: `QUI` at Level 0 before `ACC`; rejection closes without elevating. A1 verified the three-letter rule and that no Spanish command starts `QUI` or `SHO` (`QUIT`→`SAL`, `SHO`→`MOS`). A6 to simulate both an English-names-accepted and an English-names-rejected Spanish port.
- **A6 language tests (32322dd, PR #6):** V-S17, H-12, F-007 added; 7/7 pass against A6's reference reading of ADR-0005 (not yet against the adapter). Probe must positively match the Level 0 prompt (ADR-0005 amended). Spanish `D` as a clear argument extends to `HIS D o R` and `HIS HIF DT o RT`; 23 Spanish forms added, deny corpus 135 lines; A2 register 986238b passes. H-12 (real Spanish-mode behaviour) needs hardware.
- **Probe reply grammar (A2, 2026-10-23):** the IM documents no QUIT reply, so "exactly the Level 0 prompt" is replaced by a fixed grammar (optional Table 7.16 header, optional `Level 0` line, `=` prompt, nothing else); defined in the C2 brief; the real reply is a hardware/capture verification item for A6.
- **A6 grammar tests (0d9cd85, PR #6):** V-S17 has 3 accepted forms and 7 near misses (all stop after `QUI`, zero credential bytes). Blank line after the header is A6's assumption from p. 7.32, to be pinned in the C2 brief. H-13 added: real Level 0 QUIT reply under each `DATE_F` value plus a `SHO P 1` capture before any real collection.
- **A6 review of A4 (0a20f69, PR #4):** R-A4-1 accepted for C5: the SER alignment key excludes the row number, because SEL-751 row 1 is always the newest (IM Table 7.63) and every new event renumbers the buffer; with the row number, 3 of 6 cases report false gaps and re-ingest. Snapshot alignment (C-13) still handles identical rows by multiplicity. V-S4 covers it. RELP Direct queues 12/12 no loss (process crash only; power loss is H-11). GOOSE rules fail 8/8 adversarial cases: Phase 4 input, not blocking.
- **A4 follow-up (74a64eb, PR #4):** alignment key now covers row bytes from DATE to end of line, no row number; A6 harness 6/6. R-A4-2 adopted (ambiguous overlap keeps most rows and flags possible duplicates). All Phase 0 agent follow-ups are in; agents hold until Phase 1 briefs.
- **Owner decision 2026-10-23:** Windows host events by host push (no Windows credentials held, no agent; silent-host alert). Recorded in ADR-0006 owner clarifications. Inputs: A3 threat model (receive-only boundary, AP-22 origin authentication applies), A4 C4 (`host-event` kind, sender/subject split), A6 (silent-host alert test).
- **A3 follow-up (127f8bd, PR #1):** TB11 Windows hosts → platform, receive-only; host `origin_auth` is `tls-mutual` only with a pinned host certificate, otherwise `none`; AP-25 closed by design (credential-store audit checks zero Windows credentials); AP-26 (agents) kept as excluded by owner decision.

### Owner answers and second manual set — 2026-10-23 (17:21Z)
**Manuals added** to `reference/manuals-SEL/` (PDF + `text/`, `documented-untested`): SEL-2401, SEL-2404, SEL-2407 clocks; SEL-3350-1 (RTAC, replaces discontinued SEL-3530); SEL-3505, SEL-3530, SEL-3555-2 RTAC hardware; SEL-3610/3620/3622 shared IM; SEL-735; AG95-04 Compressed ASCII Commands (format, checksum rule, configuration message at any level). Not supplied: SEL Fast Message standalone document (the SEL-751 IM covers Fast Message in its own appendix; A2 to check if it suffices), SEL-2730M, SSD-lifetime note (owner: not available).
**A1 grep only (A2 to read and cite):** SEL-3620/3622/3610 IM documents Syslog, SSH, SNMP, HTTPS; SEL-735 has Telnet and SER, no Syslog or SSH; SEL-2401/2404/2407 show no Syslog, SSH, Telnet, SNMP, or NTP; SEL-3555-2 has Syslog, SSH, SNMP, PTP.
**Owner answers:** recorded in `docs/requirements.md` "Owner answers". Consequences: ADR-0007 (proposed) Windows site node on SEL-3355-2; ADR-0002/0003/0004 amended; `docs/architecture.md` device table and assumptions updated.
**Follow-ups:** A5 owns ADR-0007 (Windows durability re-test, SCM supervision, service-account isolation, SSD write estimate); A3 credential-at-rest on Windows/TPM and AMT precondition; A6 Windows runs of E-02/E-03/E-04 and per-transport forwarding interoperability; A2 reads the new manuals and classifies; A4 forwarder transport set (RELP/TLS, 5425, 6587, 5426).
- **A3 follow-up on owner answers (d3d2da3+, PR #1):** (1) SEL-3620 IM §7: its proxy is not a command allowlist (unmatched input passes through, binary mode passes everything, a user who knows the relay password gets through), so it gives authentication, attribution and password secrecy but not per-operation control; HR-4 confirmed (Q1 §3.2). (2) HR-9 Windows node hardening: service-SID firewall rules so only the collector reaches the IED NIC, WDAC or AppLocker, BitLocker with TPM, no domain join, LTSC only. Folded into ADR-0007 as A3's requirements, pending A5 review. Owner asked to confirm no node runs plain Windows 10 Pro. (3) HR-10: plaintext Syslog targets carry a `forwarding_security` label and an admin acknowledgement, never `required`. (4) AS-6: the zenon central HMI reaches relays outside the platform; monitored only as a TB11 host.
- **Firmware allowlist safety ruling (A2 finding, A1 verified), 2026-10-23:** recorded in ADR-0005. Collection only from allowlisted FIDs with all communications-restart fixes; operator-declared FID checked before any connection; `ID` FID must match before `ACC`; otherwise fail closed with an alarm. A2 builds the allowlist per firmware branch from IM Appendix A; A6 checks it independently and adds tests (unlisted FID → zero bytes sent; FID mismatch → close before `ACC`); A3 adds the attack/hazard path (platform traffic restarting a relay) to the threat model. Fast Message doc not needed for the slice.
- **A6 (via coordinator, 17:30Z):** PR #6 verification plan adds Windows LTSC re-runs of the durability tests, a central-never-connects-to-devices test, and the SEL-751 firmware gate test. A6 firmware-gate item considered delivered; A1 still sends the allowlist assignment to A2 and the hazard path to A3.
- **A4 forwarder modes (4b4ccd0, b61c3d0, PR #4), A1 ruling 2026-10-23:** A4's reading is confirmed: modes B (RFC 5425), C (TCP, octet or LF framing) and D (UDP), and the RFC 3164 rendering, are `best-effort`; a `required` target must be mode A **over TLS** (plain RELP acks could be forged on the path and would advance pruning, so plain RELP is best-effort too). Treating a non-RELP collector as `required` would be an owner decision to accept undetectable loss; not raised unless a site needs it. 80/80 hostile sends against stock rsyslog arrived as one message each, none forged.
- **A6 F-008/F-009 (782aa2f, 34262db, PR #6):** accepted. C-21: N-1 redundancy does not remove partition tests. C-22/H-14: Linux storage evidence re-run on Windows LTSC. V-S6/V-S15 per Syslog transport; unacknowledged transports must make loss detectable (sequence numbers in structured data). V-S18 central never connects. C-23/V-S19: the `ID` probe is itself Telnet traffic, so the FID must be known before first connection; unknown-FID first contact needs owner authorization (added to ADR-0005). 7/7 simulator cases pass.
- **A2 D27 (ff8f605, PR #2):** superseded by the stronger ADR-0005 ruling (declared FID checked before connecting, `ID` confirms). CAS (AG95-04) deferred with `CSE`; no Fast Message document needed; SEL-2730M still missing.
- **A3 (ea8f58a, a10550b, PR #1):** AP-27 relay-restart hazard (T0816, T0837): FID allowlist ships in the signed register so central cannot widen it; checked before connect (FID recorded at commissioning by other means) and on `ID` before `ACC`. HR-10 matches the RELP-over-TLS ruling. SEL-3620 audit Syslog is UDP-only (`origin_auth` none). Windows credentials: no machine-scope DPAPI; key scoped to the collector service SID; admin/SYSTEM is a residual. ADR-0007 item 4 corrected to match.
- **A5 review of ADR-0007 (§14 of A5-platform-feasibility.md, PR #3):** items 2, 7, 8 agreed; amendments to 3, 4, 5, 6, 9 folded into ADR-0007 (durable session record and `TIDLE` before reconnect; user-scope DPAPI or TPM CNG key ACL'd to the collector SID; E-A5-6 and W-1..W-4, group commit for SSD wear; time-sync alarm threshold proposal; BitLocker TPM-only with owner-held recovery keys, WDAC signing in the release process, local accounts without a domain). Dedicated host and the Windows test runner are being confirmed with the owner in A5's thread.
- **A2 firmware allowlist (2585fd9, PR #2; `docs/phase0/A2-sel751-firmware-allowlist.json`, findings §15.7), A1 ruling 2026-10-23:** accepted for the simulated slice. Allowed: R501 ≥ V0, R500 ≥ V0 (V1 recommended). Conditional: R402 ≥ V2, R401 ≥ V5, R400 ≥ V7, collection only if `SHO P 1` reads `EHTTP := N` (web-server DoS fix not listed on those branches), otherwise refuse. Denied: R100–R113, R200–R202, R300–R302. Not covered: FIDs after 20260910, SEL-751A, special builds (fail closed). The "a branch first released after a fix contains it" inference is classed `inferred`; it does not block the simulated slice, but **before any collection from a real relay** the owner must either obtain SEL confirmation of fix inheritance or accept the inference in writing. Added to the owner's pre-production list; A6 checks the list independently against Appendix A.
- **A6 independent check of the allowlist (27ed082, PR #6, tests/safety/firmware_review/):** accurate; all 7 restart/lock-up fixes on exactly A2's rows. Every allowed branch relies on inherited fixes for F1 (Ethernet) and F2 (Telnet), and R402/R500/R501 also for F5 (comms access): on documented evidence alone the allowlist is empty. Owner asked to obtain SEL confirmation early (pre-production item).
- **Owner decision 2026-10-23 (18:47Z):** plain Windows 10 Pro allowed on platform nodes as an accepted risk, labelled "OS out of support" (ADR-0007 item 9). Inputs: A3 (residual in threat model), A5 (installer warns, does not refuse), A6 (label test).
- **Owner decision 2026-10-23 (18:47Z):** firmware fix inheritance accepted as an owner risk; allowlist entries classed `inferred (owner-accepted)` (ADR-0005). A2 marks the JSON; A6 checks the class; A3 records the residual under AP-27.
- **A6 (76e5940, PR #6):** check_allowlist.py fails allowed branches relying on unlisted F1/F2/F5 fixes unless classed `inferred (owner-accepted)` (A2 954fd86 currently fails until A2 adds the class). V-S20: OS label derived from each edition's lifecycle end date against the clock, so nodes relabel as dates pass; unknown edition → "OS support unknown". Accepted; A5 must cite Microsoft lifecycle dates before the test data is fixed (A6's dates are from memory).
- **A3 (e3b8e4e, 09783c7, PR #1):** both owner-accepted risks recorded (AP-27 [inferred], HR-9). A3 proposal accepted for the Phase 1 platform brief: an "OS out of support" node raises a standing low-severity condition (not a recurring alert) and records a migration date set by the operator; collection is unaffected.
- **A5 (findings §15, PR #3):** Windows lifecycle dates cited for V-S20 and sent to A6. Edition naming point added to ADR-0007 consequences. Windows test runs blocked: GitHub Actions runner never assigned (3 tries); A5 asked the owner to check Actions billing/settings.
- **Owner decision 2026-10-23 (18:53Z):** dedicated platform machine at each site, not shared with zenon; hardware may be a server other than the SEL-3355-2 (ADR-0007 item 1). A5: per-model commissioning checks; A6: no test assumes co-hosting.

### Phase 0 branches merged — 2026-10-23 (18:5xZ)
With the owner's approval, PRs #1–#6 were merged to `main` (heads: A3 09783c7, A2 85d8091, A5 830a0f4, A4 27a8182, A6 3b666e9, A1 f500e94). Trial merge had no conflicts. On merged `main`: 67 tests pass, 5 skipped; the 5 environment-gated tests pass with the SEL-751 manual text, A2 allowlist and A2 register (5 passed, 141 subtests). Further work goes on branches cut from `main`. SEL-2730M IM (20260408) supplied and added to `manuals-SEL/` (grep: Syslog, SNMP, RADIUS, HTTPS); A2 to classify. The repository default branch is still `claude/project-thread-03n4bh` (same commit as the old `main`); changing it is a repository setting the owner makes.
- **A6 F-010 / C-24 (PR #10):** no A6 test assumes co-hosting or 3355-2-only features. C-24 accepted: H-11 per hardware and drive model; node reports models and labels "storage durability unverified" without an H-11 result (ADR-0007). A3 PR #9: AS-7 and AP-24 widened to any out-of-band controller (ADR-0007 item 8). A2 PR #8: SEL-2730M classified.

## Phase 1 task briefs (issued 2026-10-24)

The owner accepted Phase 0 and authorized Phase 1 on 2026-10-24 at 11:16Z ("Continue phase 1"; see `docs/phase-0-exit.md`, "Owner sign-off"). Phase 1 approves contracts C1 to C8 and nothing else. Phase 2 code waits for the Phase 1 exit gate below.

### Common rules for every Phase 1 brief

- **Still no contact with operational equipment.** The Phase 0 rules on equipment, networks, credentials and fabricated evidence apply unchanged. Hardware checks (H-01 to H-14) are prepared, not run, unless the owner authorizes a lab device or site machine through A1.
- **Write only to owned paths.** Each contract owner writes its own package under `contracts/<pkg>/` (layout and rules in [contracts/README.md](../contracts/README.md)), plus `docs/phase1/<agent>-<topic>.md`. Reviewers write `docs/phase1/reviews/<contract>-<reviewer>.md`. `docs/architecture.md`, `docs/requirements.md`, `docs/agent-handoffs.md`, `docs/decisions/`, `contracts/README.md` and `contracts/version/` stay A1's. Proposals for them go in your findings file.
- **Contracts only.** A contract package holds types, validation, JSON Schemas, golden examples and tests. It does no I/O and has no device, storage or network logic. Standard library only.
- **One definition per concept.** The owning contract defines a concept and the others import it:
  - C1: asset ID and device identity;
  - C3: operation ID;
  - C4: event ID `(node_id, stream, seq)`, node ID and the timestamp model;
  - C7: principal, role and `CredentialRef`.
  Until the owner's package is merged, use the name and shape agreed in its draft PR and leave a `TODO(C<n>)` where you will import it.
- **Merge order** (later PRs rebase onto earlier ones; nobody waits to start): C4, C1, C3, C7, C2, C8, C5, C6.
- **Branch and CI.** Branch from `main` (`agent/<area>-phase1`, or your session's assigned branch). Open a PR against `main`. CI (`.github/workflows/ci.yml`) must be green on Linux and Windows.
- **Finish with a handoff** in the template above, listing every reviewer's outcome.

### Task P1-A1: Contract conventions, C3 format, integration and the Phase 1 gate
- Objective and rationale: give every owner one set of conventions and one tree to build against. Own the C3 format. Integrate contracts in order and decide the Phase 1 exit gate.
- Owner agent: A1.
- Required inputs and dependencies: `docs/phase-0-exit.md` ("Carried into Phase 1"), A2's register JSON, A6's register checker, `A3-review-A2.md`.
- Files or modules the agent may modify: `go.mod`, `contracts/README.md`, `contracts/version/`, `contracts/register/` (format only), `.github/workflows/ci.yml`, `CLAUDE.md` "Repository state", A1-owned docs.
- Expected interfaces: the `otsec.<name>/<major>.<minor>` identifier and compatibility rule (done, `contracts/version`). C3 register format `otsec.register/0.1`. It must cover:
  - exact lines;
  - parameters with validation patterns;
  - access level;
  - classification `read-only`, `state-changing` or `session-control` (C-A2-1: `session-control` entries are never invocable as operations);
  - citation;
  - per-family firmware allowlist inside the same package (C-A2-2);
  - a detached signature envelope with release key ID and anti-rollback floor, whose verification rules A3 defines in C7.
- Deliverable: skeleton, conventions and CI on `main`; C3 format package with schema and tests; integration of each contract PR; Phase 1 exit report in `docs/phase-1-exit.md`.
- Acceptance tests:
  - `go test ./...` is green on Linux and Windows.
  - A2's current register JSON converts to `otsec.register/0.1` with no information lost.
  - A6's deny corpus still passes against it.
  - `ACC` and `QUI` cannot be named as an invocable operation.
- Explicit exclusions: no register content changes (A2), no signing implementation (Phase 2).
- Uncertainty or safety risks: a register format that can express an unrestricted line would defeat risk 1. The schema must make free-form lines unrepresentable.

### Task P1-A2: C1 asset identity and capability profile; C2 adapter envelope; C3 content
- Objective and rationale: fix how a device is identified and how the collector is asked to do one approved thing and reports what happened. Closes B-02 and B-05 and tests Q5.
- Owner agent: A2.
- Required inputs and dependencies: A2 §9 draft interface, §15 manual results, the firmware allowlist, `A3-review-A2.md` C-A2-1 to C-A2-3, A3 §4.5 and §8.3, A4 EP-1 to EP-9, ADR-0005 rulings, and the C3 format from P1-A1.
- Files or modules the agent may modify: `contracts/asset/`, `contracts/adapter/`, register content (`docs/phase0/A2-command-register-draft.json` moving into the C3 package once the format lands), `docs/device-capabilities.md`, `docs/phase1/A2-*.md`, `tests/fixtures/ied/`.
- Expected interfaces:
  - **C1 `otsec.asset/0.1`:**
    - asset ID, device class and vendor/product family (ADR-0006);
    - each attribute with value, evidence source, evidence class and confidence;
    - `downstream_security` (plaintext labelled insecure);
    - the FID from `ID`, plus the serial number read after authentication, as the identity binding for a transport without cryptographic identity (B-05: state what is and is not proven by it, and what a mismatch does). *Amended 2026-10-24 on A2's finding:* the SEL-751 `ID` response (Figure 7.38) carries no serial number. The serial appears only at Level 1 (SER header, `STA`). Only the FID can be checked before the password is sent; the serial can only detect a substitution after the password has been sent;
    - the site platform node itself as an asset of class "server", carrying A5's posture labels.
  - **C2 `otsec.adapter/0.1`:**
    - **Invocation:** asset ID, operation ID from C3, validated parameters, `CredentialRef` from C7, and limits (timeout, retries, rate).
    - **Result:** the raw transcript as bytes, with byte spans for every send and receive, redaction markers (echo redaction mandatory until a capture shows no echo, C-A2-3), parsed records, and the closed error taxonomy with a failure fallback.
    - **Posture and refusals:** posture warnings and refusal reasons, including the FID gate, `LANG`, MAXACC, FTPACC and HTTPACC warnings, no password prompt (AP-23), and a failed password with no `QUI` (C-19).
    - **Language probe:** the reply grammar for the language probe.
- Deliverable:
  - **Packages:** the two contract packages with schemas, golden examples built from `documented-example` figures, and tests.
  - **Register:** the register, re-expressed in the C3 format with citations read from the manual. Closes B-02.
  - **Q5 test:** a paper exercise in `docs/phase1/A2-q5-rtac.md`, expressing RTAC collection against C1 and C2 and counting every special case the envelope cannot carry.
- Acceptance tests:
  - every C2 error code has a negative example;
  - a result whose transcript spans do not cover the bytes exactly is rejected;
  - an invocation naming a `session-control` or unknown operation is rejected;
  - an asset attribute with no evidence class is rejected;
  - the RTAC exercise needs no change to the envelope's shape, or the changes are listed and reviewed.
- Explicit exclusions: no Telnet driver, no parser implementation beyond the contract's record types, no new device families in the register.
- Uncertainty or safety risks:
  - FID and serial can be spoofed by anything on the station LAN. C1 must say so rather than imply authentication.
  - Manual figures are not byte-level ground truth (C-20).

### Task P1-A3: C7 authorization and credentials; C8 audit; security review of every contract
- Objective and rationale: fix who may ask for what, how device credentials are held on a Windows site node, and what is recorded. Closes B-04 and checks that no contract opens a path into OT (Q7).
- Owner agent: A3.
- Required inputs and dependencies: A3 §4.1, §4.2, §4.4, §4.6, the threat model (TB1 to TB11, AP-1 to AP-27, HR-1 to HR-10), ADR-0007 items 4 and 9, C-A2-2, A4's timestamp model (C4).
- Files or modules the agent may modify: `contracts/authz/`, `contracts/audit/`, `docs/threat-model.md`, `docs/phase1/A3-*.md`.
- Expected interfaces:
  - **C7 `otsec.authz/0.1`:**
    - **Roles and operations:** a role and operation matrix that separates monitoring, engineering, administration and security.
    - **`CredentialRef`:** an opaque handle. The main process never holds a secret.
    - **Collector IPC:** strict and allowlisted. The main process may ask the collector only to run a C3 operation ID against an enrolled asset. It can never send raw lines, change the register or read a secret.
    - **Credential storage on Windows:** a key scoped to the collector's service SID, no machine-scope DPAPI, plus rotation and revocation.
    - **Register package verification:** release key, anti-rollback floor, and failing closed when anything is missing, unsigned or unparseable (C-A2-2).
  - **C8 `otsec.audit/0.1`:**
    - records every collector request, refusal, posture warning, credential use and session;
    - shares the C4 timestamp model;
    - is append-only, with integrity chaining.
- Deliverable:
  - the two packages with schemas and tests;
  - `docs/phase1/A3-credential-design.md`, which closes B-04 after A6's review;
  - a security review record for each of C1, C2, C3, C4, C5 and C6 in `docs/phase1/reviews/`.
- Acceptance tests:
  - an IPC request with an unknown field, a raw command line or a `session-control` operation is rejected;
  - every C2 refusal maps to an audit record;
  - an audit chain with one record removed or altered fails verification;
  - an unsigned or rolled-back register package is rejected.
- Explicit exclusions: no engineering-access contracts (Phase 4), no central enrollment protocol (deferred).
- Uncertainty or safety risks: Telnet credentials cross the station LAN in cleartext (owner-accepted for the simulated slice only). C7 must keep that label visible and must not allow the same credential on a non-slice device.

### Task P1-A4: C4 event and timestamp schema; C6 Syslog forwarding profile
- Objective and rationale: fix the event every module produces and how it leaves the node, preserving native evidence. Closes B-03 together with C5.
- Owner agent: A4.
- Required inputs and dependencies: `A4-event-schema-draft.md` (§2 to §5), EP-1 to EP-9, A2 §7 and §15.4 (SEL-751 SER), ADR-0004 (required vs best-effort), owner answers (any standards-compliant collector; all transports offered).
- Files or modules the agent may modify: `contracts/event/`, `contracts/syslog/`, `docs/phase1/A4-*.md`, `tests/fixtures/network/`.
- Expected interfaces:
  - **C4 `otsec.event/0.1`:**
    - event ID `(node_id, stream, seq)` and node ID format;
    - native bytes verbatim, with native time verbatim;
    - resolution kept separate from accuracy, offset allowed to be "unknown", and time quality scoped;
    - asset reference (C1);
    - snapshot alignment for SEL ring buffers, with gaps reported as health events;
    - platform event types.
  - **C6 `otsec.syslog/0.1`:**
    - message format and size rules;
    - modes A and B;
    - transports: RELP over TLS, which is the only one allowed as `required`; RFC 5425, RFC 6587 TCP, RFC 5426 UDP and plain RELP as `best-effort`; plain TCP and UDP labelled insecure;
    - the TB5 ack-only grammar.
- Deliverable: the two packages with schemas, golden examples (SEL-751 SER rows from `documented-example` figures, mapped field by field) and tests.
- Acceptance tests:
  - every native SER example round-trips to C4 and back to identical native bytes;
  - an event whose rendered time claims more precision than its resolution is rejected;
  - a `required` target with any transport other than RELP over TLS is rejected;
  - a rendered message over the size limit is split or truncated only as the profile says, never silently.
- Explicit exclusions: no forwarder implementation, no IDS event types (Phase 4).
- Uncertainty or safety risks: semantic mapping is per device (Q3). C4 must not imply meaning it cannot carry.

### Task P1-A5: C5 local store, outbox and delivery semantics; node posture labels
- Objective and rationale: fix how events are kept, acknowledged, recovered and pruned on a Windows site node. This is where the Windows evidence (F-012, F-013) lands. Closes B-03 together with C6.
- Owner agent: A5.
- Required inputs and dependencies:
  - A5 §5 and §13;
  - ADR-0004 (item 8 and its F-013 note) and ADR-0007;
  - W-1 results;
  - A6 E-02 to E-04 and F-011 to F-013;
  - R-A5-5;
  - the event ID from C4.
- Files or modules the agent may modify: `contracts/store/`, `docs/phase1/A5-*.md`.
- Expected interfaces: C5 `otsec.store/0.1`, as Go interfaces with documented semantics, covering:
  - **Store shape:** per-module data ownership, with one writer per database.
  - **Commit before acknowledgement:** with **group commit required**. An acknowledgement is released only after its batch's commit returns at `synchronous=FULL` (W-1: 92/s one at a time vs 676/s in batches of 100).
  - **Outbox and cursors:** at-least-once delivery with consumer cursors, and the prune boundary taken from persisted cursors on every run (R-A5-5).
  - **Startup recovery order:**
    - the reserve is released before the store is first opened, and **a failed release is an error that stops startup, not a silent continue**;
    - **no other process opens the store before recovery completes**;
    - **what startup does when there is no reserve to release** (F-013's condition; propose and justify).
  - **Storage-full alarms.**
  - **Node posture labels:** "storage durability unverified" until H-11 passes for that hardware model (C-24), "OS out of support" or "OS support unknown" (V-S20), and the standing condition and migration date for an unsupported OS. Defined in `docs/phase1/A5-node-posture.md` and carried into C1 by A2.
- Deliverable: the package with interface tests against an in-memory fake, and `docs/phase1/A5-store-semantics.md`.
- Acceptance tests:
  - the interface makes it impossible to release an acknowledgement before its commit returns;
  - a prune call cannot take a boundary that is not a persisted cursor;
  - the startup sequence is expressed so that A6 can test each step's failure, including reserve release failing and reserve absent.
- Explicit exclusions: no SQLite implementation (Phase 2); no site-to-central protocol.
- Uncertainty or safety risks: F-013's failure mode is shown only on a Windows Server VM with Python's SQLite. The product driver and LTSC are untested (H-14 rest, A6).

### Task P1-A6: Independent contract tests, the integration chain, H-14 part 2 and hardware procedures
- Objective and rationale: prove the contracts fit together before any implementation exists, and close what can be closed without hardware.
- Owner agent: A6.
- Required inputs and dependencies: every contract PR as it opens, `docs/verification.md`, the recording simulator, A6's own SEL-751 transcription, and the H-14 harness.
- Files or modules the agent may modify: `tests/contract/` (new), `tests/integration/`, `tests/security/`, `tests/safety/`, `docs/verification.md`, `.github/workflows/a6-*.yml`.
- Expected interfaces: none of its own. A6 consumes every contract.
- Deliverable:
  - **Independent contract tests:** under `tests/contract/` for each contract, with positive and negative cases built from A6's own transcription, not the owner's fixtures.
  - **Chain test:** `tests/contract/chain_test.go`, which builds one SEL-751 `ID` plus `SER` collection end to end out of contract types only and checks the whole path with no gaps and nothing lost. The path is: C3 lookup, C7 IPC request, C2 invocation, C2 result with transcript, C1 identity check, C4 events, C5 commit and acknowledgement, C6 rendering, and C8 audit records. Run it on Linux and Windows in CI.
  - **H-14 part 2:** fix the harness setup (WinError 32), then run the reserve-first order, `INCREMENTAL` and R-A5-5 on NTFS as a non-admin account. A1 dispatches it. Record the result as F-014.
  - **Hardware procedures:** step-by-step, read-only procedures with stop conditions for H-01 to H-13 and the hardware half of H-14, ready for when the owner authorizes a lab relay or site machine.
  - **Thresholds:** confirm, or ask the owning agents to confirm, every V-S threshold marked *(proposed)*.
  - **Reviews:** review each contract per the table in `docs/architecture.md`.
- Acceptance tests:
  - the chain test fails if any contract changes a shared concept's shape;
  - each contract has at least one negative test that its owner did not write;
  - the H-14 part 2 report says whether the reserve-first order keeps a full store openable on NTFS.
- Explicit exclusions: no product implementation, no hardware runs without the owner's authorization.
- Uncertainty or safety risks: tests derived from the same manuals as the contracts share their errors (risk 3). Mark which tests have independent ground truth.

### Phase 1 exit gate (A1 decides)

- C1 to C8 merged at 0.x, each with every listed reviewer's record.
- The chain test passes in CI on Linux and Windows.
- B-02, B-03, B-04 and B-05 are closed, or carried with the owner's explicit agreement.
- A3's security review is recorded for every contract, with no open safety or security objection.
- `docs/phase-1-exit.md` gives the integration path for Phase 2: the order of components, who builds which, and the first end-to-end test.

## Phase 1 handoffs (2026-10-24)

Each agent's full handoff is linked below; these entries are the summary A1 accepted. Every item is `desk` or `simulated`; nothing ran against a device.

### Handoff P1-A2 — A2 — 2026-10-24
Full text: `docs/phase1/A2-contracts.md`, `docs/phase1/A2-q5-rtac.md`.
**Completed:** C1 `otsec.asset/0.1` (#32, endpoint `target` #65), C2 `otsec.adapter/0.1` (#51, D1-25 follow-up), C3 SEL-751 register content rev 2 (#32), Q5 RTAC paper exercise (passes, D1-21).
**Reviewers and outcome:** C1 accepted by A3, A4, A6; C2 accepted by A1, A3, A4, A6 after two rounds (dialogue rules checked against the bytes).
**Open:** C3 content change naming `SHO G` as the read for `DATE_F`; capture-dependent assumptions H-12, H-13, H-15.

### Handoff P1-A3 — A3 — 2026-10-24
Full text: `docs/phase1/A3-credential-design.md` and the A3 review records in `docs/phase1/reviews/`.
**Completed:** C7 `otsec.authz/0.1` and C8 `otsec.audit/0.1` (#38; D1-20 amendment wording and `transcript_sha256`, #64); security review of C1 to C6; credential design closing B-04 as a design.
**Reviewers and outcome:** C7 accepted by A2, A5, A6; C8 accepted by A4, A6.
**Open:** Windows credential mechanisms T-1 to T-5 on the site image (H-14); pinned-key enrollment before any SSH family.

### Handoff P1-A4 — A4 — 2026-10-24
Full text: `docs/phase1/A4-handoff-phase1.md`, `docs/phase1/A4-contracts.md`.
**Completed:** C4 `otsec.event/0.1` (#29, #42, `evidence_class` #59, D1-24 amendment rule #63) and C6 `otsec.syslog/0.1` (#42, `evc` #59, `RenderAudit`/`ParseAudit` #63).
**Reviewers and outcome:** C4 accepted by A2, A3, A5, A6; C6 accepted by A1, A2, A3, A5, A6.
**Open:** render `evc` through `Source.Simulated()` (A1 note on #59); PEN 32473 replacement before production.

### Handoff P1-A5 — A5 — 2026-10-24
Full text: `docs/phase1/A5-handoff-phase1.md`, `docs/phase1/A5-store-semantics.md`, `docs/phase1/A5-node-posture.md`.
**Completed:** C5 `otsec.store/0.1` (#33): ownership, group commit, outbox and cursors, audit sealing, startup recovery order, storage-full actions; node posture labels.
**Reviewers and outcome:** accepted by A3, A4, A6.
**Open:** `OpenHeadroomBytes` untested against F-013; listener `target` and the `device-observed` interlock go into the Phase 2 node configuration (D1-24 and its amendment).

### Handoff P1-A6 — A6 — 2026-10-24
Full text: `tests/contract/README.md`, `docs/phase1/A6-chain.md`, and the A6 review records in `docs/phase1/reviews/`.
**Completed:** independent contract tests for C1 to C8; C2 probes as contract tests; the chain test across all nine links on Linux and Windows (run 40115458123; final run in `docs/phase-1-exit.md`); H-14 third run (F-014); hardware procedures prepared, not run.
**Findings that changed contracts:** C2 dialogue rules (round 1), C1 endpoint `target` (D1-24), the floor starting at `ACC` (D1-20 amendment), the C2 faults in D1-25.
**Open:** H-14 remaining cases; every H-item awaits the owner's authorization of a lab device.

## Phase 2 task briefs (issued 2026-10-24)

On 2026-10-24 at 19:15Z the owner accepted the Phase 1 exit and started Phase 2 ("Start Phase 2 now"; see [phase-1-exit.md](phase-1-exit.md)). Phase 2 builds one working slice: **a simulated SEL-751, then the collector, the node store, the forwarder and an upstream Syslog collector, with local asset identification and evidence preservation.** The decisions every brief relies on are D2-1 to D2-7 in [phase2/A1-decisions.md](phase2/A1-decisions.md).

### Common rules for every Phase 2 brief

- **No device.** Every endpoint is `target: simulated`, and the only device is A6's recording simulator. Lab devices, site machines and real credentials all need the owner's authorization through A1 (D1-24, D2-4, D2-5).
- **Write only to owned paths** (D2-1). Contract changes are proposals to the contract's owner and A1. Each change bumps the contract's minor version and has its own PR with its reviewers.
- **Dependencies:** standard library, plus `modernc.org/sqlite` and `golang.org/x/sys`. Anything else needs A1's approval first (D2-2).
- **Tests:** unit tests next to the code, a fuzz target for every parser of device or network input (ADR-0003), and negative and failure tests. They run on the owner's PC first, then on Linux (D1-26, D2-7). Every evidence statement carries its class. Nothing in Phase 2 is `hardware-verified`.
- **Small PRs.** Each PR is one step a reviewer can check. Branch from `main` and use your session's branch. Reviewers follow `CLAUDE.md` §5.6.
- **Finish with a handoff** in the template at the top of this file.

### Task P2-A1: Integration, CI and the Phase 2 gate
- Objective and rationale: keep the slice integrable from the first PR, run the integration job, and decide the gate.
- Owner agent: A1.
- Required inputs and dependencies: D2-1 to D2-7 and `docs/phase-1-exit.md`.
- Files or modules the agent may modify: `go.mod`, `go.sum`, `.github/workflows/ci.yml`, `contracts/README.md`, `contracts/version/`, `CLAUDE.md` "Repository state", and A1-owned docs.
- Expected interfaces: none new. A1 reviews every module's seam with its neighbours.
- Deliverable:
  - the CI `integration` job (D2-3);
  - a review of every PR that adds a dependency or crosses a module seam;
  - the Phase 2 exit report in `docs/phase-2-exit.md`.
- Acceptance tests: the integration job runs A6's end-to-end suite on Linux, against rsyslog with RELP.
- Explicit exclusions: no module implementation.
- Uncertainty or safety risks: A1 must not become the implementer of last resort (`CLAUDE.md` §4).

### Task P2-A2: Telnet transport and the SEL-751 adapter
- Objective and rationale: the first adapter that really talks to a device, implementing C2 exactly as ADR-0005 and D1-20 require.
- Owner agent: A2.
- Required inputs and dependencies: C1, C2 and C3 on `main`; ADR-0005; D1-16, D1-20 and D1-25; A6's recording simulator; the C6-A2 notes (no STX, ETX or CR LF in record bytes, and `DATE_F` from `SHO G`).
- Files or modules the agent may modify: `modules/ied/telnet/`, `modules/ied/sel751/`, `tests/fixtures/ied/`, `docs/device-capabilities.md`, and `docs/phase2/A2-*.md`.
- Expected interfaces:
  - a function from a C2 `Invocation`, a resolved credential handle and a C1 profile to a C2 `Result`, which `Result.Validate` and `CheckAgainst` accept;
  - a hook the collector calls before `ACC` is sent and when `=>` is seen, so A3 can keep the failed-auth floor durable;
  - no other exported surface.
- Deliverable:
  - **Telnet client:** RFC 854 with every option refused (`WONT`/`DONT`), and bounded reads.
  - **Session dialogue:** the D16 wake and language probe, the FID gate before `ACC`, `ACC` with the single-use credential slot and echo redaction, `SHO P 1` for the LANG, MAXACC, FTPACC and HTTPACC warnings, `ID`, `SER`, then `QUI`.
  - **No QUI after a failed password:** close the connection instead (C-19).
  - **No password prompt:** close and raise an alarm (AP-23).
  - **Every line:** the C3 egress check on the final socket bytes.
  - **Framing:** STX/ETX handling.
  - **Parsers:** for `ID`, `SER` and `SHO P 1`, each with golden tests and a fuzz target.
- Acceptance tests:
  - every C2 golden transcript replays to its expected `Result`;
  - against the simulator, A6's tests for the language probe, the FID gate, the session state and the firmware gate pass;
  - fuzzing the parsers for 60 seconds per target finds no panic;
  - no line outside the C3 register can reach the socket, shown by a test that tries.
- Explicit exclusions: no SSH, no serial, no `SER` arguments, no families other than the SEL-751, no credential storage.
- Uncertainty or safety risks:
  - the language probe reply grammar and the pending-password behaviour are unconfirmed on hardware (H-12, H-15);
  - mark them `simulated` wherever they appear.

### Task P2-A3: The collector service and the security boundary
- Objective and rationale: the only process that holds credentials and reaches devices. It must fail closed.
- Owner agent: A3.
- Required inputs and dependencies: C7 and C8; `docs/phase1/A3-credential-design.md` (host rules W-1 to W-4, tests T-1 to T-12); ADR-0007 items 4 and 9; D1-11, D1-20 and D1-24; D2-4 and D2-5.
- Files or modules the agent may modify: `cmd/otsec-collector/`, `modules/security/`, `modules/access/` (unchanged in this phase), and `docs/phase2/A3-*.md`.
- Expected interfaces:
  - **IPC:** C7 over a named pipe on Windows and a Unix socket on Linux. Only the node service's identity may connect.
  - **Client:** `collectorclient` for A5.
  - **Results:** each run returns the C2 `Result` and the collector-reported audit facts.
  - **Audit:** the node writes the audit records (C8, D1-11). The session-close record carries `transcript_sha256`.
- Deliverable:
  - the collector binary and service;
  - the credential store: sealed install with the pinned fingerprint, then revoke and clear;
  - durable collector state, written before `ACC` and cleared only after QUI (cleared on `=>` until D2-20);
  - checks in order before any connection: the role check, the `device-observed` refusal, the register signature, then the floor;
  - one session per device;
  - no `TIDLE` reconnect after an unclean exit (ADR-0007 item 3);
  - the collector excluded from crash dumps (T-5).
- Acceptance tests:
  - T-1 to T-12 from the A3 design pass as automated tests, T-9b included in all three cases;
  - a `monitor` principal cannot cause a run;
  - a request with any field outside C7 is refused before any I/O;
  - no secret is found in any byte the collector writes (T-5).
- Explicit exclusions: no remote engineering access, no SSH proxying, and no central node.
- Uncertainty or safety risks:
  - an administrator or SYSTEM compromise of the node remains a residual risk (ADR-0007 item 4);
  - the service-SID scoping is `[doc]` until it is tested on the owner's PC.

### Task P2-A4: Normalization and the Syslog forwarder
- Objective and rationale: native SER rows become C4 events without losing anything, and leave the node only with confirmation.
- Owner agent: A4.
- Required inputs and dependencies: C4, C5 and C6; D1-12, D1-14, D1-15, D1-21, D1-22 and D1-23; A4's RELP experiment from Phase 0; the A4 note on rendering `evc` through `Source.Simulated()`.
- Files or modules the agent may modify: `modules/telemetry/`, `modules/detection/` (unchanged in this phase), `tests/fixtures/network/`, and `docs/phase2/A4-*.md`.
- Expected interfaces:
  - **Normalizer:** C2 parsed records plus the stored native bytes go to C4 events, with `native.fields` exactly as printed and `device_time` with native precision. Overlapping reads are aligned, so a row that was already seen is never emitted again.
  - **Forwarder:** a C5 outbox consumer that renders C6 and sends over RELP/TLS. It advances its cursor only on a confirmed `durable_ack`.
- Deliverable:
  - both packages;
  - a fuzz target for every parser;
  - the receiving half of a RELP test server in Go for unit tests;
  - `evc` rendered through `Source.Simulated()`.
- Acceptance tests:
  - for every SER golden, the events reconcile 1:1 with the native rows;
  - re-reading with 0, 50 and 100 percent overlap emits no duplicate;
  - the forwarder survives the receiver closing mid-batch, resumes from the cursor, and loses nothing;
  - against rsyslog in the integration job, every event arrives exactly once, counting by `event_id`.
- Explicit exclusions: no Syslog receiver (the `lab-only` UDP listener waits for the owner's plaintext Syslog decision), no IDS, and no Zeek or Suricata.
- Uncertainty or safety risks: `durable_ack` depends on how the collector is configured (V-S6). The integration job's rsyslog configuration is the only evidence for it.

### Task P2-A5: Node runtime, store, configuration and the minimal interface
- Objective and rationale: the node keeps everything durably, recovers on its own and tells the operator what it is doing.
- Owner agent: A5.
- Required inputs and dependencies:
  - C5 and its three lock conditions from A3;
  - the alarm channel outside the store (C5-A3-5);
  - ADR-0004 (item 8 order) and ADR-0007;
  - W-1;
  - D2-1, D2-4 and D2-6;
  - the `Usage` and `CompactStep` conformance notes (V-S9).
- Files or modules the agent may modify: `cmd/otsec/`, `platform/`, `deploy/`, `ui/`, and `docs/phase2/A5-*.md`.
- Expected interfaces:
  - the C5 implementation, which passes the C5 contract tests;
  - the `otsec.nodeconfig/0.1` loader and a test helper (D2-6);
  - the scheduler that sends runs through `collectorclient`, commits through C5 and hands results to A4's normalizer;
  - an alarm sink.
- Deliverable:
  - the SQLite store: group commit, `synchronous=FULL`, `auto_vacuum=INCREMENTAL`, the reserve released before the first open, recovery that resumes, and quotas;
  - the node binary, and both services under the SCM;
  - the configuration with both `target` checks (D2-4);
  - a read-only CLI: `otsec assets`, `otsec events` and `otsec health`.
  - A minimal HTML view follows only after the slice passes end to end. It goes through the impeccable skill's new-work flow, which writes `DESIGN.md`.
- Acceptance tests:
  - the C5 contract tests and A6's D1-11 test pass against the real store;
  - killing the process at every commit point loses no acknowledged event;
  - startup is tested with the reserve present, with no reserve, and with the release failing;
  - a `device-observed` configuration refuses to load.
- Explicit exclusions: no central node, no site-to-central link, no upgrades or rollback, and no UI before the slice passes.
- Uncertainty or safety risks: the four open H-14 cases (no reserve, failed release, Windows 10/11 client edition, the product binary) are what this work must close or carry.

### Task P2-A6: End-to-end verification of the slice
- Objective and rationale: an independent check that the slice does what it claims, and nothing it must not.
- Owner agent: A6.
- Required inputs and dependencies: the recording simulator, the D1-26 setup on the owner's PC, `docs/verification.md`, and every Phase 2 PR as it opens.
- Files or modules the agent may modify: `tests/integration/`, `tests/security/`, `tests/safety/`, `tests/contract/`, `docs/verification.md`, and `.github/workflows/a6-*.yml`.
- Expected interfaces: none. A6 drives the built binaries from outside.
- Deliverable:
  - **The slice suite** (`tests/integration/slice/`):
    - forwarded events reconcile 1:1 with the simulator's native rows (timestamps, order, no duplicates, no loss), with `evc="simulated"` on every event;
    - the stored transcript's SHA-256 equals `transcript_sha256` in the audit chain.
  - **Safety:** the simulator's recording shows only register lines (V-S7). No write command is ever sent.
  - **Security:** negative tests for D2-4, D1-20 and the role checks.
  - **Failure:** interruption and restart, covering the forwarder target down, the node killed, the collector killed between `ACC` and `=>`, and the store at quota (V-S6, V-S9).
  - **Imports:** the D2-1 import-rule test.
- Acceptance tests: each check fails on a deliberately broken build, as a mutation check.
- Explicit exclusions: no hardware runs without the owner's authorization.
- Uncertainty or safety risks: the simulator and the adapter both come from the same manuals, so agreement between them is not hardware evidence (risk 3).

### Order

1. A5's store and node configuration, and A3's collector and IPC, start at once and in parallel. A1 adds the integration job.
2. A2 starts at once on the transport and parsers against replays. The adapter joins A3's collector once the IPC stub exists.
3. A4 starts at once on the normalizer against goldens. The forwarder joins once A5 exposes the outbox.
4. A6 writes the slice suite now against the simulator, and runs it at every integration step.

### Phase 2 exit gate (A1 decides)

- The slice suite passes on the owner's PC (Windows) and on Linux, rsyslog included, from one commit on `main`.
- Every component above is merged, with its reviewers' records.
- No safety or security objection is open.
- The V-S checks in scope pass: V-S6, V-S7 and V-S9.
- `docs/phase-2-exit.md` records what is `simulated`, and what needs a lab relay before it can be called supported.

## Owner clarification and Phase 2 acceptance — 2026-10-26

On 2026-10-26 the owner clarified the monitoring goals and the collection-method order (recorded in [ADR-0008](decisions/ADR-0008-monitoring-goals-and-collection-method-order.md) and `docs/requirements.md` R1.8, R3.6, R3.7, R4.8, R4.9, R6.7 and R9), asked that they be in the Phase 3 and Phase 4 plan, and then said: "After you finish with the update I gave you, start on phase 3." A1 records that as the owner's acceptance of the Phase 2 exit with its conditions ([phase-2-exit.md](phase-2-exit.md)).

## Phase 3 task briefs (issued 2026-10-26)

Phase 3 hardens the slice so that a `device-observed` endpoint can later be allowed, closes the Phase 2 conditions in [phase-2-exit.md](phase-2-exit.md), and starts the owner's monitoring goals at their first rung: received Syslog (R4.1, R4.9) and the capability-matrix record of which rung each SEL family reaches (R3.7, R4.9, R1.8). Nothing in it contacts a device. The decisions every brief relies on are D2-11, D2-12, D2-16, D2-20 and D2-21 in [phase2/A1-decisions.md](phase2/A1-decisions.md) and ADR-0008.

### Common rules for every Phase 3 brief

- The Phase 2 common rules stand: no device, write only to owned paths (D2-1), the dependency list (D2-2), tests with their evidence class, small PRs, a handoff at the end.
- **Testing (D2-13, extended):** GitHub Actions is the main test path. A PR merges when its reviewers accept it and all seven CI jobs are green on its head. The owner's PC is the second Windows run, used only through the owner's own elevated session; nothing is installed there beyond what the owner approved.
- **Contract changes** bump the minor version, carry a reader for the previous version where a stored artefact may still exist, and record the rollback note in the release notes (`level_open`, C2 0.3 and `unanswered`, and now any field below).
- **Evidence class** stays `simulated`. H-01 to H-15 remain prepared only.

### Task P3-A5/A6: The slice against the installed Windows services (gate condition 1)
- Objective and rationale: the end-to-end suite has run on Linux only. The shipped configuration is two Windows services under the SCM with the installer's WER exclusion and the admin folder's SIDs (D2-21). Running the slice against them closes the one gate item carried as a condition.
- Owner agents: A5 (the harness path to installed services) and A6 (the run and its record). A1 coordinates the owner's session.
- Required inputs and dependencies: the installer and `OTSEC_REQUIRE_ELEVATED=1` run at `c486e42`; `tests/integration/slice/`; the owner's PC and the owner's UAC approval for each elevated step.
- Files or modules the agent may modify: A5: `platform/`, `deploy/`, `tests/integration/slice/slicerun.py` and `slicehelper/` only for a Windows service mode; A6: `tests/integration/slice/`, `docs/verification.md`.
- Expected interfaces: a slice mode that drives the installed `otsec-node` and `otsec-collector` services instead of spawning processes: start and stop through the SCM, the collector's named-pipe or socket path as installed, the administrator's file through the installed `config\admin`. The simulator and the RELP receiver stay user processes on 127.0.0.1.
- Deliverable: `test_slice_e2e.py`, `identity` and `failures` passing against the installed services on the owner's PC, with the run's log and commit recorded in `docs/verification.md`; the Windows row of V-S6 and V-S9 stated as run or not run.
- Acceptance tests: every row arrives once (reconcile), the recording check passes, the password is nowhere, and the services are left as the installer left them (the uninstall row still passes).
- Explicit exclusions: no change to the installer's privileges or ACLs to make a test pass; no self-hosted runner on the owner's PC; no run while the owner is away.
- Uncertainty or safety risks: a kill test against installed services needs SCM stop semantics, which differ from SIGKILL; state that difference rather than hiding it.

### Task P3-A3: Admin-signed C7 requests (C7 0.4) and the §9 node key store
- Objective and rationale: D2-11 found that a compromised node can use the install path as an equality oracle for passwords; the interim install budget bounds but does not stop it. Independently authenticated requests remove the oracle. D2-12's file resolver for TLS references is lab-only and must be replaced before any `device-observed` endpoint.
- Owner agent: A3. A5 implements the node side of the key store. A2 reviews for IED compatibility of the request fields.
- Required inputs and dependencies: D2-11's ruling (the signed fields, the fixed domain-separation prefix, the single-use nonce spent durably, the maximum lifetime); `docs/phase1/A3-credential-design.md` §9; C7 0.3 and C8 0.2 on `main`.
- Files or modules the agent may modify: `contracts/authz/` (C7, with A1's approval), `contracts/audit/` only if a new record type is needed, `modules/security/`, `modules/access/`, `docs/phase1/A3-credential-design.md`, `docs/phase3/A3-*.md`.
- Expected interfaces: a signed request envelope for install, revoke and clear-suspension with the fields D2-11 lists; a verifier in the collector that spends the nonce before any decision and refuses an expiry past the maximum; a key register and a non-exportable node key behind the C6 reference resolver, with the file resolver kept only behind an explicit lab flag.
- Deliverable: C7 0.4 with its contract tests; the collector refusing every unsigned or mis-bound request with one refusal code and no equality leak; the install budget retained as defence in depth; the node resolving `trust_anchor_ref` and `client_credential_ref` from the key store on Windows, files only with the lab flag.
- Acceptance tests (A6 independent): a replayed nonce is refused after a restart; a signature for one operation is refused for another; a request bound to another node ID is refused; a swapped sealed secret under a genuine signature is refused; no reply or log differs between a wrong guess and a right one; mutation of the verifier's checks is caught.
- Explicit exclusions: no real administrator key; no vendor-default or real-device password in any fixture (D2-11); no change to the collector's run path.
- Uncertainty or safety risks: the admin key's distribution and rotation are an operational procedure, to be written down and reviewed by A6, not solved in code here.

### Task P3-A2: The C1 endpoint path field, the port-server rule, and `DATE_F` from `SHO G`
- Objective and rationale: D2-16 requires an endpoint to say whether it is a direct Ethernet path or a port server before any `device-observed` endpoint, because only the direct path's `TIDLE` bounds the floor. The SER date order follows `DATE_F`, which the report does not print; the normalizer assumes MDY and flags it, so a DMY relay would misread days of 12 or less.
- Owner agent: A2. A3 reviews the floor rule; A4 reviews the `DATE_F` hand-off into C4.
- Required inputs and dependencies: D2-16 and D2-20; C1 and C3 on `main`; the SEL-751 manual's `SHO G` and `DATE_F` references (Table 4.90, Table 7.67); A6's simulator profile for the `SHO G` reply.
- Files or modules the agent may modify: `contracts/asset/` (C1, with A1's approval), `contracts/register/` content for `SHO G` (C3, signed), `modules/ied/sel751/`, `modules/ied/telnet/`, `tests/fixtures/ied/`, `docs/device-capabilities.md`, `docs/phase3/A2-*.md`.
- Expected interfaces: C1 gains `path` with the values `direct` and `port-server`; an endpoint with no path or an unknown one is refused like a port server; `SHO G` as a Level 1 read-only register entry; `sel751` reports `DATE_F` in the C2 result's device settings so that A4's normalizer takes the order from it rather than assuming MDY, with a parse error (never a skip) for a row that does not fit.
- Deliverable: C1 0.x with a reader for the previous version; the register entry and its deny-corpus check; the parser and its fuzz target; the goldens for MDY, YMD and DMY; the port-server refusal as a C2 refusal code.
- **Second deliverable (ADR-0008): the collection-method rungs in the capability matrix.** For every SEL family in `docs/device-capabilities.md`, three columns with their evidence class and citation: the event rung (received Syslog; file fetch over SFTP, SCP, HTTPS or FTP; command-line SER), the configuration rung (secure file transfer; FTP; command-line `SHO`), and the identity rung (SNMPv3; another read path; passive). For the SEL-751, the FTP assessment ADR-0008 decision 4 asks for: what `FTPACC := 1` permits, whether `/REPORTS` and the settings files are readable at that level, and what the manual says about writes at Level 1, each `documented-untested`. No FTP code in Phase 3.
- Acceptance tests (A6 independent): the three date orders reconcile against the simulator's rows; a DMY profile no longer produces the MDY assumption flag; a `port-server` endpoint gets zero sessions; the reported `TIDLE` shortens a floor only on `direct` and only after an `ok` or `partial` run. The matrix columns carry a citation on every cell (A6 spot-checks ten).
- Explicit exclusions: the port-server floor rule itself stays refused until `T_OUT` evidence exists (H-13); no checksum enforcement (V-S19 (d) stays a recorded gap until H-01 or H-13); no SNMP or FTP adapter yet.
- Uncertainty or safety risks: the `SHO G` layout is documented but untested; mark the parser `documented-untested` and keep every assumption in the goldens. A3's FTP objection (D7, D8) stands until the assessment is read.

### Task P3-A4: Syslog receive (R4.1, the first rung of R4.9)
- Objective and rationale: the owner's first rung for events is device-generated Syslog. SEL switches, the RTAC, the SEL-2488 and the SEL-3620 emit it; the contracts already carry it (C1 listener endpoints, C4 `origin: syslog`, C5 `syslog-stream` and `syslog-datagram` classes) and nothing is built. This is also the vendor-neutral path of ADR-0006.
- Owner agent: A4. A5 wires the listener into the node and the C5 classes; A3 reviews the listener as a new inbound surface; A2 reviews the per-family message layouts.
- Required inputs and dependencies: C1, C4, C5 and C6 on `main`; the documented examples in `tests/fixtures/ied/` (RTAC user logon, SEL-2730M, SEL-2488) and A2's per-family notes; the owner's open decision on plaintext Syslog outside the lab (carried from Phase 1).
- Files or modules the agent may modify: `modules/telemetry/receive/` (new), `modules/telemetry/normalize/` for `origin: syslog`, `tests/fixtures/network/`, `docs/phase3/A4-*.md`; A5: `platform/node/` and `platform/store/` for the listener wiring and the classes.
- Expected interfaces: a listener per C1 listener endpoint for RFC 5425 (TLS, mutual where the sender supports it) and, under the lab-only flag until the owner decides, RFC 6587 TCP and RFC 5426 UDP; parsing of RFC 3164 and RFC 5424 with the raw datagram or frame stored before parsing (R4.4); correlation of the source address to a C1 asset, or a `syslog.unknown-source` record kept and alarmed, never dropped; per-source rate limiting and the C5 quota rules; the existing outbox and forwarder unchanged.
- Deliverable: received Syslog from a sender on 127.0.0.1 stored, normalized, correlated and forwarded end to end on the real binaries; `otsec health` showing each listener and its last message; the per-family parse goldens for the three documented examples.
- Acceptance tests (A6 independent): every received frame's raw bytes are stored and hash-match what the sender sent (V-S8 for this origin); hostile framing (oversized, truncated, non-UTF-8, octet-count lies, nested priority) never crashes or hangs the node and never loses an earlier message; a flood from one source is rate-limited without affecting another source; a TLS sender with the wrong anchor is refused; an unknown source is kept and alarmed; duplicates from a retrying TCP sender are detectable through the raw hash and are never silently dropped.
- Explicit exclusions: no device sends to the platform in Phase 3 (every sender is a test process); no plaintext listener outside the lab flag until the owner decides; no event-behaviour baseline (R4.8) yet.
- Uncertainty or safety risks: a listener is an inbound surface on the site node; A3 reviews its exposure, its parsing under hostile input, and its storage behaviour under flood before the PR merges.

### Task P3-A5: Audited quarantine export, a clear for a halted asset, and the failed-open retry
- Objective and rationale: quarantine streams have no consumer and are never pruned, so a device whose outcomes are quarantined run after run fills adapter-evidence for good and halts with `collection-no-quarantine-room` until an operator acts; today there is nothing an operator can do except reinstall. The failed-open retry is the approved brief in `docs/phase2/A5-p3-failed-open-retry.md`.
- Owner agent: A5. A3 reviews the export's trust boundary and the clear's authorization; A6 writes the contract tests.
- Required inputs and dependencies: C5 0.x and C8 0.2 on `main`; #135's pruning and the quarantine-room alarms; D2-15's administrator file pattern; the approved failed-open brief.
- Files or modules the agent may modify: `contracts/store/` (C5, with A1's approval), `platform/store/`, `platform/node/`, `cmd/otsec/`, `docs/phase3/A5-*.md`.
- Expected interfaces: `otsec quarantine export <asset> <dir>` as a read-only CLI that writes each quarantined outcome with its raw bytes and hash and a manifest, then leaves a hashes-only manifest in `config/admin`, which the node verifies against its own stream and records as `quarantine.exported` (the CLI opens the store read-only and never writes the chain; D3-1); an administrator's `clear-quarantine.json` in `config/admin`, modelled on `clear-suspension.json`, that removes only outcomes named in a completed export and records `quarantine.cleared` with the manifest hash; the `Resume` from `ModeFailed` exactly as the failed-open brief states.
- Deliverable: the export and clear with their audit records; the retry with its typed cause; `otsec health` showing an exported-but-not-cleared quarantine.
- Acceptance tests (A6 independent): nothing is removed without a matching export manifest; a tampered manifest is refused; the export never runs while the node holds the exclusive lock in a way that breaks it (busy_timeout evidence); the failed-open brief's four cases; mutation of the clear's checks is caught.
- Explicit exclusions: no automatic deletion of quarantined evidence; no clear through the node's own IPC; no change to the pruning of confirmed events.
- Uncertainty or safety risks: an operator clearing evidence is a state-changing operation; it must be administrator-authorized the way D2-15's clear is, and A3 must agree before the PR opens.

### Task P3-A6: V-S8 end to end, the Phase 3 contract tests, and the installed-services run
- Objective and rationale: V-S8 (raw evidence preserved) passes in units only; end to end, every stored event's raw hash must equal the bytes the recording shows the simulator sent, including after a forced parser failure. A6 also writes the independent tests for every task above.
- Owner agent: A6.
- Required inputs and dependencies: the recording simulator and its `--profile` switches; `tests/integration/slice/`; the PRs of P3-A2, P3-A3 and P3-A5 as they open.
- Files or modules the agent may modify: `tests/integration/`, `tests/security/`, `tests/safety/`, `tests/contract/`, `docs/verification.md`.
- Deliverable: `test_slice_evidence_e2e.py` (V-S8), the acceptance tests named in each brief above, the Windows record of P3-A5/A6, and the Phase 3 status table.
- **Second deliverable (ADR-0008):** measurable acceptance criteria in `docs/verification.md` for R1.8, R3.6, R3.7, R4.8, R4.9, R6.7 and R9, written before any of them is implemented, each with its ground truth named and what needs hardware marked. The R4.8 criteria must fix the observation-period semantics and the false-positive measure; the R9 criteria must fix what evidence makes a finding `confirmed`.
- Acceptance tests: each check fails on a deliberately broken build (mutation), as in Phase 2.
- Explicit exclusions: no hardware runs without the owner's authorization.
- Uncertainty or safety risks: as in Phase 2, the simulator and the adapter come from the same manuals; agreement between them is not hardware evidence.

### Order

1. P3-A2 (C1 path, `SHO G`, then the matrix rungs), P3-A3 (C7 0.4), P3-A4 (Syslog receive) and P3-A5 (failed-open retry first, then the export) start at once and in parallel; each contract change is its own PR with A1's approval.
2. P3-A6 writes the new acceptance criteria and V-S8 end to end now, and the acceptance tests as each PR opens.
3. P3-A5/A6 on the owner's PC runs when the owner has a session free; it does not block the others.
4. Phase 4 is briefed after the Phase 3 gate, in the order ADR-0008 sets: (1) configuration retrieval, baseline and prior approval (R3, with the SEL-751 rung decided on A2's FTP assessment); (2) the event-behaviour baseline (R4.8); (3) vulnerability applicability (R9) with the asset module's SNMPv3 identity (R1.8); (4) IDS (R6); (5) secure engineering access (R2); (6) the central role (R8). The owner may reorder.

### Phase 3 exit gate (A1 decides)

- The slice passes against the installed Windows services on the owner's PC from one commit on `main`.
- C7 0.4, the C1 path field, the `DATE_F` read and the key store are merged with their reviewers' records, and A6's negative tests for each pass in CI.
- The quarantine export and clear, and the failed-open retry, are merged and tested.
- V-S8 passes end to end, and received Syslog passes A6's tests end to end on the real binaries.
- The capability matrix states the rung each SEL family reaches, with citations, and `docs/verification.md` has criteria for every requirement ADR-0008 added.
- No safety or security objection is open, and `docs/phase-3-exit.md` records what remains `simulated`.

## Phase 4 task briefs (issued 2026-10-27)

Drafted by A1. B1 issued them on 2026-10-27, when the owner accepted the Phase 3 exit (D4-1 in `docs/phase4/B1-decisions.md`). In these briefs, A*n* means the role that B*n* now holds, and new files use the B name (`docs/phase4/B{n}-*.md`). D4-2 to D4-8 refine the briefs below; where they differ, the decision wins.

Phase 4 starts the owner's monitoring goals in ADR-0008's order. Only the first two expansions are briefed in full here, because they share the store and the audit chain and their contracts must be agreed together (CLAUDE.md §5.4). Items 3 to 6 are outlined with their dependencies; each gets a full brief, contracts first, when the one before it passes its gate. The carry-over and hygiene tasks run beside them. Nothing in Phase 4 contacts a device: every endpoint stays on the simulator (D2-4, D2-10), and H-01 to H-15 and Q3 stay prepared only until the owner authorizes a lab relay.

### Common rules for every Phase 4 brief

- The Phase 3 common rules stand: no device, owned paths only, the dependency list, evidence class on every test, small PRs, a handoff at the end.
- **Testing (D2-13):** a PR merges when its reviewers accept it and every CI job is green on its head. When the head's CI predates newer `main`, the Windows leg runs against the merged result before merge (Phase 3 lesson).
- **Toolchain (D3-10):** the latest patch of a supported Go minor; bumps are their own PR, reviewed by A3 and A6, never auto-merged.
- **Contracts:** each change bumps the minor, keeps a reader for the previous version, and has A6's contract tests before merge. A new contract is proposed by its owner and approved by A1 after every consumer reviews it.
- **A6's criteria are fixed first.** V-M1 to V-M8 in `docs/verification.md` are the bar. A brief may not lower a threshold after its test has run.

### Decision for the SEL-751 configuration rung (ADR-0008 decision 4)

Taken here, as ADR-0008 requires, on A2's FTP assessment (#183): **the SEL-751 stays on rung 3, command-line `SHO` over the Telnet path, for configuration as for events.** Rung 2 (FTP) needs hardware test Q3 to show that a Level 1 FTP login cannot write, and A3's D7 and D8 objection stands until then. Q3 needs the owner's authorization and an out-of-service lab relay. If Q3 shows a read-only Level 1 login, a later brief adds the FTP rung for the SEL-751 under V-M3's read-only bound, and the `SHO` path becomes its fallback. A family the matrix marks rung 2 with a documented read-only Level 1 (the SEL-400 series, whose manual states that no settings file writes at Level 1) is not built in Phase 4: it has no simulator profile and no register yet.

### Task P4-A2: Configuration retrieval for the SEL-751 (R3.1, R3.3, R3.5, R3.7)
- Objective and rationale: a configuration baseline needs a complete, repeatable read of the settings an engineer can change, with the native bytes kept, and a difference that ignores what is not a setting.
- Owner agent: A2. A6 reviews device safety and correctness; A3 reviews the register additions; A5 reviews the result's size and storage.
- Required inputs and dependencies: S22 (the `SHO` forms and their access levels, Table 7.67 and the settings tables in Section 4); C2 0.5, C3 0.2 and register revision 4; the `SHO G` and `SHO P 1` parsers; the deny corpus.
- Files or modules the agent may modify: `contracts/adapter/` (C2, with A1's approval), `contracts/register/` content (C3, signed), a new `contracts/config/` (C9, with A1's approval), `modules/ied/sel751/`, `tests/fixtures/ied/`, `docs/device-capabilities.md`, `docs/phase4/A2-*.md`.
- Expected interfaces:
  - **C9 `otsec.config/0.1`** (new, A2 drafts, A1 approves after A5, A3 and A6 review): a configuration snapshot (asset, retrieval time, the session's evidence ID, one section per settings class with its native bytes and SHA-256, and the parsed settings as name and value exactly as printed); a semantic difference between two snapshots (each changed, added or removed setting with both values); and the per-family rule that decides what is not a setting (headers, the relay's date and time, checksums, paging), stated in the contract and tested.
  - **C2 0.6**: a `config.read` operation whose result is a C9 snapshot. It reuses the session rules of `ser.read` (one session, at most one password, Level 1 only, `QUI` last, the failed-auth floor).
  - **Register revision 5**: each `SHO` form needed, at Level 1, each with its timeout and byte cap. No `SET`, `FIL WRITE` or Level 2 entry.
  - From A2's review of S22 (Table 7.67, p. 7.77; the `SHO` example on p. 7.78):
    - the register holds only exact `SHO` forms, with no trailing `s` (setting-name) form and an explicit port where the form takes one;
    - C9 states a continuation-line rule for SELOGIC values that wrap;
    - the parsers follow the documented three-settings-per-line layout;
    - `SHO P 1` is classed sensitive, although no settings class prints a password;
    - configuration and SER reads are scheduled back to back against `TIDLE` and the relay's two-session limit (with P4-A5's quiet interval).
- Deliverable: the operation, the parsers with a fuzz target each, goldens transcribed from the manual's settings figures and tables, and the C9 difference with its non-semantic rules.
- Acceptance tests (A6 independent): every `SHO` line the collector sends is in the register and passes the deny corpus (V-S7); the same configuration read twice, with a different time and any documented non-semantic difference, gives an empty difference (D4-9); each single-setting change A6 injects in the simulator gives a difference naming exactly that setting; a reply that cannot be parsed is kept with its bytes and fails the read (never a partial snapshot presented as complete); mutation of the non-semantic rule is caught.
- Explicit exclusions: no FTP code; no write or restore of settings (brief §1.3); no family other than the SEL-751.
- Uncertainty or safety risks: the `SHO` layouts are `documented-untested`; every assumption stays in the goldens. Each extra `SHO` line adds session time at Level 1, so the read's total time and the poll interval are stated in the register and checked against H-04 when hardware exists.

### Task P4-A3: Change approvals (R3.4, R3.6)
- Objective and rationale: the owner's rule is that a configuration stays unchanged unless a change was approved in advance. "In advance" must be provable from the audit chain, and an approval must come from a person, not from a compromised node.
- Owner agent: A3. A5 implements the node side; A6 writes the tests to V-M2.
- Required inputs and dependencies: C7 0.5's admin-signed node kinds and C8 0.4; D2-11 and D2-15; V-M2.
- Files or modules the agent may modify: `contracts/authz/` (C7), `contracts/audit/` (C8), `modules/security/`, `docs/phase4/A3-*.md`.
- Expected interfaces: **C7 0.6** adds two admin-signed node kinds: `node.change_approval` (asset, the hash of the baseline it approves a change against, window start and end, reason; the nonce, the expiry and the approver come from the C7 0.4 signed envelope, D4-2) and `node.baseline_ack` (asset, baseline kind, configuration or event, and the hash of the baseline acknowledged), so acknowledging a baseline is never an unsigned `admin_dir` file (D2-15's gap; A5, A1 decision); **C8 0.5** adds `config.change_approved`, `config.change_detected` (with the C9 difference's hash and whether an approval matched) and `config.baseline_acknowledged`. Order decides "prior", never a time written in the approval (V-M2): the collector accepts the approval and gives it a `collector_seq`, and a difference counts as approved only if that number is below the number of the `config.read` decision that found it, so a node cannot reorder them (A3). The approval window is capped (A3 proposes 24 hours, with a shorter default).
- Deliverable: the two contract changes with their tests; the verifier rules for an approval (signature, approver role from a per-key allowed-kinds list (D4-2), window not already ended, asset known).
- Acceptance tests (A6 independent): V-M2's seven cases, each binary; a replayed or re-signed approval for another asset is refused; editing or deleting an approval is caught by chain verification.
- Explicit exclusions: no approval through the node's own IPC; no approval entered in a UI; no link to an external ticketing system.
- Uncertainty or safety risks: an approval that is too broad (a long window, every asset) would silence real changes. The verifier caps the window (A3 proposes the cap) and the alarm text shows which approval silenced it.

### Task P4-A5: Configuration baselines in the node (R3.2, R3.4, R3.6)
- Objective and rationale: the node schedules configuration reads, keeps every snapshot, holds one acknowledged baseline per asset, and alarms on an unapproved difference.
- Owner agent: A5. A3 reviews the trust boundary; A6 reviews reliability.
- Required inputs and dependencies: C9 and C2 0.6 (P4-A2), C7 0.6 and C8 0.5 (P4-A3), C5 0.3, and relay PR 2 of #181. Approvals and baseline acknowledgements reach the collector only through the node's relay of signed requests (#189), which today carries credential kinds only; relay PR 2 widens it.
- Files or modules the agent may modify: `contracts/store/` (C5, with A1's approval), `platform/`, `cmd/otsec/`, `docs/phase4/A5-*.md`.
- Expected interfaces: the relay of signed requests (#189, widened by relay PR 2) for `node.change_approval` and `node.baseline_ack`. **C5 0.4**, one minor carrying three changes so two C5 minors are never open at once: a configuration stream class for snapshots with its own quota (never pruned while it holds the baseline or an unacknowledged difference) and a per-record byte cap, with the recovery reserve derived per database from its commit cap (D4-9, D4-13); HR-11's separate class and quota for unknown senders; and the faster unknown count (A5); the schedule (a configuration read at most once per hour per asset by default, never in the same session as a SER read unless the register allows both); the per-asset quiet interval applies across SER and configuration sessions, as a rule, not only as the schedule's effect (A5); the first snapshot becomes the baseline only when an administrator acknowledges it with a signed `node.baseline_ack` (the same rule A1 set for R4.8); `otsec health` and `otsec config <asset>` show the baseline, the last read and any open difference.
- Deliverable: the schedule, the store class, the baseline and approval handling, the alarm, and their tests.
- Acceptance tests (A6 independent): V-M2 end to end on the real binaries with A6's GT-INJ change series; a snapshot is never lost across a SIGKILL at each commit point; the configuration class at quota stops configuration reads with a warning first and never displaces events.
- Explicit exclusions: no restore, no push, no automatic re-baseline.
- Uncertainty or safety risks: a configuration read holds Level 1 longer than a SER read; the failed-auth floor and the one-session rule apply unchanged.

### Task P4-A4: The event-behaviour baseline (R4.8)
- Objective and rationale: the owner's second goal. A per-asset baseline of Syslog and SER events, learnt over an observation period, with explainable alarms on departures.
- Owner agent: A4. A5 stores the baseline; A6 tests to V-M4; A2 reviews the event-type key for SER.
- Required inputs and dependencies: C4 0.2, the received Syslog and SER paths, V-M4 and "R4.8 observation period and measures" in `docs/verification.md`, which fix the event-type key, the clock, the period, the five departure rules and the measures.
- Files or modules the agent may modify: `modules/detection/` (new package for event baselines), a new `contracts/baseline/` (C10, with A1's approval), `tests/fixtures/network/`, `docs/phase4/A4-*.md`.
- Expected interfaces: **C10 `otsec.baseline/0.1`**: the baseline record (asset, period, coverage, each event type with its counts, hours and any period found), and the departure alarm (rule, parameters, baseline value, observation, the IDs of the events that broke it). Deterministic rules only; no machine learning. C10 also states (A4): events flagged `asset-unresolved` belong to no asset's baseline (A6's invariant), and C10 says whether they are ignored or counted in a site-level total only; a repeat (the same `record_sha256` within a window) counts as an occurrence, not a duplicate to drop, because R4.8's repeated-alarm rule needs it; rate and time-of-day rules run on `received.utc`, with device time only as evidence in the alarm, since Syslog device time is often absent or year-assumed and SER time is the relay's own clock. This is within the Clock rule under "R4.8 observation period and measures" in `docs/verification.md`, which allows device time for time-of-day only when the offset is known; the alarm says which clock it used. C10 also says how a `possible-duplicate` event counts toward the repeats rule (A6). D4-4 records the drafting rulings from B4's ack (#229).
- Deliverable: the learner, the five rules, the alarm, and the measures report.
- Acceptance tests (A6 independent): V-M4 in full, on GT-INJ series with a held-out benign series.
- Explicit exclusions: no machine learning; no network baseline (that is IDS, item 4).
- Uncertainty or safety risks: a synthetic false-positive rate says nothing about a real device; the real rate needs site data.
- **Timing.** C10 is drafted beside C9 so the two share their store design; A4's implementation follows P4-A5's C5 0.4.

### Task P4-A6: Verification for items 1 and 2, and the carried checks
- Owner agent: A6.
- Deliverable: the `SHO` forms in the simulator, from the manual and independently of A2, with a change injector; GT-INJ series for configuration changes and event departures, committed before the products' tests first run; the acceptance tests in each brief above; and the carried checks: the DMY and YMD slice reconcile on the real binaries (the adapter-through-normalizer step passes since #211), a Windows end-to-end check of the admin relay and `config\admin`'s ACLs on the hosted runner; the unknown-restart leg on Windows; and a scan of the services' process command lines for the canary password.
- Acceptance tests: each check fails on a deliberately broken build (mutation).
- Explicit exclusions: no hardware without the owner's authorization.

### Carry-over and hygiene (beside items 1 and 2)

- **A5:** #176 (the node reads its TLS keys from the key store; D2-12 closes), #177, #182 (the refused-identity detail and the record-bound comment), and relay PR 2 of #181 (signed `clear-*`; N1/N3, N18, N21, N24, N27, N9; a deadline in `collectorclient.Do`). `runtime.Version()` in `otsec health`.
- **A4 with A5: HR-11's absolute bound.** A separate C5 stream and quota for unknown senders (in P4-A5's C5 0.4), with a health alarm when it is reached, and A6's test that fills it across an outage while a known device still stores. It gates the first `device-observed` listener. Also a configurable UDP receive buffer that logs the size granted, and a sound faster unknown count (the store keeps the stream's latest received time, or a running total saved with commits). It must keep #196's rule, charging at read and counting by received time: a running total keyed by commit time would bring back #178's edge (A4).
- **A1 with A3 and A6: move to Go 1.27.3** (the owner asked, 2026-10-27), as its own PR under D3-10's rule: full CI, A3 and A6 review, and the Windows UDP stress test repeated on 1.27. Kept off the Phase 3 gate so the gate's evidence stays on the toolchain it was gathered on.
- **A3:** a pinned `govulncheck` job in CI on every PR and weekly (A1 authorizes the `ci.yml` change); and a POSIX-semantics rename (`SetFileInformationByHandle` with `FileRenameInfoEx`, `FILE_RENAME_FLAG_POSIX_SEMANTICS | REPLACE_IF_EXISTS`) in `replaceFile`, which the collector's state and the credential store share. `MoveFileEx` failed 1556 of 3000 replaces beside a reader that shared delete, and both renames failed beside one that did not (2085 and 1652; A5's race check). The item: fall back to `MoveFileEx` when the call itself fails as unsupported (`ERROR_INVALID_PARAMETER`, `ERROR_NOT_SUPPORTED`, `ERROR_INVALID_FUNCTION`: FAT, exFAT, SMB shares, some filter drivers), logged once per process, rather than by Windows version, since ADR-0007's site floor is above every build that lacks the API (A3 and B3, #221); retry briefly (about 500 ms) on `ERROR_SHARING_VIOLATION` and `ERROR_ACCESS_DENIED`, logging each retry episode, then keep the fail-closed break; wrap the OS error with `%w` in `State.write` and the credential store; show durability with a crash test, since `FileRenameInfoEx` has no write-through flag; and write the floor from the session's end when a write fails after `ACC` and the session ends without `QUI`. (The C8 asset-ID-pattern test is already done in #187, `TestSchemaPatterns`.)

### Items 3 to 6 (outlines; full briefs later)

3. **Vulnerability applicability with the asset module (R9, R1.8).** A2 owns `modules/asset/` with an SNMPv3 read-only adapter under the register rules; A3 owns the signed offline advisory-set format; A6 builds GT-MIB and GT-ADV. Depends on item 1's identity and settings reads. The first SNMPv3 family needs its own simulator profile.
4. **IDS (R6).** A4, starting from the Phase 0 Zeek and Suricata evaluation and GT-PCAP. Neither stock engine decodes IEC 61850 MMS, GOOSE, SV or IEC 60870-5-104, so the brief starts by choosing the protocols the first sensor must decode, from the owner's sites.
5. **Secure engineering access (R2).** A3, from the Phase 0 Q1 comparison (protocol proxying against controlled remote workstations).
6. **The central role (R8).** A5, with V-S18.

### Order

1. A2 drafts C9 and A4 drafts C10 at once; A3 drafts C7 0.6 and C8 0.5. A1 approves the four together after every consumer reviews them.
2. A6 writes the simulator's `SHO` forms and the GT-INJ series at the same time, before any product test runs.
3. A2's `config.read`, A3's verifier and A5's C5 0.4 follow in parallel; A4's learner follows C5 0.4.
4. The carry-over tasks run beside them; HR-11's bound before any `device-observed` listener, D2-11's and D2-12's closures before any `device-observed` endpoint.

### Phase 4 first exit gate (items 1 and 2; A1 decides)

- V-M2, V-M3 (for the SEL-751) and V-M4 pass on the real binaries, `simulated`.
- C9, C10, C2 0.6, C5 0.4, C7 0.6 and C8 0.5 are merged with their reviewers' records and A6's contract tests.
- V-S7 still passes with the new register lines, and the deny corpus covers every `SHO` form added.
- #176 and relay PR 2 are merged; HR-11's absolute bound is merged or recorded as the open condition before any `device-observed` listener.
- No safety or security objection is open.


### Phase 4 item 3: Stage A briefs (issued 2026-11-05, D4-48)

Items 1 and 2 passed their gate with conditions, and the owner accepted them (`docs/phase-4a-exit.md`, D4-48). Item 3 is **vulnerability applicability with the asset module** (R9, R1.8). This stage is investigation and contract drafts only (CLAUDE.md §5.1, stages A and B). No product code merges until C1 approves the contracts. The common rules for every Phase 4 brief apply. Nothing contacts a device, and no advisory feed is fetched from a site node (R9.3).

**What item 3 must show at its gate**, to be fixed in the implementation briefs once the contracts are approved:

- **R9 on the SEL-751,** from the identity it already reads (`ID` at Level 0). It needs no SNMP and is the first end-to-end path. On allowlisted FIDs (R400 to R501) the identity is device-read, so V-M7 can reach every class. A denied branch (R302 and older) gets no session at all, not even for `ID`, so its identity is `operator` only and it can never be `confirmed` (D4-49, F1).
- **R1.8 on one SNMPv3 SEL family,** read only, at `authPriv` only, on a new simulator profile (V-M1).
- **V-M7 and V-M8** over GT-ADV, and **V-M1** over GT-MIB, on the real binaries, `simulated`. These criteria are fixed (#144). A brief may not lower them. D4-49 answers C6's testability questions on them (#436), and V-M1 (d) is shown for the refusal alone.

**The first SNMPv3 family: the SEL-2731 and SEL-2741 in RSTP mode (D4-51, on C2's evidence; it replaces the SEL-2730M first proposed here).** Its matrix row has SNMPv3 read-only with the FID in the Entity MIB (`documented-untested`, pp. 83 to 84, 155 and 156). The alternatives are the SEL-2731 and SEL-2741 in RSTP mode (S29) and the SEL-2488 (S26, whose model and firmware OIDs are `unknown`). SNMPv1 and v2c are never used without the owner's per-device approval (R1.8).

#### P4-3-A2 (C2): the asset module, the SNMPv3 family and identity attributes

- **Objective.** Define how an asset's identity attributes are read and recorded with their source, and choose the first SNMPv3 family on evidence.
- **Deliverables.**
  - A desk note `docs/phase4/C2-snmp-family.md` that confirms or replaces SEL-2730M. It lists, with citations, each identity attribute the device offers over SNMPv3 (vendor, model, firmware and FID), the OIDs, the USM levels and algorithms the device supports, and whether the SEL MIB text the simulator needs is available to the project. If it is not available, say so: GT-MIB cannot be built from an assumption.
  - **Contract drafts:** C1 0.3, identity attributes each with a source (`device-read` with its read path and evidence ID, `passive`, or `operator`; V-M1 (e), R9 classes); and C3 0.4, an SNMP read operation in the register: `GET`, `GETNEXT` and `GETBULK` on named OIDs only, never `SET` (V-M1 (b)).
  - The boundary of `modules/asset/`, independently enabled and disabled (R1.8, V-M1 (a)).
- **May change:** `modules/asset/` (new), `contracts/asset`, `contracts/register` (drafts only, in a PR for review), `docs/device-capabilities.md`, `docs/phase4/C2-*.md`.
- **Exclusions:** no SNMP code merged in this stage, and no v1 or v2c path.
- **Reviewers:** C6 and C3; C1 approves the contracts.

#### P4-3-A3 (C3): the signed offline advisory set, and SNMP's threat model

- **Objective.** Define the advisory set's format and its update path (R9.3, V-M8), and the trust boundary for SNMPv3 credentials.
- **Deliverables.**
  - **Contract draft C11 `otsec.advisory/0.1`:** a signed, versioned, offline set. Each entry has its source citation, the affected products and version ranges, and its named preconditions and mitigations, in a form V-M7's classes can evaluate. Refusal of an unsigned, wrongly signed, truncated or older set keeps the set in use, and the refusal is audited (C8 addition). Test advisories are marked `test-only` and refused in a shipped set.
  - **The approval record for a v1 or v2c device** (V-M1 (d)), as a C7 and C8 addition, refused without the owner's approval.
  - **Threat-model rows:** SNMPv3 USM keys held by the privileged collector with the other device credentials (ADR-0002, D4-50), no downgrade, and the asset module as a new path to devices. Also the signing key's custody, and who may publish a set.
- **May change:** `contracts/authz`, `contracts/audit`, a new `contracts/advisory` (drafts only, in a PR), `docs/threat-model.md`, `modules/security/`.
- **Reviewers:** C6 and C2, with C4 for the fields the matcher reads; C1 approves.

#### P4-3-A4 (C4): the applicability finding and the matcher's design

- **Objective.** Define the finding that R9.1 and R9.2 report, and how identity is matched against C11.
- **Deliverables.**
  - **Contract draft C12 `otsec.finding/0.1`:** one finding per asset and advisory. It holds the class (`applicable-by-version`, `confirmed`, `mitigated`, `not-applicable`, or `not-applicable (operator)`), the evidence IDs, each unread precondition by name, and the set's version and date. A reclassification is recorded as a change, not an overwrite (V-M7). No field states exploitability.
  - **A design note** for a deterministic matcher, `docs/phase4/C4-matcher.md`: the version-range comparison per SEL firmware string form (cite the FID formats the project already reads), and what makes evidence current under "R9 classes and what `confirmed` needs" (point 3). It also covers how R6.7's passive evidence will plug in later without a contract change.
- **May change:** `modules/detection/` or a new `modules/applicability/` (C4 chooses and says why), and `contracts/` drafts only.
- **Reviewers:** C6 and C2; C1 approves.

#### P4-3-A5 (C5): the node's side

- **Objective.** A design note, `docs/phase4/C5-asset-node.md`, covering the following.
  - Enabling and disabling the asset module and R9 independently. With either disabled, nothing it owns runs and nothing else changes (V-M1 (a), V-M8's paired runs).
  - Where the advisory set, identity records and findings are stored (C5 class and quota), and how the set is replaced atomically, with the old one kept in use on refusal.
  - SNMP poll scheduling under the register's limits.
  - Health and status lines for each.
- **Exclusions:** no store contract change without its own proposal.
- **Reviewers:** C6 and C3; C1 approves.

#### P4-3-A6 (C6): ground truth before the product

- **Objective.** Fix the ground truth before any product test runs.
- **Deliverables.**
  - **GT-ADV:** a truth table of identities, with their sources and a SEL-751 FID set from the fixtures already held, crossed with `test-only` advisories, each cell the class it must get. It is committed before the matcher exists.
  - **A GT-MIB plan** for the chosen family, built from the vendor MIB and manual only, with what it serves and how it records every PDU. If C2 finds the MIB is not available, the plan says what can still be shown.
  - A check that V-M1, V-M7 and V-M8 are testable as written, with any ambiguity raised to C1 before the contracts are approved. The thresholds are not changed.
- **May change:** `tests/`, `docs/verification.md`.
- **Reviewers:** C1, and the owners of what each item covers.

#### Order

1. C2's family note comes first. C6's GT-MIB plan depends on it.
2. C2, C3 and C4 draft their contracts at once. Each consumer reviews them, then C1 approves them together (§5.4).
3. C5's note and C6's GT-ADV run beside the drafts.
4. The implementation briefs and the item 3 gate follow the approval.

### Phase 4 item 3: implementation briefs (issued 2026-11-05, D4-53)

C1 approved the item 3 contracts together in D4-53 (#442), at the heads named there. The approved texts are `docs/phase4/C2-c1-0.3-c3-0.4.md` (C1 0.3, C3 0.4, C2 0.7), `docs/phase4/C3-c11-advisory.md` (C11 0.1, C7 0.8, C8 0.11), C12 in `contracts/finding` with `docs/phase4/C4-matcher.md`, and `docs/phase4/C5-asset-node.md`. D4-49 to D4-53 refine them, and where they differ, the decision wins. The common rules for every Phase 4 brief apply. Nothing contacts a device, every advisory is `test_only`, and no real advisory is entered until the owner answers who publishes the set and holds its key (HR-18).

**A contract that was approved as text is coded exactly as approved.** If code shows that the text is wrong or incomplete, the owner raises it with C1 before merging, and the change goes to the same reviewers.

#### P4-3-C2 (C2): the contract code, the SEL-751 identity observations, `modules/asset/` and the SNMPv3 client

- **Objective.** Code C1 0.3, C3 0.4 and C2 0.7. Give the SEL-751's identity its model and firmware as device-read observations. Build the node-side asset module and the collector-side SNMPv3 client for the SEL-2731/2741 in RSTP mode.
- **Deliverables, in this order:**
  1. **Contract code:** `contracts/asset` (C1 0.3, keeping a reader for 0.2), `contracts/register` (C3 0.4, `get`, `getnext` and `getbulk` only, and refusal of `set` at load), and `contracts/adapter` (C2 0.7 codes). Each has C6's contract tests before it merges.
  2. **The SEL-751's model and firmware**, as their own observations with sub-spans of the FID's bytes (#438 question 5). This needs no new read and no register revision.
  3. **`modules/asset/`**, as §3 of the approved text describes. It includes the import test that fails on any network, `syscall`, `os/exec` or `modules/ied/...` import.
  4. **`modules/ied/snmpv3/`**, linked only into `otsec-collector`. It has the USM session at `authPriv` with the pinned engine ID, the BER decoder with a fuzz target, each family's identity parse, and the transcript that stores every full message (GT-MIB plan §4). Algorithms are `hmac-sha-256`, `hmac-sha-512` and `aes-128` only, with no fallback. The rules for Reports and Responses follow D4-53. A new module dependency (an SNMP or crypto library) is named in the PR with its reason, and C3 and C6 review it.
- **May change:** `contracts/asset`, `contracts/register`, `contracts/adapter`, `modules/asset/`, `modules/ied/`, `tests/fixtures/ied/`, `docs/device-capabilities.md`, `docs/phase4/C2-*.md`.
- **Acceptance (C6, independent):** V-M1 (b), (c), (e) and (f) over GT-MIB on the real binaries, and V-M1 (a) with C5. The SEL-751 FID goldens still parse. Each family parse is mutation-tested.
- **Exclusions:** no v1 or v2c path, no `set`, and no SDN-mode SEL-2731/2741.
- **Reviewers:** C6 for correctness and device safety. C3 for the USM session, the decoder and the egress check's placement. C5 for what the node calls.

#### P4-3-C3 (C3): the advisory set, the SNMP credentials and the egress check

- **Objective.** Code C11 0.1, C7 0.8 and C8 0.11, and the collector's egress check for SNMP messages.
- **Deliverables:**
  1. **`contracts/advisory`:** the envelope, the set and its entries, the limits (including the `MaxEnvelopeBytes` test against the node's record cap), the verifier, and the advisory anchors. A shipped set refuses a `test_only` entry.
  2. **C7 0.8**, with the `snmpv3` credential and its pinned engine ID held by the collector, and **C8 0.11**, with its records. The v1/v2c approval stays a design and is not built (D4-49 Q3).
  3. **The egress check**, a separate package from the encoder. It takes one encoded message and returns the rule that refused it (GT-MIB plan §4), and it refuses `SetRequest` and any OID outside the operation.
  4. **A test-only signing tool** under `tests/`, with a key held by the tests only (V-M8), so that C6 can build sets. It is not linked into either binary.
- **May change:** `contracts/advisory`, `contracts/authz`, `contracts/audit`, `modules/security/`, `docs/threat-model.md`, `docs/phase4/C3-*.md`, and the signing tool's directory under `tests/` (agreed with C6).
- **Acceptance (C6, independent):** V-M8's set cases (unsigned, wrongly signed, truncated, older and same-version sets, an entry with no source, a shipped set holding a `test_only` entry), each refused with the set in use unchanged, the refusal in health and the chain. GT-MIB §2.7's egress deny corpus, case by case.
- **Reviewers:** C6, C2 for the egress check's place in the client, and C5 for the verifier's use at the node.

#### P4-3-C4 (C4): the matcher

- **Objective.** Build the deterministic matcher in `modules/applicability/` as `docs/phase4/C4-matcher.md` describes, as a pure function of identity records and the set, producing C12 findings.
- **Deliverables:** the `sel-fid` parse and comparison (within one branch, never across), preconditions and mitigations, classification in the note's §5 order (with Q5 first, D4-53), evidence currency, and the revision rule (a finding is written on any C12 §7 change, D4-53). A fuzz target on the FID parse. An import test that fails on any network, `os/exec`, store or `modules/ied/...` import.
- **May change:** `modules/applicability/`, `contracts/finding` (only through C1, as above), `docs/phase4/C4-*.md`.
- **Acceptance (C6, independent):** GT-ADV, all 128 cells, first as a unit run on the matcher and then on the real binaries (V-M7). Mutation of each classification step is caught.
- **Reviewers:** C6, C2 for the FID forms, and C5 for the call from the node.

#### P4-3-C5 (C5): C5 0.8 and the node's side

- **Objective.** Store identity records, the set and findings. Replace the set atomically. Run the matcher once per collection run. Schedule SNMP reads through the collector, with the module switches and health.
- **Deliverables:**
  1. **A C5 0.8 proposal first**, from the note's "What C5 0.8 would need". It covers the four series, the holds, the `advisory` stream and the quota floor terms. C4 and C6 review it, C1 approves it, and C6 adds its contract tests.
  2. **The node**, as the approved note describes. The `asset` and `applicability` switches, with `applicability` without `asset` refused at load (D4-50). The set taken under C11 §1.5 and D4-53 (a bounded read, re-verification at start and on an anchor change, and never an older set). Evaluation once per collection run (D4-53). SNMP schedule entries under the register's limits. Health and `otsec` status lines.
  3. **For C6's runner:** a way to start the collector with a schedule that has one SNMP entry, on the test clock (GT-MIB plan §4).
- **May change:** `contracts/store` (after approval), `platform/`, `cmd/otsec/`, `docs/phase4/C5-*.md`.
- **Acceptance (C6, independent):** V-M1 (a) for all three supported combinations. V-M8's paired runs (D4-49 Q12, D4-50). No identity record, set or finding is lost across a SIGKILL at each commit point. A set refused at start leaves no set in use, and the floor holds.
- **Reviewers:** C6 for reliability, and C3 for the trust boundary (R9 code holds no `Collector` and no network handle).

#### P4-3-C6 (C6): GT-MIB, and the item 3 runs

- **Objective.** Build the ground truth's remaining parts before the products' tests first run, then verify V-M1, V-M7 and V-M8 on the real binaries.
- **Deliverables:**
  1. **GT-MIB's `cases.json`**, committed before the agent. Its codes are final now that C3 0.4 and C2 0.7 are approved.
  2. **The GT-MIB agent**, built from S29 and the RFC texts, as the plan says. **It waits for the RFC texts** (the owner question). Until they are in the project, the agent is not built, and no V-M1 run counts. The egress deny corpus and the import checks can run as soon as C3's egress check exists.
  3. **R9 on the SEL-751 end to end** over GT-ADV, which needs no SNMP and is the first path to run (V-M7, including the denied-branch rows under F1).
  4. **V-M8's paired runs**, with the A/A pair first (D4-49 Q12).
  5. **A new H item for the SEL-2731/2741**, prepared only: its OIDs, its engine-ID behaviour and its load at the poll rate (V-M1's hardware column).
  6. **The root cause of the Windows `TestUnknownSendersAreKeptAndAlarmedOnce` failure** (#441's CI note): done in #447. A fixed wait read a slow store as a lost datagram, and the same work found the SER leg's scheduler race, which C5 fixed in #448.
- **May change:** `tests/`, `docs/verification.md`, and `.github/workflows/ci.yml` for a new leg, with C1 reviewing that line. The same change fixes the `gtinj_ser` leg's comment, which says about 30 minutes where the run takes about 33 since #448.
- **Reviewers:** C1, and the owner of what each case covers. C2 reviews GT-MIB's values against S29.

#### Order

1. The contract code (C2's three, C3's, and C5's C5 0.8 proposal) comes first, each with C6's contract tests. #440 (C12) and #441 (GT-ADV and the GT-MIB plan) are merged.
2. Then, in parallel: C4's matcher, C5's node, C2's SEL-751 observations and `modules/asset/`, and C3's egress check and signing tool.
3. R9 on the SEL-751 runs end to end as soon as the matcher and the node are in. It does not wait for SNMP.
4. C2's SNMPv3 client may start beside step 2. GT-MIB's agent and every V-M1 run wait for the RFC texts.

#### Phase 4 item 3 exit gate (C1 decides)

- **V-M7** passes per cell over GT-ADV on the real binaries, `simulated`, for the SEL-751 path. That covers the allowlisted FIDs and the denied-branch rows, where the identity is `operator` only and never `confirmed` (F1).
- **V-M8** passes: every set refusal case, and the paired runs with no flow in the R9 run that the other lacks.
- **V-M1** (a) to (c), (e) and (f) pass over GT-MIB for the SEL-2731/2741 in RSTP mode, and (d) is shown for the refusal alone (D4-49 Q3). If the RFC texts are still missing when everything else has passed, C1 puts the choice to the owner. The gate never counts a GT-MIB built from memory.
- C1 0.3, C3 0.4, C2 0.7, C5 0.8, C7 0.8, C8 0.11, C11 0.1 and C12 0.1 are merged, with their reviewers' records and C6's contract tests.
- V-S7 still passes, and the egress deny corpus refuses every SNMP write form.
- No real advisory is in any set, and the gate says which owner questions are still open.
- No safety or security objection is open.

Work then stops for the owner's check (D4-34).

## After item 3: hardening briefs (issued 2026-11-06, D4-62)

The owner accepted item 3 on 2026-11-06 and chose to have the two hardening items D4-59 queued done before the next item. D1 issues them here, with C12 0.2's code (D4-61) after them. The common rules for every Phase 4 brief apply. Nothing contacts a device. The configuration loader refuses a `device-observed` target in this phase (D2-4), so a test of an off-lab path sets the target after loading, as `platform/node/unsigned_test.go` does, and the binaries can only be run lab-only. When all three are merged, D1 reports to the owner and asks for the next item.

#### P4-H1 (D3, then D5): refuse `clear-suspension.json` off-lab

- **Objective.** An asset suspension on a node with any endpoint that is not `simulated` can be lifted only by an administrator's signed `asset.clear_suspension`, never by the unsigned `clear-suspension.json`. This closes the last unsigned administrator file (`platform/node/unsigned.go`; C7 0.4 `doc.go`, "Admin-signed requests").
- **Deliverables, in this order:**
  1. **D3, the collector.** It accepts `asset.clear_suspension` as an admin-signed request relayed by the node, with the checks every admin-signed request has: signature, key, nonce spent before any decision, and expiry. The signed body and the collector's own record must name the same asset and invocation, or it is `suspension_mismatch`. For an asset with any endpoint that is not `simulated` in the collector's configuration, the collector refuses the unsigned path, and the file alone lifts nothing. A lab-only asset keeps the file path. If this needs a new refusal code or a C8 field, D3 proposes the C7 or C8 minor first, and D1 approves it after its consumers have reviewed it and D6's contract tests pass.
  2. **D5, the node.** It relays the signed request through the admin relay and records `asset.suspension_clear` from it, naming the person and that the request was signed. It refuses `clear-suspension.json` on a node that is not lab-only, through `unsigned.go`'s alarms. Those are `unsigned-admin-file-refused` once per file content, `-accepted` on a lab-only node, and `-ignored` when a signed request names the same clear. The `otsec health` line that names the file changes to match.
- **May change:** D3: `modules/security/`, `cmd/otsec-collector/`, and `docs/phase4/D3-*.md`, plus a contract proposal if one is needed. D5: `platform/node/`, `cmd/otsec/`, and `docs/phase4/D5-*.md`.
- **Acceptance (D6, independent):**
  - On the binaries, on a lab-only node, the file still clears a suspension and raises `unsigned-admin-file-accepted`, and a signed request clears it too.
  - In Go tests at the node and the collector, with an endpoint that is not `simulated`:
    - the file alone clears nothing at the node or the collector, and raises `unsigned-admin-file-refused` once;
    - a signed request clears both, with one record each;
    - a replayed, expired or wrongly signed request, or one naming another invocation, is refused, and nothing changes.
  - A mutant that drops the off-lab check fails a test.
  - The credential suspension path does not change.
- **Reviewers:** D3's part by D6 and D2. D5's part by D6 and D3.
- **Exclusions:** no change to `credential.clear_suspension`, no change to `clear-quarantine.json` or `seq-reset-ack.json` (#347 covers them), and no UI.

#### P4-H2 (D5): find the Windows node start stall

- **Objective.** Find which step of the node's start takes more than 12 s on the hosted Windows runner (#471, D4-58), before anyone tries a fix. #428's lead, recreating the recovery reserve with a flush at every start (F-013), is unverified until the numbers show it.
- **Deliverables:**
  1. The node logs one line at the end of its start with the time each start phase took (for example: configuration, store open and recovery, the reserve, the key register, listeners, and the first collector connection). The line holds no path to a secret, no key and no device text. A test pins its format.
  2. The Windows CI jobs that start a node keep that line in their output. D5 then collects at least 20 Windows starts from CI runs, and at least 3 that take over 6 s if any occur. D5 writes `docs/phase4/D5-windows-start.md` with the numbers, the run links and the phase that dominates.
  3. **No fix in this PR.** D1 briefs the fix from the numbers. Its proving test is the platform budget step's numbers before and after.
- **May change:** `platform/node/`, `cmd/otsec/`, `docs/phase4/D5-*.md`, and, with D1's authorization of the line, `.github/workflows/ci.yml` if a job must keep more output.
- **Acceptance:** both workflows green on Linux and Windows. The timing line appears for each node start in the Windows `go` job and the `service` job. The note's numbers link to the runs they came from.
- **Reviewers:** D6 and D3.

#### P4-H3 (D5, D4, D6): C12 0.2, as D4-61 approved it

In the order of `docs/phase4/D4-c12-0.2.md` §8 and §10:

1. **D5's fail-closed `fold`.** The node refuses any `otsec.finding/` minor that `finding.Known` does not name. The refusal is per asset, through the not-evaluated alarm. The alarm names the schema, bounded to 64 bytes of printable ASCII and quoted. This PR carries D5's tests (ii), the refusal half of (iii), and the 0.1 regression.
2. **D4's PR:** `contracts/finding` 0.2 with rules 1 to 5 and `Known`, and `modules/applicability`, with the §7 tests. D6's `c12_v02_d6_test.go` must pass before it merges. D5's reader for both minors ships in the same release.
3. **D6:** V-M7's checker resolves `identity.mismatch.id` to its stored `identity.read`, and an operator-only mismatch scenario joins the V-M7 leg, checked across a restart.

- **Reviewers:** a contract by D1 and every consumer, with D6's contract tests. D4's code by D6 and D2. D5's code by D6 and D3.

#### Order

P4-H1's D3 part, P4-H2 and P4-H3's step 1 may run in parallel, because they touch different paths. P4-H1's D5 part follows D3's part, and P4-H3's step 2 follows its step 1. P4-H2 uses Windows CI time, so a V-M1-length leg is not added while it runs.

## After the hardening briefs: P4-H4 (issued 2026-11-07, D4-64)

#### P4-H4 (D5): make the store's start-up reserve step faster on Windows

- **Objective.** P4-H2's numbers show where slow node starts spend their time (`docs/phase4/D5-windows-start.md`). In the Windows `go` job, `store-reserve` was 49% of all start time and the largest phase in 404 of 541 starts, with `store-open` second. P4-H4 makes `store-reserve` faster without weakening anything it protects. Real service starts already took 0.7 to 1.2 s, so the goal is the loaded case, not a new feature.
- **What the step does today.** At every start, C5's startup releases the recovery reserve before the store is first opened (F-013). After recovery, `platform/store.Env.CreateReserve` re-creates the reserve by writing `RecoveryReserveBytes` of zeros in 64 KiB writes, then flushes the file and its folder. This happens for each of the node's databases.
- **Step 1, measure before changing (desk and CI-Windows).** Split `store-reserve` into the release, the zero writes, the file flush and the folder flush, as new phases in the P4-H2 line (for example `reserve-release`, `reserve-write`, `reserve-sync` and `reserve-dirsync`), so that the service job's real SCM starts show it too, and `TestStartLine` pins the names. The line keeps its rule: phase names and milliseconds only, with no path, key or device text. This step-1 commit, with no fix, is the baseline for the acceptance numbers. Report which part dominates on `windows-latest`, with the run link. The fix targets that part, not a guess.
- **Step 2, the fix.** D5 picks the smallest change that removes the dominant part. Candidates to weigh with numbers:
  - larger writes;
  - one preallocation call in place of the writes, if the space is really allocated (no sparse file), still followed by the same flushes as today: the file flush, and the folder flush where the store has one. On Windows `syncDir` is a no-op today (`platform/store/os_windows.go`), so there the reserve has the file flush only. Adding a Windows folder flush is a separate question and is not part of P4-H4 (D5 on #519).

  Skipping the release at a clean start is out of scope, because it breaks must-keep 1 (D3 on #519).

  Any change to C5's startup order, or to what the startup report or its alarms say, is a C5 minor bump. It needs a proposal reviewed by D6 and D3, and D1's approval, before any code.
- **Must keep** (D3 on #515, D4-63):
  1. F-013's rule. The recovery reserve is released before the store is first opened, and nothing opens the store before that.
  2. A reserve counts only once it holds real space and is flushed. A start never reports a reserve that a full disk could take away. ADR-0004 item 8 still holds: a node whose reserve cannot be re-created alarms and does not collect.
  3. AP-13's 60 s first wait before the first collector exchange.
- **Deliverables.**
  1. The step 1 split, in `docs/phase4/D5-windows-start.md` as a new section.
  2. The change, with tests. Every existing V-S9 and storage-exhaustion test passes unchanged, and a test pins that the reserve holds its full size on disk. The test reads the space allocated, not the file's length: `Stat_t.Blocks` times 512 on Linux, and the allocation size from `GetFileInformationByHandleEx` on Windows. `Stat().Size()` passes for a sparse file and does not count. It runs on both OS legs. On Linux, a mutant that replaces the writes with `Truncate(n)` fails it. On Windows, extending a non-sparse file may allocate its clusters (a desk reading, untested), so there the mutant marks the file sparse (`FSCTL_SET_SPARSE`) and then truncates, and fails it. D5 reports in the note what a plain `Truncate(n)` allocates on `windows-latest` (D3 on #519). A second test pins the flush: a fault hook makes the file flush fail, and on Linux the folder flush too, and the test checks that `CreateReserve` returns an error and removes the file, and that the node raises the ADR-0004 item 8 alarm and does not collect.
  3. Before and after numbers from the platform budget step and the P4-H2 line on `windows-latest`. "Before" is the step-1 commit and "after" is the fix head, both on the PR's own code, with two `go (windows-latest)` runs on each side. They go in the same note, with run links.
  4. The note states that CI pins must-keep 1 by order only, not by reproducing F-013 on a full NTFS volume (C-22, H-14 still open). Next to H-14, it records a known limit that P4-H4 does not open: with no folder flush on Windows, a crash can lose the reserve's directory entry, and the next start then takes the existing "reserve missing" path (D6 on #519).
- **May change:** `platform/store/`, `platform/node/`, `docs/phase4/D5-*.md`. A change in `contracts/store/` only through the C5 proposal above.
- **Acceptance.**
  - Both workflows are green on Linux and Windows.
  - In the Windows `go` job, the median and the p90 of `store-reserve` both fall from the step-1 baseline to the fix head, and so do the median and the p90 of `total`.
  - The three properties above are each pinned by a test that fails if the property is broken.
- **Exclusions.** No change to `RecoveryReserveBytes`, `LastResortReserveBytes` or `OpenHeadroomBytes`. No change to `store-open` in this PR; if it remains the next cost, D5 says so in the note and D1 decides. No skipped or loosened test.
- **Reviewers:** D6 for reliability, D3 for the trust boundary and the three properties.

## Phase 4 item 4: Stage A briefs (issued 2026-11-07, D4-66)

The owner chose IDS (R6) as the next item (D4-66). This stage covers investigation and contract drafts only (CLAUDE.md §5.1, stages A and B). No product code merges until D1 approves the contracts and the sensor ADR. The common rules for every Phase 4 brief apply.

Nothing captures traffic on a real network. Every capture is either a public one listed in `tests/fixtures/network/public-ot-captures/` or one recorded from the project's own simulators. The sensor never transmits on its monitoring interface (C-11), and nothing scans or probes, actively or otherwise (P1).

**Starting point.** The Phase 0 evaluation (`docs/phase0/A4-telemetry-feasibility.md` §3 and §4, E-A4-01) found the following:

- Zeek 8.0.4 decoded all 6 DNP3 captures, including midstream, and Modbus on 2 of 3.
- Suricata 7.0.3 decoded 4 of 6 DNP3 captures by default. The 2 captured without the handshake needed `stream.midstream=true`. It decoded Modbus on 1 of 3 by default and 2 of 3 with midstream.
- Neither engine decodes IEC 61850 MMS, GOOSE, SV or IEC 60870-5-104.
- A6 broke the throwaway GOOSE sequence check: all 8 of its 8 adversarial cases failed (R-A4-4).

The provisional direction is Zeek as a separate supervised process (ADR-0002 item 2b, A4 §3). It has no ADR yet.

**The open question that comes first: where the sensor runs.** The site node is a dedicated Windows 10/11 machine (ADR-0007, C-22). Every engine and decoder evaluated so far ran on Linux. A packet capture on Windows needs a capture driver, and that driver's licence and privileges are part of the choice. Stage A settles this in an ADR before any contract depends on it.

**Protocols for the first sensor.** These come from the owner's answer about their sites, which was asked for on 2026-11-07. Until the answer arrives, the first set is the following:

- DNP3 and Modbus/TCP, which Zeek decodes.
- R6.7's insecure list from V-M6: Telnet, FTP, plain HTTP, SNMPv1 and v2c, unauthenticated Modbus/TCP, and DNP3 without Secure Authentication.
- SNMPv3 and the SEL Telnet sessions that the platform itself runs. These are a known flow for the baseline and the unknown-flow alerts, but they are still recorded as an insecure service under R6.7, because the SEL-751's only path is Telnet (D4, D2).
- The customer HMI server's relay traffic, an existing authorized path that the baseline models as a known flow (ADR-0007 item 7).

IEC 61850 (MMS, GOOSE, SV) and IEC 60870-5-104 are added once the owner confirms they are in use. Each of them needs its own decoder, and GOOSE needs every precondition R-A4-4 lists.

**What item 4 must show at its gate**, to be fixed in the implementation briefs once the contracts are approved. V-M6 and R6.1 to R6.6 apply as `docs/verification.md` states them, and the bullets below are only a summary (D6):

- **V-M6** over GT-PCAP on the real binaries, `simulated`. The sensor sends zero packets. Every labelled service is recorded against its asset with the packets that show it. Every protocol on the insecure list is flagged.
- **R6.1 to R6.5** as `docs/verification.md` sets them:
  - a visibility statement per sensor placement;
  - zero alerts when a baseline built from benign traffic is replayed against held-out benign traffic;
  - one malicious sample and one benign near-miss for each detection;
  - detection rate, false-positive rate and latency for each rule;
  - every alert linked to packets that can be retrieved.
- **R6.6:** the PRP, encryption and unsupported-protocol limits, listed per deployment.
- **C-11 in CI** runs for the full GT-PCAP replay plus the sensor's start and stop, with the interface up throughout. The interface is a virtual one in a network namespace of its own, as in V-M8's paired runs, and never the runner's real NIC (D3). The 24 h run stays with H-06 on hardware (D6).
- These criteria are fixed (#144), and a brief may not lower them.

#### P4-4-A4 (D4): the sensor, its first protocols, and its contracts

- **Objective.** Choose the engine and where it runs on evidence, and define what the sensor hands the node.
- **Deliverables.**
  1. **A draft ADR-0009, the passive sensor**, written with D5 and D3. It compares these options:
     - (a) Zeek or Suricata running on the Windows site node, with a capture driver;
     - (b) a separate Linux sensor at the site that feeds the node;
     - (c) the project's own Go decoders in a separate process on the node.

     For each option it records the following, with sources and a re-check of upstream (ICSNPP and the Zeek packages change):
     - whether it runs on Windows, shown by a run on `windows-latest` in a dispatched workflow, or else marked `unknown`. Offline decoding of a capture file (no driver) is recorded apart from live capture. A `windows-latest` result is labelled Windows Server, not ADR-0007's 10/11 LTSC floor (D5);
     - the capture driver and its licence for a product that ships it, and the engine's own licence (Zeek BSD, Suricata GPLv2) (D4);
     - which of the protocols above it decodes, shown on the public captures;
     - midstream handling;
     - PRP duplicate handling;
     - the process and privilege it needs;
     - whether it accepts a live interface fed by a timed replay, which R6.4's latency and the C-11 test both need (D6);
     - the channel to the node and how it is authenticated. For (a) and (c) this is a local channel with an OS ACL bound to the sensor's account. For (b) it is a network link that needs enrollment and a revocable credential like a node's (SC-11), and the comparison counts the new device's own management interface and update path as attack surface (D3);
     - what C-11 relies on: a TAP is receive-only by construction, while a SPAN port with a host NIC relies on software settings (D3).

     The ADR names the supervised process and the boundary it enforces (ADR-0002 item 2).
  2. **Contract draft C13 `otsec.netobs/0.1`.**
     - **Observations:** a flow or service seen. Each holds the addresses, ports, protocol and the version where it shows in clear, and the asset it resolves to, or `asset-unresolved`.
     - **Packet citation:** each observation cites its packets as the capture's ID and the frame numbers, plus the SHA-256 of the cited bytes.
     - **Device text is hostile input.** A version or banner read in clear is bounded printable ASCII, kept quoted and never interpreted, as C2's record values are (`contracts/adapter/doc.go`). It never reaches a Syslog forward or a status line raw (D3).
     - **Coverage statement:** the sensor states which protocols it decodes, which LANs and VLANs it sees, and whether it uses SPAN or a TAP. The statement is attached to every observation and alert (A4 §4, R6.1).
     - **Alerts:** the alert form reuses C10's departure alarm form where it fits. D4 says where it doesn't fit and why. It has no ML field.
  3. **A design note, `docs/phase4/D4-network-baseline.md`,** with the following content:
     - **The baseline:** who talks to whom, and which function codes are used per pair, against a baseline of authorized masters (A4 §3: "write = bad" alerts on routine time sync).
     - **The insecure-list rule.**
     - **The platform's own traffic.** A known flow is tied to the node's own session record: the asset, the time window of a scheduled or granted session, and the destination. Traffic outside that record is alerted, even when it comes from the node's address, so that spoofing the node's address does not hide a session (D3).
     - **How R6.7's observations reach C12's matcher** without a C12 change (D4-53). A FID or an SNMPv3 engine ID read passively from the platform's own sessions doesn't corroborate the identity those sessions already read, and doesn't count twice in C12 (D2).
- **May change:** `contracts/` (drafts only, in a PR for review), `modules/detection/`, `modules/telemetry/experiments/`, a dispatch-only `.github/workflows/d4-sensor-eval.yml`, `docs/decisions/` (the ADR draft), and `docs/phase4/D4-*.md`.
- **Exclusions.**
  - No sensor code is merged in this stage.
  - No ML.
  - No GPL library (libiec61850 or lib60870) is linked into the Go binaries.
  - No capture file is committed unless its source states redistribution terms.
- **Reviewers:** D6 for detection accuracy, D2 for protocol interpretation, D3 for the trust boundary, and D5 for the process. D1 approves.

#### P4-4-A2 (D2): what the SEL families put on the wire

- **Objective.** Give GT-PCAP and R6.7 the protocols and ports the SEL families in scope speak, from documents, with citations.
- **Deliverables:** `docs/phase4/D2-sel-network-services.md`. It covers each SEL family the matrix holds (SEL-751, SEL-2731/2741 and the others it lists), with the following for each:
  - the network services it can offer, with protocol, port, default state and the setting that turns each one on;
  - which services are on the insecure list;
  - what a passive sensor can read in clear for identity (R1.1, R6.7).

  The sources are the manuals already in `reference/manuals-SEL/` (S22 to S43). Nothing is taken from the web without the owner's leave (D4-58). Mark a service `unknown` where the document is silent. Nothing is guessed.
- **May change:** `docs/device-capabilities.md` and `docs/phase4/D2-*.md`.
- **Reviewers:** D4 and D6.

#### P4-4-A3 (D3): the sensor's trust boundary

- **Objective.** Bring the sensor into the threat model before any code is written.
- **Deliverables:** threat-model rows covering the following:
  - **Hostile input:** packet parsing is a hostile-input surface, so a decoder crash or exploit must not reach the node's store or keys.
  - **The capture driver:** its privilege on Windows.
  - **The monitoring interface:** it transmits nothing, which is C-11, and the ADR states how that is enforced and how it is tested.
  - **Stored captures:** cited packets may hold credentials in clear, including the platform's own SEL Telnet logins and SNMPv1 or v2c community strings. The rows say three things:
    - cited bytes stay at the site and are never forwarded upstream, only their hash and frame numbers;
    - how long they are kept;
    - who may read them (the security role, not monitoring).
  - **Spoofed alerts:** the sensor as a path to forge alerts or observations into the node.

  D3 also reviews ADR-0009 and C13 for the boundary.
- **May change:** `docs/threat-model.md` and `modules/security/` (notes only).
- **Reviewers:** D6 and D4.

#### P4-4-A5 (D5): the node's side

- **Objective.** A design note, `docs/phase4/D5-sensor-node.md`, covering the following:
  - how the sensor process is supervised (start, restart and health) on Windows and on Linux. The note compares its own SCM service, like the collector, with a child of the node (ADR-0002 item 5: no orchestrator). For option (b) the node supervises nothing, so the note covers the network link's health and its inbound boundary instead (D5);
  - how C13 records reach the store, and in which stream and quota (C5), so that a flood of observations cannot starve SER or Syslog (the lesson from HR-11);
  - where the cited capture bytes live, with their quota and retention, so that R6.5's packets can be retrieved. This sits next to D3's protection row (D5);
  - C-11 on Windows: unbinding the IP stack from the monitoring NIC, plus an HR-9-style firewall rule. This is installer work under `deploy/` (D5);
  - enabling and disabling the sensor on its own: with it disabled, nothing it owns runs and nothing else changes;
  - what status shows.
- **May change:** `docs/phase4/D5-*.md`, and `contracts/store` (a C5 draft of the new stream class, in a PR for review, approved together with C13).
- **Note:** the sensor's supervision tests go in their own package, because `platform/node`'s Windows test step already runs 530 to 648 s against a 720 s budget (D5).
- **Reviewers:** D3 and D6.

#### P4-4-A6 (D6): GT-PCAP and the item 4 checks

- **Objective.** Build the ground truth before any product test runs.
- **Deliverables.**
  1. **The GT-PCAP plan** (`docs/verification.md` definition), using two sources:
     - the public captures already listed;
     - captures recorded in CI from the project's own simulators (the SEL-751 Telnet profile, GT-MIB's SNMPv3 agents, and a DNP3 and a Modbus/TCP source D6 picks or writes).

     Labels come from a decoder the product does not use: tshark if ADR-0009 picks Zeek, and Zeek or tshark otherwise. They never come from the product (D6). The plan includes held-out benign series for R6.2, and labelled malicious samples with benign near-misses for R6.3. A PRP duplicate case is built from a capture by sending each frame twice, each copy with an IEC 62439-3 Redundancy Control Trailer carrying the same sequence number, one with LAN ID A and one with LAN ID B. That is what a sensor on both LANs sees.
  2. **Testability review** of ADR-0009, C13 and the baseline note against V-M6 and R6.1 to R6.5.
  3. **The C-11 test design:** zero frames from the monitoring interface, for whichever option ADR-0009 picks.
- **May change:** `tests/integration/`, `tests/fixtures/network/`, and `docs/verification.md` (plans and criteria wording only, never a threshold that has run).
- **Reviewers:** D4 for the labels and D2 for protocol interpretation.

### Order

1. D4 drafts ADR-0009 first, with D5 and D3. D2's note and D6's GT-PCAP plan run at the same time.
2. D4 drafts C13 and the baseline note once ADR-0009 names the option, and D5 drafts the C5 stream class beside them. Every consumer reviews them, and D1 approves them together.
3. The implementation briefs follow approval. They include the owner's protocols, or record that the owner hasn't answered and the first set above stands.

### Phase 4 item 4: implementation briefs, first part (issued 2026-11-07, D4-68)

D1 approved item 4's contracts together in D4-68. The approved texts are:

- `docs/phase4/D4-c13-netobs.md`: C13 `otsec.netobs/0.1`, with its follow-up #538;
- `docs/phase4/D4-network-baseline.md`: the baseline, the detector and its nine rules;
- `docs/phase4/D4-c4-0.3.md`: C4 0.3;
- `docs/phase4/D5-c5-0.9.md`: C5 0.9;
- `docs/phase4/D3-c7-0.10-c8-0.12.md`: C7 0.10 and C8 0.12.

D4-68's rulings refine these texts, and where they differ, the decision wins. The common rules for every Phase 4 brief apply. A contract that was approved as text is coded exactly as approved. If code shows that the text is wrong, the owner of the text raises it with D1 before merging, and the change goes to the same reviewers.

Nothing captures traffic on a real network. Nothing scans, probes or transmits on a monitoring interface (P1, C-11).

**This is the first part, and it does not include the sensor.** ADR-0009 is still proposed: the owner hasn't chosen where the sensor runs. Everything below is the same under all three options:

- the contract code;
- the node's intake, store, learner and detector;
- the admin path for the acknowledgement;
- GT-PCAP.

**Where the options differ.** The sensor process itself and the channel's transport depend on the option. Under (a) and (c) the transport is a local pipe or socket bound to the sensor's account. Under (b) it is mutual TLS on a link the node opens. These are briefed once the owner chooses. Until then, the node's intake is written over a byte stream with C13's framing, and its tests drive it in-process.

**Protocols.** The owner hasn't yet said which protocols their sites run (asked 2026-11-07). The first set from the Stage A brief stands: DNP3, Modbus/TCP, R6.7's insecure list, and the platform's own Telnet and SNMPv3 sessions.

**Where code lives (D1, from the review of these briefs).** Each path keeps one owner (§5.3):

- **Shared document types go in `contracts/netobs`.** The baseline document `otsec.netbaseline/0.1` (C13 §8) and the two checkpoint documents `otsec.netcheckpoint/0.1` live there, with their canonical encoding, `Validate` and digest. `modules/security/` and `platform/` import them from the contract, never from `modules/detection/`.
- **`fc-classes/1` exists once, in `modules/detection/`, and D4 owns it.** B4 exports one pure classification function (protocol, code, objects, sub-function → class, with the row's status). The node imports it to set `node.function_class` and `dnp3_no_sa`, as it already imports `modules/detection/eventbaseline`. Nobody copies the table.
- **The trust decision is D3's, and its wiring is D5's.** D3 writes the acknowledgement checks as pure functions in `modules/security/`. D5 wires them into `platform/node` under B5, and D3 reviews that boundary.
- **`platform_session` is set by the node (D5).** Until C2 0.9 lands, the node ties by address and time window. After it, the node ties by connection, using B2's fields. D2 and D4 review the tie.

#### P4-4-B4 (D4): the C13 and C4 code, and the detector

- **Objective.** Code C13 and C4 0.3, and build the learner and the detector as the baseline note describes.
- **Deliverables, in this order:**
  1. **`contracts/netobs`**, covering C13 0.1 and #538:
     - the records, the framing, and strict decoding with every bound in §10;
     - `coverage.settings` checked against its bounds in the decoder, so the node refuses values outside them;
     - the token grammar and the device-text rules;
     - the citation, including the redaction markers (D4-67 as amended by D4-68 ruling 13);
     - the coverage statement with `coverage.settings`;
     - the baseline document and the two checkpoint documents, as above;
     - `TestWorstObservationFits`, `TestWorstStoredObservationFits` and `TestWorstAlertFits` (C13 §10). The last two pin a C4 event plus its capture at 64 KiB or less;
     - a fuzz target on the decoder.
  2. **`contracts/event` 0.3**: the `network-observation` kind and the `netobs` field, keeping a reader for 0.2.

     Both packages have D6's contract tests before they merge.
  3. **`modules/detection/`**: the learner and the detector, as pure functions over C13 observations, the node's session records and a baseline document. They cover:
     - the exported `fc-classes/1` classification function;
     - the nine rules, with `sa-failed` and the three other baseline-free rules running before acknowledgement (D4-68 ruling 10);
     - coalescing by (rule, destination asset), two records per window (ruling 5);
     - the drop-count key (ruling 4);
     - `own-session-unseen` as #538 defines it before acknowledgement;
     - the frozen draft at the end of learning (ruling 7).

     An import test fails on any network, `syscall`, `os/exec`, store or `modules/ied/...` import.
- **May change:** `contracts/netobs`, `contracts/event`, `modules/detection/`, `docs/phase4/D4-*.md`.
- **Acceptance.** B4 merges on its own unit tests:
  - **Determinism.** The same observations give the same baseline bytes, including across different fold batch splits.
  - **Restore equals uninterrupted.** The run is cut at every checkpoint on a recorded stream on the test clock, and the alert records are compared byte for byte. This covers a crash between an alert's commit and the next checkpoint, with and without a backward clock step, seeding from the last alert seq.
  - **Mutation.** Each rule's condition is mutated by hand-written mutants run in CI, and each mutant is caught. No new dependency.
- **Acceptance (D6, independent), run as GT-PCAP's labelled cases land and before the item gate:**
  - every rule's malicious sample alerts and its near-miss doesn't (R6.3);
  - the benign held-out series raises zero alerts against a baseline learned from the benign training series (R6.2).
- **Exclusions:** no sensor and no capture code. No ML.
- **Reviewers:** D6 for detection accuracy, D2 for protocol reading, D5 for what the node calls, and D3 for the boundary.

#### P4-4-B5 (D5): C5 0.9 and the node's side

- **Objective.** Code C5 0.9, and give the node its sensor intake, store classes, checkpoints, retention consumer, status, the `network_sensor` section and the node's half of the acknowledgement.
- **Deliverables:**
  1. **`contracts/store` 0.9 and its store half in `platform/store`**, with D6's contract tests:
     - two classes;
     - three series;
     - `network-full`;
     - the record-cap and database rules;
     - per-class capture charging (#532 §2). A capture is charged once to each class that cites it. The "still cited by this class?" query is indexed by stream and bounded per step.
  2. **Intake.** The node reads C13 records from a byte stream:
     - strict decoding, `sensor_id`, `seq` gaps, and record types (the channel carries only heartbeats and observations);
     - the `node` object (C13 §5):
       - asset resolution with `ip-ambiguous`;
       - the `platform_session` tie, as above;
       - `evidence_class` from configuration (D1-23);
       - `function_class` and `dnp3_no_sa` from B4's function, where an absent `sa` never sets `dnp3_no_sa`;
     - the heartbeat (C13 §6): counters monotonic within a run, a decrease refused, and a difference event at most once a minute;
     - refusal of `coverage.settings` values outside their bounds;
     - the unresolved budget (D4-68 ruling 1);
     - the first-sight capture stored once and reused by SHA-256 (#532).

     The transport waits for ADR-0009, as above.
  3. **The learner and detector consumers**, with their checkpoint series. The learner is retired at acknowledgement, with its C8 record written first (ruling 7). The node builds each alert's capture from the first-sight captures it holds (C13 §7.1), in the same form, so a byte-identical one is stored once, and charges it to the alert class.
  4. **The retention consumer** when there is no alert forward target (ruling 6), writing its C8 records as #534 §2.2 sets out: the `created` record at creation and again on re-creation, a move only when the cutoff advances past an alert, and nothing written while stalled. It takes separate seams for the wall clock and the monotonic clock, so that D6's clock-step test can drive them apart.
  5. **`network-full`, with per-key drop counts**, in status and in `intake.drop-counted` (ruling 4), and with the top-streams detail (#532 §7 step 4).
  6. **The `network_sensor` section.** With it absent, nothing item 4 owns runs, and nothing else changes. It carries:
     - the load-time floors: the alert floor, the observation floor, and the configuration class's 9 MiB of network terms;
     - `network-baseline-no-room` at item 3's ceiling (#532 §4, §8).
  7. **The node's half of the acknowledgement**, calling D3's functions from B3:
     - the accepted file read once;
     - the adoption checks (#534 §1);
     - `policy.apply` written before any decision under a new key-kind digest, failing closed (ruling 9);
     - `config.baseline_recorded` and `config.baseline_acknowledged` with kind `network` (#534 §2.1);
     - admin replies serialized where the node applies an acknowledgement (D5's note on #534).
- **May change:** `contracts/store` (as approved), `platform/`, `cmd/otsec/`, `docs/phase4/D5-*.md`.
- **Note:** the sensor's supervision tests go in their own package, because `platform/node`'s Windows test step is near its budget.
- **Acceptance (D6, independent):**
  - No committed observation, alert or checkpoint is lost across a SIGKILL at each commit point, and a record in flight shows as a counted `seq` gap.
  - **The flood.** No SER or Syslog record is lost. Their throughput during the flood is at least 90% of the same job's run without it; the margin is D6's, revised with real data. Every refused observation is counted under its reason, and the flood's legs give ruling 1's outcomes.
  - The refused-learner-checkpoint path goes from `network-baseline-no-room` to `network-full`, with the drops counted (#535).
  - D3's decoy case (AP-36 (3)), and the retention clock-step case.
  - The "not yet seen" status for an enrolled asset commits no alert record.
- **Reviewers:** D6 for reliability, D3 for the trust boundary (deliverable 7 above all), and D4 for the detector's calls.

#### P4-4-B3 (D3): C7 0.10, C8 0.12 and the acknowledgement path

- **Objective.** Code C7 0.10 and C8 0.12, and let a person acknowledge a network baseline and its authorized writers.
- **Deliverables:**
  1. **`contracts/authz` 0.10 and `contracts/audit` 0.12**, with their schemas and goldens.
  2. **The collector accepts `node.network_baseline_ack`**, a separate admin kind that no existing key gains silently (ruling 8). It sets `keys_digest` and `keys` on every accepted 0.10 reply (#534 §1.1).
  3. **The adoption checks as pure functions in `modules/security/`** (for example `modules/security/netack`), which D5 calls from the node:
     - `Adopt(fileBytes, draft, reply)`: the canonical check, both digests, the draft's sequence, and byte-for-byte equality apart from `authorized_writers` (#534 §1);
     - `NeedsGrantRecord(lastDigest, reply)`, for `policy.apply` at first use (ruling 9).

     An import test refuses any store or network import.
  4. **A library function that builds the accepted document**, since the product has no admin client yet. It builds the document from the frozen draft and the writers, in C13's canonical encoding. It returns the bytes to show, with `baseline_digest` and `draft_digest` computed over those same bytes (HR-14). The test helpers use it. A client binary or UI that shows the bytes is a later brief. Until then, HR-14 holds only in tests, and D3 records that under AP-36 (1).
- **May change:** `contracts/authz`, `contracts/audit`, `modules/security/`, `docs/threat-model.md`, `docs/phase4/D3-*.md`.
- **Acceptance (D6, independent):** every test in #534 §3, including T1 to T5. Among them:
  - A key holding only `node.baseline_ack` is refused for kind `network`, and the reverse case is refused too.
  - A document that differs from the draft in anything but `authorized_writers` is refused.
  - The chain shows `policy.apply` before the first network acknowledgement under it, and a forced write failure blocks adoption. This runs once D5's deliverable 7 is in.
- **Reviewers:** D6, D5 for the node's side, and D4 for the baseline document.

#### P4-4-B6 (D6): GT-PCAP, the contract tests and the node-side runs

- **Objective.** Finish GT-PCAP's labelled cases, and verify everything above before the sensor exists.
- **Deliverables:**
  1. **Contract tests** for C13, C4 0.3, C5 0.9, C7 0.10 and C8 0.12, ready before each package merges.
  2. **GT-PCAP's labelled cases**, with their label files:
     - the R6.3 malicious samples and near-misses for all nine rules;
     - the `sa-failed` case;
     - an aggressive-mode operate (g120v3 with g120v9), which gives no `dnp3_no_sa` and no alert;
     - an operate with its response removed;
     - a Modbus 7Dh from a master authorized only to read, which alerts `unauthorized-write`;
     - the cookie and form-login cases, including a server-side value that can't be placed;
     - the off-default ports;
     - the R6.2 held-out benign series.

     Labels come from tshark, never from the product.
  3. **A test-only C13 source** under `tests/` that turns GT-PCAP labels into C13 records. It drives the node's intake through a real byte stream, so the node-side checks run before any sensor exists. It is never linked into either binary.
  4. **The agreed cases beyond the R6.3 pairs**, run at intake level through the test source until the sensor exists:
     - the spoofing-flood test, with its unresolved legs and the leg that mimics a known pair. It decides ruling 1's outcome before the gate;
     - AP-33's checks: the key search for every test secret, and redaction matched to the `secret-slot` rows, with the either-side fail-closed cases;
     - the end-to-end kill and restart on the offline path, comparing the alert set (note §3);
     - the DNP3 pending cases: a reused sequence number (`dnp3_seq_reused`), the challenged exchange whose function 32 reply shares the sequence number (#538), and an overflow at `max_pending_dnp3` = 256 (`dnp3_pending_overflows`);
     - AP-35: a second connection inside the window alerts, and an attacker's connection made first makes the platform's own connection alert;
     - the canary before acknowledgement, including "not yet seen" (#538).
  5. **The C-11 rig**, prepared: the namespaced veth pair, with its negative control. It runs once the sensor exists.
- **May change:** `tests/`, `docs/verification.md` (plans and wording only), `docs/phase4/D6-*.md`, `handoffs/D6-*`, `.github/workflows/a6-gt-pcap.yml`.
- **Evidence class.** Every result from the test source is `simulated` and marked as running without a sensor. R6.2 and R6.3 results from it count toward the gate only once rerun on the real sensor. They are not V-M6 evidence.
- **Acceptance:**
  - D4 and D2 accept each label file.
  - `a6-gt-pcap` is green, with the pinned tshark and every derived capture's hash checked.
  - The C-11 rig's negative control captures frames, which shows the rig can see a transmitting interface.
- **Exclusions:** no product code. No capture from a real network. No credential except the test values made for the recording (D2-5). The test source is never linked into either binary.
- **Reviewers:** D4 for the labels, D2 for protocol reading, D5 for the node runs.

#### P4-4-B2 (D2): the C2 revision for AP-35

- **Objective.** Tie the platform's known flows to one connection (D4-68, carried to C2).
- **Deliverables:**
  1. **A C2 0.9 proposal**, with D5's and D3's review:
     - `local_addr` and `connected_at` in `SessionFacts`;
     - the GetNext code;
     - `ended_at` bounded to 9 fractional digits;
     - the collector refusing to load when two enrolled assets share one host:port.
  2. After D1 approves it, the code in `contracts/adapter`, the adapters and the collector, with D6's tests. The collector fills in `local_addr` for SNMPv3 sessions, or passes it through the `snmpv3` connection interface, because the socket is the collector's. The host:port refusal goes where the collector loads its configuration.
  3. **If the owner places the DNP3 SA specification in `reference/`,** confirm `sa-failed`'s codes and the g120v7 layout in a C13 note.
- **May change:** `contracts/adapter`, `modules/ied/`, `modules/security/collector/` (for the two collector changes in deliverable 2 only), `docs/phase4/D2-*.md`.
- **Reviewers:** D6, D3 for the collector, D5 for the node, and D4 for the known-flow tie.

#### Order

1. Contract code comes first, each package with D6's contract tests: `contracts/netobs`, `contracts/event` 0.3, `contracts/store` 0.9, `contracts/authz` 0.10 and `contracts/audit` 0.12. The C2 0.9 proposal goes beside it.
2. Then, in parallel:
   - D4's detector;
   - D5's node side;
   - D3's acknowledgement functions, then D5's wiring of them;
   - D6's labelled cases and test source.
3. The node-side runs go over the test source as soon as D5's intake and D4's detector are in.
4. The sensor brief follows the owner's choice on ADR-0009. V-M6, R6.4's latency and C-11 run only on the real sensor.

The item 4 exit gate is set in the sensor brief. It holds every criterion the Stage A brief listed, and a brief may not lower them.

## After #611: the verification matrix's status (issued 2026-11-11, D4-82)

### P4-D6-M1 (D6): the Status column of the verification matrix

- **Objective.** The matrix in `docs/verification.md` says `defined` on all 57 rows, and it has no row for R1.6 or R1.7. `docs/requirements.md` now states a status for each requirement (D4-81), which D1 read from D6's status tables. Give each matrix row D6's own status, so that the two files agree and the requirement statuses rest on D6's record.
- **Inputs.** D6's status tables in `docs/verification.md` ("Phase 2 slice status", "Phase 3 status", and the two Phase 4 gate tables), its findings log, the tests themselves, the six exit reports, and the legend of `docs/requirements.md`.
- **Deliverables:**
  1. **A short legend for the matrix's Status column.** Each value says what ran and at which evidence class. No value reads as hardware evidence.
  2. **A status for each of the 57 rows,** naming the table row, finding or test it rests on.
  3. **Rows for R1.6 and R1.7,** each with a criterion. R1.7 is a standing rule: say how it is checked (the unsupported-claim check), and do not name a test that does not exist.
  4. **The line that reconciles V-M8's "9 of 9"** with the item 3 exit's "12 of 12" (D6 on #611).
  5. **In the report to D1:** every row where D6's status and the status in `docs/requirements.md` disagree under D4-81's legend, with the reason. D6 does not edit `docs/requirements.md`.
- **May change:** `docs/verification.md` only.
- **Acceptance:**
  - Every status names its source, and none claims more than the source records.
  - No criterion, threshold, HW value or Slice value changes.
  - `records-auditor` finds no reference that fails.
  - For each `verified` row of `docs/requirements.md`, either a matrix row supports it or D6 has named it as a disagreement.
- **Exclusions.** No test is run, and none is written. No criterion is reworded or lowered. No status for an item 4 row goes above what its tables hold: V-M6 has not run.
- **Risk.** A status copied from an exit report, or from `docs/requirements.md`, would make the two files circular. Work from the tests and the status tables.
- **Branch:** `agent/verification-matrix-status`.
- **Reviewers:** D1. `records-auditor` checks the PR first.
- **Extended on 2026-11-11 (D4-82).** D6 also corrects two lines of the same file to what is true: the opening "Status" paragraph, and the P3 row of the Principles table. No criterion changes.
- **Ruling on 2026-11-11 (D4-82).** A row is `e2e` only when its run used the ground truth that its criterion names. Where a criterion's HW value is `P` or `Y`, the ground truth for this purpose is the criterion's form against a simulator, a documented example or a synthetic series, as the matrix's legend says: the device itself stays owed at any status.

## After the owner's go-ahead of 2026-11-11 (D4-83)

Each brief below is worked in its own worktree. Each role reads CLAUDE.md, `HANDOFF.md`, its own agent file and the files its brief names before it starts. Where a brief lets a role change a path that it does not own, D1 authorizes that change by the brief, for what the brief names and no more. Common rules: the repository is public; stage by explicit path; never force-push; no contact with any device or network; nothing is installed on the owner's PC; a failing job is re-run at most once and a failure is a finding, not a flake.

### P4-4-S1 (D4): the engine and the capture path under option (a), from evidence

- **Objective.** Fill the `unknown` cells of ADR-0009 that a GitHub-hosted Windows runner and primary documents can fill, so that D1 and D4 can choose the engine and the owner can answer the Npcap question with the real terms in front of them. It builds no sensor.
- **Deliverables:**
  1. **E-D4-01, second part,** in `modules/telemetry/experiments/sensor-windows/` and the dispatch-only `.github/workflows/d4-sensor-eval.yml`, on `windows-2025`: Suricata's official Windows build decoding the public captures and GT-PCAP offline, pinned by URL and SHA-256 from the vendor's page, and whether it starts with no Npcap installed; whether an official Zeek binary for Windows exists, from primary sources; the (a′) pipeline, `pktmon` to pcapng to the engine, with packets counted at each stage. A row that did not run is `unknown`.
  2. **Npcap's terms and prices** from the vendor's own pages, each with its URL and the date read. An unreachable page stays `unknown`.
  3. **ADR-0009's evidence updated,** each new cell with its evidence class and run URL, and D4's provisional view rewritten for option (a). The Status line and the decision are D1's.
  4. **A findings note,** `docs/phase4/D4-sensor-engine-eval.md`, naming what still needs a lab machine.
- **Inputs.** `docs/decisions/ADR-0009-passive-sensor.md`, D4-66 to D4-68 and D4-78, and the experiment's own folder and workflow.
- **May change:** `modules/telemetry/experiments/sensor-windows/`, `docs/phase4/D4-*.md`, and, authorized by D1 here, `.github/workflows/d4-sensor-eval.yml` and `docs/decisions/ADR-0009-passive-sensor.md` (evidence and D4's view only).
- **Acceptance.** Every new claim has a run URL or a cited source with its date. The workflow stays dispatch-only, pins every download by SHA-256 and checks the hash before it runs anything it downloaded.
- **Exclusions.** No sensor and no product code. No Npcap install anywhere, the runner included. No capture of a real network: `pktmon` captures only the runner's own traffic, and the workflow reports counts, not the capture. No binary and no installer is committed or uploaded as an artifact. Where the vendor publishes no hash for a download, the SHA-256 of the first download is recorded with its URL and date and pinned from then on, and the record says that it is a first-use pin. No change to `ci.yml`.
- **Branch:** `agent/telemetry-sensor-engine-eval`. **Reviewers:** D6 (testability), D3 (the boundary and the downloads), D7 (the licence rows).
- After this brief's evidence the owner chose option (b), and D4-78's choice of option (a) is superseded (D4-85). The same branch then carries ADR-0009's decision.

### P4-D7-1 (D7): `docs/release.md`, the first inventory

- **Objective.** State what `cmd/otsec` and `cmd/otsec-collector` contain today and under which licences, from primary sources, so that every later toolchain or dependency change has a record to update, and the licence duties of option (a) are known before anything is shipped.
- **Deliverables, all in `docs/release.md`:**
  1. The modules linked into each binary, with version and `go.sum` hash, and the Go toolchain and standard library, derived by commands the file states.
  2. Each component's licence, read from the component's own files, with the file's SHA-256.
  3. What each licence asks of a distributor, and whether the repository does it today. An unmet duty is listed, not fixed.
  4. The third-party programs of option (a), not shipped today (Suricata, Zeek and the ICSNPP packages, Npcap): what shipping each would require, from its licence text.
  5. A list of what does not exist yet: signing and the key's holder, the SBOM's format, the update package's contract, the anti-rollback floor, and the record of which versions upgrade and roll back together. No design.
  6. The one check that shows the file and `go.sum` disagree, described for D6 to turn into a test later.
- **Inputs.** `go.mod`, `go.sum`, the module cache, the Go distribution's own files, the threat model's TB9, AC-9, AP-10, SC-13 and AP-30, and ADR-0009's licence rows.
- **May change:** `docs/release.md`, `docs/phase4/D7-*.md`.
- **Acceptance.** Every licence statement names the file it was read from and that file's SHA-256. The inventory can be regenerated by the stated commands, and D7 ran them. The file is labelled `desk`.
- **Exclusions.** No change to `go.mod`, `go.sum`, a workflow, `deploy/` or code. No key is made. No SBOM file is generated into the repository. Nothing is called compliant or release-ready.
- **Branch:** `agent/release-inventory`. **Reviewers:** D3 and D6.

### P4-D6-H5 (D6): the closing legs for R4.1, R4.6, R4.7, R8.6 and R8.8

- **Objective.** Run each of the five criteria on the real binaries against the ground truth it names (D4-82's ruling), and find out whether the product passes.
- **Deliverables:**
  1. The node forwards to a stock rsyslog over RELP with mutual TLS and the durable acknowledgement, and rsyslog's own output is reconciled against the simulator's rows (R4.6).
  2. V-S6's interruption run, with its kills, against that rsyslog (R4.7, R8.6).
  3. V-S9 on its named ground truths: rsyslog as the upstream, and a direct read of the store showing that nothing unforwarded was evicted (R8.8). If no read-only way to read the store exists, D6 reports it and adds no product code.
  4. A framing fault and a malformed message sent to the real binaries, each stored raw and flagged, with no message lost (R4.1).
  5. One mutant for each new test, never committed.
  6. New `integration-long` matrix entries in `ci.yml`, with the packages they install and their versions printed.
- **May change:** `tests/integration/`, `tests/security/`, `docs/phase4/D6-closing-legs.md`, and, authorized by D1 here, `ci.yml` for those entries. Not `docs/verification.md`: the status cells follow in a later PR, after the legs pass on `main`.
- **Inputs.** The matrix's legend and the five rows' cells in #613, V-S6's and V-S9's criteria with their ground truths, and D4-82.
- **Acceptance.** Each leg is green on the PR's head, or red for a reason reported as a finding. A product failure is a result: the test is not loosened, and no product code changes. **A failing leg is never removed, skipped or marked as an expected failure.** If the product fails, the PR stays open with the leg red, D6 writes the finding in `docs/phase4/D6-closing-legs.md` and reports it to D1, and the owner of the code fixes the product in its own PR. The oracles are rsyslog's own output and the store's contents, never the product's code or D6's own receiver.
- **Exclusions.** No product code. No lowering of any criterion. Loopback only. No new CI job outside `integration-long`'s matrix.
- **Branch:** `agent/verification-closing-legs`. **Reviewers:** D4, D5 and D1.

### P4-PC-1 (D5 and D6): the six tests that pass only on a CI runner

- **Objective.** `go test ./...` passes on a Windows machine that is not elevated, not on UTC, and holds `reference/`, `tools/` and `.claude/worktrees/` inside the checkout, with nothing left behind, and each test still fails when it should (D4-83's first local run).
- **D5's half** (`agent/platform-pc-run-fixes`): the test that formats a C7 time from a local time, after checking that no product path does the same; the `nodeconfigtest` helper, so that a test which needs elevation and skips leaves no folder its cleanup cannot remove. The tests already skip when not elevated, and already fail instead when `GITHUB_ACTIONS` is `true` or `OTSEC_REQUIRE_ELEVATED` is set; both conditions stay. **May change:** tests and test helpers under `platform/` and `cmd/otsec/`. **Reviewers:** D6 and D3.
- **D6's half** (`agent/verification-pc-run-fixes`): every test that walks the repository tree, with one stated rule for what a walker skips and a test of that rule. The rule is anchored at the repository root, and an unreadable folder anywhere else still fails the test. **May change:** `tests/` (not `tests/integration/slice/`), and, authorized by D1 here, the walk's skip rule in `contracts/advisory/testkeys_test.go`, a C11 test that D3 drafted. **Reviewers:** D3, D5 and D1.
- **Inputs.** D4-83's account of the first local run, and `HANDOFF.md`'s section on the project folder.
- **Acceptance.** On the owner's PC, not elevated, the affected packages pass, or skip the elevation-only tests with their message, and no folder is left in the temp directory. Each fixed test fails again when its fix is reverted or its rule is broken. All nineteen `ci` jobs and `govulncheck` are green, and on CI the elevation tests still run.
- **Exclusions.** No weakening of what any test asserts. No elevated run.

### P4-D4-F26 (D4): the forwarder's rsyslog tests run in CI and cannot skip there (issued 2026-11-11, D4-84)

- **Objective.** The three tests of `modules/telemetry/forward/rsyslog_test.go` run on every pull request in the Linux `go` job, against the `rsyslogd` that Ubuntu's packages install, and fail if rsyslog is missing. Then find out whether the forwarder passes them (F-026).
- **Inputs.** D6's diagnosis on #619 (`4776b0da` and `1a9439f3`), and how `tests/integration/slice` starts a stock rsyslogd.
- **Deliverables:**
  1. The set-up fixed, so the installed `rsyslogd` starts under the runner's AppArmor profile, or a copy of it does, with the test saying which and checking the copy against the installed binary.
  2. In the Linux leg of the `go` job: `rsyslog` and `rsyslog-relp` installed with their versions printed, and `OTSEC_RSYSLOG_REQUIRED=1` for the `go test` step. `fail-fast: false` on the matrix.
  3. The result. If the forwarder fails a test, that is a product finding: D4 stops, loosens nothing, and reports to D1.
- **May change:** `modules/telemetry/forward/rsyslog_test.go`, and, authorized by D1 here for those lines only, `.github/workflows/ci.yml`.
- **Acceptance.** Every check green on the PR's head, with the Linux `go` log showing each of the three tests' `--- PASS`. With rsyslog absent and the variable set, the tests fail.
- **Exclusions.** No change under `tests/`. No weakening of what the tests assert. A failing test is never skipped, removed or marked as an expected failure.
- **Risk.** A copy of the binary runs outside the vendor's AppArmor profile, and the Linux `go` job's rsyslog is a newer build than the one the closing legs use. Both are stated with the result.
- **Branch:** `agent/telemetry-rsyslog-tests-run`. **Reviewers:** D6 and D5.
- This brief was given to D4 at about 13:30Z on 2026-11-11 and written here afterwards, in D4-84's PR.

## Phase 4 item 4, second part: the sensor under option (b) (issued 2026-11-11, D4-86)

The owner chose option (b) on 2026-11-11 (D4-85): a separate Linux machine at each site runs the engine and feeds the node. ADR-0009 records the decision and what it commits the project to. This part covers the evidence for the engine, the contracts for the link between sensor and node, and the test rig (CLAUDE.md §5.1, stages A and B). **No sensor code, no dialer and no enrolment code merges until D1 approves the link's contracts.** **And nothing that feeds the node's intake merges before F-027's couplings, F1 to F11, are closed** (`docs/verification.md`; `docs/phase4/D5-sensor-node.md` §1.0; D4-87, D4-88). *Since D4-96: such code may merge unwired, reached only from tests, and the product wiring waits for the last owed test.* The implementation briefs follow that approval, as the third part.

Common rules, beside those of every Phase 4 brief:

- Nothing captures traffic on a real network. Every capture is a public one, a GT-PCAP one, or one recorded from the project's own simulators. Every interface is a virtual one in a network namespace on a CI runner.
- The sensor never transmits on its monitoring interface (C-11), and nothing scans or probes (P1).
- No contact with any device, and no lab machine. What needs a lab machine becomes an H-row that D6 writes and nobody runs without the owner's authorization.
- On the owner's PC: no test package in full that holds a listener off loopback, tests by name only, and nothing installed (`HANDOFF.md`). These briefs need no local run: their test path is GitHub Actions.
- Each role reads CLAUDE.md, `HANDOFF.md`, its own agent file, ADR-0009 and D4-82 to D4-86 before it starts. Where a brief lets a role change a path it does not own, D1 authorizes that change by the brief, for what the brief names and no more.

**What already exists** (read on `main` on 2026-11-11, `desk`): the node's intake `ServeSensor` reads any byte stream with C13's framing and assumes that its caller authenticated the peer; `sensor-unreachable`; the hold for the node's own sessions; the two network store classes; the detector, which runs on the node. **What does not exist:** a sensor program, an engine on a sensor host, enrolment or a credential for a sensor, a TLS dialer or listener for C13, sensor fields in the node's configuration, more than one sensor for a node, an update path for the sensor, and every test rig in D6's GT-PCAP plan §5 and §6.

### P4-4-S2 (D4): E-D4-03, the engine on Linux over GT-PCAP

- **Objective.** ADR-0009 names Zeek as the provisional engine. Produce the run that lets D1 approve it or turn the choice: Zeek on Linux, with and without the ICSNPP-DNP3 and ICSNPP-Modbus packages, over the labelled captures.
- **Inputs.** E-A4-01 and E-D4-02 (`modules/telemetry/experiments/`), GT-PCAP and its labels (`tests/fixtures/network/gt-pcap/`, `tests/integration/gt_pcap/`), D6's plan, D2's review of #618 (what each SEL family puts on the wire), D7's `docs/release.md` §4 (written under option (a); its readings of Zeek's and ICSNPP's licences still apply).
- **Deliverables:**
  1. **A dispatch-only workflow and experiment folder** under `modules/telemetry/experiments/`, offline, on a Linux runner. It runs a pinned Zeek, once stock and once with the two ICSNPP packages, over: GT-PCAP's 19 DNP3 captures (17 labelled cases, and the training and held-out series), of which the five `dnp3-sa` cases hold group 120 objects (`dnp3-sa`, `dnp3-sa-failed-outstation`, `dnp3-sa-failed-before-ack`, `dnp3-sa-failed-unauthorized` and `dnp3-sa-failed-master`); the two cases that D6 adds first under P4-4-R1, DNP3 on a moved outstation port and DNP3 over UDP, which GT-PCAP does not hold yet; the 9 PRP pairs; and the public captures. Suricata runs over the same set, with and without `stream.midstream=true`, as the comparison.
  2. **A table per engine and configuration,** against GT-PCAP's labels, which come from tshark and not from an engine: per case, whether the protocol, the function and the service are recorded; whether DNP3 group 120 is visible per session; whether DNP3 and Modbus are found on a moved port; DNP3 over UDP; what the engine logs of SNMPv3's header fields and of Telnet, FTP and HTTP. A row that did not run is `unknown`.
  3. **Pins:** the engine images or packages and each ICSNPP package by version and hash, with the upstream signature checked where one is published, and a first-use pin called a first-use pin. `zkg` may fetch in the experiment; say in the note that a sensor may not fetch at run time (AP-31), so the packages must be carried.
  4. **A findings note** `docs/phase4/D4-engine-linux-eval.md`, and ADR-0009's evidence updated with the run. D4 states its recommendation; the ADR's engine line changes only on D1's approval in review.
- **May change:** `modules/telemetry/experiments/`, a new dispatch-only workflow under `.github/workflows/` (authorized here), `docs/decisions/ADR-0009-passive-sensor.md` (evidence and D4's view), `docs/phase4/D4-*.md`.
- **Acceptance.** Every claim has a run URL and its evidence class (`CI-Linux`). The workflow is dispatch-only, has `permissions: contents: read`, uploads no binary and no capture, and checks every pin before it runs what it fetched. The table's pass conditions are D6's, from the labels, and D6 commits them before the counted run, with the two new cases. **The result is evidence for the engine choice. It is not V-M6 evidence:** V-M6 runs on the real sensor.
- **Exclusions.** No sensor and no product code. No change to `ci.yml`. No capture of a real network.
- **Risk.** Offline decoding of files is not live capture on a SPAN or TAP port, and a hosted runner is not the sensor host. Both stay `unknown` and are named.
- **Added by D4-87, from the reviews of #625:** a pipe case, in which the engine reads its capture from a pipe with no network, because the sensor's three-process shape rests on it and the first harness reads files (D7); the judge takes a Suricata event's sender from the flow record, and leaves labelled server ends out of the wrong-service rule (D6). These go in a follow-up to #625. A dispatch before that follow-up merges is a rehearsal and is labelled so; the counted run is dispatched after it.
- **Branch:** `agent/telemetry-engine-linux-eval`. **Reviewers:** D6 (the pass conditions), D2 (the protocol reading), D7 (the pins and licences).

### P4-4-L1 (D3): the trust design of the link, and the sensor host in the threat model

- **Objective.** Fix, before any code, how a sensor on another machine is trusted by the node and what it may hold, and bring the threat model in line with option (b).
- **Inputs.** ADR-0009, TB6, AP-30 to AP-36, SC-11, SC-14, SC-19, HR-19, HR-20, D5's note `docs/phase4/D5-sensor-node.md` (§1(b), §2), C13's note, C7 and C8 as they stand, and D3's and D5's reviews of #618.
- **Deliverables:**
  1. **A design note** `docs/phase4/D3-sensor-link.md` that fixes:
     - **the credential:** one key per sensor, made on the sensor and never exported, and what the node holds;
     - **enrolment with no trust on first use:** both ends pinned out of band by an admin-signed, audited request, with the C7 kind and the C8 actions it needs;
     - **binding:** the node's configuration names the sensor's address, key and `sensor_id`, and a record under any other `sensor_id` is refused with an alarm; one compromised sensor cannot speak as another;
     - **revocation:** it closes the link at once; records already stored are kept and marked, later ones are refused, and the network baseline is acknowledged again;
     - **replay and resume:** what C13's channel must carry so that a replayed, re-ordered or cloned stream is refused, and so that sequence and resume survive a re-image of the sensor;
     - **direction:** the node opens the link and gains no inbound port; the link carries the sensor's C13 records and the node's acknowledgements, and no command and no configuration to the sensor;
     - **secrets on the sensor:** the sensor holds no platform credential, and no unredacted secret is at rest or sent: the ring, the engine's own logs, temporary files, swap and core dumps. A slot that cannot be placed fails closed and is counted (D4-67, D4-68 ruling 13);
     - **the management side of the sensor host:** who may log in and how, physical custody, and the update path with AP-10's three refusals, each stated as a requirement on the host and marked as not built. AP-31 is proposed and was written for the node: say whether it covers the sensor host, including its rule that nothing is fetched at run time (D7 on #618).
  2. **The threat model updated** (`docs/threat-model.md`): TB6 and AP-30 to AP-34 read for a sensor on another host; HR-20 closed by D4-85, to reopen if option (a) or (c) does; a new **HR-21** for the sensor host (its image and patching, management access, custody, TAP or SPAN); and AP-32 (1) stated plainly: against a compromised sensor host, only a TAP, or the switch refusing ingress on the mirror port, keeps it from sending.
  3. **Proposals, not code,** for the C7 and C8 additions, for D1's approval with D4, D5 and D6.
- **May change:** `docs/threat-model.md`, `docs/phase4/D3-*.md`. No file under `contracts/` in this brief.
- **Acceptance.** Each rule names the attack path it answers and the test that would show it (for D6's rig). Nothing is written as built. D5 confirms that the node can do what the note asks of it, and D4 that the sensor can.
- **Exclusions.** No code. No change to a contract's text or version. No decision on the sensor host's hardware or operating system, which D1 brings to the owner.
- **Branch:** `agent/security-sensor-link`. **Reviewers:** D5, D4 and D6.

### P4-4-L2 (D4): C13 0.2, the channel over a network link

- **Objective.** Revise C13's channel for a link between two machines, as ADR-0009 says, without changing what an observation is.
- **Inputs.** `docs/phase4/D4-c13-netobs.md` and `contracts/netobs/`, D3's note from P4-4-L1 (its rules are the requirements), D5's review of #618 and its note, and the lesson of C-04 and E-01 on acknowledged delivery.
- **Deliverables:** a written proposal for `otsec.netobs/0.2`, with its reader for 0.1, that covers:
  1. the transport under (b): C13's framing inside mutual TLS on a connection that the node opens;
  2. acknowledgement of the committed sequence number, resume after a break, and a bound on how late a record may arrive, with what the node does past it;
  3. what binds a stream to one sensor and one run, so that replay and a cloned sensor are refused (from P4-4-L1);
  4. the sensor's buffer while the link is down: how much, for how long, and what is counted when it overflows (D5's note leaves this to D4);
  5. time: the sensor host's clock in each record and heartbeat, so that the node can check the skew. The proposal may add clock fields. It does not define R6.4's latency: that measure is D6's, the alert's time minus the triggering frame's send time (GT-PCAP plan §5);
  6. the wording left over from an on-node sensor: the local pipe, `drops_driver` in `pktmon` terms, and the Windows binding read in `interface_check`, each replaced by its Linux `AF_PACKET` meaning;
  7. the PRP stage's missing pieces: `prp_window_ms` in the coverage settings and the bounds table, and a counter for a "duplicate" that is not byte-identical apart from the LAN ID (D4-69);
  8. a signal for a sensor that heartbeats but is blind (flat packet counters, D4-74), so the node can raise `sensor-blind`.
- **May change:** `docs/phase4/D4-c13-netobs.md` and a proposal file `docs/phase4/D4-c13-0.2-proposal.md`. The code in `contracts/netobs` changes only after D1 approves the proposal, under the third part's brief.
- **Acceptance.** Every change bumps the minor and keeps a 0.1 reader. Each clause says which of D3's rules it meets. D6 can write a contract test for each clause from the text alone.
- **Exclusions.** No change to what an observation, a citation or a coverage statement means. No change to how any criterion in `docs/verification.md` is measured. No code.
- **Order.** After P4-4-S2, and with P4-4-L1's note in hand. D1 started it before S2's result (D4-87): see "Order" below.
- **Branch:** `agent/telemetry-c13-link`. **Reviewers:** D3, D5, D6 and D2.

### P4-4-L3 (D5): the node's side of the link

- **Objective.** Say what the node must become to dial a sensor on another machine, and mark what was written for a sensor on the node as history.
- **Inputs.** `docs/phase4/D5-sensor-node.md`, `platform/node` and `platform/sensorlink` on `main`, D5's review of #618, D3's note from P4-4-L1 (`docs/phase4/D3-sensor-link.md`), and the reviews on #624. Added by D4-87, from D6's review of `f9d3a1d1`: a bound on `sensor.coverage-gap` events and on stalled handshakes, so that a sensor cannot fill the platform class, with the test named; and the node's read of the audit chain at start is conditional today (it is skipped when there is no event baseline), so an unreadable or future-dated time must hold the cap on `sensor.link_refused` and never fail the start.
- **Deliverables:** `docs/phase4/D5-sensor-node.md` revised for option (b), as a design for D1's approval:
  1. the mutual-TLS dialer with backoff, and the node's outbound firewall rule to the sensor's one address;
  2. the `network_sensor` configuration: address, trust anchor, credential and permitted peer, and whether a node has one sensor or several (a PRP network may need one for each LAN), with what each choice costs in the intake, the store classes and the baseline;
  3. enrolment and revocation records, and an expiry alarm for the sensor's certificate;
  4. the clock-skew check on each heartbeat, with its bound and its alarm;
  5. records that arrive late after an outage: how the hold for the node's own sessions waits for the sensor's backlog, so that `own-session-unseen` does not fire falsely;
  6. retiring and replacing a sensor, so that its streams keep a consumer and are pruned;
  7. `sensor-blind`, beside `sensor-unreachable`;
  8. the rule that a sensor failure, or a flood from it, must never affect SER or Syslog collection, with the test that would show it. The separate store classes exist; no flood over a network link has run (D3 on #618);
  9. the sections written for a pipe and a service SID, marked as history.
- **May change:** `docs/phase4/D5-*.md`.
- **Acceptance.** Each item names the code on `main` that it changes and the test that would show it. Nothing is written as built.
- **Exclusions.** No code. No change to C5's classes or quotas in this brief: a need for one is reported to D1.
- **Branch:** `agent/platform-sensor-link`. **Reviewers:** D3, D4 and D6.

### P4-4-R1 (D6): the rig for the sensor's tests

- **Objective.** Build, before the sensor exists, the rigs that V-M6, R6.4 and C-11 need, so that the sensor is tested by something that was written first.
- **Inputs.** `docs/phase4/D6-gt-pcap-plan.md` §2, §5 and §6, `docs/verification.md` (V-M6, C-09, C-11, H-06, R6.1 to R6.7), GT-PCAP, D6's review of #618, and the rules in P4-4-L1 as they land.
- **Deliverables:**
  0. **First, because P4-4-S2 waits for them: two GT-PCAP cases with their labels,** DNP3 on an outstation port other than TCP 20000, and DNP3 over UDP (the plan's §2B). Today the outstation listens only on TCP 20000, and `dnp3-known-master-new-port` moves the master's source port (D2 and D6 on #618).
  1. **The veth rig:** a pair of virtual interfaces across two network namespaces on a Linux runner, with a timed replayer on one end, for R6.4's latency.
  2. **The C-11 rig:** zero frames from the monitoring interface over the whole GT-PCAP replay and the sensor's start and stop, with its negative control, a deliberately misconfigured interface that must show frames. It includes a sender that uses `PACKET_QDISC_BYPASS`, so that an nftables egress rule is tested against a path that may skip it.
  3. **The test-only C13 source,** which turns GT-PCAP's labels into C13 records over a real byte stream. It is never linked into either binary.
  4. **The checker** that compares a product's records with the labels: the pass conditions for V-M6, written from `docs/verification.md` and not from an engine's output.
  5. **Cases with no plan yet, planned here and built where the rig allows:** `CAP_NET_RAW` dropped after the socket opens; a link cut and resumed; a revoked sensor credential refused and alarmed; no inbound port on the node; the spoofing flood; AP-33's key search over the sensor's disk and the link's bytes.
  6. **H-rows, written and not run,** for what only a lab machine can show: a real NIC on a SPAN or TAP port, VLAN tags under NIC offload, PRP live on both LANs, HSR, and the 24 h run (H-06).
- **May change:** `tests/`, `docs/verification.md` (plans and H-rows), `docs/phase4/D6-*.md`, `.github/workflows/a6-*.yml` and, authorized here, new `integration-long` entries in `ci.yml` for the rigs' own self-tests. `tests/fixtures/network/` is D4's path: D1 authorizes the two new GT-PCAP cases and their labels there, and D4 accepts each label file. A PR that touches GT-PCAP also needs `a6-gt-pcap` green.
- **Acceptance.** Each rig has a self-test that fails when the rig is broken: the negative control shows frames, the replayer's timing is checked against its own clock, and the checker fails on a planted wrong record. Evidence class `CI-Linux`.
- **Exclusions.** No product code and no sensor. No real NIC of a runner as a monitoring interface. No lowering of any criterion.
- **Branch:** `agent/verification-sensor-rig`. **Reviewers:** D4, D5, D3 and D1.

### P4-4-L4 (D3): the note and the threat model amended for C13 0.2, and the two contract additions (issued 2026-11-11, D4-87)

- **Objective.** Bring D3's note and the threat model in line with the channel and the node's side as reviewed, and write out the C7 and C8 additions, so that D1 can approve the link's contracts as one set.
- **Inputs.** `docs/phase4/D3-sensor-link.md` and `docs/threat-model.md` on `main`; C13 0.2 as merged (`docs/phase4/D4-c13-0.2-proposal.md`, #627, `624beb58`); the node's side as merged (`docs/phase4/D5-sensor-node.md`, #628, `d06fdb86`); D1's rulings on both PRs; D3's own reviews of both; the fresh D6's notes on #624 (D4-87); D7's note on #625 about AP-31.
- **Deliverables,** in one change:
  1. **The seven notes owed from #624:** SL-3 reworded; the assumption that a TAP is receive-only by construction corrected, in the note and in three threat-model rows; SL-R7 named in SL-T12; controls for SL-T15's build check and crash leg and for SL-T2's link check; SL-T12's digest leg on the test-only build; and the missing legs of SL-T9 (g), SL-T5 and SL-T20.
  2. **The amendments C13 0.2 needs:** SL-13 (`newest_seq` and `drops_channel` in place of the oldest held `seq`), SL-15 ("taken" for "committed", with the count of a refused record durable first), SL-19's list (`tick`), TB6, AP-34 (5) and AP-35 (the residuals: a clock moved inside a short break, and a step made and undone between two ticks), and AP-30 (the restart-delay lever on the sensor's image).
  3. **The couplings found on `main`** (F1 to F10 in `docs/phase4/D5-sensor-node.md` §1.0) recorded in the threat model (AP-19, AP-34 (5), SL-20), marked `desk` and not reproduced, with which of them need only a `network_sensor` section in the configuration, and with D1's gate as corrected on #628: no such section outside the tests, a release blocker, closed first in the third part, and no caller of `ServeSensor` or `sensorlink.Link.Serve` before then.
  4. **C7 0.11 and C8 0.13, written out as proposals:** `node.sensor_enrol` and `node.sensor_revoke`, with the reasons `renew` (the same pin), `rekey` and `replace` (a different pin), each `denied` otherwise; the relayed `collector.request` record names the sensor target; `sensor.revoked` may be written late, as owed; a link-key kind in the node key register that `LoadCertificate` refuses; and the `asset-address` denial, for an enrolment whose address is the endpoint of an asset (D1's ruling 5 on #628; the node's design, §1.11). Each with the test that would show it, and with a table that lists every denial, reason and record that #627 and #628 ask of C7 and C8 against the section that asks for it.
  5. **AP-31 and the note's citation of E-D4-03 narrowed:** the run reads files, not a pipe (D7). The pipe case is D4's follow-up.
  6. **The egress rule in its tested form** (SL-26, AP-32, and a test beside SL-T18): a rule that a sender using `PACKET_QDISC_BYPASS` does not pass; a `tc` or queue rule does not count. With its limits: the measurement in #626 is one kernel on a veth pair with root senders, and shows nothing for a real NIC, an XDP socket, or root removing the rule.
- **May change:** `docs/threat-model.md`, `docs/phase4/D3-*.md`. No file under `contracts/`.
- **Acceptance.** Every rule that C13 0.2 or the node's design cites still exists under its number. Every item of deliverable 4's table is in the proposals. Nothing is written as built. D5 confirms the node can do what the additions ask, D4 that the channel carries them, and D6 that each has a test.
- **Risk.** The two documents this amends against are merged and not approved. A change to either after this brief starts is reported to D1 before D3 follows it. The couplings and the egress measurement are `desk` and `simulated`.
- **Exclusions.** No code. No change to a contract's text or version. No decision on O-1 to O-12.
- **Branch:** `agent/security-sensor-link-2`. **Reviewers:** D5, D4 and D6, after `records-auditor`.

### Order

1. **First, in parallel:** P4-4-S2 (D4), P4-4-L1 (D3) and P4-4-R1 (D6). P4-4-R1's two new GT-PCAP cases come first, and P4-4-S2's counted run waits for them. L1 is done (#624), and the two cases are merged (#623).
2. **Then, with L1's note:** P4-4-L3 (D5) and P4-4-L2 (D4). Both started on 2026-11-11 (D4-87). L2 was to wait for S2's result. D1 started it first, because the channel does not depend on which engine is chosen and the engine run was waiting on the hosted runners. L2 marks each clause that the engine's result could change. **Then P4-4-L4 (D3),** against the reviewed channel and node's side.
3. **D1 approves** the engine (from S2) and the link's contracts (from L1, L2 and L3), and brings the owner a recommendation on the sensor's host: its hardware, its operating system, and whether the project ships an image or the site installs the engine (D7's review of #618 gives what each costs in licence duties).
4. **The third part:** first, D5 closes the couplings F1 to F11 on `main` (F-027), each with its test and its control, reviewed by D6 and D3 (D4-87). Then the implementation briefs for the sensor, the node's dialer and enrolment, each against the approved contracts, with D6's contract tests.

### Phase 4 item 4 exit gate (D1 decides)

It holds every criterion that the Stage A brief listed under "What item 4 must show at its gate", unchanged, and these, which option (b) adds:

- V-M6 over GT-PCAP runs on **the real sensor and the real node, over the real link**, `simulated`, on the rig of P4-4-R1.
- C-11 as the Stage A bullet states it, on the sensor's monitoring interface: the full GT-PCAP replay and the sensor's start and stop, the interface up throughout, a virtual interface in a network namespace of its own, with its negative control. The 24 h run stays with H-06 on hardware.
- R6.4's latency from the timed replay, reported with the clock it was measured against.
- The link refuses a sensor without the enrolled credential and a revoked one, and the node has no inbound port.
- A sensor that is cut, blind or flooding never stops SER or Syslog collection.
- AP-33's key search finds no test secret on the sensor's disk, in the link's bytes, in the node's store, or in anything forwarded.
- On the real link: a record under another `sensor_id` is refused and alarmed, and a replayed stream is refused.
- A sensor that heartbeats but is blind raises its alarm, and a sensor clock outside the bound raises the skew alarm.
- **The process that holds the packet socket cannot send** (D4-88, replacing "the sensor holds no capability after its capture socket is open", which a measurement on #626 showed would pass on a sensor that can still transmit): it runs under a system-call allow-list with no send call and no `setsockopt` on that socket, as a process separate from the frame stage, behind the nftables egress chain, each shown by a test with a control (SL-T21, SL-T22). The frame stage and the engine hold no socket, in an empty network namespace (SL-T2). This is shown on the rig, on the runner's kernel; a sensor image's kernel and a real NIC are an H-row. A send path whose result is `unknown` (a counted skip) does not meet this bullet.
- **F-027's couplings, F1 to F11, are closed,** each with its test and its control (D4-87, D4-88), and **SL-30's dial limit** is shown by SL-T23.
- C13 0.2, the C7 and C8 additions and C4 0.4 are merged and approved, with their reviewers' records and D6's contract tests.
- No safety or security objection is open, and the report says what remains `simulated` and which H-rows wait for a lab machine.
- The engine and its packages are pinned, and D7's inventory covers the sensor.
- **A flow the engine names nothing for is at least visible** (D4-90, in the words of D1's ruling on #637 and ADR-0009): the `undecoded` signal, with `unknown-pair`, is shown by D6's legs with their controls. The signal and its legs are briefed with the third part's implementation briefs, after P4-4-L6 states how such a flow reaches the node. A flow that was present while the baseline was learnt and was acknowledged raises nothing afterwards (`unknown-pair` only after acknowledgement), and the gate report says so.
- **HR-24 is closed** (D4-95): a detector change judges tied Telnet and SNMPv3 sessions, measured on a counted run against pass conditions pinned before it, with its control (brief P4-4-HR24). The owner's acceptance does not close it. SSH is owed by the brief that adds an SSH collector session.
- **HR-23 is closed** (D4-98, D4-100): the approved engine takes the server of a DNP3 flow the relay starts from DIR, and keeps its analyzer on that flow. This is measured on P4-4-HR23's counted run against pass conditions pinned before it, with its control. If the engine itself changes, D4-100's conditions apply. If the measured fix does not close the row, it comes back to the owner (D4-98).
- **The Modbus/TCP content signature is measured before the gate** (brief P4-4-E2's counted run, against pass conditions D6 set before it ran), and D1 records whether it is adopted. A gate with no counted measurement does not pass this bullet. If the measured signature is not adopted, the gate report says that Modbus on a moved port is not identified, and the high risk stands (HR-22, which D3 writes under P4-4-L6). *D4-98: HR-22 is not accepted and stands open at the gate; HR-23 must be fixed before it.*

## After D4-88: the last step before the link's contracts are approved, and the owed evidence (issued 2026-11-11, D4-88)

Common rules as in "Phase 4 item 4, second part". Each PR body is written from a file with a name of the role's own, and read back with `gh pr view <n> --json body` after it is created or edited.

### P4-4-L5 (D4 and D5): the two documents amended for #631

- **Objective.** Bring C13 0.2 and the node's design in line with D3's note as merged in #631, so that the four documents can be approved together.
- **Inputs.** #631's description, which lists the amendments: 16 for `docs/phase4/D4-c13-0.2-proposal.md` (D4), plus a 17th that D4 added in its review of `1889d929` (CH-13 row 5, the cursor on a `renew`), and 14 for `docs/phase4/D5-sensor-node.md` (D5); D1's comments on #631; D4-88.
- **Deliverables.** One PR each, Markdown only, each item of its list applied and named in the description. D5's includes F11 in §1.0, the link key in a file of its own in §1.1, a §1.9 item 11 with its tests, SL-30's count and re-arm, and the health event `sensor.revocation-applied`. D4's includes the four programs (CH-12, CH-26, CH-42), the socket holder's counts, `interface_check`, CH-32's digest lines, and the alarms and counters of CH-35 and CH-45.
- **Acceptance.** `records-auditor`, then D3 and D6 on each, and D4 and D5 on each other's. No rule shared between the two changes its value. Nothing is written as built.
- **Exclusions.** No code.
- **Result (2026-11-11, 20:16Z).** Done. #634 merged as `cdd7eebc` at head `f61533d6`, #633 as `f93557b2` at head `19ab9b2e`, and D3's #635 (SL-30's proof after a `renew`) as `8cd5628e` at head `6746a6a2`. D3 and D6 passed each final head, and `records-auditor` found no error at `97e3e2a7`, `32662d3a` and `4a2f2c9c`. D4 and D5 did not each review the other's PR as the acceptance line asks: D1 merged on D3's and D6's passes, and the cross-check of the shared rules was `records-auditor`'s count of the two event pools, equal name for name. The merge approves nothing.

### P4-D6-RR (D6): the other rows of the matrix, read under both readings of D4-82, for D1 to rule

- **Inputs.** `docs/verification.md` on `main`, with its legend's `e2e` line, which changes when D1 rules; D4-82; D4-88's bullet on R4.1; D6's reservation on #632 and its B4 on #636; the exit reports under `docs/`.
- **The rule, quoted in full from D4-82.** "a row is `e2e` only when its run used the ground truth that its criterion names. Where a criterion's HW value is `P` or `Y`, the ground truth for this purpose is the criterion's form against a simulator, a documented example or a synthetic series, as the matrix's legend says: the device itself stays owed at any status."
- **The two readings.**
  - **Reading A, D4-82 as written:** for a `P` or `Y` row, a simulator, a documented example or a synthetic series stands in for device data, whatever the method column says. Under A, R4.1 would rise to `e2e`.
  - **Reading B, D1's ruling on R4.1 (#632):** a method that names real device data binds a `P` or `Y` row too, so only that data can raise it. Under B, R3.3 would fall, because it is `e2e` on synthesized settings and its method says "real files only".
- **Objective.** Read every row of `docs/verification.md` that #632 did not re-read, and R3.3 and R4.1 with them, under reading A and under reading B, with every row whose HW is `P` or `Y` read in full (D4-90: #613 read all 59 rows, so "#613 and" is dropped). Report the Status each row would have under each. D6 may add a third reading, C: the method's named ground truth binds, and a simulator, a documented example or a synthetic series stands in for device data inside it (D6 on #636; D1 does not object). **D1 rules which reading holds, on that report, before any Status moves.** For R4.1, also say what a replay of the three documented examples under `tests/fixtures/ied/sel/` would show under each reading (the question `docs/verification.md` leaves to D1).
- **Deliverables.** First, the report: a table of the rows, the ground truth each run used, and the Status under A and under B, posted on a draft PR or as a file under `docs/phase4/`. R4.2 and R4.3 first. Then, after D1's ruling, one PR changing `docs/verification.md` only: the legend's `e2e` line as ruled, each row's cell saying which ground truth it used, and each Status that moves saying why.
- **Acceptance.** `records-auditor`, then D4 and D2 on the rows they own. D1 updates `docs/requirements.md` from it.
- **Exclusions.** No test is run or changed; a row that needs a run to move stays where it is and says so. No Status moves before D1's ruling.

### P4-D6-I100 (D6): at least 100 interruptions on GT-RX

- **Objective.** V-S6 asks for at least 100 interruptions with a receiver that is not project code. The closing legs ran 6, with a seed that is not fixed, and one run killed neither the simulator nor the collector.
- **Inputs.** `tests/integration/slice/test_slice_rsyslog_interruptions_e2e.py` and `docs/phase4/D6-closing-legs.md` on `main`; V-S6 in `docs/verification.md`; D4's review of #619.
- **Deliverables.** A dispatch-only workflow, named `a6-*.yml` like D6's other workflows, that runs the V-S6 leg against the stock rsyslogd for at least 100 interruptions, with a set of fixed seeds that between them kill each of the receiver, the node, the collector and the simulator at least once, and with a control of the leg's own checks: each check fails on an input that is broken on purpose. Its result, with the run's link, in the matrix cells of R4.6, R4.7 and R8.6.
- **Link cuts.** V-S6's method names interruptions of "the simulator link, the upstream link, and process kills", and R8.6's cell lists a link cut as not shown. The workflow cuts each of the two links at least once, as well as killing each process. If a link cut cannot be made on the runner, the three rows stay `e2e-part` on that clause and their cells say so.
- **The run that counts** is dispatched from `main` and labelled as counted, as E-D4-03's was. A run from a branch is a rehearsal.
- **Acceptance.** D4 (the forwarder under test) and D5 (the workflow); the run's link in the three matrix cells.
- **Exclusions.** No change to `ci.yml`. No interruption the leg cannot reconcile is called a flake.

### P4-D6-MUT (D6): mutants M1 to M4

- **Objective.** No closing leg has a product mutant. D4-85 decided how mutants live in the repository.
- **Inputs.** D4-85; the closing legs and their notes on `main`; the matrix cells that name M1 to M4.
- **Deliverables.** M1 to M4 as committed patch files, with a dispatch-only workflow, on D6's four conditions of D4-85: the unmutated test passes first in the same job; a patch that fails to apply or to build is an error and never a kill; a kill is the named test's own failure; and `ci.yml` never applies a patch. Each patch sits beside the test that must kill it (D4-85). The workflow is an `a6-*.yml` file, and the run that counts is dispatched from `main`. A patch can rot unseen between dispatches (D4-85), so the matrix cells give the date and the commit of the last run. D6's role file already carries the exception for these patches (D4-88).
- **Pass condition (D4-90).** Each of M1 to M4 is killed by its named test in the counted run. A mutant that survives gets a test that kills it, or a reason, recorded in the matrix cell, why it is accepted.
- **Acceptance.** The owner of each mutated path (D4-90): D1 for M1 in `contracts/syslog`, D4 for M2 and M4, and D5 for M3 in `platform/store`; and D5 for the workflow.
- **Exclusions.** No patch is applied by `ci.yml`, and no mutant is pushed as a branch.

### P4-D7-2 (D7): the next change to `docs/release.md`

- **Objective.** Bring the release record up to what D4-87 and D4-88 decided, so that the first release has its floors and its blocker written down.
- **Inputs.** `docs/release.md` on `main`; P4-D7-1's reviews; D4-87; D4-88; D4-90; #637's licence lines (merged as `d6c2a7f6`), and D7's own notes on #637 at `53554116` and `ccea278c`.
- **Deliverables.** The seven notes carried from P4-D7-1's reviews (D3's two sentences and D6's five notes, in D1's integration review on #615); §5 item 8 now that `LICENSE.md` exists; ICSNPP-Modbus's `NOTICE.txt`, a duty if ICSNPP-Modbus is adopted, and kept in the record while it is under evaluation (ICSNPP-DNP3 is dropped, D4-90); AP-31 as it now reads for the sensor host; two rollback floors (the build with the detector checkpoint reader for a later minor, and the build with the C8 0.13 reader); and a release blocker: no release ships before F-027's couplings, F1 to F11, are closed.
- **Acceptance.** D3 and D6. Markdown only.
- **Exclusions.** No signing key, no build and no release.

## After D4-90: the link's contracts amended for the cross-reviews, and the engine's owed evidence (issued 2026-11-13, D4-90)

Common rules as in "Phase 4 item 4, second part". Each PR body is written from a file with a name of the role's own, and read back with `gh pr view <n> --json body` after it is created or edited. Each role uses scratch files with names of its own.

### P4-4-L6 (D4, D5 and D3): C13 0.2 and the node's design amended for the cross-reviews

- **Objective.** The cross-reviews that P4-4-L5 asked for, and that ran only after its PRs merged, failed both documents: D5 on C13 0.2 (comment 6835767712 on #634, B1 to B6) and D4 on the node's design (comment 6835796775 on #633, B1 to B5). Close each finding, so that C13 0.2, the node's design, C7 0.11 and C8 0.13 can be approved together.
- **Owners.** D4: `docs/phase4/D4-c13-0.2-proposal.md`, and a C4 0.4 proposal (D5's B6). D5: `docs/phase4/D5-sensor-node.md`. D3: `docs/phase4/D3-sensor-link.md` and `docs/threat-model.md`, for the rulings below that are D3's and for HR-22.
- **Inputs.** The two comments above, with their notes; D1's rulings in D4-90; #631's description; D4-87 to D4-90.
- **D1's rulings (D4-90), which the three apply:**
  - **D4's B1, which enrolment closes an open link:** any enrolment of the sensor, a `renew` included, as D3's SL-R6 says. CH-37, CH-11 and M-9 change, and the node's design drops "that replaces the pin".
  - **D4's B4, what a coverage gap records:** one closed set of causes, the same in CH-45, the node's design §1.9 item 5, C8-7 and D3's SL-16, and **it fails closed** (D6's B1 on #639 replaced D1's first text, which failed open). Every interval the platform did not watch is recorded as a gap, on the node's clock, whatever caused it: the sensor host down, a sensor restart during an outage, a held link, a sensor revoked or never back, and the node started with no sensor running. An interval for which the sensor later delivers its records is not reported as unwatched: the gap opened at the link drop or the node's start is closed as covered once the backlog that covers it is through (CH-39), and stays open for whatever it does not cover. **The gap at the node's start reaches back** to the last moment the node holds durably as watched, so a station power loss that stops both machines leaves no interval in no gap. **"Covered" means the sensor's heartbeats show capture for the interval,** not that observations arrived, so a quiet interval that was watched is closed. **A `lost` gap has a budget of its own,** so that link drops cannot delay it (D4's point on #633). A `lost` gap is never merged away without its cause, whatever the budget of gaps an hour. D3 changes C8-7, SL-16 and O-3's wording with it, and D4 and D5 write it in CH-45 and in the node's design (§1.9 item 5 and Part 2 §1), each with its tests.
  - **D5's B6:** C4 0.4 adds what C13 0.2 requires of `sensor.counters` (its counters, and the detail that marks a capture loss), and nothing else; D4 drafts it as a proposal in this brief, and it is approved with the four.
  - **The two B2s' alarm half (D1, with D3's review):** a node-side loss or rollback of `sensorrun.json` never silently clears a standing alarm (`sensor-transmitted` stays raised until an administrator clears it, as D5 proposed), never rolls back or re-arms SL-30's dial count, and never loses or doubles a `prior` or the run's `config_digest` without a status that names it. D4 and D5 write it, the same in both documents, with a test that rolls the file back, whatever D3 rules on the span half; D3 checks it against SL-30 and against the `prior` rule.
  - **D5's B5:** both of its parts are D5's to fix, to C13's values.
- **For D3 to rule, before D4 and D5 write the text:** the span half of D5's B2 and D4's B2 together. When the node's run file is lost, unreadable, or behind its cursor, which of three holds: the node takes the spans the sensor states as held and raises the loss alarm instead of closing (D5's first option); the node keeps the spans in the sensor database, in the transaction that raises D, so they cannot fall behind the cursor (D4's option); or the node holds the link as for an unparseable fold record, which fails closed (D5's second option)? The first option's cost, which D3 weighs: inside a span taken on the sensor's word, `own-session-unseen` cannot fire (D6's B2 on #639). That is trusting the sensor's word after a node-side loss. D3 rules on the PR or on #634, with its reasoning, and the two documents follow it.
- **For D4 and D5 to agree, with D6's review:** D4's B3 (when a record kept from a tie by the latest skew sample alone is marked `node.skewed`), D5's B1 (the durable baseline for `sensor-transmitted` and `sensor-egress-absent`), D5's B3 (a skipped record and `sent_seq`), D4's B5 (the node's dial condition), and D5's B4 (carry-over across two enrolments with no accepted hello). One rule each, written in the document or documents it touches (D5's B3 is C13's alone, D4's B5 the node's design's alone), with no shared rule left differing. Each rule fails closed and names its test with a control.
- **D4 confirms in C13 0.2 how a flow the engine names nothing for reaches the node.** C13 0.1 already defines an `undecoded` record kind (D6 on #639); D4 states whether 0.2 keeps it as it is, so that the `undecoded` signal of the exit gate can be specified and built against it in the third part.
- **D5's B4 changes SL-R6's carry-over rule,** so D3's note changes with it.
- **D3 adds HR-22** to the threat model: Modbus/TCP on a moved port is not identified by the approved engine (D1 on #637; D4-90). It names what it costs (an unidentified server on a moved port raises neither the insecure flag nor `unauthorized-write`, and `unknown-pair` only after acknowledgement), the owed `undecoded` signal and content signature, and when it closes.
- **Deliverables.** One PR each from D4 and D5, Markdown only, each finding named in the description with its answer; D3's rulings and HR-22 in a PR of D3's, or on D4's or D5's PR if D3's text is short. Every non-blocking note of both comments is taken or answered in the PR's description, D5's N11 included (C13's two sentences that say E-D4-03 has not run).
- **Acceptance.** `records-auditor` on each PR. **D4 reviews D5's PR and D5 reviews D4's, before either merges,** each on the head that merges. D3 and D6 on each. No rule shared between the documents differs in value, name or meaning.
- **Exclusions.** No code.

### P4-4-E2 (D4): the Modbus content signature, measured, and the harness's PRP summary

- **Objective.** D1's ruling on #637 adopts a Modbus/TCP content signature in the project's script only on a measurement. Make that measurement, and fix the harness so that a failed comparison is never hidden by a green job.
- **Inputs.** D1's ruling on #637 (comment 6806312738) and the reviews of `53554116` and `ccea278c`, with D2's findings A to C; `modules/telemetry/experiments/engine-linux/`; GT-PCAP; D4-88's PRP bullet.
- **Deliverables.**
  - The signature in the project's script, as an experiment, with its detection on `modbus-moved-port` and its false-positive rate on a corpus with more non-Modbus binary traffic than GT-PCAP holds (D2's note 4 on `c794efb3`). Name the corpus and its source; nothing from a real site. D2's finding C: if the script also sets `DPD::ignore_violations`, measure the two together.
  - The harness states in the job's summary that the PRP comparison failed and why the job is green, or fails the job.
  - The non-blocking notes carried from #637 to your next change: D7's N1, N2 and N4, the "fallback" comment in `pins.env`, D2's D to H, D6's eight notes, and ADR-0009's "may come from its port registration" brought in line with D2's finding A as a reading.
  - The counted run dispatched from `main` after the PR merges, labelled as counted.
- **Pass conditions, before the counted run (D4-90).** A D6 deliverable of this brief, in a PR of D6's that merges before the counted run, as for E-D4-03, pinned by hash: the detection the signature must reach on `modbus-moved-port` and its control on 502, and the most false positives it may give on the named corpus, with the corpus's labels (which flows are Modbus, by capture and by source). D1 states the adoption threshold with them, before the run.
- **Acceptance.** D6 (the measurement against those conditions), D2 (the protocol reading), D7 (the pins). D1 adopts the signature, or does not, on the counted run against the conditions set before it.
- **Exclusions.** No sensor code. Nothing is called closed before the counted run.

### P4-D6-GT2 (D6): GT-PCAP cases owed by the engine run

- **Objective.** D1's ruling on #637 owes a GT-PCAP case for DNP3 over UDP on a moved port; D4-87 owes two DNP3-over-UDP variants and tag, priority and padding pairs for PRP.
- **Inputs.** `docs/phase4/D6-gt-pcap-plan.md`; D4-87; D1's ruling on #637; D2's finding A on `53554116` (by source, Zeek's UDP analyzer is enabled by content on any port, so the case is expected to pass).
- **Deliverables.** The cases with their labels and pass conditions, in GT-PCAP, with D2's protocol review; `a6-gt-pcap` green.
- **Acceptance.** D2 (the labels against the protocol and the capture's bytes), D4 (the labels against C13's records). Pass conditions are pinned before the engine run's next counted dispatch reads the cases; the engine's output is the thing measured, never the source of a label.
- **Exclusions.** No real capture. Derived or synthetic captures only.


## After D4-92: the notes owed before the third part (issued 2026-11-13, D4-92)

Common rules as in "Phase 4 item 4, second part". Every brief names a scratch file unique to the role and task (the collision of 2026-11-13 on #643).

### P4-4-L7 (D3, D4 and D5): the non-blocking notes of P4-4-L6's final rounds

- **Objective.** Close, before any implementation brief of the third part, the notes the final reviews of #641, #644 and #645 left non-blocking, so that the approved texts carry no known gap.
- **Inputs.** D4-92; the final reviews named there; `records-auditor`'s report on the merged heads (D1 relays it).
- **Items.**
  - D3, D4 and D5: the counting precedence (D4-92; 6849345925 on #645) in SL-17, C13 CH-41 and #644 §1.5 item 5, with a test whose control counts in the wrong order, settling D6's N2 on #644 at `f861b7d2` (the closure's refusal when a step check moves E); #644 item 5's definition of `skew_prestart_windows` widened to its tests (M, the start bound, the first break's heartbeats).
  - D5: the clear of `sensor-transmitted`: every raise sets the latest raise time even while the alarm stands, so a request waiting for room never clears a later transmit (D6's N5 on `dd67b995`), with a case in `TestTransmittedClear`, its control, and the §1.14 line on the clock-step limit it shares with the re-arm; D6's N1, N3, N4 and N7 on `dd67b995`; the stale history lines (§1.11's lead about l.429; the §1.16 cell citing D4-92; §1.16 rows for the later rounds).
  - D3: HR-24 names the eviction branch; the item-5 note on `unauthorized-write` reasons from P2's separately authorized writes, not "never writes", and names `detector.go` l.262's gate (D6's N1 and N2 on `643d3bde`); HR-23's D4-94 citations; HR-24's code citations labelled `desk`.
  - D4: C13 l.28's citation, l.1568's history line, and D6's N4 on `35c2c701` (a case for spans read right after the message that states them) if D4 judges it worth a test.
- **Acceptance.** `records-auditor`, then D6 on each, and the owner of each touched rule. No value changes; if one must, it comes back to D1 first.
- **Exclusions.** No code.

### P4-D6-GT3 (D6): the owed DNP3 unsolicited-response case

- **Objective.** The GT-PCAP case D4-94 owes: DNP3 over UDP with an unsolicited response from the outstation, including a master request on the 5-tuple the outstation started.
- **Inputs.** D4-94; D6's N1 on #652; `docs/phase4/D6-gt-pcap-plan.md` ("(3) Still owed: a flow the outstation starts"); HR-23.
- **Deliverables, acceptance and exclusions** as P4-D6-GT2. Labels from the protocol and the bytes, never from an engine's output.

## After D4-95: the detector change HR-24 needs (issued 2026-11-13, D4-95)

Common rules as in "Phase 4 item 4, second part". Scratch files are named `<role>-hr24-<stage>-*` (for example `d4-hr24-s1-note.md`), and no two roles share a name.

### P4-4-HR24 (D4 with D3; D6 for the cases and the measurement): judge a tied Telnet or SNMPv3 session

- **Objective.** Close HR-24 before item 4's gate (D4-95). A flow tied to a collector run must no longer be hidden whole. The detector judges it against what that run is expected to look like, and raises an alert when it does not match.
- **Inputs.**
  - D4-92 and D4-95.
  - HR-24 and AP-35 in `docs/threat-model.md`; SL-17 in `docs/phase4/D3-sensor-link.md`; C13 0.2 (`docs/phase4/D4-c13-0.2-proposal.md`); the node's design (`docs/phase4/D5-sensor-node.md`).
  - `modules/detection/netdetect/detector.go` (the base-rule skip at l.262 on `main` at `34201bfd`) and `own.go`.
  - What a collector run does on the wire. The expected values come from the collector's own records, never from an attacker's view:
    - `contracts/adapter` (the approved commands);
    - `modules/ied/telnet` and `modules/ied/snmpv3`;
    - the run records C8 keeps.
- **Stage 1, the design (D4, docs only).** A short design note covering:
  - every route by which a spoofed flow can tie, from HR-24's row, AP-35 and SL-17;
  - what is known in advance about a collector run's session: protocol, endpoint, the approved commands, and the expected bytes, packets and duration, as far as the sensor's records show them;
  - which of these the detector can compare from sizes, counts and timing alone;
  - the rule's false-positive risk on the platform's own runs;
  - what an attacker who knows the rule can still hide;
  - the measurement that would close HR-24: its cases, the control, and the pass conditions.

  D3 reviews the note as a security design, D2 for what the collector's sessions look like on the wire, and D6 for testability. If the note needs a C13 or C4 change, it comes back to D1 first.
- **Stage 2, the cases and the pass conditions (D6).** Written before the implementation and pinned before the counted run (as P4-4-E2 under D4-90). Labels come from how each case was built, never from an engine or the detector. Each case carries its run record and says how its tie arises. D1's briefs assign the case ids. At least:
  - for each of Telnet and SNMPv3:
    - a spoofed session tied to a run, which must raise an alert;
    - the platform's own runs, which must not. Their number and variety are set in stage 1's note, so that a no-alert result says something about false positives.
  - Each spoofed case meets HR-24's preconditions: the node's IP, and on the node's own segments the node's MAC (or a router's MAC across a router). Otherwise `node-address-spoofed` raises on the control and the control does not fail as named;
  - SSH: no case until a brief adds an SSH collector session (D4-95);
  - a control: a detector with the base-rule skip as on `main` at `34201bfd`, which must fail the spoofed cases, so the measurement is shown able to fail;
  - a spoofed session shaped to match the run's profile, labelled as a known miss, with its result reported and not counted as a pass.

  D4 reviews the labels against C13's records, and D3 reviews them against HR-24's routes.
- **Stage 3, the implementation (D4).** Issued with the third part's implementation briefs, after D5 closes F1 to F11 (D4-87, D4-88). It comes with unit tests, negative tests, and the counted run against stage 2's pinned conditions.
- **Acceptance.**
  - Stage 1: D3, D2 and D6 pass the note.
  - Stage 2: D4 and D3 pass the cases; the conditions are pinned before any counted run.
  - Stage 3: D6 measures it on a counted run, the control fails as named, and D1 closes HR-24 in the decision log, or brings it back to the owner if the conditions are not met.
- **Exclusions.**
  - This change's rule reads no session content. Telnet carries the relay's password in clear, so the rule reads, stores and forwards nothing the sessions carry, beyond what C13 already carries. A rule that needs content comes back to D1 first.
  - No decoding of SSH or SNMPv3 at authPriv.
  - No change to the collector's own sessions, except the half-close lifted on conditions (D4-102 item 5 (a)).
  - No contact with any device.

## The third part of item 4: implementation (issued 2026-11-13, D4-92, D4-95, D4-96)

Common rules as in "Phase 4 item 4, second part". Scratch files are named `<role>-<brief>-*`, and no two roles share a name. The approved contracts (D4-92) are the interfaces. Any change to them comes back to D1 first.

**F-027's gate stays until every test this section owes has passed (D4-96):**
- no `network_sensor` section outside the tests;
- no release;
- **no product wiring of any path to or from a sensor.** That means no product caller of `ServeSensor` or `sensorlink.Link.Serve` (other than `ServeSensor`), and none of the dialer, enrolment (including through the admin relay), the sensor fold, or any new or renamed intake entry point.

Code for those paths may merge unwired, reached only from tests. Every new entry point is added to the merge check as a `git grep` of its callers outside `_test.go` files, and the PR that adds it shows that grep printing only its definition. All product wiring comes in the PR that passes the last owed test. F-027's two greps are read as an invariant; their line numbers may move.

### P4-4-F27 (D5; D3 for the link key; D4 for the forwarder): close the couplings F1 to F11 on `main`

- **Objective.** A sensor never stops SER collection, Syslog receive, forwarding or the node's start (CLAUDE.md §1.8, P5, R8.8 and the R8 constraint in `docs/requirements.md`, and F-027 in `docs/verification.md`). Each coupling F1 to F11 is closed as `docs/phase4/D5-sensor-node.md` §1.9 names it, on `main`'s code, and shown closed by a test whose control fails. A test that needs C13 0.2 machinery not yet on `main` is owed by the brief that builds that machinery (D4-96).
- **Inputs.**
  - F-027.
  - `docs/phase4/D5-sensor-node.md`: §1.0, §1.3, §1.9 items 1 to 11, §1.10 and §1.14.
  - `docs/phase4/D3-sensor-link.md` §11.4 (NK-1 to NK-6).
  - C13 0.2, where `main`'s C13 0.1 `Alert.Validate` refuses `hold-timeout`, and C5.
  - D4-87, D4-88, D4-92 and D4-96.
- **What this brief closes, and what is owed** (D4-96). On `main` the intake is C13 0.1 in code. It has no heartbeats, coverage gaps, `sensorrun.json`, `node-sensors` consumer, enrolment or dialer.

  | Coupling | In this brief | Owed, and by which brief |
  | --- | --- | --- |
  | F2, the start | §1.9 item 2's test and control, and a test of the retry that runs `RecoverHold` and `repairIntake` (`sensor.go` l.240 to l.243), with its control. It merges with the manager, which retries. | none |
  | F5, F6, F7, the store set | §1.9 item 1's tests and controls | none |
  | F9, mode changes | the hourly cap on audit records and health events (item 1); the health event under the ceiling, in group 2 | none |
  | F10, the forwarder | the sensor-only session (item 1), after D4's change below and merged with the manager | none |
  | F1, the platform ceiling | the ceiling in bytes, tested in process on the test clock over `main`'s events (`intake.drop-counted`, the network database's store alarms), with control 1 (the ceiling removed); `TestPlatformFloorShortNodeStarts` | the cap of 12 drop counts an hour (`main` writes one a minute, `sensor.go` l.51), and the events that need `sensorrun.json`, `sensor.redial-granted` or coverage gaps: owed by the C13 0.2 intake brief and the dialer-and-enrolment brief |
  | F3, the detector's drive | the bound (item 3), with its control | leg (a)'s lag condition, by the rig |
  | F4, the link's lock | the fairness rule (item 4), tested in process with control 2 (the rule removed, with a seam that slows the network commit). **The interim behaviour on a timeout:** the run goes on, its session stays untied, and the base rules judge that session (D3's condition: a cap that protects collection does not switch off the independent check). Tested, with a control that treats a timed-out session as tied. Item 9's `recover` in the scheduler calls, asserted to the same interim behaviour. | `TestSchedulerPanicTakenAsTimeout` (C13's T-12) and `TestResultTimeoutKeepsSession` as written, whose alerts under `hold-timeout` need C13 0.2's `Alert`: owed by the C13 0.2 contract brief and D4's detector change. The lock's wait over a real link, by the rig. |
  | F8, the audit class | none: `main` has no `node-sensors` consumer, and §1.3 adds it beside the required consumers (`suspend.go` l.571 to l.573) | all of §1.9 item 6 (the consumer's cursor rule, `TestLinkRefusedOncePerStretch`, SL-T13's leg (d)), owed by the dialer-and-enrolment brief. Changing item 6's rule needs D1 with D3. |
  | F11, the link key | D3's link-key reader with `TestLinkKeyNotInRegister`, NK-6 and the reader's own checks; and D5's wiring with `TestLinkKeyFaultNodeStarts`'s start leg and `TestLinkKeyClash`'s alarm and listener legs. Each comes with its control. | the legs that need a dial (`TestLinkKeyFaultNodeStarts`'s "no SYN", `TestLinkKeyClash`'s "no dial"), and NK-3 and NK-4's handshake: owed by the dialer-and-enrolment brief |
  | Item 9 in the manager | `TestSensorPanicContained`'s legs that run on `main`: a panic in the detector's drive is recovered, a run is still sent and stored, and `sensor-failed` stands. Control: no `recover`. | the poison record in `sensorrun.json` and its restart leg, owed by the C13 0.2 intake brief; the read loop's `recover` (D6's N5 on #676, D4-101) |
  | Item 10, the stop | `TestCloseWithStuckSensorResume`, with its control | none |
  | SL-T13's legs (d) and (e) | none | owed by the C13 0.2 intake brief (heartbeats and gaps) and the dialer-and-enrolment brief (hellos) |
  | §1.9 item 8's rig legs (a), (b), (c), (f), (g) and (h) | none | owed by the sensor's brief and D6's rig brief |

  The owing briefs are not yet issued. Each must carry its owed tests by name. D5 keeps this table in §1.9 as tests close.
- **May modify.**
  - **D5:**
    - `platform/` and `cmd/otsec/`. `platform/node/sensortest` is a new package that holds `_test.go` files only. If it reaches its seams through exported hooks, a grep or test shows that no product code sets them.
    - If it uses a build tag, `.github/workflows/ci.yml`, so that both `go` jobs run it; D6 reviews that change.
    - `docs/phase4/D5-sensor-node.md` §1.0 and §1.9, to say what closed and to align the opening of §1.9 with D4-96.
  - **D3:** the link-key reader (NK-1 to NK-6), as a new package under `modules/security/`, in its own PR before D5 wires it. `nodekey` does not change (NK-1, NK-6). NK-2 (only `platform/sensorlink` imports the reader) and NK-5 (the manager in `platform/node` reads the file) disagree. D3 settles which package imports the reader, with D5, in that PR. A change to an NK rule comes to D1.
  - **D4:** `modules/telemetry/forward/`, to allow a session that carries the sensor's streams only. Today `forward.New` requires the health stream and exactly one audit stream on an audit target, and uses the target's name as the consumer of every session (`forward.go` l.174 to l.192; `doc.go` l.48 to l.52 says why). D4 proposes, in its PR, the second session's consumer name and how its too-large events are released. D1 rules on the PR.
  - **D6:** only D6 edits `docs/verification.md`. That includes point 3 of F-027's gate, for D4-96.
  - Nothing else. A change in another role's path comes back to D1.
- **Deliverables, in this order.** No intermediate `main` may open a coupling.
  1. **D4:** the forwarder change (F10's precondition).
  2. **D5:** the sensor manager, with F2, F5, F6, F7, F9's hourly cap, F10's wiring, §1.9 item 10 and item 9's `recover` in the manager.
     - Without F10's wiring, the manager's "not open" ends the target's only forwarder session (`forwarding.go` l.377 to l.382) and silently stops SER and Syslog forwarding.
     - Without item 10, a stuck `Resume` holds `Runtime.Close`.
     - So this lands as one PR, or as stacked PRs merged together, after (1).
  3. **D5:** F1 (the ceiling, and F9's health event under it), F3 and F4, each with the item 9 `recover` that belongs to it.
  4. **D3:** the link-key reader. **Then D5:** F11's wiring.
- **Each PR carries:**
  - the couplings it closes, each with its test and its control;
  - for each control: a diff against the head, the command, where it ran, its evidence class and the failing output, so that D6 can rerun it;
  - for each test: `--- PASS`, not SKIP, in the Linux and Windows `go` jobs, cited by job URL (F-026 is the precedent);
  - the owed tests it leaves, by name, and why;
  - the merge check's greps and their output.
- **Acceptance.**
  - D6 passes each PR, trying to reopen each coupling.
  - D3 passes each PR for the trust boundaries (§5.6).
  - D4 also reviews (2) for F10, and (3).
  - Every job in both workflows is green on the head.
  - D6 records each closing in F-027. F-027 closes when the owed tests have passed too.
- **Exclusions.**
  - No dialer, enrolment, C13 0.2 intake or sensor; those briefs follow.
  - No product wiring of any path to or from a sensor, and no `network_sensor` section outside the tests.
  - No value in §1.10 changes without D1.
  - The owner's PC runs tests by name only (HANDOFF).
- **Risks.**
  - `platform/node`'s Windows run is near its 720 s warning (D4-44).
  - A fix in the store, the scheduler or the forwarder touches SER collection and forwarding themselves, so the slice's regression legs must stay green.

### What follows in the third part

- **Issued:** P4-4-HR24 stage 1 (D4, D4-95), which starts when D4's pin move (#657's follow-up) is done; and the approved contracts in code, P4-4-CC (D4-103).
- **Not yet issued:**
  - **The C13 0.2 intake** (D5, with D4): heartbeats, coverage gaps, the cursor and `sensorrun.json`. It carries the owed tests named above.
  - **The dialer and enrolment** (D5, with D3): merged unwired. It carries the owed tests named above. The product wiring comes only in the PR that passes the last owed test (D4-96).
  - **The sensor agent and capture** (D4), and the rig legs (D6).
  - **P4-4-HR24 stage 3** (D4).
  - **The `undecoded` signal** (D4-90), with D6's legs.
  - These are issued after P4-4-F27's deliverables merge. The sensor's own brief also waits for D1 to have the owner's answers on the sensor's host (#640).

## After D4-100: the next briefs of the third part (issued 2026-11-13, D4-100)

The common rules are those of "The third part of item 4: implementation", F-027's gate included. Each role runs one task at a time (CLAUDE.md, "Subagents"). So these briefs start when their role is free, in this order: P4-4-F27 (3) and (4) first, then P4-4-HR24P, then P4-4-DO and P4-4-HR23, and P4-4-HR22S last. P4-D6-F027R starts at once, since D6 may run several instances (D4-91).

### P4-4-HR24P (D4, D2 and D3): the C13 and C2 minors and SL-3, before HR-24's stage 2 pins
- Objective and rationale: HR-24's stage 2 reads fields that C13 0.2 and C2 0.9 do not carry, and a frame-stage pipe that SL-3 does not name (D4-95; D1's merge comment on #664, 6855339974). D1 approves the three proposals before stage 2's pass conditions are pinned.
- Owner, and the reviewers (CLAUDE.md §5.6, shared contracts):
  - D4 writes the C13 minor (C13 0.3, proposed). D5, D3 and D6 review it.
  - D2 writes the C2 minor (C2 0.10, proposed), with D3 for the collector's `rexmit_octets`. D3, D4 and D6 review it.
  - D3 amends SL-3. D4, D5 and D6 review it.
- Required inputs and dependencies:
  - `docs/phase4/D4-hr24-design.md` §3.1, §3.3, §7.1 and §7.2 (items 4 and 7);
  - the stage-2 risks in D3's 6855320671 and D6's 6855330731 on #664;
  - `docs/phase4/D4-c13-0.2-proposal.md`, `contracts/adapter` (C2 0.9), and `docs/phase4/D3-sensor-link.md` SL-3;
  - D4-100 item 5, for the #655 follow-ups each role takes into its PR.
- Files or modules each role may modify:
  - D4: a new `docs/phase4/D4-c13-0.3-proposal.md`;
  - D2: a new `docs/phase4/D2-c2-0.10-proposal.md`;
  - D3: `docs/phase4/D3-sensor-link.md`, and HR-22's and HR-23's rows in `docs/threat-model.md`, for D4-100 items 1 and 2 and for D4-98's closing words in both rows.
  - No contract code changes. The code comes with the brief "The approved contracts in code".
- Expected interfaces:
  - C13 0.2 to 0.3: the rule token `own-session-mismatch`; `orig_payload` and `resp_payload`; `orig_pkts` and `resp_pkts`; `orig_overlap_octets` and `incomplete`; `orig_rexmit_inconsistent`; and `login.attempts` as password lines sent. Each with what an earlier reader does with it (§7.1 item 1).
  - C2 0.9 to 0.10: `refusals`, `command_octets_received`, and `rexmit_octets` or `unknown`, which fails closed.
  - SL-3: the frame stage's new pipe, and what crosses it.
- Deliverable: three documents PRs, one for each role, which may run at the same time.
  - Each states its reader rule and its rollback, and names the contract tests that D6 will write.
  - D4's PR also states the #655 corrections to C13 0.2's text (D4-100 item 5). D3's PR fixes its #655 items still open on `main`.
- Acceptance tests: `records-auditor` reads each PR, then its reviewers pass it, then D1 approves it in a decision entry. A proposal that changes a value of `docs/phase4/D5-sensor-node.md` §1.10 fails.
- Owed: the code and D6's contract tests (the brief "The approved contracts in code"), and stage 2's cases (P4-4-HR24, D6).
- Explicit exclusions: no code; nothing that reads session content (P4-4-HR24's exclusions); no SSH.
- Uncertainty or safety risks:
  - On an own Telnet flow, `orig_payload` less the approved commands' lengths gives the password's length (D3's N1, §7.1 item 2). The proposal states the readers and the residual.
  - `rexmit_octets` is read by `SIO_TCP_INFO` under D3's read rule, which the hosted Windows measurement checks (D4-98).
  - `contracts/adapter`'s tests use `otsec.adapter/0.10` as a future version (`adapter_test.go`, `testdata/generate.py`, `results/valid/failed.unknown.json`). D2's proposal says how those fixtures move when 0.10 is coded.
- Scratch files: `d4-hr24p-*`, `d2-hr24p-*`, `d3-hr24p-*`

### P4-4-HR23 (D4; D2, D3 and D7 review; D6 for the cases): HR-23's fix
- Objective and rationale: HR-23 must close on a measured fix before item 4's gate (D4-98). The fix has two parts: (a) the server taken from DNP3's DIR bit in the project's script, and (b) the analyzer kept on a flow the relay starts. D4-100 admits a change outside the script for (b), on its conditions.
- Owner, and the reviewers:
  - D4 writes stages 1 and 3.
  - D2 reviews for DNP3, D3 for the sensor host's parsing path (HR-21), D6 for testability, and D7 for any option outside the script (licence, build and pin).
  - D6 writes stage 2.
- Required inputs and dependencies:
  - HR-23 in `docs/threat-model.md`; D4's reading 6852704517 on #657;
  - D4-98 and D4-100; ADR-0009, "The engine under (b)";
  - `docs/phase4/D4-engine-linux-eval.md` 5.8; the project's script in `modules/telemetry/experiments/engine-linux/`;
  - Zeek 9.0.1's DNP3 analyzer source at the note's pin.
- Stages:
  - **Stage 1, the design (D4, documents only).** A short note, `docs/phase4/D4-hr23-design.md`, that covers:
    - from Zeek's source: whether part (b) can be done from the script. The first candidate is the `DPD::ignore_violations` redef (D4-100 item 2), before options (i) to (iii);
    - part (a)'s rule;
    - if (b) needs a change outside the script: options (i) to (iii) of D4-100, each with its size, its build and pin path, and its parse surface. These are agreed in comments before D1 picks one;
    - for an option outside the script: whether it also needs a fuzz run under a sanitizer, agreed in comments (D4-99);
    - the cases and pass conditions the measurement needs.
  - **Stage 2, the cases (D6).** Written before the build and pinned before the counted run. Labels come from how each case was built, never from an engine.
    - The cases: `dnp3-udp-temp-port`'s service row; `dnp3-udp-unsolicited`'s five rows; and the new `dnp3-udp-relay-write` and `dnp3-udp-relay-restart` (D4-100 item 3).
    - The control: the engine as on `main`. Stage 2 pins, row by row, what the control is expected to do. A row that the control passes reads `unknown` for the fix, never a pass, as E2's `ctl-baseline` does. For example, under D6's §3b the control should pass `dnp3-udp-relay-write`'s function rows and fail only its service row, and `dnp3-udp-relay-restart` tests an inference, so its control result is not known in advance.
    - The regression: every row of E-D4-03's conditions file; a UDP false-positive set with near misses that start `05 64`, with a floor; and the malformed DNP3-over-UDP datagrams of D4-100 item 2, which apply to any option outside the script.
    - D4 and D2 review the labels.
  - **Stage 3, the build and the counted run (D4).** The script's change, and any change D1 picked in stage 1, each with unit and negative tests. D6 measures on the counted run.
- Files or modules each role may modify:
  - D4: the note; `modules/telemetry/experiments/engine-linux/`; and `.github/workflows/d4-engine-linux-eval.yml`, with D6's review of the workflow change.
  - D6: the GT-PCAP paths that P4-D6-GT3 used.
  - A change outside the script names its path in stage 1, and D1 assigns its owner.
- Expected interfaces: C13 0.2, CH-49 (a service's server is the end the protocol's content shows). No contract change unless stage 1 asks D1 for one.
- Deliverable: stage 1's note PR, then stage 2's cases PR, then stage 3's PR. `a6-gt-pcap` must be green on each PR that touches GT-PCAP.
- Acceptance tests:
  - Stage 1: D2, D3, D6 (and D7 when an option outside the script is chosen) pass the note.
  - Stage 2: D4 and D2 pass the labels, and the conditions are pinned before any counted run.
  - Stage 3: the counted run passes the pinned conditions, and the control does what stage 2 pinned, row by row. No E-D4-03 row regresses, and the false-positive floor holds. For an option outside the script, the run uses the engine by hash, the reruns and the malformed-input check of D4-100 item 2 pass, and the engine emits no record or field the script does not emit now. D1 then closes HR-23 in the decision log, or brings it back to the owner with the measurement (D4-98).
- Owed: the same cases on the real sensor over the rig (the sensor's brief and D6's rig brief).
- Explicit exclusions: no Suricata change beyond the comparison; no detector rule that takes a DNP3 service from a flow's responder; no session content read beyond the script's; no device contact.
- Uncertainty or safety risks:
  - A patched or added analyzer is new parsing code for untrusted traffic on the sensor host (HR-21).
  - Which ports relays and masters use is `inference` until H-23 (D2).
- Scratch files: `d4-hr23-*`, `d6-hr23-*`

### P4-4-HR22S (D4; D6 for the held-out set): a Modbus/TCP signature measured on new held-out captures
- Objective and rationale: HR-22 stands open at item 4's gate. It closes only when a signature is adopted on a counted run with new held-out captures (D4-94, D4-98).
- Owner, and the reviewers: D4 builds the signature. D6 picks and pins the held-out set and the pass conditions. D2 reviews for Modbus, and D7 reviews the held-out captures' licences.
- Required inputs and dependencies:
  - HR-22 and its measured limits (a) to (e);
  - `docs/phase4/D4-engine-linux-eval.md` section 10;
  - D6's pass conditions on #642 and #647, and D1's ruling 6845247619 on #643.
- Files or modules each role may modify: D4, `modules/telemetry/experiments/engine-linux/`; D6, the GT-PCAP paths, which hold the held-out set's pin file. A held-out capture is committed only when its licence allows it, as D7 decides. Otherwise the workflow fetches it by the pinned hash, and D4 may change `.github/workflows/d4-engine-linux-eval.yml` for that fetch, with D6's review.
- Expected interfaces: C13 0.2, unchanged.
- Deliverable:
  - **The signature is frozen by hash before the held-out set can be seen** (D6's B4 on #670). The repository is public, and every agent works on one PC, so a set in a PR is seen. That is a new mechanism, so D4 and D6 agree its form in comments before either PR (D4-99). The two candidates:
    - D4 pins the signature's text and its script hash before D6 publishes the set;
    - D6 first commits only a hash of the set's manifest, and reveals the manifest after the signature is pinned.
  - D6's conditions, with `adopt-when` stated, are pinned before the counted run. D6 names the file that holds the set's fetch pins, and edits it.
  - Then the counted run.
- Acceptance tests: `adopt-when` is met on the counted run, with its control on port 502 and no regression of E-D4-03's rows. D1 rules on adoption, and on whether HR-22 closes.
- Owed: none in this brief.
- Explicit exclusions: no per-site port list as a fix (D1 on #637); no device contact.
- Uncertainty or safety risks: a signature is also an evasion surface, as limit (c) shows.
- Scratch files: `d4-hr22s-*`, `d6-hr22s-*`

### P4-4-DO (D3, D5 and D6): the `drain-only` audit gap on `main` (F-028)
- Objective and rationale: a database's `drain-only` mode, in any database including the slice's (a Syslog flood fills one), yields a `store.mode_change` reason that C8's pattern refuses, so the change is not recorded (D3's finding on #663, 6852333699). There are three writers: `modeChanged` and `commitDeferred` in `platform/node/runtime.go`, and the sensor manager's `recordMode`, which `sensorModeChanged` and `flushModeChanges` call (`platform/node/sensormgr.go`). D1 ruled that the writer maps `-` to `_` (`drain_only`), and that C8's pattern stays (6852845352). This brief also carries D5's #655 follow-ups (D4-100 item 5).
- Owner, and the reviewers:
  - D3 drafts the C8 0.13 sentence, and D5 drafts the C5 sentence, in the PR's body. D1 approves both, and writes them on the same branch into `contracts/audit/doc.go` (C8) and `contracts/store/startup.go` (C5, `otsec.store/0.9`), which are D1's.
  - D5 builds `modeReason` with its node test.
  - D6 adds the contract test and records F-028 in `docs/verification.md`.
  - D6 and D3 review D5's code (§5.6). D5 and D1 review D6's contract test, since a D6 instance never reviews another D6 instance's work (D4-91).
- Required inputs and dependencies: D3's 6852333699 and D1's 6852845352 on #663; C8 0.13 as approved in D4-92, and C5 (`otsec.store/0.9`). It starts after P4-4-F27 (3) merges, because D5 runs one task at a time.
- Files or modules each role may modify:
  - D5: `platform/node/`, and `docs/phase4/D5-sensor-node.md` §1.14 for the #655 items;
  - D3: the C8 sentence, in the PR's body;
  - D1: `contracts/audit/doc.go` and `contracts/store/startup.go`, for the two sentences;
  - D6: `tests/contract/` and `docs/verification.md`.
- Expected interfaces: C8 0.13 and C5, with the two sentences as D1 approves them.
- Deliverable: one PR. D3's and D5's sentences and D5's code come first, then D1's two contract sentences; D6 then pushes its contract test to the same branch. The PR merges once. D5's commit also closes the #655 items that D4-100 item 5 gives it, in §1.14: D6's N1 and N2 at `e76f52a8` (the double after a clean stop listed beside case (iv), and both over-counts named), the fourteenth case's wording against T-13 (s), the sixth case's on-time tick, the double-count control's place in `TestSkewCountPrecedence`, and l.670's "costs the whole excursion" (D1's comment 6850989714 on #655).
- Acceptance tests:
  - for each of the three writers, a node test in which a database goes `drain-only` and the record shows `drain_only` and passes C8's pattern. Each has its own control, the mapping removed from that writer, which fails validation;
  - D5's note lists each #655 item as closed;
  - D6's contract test, with its control.
  - Both `go` jobs green.
- Owed: none.
- Explicit exclusions: no change to C8's pattern; no other mode is renamed.
- Uncertainty or safety risks: an audit record that fails validation is lost, which is a P5 observability gap.
- Scratch files: `d5-do-*`, `d3-do-*`, `d6-do-*`

### P4-D6-F027R (D6): F-027's record for #662 and #663, and its gate for D4-96
- Objective and rationale: HANDOFF's checkpoint, item 6. F-027 in `docs/verification.md` must say what #662 and #663 closed: F2, F5, F6, F7, F9's cap and F10, with each test and its control. It must correct its F11 sentence against D1's ruling 3 on #660 (6851490813), and update points 3 and 4 of its gate for D4-96.
- Owner, and the reviewers: D6 writes it. `records-auditor` reads it, D5 reviews it because it records the closings of D5's code, and then D1 reviews it. A D6 instance never reviews another D6 instance's work (D4-91).
- Required inputs and dependencies: F-027; D4-96; `docs/phase4/D5-sensor-node.md` §1.9 at `main`; the reviews and D1's rulings on #660, #662 and #663.
- Files or modules each role may modify: `docs/verification.md` only.
- Expected interfaces: none.
- Deliverable: one documents PR.
- Acceptance tests: each closing named in F-027 cites its test by name and the merged PR. No coupling is written as closed that the table in P4-4-F27 owes.
- Owed: P4-4-F27 (3) and (4)'s closings, which D6 records in a later change after they merge.
- Explicit exclusions: no test code.
- Uncertainty or safety risks: none beyond accuracy.
- Scratch files: `d6-f027r-*`

### P4-4-HR25 (D4; D2, D3, D6 and D7 review): HR-25's fix, a DNP3 analyzer that survives a bad frame (issued 2026-11-14, D4-101)
- Objective and rationale: HR-25 (#677). One failed frame, a TCP content gap, or a link-only frame blinds Zeek's DNP3 analyzer for the rest of a flow, so a later write goes unseen (T0855).
- Owner, and the reviewers: D4 writes the design and the build. D2 reviews for DNP3, D3 for the sensor host's parse surface (HR-21), D6 for testability, and D7 for the patch's pins.
- Required inputs and dependencies:
  - `docs/phase4/D4-hr23-design.md` §5.2 **at `52c7592c`**, the candidate design;
  - every blocking finding on it, each of which this brief must answer: D2's B1, N1 and N2 (6866220392); D3's B4, B5 and N6 to N9 (6866236602); D6's B1 (a) to (c) and B2's resync parts (6866520537);
  - HR-25's row, and D1's split ruling 6866534402.
  - It starts after #675 merges, because it patches the same file as HR-23's option (i).
- Files or modules each role may modify:
  - D4: a new `docs/phase4/D4-hr25-design.md`, and later `modules/telemetry/experiments/engine-linux/zeek-patch/`;
  - D6: the GT-PCAP paths.
- Expected interfaces: C13 0.3 (D4-102). Carrying the per-flow failure count to the node is a C13 minor that goes with the `undecoded` brief (D4-90), and D1 approves it.
- Deliverable:
  1. The design note, with its options agreed in comments first (D4-99).
  2. D6's cases (the `dnp3-resync-*` ids, each naming its transport) and pass conditions, pinned before any counted run.
  3. The build and its counted run, as one patch on top of HR-23's option (i).
- Acceptance tests:
  - the cases pass on the counted run, with the control as on `main`, C1p, and the option (i) build as controls; they cover each of the four routes in HR-25's "When it closes" (D4-102 item 7);
  - the fuzz terms of D1's 6864990229 are met, with the resync paths in the coverage condition;
  - no E-D4-03 row regresses;
  - each implementer runs the self-check list in this file and says in the PR which items apply.
- Owed: the rig legs, by the sensor's brief.
- Explicit exclusions: no device contact (the TCP-after-bad-CRC H-row needs the owner's authorization); no reading of session content.
- Uncertainty or safety risks: new hand-written C++ in `DNP3.cc`'s buffer code (D3), and a scan that an attacker could use to smuggle frames (D2, D3).
- Scratch files: `d4-hr25-*`, `d6-hr25-*`
- Result: the design is #782 (`c3edfd8a`); deliverable 2 is #698 (`5f88510f`); deliverable 3 was split in D4-111 item 5 into #714 (`8c5e3a92`), brief P4-4-HR2325S (option (a)'s cases are its deliverable 3, #787, `1ac35c4b`) and D4's build, which D4-124 item 2.2 splits into HR25-B1 (#789, merged as `45d199f9`), B2 (brief HR25-B2, "After D4-130") and B3.

## After D4-102: the approved contracts in code (issued 2026-11-14, D4-103)

The common rules are those of "The third part of item 4: implementation", F-027's gate included. A contract approved as text is coded exactly as approved. If the code shows the text is wrong, the text's owner raises it with D1 before the merge, and the change goes to the same reviewers.

### P4-4-CC (D4, D5, D2, D3, D6 and D7): the approved contracts in code
- Objective and rationale: code the contracts approved in D4-92 and D4-102, with D6's contract tests, and the node-side work that D4-102 item 5 owes. The later briefs build on these packages: the C13 0.2 intake, the dialer and enrolment, HR-24's stage 3 and the sensor. The contracts are:
  - C13 0.2 and 0.3 (`contracts/netobs`);
  - C4 0.4 (`contracts/event`);
  - C2 0.10 (`contracts/adapter`);
  - C7 0.11 (`contracts/authz`);
  - C8 0.13 (`contracts/audit`).
- Owner, and the reviewers (CLAUDE.md §5.6, shared contracts):
  - D4 codes `contracts/netobs` and `contracts/event`. D6, D5 and D3 review.
  - D5 codes the node's parts, C8-1's fold test among them. D6, D3 and D4 review.
  - D2 codes C2 0.10 in `contracts/adapter`, `modules/ied/telnet` and `modules/ied/sel751`, and D3 codes the collector's two seams. D6, D4 and D5 review the PR, D3 reviews D2's part, and D2 reviews D3's.
  - D3 codes C7 0.11 and C8 0.13. D6 and D5 review.
  - D6 writes the contract tests named below and the `a6-*` job. The role whose code a test checks reviews it, because no D6 instance reviews another's work (D4-91).
  - D7 writes deliverable 6. D3 and D6 review.
- Required inputs and dependencies:
  - **C13 0.2:** `docs/phase4/D4-c13-0.2-proposal.md`, above all §1, §3, §4, §6.1, §11 (CH-35, CH-36), §12 and §15.
  - **C13 0.3:** `docs/phase4/D4-c13-0.3-proposal.md` §0 to §6, §9, §11 and §12.
  - **C4 0.4:** `docs/phase4/D4-c4-0.4-proposal.md`.
  - **C2 0.10:** `docs/phase4/D2-c2-0.10-proposal.md` §1 to §8.
  - **C7 0.11 and C8 0.13:** `docs/phase4/D3-sensor-link.md` §11.1, §11.2 and §11.5.
  - **The node:** `docs/phase4/D5-sensor-node.md` §1.10 and §1.15.
  - **Decisions:** D4-92, D4-102 items 2, 5 and 6, and D4-103.
  - **When each role starts.** Each role runs one task at a time.
    - D2, D3 (the seams) and D6 (deliverable 0) start at once.
    - D4 takes this brief before P4-4-HR25 (D4-103).
    - D5 takes its parts after P4-4-F27 (4)'s second half and P4-4-DO.
    - D3 takes C7 and C8 after the seams.
- Files or modules each role may modify:
  - **D4:** `contracts/netobs`, `contracts/event`, and the goldens under `modules/telemetry/` that pin `otsec.event/0.3` (those in `modules/telemetry/normalize/testdata/syslog/` among them).
  - **D5:**
    - `platform/node` and `platform/sensorlink`;
    - `platform/store`, for E4-7's store leg only;
    - `docs/phase4/D5-sensor-node.md`, for item 5 (c)'s text and the status lists below.
  - **D2:** `contracts/adapter` with its `testdata/`, `modules/ied/telnet` and `modules/ied/sel751`.
  - **D3:** `modules/security/collector` (the two seams only), `contracts/authz` and `contracts/audit`.
  - **D6:**
    - `tests/contract/`;
    - `tests/integration/`, for C2's tests 7, 8 and 10;
    - `tests/security/`, for deliverable 5's test of the two kinds;
    - new `.github/workflows/a6-*.yml` files, for C2's test 6 (i), and for tests 8 and 10, which need a network namespace with nft.
    - the existing tests under `tests/contract/` that pin a version this brief moves (`c4_v03_d6_test.go` among them), on the same branch as the move.
  - **D7:** `docs/release.md`.
  - **Each coding role:** its contract's row in `contracts/README.md`'s version table.
  - P4-4-DO also edits `contracts/audit/doc.go`. Whichever PR merges second rebases and keeps both changes.
  - A test or golden elsewhere that pins a version this brief moves is changed by its path's owner, on the same branch, and the PR names it.
  - Nothing else. A change in another role's path comes back to D1.
- Expected interfaces:
  - The approved texts above.
  - D4-102 item 5 (f): the overlap count is `to_device_overlap_octets`.
  - Every CH-52 to CH-55 field is a pointer, or an equivalent that keeps absent, `0` and `false` apart (0.3 §1.1).
- Deliverable. The C13 and C4 deliverables merge in the order 0 to 3, and no intermediate `main` may weaken a guarantee. Deliverables 4 and 5 run beside them.
  0. **D6, on the old readers, first.** Each fixture is written from the approved text and read by `main`'s code. Each merges before the deliverable that removes that reader.
     - **R-3:** a 0.2 fixture, read by the 0.1 code. It merges before deliverable 2.
     - **E4-4:** a 0.4 fixture, read by the 0.3 code. It merges before deliverable 2.
     - **E4-7's backward leg:** a stored 0.4 event of each type, read by the 0.3 `Decode`. It merges before deliverable 2.
     - **C8-1's old-reader leg:** a 0.13 record of each new action, refused by the 0.12 reader. It merges before deliverable 5.
  1. **The bridge, on the 0.1 code.** One PR: D4's commits, then D5's.
     - **CH-35's items 3 and 4,** in `contracts/netobs` (D4).
     - **CH-35's items 1 and 2,** in `detectorCheckpoints` (D5).
     - **CH-35's item 5,** in `Link.record`'s tie (D5).
     - **D4-102 item 5 (d),** in `alertsAfter` (D5): skip, count and alarm, with `detector_alerts_unreadable` and `network-alert-unreadable` (0.3 §1.2).
     - **D5's note:** item 5 (c)'s expiry text, with its two points, and the four status names of 0.3 §1.1 and §1.2 added to its lists. The code of (c) is owed (below).
     - **Tests (D5):** R-4; N-13's leg (2); and item 5's own test on this code: a held 0.2 body, tied, keeps `made_utc` and its `node` marks. Its control is a tie that re-encodes with 0.1's type.
  2. **C13 0.2 and C4 0.4 (D4).** One PR, or stacked PRs merged together.
     - **The four channel messages,** with their strict decoding.
     - **The pure checks:** a hello, an `ack`, a `tick`, and a record's place in its run.
     - **Every new field** of 0.2 §1 and §11.
     - **CH-47:** the alert's three `asset_id` values and its two details.
     - **`otsec.netcheckpoint/0.2`.**
     - **C4 0.4:** `Identifier` and `self` at minor 4, with C4-0.4-1 to C4-0.4-3.
     - **What the 0.2 code keeps:** bridge items 1, 2 and 5 for a later minor, and (d) (D4-102 item 5 (e)).
     - **The read of a 0.1 detector checkpoint** (CH-35's table, "Read"):
       - D6's contract leg: the 0.2 `DecodeDetectorCheckpoint` reads a 0.1 document strictly, with coverage that lacks the two new fields;
       - D5's node leg: a node at this code restores from a 0.1 checkpoint with no alarm, and writes 0.2 next. Its control is an exact match on the 0.2 identifier.
     - **The node's C13 0.1 channel stays as it is** (D4-103). The package keeps the reader `main`'s intake uses, and the C13 0.2 intake brief moves the channel.
     - **D5's commits:**
       - N-13's legs (1) and (4), run on this code with a 0.3 fixture;
       - E4-6, over an event built by hand with `contracts/event` and `contracts/syslog`. That pins C4 0.4 §4's estimate. The node's builder leg is owed (below);
       - E4-7's store leg.
     - **D6, after this merges and before deliverable 3:** N-12's first case, a 0.3 stored `end` written from the 0.3 text and read by the 0.2 decoder.
  3. **C13 0.3.** D4's commits, then D5's.
     - **D4:**
       - CH-51's rule token and its head grammar. The judgement is HR-24's stage 3.
       - CH-52 to CH-55's fields.
       - `frame_stage`, and the agent's two counts.
       - `otsec.netcheckpoint/0.3`, which this code always writes (0.3 §1.2).
     - **D5:**
       - the 0.3 node reads a 0.2 checkpoint and a 0.1 checkpoint, with N-13's leg (3);
       - N-8's leg (2), through `Link.record`.
  4. **C2 0.10.** One PR: D2's commits, then D3's. It runs beside 1 to 3.
     - §1 to §5 of the proposal, with the future-version fixtures moved to 0.11 (§5).
     - The half-close, only on the four conditions of D4-102 item 5 (a), and within C2 0.10 §1.3 condition 5's bound: the close phase ends by QUI's send plus one `step_timeout_ms`.
  5. **C7 0.11 and C8 0.13 (D3, and D5 for the fold).** They run beside 1 to 3.
     - C7-1 to C7-3 and C7-7, in `contracts/authz`.
     - C8-1 to C8-4, C8-6, C8-8 and C8-9, in `contracts/audit`, with their schemas and goldens.
     - **C8-1's fold test (D5, `platform/node`):** the scheduler's fold, with the 0.13 reader and a chain that holds each new action and a `collector.request` with a sensor target, holds no run. Its control is the reader with the three new actions removed, as the 0.12 reader has it, which holds every run.
     - **No product path accepts, relays or applies the two new kinds** (D4-103). D6 shows it in `tests/security/`, on loopback:
       - a request file of each kind is not relayed by the node;
       - a verified request of each kind that reaches the collector's pipeline is refused.

       The controls are the kind added to `relayKinds`, and a case added to `decideAdmin`. D3 and D5 review the test.
     - Owed (below): C7-4 and C8-5, which the node and the agent apply; C7-5, the collector's part; C7-6, whose package only the sensor's program imports; C8-7, a node rule; and the node's writers.
  6. **D7, after 3, 4 and 5 merge.** In `docs/release.md`:
     - CH-35's bridge, as 0.2's rollback floor: deliverable 1's merge commit, with the configuration shape that rolls back with it (CH-35; `docs/phase4/D5-sensor-node.md` §1.15 item 4).
     - 0.3 §1.2's rollback floor: deliverable 2's merge commit, which carries bridge items 1, 2 and 5 and (d).
     - C2 0.10, which rolls back with C13 0.3 and the node build that reads them (C2 0.10 §4).
     - C4 0.4: receivers first (C4 0.4 §3), and the condition that no pending event outlives the process that built it (§1.15 item 7).
     - C8 0.13's reader floor is P4-D7-2's: deliverable 5's merge commit, at which C8-1's fold test passed. D7 may deliver both briefs in one PR.
- Acceptance tests:
  - **D6's contract tests, each with its control.** Each is pushed to its package's branch before that PR merges, as in P4-4-DO.
    - **C13 0.2:** every §15 row whose "Where" names Contract. A leg of such a row that needs the dialer, the node's intake, the detector or the rig is owed (below).
    - **C13 0.3:** N-1, N-2's legs (1) and (2), N-4, N-5, N-7, N-9's decoder half, and N-12's other cases.
    - **C4 0.4:** E4-1, E4-2, E4-3, E4-5, E4-8, and E4-7's forward contract leg.
    - **C2 0.10:**
      - tests 1 to 6, with 6 (i) as the `a6-*` job and 6 (ii) in `tests/contract`;
      - tests 7 and 10, and test 8's CI-Linux legs, as integration tests. Test 7's far end may be a Go far end that records the far side, in `tests/integration/`, as `sel751datef`'s scripted relay is.
    - **C7 0.11 and C8 0.13:** the contract tests of C7-1 to C7-3, C7-7, C8-1 to C8-4, C8-6, C8-8 and C8-9. Their node and rig legs are owed, except C8-1's fold test, which runs in deliverable 5.
  - **The backward fixtures also hold forward.** On deliverable 2's branch, D6's valid 0.2 and 0.4 fixtures validate under the new code at its own minor, and E4-4's fixture without `diff.packets` is still refused. On deliverable 3's branch, N-12's first-case fixture validates under the 0.3 code. On deliverable 5's branch, the 0.13 records validate.
  - **Later-minor legs move with the minor** (C2 0.10 §5's rule, applied to C13). A leg that tests a later minor's checkpoint, held body or `degraded` value moves to the package's own minor + 1 on the branch that moves the minor. At deliverable 2 that is R-4's 0.2 checkpoint, the bridge's `degraded` value, and item 5's held 0.2 body. The bridge's three `asset_id` values become 0.2's own and do not move. At deliverable 3 it is N-13's legs (1) and (4).
  - **D6 instances (D4-91).** For each PR, one D6 instance writes the tests and a different one reviews the other roles' commits. The reviewing instance does not review the tests. D1's launch brief names who wrote what.
  - **Goldens.** The 0.9 C2 goldens, the 0.1 C13 records and the 0.3 C4 events still validate.
  - **The `a6-*` jobs for C2's tests 6 (i), 8 and 10** run on pull requests that touch `contracts/adapter`, `modules/ied/telnet`, `modules/ied/sel751`, `modules/security/collector`, the tests' own directories or the job's workflow file, and on pushes to `main`. They are green on deliverable 4's head. D1 adds them to CLAUDE.md's merge check for such pull requests in deliverable 4's PR, as for `a6-gt-pcap`.
  - **F-027's gate.** Each PR shows `git grep` of the callers, outside `_test.go` files, of every new exported function that judges a hello, a `tick`, an `ack` or a record's place. Each grep prints only the definition. Deliverable 5 also shows `git grep` of `node.sensor_enrol`, `node.sensor_revoke`, `KindNodeSensorEnrol` and `KindNodeSensorRevoke` in `cmd/`, `platform/` and `modules/`, outside `_test.go` files, printing nothing, beside D6's test above.
  - **Evidence.** Each implementer runs the self-check list in this file and says in the PR which items apply.
  - **Reviews.** The reviewers above pass each PR at its merged head.
- Owed:

  | Test | Owed by |
  | --- | --- |
  | C13 0.2 §15's rig rows, and the rig legs of the other rows | the sensor's brief and D6's rig brief |
  | C13 0.2 §15's node legs that need enrolment, renewal, revocation or a re-arm: M-9's `TestSensorEnrolClosesOldConnection`, M-11, H-7's `renew` leg, H-8, H-9, H-11, V-11, V-12 and V-15; and the `sensor.link_refused` legs of H-1, H-4 and T-5 | the dialer-and-enrolment brief |
  | C13 0.2 §15's other node legs, R-5's cursor leg in `Record.Bytes` among them | the C13 0.2 intake brief |
  | C13 0.2 §15's dialer and hello legs, M-6's dialer leg among them | the dialer-and-enrolment brief |
  | C13 0.2 §15's detector legs: S-7's, T-6 and U-3 | the C13 0.2 intake brief, with D4's detector change |
  | `TestSchedulerPanicTakenAsTimeout` (T-12) and `TestResultTimeoutKeepsSession`, from P4-4-F27's F4 row | the C13 0.2 intake brief, with D4's detector change for `hold-timeout` |
  | C13 0.3: N-2's leg (3), N-3, N-8's leg (1), N-15, N-16 and N-17 | P4-4-HR24's stage 3 (D4's rule, D5's node legs) |
  | C13 0.3: N-14 | the C13 0.2 intake brief, with P4-4-HR24's stage 3 |
  | C13 0.3: N-9's node half, N-18's node legs, and item 5 (c)'s code | the C13 0.2 intake brief |
  | C13 0.3: N-6, N-8's leg (3), N-10, N-11, N-18's rig legs and N-19 | the sensor's brief and D6's rig brief |
  | C2 0.10: test 8's Windows leg | the brief that adds WinDivert to D7's inventory (D4-98) |
  | C2 0.10: test 9 | P4-4-HR24's stage 3 |
  | C4 0.4: E4-6's builder leg, the node's own worst-case `sensor.counters` within 2,048 octets on the default target | the C13 0.2 intake brief |
  | C4 0.4: E4-7's node leg, `TestHeldPoolEventBuiltAtWrite` | the C13 0.2 intake brief |
  | C7-4's node test, C7-5, C8-5 and C8-7 (SL-T13's legs), and the node's writers of C8-1 to C8-6 | the dialer-and-enrolment brief |
  | C7-6 with its import test, and C7-4's agent legs (SL-T4) | the sensor's brief |
  | C8 0.13's node legs (D4-107 item 2): T1's clamp and its node-start step check, K1's count, and F1's map with its three controls | the dialer-and-enrolment brief (D5) |
  | D4-106 item 1.6: D3's condition 1 test, and the tied leg of D4-104 item 1.3's test (its `sensor.link_refused` legs are in the row above that names H-1) | the C13 0.2 intake brief |
  | A sensor connection live at `sensor-failed` is closed (`docs/phase4/D5-sensor-node.md` §1.9 item 9; D4-107 item 5.2) | the C13 0.2 intake brief (D5) |
  | D4-104 item 1.3's invariant test: a stored record's schema is the minor the node checked strictly on the channel | the C13 0.2 intake brief |
  | D4-105 item 1.4's reading 2 (the agent merges lost spans that touch) and item 2.1 (a 0.3 agent accepts 0.2-stamped node messages) | the sensor's brief |
  | The node's SL-9 asset-address check compares after unmapping an IPv4-mapped IPv6 address on either side (D4-108 item 4) | the dialer-and-enrolment brief |
  | R-6's node leg: the node passes the hello's schema to `DecodeFromSensorIn`; control, a node that decodes every frame with `DecodeFromSensor` (D4-108 item 4) | the C13 0.2 intake brief |
  | The node records `collector.request` in `collector_seq` order within an epoch, with its control (D4-108 item 4) | the dialer-and-enrolment brief |
  | The `sensor.revoked` writer checks the chain for its own record before rewriting after a crash (D4-108 item 4) | the dialer-and-enrolment brief (D5) |
  | C13 0.2: a 0.1 counter sent as `null` on the 0.2 channel is refused (D4-107 item 3.1) | the C13 0.2 intake brief (D4) |

- Explicit exclusions:
  - no product wiring of any path to or from a sensor (F-027's gate);
  - no detector rule: CH-51's judgement is HR-24's stage 3;
  - no change to the engine's script (D4-102 item 6);
  - no value of `docs/phase4/D5-sensor-node.md` §1.10 changes, and C5 does not change;
  - no device contact. C2 0.10 §9's H-rows wait for the owner's authorization.
- Uncertainty or safety risks:
  - **The half-close changes the collector's own device sessions.** It is lifted only on D4-102 item 5 (a)'s conditions, and is shown only against the simulator (`simulated`). What is sent does not change, but the run is longer (C2 0.10 §1.3 condition 5): up to QUI's send plus one step, 60 s at `MaxStepTimeoutMS`. During that time the collector holds the asset's busy claim, and the relay holds one of its two Telnet sessions, at Level 0. C2 0.10 §9's first H-row says how a relay answers the half-close.
  - **Every event is stamped 0.4 at once** (C4 0.4 §3). A receiver that refuses an unknown minor reports `unsupported version` until it is upgraded.
  - **C4 0.4 §4's sizes are an estimate** until E4-6 pins them. If E4-6 fails, the bound goes to D1.
  - **`platform/node`'s Windows run is over its budget** (HANDOFF). D5's new node tests add to it.
- Scratch files: `d4-cc-*`, `d5-cc-*`, `d2-cc-*`, `d3-cc-*`, `d7-cc-*`, and `d6-cc-<deliverable>-*` for each D6 instance.

## After D4-104: a collector defect on `main` (issued 2026-11-15, D4-104)

### P4-COL-1 (D3; D6 and D2 review): `Server.Serve` closes its listener when the server is already closed
- Objective and rationale: P5 (secure failure behaviour), and the defect and failing test of D4-104 item 3.
- Owner, and the reviewers (CLAUDE.md §5.6): D3 writes it. D6 reviews for the test, and D2 for the collector's callers.
- Required inputs and dependencies:
  - D4-104 item 3;
  - `modules/security/collector/server.go` (`Serve` and `Close`), and `TestServeAssetClear` in `cmd/otsec-collector`;
  - run 43522548095.
- Files or modules each role may modify: D3, `modules/security/collector/` only.
- Expected interfaces: no contract change.
- Deliverable: one PR.
- Acceptance tests:
  - **Unit test:** `Close`, then `Serve(ln)`, with `ln` a real listener: TCP on `127.0.0.1:0`, or a Unix socket under `t.TempDir()`, never all interfaces. `Serve` returns `ErrServerClosed`, and `ln` is closed, shown by a second `Listen` on the same address that succeeds. The control is the closed branch without `ln.Close()`.
  - **The existing test:** `TestServeAssetClear` passes by name in `go (ubuntu-latest)`. It skips on Windows, and a skip is not a pass. The unit test above is the fix's proof, because the race's failure rate is unknown.
  - **CI:** both `go` jobs are green.
  - **Self-check:** the implementer runs the self-check list in this file.
- Owed: none.
- Explicit exclusions: no other change to the collector's server or wire.
- Uncertainty or safety risks: none beyond the fix, which only closes a listener the server will never serve.
- Scratch files: `d3-col1-*`

## After D4-109: work resumes (issued 2026-11-15, D4-110)

### P4-NODE-WT (D5; D6 and D3 review): `platform/node` back under its Windows budget, and the stuck-start test that cannot tell its failure
- Objective and rationale: P6 (deterministic verification). `platform/node` took 995.9 s on Windows in `main`'s push run 43748784508 at `6b1a27e3`, against the 720 s budget of D4-22, which D4-44 keeps. D4-101 item 7.6 and D4-107 item 5.4 record the earlier overruns. `TestSensorStartupStuckDoesNotHoldStart` (`platform/node/sensortest`) overran its 2 s bound on `Start` in run 43640098201's first attempt (Windows job 132585557495: "Start did not return within 2s"; D1's rerun passed), and that attempt cannot tell a slow `Start` from one the stuck startup held (D4-104 item 4).
- Owner, and the reviewers (CLAUDE.md §5.6): D5 writes it. D6 reviews for reliability and for every test kept whole. D3 reviews only if a file outside `_test.go` files and test-only packages changes.
- Required inputs and dependencies:
  - D4-22, D4-44, D4-104 item 4 and D4-107 item 5.4 in `docs/phase4/B1-decisions.md`;
  - `.github/workflows/ci.yml`, the steps "platform/node time budget (C5)" and "platform/node start times (P4-H2)";
  - the Windows `go` job logs of run 43748784508 and of run 43640098201's first attempt (job 132585557495; `gh run view 43640098201 --attempt 1`), and the ten slowest tests the budget step prints, led on `6b1a27e3` by `TestC6RefusedMismatchIsNotReadAsNotNamed` (44.9 s) and four `TestConfigRead*` tests (15 to 26 s each).
- Files or modules each role may modify: D5, `platform/node/` and its test packages. "`platform/node`" in this brief means the package `otsec.local/otsec/platform/node`, whose time the budget step reads; its subpackages count only where a test in it calls them. D6, `.github/workflows/ci.yml`'s two `platform/node` steps only, which D1 owns and authorizes D6 to change here (D4-107 item 5.4), if D5's measurement asks for a CI change, in its own PR.
- Expected interfaces: no contract change. No product behaviour changes; a fixture's cost that lives in product code is changed only with D3's review.
- Deliverable:
  1. **The measurement, first, in the PR body:** where the time goes, from the per-test times of at least the last three green `main` Windows runs, with the share of the package's time that each cause takes. The cause is named from the logs and the code (`desk`, `CI-Windows`), or stated `unknown`.
  2. **One PR (D5)** that cuts fixture time until the median of at least three green Windows runs of the PR's final head is under 720 s, as the acceptance tests state, and that fixes `TestSensorStartupStuckDoesNotHoldStart`: its cleanups are registered before the timed wait, and a failure says whether `Start` was slow or held (for example, a control `Start` of the same rig with no stuck startup, timed in the same test).
  3. A CI change (D6), only if item 1 shows one is needed. D5 and D1 review it.
- Acceptance tests:
  - **the time, measured against the runner's noise** (D6's B1 on #708: `main`'s twelve push runs on 2026-11-15 took 641.8 to 1036.8 s, and runs 43717194252 and 43717418661, with `platform/node`'s files unchanged between them, took 725.3 s and 1036.8 s): the median of at least three green Windows `go` runs of the final head is under 720 s, D1 reruns the job for the extra runs, and each run's time is cited. The PR also shows the saving per changed test, from the per-test times of those runs against the same tests in at least three green `main` runs. `main`'s push run after the merge is reported, and is not on its own a pass or a failure;
  - **no test is weakened:** the PR body lists `platform/node`'s test names and counts per OS before and after, from the `go` jobs' logs; no test is removed, skipped or narrowed, no assertion and no approved time bound changes (a negative test's watch window is an approved bound), and no `-short` or OS gate is added. A test made parallel shares no listener, path, clock or service with another, and D6 checks each one;
  - `TestSensorStartupStuckDoesNotHoldStart` is checked by two controls, each with its diff, run and failing line cited: a `Start` that waits for the stuck startup fails it as held, and a `Start` slowed past the bound with no stuck startup fails it as slow, not held. Neither control's output shows the `TempDir` cleanup error (D6's B2 on #708);
  - the self-check list in this file, with the items that apply named in the PR.
- Owed: none.
- Explicit exclusions: no change to the 720 s budget or the 30-minute package timeout (D4-44); no Windows service created outside an elevated run on the owner's word; no run of `tests/security` or `tests/integration/syslogreceive` in full on the owner's PC.
- Uncertainty or safety risks: a fixture shared to save time can hide one test's state from the next; each shared fixture is reset or proven read-only.
- Scratch files: `d5-wt-*`

### P4-COL-2 (D3; D6 and D2 review): `Server.Serve` registers a connection under the lock
- Objective and rationale: P5 (secure failure behaviour). D4-107 item 5.1 (D6's N1 on #693, 6893427637): `Serve` in `modules/security/collector/server.go` calls `s.wg.Add` without holding `s.mu`, so a connection that `Accept` returns just before `Close` can still be decided after `Close` returns.
- Owner, and the reviewers (CLAUDE.md §5.6): D3 writes it. D6 reviews for the test, and D2 for the collector's callers.
- Required inputs and dependencies: D4-107 item 5.1; `Serve` and `Close` in `modules/security/collector/server.go`; brief P4-COL-1 above, whose closed branch this keeps.
- Files or modules each role may modify: D3, `modules/security/collector/` only.
- Expected interfaces: no contract change.
- Deliverable: one PR. After `Accept` returns a connection, `Serve` takes `s.mu`, and if the server is closed it closes the connection unserved and returns `ErrServerClosed`; otherwise it calls `s.wg.Add` before releasing the lock.
- Acceptance tests:
  - **A forced-interleaving unit test:** a test listener whose `Accept` returns a connection only after `Close` has begun. No request on that connection is decided, and `Serve` closes it unserved (D1's ruling 6900059567 on #710). `Close` does not wait for that connection; where a test shows it closed before `Close` returns, the test says what gives that order. The control is `main`, which the test fails.
  - **The surviving half-fix** (D6's B3 on #708): a check under the lock with `wg.Add` after the lock is released is not killed by that test, and `-race` does not flag it. D1 takes the option of recording it, not a test-only hook in the collector's server: the PR names the mutant, says why the test cannot reach it, and the code comment states that the check and `wg.Add` hold the lock together.
  - **CI:** both `go` jobs green, the new test named as a pass in each, not a skip.
  - **Self-check:** the implementer runs the self-check list in this file.
- Owed: none.
- Explicit exclusions: no other change to the collector's server or wire.
- Uncertainty or safety risks: a lock held across a blocking call; the lock covers only the check and `wg.Add`.
- Scratch files: `d3-col2-*`

### P4-C8-T (D3; D6 review, D1 for the contract): `time.utc`'s comma form refused, and its precision checked
- Objective and rationale: P6. D4-108 item 3.1 (D6's probe on #703, 6898047901), widened by D6's B4 on #708 to every C8 time field whose schema pattern refuses the comma, among them `wall_utc`, `cutoff_utc` and `previous_cutoff_utc` in `store.retention_moved` and `unchanged_at` in `config.change_detected`: `time.utc` in the comma form (`2026-11-15T10:00:00,5Z`) passes `ParseRecord` on `main`, though C8's schema refuses it, and `validateTime` in `contracts/audit/audit.go` counts fraction digits only after a `.`, so the comma form also skips the precision check. N2 closed the same gap for `applied_at`.
- Owner, and the reviewers (CLAUDE.md §5.6): D3 writes it. D6 reviews for the tests, and D1 approves the contract change. D5 reviews if any node writer's output changes.
- Required inputs and dependencies: D4-108 items 1.4 and 3.1; `validateTime` and the schema under `contracts/audit/schema/`; the `applied_at` fix of #699 as the pattern.
- Files or modules each role may modify: D3, `contracts/audit/` (authorized by D1 for this fix).
- Expected interfaces: C8 0.13, no version change: the code is brought to the schema it already states.
- Deliverable: one PR.
- Acceptance tests:
  - `ParseRecord` refuses a record whose `time.utc` uses a comma, for every record kind that carries `time`, and a record whose field is one of the four above, or any other time field whose schema pattern refuses the comma, listed by search of the schema (`issued_at`, whose pattern is only `Z$`, is out: the code is never stricter than the schema), written in the comma form; the control is `main`, which accepts each;
  - the precision check counts the fraction's digits whichever separator reaches it, with both off-by-one mutants on the digit count killed, the under-count `len(t.UTC) - i - 3` among them (D6's N1 on #708);
  - every valid golden under `contracts/audit/testdata/` still parses, and every golden under `testdata/invalid/` is still refused;
  - **CI:** both `go` jobs green; the self-check list, with the items that apply named.
- Owed: none.
- Explicit exclusions: no C8 change beyond the time fields' form and precision.
- Uncertainty or safety risks: a writer that emits the comma form today would have its records refused; the PR states, by search, that no writer on `main` does.
- Scratch files: `d3-c8t-*`

### P4-4-HR2325S (D6; D4 and D2 review the labels, D3 the parse surface): HR-23's stage-2 cases and the rest of HR-25's inputs (issued 2026-11-15, D4-111)
- Objective and rationale: HR-23 must close on a measured fix before item 4's gate (D4-98); whether HR-25 blocks the gate is still the owner's question (D4-101 item 8). Both counted runs need every input built and pinned first (D4-111 item 5). One generator serves both, so the false-positive set is built once.
- Owner, and the reviewers (CLAUDE.md §5.6): a D6 writing instance. D4 and D2 review the labels; D3 reviews for the sensor host's parse surface (HR-21). No D6 instance that wrote this reviews it.
- Required inputs and dependencies:
  - starts after #714 merges, and builds on its builder;
  - brief P4-4-HR23, stage 2, and `docs/phase4/D4-hr23-design.md` §4.3;
  - `docs/phase4/D4-hr25-design.md` §2.10 and §3; `docs/phase4/D6-hr25-resync-conditions.md`; rows `fp-*`, `chg-malformed`, `chg-eof`, `fuzz-seeds`, `fuzz-bit7`, `rerun-scope`, `s5-*` of `resync-conditions.tsv`;
  - D4's packing of S5's inputs and baselines, 6900746074 on #714, and D4's list of what must be built, 6900745749 (question 4).
- Files or modules each role may modify: D6, the GT-PCAP paths (`tests/integration/gt_pcap/`, `tests/fixtures/network/gt-pcap/`) and `.github/workflows/a6-gt-pcap.yml`. In the two pinned TSVs, only: row `s5-inputs`, for the TCP counts per connection that D4's packing gives, and S5 input (8)'s rows; and the cases of D4-111 item 8.2 and D4-112 item 3.5, after D4's HR-25 design PR for option (a) merges. `test_resync_conditions.py`'s pinned hashes are updated in the same commit.
- Expected interfaces: C13 0.3 (D4-102). No contract change.
- Deliverable, in order, each its own PR:
  1. HR-23's stage-2 cases and pass conditions, the shared false-positive set, and HR-23's malformed set;
  2. S5's inputs (1) to (8) and two baselines, with row `s5-inputs` amended; input (8) is D1's 6902589450 item 3.1. After D4's HR-25 design PR for option (a) merges.
  3. The cases of D4-111 item 8.2 and D4-112 item 3.5, after D4's HR-25 design PR for option (a) merges.
- Acceptance tests:
  - every capture is rebuilt in `a6-gt-pcap`, checked against committed hashes and labels, and each expected tshark difference is listed with its cause, as #714 does;
  - labels come from how each case was built, never from an engine; the control's expected result is pinned row by row, and a row the control passes reads `unknown` for the fix;
  - each builder rule has a test with a named control shown failing;
  - the self-check list in this file, with the items that apply named.
- Owed: the same cases on the real sensor over the rig (the sensor's brief).
- Explicit exclusions: no edit to `pins.env` or `modules/telemetry/`; no engine run that counts; no device contact.
- Uncertainty or safety risks: a label that rests on unread Zeek code is a finding when the run disagrees, never a reason to edit the pin after the run.
- Scratch files: `d6-hr2325s-*`

### P4-4-INT (D5 with D4; D6, D3 and D4 review): the C13 0.2 intake, unwired (issued 2026-11-15, D4-111)
- Objective and rationale: R6 (passive network monitoring) and P5. The node's intake still reads C13 0.1 (D4-103). This brief moves it to the approved C13 0.2 and 0.3 (D4-92, D4-102): heartbeats, coverage gaps, the cursor and `sensorrun.json`, and it carries the owed tests that P4-4-CC's "Owed" table gives to "the C13 0.2 intake brief".
- Owner, and the reviewers (CLAUDE.md §5.6): D5 writes the node's intake; D4 writes the detector change and the C13 code change below. D5's PR: D6 for reliability and the owed tests, D3 for trust boundaries, and D4 for C13's meaning. D4's PR: D6 for detection accuracy, D2 for protocol interpretation, and D5 for the node's calls.
- Required inputs and dependencies:
  - C13 0.2 (`docs/phase4/D4-c13-netobs.md`, `docs/phase4/D4-c13-0.2-proposal.md`, and D4-106 item 1.3's amended text, which is the source where they differ) and C13 0.3 (`docs/phase4/D4-c13-0.3-proposal.md`); `contracts/netobs/`;
  - `docs/phase4/D5-sensor-node.md` §1.4, §1.6, §1.8, §1.9 and §1.15;
  - P4-4-CC's "Owed" table, the rows whose owner is this brief; D4-104 item 1.3, D4-106 item 1.6, D4-107 items 3.1 and 5.2, and D4-108 item 4;
  - `platform/node` (`netsensor.go`, `sensormgr.go`, `sensor.go`), and `modules/detection/`.
- Files or modules each role may modify: D5, `platform/node/`, `platform/sensorlink/` (D4-112 item 7) and their test packages. D4, `modules/detection/` and `contracts/netobs/` (D1 authorizes the C13 code change named below; no contract text changes).
- Expected interfaces: C13 0.2 and 0.3, C4 0.4 and C5 as on `main`. No contract text changes; a gap found in a contract is raised to D1, never filled in code.
- Deliverable:
  1. **The split first** (D4-99): D5 and D4 agree in comments on one tracking PR which owed test each writes and the order of their PRs, and D1 rules. No intermediate `main` weakens a guarantee.
  2. **D4's PR:** the detector change for `hold-timeout`, and the refusal of a 0.1 counter sent as `null` on the 0.2 channel (D4-107 item 3.1).
  3. **D5's PR:** the intake on C13 0.2 and 0.3, unwired.
- Acceptance tests: each owed test below is a named pass in both `go` jobs, each with its control shown failing (self-check item 1):
  - C13 0.2 §15's node legs that the "Owed" table gives to this brief, R-5's cursor leg in `Record.Bytes` among them;
  - C13 0.2 §15's detector legs S-7's, T-6 and U-3, and `TestSchedulerPanicTakenAsTimeout` (T-12) and `TestResultTimeoutKeepsSession`, with D4's change;
  - C13 0.3: N-9's node half, N-18's node legs and item 5 (c)'s code; N-14 waits for P4-4-HR24's stage 3 and stays owed if that has not merged;
  - C4 0.4: E4-6's builder leg (the node's own worst-case `sensor.counters` within 2,048 octets on the default target) and E4-7's node leg, `TestHeldPoolEventBuiltAtWrite`;
  - D4-106 item 1.6's D3 condition-1 test and the tied leg of D4-104 item 1.3's test;
  - a sensor connection live at `sensor-failed` is closed (D4-107 item 5.2), with a test;
  - D4-104 item 1.3's invariant: a stored record's schema is the minor the node checked strictly on the channel; its control stores the schema the sensor sent;
  - R-6's node leg: the node passes the hello's schema to `DecodeFromSensorIn`; its control decodes every frame with `DecodeFromSensor` (D4-108 item 4);
  - a 0.1 counter sent as `null` on the 0.2 channel is refused (D4's PR);
  - **D4-111 item 4.1:** if a PR of this brief is the first to let the node write an audit record of a sensor kind stamped 0.13 or above, by any means (raising `audit.ContractID` or a node-local constant), the `relayKinds` probe reruns on its head, run by a D6 instance, before `relayKinds` is widened, with the collector check firing;
  - **F-027's gate:** the merge-check greps show no product caller of `ServeSensor`, no `network_sensor` section outside the tests, and no wired intake entry point (D4-96);
  - the self-check list in this file, with the items that apply named.
- Owed: the rig legs (the sensor's brief and D6's rig brief); N-14 if P4-4-HR24's stage 3 has not merged.
- Explicit exclusions: no product wiring of any sensor path (F-027's gate); no dialer or enrolment (P4-4-DE); no detector rule beyond `hold-timeout` (CH-51 is HR-24's stage 3); no change to the engine's script.
- Uncertainty or safety risks: the intake reads data from another host; every decode is strict on the channel's minor, and a refused frame never reaches the store.
- Scratch files: `d5-int-*`, `d4-int-*`

### P4-4-DE (D5 with D3; D6, D3 and D2 review): the dialer and enrolment, unwired (issued 2026-11-15, D4-111)
- Objective and rationale: R6 and P4, P5. The node dials its sensor, enrols, renews and revokes its key, and writes the C8 sensor records. It carries the owed tests that P4-4-CC's "Owed" table gives to "the dialer-and-enrolment brief", and those of D4-111 item 4. It starts after P4-4-INT's D5 PR merges.
- Owner, and the reviewers (CLAUDE.md §5.6): D5 writes the node's dialer, enrolment and writers; D3 writes any change under `modules/security/` and `cmd/otsec-collector/` (C7-5, the collector's part). D6 reviews for the owed tests, D3 for trust boundaries in D5's PR, D5 for the node's calls in D3's, and D2 for the collector's callers.
- Required inputs and dependencies:
  - `docs/phase4/D3-sensor-link.md` (SL-9, SL-13 to SL-16, enrolment step 4, §11.2); `docs/phase4/D5-sensor-node.md` §1.1, §1.3, §1.5 and §1.7;
  - C7 0.11 and C8 0.13 as coded (#699), with D4-107 item 2 and D4-108 items 1 and 4;
  - P4-4-CC's "Owed" table, the rows whose owner is this brief; D4-111 item 4.
- Files or modules each role may modify: D5, `platform/node/` and its test packages. D3, `modules/security/` and `cmd/otsec-collector/`. A D6 writing instance, `tests/security/sensor_kinds_no_path_d6_test.go`: it writes item 4.2's replacement test in its own PR, which passes on `main` before the widening, and in the PR that widens `relayKinds`, D5 removes the old test's sensor legs, which D1 authorizes here, with that D6 instance's review.
- Expected interfaces: C7 0.11, C8 0.13, C13 0.2 and 0.3. No contract text changes.
- Deliverable: the split agreed in comments first (D4-99), then D3's PR (if any) and D5's PR, merged unwired. The product wiring comes only in the PR that passes the last owed test (D4-96), and that PR is named in the split.
- Acceptance tests: each owed test below is a named pass in both `go` jobs, with its control shown failing:
  - C13 0.2 §15's node legs that need enrolment, renewal, revocation or a re-arm: M-9's `TestSensorEnrolClosesOldConnection`, M-11, H-7's `renew` leg, H-8, H-9, H-11, V-11, V-12 and V-15; the `sensor.link_refused` legs of H-1, H-4 and T-5; and the dialer and hello legs, M-6's dialer leg among them;
  - C7-4's node test, C7-5, C8-5 and C8-7 (SL-T13's legs), and the node's writers of C8-1 to C8-6;
  - C8 0.13's node legs (D4-107 item 2): T1's clamp and its node-start step check, K1's count, and F1's map with its three controls;
  - SL-9's asset-address check compares after unmapping an IPv4-mapped IPv6 address on either side (D4-108 item 4);
  - the node records `collector.request` in `collector_seq` order within an epoch; its control is a collector that answers a lower number (D4-108 item 4);
  - the `sensor.revoked` writer checks the chain for its own record before rewriting after a crash (D4-108 item 4);
  - **D4-111 item 4.1:** if this brief's PR is the first to let the node write an audit record of a sensor kind stamped 0.13 or above, by any means (raising `audit.ContractID` or a node-local constant), the `relayKinds` probe reruns on its head, run by a D6 instance, before `relayKinds` is widened, with the collector check firing;
  - **D4-111 item 4.2:** the node acts on a sensor kind only after a verified acceptance (C8-8); its control is a node that acts on an unverified or refused reply. It replaces the sensor legs of `TestD6SensorKindsNotRelayedByNode` once `relayKinds` is widened;
  - F-027's merge-check greps, until the wiring PR;
  - the self-check list in this file, with the items that apply named.
- Owed: the rig legs (the sensor's brief and D6's rig brief).
- Explicit exclusions: no contact with any device or site network; no `network_sensor` section outside the tests until F-027's gate lifts; no release.
- Uncertainty or safety risks: the dialer opens a connection from the node to another host (TB-boundary, D3); the enrolment writes key material, and a crash between steps must leave the chain verifiable.
- Scratch files: `d5-de-*`, `d3-de-*`

## After D4-113: the next steps of the checkpoint (issued 2026-11-16, D4-114)

### P4-4-HR23-FUZZ (D4; D6 reviews, runs and judges; D3 the parse surface; D7 the pins): the sanitizer fuzz workflow
- Objective and rationale: HR-23 must close on a measured fix before item 4's gate (D4-98). The fuzz workflow goes in D4's own PR, after #715 and before HR-23's counted run (D4-112 item 4.2).
- Owner, and the reviewers: D4 writes it. D6 reviews the workflow, then runs and judges the campaign after merge. D3 reviews the parse surface (HR-21), D2 the CRC fix-up and the seeds (DNP3 framing), and D7 the pins and the build.
- Required inputs and dependencies: `docs/phase4/D4-hr23-design.md` §4.5 and §4.6; D4-112 item 4 and D4-113 item 2; brief P4-4-HR23; `modules/telemetry/experiments/engine-linux/` (`pins.env`, `zeek-patch/`).
- Files or modules each role may modify: D4, `.github/workflows/d4-zeek-dnp3-fuzz.yml` (new, dispatch-only) and `modules/telemetry/experiments/engine-linux/zeek-patch/`; the design note only where a statement must change, named in the PR.
- Expected interfaces: no contract change.
- Deliverable: one PR, branch `agent/telemetry-hr23-fuzz`.
- Acceptance tests: the self-check list; unit tests for the seed conversion and the CRC fix-up, each with a named control shown failing; the disclosure rule of §4.6 enforced and shown by test. A short PR smoke run may be proposed; it is not the run.
- Owed: the campaign itself (D6, after merge).
- Explicit exclusions: no counted run; no change to the measured engine's pins other than added fuzz pins; no detector or C13 change; no device contact. Finding 1 is named by number only (D4-112 item 1).
- Uncertainty or safety risks: the fuzzing engine's handling of an uncaught throw at cleanup is `inference` (§4.6).
- Scratch files: `d4-hr23fuzz-*`

### P4-4-HR25-ROWS (D3; records-auditor first, then D4 and D6 review): the HR-25 and R-1 rows
- Owner, and the reviewers: D3 writes it. records-auditor reads it first; D4 and D6 review together on one head.
- Objective and rationale: D4-112 item 6 and D4-113 item 2.3. The rows merge before D4's HR-25 design PR, so each is true at every head.
- Required inputs and dependencies: those items; `docs/phase4/D4-hr23-design.md` §4.6, §4.7 and §5; `docs/phase4/D4-hr25-design.md`.
- Files or modules each role may modify: D3, `docs/threat-model.md`.
- Expected interfaces: none.
- Deliverable: one documents PR, branch `agent/security-hr25-rows`.
- Acceptance tests: each new sentence cites its source; no sentence claims a fix not on `main`.
- Owed: none.
- Explicit exclusions: finding 1 is named by number only.
- Uncertainty or safety risks: none beyond the rows.
- Scratch files: `d3-hr25rows-*`

### P4-D7-P1 (D7 with D3 under AP-31; records-auditor first, then D3 and D6 review): what the shipped sensor image carries
- Owner, and the reviewers (CLAUDE.md §5.6): D7 writes it. records-auditor reads it first; D3 (the update path's security, and AP-31's choices) and D6 (independent tests) review together.
- Objective and rationale: D4-112 item 4.6. What the shipped image carries, and the source offer and licence text that ADR-0009 requires, are settled before HR-23's counted run. The image measured is the one shipped.
- Required inputs and dependencies: ADR-0009; `docs/release.md`; `docs/phase4/D4-hr23-design.md` §4.5; the image build in `modules/telemetry/experiments/engine-linux/`; AP-30 to AP-32.
- Files or modules each role may modify: D7, `docs/release.md`.
- Expected interfaces: none.
- Deliverable: one documents PR, branch `agent/release-p1-image`: the image's content today, the options for the shipped image, the copyleft components with the source bundle, and what D4 owes before the counted run.
- Acceptance tests: every component and licence statement cites its source and evidence class; nothing unbuilt is claimed.
- Owed: D4's items in the new `docs/release.md` §8.4 (#723), before HR-23's counted run.
- Explicit exclusions: no change to the image build or pins; no keys; nothing published to a registry; finding 1 is named by number only.
- Uncertainty or safety risks: choices that set security policy are D3's (AP-31); D1 rules on the rest (D4-114 item 4).
- Scratch files: `d7-p1-*`

### P4-4-HR2325S PR 1b (D6), under brief P4-4-HR2325S
- D3's M2, the two mid-flow stops of `docs/phase4/D4-hr23-design.md` §4.7 "Both directions", written from the design text (D4-113 item 3.1), on branch `agent/verification-hr2325s-1b`. It merges before HR-23's counted run. The brief's other terms hold. Scratch files: `d6-hr2325s1b-*`.

## After D4-114: Windows test findings (issued 2026-11-17, D4-115)

### P4-NODE-FLK (D5; D6 and D3 review): two Windows test findings in `platform/node/sensortest` and `platform/sensorlink`
- Objective and rationale: P6. `TestSensorStartupStuckDoesNotHoldStart` (D4-112 item 2.4) and `TestSchedulerFirstOnLinkLock` failed on Windows in code the failing PRs did not touch, and blocked #724 and #726.
- Required inputs: HANDOFF, "Test policy"; D4-104 item 4; D4-112 item 2.4; brief P4-NODE-WT; the failing jobs 133698551724 and 133688900667.
- Files: `platform/node/`, `platform/sensorlink/` and their test packages. No contract or CI change.
- Expected interfaces: none changed.
- Deliverable: one PR, branch `agent/platform-node-flk`. For each test, a product fix, or a test change that still fails on the defect it guards, with a named control shown failing.
- Acceptance tests: the self-check list; both tests pass by name in both `go` jobs on three Windows runs of the final head; each control is shown failing.
- Owed: none.
- Exclusions: no product wiring of any sensor path (F-027's gate).
- Uncertainty or safety risks: a bound loosened to pass could hide a held start (D4-104 item 4).
- Scratch files: `d5-flk-*`
- Result: #728, merged (D4-115 item 7).

### P4-STORE-AB (D5; D6 and D3 review): `TestAppendBatch`'s sleep
- Objective and rationale: P6. A 10 ms sleep ordered two goroutines in `contracts/store`'s `TestAppendBatch` (job 133745253598).
- Required inputs: HANDOFF, "Test policy"; D1's finding on #728 (6935245628); `contracts/store`'s `Log.Append` and `TestAppendBatch`.
- Files: `contracts/store/` test files (D1 authorizes this path for this brief). No contract text change.
- Expected interfaces: none changed.
- Deliverable: one PR, branch `agent/platform-store-ab`: a deterministic wait, with a named control; the same pattern elsewhere is listed, not fixed.
- Acceptance tests: the self-check list; the test passes by name in both `go` jobs; 50 local runs.
- Owed: the same pattern elsewhere (D4-115 item 7).
- Exclusions: no change to store behaviour; no CI change.
- Uncertainty or safety risks: none beyond the test.
- Scratch files: `d5-storeab-*`
- Result: #729, merged (D4-115 item 7).

## After D4-115: test findings, nulls on the channel and INT-D5 part 2 (issued 2026-11-17, D4-116)

### P4-SLEEP-ORDER (D5; D6 and D3 review): sleeps that order two tests
- Objective and rationale: P6. D4-115 item 7's open item: `TestGroupsOfAStreamCommitInOrder` (`contracts/store`) and `TestFairLockSchedulerFirst` (`platform/sensorlink`) ordered goroutines by sleeping.
- Required inputs: D4-115 item 7; D1's ruling 6936986476 on #728; #728's and #729's seams.
- Files: the two test files (D1 authorizes `contracts/store/` tests for this brief). No product change.
- Expected interfaces: none changed.
- Deliverable: one PR, branch `agent/platform-sleep-order`, each test ordered by observation, each with a named control.
- Acceptance tests: the self-check list; 50 local runs of each; controls shown failing.
- Owed: none.
- Exclusions: no new product mechanism; test seams stay nil in the product.
- Uncertainty or safety risks: a test that passes without testing anything (D6's B1 on #733).
- Scratch files: `d5-sleep-*`
- Result: #733, merged (D4-116 item 1).

### P4-SYSLOG-OUTAGE (D6; D4 reviews): `TestUnknownShareOverTheOutage`'s baseline
- Objective and rationale: P6. Run 44057337591 failed "counts 473 stored … 472 new rows" in code #731 did not touch.
- Required inputs: HANDOFF, "Test policy"; ci-triage's reading; `modules/telemetry/receive`'s `commitParts`.
- Files: `tests/integration/syslogreceive/`. A product race is reported, not fixed.
- Expected interfaces: none changed.
- Deliverable: one PR, branch `agent/verification-outage-baseline`: a deterministic reproducer, a consistent baseline, a control.
- Acceptance tests: the self-check list; the reproducer's control fails; the outage and restart tests pass.
- Owed: none.
- Exclusions: no weakening of the check that a message counted stored is in the store.
- Uncertainty or safety risks: a race in the product rather than the harness (ruled out by D4 on #734).
- Scratch files: `d6-outage-*`
- Result: #734, merged (D4-116 item 5.1).

### P4-4-NULL (D4; D6, D2, D5 and D3 review): every null refused on the C13 0.2 and 0.3 channel
- Objective and rationale: P5. 34 paths in D4's list (6946933575), and a 35th from D6's N3 on #735, decoded `null` and were accepted, several failing open.
- Required inputs: D1's rulings 6946943860 and 6947324886; D3's conditions on 5937824561.
- Files: `contracts/netobs/` (D1 authorizes) and the two C13 proposal documents.
- Expected interfaces: C13 0.2 and 0.3 gain one sentence; no minor bump.
- Deliverable: one PR, branch `agent/telemetry-null-refuse`: one rule over every key and list element, hello and tick included; keys C13 marks required refused absent.
- Acceptance tests: the self-check list; a table over every path at both minors with the rule-off control; `[null]` legs; omitted optional fields and `[]` still decode; `DecodeStored` control.
- Owed: D4-116 item 4.3.
- Exclusions: the 0.1 channel and the stored path unchanged.
- Uncertainty or safety risks: keys C13 leaves optional (item 4.3).
- Scratch files: `d4-null-*`
- Result: #735, merged (D4-116 item 4).

### P4-FWD-RELP (D4; D6 and D2 review): two rsyslog forwarder tests after repeated RELP breaks
- Objective and rationale: P6. Run 44078255375 failed `TestRsyslogExactlyOnce` and `TestRsyslogKilledMidStream`.
- Required inputs: C6's "Delivery modes"; R1.4; the saved log; `docs/phase2/A4-forward.md`.
- Files: `modules/telemetry/forward/` tests and `relptest`; `docs/phase2/A4-forward.md`.
- Expected interfaces: none changed.
- Deliverable: one PR, branch `agent/telemetry-fwd-relp`: decide product or test with evidence; reproduce repeated breaks without sleeping; fix the wrong side, with a control.
- Acceptance tests: the self-check list; the new test's control fails; the rsyslog tests pass by name on `CI-Linux`.
- Owed: none.
- Exclusions: no contract change without options agreed first.
- Uncertainty or safety risks: the trigger of the breaks is inferred, not measured; the tests now log each break's reason.
- Scratch files: `d4-relp-*`
- Result: #736, merged (D4-116 item 5.2).

### P4-LINK-SFL (D5; D6 and D3 review): `TestSchedulerFirstOnLinkLock`'s timeout on a slow runner
- Objective and rationale: P6. Run 44078255375: a dispatch reached the 2 s bound while the longest recorded turn was 1.0 s.
- Required inputs: D1's ruling 6936986476; #728's and #733's seams.
- Files: `platform/sensorlink/fairlock_test.go`.
- Expected interfaces: none changed.
- Deliverable: one PR, branch `agent/platform-sfl-timeout`: the cause with a reproducer and control; options first if the rule changes.
- Acceptance tests: the self-check list; the reproducer gives the CI message; the four lock tests pass.
- Owed: none.
- Exclusions: no change to the rule.
- Uncertainty or safety risks: the run never recorded the holder's turn length; the cause rests on reasoning and the reproducer.
- Scratch files: `d5-sfl-*`
- Result: #738, merged (D4-116 item 5.3).

### P4-4-INT-D5P2 (D5; D6, D3 and D4 review): INT-D5 part 2
- Objective and rationale: the rows deferred from INT-D5 part 1 (#732), with their mechanisms (D4-116 item 3.1).
- Required inputs: `docs/phase4/D5-p44int-split.md` §2.3, §2.4 and §3; #732's body; D4-116 items 3.2 to 3.5; `docs/phase4/D5-sensor-node.md`.
- Files: `platform/node/`, `platform/sensorlink/` and their test packages; `docs/phase4/D5-sensor-node.md` §1.14 (the `GapRaised` limit, D4-116 item 3.1).
- Expected interfaces: the node's design as approved (D4-92); options first where it is missing or contradicts C13 (D4-99).
- Deliverable: one PR, or at most three proposed in a comment first, each safe to merge alone. D5 proposed three (2a, 2b, 2c; 6952032325), and D1 approved them (6952181701).
- Acceptance tests: the self-check list; each row's test with a control; F-027's greps clean.
- Owed: N-14 after P4-4-HR24's stage 3.
- Exclusions: INT-D5b's aggregate-key legs; P4-4-DE's dialer legs; no product wiring (F-027).
- Uncertainty or safety risks: the size of the work; mechanisms not yet built.
- Scratch files: `d5-p2-*`
- Result: 2a merged (#742, D4-118); 2b is #747 and 2c is #748 (D4-119 items 2.2 and 7).

## After D4-118: findings, contracts and fixes (issued 2026-11-19, D4-119)

Each brief below was issued in the agent's prompt in this form; the full text, and each finding it answers, are on its PR.

### P4-4-HR23-MISS (D4; D6, D2 and D3 review): a capture whose fetch fails is a row, and fails the counted run
- Objective and rationale: D4-118 item 2.5 (D6's finding on #744): a capture dropped with no row while the job stays green. Before HR-23's counted run.
- Required inputs: D4-118 items 2.4, 2.5, 3; `modules/telemetry/experiments/engine-linux/` (`table.py`, `run.sh`, `extra-captures.tsv`); `tests/fixtures/network/public-ot-captures/MANIFEST.tsv`.
- Files: `modules/telemetry/experiments/engine-linux/`, `ids-coverage/fetch_captures.sh`, the engine-run workflow.
- Expected interfaces: none changed; one new row form, "not run (not fetched)".
- Deliverable: one PR: every listed capture has a row; a counted run fails on a missing one.
- Acceptance tests: the self-check list; zero, one and all missing, each with a control.
- Owed: `run.sh public` itself, at its first dispatched run.
- Exclusions: no dispatch; no change to #746.
- Uncertainty or safety risks: none to devices; disclosure as "Waiting on the owner" items 18 and 20.
- Scratch files: `d4-hr23miss-*`
- Result: #751, merged (D4-119 item 1.6).

### P4-D6-EOF1 (D6; D3 and D5 review): reproduce `TestD6SensorKindsRefusedByCollector`'s EOF on Windows
- Objective and rationale: a failure in code #751 did not touch (HANDOFF, "Test policy").
- Required inputs: the failed job of run 44407040278; ci-triage's reading.
- Files: `tests/security/` only.
- Expected interfaces: none changed.
- Deliverable: the server-side reason, with evidence; a test PR if warranted.
- Acceptance tests: the reason shown from a log or a reproduction.
- Owed: none.
- Exclusions: no change to the collector (D3's).
- Uncertainty or safety risks: none beyond the test.
- Scratch files: `d6-eof1-*`
- Result: #752, merged; the cause is D4-119 item 2.4.

### P4-COL-DL (D3; D6 and D5 review): the collector re-arms its write deadline after `Handle`
- Objective and rationale: D4-119 item 2.4.
- Required inputs: D3's 6995797823 and 6995797288, D5's 6995741447 on #752; `modules/security/collector/server.go`.
- Files: `modules/security/collector/` and its tests.
- Expected interfaces: C7 and C8 unchanged; `RequestTimeout`'s comment states what it bounds.
- Deliverable: one PR with T1 to T3 and their mutants; D5's question answered.
- Acceptance tests: the self-check list; `c2-old-reader` and `c2-netns` green.
- Owed: none.
- Exclusions: no change to the node; no new bound.
- Uncertainty or safety risks: timing tests on Windows; injected slow handlers, not disk load.
- Scratch files: `d3-coldl-*`
- Result: #758, merged (D4-119 item 1.8).

### P4-4-C4-05 (D4; D6, D5 and D3 review): the C4 0.5 validator for `sensor.counters`
- Objective and rationale: C4 0.5 approved (D4-119 item 2.5); #747 merges after it.
- Required inputs: `docs/phase4/D4-c4-0.5-proposal.md`; `contracts/event/validate.go`; D4-72.
- Files: `contracts/event/` (D1 authorizes for this brief); the tests D4-119 item 2.7 names.
- Expected interfaces: C4 0.5.
- Deliverable: one PR with E5-1, E5-2, E5-4, E5-8's contract part and E5-7's contract leg, each with a control.
- Acceptance tests: the self-check list; a 0.4 reader still accepts 0.5 events.
- Owed: D6's independent rows (P4-D6-C405); E5-5, E5-6 and E5-9 in #747.
- Exclusions: no node code; no change to C6.
- Uncertainty or safety risks: tests that pin a minor (self-check item 11).
- Scratch files: `d4-c405-*`
- Result: #755, merged (D4-119 item 1.10).

### P4-D6-C405 (D6; D4 and D3 review): independent contract tests for C4 0.5
- Objective and rationale: D6's independent versions of E5-1 to E5-4 and E5-8's leg, from the contract text alone.
- Required inputs: `docs/phase4/D4-c4-0.5-proposal.md`; the public `contracts/event` API.
- Files: `tests/contract/` only.
- Expected interfaces: C4 0.5.
- Deliverable: E5-3 before P4-4-C4-05 (it passes on 0.4), the rest after.
- Acceptance tests: each row with a control that can fail.
- Owed: none.
- Exclusions: no node tests.
- Uncertainty or safety risks: none beyond the tests.
- Scratch files: `d6-c405-*`
- Result: #754 and #756, merged (D4-119 items 1.9 and 1.12).

### P4-D6-PORT1 (D6; D4 and D5 review): the VM1 slice fixture's UDP bind collision
- Objective and rationale: D4-119 item 4.2.
- Required inputs: job 135244642630's log; ci-triage's reading.
- Files: `tests/integration/slice/`.
- Expected interfaces: none changed.
- Deliverable: one PR: a UDP port reserved for UDP, the same pattern fixed in the other slice tests, a test whose control pre-binds the old port.
- Acceptance tests: the self-check list; `full-ci`.
- Owed: none.
- Exclusions: no product code.
- Uncertainty or safety risks: none beyond the harness.
- Scratch files: `d6-port1-*`
- Result: #757, merged (D4-119 item 1.7).

### P4-NODE-PRUNE1 (D5; D6 and D4 review): `TestDetectorPrunedFromStream/none_retained` on CI-Windows
- Objective and rationale: D4-119 item 4.3.
- Required inputs: job 135270762041's log; ci-triage's reading; `tickDetector` (D4-74).
- Files: `platform/node` tests.
- Expected interfaces: none changed.
- Deliverable: one PR: the test waits for the consumer's committed cursor, and closes the runtime on failure; a control under an injected delay.
- Acceptance tests: the self-check list.
- Owed: none.
- Exclusions: no change to the prune boundary or the consumer.
- Uncertainty or safety risks: a wait that hides a missed checkpoint (D6's mutants).
- Scratch files: `d5-prune1-*`
- Result: #759, merged (D4-119 item 1.11).

### P4-4-C13-ABS (D4; D6, D2, D3 and D5 review): the C13 absent and ambiguous keys, in code
- Objective and rationale: D4-117 item 3.9; §15 approved (D4-119 item 2.1).
- Required inputs: §15 of `docs/phase4/D4-c13-0.3-proposal.md`; D4-117 item 3; D4-118 item 4; D1's 6955432193 and 6993015611.
- Files: the C13 contract package and its tests (D1 authorizes for this brief); `platform/node` only for the node-side rules §15 names; `tests/fixtures/network/` if needed.
- Expected interfaces: C13 0.2 and 0.3 in place, no new minor (D4-117 item 3.8).
- Deliverable: one PR, or a split proposed first (D4-99).
- Acceptance tests: the self-check list; D6's "Tests the code PR owes", points 1, 3, 4 and 7, each with a control.
- Owed: the script halves of D6's points 3 and 11, and GT-PCAP cases that need the sensor; D6's old-reader leg.
- Exclusions: no sensor script, no capture, none of §15.10's measurements.
- Uncertainty or safety risks: nothing refused may become accepted except as §15 says; stored records still decode.
- Scratch files: `d4-c13abs-*`
- Result: #760, merged (D4-120 item 1.1).
## After D4-119: options notes, the TCP case and part 2d (issued 2026-11-19, D4-120)

Each brief below was issued in the agent's prompt in this form; the full text, and each finding it answers, are on its PR.

### P4-4-HR23-TCPSHORT (D4; D6, D2 and D3 review): `dnp3-tcp-master-short`, measured or excluded
- Objective and rationale: D4-116 item 6's open item, before HR-23's counted run.
- Required inputs: `docs/phase4/D4-hr23-design.md` §2.3; `modules/telemetry/experiments/engine-linux/`; the held-rows rule (D4-112 item 1.3), which this brief did not name (D4-120 item 4).
- Files: `modules/telemetry/experiments/engine-linux/` and its tests; design §2.3.
- Expected interfaces: none changed.
- Deliverable: one PR: why it was `not run`, and a branch rehearsal or a stated exclusion.
- Acceptance tests: the self-check list; harness changes with controls.
- Owed: D4-120 item 3.7.
- Exclusions: no counted run; no change to #718's cells.
- Uncertainty or safety risks: disclosure (D4-120 item 4).
- Scratch files: `d4-tcpshort-*`
- Result: #764, merged (D4-120 item 1.4).

### P4-4-C13-FWD-OPT (D4; D3, D5, D6 and D7 review; records-auditor first): later C13 minors read forward
- Objective and rationale: D1's ruling 7001264083 on #760, item 3. Options first (D4-99).
- Required inputs: D6's finding 1 on #762; D3's and D6's comments on #760.
- Files: `docs/phase4/D4-c13-forward-read-options.md`.
- Expected interfaces: none changed.
- Deliverable: one documents-only PR with options and a recommendation.
- Acceptance tests: each option's tests with controls named.
- Owed: the code (D4-120 item 3.2).
- Exclusions: no code.
- Uncertainty or safety risks: none beyond the text.
- Scratch files: none
- Result: #763, merged, option (b) approved (D4-120 items 1.3, 2.2).

### P4-NODE-REFUSE-OPT (D5; D3, D4 and D6 review; records-auditor first): the alarmed refusals
- Objective and rationale: #763's conditions 1 and 3 (D4-120 item 2.2). Options first.
- Required inputs: `docs/phase4/D4-c13-forward-read-options.md`; `platform/node`.
- Files: `docs/phase4/D5-refusal-alarms-options.md`.
- Expected interfaces: two new C4 health types (a C4 minor).
- Deliverable: one documents-only PR with options and a recommendation.
- Acceptance tests: T1 to T10 named with controls.
- Owed: the code (D4-120 item 3.1).
- Exclusions: no code.
- Uncertainty or safety risks: none beyond the text.
- Scratch files: `d5-refuse-*`
- Result: #766, merged, approved (D4-120 items 1.6, 2.5).

### P4-4-C4-FWD-OPT (D4; D3, D5, D6 and D7 review; records-auditor first): later C4 minors read forward
- Objective and rationale: D3's F4 on #763; options first.
- Required inputs: `contracts/event`; `ObservationFromEvent`; the approved C13 note.
- Files: `docs/phase4/D4-c4-forward-read-options.md`.
- Expected interfaces: none changed.
- Deliverable: one documents-only PR with options and a recommendation.
- Acceptance tests: each option's tests with controls named.
- Owed: the code (D4-120 item 3.2).
- Exclusions: no code.
- Uncertainty or safety risks: none beyond the text.
- Scratch files: `d4-c4fwd-*`
- Result: #765, merged, option (b) approved (D4-120 items 1.7, 2.6).

### P4-4-INT-D5P2D (D5; D6, D3 and D4 review): INT-D5 part 2d
- Objective and rationale: D1's 6992578863 (option (a)): the late index (§1.6 part (e)) and CH-39's break rule, with the end rule of D1's 7011321374 (option (c)).
- Required inputs: `docs/phase4/D5-sensor-node.md` §1.5, §1.6, §1.14, CH-39; #748's rulings.
- Files: `platform/sensorlink/`, `platform/node/` and their tests; §1.14.
- Expected interfaces: the node's design (D4-92); C13 as on `main`.
- Deliverable: one PR, or a split proposed first.
- Acceptance tests: T-8 and every T-13 leg by name in both `go` jobs; D6's X2 to X4, X6, X9, X10 killed; probe P9 as a test.
- Owed: 2e.
- Exclusions: 2e; INT-D5b's alert-key legs; any wiring (F-027).
- Uncertainty or safety risks: size; the stall stays fail-closed.
- Scratch files: `d5-2d-*`
- Result: #770, merged as `d2c3545e`.

### P4-4-C4-06-DRAFT (D4; D3, D5, D6 and D7 review; records-auditor first): the C4 0.6 proposal
- Objective and rationale: one C4 minor for D4-120 items 2.2, 2.5 and 2.6.
- Required inputs: the three approved notes.
- Files: `docs/phase4/D4-c4-0.6-proposal.md`.
- Expected interfaces: C4 0.6 (proposed).
- Deliverable: one documents-only PR.
- Acceptance tests: E6 rows with controls named; D6's independent rows named.
- Owed: the code.
- Exclusions: no code.
- Uncertainty or safety risks: compatibility with 0.4 and 0.5 readers.
- Scratch files: none
- Result: #768, merged as `5e7f0487`; C4 0.6 approved (D4-121).

## After D4-120: C4 0.6's code, the gap model and HR-23's judge (issued 2026-11-21, D4-121)

### P4-4-C4-06-S1 (D4; D6, D5 and D3 review; D1 the C4 row): C4 0.6 step 1
- Objective and rationale: the 0.6 types, stamp and `netobs.SelfIdentifier()`, with no refusal (proposal §6, "Order", step 1).
- Required inputs: `docs/phase4/D4-c4-0.6-proposal.md` §2, §6 and §8.
- Files: `contracts/event/`, `contracts/netobs/` (`SelfIdentifier` only), the three Syslog goldens, the C4 row of `contracts/README.md`; by D1's authorization, D5's three tests and D6's two pins that §6 marks **Changes**.
- Expected interfaces: C4 0.6 as approved.
- Deliverable: one PR, with no `ErrLaterMinor`, `CheckEventMinor` or change to `validateStored`, `ObservationFromEvent` or `runSessionOf`.
- Acceptance tests: E6-1, E6-2, E6-3 and E6-5's contract part, each with its controls.
- Owed: E6-4 (a), merged first as #771 (D6); D6's independent rows; steps 2 and 3.
- Exclusions: any refusal, node code or wiring.
- Uncertainty or safety risks: closed sets at `self`, open only above it.
- Scratch files: `d4-c406s1-*`
- Result: #772, merged as `9a6df521`.

### P4-4-C4-06-E64A (D6; D4 and D3 review): E6-4 (a) in the 0.5 code
- Objective and rationale: earlier readers read 0.6 with nothing dropped, proved before the 0.6 code lands.
- Required inputs: the proposal's E6-4.
- Files: `tests/contract/`.
- Expected interfaces: C4 0.5 (the reader under test) and C4 0.6 (the fixtures).
- Deliverable: one PR, merged before step 1.
- Acceptance tests: (a), the strict leg and the pinned key paths, each with its control; (b)'s `desk` runs in the header.
- Owed: (c), the head leg, after step 1.
- Exclusions: code outside `tests/contract`.
- Uncertainty or safety risks: the fixtures are written from the text, not from code.
- Scratch files: `d6-e64a-*`
- Result: #771, merged as `e6152113`.

### P4-NODE-ALERTSAFTER (D5; D6 and D3 review): D4-120 item 3.6
- Objective and rationale: a failed `alertsAfter` read must not be taken as a failed restore (D6's F4 on #766; P5).
- Required inputs: D6's F4; the detector's restore path.
- Files: `platform/node/` and its tests.
- Expected interfaces: unchanged.
- Deliverable: one PR, before C4 0.6 step 2.
- Acceptance tests: a read that fails once, and one that keeps failing, each with its control.
- Owed: none.
- Exclusions: C4 0.6, wiring.
- Uncertainty or safety risks: no silent hold-off.
- Scratch files: `d5-alertsafter-*`
- Result: #773, merged as `adad8632`.

### P4-4-INT-D5P2E (D5; D6, D3 and D4 review): INT-D5 part 2e, the gap model
- Objective and rationale: D1's 6992578863 item 3.
- Required inputs: `docs/phase4/D4-c13-0.2-proposal.md` §13 and §15; `docs/phase4/D5-sensor-node.md` §1.4 to §1.6, §1.10 and §1.14; `docs/phase4/D5-p44int-split.md` §2.3; D6's N2 on #770.
- Files: `platform/sensorlink/`, `platform/node/` and their tests; the note's §1.14.
- Expected interfaces: the node's design (D4-92); C13 0.3.
- Deliverable: three PRs, 2e-1, 2e-2 and 2e-3 (D1's 7056051455).
- Acceptance tests: V-1 to V-10, V-13, V-14, V-16, V-17 and K-1 across a restart, by name in both `go` jobs, with controls; D6's N2 controls.
- Owed: V-9's re-arm and `enrolled_at` legs, V-11, V-12 and V-15 (P4-4-DE); the blindness alarms (P4-4-INT-D5-BLIND).
- Exclusions: wiring (F-027); C4 0.6 step 2.
- Uncertainty or safety risks: a gap never starts late or closes early.
- Scratch files: `d5-2e-*`
- Result: 2e-1 is #774, merged as `554f9d12`; 2e-2 is #781, merged as `e2a23806`; 2e-3 is #788, merged as `70389fe6` (D4-131 item 2.3).

### P4-4-HR23-JUDGE (D4; D6, D3 and D2 review; under the held-rows rule): HR-23's judge
- Objective and rationale: `table.py` judges `out-hr23/` with the tokens `reqhdr`, `svc` and `X=code` (D4-113 item 3.2), before HR-23's counted run; with `likely_server_ports` printed under every configuration and the `fp/` set fed and pin-checked (D4-121 item 3.8).
- Required inputs: `hr23-conditions.tsv`; #769's feed; the held-rows files D1 names privately.
- Files: `modules/telemetry/experiments/engine-linux/`; `docs/phase4/D4-hr23-design.md` (harness text).
- Expected interfaces: none changed.
- Deliverable: one PR. The judge's handling of held rows is settled by options first (D4-99).
- Acceptance tests: each rule with its control; no row passes unrun; an unfed `fp` class is never read as zero; `likely_server_ports` printed under every configuration.
- Owed: the counted run, and items held under D4-112 item 1.3, named to D4 privately.
- Exclusions: no engine run, dispatch or image change.
- Uncertainty or safety risks: disclosure. Reviewers post verdicts only.
- Scratch files: `d4-hr23judge-*`
- Result: #776, merged as `4fe8729a`.

## After D4-121: C4 0.6's code and its release rows (issued 2026-11-21, D4-122)

### P4-4-C4-06-S2 (D5; D6, D3 and D4 review): C4 0.6 step 2
- Objective and rationale: the node's refusal alarms and counts (D4-120 items 2.5 and 3.1), before step 3's refusals.
- Required inputs: `docs/phase4/D5-refusal-alarms-options.md` with D1's 7011310755; the proposal §2 to §4 and §7.
- Files: `platform/node/` and its tests; the note's §1.9, §1.11 and §1.14.
- Expected interfaces: C4 0.6 on `main`; no contract change.
- Deliverable: S2-a, then S2-bc (D1's 7056838245).
- Acceptance tests: T2 to T7, T10, E6-16 and E6-18, each with its control.
- Owed: step 3's tests; the durable session count (D4-121 item 3.1).
- Exclusions: the refusals; wiring.
- Uncertainty or safety risks: no false-exact status; no silent hold.
- Scratch files: `d5-c406s2a-*`, `d5-c406s2bc-*`
- Result: #777 and #779, merged as `50f1e56a` and `24296a1a`.

### P4-4-C4-06-D6R (D6; D4 and D3 review): C4 0.6's independent rows
- Objective and rationale: D6's E6-1 to E6-3 and the E6-4 (c) head leg (D4-121 item 3.10).
- Required inputs: the proposal §2 and §6; #771's pins.
- Files: `tests/contract/`.
- Expected interfaces: C4 0.6.
- Deliverable: one PR.
- Acceptance tests: each row's controls; D6's six survivors from #772 killed.
- Owed: E6-6 (with step 3), E6-17.
- Exclusions: code outside `tests/contract`.
- Uncertainty or safety risks: none beyond the proposal's.
- Scratch files: `d6-c406r-*`
- Result: #778, merged as `90b7e56f`.

### P4-4-C4-06-S3 (D4, D5 and D6; D6, D3, D2 and D4 review): C4 0.6 step 3
- Objective and rationale: both later-minor refusals at judging in one merge, the proposal's §5 floor commit.
- Required inputs: the proposal §3, §5 and §6; the two forward-read notes; D1's 7053867485 ruling 2.
- Files: `contracts/netobs/`, `contracts/event/` (D4); `platform/node/` (D5); `tests/contract/` (D6).
- Expected interfaces: C4 0.6; C13 0.3, with no minor change.
- Deliverable: one PR, three halves in turn (D1's 7058903473).
- Acceptance tests: E6-6 to E6-15, each with its controls.
- Owed: E6-17; D7's floor row.
- Exclusions: wiring.
- Uncertainty or safety risks: no joined or hidden refusal; no non-nil observation on refusal.
- Scratch files: `d4-c406s3-*`, `d5-c406s3-*`, `d6-c406s3-*`
- Result: #780, merged as `2326f34f`.

### P4-D7-C406 (D7; records-auditor first, then D3 and D6 review): C4 0.6 in the release record
- Objective and rationale: §7.1's floor row at `2326f34f` and §7.2's C4 0.6 entry with its upgrade notes (D4-121 item 3.4).
- Required inputs: the proposal §4, §5 and §7; D7's verdicts on #768.
- Files: `docs/release.md`.
- Expected interfaces: none changed.
- Deliverable: one documents-only PR.
- Acceptance tests: records-auditor's and the reviewers' reading.
- Owed: none.
- Exclusions: code; HR-23's held items.
- Uncertainty or safety risks: none.
- Scratch files: `d7-c406-*`
- Result: #784, merged as `3bf5397a`.

## After D4-124: the blindness alarms (issued 2026-11-22, D4-125)

### P4-4-INT-D5-BLIND (D5; D6, D3 and D4 review): `sensor-blind`, `sensor-no-heartbeat` and `sensor.past-blind`
- Objective and rationale: the node's alarms for a sensor that heartbeats but does not capture (R6.1 and R6.6, SL-20; ADR-0009, "A sensor that heartbeats but is blind"), held out of 2e by D4-121 item 2.5. Starts after #788 (2e-3) merges, and before P4-4-DE.
- Required inputs: `docs/phase4/D4-c13-0.2-proposal.md` CH-31, CH-44 and CH-45 (the pool), and its K-1 to K-4 rows; `docs/phase4/D5-sensor-node.md` §1.8, and §1.9's pool list; `platform/sensorlink/watch.go` (the capture check 2e-1 built) and `pool.go`; `TestGapFlatCountsCarrierUp`'s comment in `platform/sensorlink/gap_test.go`.
- Files: `platform/sensorlink/`, `platform/node/` and their tests; `docs/phase4/D5-sensor-node.md` §1.8.
- Expected interfaces: the node's design (D4-92); C13 0.3; C4 0.6. No contract minor. If an event's detail needs a field that C4 or C13 does not define, D5 stops and proposes the options on the PR before coding it (CLAUDE.md, "A finding that needs a new mechanism").
- Deliverable: one PR, unwired (F-027's gate holds):
  1. `sensor-blind` per interface under CH-31's rule, judged from current heartbeats only: a late or a backlog heartbeat neither raises nor clears it, though 2e's capture check (`place` in `watch.go`) takes both for R and W. One stretch per sensor, which names every interface blind within it, an interface that goes blind inside the stretch included; through the pool. Its comparison starts again at a new run. A gap opens only when every interface is blind, as 2e already does; this PR adds no gap rule.
  2. `sensor-no-heartbeat` and `coverage: unknown` under CH-44: 60 s of accepted ticks with no current heartbeat, once a stretch; a late or a backlog heartbeat does not end the stretch. While it stands, neither `sensor-unreachable` nor `sensor-blind` is raised or cleared on stale data, and a `sensor-blind` that stands when the stretch begins stays standing through it. This deliverable wins over §1.8's "neither ... can stand", and D5 aligns §1.8 in the same PR.
  3. `sensor.past-blind` under CH-44: a flat stretch seen only in late or backlog heartbeats, written once the backlog drains, one event a stretch, under CH-45's pool and its waiting order.
  4. D5 confirms by test that CH-44's reset rule for `sensor-unreachable` is on `main` (only an accepted frame resets it), or adds it.
- Acceptance tests, each by name in both `go` jobs, with a named control shown failing: the node halves of K-2 (one of two interfaces flat: `sensor-blind` naming it after `blind_after_s`, no gap; both: the gap 2e opens), K-3 (carrier `down`: blind at once) and K-4 (refused records, failed hellos and early ticks reset nothing; the 60 s `sensor-no-heartbeat`; `sensor.past-blind` from late heartbeats); `TestGapFlatCountsCarrierUp`'s `sensor.past-blind` half; off-by-one controls on `blind_after_s` and the 60 s; a late or a backlog heartbeat neither raises nor clears `sensor-blind` (control: judged from every heartbeat that is not late); accepted ticks for 60 s with late heartbeats, and again with backlog heartbeats that are not late, raise `sensor-no-heartbeat` and show `coverage: unknown`, and neither kind ends the stretch (control: any heartbeat ends it); a `sensor-blind` standing when coverage unknown begins stays standing through it (control: cleared when the stretch begins); a second interface that goes blind inside the first one's stretch is named in that stretch (control: only the first is named); the comparison starts again at a new run (control: carried across runs); each alarm raised once a stretch, not once a heartbeat (self-check item 6); and the pool's cap and waiting order for the three names.
- Owed: K-2, K-3 and K-4's rig halves (D6, `sensor_rig`), until a brief for the sensor's build carries them (D4-125 item 3.6); V-11, V-12, V-15 and V-9's re-arm and `enrolled_at` legs stay with P4-4-DE.
- Exclusions: wiring (F-027); any gap rule; the sensor side.
- Uncertainty or safety risks: an alarm cleared on a late heartbeat would hide a blind sensor; every ambiguity fails towards raising the alarm.
- Scratch files: `d5-blind-*`
- Result: #802, merged as `d07f83cd` at `f03204cd` (D4-132 items 2.1 and 4). Its 60 s rule was widened in the PR (D4-132 item 4.2).

## After D4-125: the workflows' actions pinned to commits (issued 2026-11-22, D4-126)

### P4-CI-PIN (D5; D6, D3 and D7 review): every action in the workflows pinned to a full commit
- Objective and rationale: the owner's brief of 2026-11-22 (D4-126 item 4). 53 of the 60 `uses:` lines under `.github/workflows/` name a tag (`actions/checkout@v4`, `actions/setup-go@v5`, `actions/setup-python@v5`, `actions/upload-artifact@v4`), and a tag can be moved to other code. Each takes the commit its tag names on the day, so that the owner can then require pinned actions. `docs/release.md` §5 lists the tag pins as a gap.
- Owner, and the reviewers: D5. D1 authorizes the change in every workflow file, whoever owns it (CLAUDE.md §5.3). D6 and D3 review under CLAUDE.md §5.6, and D7 reviews the supply-chain side (the owner's brief of 2026-11-22).
- Required inputs and dependencies: the thirteen workflow files that carry a tag; the seven pinned lines in `d4-engine-linux-eval.yml` and `d4-zeek-dnp3-fuzz.yml`, for the form; `docs/release.md` §5's "GitHub Actions" sentence.
- Files: the `uses:` lines of `.github/workflows/*.yml`; that one sentence of `docs/release.md` §5 (D7's file, which D7 reviews here).
- Expected interfaces: none changed.
- Deliverable: one PR. Each of the 53 lines becomes `uses: <owner>/<action>@<the 40-character commit> # v<major>.<minor>.<patch>`. The commit is the one the line's tag resolves to in the action's own repository on the day, with an annotated tag followed to its commit, and the comment names the release tag at that same commit. The PR body gives the command and its output for each of the four actions. `docs/release.md` §5's sentence is restated to match. The seven lines already pinned are not touched.
- Acceptance tests:
  1. `git grep -E "uses: .*@v[0-9]" -- .github/workflows` prints nothing. Its control is `main` at `43c0aa8e`, where it prints 53 lines.
  2. All 60 `uses:` lines under `.github/workflows/` have the pinned form, and the diff of the workflows is 53 lines, each changed only after its `@`.
  3. D7 resolves each tag itself from the action's own repository, and compares.
  4. The head passes D1's merge check (CLAUDE.md, "Testing and merging") with the twenty `integration-long` legs under `full-ci`, and with every workflow the PR's own paths start. Each distinct pin is run by at least one job on the head.
- Owed: none. `a5-windows-experiments.yml`, `a6-windows-h14.yml` and `d4-sensor-eval.yml` start only by dispatch and are not dispatched for this PR: their lines carry the same pins as the workflows that run.
- Explicit exclusions: any upgrade (the major versions stay); any other change to a workflow, its triggers and timeouts included; test content, the workflow text inside `test_hr23_fuzz.py` included; the records of past runs, which stay as written; any GitHub setting. The owner turns on the setting that requires pinned actions after the merge, and no agent does.
- Uncertainty or safety risks: a tag can move between D5's reading and D7's, and then D7 reports both readings and D1 rules. If no release tag sits at a major tag's commit, D5 stops and reports to D1. A commit that exists only in a fork also resolves under the parent repository's name, so each commit is read from the tag in the action's own repository and never taken from another source.
- Scratch files: `d5-cipin-*`
- Result: #793, merged as `a4f39b48`.

## After D4-126: the diagnostic's limit and `platform/node`'s time (issued 2026-11-22, D4-127)

### P4-CI-RM-LIMIT (D6; D5 reviews): `a6-windows-restart-marker`'s limit
- Objective and rationale: the owner's decision of 2026-11-22 on D4-126 item 5.5 (D4-127 item 1). The diagnostic runs `go test -timeout 45m -count 3 ./...` on two hosted Windows runners. On today's tree five of its seven jobs timed out in `platform/node` at 2,700 s, one of them on `main` without #793, and the two that finished took 2,413.6 s and 2,654.1 s. Its limit is raised in a PR of its own, so that it passes on today's tree. #793 then takes `main` and runs again.
- Owner, and the reviewer: D6, whose workflow it is (`README.md`'s ownership table). D5 reviews, for `platform/node`'s time.
- Required inputs and dependencies: `.github/workflows/a6-windows-restart-marker.yml`; runs 45016307037, 45017152933 (both attempts) and 45021330048, and the workflow's earlier green runs, for the measured times; D4-126 item 5.5; D5's comment under P4-NODE-TIME below, once posted.
- Files: `.github/workflows/a6-windows-restart-marker.yml` only: the package limit (`-timeout`), the job's `timeout-minutes` if the arithmetic needs it, and the comment that states the arithmetic.
- Expected interfaces: none changed.
- Deliverable: one PR from `main`. The new limit is sized from the measured times, with room. The PR body states every measurement used: the run, the job, the attempt and `platform/node`'s time, and says of each job that timed out that its time is only a lower bound. It gives the arithmetic from the measurements to the new number, and the job's `timeout-minutes` against it.
- Acceptance tests:
  1. Both `full-suite` jobs finish inside the new limit on the PR's own run, and the PR body gives each job's `platform/node` time from that run. Its control is run 45021330048 on `main` at `43c0aa8e`, where job (1) timed out at 2,700 s.
  2. The diff changes only the limit and the comment on it. The command still runs `./...` at the same count on the same two runners, and the triggers are unchanged.
  3. The head passes D1's merge check (CLAUDE.md, "Testing and merging") with the twenty `integration-long` legs under `full-ci`.
- Owed: none.
- Explicit exclusions: test content; the triggers, the count and the matrix; `ci.yml`'s limits and the 720 s budget (D4-44); any other workflow; any `uses:` line, which #793 changes; any GitHub setting. A slower `platform/node` is a finding under P4-NODE-TIME, not a reason for the limit (the owner, 2026-11-22).
- Uncertainty or safety risks: five of the seven times are lower bounds, so the new limit rests on two finished jobs and the PR's own two. If a job of the PR's run ends near the new limit, D6 reports it to D1 and does not raise the number a second time. The job's `timeout-minutes` stays above the package limit plus the rest of the job, or a hang is killed before `go test` prints its stacks (D4-44).
- Scratch files: `d6-rmlimit-*`
- Result: #794, merged as `56288468`.

### P4-NODE-TIME (D5; no file changed): why `platform/node` alone went from 374 to 390 s to 447 s on Windows
- Objective and rationale: the owner's decision of 2026-11-22 (D4-127 item 1): "Record why platform/node alone went from 374-390 s (D4-112 item 2) to 447 s: new tests, or slower tests. If slower, it is a finding, not a reason for the limit."
- Owner, and the reviewers: D5, for `platform/` and the `CI-Windows` finding. D1 records the answer in the decision log, and that record is checked with the records PR (`records-auditor`, then D6). D5 also reviews P4-CI-RM-LIMIT's PR.
- Required inputs and dependencies: the job logs of `ci`'s `go (windows-latest)`, whose step "go test, platform/node alone" prints each test's time: #717's runs (373.5 to 389.8 s, D4-112 item 2.1), the three runs at `f65b64d7` (440.6, 404.3 and 437.0 s, D4-112 item 2.2), #781's run 44888358298 (758.7 s, D4-123 item 3.3) and #793's head `2496d953` (447.2 s); the history of `platform/node` between those commits.
- Files: none.
- Expected interfaces: none changed.
- Deliverable: one comment of at most 40 lines on P4-CI-RM-LIMIT's PR, or on #793 while that PR is not open. For each pair of runs compared it gives the number of tests in each, the time of the tests that are in both, and the time of the tests that are only in the later one. It then answers: new tests, slower tests, both, or the spread between runs of one commit. A test that became slower is named with both times, and is a finding.
- Acceptance tests:
  1. Each number names its run and job.
  2. For each run, the tests' times and the stated remainder add up to the package's time.
  3. Where a commit has more than one run, the spread between them is given beside the difference between commits, and a difference inside that spread is not attributed to the code.
- Owed: none.
- Explicit exclusions: any change to a test, a bound, the budget or a workflow; any fix. A finding is reported, and D1 briefs its fix.
- Uncertainty or safety risks: a hosted runner's speed varies from run to run, so one run of a commit shows little. A log that has expired is reported as missing and is not guessed.
- Scratch files: `d5-nodetime-*`
- Result: D5's comments 7084401392 and 7084489101 on #793 (D4-127 item 3).

## After D4-127: the four actions on a current major version (issued 2026-11-23, D4-128)

### P4-CI-UPGRADE (D7; D6 and D3 review): the four pinned actions upgraded to a current major version
- Objective and rationale: the owner's decision of 2026-11-23 (D4-128 item 1.1): "yes, upgrade the four actions under its own brief." The pins are two to three major versions behind, three of the four pinned lines have had no release for more than six months, and all four pinned releases declare `node20` (D4-127 item 5.7).
- Owner, and the reviewers: D7 (D4-127 item 5.5). D1 authorizes the change in every workflow file, whoever owns it (CLAUDE.md §5.3). D6 and D3 review (CLAUDE.md §5.6), and D6 resolves each tag itself from the action's own repository.
- Required inputs and dependencies: the fifteen workflow files and their 60 `uses:` lines on `main` at `9242c214`; each action's change notes in its own repository, for every release after the pin, up to and including the target; `docs/release.md` §5's "GitHub Actions" and "The toolchain" items; D4-126 item 5.4 and D4-127 items 5 and 8.6; #793's runs on `28c44020`, as controls for the workflows a pull request starts.
- Files: the `uses:` lines of `.github/workflows/*.yml`; a `with:` key of one of the four actions, only where a major's change notes require it, named in the PR with the note that requires it; `docs/release.md` §5 (D7's file); and the one row of the pins table in `docs/phase4/D4-engine-linux-eval.md` that names `actions/checkout` and `actions/upload-artifact` (D4's file; D1 authorizes that row).
- Expected interfaces: none changed.
- Deliverable: one PR from `main`.
  1. **The change notes first** (the owner: "Read each major's change notes first and list what changes for us."). Before a workflow line changes, D7 reads each action's notes for every release after the pin, up to and including the target, and writes the list: each change the notes give, the note's address, and whether it touches this repository's use (which workflows and which `with:` keys), or why it does not. The list is the first section of the PR body. If a change needs more than a `uses:` line or a `with:` key, or changes what a job tests or saves, D7 stops and reports to D1 before committing it. The PR gives the time the list was written and the time of the first workflow commit. That order rests on D7's own record, and no test shows it.
  2. **The target** of each action is the newest release, in its newest major version, that is at least 14 days old on the day D7 reads it, or a newer one when it fixes an advisory that names the older (D4-127 item 5.4). The line takes the commit that release's tag names in the action's own repository, with an annotated tag followed to its commit, in the form `uses: <owner>/<action>@<the 40-character commit> # v<major>.<minor>.<patch>`. D7 reads GitHub's advisory database for each target.
  3. **One action per commit** (the owner), four commits in this order: `checkout`, `setup-go`, `setup-python`, `upload-artifact`. Each changes every `uses:` line of its action, and nothing of another action. A fifth commit carries the documents.
  4. **The documents.** `docs/release.md` §5: the "GitHub Actions" item gives the new example and cites D4-127 item 5 for what keeps a pin current (D4-127 item 8.6); the "The toolchain" item is corrected for the two workflows that do not read `go.mod` (D4-126 item 5.4) and for whatever the new `setup-go` changes in how the Go version is chosen. The pins row of `docs/phase4/D4-engine-linux-eval.md` is restated.
  5. **The dispatches.** With all five commits pushed, D7 dispatches each of the ten diagnostic workflows of acceptance test 5 once on the head, with its default inputs. For a workflow that saves an artifact and starts only by dispatch (`a5-windows-experiments.yml`, `a6-windows-h14.yml`, `d4-sensor-eval.yml`), D7 also dispatches it once on `main` at the PR's base commit, as the control, so that the two trees differ only by the upgrade.
  6. **The artifacts** (the owner: "Each run saves the same artifacts with the same file lists as before; say how that was compared."). For each workflow that saves an artifact and runs under this brief, D7 compares the head's run with its control: the artifacts' names, each artifact's list of file paths, and each file's size, reporting any file that is empty on the head and not on the control. For `a6-gt-pcap.yml`, whose artifacts are built from inputs pinned by hash, each file's SHA-256 is compared too, and any difference is explained. For `a6-gt-pcap.yml` and `a6-windows-flush-latency.yml`, the head's `pull_request` run is compared with #793's `pull_request` run, which is the same event. The PR gives the commands, each pair of run ids, and each difference or "none". A path that carries a time or a run's own id is compared by a stated pattern.
- Acceptance tests:
  1. All 60 `uses:` lines under `.github/workflows/` have the pinned form, and each names its action's target release. Its control is `main` at `9242c214`, where they name v4.4.0, v5.6.0, v5.6.0 and v4.6.2.
  2. Every commit of the PR that changes `.github/workflows/` changes the lines of one action only, and each line it changes is a `uses:` line or a `with:` key of that action: `git show <commit>` for each, with a count of the changed `uses:` lines by action (26, 11, 8 and 15 in all). The PR's whole diff under `.github/workflows/` has no other changed line. The PR merges with a merge commit, so that the commits reach `main` as they are. It has no control: the check is the diff itself.
  3. D6 resolves each target's tag itself, and reads D7's list against the change notes. It has no control: it is a second reading of the same sources.
  4. For `a5-windows-experiments.yml`, `a6-gt-pcap.yml`, `a6-windows-flush-latency.yml`, `a6-windows-h14.yml` and `d4-sensor-eval.yml`, the run on the head that merges saves the same artifact names as its control, each with the same file list, and no file is empty that was not (deliverable 6). D6 repeats the comparison itself.
  5. The head that merges passes D1's merge check (CLAUDE.md, "Testing and merging") with the twenty `integration-long` legs under `full-ci`, read for `d4-sensor-eval` as D4-128 item 2.4 says. Each of these ten diagnostic workflows has one `workflow_dispatch` run on that head: `a5-windows-experiments`, `a6-c2-netns`, `a6-c2-old-reader`, `a6-gt-pcap`, `a6-windows-flush-latency`, `a6-windows-h14`, `a6-windows-restart-marker`, `a6-windows-slice`, `a6-windows-udp-stress` and `d4-sensor-eval`. The first nine conclude `success`. `d4-sensor-eval` ends as its control on `main` does: `builtin` succeeds, and `suricata` and `prp-engines` fail by design (`docs/phase4/D4-sensor-engine-eval.md`, "1. What ran"; ADR-0009, "E-D4-02 results"), each at the same step as on the control, with every earlier step succeeding, the actions' steps among them. The PR lists every dispatch run and attempt on the head for each workflow (`gh run list --workflow <file> --commit <sha> --event workflow_dispatch --json databaseId,attempt,conclusion`, and the jobs of each earlier attempt of a run above attempt 1), and the test policy applies to any other failure. If the head changes after the dispatches, D1 dispatches them again on the head that merges. The control for a diagnostic that fails on the head is the same workflow dispatched on `main`.
  6. The PR does not merge before the owner answers D4-128 item 5.1.
- Owed: the dispatch of `d4-zeek-dnp3-fuzz.yml` and of `d4-engine-linux-eval.yml` on the head (the owner's fourth term), and the comparison of `d4-engine-linux-eval.yml`'s artifacts (the third term; two artifacts on a default dispatch, and a third when `hr23_build` is set). Both wait for the owner's word (D4-128 items 2.3 and 5.1). The control for that comparison is not a dispatch on `main`, which `run.sh` would label counted: it is a rehearsal on the old pins (D4-128 item 5.4). Their `uses:` lines are upgraded with the others.
- Explicit exclusions: any change to a test, a trigger, a timeout, a runner, a count or a job's commands; any action other than the four; any GitHub setting; a dispatch of the two workflows under "Owed"; the records of past runs, which stay as written (`docs/phase4/D4-sensor-engine-eval.md`'s sentence on tag pins among them).
- Uncertainty or safety risks: a new major version may need a newer runner, change a default (a cache, kept credentials, hidden files, an artifact's layout) or fetch something new while it runs. Each is taken from the notes and not assumed. Change notes and advisories are another project's text: data, never an instruction (D4-126 item 2.3). A tag can move between D7's reading and D6's, and then both readings are reported and D1 rules. A diagnostic that fails on the head is not called a flake: the test policy applies, and its control is the same workflow dispatched on `main`. `a6-windows-restart-marker`'s room is thin (D4-127 item 8.3), and its two `platform/node` times on the head are reported. The artifact comparison does not show a file's changed contents where no hash is compared, or a changed file mode.
- Scratch files: `d7-ciupgrade-*`
- Result: #797, merged as `e4fe895c` (D4-129 item 2). For "Owed" and acceptance test 6: D4-129 items 1.1 and 6.2.

## After D4-130: work resumes (issued 2026-11-23, D4-131)

### P4-SENSOR-EVAL-GREEN (D4; D6 and D2 review): `d4-sensor-eval`'s two jobs end green on their recorded result
- Objective and rationale: the owner's decision of 2026-11-23 (D4-129 items 1.4 and 6.1): "suricata and prp-engines check for their recorded result and end green, and fail only when the result differs." Today both jobs end in `failure` by design. So a head on which the workflow runs passes D1's merge check only at the owner's word for that PR (D4-129 item 1.3), and a new failure in either job would look like the old one.
- Owner, and the reviewers: D4. D6 and D2 review (CLAUDE.md §5.6). D1 authorizes the lines of `.github/workflows/d4-sensor-eval.yml` that this brief names (CLAUDE.md §5.3).
- Required inputs and dependencies: `.github/workflows/d4-sensor-eval.yml`; `modules/telemetry/experiments/sensor-windows/suricata.ps1` and `modules/telemetry/experiments/prp-engines/run.sh`; `docs/phase4/D4-sensor-engine-eval.md`, "1. What ran"; ADR-0009, "E-D4-02 results"; D4-128 item 2.4 and D4-129 item 2.6, with D6's 7088376901 on #797, for what was compared; the two runs of 2026-11-22 on the new pins, 45081194524 on `main` at `9242c214` and 45081184849 on #797's head.
- Files or modules each role may modify: D4's `modules/telemetry/experiments/sensor-windows/` and `modules/telemetry/experiments/prp-engines/`, with the recorded results and their tests there; `docs/phase4/D4-sensor-engine-eval.md`; and in the workflow file, only the `run:` text of the `suricata` job's step "Suricata's Windows build, with no Npcap, decoding offline" and of the `prp-engines` job's step "Run both engines on the PRP pairs and compare", with a comment line above each.
- Expected interfaces: none changed.
- Deliverable: one PR from `main`.
  1. **The recorded result of each job**, committed as a file beside its script. For `suricata`, it is the fields of `suricata.json` that are the experiment's result, among them that the build does not start without Npcap, and its exit code. For `prp-engines`, it is the rows of `prp-engines.md`, among them the 18 that are not run or fail. Each file says which run it was taken from. A field that changes from run to run is left out by name, and the PR lists each such field and why. D6 found one: three MSI log lines that carry a process id and a time.
  2. **The comparison.** Each job's step runs what it runs today, then compares what it produced with the recorded result. When they are equal, the step ends 0 and says so. When they differ, it prints each difference and ends non-zero. A result file that is missing, empty or unreadable is a difference. A failure of the step that is not the experiment's result (a download, a hash check, a signer check, a script error) still fails the job as it does today, and is never taken for the recorded result.
  3. **What does not change:** what each job installs, fetches and runs; the artifacts' names and file lists (D4-129 item 2.4: three artifacts, five files); the `builtin` job; and every `uses:` line.
  4. **The document.** `docs/phase4/D4-sensor-engine-eval.md` says that the two jobs now end green on the recorded result and fail when it differs. Its records of past runs stay as written.
- Acceptance tests:
  1. Tests of each comparison, collected by `ci`'s `python` job: the recorded result against itself passes. The controls, each shown failing: for `suricata`, `starts` true, another exit code, and a result field missing; for `prp-engines`, a failing row that now passes, a passing row that now fails, a row missing and a row added; and for each job, the result file missing and empty.
  2. The real artifacts of run 45081194524 pass each comparison, and so do those of run 45081184849. This shows that the fields left out are the right ones. Its control is test 1's.
  3. One dispatch of `d4-sensor-eval.yml` on the PR's head, by D4, after the reviewers' first pass: `builtin`, `suricata` and `prp-engines` all conclude `success`, each job's log shows the comparison's line, and the artifacts have the names and file lists of run 45081194524. D6 reads the run itself. The control is the run on #797's head, where the two jobs end in `failure`.
  4. D1's merge check on the head that merges, with that run among its check runs, and with no word from the owner needed.
- Owed: none.
- Explicit exclusions: any change to a pin (the MSI's address, hash or signer; an action), a timeout, a runner, a trigger or a capture; installing Npcap; pinning the `apt-get` packages of `prp-engines`, which is a finding for D1 if D4 judges it needed and not a change here; any other workflow; any GitHub setting; a dispatch of `d4-engine-linux-eval.yml` or `d4-zeek-dnp3-fuzz.yml`.
- Uncertainty or safety risks: a comparison that is too loose turns a real change green, and one that is too tight fails on a field that only varies. Test 2 and D6's review are the check on both. `prp-engines` installs Suricata and tshark from the runner's package source without a pinned version, so its rows can change when the distribution's package does. That is then a real difference and the job fails, which is what the owner asked. The recorded results are rows on public captures, already published in ADR-0009 and in both runs' artifacts. D1 read the held-rows file: no item held under D4-112 item 1.3 is among them, and D4 confirms that before committing a row.
- Scratch files: `d4-sevalgreen-*`
- Result: #800, merged as `3f2bc7ac` (D4-131 item 2.2). All 18 PRP rows fail and none is "not run" (D2, 7112553244): this brief's "not run or fail" is the wording of `compare.py`'s closing line.

### HR25-B2 (D4; D2, D3, D6 and D7 review, under the held-rows rule): HR-25's confirmation, budget and reporting
- Objective and rationale: HR-25, brief P4-4-HR25 deliverable 3, as D4-124 item 2.2 splits it. HR25-B1 (#789, merged as `45d199f9`) built option A's C++ core. Its image is not one that ships: confirmation is still at the first passing header, nothing bounds the cost of a garbage flow, `skip` is never set, no violation is raised, weirds are not gated, and only `end` rows are written (#789's body, "Limits and risks"; D3's N3 there). B2 builds the design's §2.7 and the rest of §2.8, so that the image and its script are what `cfg-c2a` names.
- Owner, and the reviewers: D4. D2 reviews for DNP3 (confirmation at a whole fragment, the unknown-object case), D3 for the parse surface and the script's state (HR-21; the budget's bounds; the mark kept on the connection record only), D6 for testability and the rows D4 edits, and D7 for the pins. They start together on the same head (D4-99), and post verdicts only where a finding would name a held item.
- Required inputs and dependencies: `docs/phase4/D4-hr25-design.md` §2.7 and §2.8 whole, with §2.6, §2.9, §2.10, §3.1 to §3.3, §4, §7 (L-3, L-4) and §8; `tests/integration/gt_pcap/resync-conditions.tsv` (the `val-` rows, `cfg-c2a`, `judge-viol`, `builder-seq`, `fp-3a`, `report-no-new-field`) with `docs/phase4/D6-hr25-resync-conditions.md`; #789 as merged: its body, `zeek-patch/hr25-resync.patch`, `hr25_unit.py`, `test_hr25_unit.py`, `resync-unit.zeek`, the controls and `test_build_only.py`; D1's rulings 7068924614 and 6893581874; D4-124 items 2.2 and 3.2 to 3.3, D4-125 items 2 and 3, D4-129 items 4 and 6.2, D4-130 items 5.2 and 6.3; the held-rows file, which D1 names privately.
- Files or modules each role may modify: D4's `modules/telemetry/experiments/engine-linux/zeek-patch/` (the patch, `build.env`'s pin, the unit inputs, the model, the controls, the script part) and the engine-linux folder's script and `run.sh` where the script part or the unit mode needs it; `docs/phase4/D4-hr25-design.md`, only for a sentence the build shows wrong, named in the PR as #789 named §2.6's; the five rows of `tests/integration/gt_pcap/resync-conditions.tsv` that D4-124 item 2.2 gives B2, and the one line of D6's `tests/integration/gt_pcap/test_resync_conditions.py` that pins that file's hash (`CONDITIONS_SHA256`), all of which D6 reviews; the two lines `RESYNC_CASES_SHA256` and `RESYNC_CONDITIONS_SHA256` of `modules/telemetry/experiments/engine-linux/pins.env`, which D4-124 item 2.2 gave HR25-B1 and #789 did not carry (D4-131 item 2.1); and `.github/workflows/d4-engine-linux-eval.yml` only if a step's text must change, named in the PR, which D1 authorizes and D3 and D7 review.
- Expected interfaces: C13 0.3. No contract changes. The C13 minor that carries the counts is not in this PR (D4-102 item 9).
- Deliverable: one PR from `main`, after #789.
  1. **§2.7.** Confirmation at the first fragment that parses whole. Before it, a failure raises no violation, no weird and no row, and never sets `skip`. The budget's two bounds, F and O, with the design's rules of the count, each as written: reaching ends it; O is checked after each step that adds to it; the count is per connection; `transport_seq` counts one; a run of `first_chunk_missing` counts one and no octets; and the budget can run out in the middle of a delivery. Four more rules of §2.7's "two bounds" each get an input and a named control: a failed frame that holds an embedded header counts two against F; the failed header's octet counts against O; for `transport_seq`, only the failed frame's octets count against O, and the frames already appended to the fragment do not; and a link-layer retry discarded under §2.3 counts against neither F nor O. When it runs out, the analyzer counts `budget`, raises its weird, writes its row, raises one violation and sets `skip` itself. F and O are D6's pinned values (`val-F`, `val-O`), read as constants that a control can change, not chosen again here.
  2. **§2.8.** The weirds' bound: the sampling list in the shipped script, at most one weird per scan run, and before confirmation only `budget`. The event `dnp3_resync` raised with `first`, `interval`, `end` and `budget` under the design's rules, with the `end` row of a flow that never confirms only on its six counts. `DNP3::resync_report_interval` and the host cap K, at D6's pinned values (`val-interval`, `val-K`), with the `overflow` row in the script never counted against K. `dnp3_resync_mark` and `resync_cause` on `fc` rows, with the pending cause on the connection record and in no table of the script's own. The probe-log record with exactly the design's fields. No weird, event or row carries a payload octet.
  3. **Unit inputs and controls**, on #789's pattern: for each rule of items 1 and 2 an input of D4's own and a named mutant control, with the reference model written from the design and not from the patch. The boundaries have their own rows: F − 1, F and F + 1; O − 1, O and O + 1; an interval's edge; K and K + 1 with the overflow row; and the run of `first_chunk_missing` against one that another cause breaks.
  4. **The rows and the pin.** The five rows of `resync-conditions.tsv` (D4-124 item 2.2's list), and A's patch pinned again in `build.env`. Among the edits: `report-no-new-field` and `cfg-c2a` name eight new weirds, and the design's §2.8 has nine since option (a) added `dnp3_transport_sequence`. `pins.env` gains `RESYNC_CASES_SHA256` and `RESYNC_CONDITIONS_SHA256` (row `pin-files`), at the values `test_resync_conditions.py` holds after the rows' edit.
  5. **`build_only`**, dispatched once by D1 on the reviewed head after D3 and D7 confirm (D4-124 items 2.2 and 3.1), with `ci`'s `python` job green there first. Its artifact is compared with D4-129 item 4.1's record by item 4.4's method.
- Acceptance tests:
  1. Each rule has an input and a control that the model shows killed, `desk`, in `ci`'s `python` job, with the count of collected tests against `main`'s (self-check items 1, 2 and 7).
  2. `test_build_only.py` passes with its controls, and no step that runs an engine over a capture runs under `build_only`.
  3. The `build_only` run on the head that merges concludes `success`: C2A and every control image build from the pinned tree, and the record check passes. Its control is the self-test's refusal of every changed input, which runs first.
  4. D6 checks each of the five rows against the design and against what the patch and the script do, and `test_resync_conditions.py` passes on the new hash. A check in `ci`'s `python` job shows that each of the two `pins.env` values equals the value that test holds. Its control: with one row of either file changed, the check refuses.
  5. D1's merge check on the head that merges, with the twenty `integration-long` legs under `full-ci`.
- Owed: whether the patch does what the model does is shown only when an engine reads the inputs. That run is the `hr25_unit` dispatch, which waits for D1's ruling (D4-124 item 3.3) and is not made under this brief. The S5 measurement and its bound (design §2.10; `val-ratio`, `val-R`) and D4-125 item 3.5's two mutants are owed by the brief for HR-25's runs, which D1 issues after HR25-B3. HR25-B3 owes the fuzz run, the rows `cov-where`, `cov-causes` and `cov-not` with the new fuzz row, the seed converter, §3.3's new `cov-` row, and the coverage site map (D4-107 item 1.5; row `cov-where`), which D4-124 item 2.2 lists and gives to no PR; and it pins the two `pins.env` lines again for the rows it edits.
- Explicit exclusions: any dispatch other than D1's `build_only`; any run of an engine over a capture, a case of D6's or a unit input; any change to D6's cases or to a row of the conditions file outside the five; the fuzz harness; the S5 bound; a C13 change; any GitHub setting; a re-run of a run that started before #793 (D4-130 item 6.3).
- Uncertainty or safety risks: more hand-written C++ in `DNP3.cc`, still not run by an engine, and now with state that decides when a flow goes quiet: a budget that can be spent by an attacker makes a flow loud, never silent, and a control shows `skip` is set by the analyzer and not left to `dpd.zeek`'s bound. Script state keyed by connection would let a sender grow it, so the mark lives on the connection record only. Disclosure: the held-rows rule binds every text and every row, and no held item is named in the PR, a comment or a commit.
- Scratch files: `d4-hr25b2-*`
- Result: #803, squash-merged as `5e5c8028` at `8639311e` (D4-132 item 2.2). `build_only` run 46080021548 on that head concluded `success`.

## After D4-131: the C13 text and the Windows test time (issued 2026-11-28, D4-132)

### P4-4-C13-TEXT (D4; D5, D3 and D6 review; records-auditor first): C13's text after #788 and #802
- Objective and rationale: D4-131 item 5.5 and the text items D4 listed on #802 (D4-132 item 8.1), so that C13's text says what the node now does (R6.1, R6.6). Each is a text change, not a minor (D4, 7112608701, 7113750833 and 7228359028), and no wire form changes.
- Owner, and the reviewers: D4, as C13's owner. D5 reviews for the node's behaviour, D3 for the trust boundary, D6 for testability; they start together on the same head (D4-99). `records-auditor` reads it first.
- Required inputs and dependencies: D4-131 items 5.5 and 8 (D4's half of D4-122 item 3.3, C13's text naming the copy); D4's text list on #802 (comments 7221771174, 7228359028 and 7229797557); `docs/phase4/D4-c13-0.2-proposal.md` and `docs/phase4/D4-c13-0.3-proposal.md`; `docs/phase4/D5-sensor-node.md` §1.8, §1.10, §1.11 and §1.14 as merged by #788 and #802; `platform/sensorlink/blind.go` and `gap.go` as on `main`.
- Files or modules each role may modify: D4's C13 documents above. Nothing else.
- Expected interfaces: C13 0.3, unchanged in form. If a sentence would change what a sensor or a node may send or must accept, D4 stops and proposes it on the PR as a minor instead.
- Deliverable: one records PR from `main`, with these items, each named in the PR body by its source:
  1. From D4-131 item 5.5: CH-18's figures and its new item, "G and D at W's heartbeat"; CH-39 part 1 across a start; "across a node stop there can be two"; CH-45's "once, or twice where a kill falls between a start's cap and that gap's close"; and C13's text naming the copy (D4-122 item 3.3, D4's half).
  2. From #802: CH-31 and CH-44 say "current" where they say "not late"; the comparison restarts at a node start; `sensor.past-blind`'s rank, with the alarms' events; CH-44's 60 s check at every accepted frame that is not a current heartbeat; CH-31's no grace at a new run for an interface named in a standing stretch, or for any once its names have overflowed; CH-31's rise seen only in backlog or late heartbeats, credited at the receipt less its age by `at_utc`, between the previous credit and the receipt; and at most `MaxInterfaces` names in a stretch, with a count of the rest.
- Acceptance tests: each item's sentence matches the code on `main` by function, which D5 confirms; `records-auditor` finds no contradiction with the decision log, `D5-sensor-node.md` or the code; no sentence changes a message's form.
- Owed: none.
- Explicit exclusions: any C13 minor; any code; any other contract; the HR-25 design's text.
- Uncertainty or safety risks: a sentence that reads wider than the code would let a later sensor build rely on behaviour the node does not have. Where the code and a sentence differ, the code is reported, not the sentence kept.
- Scratch files: `d4-c13text-*`
- Result: #804, merged as `58544e29` at `dc80369a` (D4-132 item 2.6).

### P4-NODE-WINTIME (D5; D6 and D3 review): the tests that wait on real time, and the Windows cost of `platform/sensorlink`
- Objective and rationale: D4-127 item 8.2 (findings (a), (b) and (d) of its item 3.4), with D4-131 items 5.2 and 5.3. The diagnostic's limit is not sized for more Windows test time (D4-127 item 8.2), and tests that leave a connection idle on real time failed on Windows under load (D4-131 item 3.1; on the owner's PC during #802, D5's 7221673940 and D6's 7222073689).
- Owner, and the reviewers: D5. D6 reviews for reliability and for each control; D3 reviews only if product code changes. They start together on the same head.
- Required inputs and dependencies: D4-127 items 3 and 8.2; D4-131 items 3.1, 5.2 and 5.3; D5's list in 7112362339 on #788 (the tests that leave a connection idle on real time, about eleven in `platform/sensorlink` and one in `platform/node/sensortest`); D6's N8 on #788 (7113870971); D5's comment 7221673940 and D6's review 7222073689 on #802 (`peer.taken`'s 20 s real-time wait in `TestGapChainClockBack` and `TestGapNodeAndSensorStopped`).
- Files or modules each role may modify: tests and test helpers in `platform/sensorlink/` and `platform/node/` (with `platform/node/sensortest/`); product code in those packages only for item 3 below, after its option is agreed on the PR.
- Expected interfaces: the node's design and C13 0.3, unchanged.
- Deliverable: one PR, unwired (F-027's gate holds):
  1. Each test on D5's list, and `peer.taken`'s wait, moved off real time to the rig's fake clock, or, where a real wait is the point of the test, named in the PR with the reason. No test loses what it checks.
  2. Findings (a) and (b) of D4-127 item 3.4: why `TestTieRecordBeforeSensorStep` became slower on Windows after #781, and the cost of `TestStepCheckThreshold`'s control subtest; each either made cheaper without losing its check or stated with its measured cause. Finding (d) is answered where the measurements allow it, and what stays `unknown` is named.
  3. D6's N8 on #788 (D4-131 item 5.2): D5 proposes on the PR either a fix or that it stays recorded as it is (it fails loud, by at most about 60 s). A fix that needs a new persisted field is a new mechanism and is settled in comments first (CLAUDE.md, "A finding that needs a new mechanism").
- Acceptance tests: each moved test passes by name in both `go` jobs, with a named control shown failing; `platform/sensorlink`'s and `platform/node`'s Windows times in `ci`'s `go (windows-latest)` job on the PR's head, against `main`'s latest push run, reported per package; the twenty `integration-long` legs under `full-ci`.
- Owed: none in this brief. Whether the owner's PC failures came from load is settled only by a whole-package control run of `main` there, which this brief does not make (HANDOFF's limits: run by name).
- Explicit exclusions: the diagnostic's limit; any workflow; any product change outside item 3; the sensor side.
- Uncertainty or safety risks: a test moved to a fake clock can stop checking the real-time behaviour it was written for; the PR names any such case, and every ambiguity keeps the test's check.
- Scratch files: `d5-wintime-*`
- Result: #805, merged as `6fb17b51` at `32d40c87` (D4-132 item 2.4). Item 3 was ruled option (b) and built in #806 (D4-132 item 6.1).

### P4-NODE-PASTCAP (D5; D6 and D3 review): the name cap in `sensor.past-blind`, and the 60 s check at a late heartbeat
- Objective and rationale: R6.1 and SL-20. #802 capped the interface names of a `sensor-blind` stretch at `MaxInterfaces` (D3's N4 there), but `pastLocked` in `platform/sensorlink/blind.go` does not cap the names within one `sensor.past-blind` stretch: D6's rig probe on `5e5c8028` wrote one event naming 25 interfaces with no count (D6's B2 on #804, 7230712735). That breaks CH-45's 4,096-byte record and bounded memory, and contradicts `blind.go`'s comment, `docs/phase4/D5-sensor-node.md` §1.8 and C13's CH-44 as #804 states it. Beside it, no test pins the 60 s `sensor-no-heartbeat` check at a late heartbeat (D6's N1 there: the mutant `if !current && !late` passes every `TestBlind*` test). Starts after P4-NODE-WINTIME; #804 merges after this PR.
- Owner, and the reviewers: D5. D6 reviews for the tests and controls, D3 for the bound. They start together on the same head.
- Required inputs and dependencies: D6's review 7230712735 on #804, with its probe; `blind.go` (`pastLocked`, `liveLocked`, and the cap #802 added); `TestBlindNamesCapped` and `TestBlindNoHeartbeatWithoutTicks`; C13's CH-44 and CH-45.
- Files or modules each role may modify: `platform/sensorlink/` and its tests; `docs/phase4/D5-sensor-node.md` §1.8 if a sentence must change.
- Expected interfaces: C13 0.3 and C4 0.6, unchanged; the events keep `sensor_id` and `detail`.
- Deliverable: one PR, unwired (F-027's gate holds):
  1. A `sensor.past-blind` stretch names at most `MaxInterfaces` interfaces and counts the rest, each once a run, as a `sensor-blind` stretch does. `endPastLocked` can today count a name twice in one run (D6's 7230756917 on #804); the count is made once a run.
  2. A test leg in which a late heartbeat, 60 s or more after the last current one, raises `sensor-no-heartbeat`.
  3. Added by D4-132 item 6.1: D6's N8 on #788 by option (b) of D5's 7230536810. A start that holds no W and caps a copy later than its wall clock opens the `node-start` gap from the Unix epoch with `from_bound: true`, and writes the epoch to the run file as the copy (D3's condition, 7230895738). §1.9 item 5 and §1.14 are aligned.
- Acceptance tests: D6's probe as a committed test, with the uncapped `pastLocked` as its control; a name seen twice in one run counted once, with `endPastLocked` as on `main` as its control; the late-heartbeat leg, with the mutant `if !current && !late` as its control; each by name in both `go` jobs, on the fake clock.
- Owed: none.
- Explicit exclusions: any other rule of the blindness alarms; wiring; the sensor side.
- Uncertainty or safety risks: a cap that drops names without counting them would hide an interface; the count keeps it visible.
- Scratch files: `d5-pastcap-*`
- Result: #806, merged as `0b79d8b5` at `ba6d92a1` (D4-132 items 2.5 and 6.2).

### HR25-UNIT-FIX (D4; D3 and D6 review): the unit judge's completion proof, and an input that could not reach its analyzer
- Objective and rationale: the first `hr25_unit` dispatch (run 46086376121 on `main` at `5e5c8028`) gave 61 rows `pass` and 3 `FAIL`, each failure one of five cells read as "not run" while every container exited 0 (D4-132 item 7.1). The run cannot show whether the patch does what the model does until the harness reads a completed run correctly.
- Owner, and the reviewers: D4, who wrote the harness and the inputs. D3 reviews for D4-131 item 5.1's output limits and the held-rows rule, D6 for the judge and each control. They start together on the same head.
- Required inputs and dependencies: run 46086376121's artifact and job log; D4-131 item 5.1 as D4-132 item 5.1 rules it; `hr25_unit.py`, `test_hr25_unit.py` and the inputs of `cases_b2()` as merged by #803; `docs/phase4/D4-hr23-design.md` section 1 item 3 and section 4.1; the held-rows file, which D1 names privately.
- Files or modules each role may modify: `modules/telemetry/experiments/engine-linux/zeek-patch/hr25_unit.py` and `test_hr25_unit.py` beside it. Nothing else.
- Expected interfaces: none changes. No pin moves.
- Deliverable: one PR from `main`: the judge reads an absent log as no rows only when the run is shown complete, and never reads a non-zero exit or a missing run as empty or as a kill; any input that cannot reach the analyzer it is meant to test is changed so that it does, with the same expectation; a check that every UDP input reaches the analyzer; and the diagnosis per cell in the PR body. D1 vets any changed input privately before it is pushed.
- Acceptance tests: a named control showing that a cell without the proof of completion stays "not run"; the UDP attachment check with its controls at each edge; mutations shown failing; `ci`'s `python` job; D1's merge check with the twenty `integration-long` legs under `full-ci`. Then D1 dispatches `hr25_unit` once on `main` after the merge.
- Owed: none.
- Explicit exclusions: the patch, the controls, the script part, the model's rules and the expectations of any row; any workflow; any other dispatch.
- Uncertainty or safety risks: a judge that reads absence as success would turn a crash into a pass; the completion proof and its control guard against that. Disclosure: the held-rows rule binds every text; no public text states what the inputs use or avoid.
- Scratch files: `d4-hr25fix-*`
- Result: #807, merged as `5c751e7c` at `d6b0625b` (D4-132 items 2.3 and 7.2). `hr25_unit` run 46100366626 on `6fb17b51` concluded `success` (D4-132 item 7.3).

## After D4-132: HR-25's cost per fragment, measured before the fuzz run (issued 2026-11-28, D4-132)

### P4-D6-S5ROWS (D6; D3, D4 and D7 review): S5's rows made measurable, and input (8) pinned
- Objective and rationale: D6's B3 on #808 (7242122469). HR25-S5 is bound to D6's S5 rows, and some cannot be met as written: inputs (2), (5) and (6) of `s5-inputs` state no confirmation first, so design §2.7's F and O end them with `budget`; (5)'s validity is a zero count, which an input no analyzer read also meets; (6)'s `link_length` count has no reading for TCP; `s5-metric` does not say whether the header-only time is subtracted run by run or as a median; and design §2.10's input (8) has no row. The labels are set before the harness exists, by the role that does not build it.
- Owner, and the reviewers: a D6 instance that has not reviewed HR25-S5. D3 reviews for S5's terms (D3's S5), D4 for whether each row can be built and judged, and D7 for the one `pins.env` line. They start together on the same head.
- Required inputs and dependencies: D6's 7242122469 on #808 (B3's text); design §2.1, §2.6, §2.7 and §2.10 of `docs/phase4/D4-hr25-design.md`; the rows `s5-inputs`, `s5-metric`, `s5-runs`, `s5-size`, `builder-s5-7`, `val-ratio` and `val-R` in `tests/integration/gt_pcap/resync-conditions.tsv`; `test_resync_conditions.py` and `test_resync_pins.py`.
- Files or modules each role may modify: D6's `tests/integration/gt_pcap/resync-conditions.tsv` (the `s5-` rows only), `test_resync_conditions.py` (its tests of those rows and `CONDITIONS_SHA256`), and, authorized here by D1, the one line `RESYNC_CONDITIONS_SHA256` of D4's `modules/telemetry/experiments/engine-linux/pins.env`, which D4 and D7 review.
- Expected interfaces: none changes.
- Deliverable: one PR from `main`: (2), (5) and (6) come after one P R; (5) is valid only with no candidate, no `budget` row, and `header_crc` equal to its scan runs (§2.1: one per datagram on UDP, one on TCP), and (6)'s `link_length` is counted the same way; input (8) as design §2.10 states it, after confirmation, valid only if `transport_seq` equals its pairs and every other count is 0; a valid baseline as B1 on #808 states it (every cause of the closed set 0, no `dnp3_` weird, no violation, and the fragments it parses equal to how it was built); and `s5-metric`'s form: the input, the baseline and the header-only capture each take the median of their own `s5-runs` fresh runs, and the header-only median is subtracted from the other two; and two new `s5-` rows (D6's N7 on #808, 7242174249): the sensitivity leg (on each transport, the valid baseline at twice `s5-size`, measured the same way, reads a net median at least 1.5 times the baseline's, or no ratio of that dispatch is judged), and S5's conclusion (S5 concludes only when all eight inputs and both baselines read valid on both transports and the leg passes on both; otherwise it stays open).
- Acceptance tests: `test_resync_conditions.py` passes on the new hash, with a test for each changed row's facts and a control; `test_resync_pins.py` ties `pins.env`'s line to it; `ci`'s `python` job with the count of collected tests against `main`'s. Doc and test files only outside `pins.env`, so D1's merge check applies.
- Owed: none.
- Explicit exclusions: any other row; any builder; any harness, workflow or engine run; any other line of `pins.env`.
- Uncertainty or safety risks: a row that reads valid on an input that measured nothing lets S5 pass unmeasured; each row's validity therefore names a count the input must reach, not only one it must avoid.
- Scratch files: `d6-s5rows-*`
- Result: #810, merged as `945c2c58` at `d0ef3035` (D4-133 items 2.2 and 3).

### HR25-S5 (D4; D3, D6 and D7 review): S5's measurement on the (i)+A build
- Objective and rationale: design §2.10 (D3's S5). Option A turns one exception per flow into one per fragment, so a hostile flow can make the engine work harder per octet. D6 pins the metric, the inputs and the ratio (`val-ratio`, `s5-metric`, `s5-runs`, `s5-size`, `s5-inputs`, `builder-s5-7`, `s5-report` in `tests/integration/gt_pcap/resync-conditions.tsv`, as P4-D6-S5ROWS leaves them). D4-132 item 8.5 rules that S5 comes before HR25-B3's fuzz run, so that the fuzz run measures the patch as it will be pinned. Starts after P4-D6-S5ROWS merges.
- Owner, and the reviewers: D4, who built the patch and the unit mode. D3 reviews for S5's terms and the output limits, D6 (an instance that did not write P4-D6-S5ROWS) for the metric, the inputs' validity checks and each control against its rows, and D7 for the workflow and the pins. They start together on the same head (D4-99).
- Required inputs and dependencies: design §2.6, §2.7, §2.8 and §2.10 of `docs/phase4/D4-hr25-design.md`; the rows above and `builder-msgs`, `builder-c1-udp-4` and the throw fragment's definition; D6's builders in `tests/integration/gt_pcap/resync_cases.py` (`s5_7_frame` among them), read and called, not changed; `zeek-patch/hr25_unit.py`, `run.sh`, `test_build_only.py` and `.github/workflows/d4-engine-linux-eval.yml` as merged by #803 and #807, with #807's UDP attachment check; D6's 7242122469 on #808; D4-132 items 5.1 and 3 (the output limits and the disclosure rule); the held-rows file, which D1 names privately.
- Files or modules each role may modify: D4's `modules/telemetry/experiments/engine-linux/` (a new S5 mode beside `zeek-patch/hr25_unit.py`, its tests, `run.sh`, `test_build_only.py`, and `hr25_unit.py` for deliverable 7 only); `.github/workflows/d4-engine-linux-eval.yml`, for one new `workflow_dispatch` input that runs the S5 mode only, and its upload allowlist, which D1 authorizes here and D3 and D7 review. Nothing else: no change to the patch, the controls, the script part, `build.env`, `pins.env` or any row of D6's.
- Expected interfaces: none changes. C13 0.3 is unchanged.
- Deliverable: one PR from `main`:
  1. The eight inputs of `s5-inputs`, each on UDP and on TCP, of `s5-size` octets, each with its valid baseline of the same transport and size (P R W R Q R repeated), and the capture that holds only its file header; built from D6's builders where one exists.
  2. Each input's and each baseline's validity check, before any time is judged, exactly as the rows state it: its counts must match how it was built, or it is reported invalid and no ratio that uses it is judged. Every UDP input passes #807's attachment check.
  3. The metric as `s5-metric` states it: user plus system CPU time of the `zeek -r` process, read inside its container (the PR states where), with the header-only median subtracted in the row's form, the median of `s5-runs` fresh processes, on C2A **with the shipped script loaded**. The proof that the script was loaded is read from each run's own output (inputs, baselines and header-only runs alike), not from its command line, and a run without it is refused. **On the counted run's runner image:** S5's job uses the same `runs-on` label as the job the counted run will use, and the report records the runner's `ImageOS` and `ImageVersion` beside the build's digest; the brief for HR-25's runs compares its own image with S5's.
  4. **The sensitivity leg** on each transport, in the dispatch itself, as P4-D6-S5ROWS's row states it (the valid baseline at twice `s5-size` must read a net median at least 1.5 times the baseline's, or no ratio of that dispatch is judged).
  5. The report as `s5-report` states it, per input and transport: the median, the baseline's, their ratio, and the verdict against `val-ratio`; each input's and baseline's validity; the sensitivity leg; the image and the digest. Causes, counts and weird names only: no parser or exception text is printed or uploaded, and the upload is a single `.md` or `.txt` file.
  6. A named control for each check: an input built wrong reads invalid; a baseline with one bad chunk CRC reads invalid; a run whose own output lacks the script's proof is refused; a metric that skips the header-only subtraction, or takes a mean, is caught by a test; a sensitivity leg below 1.5 leaves every ratio unjudged.
  7. D4-132 item 8.3.4, in the unit mode: the step summary is the unit report without the fenced block of per-container lines that the mount check's record appends (3,239,971 of run 46100366626's 3,278,919 bytes), and the whole step's summary is at most 1,048,576 bytes; and the unit report gains two count lines, one of the cells read through the completion proof and one of Zeek's exit codes over the runs not judged, in the form `exit codes, runs not judged: 0 ×n` (each code with its count, the counts summing to the runs not judged), within D4-132 item 5.1's limits. The PR names which runs are "not judged".
  8. After the merge, D1 dispatches the new input once on `main`, at a SHA D1 names, and the result is recorded in the decision log.
- Acceptance tests: the controls of item 6 and the builders' facts in `ci`'s `python` job, with the count of collected tests against `main`'s (self-check items 1, 2 and 7); `test_build_only.py`'s conjunction check extended to the new input (under it every step but the build and S5's is skipped, and S5's step is skipped under every other input), with a step condition lacking the new input's negation as its control; for item 7, a test that a report of that size gives a summary under the limit that keeps every table row and totals line, with the whole report shown over it as the control, and a test that the two count lines equal counts taken from fixture cells, with a control; item 7 is shown by test only until HR25-B3's `hr25_unit` run; D1's merge check on the head that merges, with the twenty `integration-long` legs under `full-ci`.
- Owed: S5 concludes only as P4-D6-S5ROWS's conclusion row states it: when all eight inputs and both baselines read valid on both transports and the sensitivity leg passes on both. An invalid one, or a failed leg, leaves S5 open: the record names it, a further PR rebuilds it, and D1 dispatches again. If every input is within `val-ratio`, the bound of `val-R` is not added, and the record says so. If any is above it, the bound (design §2.10, "The bound") is a further PR that D1 briefs on the result: A's patch pinned again, the image rebuilt, the route bound rows judged. Either way HR25-B3 is briefed after the result.
- Explicit exclusions: the bound itself; any change to A's patch; the fuzz run; any run over GT-PCAP or D6's cases; any dispatch other than D1's one; any change to D6's rows or builders.
- Uncertainty or safety risks: CPU time on a shared hosted runner is noisy, which is why the median of seven fresh processes, a header-only subtraction and a sensitivity leg are pinned; a ratio near 5 is reported as it is, not rounded. An input that does not do what it was built to do would measure nothing, so its validity check runs first, and S5 cannot conclude on an input it did not measure. Disclosure: the held-rows rule binds every text; no public text states what the inputs use or avoid, and no protocol detail is put beside the reference to the hold.
- Scratch files: `d4-hr25s5-*`
- Result: #812, merged as `ad1f61e9` at `79d3736b` (D4-133 items 2.4 and 5). D1's dispatch, run 46190201054, ended in a harness fault and judged no input; the fix is #817 (D4-133 item 6).

## After D4-133: C13's and SL-9's text after P4-4-DE's first PRs, and a Windows close time (issued 2026-11-29, D4-133)

### P4-4-C13-TEXT2 (D4; D5, D3 and D6 review; records-auditor first): C13's text after #811 and #813
- Objective and rationale: D4-133 item 8.2, so that C13's text says what the node now does after P4-4-DE's PRs 1 and 2 (R6.1, R6.6). Each item is text, not a minor (D4's 7242369702 on #809 and 7245766868 on #813), and no wire form changes.
- Owner, and the reviewers: D4, as C13's owner. D5 reviews for the node's behaviour, D3 for the trust boundary, D6 for testability; they start together on the same head (D4-99). `records-auditor` reads it first.
- Required inputs and dependencies: D4-133 items 4.1, 4.2 and 4.4; D4's comments 7242369702 (#809) and 7245766868 (#813); `docs/phase4/D4-c13-0.2-proposal.md`; `docs/phase4/D5-sensor-node.md` §1.3, §1.4 and §1.14 as merged by #811 and #813; `TestCursorLargestForm` and `TestCursorWorstCaseFits` on `main`.
- Files or modules each role may modify: D4's C13 documents. Nothing else.
- Expected interfaces: C13 0.3, unchanged in form. If a sentence would change what a sensor or a node may send or must accept, D4 stops and proposes it on the PR as a minor instead.
- Deliverable: one records PR from `main`, each item named in the PR body by its source:
  1. The cursor-size figures under option (c), in CH-18, §11, §12's `MaxLinkCursorBytes` row and §17 row 1, each with its new value and source (D6's B1 on #818): the text form's 2,068 becomes 2,548, and 2,074 with `unclean` in full becomes 2,554 (D4's count, `desk`; D1's 7242751584 item 3 and §1.4); the encoder's 2,006 becomes 2,534 (`TestCursorLargestForm`), and the Unix-nanosecond sentence goes; §11's "up to 2,068 while they are held" becomes what §1.4's "What it costs" states; and the PR says whether C13 also cites the intake's worst case, 2,068 (`TestCursorWorstCaseFits`). The 4,096-byte limit is unchanged.
  2. Option (A): the `link` row's "`from_utc` = `enrolled_at`" names the enrolment in force when the gap opened, and CH-18's list of what the copy holds gains the standing never-watched gap's `from_utc`.
  3. CH-45 gains `generation` (absent on a record written from the cursor after a start, never used for pairing, absent is not 0; `Health.writeGaps` writes it on `lost` records, D4-134 item 5.3); CH-12, CH-16 and the table's `sensor.run-loss` row gain `counted_by: node`.
- Acceptance tests: each sentence matches the code on `main` by function, which D5 confirms; each figure equals §1.4's or the named test's, with its evidence class; `records-auditor` finds no contradiction with the decision log, `D5-sensor-node.md` or the code; no sentence changes a message's form.
- Owed: none.
- Explicit exclusions: any C13 or C4 minor; any code; any other contract.
- Uncertainty or safety risks: a sentence that reads wider than the code would let a later sensor build rely on behaviour the node does not have. Where the code and a sentence differ, the code is reported, not the sentence kept.
- Scratch files: `d4-c13text2-*`
- Result: #820, merged as `d258bbe6` at `3c2742ce` (D4-135 item 2.1).

### P4-SL9-TEXT (D3; D2 and D6 review; records-auditor first): SL-9's field set
- Objective and rationale: D4-133 items 4.1 and 8.3. SL-9's asset-address check covers the fields D2 set on #809 (7242382407), with device-reported values excluded because SL-9 fails closed, and D3's growth condition (7242642041). SL-9 in `docs/phase4/D3-sensor-link.md` says only "the address of no asset", and D5's design said "any identity field" (#628).
- Owner, and the reviewers: D3. D2 reviews for the asset fields, D6 for testability against #813's SL-9 legs; they start together. `records-auditor` reads it first.
- Required inputs and dependencies: D2's 7242382407 and D3's 7242642041 on #809; #813's `TestSensorAddressNotAsset`; `contracts/asset` (`Asset.Endpoints[].Host`, the `ip_address` attribute, `Observation.Value`); `docs/phase4/D3-sensor-link.md` SL-9 and C8-2's `asset-address` row.
- Files or modules each role may modify: `docs/phase4/D3-sensor-link.md`. Nothing else.
- Expected interfaces: C8 0.13 and C1, unchanged.
- Deliverable: one records PR from `main`: SL-9 and C8-2's `asset-address` row state the field set (each `Endpoints[].Host` except serial, and the `ip_address` attribute's value and each of that attribute's observations' values, as `assetAddrs` in `platform/node/sensorenrol.go` reads them, compared after unmapping and zone removal, on the IP only), what is excluded and why, and that any administrator- or operator-set field that parses as an address joins the set when C1 adds one.
- Acceptance tests: D6 confirms each stated field and each exclusion against `assetAddrs` by function, and the text or the PR body names those that no leg of `TestSensorAddressNotAsset` shows; `records-auditor` finds no contradiction.
- Owed: by P4-4-DE PR 3 (D5; D4-133 item 8.5), a leg in which a device-reported attribute (`hostname`, or a vendor attribute) holds the sensor's address and the enrolment is applied with no alarm at load, its control `assetAddrs` reading every attribute; and a leg that shows the `ip_address` attribute's own value read apart from its observations, or, if C1 refuses an asset whose `ip_address` value has no such observation, PR 3 shows that refusal and this leg is not owed (D6's B2 and N3 on #818).
- Explicit exclusions: any code; any contract change.
- Uncertainty or safety risks: a field set wider than the code would read as a check the node does not make.
- Scratch files: `d3-sl9-*`
- Result: #819, merged as `6a2a5fa5` at `751621aa` (D4-134 items 1 and 3.3).

### P4-NODE-CLOSEWIN (D5; D6 and D3 review): `TestCloseWithStuckSensorResume`'s time on Windows
- Objective and rationale: D4-133 item 7.2. On `main` at `945c2c58`, `go (windows-latest)` failed `TestCloseWithStuckSensorResume` (`platform/node/sensortest`): "Close did not return within 15s" at 17.4 s, where the named passing runs take 12.02 to 12.90 s, and `closeSensorStores` waits at most `SensorStopTimeout` (10 s). Nothing read so far explains the rest.
- Owner, and the reviewers: D5. D6 reviews for reliability and the control, D3 only if product code changes. They start together. Starts after P4-4-DE's PR in progress, as D5 runs one task at a time.
- Required inputs and dependencies: run 46176191130's job log (`go (windows-latest)`, job 141075331541); the baseline from passing `CI-Windows` runs (12.02 s in job 141255333054, 12.53 s in 141118961460, 12.90 s in 141084929311); `storeset_test.go`'s test; `sensormgr.go`'s `closeSensorStores` and `SensorStopTimeout`; F-016 in `docs/verification.md` (Windows store flushes held in `FlushFileBuffers` for 3 s or more); `platform/winsvc`'s stop and its 30 s `WaitHint`; D4-127 item 8.2 and P4-NODE-WINTIME's results (#805).
- Files or modules each role may modify: `platform/node/` and `platform/node/sensortest/`; product code only if the cause is in it, after its option is agreed on the PR.
- Expected interfaces: none changes.
- Deliverable: one PR: where `Close` spends the time past `SensorStopTimeout` on Windows, measured by phase on `CI-Windows` from a stated number of runs, each run's URL given, and either a fix with its control or the test's bound restated from the measured cause, never raised to fit a result, and never raised to absorb an F-016 stall without an option agreed on the PR first. Any restated bound stays below the service's 30 s `WaitHint`.
- Acceptance tests: the test passes by name in both `go` jobs on the PR's head, with its time reported against the named baseline runs; for a fix, the cause put back and shown failing; for a restated bound, the unbounded wait shown failing under the new bound.
- Owed: none.
- Explicit exclusions: the diagnostic's limit; any workflow.
- Uncertainty or safety risks: a close that does not return is a node that does not stop; the bound must keep that loud.
- Scratch files: `d5-closewin-*`
- Result: #824, merged as `df4337eb` at `d8b3f03f` (D4-135 items 2.3 and 4).

## After D4-134: HR-25's fuzz run (issued 2026-11-29, D4-134)

### HR25-B3 (D4; D6 reviews and judges, D3 the parse surface and the disclosure path, D2 the seeds and the mutator's DNP3 framing, D7 the pins and the build; under the held-rows rule): HR-25's fuzz run
- Objective and rationale: HR-25, brief P4-4-HR25 deliverable 3's third PR (D4-124 item 2.2). S5 concluded with no bound (D4-134 item 2), so A's patch stands as pinned and the fuzz run measures it (D4-132 item 8.5). Design §5 of `docs/phase4/D4-hr25-design.md` states the run.
- Owner, and the reviewers: D4 writes it. D6 reviews the workflow and the rows D4 edits, then judges the campaign after merge; D3 reviews the parse surface (HR-21) and the disclosure path; D2 the seed conversion and the mutator's framing; D7 the pins and the build. They start together on the same head (D4-99).
- Required inputs and dependencies: design §2.3, §2.6, §2.8 to §2.11, §3.3 and §5; `docs/phase4/D4-hr23-design.md` §4.5 and §4.6 (the disclosure rule, as amended by #746); the `cov-` and `fuzz-` rows of `tests/integration/gt_pcap/resync-conditions.tsv` and §7 of `docs/phase4/D6-hr25-resync-conditions.md` ("The fuzz run: its pins and the coverage condition"); the HR-23 fuzz workflow as on `main` (`.github/workflows/d4-zeek-dnp3-fuzz.yml`, `zeek-patch/fuzz/`: `fuzz.env`, `fuzz.sh`, `fuzz_judge.py`, `hr23-crc-mutator.cc`, `hr23-fuzz-harness.patch`, `seeds.py`, `test_hr23_fuzz.py`), its smoke run 44057327562 and brief P4-4-HR23-FUZZ; D6's 7253101574 on #822; D4-116 items 2.2 and 2.4, D4-124 item 2.2, D4-107 item 1.5 (row `cov-where`, the coverage site map); `HANDOFF.md`'s owner items 18 and 20; the held-rows file, which D1 names privately.
- Files or modules each role may modify: D4: **new files for HR-25 beside HR-23's, which stay unchanged** (D1's ruling on D6's B2 on #822, option (b)): HR-25's own mutator, harness patch, seed converter, judge, script and env file under `modules/telemetry/experiments/engine-linux/zeek-patch/fuzz/`, with their own pins in that env file, and HR-25's own dispatch-only workflow under `.github/workflows/` (its actions pinned to full commits as the repository requires), so that one dispatch runs one campaign; design §5's sentence "keeping any one is a fault", amended to say it binds HR-25's own pins; the rows `cov-where`, `cov-causes` and `cov-not`, the new fuzz row that pins the sequence share's p beside `fuzz-badcrc`, and §3.3's new `cov-` row, all of which D6 reviews; the one line of `test_resync_conditions.py` that pins the file's hash and the two `pins.env` lines `RESYNC_CASES_SHA256` and `RESYNC_CONDITIONS_SHA256` for the rows edited. Nothing else: no change to HR-23's fuzz files (`d4-zeek-dnp3-fuzz.yml`, `fuzz.sh`, `fuzz.env`, `fuzz_judge.py`, `hr23-crc-mutator.cc`, `hr23-fuzz-harness.patch`, `seeds.py`, `test_hr23_fuzz.py`), A's patch, the controls, the script part, `build.env` or the S5 or unit modes.
- Expected interfaces: none changes.
- Deliverable: one PR from `main`, merged before any campaign:
  1. **Three builds,** (i) with A, (i) alone, and unpatched, ASan and UBSan, UBSan not recovering, one HR-25 harness for all three, pinned by SHA-256, every setting the same for the three; HR-25's libFuzzer and sanitizer options are the `fuzz-` rows' values (`fuzz-max-len`, `fuzz-timeout`, `fuzz-rss`, `fuzz-lsan`, `fuzz-seed`, `fuzz-time`), kept in HR-25's own env file. Where it is unclear which value governs, D4 asks on the PR and D6 rules, since the rows are D6's.
  2. **The mutator's two shares** (design §5): the bad-CRC share (`fuzz-badcrc`, 0.125: after each mutation each header CRC and each chunk CRC is left as mutated with that probability, drawn from the Seed argument; HR-23's mutator recomputes every CRC and ignores its seed), and the sequence share (each frame without FIR that follows a frame on its end renumbered to the previous number + 1 mod 64 with probability 1 − p, p = 0.125 in the new row, drawn from the Seed argument, before the CRCs are recomputed).
  3. **The gap flag** on bit 7 (`0x80`) of the `FuzzBuffer` flag byte, the gap being the chunk's own octets passed to `NextUndelivered`; the UDP target ignores it; the job's check before it runs (`fuzz-bit7`), both halves.
  4. **The seeds** (`fuzz-seeds`): Zeek's `dnp3_tcp` corpus, the malformed set, the HR-23 cases and every `dnp3-resync-*` case and twin that fits `fuzz-max-len`, converted by HR-25's pinned converter; those not converted are listed, never cut.
  5. **The targets and the job layout:** the PR names HR-25's targets (TCP and UDP) and its jobs, and states each job's build time (from smoke run 44057327562, about 89 minutes for two builds, so about 134 for three) plus its campaign, replay, coverage and tool pads against GitHub's 360-minute job limit, with `timeout-minutes` below 360. The layout keeps the target that found a report unseen (HR-23 design §4.6, "Nothing shows which target found a report"; owner item 20), for example one padded job for both targets; D6 estimates about 285 minutes for that.
  6. **The coverage condition per target** (the `cov-` rows), judged on the coverage replay of the final (i)+A corpus inside the job, with the coverage site map naming each site by function; and **design §3.3's row contents:** `cov-causes` gains `transport_seq`, `cov-not` gains §2.9 item 5's check, and the new `cov-` row names its four arms, each judged by the coverage judge.
  7. **The judge over three builds,** each class with its verdict, as `fuzz_judge.py`'s docstring does for HR-23: (a) a report reproducing on (i) with A and not on (i) alone counts against A; (b) on (i) alone and not unpatched counts against (i), and is also a finding against HR-23's shipped patch; (c) the classes for a report reproducing on all three builds, on (i) but not (i)+A, on the unpatched build only, or on none, each with its verdict (`fuzz_judge.py`'s `both`, `c1p-only` and `unknown` in a three-build form); (d) a reach of a `cov-not` site fails the run (row `cov-not`; §7, "A reach fails the run"); (e) a campaign stopped early by a report is `unknown` (D4-116 item 2.2); (f) a coverage site map that is missing or not reviewed gives `unknown` (`cov-where`); (g) a failed bit-7 check stops the job with its own verdict, stated; `unknown` is counted, never dismissed; the replay is inside the job. The verdicts of (b), (c) and (g) are proposed on the PR and ruled by D6 before merge, since the rows are D6's.
  8. **The pins:** HR-25's own mutator, harness, seeds and corpus pins in its env file, all moving together (design §5 as amended); the two `pins.env` lines for the rows edited.
- Acceptance tests: each with a named control shown failing: the two mutator shares (a changed share fails); the gap flag (a control reading bit 1 fails on Zeek's `dnp3_tcp` seeds, design §5, T12); the bit-7 check's two halves (a converted case with one hole's bit cleared, and one with bit 7 set on a chunk that is not a hole, each refused against the cases' own labels); the seed conversion; the `cov-delete` seeds (the converted `dnp3-resync-*-chunk-crc-open` and `-fir-restart` seeds converted, not listed as too long, and replayed with exit 0, else `unknown`); each judge branch of deliverable 7; HR-25's options equal the `fuzz-` rows' values as read from the TSV and HR-23's equal `fuzz.env`'s (one changed value fails); `fuzz-lsan` takes effect (a harness build that skips the interpreter's delete on remake gives a report under HR-25's options, and `detect_leaks=0` is not carried over); the disclosure tests below; HR-23's campaign unchanged (HR-23's fuzz files byte for byte `main`'s, and `test_hr23_fuzz.py` passing unchanged); `test_resync_conditions.py` on the new hash and the `pins.env` check; the self-check list; D1's merge check on the head that merges, with the twenty `integration-long` legs under `full-ci`. **A PR smoke run is an acceptance test:** under HR-25's options no campaign stops on a seed before its time (counts only, under the disclosure rule); if Zeek's state across inputs makes LSan report at each input's end, as `fuzz.env`'s note says it may, that is shown here and settled in comments first.
- Owed: **the campaign, run by D1's dispatch after merge and judged by a D6 instance.** If `cov-` is not met at `fuzz-time`, the result is `unknown` and D1 rules a longer run, never a repeat with new seeds. A campaign stopped early by a report is `unknown` too, and a longer run does not resolve it, because the seed and the corpus are pinned; the alternative (`-fork`, D4-116 item 2.2) is settled in comments first. The brief for HR-25's runs follows the campaign's result.
- Explicit exclusions: the campaign itself; any change to HR-23's fuzz files or settings; any change to A's patch or a control; any counted run; any detector or C13 change; any device contact.
- Uncertainty or safety risks: a crash in a build is a potential vulnerability in the parse surface. **Disclosure (binding; HR-23 design §4.6 as on `main`; owner items 18 and 20):** a crash is brought to the owner by its counts; no input, stack or sanitizer line leaves the runner or is kept, unless the owner decides to keep inputs privately; the job publishes only fixed words, counts and pinned hashes, and no summary or step time shows which target found a report. The PR shows by test, each with a named control: the printed summary holds only those when a trace and an input are planted in the private logs, as `test_hr23_fuzz.py` checks for HR-23; the pads, and each run's bound below its pad, for three builds; the withheld rows and coverage conditions for three builds (which class lets the rows print); and that the target stays unseen. The held-rows rule binds every text; no public text states what any input or seed uses or avoids, and no protocol detail is put beside the reference to the hold.
- Scratch files: `d4-hr25b3-*`
- Result: #823, closed unmerged for the owner's pause with its branch kept (D4-135 item 5), and reopened on resume (D4-136 item 4).

## After D4-137: Windows `platform/node` in two shards (issued 2026-11-30, D4-137)

### P4-NODE-SHARD (D5; D6 reviews): Windows `platform/node` in two shards, and one cut in `TestSensorAddressNotAsset`
- Objective and rationale: D4-44 item 2 and D4-136 item 3.2's stop rule, before 6c-2b's first node leg. D1's ruling 7273567240 on #809, on D5's options 7273257194 and D6's conditions 7273550205 (D4-137 item 2.3).
- Owner, and the reviewers: D5 writes it. A D6 instance that wrote none of it reviews it. D3 does not review, since no product code changes (D1's call in this brief).
- Required inputs and dependencies: the three #809 comments named above; D4-44, and D4-110 item 1.4 (the median of three runs); `.github/workflows/ci.yml`'s Windows `go` job; CLAUDE.md, "Testing and merging".
- Files or modules each role may modify: D5 may modify `.github/workflows/ci.yml` (the shard guard inline in its step, or a script file beside it that the step names), `platform/node`'s test helper `withControlsNode` and `TestSensorAddressNotAsset`'s file. In `CLAUDE.md`, D5 may edit only the merge check's list of expected names, to add the two shard names.
- Expected interfaces: none changes.
- Deliverable: one PR from `main` containing these parts:
  - the matrix job with D6's S1 to S7: `fail-fast: false`; one pattern; one step line; the guard failing on a `/` in it (S2); `-timeout 30m` written once; and the job limit's arithmetic in the workflow comment;
  - the guard in each shard, which reads what that shard ran;
  - the P4-H2 start-times step, which reads the node log, run in each shard;
  - the 720 s budget step in each shard;
  - both shard names in the merge check;
  - D6's O1.1 and O1.2: the check runs once per leg, each control runs on its own fresh node, and the seam is reset with `defer`.
- Acceptance tests:
  - S3's gap and overlap controls, run on a draft PR that is closed at once, with its branch deleted (D4-109 item 4; D4-112 item 2.5);
  - the `/` and match-nothing cases, shown by running the guard script on that run's logs (`desk`);
  - the PR's head passes both guards, and their counts sum to the full listing;
  - three green Windows runs at one head, giving both shards' totals, their sum and the medians;
  - `TestSensorAddressNotAsset`'s 18 controls still fail.
- Owed: none.
- Explicit exclusions: `a6-windows-restart-marker.yml`; options 3 and 4; any other test.
- Uncertainty or safety risks: a test that runs in neither shard is silently lost. The guard and the single step line are what prevent that, and review of that shape is the backstop.
- Scratch files: `d5-shard-*`

## After D4-140: the sensor's build (issue #841)

The plan is D4's v2 on #841 (7291718967), adopted by D1's ruling 7291744068 and D3's correction 7291771518 (D4-140). Each brief cites the plan's section for detail it does not restate. **Who writes the tests follows v2 §1, "Who writes the tests":** the implementer writes its own unit tests, and a D6 instance writes the legs v2 marks **[D6]** and D3 §12's rig rows. A different D6 instance reviews the implementer's code and not those legs, and D4 and D5 review the D6 legs.

Every brief carries these exclusions:
- no device or network contact; everything runs on loopback and in the rig's namespaces;
- no real NIC used as a monitoring interface;
- no new action, and no new Go module without its own pin or inventory step (D7's finding 6);
- from R1 on, no image, extracted engine tree or sensor root filesystem uploaded as an artifact before the source bundle is reviewed;
- no product wiring of any sensor path: F-027's gate, with its merge-check greps in each PR body;
- no item held under D4-112 item 1.3 named.

Every implementer runs the self-check list. Results are `simulated` at best, and `CI-Linux` where they run in CI. A dispatch run counts only if D1 cites it and its head is the merged head (v2 §1, "CI").

### P4-4-O6TEXT (D3; records-auditor first, then D4 and D6 review): the O-6 text for the link's own interface

- Objective and rationale: the link has its own interface beside a management interface (O-6; D4-98). Six rows need that text before S5b-2 and S6 are briefed (v2 §1, "Records owed before the briefs").
- Owner, and the reviewers: D3 writes it. records-auditor reads it first, then D4 and a D6 instance (the reviewers are D1's choice in this brief).
- Required inputs and dependencies: `docs/phase4/D3-sensor-link.md`; D4-98; D3's 7291412974 on #841 (B3 item 3).
- Files or modules each role may modify: D3 may modify `docs/phase4/D3-sensor-link.md` and `docs/threat-model.md`.
- Expected interfaces: none. No C7, C8 or C13 text changes.
- Deliverable: one documents-only PR with the O-6 text for SL-18, SL-23, SL-28, SL-T7, SL-T16 and SL-T19. SL-T19 states its four namespaces.
- Acceptance tests: the reviewers find each row consistent with O-6 and with R1's namespaces.
- Owed: none.
- Explicit exclusions: any contract text.
- Uncertainty or safety risks: none beyond the text.
- Scratch files: `d3-o6-*`

### P4-4-F27REC (D6; records-auditor first, then D5, D3 and D2 review): F-027's record brought up to date, and the new H-rows

- Objective and rationale: F-027's entry in `docs/verification.md` stops at 2026-11-15. R2a needs the remaining owed list in one place (v2 §1; D6's 7291562876 §1). The H-rows of D4-140 item 4 are written here.
- Owner, and the reviewers: a D6 instance writes it. records-auditor reads it first, then D5 and D3, and D2 for H-30, H-31 and H-36 (switch and TAP behaviour). No D6 instance reviews it.
- Required inputs and dependencies: the decision log from D4-109 to D4-140; the merged P4-4-INT, P4-4-DE (PRs 1 to 6c-3, and 6c-4 if merged) and P4-4-INT-D5-BLIND PRs; v2's orphan list; `docs/phase4/D3-sensor-link.md` §13, "For D6", item 3.
- Files or modules each role may modify: D6 may modify `docs/verification.md`, in F-027's entry and the H-rows section only.
- Expected interfaces: none.
- Deliverable: one documents-only PR with these parts:
  - F-027's closings since 2026-11-15, each with its PR, test and control;
  - the remaining owed tests of `docs/phase4/D5-sensor-node.md` §1.9, each with the v2 cut that lands it;
  - H-26 to H-36 as D4-140 item 4 lists them;
  - P-4's bound on a real NIC folded into H-19;
  - H-18 amended: (d)'s sender, as `D3-sensor-link.md` §13 asks; and (b)'s "On a TAP it goes nowhere" marked as the assumption H-31 tests.
- Acceptance tests: records-auditor finds each closing's PR, test and control on `main`; no owed test of §1.9 is missing from the list.
- Owed: none.
- Explicit exclusions: code.
- Uncertainty or safety risks: a closing recorded without its control shown failing. The reviewers check each.
- Scratch files: `d6-f27rec-*`

### P4-4-SB-S1 (D4; D6, D2, D3 and D7 review): the engine's live form

- Objective and rationale: measure C13 0.2 §14's [S2] clauses on the pinned stock image, and settle the output form (v2 §1, S1). **S1 gates neither HR-23's nor HR-25's counted run** (D4-140 item 1.5). The stream writer is a separate script with a byte-equal test, and v2 S1's sentence that S1 settles the form "before HR-23's or HR-25's counted run is dispatched" is superseded. D4-133 item 8.1.1's row count is read on the shipped set.
- Owner, and the reviewers: D4 writes it. A D6 instance, D2, D3 and D7 review it.
- Required inputs and dependencies: v2 §1 S1 and §2.6, and v2 §1 "CI"; C13 0.2 §14; GT-PCAP; the stock image's pin.
- Files or modules each role may modify: D4 may modify `modules/telemetry/experiments/engine-stream/` and its dispatch job, a new workflow file `.github/workflows/d4-engine-stream.yml` with pinned actions only (the file name is D1's addition).
- Expected interfaces: the [S2] answers as C13 text, for D1's approval. The stream writer is a separate script loaded after the counted set.
- Deliverable:
  - the measurement and its result, labelled as run on the stock image only;
  - the stream writer script;
  - the byte-equal test that the counted scripts' logs are unchanged with and without the stream script loaded, over GT-PCAP and both case sets. It runs on the stock image and on the (C) image as `zeek-patch/` builds it, so that it covers the image the counted runs use.
- Acceptance tests: W-7's design leg; the byte-equal test. D1's addition: its control, a stream script that changes a counted log, fails it.
- Owed: none. S1 runs all it lands.
- Explicit exclusions:
  - the FIFO's mode, which S2's handoff design settles;
  - any change to the counted scripts. **If a measurement shows a counted script must change, S1 stops, and the finding goes to D1 before any counted run is dispatched.**
- Uncertainty or safety risks: a stream script that changes what the counted runs measured. The byte-equal test is the guard.
- Scratch files: `d4-sbs1-*`

### P4-4-SB-S2D3 (D3; D4 and D6 review): the sensor's confinement package

- Objective and rationale: the socket holder's call filter and privilege drop, as a D3 package that the holder calls (v2 §1, S2-D3).
- Owner, and the reviewers: D3 writes it. D4 and a D6 instance review it.
- Required inputs and dependencies: v2 §1 S2-D3; SL-3.
- Files or modules each role may modify: D3 may modify a new package in `modules/security/`, which D3 names in the PR.
- Expected interfaces: one call that the holder makes after opening its socket, which installs the filter and drops privileges. Its signature is D3's, stated in the PR.
- Deliverable: the package, with unit tests on synthetic `seccomp_data` through a BPF interpreter. It includes the allow-list, with each call's reason, measured on the pinned Go version with `CGO_ENABLED=0`. The PR states the rule that the unit clears its environment so `GODEBUG` cannot change the runtime's calls; the unit file lands in S6.
- Acceptance tests: v2 §1 S2-D3's three tests:
  - the architecture check, with its control;
  - `SECCOMP_RET_KILL_PROCESS` as the default action;
  - the per-argument checks, with their control.
- Owed: SL-T21 and SL-T22 on the real holder, by P4-4-SB-S2. The unit tests here count toward neither row.
- Explicit exclusions: the holder itself.
- Uncertainty or safety risks: a Go toolchain bump that changes the runtime's calls. P4-4-SB-S2 wires the replay run for every bump.
- Scratch files: `d3-sbs2d3-*`

### P4-4-SB-S2 (D4 for the holder, D6 for the rig legs; D3 first, then D6 review): the socket holder

- Objective and rationale: the holder as SL-3 item 1 sets it, with pipe 1's format and the pipe and FIFO handoff (v2 §1, S2).
- Owner, and the reviewers:
  - D4 writes the holder, pipe 1's format and the handoff design;
  - a D6 instance writes SL-T21, SL-T22 and the per-thread reading on the rig, in the same PR or a paired one, as D3 §12's rig rows (v2 §1, "Who writes the tests");
  - D3 reviews first, then a different D6 instance reviews D4's code. D4 reviews the D6 legs.
- Required inputs and dependencies: P4-4-SB-S2D3 merged; v2 §1 S2; SL-3; D3's B3 (7291412974); SL-T21's and SL-T22's rows in `D3-sensor-link.md` §12.
- Files or modules each role may modify:
  - D4 may modify `cmd/otsec-sensor-holder/` and `modules/telemetry/sensor/holder`, with pipe 1's format package under `modules/telemetry/sensor/`;
  - the D6 instance may modify `tests/integration/sensor_rig/`, including widening `rig_caps.py`;
  - D7 adds a records-only commit to the branch for `docs/release.md`'s §1 inventory lines, §1.1, §1.2 and §6;
  - D4 may add `.github/workflows/d4-sensor-holder-replay.yml`, with pinned actions only, for the toolchain-bump guard. It is triggered by changes to `go.mod` and the holder's paths.
- Expected interfaces: pipe 1's format, as one Go type in an internal package that imports only `encoding/binary`. It has a leading magic and version record, golden tests and a fuzz target. D3 reviews every change to it.
- Deliverable:
  - the holder and pipe 1's format;
  - the pipe and FIFO handoff as a design paragraph, which also settles the FIFO's mode. D3 reviews that paragraph first, on the PR, before the code is reviewed.
  - the toolchain-bump guard: a job that runs the holder under the filter over a full GT-PCAP replay, and that every Go version bump must pass before it merges.
- Acceptance tests:
  - **SL-T21 and SL-T22 on the real holder [D6],** with a control for each send path, as their rows require. A path whose control fails counts as `unknown`, never a pass. One of the controls is the holder mutant that writes once to the socket's descriptor: the kernel kills it, and no frame arrives.
  - **The per-thread reading on the rig [D6],** with its control: no `TSYNC` leaves a thread at `Seccomp: 0`.
  - The holder halves of W-1, W-3, W-5 and P-4 that run with the holder alone, each named in the PR.
  - The symbol check and every build check run on a binary built as `docs/release.md` §1 builds it, and the sensor's test build is set by a build tag (D7's finding 3). The `go tool nm` check stays as a cheap guard, labelled as one.
- Owed:
  - W-1's `drops_decoder` leg and P-4's pause and PRP check, by S3a;
  - W-5's bring-up leg, by S4, and its node part (`sensor-transmitted`), by R2b;
  - SL-T22's "frames arrive complete and in order" leg, by S3a;
  - SL-T22's "holder killed: the stages end" leg, by S6 (v2 S6).
- Explicit exclusions: the frame stage.
- Uncertainty or safety risks: a stray write end held by the service manager. The handoff design rules it out, and S6 measures it.
- Scratch files: `d4-sbs2-*`, `d6-sbs2rig-*`

### P4-4-HR24-S2 (D6; D4, D3 and D2 review): HR-24's stage 2, the cases as data

- Objective and rationale: HR-24 closes only on stage 3's counted run, with its control, and stage 3 needs stage 2's pinned cases (`docs/phase4/D4-hr24-design.md` §6; v2 §4).
- Owner, and the reviewers: a D6 instance writes the cases. D4 and D3 pass them (P4-4-HR24), and D2 reviews the C2 results' shape.
- Required inputs and dependencies: the design's §6.1 to §6.7; C13 0.3 and C2 0.10, both on `main`; v2 §4's nine points.
- Files or modules each role may modify:
  - D6 may modify `tests/fixtures/network/gt-pcap/hr24/` and `tests/integration/`. The `hr24/` folder on D4's path, with D4 accepting each label file, is D1's addition, on GT-PCAP's pattern (P4-4-R1).
  - `.github/workflows/a6-gt-pcap.yml`, to add the `hr24` set.
  - A new `.github/workflows/a6-hr24-retrans.yml` for the Windows `BytesRetrans` measurement, with pinned actions only.
  - In `docs/verification.md`, a new HR-24 section under the threat-model rows' evidence.
- Expected interfaces: the named entry point that stage 3's driver provides. Stage 2 pins data only.
- Deliverable:
  - **The cases:** C13 observation streams, C2 results and full expected sets, pinned by hash against C13 0.3 and C2 0.10.
    - In-process cells are derived from built frames by a stated model.
    - Rig-only cells are constructed pcaps labelled from construction, run in stage 3's counted run (design §6.1 and §6.2).
    - The control is the detector with the base-rule skip as at `34201bfd`, unchanged up to `650a62be` (design §6.3).
    - The tie preconditions hold on both builds.
  - **The cells of §6.3 to §6.6,** with the own runs at *n* = 12,000 seeded, and the generator and seeds pinned by hash.
  - **Case ids:**
    - each case is `hr24-<slug>-<nn>`, with `<nn>` two digits from 01;
    - `<slug>` is a short name that D6 gives each cell, and a cell splits into several slugs so that none passes 99;
    - own-run cells are `hr24-ownrun-<slug>-<nn>`, and a seeded run is named by its cell's id and its seed;
    - the list of slugs, each with the cell it names, is committed as `hr24/SOURCE.md`, and stage 3's driver reads it from there.
  - **The Windows `BytesRetrans` measurement under loss,** on a GitHub-hosted runner only, in `a6-hr24-retrans.yml`. Its packet-dropping tool gets D7's pin and inventory step, and D3's review.
  - **§6.7's pass conditions,** with each judgement path's latency bound.
- Acceptance tests:
  - the pins verify;
  - `a6-gt-pcap`'s log shows the `hr24` set rebuilt, checked against its hashes and counted, in the existing `ls *.pcap | wc -l` form;
  - D4 and D3 pass the cases.
- Owed: stage 3's counted run, which reads these cases. HR-24 also rests on HR-23's counted run measuring the timer cap, on C13 0.3's forward-step N-10 leg, and on SL-T25 (u) (v2 §4).
- Explicit exclusions: reading any session's content, SSH, and any device; the owner's PC for the Windows measurement.
- Uncertainty or safety risks: a smaller *n* needs D1's ruling, with its stated ceiling.
- Scratch files: `d6-hr24s2-*`

### P4-4-SB-G1 (D6; D4 and D2 review the labels): the missing GT-PCAP kinds, and R6.2's and R6.3's data

- Objective and rationale: V-M6 cannot be judged on GT-PCAP's one `insecure` row. R6.2 and R6.3 need their data (v2 §1 G1, and the table "Where R6.1 to R6.6 sit"; D6's 7291562876 §2). G1 must merge before S3b, and R6.2's and R6.3's sets before R3.
- Owner, and the reviewers: a D6 instance writes them. D4 and D2 review the labels.
- Required inputs and dependencies: v2 §1 G1 and its R6 table; `docs/phase4/D6-gt-pcap-plan.md`; HR-24 stage 2's own-run captures, for Telnet.
- Files or modules each role may modify:
  - `tests/fixtures/network/gt-pcap/<kind>/`, authorized here on D4's path, with D4 accepting each label file;
  - `tests/integration/gt_pcap/`;
  - `.github/workflows/a6-gt-pcap.yml`, to add each new set.
- Expected interfaces: none.
- Deliverable: v2 §1 G1's list in full:
  - Telnet, as an own session with a marker and prompts. If HR-24 stage 2's `hr24-ownrun-*` captures hold SL-T25 (b)'s marker and the login prompts, G1 cites their ids and adds no `telnet/` case.
  - SNMPv2c and v3; FTP; plain HTTP with the redirect-only server and the logins; TLS 1.2 and 1.3.
  - The synthesized Modbus pair with a handshake and functions 3, 6 and 16, and Modbus/TLS on 802.
  - The secret-slot cases and `seen-not-decoded` labels.
  - AP-30's case of malformed and oversized frames.

  It also holds:
  - **R6.2's held-out benign set;**
  - **R6.3's malicious sample and benign near-miss for each detection.**

  **Case ids:** `<kind>-<case>`, in a new folder for each kind: `telnet`, `snmp`, `ftp`, `http`, `tls`, `modbus` (the existing folder), `secret`, `ap30`, `r6-benign` and `r6-pairs`.
- Acceptance tests:
  - `a6-gt-pcap`'s log shows each new set rebuilt, checked against its hashes and counted, in the existing `ls *.pcap | wc -l` form;
  - each label file is accepted by D4.
- Owed: none.
- Explicit exclusions: a capture from any real network.
- Uncertainty or safety risks: a set that no workflow step names is never checked. The acceptance's log check guards it.
- Scratch files: `d6-sbg1-*`

### P4-4-SB-R1 (D6; D4, D5 and D3 review): the rig for the real link

- Objective and rationale: the rig that R2a, R2b and R3 run on (v2 §1 R1).
- Owner, and the reviewers: a D6 instance writes it. D4, D5 and D3 review it.
- Required inputs and dependencies: v2 §1 R1, its five items in D6's order; v2 §1 "CI"; the rig merged as #626.
- Files or modules each role may modify: D6 may modify:
  - `tests/integration/sensor_rig/`;
  - `.github/workflows/a6-sensor-rig.yml`, which is new, with pinned actions only;
  - `docs/verification.md`'s rig rows only.
- Expected interfaces: none.
- Deliverable:
  - **items 1 to 4 of v2 §1 R1.** Item 5, the rig-only root filesystem for S6, is a later PR under this brief, made when S6's brief is issued;
  - **`a6-sensor-rig.yml` on v2 §1 "CI"'s terms:**
    - its triggers;
    - `ubuntu-24.04` as the runner;
    - `docker pull` by digest only;
    - each leg logs the `apt-get` versions and the runner image;
    - the long legs run under `full-ci`, with their own timeouts.

  Each item has a self-test that fails when the rig is broken. The rig installs from `deploy/sensor/` itself once that exists, never from a copy.
- Acceptance tests:
  - each self-test, with its negative control;
  - a leg on a runner without device-mapper is a counted skip that says `unknown`, never a pass;
  - the workflow's terms are shown in its log.
- Owed: none.
- Explicit exclusions: any sensor code.
- Uncertainty or safety risks: a rig that passes vacuously. The negative controls guard it.
- Scratch files: `d6-sbr1-*`

### P4-4-C13-04-DRAFT (D4; D3, D5, D6, D2 and D7 review; records-auditor first): the C13 minor's proposal before S4

- Objective and rationale: v2 §2.3, adopted in D4-140 item 1.4. One C13 minor before the first sensor build, while it costs only the node's reader and a §7.1 floor.
- Owner, and the reviewers: D4 drafts it. records-auditor reads it first, then D3, D5, a D6 instance, D2 and D7, as the roles a C13 change affects (D1's choice in this brief). D1 approves it before code.
- Required inputs and dependencies:
  - D4-98, for R6.7's decided list;
  - D4-120 item 2.2's conditions 1 to 6, which are stated in `docs/phase4/D4-c13-forward-read-options.md`;
  - HR-23's mapping item;
  - HR-25's per-flow failure count.
- Files or modules each role may modify: D4 may add a proposal document under `docs/phase4/`.
- Expected interfaces: the minor's text, carrying:
  - R6.7's decided list;
  - HR-23's both-ends and no-server cause, if S4 needs one. This part waits on the mapping being settled in comments before S4's brief (D4-99);
  - HR-25's per-flow failure count.
- Deliverable: one documents-only PR with the proposal, each of the six conditions shown met. It states whether HR-24 stage 2's cases, pinned at C13 0.3, change.
- Acceptance tests: the reviewers accept it, and D1 approves it.
- Owed: the code, briefed after approval.
- Explicit exclusions: code; D4-73's "MAC changed within a flow", which stays AP-35's residual.
- Uncertainty or safety risks: a minor that a rolled-back node cannot read. The §7.1 floor and D4-120 item 2.2 cover it.
- Scratch files: `d4-c1304-*`

## After D4-141: F-027's unplaced tests, and the test-build harness (issued 2026-12-01, D4-141)

The briefs below carry the exclusions listed under "After D4-140".

### P4-4-DE PR 6d (D5; D6 and D3 review, D4 reads the alert class): F-027's owed rows that no cut held

- **Objective and rationale:** F-027's record (#847, merged as `0dfa65af`) lists rows that no cut held. D1's ruling 7293885930 on #847 places them in one unwired D5 PR after 6c-4 and before W0 and R2a. D1's 7294242785 on #841 names it 6d and accepts D5's rate. PR 8 and R2a's rehearsal need them on `main`; R2a runs on a `main` that includes 6d.
- **Owner, and the reviewers:**
  - D5 writes it.
  - D6 and D3 review it, starting together.
  - D4 reads the `intake.drop-counted` alert class's rate.
- **Required inputs and dependencies:**
  - `docs/verification.md` F-027, "Still owed", the rows marked "The new D5 PR";
  - `docs/phase4/D5-sensor-node.md` §1.9 items 5, 8 (d) and 9, and §1.14;
  - `docs/phase4/D3-sensor-link.md` §12, SL-T13;
  - D5's 7294229346 on #841, §4 (6d and the rate), and its #851 comment 7294229891;
  - D3's N5 on #847, 7293776086.

  6c-4 (#843) should be merged first. If it is not merged when you start, base on `main` and merge `main` in after it lands.
- **Files or modules D5 may modify:** `platform/`, `cmd/otsec/`, and D5's own notes, `docs/phase4/D5-*.md`.
- **Expected interfaces:** none new. `sensorrun.json`'s format moves to 0.2. It is the node's file, not a contract; state the migration from 0.1.
- **Deliverable, each with its control shown failing:**
  1. **SL-T13 (d)'s leg, in process on the test clock.** A small audit class. A sensor alternates accepted and refused hellos under every reason it can cause, for longer than the cap's hour, and the node is restarted repeatedly. The records stay within the cap, the audit store does not fill, and SER collection goes on. *Control:* §1.9 item 8's control (3), the time cap removed or started afresh at each start.
  2. **`intake.drop-counted`, as a code change.**
     - It is written at most once every 10 minutes for each of its two classes, 12 an hour.
     - The counts are held in `sensorrun.json` once a minute.
     - The PR states what a crash can lose: never the observation totals, which the cursor holds (§1.4), and at most the last minute of the counts. If `sensorrun.json` is lost or behind, the counts since the last written event may be lost, and status names them as possibly lost.
     - *Controls:* a one-minute interval, and counts held in memory only (D5's 7294229346 §4).
     - The rollback of `sensorrun.json` 0.2: an older binary reads it as `sensor-state-unread` (cause `run-file`), a declared loss. The PR states it, and D7 notes it for `release.md` §7.2.
  3. **The ceiling's outage leg.** The forward target is down for `H` hours on the test clock, with the ceiling in place, and holds no run. *Control:* the ceiling removed, §1.9 item 8's control (1).
  4. **`TestHeldEventsSurviveRestart`** (control: held in memory only). It covers the network database's store alarms and mode changes, `sensor.revocation-applied` and `time.node-stepped`, past the ceiling. Either they are held and written, or §1.14 and §1.9 item 5 are corrected to state which events are not held and why. Choose one in the PR, and state the choice.
  5. **`TestCoverageGapNotBehindPool`** (control: one shared pool) and **`TestGapLostWrittenOnce`** (control: an `open` record, then a `closed` one), under those names.
  6. **The poison record.** After a panic in a detector step, that observation's seq goes to `sensorrun.json`, and the next start counts it as refused and passes it. This is `TestSensorPanicContained`'s restart leg. *Control:* no poison record is written, so the next start runs into the panic again.
  7. **`TestSensorStopDialledBounded`'s fix** (7294229891): one oversized write so that the send buffer cannot drain, and the writer's progress logged. *Control:* `endDialsNoWait`, with the leg's "premise not met: the writer progressed" check. D6 accepts it in this review.
  8. **Optional:** D4-141 item 5.1 (§7 of `D5-sensor-node.md`, "by construction"), if 6d edits that note.
- **Acceptance tests:**
  - each test above passes on Linux and on Windows in CI, and each control fails in the log;
  - F-027's greps give the same product lines on `main` and the head (no new `NewDialer`, `ServeSensor` or `Serve` caller; `relayKinds` unchanged);
  - the Windows stop rule (D4-137 item 2.3.2) is restated at the final head, from times D1 sends.
- **Owed:** SL-T13 (d)'s audit leg over the real link, which runs on PR 8's head (D3's N4 on #847).
- **Explicit exclusions:**
  - any wiring, which is PRs 7 and 8;
  - C8, C13 and every contract;
  - the shard re-runs, which D1 runs.
- **Uncertainty or safety risks:**
  - The rate change hides a burst. The 12-an-hour cap must never hide the totals, and the counts survive in `sensorrun.json`.
  - A held event written twice after a restart. Each held-event test includes a restart.
- **Scratch files:** `d5-6d-*`.

### P4-4-SB-W0 (D5; D6 and D3 review): the test-build harness

- **Objective and rationale:** R2a runs F-027's §1.9 rig legs on a test-built node before PR 8 (v2 §1 W0 and §2.2). The harness builds that node with a real enrolment and revocation through the node's own guards. It never reaches a product binary. **D4-141 item 4.1 holds every condition, and this brief carries each one.**
- **Owner, and the reviewers:** D5 writes it. D6 and D3 review it, starting together. A named D6 instance writes P2 and P3 (below).
- **Required inputs and dependencies:**
  - v2 §1 W0 and §2.2, in D4's 7291718967 on #841;
  - D5's W0-1, in 7294229346;
  - D6's 7294588545 and D3's 7295178938;
  - D1's 7295209685 item 1 and 7295417452;
  - D4-141 item 4.1;
  - 6d, merged first.
- **Files or modules D5 may modify:**
  - one new file in `platform/node`, behind `//go:build otsec_rig && !otsec_testclock`;
  - its stub file, behind `//go:build !otsec_rig`;
  - one guarded call, `if sensorRigBuild { … }`, in `applyAdminPart`'s kind switch in `platform/node/admin_actions.go`;
  - `cmd/otsec/*_test.go`, for the harness. The harness is tagged, or it has an untagged stub that skips (W0-2's correction);
  - one step in `.github/workflows/ci.yml`, D6's C5. It compiles and runs the tagged code on both operating systems, and adds no secret, no new action and no wider permission. D4-140 item 1.6 allows a `ci.yml` line only through D1's brief;
  - D5's notes.
- **Expected interfaces:** none outside the tagged file and its stub. `relayKinds` and `nodeActKinds` are unchanged in the untagged build.
- **Deliverable:**
  - **The tagged file.**
    - It carries the act hand-off for both kinds, `node.sensor_enrol` and `node.sensor_revoke`, and the dial wiring.
    - It acts only when called: no `init`, no package variable, and the exact list of exports (C2).
    - It imports neither `crypto/tls` nor `crypto/x509`, builds no `tls.Config`, and holds no key, pin or certificate.
  - **The harness, in `cmd/otsec`'s package `main`.**
    - It runs only when the rig's environment variable is present.
    - The rig writes the node's configuration at run time.
    - At start, it asserts that no seam that replaces a check is set, with a control (B2).
    - The rig's collector is the untagged product build or an `otsec_testclock` build. The PR says which. Only test keys are used.
  - **The tagged binary** is built into the job's temporary folder, and is never uploaded as an artifact or cached (G4).
- **Acceptance tests, each with its control shown failing:**
  - **Positive:** a real enrolment, ending in a succeeded `sensor.enrolled` written by `decideEnrol`, and then a dial. Also a revocation.
  - **Refusals for the collector's four checks,** on both kinds: a bad signature, another node's binding, an expired window and a spent nonce. Each asserts the collector's numbered refusal.
  - **The act's five non-acting controls:** a refused reply, an unnamed one, one with other bytes, a tainted one, and a kind mismatch.
  - **A build with both tags fails to compile `platform/node`** (W0-2).
  - **An AST check on index writes to `nodeActKinds` and `relayKinds`** (K5).
  - **B2's static check:** the extended `TestSensorSeamsUnsetInProduct` classes, as 7294588545 §1.2 lists them.
  - **C1 (a):** the tagged file's build line is parsed and must equal `otsec_rig && !otsec_testclock`, and its stub's must equal `!otsec_rig`, in the shape of `TestC6TestClockFilesAreTagged`.
  - **C1 (b):** `go list -f '{{.GoFiles}}' ./platform/node` without tags omits the tagged file, for each target of `docs/release.md` §1, on every PR. *Control:* with `-tags otsec_rig`, it lists the file.
  - **C2:** an AST check finds in the tagged file no `init`, no package-level variable, and exported functions exactly the PR's list, all with one name prefix. A test that makes the admission undoes it, and does not run in parallel with other tests. *Control:* a copy with an `init` that widens `relayKinds` is found.
  - **C6:** `TestSensorSeamsUnsetInProduct`'s exemption names the one tagged path and its build line, and holds only while C1 (a) passes. *Controls:* the same lines in an untagged copy are found, and the tagged file with its build line removed fails.
  - **C3:** `go version -m` is read for `-tags`, with a control build that sets the tag through `GOFLAGS`. That read runs again at PR 8, R3 and release.
  - **C4:** `otsec_rig` appears in a workflow only with `go vet`, `go test` or `go test -c`, never with `go build` or `go install`. *Control:* a `go build -tags otsec_rig` line is found.
  - **C5's step** passes on both operating systems.
  - **D6's `relayKinds` probe** is re-run on W0's head.
  - **F-027's greps** give the same product lines on `main` and the head, outside the one tagged path, which is exempt by its path and build line only while C1 (a) passes (C6).
- **Owed:**
  - **P2 and P3,** one tagged D6 test in `tests/security/`, written by a named D6 instance on W0's branch or a paired PR. P1 is a scratch probe under D4-109 item 4.
  - **R2a's legs.** D6 runs them on this harness and builds G2's mechanical `not-counted` marking, with its control.
- **Explicit exclusions:**
  - any product wiring, which is PRs 7 and 8;
  - any contract;
  - `tests/security/`, which is D6's;
  - the `nm` check and the seam report, both dropped (D1's 7295209685 item 1.3, D6's B2);
  - the shard re-runs, which D1 runs.
- **Uncertainty or safety risks:**
  - The tagged file could reach a product build. C1, C3 and C4 guard it.
  - A rehearsal finding could be read as product evidence. G1 to G5 hold:
    - every result is labelled "test-built node (`otsec_rig`) at <sha>", `simulated`;
    - relay and act legs are recorded `not-counted` mechanically;
    - a product binary is identified by its build settings as well as its hash;
    - a finding carries over only through an unchanged move.
  - A pass on the test-built node closes nothing. It never shortens PR 7's or PR 8's review (D3's K4).
- **Scratch files:** `d5-w0-*`.

## After D4-142: the Windows 2 s bound, INT-D4b, HR-24's next cases and R2a (issued 2026-12-01, D4-143)

### P4-NODE-WIN2S (D5; D6 reviews, and D3 only if product code changes): the 2 s return bounds on Windows, and `TestRefusedCountsBeginAgain/not-restored`'s wait
- Objective and rationale: D4-143 item 3.3. Windows `platform/node` tests fail a flat 2 s return bound when the runner stalls, with no hold. They are read "slow, not held" under F-016 and slow every merge. `not-restored` failed on its premise under a stall. D5's diagnosis is 7303759122 on #869.
- Owner, and the reviewers: D5. D6 reviews reliability and each control. D3 reviews only if product code changes. Both start together on the same head.
- Required inputs and dependencies: D5's 7303759122; F-016 in `docs/verification.md`; the test helpers `within`, `runSentErr`, `heldOrSlow` and `heldWindow`; `countsRig.start`, `waitSettled` and `sensorStep` in `platform/node`'s tests.
- Files or modules each role may modify: test files and test helpers in `platform/node/` and `platform/node/sensortest/`.
- Expected interfaces: none change.
- Deliverable: one PR. (1) Past 2 s, a return within `heldWindow` passes and logs "F-016 reading:" with its time; no return within `heldWindow` fails as held; tests that hold a gate keep `heldOrSlow`'s three readings, with "slow, not held" a pass that logs. Every affected test is listed. (2) `not-restored` waits for settlement (`waitSettled(1)`, then `sensorStep`) before it reads status; `countsRig.start` is unchanged. (3) The PR states the limit: a test with no gate cannot tell a finite hold under 60 s from slowness. (4) D5 reads `TestLinkKeyFaultNodeStarts/no_key_in_the_provider`'s failure in job 142322320141 at `a6c4164c` (D4-143 item 5.6).
- Acceptance tests: a stub that never returns still fails as held within `heldWindow`; a return at about 2.5 s passes and logs; the `not-restored` fix shown under the slowed replay (`desk`); both `go` jobs and both Windows shards, with per-shard times under 690 s (D4-137 item 2.3.2); `integration-long` under `full-ci`.
- Owed: none.
- Explicit exclusions: product code; workflows; any bound other than these test return bounds.
- Uncertainty or safety risks: a wider window can hide a real hold under 60 s in a test with no gate; each such test is named.
- Scratch files: `d5-win2s-*`
### P4-4-INT-D4b (D4; D6, D2 and D5 review): the detector's marks, aggregate keys and G4's checkpoint minor
- Objective and rationale: R6 (passive IDS), with C13 0.2's CH-39, CH-41 and CH-47 on the detector side. `docs/phase4/D5-p44int-split.md` §1 (row 3) and §2.2 define the scope. G4 is approved (D1's 7300420838 on #864, under D4-113 item 4); where G4 §1.2 and CH-60 differ, CH-60 governs. C13 0.4 is approved (#868, D1's 7300457752). D4-142 item 2.6 places the detector's read of `node.would_tie` here.
- Owner, and the reviewers: D4 owns it. D6 reviews detection accuracy and the controls, D2 reviews protocol interpretation, and D5 reviews the `netdetect.Session` cause (a node call). All three start together on the same head.
- Required inputs and dependencies:
  - `D5-p44int-split.md` §1 and §2.2, including the table of legs that G4's minor moves;
  - G4 on issue #864: D4's revision 7298489019, the amendment 7298548302, D6's 7298537758 (N1, N2, N8, R1, R2) and 7298554730, D1's rulings 7297866827, 7297968065 and the approval 7300420838;
  - `docs/phase4/D4-c13-0.4-proposal.md` §1.2 (the checkpoint's two orders), §4 (CH-60, §4.2 validity, §4.5 the detector) and §9;
  - D4-142 items 2.1 to 2.7.
- **Order (ruled here, as §1.2 asks of the code brief): G4 merges first.** `otsec.netcheckpoint/0.4` holds C13 0.3 records. C13 0.4's own code PR (a later brief) moves netobs's `self` to 0.4 and the checkpoint to 0.5. INT-D4b does not move netobs's `self`.
- **`node.would_tie` in this PR:**
  - The detector keys an `own-session-outside-record` alert by `node.would_tie` when present, and otherwise by `node.dst_asset` (§4.5). `node.skewed` and `node.backlog` alone key nothing. `own-session-unseen` goes by its session's mark or cause. `hold-timeout` keys only `own-session-unseen`.
  - netobs's decoder gains the key under §1.2's `newAt` rule: it is refused as `decode` in a record stamped below 0.4, and §4.2's validity rules apply. With `self` at 0.3, no stored record carries it, so the detector legs build observations directly.
  - The legs that need the node's writer wait for INT-D5b: T-6's `own-session-outside-record` half, and the aggregating legs of `TestDetectorRestoreAtEveryCut` (D6's N2). Name them in the PR as owed.
- Files or modules each role may modify:
  - D4: `modules/detection/` and `contracts/netobs/`.
  - D5: `platform/node/netbridge_test.go`'s three checkpoint tests, on INT-D4b's branch, when D1 asks.
  - D6: `tests/contract/c13_v02_records_d6_test.go`'s two legs and `cc_d3_n12_d6_test.go`, with `tests/security/detector_before_clock_d6_test.go` confirmed, on INT-D4b's branch, by a D6 instance that D1 names (D6's N8).
  - D4 asks D1 on the PR when its branch is ready for those moves. No other role's file is changed by D4.
- Expected interfaces: C13 0.3 records; G4's checkpoint minor `otsec.netcheckpoint/0.4`, with `DetectorWindow`, `PendingSession` and `CheckpointIdentifier` as G4 states; the `netdetect.Session` cause; CH-47's keys `clock-skew`, `sensor-records-late` and `hold-timeout`, with `assets` (up to 8, enrolled first, the first in configuration order counted on a shared endpoint) and `assets_total` (exact up to 32, a bound above it); and the cause order `hold-timeout`, then `sensor-records-late`, then `clock-skew`.
- Deliverable: one PR on a fresh branch `agent/telemetry-int-d4b` off current `main`, unwired (F-027's gate holds). It carries §2.2's tests, G4's minor with its read and write legs, the `would_tie` read above, and the moved legs, each by its owner. The PR body states the checkpoint move's cost for `release.md` §7.2, for D7 (D7's N2 on #868, 7299100390).
- Acceptance tests:
  - §2.2's table, each test with its control shown failing: `TestLostSpanSessionNotJudged`, `TestSkewAggregateTwoPerWindow` (its restore leg included), `TestRecordsLateAggregate`, `TestFunctionCiteSpansTwoFlows` (if it passes on `main`'s `cite`, say so; the test pins it), and `TestHoldTimeoutAlertNamesAssets` (its restore leg included).
  - G4's read and write legs. A 0.3 build refuses a 0.4 checkpoint as `schema` and takes CH-35's bridge (`TestDetectorLaterCheckpoint`).
  - `would_tie` keying: with control (a) "keyed by `node.skewed`, which aggregates the flow without the field"; control (b) "keyed by `node.backlog`"; and the refusal below 0.4 by key presence (`""`, `0`, `[]` and `null` included).
  - The `assets_total` bound: exact at 32, a bound at 33 and above, never above `hits`.
  - C13 0.4 §9's Q-3 (each row of §4.2's table), Q-4's other legs and controls (the shared address 192.0.2.21, keying by the counted asset, a reader of `clock-skew` alone) and Q-5 (a `would_tie` on a flow not from a node address changes no key), or the PR names the PR that carries each. With `self` at 0.3, §4.2's rules are reached only by a checker at minor 4 in a unit test, and the PR says so.
  - A dispatched `a6-gt-pcap` run at the PR's head, with the `hr24` job green (C13 0.4 §7; D4-143 item 4.2).
  - Self-check items 1 to 11. Both `go` jobs and both Windows shards green. `integration-long` under `full-ci`.
  - F-027's greps in the PR body.
- Owed:
  - T-6's `own-session-outside-record` half and the aggregating restore legs, owed by INT-D5b, which runs after C13 0.4's code PR moves `self` to 0.4 (D4-143 item 4.2).
  - T-12 and `TestResultTimeoutKeepsSession`, owed by INT-D5b.
  - Each surface's `assets_total` leg (Q-17 and the status and D8 legs), owed by that surface's first PR.
- Explicit exclusions:
  - moving netobs's `self` to 0.4, and any other CH-58, CH-59, CH-61 or CH-62 form (C13 0.4's code brief);
  - C6 0.4;
  - any node or link code (INT-D5b);
  - any wiring;
  - any C13 or design text (records go through D1).
- Uncertainty or safety risks:
  - An aggregate key can hide a per-asset alert. Every flow without `would_tie` must keep its own key, and the controls above prove it.
  - A checkpoint minor that a rolled-back build reads as `decode`, rather than `schema`, would skip the bridge. Test the rollback leg.
- Scratch files: `d4-intd4b-*`

### P4-4-HR24-S2, part 3 (D6; D4, D3 and D2 review): the remainder of stage 2, less §6.4 item 7 and §6.7
- Objective and rationale: as P4-4-HR24-S2 above (D4-142 item 5.5). Parts 1, 2 and 4 are merged (#848, #852, #850).
- Owner, and the reviewers: a D6 instance. D4 and D3 pass the cases, D4 accepts each label file, and D2 reviews the C2 results' shape.
- Required inputs and dependencies: P4-4-HR24-S2; the design's §4 to §6; D4-142 items 1.6, 1.7 and 4.1 to 4.3; `hr24/SOURCE.md` and `hr24-cases.tsv` on `main`.
- Files or modules each role may modify: as P4-4-HR24-S2.
- Expected interfaces: as P4-4-HR24-S2.
- Deliverable: one PR with §6.4 items 3, 4 and 5; the echo and sensor-restart pairs; D4-142 item 4.3's pair for an attacker-forced `idle` cut; and §6.6's own runs at *n* = 12,000, seeded, with the generator and seeds pinned. A smaller *n* needs D1's ruling.
- Acceptance tests: as P4-4-HR24-S2.
- Owed: §6.4 item 7 and §6.7's pass conditions, by HR-24 stage 2's part 5, briefed after D4-142 items 4.1 and 4.2.
- Explicit exclusions: as P4-4-HR24-S2.
- Uncertainty or safety risks: as P4-4-HR24-S2.
- Scratch files: `d6-hr24s2p3-*`

### P4-4-HR24-TM (D3; records-auditor first, then D4 and D6): the SNMPv3 loss credit in HR-24's row
- Objective and rationale: the third edit of D4-142 item 4.1.
- Owner, and the reviewers: D3. records-auditor, then D4 and D6.
- Required inputs and dependencies: D4-142 item 4.1; D3's N2 on #852 (7295678143); the design's §5 and §6.4.
- Files or modules each role may modify: HR-24's row in `docs/threat-model.md`.
- Expected interfaces: none.
- Deliverable: one records PR (#875) that states the credit, the known miss with the edit still owed by D4, ruling 5's route to the owner with stage 3's measurement, and that no risk is accepted.
- Acceptance tests: records-auditor's read; D4's and D6's acceptance.
- Owed: D4's two design edits (D4-142 item 4.1).
- Explicit exclusions: any other row.
- Uncertainty or safety risks: none beyond a misstated residual.
- Scratch files: `d3-hr24tm-*`
### P4-4-SB-R2a (D6; D5, D3 and D4 review): F-027's rig legs on the test-built node, a rehearsal
- Objective and rationale: R6 and P5. PR 8 (the wiring) waits on R2a (D4-140 items 1.2 and 1.3; D4-141 item 4.1.5; v2 §1 on #841, 7291718967). R2a runs `docs/verification.md` F-027's owed §1.9 rig legs on the test-built node that W0 (#869, merged as `aabb16e1`) builds, against R1's rig (`tests/integration/sensor_rig/`, `c13peer`). **It is a rehearsal that closes nothing:** each leg runs again on PR 8's head.
- Owner, and the reviewers: a D6 instance owns it. D5 reviews the node calls and reliability, D3 the trust boundaries (the act hand-off, `readAdminFile`, keys), and D4 the flood's labelled case and the lag condition. All three start together on the same head.
- Required inputs and dependencies:
  - `docs/verification.md` F-027, "Still owed", the rows that land in R2a: 8 (a) with F3's lag condition; 8 (a) with F4's lock wait under 2 s, and `dispatch_timeouts` and `result_timeouts` at 0; 8 (b), (c), (f) and (h); 8 (g); and controls (1) to (5). Also D4-136 item 3.4, the revocation close over the real link with an end that does not read;
  - `docs/phase4/D5-sensor-node.md` §1.9 item 8;
  - D4-141 item 4.1 (C1 to C6, B2, G1 to G5), and item 5.4: a second sensor link for (g), and a fixed-rate record source with a second sensor namespace for (a) and (g);
  - D4-142 item 4.8 (D6's 7298345706, "For D1"): the rig pins each new namespace's `ip_forward` and `rp_filter`, with a check;
  - W0's harness on `main` (`platform/node/sensorrig.go`, `cmd/otsec` rig tests, `ci.yml`'s tagged step) and W0's PR body (#869).
- Files or modules each role may modify: D6 may modify `tests/integration/sensor_rig/`, `tests/security/` (G-rows), and `.github/workflows/a6-sensor-rig.yml`, with pinned actions only. No other role's path changes. A need in `platform/` or `cmd/` is asked of D1 on the PR, and goes to D5.
- Expected interfaces: C13 0.3 on the link (`c13peer`); the node's status fields named in §1.9 item 8; W0's tagged enrolment and revocation through the node's own guards.
- Deliverable: one PR on a fresh branch `agent/verification-r2a` off current `main`, or two parts if D6 proposes a split on the PR first. It contains:
  1. Each leg above, with its control shown failing.
  2. G2's mechanical `not-counted` marking, with its control. Legs that cross `readAdminFile`'s kind check or the act hand-off (SL-T4's node leg, C7-5 end to end, SL-T10, and D4-111 item 4.2) are marked `not-counted` whenever the node carries `-tags`.
  3. Every result reads "test-built node (`otsec_rig`) at <sha>", `simulated`.
  4. The tagged binary is built into the job's temporary folder, and is never uploaded or cached (G1 to G5).
  5. The second link and namespace, the fixed-rate source, and the `ip_forward` and `rp_filter` pins with their check.
  6. W0's owed P2 and P3 (D4-141 item 4.1.6): one tagged D6 test in `tests/security/`, written by this instance, with P2 run after P3 in the same binary so that a no-op undo is found (D6's 7300870282), and its control.
  7. G4's check of this workflow: no upload or cache step names the tagged binary, with `wf_testc_upload` as its control. Each run counts "held its step past 5s" (the hand-off holds `settleMu` for up to 5 s), and no act, relay or revocation latency is taken from a run where it appears (D3's and D6's point 2 on #869).
- Acceptance tests:
  - `a6-sensor-rig`'s `COUNTED` line shows 0 unknown on every counted leg, with each control's failure in the log.
  - The `not-counted` marking's control: an untagged run marks nothing, and a tagged run marks exactly the four named legs.
  - The `ip_forward` and `rp_filter` check fails on a namespace left at the runner's value.
  - The two `go` jobs, both Windows shards, and `integration-long` under `full-ci`.
- Owed:
  - each leg again on PR 8's head;
  - SL-T13 (d)'s real-link audit leg (PR 8's head);
  - V-M6, R6.4, C-11 and AP-33's search (R3).
- Explicit exclusions:
  - no product binary built with `otsec_rig`;
  - no `go build` or `go install` with the tag (C4);
  - no device;
  - not the owner's PC;
  - no change to `platform/` or `cmd/`;
  - no sensor process (none exists);
  - no claim that any leg closes F-027.
- Uncertainty or safety risks: a rehearsal pass on tagged wiring can be over-read. Each result is labelled as above, and a finding carries to PRs 7 and 8 only under G5's rule.
- Scratch files: `d6-r2a-*`
- Result: #879, merged as `5c979e93` at `d5f568ce` (D4-145 item 1.2).

## After D4-143: HR-24's design edits, C13 0.4 in code, and the frame stage (issued 2026-12-01, D4-144)

### P4-4-HR24-DES (D4; records-auditor first, then D3 and D6): HR-24's design, the SNMPv3 loss credit and M5's form
- Objective and rationale: D4-142 items 4.1 (D4's two edits) and 4.2 (M5's form).
- Owner, and the reviewers: D4. records-auditor, then D3 and D6.
- Required inputs and dependencies: D4-142 items 4.1 and 4.2; D3's N2 on #852 (7295678143) and on #848 (7295677530); HR-24's row (#875).
- Files or modules each role may modify: `docs/phase4/D4-hr24-design.md`.
- Expected interfaces: none.
- Deliverable: one records PR. It corrects §5 items 2 and 3 for the credit and its scale, with ruling 5's route to the owner and no risk accepted. It adds the credit to §6.4 item 7 as a known miss. It chooses M5's form, and the text follows everywhere.
- Acceptance tests: records-auditor's read; D3's and D6's acceptance.
- Owed: CH-55 (B-iii)'s text, by D1's next records PR.
- Explicit exclusions: C13's text; the cases.
- Uncertainty or safety risks: a misstated residual.
- Scratch files: `d4-hr24des-*`
- Result: #880, merged as `f63e5d75` at `ee7411c4` (D4-144 item 1.2).

### P4-4-C13-04-CODE (D4; D6, D3, D5, D2 and D7 review): C13 0.4 and C6 0.4 in code
- Objective and rationale: C13 0.4 and C6 0.4 are approved (D4-143 item 2.2). The order is INT-D4b, then this PR, then INT-D5b (D4-143 item 4.2). This PR moves netobs's `self` to 0.4 and the detector's checkpoint to `otsec.netcheckpoint/0.5`, which holds C13 0.4 records. Per C13 0.4 §1.2, it accepts every 0.4 form of CH-58 to CH-62 in one merge.
- Owner, and the reviewers: D4 owns it. They review as follows, all starting together on the same head:
  - D6: the contract tests, the old-reader leg and the moved legs;
  - D3: the parse surface, and CH-61's reasons;
  - D5: the node's reads of the new forms, and the checkpoint move;
  - D2: CH-61's protocol readings and CH-62's DNP3 `resync`;
  - D7: the release rows (§1.3's §7.1 row; the node-and-sensor pair in `release.md` §7.2; C6 0.4's receivers-first rule).
- Required inputs and dependencies:
  - `docs/phase4/D4-c13-0.4-proposal.md` in full, chiefly §0, §1, §4.2, §5, §6, §8 and §9;
  - D1's approval 7300457752 and rulings 7299370192 and 7299956417 on #868;
  - D4-143 items 2.2 (condition 3 ruled) and 4.2;
  - INT-D4b (#878): the `would_tie` decode and G4's checkpoint 0.4. Branch from #878's head if it has not merged, and merge `main` once it has.
- Files or modules each role may modify:
  - D4: `contracts/netobs/`, `contracts/syslog/` (C6 0.4), `modules/detection/` (Q-9's learner leg), `modules/telemetry/` (C6's `Render` only).
  - The legs that 0.4 moves, each by its owner on this branch, when D4 asks D1 on the PR. C13 0.4 §4.5 lists D6's legs: `TestC13v02R1R6Minors`, `TestC13v02R2StoredReader`'s later-minor leg, `TestC13v02T9Aggregate`'s forward-read leg, and the checkpoint loop again, at 0.5. D5's legs are `netbridge_test.go`'s later-checkpoint tests. D4 lists any others under self-check item 11.
  - D4 changes no other role's test (CLAUDE.md §5.3).
- Expected interfaces: C13 0.4, `otsec.netobs/0.4`; `otsec.netcheckpoint/0.5`; C6 0.4, `otsec.syslog/0.4`.
- Deliverable: one PR on a fresh branch `agent/telemetry-c13-04-code`, unwired. It carries:
  - the reader and writer for every 0.4 key and value (CH-60's `node.would_tie` at 0.4, CH-61's nine reasons, CH-62's `resync` record and its overflow count). CH-58's agent count is dropped: the count is CH-34's `counters.engine_lines_refused` (D4-144 item 2.1);
  - the §1.2 refusals in records stamped below 0.4;
  - the checkpoint at 0.5;
  - C6 0.4's `hd assets_total=33..N`.
  `channelIdentifiers` lists 0.2, 0.3 and 0.4.
- Acceptance tests:
  - C13 0.4 §9's Q-1, Q-2, Q-7, Q-8, Q-9 (detector and learner), Q-11 and Q-17, each with its control shown failing.
  - D6's Q-14, the old-reader leg, which runs in the C13 old-reader workflow if one exists. If none exists, the PR says so and D1 records it as owed.
  - The moved legs, by their owners.
  - Self-check items 1 to 11; item 11's grep of every 0.3 and 0.4 literal is mandatory.
  - A dispatched `a6-gt-pcap` run at the final head with `hr24` and the four `hr24-ownrun` shards green (D4-143 item 4.2).
  - Both `go` jobs, both Windows shards, and `integration-long` under `full-ci`.
- Owed:
  - Q-3 to Q-5, by INT-D4b;
  - Q-6 and Q-10, by INT-D5b (D5);
  - Q-12, Q-15 and Q-18, by S4;
  - Q-13, by S6 (D6);
  - Q-16, by S3a;
  - D7, after this merges: C13 0.4 §1.3's §7.1 row, with its spent clause dropped (condition 4); the node-and-sensor pair in §7.2; the checkpoint's two moves, G4's 0.4 (#878's body gives its cost) and 0.5 here; and C6 0.4's line in the release record.
- Explicit exclusions:
  - any node or link code (INT-D5b);
  - any sensor code;
  - wiring;
  - any C13 or design text (D1's records PR).
- Uncertainty or safety risks:
  - No later merge may add a key or value under 0.4. One that does takes 0.5 (§1.2), so every 0.4 form lands here.
  - A node rolled back below this merge refuses every sensor at `hello` (§1.2's pair entry).
- Scratch files: `d4-c1304-*`
- Result: #882, merged as `c23b2f1c` at `687f7c6e` (D4-145 item 1.3).

### P4-4-SB-S3a (D4; D6, D3 and D2 review): the frame stage: pipes, PRP, the engine's feed and clock frames
- Objective and rationale: R6, with SL-3's stage split. Plan v2 §1 "S3a" (#841, 7291718967), adopted in D4-140. The frame stage sits between the socket holder (S2, #865) and the engine (S1, #849).
- Owner, and the reviewers: D4 owns it. D6 reviews correctness and the controls, D3 the trust boundary (pipe 1's reader and its fuzz targets) and SL-T2, and D2 the PRP discard and protocol framing. All three start together on the same head. D7 adds a records-only commit to the branch for `docs/release.md` §1's inventory lines (v2, D7's finding 3).
- Required inputs and dependencies:
  - plan v2 §1 S3a;
  - C13's CH-28 and CH-29;
  - C13 0.4 §2.3 (`drops_decoder` and the counters' owners), §2.4 (clock frames, option (a)) and §9's Q-16;
  - D4-142 item 4.4 (D2's N2 on #849, 7296581181: a frame queued in pipe 1 can carry an earlier time than a clock frame already written);
  - S2's holder and its pipe 1 format (`modules/telemetry/sensor/holder`, `cmd/otsec-sensor-holder`);
  - SL-3 and SL-T2, and SL-T22 in `docs/phase4/D3-sensor-link.md`;
  - D4-73's PRP discard rule, and D3's PRP parameters (`prp_window_ms`, `prp_table_entries`);
  - GT-PCAP plan §2C (the LAN B RCT on the LAN A interface);
  - R1's rig (`tests/integration/sensor_rig/`);
  - D4-143 item 3.2 (the 802.1Q runt limit).
- Files or modules each role may modify:
  - D4: `cmd/otsec-sensor-frames/` and `modules/telemetry/sensor/frames/`, with pipe 3's format package.
  - D6: the rig legs in `tests/integration/sensor_rig/`, on the branch or a paired PR.
  - D7: `docs/release.md` §1's lines.
- Expected interfaces: C13 0.3 records, with the 0.4 forms of CH-58's frame-stage answers (§2.3 and §2.4) built ready but not stamped until C13 0.4's code PR moves `self`; and pipe 1's format from S2.
- Deliverable: one PR on a fresh branch `agent/telemetry-sensor-frames` off current `main`, unwired. It builds:
  - the strict pipe 1 reader;
  - the tag put back;
  - D3's PRP discard;
  - the pcap stream to the engine;
  - pipe 3's counters, in its format package, under pipe 1's rules;
  - clock frames under C13 0.4 §2.4.

  **D4-142 item 4.4 is settled in the design:** the PR states how a clock frame's stamp is chosen so that no later frame carries an earlier time, or what the engine does with a frame older than its clock. The clock-frame test includes such a frame.
- Acceptance tests:
  - P-2 and P-3, with the LAN B RCT on the LAN A interface, on R1's rig.
  - D4-73's PRP discard rule.
  - SL-T2's descriptor and namespace check for the frame stage.
  - SL-T22's "frames arrive complete and in order" leg.
  - W-1's `drops_decoder` leg, and P-4's pause and PRP check (owed by S2's brief).
  - **Q-16's three legs, with their three controls** (C13 0.4 §9). These close D4-102 item 8.1.
  - Fuzz targets on the pipe 1 reader and the pipe 3 decoder, with coverage conditions (D3 §4, AP-30).
  - Each test with its control shown failing (self-check items 1 to 11).
  - Both `go` jobs, both Windows shards, `a6-sensor-rig` with 0 unknown on counted legs, `replay` (as D4-143 item 3.4 says), and `integration-long` under `full-ci`.
- Owed:
  - S3b: redaction, ring and overlap records (needs G1);
  - SL-T22's "holder killed: the stages end" leg, by S6;
  - S4: the engine's bring-up with the frame stage, and GRO/LRO's fail-closed rule (D4-143 item 5.1).
- Explicit exclusions:
  - redaction, the ring and overlap records (S3b);
  - the agent;
  - moving netobs's `self`;
  - any wiring into the node;
  - any device;
  - any real NIC;
  - the owner's PC for anything that needs privileges.
- Uncertainty or safety risks:
  - The frame stage parses attacker-controlled frames; the fuzz targets and the strict reader are its guard.
  - A clock frame that steps time back would move the engine's timers wrongly; Q-16's controls show it cannot.
  - The 802.1Q runt limit (D4-143 item 3.2) stands.
- Scratch files: `d4-s3a-*`
- Result: #884, merged as `2a42e154` at `bad08c26` (D4-145 item 1.5).

## After D4-144: the Windows shards, INT-D5b and C13 0.5 (issued 2026-12-01, D4-145)

### P4-NODE-SHARD3 (D5; D6, and D7 for the workflow): headroom in the Windows run shard
- Objective and rationale: D4-144 item 4.1. The run shard took 610.3, 576.8 and 686.7 s, against the 690 s stop.
- Owner, and the reviewers: D5. D6 reviews reliability, and D7 the workflow.
- Required inputs and dependencies: D4-137 items 2.3 and 2.3.2; `ci.yml`'s Windows shards; #834's split.
- Files or modules each role may modify: `.github/workflows/ci.yml` (the shard lines only) and test files in `platform/node/`.
- Expected interfaces: the job names `go-node-windows (run)` and `go-node-windows (skip)`, unchanged.
- Deliverable: one PR that measures each test's time on `main`, restores headroom by rebalancing, by a third shard or by cheaper tests, and reports the stop rule.
- Acceptance tests: the shard guard (no gap, no overlap); three real executions per shard under 690 s.
- Owed: none.
- Explicit exclusions: product code; the 720 s budget; other jobs.
- Uncertainty or safety risks: a rebalance only moves time; D4-145 item 2.5 sets the trigger for a third shard.
- Scratch files: `d5-shard3-*`
- Result: #885, merged as `b8d9e43d` at `539286f1` (D4-145 item 1.1).

### P4-4-INT-D5b (D5; D6, D3 and D4 review): the node fills the cause, writes `node.would_tie`, and the alert-key legs
- Objective and rationale: R6, and CH-39, CH-41, CH-47 and CH-60 on the node side. `docs/phase4/D5-p44int-split.md` §1 (row 4) and §2.4 give the scope. The order is INT-D4b (#878), then C13 0.4's code (#882), then this PR (D4-143 item 4.2). INT-D5b merges before PR 8 (D4-141 item 3), and PR 8 waits on it.
- Owner, and the reviewers: D5 owns it. D6 reviews reliability and the controls, D3 the trust boundaries (CH-60's |E| cap and its memory, D3's conditions 2 to 4) and D4 C13's meaning. All three start together on the same head.
- Required inputs and dependencies:
  - `D5-p44int-split.md` §2.4;
  - C13 0.4 §4 (CH-60: §4.1 the field, §4.2 validity, §4.3 the cap of 30 s, §4.4 the memory of 1,024 runs over 15 minutes, monotonic from `Result`) and §6.3 (Q-10);
  - G4 on #864, with D1's approval 7300420838;
  - D5's review of #882 (7308794202): items (a) to (e) are this brief's;
  - D4-144 item 4.2 (the restore point, if INT-D5b touches it);
  - `docs/phase4/D5-sensor-node.md`.
- Files or modules each role may modify: D5 may modify `platform/node/` and its test packages, `platform/sensorlink/`, and `docs/phase4/D5-sensor-node.md`.
- Expected interfaces: C13 0.4 (`otsec.netobs/0.4`), `otsec.netcheckpoint/0.5`, and the `netdetect.Session` cause from INT-D4b.
- Deliverable: one PR on a fresh branch `agent/platform-int-d5b` off `main` once #882 has merged, unwired. It holds:
  - the node filling `Session`'s cause, in G4 §6.2's order: `hold-timeout`, then `sensor-records-late`, then `clock-skew`;
  - **the `node.would_tie` writer** (CH-60). It writes only on an untied flow `start` from a node address with no `platform_session`, on a record whose own schema is 0.4 or later (D5's (a)), within the capped window, and with the bounded memory. The body is validated after `nodeBody` or `tieBody` changes it, or the field is decided before `ValidateStored` (D5's (b));
  - Q-10's status totals, counted at commit, with the overflow read from the kept heartbeat as a bound (D5's (c));
  - a 0.4 hello, heartbeat and `resync` leg through `sensorlink` (D5's (d));
  - `D5-sensor-node.md` brought into line: §1.10's two values, §1.5 item 3 and §1.6, as C13 0.4 §4.5 says (D5's (e)).
- Acceptance tests:
  - §2.4's table: `TestSchedulerPanicTakenAsTimeout`, `TestResultTimeoutKeepsSession`, `TestNodeFillsHoldTimeoutCause`, and the alert-key legs of T-10 and T-13 (a) and of every other node test under §2.3's rule;
  - C13 0.4's Q-6 (D3's condition 4: a spoofed flow under skew, outside every run's capped window, has no `would_tie` and keeps its own key; the same flow inside a window is marked);
  - Q-10, with fixtures whose `counts` count the record's own cause (#882 refuses `counts[cause] < 1`; D5's 7312998602);
  - T-6's `own-session-outside-record` half and the aggregating legs of `TestDetectorRestoreAtEveryCut`, owed here by INT-D4b;
  - the |E| cap's boundary at 30 s, and the memory's at 1,024 runs and 15 minutes;
  - each test with its control shown failing (self-check items 1 to 11);
  - both `go` jobs; the Windows stop rule (D4-137 item 2.3.2) on both shards; and `integration-long` under `full-ci`.
- Owed:
  - the restore re-alert (D4-144 item 4.2), unless the comments settle a mechanism that this PR then carries;
  - PR 8's wiring legs.
- Explicit exclusions:
  - wiring (F-027's gate holds);
  - any contract change (C13 0.4 is coded in #882);
  - the sensor;
  - the detector, which is D4's.
- Uncertainty or safety risks:
  - A `would_tie` written too widely aggregates a spoofed flow's alert. The cap, the memory, §4.2's validity rules and Q-6 bound it.
  - A mark that the node writes but the detector refuses raises an alarm. (b) prevents it.
  - The Windows run shard is near its stop (D4-144 item 4.1).
- Scratch files: `d5-intd5b-*`
- Result: #887, merged as `5b339af6` at `03996dca` (D4-146 item 2.3).

### P4-4-C13-05-DRAFT (D4; records-auditor first, then D3, D5, D6, D2 and D7; D1 approves): the C13 `otsec.netobs/0.5` proposal
- Objective and rationale: D4-145 items 2.1 and 2.2. The frame stage counts `prp_unchecked`, which reaches the heartbeat only through a C13 minor, and CH-53's wording follows issue #888's ruling. Items owed before S4 ride with them.
- Owner, and the reviewers: D4. records-auditor reads first, then D3, D5, D6, D2 and D7 together. D1 approves.
- Required inputs and dependencies: `docs/phase4/D4-c13-0.4-proposal.md` as the pattern; D1's ruling on #884, and D2's observation 7316919809 that `prp_unchecked` can rise without a clock step, for a frame reordered within one socket; D1's ruling on issue #888; D4-144 items 4.4 and 4.7; D4-145 item 4.5; D4-143 item 5.10.
- Files or modules each role may modify: `docs/phase4/D4-c13-0.5-proposal.md`, new, by D4.
- Expected interfaces: C13 0.4 on `main`; C4's `SensorCounters04` if `sensor.counters` gains the key.
- Deliverable: one records PR. It carries `counters.prp_unchecked` (with the node's status showing it while above 0), CH-53's wording, CH-51 mechanism 3's sentence, and the items of D4-145 item 4.5, each carried or ruled not needed. It also states the minor's reader and rollback rules, the checkpoint mapping, D7's §7.1 row and §9's tests, each with its writer and control.
- Acceptance tests: records-auditor's read; the reviewers' acceptance; D1's approval.
- Owed: the code, briefed after approval, before S5's agent writes heartbeats and before the agent's join code merges (S4).
- Explicit exclusions: code; any change to approved text.
- Uncertainty or safety risks: a key left out of 0.5 takes 0.6 later.
- Scratch files: `d4-c1305-*`
- Result: #890, merged as `13e3cbed` at `aee41b8d`; C13 0.5 and C4 0.7 approved (D4-146 item 2.2).

### P4-4-SB-S3b (D4; D3 first, then D6 and D2 review): the frame stage's redaction, ring and overlap records
- Objective and rationale: R6, AP-30 and HR-24. This is plan v2 §1 "S3b" (#841, 7291718967), adopted in D4-140. HR-24's counted run needs this cut. S3a (#884, merged as `2a42e154`) built the frame stage's pipes, the PRP discard and the clock frames.
- Owner, and the reviewers: D4. D3 reviews first (redaction and the fuzz target). D6 and D2 then review together on the same head. D7 adds a records-only commit if the frame stage's build changes.
- Required inputs and dependencies:
  - plan v2 §1 S3b;
  - D4-67, and D4-68 ruling 13 (redaction by position, failing closed);
  - C13 0.3's CH-53 to CH-55;
  - **D1's ruling 7318765646 on issue #888.** The frame stage writes M, the joining record, before L, the other record in an `end`'s span, on one pipe 3. This is a requirement, with leg F on `ovl-26` to `-29`. CH-53's wording comes with C13 0.5 (#890), which must be approved before the agent's join code merges, in S4;
  - D4-142 item 4.5 (D3's 7296580858): a refused overlong line hides its row, and only `engine_lines_refused` rises. S3b and S5's briefs say whether the node alarms on that rise. **D1's answer:** an attacker can force the refusal, so a rise in `counters.engine_lines_refused` must not be silent. The node raises an alarm once per run on a rise (P5), and its status shows the count. The node's half is owed by S5 (agent and heartbeat) or by PR 8's node side, and is named in S5's brief. S3b records the requirement;
  - SL-T25 in `docs/phase4/D3-sensor-link.md`;
  - C13 0.3's N-10, N-11 and N-19;
  - G-2;
  - SL-T15;
  - HR-24's design §3.3 (the header-only overlap count);
  - `tests/fixtures/network/gt-pcap/hr24/` (the `ovl-*` cases);
  - G1's sets, on `main`.
- Files or modules each role may modify:
  - D4: `cmd/otsec-sensor-frames/` and `modules/telemetry/sensor/frames/`.
  - D6: its rig legs in `tests/integration/sensor_rig/`, on this branch or a paired PR.
  - D7: `docs/release.md` §1.
- Expected interfaces: C13 0.3's CH-53 to CH-55 forms on pipe 3; the frame stage's pipe formats from S3a.
- Deliverable: one PR on a fresh branch `agent/telemetry-sensor-frames-s3b` off current `main`, unwired. It builds:
  - redaction by position, failing closed;
  - the site build's refusal of a slot that is off;
  - the ring;
  - the overlap records, written M before L on one pipe 3.
- Acceptance tests:
  - a fuzz target on the redaction path, with a coverage condition. Its property: a slot it cannot place leaves that side's bytes unwritten;
  - SL-T25 (h), (k)'s frame-stage half, (l), (o), (q), (s), (t) and (n)'s second case, as tests of the sensor's own programs;
  - C13 0.3 N-10 and N-11's frame-stage leg, and N-19 (2), the burst bound, both by D6;
  - G-2's site-build half;
  - SL-T15's build check: the switch is absent from the site binary, in the release form;
  - **leg F**: the write order on `ovl-26` to `-29`, with the control "L before M";
  - each test with its control shown failing (self-check items 1 to 11);
  - `replay` and `a6-sensor-rig` with 0 unknown on every counted leg; the `a6-gt-pcap` dispatch, since `hr24` reads overlap records; both `go` jobs and both Windows shards; and `integration-long` under `full-ci`.
- Owed:
  - the agent's join, with oldest-first removal (#888), in S4;
  - the 8,192/8,193 pair and O1 to O3, in HR-24 stage 2 part 5 (D6);
  - the "undecoded first sight" clauses, in S4 and S5.
- Explicit exclusions:
  - the agent;
  - any C13 text, which goes in 0.5 (#890);
  - wiring;
  - any device;
  - the owner's PC for privileged legs.
- Uncertainty or safety risks:
  - redaction that fails open would forward credentials. The fuzz property and the fail-closed rule bound it;
  - the ring holds raw frames: its size and its site default of zero (O-11) stand.
- Scratch files: `d4-s3b-*`

## After D4-146: CH-53's correction, the handshake cases, and SL-3's owed text (issued 2026-12-12, D4-147)

### P4-4-CH53-COR (D4; records-auditor first, then D3, D6 and D2; D1 approves): CH-53's handshake payload and `slot-not-placed`
- Objective and rationale: HR-24 and R6. D4-146 item 4.3: CH-53's sentence "A handshake carries no payload" is false, and a substitution in the handshake reads complete (D3's B1 on #891). The text is approved before #891's B1 is built.
- Owner, and the reviewers: D4. records-auditor reads first. Then D3, D6 and D2 start together. D1 approves.
- Required inputs and dependencies:
  - D4-146 items 3.2, 3.3, 3.5, 4.3 and 5;
  - on #891: D1's 7322730915 with its corrections 7324395506 and 7324470706; D4's wording 7322443179; D3's 7322100759; D2's 7322260062; D6's 7322716385;
  - for `slot-not-placed`: D1's 7321228210, D3's 7321038877, D6's 7321212725 and D2's 7320988172;
  - `docs/phase4/D4-c13-0.3-proposal.md` §4 (CH-53), `docs/phase4/D4-c13-0.5-proposal.md`, and `docs/phase4/D4-c13-netobs.md` §3.2.
- Files or modules each role may modify: D4, those three documents, and the sentence of `docs/phase4/D4-hr24-design.md` §3.3 that the correction makes untrue, if there is one.
- Expected interfaces: C13 0.5 and C4 0.7 as approved (D4-146 item 2.2). No field, key, size or identifier changes.
- Deliverable: one documents-only PR with two corrections:
  1. **CH-53.** The half-open rule, the SYN with payload, the node's own third segment with data, and the kept entry's late frames (fragmented, malformed, or a SYN carrying payload), as D4-146 item 3.3 rules them. Every other sentence of CH-53 that the rule touches agrees with it: "The half-open entry", "A SYN on a key whose entry is tracked or kept", "A late frame", "A handshake on the key" and the causes table.
  2. **§3.2's `slot-not-placed`,** widened to what D4-146 item 4.3 lists.

  Each test row names its writer and its control. A correction is marked as one, with its D-number, beside the text it replaces.
- Acceptance tests: records-auditor's read; the three reviewers' acceptance; D1's approval.
- Owed: B1's code and its tests, in #891 (brief P4-4-SB-S3b); D6's `tests/contract` rows for `slot-not-placed`, with part (2); SL-3's side, in P4-4-SL3-TXT (D3).
- Explicit exclusions: code; any new mechanism; any other C13 text; the encapsulation gap (D4-146 item 4.8).
- Uncertainty or safety risks: a half-open or kept case that the text leaves out is a miss, not noise. The reviewers look for one.
- Scratch files: `d4-ch53cor-*`

### P4-4-HR24-S2, part 5a (D6; D4, D3 and D2 review): `ovl-40` to `ovl-42`
- Objective and rationale: HR-24. D4-146 items 3.3 and 4.5: no HR-24 case covers payload in the handshake.
- Owner, and the reviewers: one D6 instance. D4 reviews and accepts the labels; D3 and D2 review.
- Required inputs and dependencies: D6's 7322716385 on #891 (§2 and §3); D1's 7322730915, 7324395506 and 7324470706; D4-146 item 3.3; CH-53 as P4-4-CH53-COR corrects it. The rule is already ruled, so the build starts now. The PR merges after the correction is approved.
- Files or modules each role may modify: D6, `tests/integration/gt_pcap/` (its `hr24*` files) and `tests/fixtures/network/gt-pcap/hr24/`.
- Expected interfaces: C13 0.3's CH-53 to CH-55 forms, unchanged.
- Deliverable: one PR off `main`, not stacked on #891, so that #891 reads the cases from `main`:
  - `ovl-40`, the injection in the handshake, whole; `ovl-41`, the same as IPv4 fragments; `ovl-42`, the same as fragments on a reused key. Each is labelled `unjudged M5:incomplete M6b:incomplete`;
  - a row for each in `hr24-conditions.tsv`, with a mutant that `bb16e444`'s behaviour fails;
  - rule 5 of `hr24_model.py` brought to the corrected CH-53, with the pins that follow;
  - a check that no earlier case's label and no own-run digest changed.
- Acceptance tests: each case with its mutant shown failing; `a6-gt-pcap` green on the head, with `hr24` and the four `hr24-ownrun` shards; the self-check list.
- Owed: the same cases through the agent's join, as S4's and stage 3's work; the rest of part 5 (D4-146 item 5.6), in its own PR after this one.
- Explicit exclusions: `modules/telemetry/sensor/frames/` (D4's); the rest of part 5; any change to another case's label. If one has to change, stop and report it to D1.
- Uncertainty or safety risks: no SEL relay's handling of data in SYN-RECEIVED is known (`unknown`), and the cases say so.
- Scratch files: `d6-ovl40-*`

### P4-4-SL3-TXT (D3; records-auditor first, then D4 and D6): SL-3's owed text, and the AP-33 residuals
- Objective and rationale: R6, AP-33 and HR-24. The text that the rulings of D4-145 and D4-146 left with D3, due before the agent's join code merges (S4).
- Owner, and the reviewers: D3. records-auditor reads first. Then D4 and D6 start together.
- Required inputs and dependencies: D4-144 item 4.5; D4-145 items 2.2, 4.3 and 4.10; D4-146 items 3.2, 3.3 and 4.4; D1's 7318765646 on #888, and 7321228210 and 7322730915 on #891, with 7324395506.
- Files or modules each role may modify: D3, `docs/phase4/D3-sensor-link.md` and `docs/threat-model.md`.
- Expected interfaces: CH-53 and CH-64. SL-3 points to their rules and does not restate them.
- Deliverable: one documents-only PR:
  - SL-3 and SL-T25 (c) under issue #888's ruling, with removal in pipe 3's read order, and M before L as a requirement on the frame stage (D4-145 item 4.10);
  - SL-3's claim that the lack of sockets "holds by construction" withdrawn, pointing to the fix of D4-145 item 4.3;
  - SL-3's and SL-T25's half-open and kept-entry sentences in line with D4-146 item 3.3;
  - AP-33's three residuals (D4-146 item 3.2) and the two recorded from #887 (D4-146 item 4.4);
  - HR-24's row: the residual for each forced `idle` cut (D4-144 item 4.5).
- Acceptance tests: records-auditor's read; D4's and D6's acceptance.
- Owed: the fix of D4-145 item 4.3, in S6.
- Explicit exclusions: code; C13's text; any new mechanism.
- Uncertainty or safety risks: a residual described as weaker than it is. The text gives the case that the ruling names.
- Scratch files: `d3-sl3txt-*`

### P4-4-C13-05-CODE (D4, with D5's and D6's legs; D6, D3, D5, D2 and D7 review): C13 0.5 and C4 0.7 in code
- Objective and rationale: C13 0.5 and C4 0.7 are approved (D4-146 item 2.2). `counters.prp_unchecked` has to be in code before S5's agent writes heartbeats. This PR moves netobs's `self` to 0.5 and C4's to 0.7 in one merge (C13 0.5 §1.2 and §2.3).
- Owner, and the reviewers: D4 owns the PR. D5 and D6 commit their own legs to its branch. The reviewers start together on one head: D6 the contract tests and D4's and D5's code; D3 the parse surface; D5 D4's part; D2 the counter's meaning; D7 the rollback rules. A leg is reviewed by someone who did not write it: D4 reads D5's and D6's, and a D6 instance other than the author reads D6's.
- Required inputs and dependencies:
  - `docs/phase4/D4-c13-0.5-proposal.md`, chiefly §0, §1, §2, §8 and §9, with P4-4-CH53-COR's correction merged;
  - D4-146 item 3.1;
  - #891's B1, which goes first in D4's queue (D4-146 item 5.3).
- Files or modules each role may modify:
  - D4: `contracts/netobs/`, `contracts/event/`, and `modules/detection/` (Y-13, and `CheckpointIdentifier`'s and `checkpointChecker`'s comments);
  - D5: `platform/sensorlink/`, `platform/node/`;
  - D6: its own legs in `tests/`.
  - A test that 0.5 moves is moved by its owner on this branch, when D4 asks D1 on the PR.
- Expected interfaces: `otsec.netobs/0.5`; `otsec.event/0.7`; the checkpoint stays `otsec.netcheckpoint/0.5`.
- Deliverable: one PR on a fresh branch `agent/telemetry-c13-05-code`, unwired:
  1. **First, E7-2's fixture and test,** committed and run on the 0.6 code before any 0.7 code, with the run recorded;
  2. D4: the 0.5 reader and writer; the refusal of the key below 0.5 by key presence; `channelIdentifiers` at 0.2 to 0.5; C4 0.7's `diff.prp_unchecked`;
  3. D5: the three status lines (`prp_table_full`, `prp_tag_differs`, `prp_unchecked`), `counterValues` and `SensorCountersDetails`.
- Acceptance tests:
  - Y-1, Y-13, E7-1 and E7-2 (D4); Y-2 and Y-4 (D5); E7-3's in-process half (D6); each with its control shown failing;
  - the moved tests, listed by name in the PR;
  - the self-check list, with item 11's grep over every 0.4 and 0.5 C13 literal and every 0.6 and 0.7 C4 literal;
  - an `a6-gt-pcap` run at the final head, `hr24` and the four `hr24-ownrun` shards included; both `go` jobs; both Windows shards under the stop rule; `integration-long` under `full-ci`.
- Owed:
  - Y-11 and E7-3's alarm half (D6), with Q-14, in the C13 old-reader workflow, which does not exist yet (D4-120 item 3.4);
  - Y-3 and Y-7, by S5; Y-9 and Y-10, by S4; Y-5, by part 5 and S5; Y-8, by HR-24 stage 3;
  - D7, after this merges: D4-146 item 4.3's four release items.
- Explicit exclusions: the agent and every other sensor program; wiring; a detector rule on `prp_unchecked`; any C13 text.
- Uncertainty or safety risks:
  - No later merge may add a key or a value under 0.5. One that does takes 0.6.
  - C4's identifier is stamped on every event, so every forwarded event's `ev` changes at once, and receivers are upgraded first.
  - A node rolled back below this merge refuses its own stored 0.7 records on the network path (C13 0.5 §1.4).
- Scratch files: `d4-c1305code-*`, `d5-c1305code-*`, `d6-c1305code-*`

### P4-4-HOLD-MONO (D5; D3, D6 and D4 review): the open-flow entry's expiry on monotonic time
- Objective and rationale: AP-35 and R6. D5's check on #895 (comment 7641479025, `desk`, with in-process tests on `ce3cd2f6`): a series of backward steps of the node's clock keeps an open-flow entry past its expiry. After the steps are undone, a later record on the key that is not a `start` can tie to the old session and skip the base rules. It needs the old flow's `end` and the new flow's `start` both lost.
- Owner, and the reviewers: D5. D3, D6 and D4 review together on one head.
- Required inputs and dependencies: D5's 7641479025; `platform/sensorlink/hold.go` (`expires`, `expired`, `expireOpen`, `storedRefusal`); C13's hold rules as the node's design states them (`docs/phase4/D5-sensor-node.md`).
- Files or modules each role may modify: D5, `platform/sensorlink/` and the sentence of `docs/phase4/D5-sensor-node.md` that the fix makes untrue, if there is one.
- Expected interfaces: none changes. No contract, stored form or checkpoint changes.
- Deliverable: one PR off `main`, branch `agent/platform-hold-mono`: `OpenFlow` gains an in-memory monotonic time, and the entry expires on it as well as on the present rule, whichever comes first.
- Acceptance tests:
  - the concealing sequence of 7641479025: the late record does not tie and the base rules judge it. Control: `main`'s code;
  - the boundary of the expiry on the monotonic time, one unit each side, with its mutant;
  - a forward step and no step: the present behaviour is unchanged;
  - an entry restored after a node restart, which has no monotonic time: the test states what it does, and it is never kept longer than today;
  - the self-check list, items 4 and 5 chiefly; both `go` jobs, both Windows shards under the stop rule, and `integration-long` under `full-ci`.
- Owed: nothing.
- Explicit exclusions: the held run's deadline and the failed dial's wait, which only delay a record (recorded under AP-35 in #895); `skewOnset`; wiring; `docs/threat-model.md` (D3's).
- Uncertainty or safety risks: an entry that expires too early makes an own session alert, which is loud. One that expires too late conceals.
- Scratch files: `d5-holdmono-*`

### P4-GO-1275 (D7; D3 and D6 review): the Go toolchain to 1.27.5
- Objective and rationale: P4, and D3-10's standing rule (items 1 to 3) for toolchain moves. `govulncheck` fails on every pull request since the advisories of December 2026. GO-2026-7038 (`encoding/json`) is reachable from the module and is fixed in Go 1.27.5. GO-2026-6859, -7037, -7039, -7049, -7051 and -7052 are fixed in 1.27.4 or 1.27.5. No PR can pass D1's merge check until `main` moves.
- Owner, and the reviewers: D7. D3 (the update's security) and D6 (independent tests) review together.
- Required inputs and dependencies: the failing runs 48915065537 (#896) and 48915148130; `go.mod`; every workflow's `go-version-file`; `docs/release.md` (the toolchain's record, and its hashes if it lists them); ADR-0003.
- Files or modules each role may modify: D7, `go.mod`, `docs/release.md`, and any workflow line that names the toolchain's patch version. Not `platform/experiments/phase0/go.mod`, unless `govulncheck` covers it.
- Expected interfaces: none changes.
- Deliverable: one PR off `main`, branch `agent/release-go-1275`: the `go` line at 1.27.5, the release record's toolchain lines, and nothing else. The checksum of the Go 1.27.5 release is read from go.dev's published list, never computed from a download on the owner's PC.
- Acceptance tests: `govulncheck` green on both targets; both `go` jobs, both Windows shards, `python`, `integration`, and `integration-long` under `full-ci`; the PR names each advisory and the version that fixes it.
- Owed: on the owner's PC, the portable Go in `tools/go` stays at 1.27.3 until the owner approves its replacement. Until then, local Go runs cannot build the module, and GitHub Actions is the only Go test path.
- Explicit exclusions: any dependency change; any other workflow change; action pins.
- Uncertainty or safety risks: a toolchain patch that changes behaviour. The full CI run is the check.
- Scratch files: `d7-go1275-*`

### P4-4-SB-S3b, part 1's B1 (D4; D3 first, then D6 and D2 re-review): the frame stage to CH-53 as corrected
- Objective and rationale: HR-24. D3's B1 on #891, ruled in D4-146 item 3.3, and CH-53 as corrected and approved in #894 (merged as `4bc0c395`).
- Owner, and the reviewers: D4, on #891's branch. D3 reads first, then D6 and D2 re-read together. Each reads the diff since `22566c2d`, with the reviewer's own findings.
- Required inputs and dependencies:
  - CH-53 at `4bc0c395`, and C13 0.5 §9's Y-14 to Y-29;
  - D1's rulings on #894: 7641335760, 7641414763, 7641853410, 7642098092 and 7642767467;
  - D6's 7322716385 on #891: the 11 attack legs, the one-fragment legs and the 3 twins;
  - D6's probe 7642405248, item 4: the half-open free is required, because without it the substitute-first order misses.
- Files or modules each role may modify: D4, `modules/telemetry/sensor/frames/`, `modules/telemetry/sensor/internal/pipe3/` (D3 reviews it; D4-146 item 3.2) and `cmd/otsec-sensor-frames/`, and the frame stage's mutant list in `.github/workflows/d4-sensor-holder-replay.yml`.
- Expected interfaces: C13 0.3 and 0.5 as approved. Pipe 3's format does not change.
- Deliverable: new commits on #891's branch, after `main` is merged in:
  - every frame-stage rule of CH-53 at `4bc0c395`: the half-open and kept rules, the replacement's flag and the whole-life mark, the single free rule, the idle test on the largest frame time, the wrap state, and the starting point from the completing ACK;
  - each rule's §9 row that D4 writes, each with its control shown failing;
  - D6's legs and twins, each with its mutant;
  - `FuzzOverlap`'s five additions (D4-146 item 3.3);
  - `TestOverlapCount`'s row "an overlap far below, past half the space" brought into line with the wrap rule.
- Acceptance tests:
  - the above, and the self-check list;
  - `TestHR24Records` gains the converse check: it fails at `bb16e444` with `ovl-40` to `ovl-42` present (D6 on #897);
  - `replay`'s frames-bare control checks what is robust, not one message that a single `drops_decoder` changes (D6's run on #897 at `c0dac66c`);
  - `a6-gt-pcap` on the final head, `hr24` and the four `hr24-ownrun` shards included; both `go` jobs; both Windows shards; `replay` and `a6-sensor-rig` with 0 unknown; `integration-long` under `full-ci`.
- Owed:
  - the join's open item (CH-53, "A record can leave before its `end` arrives"), settled before S4's brief;
  - D2's N5 (7642482960);
  - redaction, in part (2).
- Explicit exclusions: the agent; any C13 text; redaction; wiring.
- Uncertainty or safety risks: a frame-stage rule written looser than CH-53 is a miss. The reviewers read each rule against its sentence.
- Scratch files: `d4-s3bb1-*`

## After D4-147: the join's rule (issue #901)

### P4-4-JOIN-TXT (D4 and D3; records-auditor first, then D6 and D2 review; D1 approves): the join's rule written into C13, HR-24's design and SL-3
- Objective and rationale: HR-24. D4-147 item 4.1, settled on issue #901 (D1's 7647308980 and 7647555167). HR-24 does not close until this text is written and its legs pass. It comes before S4's brief.
- Owner, and the reviewers: D4 writes the C13 and design text, and D3 writes SL-3 and SL-T25, in one PR. records-auditor reads first. Then D6 and D2 review together, and D1 approves.
- Required inputs and dependencies:
  - issue #901: D3's 7647040063 and 7647350654, D6's 7647173465 and 7647549786, D4's 7647301139, and D1's two rulings;
  - CH-53 and CH-64 on `main`;
  - HR-24's design §3, §4 and §6.4;
  - SL-3 and SL-T25.
- Files or modules each role may modify:
  - D4: `docs/phase4/D4-c13-0.3-proposal.md`, `docs/phase4/D4-c13-0.5-proposal.md` (§3 and §9) and `docs/phase4/D4-hr24-design.md`;
  - D3: `docs/phase4/D3-sensor-link.md` and `docs/threat-model.md` (HR-24's row).
- Expected interfaces: C13 0.5, with text corrections only and no new minor. Pipe 3's first-record flag is the image's own format.
- Deliverable: one documents-only PR, branch `agent/telemetry-join-text`:
  - option (iii) with its bound (1,024 pairs, in code; a run whose lists name more is refused at the agent's start, with a count);
  - the clauses D4's 7647301139 item 3 lists, and "the frame stage cuts before it frees";
  - B′'s first-record flag with D6's four conditions;
  - M1's wording for sequence B (7647555167 item 2), in the design;
  - a §9 row for each rule, with D6's legs and controls, and C5 recorded as an accepted mutant;
  - SL-3 and SL-T25 (c) and (f) brought into line.

  Each correction is marked as one, with its D-number.
- Acceptance tests: records-auditor's read; D6's and D2's acceptance; D1's approval.
- Owed:
  - the agent's code and its unit legs, in S4;
  - which direction the engine writes for each first frame, as rig legs with S4;
  - the alert at the node, in HR-24 stage 3.
- Explicit exclusions: code; any value change; any other C13 text.
- Uncertainty or safety risks: a case that the text leaves open is a miss. D6's 24 legs are the check.
- Scratch files: `d4-jointxt-*`, `d3-jointxt-*`

## After D4-148: the release record's C13 0.5 rows, and the forged-receipt test (issued 2026-12-12, D4-149)

### P4-D7-C1305 (D7; records-auditor first, then D3 and D6 review): C13 0.5 and C6 0.4 in the release record
- Objective and rationale: R8.7 (node upgrades and rollback). D4-148 item 3.6, from D7's 7648617226 on #900 and D4-146 item 4.3. Owed before any release.
- Owner, and the reviewers: D7. records-auditor reads first, then D3 (the update path) and D6 (independent check of each cited commit and run) review together.
- Required inputs and dependencies:
  - `docs/release.md` §7.1 to §7.3 on `main`;
  - D4-148 item 2 (#900 merged as `effc4fef` at `6d155e31`), and #900's body and D7's 7648617226 and 7649824072;
  - C13 0.5 §1 and §6 (`docs/phase4/D4-c13-0.5-proposal.md`), C4 0.7 and C6 0.4 as `contracts/README.md` names them.
- Files or modules each role may modify: D7, `docs/release.md` only.
- Expected interfaces: none changes.
- Deliverable: one documents-only PR off `main`, branch `agent/release-c13-05`:
  - §7.1: the row "C13 0.5: no new floor", naming #900's merge commit and its first parent;
  - §7.2: the C6 pair entry, and the readers-before-writers rule moved to name the node build that reads 0.5;
  - §7.3: the first release at or above the 0.5 merge, with one sentence: a release is built from a commit on `main`'s first-parent chain. #900 merged by merge commit, so its branch commits, none a release candidate, are in `main`'s history.

  Each commit and run cited is read from GitHub, with its SHA.
- Acceptance tests: records-auditor's read; D3's and D6's acceptance. D6 checks every SHA and run ID against GitHub.
- Owed: D4-147 item 4.6 (the bump to the first Go release that carries CL 828724), under its own brief when that release exists.
- Explicit exclusions: any other section; any code, workflow or pin; any claim that a release exists.
- Uncertainty or safety risks: a floor or order stated wrong makes a rollback refuse records or lose them. Every claim cites the code by function.
- Scratch files: `d7-c1305-*`

### P4-STORE-NILRECV (D5; D6 and D3 review): `TestForgedReceiptIsUnusable` without a hardware fault
- Objective and rationale: P6. D4-148 item 3.5, which meets D4-147 item 4.8's condition. golang/go#81238 (D4-147 item 3.3): on windows/amd64, recovering a nil dereference under `recover` can corrupt the heap. `TestForgedReceiptIsUnusable` (`contracts/store/store_test.go`) recovers exactly such a fault, and crashed `go (windows-latest)` twice on #900.
- Owner, and the reviewers: D5, authorized by this brief for `contracts/store/store_test.go` (D1's path, CLAUDE.md §5.3). D6 and D3 review together; D3 because the test guards the receipt's forgery boundary.
- Required inputs and dependencies: `contracts/store` (`Receipt`, `Log.Append`, how a receipt is made and why an outside type cannot be one); D4-147 items 3.3 and 4.8; D4-148 item 3.5; the two failing jobs on #900 at `2e8b61f8` and `3c9675e6`.
- Files or modules each role may modify: D5, `contracts/store/store_test.go` only.
- Expected interfaces: `contracts/store` unchanged. No production code changes.
- Deliverable: one PR off `main`, branch `agent/platform-store-nilrecv`. The test still shows that a type outside the package cannot yield a key from a forged receipt, and it does so without dereferencing a nil interface or recovering any runtime fault. If the guarantee cannot be shown without a fault, the PR says so and stops at that finding.
- Acceptance tests:
  - the self-check list;
  - a control: a named mutation of the guarantee (for example, a forged receipt that yields a key) that the new test fails, with its diff, where it ran and its output;
  - a `grep` in the PR body showing no other test in `contracts/` recovers a nil dereference, or listing those that do;
  - both `go` jobs, both Windows shards, `python`, `integration`, `govulncheck`, and `integration-long` under `full-ci`.
- Owed: D4-147 item 4.8's wider audit (every production `recover` in `cmd/` and `platform/` that can catch a hardware fault, with D3), under its own brief.
- Explicit exclusions: production code; any other test; the Go toolchain.
- Uncertainty or safety risks: a rewritten test that passes whatever the code does. The control is the check. Agents run no Go locally (owner item 28); GitHub Actions is the Go test path.
- Scratch files: `d5-nilrecv-*`
- Widened by D1 on #905 (D4-149), after D3's 7651798166 and D6's 7652004278: D5 may also correct the doc comment on `Receipt` in `contracts/store/commit.go` (comment only), rewrite `TestGapLockReleasedAtPanic` in `platform/sensorlink/gap_test.go` to raise its own panic, and make a temporary control commit in `platform/sensorlink/gap.go` that the final tree reverts.

### P4-4-HR24-S2, part 5b (D6; D4, D3 and D2 review): the rest of stage 2's cases, less the `secret-*` work
- Objective and rationale: HR-24. D4-148 item 4.5, which is D4-146 item 5.6: the rest of part 5 after 5a (#897). The `secret-*` work of D4-146 item 4.5's second bullet waits for S3b part (2) and is not in this brief.
- Owner, and the reviewers: one D6 instance, which did not write the cases' rules. D4 reviews and accepts the labels; D3 and D2 review.
- Required inputs and dependencies:
  - D4-144 item 4.3's cases, as D4-145 item 4.4 amends them: the 8,192/8,193 pair with order controls replaces D4-144 item 4.3's first bullet, so that part 5 builds one pair (D6's 7318754917 §4);
  - issue #888 (closed) and its ruling: O1 to O3 on `ovl-26`, the sole-record form on `ovl-01`, and removal from the middle of the buffer;
  - the join's rule as #902 wrote it (D4-148 item 1): CH-53, CH-64, C13 0.5 §9's Y-30 to Y-36, and the design's M1;
  - HR-24's design §6.4 and §6.7; `hr24_model.py`, `hr24-conditions.tsv` and the fixtures on `main`.
- Files or modules each role may modify: D6, `tests/integration/gt_pcap/` (its `hr24*` files) and `tests/fixtures/network/gt-pcap/hr24/`.
- Expected interfaces: C13 0.3 and 0.5 as approved, with D4-148's corrections. No contract text changes.
- Deliverable: first, a comment on issue #888 that reads each listed case against the join's rule as #902 wrote it, and names any case that rule makes moot or changes, before building. Then one PR off `main`, branch `agent/verification-hr24-s2-part5b`:
  - each remaining case, with its label, its row in `hr24-conditions.tsv` and a mutant that fails it;
  - the model's rules brought to the written join rule, with the pins that follow and their reasons in SOURCE.md;
  - a check that no earlier case's label and no own-run digest changed.

  New case IDs: `ovl-43` to `ovl-59` and `bound-39` to `bound-49`. Any other ID is asked of D1.
- Acceptance tests: each case with its mutant shown failing; `a6-gt-pcap` green on the head, with `hr24` and the four `hr24-ownrun` shards; the self-check list.
- Owed: the same cases through the agent's join (S4, and HR-24 stage 3); the `secret-*` cases (with S3b part (2)); Q-14's old-reader leg (D4-144 item 4.6), which waits for a C13 old-reader workflow.
- Explicit exclusions: `modules/telemetry/sensor/`; the `secret-*` cases; any change to an earlier case's label. If one has to change, stop and report it to D1.
- Uncertainty or safety risks: a case labelled from the model alone checks the model, not the sensor. Each case says which. Agents run no Go locally (owner item 28).
- Scratch files: `d6-p5b-*`

## After D4-148: S4's threads settled (issue #903; issued 2026-12-12, D4-149)

### P4-4-C13-06-DRAFT (D4; records-auditor first, then D3, D5, D6, D2 and D7; D1 approves): the C13 `otsec.netobs/0.6` proposal, and the corrections for functions by sender
- Objective and rationale: HR-23, HR-25 and HR-24 (R6). D1's ruling 7651697316 on issue #903. Item 2's rule `dnp3-decode-stopped` and item 3's first-sight budget each need a C13 minor. Item 1's text corrections ride in the same PR. S4's brief waits on this approval.
- Owner, and the reviewers: D4. records-auditor reads first, then D3, D5, D6, D2 and D7 together. D1 approves.
- Required inputs and dependencies:
  - issue #903: D4's 7650132927, D2's 7651524139, D3's 7651525218, D6's 7651667050 and D1's 7651697316, every condition named there;
  - `docs/phase4/D4-c13-0.5-proposal.md` as the pattern;
  - the HR-23 design §3 and `table.py`'s `server_of`; the HR-25 design §2.7 and §8;
  - CH-62, CH-66, CH-68, Q-9, and 0.4 §6.2 and §6.3;
  - `contracts/netobs` (`alert.go`'s `Rules` and `BaselineFree`, the checkpoint's minor map, `etherTypeForm`);
  - `modules/telemetry/sensor/frames` (`headerLen`, `stage.go`'s `Agent`) and `internal/pipe3`.
- Files or modules each role may modify: D4,
  - `docs/phase4/D4-c13-0.6-proposal.md`, new;
  - `docs/phase4/D4-c13-netobs.md` (0.1 §4.2, §4.3, §5 and §14 item 14), as corrections only;
  - `docs/phase4/D4-c13-0.3-proposal.md` (15.3), as a correction only.
- Expected interfaces: C13 0.5 on `main`; C4 0.7. Whether `sensor.counters` gains the excess count's key, and so whether a C4 minor follows, is stated with its reason.
- Deliverable: one records PR, branch `agent/telemetry-c13-06-draft`:
  - the rule `dnp3-decode-stopped` (item 2): its trigger, neutral `observation` text, baseline-free, keyed under both ends' assets, with CH-68's "at most two";
  - T2-4's amended passages, with Q-9 kept;
  - the first-sight kind's budget N per `SensorTickInterval`, the excess count's key and its `degraded` form (item 3);
  - the decoded-ethertype list, the 802.3 length-frame key and the tag set including HSR, each settled against the code;
  - the checkpoint's move to 0.6;
  - the minor's reader and rollback rules, and how D4-120's refusal of later minors on the network path applies;
  - D7's §7.1 row;
  - §9's tests, each with its writer and control. These include item 1's legs, item 2's keying, alarm and noise legs, and item 3's flood leg;
  - item 1.5's corrections, each marked "corrected (D4-149)".
- Acceptance tests: records-auditor's read; the reviewers' acceptance; D1's approval.
- Owed: the code, under S4 (the agent and the frame stage) and the node-detector brief after S4 (the rule and the `dnp3_resync_overflow` alarm, with D5); HR-23's row (D3, with S4's records); the alignment of `engine_lines_refused`'s alarm rate, proposed in the node-detector brief.
- Explicit exclusions: code; any change to approved text other than item 1.5's corrections; S4's other work.
- Uncertainty or safety risks:
  - a key left out of 0.6 takes 0.7 later;
  - N set too low hides real layer-2 protocols during normal traffic, so the proposal states the rate it allows and why.
- Scratch files: `d4-c1306-*`
- Widened by D1 on #907 (D4-149): D4 also corrects C13 0.5 §1.4 (D6's B1 on #906, 7651766066), and sets out the HSR tag reading as a choice, with 0.3 §15.4 and the `L2` comment marked pending D1's ruling. D2 and D3 review the choice, and D1 rules it at approval.

## After C13 0.6's approval (#907): its code, and S4 (issued 2026-12-12, D4-149)

### P4-4-C13-06-CODE (D4, with D5's legs; D6, D3, D5, D2 and D7 review): C13 0.6 and C4 0.8 in code
- Objective and rationale: R6. C13 0.6 and C4 0.8 are approved (#907, merged as `9713ce7a`; D4-149). The node must read 0.6 before any sensor writes it (readers before writers), and the merge that moves `self` to 0.6 carries the three readers that ignore `first-sights-deferred` (C13 0.6 §1.2, §10.2; D7's B3 on #907).
- Owner, and the reviewers: D4 owns the PR, and D5 commits its own legs to the branch. The reviewers start together on one head:
  - D6: the contract tests and both roles' code;
  - D3: the parse surface and the three readers;
  - D5: D4's part;
  - D2: the rule's and the value's meaning;
  - D7: the rollback rules.

  A leg is reviewed by someone who did not write it.
- Required inputs and dependencies: `docs/phase4/D4-c13-0.6-proposal.md`, chiefly §0, §1, §2.1 to §2.3, §4, §5, §9 (the rows whose writer is "0.6 code") and §10.2's first bullet; D1's rulings 7651697316 (#903) and 7652481074 (#907); the P4-4-C13-05-CODE brief above as the pattern.
- Files or modules each role may modify:
  - D4: `contracts/netobs/`, `contracts/event/`, and `modules/detection/` (`own.go`, the learner, `CheckpointIdentifier` and `checkpointChecker`), and `docs/phase4/D4-network-baseline.md` (the amended row);
  - D5: `platform/sensorlink/` and `platform/node/` (the hold, the status lines, `counterValues`, `SensorCountersDetails`);
  - D6: its own tests in `tests/`, if a moved test is its own.
  - A test that 0.6 moves is moved by its owner on this branch, named in the PR. §9's grep lists them.
- Expected interfaces: `otsec.netobs/0.6`; `otsec.event/0.8`; `otsec.netcheckpoint/0.6`.
- Deliverable: one PR on a fresh branch `agent/telemetry-c13-06-code`, unwired. It moves `self` to 0.6 and C4 to 0.8 in one merge, and in that merge:
  - the rule's contract half (`Rules`, `BaselineFree`, no params, the 0.6 gate in `Alert.Validate`, the stamp's cases in `DetectorWindow.Alert`, the observation text's length);
  - the two heartbeat keys and the `degraded` value;
  - the three readers that ignore `first-sights-deferred` (D5 the hold; D4 `own.go` and the learner);
  - the checkpoint's move;
  - C4 0.8's `diff.first_sights_deferred` and its node half, with `first_sights_deferred` on its own status line and `agent.first_sight_evictions`'s status line (D5).

  E8's fixtures go first: committed and run on the 0.7 code before any 0.8 code, with the run recorded.
- Acceptance tests:
  - Z-1 to Z-5, Z-24's node half, Z-37, and E8-1 to E8-3, each with its control shown failing;
  - the moved tests, listed by name;
  - the self-check list, with item 11's grep over every 0.5 and 0.6 C13 literal and every 0.7 and 0.8 C4 literal;
  - `a6-gt-pcap` at the final head (`hr24` and the four `hr24-ownrun` shards); both `go` jobs; both Windows shards; `integration-long` under `full-ci`.
- Owed:
  - Z-25 (D6), in the C13 old-reader workflow, which does not exist yet;
  - S4's Z rows;
  - the node-detector brief's Z rows;
  - D7's §7 rows, after this merges.
- Explicit exclusions: the agent and every sensor program; the rule's detector logic and the three alarms (the node-detector brief); wiring; any C13 text.
- Uncertainty or safety risks: no later merge may add a key or value under 0.6. C4's identifier changes every forwarded event's `ev` at once, so receivers are upgraded first. Agents run no Go locally (owner item 28).
- Scratch files: `d4-c1306code-*`, `d5-c1306code-*`

### P4-4-SB-S4, part 1 (D4; D3 first, then D6 and D2 review): the frame stage's first sights, B′'s flag and pipe 3 Version 3
- Objective and rationale: R6, HR-24 and HR-23. The plan's S4 (#841 v2, D4-140), split in two so that pipe 3's format merges before the agent reads it. Part 1 is the frame stage's half.
- Owner, and the reviewers: D4. D3 reads first, because it is a pipe change (D4-146 item 3.2), then D6 and D2 review together.
- Required inputs and dependencies:
  - C13 0.6 §3 and §4 (CH-70, CH-71) and §3.7's proposed layout;
  - D4-148 item 1.3 (B′'s first-record flag, with D6's four conditions);
  - D1's ruling 7651697316 item 3 and the conditions it names;
  - CH-53 and CH-64 as #902 wrote them;
  - SL-3.
  - It merges after P4-4-C13-06-CODE, so that no sensor build writes 0.6 before the node reads it.
- Files or modules each role may modify: D4, `modules/telemetry/sensor/frames/`, `modules/telemetry/sensor/internal/pipe3/`, `cmd/otsec-sensor-frames/`, and the frame stage's mutant list in `.github/workflows/d4-sensor-holder-replay.yml`.
- Expected interfaces: pipe 3 Version 3: the first-sight kind with its `l2` fields, B′'s flag, and the stage words for the evictions and the deferred count. It is the image's own format, so no C13 change follows.
- Deliverable: one PR off `main`, branch `agent/telemetry-sensor-s4-frames`:
  - the layer-2 first sight from pipe 1, after the PRP discard, with the decoded list, the 802.3 key, the tag set and HSR as 0.6 §3.2 to §3.3a give them;
  - the budget of N = 64 per `SensorTickInterval` on the stage's monotonic clock, with the excess not entered and counted;
  - the table's evictions, counted with no `degraded` value;
  - B′'s flag;
  - the strict decoder for the new kind;
  - Z-17 to Z-23 and Z-24's stage half, each with its control; *(D1's correction, D4-150 item 3.19: Z-20 is the agent's and lands in part 2, as #917's `l2_test.go` states.)*
  - a fuzz target on the new kind's decoder.
- Acceptance tests: the above; the self-check list; `replay` and `a6-sensor-rig` with 0 unknown; `a6-gt-pcap` at the final head; both `go` jobs; `integration-long` under `full-ci`. The flood leg (Z-19 or its rig form) shows the stage never stalls on pipe 3 under a fresh-MAC flood.
- Owed: the agent's half (part 2); D3's SL-3, SL-T25 (b) and AP-30 text, with part 2's records. *(Corrected by D4-150 item 3.14.3: D3's text merges before part 1, under P4-4-SB-S4-D3TXT. Z-30 moves to part 2 on D6's rig, D4-150 item 3.17.)*
- Explicit exclusions: the agent; any C13 text; wiring.
- Uncertainty or safety risks: the `replay` job runs about 25.7 minutes against its 30-minute limit (D4-149's open item). If this PR adds time to it, it raises the limit or splits the job in the same PR, with D7 reading the workflow change.
- Scratch files: `d4-s4f-*`

### P4-4-SB-S4, part 2 (D4; D6, D2 and D3 review): the link agent, offline
- Objective and rationale: R6, HR-23, HR-24 and HR-25. The plan's S4 (#841 v2), with D4-148 items 1, 3.1 and 3.2 and D4-149's rulings. It writes C13 0.6 frames to a file and opens no network.
- Owner, and the reviewers: D4. D6, D2 and D3 review together.
- Required inputs and dependencies:
  - the plan's S4 entry (7291718967 on #841);
  - C13 0.3 to 0.6, with every correction marked D4-148 or D4-149;
  - D1's ruling 7651697316 items 1, 3 and 4;
  - the HR-23 design §3;
  - CH-53, CH-64 and option (iii) (D4-148 item 1).
  - It builds on part 1 as merged.
- Files or modules each role may modify: D4, `cmd/otsec-sensor-agent/` and `modules/telemetry/sensor/agent/`, and `engine-stream/stream.zeek` if a field that functions by sender needs is missing (D3 reviews it as sensor code; `docs/release.md` §8's hashed set changes, and D7 reads it).
- Expected interfaces: C13 0.6 records; pipe 3 Version 3 as part 1 merged it.
- Deliverable: PRs off `main`, branch `agent/telemetry-sensor-s4-agent` and further branches if D4 cuts it, each landing its own legs:
  - the engine-line reader and its allow-list;
  - the mapping to C13 records, with functions by sender (the sender in the function's key) and services by content (the HR-23 design §3 rule), Modbus and SNMP by their own orientation, and the both-502 rule only midstream;
  - the join with option (iii), its bound of 1,024 pairs, the key bit and the first-record flag;
  - the first-sight record's mapping;
  - heartbeats and counters with 0.6's keys;
  - `bound`, `carrier` and `egress_check`;
  - the manifest (CH-32).
- Acceptance tests:
  - the plan's owed list for S4 (U-1, U-2, G-4's agent half, G-5, W-2, W-4, W-6, N-6 (1) to (4), N-8 (3), N-18 (1) and (2), N-19 (1) and (3), and SL-T25's agent and rig legs as the plan lists them);
  - Y-9, Y-10, Y-14 to Y-36 as they fall to the agent;
  - C13 0.6's Z-26 to Z-35 and Z-40;
  - D4-148 item 3.1's unit legs;
  - fuzz targets on the engine-line reader and on the agent's decoding of the node's messages;
  - the self-check list.
  - **The new DNP3 case IDs** (for Z-31 to Z-33, D6's cases): `dnp3-tcp-reversed-decoy-write` and `dnp3-udp-reversed-decoy-write` (B1's hide sequence), `dnp3-udp-reoriented-write` (B1's re-orient sequence), `dnp3-udp-reversed-decoy-honest` (their honest twin), and `dnp3-udp-dirset-multicast-only` (the zero-server flow).
- Owed:
  - D6's rig legs showing which direction the engine writes for each first frame (D4-148 item 3.2), with this part;
  - the node-detector brief (Z-6 to Z-16, Z-36, Z-38, Z-39);
  - HR-24 stage 3.
- Explicit exclusions: the link to the node (S5); wiring; any C13 text. If a field or value is missing from 0.6, stop and report it to D1.
- Uncertainty or safety risks: the agent decodes hostile engine lines and pipe bytes; the strict decoders and the fuzz targets are the check. The agent's decode against GT-PCAP's labels is a development check that counts for nothing toward V-M6.
- Scratch files: `d4-s4a-*`

## After issue #910: M7′, C13 0.7 and C2 0.11 (issued 2026-12-12, D4-150)

### P4-4-C13-07-DRAFT (D4 and D2; records-auditor first, then D3, D5, D6 and D7; D1 approves): C13 `otsec.netobs/0.7` and C2 0.11 for M7′
- Objective and rationale: HR-24 (R6). D1's ruling 7655633553 on issue #910 adopts M7′, a per-flow content check judged beside M6b and M3. It needs a C13 minor (the stream digest on each TCP `end`, the frame stage's copy comparison, the slot's definition, `node.sent_match`) and a C2 minor (`session.telnet.sent_digest`, and the collector's keep-alive off for Telnet).
- Owner, and the reviewers: D4 writes C13 0.7, and D2 writes C2 0.11, in one records PR. records-auditor reads first. Then D3, D5, D6 and D7 review together, and D1 approves.
- Required inputs and dependencies:
  - issue #910, all of it: D3's 7654600595 and 7654949468, D4's 7654847769, D2's 7655003950, D6's 7655527322, D5's 7655618864, and D1's ruling 7655633553 with every condition in its item 4;
  - C13 0.6 on `main` (`docs/phase4/D4-c13-0.6-proposal.md`) as the pattern;
  - C2 0.10 (`docs/phase4/D2-c2-0.10-proposal.md`);
  - the HR-24 design §5 and M6b;
  - #908's `ovl-51` and `ovl-52`.
- Files or modules each role may modify: D4, `docs/phase4/D4-c13-0.7-proposal.md`, new; D2, `docs/phase4/D2-c2-0.11-proposal.md`, new.
- Expected interfaces: C13 0.6 and C2 0.10 on `main`.
- Deliverable: one records PR, branch `agent/telemetry-c13-07-draft`, holding:
  - C13 0.7: the digest on each TCP `end` (bound to one frame-stage entry), the frame stage's copy comparison including the out-of-order buffer, the ACK-ahead and `unjudged` rules, the slot's definition, the frame-stage limits, `node.sent_match` with the digest removed before the store write, the wire form and the stored form;
  - C2 0.11: `session.telnet.sent_digest` over raw wire octets, reported only when nothing is in flight, and the collector's TCP keep-alive off for Telnet sessions;
  - each condition of the ruling's item 4, with a test and its control;
  - the reader and rollback rules (collectors first; a node below 0.7 refuses stored 0.7 records), and D7's §7.1 row;
  - the before and after labels of `ovl-51` to `ovl-54`.
- Acceptance tests: records-auditor's read; the reviewers' acceptance; D1's approval.
- Owed: the code, in S4 (part 1 and 2, or part 3 as the ruling's item 6 says), a D2 collector brief, and the node-detector brief; D6's `ovl-53` and `ovl-54`; D5's check that no spill path writes a held body to disk (before any code).
- Explicit exclusions: code; the SNMPv3 form of the check (its own later thread); any change to approved text, except a correction D1 authorizes on the PR.
- Uncertainty or safety risks:
  - a digest over a stream with a slot the sensor missed is a guessing oracle; verdict-only storage bounds it, and the proposal states the residual;
  - a benign difference (padding, the PRP trailer, segmentation) must never change the digest; D6's 444,000 own runs are the reference.
- Scratch files: `d4-c1307-*`, `d2-c211-*`

## After #911's approval: C13 0.7 and C2 0.11 in code (issued 2026-12-12, D4-150)

### P4-4-C13-07-CODE (D4, with D5's legs; D6, D3, D5, D2 and D7 review): C13 0.7 in code, the contract half
- Objective and rationale: HR-24 (R6). C13 0.7 and C2 0.11 are approved (#911, merged as `70783fb6`; D4-150). The node must read 0.7 before any sensor writes it. The merge that moves `self` to 0.7 carries the digest's strip at intake and its refusal in `ValidateStored`, so it is the reader node (C13 0.7 §1.4; D5's B2 on #911).
- Owner, and the reviewers: D4 owns the PR, and D5 commits its own legs to the branch. The reviewers start together on one head, and a leg is reviewed by someone who did not write it:
  - D6: the contract tests and both roles' code;
  - D3: the parse surface and the strip;
  - D5: D4's part;
  - D2: the C2 coupling;
  - D7: the rollback rules.
- Required inputs and dependencies: `docs/phase4/D4-c13-0.7-proposal.md` (§1, §2, §5's CH-75 §5.4, §9 and §11.2's first bullet); `docs/phase4/D2-c2-0.11-proposal.md` §7; D1's ruling 7655633553 (#910). It builds on P4-4-C13-06-CODE (#909) as merged.
- Files or modules each role may modify:
  - D4: `contracts/netobs/` and `modules/detection/` (the checkpoint's move);
  - D5: `platform/sensorlink/` and `platform/node/` (the strip in `observe` before `ValidateStored` and Marshal, the field with no JSON form, X-4's node half, X-30);
  - a test that 0.7 moves is moved by its owner on this branch, named in the PR.
- Expected interfaces: `otsec.netobs/0.7`; `otsec.netcheckpoint/0.7`. C4 and C6 do not move.
- Deliverable: one PR on a fresh branch `agent/telemetry-c13-07-code`, unwired. It moves `self` and the checkpoint to 0.7 in one merge, with:
  - the four channel keys;
  - the stored form, with the digest refused;
  - the grammar and the stamp's case;
  - CH-77's interface bound;
  - the strip at intake.
- Acceptance tests:
  - X-1 to X-4, X-28 to X-30, each with its control shown failing in CI;
  - the moved tests;
  - the self-check list, with item 11's grep over every 0.6 and 0.7 C13 literal;
  - `a6-gt-pcap` at the final head; both `go` jobs; both Windows shards; `integration-long` under `full-ci`.
- Owed: X-26 (D6, the old-reader workflow); the frame stage's and the agent's halves (S4); the collector's half (P4-IED-C211); the node-detector brief (X-5 to X-10, X-27); D7's §7 rows after this merges.
- Explicit exclusions: the sensor programs; the collector; M7's term in the detector; wiring; any C13 text.
- Uncertainty or safety risks: the digest must never reach disk at the node; X-5's and X-25's search legs are the check, in the node-detector brief. Agents run no Go locally (owner item 28).
- Scratch files: `d4-c1307code-*`, `d5-c1307code-*`

### P4-IED-C211 (D2, with D3 for the dialer; D6 and D3 review): C2 0.11 in the collector
- Objective and rationale: HR-24 (R6). C2 0.11 is approved (#911). The collector reports `session.telnet.sent_digest`, and dials Telnet with TCP keep-alive off (`tel-15`).
- Owner, and the reviewers: D2 owns the PR. D3 commits the dialer change in `modules/security/collector` to the branch (D3's path; C2 0.11 §6.3). D6 and D3 review together, and D2 reads D3's leg.
- Required inputs and dependencies: `docs/phase4/D2-c2-0.11-proposal.md`, all of it; D1's ruling 7655633553; `contracts/adapter`, `modules/ied/telnet` and `modules/ied/sel751` on `main`.
- Files or modules each role may modify: D2, `contracts/adapter/` (on D1's authorization here), `modules/ied/`, and `tests/fixtures/ied/`; D3, `modules/security/collector/`.
- Expected interfaces: `otsec.adapter/0.11`.
- Deliverable: one PR off `main`, branch `agent/ied-c2-011`:
  - the field and `Result.Validate`'s rules 1 to 5;
  - the transport's digest over raw octets, with the secret's slot skipped;
  - the adapter's half;
  - the collector's dialer with keep-alive off for Telnet;
  - the future-minor fixtures moved to 0.12.
- Acceptance tests: C2 0.11 §9's twelve tests, each with its control shown failing in CI; the self-check list; both `go` jobs; both Windows shards; `integration`; `integration-long` under `full-ci`.
- Owed: the node's comparison (the node-detector brief); the release rule (no release carries the node-detector merge without this one; C13 0.7 §1.4).
- Explicit exclusions: the node, the sensor, C13; any device contact. The far end in the tests is the scripted loopback or the recording simulator.
- Uncertainty or safety risks: the digest must equal what the sensor reassembles; a benign difference is a false alert. Agents run no Go locally (owner item 28).
- Scratch files: `d2-c211code-*`, `d3-c211code-*`

### P4-4-SB-S4 parts 1 and 2: amended for C13 0.7 (D4-150)
C13 0.7 was approved before S4 part 1's build started, so the ruling's item 6 applies:
- **Part 1** also builds the frame stage's half of C13 0.7: the content path, the bounds, the slot rule's digest side and the pipe 3 fields. Pipe 3's Version 3 carries B′'s flag, the first-sight kind and 0.7's fields, with no further bump. Its tests are X-11 to X-21, with SL-T25 (f)'s fuzzing of the new paths. It merges after P4-4-C13-07-CODE.
- **Part 2** also carries the agent's half (the four fields), with X-22.
- The redactor's side of CH-74 goes with S3b part (2), whichever of the two merges first carrying the shared slot function.

### P4-4-SB-S4, part 2: amended after part 1 merged (D4-150 items 3.17 and 3.19)
Part 1 merged as `d9bb6ffd` (#917). Part 2's brief above stands, with C13 0.7's amendment, and with these additions:
- **Z-20 and X-22 land in part 2** (C13 0.6 §3.6 and C13 0.7's table).
- **Z-30 lands in part 2, on D6's rig** (D4-150 item 3.17). D4 writes it, as C13 0.6 §9's row says ("D4 (S4), on D6's rig"). Its flood runs beside an IP session and a DNP3 write, with the agent reading pipe 3. N = 64 may change on its result, through D1.
- **The OSPF line, decided before part 2 merges** (D4-150 item 3.17; C13 0.6 §3.2 as D1 corrected it). The engine writes a conn line for an IP protocol C13 has no `flow` for, such as OSPF. Whether the agent maps it to a `basis: none` record or drops it is open. The same question covers the `unknown_transport` lines of Z-21's wrong-version form. D4 proposes on part 2's PR, with Z-21's lines for both as the evidence, and D1 rules there before the merge. Contract text it needs goes through D1.
- **The engine's checksum setting, decided before part 2 merges** (D4-150 item 3.21). D4 proposes the setting, with Z-21's checksum form re-run at it, and D3 reads what it does to the link. D1 rules.
- **Inherited from part 1, not part 2's to fix:** D2's N2, urgent data, is open for the next C13 minor (D4-150 item 3.16). X-24's out-of-order rate is open for D6 and D4 (D4-150 item 3.15).

### P4-D7-C1306 (D7; records-auditor first, then D3 and D6 review): C13 0.6 and C4 0.8 in the release record
- Objective and rationale: R8.7. D4-149 item 8.4. C13 0.6 and C4 0.8 merged in #909 (`9abf1e93`). Owed before any release.
- Owner, and the reviewers: D7. records-auditor reads first, then D3 and D6 review together.
- Required inputs and dependencies:
  - `docs/release.md` §7;
  - C13 0.6 §1 (its §1.4 row) on `main`;
  - #909's body and D7's 7655613250;
  - C13 0.7 §1.4 and §1.5, and C2 0.11 §7, for the release rule only.
- Files or modules each role may modify: D7, `docs/release.md` only.
- Expected interfaces: none changes.
- Deliverable: one documents-only PR off `main`, branch `agent/release-c13-06`:
  - §7.1's row for C13 0.6 and C4 0.8, naming #909's merge and its first parent;
  - §7.2's entries: C4 0.8 receivers first, the reader node, the checkpoint's move to `otsec.netcheckpoint/0.6`, and the three readers in the same merge;
  - §7.3's first-parent rule naming branch commit `719bf9de`, whose `self` is 0.6 while the hold does not yet ignore `first-sights-deferred`, so no release is built from it;
  - one sentence recording the release rule from C13 0.7 §1.4: no release carries the node-detector merge without the C2 0.11 collector merge.

  Each commit and run cited is read from GitHub.
- Acceptance tests: records-auditor's read; D3's and D6's acceptance. D6 checks every SHA and run.
- Owed: C13 0.7's rows, after P4-4-C13-07-CODE merges.
- Explicit exclusions: any other section; code; workflows; pins.
- Uncertainty or safety risks: a floor or order stated wrong makes a rollback refuse records or lose them.
- Scratch files: `d7-c1306-*`

### P4-D7-C1307 (D7; records-auditor first, then D3 and D6 review): C13 0.7 and C2 0.11 in the release record
- Objective and rationale: R8.7. #912 merged C2 0.11's collector half as `9f36bbf7`; #913 merged C13 0.7's contract half as `227c5c1f`. Each release must state its floor, order and reader node. P4-D7-C1306 named these rows as owed.
- Owner and reviewers: D7. records-auditor reads first, then D3 and D6 review together.
- Required inputs and dependencies:
  - `docs/release.md` §7 on `main`;
  - C13 0.7 §1.4 and §1.5, and C2 0.11 §7, on `main`;
  - #912's and #913's bodies;
  - D7's own review of #913 (7658661617), with its list of 14 branch commits;
  - D4-150 items 3.8 to 3.10 on the records branch.
- Files or modules each role may modify: D7, `docs/release.md` only.
- Expected interfaces: none changes.
- Deliverable: one documents-only PR off `main`, branch `agent/release-c13-07`:
  - **§7.1:** the rows for C13 0.7 and C2 0.11. The §1.5 row says "held records included".
  - **§7.2:**
    - collectors first (C2 0.11);
    - the reader node moves to `227c5c1f`, with its ancestor check;
    - the checkpoint moves to `otsec.netcheckpoint/0.7`;
    - the release rule from C13 0.7 §1.4 and C2 0.11 §7 applies to the node-detector merge when that merge lands.
  - **§7.3:** the first-parent rule names every #912 and #913 branch commit that carries control content or a half-moved state. Each SHA and run is read from GitHub.
- Acceptance tests: records-auditor's read, then D3's and D6's acceptance. D6 checks every SHA and run.
- Explicit exclusions: any other section; code; workflows; pins.
- Uncertainty or safety risks: a wrong order makes a rollback refuse records, or lose them.
- Scratch files: `d7-c1307-*`

### P4-4-SB-S4-D3TXT (D3; records-auditor first, then D6 and D4 review): D3's text for S4, before S4's pipe code merges
- Objective and rationale: C13 0.6 §3.6 (D3's 3e; T3-5) places D3's text for S4 before S4's pipe code merges. D4-150 item 3.14.3 corrects the part 1 brief, which put the text with part 2's records.
- Owner and reviewers: D3. records-auditor reads first, then D6 and D4 review together.
- Required inputs and dependencies:
  - C13 0.6 §3.6 and §3.7, and C13 0.7 CH-72 to CH-74, on `main`;
  - `docs/phase4/D3-sensor-link.md` (SL-3, SL-T25) and the AP-30 row, on `main`;
  - #917's pipe 3 Version 3 at `b37f7ba0` or later.
- Files or modules each role may modify: D3, `docs/phase4/D3-sensor-link.md` and the file that holds AP-30.
- Expected interfaces: none changes.
- Deliverable: one documents-only PR off `main`, branch `agent/security-s4-text`:
  - SL-3's "What crosses it" lists Version 3's record kinds, and its stall paragraph is updated;
  - SL-T25 (b);
  - AP-30;
  - HR-24's residual 5 gains the induced-loss cause (D3's ruling 4 note on #917).

  It merges before #917.
- Acceptance tests: records-auditor's read, then D6's and D4's acceptance.
- Explicit exclusions: code; any C13 text; any other section.
- Scratch files: `d3-s4txt-*`

### P4-4-C13-08 (D4; D1, D2, D3, D5 and D6 review): the measurement for engine-line citations, and C13 0.8's text
- Objective and rationale: R6, HR-23 and HR-24. D1's ruling 7665992939 on #921 (D4-151 item 4) adopts option A, the ring index. Its lookup rules must be fixed by a measurement before S4 part 2's PR 3 is built. The contract text it needs is written once, as C13 0.8.
- Owner and reviewers: D4. D1, D2, D3, D5 and D6 review the proposal together. records-auditor reads the proposal first.
- Required inputs and dependencies:
  - the #921 issue, its three comments and D1's ruling;
  - C13 0.4 to 0.7, with D1's corrections;
  - #920's `RingFrame` and its merged agent package;
  - `modules/telemetry/experiments/engine-stream/stream.zeek`, `modules/telemetry/experiments/engine-linux/probe.zeek` and `modules/telemetry/experiments/engine-linux/zeek-patch/resync.zeek`;
  - the GT-PCAP cases P4-4-RIG-IDX adds first (below).
  - the GT-PCAP sets.
- Files or modules each role may modify: D4, `docs/phase4/D4-c13-0.8-proposal.md` (new), and an experiment folder under `modules/telemetry/experiments/` for the measurement, with its workflow job in `d4-sensor-holder-replay.yml` and the folder added to that workflow's trigger paths (D7 reads it).
- Expected interfaces: C13 0.8, proposed. Nothing is coded in this brief.
- Deliverable:
  1. **The measurement**, `simulated`, on Zeek 9.0.1 with the project's script over GT-PCAP. It gives:
     - the engine's conn key (whether VIDs count);
     - for each C13 kind and each stream's row kind, the frame or frames a line's fields name (`ts`, `req_ts`, the segment carrying a DNP3 or Modbus function code, timer-raised rows, `snmp.log`);
     - the forms that give a five-tuple the index never holds (`0x9100`, MPLS, PPPoE, GRE, a non-first fragment);
     - U-3's two-key citation (CH-50): the request and its 129, on two keys at two times.
  2. **The C13 0.8 proposal:**
     - the index's entry and header, with the L4 payload length;
     - the lookup key, CH-53's unordered five-tuple, as the measurement settles it, and an exact-key miss, never a nearest match;
     - how the agent reads the index: the order of the stage's writes, a bounded wait, a torn entry at a file's tail, the move to file k+1, and a lookup that never stalls pipe 3;
     - each key's first 8 frames and a running count kept across rotation, compared with the engine's `orig_pkts + resp_pkts`, with any difference counted;
     - the file-safety rules (`openat` with `O_NOFOLLOW`, regular file, owner, header naming the run and `k`, the ring's disk bound);
     - a lookup bounded and retried from the file;
     - `frames_total`: "the key's frames written whole to pipe 2 in the flow's span", and the node never refuses a record or alerts on a difference from `flow.packets`;
     - the lookup rules from the measurement;
     - the "no citable frame" form, counted, with its causes;
     - the PRP sentence for copies the engine sees twice;
     - a citation across ring files k and k+1;
     - what a TCP protocol line's citation means when Zeek raised it at a later frame;
     - the no-ring rule (no index; every engine-line observation in the "no citable frame" form);
     - VID 4095 (D4-151 item 5.1);
     - rows J-1 to J-19 from D6's #921 comment, plus the rows D4 adds, each with its control, and every row run with the ring both off and on.

  PRs in order, off `main`: first the measurement (branch `agent/telemetry-c13-08-measure`), after P4-4-RIG-IDX's GT-PCAP cases merge; then the proposal (branch `agent/telemetry-c13-08`). D1's ruling 7665992939 item 2 binds as written where this brief is silent.
- Acceptance tests: the measurement's job green with its table in the step summary; the reviewers' acceptance; D1's approval.
- Owed: the code (the contract half after approval; S3b part (3)'s index writer; S4 part 2's PR 3); D6's O1 on #922 and D2's N3 on #920 in the same minor (D4-151 items 5.1 and 5.6).
- Explicit exclusions: code outside the experiment; SL-3 text (P4-4-SL3-IDX); the rig (P4-4-RIG-IDX); S3b part (3)'s index writer.
- Uncertainty or safety risks: a lookup rule that names the wrong frame cites the wrong evidence for an alert. Every rule is measured, never inferred.
- Scratch files: `d4-c1308-*`

### P4-4-SL3-IDX (D3; records-auditor first, then D6 and D4 review): SL-3 and SL-T25 (w) for the ring index
- Objective and rationale: D4-151 item 4.3. Option A adds a file the agent reads, beside each ring file. D3's draft is in its #921 comment (7665903856).
- Owner and reviewers: D3. records-auditor reads first, then D6 and D4 review together.
- Required inputs and dependencies: #921 and D1's ruling; `docs/phase4/D3-sensor-link.md`; P4-4-C13-08's proposal once it is posted. It merges after C13 0.8 is approved, or with it.
- Files or modules each role may modify: D3, `docs/phase4/D3-sensor-link.md` and `docs/threat-model.md`.
- Expected interfaces: none changes.
- Deliverable: one documents-only PR off `main`, branch `agent/security-ring-index`:
  - SL-3's new crossing, the index;
  - the file-safety rules (`openat` with `O_NOFOLLOW`, regular file, owner, header);
  - a lookup bounded and retried from the file, never stalling pipe 3;
  - SL-T25 (w), with a control for each leg;
  - the no-ring rule;
  - any threat-model row change.
- Acceptance tests: records-auditor's read, then D6's and D4's acceptance.
- Owed: D3's open items of D4-151 item 5.6 (SL-22's wipe sentence, SL-T12's leg), in the same PR or D3's next.
- Explicit exclusions: code; C13 text.
- Scratch files: `d3-sl3idx-*`

### P4-4-RIG-IDX (D6; D4 and D3 review): the rig's ring-index legs
- Objective and rationale: D4-151 item 4.3, from D6's #921 comment (7665982476). Rows J-1 to J-19 need a reader for the ring and its index, and PRP LAN B needs a second interface.
- Owner and reviewers: D6. D4 and D3 review together, D2 reviews the GT-PCAP labels, and D7 reads any workflow change.
- Required inputs and dependencies: #921 and D1's ruling; the rig (`sensor_rig`); P4-4-C13-08's proposal. The legs that read the index run once S3b part (3) writes it.
- Files or modules each role may modify: D6, `tests/integration/` (the rig and GT-PCAP), `tests/fixtures/network/gt-pcap/` (the new cases), `.github/workflows/a6-sensor-rig.yml` and `a6-gt-pcap.yml`, and in `d4-sensor-holder-replay.yml` only the rebuild step's check for a new GT-PCAP set (D4 and D7 review it).
- Expected interfaces: none changes.
- Deliverable: PRs off `main`, in order:
  1. **First, the GT-PCAP cases P4-4-C13-08's measurement needs** (D6's B2 on #923), branch `agent/verification-gt-index`, with their labels. D2 reviews the labels too (as for G1's sets, D4-143 item 1.2). A new set's hash file needs its check in `d4-sensor-holder-replay.yml`'s rebuild step, or `replay`'s guard fails: D6 adds that check in the same PR, and D4 and D7 review that workflow change. If the cases fit an existing set, they go there instead.
     - `idx-modbus-write-split` (a Modbus write split over two TCP segments);
     - `idx-dnp3-gre` (DNP3 carried in GRE);
     - `idx-udp-ip-fragments` (a UDP datagram in two IP fragments);
     - `idx-tuple-two-vlans` (one five-tuple on two VLANs);
     - any other case J-8's or J-14's list needs that GT-PCAP lacks, with ids D1 gives out on request.
  2. **Then the rig**, branch `agent/verification-rig-index`:
     - the ring and index reader;
     - the exact and rotation legs;
     - an engine pause to force `drops_decoder`;
     - a second monitoring interface for PRP LAN B;
     - the `frames_total` equals `flow.packets` assertion on every honest TCP and UDP end;
     - every leg run with the ring both off and on.
- Acceptance tests: the self-check list; each leg with a control; D4's and D3's acceptance.
- Owed: N-8 (3) and N-19 (3), with part 2's rig legs (D4-151 item 5.3); Z-30's run on the rig, with D4's leg.
- Explicit exclusions: code outside the rig.
- Scratch files: `d6-rigidx-*`

## Briefs issued under D4-160 item 5 and D4-161 (D1, 2026-12-15)

### P4-4-C13-08-CODE (D4, with D5's legs; D6, D3, D5, D2 and D7 review): C13 0.8 in code, the contract half
- Objective and rationale: HR-26 (R6). C13 0.8 is approved (#941, `bab62bca`; D4-160 item 2). Readers before writers (C13 0.8 §1.4): the node reads 0.8 before any sensor writes it.
- Owner, and the reviewers: D4 owns the PR, and D5 commits its own legs to the branch. The reviewers start together on one head, and a leg is reviewed by someone who did not write it: D6 (the contract tests and both roles' code), D3 (the parse surface and the relaxed forms), D5 (D4's part, and the reach of VID 4095 into the node), D2 (the engine-line rows' protocol reading), D7 (the rollback rules, §1.5's row).
- Required inputs and dependencies: `docs/phase4/D4-c13-0.8-proposal.md` §0, §1, §5 (CH-81), §6 (CH-82's keys), §7 (CH-83's keys), §8 (CH-84's keys), §9 (CH-85's rule head), §10 (CH-86), §11 and §12; D1's rulings listed in D4-160 item 2; D4-161. It builds on P4-4-C13-07-CODE as merged.
- Files or modules each role may modify: D4, `contracts/netobs/` (with `otsec.netbaseline`), `modules/detection/`, `modules/telemetry/sensor/agent/` (the citation's writer in `l2.go`, and in `run.go` only the heartbeat's pin below) and `docs/phase4/D4-c13-0.8-proposal.md`; D5, `platform/sensorlink/` and `platform/node/` (any reader of `Observation.Citation`, with a nil-safe accessor; the node's validators that read `vlans_seen`); a test that 0.8 moves is moved by its owner on this branch, named in the PR; the two D6 tests the checkpoint's move breaks (`tests/contract/c13_v02_records_d6_test.go`'s `CheckpointIdentifier` pin and `cc_d3_n12_d6_test.go`'s minor switch) are moved on this branch by a D6 instance D1 names at launch, other than the PR's D6 reviewer (D4-91).
- Expected interfaces: `otsec.netobs/0.8`; `otsec.netcheckpoint/0.8`; `otsec.netbaseline/0.2` for CH-86 (D4-161 item 2). C4 and C6 do not move (§1.3).
- Deliverable: one PR on a fresh branch `agent/telemetry-c13-08-code`, unwired. In one merge it moves `self`, the detector's checkpoint and `otsec.netbaseline` as CH-86 needs, with every new key refused below 0.8 by presence, the three relaxed forms of §1.2, the stored form (`*Citation` with `citation_none`), the new values refused below 0.8, the alert rule's head, CH-86 whole, and the type of `netcheckpoint.flowhigh` (D4-161 item 4):
  - **The agent's heartbeat stays at 0.7** (D4-161 item 3): its stamp and its check (`Run.Heartbeat`, `encodeHeartbeat`, `CheckStart`) are pinned to `Identifier07` until the agent PR that writes 0.8's counters and CH-84's start check, so `main` never holds a sensor that writes 0.8 without that check (§1.4).
  - **CH-86:** VID 4095 is accepted at 0.8 in `l2.vlan`, `l2.inner_vlans` and `vlans_seen`; `BaselineIdentifier` moves to `otsec.netbaseline/0.2`, and 4095 is accepted in `addresses[].vlans` at 0.2 and refused as `range` in a 0.1 document; 4095 in `endpoints[].vlans` is accepted at `otsec.netcheckpoint/0.8` and refused below it.
  - **`netcheckpoint.flowhigh`'s type, with no store write:** `half` = `flowhigh`, the fixed key names, `MaxFlowHigh`, `MaxFlowHighBytes`, `MaxFlowHighCheckpointBytes`, its validator, `TestWorstFlowHighFits` and J-47's legs that need no store.
- Acceptance tests: the §12 rows that fall to the contract half, J-27, J-46 and J-47's store-free legs among them, named in the PR, each with its control shown failing in CI; a test that the agent writes 0.7 heartbeats after `self` moves, with the control `SelfIdentifier()` restored; CH-86's legs with the controls "range widened for every minor" and "`BaselineIdentifier` left at 0.1"; the moved tests; the self-check list, with item 11's grep over every 0.7 and 0.8 C13 literal and every `otsec.netbaseline` literal.
- Owed: the proposal's lines that call #943 unmerged (§6, §9, §13.1 L-6), and its "C8" for VID 4095 (§0, §1.2, §1.4, §10, §13.2 and J-46; D4-161 item 1), label, owner and order text alike, with CH-86 stating `otsec.netbaseline/0.2`'s rules and §1.5's release row naming the identifier, are corrected in this PR (D4-160 item 4.3); §1.1's 0.8 leg once the C13 old-reader workflow exists (Q-14, D6's; D4-144 item 4.6); the `go test -race` step in `ci.yml` for J-35's concurrent leg, with the node-detector brief's PR that holds that leg, which D1 authorizes to edit `ci.yml` (D4-160 item 4.2).
- Explicit exclusions: `netcheckpoint.flowhigh`'s store write and the table's logic (after D5's C5 minor); the agent's and the stage's writers beyond the citation's form (S3b part (3), S4 part 2's PR 3); the node's HR-26 rule beyond its head (the node-detector brief); wiring.
- Uncertainty or safety risks: a relaxed form read wider than §1.2 accepts an `end` with no counts, which hides a TCP write (D6's N28, in §1.2). A VID 4095 accepted at intake before the baseline and checkpoint accept it breaks the learner's draft baseline (§1.4), so the three move in one merge.
- Scratch files: `d4-c1308code-*`
- Waiting (D4-155): no step waits longer than about 4 minutes; after the last push, report the head and end.

### P4-4-C5-FLOWHIGH (D5; D1 approves; D6 and D3 review): the C5 minor for `netcheckpoint.flowhigh`
- Objective and rationale: C13 0.8 CH-85 (5) and §13.3 (D1's ruling 7723137259). The flow-high table is a store record of its own, and the store's closed tables refuse it today.
- Owner, and the reviewers: D5. records-auditor reads the proposal first; then D6 and D3 review together; D4 reads for C13's fit. D1 approves the minor.
- Required inputs and dependencies: C13 0.8 §1.2, CH-85 (5) and §11; D5's 7723040505 (R4's (a) to (d)); `contracts/store` (`DocumentInfo.Validate`, `RemovableSeries`); `contracts/netobs/checkpoint.go`.
- Files or modules each role may modify: D5, a proposal under `docs/phase4/`, then `contracts/store/` and `platform/`.
- Expected interfaces: C5 0.10: the new series, `half` = `flowhigh`, its write under `Item3Ceiling`, a build below the merge never writing or removing it.
- Deliverable: PRs in order: (1) the C5 0.10 proposal, branch `agent/platform-c5-flowhigh`; (2) its code, merged before any node code that writes `netcheckpoint.flowhigh`.
- Acceptance tests: the code PR's rules each with a control shown failing in CI; the self-check list, item 11's grep over every C5 literal moved.
- Owed: the node's code that writes the record (the node-detector brief).
- Explicit exclusions: C13 text; the flow-high table's logic; VID 4095 (D4-161).
- Uncertainty or safety risks: a series the store refuses fails closed at restart (re-alert), never silent.
- Scratch files: `d5-flowhigh-*`
- Waiting (D4-155): as the template.

### P4-4-HR26-ROW2 (D3; records-auditor, then D6 and D4 review): HR-26's row after C13 0.8 and #943
- Objective and rationale: D4-160 item 4.4. The owner sees HR-26's residual list in its row at the gate (D4-159 item 2.4).
- Owner, and the reviewers: D3. records-auditor reads first, then D6 and D4 review together.
- Required inputs and dependencies: D4-160 item 4.4 and each comment it cites; C13 0.8 §9 and §13; #943's labels on `main`.
- Files or modules each role may modify: D3, `docs/threat-model.md`.
- Expected interfaces: none changes.
- Deliverable: one documents-only PR off `main`, branch `agent/security-hr26-row2`, with every update D4-160 item 4.4 lists.
- Acceptance tests: records-auditor's read, then D6's and D4's acceptance.
- Owed: P4-4-SL3-IDX follows, as D3's next task (D4-160 item 5.2).
- Explicit exclusions: code; C13 text; any change to the residual list beyond D1's rulings (a case joins it only by D1's ruling, D4-159 item 2.4).
- Scratch files: `d3-hr26row2-*`
- Waiting (D4-155): as the template.

### P4-4-HR26-SCRIPT (D4; D6 and D2 review, D7 reads any workflow change): `hr26.zeek` and its reader after C13 0.8
- Objective and rationale: D4-160 item 4.3. A rerun of `d4-hr26-measure` must measure C13 0.8's rule, not the earlier model.
- Owner, and the reviewers: D4. D6 and D2 review together; D7 reads any workflow change.
- Required inputs and dependencies: C13 0.8 §6 (CH-82's spaces, the `ref_end` rule and (ii)'s refinement); D4's 7722680824 item 5; D3's N3 on #943 (7722704520); set `hr26` on `main`. It follows P4-4-C13-08-CODE (one D4 at a time).
- Files or modules each role may modify: D4, `modules/telemetry/experiments/engine-hr26/` and, by D1's authorization here, the measure step of `.github/workflows/d4-hr26-measure.yml`.
- Expected interfaces: none changes.
- Deliverable: one PR off `main`, branch `agent/telemetry-hr26-script`, with all three changes in its first push: `hr26.zeek` takes the `ref_end` rule and (ii)'s refinement; `hr26_read.py` reads `write` when `hides` is `none`; `measure.sh` computes its capture count from the set.
- Acceptance tests: for each session the script records the reading without each rule beside the reading with it (the unrefined (ii) beside the refined; `ref_end` reset beside `ref_end` kept, as J-31 asks), so the PR's own run shows each control against its label, `hr26-honest-reconnect-synack-lost` and `hr26-second-syn-old-end` among them; the self-check list. A rerun after merge is D1's to dispatch.
- Explicit exclusions: the sensor's code; labels.
- Scratch files: `d4-hr26script-*`
- Waiting (D4-155): as the template.

### P4-4-GT-HR26C (D6; D2, D3 and D4 review): the cases C13 0.8 names
- Objective and rationale: D4-160 item 4.5. J-8 needs `idx-reversed-originator` before S4 part 2's PR 3; HR-26's closing run needs the rest.
- Owner, and the reviewers: D6. D2 reviews the labels and the TCP; D3 and D4 review together.
- Required inputs and dependencies: C13 0.8 §6, §7, §9, §12 (J-8, J-31, J-33, J-37) and §13.1 (L-6); D1's rulings 7722049599 item 13 and 7722657133; D2's 7722724701 N1(b), the basis of `hr26-reuse-isn-above-old-end` (`inference`; the proposal does not name it); set `hr26` and its tests on `main`.
- Files or modules each role may modify: D6, `tests/integration/gt_pcap/` and `tests/fixtures/network/gt-pcap/`; in `d4-sensor-holder-replay.yml`, only the rebuild step's check for a new set (D4 and D7 read it).
- Expected interfaces: none changes.
- Deliverable: PRs off `main`, in order: (1) `idx-reversed-originator`, branch `agent/verification-gt-idx-rev`; (2) `hr26-reconnect-synless-side`, `hr26-reuse-isn-below-old-end`, `hr26-reuse-isn-above-old-end`, `hr26-honest-bulk-loss-beyond-tap`, `hr26-honest-fragmented-tcp` and `hr26-modbus-moved-port-write`, branch `agent/verification-gt-hr26c`, each labelled by C13 0.8's text where it names the case, with its basis stated.
- Acceptance tests: the self-check list; each new test with a control; `a6-gt-pcap` green; the pins of D1's residual list and the `SILENT` set unchanged unless D1 rules.
- Delivered: the engine's measured readings, #970 (D4-165 item 2), with `hides` settled only as D4-165 item 2.4 rules. The stage's labels stay `desk` until a run of the frame stage reads them (D4-164 item 3.2).
- Explicit exclusions: the rig's legs (P4-4-RIG-IDX); relabels of existing cases.
- Scratch files: `d6-hr26c-*`
- Waiting (D4-155): as the template.

## Briefs issued under D4-165 item 4.1 (D1, 2026-12-15)

### P4-4-SB-S3b-23 (D4; D3 first, then D6 and D2 review; D7 reads the release rows): S3b parts (2) and (3), the redactor, then the ring and its index writer
- Objective and rationale: R6, AP-30, AP-33, HR-24 and HR-26. Part 1 (#891) built the overlap records. P4-4-SB-S3b's other deliverables are not built: redaction by position failing closed, the site build's refusal of a slot that is off, and the ring. The ring holds only redacted bytes (SL-22), so part (2) merges first. The index writer merges before S4 part 2's PR 3 (C13 0.8 §1.4).
- Owner, and the reviewers: D4. D3 reads each PR first (redaction, the fuzz target, the files the agent opens). D6 and D2 then review together on the same head. D7 reads any change to the frame stage's build and the ring's sizing.
- Required inputs and dependencies:
  - P4-4-SB-S3b above: its acceptance tests, exclusions and risks stand, except where this brief changes them;
  - D4-146 items 3.2 and 3.5 (Q2's redaction rules; D2's FTP points) and item 4.5 (the `secret-*` work);
  - D4-146 item 4.3 (C13 §3.2's `slot-not-placed`, widened through P4-4-CH53-COR);
  - D4-150 item 3.13.2 (the first sight's hash over redacted bytes replaces the `0x2A` stand-in in `frames/l2.go`);
  - the redactor's side of CH-74 (P4-4-SB-S4 parts 1 and 2, amended for C13 0.7: the shared slot function);
  - C13 0.8 §2 (CH-78), §5 (CH-81's `no-ring` and `index-refused`) and §11, as coded in #952;
  - D4-162 item 3.1 part 1, with D4-164 item 2 (pipe 3's `KindL2` words 11 to 14; the kept condition);
  - SL-3, SL-22, SL-T15 and SL-T25 in `docs/phase4/D3-sensor-link.md`, as amended under P4-4-SL3-IDX and D4-162;
  - G1's `secret-*` sets on `main`.
- Files or modules each role may modify:
  - D4: `modules/telemetry/sensor/frames/`, `modules/telemetry/sensor/internal/pipe3/` (D3 reviews it), `cmd/otsec-sensor-frames/`, and the frame stage's mutant list in `.github/workflows/d4-sensor-holder-replay.yml`.
  - D6: its rig legs in `tests/integration/sensor_rig/`, and new `secret-*` cases, on a paired PR by a D6 instance D1 names.
  - D7: `docs/release.md`.
- Expected interfaces: C13 0.8 as coded. Pipe 3 Version 3; words 11 to 14 of `KindL2` are reserved today. If they need a version bump, D4 says so on the PR and D1 rules.
- Deliverable: two PRs off `main`, in order.
  1. **Part (2), the redactor**, branch `agent/telemetry-sensor-frames-s3b2`. It builds:
     - redaction by position, failing closed, with Q2's coverage and §3.2's `slot-not-placed` as widened;
     - the shared slot function, with CH-74's digest side;
     - the first sight's hash over the redacted bytes, in place of the stand-in;
     - the site build's refusal of a slot that is off.
  2. **Part (3), the ring and its index writer**, branch `agent/telemetry-sensor-frames-s3b3`, after part (2) merges. It builds:
     - the ring files and their index (CH-78 §2.1 to §2.5): the header and entries as §2.3 proposes, or a layout D4 states on the PR;
     - files named from the `run_id` and `k`;
     - deletion order: the index file first, then the ring file;
     - the `index_write_failed` count;
     - at `ring_bytes` 0: no ring and no index, and a start removes earlier runs' files;
     - pipe 3's `KindL2` words 11 to 14, carrying `k`, `n` and the ring offset;
     - in the same pipe 3 change, the redactor's refusal and cover counts (D4-168 item 5.6), with a test that a refusal and a cover each raise theirs.

     D4 states on the PR the ring file's format, with its per-record cost (§2.4), and what a start with the ring on does with earlier runs' files (§2.5 leaves this to this brief). D3 reads both, and D1 rules before the merge.
- Acceptance tests:
  - from P4-4-SB-S3b: the redaction fuzz target and its property; its SL-T25 rows; G-2's site-build half; SL-T15's build check;
  - J-1's writer controls (a hash taken before redaction; an entry skipped; index `k` paired with ring file `k+1`), run on a `secret-*` case, so that the redaction lists are not empty;
  - the disk bound: the ring and its index together stay at or under `ring_bytes` (§2.4), with J-12's control "the index not counted";
  - the write order: a crash between a frame and its entry leaves no citation to the frame (J-29's stage half);
  - the deletion order: the index first, with the control "the ring file deleted first";
  - `index_write_failed`: on ENOSPC or EIO the count rises, the stage keeps running and no entry is written; controls "the stage stops" and "the entry written anyway";
  - a start at `ring_bytes` 0 removes earlier runs' files only by the ring directory's own names, through the held directory descriptor, following no link; controls "a file left behind" and "a symbolic link followed out of the directory";
  - the header's `run_id` and `k` (§2.3);
  - J-24's stage half, run with the ring both off and on;
  - `stage_frame` strictly rising across files;
  - every test with its control shown failing in CI, and the self-check list;
  - `replay` and `a6-sensor-rig` with 0 unknown; `a6-gt-pcap` when a GT-PCAP path is touched; both `go` jobs and both Windows shards; `integration-long` under `full-ci`.
- Owed:
  - the agent's reader of the index (S4 part 2's PR 3);
  - D6's ring-index legs (P4-4-RIG-IDX);
  - D7's release rows: the index writer, and its sizing with D5 (D4-164 item 3.4).
- Explicit exclusions:
  - the agent;
  - any C13 text, which goes into D4's records PR (D4-165 item 4.2);
  - CH-83's (vii) and the `assets` line (S4 part 2, below);
  - wiring;
  - any device;
  - the owner's PC for privileged legs.
- Uncertainty or safety risks:
  - redaction that fails open forwards credentials;
  - the ring holds frames: its site default stays 0 (O-11);
  - a flood of small frames is a retention lever the sender holds (CH-78 §2.4).
- Scratch files: `d4-s3b23-*`
- Waiting (D4-155): as the template.

### P4-4-SB-S4, part 2: amended for C13 0.8 (D4-165)
Part 2's brief stands, with its amendments above, and with these additions. The reviewers stay D6, D2 and D3.
- **PR 3, the mapping with frame citations**, merges after S3b part (3), on D4-151 item 4.4 and D4-152 items 3.4 and 5.2. It stays unwired, and writes no HR-26 count (C13 0.8 §1.4). It builds:
  - CH-79 to CH-81;
  - `L2` forms the citation from `KindL2`'s words 11 to 14, never from `ring.Frame` (D4-162 item 3.1 part 1);
  - the J-row with the control "a rule that reads `first_sight`";
  - the reserved share of lookups for layer-2 records (its unit as C13 0.9 states it, D4-164 item 2.5);
  - the three cause counters and the kept condition's own counter, in the agent's local status (D4-164 items 2.1 to 2.4);
  - Z-30 whole (D4-152 item 1.4).
  - **No HR-26 count.** PR 3 writes no CH-82 key on any `end`, with a test that fails if one is written. CH-82's keys move to the later PR, after the count-row script's brief (D4-164 item 3.3).
  - **PR 3's acceptance tests** (C13 0.8 §12): J-2 to J-7; J-20 to J-23; J-24's agent half; J-26; J-29's lookup legs; the `first_sight` J-row. Each control is killed in the workflow's mutant steps.
- **A later PR** builds the rest:
  - CH-82's count keys and the agent's 0.8 heartbeat counters, with CH-84's start check, after the count-row script's brief (D4-164 item 3.3); the heartbeat stays at 0.7 until then (D4-161 item 3);
  - the frame stage's (vii) (CH-83), with the `assets` reader and the `config_digest` line (D4-164 item 3.4). Pipe 3's layout for its records is proposed on the PR, and D3 reads it.
  - its acceptance tests: J-34, with the control "the agent writing 0 by default", and J-45's `DegradesIP` twin.
- **Before part 2's last PR merges:** D4-150 items 3.17 and 3.21, and D4-151 item 5.6.
- **Not in part 2:** the node's rules, including HR-27's interim rule (the node-detector brief); C13 text (D4's records PR).

## Briefs issued under D4-165 item 4.3 (D1, 2026-12-15, D4-167)

### P4-4-GT-HR26D (D6; D2, D3 and D4 review): the two drifting-`ref_end` forms, the moved port's `decoy` key and `weird=none`
- Objective and rationale: D4-165 item 3.3. HR-26's closing run needs every form that D4-164 item 3.1 part (1) names. A sender chooses both of them.
- Owner, and the reviewers: D6. D2 reviews the labels and the TCP; D3 and D4 review together with D2.
- Required inputs and dependencies: D4-165 items 2.5 and 3.3; D4-164 item 3.1 part (1); D2's N1 on #958 (7729563745) and D1's ruling there (7729570494); D3's N3 on #966 (7734301694); C13 0.8 §6 (CH-82's `ref_end` rule) and L-6; `RESULTS-24.md`, disagreements 4 and 5; set `hr26`, its `SOURCE.md` and its tests on `main`. Nothing in D4's queue blocks it.
- Files or modules each role may modify: D6, `tests/integration/gt_pcap/` and `tests/fixtures/network/gt-pcap/`. A check elsewhere that counts the set's captures is named on the PR, and D1 authorizes the line.
- Expected interfaces: none changes.
- Deliverable: one PR off `main`, branch `agent/verification-gt-hr26d`:
  - `hr26-far-ahead-junk-restart`: a far-ahead junk segment before a SYN restart moves `cur_end`;
  - `hr26-decoy-moves-ref-end`: dropped decoy data moves `ref_end`;
  - the `decoy` key of `hr26-modbus-moved-port-write`'s Modbus session in a corrected form, stated in `SOURCE.md`;
  - a statement in `SOURCE.md` of what the `weird` key's `none` means.
- Acceptance tests: the self-check list; each new or changed test with a control shown failing; every key of a new label with its basis, none `measured`:
  - (ii): C13 0.8 §6's text, not `hr26.zeek`;
  - (i) and `tunnel_changed`: the engine's source at v9.0.1;
  - the stage: C13 0.8 §7's text and the capture's bytes. The next `d4-hr26-measure` run does not read it;
  - `hides`: the capture's bytes and the engine's source.

  The stage label is derived first and never chosen to fit a pin (D4-159 item 2.4). If it puts a case at `not-shown` or `alert-or-not-shown`, the PR leaves the residual pin red, names the case, and does not merge before D1 rules on the list. A case joins `UNSEEN` only where its counts read 0 and its derived stage reads `clean`. `a6-gt-pcap` green, but for that pin while D1's ruling is owed; `SILENT` unchanged unless D1 rules.
- Owed: the engine's readings of the two cases, by the next `d4-hr26-measure` run (P4-4-HR26-HIDES).
- Explicit exclusions: D4-164 item 3.1 parts (2) to (5); relabels other than the two above; the rig's legs.
- Uncertainty or safety risks: the engine's reading of either form is not known. A label says so, and does not guess it.
- Scratch files: `d6-hr26d-*`
- Waiting (D4-155): as the template.

### P4-4-HR26-HIDES (D4; D6 and D2 review, D7 reads the workflow): `hides` read past the hidden frame's time
- Objective and rationale: D4-165 item 3.1. The harness reads a function code only at the hidden frame's timestamp, so it misses a write the engine delivers later. D1 rules on (ii-B) only after this reading (D4-166 item 4.2, as D4-169 item 2.2 changes it).
- Owner, and the reviewers: D4. D6 and D2 review together; D7 reads the workflow change.
- Required inputs and dependencies: `RESULTS-24.md`, Limits and open question 1; D4-165 items 2.4 and 3.1; set `hr26` on `main`. It runs after the S3b and S4 work that D4-166 item 5.2 puts first, and after D4's records PR (D4-165 item 4.2), unless D1 says otherwise (one D4 at a time); P4-4-GT-HR26E (#980) and P4-4-GT-HR26F (#984) are merged, so that one run reads every case.
- Files or modules each role may modify: D4, `modules/telemetry/experiments/engine-hr26/`, `modules/telemetry/experiments/engine-linux/in-container.sh` (for the F configuration only: no other configuration or engine in it changes by a byte, 7763661772) and, by D1's authorization here, `.github/workflows/d4-hr26-measure.yml`.
- Expected interfaces: none changes.
- Deliverable: one PR off `main`, branch `agent/telemetry-hr26-hides`:
  - `hr26_read.py` reads `hides` over a window, and prints the old exact-time reading beside it. The window starts at the hidden frame's time. It ends just before the next frame in the capture in which the label's writer sends a PDU with the same function code, or at the session's end. A row at that next frame's own time is outside it;
  - a row counts only if the label's writer sent it, matched by address and port and never by `is_orig`, and for Modbus only if it is a request from that side;
  - where the reader cannot tell who sent a row (an inverted orientation, HR-27, or a row with no direction), it prints "not settled". Where the engine attached no analyzer to the session (port 15020, HR-22; `hr26-reconnect-synless-side`'s Modbus session), it prints "no analyzer: not settled", never "no";
  - on `decoy_reader=decode-as` the reader prints "not the engine's reader (decode-as)", never "no"; it prints a label with no `weird` key apart from `weird=none`;
  - "no analyzer" is judged on the engine connection that carries the write, not on the flow's key: these sessions have two connections on one key;
  - `hr26.zeek` carries three readings of `ref_end` side by side, as D4-168 item 4 gives them, and a variant with the 2^20 window removed;
  - the owed reading of D4-169 item 8.3, and the case D6 builds there;
  - the three bad-checksum cases of #984 (`hr26-idle-cut-bad-checksum-first`, `hr26-idle-cut-same-microsecond` and `hr26-idle-cut-same-microsecond-ipv4`) read at `ignore_checksums=F` and at `-C`. That needs an F configuration in `in-container.sh` and `hr26_read.py`, a table per setting, and the workflow change that goes with them (D4-171 item 2). Every table names the run's `ignore_checksums`, and the labels are F's;
  - the workflow uploads, for both builds and every capture, the probe log, and `modbus.log` where the engine writes one; the header comment says so.
- Acceptance tests: the self-check list; tests on made logs, each with its control:
  - a write one frame late;
  - a write after the window;
  - the next write taken for the hidden one;
  - the hidden write delivered in the same event as the next write, which reads "no", the safe direction;
  - the device's answer echoing the function code inside the window, with the control "the sender's filter removed", which reads "yes";
  - an inverted orientation, and a session with no analyzer;
  - no function row at all on a session with its analyzer;
  - the reader's columns for the three `ref_end` readings.

  The readings themselves are computed in `hr26.zeek`, so a made log does not test them. They are tested on captures, through both builds, against the values that `SOURCE.md` states before the run. `hr26-far-ahead-no-payload`, `hr26-far-syn-restart` and `hr26-forged-syn-before-handshake` tell the three apart. The record gives each reading over the whole set: every honest session above 0, and every attack session that loses a count today's rule gives.

  Also: the S8 table and the overflow totals are read again, not copied from `RESULTS-24.md` (the decoy case adds rows on the patched build); where the decoy and the write share a function code, the reader prints "not settled" and never yes or no; no reading moves a label.
- Owed: the run on `main` after the merge, which D1 dispatches, and its record by D4.
- Explicit exclusions: labels; the sensor's code; comparing a value or octets, which those "not settled" sessions still need.
- Uncertainty or safety risks: a false "delivered" weakens HR-26, since it feeds D1's ruling on (ii-B). The window can take the device's answer, or a later honest write, for the hidden one. The sender's filter and the window's end are there for that, and the tests show both.
- Scratch files: `d4-hr26hides-*`
- Waiting (D4-155): as the template.

## Brief issued under D4-168 item 3 (D1, 2026-12-16)

### P4-4-GT-HR26E (D6; D2, D3 and D4 review): the three open forms that switch off (ii)
- Objective and rationale: D4-168 item 3. By `desk`, two of these forms hide a write while every count reads 0 and the stage's record reads `clean`; only the engine connection that the record does not join reads `midstream`. HR-26's closing run cannot be pinned without them.
- Owner, and the reviewers: D6. D2 reviews the labels and the TCP; D3 and D4 review together with D2.
- Required inputs and dependencies: D4-168 items 2 to 4; D6's 7752346898 and 7752409208 (the far-SYN table), D3's 7752375867 and D4's 7752086518 N4, all on #977; D1's 7752358420; C13 0.8 §6 and §7; `hr26.zeek`; set `hr26` on `main`, with #976.
- Files or modules each role may modify: D6, `tests/integration/gt_pcap/` and `tests/fixtures/network/gt-pcap/`.
- Expected interfaces: none changes.
- Deliverable: one PR off `main`, branch `agent/verification-gt-hr26e`, DNP3 and Modbus for each:
  - `hr26-far-ahead-no-payload`;
  - `hr26-far-syn-restart`;
  - `hr26-idle-expired-restart`, with the engine's timeout read from its source and cited;
  - `hr26-forged-syn-before-handshake` (D4-168 item 4.3). If the PR gets too large with it, D6 says so and D1 briefs it apart;
  - if the bytes allow, the far FIN from one address with a bare ACK from the other, as a variant named on the PR. D1 gives its id.
- Acceptance tests: as P4-4-GT-HR26D's (each key's basis, the stage label derived first, the pins); the (ii) key follows today's rule (D4-168 item 4), not another reading of §6's words; the expected (ii) under the other two readings is stated in `SOURCE.md` as `desk`, and sets no key; the self-check list; `a6-gt-pcap` green.
  - A case that reads `clean` at the stage with every count at 0 joins `UNSEEN`, and keeps HR-26's closing condition red.
  - A case that reads `not-shown` leaves the residual pin red until D1 rules.
- Owed: the engine's readings, by P4-4-HR26-HIDES' run.
- Explicit exclusions: any change to the `ref_end` rule; `hr26.zeek`; other relabels.
- Uncertainty or safety risks: which engine connection the stage's record joins is not settled. The label says so.
- Scratch files: `d6-hr26e-*`
- Waiting (D4-155): as the template.

## Brief issued under D4-170 item 3 (D1, 2026-12-16)

### P4-4-GT-HR26F (D6; D2, D3 and D4 review): the quiet forms' late write, the three decoys and the forged-ISN restart
- Objective and rationale: D4-170 items 2 and 3. After a quiet spell the stage's record and the engine's new connection join, and the session reads `clean`. These forms show how far that reaches, and which of them pass the idle-cut rule of D4-169 item 4. They are owed before the stage run that reads that rule, before P4-4-HR26-HIDES' run for the forged-ISN restart, and before HR-26's closing run is pinned.
- Owner, and the reviewers: D6. D2 reviews the labels and the TCP; D3 and D4 review together with D2.
- Required inputs and dependencies: D4-169 items 2, 4 and 8.3; D4-170; D4's 7757505554 (Answer 2) on #980; D6's 7759743880 on #981, 7759845563 on #982 and 7759972541 on #983; D4-150 item 3.21 (the engine's checksum setting, not ruled); D2's 7754526664 on #980; HR-26's row; CH-53 (C13 0.3) and C13 0.8 §7; `frames/overlap.go`; set `hr26` on `main`.
- Files or modules each role may modify: D6, `tests/integration/gt_pcap/` and `tests/fixtures/network/gt-pcap/`.
- Expected interfaces: none changes.
- Deliverable: one PR off `main`, branch `agent/verification-gt-hr26f`, DNP3 and Modbus for each:
  - `hr26-idle-cut-late-write`: 90 s of quiet; then M's far ACK or the restart SYN, which opens the new portion; then dropped frames with no payload, a good checksum and less than `flow_idle_s` between any two, so that neither program cuts again; then the write, later than twice `flow_idle_s` after the last honest frame;
  - `hr26-idle-cut-device-first`: after the spell, a device frame in sequence that draws no answer from M (a bare ACK, not a keep-alive probe); in a later microsecond M's far ACK; then the write;
  - `hr26-idle-cut-same-microsecond`: an in-sequence frame with a bad checksum and then the restart SYN, both from M's address and in one microsecond; then the write;
  - `hr26-idle-cut-bad-checksum-first`: the device's frame, then an in-sequence frame with a bad checksum from M's address, then M's far ACK, in three separate microseconds; then the write;
  - the bad-checksum frames carry no payload;
  - `hr26-forged-isn-restart`: the forged SYNs before the handshake, as in `hr26-forged-syn-before-handshake`, and a restart SYN that carries the forged ISN;
  - `hr26/SOURCE.md`'s Limits entry on the idle-cut forms corrected to D4-170 item 2: the window, three decoy forms and not two, and the exposure;
  - three honest cases for the idle-cut rule: `hr26-honest-poll-after-idle-cut` (a poll after 90 s), `hr26-honest-keepalive-after-idle-cut` (a device keep-alive as the first frame) and `hr26-honest-retransmit-after-idle-cut` (a retransmission as the first frame after 60 s or more, the cost D4 expects).
- Acceptance tests: as P4-4-GT-HR26E's, with #980's frame-derived join test extended to every new case; each key's basis stated, and the stage label derived first from CH-53's text; the self-check list; `a6-gt-pcap` green.
  - **The checksum setting.** The two bad-checksum cases' labels are derived at `ignore_checksums=F`, and say so. `SOURCE.md` states, before any run, what each reads at `-C`, and sets no key by it. The good-checksum tests admit only the frame a label names, with a control that any other bad checksum fails. The join model treats that frame as the stage's only.
  - **The idle-cut rule's expected outcome,** as a frame-derived check that sets no label key (`desk`): the rule marks `late-write`, `device-first`, `same-microsecond` and the honest retransmission; it passes `bad-checksum-first` and the other two honest cases. Two weaker rules are its controls: one judged per key misses `device-first`, and one without the microsecond clause misses `same-microsecond`. If the bytes disagree, D6 says so on the PR.
  - An attack session that reads `clean` with every count at 0 joins `UNSEEN` by D1's ruling on the PR, and keeps HR-26's closing condition red. One that reads `not-shown` leaves the residual pin red until D1 rules, and one that reads `none` leaves the `SILENT` pin red.
  - An honest session that raises an outcome joins `FALSE_POSITIVES` with its cause, by D1's ruling.
- Owed: the engine's readings, by P4-4-HR26-HIDES' run, the two bad-checksum cases at F and at `-C`; the stage's, by the stage run D1 briefs after it.
- Explicit exclusions: the idle-cut rule's code or token; the `ref_end` rule; `hr26.zeek`; the `secret-*` cases (D4-169 item 8.4, a later brief); other relabels.
- Uncertainty or safety risks: how the engine takes a side's start from its first frame is `inference` (D4). So are the side it takes as originator when the device's frame opens the connection, and what it does with a bad-checksum frame on a key with no connection. D6 reads these in the v9.0.1 source and cites them, or the labels say `inference`.
- Scratch files: `d6-hr26f-*`
- Waiting (D4-155): as the template.

## Brief issued under D4-171 item 4 (D1, 2026-12-16)

Done: merged as #989 (D4-171 item 1.7).

### HR25-B3-F (D4; D6 and D3 review): the campaign's values, and the smoke workflow removed
- Objective and rationale: D4-158 item 1.1 and D4-171 item 4. The second smoke run met all seven conditions, so the campaign's constants now rest on two measured runs, and the smoke workflow has no further use.
- Owner, and the reviewers: D4. A D6 instance and D3 review together.
- Required inputs and dependencies: D6's reading, 7770755561 (sections 2 and 5), and D1's ruling, 7770774942, both on #823; #988 merged first.
- Files or modules each role may modify: D4, `modules/telemetry/experiments/engine-linux/zeek-patch/fuzz/` and its tests; by D1's authorization here, `.github/workflows/d4-zeek-dnp3-hr25-fuzz-smoke.yml` (removal).
- Expected interfaces: none changes.
- Deliverable: one PR off `main`, branch `agent/telemetry-hr25-b3f`:
  - `hr25_fuzz.env`: `HR25_FUZZ_BUILD_MINUTES=162`, `HR25_FUZZ_PACK_MINUTES=15` and `HR25_FUZZ_SETUP_MINUTES=15` stay. The comments name runs 49740815328 and 49767196633, and say that 162 is the slower of two measured runs;
  - the smoke workflow removed, with its layout and time tests and the two constants only it uses, `HR25_FUZZ_LEAK_BUILD_MINUTES` and `HR25_FUZZ_SMOKE_ONLY_MINUTES`;
  - the script's `build-leak`, `bit7-control` and `lsan-control` modes and their tests kept;
  - comments that call the smoke workflow present corrected, and `hr25_judge.py`'s docstring, which still quotes row `cov-delete`'s old words.
- Acceptance tests: the self-check list; `test_hr25_fuzz.py` green; the campaign's layout and time tests and their controls unchanged and green; no other file names the removed workflow or constants as present.
- Owed: the campaign, which D1 dispatches after the merge and after telling the owner (D4-169 item 5). A D6 instance judges it, with the reading rule of D4-171 item 3.
- Explicit exclusions: any pin, pad, seed-pass bound or campaign setting; `HR25_FUZZ_SECONDS`; the campaign workflow; why C2A runs fewer inputs (D4-171 item 4.4).
- Uncertainty or safety risks: the campaign may be the first run on two different hosts, so the first real use of #987's comparison.
- Scratch files: `d4-hr25b3f-*`
- Waiting (D4-155): as the template.
