"""HR-25's sanitizer fuzz run: the gap-flag check, the coverage condition and
the summary (brief HR25-B3; docs/phase4/D4-hr25-design.md, section 5; the
fuzz- and cov- rows of tests/integration/gt_pcap/resync-conditions.tsv).
HR-23's fuzz_judge.py is a separate file and unchanged; this reuses its
`flags` check and its lcov reader as they are.

Disclosure (HR-23 design section 4.6; owner items 18 and 20). This is the
only part of the run whose output is printed. It reads the private files
hr25_fuzz.sh keeps on the runner and writes only fixed words, counts and the
pinned hashes: never a log line, an input, an artifact's name or a report's
kind. test_hr25_fuzz.py feeds it logs that hold a sanitizer trace and an
input, and checks that neither reaches its output.

The builds: c1p (unpatched), c2 (option (i) alone), c2a ((i) with A). The
targets: dnp3_tcp and dnp3_udp.

`bit7 F SEEDS RESYNC HARNESS` (row fuzz-bit7): reads the gap mask from the
harness patch's own line (`rval.gap = begin[0] & 0x80;`) and checks every
converted input in SEEDS: no input from Zeek's dnp3_tcp corpus, the
malformed set or the HR-23 cases sets the mask on any chunk; and in each
dnp3-resync-* input the chunks that set it are exactly the holes that the
case's own label file in RESYNC (resync_cases.py's, the gap rows) gives for
that flow, by end and length. Writes F/bit7 (`ok` or `failed`), prints one
line of counts, the inputs refused from Zeek's corpus among them, and exits
1 on a failure, which stops the job.

`bit7-control F SEEDS RESYNC HARNESS` (the second smoke run's control, design 5,
T12; no workflow runs it now): the same check with a harness that reads another bit; exits 0 only
when it refuses and some of the inputs it refuses are from Zeek's corpus,
so that the refusal is shown on Zeek's seeds and not only on the
dnp3-resync-* inputs whose labels no longer match (D6's N3 on #823).

`coverage F DNP3CC PATCHSHA` (rows cov-*): reads F/private/cov-<target>/
lcov.info and branches.json, written by llvm-cov from C2A's final corpus of
each target (the lcov export, and the JSON export limited to DNP3.cc), and
DNP3CC, the DNP3.cc C2A compiled; checks the site map below against them;
writes F/coverage.tsv and prints nothing. The site map (row cov-where) names
each site by function and by the text of its line (and, where a site is an
arm, the line it is weighed against), with the line number it has in DNP3.cc
with option (i)'s and A's patches at PATCH_SHA (build.env's
HR25_PATCH_SHA256). It counts as reviewed only while its SHA-256 equals
hr25_fuzz.env's HR25_FUZZ_SITEMAP_SHA256, which D6 reviews with it. A map
that is not reviewed, made at another patch, or whose line does not resolve
to its number in DNP3CC, gives `unknown`. Kinds of site:
- `hit`: the line ran (its count is 1 or more);
- `more`: the line ran more often than the line it is weighed against: an
  arm with no line of its own (an `if` with no `else`, or a call made from
  more places than the one named);
- `both`: the named condition was taken both ways: the JSON export's
  branch entry whose line is the site's and whose column is where the
  condition's text starts in that line (D1's ruling on D6's B2 on #823,
  option (i); no order of entries is assumed). Unless exactly one entry
  matches, or when the export is missing or unreadable, the site reads
  `unknown`, and so does its condition when no other site of it is `no`;
- `not` (row cov-not): the line did not run. A reach fails the run.
Each condition is judged on each target its row names. Row cov-delete is
judged from the replays of its seeds on C2A (F/private/delete.tsv): each
target holds HR25_FUZZ_DELETE_SEEDS of them, converted, every replay exited
0, and the lcov of that target's replays' merged profiles
(F/private/del-<target>/lcov.info) shows the remake site, cov-drop's
`remake`, run (D6's finding on #823, option (i); D1's ruling 7669590487,
item 7); with no such file, or a site map that is not `ok`, it is `no`. Row
cov-left (fragment_limit) is stated, never counted.

`summary F` prints the run's result as Markdown. The verdict:
- `unknown` when the build's hand-over was refused or did not run
  (F/handover-build, and in the smoke runs F/handover-leak, not `ok`; D6's L1 to
  L3 on #823), or when the bit-7 check failed or did not run (no campaign
  ran, item (g));
- `fail` when a report is against A (it reproduces on C2A and not on C2,
  item (a)), when a report is against (i) (it reproduces on C2 and not on
  C1p, item (b): also a finding against HR-23's shipped patch), or when a
  cov-not site was reached (item (d));
- `unknown` when a campaign left no result, stopped on a report before its
  pinned time (item (e)), a report left no input or was not replayed, an
  input does not reproduce on its own build, a coverage replay or a
  cov-delete seed's replay on C2A exited non-zero or left no exit code, the
  site map is not reviewed or does not resolve (item (f)), any coverage
  condition is `no`, a campaign's seed pass did not end within
  HR25_FUZZ_SEED_PASS_SECONDS of its fuzzer's start (a log with no INITED
  line counts; D6's ruling on #823, section 2(c)), or the kernel's log shows
  an OOM kill in a campaign step or could not be read;
- `pass` otherwise.
The classes of a replayed input, by which builds it reproduces on (its own
first): `unknown` (not on its own build; on none of the three among them);
`against-a` (C2A and not C2); `against-i` (C2 and not C1p, and not
against-a); `stock` (all three); `stock-not-a` (C1p and C2, not C2A);
`c1p-only`. The last three are counted, never netted out, and held for the
owner's disclosure decision (item (c)). A report against A that also
reproduces on C1p is held likewise, and counted on its own line (D6's B1 on
#823). The campaigns' rows are printed only when every campaign has a
result, every cov-delete seed's replay on C2A exited 0 (D3's B2 on #823:
such a replay that exits non-zero is a report, and the coverage conditions
would show its target), every report was replayed alone on the three
builds, and every report is against A alone: on C2A and on neither C2 nor
C1p (HR-23 design 4.6, "against the patch alone"); otherwise every row is
withheld and the totals printed. The coverage conditions are printed only
when the rows are and every coverage replay exited 0. Nothing printed names
the target that found a report.

The campaigns' counts, as totals over the six (D4's 7669337290 section 2(a),
as D3 conditioned it on 7669411253 and D6 on 7669580206): ended by
`timeout`'s TERM (exit 124); ended by KILL (exit 137, which the kernel's
OOM killer gives too, so the words claim no more); OOM kills the kernel's
log shows during the campaign steps (hr25_fuzz.sh counts them into the
private folder and never prints a log line); seed passes that did not end
within the bound; seed passes that ended (libFuzzer's INITED line). Both
seed-pass counts are read from the INITED lines, and both are withheld when
any campaign ended by the fuzzer's own report (an exit code other than 0,
124 and 137, or an input left behind), since beside such a report either
would tell whether a seed gave it (D3's B1 and D6's B1 on #823); the first
still counts toward the verdict. No other printed line is read from an
INITED line or an `inited` file. And campaigns in which
libFuzzer turned off its leak check after each input (it does so after
1,001 scans; ASan's check at the process's end still runs), counted with no
verdict of its own and never netted out. A leak that ASan's end check reports
leaves no input and reads `unknown`; one it does not report leaves the verdict
unaffected, so after this a `pass` says nothing about a leak of the remade
interpreter (docs/phase4/D6-hr25-resync-conditions.md, section 7).

`lsan-control F DNP3CC PATCHSHA` (the smoke runs' fuzz-lsan control, which no
workflow runs now; D6's ruling on #823 section 2, D1's ruling 7669590487 item 6): reads
F/private/lsan.tsv (target, replay, and the exit codes on C2A, on the leak
build under HR-25's options, with libFuzzer's leak check off and ASan's on,
and under detect_leaks=0) and each replay's lcov of C2A
(F/private/lsan-<target>-<n>/lcov.info), and prints one line of sums over
both targets: replays; replays reaching the remake site on C2A (R); reported
under HR-25's options (P); reaching and not reported (a); reported and not
reaching (b); targets with no reaching replay (t); the same two mismatches
with libFuzzer's leak check off and ASan's on; reported under
detect_leaks=0; replays whose reach is unknown. It is met, and exits 0, only
when there are 2 x HR25_FUZZ_DELETE_SEEDS replays, a = b = 0, t = 0, both
mismatches of the third leg are 0, none reported under detect_leaks=0, none
unknown and the site map resolves at its pin. The outcomes, stated before
the run (D6): if R = 12 and P < 12, LSan missed a leaked interpreter, and
fuzz-lsan's claim is weaker; if R < 12 with a = b = 0, not every replay
reaches the remake arm. The second smoke run (49767196633, CI-Linux) gave
R = 8 of 12, P = 8 and a = b = 0, on single seeds only; no control shows the
end check over a campaign's heap (section 7). So row cov-delete's earlier words, which
said that each of these seeds does exactly that, were wrong for 4 replays;
#988 corrected the row, and the judge's patterns are unchanged.

`flags NINJA SANITIZERS UBCHECKS`: fuzz_judge.py's check, unchanged.

Usage: python -I hr25_judge.py bit7 F SEEDS RESYNC HARNESS
       python -I hr25_judge.py bit7-control F SEEDS RESYNC HARNESS
       python -I hr25_judge.py coverage F DNP3CC PATCHSHA
       python -I hr25_judge.py summary F
       python -I hr25_judge.py lsan-control F DNP3CC PATCHSHA
       python -I hr25_judge.py flags NINJA SANITIZERS UBCHECKS
"""
import csv
import fnmatch
import hashlib
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fuzz_judge  # noqa: E402  (HR-23's: flags, read_int and executions, unchanged)

TARGETS = ("dnp3_tcp", "dnp3_udp")
BUILDS = ("c1p", "c2", "c2a")
ENV = os.path.join(HERE, "hr25_fuzz.env")
MAGIC = b"\x01PKT"
DELETE_SEEDS = ("dnp3-resync-*-chunk-crc-open", "dnp3-resync-*-fir-restart")
# The masters' addresses in the dnp3-resync-* captures (resync_cases.py's
# MASTER), for the end of a labelled hole.
MASTER_IP = {"tcp": "192.0.2.10", "udp": "192.0.2.14"}

# The coverage site map (row cov-where), at A's patch below. Each site:
# (row, site, kind, function, line text, occurrence, line number), and for
# `more` the line it is weighed against (text, occurrence, number), for
# `both` the condition's text, found by its column in the line. The text is the line's whole text, stripped;
# the occurrence counts from 0 among the function's lines with that text.
SITEMAP_PATCH = "bf8fc9e8a4a5dfcce88cde8bb9cc70d03eb79c00c731e6a8840213811c359455"
SITES = [
    # cov-causes: the branch that counts each cause.
    # The three header causes are read at HeaderCause's returns (D6's
    # reading 2 on #823). ProcessData's header stage and both embedded
    # checks (EmbeddedCheck, EmbeddedPeek) call HeaderCause, and one
    # Count(orig, cause) counts every header cause; so these lines show each
    # cause found, not that the header stage counted it.
    ("cov-causes", "magic", "hit", "DNP3_Base::HeaderCause", "return MAGIC;", 0, 335),
    ("cov-causes", "header_crc", "hit", "DNP3_Base::HeaderCause", "return HEADER_CRC;", 0, 338),
    ("cov-causes", "link_length", "hit", "DNP3_Base::HeaderCause", "return LINK_LENGTH;", 0, 341),
    ("cov-causes", "chunk_crc", "hit", "DNP3_Base::ProcessFrame", "Drop(orig, CHUNK_CRC, flen);", 0, 368),
    ("cov-causes", "embedded_header", "hit", "DNP3_Base::Embedded", "Count(orig, EMBEDDED_HEADER);", 0, 641),
    ("cov-causes", "first_chunk_missing", "hit", "DNP3_Base::TransportRule",
     "Drop(orig, FIRST_CHUNK_MISSING, flen);", 0, 473),
    ("cov-causes", "fir_restart", "hit", "DNP3_Base::TransportRule", "Drop(orig, FIR_RESTART, 0);", 0, 454),
    ("cov-causes", "transport_seq", "hit", "DNP3_Base::TransportRule", "Drop(orig, TRANSPORT_SEQ, flen);", 0, 464),
    ("cov-causes", "app_parse", "hit", "DNP3_Base::TransportRule", "Drop(orig, APP_PARSE, flen);", 0, 508),
    ("cov-causes", "budget", "hit", "DNP3_Base::Charge", "Count(orig, BUDGET);", 0, 660),
    # cov-drop: the drop function, and both arms of its branch.
    ("cov-drop", "drop", "hit", "DNP3_Base::Drop", "bool remake = endp->encountered_first_chunk;", 0, 623),
    ("cov-drop", "remake", "hit", "DNP3_Base::Drop", "delete endp->interp;", 0, 627),
    ("cov-drop", "keep", "more", "DNP3_Base::Drop", "if ( remake ) {", 0, 626, "delete endp->interp;", 0, 627),
    # cov-paths.
    ("cov-paths", "link-only", "hit", "DNP3_Base::ProcessData", "if ( ctrl & 0x40 )", 0, 253),
    ("cov-paths", "length-0-to-4", "hit", "DNP3_Base::HeaderCause", "return LINK_LENGTH;", 0, 341),
    ("cov-paths", "embedded-found", "hit", "DNP3_Base::ProcessFrame", "Embedded(orig);", 0, 371),
    ("cov-paths", "embedded-not-found", "more", "DNP3_Base::ProcessFrame", "if ( found )", 0, 370,
     "Embedded(orig);", 0, 371),
    ("cov-paths", "catch-in-loop", "hit", "DNP3_Base::TransportRule", "thrown = true;", 0, 504),
    # cov-udp. The reset with a fragment open is read as the truncated
    # drop, the one reset that A makes at a datagram's end with octets held.
    # Its limit (D6's reading 1 on #823): that drop resets the end, its
    # fragment in progress included (design 2.4), but neither it nor the
    # scan run's reset below shows by coverage that a fragment was open:
    # Drop's remake arm is shared by every cause, and the scan run's reset
    # reads no fragment state.
    ("cov-udp", "truncated", "hit", "DNP3_Base::DatagramEnd", "Drop(orig, TRUNCATED, endp->buffer_len);", 0, 756),
    ("cov-udp", "scan-ends-at-datagram-end", "hit", "DNP3_Base::DatagramEnd", "ResetFrame(endp);", 0, 750),
    ("cov-udp", "scan-in-datagram", "hit", "DNP3_Base::ProcessData",
     "memmove(endp->buffer, endp->buffer + 1, HEADER_LEN - 1);", 0, 239),
    # cov-tcp. "The scan holding a partial candidate across chunks" is read
    # as header-held-across-chunks, ProcessData's return after the header's
    # AddToBuffer. Its limit (D6's reading 5 on #823): a scan step leaves 9
    # octets with input still to read, so the next AddToBuffer always
    # completes the header, and a scan run carried across a chunk's end
    # leaves through the loop's end, a line every clean delivery shares. So
    # this site shows a partial header of fewer than 10 octets held across a
    # chunk's end, not a scan run carried across it.
    ("cov-tcp", "gap", "hit", "DNP3_Base::Gap", "Drop(orig, GAP, 0);", 0, 767),
    ("cov-tcp", "header-held-across-chunks", "hit", "DNP3_Base::ProcessData", "return true;", 1, 218),
    ("cov-tcp", "embedded-held-across-chunks", "more", "DNP3_Base::EmbeddedPeek",
     "int take = min(len, static_cast<int>(sizeof(endp->emb)) - endp->emb_len);", 0, 572,
     "@DNP3_Base::EmbeddedCheck", "return EmbeddedPeek(endp, rest, rest_len);", 0, 568),
    # cov-seq (design 3.3): section 2.3's arms. The retry check both ways is
    # read on the condition inside a fragment only (D6's reading 3 on #823);
    # after FIN the window is judged by its discard arm,
    # retry-discarded-after-fin.
    ("cov-seq", "append", "more", "DNP3_Base::TransportRule", "if ( n == (tseq + 1) % 64 ) {", 0, 457,
     "else if ( n == tseq && link_retry && SameSegment(endp, seg, seg_len) )", 0, 460),
    ("cov-seq", "retry-discarded-in-fragment", "hit", "DNP3_Base::TransportRule",
     "return; // A link-layer retry: discarded, nothing counted.", 0, 461),
    ("cov-seq", "retry-discarded-after-fin", "hit", "DNP3_Base::TransportRule", "return;", 1, 471),
    ("cov-seq", "transport_seq", "hit", "DNP3_Base::TransportRule", "Drop(orig, TRANSPORT_SEQ, flen);", 0, 464),
    ("cov-seq", "retry-check-both-ways", "both", "DNP3_Base::TransportRule",
     "else if ( n == tseq && link_retry && SameSegment(endp, seg, seg_len) )", 0, 460, "link_retry"),
    # cov-not: must not be reached; a reach fails the run.
    ("cov-not", "addtobuffer-negative-length", "not", "DNP3_Base::AddToBuffer",
     'reporter->AnalyzerError(analyzer, "dnp3 negative input length: %d", *len);', 0, 302),
    ("cov-not", "addtobuffer-target-length", "not", "DNP3_Base::AddToBuffer",
     'reporter->AnalyzerError(analyzer, "dnp3 invalid target length: %d - %d", target_len, endp->buffer_len);',
     0, 308),
    ("cov-not", "addtobuffer-buffer-length", "not", "DNP3_Base::AddToBuffer",
     'reporter->AnalyzerError(analyzer, "dnp3 buffer length exceeded: %d + %d", endp->buffer_len, to_copy);',
     0, 316),
    ("cov-not", "overflow-guard", "not", "DNP3_Base::CheckChunks",
     'reporter->AnalyzerError(analyzer, "dnp3 app layer parsing overflow %d - %d", endp->buffer_len, n);', 0, 404),
    ("cov-not", "pkt-length-check", "not", "DNP3_Base::ProcessData",
     'analyzer->Weird("dnp3_negative_or_zero_length_link_layer");', 0, 271),
    ("cov-not", "last-seg-length-check", "not", "DNP3_Base::CheckChunks",
     'reporter->AnalyzerError(analyzer, "dnp3 transport segment exceeds its buffer: %d", len);', 0, 392),
    ("cov-not", "invariant-processdata", "not", "DNP3_Base::ProcessData", "Count(orig, INVARIANT);", 0, 270),
    ("cov-not", "invariant-addtobuffer-1", "not", "DNP3_Base::AddToBuffer", "Count(orig, INVARIANT);", 0, 301),
    ("cov-not", "invariant-addtobuffer-2", "not", "DNP3_Base::AddToBuffer", "Count(orig, INVARIANT);", 1, 307),
    ("cov-not", "invariant-addtobuffer-3", "not", "DNP3_Base::AddToBuffer", "Count(orig, INVARIANT);", 2, 315),
    ("cov-not", "invariant-checkchunks-1", "not", "DNP3_Base::CheckChunks", "Count(orig, INVARIANT);", 0, 391),
    ("cov-not", "invariant-checkchunks-2", "not", "DNP3_Base::CheckChunks", "Count(orig, INVARIANT);", 1, 403),
    ("cov-not", "deliverstream-catch", "not", "DNP3_TCP_Analyzer::DeliverStream", "DiscardFlowBuffer(orig);", 0, 898),
    ("cov-not", "deliverpacket-catch", "not", "DNP3_UDP_Analyzer::DeliverPacket", "DiscardFlowBuffer(orig);", 0, 936),
]
# Which targets each condition is judged on.
ROWS = {"cov-causes": TARGETS, "cov-drop": TARGETS, "cov-paths": TARGETS, "cov-seq": TARGETS,
        "cov-udp": ("dnp3_udp",), "cov-tcp": ("dnp3_tcp",), "cov-delete": TARGETS, "cov-not": TARGETS}
CONDITIONS = ("cov-causes", "cov-drop", "cov-delete", "cov-paths", "cov-seq", "cov-udp", "cov-tcp", "cov-not")


def env():
    with open(ENV, encoding="ascii") as fh:
        return dict(re.findall(r"^(HR25_FUZZ_[A-Z0-9_]+)=(\S*)$", fh.read(), re.M))


def sitemap_sha256():
    """The map's hash: of its patch and its sites, as canonical JSON."""
    return hashlib.sha256(json.dumps([SITEMAP_PATCH, SITES], separators=(",", ":")).encode()).hexdigest()


# --- the gap-flag check (row fuzz-bit7) -------------------------------------

def gap_mask(harness):
    with open(harness, encoding="utf-8") as fh:
        added = [x[1:] for x in fh.read().replace("\r\n", "\n").split("\n")
                 if x.startswith("+") and not x.startswith("+++")]
    m = [re.search(r"\brval\.gap = begin\[0\] & (0x[0-9A-Fa-f]{2});", x) for x in added]
    m = [x for x in m if x]
    if len(m) != 1:
        raise ValueError("the harness patch has no one gap-mask line")
    return int(m[0].group(1), 16)


def chunk_flags(data):
    """(flag octet, length) of each chunk, cut as FuzzBuffer::Next cuts it."""
    out, pos = [], data.find(MAGIC)
    while pos != -1 and pos + 5 <= len(data):
        nxt = data.find(MAGIC, pos + 5)
        out.append((data[pos + 4], (nxt if nxt != -1 else len(data)) - pos - 5))
        pos = nxt
    return out


def label_holes(resync, capture, ports):
    """[(end, octets)] of the label file's gap rows for one capture's flow."""
    case = capture.split("--", 1)[0]
    path = os.path.join(resync, case + ".tsv")
    with open(path, encoding="utf-8") as fh:
        lines = [x for x in fh.read().split("\n") if x and not x.startswith("#")]
    out = []
    for r in csv.DictReader(lines, delimiter="\t", quoting=csv.QUOTE_NONE):
        if r["capture"] != capture or r["unit"] != "gap":
            continue
        lo, _, hi = r["flow"].partition("..")
        span = range(int(lo), int(hi or lo) + 1)
        if any(p in span for p in ports):
            out.append((r["end"], int(r["octets"])))
    return out


def master_is_orig(resync, capture, ports):
    """Whether the first packet of the capture's flow on these ports was the
    master's (the converter's is_orig is its first packet's sender)."""
    import pcapfile  # GT-PCAP's, on the path the converter uses
    l4 = "tcp" if "-tcp-" in capture else "udp"
    for fr in pcapfile.read(os.path.join(resync, capture + ".pcap")):
        d = fr.data
        off = 18 if struct.unpack("!H", d[12:14])[0] == 0x8100 else 14
        ip = d[off:]
        ihl = (ip[0] & 0x0F) * 4
        sport, dport = struct.unpack("!HH", ip[ihl:ihl + 4])
        if {sport, dport} == set(ports):
            return ".".join(str(b) for b in ip[12:16]) == MASTER_IP[l4]
    raise ValueError(f"{capture}: no packet on {ports}")


def bit7_counts(seeds, resync, harness):
    """(inputs, labelled holes, inputs refused, of them from Zeek's corpus)."""
    sys.path.insert(0, os.path.join(HERE, "..", "..", "..", "..", "..", "..", "tests", "integration", "gt_pcap"))
    mask = gap_mask(harness)
    bad, inputs, holes, zeek = 0, 0, 0, 0
    for t in TARGETS:
        d = os.path.join(seeds, t)
        for name in sorted(os.listdir(d)):
            inputs += 1
            with open(os.path.join(d, name), "rb") as fh:
                ch = chunk_flags(fh.read())
            flagged = sorted((bool(fl & 1), n) for fl, n in ch if fl & mask)
            stem = name[:-len(".pkt")]
            if not stem.startswith("dnp3-resync-"):
                bad += bool(flagged)
                zeek += bool(flagged) and stem.startswith("zeek-")
                continue
            capture, _, pp = stem.partition("@")
            ports = tuple(int(x) for x in pp.split("-"))
            m_orig = master_is_orig(resync, capture, ports)
            want = sorted((m_orig if end == "m" else not m_orig, n) for end, n in label_holes(resync, capture, ports))
            holes += len(want)
            bad += flagged != want
    return inputs, holes, bad, zeek


def bit7(f, seeds, resync, harness):
    inputs, holes, bad, zeek = bit7_counts(seeds, resync, harness)
    ok = bad == 0 and inputs > 0
    with open(os.path.join(f, "bit7"), "w", encoding="ascii") as fh:
        fh.write("ok\n" if ok else "failed\n")
    sys.stdout.write(f"bit7: {'ok' if ok else 'failed'}; inputs checked {inputs}, labelled holes {holes}, "
                     f"inputs refused {bad}, of them from Zeek's corpus {zeek}\n")
    return 0 if ok else 1


def bit7_control(f, seeds, resync, harness):
    """0 only when a harness reading another bit is refused on Zeek's
    corpus itself."""
    inputs, holes, bad, zeek = bit7_counts(seeds, resync, harness)
    sys.stdout.write(f"bit7-control: inputs checked {inputs}, inputs refused {bad}, of them from Zeek's corpus "
                     f"{zeek}\n")
    return 0 if inputs > 0 and bad > 0 and zeek > 0 else 1


# --- the coverage condition (rows cov-*) ------------------------------------

def functions(src):
    """{qualified name: (first line, last line)} of DNP3.cc's definitions."""
    out = {}
    lines = src.split("\n")
    for i, x in enumerate(lines):
        m = re.match(r"^[A-Za-z_][\w:<>*& ]*?\b(\w+::\w+)\(", x)
        if m and not x.rstrip().endswith(";"):
            j = i
            while j < len(lines) and lines[j] != "}":
                j += 1
            out.setdefault(m.group(1), (i + 1, j + 1))
    return out


def resolve(src, fns, fn, text, occ):
    """The 1-based line of the occ-th line of fn whose stripped text is text."""
    if fn not in fns:
        return None
    lo, hi = fns[fn]
    lines = src.split("\n")
    hits = [k + 1 for k in range(lo - 1, hi) if lines[k].strip() == text]
    return hits[occ] if occ < len(hits) else None


def lcov_counts(path):
    """{line: count} of DNP3.cc in one lcov file, or None if the file is
    missing."""
    if not os.path.exists(path):
        return None
    da, cur = {}, False
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            x = raw.rstrip("\n")
            if x.startswith("SF:"):
                cur = x[3:].endswith("analyzer/protocol/dnp3/DNP3.cc")
            elif cur and x.startswith("DA:"):
                p = x[3:].split(",")
                if len(p) >= 2 and p[0].isdigit() and p[1].isdigit():
                    da[int(p[0])] = da.get(int(p[0]), 0) + int(p[1])
    return da


def json_branches(path):
    """[(line, column, true count, false count)] of DNP3.cc's branch
    entries in one llvm-cov JSON export (each file's `branches`: start line,
    start column, end line, end column, true count, false count, ...), or
    None if the file is missing or not in that form."""
    if not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            doc = json.load(fh)
        out = []
        for d in doc["data"]:
            for fl in d["files"]:
                if fl["filename"].replace("\\", "/").endswith("analyzer/protocol/dnp3/DNP3.cc"):
                    out += [(int(b[0]), int(b[1]), int(b[4]), int(b[5])) for b in fl.get("branches", [])]
        return out
    except (ValueError, KeyError, TypeError, IndexError):
        return None


def site_lines(src):
    """Each site's resolved lines, or None if any does not resolve to the
    number the map gives."""
    fns = functions(src)
    out = []
    for s in SITES:
        line = resolve(src, fns, s[3], s[4], s[5])
        if line != s[6]:
            return None
        other = None
        if s[2] == "more":
            fn, rest = (s[7][1:], s[8:]) if s[7].startswith("@") else (s[3], s[7:])
            other = resolve(src, fns, fn, rest[0], rest[1])
            if other != rest[2]:
                return None
        out.append((s, line, other))
    return out


def both_entries(src, line, cond, entries):
    """The branch entries at the column where cond starts in the line."""
    col = src.split("\n")[line - 1].find(cond) + 1
    return [e for e in entries or () if col > 0 and e[0] == line and e[1] == col]


def judge_site(kind, line, other, extra, counts, src=""):
    """True or False, or None (`unknown`) for a `both` site whose entry is
    absent or ambiguous."""
    da, entries = counts
    if kind == "hit":
        return da.get(line, 0) > 0
    if kind == "more":
        return da.get(line, 0) > da.get(other, 0)
    if kind == "both":
        m = both_entries(src, line, extra, entries)
        if entries is None or len(m) != 1:
            return None
        return m[0][2] > 0 and m[0][3] > 0
    if kind == "not":
        return line in da and da[line] == 0
    raise ValueError(kind)


def delete_seeds(d):
    """The converted seeds of row cov-delete in one target's folder."""
    return sorted(n for n in os.listdir(d) if n.endswith(".pkt") and any(
        fnmatch.fnmatchcase(n[:-len(".pkt")].partition("@")[0], p) for p in DELETE_SEEDS))


def delete_results(f):
    """{target: (converted, replays that exited 0)} from delete.tsv."""
    out = {t: [0, 0] for t in TARGETS}
    p = os.path.join(f, "private", "delete.tsv")
    if os.path.exists(p):
        with open(p, encoding="ascii", errors="replace") as fh:
            for x in fh:
                q = x.rstrip("\n").split("\t")
                if len(q) == 3 and q[0] in out:
                    out[q[0]][0] += 1
                    out[q[0]][1] += q[2] == "0"
    return out


def remake_line(resolved):
    """cov-drop's `remake` site's line: the remake of an interpreter."""
    return next((ln for s, ln, o in resolved or () if s[0] == "cov-drop" and s[1] == "remake"), None)


def reaches(path, line):
    """Whether an lcov file shows the line run; None when there is no file
    or no line."""
    da = lcov_counts(path)
    if da is None or line is None:
        return None
    return da.get(line, 0) >= 1


def coverage(f, dnp3cc, patch_sha):
    with open(dnp3cc, encoding="utf-8") as fh:
        src = fh.read()
    pinned = env().get("HR25_FUZZ_SITEMAP_SHA256", "")
    resolved = site_lines(src) if patch_sha == SITEMAP_PATCH else None
    if pinned != sitemap_sha256():
        state = "not-reviewed"
    elif resolved is None:
        state = "does-not-resolve"
    else:
        state = "ok"
    per = {t: lcov_counts(os.path.join(f, "private", "cov-" + t, "lcov.info")) for t in TARGETS}
    jb = {t: json_branches(os.path.join(f, "private", "cov-" + t, "branches.json")) for t in TARGETS}
    want = int(env().get("HR25_FUZZ_DELETE_SEEDS", "0"))
    dele = delete_results(f)
    res, reached, found = {}, 0, 0
    for row in CONDITIONS:
        for t in ROWS[row]:
            if row == "cov-delete":
                reach = state == "ok" and reaches(os.path.join(f, "private", "del-" + t, "lcov.info"),
                                                  remake_line(resolved)) is True
                res[(row, t)] = want > 0 and dele[t][0] == want and dele[t][1] == want and reach
                continue
            if state != "ok" or per[t] is None:
                res[(row, t)] = False
                continue
            sites = [(s, ln, o) for s, ln, o in resolved if s[0] == row]
            ok = [judge_site(s[2], ln, o, s[7] if s[2] == "both" else None, (per[t], jb[t]), src)
                  for s, ln, o in sites]
            res[(row, t)] = False if not sites or False in ok else (None if None in ok else True)
            found += sum(len(both_entries(src, ln, s[7], jb[t])) for s, ln, o in sites if s[2] == "both")
            if row == "cov-not":
                reached += sum(1 for s, ln, o in sites if ln in per[t] and per[t][ln] > 0)
    word = {True: "yes", False: "no", None: "unknown"}
    out = "condition\ttarget\tmet\n" + "".join(f"{r}\t{t}\t{word[res[(r, t)]]}\n"
                                              for r in CONDITIONS for t in ROWS[r])
    out += f"site map\t{state}\n" + f"cov-not sites reached\t{reached}\n"
    out += f"retry-check branch entries\t{found}\n"
    with open(os.path.join(f, "coverage.tsv"), "w", encoding="ascii") as fh:
        fh.write(out)
    return 0


# --- the smoke runs' fuzz-lsan control (no workflow runs it now) -----------

def lsan_control(f, dnp3cc, patch_sha):
    with open(dnp3cc, encoding="utf-8") as fh:
        src = fh.read()
    ok_map = env().get("HR25_FUZZ_SITEMAP_SHA256", "") == sitemap_sha256() and patch_sha == SITEMAP_PATCH
    line = remake_line(site_lines(src) if ok_map else None)
    want = int(env().get("HR25_FUZZ_DELETE_SEEDS", "0"))
    n = r = p = a = b = ea = eb = off = unk = 0
    reached = set()
    rows = [x.rstrip("\n").split("\t") for x in read_text(os.path.join(f, "private", "lsan.tsv")).split("\n")
            if x.strip()]
    for q in rows:
        if len(q) != 6 or q[0] not in TARGETS:
            unk += 1
            continue
        n += 1
        reach = reaches(os.path.join(f, "private", f"lsan-{q[0]}-{q[1]}", "lcov.info"), line)
        own, end = q[3] != "0", q[4] != "0"
        off += q[5] != "0"
        p += own
        if reach is None:
            unk += 1
            continue
        r += reach
        if reach:
            reached.add(q[0])
        a += reach and not own
        b += own and not reach
        ea += reach and not end
        eb += end and not reach
    t = len(TARGETS) - len(reached)
    met = (want > 0 and n == len(TARGETS) * want and a == 0 and b == 0 and t == 0 and ea == 0 and eb == 0
           and off == 0 and unk == 0 and line is not None)
    sys.stdout.write(f"lsan-control, both targets: replays {n}; reaching the remake site on C2A: {r}; reported "
                     f"under HR-25's options: {p}; reaching and not reported: {a}; reported and not reaching: {b}; "
                     f"targets with no reaching replay: {t}; with libFuzzer's leak check off and ASan's on, "
                     f"reaching and not reported: {ea}, reported and not reaching: {eb}; reported under "
                     f"detect_leaks=0: {off}; reach unknown: {unk}. lsan-control: {'met' if met else 'not met'}\n")
    return 0 if met else 1


# --- the summary ------------------------------------------------------------

# libFuzzer's INITED line (`#N<tab>INITED cov: ...`), as hr25_fuzz.sh's
# watcher greps for it: one pattern, valid as a POSIX ERE and here (D6's N1
# on #823; test_hr25_fuzz.py checks that the two are one).
INITED_ERE = r"^#[0-9]+.INITED([^A-Za-z0-9_]|$)"


def classify(own, r):
    """A replayed input's class; r maps each build to whether it reproduced."""
    if not r[own]:
        return "unknown"
    if r["c2a"] and not r["c2"]:
        return "against-a"
    if r["c2"] and not r["c1p"]:
        return "against-i"
    if r["c1p"] and r["c2"] and r["c2a"]:
        return "stock"
    if r["c1p"] and r["c2"]:
        return "stock-not-a"
    return "c1p-only"


def summary(f):
    priv = os.path.join(f, "private")
    e = env()
    seconds_pin = int(e["HR25_FUZZ_SECONDS"]) if e.get("HR25_FUZZ_SECONDS", "").isdigit() else None
    bound = int(e["HR25_FUZZ_SEED_PASS_SECONDS"]) if e.get("HR25_FUZZ_SEED_PASS_SECONDS", "").isdigit() else None
    rows, unknown, early, no_input = [], 0, 0, 0
    term = kill = inited = seed_over = leak_off = own_report = 0
    for t in TARGETS:
        for b in BUILDS:
            d = os.path.join(priv, b, t)
            rc = fuzz_judge.read_int(os.path.join(d, "exit-code"))
            secs = fuzz_judge.read_int(os.path.join(d, "seconds"))
            ex = fuzz_judge.executions(os.path.join(d, "log"))
            art = os.path.join(d, "artifacts")
            n = len([x for x in os.listdir(art) if os.path.isfile(os.path.join(art, x))]) if os.path.isdir(art) else 0
            reps = n
            if rc is None or ex is None:
                unknown += 1
                state = "no result"
            elif rc != 0 and n == 0:
                no_input += 1
                reps = 1
                state = "ran"
            else:
                state = "ran"
            if rc not in (None, 0) and seconds_pin and secs is not None and secs < seconds_pin:
                early += 1
            term += rc == 124
            kill += rc == 137
            own_report += (rc is not None and rc not in (0, 124, 137)) or n > 0
            log = read_text(os.path.join(d, "log"))
            has_inited = re.search(INITED_ERE, log, re.M) is not None
            inited += has_inited
            at = fuzz_judge.read_int(os.path.join(d, "inited"))
            # A negative second cannot be a time since the start (a clock that stepped back, or a
            # bad file): it counts like one past the bound. 0 stays: a pass that ends within the first second.
            seed_over += not has_inited or at is None or bound is None or at < 0 or at > bound
            leak_off += "INFO: libFuzzer disabled leak detection after every mutation." in log
            rows.append((t, b, state, "-" if secs is None else str(secs), "-" if ex is None else str(ex), str(reps)))
    classes = {k: 0 for k in ("against-a", "against-i", "stock", "stock-not-a", "c1p-only", "unknown")}
    replayed, a_c1p = 0, 0
    rp = os.path.join(priv, "replay.tsv")
    if os.path.exists(rp):
        with open(rp, encoding="ascii", errors="replace") as fh:
            for x in fh:
                p = x.rstrip("\n").split("\t")
                if len(p) != 5 or p[1] not in BUILDS:
                    continue
                replayed += 1
                r = {b: p[2 + i] != "0" for i, b in enumerate(BUILDS)}
                k = classify(p[1], r)
                classes[k] += 1
                a_c1p += k == "against-a" and r["c1p"]
    total = sum(int(r[5]) for r in rows)
    cov, site, reached, entries = {}, None, None, None
    cp = os.path.join(f, "coverage.tsv")
    if os.path.exists(cp):
        with open(cp, encoding="ascii", errors="replace") as fh:
            for x in fh:
                p = x.rstrip("\n").split("\t")
                if len(p) == 3 and p[0] in CONDITIONS and p[1] in TARGETS:
                    cov[(p[0], p[1])] = p[2]
                elif len(p) == 2 and p[0] == "site map":
                    site = p[1]
                elif len(p) == 2 and p[0] == "cov-not sites reached" and p[1].isdigit():
                    reached = int(p[1])
                elif len(p) == 2 and p[0] == "retry-check branch entries" and p[1].isdigit():
                    entries = int(p[1])
    cov_ok = all(cov.get((r, t)) == "yes" for r in CONDITIONS for t in ROWS[r])
    cov_bad = sum(1 for t in TARGETS if fuzz_judge.read_int(os.path.join(priv, "cov-" + t, "exit-code")) != 0)
    del_bad = 0
    dp = os.path.join(priv, "delete.tsv")
    if os.path.exists(dp):
        with open(dp, encoding="ascii", errors="replace") as fh:
            del_bad = sum(1 for x in fh if x.rstrip("\n").split("\t")[-1] != "0")
    oom = 0
    for t in TARGETS:
        v = read_text(os.path.join(priv, "oom-" + t)).strip()
        oom = oom + int(v) if oom is not None and v.isdigit() else None
    hand = {k: read_text(os.path.join(f, "handover-" + k)).strip() or None for k in ("build", "leak")}
    hand_ok = hand["build"] == "ok" and hand["leak"] in (None, "ok")
    b7 = None
    if os.path.exists(os.path.join(f, "bit7")):
        with open(os.path.join(f, "bit7"), encoding="ascii", errors="replace") as fh:
            b7 = fh.read().strip()
    if not hand_ok or b7 != "ok":
        verdict = "unknown"
    elif classes["against-a"] or classes["against-i"] or reached:
        verdict = "fail"
    elif (unknown or early or cov_bad or del_bad or classes["unknown"] or no_input or not cov_ok or site != "ok"
          or reached is None or replayed + no_input < total or (seed_over or own_report)
          or oom is None or oom):
        verdict = "unknown"
    else:
        verdict = "pass"
    corpus = "-"
    man = os.path.join(f, "seeds", "manifest.sha256")
    if os.path.exists(man):
        with open(man, "rb") as fh:
            corpus = hashlib.sha256(fh.read()).hexdigest()
    out = ["## HR-25 sanitizer fuzz run (design section 5)", "",
           f"Verdict: **{verdict}**", "",
           f"Corpus SHA-256: `{corpus}`", "",
           "- Hand-over from the build job: " + ("ok." if hand_ok else (
               "did not run; no campaign ran." if hand["build"] is None else "refused; no campaign ran.")),
           "- Bit-7 check before the campaigns: " + {"ok": "passed.", "failed": "failed; no campaign ran."}.get(
               b7, "did not run; no campaign ran."), ""]
    withheld = unknown or del_bad or replayed != total or classes["against-a"] - a_c1p != total
    if withheld:
        out += ["Each campaign's row is withheld: a campaign left no result, a cov-delete seed's replay on C2A "
                "exited non-zero, or a report is not against A alone (it reproduces on C2 or C1p, or on no "
                "build alone, or has no replay), and the rows would show its target. The totals follow."]
    else:
        out += ["| target | build | state | seconds | executions | reports |",
                "| --- | --- | --- | --- | --- | --- |"]
        out += [f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} | {r[5]} |" for r in rows]
    out += ["",
            f"- Reports: {total}; replayed alone on the three builds: {replayed}; reports that left no input: "
            f"{no_input}.",
            f"- Against A (reproduces on C2A, not on C2): {classes['against-a']}; of them, reproducing on C1p "
            f"too (stock Zeek 9.0.1's source; held for the owner's disclosure decision): {a_c1p}.",
            f"- Against option (i) (reproduces on C2, not on C1p; also a finding against HR-23's patch): "
            f"{classes['against-i']}.",
            f"- Reproduces on all three builds (stock Zeek 9.0.1's source; held for the owner's disclosure "
            f"decision): {classes['stock']}.",
            f"- Reproduces on C1p and C2, not on C2A (held likewise): {classes['stock-not-a']}.",
            f"- Reproduces on C1p only (held likewise): {classes['c1p-only']}.",
            f"- Does not reproduce on its own build (`unknown`, counted): {classes['unknown']}.",
            f"- Campaigns ended by a report before their time: {early}; campaigns with no result: {unknown}.",
            f"- Campaigns ended by `timeout`'s TERM (exit 124): {term}; ended by KILL (exit 137): {kill}; OOM "
            f"kills in the kernel's log during the campaign steps: {'-' if oom is None else oom}.",
            f"- Campaigns whose seed pass did not end within {'-' if bound is None else bound} s of the "
            f"fuzzer's start (a log with no INITED line counts): " + (
                "withheld, since a campaign ended by the fuzzer's own report." if own_report else f"{seed_over}."),
            "- Campaigns whose seed pass ended (libFuzzer's INITED line): " + (
                "withheld, since a campaign ended by the fuzzer's own report." if own_report else f"{inited}."),
            f"- Campaigns in which libFuzzer turned off its leak check after each input (counted; no verdict "
            f"of its own): {leak_off}.",
            f"- Coverage replays with no exit code or a non-zero one: {cov_bad}; cov-delete seeds' replays on "
            f"C2A with a non-zero exit: {del_bad}.",
            f"- Coverage site map: {site or 'missing'}; `cov-not` sites reached: "
            f"{'-' if reached is None else reached}.",
            f"- Branch entries found for `cov-seq`'s retry check, summed over both targets (one per target "
            f"is read; any other number reads `unknown`): {'-' if entries is None else entries}.",
            "- Left to its stage-2 case, never counted as reached: `fragment_limit` (row `cov-left`).",
            ""]
    if cov_bad or withheld:
        out += ["The coverage conditions are withheld: a coverage replay exited non-zero or left no exit "
                "code, or the campaigns' rows are withheld, and a condition would show a target."]
    else:
        out += ["| coverage condition (C2A's final corpus) | target | met |", "| --- | --- | --- |"]
        out += [f"| {r} | {t} | {cov.get((r, t), '-')} |"
                for r in CONDITIONS for t in ROWS[r]]
    out += ["", "No input, trace or log leaves the runner (HR-23 design section 4.6, Disclosure)."]
    sys.stdout.write("\n".join(out) + "\n")
    return 0


def read_text(path):
    """A private file's text, or "" when it is missing; never printed."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def main(argv):
    if len(argv) == 5 and argv[0] == "bit7":
        return bit7(*argv[1:])
    if len(argv) == 5 and argv[0] == "bit7-control":
        return bit7_control(*argv[1:])
    if len(argv) == 4 and argv[0] == "coverage":
        return coverage(*argv[1:])
    if len(argv) == 2 and argv[0] == "summary":
        return summary(argv[1])
    if len(argv) == 4 and argv[0] == "lsan-control":
        return lsan_control(*argv[1:])
    if len(argv) == 2 and argv[0] == "delete-seeds":
        # File names only, read by hr25_fuzz.sh's replay into a variable.
        sys.stdout.write("".join(n + "\n" for n in delete_seeds(argv[1])))
        return 0
    if len(argv) == 4 and argv[0] == "flags":
        return fuzz_judge.flags(*argv[1:])
    sys.stderr.write(__doc__.split("Usage:")[1])
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
