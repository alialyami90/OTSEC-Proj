"""HR-25's dnp3-resync-* cases and pass conditions are pinned (D6, brief P4-4-HR25, deliverable 2).

resync-cases.tsv and resync-conditions.tsv are what the counted run of HR-25's
fix is judged by, written before any build of Option A. A later edit must be
visible, so this test pins both files' SHA-256 (LF line endings, as Git
stores them), as pins.env pins them for the run. It also checks what the
pins must hold: each case names its transport, every route of HR-25's row has
its cases, every route case has its twins and its controls, every cause and
weird named is one of the design's, and the builder's solved headers do what
the cases say. dnp3.py is GT-PCAP's own writer (D6), not a product package.
"""

import csv
import hashlib
import os
import re

import dnp3
import resync_cases as rc

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = os.path.join(HERE, "resync-cases.tsv")
CONDITIONS = os.path.join(HERE, "resync-conditions.tsv")
CASES_SHA256 = "5801290f39a6aeb3f44b511ef34d2d18fd2bbe2fcd1ca9b800bd3f041ad1da40"
CONDITIONS_SHA256 = "9f96144e0d4fe0b25bd773fdc98bc72e25171cd8f64607547d2f0cb982997d76"

# The closed set of causes and their weirds (design section 2.8).
WEIRDS = {
    "magic": "dnp3_header_lacks_magic",
    "header_crc": "dnp3_corrupt_header_checksum",
    "link_length": "dnp3_invalid_link_length",
    "chunk_crc": "dnp3_corrupt_app_chunk_checksum",
    "embedded_header": "dnp3_embedded_header",
    "first_chunk_missing": "dnp3_first_application_layer_chunk_missing",
    "fir_restart": "dnp3_fragment_restarted",
    "transport_seq": "dnp3_transport_sequence",   # option (a), design 2.3 and 2.8 (P4-4-HR2325S deliverable 3)
    "fragment_limit": "dnp3_max_application_layer_fragment_size_exceeded",
    "app_parse": "dnp3_app_parse_failed",
    "gap": "dnp3_content_gap",
    "truncated": "dnp3_truncated_frame",
    "budget": "dnp3_resync_budget_exhausted",
    "invariant": "dnp3_invariant",
}
ROUTES = {"R1", "R2", "R3", "R4"}
# seq: design 2.3's transport rule; surface: D3's parse-surface cases (design 3.2, P4-4-HR2325S deliverable 3).
KINDS = ROUTES | {"trace", "insert", "budget", "benign", "invariant", "changed", "report", "bound", "fp", "seq", "surface"}
TWINS = {"nofail", "nowrite", "otherend"}


def content(path):
    with open(path, "rb") as f:
        return f.read().replace(b"\r\n", b"\n")


def rows(path):
    lines = [ln for ln in content(path).decode("utf-8").split("\n") if ln and not ln.startswith("#")]
    return list(csv.DictReader(lines, delimiter="\t", quoting=csv.QUOTE_NONE))


def tokens(cell):
    return [t.strip() for t in cell.split(";") if t.strip()]


def test_the_files_are_the_pinned_ones():
    assert hashlib.sha256(content(CASES)).hexdigest() == CASES_SHA256
    assert hashlib.sha256(content(CONDITIONS)).hexdigest() == CONDITIONS_SHA256


def test_every_case_is_whole_and_names_its_transport():
    rs = rows(CASES)
    assert list(rs[0]) == ["case", "route", "l4", "cause", "build", "a", "ctl", "twins"]
    assert len({r["case"] for r in rs}) == len(rs)
    for r in rs:
        assert None not in r and all(r.values()), r
        assert r["l4"] in ("udp", "tcp"), r
        # The prefix, then the transport (D1 6866534402 point 3), and none of the
        # strings table.py's summary columns key on (HR-23 note section 4).
        assert re.fullmatch(r"dnp3-resync-(udp|tcp)-[a-z0-9-]+", r["case"]), r["case"]
        assert r["case"].startswith(f"dnp3-resync-{r['l4']}-"), r["case"]
        assert not r["case"].endswith("-udp") and "moved-port" not in r["case"], r["case"]
        assert r["route"] in KINDS, r
        assert r["twins"] == "-" or set(r["twins"].split(",")) <= TWINS, r


def test_every_route_of_hr25_has_its_cases():
    # HR-25's "When it closes": at least one case for each of the four routes,
    # R1 and R4 over UDP and over TCP, the TCP keep-alive among R4's, R3 over TCP.
    rs = rows(CASES)
    by = {(r["route"], r["l4"]) for r in rs}
    for need in (("R1", "udp"), ("R1", "tcp"), ("R3", "tcp"), ("R4", "udp"), ("R4", "tcp")):
        assert need in by, need
    assert any(r["route"] == "R2" for r in rs)
    assert all(r["l4"] == "tcp" for r in rs if r["route"] == "R3")
    assert "dnp3-resync-tcp-keepalive" in {r["case"] for r in rs if r["route"] == "R4"}


def test_every_route_case_has_its_twins_and_its_controls():
    for r in rows(CASES):
        if r["route"] not in ROUTES:
            continue
        twins = set(r["twins"].split(","))
        assert {"nofail", "nowrite"} <= twins, r["case"]
        # The other end's twin is left out only where the failure and W share
        # one datagram or segment, so the failure cannot move to the other end.
        assert ("otherend" in twins) != ("+ W" in r["build"]), r["case"]
        assert r["ctl"].startswith("W=absent") or r["ctl"].startswith("report"), r["case"]


def test_every_cause_has_a_case_on_its_transport_and_invariant_none():
    rs = rows(CASES)
    named = {}
    for r in rs:
        for c in r["cause"].split(","):
            if c != "-":
                assert c in WEIRDS, (r["case"], c)
                named.setdefault(c, set()).add(r["l4"])
    assert set(named) == set(WEIRDS) - {"invariant"}
    assert named["gap"] == {"tcp"} and named["truncated"] == {"udp"}


def test_counts_weirds_and_rows_use_the_design_names():
    for r in rows(CASES):
        counted = set()
        for t in tokens(r["a"]):
            m = re.fullmatch(r"cnt\.([mo])\.([a-z_]+)=(\d+)", t)
            if m:
                assert m.group(2) in WEIRDS, (r["case"], t)
                counted.add(m.group(2))
            for w in re.findall(r"weird\.([a-z0-9_]+)=", t):
                assert w in WEIRDS.values(), (r["case"], w)
            assert not t.startswith("cnt.") or m, (r["case"], t)
        if counted:
            assert counted == set(r["cause"].split(",")), r["case"]
        if r["route"] != "report" and not r["a"].startswith("report"):
            assert any(t.startswith("rows=") for t in tokens(r["a"])), r["case"]


def test_the_conditions_are_whole_and_hold_the_values():
    rs = rows(CONDITIONS)
    assert list(rs[0]) == ["id", "subject", "op", "value", "rule"]
    assert len({r["id"] for r in rs}) == len(rs)
    for r in rs:
        assert None not in r and None not in r.values() and r["rule"], r
        assert (r["op"] == "") == (r["value"] == ""), r
        assert r["op"] in ("", "=", "<=", ">="), r
    v = {r["id"]: r["value"] for r in rs}
    assert int(v["val-F"]) == 8 and int(v["val-O"]) == 2048 and int(v["val-K"]) == 100
    assert int(v["val-interval"]) == 60 and int(v["val-limit"]) == 102400
    # -max_len holds O and a session: P R W R Q R as the builder makes them is 18 + 17 + 35 + 37 + 24 + 17 = 148
    # octets, above the 119 checked here.
    assert int(v["fuzz-max-len"]) >= int(v["val-O"]) + 119
    # F failures fit in FuzzBuffer's 64 chunks.
    assert int(v["val-F"]) <= 64
    for need in ("cov-causes", "cov-drop", "cov-delete", "cov-paths", "cov-udp", "cov-tcp", "cov-not", "cov-left",
                 "pin-files", "pin-builder", "judge-ctl", "judge-route", "judge-r3", "fp-counts", "rerun-ed403",
                 "report-no-new-field", "s5-inputs", "builder-s5-7", "static-control", "builder-seq", "judge-viol"):
        assert need in v, need


def test_the_solved_headers_put_05_64_in_their_crc():
    # D2's C1: a header of length 0 to 4 whose CRC octets are 05 64, so W's
    # frame starts at its octet 8 (builder facts, desk).
    v = {r["id"]: r["value"] for r in rows(CONDITIONS)}
    for l4, src in (("udp", 5), ("tcp", 1)):
        for k in range(5):
            h = bytes.fromhex(v[f"builder-c1-{l4}-{k}"])
            assert len(h) == 8 and h[:2] == b"\x05\x64" and h[2] == k and h[3] == 0xC4
            assert int.from_bytes(h[6:8], "little") == src
            assert dnp3.crc(h) == b"\x05\x64", (l4, k)
            # No 05 64 inside it, so the scan's first candidate is at octet 8.
            assert b"\x05\x64" not in h[1:]


def test_the_false_magic_fails_and_w_starts_two_octets_later():
    w = dnp3.link(10, 1, True, dnp3.tpdu(1, dnp3.request(1, dnp3.DIRECT_OPERATE, dnp3.crob(0))))
    false = b"\x05\x64" + w
    assert len(w) == 35 and false[2:4] == b"\x05\x64"
    assert dnp3.crc(false[:8]) != false[8:10]
    p = dnp3.link(10, 1, True, dnp3.tpdu(0, dnp3.request(0, dnp3.READ, dnp3.all_objects(60, 1))))
    q = dnp3.link(10, 1, True, dnp3.tpdu(2, dnp3.request(2, dnp3.READ, b"".join(
        dnp3.all_objects(60, v) for v in (2, 3, 4)))))
    assert (len(p), len(q)) == (18, 24)


def frame_len(user):
    return 10 + user + 2 * -(-user // 16)


def test_the_builder_arithmetic():
    # builder-limit: B400, B401 and overlimit's application octets.
    assert 2 + 3 * 34131 + 5 == 102400
    assert 2 + 3 * 34133 == 102401
    assert 2 + 3 * 34214 + 5 == 102649 == 102400 + 249
    assert 411 * 249 + 61 == 102400
    # The other end's overlimit: 129 and IIN, then the same object headers.
    assert 4 + 3 * 34215 == 102649
    # builder-join: 2,048 application octets in 8 frames of 292 and one of 75.
    assert 4 + 7 + 2037 == 2048 and 8 * 249 + 56 == 2048
    assert frame_len(250) == 292 and frame_len(57) == 75 and 7 * 292 + 75 == 2119
    # embed and embedtail: a frame of link length 53 is 64 octets, W5's 35 fit at 20.
    assert frame_len(53 - 5) == 64 and 20 + 35 <= 64
    # builder-msgs: W1 is the transport octet and W's application control, W2
    # the other 19 octets. Under the controls an inserted FIR frame follows W1
    # in one fragment, whose function code is then the inserted frame's own
    # application control, C0h to CFh: the request's default arm (arm-3bdata).
    w = dnp3.request(0, dnp3.DIRECT_OPERATE, dnp3.crob(0))
    assert len(w) == 20 and frame_len(1 + 1) == 14 and frame_len(1 + 19) == 34
    for s in range(16):
        code = dnp3.request(s, dnp3.READ, dnp3.all_objects(60, 1))[0]
        assert 34 <= code <= 255 and code not in (129, 130, 131)


def chunks(frame):
    out, i = [], 10
    while i < len(frame):
        n = min(16, len(frame) - i - 2)
        out.append((frame[i:i + n], frame[i + n:i + n + 2]))
        i += n + 2
    return out


def candidate(buf, i):
    # The design's candidate (2.1, 2.2): 05 64, a passing header CRC, a length of 5 to 255.
    h = buf[i:i + 10]
    return len(h) == 10 and h[:2] == b"\x05\x64" and dnp3.crc(h[:8]) == h[8:] and h[2] >= 5


def test_s5_input_7_has_one_candidate_per_frame_at_its_densest():
    # D3's N1 on #698: 05 64 repeated gives no candidate, since the CRC of
    # 05 64 05 64 05 64 05 64 is 82 E4. Input (7) ends each frame with that
    # header and its CRC (builder-s5-7).
    v = {r["id"]: r["value"] for r in rows(CONDITIONS)}
    tail = bytes.fromhex(v["builder-s5-7"])
    run = b"\x05\x64" * 4
    assert dnp3.crc(run) == b"\x82\xe4" and tail == run + dnp3.crc(run)
    for src in (5, 1):  # m's link address over UDP and over TCP (builder-msgs)
        hdr = b"\x05\x64" + bytes([255, 0xC4, 10, 0, src, 0])
        f = hdr + dnp3.crc(hdr) + b"\x05\x64" * 136 + tail
        assert len(f) == frame_len(250) == 292 and f[:10] == dnp3.link(10, src, True, bytes(250))[:10]
        assert len(chunks(f)) == 16 and all(dnp3.crc(d) != c for d, c in chunks(f))
        assert [i for i in range(1, 292) if f[i:i + 2] == b"\x05\x64"] == list(range(10, 290, 2))
        for after in (b"", f):
            assert [i for i in range(1, 292) if candidate(f + after, i)] == [282]
        # The last offset at which a whole candidate fits inside the frame.
        assert len(f) - 10 == 282


def sampled(n, threshold=25, rate=1000):
    # Reporter::PermitNetWeird at v9.0.1 (report-weird-sampling).
    return sum(1 for c in range(1, n + 1) if c <= threshold or (c - threshold) % rate == 0)


def test_the_weird_counts_follow_the_sampling_rule():
    a = {r["case"]: r["a"] for r in rows(CASES)}
    assert sampled(2000) == 26 and "passes as 26 events" in a["dnp3-resync-udp-weird-burst"]
    assert sampled(201) == 25 and "dnp3_corrupt_app_chunk_checksum=25" in a["dnp3-resync-udp-report-cap"]


# P4-4-HR2325S deliverable 3: the cases of design 3.2 (D4-112 item 3.5, D4-122 item 2.8), each citing its item.
# Items 12 and 18 are pinned as their variants only (12a, 12b; 18a to 18c).
ITEMS = {str(i) for i in range(1, 19)} - {"12", "18"} | {"9a", "9b", "9c", "10a", "10b", "12a", "12b", "18a", "18b", "18c"}
FIRST_D3 = "dnp3-resync-udp-insert-valid-middle"


def check_items(rs):
    names = [r["case"] for r in rs]
    new = rs[names.index(FIRST_D3):]
    assert all(r["route"] in ("seq", "surface") and "design 3.2 item" in r["a"] for r in new)
    assert {m.group(1) for r in new for m in re.finditer(r"design 3\.2 item (\d+[abc]?)\b", r["a"])} == ITEMS
    # Design 3.3: link-retry-middle's a cell narrows from report.
    lrm = next(r for r in rs if r["case"] == "dnp3-resync-udp-link-retry-middle")
    assert lrm["a"].startswith("P=seen; W=seen; Q=seen; rows=none;") and lrm["ctl"] == "report"


def test_every_design_3_2_item_has_its_cases():
    check_items(rows(CASES))


def test_the_item_check_fails_its_control():
    # Control: the wrap case (item 4) left out.
    rs = [r for r in rows(CASES) if r["case"] != "dnp3-resync-udp-seq-wrap"]
    try:
        check_items(rs)
    except AssertionError:
        return
    raise AssertionError("the item check passed with item 4 left out")


# D1's rulings on #787 (to be recorded in D4-124). Each check has a control below: its text as it stood at
# 9e3da29e, which the check must fail.

# Ruling 1 (D3's B1): HR-25 closes on these routes (judge-route).
CLOSURE = ROUTES | {"insert", "seq", "surface"}


def conds():
    return {r["id"]: r["rule"] for r in rows(CONDITIONS)}


def check_closure(rule, rs):
    m = re.search(r"Routes: (.*?)\. HR-25 closes only if every case of every route passes under C2A and is valid",
                  rule)
    assert m, rule
    assert {item.split(",")[0] for item in m.group(1).split("; ")} == CLOSURE
    assert CLOSURE <= {r["route"] for r in rs}
    # judge-ctl's validity rule reaches insert, whose controls each name the write absent.
    assert "judge-ctl's validity rule (W seen under a control reads unknown) holds for R1 to R4 and insert" in rule
    assert all(tokens(r["ctl"])[0] in ("W=absent", "W6=absent") for r in rs if r["route"] == "insert")
    assert "dnp3-resync-udp-substitution-missed passes only as pinned (missed)" in rule


def test_hr25_closes_only_when_every_route_of_the_fix_passes():
    check_closure(conds()["judge-route"], rows(CASES))


# Ruling 2 (finding A): rule (A) (HR-23 design 2.3) as the pinned rows read the arms (arm-3bdata).
def rule_a_throws(code, n):
    """An n-octet fragment with this code under rule (A): True if its parser rejects it, False if it parses, None
    where these rows do not say. 129 to 131 at 4 octets or more go to the response parser, which takes a bare
    header and rejects one object octet (badobj, HR-23 design 4.7). Every other fragment goes to the request
    parser, whose default arm takes codes 34 to 255 with 2 octets or more and parses (arm-3bdata)."""
    if 129 <= code <= 131 and n >= 4:
        return {4: False, 5: True}.get(n)
    if 34 <= code <= 255 and n >= 2:
        return False
    return None


def check_short_129s(c):
    # judge-twins: the other end's throw is builder-seq's badobj, which rule (A) rejects.
    assert re.search(r"throw becomes (\w+)", c["judge-twins"]).group(1) == "badobj"
    code, n = map(int, re.search(r"badobj: a (\d+) of (\d+) application octets", c["builder-seq"]).groups())
    assert rule_a_throws(code, n) is True
    # chg-malformed: a 129 to 131 of 2 or 3 octets parses by rule (A), so it counts nothing.
    clause = re.search(r"a code of 129 to 131 with 2 or 3 octets, from either side: ([^;]+);", c["chg-malformed"])
    assert "no count" in clause.group(1) and "app_parse" not in clause.group(1), clause.group(1)
    assert all(rule_a_throws(code, k) is False for code in (129, 130, 131) for k in (2, 3))


def test_the_other_ends_throw_and_the_short_129s_follow_rule_a():
    check_short_129s(conds())


# Ruling 3 (finding B): a UDP flow's first datagram that throws.
def check_first_datagram_throws(rs):
    """Its controls differ: a silent stop under C0 and C1p (run 43772135241), one violation under C2 by (B') (HR-23
    design 2.3). So a UDP cell names no viol= and gives the run; over TCP, NextStream's catch gives viol=1."""
    first = [r for r in rs if r["build"].startswith("fresh 5-tuple | T:throw")]
    assert {r["case"] for r in first} == {"dnp3-resync-udp-throw-alone", "dnp3-resync-tcp-throw-alone",
                                          "dnp3-resync-udp-short-read-first"}
    for r in first:
        named = [t for t in tokens(r["ctl"]) if t.startswith("viol=")]
        if r["l4"] == "udp":
            assert not named and "43772135241" in r["ctl"], r["case"]
        else:
            assert named == ["viol=1"], r["case"]


def test_a_first_datagram_that_throws_names_viol_by_transport():
    check_first_datagram_throws(rows(CASES))


# Ruling 4, D4's N1: an inserted middle segment I is absent under C2A, and seen under the controls, which check
# no transport number (design 3.2 items 1 to 3, 5 and 6).
def check_inserted_middles(rs):
    mids = [r for r in rs if re.search(r"\bI:(seg|sub)\(", r["build"])]
    assert len(mids) == 6
    for r in mids:
        assert "I=absent" in tokens(r["a"]) and "I=seen" in tokens(r["ctl"]), r["case"]


def test_an_inserted_middle_is_absent_and_seen_by_the_controls():
    check_inserted_middles(rows(CASES))


# Ruling 4, D3's N2: the default's "no analyzer violation" is viol=0 by judge-viol's count.
def check_viol_default(c):
    assert "no analyzer violation" in c["judge-defaults"]
    assert "The default's no analyzer violation (judge-defaults) is viol=0 by this count" in c["judge-viol"]


def test_the_default_violation_is_judge_viols_count():
    check_viol_default(conds())


def fails(check, *args):
    try:
        check(*args)
    except AssertionError:
        return True
    return False


def test_the_ruling_checks_fail_their_controls():
    rs, c = rows(CASES), conds()
    by = {r["case"]: r for r in rs}
    old_route = ("The run reports, per route, n of m cases that pass under C2A and are valid under the controls. "
                 "HR-25 closes only if every case of every route does. A route with a failing or unknown case stays "
                 "open in HR-25's row or moves to a row of its own (D1's ruling 6879752967 item 5). Routes: R1 a "
                 "failed frame then a write; R2 a bad header before confirmation then a session; R3 a TCP gap that "
                 "splits a frame then a write; R4 a link-only frame then a write.")
    assert fails(check_closure, old_route, rs)
    assert fails(check_closure, c["judge-route"].replace("; surface, D3's parse-surface cases", ""), rs)
    old = dict(c, **{"judge-twins": c["judge-twins"].replace(
        "throw becomes badobj (builder-seq), a 129 of 5 application octets that the response parser rejects, since "
        "rule (A) sends a 129 of 2 or 3 octets to the request parser's default arm, where it parses (D1's ruling 2 "
        "on #787);",
        "throw becomes C0h 81h 00h, 3 application octets, short of the 4-octet response header;")})
    assert old["judge-twins"] != c["judge-twins"] and fails(check_short_129s, old)
    old = dict(c, **{"chg-malformed": c["chg-malformed"].replace(
        "1 application octet: app_parse; a code of 129 to 131 with 2 or 3 octets, from either side: parsed by the "
        "request parser's default arm (rule (A), arm-3bdata), no count",
        "1 application octet, and a code of 129 to 131 with 2 or 3 octets, from either side: app_parse")})
    assert old["chg-malformed"] != c["chg-malformed"] and fails(check_short_129s, old)
    alone = dict(by["dnp3-resync-udp-throw-alone"],
                 ctl="named=yes; viol=1; note:conn.log's reading; the link-row reading is unknown (HR-23 note 4.1)")
    assert fails(check_first_datagram_throws, [alone if r["case"] == alone["case"] else r for r in rs])
    item5 = by["dnp3-resync-udp-fcb-repeat-middle"]
    item5 = dict(item5, a=item5["a"].replace("I=absent; ", ""), ctl="W=absent")
    assert fails(check_inserted_middles, [item5 if r["case"] == item5["case"] else r for r in rs])
    assert fails(check_viol_default, dict(c, **{"judge-viol": c["judge-viol"].split(" The default's")[0]}))


# P4-D6-S5ROWS (D4-132; D6's B1, B3 and N7 on #808; D3's 7242883892 and D4's 7242918155 on #810): S5's rows
# made measurable. Each check has named controls below, which it must fail: a row as it stood at dc917f77 or at
# 806c78db, or one fact of it undone.
S5_UNITS = {"fragments", "pairs", "frames", "scan runs"}
NUMBERS = {"seven": 7, "eight": 8}
SCANNED = "scanned_octets equal to its octets after the P R less 9 per scan run"
UDP_MAX, TCP_MAX = 1472, 1460   # s5-size's packing: one datagram, one segment
ENGINE = os.path.join(HERE, "..", "..", "..", "modules", "telemetry", "experiments", "engine-linux")


def s5_inputs(rule):
    """s5-inputs read as ({n: how input n is built}, {n: its validity clause}, the baseline's validity)."""
    m = re.fullmatch(r".*?: (\(1\) .*?)\. Each input is valid only if [^:]*: (\(1\) .*?)\. "
                     r"A baseline is valid only if (.*?)\. .*", rule)
    assert m, rule

    def numbered(part):
        out = {}
        for piece in re.split(r"; (?=\(\d\) )", part):
            head = re.match(r"\((\d)\)(?: and \((\d)\))? ", piece)
            assert head, piece
            for n in filter(None, head.groups()):
                assert int(n) not in out, piece
                out[int(n)] = piece[head.end():]
        return out

    return numbered(m.group(1)), numbered(m.group(2)), m.group(3)


def reach(clause):
    """The counts a validity clause says its input must reach: [(count, unit)]."""
    out = []
    for a, b, unit in re.findall(r"\b([a-z_]+)(?: and ([a-z_]+))?(?: each)? equal to its (scan runs|\w+)", clause):
        out += [(a, unit)] + ([(b, unit)] if b else [])
    return out


def check_s5_inputs(rule):
    build, valid, base = s5_inputs(rule)
    # Design 2.10's input (8) joins the seven: eight inputs, each with its validity clause.
    assert sorted(build) == list(range(1, 9)) and sorted(valid) == sorted(build), (sorted(build), sorted(valid))
    assert "each sized and packed as s5-size states" in rule
    # B3 (a) on #808: every input but (4), built never to confirm, starts after confirmation, so that the budget
    # before it (val-F, val-O, design 2.7) cannot end it; each but (3) says "after one P R" first.
    for n, text in build.items():
        assert ("never confirms" in text) if n == 4 else ("after one P R" in text or "after confirmation" in text), n
    for n in (1, 2, 5, 6, 7, 8):
        assert re.search(r"(^|: )after one P R, ", build[n]), (n, build[n])
    # B3 (b) and the brief's risk: each validity names a count of the closed set that the input must reach, so an
    # input that no analyzer read cannot meet it. B3 (c): no count is per datagram, which has no reading on TCP.
    for n, clause in valid.items():
        counts = [(c, u) for c, u in reach(clause) if c != "scanned_octets"]
        assert counts, (n, clause)
        assert all(cause in WEIRDS and unit in S5_UNITS for cause, unit in counts), (n, counts)
    # D3's B1 on #810: (2)'s chunk_crc alone also reads valid on a pair whose first frame starts no fragment, or
    # ends one; its zeros and no fragment parsed leave each chunk_crc on an end with a fragment in progress.
    assert reach(valid[2]) == [("chunk_crc", "pairs")], valid[2]
    for fact in (", every other count 0,", "no fragment parsed after the P R"):
        assert fact in valid[2], fact
    # (5) and (6): one count a scan run (design 2.1), and, since a run counts once whatever it carried, the octets
    # it stepped (D3's B2 and D4's N1 on #810), with every other count 0.
    assert reach(valid[5]) == [("header_crc", "scan runs"), ("scanned_octets", "octets")], valid[5]
    assert "one per datagram on UDP and one on TCP (design 2.1)" in valid[5]
    assert reach(valid[6]) == [("link_length", "scan runs"), ("scanned_octets", "octets")], valid[6]
    assert "counted the same way" in valid[6]
    for n in (5, 6):
        for fact in ("every other count 0", "no budget row", SCANNED):
            assert fact in valid[n], (n, fact)
    # (7): D3's B3 on #810, its density is in its bytes, which no count shows, so its layout is read from the capture.
    assert reach(valid[7]) == [("chunk_crc", "frames"), ("embedded_header", "frames")], valid[7]
    for fact in ("each datagram's on UDP and the stream's on TCP, cut every 292 octets, are each builder-s5-7's frame",
                 "read from the capture itself, not from how it was planned"):
        assert fact in valid[7], fact
    assert "five (1,460 octets) to a datagram" in build[7]   # D4's B1 on #810: 1,460 octets, not 1,472
    # Input (8), as design 2.10 states it.
    assert valid[8] == "transport_seq equal to its pairs and every other count 0", valid[8]
    for fact in ("a 13-octet FIR frame without FIN (user data: its transport octet alone)", "a 13-octet frame without "
                 "FIR, with valid CRCs", "the FIR frame's plus 2 mod 64", "56 pairs (1,456 octets) to a datagram",
                 "measured after confirmation only"):
        assert fact in build[8], fact
    # B1 on #808: a baseline reads valid only on a zero of every cause and the fragments it was built with, read as
    # its fc rows (D4's N2 on #810).
    for fact in ("every cause of the closed set is 0", "no dnp3_ weird", "no analyzer violation",
                 "the fragments it parses, read as its flow's fc rows in otsec_probe.log on each end (one per request "
                 "header and one per response header), equal how it was built"):
        assert fact in base, fact
    assert "An input or a baseline that reads invalid is reported so, and no ratio that uses it is judged" in rule


def test_s5s_inputs_each_name_a_count_to_reach_after_confirmation():
    check_s5_inputs(conds()["s5-inputs"])


def test_s5_inputs_5_6_and_8_are_built_as_their_counts_read():
    v = {r["id"]: r["value"] for r in rows(CONDITIONS)}
    # (5): the first header has the magic and fails its CRC, so header_crc starts the scan run, and no offset holds a
    # candidate, so the run ends only at the datagram's end (UDP) or the connection's (TCP): one header_crc a run.
    d = b"\x05\x64" * 736
    assert len(d) == 1472 and dnp3.crc(d[:8]) != d[8:10]
    assert not any(candidate(d, i) for i in range(len(d)))
    # (6): the first header has the magic, a passing CRC and link length 4, so link_length starts the run; every
    # 05 64 is such a header, none a candidate, so it is counted the same way.
    h = bytes.fromhex(v["builder-c1-udp-4"])
    d = h * 184
    assert len(d) == 1472 and dnp3.crc(d[:8]) == d[8:10] and d[2] == 4
    assert [i for i in range(len(d)) if d[i:i + 2] == b"\x05\x64"] == list(range(0, 1472, 8))
    assert not any(candidate(d, i) for i in range(len(d)))
    # (8): 13-octet frames, a number neither the next nor a repeat at every number and across the wrap, and 56 pairs
    # are the most that fit a 1,472-octet datagram.
    for src in (5, 1):  # m's link address over UDP and over TCP (builder-msgs)
        for n in range(64):
            fir = dnp3.link(10, src, True, bytes([0x40 | n]))       # FIR, no FIN
            other = dnp3.link(10, src, True, bytes([(n + 2) % 64]))  # no FIR
            assert len(fir) == len(other) == frame_len(1) == 13
            assert candidate(fir, 0) and candidate(other, 0)
            assert (n + 2) % 64 not in ((n + 1) % 64, n)
    assert 56 * 26 == 1456 <= 1472 < 57 * 26


def scanned(d):
    """The octets one scan run steps over d (design 2.1; D4's N1 on #810): the failed header's octet, then one an
    offset judged, up to the first candidate, or until 9 octets are left, which go with the run at its end."""
    assert not candidate(d, 0)
    i = 1
    while len(d) - i >= 10 and not candidate(d, i):
        i += 1
    return i


def test_s5_inputs_5_and_6_scan_every_octet_they_carry():
    # D3's B2 on #810: a scan run counts once, so a TCP stream of a few KiB reads the same header_crc (or
    # link_length) of 1 as one of 16 MiB. scanned_octets tells them apart: L - 9 a datagram on UDP, and the stream
    # less 9 on TCP (D4's N1), as s5-size sizes and packs them.
    v = {r["id"]: r["value"] for r in rows(CONDITIONS)}
    size = int(v["s5-size"])
    frame = dnp3.link(10, 5, True, bytes([0x40]))   # a candidate: a 13-octet frame with valid CRCs
    for unit in (b"\x05\x64", bytes.fromhex(v["builder-c1-udp-4"])):
        units, per = size // len(unit), UDP_MAX // len(unit)
        assert units * len(unit) == size and per * len(unit) == UDP_MAX
        full, last = unit * per, unit * (units % per)
        assert scanned(full) == len(full) - 9 and scanned(last) == len(last) - 9
        datagrams = -(-units // per)
        assert (units // per) * (len(full) - 9) + len(last) - 9 == size - 9 * datagrams
        # On TCP a run crosses every segment's end and ends at the connection's: the stream less 9.
        stream = unit * (3 * TCP_MAX // len(unit) + 7)
        assert scanned(stream) == len(stream) - 9
        # Controls: a candidate inside the run ends it early, and a stream that carried less reads less, with the
        # same count of 1 run.
        hit = full[:600] + frame + full[600 + len(frame):]
        assert len(hit) == len(full) and scanned(hit) == 600 < len(hit) - 9
        assert scanned(stream) != size - 9


def test_s5_input_2s_pair_can_meet_every_other_count_0():
    # D3's B1 on #810: (2) reads valid only with chunk_crc equal to its pairs and every other count 0, so its pair
    # must give no other count: two whole 13-octet headers, and no candidate inside the frame whose chunk CRC fails,
    # its 9 octets past the frame's end included (design 2.2's embedded-header check).
    for src in (5, 1):
        for n in (0, 1, 62, 63):
            fir = dnp3.link(10, src, True, bytes([0x40 | n]))   # FIR, no FIN: its transport octet alone
            ok = dnp3.link(10, src, True, bytes([(n + 1) % 64]))
            bad = ok[:11] + bytes([ok[11] ^ 0xFF]) + ok[12:]       # its chunk CRC's first octet inverted
            assert len(fir) == len(bad) == 13 and fir[10] & 0xC0 == 0x40
            assert candidate(fir, 0) and candidate(bad, 0)
            assert dnp3.crc(fir[10:11]) == fir[11:] and dnp3.crc(bad[10:11]) != bad[11:]
            d = (fir + bad) * 56
            assert len(d) == 1456 and [i for i in range(len(d)) if candidate(d, i)] == list(range(0, 1456, 13))


def s5_7_layout(octets, frame):
    """(7)'s validity read from its capture (D3's B3 on #810): its octets after the P R, cut every 292, each the
    frame."""
    return len(octets) % 292 == 0 and all(octets[i:i + 292] == frame for i in range(0, len(octets), 292))


def test_s5_input_7s_layout_is_read_from_the_capture():
    # D3's B3 on #810: zeros over offsets 10 to 281, with builder-s5-7's 10 octets kept, still fail the frame's
    # chunk CRCs (all but the last, whose leading zeros leave its CRC 82 E4) and leave the one candidate at 282, so
    # its counts read as (7)'s, at 4 header CRCs a frame. Only the layout read from the capture tells it apart.
    tail = bytes.fromhex({r["id"]: r["value"] for r in rows(CONDITIONS)}["builder-s5-7"])
    for l4 in ("udp", "tcp"):
        f = rc.s5_7_frame(l4)
        assert s5_7_layout(f * 5, f) and s5_7_layout(f * 57456, f)
        z = f[:10] + bytes(272) + tail
        assert len(z) == 292 and [dnp3.crc(d) == c for d, c in chunks(z)] == [False] * 15 + [True]
        assert [i for i in range(1, 292) if candidate(z + z, i)] == [282]
        assert [i for i in range(1, 291) if z[i:i + 2] == b"\x05\x64"] == [282, 284, 286, 288]
        assert not s5_7_layout(z * 5, f) and not s5_7_layout(f * 4 + z, f) and not s5_7_layout(f * 5 + f[:10], f)


def test_s5_input_7_costs_137_header_crcs_a_frame_on_the_build():
    # D4's N3 on #810: the check computes a header CRC at each 05 64 it finds, and the build's stops at its first
    # candidate, 282: 137 a frame. One that does not stop computes 140, and 05 64 alone would cost 141. Read from
    # the builder's frame and from builder-s5-7's row.
    tail = bytes.fromhex({r["id"]: r["value"] for r in rows(CONDITIONS)}["builder-s5-7"])
    for l4, src in (("udp", 5), ("tcp", 1)):
        hdr = b"\x05\x64" + bytes([255, 0xC4, 10, 0, src, 0])
        for f in (rc.s5_7_frame(l4), hdr + dnp3.crc(hdr) + b"\x05\x64" * 136 + tail):
            at = [i for i in range(1, len(f) - 1) if f[i:i + 2] == b"\x05\x64"]
            first = next(i for i in at if candidate(f + f, i))
            assert (first, at.index(first) + 1, len(at)) == (282, 137, 140)
        alone = f[:10] + b"\x05\x64" * 141
        assert len([i for i in range(1, 291) if alone[i:i + 2] == b"\x05\x64"]) == 141


def builder_session(l4):
    """P R W R Q R from the builder (resync_cases, builder-msgs): m's fragments and o's, one frame each."""
    f = rc.Flow(rc.Capture("s5", None, l4, 0, 41100))
    m, o = [], []
    for name in ("P", "W", "Q"):
        q = f.request(name)
        r = f.response(q)
        assert len(q.frames) == len(r.frames) == 1, name
        m.append(len(q.frames[0]))
        o.append(len(r.frames[0]))
    (throw,) = f.request("throw").frames
    return m, o, len(throw)


def end_packets(frags, limit, whole):
    """The packets of one end's octets (s5-size): whole fragments, as many as fit (UDP), or cut every limit."""
    if not whole:
        return -(-sum(frags) // limit)
    n, fill = 1, 0
    for f in frags:
        if fill + f > limit:
            n, fill = n + 1, 0
        fill += f
    return n


def check_s5_size(rs, in_step=False):
    """s5-size's arithmetic, from the units' own octets (D4's B1 and B2 on #810). in_step packs a baseline one
    fragment a packet, as the order P R W R Q R does: the control of the claim on packets."""
    r = rs["s5-size"]
    size = int(r["value"])
    assert r["op"] == "<=" and size == 16777216, r
    rule = r["rule"]
    m, o, throw = builder_session("udp")
    assert builder_session("tcp") == (m, o, throw)
    sess = sum(m) + sum(o)
    pair, short, c1, s57 = 2 * frame_len(1), frame_len(1), len(bytes.fromhex(rs["builder-c1-udp-4"]["value"])), 292
    unit = {1: throw, 2: pair, 3: short, 4: short, 5: 2, 6: c1, 7: s57, 8: pair}
    for fact in ("An input's octets are those of its units, after its P R where it has one",
                 f"a baseline's are those of its sessions, P R W R Q R of {sess} octets",
                 "Each input and each baseline is the largest whole number of its units within this size",
                 f"(1) {size // throw:,} throws of {throw} octets, (5) {size // 2:,} of 05 64 and (6) {size // c1:,} of "
                 f"builder-c1-udp-4's {c1} octets, each exactly this size",
                 f"(2) and (8) {size // pair:,} pairs of {pair} octets ({size // pair * pair:,})",
                 f"(3) and (4) {size // short:,} frames of {short} ({size // short * short:,})",
                 f"(7) {size // s57:,} frames of {s57} ({size // s57 * s57:,})",
                 f"a baseline {size // sess:,} sessions ({size // sess * sess:,})",
                 f"On UDP a datagram holds whole units only, as many as fit in {UDP_MAX:,} octets: (1) {UDP_MAX // throw}, "
                 f"(2) and (8) {UDP_MAX // pair} pairs, (3) and (4) {UDP_MAX // short} frames, (5) {UDP_MAX // 2}, (6) "
                 f"{UDP_MAX // c1}, (7) {UDP_MAX // s57} frames, and a baseline's whole fragments of one end",
                 f"On TCP each end's octets are cut into segments of {TCP_MAX:,}, whatever the units",
                 "Every packet is full but its end's last, except an input's P and R, each a packet of its own",
                 "A baseline's ends each send their own fragments in their order (m: P, W and Q; o: their R), and o's "
                 "next packet goes as soon as m has sent the whole of every request it answers, m's otherwise",
                 "So a baseline carries its octets in no more packets than any input of its transport on TCP, and in "
                 "at most 1 % more on UDP", "about 60 times an input's packets",
                 "Each input and each baseline is one connection: one 5-tuple, its P R first where it has one, and "
                 "consecutive packets 1 ms apart in packet time", "so that the capture lies within val-interval"):
        assert fact in rule, fact
    for n in (1, 5, 6):
        assert size % unit[n] == 0, n
    # The claim on packets, computed: the inputs' and the baseline's packets that carry DNP3 octets.
    nses, data = size // sess, []
    for l4, limit in (("udp", UDP_MAX), ("tcp", TCP_MAX)):
        ins = []
        for n, u in unit.items():
            k = size // u
            ins.append((-(-k // (limit // u)) if l4 == "udp" else -(-(k * u) // limit)) + (0 if n == 4 else 2))
        for s in (nses, 2 * nses):   # the baseline, and the leg's (s5-sensitivity)
            base = (6 * s if in_step else end_packets(m * s, limit, l4 == "udp") + end_packets(o * s, limit, l4 == "udp"))
            data.append(base)
        base = data[-2]
        assert (base <= min(ins)) if l4 == "tcp" else (min(ins) < base <= 1.01 * min(ins)), (l4, base, ins)
        assert 59 < 6 * nses / min(ins) < 61, l4
        data += ins
    # 1 ms apart, a data packet and a bare ACK each on TCP, the handshake and the FIN exchange: under val-interval.
    assert 2 * max(data) + 10 < int(rs["val-interval"]["value"]) * 1000, max(data)


def test_s5s_size_is_whole_units_and_its_packing_holds_its_packets():
    check_s5_size({r["id"]: r for r in rows(CONDITIONS)})


def check_s5_metric(rule):
    # B3 (d) on #808: one form. The input, the baseline and the header-only capture each take the median of their
    # own s5-runs runs, and the header-only median is subtracted from the other two medians, not run by run.
    for fact in ("Each input, each baseline and the header-only capture take the median of their own s5-runs runs, "
                 "each on a fresh process", "The header-only median is subtracted from the input's median and from "
                 "the baseline's, never run by run", "an input's ratio is its net median over that of the baseline of "
                 "its transport"):
        assert fact in rule, fact
    # What the row keeps: the process, the runner image and the shipped script (D3's N1).
    for fact in ("User plus system CPU time of the zeek -r process", "on the counted run's runner image",
                 "with the shipped script loaded (D3's N1)", "A run without that proof does not count"):
        assert fact in rule, fact
    # D4's B3 on #810: the same scripts in every timed run, the proof read from each run's own output, the
    # header-only run's included, and where each validity count is read.
    for fact in ("Every timed run, of an input, a baseline or the capture that holds only its file header, loads the "
                 "same scripts", "probe.zeek and A's script part zeek-patch/resync.zeek, as the unit mode loads them",
                 "zeek-patch/viol.zeek, for the violations (judge-viol)", "Zeek's misc/loaded-scripts",
                 "its loaded_scripts.log, which misc/loaded-scripts writes at the start of every run, the header-only "
                 "run's included, names probe.zeek and resync.zeek",
                 "Validity (s5-inputs) is read from each timed run's own output, and holds only if it holds on every run",
                 "a cause's count and scanned_octets from that end's last resync row in otsec_probe.log, an end with "
                 "no resync row reading every count 0", "a budget row as a resync row whose why is budget",
                 "a fragment parsed as an fc row in otsec_probe.log", "a dnp3_ weird from weird.log",
                 "a violation from otsec_viol.log"):
        assert fact in rule, fact
    # D3's B4 on #810: a median at or below 0 passes both the leg and val-ratio.
    assert "Every net median that a ratio or s5-sensitivity uses must be above 0, or no ratio of that dispatch is " \
           "judged" in rule
    # D3's B5 on #810: a run that does not end is the input's worst cost, not a missing measurement.
    for fact in ("Every run must end with exit 0", "crashes, is killed, runs out of memory or does not end within the "
                 "time the harness gives each run, short of the job's","is not invalid: it is judged above val-ratio whatever its other runs or the leg read",
                 "reported with that run's exit status and duration", "named in the record as a crash or overload "
                 "finding for HR-25 (design 2.11)", "The same on a baseline, the leg's included, or on the header-only "
                 "capture is a harness fault, and no ratio of that dispatch is judged"):
        assert fact in rule, fact


def test_s5s_metric_subtracts_the_header_only_median():
    check_s5_metric(conds()["s5-metric"])


def test_s5s_metric_names_scripts_that_exist():
    for path in ("probe.zeek", os.path.join("zeek-patch", "resync.zeek"), os.path.join("zeek-patch", "viol.zeek")):
        assert os.path.isfile(os.path.join(ENGINE, path)), path


def check_s5_sensitivity(rs):
    # N7 (B2's leg) on #808: the dispatch shows that its metric reads the engine's work, or judges no ratio.
    assert "s5-sensitivity" in rs
    r = rs["s5-sensitivity"]
    assert r["op"] == ">=" and float(r["value"]) == 1.5, r
    m, o, _ = builder_session("udp")
    sess = sum(m) + sum(o)
    n = 2 * (int(rs["s5-size"]["value"]) // sess)
    for fact in ("On each transport, in the same dispatch as the inputs",
                 f"the baseline of twice the sessions of the baseline at s5-size ({n:,} sessions, {n * sess:,} octets)",
                 "packed as s5-size states", "valid by s5-inputs' rule for a baseline and measured as s5-metric states",
                 f"reads a net median at least {r['value']} times that of the baseline at s5-size",
                 "If it fails on either transport, or its baseline reads invalid, no ratio of that dispatch is judged"):
        assert fact in r["rule"], fact


def test_s5s_sensitivity_leg_gates_every_ratio():
    check_s5_sensitivity({r["id"]: r for r in rows(CONDITIONS)})


def check_s5_conclusion(c):
    # N7 (B1's rule) on #808: S5 concludes only on what it measured, and on medians above 0 (D3's B4 on #810); a
    # run that did not end judges its input, not S5's measurement (D3's B5).
    assert "s5-conclusion" in c
    rule = c["s5-conclusion"]
    m = re.match(r"S5 concludes only when, on both transports: each of the (\w+) inputs of s5-inputs reads valid, or "
                 r"is judged above val-ratio for a run that did not end \(s5-metric\); the baseline at s5-size reads "
                 r"valid; s5-sensitivity passes; and every net median that a ratio or the leg uses is above 0 "
                 r"\(s5-metric\)\. Otherwise S5 stays open: ", rule)
    assert m and NUMBERS.get(m.group(1)) == len(s5_inputs(c["s5-inputs"])[0]), rule
    assert "the record names each input, baseline, median or leg that did not" in rule
    assert "An input judged above val-ratio for a run that did not end adds the bound of val-R even while S5 stays " \
           "open" in rule
    assert "The bound of val-R is left out only when S5 has concluded with every input within val-ratio" in rule


def test_s5_concludes_only_on_every_input_baseline_and_leg():
    check_s5_conclusion(conds())


def check_s5_report(rule):
    # HR25-S5 deliverable 5: the report carries what S5 is judged by, not only its ratios.
    for fact in ("Per input and transport: its net median (s5-metric), the baseline's, their ratio, and the verdict "
                 "against val-ratio", "each input's and each baseline's validity (s5-inputs)", "the sensitivity leg on "
                 "each transport, with its baseline's validity and both net medians (s5-sensitivity)",
                 # D3's B3, D4's B1 and B2 on #810: the bytes measured, their size and their packets.
                 "each capture's SHA-256, its octets (the file's, and those s5-size counts) and its packets",
                 "for each run that did not end with exit 0, its exit status and duration (s5-metric)",
                 "the runner's ImageOS and ImageVersion beside the build's digest", "The measurement comes before the "
                 "image the counted run measures is fixed (design 2.10)"):
        assert fact in rule, fact


def test_s5s_report_states_validity_the_leg_and_the_image():
    check_s5_report(conds()["s5-report"])


def test_the_s5_checks_fail_their_controls():
    c = conds()
    rs = {r["id"]: r for r in rows(CONDITIONS)}
    i = c["s5-inputs"]

    def cut(text, old, new=""):
        assert old in text, old
        return text.replace(old, new)

    def row(rid, **kw):
        return dict(rs, **{rid: dict(rs[rid], **kw)})

    # s5-inputs: B3 (a) on #808, each of (1), (2), (5), (6), (7) and (8) without "after one P R" ((2), (5), (6) as at
    # dc917f77); and the inputs not tied to s5-size's packing.
    for n in (1, 2, 5, 6, 7, 8):
        assert fails(check_s5_inputs, re.sub(r"\(%d\) (.*?)after one P R, " % n, r"(%d) \1" % n, i, count=1))
    assert fails(check_s5_inputs, cut(i, ", each sized and packed as s5-size states"))
    # B3 (b) on #808: (5) valid on a zero count alone, as at dc917f77.
    v5 = ("(5) header_crc equal to its scan runs, one per datagram on UDP and one on TCP (design 2.1), every other "
          "count 0, no budget row, and scanned_octets equal to its octets after the P R less 9 per scan run, which "
          "also shows that no candidate ended a run (D3's B2 and D4's N1 on #810)")
    assert fails(check_s5_inputs, cut(i, v5, "(5) no candidate"))
    # B3 (c) on #808: (6) counted per datagram, as at dc917f77.
    assert fails(check_s5_inputs, cut(i, "(6) link_length equal to its scan runs, counted the same way",
                                      "(6) link_length equal to its datagrams"))
    # D3's B2 and D4's N1 on #810: (5) and (6) as at 806c78db, and each without its scanned_octets clause or its zeros.
    assert fails(check_s5_inputs, cut(i, v5, "(5) no candidate, no budget row, and header_crc equal to its scan runs, "
                                             "one per datagram on UDP and one on TCP (design 2.1)"))
    v6 = ("(6) link_length equal to its scan runs, counted the same way, every other count 0, no budget row, and "
          "scanned_octets equal to its octets after the P R less 9 per scan run")
    assert fails(check_s5_inputs, cut(i, v6, "(6) link_length equal to its scan runs, counted the same way"))
    for clause in (v5, v6):
        assert fails(check_s5_inputs, cut(i, clause, clause.replace(", and " + SCANNED, "")))
        assert fails(check_s5_inputs, cut(i, clause, clause.replace(" every other count 0,", "")))
    # D3's B1 on #810: (2) as at 806c78db, and without its zeros or its parse.
    v2 = ("(2) chunk_crc equal to its pairs, every other count 0, and no fragment parsed after the P R, so that each "
          "chunk_crc follows an accepted FIR frame (D3's B1 on #810)")
    assert fails(check_s5_inputs, cut(i, v2, "(2) chunk_crc equal to its pairs"))
    assert fails(check_s5_inputs, cut(i, v2, v2.replace(", every other count 0,", ",")))
    assert fails(check_s5_inputs, cut(i, v2, v2.replace("no fragment parsed after the P R", "its pairs whole")))
    # D3's B3 on #810: (7) without its layout read from the capture; and D4's B1, (7) packed as at 806c78db.
    assert fails(check_s5_inputs, re.sub(r", and its capture's octets after the P R.*?\(D3's B3 on #810\)", "", i))
    assert fails(check_s5_inputs, cut(i, "read from the capture itself, not from how it was planned",
                                      "as the build plan states it"))
    assert fails(check_s5_inputs, cut(i, "five (1,460 octets) to a datagram", "five to a 1,472-octet datagram or in a "
                                                                             "TCP stream"))
    # Input (8) absent, as at dc917f77; and (8) valid without its zeros.
    no8 = re.sub(r"; \(8\) transport_seq[^.]*", "", re.sub(r"; \(8\) .*?(?=\. Each input)", "", i, count=1))
    assert fails(check_s5_inputs, no8)
    assert fails(check_s5_inputs, cut(i, " and every other count 0"))
    # B1 on #808: a baseline valid with a violation, or with fragments that differ from its build; D4's N2 on #810,
    # its fragments with no reading named.
    assert fails(check_s5_inputs, cut(i, ", there is no analyzer violation"))
    assert fails(check_s5_inputs, re.sub(r", and the fragments it parses, read as .*?, equal how it was built", "", i))
    assert fails(check_s5_inputs, cut(i, ", read as its flow's fc rows in otsec_probe.log on each end (one per request "
                                         "header and one per response header),"))
    # s5-size: as at 806c78db; a count one off; UDP's datagram without its whole units; TCP's rule, P and R's own
    # packets, the baseline's order, or the one connection cut; and the claim on packets on a baseline packed in step.
    old_size = dict(rs["s5-size"], op="=", rule="Of DNP3 link-layer octets, within one frame, for each input and for "
                                                "each transport's valid baseline.")
    assert fails(check_s5_size, dict(rs, **{"s5-size": old_size}))
    sz = rs["s5-size"]["rule"]
    for old, new in (("645,277 pairs", "645,278 pairs"), ("113,359 sessions", "113,360 sessions"),
                     ("holds whole units only, as many as fit", "holds as many octets as fit"),
                     ("(7) 5 frames", "(7) 6 frames"),
                     ("On TCP each end's octets are cut into segments of 1,460, whatever the units. ", ""),
                     (", except an input's P and R, each a packet of its own", ""),
                     ("and o's next packet goes as soon as m has sent the whole of every request it answers, m's "
                      "otherwise", "in turn"),
                     ("consecutive packets 1 ms apart in packet time", "its packets in time order")):
        assert fails(check_s5_size, row("s5-size", rule=cut(sz, old, new)))
    assert fails(check_s5_size, dict(rs, **{"s5-size": dict(rs["s5-size"], op="=")}))
    assert fails(check_s5_size, rs, True)
    # s5-metric: as at dc917f77 and at 806c78db; subtracted run by run; D4's B3 on #810, its scripts, the proof or
    # the reading cut; D3's B4, medians at or below 0 judged; D3's B5, a run that does not end left out.
    old_metric = ("User plus system CPU time of the zeek -r process, minus that of a run on a capture that holds only its"
                  " file header, as the median of s5-runs runs, on the counted run's runner image, with the shipped "
                  "script loaded (D3's N1). A run without that script does not count.")
    assert fails(check_s5_metric, old_metric)
    m806 = ("User plus system CPU time of the zeek -r process, on the counted run's runner image, with the shipped "
            "script loaded (D3's N1). Each input, each baseline and the capture that holds only its file header take "
            "the median of their own s5-runs runs, each on a fresh process. The header-only median is subtracted from "
            "the input's median and from the baseline's, never run by run, and an input's ratio is its net median over "
            "that of the baseline of its transport (D6's B3 (d) on #808). A run without that script does not count.")
    assert fails(check_s5_metric, m806)
    mt = c["s5-metric"]
    assert fails(check_s5_metric, cut(mt, ", never run by run", ", run by run"))
    for part in (r" Every timed run, of an input,.*?Zeek's misc/loaded-scripts\.",
                 r" The proof that the shipped script was loaded is.*?\(D4's B3 on #810\)\.",
                 r" Validity \(s5-inputs\) is read.*?a violation from otsec_viol\.log\.",
                 r" Every net median that a ratio.*?\(D3's B4 on #810\)\.",
                 r" Every run must end with exit 0\..*?\(D3's B5 on #810\)\.",
                 r" The same on a baseline, the leg's included.*?\(D3's B5 on #810\)\."):
        assert re.search(part, mt), part
        assert fails(check_s5_metric, re.sub(part, "", mt, count=1))
    assert fails(check_s5_metric, cut(mt, "is not invalid: it is judged above val-ratio", "is invalid"))
    # s5-sensitivity: absent, as at dc917f77; a threshold that is not 1.5 or not a floor; the size not doubled; an
    # invalid baseline left out; and D3's N1 on #810, as at 806c78db.
    assert fails(check_s5_sensitivity, {k: r for k, r in rs.items() if k != "s5-sensitivity"})
    sens = rs["s5-sensitivity"]["rule"]
    for field, value in (("op", "<="), ("value", "1"),
                         ("rule", cut(sens, "226,718 sessions, 33,554,264 octets", "113,359 sessions, 16,777,132 octets")),
                         ("rule", cut(sens, ", or its baseline reads invalid")),
                         ("rule", cut(sens, "If it fails on either transport", "If it does not on either transport"))):
        assert fails(check_s5_sensitivity, row("s5-sensitivity", **{field: value}))
    # s5-conclusion: absent, as at dc917f77; seven inputs (s5-inputs without (8)); as at 806c78db; the leg, the
    # medians above 0 or the run that did not end dropped; the bound left out on an open S5.
    assert fails(check_s5_conclusion, {k: r for k, r in c.items() if k != "s5-conclusion"})
    assert fails(check_s5_conclusion, dict(c, **{"s5-inputs": no8}))
    c806 = ("S5 concludes only when, on both transports, all eight inputs of s5-inputs and the baseline at s5-size read "
            "valid and s5-sensitivity passes. Otherwise S5 stays open: the record names each input, baseline or leg "
            "that did not, a further PR rebuilds it, and D1 dispatches again. The bound of val-R is left out only when "
            "S5 has concluded with every input within val-ratio (D6's B1 and N7 on #808).")
    assert fails(check_s5_conclusion, dict(c, **{"s5-conclusion": c806}))
    cc = c["s5-conclusion"]
    for old in (" s5-sensitivity passes;", " and every net median that a ratio or the leg uses is above 0 (s5-metric)",
                ", or is judged above val-ratio for a run that did not end (s5-metric)",
                " An input judged above val-ratio for a run that did not end adds the bound of val-R even while S5 "
                "stays open (D3's B5 on #810).", " The bound of val-R is left out only when S5 has concluded with "
                "every input within val-ratio (D6's B1 and N7 on #808)."):
        assert fails(check_s5_conclusion, dict(c, **{"s5-conclusion": cut(cc, old)}))
    # s5-report: as at dc917f77; and without the validity, the leg, the captures, a run that did not end, or the image
    # and digest.
    assert fails(check_s5_report, "Each input's median, the baseline's, and their ratio, per transport, judged against "
                                  "val-ratio. The measurement comes before the image the counted run measures is fixed "
                                  "(design 2.10).")
    for fact in ("; each input's and each baseline's validity (s5-inputs)", "; the sensitivity leg on each transport, "
                 "with its baseline's validity and both net medians (s5-sensitivity)", "; each capture's SHA-256, its "
                 "octets (the file's, and those s5-size counts) and its packets",
                 "; for each run that did not end with exit 0, its exit status and duration (s5-metric)",
                 "; and the runner's ImageOS and ImageVersion beside the build's digest"):
        assert fails(check_s5_report, cut(c["s5-report"], fact))
