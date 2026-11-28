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

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = os.path.join(HERE, "resync-cases.tsv")
CONDITIONS = os.path.join(HERE, "resync-conditions.tsv")
CASES_SHA256 = "5801290f39a6aeb3f44b511ef34d2d18fd2bbe2fcd1ca9b800bd3f041ad1da40"
CONDITIONS_SHA256 = "1a61f2f598ba9e13b6650844b83d6330b4db266863a3258ec1bdfe921aac86fd"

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
    # -max_len holds O and a session (P R W R Q R: 18 + 14 + 35 + 14 + 24 + 14 octets).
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


# P4-D6-S5ROWS (D4-132; D6's B1, B3 and N7 on #808): S5's rows made measurable. Each check has named controls
# below, which it must fail: a row as it stood at dc917f77, or one fact of it undone.
S5_UNITS = {"fragments", "pairs", "frames", "scan runs"}
NUMBERS = {"seven": 7, "eight": 8}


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
    """The counts a validity clause says its input must reach: [(cause, unit)]."""
    out = []
    for a, b, unit in re.findall(r"\b([a-z_]+)(?: and ([a-z_]+))?(?: each)? equal to its (scan runs|\w+)", clause):
        out += [(a, unit)] + ([(b, unit)] if b else [])
    return out


def check_s5_inputs(rule):
    build, valid, base = s5_inputs(rule)
    # Design 2.10's input (8) joins the seven: eight inputs, each with its validity clause.
    assert sorted(build) == list(range(1, 9)) and sorted(valid) == sorted(build), (sorted(build), sorted(valid))
    # B3 (a): every input but (4), built never to confirm, starts after confirmation, so that the budget before it
    # (val-F, val-O, design 2.7) cannot end it; (2), (5), (6) and (8) say so as (1) and (7) do.
    for n, text in build.items():
        assert ("never confirms" in text) if n == 4 else ("after one P R" in text or "after confirmation" in text), n
    for n in (2, 5, 6, 8):
        assert re.search(r"(^|: )after one P R, ", build[n]), (n, build[n])
    # B3 (b) and the brief's risk: each validity names a count of the closed set that the input must reach, so an
    # input that no analyzer read cannot meet it. B3 (c): no count is per datagram, which has no reading on TCP.
    for n, clause in valid.items():
        counts = reach(clause)
        assert counts, (n, clause)
        assert all(cause in WEIRDS and unit in S5_UNITS for cause, unit in counts), (n, counts)
    assert ("header_crc", "scan runs") in reach(valid[5]) and "no candidate" in valid[5] and "no budget row" in valid[5]
    assert "one per datagram on UDP and one on TCP (design 2.1)" in valid[5]
    assert reach(valid[6]) == [("link_length", "scan runs")] and "counted the same way" in valid[6]
    # Input (8), as design 2.10 states it.
    assert valid[8] == "transport_seq equal to its pairs and every other count 0", valid[8]
    for fact in ("a 13-octet FIR frame without FIN (user data: its transport octet alone)", "a 13-octet frame without "
                 "FIR, with valid CRCs", "the FIR frame's plus 2 mod 64", "56 pairs (1,456 octets) to a datagram",
                 "measured after confirmation only"):
        assert fact in build[8], fact
    # B1: a baseline reads valid only on a zero of every cause and the fragments it was built with.
    for fact in ("every cause of the closed set is 0", "no dnp3_ weird", "no analyzer violation",
                 "the fragments it parses equal how it was built"):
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


def check_s5_metric(rule):
    # B3 (d): one form. The input, the baseline and the header-only capture each take the median of their own
    # s5-runs runs, and the header-only median is subtracted from the other two medians, not run by run.
    for fact in ("Each input, each baseline and the capture that holds only its file header take the median of their "
                 "own s5-runs runs, each on a fresh process", "The header-only median is subtracted from the input's "
                 "median and from the baseline's, never run by run", "an input's ratio is its net median over that of "
                 "the baseline of its transport"):
        assert fact in rule, fact
    # What the row keeps: the process, the runner image and the shipped script (D3's N1).
    for fact in ("User plus system CPU time of the zeek -r process", "on the counted run's runner image",
                 "with the shipped script loaded (D3's N1)", "A run without that script does not count"):
        assert fact in rule, fact


def test_s5s_metric_subtracts_the_header_only_median():
    check_s5_metric(conds()["s5-metric"])


def check_s5_sensitivity(rs):
    # N7 (B2's leg): the dispatch shows that its metric reads the engine's work, or judges no ratio.
    assert "s5-sensitivity" in rs
    r = rs["s5-sensitivity"]
    assert r["op"] == ">=" and float(r["value"]) == 1.5, r
    for fact in ("On each transport, in the same dispatch as the inputs",
                 f"the baseline at twice s5-size ({2 * int(rs['s5-size']['value']):,} octets)",
                 "valid by s5-inputs' rule for a baseline and measured as s5-metric states",
                 f"reads a net median at least {r['value']} times that of the baseline at s5-size",
                 "If it does not on either transport, or its baseline reads invalid, no ratio of that dispatch is judged"):
        assert fact in r["rule"], fact


def test_s5s_sensitivity_leg_gates_every_ratio():
    check_s5_sensitivity({r["id"]: r for r in rows(CONDITIONS)})


def check_s5_conclusion(c):
    # N7 (B1's rule): S5 concludes only on what it measured.
    assert "s5-conclusion" in c
    rule = c["s5-conclusion"]
    m = re.match(r"S5 concludes only when, on both transports, all (\w+) inputs of s5-inputs and the baseline at "
                 r"s5-size read valid and s5-sensitivity passes\. Otherwise S5 stays open: ", rule)
    assert m and NUMBERS.get(m.group(1)) == len(s5_inputs(c["s5-inputs"])[0]), rule
    assert "the record names each input, baseline or leg that did not" in rule
    assert "The bound of val-R is left out only when S5 has concluded with every input within val-ratio" in rule


def test_s5_concludes_only_on_every_input_baseline_and_leg():
    check_s5_conclusion(conds())


def check_s5_report(rule):
    # HR25-S5 deliverable 5: the report carries what S5 is judged by, not only its ratios.
    for fact in ("Per input and transport: its net median (s5-metric), the baseline's, their ratio, and the verdict "
                 "against val-ratio", "each input's and each baseline's validity (s5-inputs)", "the sensitivity leg on "
                 "each transport, with its baseline's validity and both net medians (s5-sensitivity)", "the runner's "
                 "ImageOS and ImageVersion beside the build's digest", "The measurement comes before the image the "
                 "counted run measures is fixed (design 2.10)"):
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

    # s5-inputs: B3 (a), each of (2), (5), (6) and (8) without "after one P R" ((2), (5), (6) as at dc917f77).
    for n in (2, 5, 6, 8):
        assert fails(check_s5_inputs, re.sub(r"\(%d\) (.*?)after one P R, " % n, r"(%d) \1" % n, i, count=1))
    # B3 (b): (5) valid on a zero count alone, as at dc917f77.
    assert fails(check_s5_inputs, cut(i, "(5) no candidate, no budget row, and header_crc equal to its scan runs, one "
                                         "per datagram on UDP and one on TCP (design 2.1)", "(5) no candidate"))
    # B3 (c): (6) counted per datagram, as at dc917f77.
    assert fails(check_s5_inputs, cut(i, "(6) link_length equal to its scan runs, counted the same way",
                                      "(6) link_length equal to its datagrams"))
    # Input (8) absent, as at dc917f77; and (8) valid without its zeros.
    no8 = re.sub(r"; \(8\) transport_seq[^.]*", "", re.sub(r"; \(8\) .*?(?=\. Each input)", "", i, count=1))
    assert fails(check_s5_inputs, no8)
    assert fails(check_s5_inputs, cut(i, " and every other count 0"))
    # B1: a baseline valid with a violation, or with fragments that differ from its build.
    assert fails(check_s5_inputs, cut(i, ", there is no analyzer violation"))
    assert fails(check_s5_inputs, cut(i, ", and the fragments it parses equal how it was built", ""))
    # s5-metric: as at dc917f77, and subtracted run by run.
    old_metric = ("User plus system CPU time of the zeek -r process, minus that of a run on a capture that holds only its"
                  " file header, as the median of s5-runs runs, on the counted run's runner image, with the shipped "
                  "script loaded (D3's N1). A run without that script does not count.")
    assert fails(check_s5_metric, old_metric)
    assert fails(check_s5_metric, cut(c["s5-metric"], ", never run by run", ", run by run"))
    # s5-sensitivity: absent, as at dc917f77; a threshold that is not 1.5 or not a floor; the size not doubled; and
    # an invalid baseline left out.
    assert fails(check_s5_sensitivity, {k: r for k, r in rs.items() if k != "s5-sensitivity"})
    for field, value in (("op", "<="), ("value", "1"), ("rule", cut(rs["s5-sensitivity"]["rule"], "33,554,432",
                                                                    "16,777,216")),
                         ("rule", cut(rs["s5-sensitivity"]["rule"], ", or its baseline reads invalid"))):
        assert fails(check_s5_sensitivity, dict(rs, **{"s5-sensitivity": dict(rs["s5-sensitivity"], **{field: value})}))
    # s5-conclusion: absent, as at dc917f77; seven inputs (s5-inputs without (8)); the leg dropped; the bound left
    # out on an open S5.
    assert fails(check_s5_conclusion, {k: r for k, r in c.items() if k != "s5-conclusion"})
    assert fails(check_s5_conclusion, dict(c, **{"s5-inputs": no8}))
    assert fails(check_s5_conclusion, dict(c, **{"s5-conclusion": cut(c["s5-conclusion"], " and s5-sensitivity passes")}))
    assert fails(check_s5_conclusion, dict(c, **{"s5-conclusion": c["s5-conclusion"].split(" The bound of val-R")[0]}))
    # s5-report: as at dc917f77; and without the validity, the leg, or the image and digest.
    assert fails(check_s5_report, "Each input's median, the baseline's, and their ratio, per transport, judged against "
                                  "val-ratio. The measurement comes before the image the counted run measures is fixed "
                                  "(design 2.10).")
    for fact in ("; each input's and each baseline's validity (s5-inputs)", "; the sensitivity leg on each transport, "
                 "with its baseline's validity and both net medians (s5-sensitivity)", "; and the runner's ImageOS and "
                 "ImageVersion beside the build's digest"):
        assert fails(check_s5_report, cut(c["s5-report"], fact))
