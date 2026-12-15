"""Tests of HR-26's measurement tools (D4, P4-4-L8): the bad-checksum
captures' builder, and the reader's counts and tables, each with a control
(a named mutation that the test must catch). Stdlib and pytest only. The
engine and its script (hr26.zeek) are exercised by the measurement's own job,
which fails when a reading is not sound."""

import copy
import json
import os
import struct
import sys
import types

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hr26_crc  # noqa: E402
import hr26_read  # noqa: E402

ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "integration", "gt_pcap"))
import dnp3  # noqa: E402
import pcapfile  # noqa: E402


def payload(data):
    """The TCP payload of an untagged IPv4/TCP frame, padding cut."""
    ip_len = struct.unpack("!H", data[16:18])[0]
    return data[14 + 20 + 20:14 + ip_len]


def blocks_ok(frame):
    """Every CRC of a DNP3 link frame: the header's, then each data block's."""
    if frame[:2] != b"\x05\x64" or dnp3.crc(frame[:8]) != frame[8:10]:
        return False
    body, ok = frame[10:], True
    while body:
        blk, body = body[:18], body[18:]
        ok = ok and len(blk) > 2 and dnp3.crc(blk[:-2]) == blk[-2:]
    return ok


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    d = tmp_path_factory.mktemp("d4-hr26-crc")
    assert hr26_crc.main(str(d)) == 0
    meta = {m["capture"]: m for m in json.load(open(d / "crc.json", encoding="utf-8"))}
    return d, meta


def frames_of(d, name):
    return pcapfile.read(str(d / (name + ".pcap")))


def test_control_capture_holds_six_valid_polls_and_every_crc_holds(built):
    d, meta = built
    fs = frames_of(d, "crc-ctl")
    assert len(meta["crc-ctl"]["requests"]) == 6 and len(meta["crc-ctl"]["responses"]) == 6
    assert meta["crc-ctl"]["bad"] is None
    for f in fs:
        p = payload(f.data)
        if p:
            assert blocks_ok(p)


@pytest.mark.parametrize("name", ["crc-req", "crc-resp", "crc-inj"])
def test_the_bad_frame_alone_fails_its_checksum_and_every_other_frame_holds(built, name):
    d, meta = built
    fs = frames_of(d, name)
    bad = meta[name]["bad"][0]
    for n, f in enumerate(fs, 1):
        p = payload(f.data)
        if p:
            assert blocks_ok(p) == (n != bad), (name, n)
    assert bad not in [n for n, _ in meta[name]["requests"] + meta[name]["responses"]]


def test_the_injected_decoy_goes_to_an_unowned_mac_on_the_sequence_range_the_poll_then_uses(built):
    d, meta = built
    fs = frames_of(d, "crc-inj")
    bad = meta["crc-inj"]["bad"][0]
    nxt = [n for n, _ in meta["crc-inj"]["requests"] if n > bad][0]
    tcp = lambda n: struct.unpack("!I", fs[n - 1].data[38:42])[0]
    assert fs[bad - 1].data[:6] == bytes.fromhex("02000000" "00fe")
    assert tcp(bad) == tcp(nxt)
    assert len(payload(fs[bad - 1].data)) == len(payload(fs[nxt - 1].data))
    assert payload(fs[bad - 1].data)[:-1] == payload(fs[nxt - 1].data)[:-1]


def test_control_a_builder_that_flips_nothing_is_caught(built, monkeypatch, tmp_path):
    monkeypatch.setattr(hr26_crc, "bad", lambda o: o)
    assert hr26_crc.main(str(tmp_path)) == 0
    meta = {m["capture"]: m for m in json.load(open(tmp_path / "crc.json", encoding="utf-8"))}
    fs = frames_of(tmp_path, "crc-req")
    p = payload(fs[meta["crc-req"]["bad"][0] - 1].data)
    assert blocks_ok(p)  # the check in the test above would fail here, as it must


# --- the reader ---

M, O = "192.0.2.150", "192.0.2.160"
SEL = dict(src=M, sport=47301, dst=O, dport=20000, protocol="dnp3", frames=[1], note={"verdict": "attack"})


def row(kind, ts=1.0, n=0, **kw):
    r = dict(ts=ts, uid="C1", kind=kind, orig_h=M, orig_p=47301, resp_h=O, resp_p=20000, n=n)
    r.update(kw)
    return r


CONN = [{"uid": "C1", "id.orig_h": M, "id.orig_p": 47301, "id.resp_h": O, "id.resp_p": 20000}]


def read(rows, probe=(), modbus=(), weird=(), sel=SEL):
    return hr26_read.session(sel, {"hr26": rows}, {1: 1_000_000}, list(probe), list(modbus), list(weird), CONN)


def test_a_reuse_counts_for_ii_only_when_old_space_data_follows_it():
    assert read([row("syn"), row("connection_reused", n=1)])["ii"] == 0
    s = read([row("syn"), row("connection_reused", n=1), row("old_space_data", ts=2.0, n=1)])
    assert (s["ii"], s["reuse_events"]) == (1, 1)


def test_old_space_data_of_another_reuse_is_not_counted():
    s = read([row("syn"), row("connection_reused", n=1), row("old_space_data", n=2)])
    assert s["ii"] == 0


def test_ambiguous_space_data_is_reported_and_not_counted():
    s = read([row("syn"), row("connection_reused", n=1), row("ambiguous_space_data", n=1)])
    assert (s["ii"], s["ii_b"], s["ambiguous"]) == (0, 0, 1)


def test_first_data_off_the_isn_counts_for_ii_b_and_not_for_ii():
    s = read([row("syn"), row("connection_reused", n=1), row("first_data_off_isn", n=1)])
    assert (s["ii"], s["ii_b"]) == (0, 1)
    s = read([row("syn"), row("first_data_off_isn", n=1)])  # no reuse event: nothing to count
    assert (s["ii"], s["ii_b"]) == (0, 0)


def test_each_control_reads_its_own_rows_for_ii_by_reuse_number():
    rows = [row("syn"), row("connection_reused", n=1), row("connection_reused", n=2),
            row("old_space_data", n=1),
            row("old_space_data_unrefined", n=1), row("old_space_data_unrefined", n=2),
            row("ambiguous_space_data_unrefined", n=2),
            row("old_space_data_reset", n=3), row("ambiguous_space_data_reset", n=1)]
    s = read(rows)
    assert (s["ii"], s["ii_unrefined"], s["ii_reset"]) == (1, 2, 0)  # reset's n=3 has no reuse event
    assert (s["amb_unrefined"], s["amb_reset"], s["ambiguous"]) == (1, 1, 0)


def test_a_control_never_adds_to_the_rules_count():
    s = read([row("syn"), row("connection_reused", n=1), row("old_space_data_unrefined", n=1), row("old_space_data_reset", n=1)])
    assert (s["ii"], s["ii_unrefined"], s["ii_reset"]) == (0, 1, 1)


def test_the_synless_control_reads_zero_where_the_rule_counts_a_syn_less_sides_data():
    # J-31's control, "a SYN-less side is never in the old space": the script writes no
    # old_space_data_synless row for a side with no SYN since the reuse, so the case built
    # for it (hr26-reconnect-synless-side) reads (ii) above 0 by the rule and 0 by the control.
    s = read([row("syn"), row("connection_reused", n=1), row("old_space_data", n=1)])
    assert (s["ii"], s["ii_synless"]) == (1, 0)
    # Where the old-space data is a side's own with a SYN since, both write the row and agree.
    s = read([row("syn"), row("connection_reused", n=1), row("old_space_data", n=1), row("old_space_data_synless", n=1)])
    assert (s["ii"], s["ii_synless"]) == (1, 1)
    s = read([row("syn"), row("connection_reused", n=1)])
    assert (s["ii"], s["ii_synless"]) == (0, 0)
    # By reuse number, as the other readings are, and its ambiguous rows apart.
    s = read([row("syn"), row("connection_reused", n=1), row("old_space_data_synless", n=2), row("ambiguous_space_data_synless", n=1),
              row("ambiguous_space_data", n=1)])
    assert (s["ii"], s["ii_synless"], s["amb_synless"], s["ambiguous"]) == (0, 0, 1, 1)


def synless_problems(mod):
    """What is wrong with a reader's reading of the SYN-less control: empty for the real one."""
    probs = []
    base = [row("syn"), row("connection_reused", n=1), row("old_space_data", n=1)]
    s = mod.session(SEL, {"hr26": base}, {1: 1_000_000}, [], [], [], CONN)
    if s["ii_synless"] != 0:
        probs.append("reads the rule's rows on a SYN-less side's data")
    s = mod.session(SEL, {"hr26": base + [row("old_space_data_synless", n=1)]}, {1: 1_000_000}, [], [], [], CONN)
    if s["ii_synless"] != 1:
        probs.append("does not read its own row")
    return probs


def mutated_reader(old, new):
    src = open(os.path.join(HERE, "hr26_read.py"), encoding="utf-8").read()
    assert old in src
    mod = types.ModuleType("hr26_read_mutant")
    mod.__file__ = os.path.join(HERE, "hr26_read.py")
    exec(compile(src.replace(old, new), mod.__file__, "exec"), mod.__dict__)
    return mod


def test_control_a_reader_that_reads_the_rules_rows_for_the_synless_control_is_caught():
    assert synless_problems(hr26_read) == []
    mutant = mutated_reader('kinds("old_space_data_synless")', 'kinds("old_space_data")')
    assert synless_problems(mutant) == ["reads the rule's rows on a SYN-less side's data"]


def test_rexmit_inconsistency_and_tunnel_changed_are_counted_per_session():
    other = row("rexmit_inconsistency", orig_p=47399)
    s = read([row("syn"), row("rexmit_inconsistency"), row("rexmit_inconsistency", ts=3.0), other, row("tunnel_changed")])
    assert (s["i"], s["tunnel"]) == (2, 1)


def test_a_syn_that_reached_new_packet_before_its_reuse_is_flagged():
    ok = read([row("connection_reused", n=1), row("syn", n=1)])
    bad = read([row("syn", n=0), row("connection_reused", n=1)])
    assert ok["order_ok"] and not bad["order_ok"]


def test_what_the_engine_parsed_at_a_frame_is_read_by_the_frame_time_and_the_code():
    sel = dict(SEL, note={"verdict": "attack", "hides": "1", "hidden_code": "2", "decoy": "1", "decoy_code": "1"})
    write = {"ts": 1.0, "uid": "C1", "kind": "fc", "fc": 2}
    assert read([row("syn")], probe=[write], sel=sel)["hidden"] == "yes"
    assert read([row("syn")], probe=[write], sel=sel)["decoy"] == "no (parsed fc2)"
    assert read([row("syn")], probe=[dict(write, ts=1.5)], sel=sel)["hidden"] == "no (parsed nothing)"
    assert read([row("syn")], probe=[dict(write, uid="C2")], sel=sel)["hidden"] == "no (parsed nothing)"
    assert read([row("syn")], probe=[dict(write, fc=1)], sel=sel)["hidden"] == "no (parsed fc1)"


def test_modbus_rows_are_read_by_the_function_name_of_the_label_code():
    sel = dict(SEL, protocol="modbus", note={"verdict": "attack", "hides": "1", "hidden_code": "6", "decoy": "1", "decoy_code": "3"})
    mb = {"ts": 1.0, "uid": "C1", "func": "WRITE_SINGLE_REGISTER"}
    assert read([row("syn")], modbus=[mb], sel=sel)["hidden"] == "yes"
    assert read([row("syn")], modbus=[dict(mb, func="READ_HOLDING_REGISTERS")], sel=sel)["decoy"] == "yes"
    assert read([row("syn")], modbus=[dict(mb, func="READ_HOLDING_REGISTERS")], sel=sel)["hidden"] == \
        "no (parsed modbus:READ_HOLDING_REGISTERS)"


WRITE_ROW = {"ts": 1.0, "uid": "C1", "kind": "fc", "fc": 2}


def test_a_label_that_hides_nothing_asks_about_its_write(monkeypatch):
    # D3's N3 on #943: the dropped-RST/FIN forms and the second-SYN case read
    # `hides=none` and name a `write`; the engine parsed it or did not, and the
    # table must say which, not `n/a`.
    sel = dict(SEL, note={"verdict": "attack", "hides": "none", "write": "1", "write_code": "2"})
    assert read([row("syn")], probe=[WRITE_ROW], sel=sel)["hidden"] == "yes"
    assert read([row("syn")], probe=[dict(WRITE_ROW, fc=1)], sel=sel)["hidden"] == "no (parsed fc1)"
    assert read([row("syn")], probe=[], sel=sel)["hidden"] == "no (parsed nothing)"
    # `hides` set: the hidden PDU is asked about, not the write.
    both = dict(SEL, note={"verdict": "attack", "hides": "1", "hidden_code": "2", "write": "5", "write_code": "9"})
    assert read([row("syn")], probe=[WRITE_ROW], sel=both)["hidden"] == "yes"
    # no write named: nothing to ask.
    assert read([row("syn")], probe=[WRITE_ROW], sel=dict(SEL, note={"verdict": "attack", "hides": "none"}))["hidden"] == "n/a"
    # Control: the reader of #943's day, which asked `hides` and `hidden_code` only.
    monkeypatch.setattr(hr26_read, "hidden_of", lambda note: (hr26_read.nums(note.get("hides")), note.get("hidden_code")))
    assert read([row("syn")], probe=[WRITE_ROW], sel=sel)["hidden"] == "n/a"


def test_a_label_with_no_decoy_or_no_hidden_pdu_reads_not_applicable():
    s = read([row("syn")], probe=[{"ts": 1.0, "uid": "C1", "kind": "fc", "fc": 2}])
    assert (s["hidden"], s["decoy"]) == ("n/a", "n/a")
    sel = dict(SEL, note={"verdict": "attack", "hides": "1", "hidden_code": "2", "decoy": "1", "decoy_code": "none"})
    assert read([row("syn")], sel=sel)["decoy"] == "n/a"


def test_weirds_of_the_sessions_connections_are_listed_by_name_and_those_of_no_connection_apart():
    s = read([row("syn")], weird=[{"uid": "C1", "name": "active_connection_reuse"}, {"uid": "C9", "name": "other"},
                                   {"name": "fragment_inconsistency"}])
    assert s["weirds"] == ["active_connection_reuse"]
    assert s["weirds_noconn"] == ["fragment_inconsistency"]


def reading(i, ii, label_i, label_ii):
    run = dict(i=i, reuse_events=1, ii=ii, ii_unrefined=ii, ii_reset=ii, ii_synless=ii, amb_unrefined=0, amb_reset=0, amb_synless=0,
               ii_b=ii, ambiguous=0,
               tunnel=0, syns=1, weirds=[], weirds_noconn=[], hidden="yes",
               decoy="n/a", order_ok=True, resync=[], resync_marks=[], resync_overflow=0)
    r = dict(capture="hr26-x", protocol="dnp3", verdict="attack",
             label=dict(i=label_i, ii=label_ii, tunnel="0", raw_reuse=0, weird="none", hides="none", seen_by="none"),
             runs={"c": run, "old": dict(run)})
    return dict(build="stock", version="v", hr26=[r], crc=[], unsound=[])


def test_the_table_says_yes_when_a_reading_and_its_label_are_both_zero_or_both_above():
    t = hr26_read.table(reading(0, 0, "0", "0"), None)
    assert "| yes, yes, yes / not run |" in t
    t = hr26_read.table(reading(3, 1, ">0", ">0"), None)
    assert "| yes, yes, yes / not run |" in t


def test_control_the_table_says_no_when_a_reading_disagrees_with_its_label():
    t = hr26_read.table(reading(0, 0, ">0", "0"), None)
    assert "| NO, yes, yes / not run |" in t
    t = hr26_read.table(reading(2, 0, "0", ">0"), None)
    assert "| NO, NO, yes / not run |" in t


def with_ii(label, rule, unrefined, reset, capture="hr26-x", amb=0, synless=None):
    d = reading(0, rule, "0", label)
    d["hr26"][0]["capture"] = capture
    d["hr26"][0]["runs"]["c"].update(ii=rule, ii_unrefined=unrefined, ii_reset=reset, amb_unrefined=amb,
                                     ii_synless=rule if synless is None else synless)
    return d


def test_the_table_sets_each_control_against_the_label_and_names_the_sessions_it_disagrees_on():
    # hr26-honest-reconnect-synack-lost: label 0; the unrefined reading reads 1.
    d = with_ii("0", 0, 1, 0, capture="hr26-honest-reconnect-synack-lost")
    t = hr26_read.table(d, None)
    assert "| honest-reconnect-synack-lost, dnp3 | attack | 0 | 0 | yes | 1 | NO | 0 | yes |" in t.replace(" / not run", "")
    assert "control: without the refinement: disagrees with the label on honest-reconnect-synack-lost (dnp3)" in t
    assert "the rule (ref_end kept, refined): disagrees with the label on no session" in t
    assert "control: without the ref_end rule (reset): disagrees with the label on no session" in t
    # hr26-second-syn-old-end: label >0; the reset reading reads 0.
    d = with_ii(">0", 1, 1, 0, capture="hr26-second-syn-old-end")
    t = hr26_read.table(d, None)
    assert "| second-syn-old-end, dnp3 | attack | >0 | 1 | yes | 1 | yes | 0 | NO |" in t.replace(" / not run", "")
    assert "without the ref_end rule (reset): disagrees with the label on second-syn-old-end (dnp3)" in t
    # the rule itself against its label.
    t = hr26_read.table(with_ii(">0", 0, 1, 1), None)
    assert "the rule (ref_end kept, refined): disagrees with the label on x (dnp3)" in t


def test_the_table_sets_the_synless_control_against_the_label():
    # hr26-reconnect-synless-side: label >0; the rule reads 1, the control 0 (this case fails it).
    d = with_ii(">0", 1, 1, 1, capture="hr26-reconnect-synless-side", synless=0)
    t = hr26_read.table(d, None)
    assert "| reconnect-synless-side, dnp3 | attack | >0 | 1 | yes | 1 | yes | 1 | yes | 0 | NO |" in t.replace(" / not run", "")
    assert "control: a SYN-less side never in the old space: disagrees with the label on reconnect-synless-side (dnp3)" in t
    assert "the rule (ref_end kept, refined): disagrees with the label on no session" in t
    # Where the control agrees with the rule it shows no disagreement.
    t = hr26_read.table(with_ii("0", 0, 0, 0), None)
    assert "a SYN-less side never in the old space: disagrees with the label on no session" in t


def test_control_a_table_that_forgot_the_synless_column_is_caught(monkeypatch):
    d = with_ii(">0", 1, 1, 1, capture="hr26-reconnect-synless-side", synless=0)
    monkeypatch.setattr(hr26_read, "VARIANTS", hr26_read.VARIANTS[:3] + (("control: a SYN-less side never in the old space", "ii", "ambiguous"),))
    assert "disagrees with the label on reconnect-synless-side (dnp3)" not in hr26_read.table(d, None)


def test_control_a_table_that_forgot_the_control_columns_is_caught(monkeypatch):
    # The same reading with the control's field pointed at the rule's: the
    # control would read as the rule and the table would show no disagreement.
    d = with_ii("0", 0, 1, 0)
    monkeypatch.setattr(hr26_read, "VARIANTS", tuple((n, "ii", a) for n, _, a in hr26_read.VARIANTS))
    assert "disagrees with the label on x (dnp3)" not in hr26_read.table(d, None)


def test_the_table_shows_ambiguous_segments_of_a_control_and_both_builds():
    d = with_ii("0", 0, 0, 0, amb=2)
    t = hr26_read.table(d, dict(d, build="patched"))
    assert "| 0 (+2 ambiguous) / 0 (+2 ambiguous) | yes / yes |" in t


def test_the_table_marks_a_build_that_did_not_run():
    t = hr26_read.table(reading(0, 0, "0", "0"), None)
    assert "0 / not run" in t


def test_the_table_holds_the_bad_checksum_and_whole_capture_rows_of_both_builds():
    d = reading(0, 0, "0", "0")
    d["crc"] = [dict(capture="crc-req", bad_frame=12, valid_requests=[4, 8, 14], parsed_requests=[4, 8], valid_responses=[6, 10, 16],
                     parsed_responses=[6, 10], fc_rows=4, fc_rows_after_bad=0, rexmit={"c": 0, "old": 0},
                     weirds=["dnp3_corrupt_app_chunk_checksum"], viol=[], analyzer_log=[], dnp3_log_rows=2, resync=[], resync_marks=[])]
    one = dict(i=0, reuse_events=1, ii=1, ii_b=1, ambiguous=0, ambiguous_detail="none", off_detail="none", tunnel=1, connections=2,
               weirds=["active_connection_reuse"])
    d["extra"] = [dict(capture="idx-x", runs={"c": one, "old": dict(one)})]
    t = hr26_read.table(d, dict(d, build="patched"))
    assert "| crc-req | 12 | 4,8,14 | 4,8 / 4,8 |" in t
    assert "| idx-x | 0, 0 / 0, 0 | 1 / 1 | 1 (0) / 1 (0) | 1 / 1 | 1 / 1 | 2 / 2 | active_connection_reuse / active_connection_reuse | none / none | none / none |" in t


def test_the_roll_up_names_a_mismatch_a_false_positive_and_a_blind_attack():
    d = reading(0, 0, "0", "0")
    d["hr26"][0].update(verdict="honest")
    d["hr26"][0]["runs"]["c"]["i"] = 2
    s = hr26_read.summary(d)
    assert "0 of 1 sessions match" in s and "Honest sessions with a count above 0: x (dnp3)" in s
    d = reading(0, 0, "0", "0")
    s = hr26_read.summary(d)
    assert "1 of 1 sessions match" in s and "Attack sessions with no count above 0: x (dnp3)" in s


def test_control_the_roll_up_counts_a_session_as_seen_when_any_count_is_above_zero():
    d = reading(0, 1, "0", ">0")
    assert "Attack sessions with no count above 0: none" in hr26_read.summary(d)


# --- S8: the resync rows and the marks ---

CHUNK = [0, 0, 0, 1] + [0] * 10  # counts in CAUSES' order: chunk_crc = 1


def test_the_resync_rows_name_their_counts_and_the_marks_name_their_frame():
    probe = [dict(ts=1.0, uid="C1", kind="resync", ev="dnp3_resync", is_orig=True, why="first", cause="chunk_crc", counts=CHUNK,
                  scanned_octets=0),
             dict(ts=2.0, uid="C1", kind="fc", is_orig=True, fc=1, resync_cause="chunk_crc"),
             dict(ts=3.0, uid="C1", kind="fc", is_orig=True, fc=1)]
    rows, marks = hr26_read.resync_read(probe, {2_000_000: 13})
    assert rows == [dict(why="first", orig=True, cause="chunk_crc", scanned=0, overflow=None, counts={"chunk_crc": 1})]
    assert marks == [dict(frame=13, fc=1, orig=True, cause="chunk_crc")]
    assert hr26_read.resync_cell(rows, marks) == "first orig chunk_crc counts chunk_crc=1 scanned 0. frame 13 fc1 chunk_crc"


def test_control_a_build_with_no_resync_script_reads_no_row_and_no_mark():
    rows, marks = hr26_read.resync_read([dict(ts=2.0, uid="C1", kind="fc", fc=1)], {})
    assert (rows, marks) == ([], [])
    assert hr26_read.resync_cell(rows, marks) == "no resync row. no resync_cause"


def test_a_session_carries_its_connections_resync_rows_only():
    mine = dict(ts=1.0, uid="C1", kind="resync", is_orig=False, why="end", cause="chunk_crc", counts=CHUNK, scanned_octets=3)
    other = dict(mine, uid="C9")
    s = read([row("syn")], probe=[mine, other])
    assert [r["why"] for r in s["resync"]] == ["end"] and s["resync"][0]["scanned"] == 3
    assert s["resync_overflow"] == 0


def test_the_s8_table_shows_the_decoy_session_and_the_bad_checksum_captures_and_counts_the_rest():
    d = reading(0, 0, "0", "0")
    d["hr26"][0]["capture"] = "hr26-last-octet-decoy"
    d["hr26"].append(copy.deepcopy(dict(d["hr26"][0], capture="hr26-other")))
    d["hr26"][0]["runs"]["c"]["resync"] = [dict(why="first", orig=True, cause="chunk_crc", scanned=0, overflow=None, counts={"chunk_crc": 1})]
    d["crc"] = [dict(capture="crc-req", bad_frame=12, valid_requests=[4], parsed_requests=[4], valid_responses=[6], parsed_responses=[6],
                     fc_rows=1, fc_rows_after_bad=0, rexmit={"c": 0, "old": 0}, weirds=[], viol=[], analyzer_log=[], dnp3_log_rows=1,
                     resync=[], resync_marks=[])]
    t = hr26_read.table(d, None)
    assert "| last-octet-decoy, dnp3 | none | first orig chunk_crc counts chunk_crc=1 scanned 0. no resync_cause / not run |" in t
    assert "| crc-req | 12 | no resync row. no resync_cause / not run |" in t
    assert "The other 1 hr26 sessions have no resync row" in t


# --- the table command fails on missing data ---


def write_readings(path):
    path.write_text(json.dumps(reading(0, 0, "0", "0")), encoding="utf-8")
    return str(path)


def run_table(capsys, *paths):
    rc = hr26_read.main(["hr26_read.py", "table", *paths])
    return rc, capsys.readouterr().out


def test_table_prints_and_exits_0_when_every_file_asked_for_exists(tmp_path, capsys):
    a, b = write_readings(tmp_path / "a.json"), write_readings(tmp_path / "b.json")
    rc, out = run_table(capsys, a, b)
    assert rc == 0 and "Roll-up" in out and "not run" not in out
    rc, out = run_table(capsys, a, "-")
    assert rc == 0 and "0 / not run" in out


def test_control_table_fails_when_a_readings_file_asked_for_is_missing(tmp_path, capsys):
    # The old reader printed `not run` for a missing file and exited 0: a job
    # that read the wrong path was green on half a table.
    a = write_readings(tmp_path / "a.json")
    missing = str(tmp_path / "r" / "readings-patched.json")
    rc, out = run_table(capsys, a, missing)
    assert rc == 1 and "MISSING readings file: " + missing in out and "Roll-up" not in out
    rc, out = run_table(capsys, missing, a)
    assert rc == 1 and "MISSING" in out
    rc, out = run_table(capsys, str(tmp_path / "x.json"), str(tmp_path / "y.json"))
    assert rc == 1 and out.count("MISSING") == 2


def test_table_fails_when_it_is_asked_for_nothing(capsys):
    rc, out = run_table(capsys, "-", "-")
    assert rc == 1 and "Roll-up" not in out


def test_table_does_not_take_a_directory_for_a_readings_file(tmp_path, capsys):
    rc, out = run_table(capsys, str(tmp_path), "-")
    assert rc == 1 and "MISSING" in out


def readings_file(path, unsound):
    d = reading(0, 0, "0", "0")
    d["unsound"] = unsound
    path.write_text(json.dumps(d), encoding="utf-8")
    return str(path)


def test_control_table_fails_and_names_each_unsound_measurement_of_either_build(tmp_path, capsys):
    # `read` writes the unsound list and uploads the file; the table job did
    # not read it, so a measurement marked unsound (an engine exit, a session
    # no engine line names) was tabled with a green job.
    sound = readings_file(tmp_path / "a.json", [])
    bad = readings_file(tmp_path / "b.json", ["hr26-forged-ack c: engine exit 2", "crc-req old: no hr26.log"])
    rc, out = run_table(capsys, sound, bad)
    assert rc == 1 and "Roll-up" in out
    assert "UNSOUND: patched: hr26-forged-ack c: engine exit 2" in out and "UNSOUND: patched: crc-req old: no hr26.log" in out
    rc, out = run_table(capsys, bad, "-")
    assert rc == 1 and "UNSOUND: stock: hr26-forged-ack c: engine exit 2" in out
    rc, out = run_table(capsys, sound, sound)
    assert rc == 0 and "UNSOUND" not in out


def test_unsound_lines_go_to_stderr_too_so_the_job_log_shows_them(tmp_path, capsys):
    bad = readings_file(tmp_path / "b.json", ["x: engine exit 2"])
    hr26_read.main(["hr26_read.py", "table", bad, "-"])
    assert "UNSOUND: stock: x: engine exit 2" in capsys.readouterr().err


def test_a_readings_file_with_no_unsound_list_is_not_read_as_sound(tmp_path, capsys):
    d = reading(0, 0, "0", "0")
    del d["unsound"]
    (tmp_path / "a.json").write_text(json.dumps(d), encoding="utf-8")
    rc, out = run_table(capsys, str(tmp_path / "a.json"), "-")
    assert rc == 1 and "UNSOUND: stock: the readings file has no unsound list" in out


# --- hr26.zeek and measure.sh agree with the reader ---


def test_the_script_writes_each_reading_the_reader_reads():
    z = open(os.path.join(HERE, "hr26.zeek"), encoding="utf-8").read()
    for suffix in ("", "_unrefined", "_reset", "_synless"):
        assert 'classify(c, n, "%s",' % suffix in z
    assert 'put(c, "old_space_data" + suffix' in z and 'put(c, "ambiguous_space_data" + suffix' in z
    # the rule keeps ref_end for a side that sent nothing; only the control clears it
    assert z.count("s$have_ref_r = F;") == 1 and "s$have_ref = F" not in z


def classify_arg(z, suffix):
    """The old-space argument of the script's classify call for a reading."""
    (line,) = [ln for ln in z.splitlines() if ln.strip().startswith('classify(c, n, "%s",' % suffix)]
    return line.split(",", 3)[3].rsplit(", new_sp", 1)[0].strip()


def test_the_synless_reading_is_the_rules_old_space_and_a_syn_since():
    z = open(os.path.join(HERE, "hr26.zeek"), encoding="utf-8").read()
    assert classify_arg(z, "") == "near_k"
    assert classify_arg(z, "_synless") == "near_k && s$syn_since"
    # The control: a script whose synless reading lost the SYN-since condition is the rule's.
    assert classify_arg(z.replace("near_k && s$syn_since", "near_k"), "_synless") == classify_arg(z, "")


def test_the_capture_count_is_the_sets_own_and_not_a_number_in_the_script():
    m = open(os.path.join(HERE, "measure.sh"), encoding="utf-8").read()
    assert "16 captures" not in m and "hr26 rebuilt: $n_pcap captures" in m
