"""Tests of HR-26's measurement tools (D4, P4-4-L8): the bad-checksum
captures' builder, and the reader's counts and tables, each with a control
(a named mutation that the test must catch). Stdlib and pytest only. The
engine and its script (hr26.zeek) are exercised by the measurement's own job,
which fails when a reading is not sound."""

import json
import os
import struct
import sys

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
    assert (s["ii"], s["ambiguous"]) == (0, 1)


def test_rexmit_inconsistency_and_tunnel_changed_are_counted_per_session():
    other = row("rexmit_inconsistency", orig_p=47399)
    s = read([row("syn"), row("rexmit_inconsistency"), row("rexmit_inconsistency", ts=3.0), other, row("tunnel_changed")])
    assert (s["i"], s["tunnel"]) == (2, 1)


def test_a_syn_that_reached_tcp_packet_before_its_reuse_is_flagged():
    ok = read([row("connection_reused", n=1), row("syn", n=1)])
    bad = read([row("syn", n=0), row("connection_reused", n=1)])
    assert ok["order_ok"] and not bad["order_ok"]


def test_what_the_engine_parsed_at_a_frame_is_read_by_the_frame_time():
    sel = dict(SEL, note={"verdict": "attack", "hides": "1", "decoy": "1"})
    probe = [{"ts": 1.0, "uid": "C1", "kind": "fc", "fc": 2}]
    assert read([row("syn")], probe=probe, sel=sel)["hidden"] == "fc2"
    assert read([row("syn")], probe=[dict(probe[0], ts=1.5)], sel=sel)["hidden"] == "-"
    assert read([row("syn")], probe=[dict(probe[0], uid="C2")], sel=sel)["hidden"] == "-"


def test_weirds_of_the_sessions_connections_are_listed_by_name():
    s = read([row("syn")], weird=[{"uid": "C1", "name": "active_connection_reuse"}, {"uid": "C9", "name": "other"}])
    assert s["weirds"] == ["active_connection_reuse"]


def reading(i, ii, label_i, label_ii):
    run = dict(i=i, reuse_events=1, ii=ii, ambiguous=0, tunnel=0, syns=1, weirds=[], hidden="-", decoy="-", order_ok=True)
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


def test_the_table_marks_a_build_that_did_not_run():
    t = hr26_read.table(reading(0, 0, "0", "0"), None)
    assert "0 / not run" in t
