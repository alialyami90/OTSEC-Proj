"""Tests of P4-4-C13-08's measurement tools (D4): frames.py's two readings
against GT-PCAP's labels, with controls, and cite.py's reading of the
engine's lines on a written stream. Stdlib and pytest only; the sets are
rebuilt by their own builders into a temporary directory."""

import decimal
import os
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cite  # noqa: E402
import frames  # noqa: E402
import labels  # noqa: E402

ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
GT = os.path.join(ROOT, "tests", "integration", "gt_pcap")
PINS = os.path.join(ROOT, "tests", "fixtures", "network", "gt-pcap")


@pytest.fixture(scope="module")
def sets(tmp_path_factory):
    d = tmp_path_factory.mktemp("d4-c1308m")
    subprocess.run([sys.executable, os.path.join(GT, "kinds.py"), str(d / "kinds"), "idx", "snmp"], check=True,
                   stdout=subprocess.DEVNULL)
    subprocess.run([sys.executable, os.path.join(GT, "dnp3_cases.py"), str(d / "dnp3")], check=True,
                   stdout=subprocess.DEVNULL)
    return d


def cap(sets, kind, name):
    p = sets / ("kinds/" + kind if kind != "dnp3" else "dnp3") / (name + ".pcap")
    return frames.read(str(p)), labels.read(os.path.join(PINS, kind, name + ".tsv"))


def idx_names():
    with open(os.path.join(PINS, "idx", "idx.sha256"), encoding="utf-8") as f:
        return [line.split()[1][:-5] for line in f if line.strip()]


def test_deep_reading_reproduces_every_idx_flow_row(sets):
    names = idx_names()
    assert len(names) == 19
    for n in names:
        fs, rows = cap(sets, "idx", n)
        assert any(r["kind"] == "flow" for r in rows), n
        assert labels.check_flows(fs, rows) == [], n


def test_deep_reading_reproduces_reused_cases(sets):
    for kind, n in (("dnp3", "dnp3-udp-temp-port"), ("dnp3", "dnp3-reused-seq"), ("snmp", "snmp-v3-authpriv")):
        fs, rows = cap(sets, kind, n)
        assert labels.check_flows(fs, rows) == [], n


@pytest.mark.parametrize("name,why", [
    ("idx-tag-9100", "ethertype 0x9100 after 0 tags"),
    ("idx-mpls", "ethertype 0x8847 after 0 tags"),
    ("idx-pppoe", "ethertype 0x8864 after 0 tags"),
])
def test_index_holds_no_key_behind_9100_mpls_pppoe(sets, name, why):
    fs, _ = cap(sets, "idx", name)
    assert all(f.index is None and f.index_why == why for f in fs)
    assert all(f.deep is not None for f in fs)


def test_index_keys_gre_by_outer_header_and_fragments_by_first(sets):
    fs, _ = cap(sets, "idx", "idx-dnp3-gre")
    assert all(f.index[0] == 47 and f.index != f.deep for f in fs)
    fs, rows = cap(sets, "idx", "idx-udp-ip-fragments")
    case = [labels.note(r) for r in rows if r["kind"] == "case"][0]
    first, non_first = fs[int(case["first"]) - 1], fs[int(case["non_first"]) - 1]
    assert first.index == first.deep and non_first.index is None and non_first.deep == first.deep


def test_index_reads_four_tags_and_stops_at_a_fifth():
    eth = bytes(12)
    tag = b"\x81\x00\x00\x0a"
    ip = bytes.fromhex("4500001c00004000401100000a0000010a000002") + bytes.fromhex("0001000200080000")
    for n, ok in ((4, True), (5, False)):
        f = frames.Frame(1, 0, eth + tag * n + b"\x08\x00" + ip)
        frames._stage(f)
        assert (f.index is not None) is ok, n


def test_control_without_9100_the_label_check_fails(sets, monkeypatch):
    # Control: a deep reading that does not take 0x9100 as a tag misses the
    # labelled flow, and check_flows reports it.
    monkeypatch.setattr(frames, "TAGS_DEEP", (0x8100, 0x88A8))
    fs, rows = cap(sets, "idx", "idx-tag-9100")
    assert labels.check_flows(fs, rows) != []


def test_control_without_fragment_ports_the_label_check_fails(sets, monkeypatch):
    # Control: a deep reading that keys a non-first fragment on its own
    # header misses one labelled frame.
    real = frames._deep

    def no_firsts(f, firsts):
        firsts.clear()
        real(f, firsts)
    monkeypatch.setattr(frames, "_deep", no_firsts)
    fs, rows = cap(sets, "idx", "idx-udp-ip-fragments")
    assert labels.check_flows(fs, rows) != []


def test_interval_and_microseconds():
    D = decimal.Decimal
    assert cite.interval("8.0 msecs 0.135422 usecs") == D("0.008000135422")
    assert cite.interval("6.0 secs 2.0 msecs") == D("6.002")
    assert cite.us_of(D("1.0000005")) == 1000001
    assert cite.us_of(D("1.0000004")) == 1000000
    ln = {"kind": "log", "path": "conn", "rec": {"ts": D("1.000001"), "duration": "2.0 msecs"}}
    assert cite.fields(ln) == [("ts", 1000001), ("end", 1002001)]


def test_measure_names_both_keys_of_u3(sets):
    # A written stream for dnp3-udp-temp-port: the request's fc row on its
    # flow at frame 1's time, and the 129's on the other flow at frame 2's.
    # The measurement names frame 1 on the first key and frame 2 on the
    # second, and nothing on the first key at frame 2's time.
    fs, rows = cap(sets, "dnp3", "dnp3-udp-temp-port")
    c = cite.Capture.__new__(cite.Capture)
    c.name, c.frames, c.rows, c.roles = "u3", fs, rows, labels.roles(rows)
    c.t0 = fs[0].us
    c.by_us = {}
    for f in fs:
        c.by_us.setdefault(f.us, []).append(f)

    def t(f):
        return decimal.Decimal(f.ns) / 1000000000

    def cid(f):
        h1, p1 = f.src
        h2, p2 = [e for e in f.deep[1:] if e != f.src][0]
        return {"orig_h": h1, "orig_p": {"port": p1, "proto": "udp"}, "resp_h": h2, "resp_p": {"port": p2, "proto": "udp"}}
    a, b = fs[0], fs[1]
    lns = [{"kind": "start", "ts": t(a), "uid": "A", "id": cid(a)},
           {"kind": "log", "path": "otsec_probe", "rec": {"ts": t(a), "uid": "A", "kind": "fc", "ev": "dnp3_application_request_header", "fc": 1}},
           {"kind": "start", "ts": t(b), "uid": "B", "id": cid(b)},
           {"kind": "log", "path": "otsec_probe", "rec": {"ts": t(b), "uid": "B", "kind": "fc", "ev": "dnp3_application_response_header", "fc": 129}},
           {"kind": "log", "path": "otsec_probe", "rec": {"ts": t(b), "uid": "A", "kind": "done", "done": "response", "req_ts": t(a)}}]
    res = cite.measure(c, lns)
    named = {(r["i"], r["field"]): [f.n for f in r["own"]] for r in res}
    assert named[(2, "ts")] == [1]
    assert named[(4, "ts")] == [2]
    assert named[(5, "ts")] == []
    assert named[(5, "req_ts")] == [1]
