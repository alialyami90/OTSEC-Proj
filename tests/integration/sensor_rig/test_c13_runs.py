"""The two-way source's runs (D6, P4-4-SB-R1 item 2): the committed file
c13peer reads is c13_runs.py's output, and its records pass the GT-PCAP
checker against each capture's labels. Controls: a record without 0.2's
made_utc, and a function without its sa, are each caught. No socket and no
root. That every record is valid C13 0.3 is shown by c13peer's Go test
TestRunsDecodeAt03, with the product's decoder."""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "gt_pcap"))

import c13_runs  # noqa: E402
import c13_stream  # noqa: E402
import gt_checker  # noqa: E402


def committed():
    with open(c13_runs.COMMITTED, encoding="utf-8", newline="") as f:
        return f.read()


def test_the_committed_runs_are_the_generators():
    assert committed() == c13_runs.text()


def test_four_runs_the_last_current_each_its_capture_whole():
    runs = json.loads(committed())
    assert [(r["counter"], r["current"]) for r in runs] == [(1, False), (2, False), (3, False), (4, True)]
    for r in runs:
        assert [int(x["seq"]) for x in r["records"]] == list(range(1, len(r["records"]) + 1))
        assert {x["schema"] for x in r["records"]} == {c13_runs.SCHEMA}
        assert {x["run_id"] for x in r["records"]} == {r["run_id"]}


def test_the_records_pass_the_checker_against_their_labels():
    for r in json.loads(committed()):
        rows, _, _ = c13_stream.load(r["capture"])
        got = gt_checker.check(rows, r["records"])
        assert got["problems"] == [] and got["recall"] == 1 and got["precision"] == 1, (r["capture"], got)


def test_control_a_record_without_made_utc_or_a_function_without_its_sa_is_caught():
    r = json.loads(committed())[0]
    rows, _, _ = c13_stream.load(r["capture"])
    obs = [x for x in r["records"] if x["type"] == "observation"]
    first = dict(obs[0])
    del first["made_utc"]
    got = gt_checker.check(rows, [first] + obs[1:])["problems"]
    assert any("without made_utc" in p for p in got), got
    fn = next(i for i, x in enumerate(obs) if x["kind"] == "function" and x["function"]["sa"] != "unknown")
    changed = dict(obs[fn], function=dict(obs[fn]["function"], sa="unknown"))
    got = gt_checker.check(rows, obs[:fn] + [changed] + obs[fn + 1:])["problems"]
    assert any(p.startswith("missed function") for p in got), got
