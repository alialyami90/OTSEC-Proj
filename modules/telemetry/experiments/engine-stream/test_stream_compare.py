"""compare.py, the byte-equal test's judge (P4-4-SB-S1), on made-up output
folders: each rule with the case that must fail it. Run: python -m pytest -q
modules/telemetry/experiments/engine-stream/test_stream_compare.py"""
import os

import compare


def run(tmp_path, name, files):
    d = tmp_path / "out" / "cap1" / name
    d.mkdir(parents=True)
    for n, b in files.items():
        (d / n).write_bytes(b)


BASE = {"exit-code": b"0\n", "conn.log": b'{"uid":"C1"}\n', "zeek.stderr": b""}


def judge(tmp_path, other, held=False):
    run(tmp_path, "base", BASE)
    run(tmp_path, "stream", other)
    return compare.main(str(tmp_path / "out"), "base", "stream", "t", held)


def test_equal_logs_pass_whatever_the_stream_wrote(tmp_path):
    assert judge(tmp_path, dict(BASE, **{"zeek.stderr": b'{"kind":"done"}\n'})) == 0


def test_one_byte_changed_fails(tmp_path, capsys):
    assert judge(tmp_path, dict(BASE, **{"conn.log": b'{"uid":"C2"}\n'})) == 1
    assert "cap1: conn.log" in capsys.readouterr().out


def test_held_names_no_capture_or_file(tmp_path, capsys):
    assert judge(tmp_path, dict(BASE, **{"conn.log": b""}), held=True) == 1
    out = capsys.readouterr().out
    assert "cap1" not in out and "conn.log" not in out and "1 differ" in out


def test_an_extra_log_fails(tmp_path):
    assert judge(tmp_path, dict(BASE, **{"weird.log": b"{}\n"})) == 1


def test_an_engine_that_did_not_exit_0_fails(tmp_path):
    assert judge(tmp_path, dict(BASE, **{"exit-code": b"1\n"})) == 1


def test_a_set_with_no_log_fails(tmp_path):
    run(tmp_path, "base", {"exit-code": b"0\n"})
    run(tmp_path, "stream", {"exit-code": b"0\n"})
    assert compare.main(str(tmp_path / "out"), "base", "stream", "t", False) == 1


def test_a_missing_configuration_fails(tmp_path):
    run(tmp_path, "base", BASE)
    assert compare.main(str(tmp_path / "out"), "base", "stream", "t", False) == 1


PF = b'{"ts":1764540000.123456,"node":"zeek","filter":"ip or not ip","init":true,"success":true}\n'


def test_packet_filter_time_is_masked(tmp_path):
    run(tmp_path, "base", dict(BASE, **{"packet_filter.log": PF}))
    run(tmp_path, "stream", dict(BASE, **{"packet_filter.log": PF.replace(b"0.123456", b"9.654321")}))
    assert compare.main(str(tmp_path / "out"), "base", "stream", "t", False) == 0


def test_packet_filter_other_field_still_compared(tmp_path):
    run(tmp_path, "base", dict(BASE, **{"packet_filter.log": PF}))
    run(tmp_path, "stream", dict(BASE, **{"packet_filter.log": PF.replace(b"ip or not ip", b"tcp")}))
    assert compare.main(str(tmp_path / "out"), "base", "stream", "t", False) == 1


def test_a_time_elsewhere_is_not_masked(tmp_path):
    run(tmp_path, "base", dict(BASE, **{"conn.log": b'{"ts":1.5}\n'}))
    run(tmp_path, "stream", dict(BASE, **{"conn.log": b'{"ts":2.5}\n'}))
    assert compare.main(str(tmp_path / "out"), "base", "stream", "t", False) == 1


def test_a_capture_neither_arm_ran_fails_the_count(tmp_path):
    run(tmp_path, "base", BASE)
    run(tmp_path, "stream", BASE)
    out = str(tmp_path / "out")
    assert compare.main(out, "base", "stream", "t", False, count=1) == 0
    assert compare.main(out, "base", "stream", "t", False, count=2) == 1


def control(tmp_path, other, count=1):
    run(tmp_path, "base", BASE)
    run(tmp_path, "control", other)
    return compare.main(str(tmp_path / "out"), "base", "control", "t", False, count=count, expect_differ=True)


def test_a_control_that_ran_and_differs_passes(tmp_path):
    assert control(tmp_path, dict(BASE, **{"conn.log": b""})) == 0


def test_a_control_whose_engine_failed_is_not_a_failed_control(tmp_path, capsys):
    assert control(tmp_path, {"exit-code": b"1\n", "zeek.stderr": b"error\n"}) == 1
    assert "1 not run" in capsys.readouterr().out


def test_a_control_that_changes_nothing_fails(tmp_path):
    assert control(tmp_path, BASE) == 1


def test_a_control_short_of_the_count_fails(tmp_path):
    assert control(tmp_path, dict(BASE, **{"conn.log": b""}), count=2) == 1
