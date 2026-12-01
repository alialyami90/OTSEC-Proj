"""R2a's rig logic, unprivileged (D6, brief P4-4-SB-R2a): run by ci.yml's
python job and by nothing that needs root. Each check has its control.

  - G4's term in rig_terms.py: the real workflow passes; D6's
    wf_testc_upload (go test -c, then upload-artifact of the binary) and a
    setup-go with its cache on are each found.
  - G2's marking: on a binary with build tags, exactly the legs of the
    four families G2 names; with none, nothing.
  - rig_counts.py --legs: a not-counted leg is out of the COUNTED line and
    on the NOT-COUNTED line, and its failure still fails the run; a test
    with no legs line is counted nowhere and fails the run (D3's N1 on
    #879).
  - the hand-off's held step (D3's B1 on #879): Rehearsal's watcher counts
    a status write whose admin request carries the tagged file's text, and
    sensorrig.go still holds the text it watches for.
  - the forwarding check names every value off its pin, and nothing at it.
  - D4-136 item 3.4's held write (D5's B1 on #879): ss's lines of a node
    whose write waits are read as held; the node waiting in its read
    behind the 4096-octet end, and a node still reading, are not.
  - rig_control.py calls a kill only on the leg's own failure on the
    condition the control breaks, after an unmutated pass.
"""

import json
import os
import sys
import types

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, HERE)

import rig_control  # noqa: E402
import rig_counts  # noqa: E402
import rig_netns  # noqa: E402
import rig_r2a  # noqa: E402
import rig_rehearsal  # noqa: E402
import rig_terms  # noqa: E402

WORKFLOW = os.path.join(REPO, ".github", "workflows", "a6-sensor-rig.yml")
SENSORRIG = os.path.join(REPO, "platform", "node", "sensorrig.go")

WF_TESTC_UPLOAD = """
      - name: The test-built node
        run: go test -c -tags otsec_rig -o "$RUNNER_TEMP/rig-bin/node-rig.test" ./cmd/otsec
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: node
          path: ${{ runner.temp }}/rig-bin/node-rig.test
"""


def test_g4_term_passes_the_workflow_and_finds_an_upload_and_a_cache():
    with open(WORKFLOW, encoding="utf-8") as f:
        text = f.read()
    assert rig_terms.g4_problems(text) == []
    assert rig_terms.problems(text) == []
    found = rig_terms.g4_problems(text + WF_TESTC_UPLOAD)
    assert len(found) == 1 and "upload-artifact" in found[0], found
    cached = rig_terms.g4_problems(text.replace("cache: false", "cache: true", 1))
    assert len(cached) == 1 and "setup-go" in cached[0], cached
    cache_action = text + "      - uses: actions/cache@0123456789012345678901234567890123456789 # v4\n"
    assert any("actions/cache" in p for p in rig_terms.g4_problems(cache_action))


def test_g2_marks_exactly_the_four_families_on_a_tagged_build():
    legs = list(rig_rehearsal.LEGS) + ["sl-t10/another-leg"]
    tagged = rig_rehearsal.not_counted(legs, ["otsec" + "_rig"])
    assert sorted({rig_rehearsal.family(leg) for leg in tagged}) == sorted(rig_rehearsal.HANDOFF_FAMILIES)
    assert "8a-flood" not in tagged and "sl-t10/another-leg" in tagged
    assert rig_rehearsal.not_counted(legs, []) == []


def junit(tmp_path, cases):
    body = "".join(f'<testcase classname="m" name="{n}">{inner}</testcase>' for n, inner in cases)
    p = tmp_path / "j.xml"
    p.write_text(f'<testsuites><testsuite name="s">{body}</testsuite></testsuites>')
    return str(p)


def test_counts_leave_a_not_counted_leg_out_and_still_fail_on_it(tmp_path, capsys):
    xml = junit(tmp_path, [("test_a", ""), ("test_b", ""), ("test_c", '<failure message="LEG-CONDITION x"/>')])
    legs = tmp_path / "legs.jsonl"
    legs.write_text('{"test": "test_b", "leg": "sl-t10/x", "label": "L", "not_counted": true}\n'
                    '{"test": "test_a", "leg": "8a-flood", "label": "L", "not_counted": false}\n'
                    '{"test": "test_c", "leg": "8b-cut-stall", "label": "L", "not_counted": false}\n')
    rc = rig_counts.main(["rig_counts.py", xml, "--legs", str(legs)])
    out = capsys.readouterr().out
    assert "COUNTED 1 passed, 1 failed, 0 unknown, 0 other skips" in out
    assert "NOT-COUNTED 1 (G2): 1 passed, 0 failed" in out
    assert rc == 1  # test_c failed
    # Control: the same run without the legs file counts test_b.
    rig_counts.main(["rig_counts.py", xml])
    assert "COUNTED 2 passed, 1 failed" in capsys.readouterr().out
    # A not-counted leg that fails still fails the run.
    xml2 = junit(tmp_path, [("test_b", '<failure message="x"/>')])
    assert rig_counts.main(["rig_counts.py", xml2, "--legs", str(legs)]) == 1


def test_counts_under_legs_count_no_test_without_a_label(tmp_path, capsys):
    xml = junit(tmp_path, [("test_a", ""), ("test_d", "")])
    legs = tmp_path / "legs.jsonl"
    legs.write_text('{"test": "test_a", "leg": "8a-flood", "label": "L", "not_counted": false}\n')
    rc = rig_counts.main(["rig_counts.py", xml, "--legs", str(legs)])
    out = capsys.readouterr().out
    assert "COUNTED 1 passed, 0 failed" in out and "UNLABELLED PASSED m::test_d" in out
    assert rc == 1, "a passed test with no G1 label let the run pass"
    # Control: with test_d's line, both are counted and the run passes.
    legs.write_text(legs.read_text() + '{"test": "test_d", "leg": "8c-blind", "label": "L", "not_counted": false}\n')
    assert rig_counts.main(["rig_counts.py", xml, "--legs", str(legs)]) == 0
    assert "COUNTED 2 passed, 0 failed" in capsys.readouterr().out


class OnePass:
    """A stop event for Rehearsal._watch_held that lets one pass run."""

    def __init__(self):
        self.n = 0

    def wait(self, _):
        self.n += 1
        return self.n > 1


def held_count(tmp_path, detail):
    """Rehearsal's own watcher and counter, over a status file whose one
    admin request carries detail."""
    r = rig_r2a.Rehearsal.__new__(rig_r2a.Rehearsal)
    r.held_seen = set()
    r.slice = types.SimpleNamespace(layout={"store_dir": str(tmp_path)})
    (tmp_path / "status.json").write_text(json.dumps({"written": "2026-12-01T00:00:00Z", "admin_requests": [
        {"file": "enrol.req", "state": "pending", "detail": detail}]}))
    r._watch_held(OnePass())
    return r.held()


def test_the_held_step_counter_sees_the_tagged_files_text(tmp_path):
    with open(SENSORRIG, encoding="utf-8") as f:
        assert rig_r2a.Rehearsal.HELD in f.read(), "sensorrig.go no longer holds the text the watcher counts"
    # The detail rigHand writes, with rigHandWait at 5 s.
    held = "the sensor manager held its step past 5s; the part is tried again at the next relay"
    assert held_count(tmp_path, held) == 1
    # Control: the same status without the text.
    assert held_count(tmp_path, "the part is tried again at the next relay") == 0


def test_the_forwarding_check_names_each_value_off_its_pin():
    at = {"net.ipv4.ip_forward": 0, "net.ipv4.conf.all.forwarding": 0, "net.ipv4.conf.all.rp_filter": 1}
    assert rig_netns.forwarding_problems(at) == []
    off = dict(at, **{"net.ipv4.ip_forward": 1, "net.ipv4.conf.all.rp_filter": 2})
    assert rig_netns.forwarding_problems(off) == ["net.ipv4.conf.all.rp_filter is 2, not 1", "net.ipv4.ip_forward is 1, not 0"]


# ss -tanmiH lines of the node's connection on the rig (CI-Linux, simulated,
# the rig's TEST-NET-2 link), trimmed to the fields parse_ss reads.
SS_HELD = ("ESTAB 521295 8642 198.51.100.1:51446 198.51.100.2:4790\n"
           "\t skmem:(r546224,rb560836,t0,tb8192,f4366,w10562,o0,bl0,d7) cubic lastsnd:20651 lastrcv:54 lastack:54\n")
SS_READ_IDLE = ("ESTAB 0 148 198.51.100.1:50108 198.51.100.2:4790\n"
                "\t skmem:(r0,rb560836,t0,tb87040,f2988,w1108,o0,bl0,d7) cubic lastsnd:1689 lastrcv:5406 lastack:1689\n")


def ss(recv_q, send_q, w, tb=8192, local="198.51.100.1:51446"):
    return (f"ESTAB {recv_q} {send_q} {local} 198.51.100.2:4790\n"
            f"\t skmem:(r0,rb560836,t0,tb{tb},f0,w{w},o0,bl0,d0) cubic lastrcv:10\n")


def test_the_held_write_is_read_from_ss_and_the_node_in_its_read_is_not():
    [held] = rig_r2a.parse_ss(SS_HELD)
    assert held == {"state": "ESTAB", "recv_q": 521295, "send_q": 8642, "local": "198.51.100.1:51446", "r": 546224,
                    "rb": 560836, "t": 0, "tb": 8192, "f": 4366, "w": 10562, "o": 0, "bl": 0, "d": 7, "lastsnd": 20651,
                    "lastrcv": 54, "lastack": 54}
    assert rig_r2a.write_held([held] * 5)
    # Controls. The old leg's state: the node in its read behind the
    # 4096-octet end, Recv-Q 0 and its queued bytes far below its buffer.
    [idle] = rig_r2a.parse_ss(SS_READ_IDLE)
    assert not rig_r2a.write_waits(idle) and not rig_r2a.write_held([idle] * 5)
    # A node still reading and writing: at its buffer, but Recv-Q falls
    # and Send-Q grows.
    reading = [rig_r2a.parse_ss(ss(q, sq, 8774 + i))[0] for i, (q, sq) in
               enumerate([(506873, 6854), (518109, 8195), (387138, 8195), (345934, 8195), (395444, 8344)])]
    assert all(rig_r2a.write_waits(x) for x in reading) and not rig_r2a.write_held(reading)
    # Fewer than five samples, or one under its buffer, is no hold.
    assert not rig_r2a.write_held([held] * 4)
    assert not rig_r2a.write_held([held] * 4 + [rig_r2a.parse_ss(ss(521295, 8642, 8000))[0]])


def test_a_control_is_killed_only_by_the_legs_own_failure_after_an_unmutated_pass():
    ok = [("m::test_8h", "passed", "")]
    own = [("m::test_8h", "failed", "AssertionError: LEG-CONDITION 8h-close-loop: (h) the dials stay within 10 a minute: 40")]
    assert rig_control.verdict(ok, own, "10 a minute")[0] == "KILLED"
    assert rig_control.verdict(ok, ok, "10 a minute")[0] == "SURVIVED"
    # Controls of the verdict: another condition, a set-up error, and an
    # unmutated run that did not pass first are each not a kill.
    assert rig_control.verdict(ok, own, "within the cap")[0] == "ERROR"
    setup = [("m::test_8h", "failed", "AssertionError: rignode setup: exit 1")]
    assert rig_control.verdict(ok, setup, "10 a minute")[0] == "ERROR"
    assert rig_control.verdict(own, own, "10 a minute")[0] == "ERROR"
