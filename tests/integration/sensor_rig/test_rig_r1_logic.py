"""The rules of the rig for the real link on any machine (D6, P4-4-SB-R1):
item 1's LAN check, item 4's power-cut check and its skip path, the
workflow's terms and the leg's counts, each on canned input that passes
and on input broken each way the rule must catch. No socket, no namespace,
no disk and no root. The same checks run against the real rig in
test_rig_r1_selftest.py and test_rig_r1_node.py."""

import os
import struct
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "gt_pcap"))

import rig_counts  # noqa: E402
import rig_disk  # noqa: E402
import rig_terms  # noqa: E402
import rig_netns  # noqa: E402
from rig_netns import MON, MON_B, TAP, TAP_B, lan_problems  # noqa: E402

A1, A2, B1 = b"a" * 60, b"A" * 60, b"b" * 60
SENT = [(TAP, A1), (TAP_B, B1), (TAP, A2)]
GOOD = {MON: [A1, A2], MON_B: [B1], TAP: [], TAP_B: []}


def test_lan_check_passes_each_lan_carried_to_its_own_port():
    assert lan_problems(SENT, GOOD) == []


@pytest.mark.parametrize("seen, names", [
    ({**GOOD, MON: [A1]}, [MON]),                    # a frame missing
    ({**GOOD, MON: [A2, A1]}, [MON]),                # out of order
    ({**GOOD, MON: [A1, A2, B1]}, [MON]),            # LAN B's frame on LAN A's port
    ({**GOOD, MON: [A1, b"x" + A2[1:]]}, [MON]),     # a frame changed
    ({**GOOD, TAP_B: [A1]}, [TAP_B]),                # a frame left the other LAN's port
    ({**GOOD, TAP: [b"chatter"]}, [TAP]),            # a monitoring interface transmitted
])
def test_lan_check_names_each_way_the_lans_can_go_wrong(seen, names):
    got = lan_problems(SENT, seen)
    assert [p.split()[0] for p in got] == names, got


UNTAGGED = bytes.fromhex("020000000001020000000002") + bytes.fromhex("0800") + bytes(46)


def aux(status, tci=0, tpid=0):
    return [(rig_netns.SOL_PACKET, rig_netns.PACKET_AUXDATA, rig_netns.AUXDATA.pack(status, 60, 60, 0, 14, tci, tpid))]


@pytest.mark.parametrize("anc, tag", [
    ([], b""),                                                                      # nothing beside the frame
    (aux(0), b""),                                                                  # auxdata, no tag in it
    (aux(rig_netns.TP_STATUS_VLAN_VALID, 0x400A), struct.pack("!HH", 0x8100, 0x400A)),  # 802.1Q, TPID not given
    (aux(rig_netns.TP_STATUS_VLAN_VALID | rig_netns.TP_STATUS_VLAN_TPID_VALID, 0x0014, 0x88A8),
     struct.pack("!HH", 0x88A8, 0x0014)),                                           # 802.1ad, TPID given
    (aux(rig_netns.TP_STATUS_VLAN_VALID, 0), struct.pack("!HH", 0x8100, 0)),        # a priority tag, VID 0
])
def test_the_capture_puts_back_the_tag_the_kernel_took_out(anc, tag):
    assert rig_netns.with_tag(UNTAGGED, anc) == UNTAGGED[:12] + tag + UNTAGGED[12:]


def test_frames_are_classified_after_their_tags():
    arp = UNTAGGED[:12] + bytes.fromhex("0806") + UNTAGGED[14:]
    assert rig_netns.classify(arp[:12] + struct.pack("!HH", 0x8100, 10) + arp[12:]) == "arp"


SYNCED, AFTER, UNSYNCED = {"s": b"1" * 10}, {"a": b"2" * 10}, {"u": b"3" * 10}


def test_power_cut_check_passes_a_disk_that_kept_only_what_was_synced():
    assert rig_disk.power_cut_problems({"s": SYNCED["s"], "a": None, "u": b""}, SYNCED, AFTER, UNSYNCED) == []


@pytest.mark.parametrize("kept, word", [
    ({"s": SYNCED["s"] + b"more", "a": None, "u": None}, "not kept whole"),
    ({"s": None, "a": None, "u": None}, "not kept whole"),
    ({"s": SYNCED["s"], "a": AFTER["a"], "u": None}, "after the cut, and kept"),
    ({"s": SYNCED["s"], "a": None, "u": UNSYNCED["u"]}, "never synced, and kept"),
])
def test_power_cut_check_catches_a_disk_that_kept_too_much_or_too_little(kept, word):
    got = rig_disk.power_cut_problems(kept, SYNCED, AFTER, UNSYNCED)
    assert len(got) == 1 and word in got[0], got


def test_no_device_mapper_is_a_reason_never_an_empty_answer(monkeypatch):
    """The skip path: with device-mapper hidden, why_not() gives the reason
    the disk legs skip on, which they report as UNKNOWN."""
    monkeypatch.setenv(rig_disk.HIDE, "1")
    assert "hidden" in rig_disk.why_not()


GOOD_WORKFLOW = """name: x
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  rig:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - run: docker pull debian@sha256:""" + "0" * 64 + """
      - name: a block
        run: |
          echo "$RUNNER_TEMP"
        env:
          LABEL: ${{ github.event.label.name }}
  long:
    if: >-
      github.event_name == 'push' ||
      contains(github.event.pull_request.labels.*.name, 'full-ci')
    runs-on: ubuntu-24.04
    timeout-minutes: 25
    steps:
      - if: ${{ github.event_name == 'push' }}
        run: true
"""


def test_terms_pass_a_workflow_that_keeps_them():
    """The pass case holds `${{` outside any `run:`, in an `env:` and an
    `if:`, so the run check is shown to read only what reaches the shell."""
    assert rig_terms.problems(GOOD_WORKFLOW) == []
    assert list(rig_terms.jobs(GOOD_WORKFLOW)) == ["rig", "long"]


def test_terms_hold_for_the_rig_workflow_itself():
    path = os.path.join(HERE, "..", "..", "..", ".github", "workflows", "a6-sensor-rig.yml")
    with open(path, encoding="utf-8") as f:
        assert rig_terms.problems(f.read()) == []


@pytest.mark.parametrize("old, new, word", [
    ("checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "checkout@v7", "not pinned"),
    ("checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1", "checkout", "no version"),
    ("debian@sha256:" + "0" * 64, "debian:13", "not by digest"),
    ("    runs-on: ubuntu-24.04\n    timeout-minutes: 15", "    runs-on: ubuntu-latest\n    timeout-minutes: 15",
     "not ubuntu-24.04"),
    ("    timeout-minutes: 15\n", "", "no timeout-minutes"),
    ("contains(github.event.pull_request.labels.*.name, 'full-ci')", "true", "full-ci"),
    # D3's N1 on #846: the token, the triggers and what reaches the shell.
    ("  contents: read\n", "  contents: write\n", "top-level permissions"),
    ("  contents: read\n", "  contents: read\n  pull-requests: write\n", "top-level permissions"),
    ("permissions:\n  contents: read\n", "permissions: write-all\n", "top-level permissions"),
    ("permissions:\n  contents: read\n", "", "top-level permissions"),
    ("    timeout-minutes: 15\n", "    timeout-minutes: 15\n    permissions:\n      contents: write\n",
     "sets its own permissions"),
    ("  pull_request:\n", "  pull_request_target:\n", "pull_request_target"),
    ("  pull_request:\n", "  workflow_run:\n    workflows: [ci]\n", "workflow_run"),
    ("on:\n  push:\n    branches: [main]\n  pull_request:\n", "on: [push, pull_request_target]\n", "pull_request_target"),
    ("        run: true", "        run: echo ${{ github.head_ref }}", "a run: block holds"),
    ('          echo "$RUNNER_TEMP"', '          echo "$RUNNER_TEMP"\n          # ${{ github.event.pull_request.title }}',
     "a run: block holds"),
])
def test_terms_catch_each_departure(old, new, word):
    bad = GOOD_WORKFLOW.replace(old, new, 1)
    assert bad != GOOD_WORKFLOW
    got = rig_terms.problems(bad)
    assert any(word in p for p in got), got


def junit(tmp_path, *cases):
    body = "".join(f'<testcase classname="t" name="{n}">{inner}</testcase>' for n, inner in cases)
    p = tmp_path / "r.xml"
    p.write_text(f'<testsuites><testsuite name="pytest">{body}</testsuite></testsuites>', encoding="utf-8")
    return str(p)


def test_counts_take_an_unknown_skip_as_counted_and_never_as_a_pass(tmp_path):
    path = junit(tmp_path, ("ok", ""), ("dm", '<skipped message="UNKNOWN on this runner, not measured: no dm"/>'))
    got = rig_counts.outcomes(path)
    assert [o for _, o, _ in got] == ["passed", "unknown"]
    assert rig_counts.problems(got) == []
    assert rig_counts.problems(got, expect_unknown=True) == ["t::ok: passed where it should have been a counted unknown"]


@pytest.mark.parametrize("inner, word", [
    ('<skipped message="no nft"/>', "without saying UNKNOWN"),
    ('<failure message="boom"/>', "failed"),
    ('<error message="boom"/>', "failed"),
])
def test_counts_fail_a_run_with_a_failure_or_a_skip_that_is_not_counted(tmp_path, inner, word):
    got = rig_counts.problems(rig_counts.outcomes(junit(tmp_path, ("x", inner))))
    assert len(got) == 1 and word in got[0], got


def test_counts_fail_a_run_of_no_tests(tmp_path):
    assert rig_counts.problems(rig_counts.outcomes(junit(tmp_path))) == ["no tests ran"]
