"""HR-24 stage 2, part 3: the model's rules 10 to 16, the join's span rule,
and the own-run generator (D6, brief P4-4-HR24-S2).

Each rule a part-3 label rests on has a test here, and each test a named
control: a plausible wrong rule that the same input shows failing, so a
pass means the rule was read. The own runs are checked for determinism and
for distinct seeds; their pins are checked by a6-gt-pcap's own-run job.
"""

import datetime
import json
import os
import random

import pytest

import hr24_cases as hc
import hr24_model as m
import hr24_ownrun as own
import hr24_part3 as p3

T = 1_796_083_200 * m.SECOND
RELAY_EP = (m.RELAY[0], 23)


def seg(seq, n, flags=m.PSH | m.ACK, to_dev=True, ack=0, ns=0, **kw):
    a, b = (m.NODE[0], m.RELAY[0]) if to_dev else (m.RELAY[0], m.NODE[0])
    ap, bp = (49152, 23) if to_dev else (23, 49152)
    f = m.Frame(T + ns, a, b, "tcp", ap, bp, b"x" * n, seq, ack, flags, "02:00:00:00:00:01", "02:00:00:00:00:02")
    for k, v in kw.items():
        setattr(f, k, v)
    return f


def tracked(stage, isn=1000, dev=5000):
    stage.frame(seg(isn, 0, m.SYN))
    stage.frame(seg(dev, 0, m.SYN | m.ACK, to_dev=False, ack=isn + 1))
    stage.frame(seg(isn + 1, 0, m.ACK, ack=dev + 1))


def stage():
    return m.FrameStage([m.NODE[0]], [RELAY_EP])


def derive(frames, **case):
    spec = dict({"settings": {"flow_idle_s": 60, "since_utc": m.utc(T)}, "endpoints": [RELAY_EP], "run_id": "r"},
                **case)
    return m.derive(frames, spec)[0]


def telnet_ends(recs):
    return [x[4] for x in recs if x[2] == "end" and x[4]["ip"]["l4"] == "tcp" and x[4]["ip"]["dport"] == 23]


def run_frames(frames, t0=T, isn=0x10000000):
    """A short own session: handshake, 10 octets, the relay's reply, FINs."""
    a = m.TCP(frames, m.Clock(t0), m.NODE, 49152, m.RELAY, 23, isn_c=isn)
    a.handshake()
    a.send(True, b"x" * 10)
    a.send(False, b"y" * 20)
    a.close()
    m.background(frames, t0 + m.SECOND, t0 + 20 * m.SECOND)
    return a


# --- rule 10: capture order and the sensor's clock --------------------------

def test_a_step_stamps_only_the_frames_captured_inside_its_span():
    fs = [m.Frame(T + i * m.SECOND, m.H1[0], m.H2[0], "udp", 1, 1) for i in range(4)]
    m.apply_steps(fs, [(T + m.SECOND, T + 3 * m.SECOND, 5 * m.SECOND)])
    assert [f.ns - f.cap for f in fs] == [0, 5 * m.SECOND, 5 * m.SECOND, 0]  # control: a step that never ends


def test_the_node_receives_at_capture_time_and_the_record_carries_the_stamp():
    frames = []
    run_frames(frames)
    for f in frames:
        f.cap = f.ns
    m.apply_steps(frames, [(T, T + 60 * m.SECOND, 7 * m.SECOND)])
    case = {"t0": T - m.SECOND, "t1": T + 30 * m.SECOND, "settings": {"flow_idle_s": 60, "since_utc": m.utc(T)},
            "endpoints": [RELAY_EP], "run_id": "r", "name_of": lambda c, ph: None,
            "clock_steps": [(T, T + 60 * m.SECOND, 7 * m.SECOND)]}
    out = m.stream(frames, case)[0]
    rec = next(e for e in out if e["frame"].get("type") == "observation")
    assert rec["at_utc"] != rec["frame"]["made_utc"]  # control: stamping the receive time as well


# --- rule 11: sensor runs ------------------------------------------------------

@pytest.mark.parametrize("kind,ends", [("clean", ["sensor-stop", "fin"]), ("unclean", ["fin"])])
def test_a_stop_ends_the_run_and_the_next_run_joins_midstream(kind, ends):
    frames = []
    a = m.TCP(frames, m.Clock(T), m.NODE, 49152, m.RELAY, 23)
    a.handshake()
    a.send(True, b"x" * 10)
    stop = a.clock.ns + m.MS
    a.clock.ns = stop + 3 * m.SECOND
    a.send(True, b"x" * 10)
    a.close()
    m.background(frames, T + 500 * m.MS, T + 20 * m.SECOND)
    for f in frames:
        f.seen = not (stop <= f.cap < stop + m.RESTART_NS)
    got = telnet_ends(derive(frames, restarts=[(stop, kind)]))
    assert [e["flow"]["end"] for e in got] == ends
    assert got[-1]["flow"].get("incomplete") is True and got[-1]["direction"] == "midstream"
    if kind == "clean":  # the old portion's record was written at the end of input, so it joins
        assert "incomplete" not in got[0]["flow"]
    # control: one frame stage across both runs would join the new portion
    joined = telnet_ends(derive(frames))
    assert len(joined) == 1 and "incomplete" not in joined[0]["flow"]


def test_a_frame_captured_while_the_sensor_is_stopped_fails_the_build():
    frames = []
    run_frames(frames)
    case = {"t0": T - m.SECOND, "t1": T + 30 * m.SECOND, "settings": {"flow_idle_s": 60, "since_utc": m.utc(T)},
            "endpoints": [RELAY_EP], "run_id": "r", "name_of": lambda c, ph: None, "restarts": [(T, "clean")]}
    with pytest.raises(AssertionError):
        m.stream(frames, case)


# --- rule 12: the table ----------------------------------------------------------

def test_the_table_refuses_at_its_bound_and_frees_only_old_empty_entries():
    st = m.FrameStage([m.NODE[0]], [RELAY_EP], max_flows=2)
    for p in (1, 2, 3):
        f = seg(1000, 0, m.SYN, ns=p * m.MS)
        f.sport = 40000 + p
        st.frame(f)
    assert len(st.entries) == 2 and len(st.refused) == 1  # control: an unbounded table refuses none
    late = seg(1000, 0, m.SYN, ns=31 * m.SECOND)
    late.sport = 40009
    st.frame(late)
    assert len(st.refused) == 1 and len(st.entries) == 1  # the two half-open entries were freed at 30 s


# --- rule 13: frames the engine does not take --------------------------------------

def test_a_bad_checksum_is_counted_by_the_stage_and_dropped_by_the_engine():
    frames = []
    a = run_frames(frames)
    bad = m.Frame(a.clock.ns - 3 * m.MS, m.NODE[0], m.RELAY[0], "tcp", 49152, 23, b"xx",
                  0x10000000 + 1 + 8, 0, m.PSH | m.ACK, m.NODE[1], m.RELAY[1])
    bad.bad_csum = True
    frames.append(bad)
    end = telnet_ends(derive(sorted(frames, key=lambda f: f.ns)))[0]["flow"]
    assert end["to_device_overlap_octets"] == 2  # the stage reads no payload byte, so it counts the copy
    assert end["orig_pkts"] == 5  # SYN, ACK, data, FIN, ACK; control: an engine that took it counts 6


def test_a_data_offset_past_the_frame_marks_the_entry_incomplete():
    st = stage()
    tracked(st)
    st.frame(seg(1001, 0, m.ACK, bad_doff=True))
    st.frame(seg(1001, 0, m.RST))
    assert st.records[-1][4] is True  # control: a stage that skips the frame reads the count complete


# --- rule 14: fragments and header forms ---------------------------------------------

def test_a_fragment_marks_the_entry_and_counts_nothing():
    st = stage()
    tracked(st)
    st.frame(seg(1001, 7, frag_split=[24]))
    st.frame(seg(1001, 7))
    st.frame(seg(1008, 0, m.RST))
    key, start, count, pw, inc, _ = st.records[-1]
    assert inc is True and count == 0  # control (C13 N-10): a stage reading the first fragment's lengths reads 0, complete


def test_fragments_rebuild_the_segment_and_options_keep_the_payload_length():
    f = seg(1001, 7, frag_split=[24], tcp_opts=b"\x01" * 4)
    phys = f.physical()
    assert len(phys) == 2 and int.from_bytes(phys[0][16:18], "big") == 20 + 24  # the first: the TCP header only
    g = seg(1001, 7, ip_opts=b"\x01" * 4)
    assert len(g.to_bytes()) == 14 + 24 + 20 + 7  # the options are in the header, the payload is 7
    h = seg(1001, 7)
    h.src, h.dst = "2001:db8::10", "2001:db8::30"
    h.ext6 = (60,)
    assert len(h.to_bytes()) == 14 + 40 + 8 + 20 + 7


# --- rule 15: PRP mismatched --------------------------------------------------------

def test_lan_b_passes_while_prp_is_mismatched():
    f = seg(1001, 10)
    f.prp_pair = True
    ab = m.prp_double([f])
    passed, dropped, full = m.discard(ab, [], [(T - 1, T + m.SECOND)])
    assert len(passed) == 2 and dropped == 0 and full == 0  # control: without the span LAN B is dropped
    assert len(m.discard(ab, [])[0]) == 1


# --- rule 16: the engine's handshake ---------------------------------------------------

def test_an_unanswered_syn_is_removed_after_the_attempt_delay():
    frames = []
    a = m.TCP(frames, m.Clock(T), m.NODE, 49152, m.RELAY, 23)
    a.frame(True, m.SYN)
    a.frame(True, m.SYN, gap=6 * m.SECOND)  # the same ISN, after tcp_attempt_delay
    m.background(frames, T + 500 * m.MS, T + 70 * m.SECOND)
    starts = [x for x in derive(frames) if x[2] == "start" and x[4]["ip"]["l4"] == "tcp"]
    assert len(starts) == 2  # control: an engine without the attempt timer keeps one connection


def test_another_isn_in_the_handshake_starts_the_next_connection():
    frames = []
    a = m.TCP(frames, m.Clock(T), m.NODE, 49152, m.RELAY, 23)
    a.frame(True, m.SYN)
    a.frame(True, m.SYN, seq=0x20000000, gap=2 * m.SECOND)
    m.background(frames, T + 500 * m.MS, T + 70 * m.SECOND)
    starts = [x for x in derive(frames) if x[2] == "start" and x[4]["ip"]["l4"] == "tcp"]
    assert len(starts) == 2  # control: the same input with the same ISN gives one (rule 3)


# --- the join's span rule (CH-53, "An `end`'s span") -------------------------------------

def test_two_records_in_one_close_span_read_incomplete():
    frames = []
    a = m.TCP(frames, m.Clock(T), m.NODE, 49152, m.RELAY, 23)
    a.handshake()
    a.send(True, b"x" * 6)
    a.frame(True, m.RST | m.ACK)  # the stage writes the portion's record and keeps the entry
    a.send(True, b"y" * 7, gap=100 * m.MS)  # payload on the kept entry: a late record, incomplete
    m.background(frames, T + 500 * m.MS, T + 30 * m.SECOND)
    end = telnet_ends(derive(frames))[0]["flow"]
    assert end.get("incomplete") is True  # control: an exact-start join takes the first record, complete


# --- rule 7: a password sent before its prompt -------------------------------------------

def test_a_password_before_its_prompt_leaves_the_count_absent():
    st = stage()
    tracked(st)
    acc, pw, rep = seg(1001, 5, ack=5001), seg(1006, 10, ack=5001), seg(5001, 0, m.PSH | m.ACK, False, 1016)
    acc.payload, pw.payload, rep.payload = b"ACC\r\n", b"ssssssss\r\n", b"ACC\r\nPassword: ? "
    for f in (acc, pw, rep):
        st.frame(f)
    st.frame(seg(1016, 0, m.RST))
    assert st.records[-1][3] is None and st.records[-1][4] is False  # control: a count of lines gives 0, present


# --- the cases and the own runs ---------------------------------------------------------

def test_part_three_builds_its_cases_with_their_checks():
    cases = p3.build(500)
    ids = [c.id for c in cases]
    assert len(ids) == len(set(ids)) == 8 + len(p3.ROUTE) + 8 + len(p3.OVL)
    assert all(g == w for c in cases for _, g, w in c.checks)


def test_an_own_run_is_deterministic_and_seeds_differ():
    cell = own.cells()[0]
    a = own.build_run(cell, own.seed_of(cell[0], 0))
    b = own.build_run(cell, own.seed_of(cell[0], 0))
    c = own.build_run(cell, own.seed_of(cell[0], 1))
    assert a == b and a != c
    assert len({own.seed_of(cell[0], i) for i in range(own.N)}) == own.N


def test_every_cell_labels_its_runs_before_they_are_built():
    for cid, slug, row, proto, cls, head, rig, fn in own.cells():
        assert cls in (own.NONE, own.FC, own.FP, own.DET), cid
        assert (head is None) == (cls == own.NONE), cid


def utc_ns(s):
    day, frac = s.rstrip("Z").split(".") if "." in s else (s.rstrip("Z"), "")
    t = datetime.datetime.strptime(day, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    return int(t.timestamp()) * m.SECOND + int((frac + "000000000")[:9])


def over_limits(c):
    """What the adapter could not produce under a run's limits (D2's B1 to
    B3 on #881; C2 0.10, modules/ied/sel751/run.go and snmpv3): a timeout
    coded before its step or its deadline ends; a budget code at fewer
    received octets than the budget; a dial attempt that starts within
    connect_timeout_ms of the one before, or a SYN past its attempt's; an
    SNMPv3 timeout without the request's second send, or under its step."""
    out = []
    for run in c.runs:
        lim, res = run["invocation"]["limits"], run["result"]
        segs, code = res["transcript"]["segments"], (res.get("error") or {}).get("code")
        st, en = utc_ns(res["started_at"]), utc_ns(res["ended_at"])
        tx = [s for s in segs if s["dir"] == "tx"]
        if run["protocol"] == "snmp":
            if code == "failed.timeout" and (len(tx) < 2 or tx[-1]["length"] != tx[-2]["length"]
                                             or en - utc_ns(tx[-1]["at"]) < lim["step_timeout_ms"] * m.MS):
                out.append("an SNMPv3 timeout without its second send, or under its step")
            continue
        attempts = []
        for f in c.frames:
            if f.who == run["name"] and f.flags == m.SYN:
                if not attempts or attempts[-1][0] != f.seq:
                    attempts.append((f.seq, f.cap))
                elif f.cap - attempts[-1][1] >= lim["connect_timeout_ms"] * m.MS:
                    out.append("a SYN past its attempt's connect_timeout_ms")
        if any(b - a < lim["connect_timeout_ms"] * m.MS for (_, a), (_, b) in zip(attempts, attempts[1:])):
            out.append("a dial attempt within connect_timeout_ms of the one before")
        if code == "failed.timeout":
            op, close = [s for s in tx if s["phase"] != "close"][-1], [s for s in tx if s["phase"] == "close"]
            due = min(utc_ns(op["at"]) + lim["step_timeout_ms"] * m.MS, st + lim["deadline_ms"] * m.MS)
            if (utc_ns(close[0]["at"]) if close else en) < due:
                out.append("a timeout coded before its step or deadline ends")
        got = sum(s["length"] for s in segs if s["dir"] == "rx" and s["phase"] != "close")
        if (code == "failed.response_too_large") != (got >= lim["max_response_bytes"]):
            out.append("a budget code that does not match the received octets")
    return out


def own_case(cell, i):
    cid, slug, row, proto, cls, head, rig, fn = cell
    seed = own.seed_of(cid, i)
    rng = random.Random(seed)
    c = hc.Case(f"{cid}-{seed}", int(seed[:6], 16) % 50_000, row, "6.6", proto, "own", "own", rig)
    c.ports = iter(rng.sample(range(49152, 65536), 16))
    fn(c, rng)
    return c


def test_every_own_run_cell_keeps_within_its_limits():
    bad = {cell[0]: over_limits(own_case(cell, i)) for cell in own.cells() for i in range(3)}
    assert not {k: v for k, v in bad.items() if v}
    # control: the committed timeout result at its own short timing, part 3's first tel-06
    cell = next(c for c in own.cells() if c[0] == "hr24-ownrun-tel-06")
    assert over_limits(own_case(cell[:7] + (own.t_template("failed.timeout.json"),), 0))


def test_a_run_check_fails_when_the_built_contradicts_the_label():
    cell = next(c for c in own.cells() if c[4] == own.NONE and c[3] == "telnet")
    wrong = (cell[0], cell[1], cell[2], cell[3], own.NONE, None, cell[6], own.t_reorder_own)
    with pytest.raises(AssertionError):  # control: a reordered own pair built under a no-alert label
        own.build_run(wrong, own.seed_of(cell[0], 0))
