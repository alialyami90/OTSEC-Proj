"""HR-24 stage 2, part 3: the model's rules 10 to 16, the join's span rule,
and the own-run generator; and part 5a: rule 5's payload in the handshake,
its timers, and the cases' mutants (D6, brief P4-4-HR24-S2).

Each rule a part-3 label rests on has a test here, and each test a named
control: a plausible wrong rule that the same input shows failing, so a
pass means the rule was read. The own runs are checked for determinism and
for distinct seeds; their pins are checked by a6-gt-pcap's own-run job.
"""

import datetime
import hashlib
import json
import os
import random
import struct

import pytest

import hr24_cases as hc
import hr24_model as m
import hr24_ownrun as own
import hr24_part3 as p3
import pcapfile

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
    key, start, count, pw, inc = st.records[-1][:5]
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


# --- rule 5: payload in the handshake, and the timers (D4-146 item 3.3; D1's 7641335760 and 7641414763 on #894) ---

# What ends an entry that is not tracked, each as a frame at a given time.
ENDS = {
    "payload": lambda ns: seg(1001, 6, ack=5001, ns=ns),
    "a SYN with payload": lambda ns: seg(1000, 6, m.SYN, ns=ns),
    "a fragment": lambda ns: seg(1001, 6, ack=5001, ns=ns, frag_split=[24]),
    "a fragment from the device": lambda ns: seg(5001, 6, to_dev=False, ack=1001, ns=ns, frag_split=[24]),
    "a malformed header": lambda ns: seg(1001, 0, m.ACK, ack=5001, ns=ns, bad_doff=True),
    "a malformed header from the device": lambda ns: seg(5001, 0, m.ACK, False, 1001, ns, bad_doff=True),
}


class Ignores(m.FrameStage):
    """The control: a stage that drops those frames, as #891's did at bb16e444."""

    def _end_untracked(self, key, e, f):
        pass


def handshake_with(st, frame, before_syn_ack):
    """A handshake with `frame` in it, the node's own 6 octets, and an RST."""
    syn_ack = seg(5000, 0, m.SYN | m.ACK, False, 1001)
    st.frame(seg(1000, 0, m.SYN))
    for f in ([frame, syn_ack] if before_syn_ack else [syn_ack, frame]):
        st.frame(f)
    st.frame(seg(1001, 0, m.ACK, ack=5001))
    st.frame(seg(1001, 6, ack=5001))
    st.frame(seg(1007, 0, m.RST))
    return [r[1:5] for r in st.records]


@pytest.mark.parametrize("before_syn_ack", [False, True])
@pytest.mark.parametrize("what", sorted(ENDS))
def test_payload_a_fragment_or_a_malformed_header_frees_a_half_open_entry(what, before_syn_ack):
    st = stage()
    assert handshake_with(st, ENDS[what](m.MS), before_syn_ack) == [] and st.entries == {}
    control = Ignores([m.NODE[0]], [RELAY_EP])
    assert handshake_with(control, ENDS[what](m.MS), before_syn_ack) == [(T, 0, 0, False)]  # 0 and complete: a miss


@pytest.mark.parametrize("held", [False, True])
@pytest.mark.parametrize("what", sorted(ENDS))
def test_the_same_frame_on_a_kept_entry_is_a_late_frame(what, held):
    def run(st):
        tracked(st)
        st.frame(seg(1001, 0, m.RST, ns=m.SECOND))
        if held:
            st.frame(seg(1000, 0, m.SYN, ns=2 * m.SECOND))
            st.frame(seg(5000, 0, m.SYN | m.ACK, False, 1001, 2 * m.SECOND))
        st.frame(ENDS[what](3 * m.SECOND))
        st.frame(seg(1001, 0, m.ACK, ack=5001, ns=4 * m.SECOND))
        return [r[1:5] for r in st.records], [e["state"] for e in st.entries.values()]

    late = (T + 3 * m.SECOND, 0, None, True)
    assert run(stage()) == ([(T, 0, 0, False), late], [])  # the late record at its own time, and no entry after it
    # control: no late record; a handshake on a held SYN then replaces the entry, with only the
    # flagged record, at the held SYN's time (D1's 7642098092 item 1 moved it from the RST's)
    replaced = [(T + 2 * m.SECOND, 0, None, True)] if held else []
    assert run(Ignores([m.NODE[0]], [RELAY_EP])) == ([(T, 0, 0, False)] + replaced, ["tracked" if held else "kept"])


def other(src, dst, l4="tcp", **kw):
    f = seg(1001, 24, frag_split=[24])
    f.src, f.dst, f.l4 = src, dst, l4
    for k, v in kw.items():
        setattr(f, k, v)
    return f


@pytest.mark.parametrize("frame", [
    seg(5001, 9, to_dev=False, ack=1001),  # the relay's first data, read before the node's ACK (a TAP's two outputs)
    other(m.H1[0], m.H2[0]),  # a fragment between two other hosts
    other(m.NODE[0], m.RELAY[0], "udp"),  # an IPv4 fragment of another protocol, which completes no TCP segment
], ids=["the relay's payload", "other hosts' fragment", "a UDP fragment"])
def test_what_does_not_end_a_half_open_entry(frame):
    # control: a free on payload in either direction, on any fragment, or on any protocol's
    assert handshake_with(stage(), frame, False) == [(T, 0, 0, False)]


def test_an_ipv6_fragment_of_any_protocol_ends_the_entry():
    # the IPv6 half of the scope: a later fragment's Next Header cannot limit the rule (CH-53, IP fragments)
    st = m.FrameStage(["2001:db8::10"], [("2001:db8::30", 23)])
    syn = seg(1000, 0, m.SYN, src="2001:db8::10", dst="2001:db8::30")
    st.frame(syn)
    assert len(st.entries) == 1
    st.frame(other("2001:db8::30", "2001:db8::10", "udp"))
    assert st.entries == {} and st.records == []


def test_a_syn_with_payload_makes_no_entry_and_a_later_syn_starts_at_its_own_time():
    st = m.FrameStage([m.NODE[0]], [RELAY_EP], max_flows=0)
    st.frame(seg(1000, 6, m.SYN))
    assert st.entries == {} and st.refused == []  # control: an entry asked for is refused here, and counted
    st = stage()
    st.frame(seg(1000, 0, m.SYN))
    st.frame(seg(1000, 6, m.SYN, ns=m.MS))
    st.frame(seg(1000, 0, m.SYN, ns=m.SECOND))
    assert [e["start"] for e in st.entries.values()] == [T + m.SECOND]  # control: the first SYN's T


@pytest.mark.parametrize("seq,count", [(1000, 6), (1006, 0), (1005, 1)])
def test_a_syns_payload_on_a_tracked_entry_counts_from_the_next_sequence_number(seq, count):
    st = stage()
    tracked(st)
    st.frame(seg(1001, 6))
    st.frame(seg(seq, 6, m.SYN))
    st.frame(seg(1007, 0, m.RST))
    # control: payload read at seq counts 1 and 2 on the last two; a skipped SYN counts 0 on the first and last
    assert [r[1:3] for r in st.records] == [(T, count)]


S30, S120 = 30 * m.SECOND, 120 * m.SECOND


@pytest.mark.parametrize("at,fails", [(S30 - 1, False), (S30, True)])
@pytest.mark.parametrize("state", ["half", "tracked"])
def test_a_half_open_or_payload_free_tracked_entry_is_due_at_30_s(state, at, fails):
    st = stage()
    if state == "tracked":
        tracked(st)
    else:  # payload from the relay does not keep a half-open entry (D3's B2 on #891)
        st.frame(seg(1000, 0, m.SYN))
        st.frame(seg(5001, 9, to_dev=False, ack=1001))
    late = seg(1001, 6, ack=5001, ns=at)
    if fails:
        with pytest.raises(AssertionError):
            st.frame(late)
    else:
        st.frame(late)


def test_a_kept_entry_is_not_due_at_30_s_and_is_at_twice_the_idle_time():
    def at(ns):
        st = stage()
        tracked(st)
        st.frame(seg(1001, 0, m.RST, ns=29 * m.SECOND))
        st.frame(seg(1001, 6, ns=ns))
        return [r[1:5] for r in st.records]

    for ns in (31 * m.SECOND, 29 * m.SECOND + S120 - 1):
        assert at(ns) == [(T, 0, 0, False), (T + ns, 0, None, True)]  # control: a free at 30 s writes the first only
    with pytest.raises(AssertionError):
        at(29 * m.SECOND + S120)


def test_an_entry_that_replaced_a_kept_one_is_not_due_at_30_s():
    st = stage()
    tracked(st)
    st.frame(seg(1001, 0, m.RST, ns=m.SECOND))
    st.frame(seg(1000, 0, m.SYN, ns=2 * m.SECOND))
    st.frame(seg(5000, 0, m.SYN | m.ACK, False, 1001, 2 * m.SECOND))
    st.frame(seg(1001, 0, m.ACK, ack=5001, ns=2 * m.SECOND))
    st.frame(seg(1001, 6, ack=5001, ns=40 * m.SECOND))  # control: a free at 32 s fails the build here
    st.frame(seg(1007, 0, m.RST, ns=41 * m.SECOND))
    # the flag starts at the held SYN's time, as the new entry does (D1's 7642098092 item 1 moved it from the RST's)
    assert [r[1] for r in st.records] == [T, T + 2 * m.SECOND, T + 2 * m.SECOND]


def test_an_entry_whose_portion_an_idle_cut_recorded_is_not_due_at_30_s():
    st = m.FrameStage([m.NODE[0]], [RELAY_EP], idle_ns=20 * m.SECOND)
    tracked(st)
    st.idle_cut(next(iter(st.entries)))  # cut at a frame of another flow, 20 s on
    st.frame(seg(1001, 6, ack=5001, ns=31 * m.SECOND))  # control: a free at 30 s fails the build here
    st.frame(seg(1007, 0, m.RST, ns=32 * m.SECOND))
    assert [r[1:5] for r in st.records] == [(T, 0, 0, False), (T + 31 * m.SECOND, 0, 0, False)]


def test_the_full_table_frees_no_kept_entry_at_30_s():
    def refused(rst):
        st = m.FrameStage([m.NODE[0]], [RELAY_EP], max_flows=1)
        tracked(st)
        if rst:
            st.frame(seg(1001, 0, m.RST, ns=29 * m.SECOND))
        st.frame(seg(1000, 0, m.SYN, ns=31 * m.SECOND, sport=40009))
        return len(st.refused)

    assert refused(True) == 1
    assert refused(False) == 0  # control: the tracked entry with no payload, which is freed


# --- rule 5 after D1's 7641853410 on #894: a replaced kept entry, the idle test, the wrap ---
# --- and CH-53 as merged at 4bc0c395: 7642098092 items 1 and 2, 7642767467 item 1 ---------

def replaced(st):
    """A kept entry (an RST at 1 s) replaced by a handshake on a SYN held at 2 s."""
    tracked(st)
    st.frame(seg(1001, 0, m.RST, ns=m.SECOND))
    st.frame(seg(1000, 0, m.SYN, ns=2 * m.SECOND))
    st.frame(seg(5000, 0, m.SYN | m.ACK, False, 1001, 2 * m.SECOND))
    st.frame(seg(1001, 0, m.ACK, ack=5001, ns=2 * m.SECOND))


def test_a_handshake_that_replaces_a_kept_entry_writes_a_flagged_record_first():
    st = stage()
    replaced(st)
    st.frame(seg(1001, 6, ack=5001, ns=3 * m.SECOND))
    st.frame(seg(1007, 0, m.RST, ns=4 * m.SECOND))
    # The flag starts at the held SYN's time (D1's 7642098092 item 1; control: the RST's, T + 1 s, as
    # 7641853410 item 1 had it), and the new entry's own record is incomplete too (7642767467 item 1;
    # control: (T + 2 s, 0, 0, False) without the mark). Without the flag: the old record and the new one only.
    assert [r[1:5] for r in st.records] == [(T, 0, 0, False), (T + 2 * m.SECOND, 0, None, True),
                                            (T + 2 * m.SECOND, 0, None, True)]


def test_a_replacing_entry_is_marked_for_its_whole_life():
    st = m.FrameStage([m.NODE[0]], [RELAY_EP], idle_ns=10 * m.SECOND)
    replaced(st)
    st.frame(seg(1001, 6, ack=5001, ns=3 * m.SECOND))
    st.idle_cut(next(iter(st.entries)))
    st.frame(seg(1007, 6, ack=5001, ns=15 * m.SECOND))
    st.frame(seg(1013, 0, m.RST, ns=16 * m.SECOND))
    # control: a mark on the first portion's record only, as an event, leaves the second complete
    assert [r[4] for r in st.records] == [False, True, True, True]


class FirstSyn(m.FrameStage):
    """The control of D1's 7642098092 item 2: the starting point taken from
    the first SYN's ISN + 1, not from the completing ACK's seq."""

    def frame(self, f):
        key, _ = self._tracked_key(f)
        before = self.entries.get(key)
        super().frame(f)
        e = self.entries.get(key)
        if e is not None and e is not before:
            if e["state"] == "half":
                e["isn"] = f.seq
            elif before is not None and before["state"] == "half":
                e["hi"] = (before["isn"] + 1) & 0xFFFFFFFF


def dial_retry(stage_class, isn1, isn2=0x80000000):
    """tel-16's order: a SYN, its late SYN-ACK answered with an RST, then a
    SYN with another ISN that completes; 6 octets; an RST. (count, incomplete)."""
    st = stage_class([m.NODE[0]], [RELAY_EP])
    for f in [seg(isn1, 0, m.SYN), seg(5000, 0, m.SYN | m.ACK, False, isn1 + 1, 5 * m.SECOND),
              seg(isn1 + 1, 0, m.RST, ns=5 * m.SECOND), seg(isn2, 0, m.SYN, ns=6 * m.SECOND),
              seg(7000, 0, m.SYN | m.ACK, False, isn2 + 1, 6 * m.SECOND),
              seg(isn2 + 1, 0, m.ACK, ack=7001, ns=6 * m.SECOND), seg(isn2 + 1, 6, ack=7001, ns=7 * m.SECOND),
              seg(isn2 + 7, 0, m.RST, ns=8 * m.SECOND)]:
        st.frame(f)
    return [(r[2], r[4]) for r in st.records]


@pytest.mark.parametrize("isn1,control", [(0x80000000 - (1 << 30) - 1, [(0, True)]), (0x80000000 + 100, [(6, False)])],
                         ids=["first ISN 2^30 + 1 below", "first ISN 100 above"])
def test_the_starting_point_is_the_completing_acks_seq(isn1, control):
    assert dial_retry(m.FrameStage, isn1) == [(0, False)]
    # control: from the first SYN, the wrap mark below, or the second SYN's octets counted as overlap above
    assert dial_retry(FirstSyn, isn1) == control


@pytest.mark.parametrize("cid", ["hr24-ownrun-tel-16", "hr24-ownrun-tel-33"])
def test_the_dial_retry_cells_complete_on_another_isn_than_the_first(cid):
    """The rule is live in both dial-retry cells: the completing ACK's seq is
    not the first SYN's ISN + 1, and the run's record is complete, count 0."""
    cell = next(c for c in own.cells() if c[0] == cid)
    for i in range(8):
        frames = sorted((f for f in own_case(cell, i).frames if f.who == "R1"), key=lambda f: f.ns)
        ack = next(f for f in frames if f.src == m.NODE[0] and f.flags == m.ACK and not f.payload)
        assert ack.seq != (frames[0].seq + 1) & 0xFFFFFFFF, i
        st = stage()
        for f in frames:
            st.advance(f)
            st.frame(f)
        assert [(r[2], r[4]) for r in st.records] == [(0, False)], i


@pytest.mark.parametrize("at,freed", [(20 * m.SECOND - 1, False), (20 * m.SECOND, True)])
def test_a_kept_entry_is_freed_with_no_record_at_twice_the_idle_time(at, freed):
    st = m.FrameStage([m.NODE[0]], [RELAY_EP], idle_ns=10 * m.SECOND)
    tracked(st)
    st.frame(seg(1001, 0, m.RST, ns=m.SECOND))
    st.advance(m.Frame(T + m.SECOND + at, m.H1[0], m.H2[0], "udp", 1, 1))
    assert (st.entries == {}) == freed and len(st.records) == 1  # control: a free that writes a record
    t = m.SECOND + at
    for f in [seg(2000, 0, m.SYN, ns=t), seg(6000, 0, m.SYN | m.ACK, False, 2001, t),
              seg(2001, 0, m.ACK, ack=6001, ns=t),
              seg(2001, 6, ack=6001, ns=t), seg(2007, 0, m.RST, ns=t)]:
        st.frame(f)
    # After the free a new handshake makes a fresh entry, complete; on the kept entry it is a replacement,
    # flagged and marked (control: no free, which the cases that start S after the kept wait rest on).
    assert [r[4] for r in st.records] == ([False, False] if freed else [False, True, True])


def test_the_idle_cut_waits_for_the_largest_frame_time_read_on_the_key():
    st = m.FrameStage([m.NODE[0]], [RELAY_EP], idle_ns=10 * m.SECOND)
    tracked(st)
    st.frame(seg(1001, 5, ack=5001, ns=5 * m.SECOND))
    st.frame(seg(5001, 9, to_dev=False, ack=1006, ns=m.SECOND))  # read after it, out of time order
    st.advance(m.Frame(T + 12 * m.SECOND, m.H1[0], m.H2[0], "udp", 1, 1))
    assert st.records == []  # control: the last time read, T + 1 s, cuts here
    st.advance(m.Frame(T + 15 * m.SECOND - 1, m.H1[0], m.H2[0], "udp", 1, 1))
    assert st.records == []  # control: a cut 1 ns early
    st.advance(m.Frame(T + 15 * m.SECOND, m.H1[0], m.H2[0], "udp", 1, 1))
    assert [r[1] for r in st.records] == [T]  # control: a cut only past the bound


@pytest.mark.parametrize("ends,flagged", [([1 << 30], False), ([(1 << 30) + 1], True), ([1 << 29, (1 << 30) + 1], True)])
def test_past_2_30_above_the_first_sequence_number_every_later_record_is_incomplete(ends, flagged):
    st = m.FrameStage([m.NODE[0]], [RELAY_EP], idle_ns=10 * m.SECOND)
    tracked(st)
    for end in ends:  # one octet each, taking the highest end to ISN + 1 + end
        st.frame(seg(1001 + end - 1, 1, ack=5001))  # control for the last: a jump measured alone, not from ISN + 1
    st.idle_cut(next(iter(st.entries)))
    st.frame(seg(1001, 6, ack=5001, ns=15 * m.SECOND))
    st.frame(seg(1007, 0, m.RST, ns=16 * m.SECOND))
    # control: a flag that is an event of the portion, which leaves the second portion complete
    assert [r[4] for r in st.records] == [flagged, flagged]


# --- the handshake cases' mutants (hr24-conditions.tsv, mut-ovl-40 to -42) --------------

IGNORED = {
    "hr24-ovl-40": lambda e, f: e["state"] == "half" and not f.frag_split,
    "hr24-ovl-41": lambda e, f: e["state"] == "half" and bool(f.frag_split),
    "hr24-ovl-42": lambda e, f: e["state"] == "kept" and bool(f.frag_split),
}


def ignoring(ids, flag=False):
    """The mutant of each case in `ids`: a frame stage that ignores the frame
    the case turns on. For ovl-42 it also writes neither the flag nor the
    mark when a handshake replaces a kept entry, unless `flag` (mut-ovl-42,
    restated in D1's 7643034520 item 3). All three at once are #891's
    behaviour at bb16e444."""
    class Mutant(m.FrameStage):
        def _end_untracked(self, key, e, f):
            if not any(IGNORED[i](e, f) for i in ids):
                super()._end_untracked(key, e, f)

        def frame(self, f):
            n = len(self.records)
            super().frame(f)
            e = self.entries.get(self._tracked_key(f)[0])
            if "hr24-ovl-42" in ids and not flag and e is not None and e.get("replaced"):
                del self.records[n:]  # no flag at the replacement
                e["replaced"] = False  # and no mark on the replacing entry
    return Mutant


def pinned(cid):
    """The case as hr24.sha256 pins it: from assemble(), at its own case number."""
    return next(c for c in hc.assemble() if c.id == cid)


def judged_end(cid):
    """The flow object of the one `end` the case's alert cites, as the model derives it."""
    c = pinned(cid)
    c.flow_checks = []
    doc, _ = hc.case_doc(c)
    (alert,) = doc["expected"]["candidate"]
    (seq,) = doc["records"][alert["cites"][1]]
    return next(e["frame"]["flow"] for e in doc["stream"] if e["frame"].get("seq") == seq)


@pytest.mark.parametrize("cid", sorted(IGNORED))
def test_each_handshake_case_is_missed_by_its_own_mutant_alone(cid, monkeypatch):
    assert judged_end(cid).get("incomplete") is True
    for ids in [(i,) for i in sorted(IGNORED)] + [tuple(IGNORED)]:
        with monkeypatch.context() as mp:
            mp.setattr(m, "FrameStage", ignoring(ids))
            end = judged_end(cid)
            if cid not in ids:
                assert end.get("incomplete") is True, ids
                continue
            # The miss: the count reads 0 and complete, and no other comparison has anything to alert on.
            assert "incomplete" not in end and end["to_device_overlap_octets"] == 0, ids
            assert end["rexmit_inconsistent"] == 0 and end["password_lines"] == 1, ids
            with pytest.raises(AssertionError, match="incomplete over its end records: built False, stated True"):
                hc.case_doc(pinned(cid))


def test_ovl_42_does_not_kill_the_fragment_rule_alone(monkeypatch):
    # The limit mut-ovl-42 states: with the fragments ignored on the kept entry but the flag and the
    # mark written, R2's end still reads incomplete. C13 0.5's Y-14 to Y-16 kept legs hold that rule alone.
    monkeypatch.setattr(m, "FrameStage", ignoring(("hr24-ovl-42",), flag=True))
    assert judged_end("hr24-ovl-42").get("incomplete") is True


class KeepsHi(m.FrameStage):
    """The mutant "no reset after fin" (design 6.5, mut-overlap): the key's
    highest end carried into a new entry on the key."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.his = {}

    def frame(self, f):
        key, _ = self._tracked_key(f)
        before = self.entries.get(key)
        super().frame(f)
        e = self.entries.get(key)
        if e is not None and e is not before and e["state"] == "tracked" and key in self.his:
            e["hi"] = self.his[key]
        if e is not None and "hi" in e:
            self.his[key] = e["hi"]


def test_ovl_16_kills_the_no_reset_mutant(monkeypatch):
    hc.case_doc(pinned("hr24-ovl-16"))  # control: the model resets, and S counts 0
    monkeypatch.setattr(m, "FrameStage", KeepsHi)
    with pytest.raises(AssertionError, match="S: to_device_overlap_octets over its end records: built 4, stated 0"):
        hc.case_doc(pinned("hr24-ovl-16"))


# --- the checksums of the two captures a6-gt-pcap's tshark step leaves out ---------------

def folded(b):
    """The ones' complement sum of b (RFC 1071): 0xFFFF over data that holds its own correct checksum."""
    b += b"\0" * (len(b) % 2)
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return s


def checksums(frames):
    """(checksums read, wrong ones, fragments) over IPv4 frames' bytes: each
    IP header, and each TCP segment or UDP datagram, a fragmented one once
    reassembled."""
    read, wrong, frags, held = 0, 0, 0, b""
    for b in frames:
        ihl, total = 4 * (b[14] & 15), int.from_bytes(b[16:18], "big")
        ip, body = b[14:14 + ihl], b[14 + ihl:14 + total]
        read, wrong = read + 1, wrong + (folded(ip) != 0xFFFF)
        more, at = ip[6] & 0x20, 8 * (int.from_bytes(ip[6:8], "big") & 0x1FFF)
        if more or at:
            frags += 1
            assert at == len(held)
            held += body
            if more:
                continue
            body, held = held, b""
        read, wrong = read + 1, wrong + (folded(ip[12:20] + struct.pack("!HH", ip[9], len(body)) + body) != 0xFFFF)
    return read, wrong, frags


PINS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "fixtures", "network", "gt-pcap", "hr24",
                    "hr24.sha256")


@pytest.mark.parametrize("cid", ["hr24-ovl-41", "hr24-ovl-42"])
def test_the_fragmented_captures_hold_correct_checksums(cid, tmp_path):
    out = [f for f in hc.case_doc(pinned(cid))[1]]
    pcapfile.write(str(tmp_path / "c.pcap"), out)
    with open(PINS, encoding="utf-8") as f:
        pin = dict(reversed(ln.split()) for ln in f if ln.strip())[cid + ".pcap"]
    assert hashlib.sha256((tmp_path / "c.pcap").read_bytes()).hexdigest() == pin  # the pinned capture's bytes (D3's N1)
    frames = [f.data for f in out]
    assert checksums(frames) == (2 * len(frames) - 1, 0, 2)  # the two fragments share one TCP checksum
    for at in (-1, 24):  # control: the last payload octet changed, then the IP checksum, in a whole TCP frame
        bad = [bytearray(f) for f in frames]
        i = next(i for i, f in enumerate(frames) if f[23] == 6 and f.endswith(b"SHO G\r\n"))
        bad[i][at] ^= 1
        assert checksums([bytes(f) for f in bad])[1] == 1


# --- the cases and the own runs ---------------------------------------------------------

def test_parts_three_and_five_a_build_their_cases_with_their_checks():
    cases = p3.build(500)
    ids = [c.id for c in cases]
    assert len(ids) == len(set(ids)) == 8 + len(p3.ROUTE) + 8 + len(p3.OVL) + len(p3.HANDSHAKE)
    assert all(g == w for c in cases for _, g, w in c.checks)


REUSED = ["hr24-sole-01", "hr24-sole-02", "hr24-sole-03", "hr24-sole-07", "hr24-sole-08", "hr24-sole-09",
          "hr24-sole-16", "hr24-sole-17", "hr24-sole-18", "hr24-bound-19", "hr24-bound-20", "hr24-bound-26",
          "hr24-route-01", "hr24-route-02", "hr24-route-03", "hr24-state-01", "hr24-state-03", "hr24-state-05",
          "hr24-state-07", "hr24-ovl-16",
          "hr24-bound-45"]  # part 5b: route-03's construction at the bound (hr24_part5.t2_shaped)


def test_a_session_on_the_runs_key_meets_no_kept_entry_and_ties_inside_the_window():
    """D1's 7643224155 on #897: each case whose S completes a handshake on
    the run's key after its FINs starts S at least 2 x flow_idle_s after the
    key's last frame, stamped, so it meets no kept entry and S's records are
    complete; and inside ended_at + g, so it ties by connection."""
    seen = set()
    for c in hc.assemble():
        s = [f for f in c.frames if f.who == "S" and f.l4 == "tcp"]
        before = [f for f in c.frames if s and f.who != "S" and f.l4 == "tcp" and f.key() == s[0].key()
                  and f.ns < s[0].ns]
        if not before or not any(f.flags == m.ACK for f in s):
            continue
        seen.add(c.id)
        def stamp(f):
            return f.ns + sum(d for a, b, d in c.steps if a <= f.ns < b)
        idle, g = c.settings["flow_idle_s"] * m.SECOND, c.settings["tie_grace_s"] * m.SECOND
        run = next(r for r in c.runs if r["name"] == "R1")
        assert stamp(s[0]) - max(stamp(f) for f in before) >= 2 * idle, c.id
        assert stamp(s[0]) - run["_ended"] <= g, c.id
    # control: bound-24 and -25's S completes no handshake, so it replaces no kept entry and is built as before
    assert seen == set(REUSED)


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
