"""HR-24 stage 2's builder and model (D6, brief P4-4-HR24-S2).

Each rule of hr24_model.py that a label rests on has a test here, and each
test has a named control: a plausible wrong rule that the same input shows
failing, so that a pass means the rule was read. The cases are rebuilt and
checked against the committed labels, so a change to the model or a
builder shows here as well as in a6-gt-pcap's hr24 job.
"""

import base64
import copy
import json
import os

import pytest

import hr24_cases as hc
import hr24_model as m

HERE = os.path.dirname(os.path.abspath(__file__))
LABELS = os.path.join(HERE, "..", "..", "fixtures", "network", "gt-pcap", "hr24", "hr24-cases.tsv")
T = 1_796_083_200 * m.SECOND


def tcp(seq, n, flags=m.PSH | m.ACK, to_dev=True, ack=0, ns=0):
    a, b = (m.NODE[0], m.RELAY[0]) if to_dev else (m.RELAY[0], m.NODE[0])
    ap, bp = (49152, 23) if to_dev else (23, 49152)
    return m.Frame(T + ns, a, b, "tcp", ap, bp, b"x" * n, seq, ack, flags, "02:00:00:00:00:01", "02:00:00:00:00:02")


def tracked(stage, isn=1000, dev=5000):
    """A handshake the frame stage tracks: SYN, SYN-ACK, ACK of dev + 1."""
    stage.frame(tcp(isn, 0, m.SYN))
    stage.frame(tcp(dev, 0, m.SYN | m.ACK, to_dev=False, ack=isn + 1))
    stage.frame(tcp(isn + 1, 0, m.ACK, ack=dev + 1))


def overlap_of(segments, rule="model"):
    """The count CH-53 gives for (seq, len) segments after a handshake, or a
    control's rule over the same segments."""
    if rule == "zeek-whole":  # control: Zeek's tcp_rexmit, whole overlaps only
        hi, n = 1001, 0
        for seq, ln in segments:
            if seq + ln <= hi:
                n += ln
            hi = max(hi, seq + ln)
        return n
    st = m.FrameStage([m.NODE[0]], [(m.RELAY[0], 23)])
    tracked(st)
    for seq, ln in segments:
        st.frame(tcp(seq, ln))
    st.frame(tcp(st.entries[next(iter(st.entries))]["hi"], 0, m.RST))
    return st.records[-1][2]


# --- CH-53, the overlap count (rule 5) ----------------------------------------

def test_a_segment_at_the_highest_end_adds_nothing_and_one_below_adds_one():
    assert overlap_of([(1001, 10), (1011, 5)]) == 0
    assert overlap_of([(1001, 10), (1010, 5)]) == 1


def test_a_partial_overlap_counts_where_zeeks_whole_rule_does_not():
    # k = 1 of design 6.4 item 5: N - 1 octets injected, then the N-octet segment.
    segs = [(1001, 6), (1001, 7)]
    assert overlap_of(segs) == 6
    assert overlap_of(segs, "zeek-whole") == 0  # control: whole overlaps only misses it


def test_only_a_one_octet_segment_at_the_highest_end_less_one_is_left_out():
    assert overlap_of([(1001, 10), (1010, 1)]) == 0  # the keep-alive
    assert overlap_of([(1001, 10), (1009, 2)]) == 2  # every other short segment counts


def test_the_count_unwraps_sequence_numbers():
    st = m.FrameStage([m.NODE[0]], [(m.RELAY[0], 23)])
    tracked(st, isn=0xFFFFFFF0)
    st.frame(tcp(0xFFFFFFF1, 20))  # crosses 2^32
    st.frame(tcp(0x00000004, 1))  # one octet below the end after the wrap: excluded
    st.frame(tcp(0x00000003, 2))  # two octets at and below it: counted
    st.frame(tcp(5, 0, m.RST))
    assert st.records[-1][2] == 2


def test_no_entry_without_a_completed_handshake():
    st = m.FrameStage([m.NODE[0]], [(m.RELAY[0], 23)])
    st.frame(tcp(1001, 10))
    st.frame(tcp(1001, 10))
    assert st.records == [] and st.entries == {}


@pytest.mark.parametrize("flags,tracks", [(m.ACK, True), (m.FIN | m.ACK, False), (m.RST | m.ACK, False)])
def test_only_a_plain_ack_completes_the_handshake(flags, tracks):
    # control: the FIN|ACK and RST|ACK rows, which a rule reading only the ACK number would track
    st = m.FrameStage([m.NODE[0]], [(m.RELAY[0], 23)])
    st.frame(tcp(1000, 0, m.SYN))
    st.frame(tcp(5000, 0, m.SYN | m.ACK, to_dev=False, ack=1001))
    st.frame(tcp(1001, 0, flags, ack=5001))
    assert any(e["state"] == "tracked" for e in st.entries.values()) == tracks


def test_after_an_idle_cut_the_portion_starts_at_the_keys_next_frame():
    st = m.FrameStage([m.NODE[0]], [(m.RELAY[0], 23)])
    tracked(st)
    st.frame(tcp(1001, 5))
    st.idle_cut(next(iter(st.entries)))  # cut at a frame of another flow, 61 s on
    st.frame(tcp(1006, 5, ns=70 * m.SECOND))
    st.frame(tcp(1011, 0, m.RST, ns=71 * m.SECOND))
    assert [r[1] for r in st.records] == [T, T + 70 * m.SECOND]  # control: the cutting frame's T + 61 s


@pytest.mark.parametrize("at_s,fails", [(119, False), (121, True)])
def test_a_frame_after_an_entry_timer_fails_the_build(at_s, fails):
    # rule 5: the model frees no entry after 2 x flow_idle_s (120 s) with no frame on its key
    st = m.FrameStage([m.NODE[0]], [(m.RELAY[0], 23)])
    tracked(st)
    st.frame(tcp(1001, 5))
    if fails:
        with pytest.raises(AssertionError):
            st.frame(tcp(1006, 5, ns=at_s * m.SECOND))
    else:
        st.frame(tcp(1006, 5, ns=at_s * m.SECOND))


# --- CH-55, password lines (rule 7) ------------------------------------------

def password_lines(reply):
    """The count for ACC, the relay's reply, a password line and a copy of it."""
    st = m.FrameStage([m.NODE[0]], [(m.RELAY[0], 23)])
    tracked(st)
    acc, rep, pw = tcp(1001, 5, ack=5001), tcp(5001, 0, m.PSH | m.ACK, False, 1006), tcp(1006, 10, ack=5001)
    acc.payload, rep.payload, pw.payload = b"ACC\r\n", reply, b"ssssssss\r\n"
    for f in (acc, rep, pw, copy.copy(pw)):
        st.frame(f)
    st.frame(tcp(1016, 0, m.RST))
    return st.records[-1][3]


def test_a_password_line_follows_the_prompt_and_counts_once():
    assert password_lines(b"ACC\r\nPassword: ? ") == 1  # control: a count per frame gives 2
    assert password_lines(b"reply line\r\n") == 0  # control: the line without a prompt places no slot


# --- CH-53 and Zeek, the engine's connections (rules 3 and 8) ------------------

def engine(frames):
    case = {"settings": {"flow_idle_s": 60, "since_utc": m.utc(T)}, "endpoints": [(m.RELAY[0], 23)],
            "run_id": "r"}
    return [(x[2], x[4]) for x in m.derive(frames, case)[0]]


def closed_run(frames):
    a = m.TCP(frames, m.Clock(T), m.NODE, 49152, m.RELAY, 23)
    a.handshake()
    a.send(True, b"x" * 4)
    a.close()
    return a


@pytest.mark.parametrize("same_isn,starts", [(True, 1), (False, 2)])
def test_a_syn_with_the_connections_own_isn_stays_in_it(same_isn, starts):
    # control: the other-ISN row, which a split at any SYN would give for both
    frames = []
    a = closed_run(frames)
    a.frame(True, m.SYN, seq=a.isn[True] if same_isn else 0x30000000, gap=m.SECOND)
    assert sum(phase == "start" for phase, _ in engine(frames)) == starts


def test_an_ends_last_time_is_its_second_fin():
    frames = []
    a = closed_run(frames)
    second_fin, last_ack = frames[-2], frames[-1]
    m.background(frames, a.clock.ns + m.SECOND, a.clock.ns + 10 * m.SECOND)
    end = next(r for phase, r in engine(frames) if phase == "end" and r["ip"]["l4"] == "tcp")
    assert end["last_utc"] == m.utc(second_fin.ns) != m.utc(last_ack.ns)  # control: the last frame's time


# --- CH-52, payload per direction (rule 4) -------------------------------------

def test_the_span_leaves_out_retransmissions_the_syn_and_the_fin():
    fs = [tcp(1000, 0, m.SYN), tcp(5000, 0, m.SYN | m.ACK, False, 1001), tcp(1001, 0, m.ACK, ack=5001),
          tcp(1001, 10, ack=5001), tcp(1001, 10, ack=5001), tcp(1011, 0, m.FIN | m.ACK, ack=5001),
          tcp(5001, 0, m.FIN | m.ACK, False, 1012), tcp(1012, 0, m.ACK, ack=5002)]
    sp = m._span(fs, (m.NODE[0], 49152))
    assert sp == {True: 10, False: 0}
    # control: a sum of payloads counts the retransmission
    assert sum(len(f.payload) for f in fs if f.src == m.NODE[0]) == 20


# --- CH-54, rexmit_inconsistent (rule 6) ---------------------------------------

def substitution(order):
    fs = [tcp(1001, 7, ack=5001)]  # injected
    late = tcp(1001, 7, ack=5001)
    late.payload = b"SHO G\r\n"
    ack = tcp(5001, 0, m.ACK, False, 1008)
    fs += [ack, late] if order == "ack-first" else [late, ack]
    return fs


def test_an_inconsistent_retransmission_counts_only_before_the_ack():
    assert m._rexmit_inconsistent(substitution("collector-first")) == 1
    assert m._rexmit_inconsistent(substitution("ack-first")) == 0


def test_control_comparing_below_the_ack_would_count_the_ack_first_order():
    # control: a reassembler that kept acknowledged bytes and compared them
    held, n = {}, 0
    for f in substitution("ack-first"):
        if not f.payload:
            continue
        differ = any(held.get(f.seq + i, b) != b for i, b in enumerate(f.payload))
        for i, b in enumerate(f.payload):
            held.setdefault(f.seq + i, b)
        n += differ
    assert n == 1


# --- PRP (rule 2) ----------------------------------------------------------

def test_lan_b_copies_pass_only_while_the_table_is_full():
    f = tcp(1001, 10)
    f.prp_pair = True
    ab = m.prp_double([f])
    assert [c.lan for c in ab] == ["A", "B"] and ab[0].rct_seq == ab[1].rct_seq
    passed, dropped, full = m.discard(ab, [])
    assert len(passed) == 1 and dropped == 1 and full == 0
    passed, dropped, full = m.discard(ab, [(T - 1, T + m.SECOND)])
    assert len(passed) == 2 and full == 1


# --- the C2 run's wire (rule 9) --------------------------------------------

@pytest.mark.parametrize("p", range(1, 13))
def test_an_own_telnet_run_sits_twelve_less_p_under_its_bound(p):
    c = hc.Case("hr24-test-01", 0, "t", "t", "telnet", "own", "own", False)
    run, _ = hc.telnet_run(c, "R1", p=p)
    assert run["_bound_to"] - run["_wire_to"] == 12 - p


def test_the_client_refuses_every_offer_once():
    # modules/ied/telnet's answer: every WILL is refused DONT and every DO WONT, each in its own write.
    c = hc.Case("hr24-test-03", 0, "t", "t", "telnet", "own", "own", False)
    run, _ = hc.telnet_run(c, "R1")
    offers = [hc.IAC_OFFERS[i:i + 3] for i in range(0, len(hc.IAC_OFFERS), 3)]
    sent = [f.payload for f in c.frames if f.src == m.NODE[0] and f.payload[:1] == b"\xff"]
    assert [(o[1], o[2]) for o in offers] == [({0xFE: 0xFB, 0xFC: 0xFD}[r[1]], r[2]) for r in sent]
    assert run["result"]["session"]["telnet"]["refusals"] == len(sent) == 3  # control: the old 2 for 3 offers


def test_the_retry_has_its_own_msgid_and_the_answer_carries_it():
    c = hc.Case("hr24-test-04", 0, "t", "t", "snmp", "own", "own", False)
    run = hc.snmp_run(c, "R1", lose=4)
    t = run["result"]["transcript"]
    data = base64.b64decode(t["data"])
    ids = [(s["dir"], hc.msgid_of(data[s["offset"]:s["offset"] + s["length"]])) for s in t["segments"]]
    sent = [i for d, i in ids if d == "tx"]
    assert len(set(sent)) == len(sent)  # control: the old retry's msgID 4, the next request's
    assert ids[5:7] == [("tx", sent[3]), ("rx", sent[3])]
    assert [hc.msgid_of(f.payload) for f in c.frames] == [i for _, i in ids]  # the wire, the lost send included
    assert run["invocation"]["limits"]["step_timeout_ms"] == 3000  # snmpLimits: the steps' timeout_ms


def test_the_snmp_wire_form_follows_d2s_formula_and_leaves_discovery_alone():
    segs = m.c2_segments("snmp")
    assert m.snmp_wire(segs[0][2]) == segs[0][2]  # noAuthNoPriv discovery
    priv = [s for d, _, s in segs if d == "tx"][1]
    assert len(m.snmp_wire(priv)) > len(priv)  # the assert inside checks D2's formula


# --- the cases ---------------------------------------------------------------

def test_the_cases_are_deterministic_and_their_labels_are_the_committed_ones(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    hc.main(str(a))
    hc.main(str(b))
    for name in sorted(os.listdir(a)):
        assert (a / name).read_bytes() == (b / name).read_bytes(), name
    with open(LABELS, encoding="utf-8") as f:
        assert (a / "hr24-cases.tsv").read_text(encoding="utf-8") == f.read().replace("\r\n", "\n")


def test_each_case_states_its_ties_and_its_expected_set(tmp_path):
    hc.main(str(tmp_path))
    for name in sorted(os.listdir(tmp_path)):
        if not name.endswith(".json"):
            continue
        d = json.loads((tmp_path / name).read_text(encoding="utf-8"))
        assert d["ties"], name
        # Only a boundary case at its bound, an own run labelled no alert, an
        # attack built to raise nothing (kind quiet), or a known miss (kind miss,
        # 6.4 item 7) expects nothing (6.4 items 2, 5 and 7).
        assert bool(d["expected"]["candidate"]) != d["expected_none"], name
        assert d["expected"]["candidate"] or d["kind"] in ("boundary", "own", "quiet", "miss"), name
        assert all(c["built"] == c["stated"] for c in d["construction_checks"]), name
        if d["kind"] == "spoofed":
            assert d["expected"]["control_cites_none_of"], name
        for t in d["ties"]:
            assert any(k.startswith(t["flow"] + ".") for k in d["records"]), (name, t)


def test_a_construction_check_fails_when_the_built_differs():
    c = hc.Case("hr24-test-02", 0, "t", "t", "telnet", "own", "own", False)
    with pytest.raises(AssertionError):
        c.check("control", 1, 2)
