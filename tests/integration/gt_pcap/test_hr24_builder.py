"""HR-24 stage 2's builder and model (D6, brief P4-4-HR24-S2).

Each rule of hr24_model.py that a label rests on has a test here, and each
test has a named control: a plausible wrong rule that the same input shows
failing, so that a pass means the rule was read. The cases are rebuilt and
checked against the committed labels, so a change to the model or a
builder shows here as well as in a6-gt-pcap's hr24 job.
"""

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
        # Only a boundary case at its bound expects nothing (6.4 item 2).
        assert bool(d["expected"]["candidate"]) != d["expected_none"], name
        assert d["expected"]["candidate"] or d["kind"] == "boundary", name
        assert all(c["built"] == c["stated"] for c in d["construction_checks"]), name
        if d["kind"] == "spoofed":
            assert d["expected"]["control_cites_none_of"], name
        for t in d["ties"]:
            assert any(k.startswith(t["flow"] + ".") for k in d["records"]), (name, t)


def test_a_construction_check_fails_when_the_built_differs():
    c = hc.Case("hr24-test-02", 0, "t", "t", "telnet", "own", "own", False)
    with pytest.raises(AssertionError):
        c.check("control", 1, 2)
