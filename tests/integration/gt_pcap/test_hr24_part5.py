"""HR-24 stage 2, part 5b: the model's rule 17 (the link agent's join as
D4-148 writes it), and each part 5b case against its mutant (D6, brief
P4-4-HR24-S2 part 5b).

Each rule of the join has a test, and each test a named control: a
plausible wrong join that the same input shows failing. Each case has the
mutant its row in hr24-conditions.tsv names, shown failing the case: a
construction check the case states no longer holds, or the comparison the
label rests on reads the other way. And no earlier case's label moves,
and no earlier pin but those choice 16 moves (SOURCE.md; the own-run
digests are hr24-ownrun.tsv's, which test_hr24_conditions.py pins and
a6-gt-pcap's own-run job rebuilds).
"""

import hashlib
import json
import os

import pytest

import hr24_cases as hc
import hr24_model as m
import hr24_part3 as p3
import hr24_part5 as p5
import test_hr24_part3 as t3

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "fixtures", "network", "gt-pcap", "hr24")
IDLE = 10 * m.SECOND
B = m.MAX_JOIN_PENDING
K = m.Frame(0, m.NODE[0], m.RELAY[0], "tcp", 50001, 23).key()  # the run's key in the unit legs


# --- rule 17 in isolation: an agent given records, frame times and `end`s ----------------------

class End:
    """An engine connection as the agent reads its `end` (rule 17)."""

    def __init__(self, start_s, reason="fin", last_s=None, syn=True, src=m.NODE[0], key=K):
        f = m.Frame(int(start_s * m.SECOND), src, "x", "tcp", 0, 0)
        self.key, self.frames, self.end_reason, self.syn = key, [f], reason, syn
        self.last_ns = int((last_s if last_s is not None else start_s) * m.SECOND)
        self.client = (src, 50001)


def rec(start_s, written_s, key=K, first=False, count=0):
    return (key, int(start_s * m.SECOND), count, 1, False, int(written_s * m.SECOND), first, m.NODE[0])


def run_agent(agent_class, events):
    """events: ("rec", record), ("ft", seconds) or ("end", End); returns each `end`'s flow fields."""
    a, out = agent_class(IDLE), []
    for what, x in events:
        if what == "rec":
            a.record(x, x[5])
        elif what == "ft":
            a.frame_time(int(x * m.SECOND), int(x * m.SECOND))
        else:
            fl = {}
            a.end(x, fl, 0)
            out.append(fl)
    return out, a


def ticks(a_s, b_s, step=1.0):
    t, out = a_s, []
    while t <= b_s:
        out.append(("ft", t))
        t += step
    return out


class NoBackwardHalf(m.Agent):
    def takes(self, x, c, lo, hi):
        return super().takes(x, c, lo, hi) and x["start"] // 1000 >= lo


class NoBit(m.Agent):
    def leave(self, x, cap):
        self._count(cap, unjoined=1)

    def remove(self, cap):
        self.pending.pop(0)
        self._count(cap, refused=1)


class NoBitOnRemoval(m.Agent):
    def remove(self, cap):
        self.pending.pop(0)
        self._count(cap, refused=1)


class BitNeverCleared(m.Agent):
    def mark(self, key):
        return key in self.bits


class BitExpires(m.Agent):
    """C4's analogue: a bit that expires after the leave age of frame time."""

    def leave(self, x, cap):
        super().leave(x, cap)
        self.set_at = getattr(self, "set_at", {})
        self.set_at[x["key"]] = self.ft

    def mark(self, key):
        if key in self.bits and self.ft - getattr(self, "set_at", {}).get(key, self.ft) > self.leave_ns:
            self.bits.discard(key)
        return super().mark(key)


class Uncapped(m.Agent):
    def frame_time(self, ns, cap):
        self.idle_ns, saved = 1 << 62, self.idle_ns
        try:
            super().frame_time(ns, cap)
        finally:
            self.idle_ns = saved


class LeavesAtTheAge(m.Agent):
    """The off-by-one leave: at the leave age, not past it."""

    def frame_time(self, ns, cap):
        self.leave_ns -= 1
        try:
            super().frame_time(ns, cap)
        finally:
            self.leave_ns += 1


class FlagOnDirectionOnly(m.Agent):
    def joins(self, x, c, lo):
        return x["start"] // 1000 == lo and (not x["first"] or bool(c.syn))


class FlagOnSrcOnly(m.Agent):
    def joins(self, x, c, lo):
        return x["start"] // 1000 == lo and (not x["first"] or c.client[0] == x["node"])


def leg_1a(spells=True):
    """D3's route with no replacement (leg 1a of D6's 7647173465 on #901):
    R1, a forged entry's record (start 23 s), still pending when the
    collector's midstream connection (start 35 s, `fin`) ends with its own
    record R2 (start 35 s)."""
    return [("rec", rec(23, 33.5, first=True))] + ticks(34, 36) + [("rec", rec(35, 36.1)), ("end", End(35, syn=False))]


def test_the_backward_half_takes_a_pending_record_that_started_before_the_end():
    (fl,), a = run_agent(m.Agent, leg_1a())  # R2 joins beside R1: a partial count (choice 16)
    assert fl == {"incomplete": True, "to_device_overlap_octets": 0} and a.unjoined == 1
    (fl,), _ = run_agent(NoBackwardHalf, leg_1a())  # control: no backward half joins R2 complete
    assert "incomplete" not in fl and fl["to_device_overlap_octets"] == 0


def leg_1c(run_s):
    """Leg 1c (1e at 120 s): as 1a, with the run going on for run_s after
    R1's record, so it leaves by age before the target `end`."""
    return [("rec", rec(23, 33.5, first=True))] + ticks(34, 34 + run_s) + \
        [("rec", rec(35, 36.1)), ("end", End(35, syn=False))]


@pytest.mark.parametrize("run_s, killed", [(30, (NoBit,)), (120, (NoBit, BitExpires))])
def test_a_record_that_leaves_by_age_sets_its_keys_bit(run_s, killed):
    (fl,), a = run_agent(m.Agent, leg_1c(run_s))
    # R1 left unheld (u 1); the end joins R2, and the bit leaves its count partial
    assert fl.get("incomplete") is True and fl["to_device_overlap_octets"] == 0 and a.unjoined == 1
    assert "password_lines" not in fl
    for control in killed:  # controls: no bit; a bit that expires after the leave age (leg 1e)
        (fl,), _ = run_agent(control, leg_1c(run_s))
        assert "incomplete" not in fl, control.__name__


def test_a_removal_at_the_bound_sets_the_removed_records_bit():
    # Leg 1d's form: R1 pending, then 8,192 records on other keys, so R1 is removed; then the target end.
    other = [("rec", rec(30, 33.6, key=m.Frame(0, m.NODE[0], m.RELAY[0], "tcp", 20000 + i, 23).key()))
             for i in range(B)]
    events = [("rec", rec(23, 33.5, first=True))] + other + [("rec", rec(35, 36.1)), ("end", End(35, syn=False))]
    (fl,), a = run_agent(m.Agent, events)
    assert fl.get("incomplete") is True and a.refused == 2 and a.unjoined == 0
    (fl,), _ = run_agent(NoBitOnRemoval, events)  # control: a removal that sets no bit (C3's analogue)
    assert "incomplete" not in fl


def test_the_bit_marks_the_keys_next_end_once():
    # The planted orphan (D3's leg): a record that ages out, then two own runs on its key.
    events = [("rec", rec(1, 2, first=True))] + ticks(2, 40) + [("rec", rec(60, 61, first=True))] + \
        ticks(61, 63) + [("end", End(60))] + [("rec", rec(120, 121, first=True))] + ticks(121, 123) + \
        [("end", End(120))]
    (run1, run2), a = run_agent(m.Agent, events)
    assert run1.get("incomplete") is True and "incomplete" not in run2 and a.unjoined == 1
    (run1, run2), _ = run_agent(BitNeverCleared, events)  # control: a bit never cleared marks run 2 too
    assert run2.get("incomplete") is True


@pytest.mark.parametrize("gap_s, leaves", [(25.0, False), (25.000001, True)])
def test_the_leave_age_is_passed_not_met(gap_s, leaves):
    # flow_idle_s 10: the leave age is 2 x 10 + 5 s, read in steps of at most 10 s; a record leaves once past it.
    events = [("ft", 0), ("rec", rec(-1, 0, first=True))] + [("ft", t) for t in (10, 20, gap_s)] + \
        [("end", End(-1))]
    (fl,), a = run_agent(m.Agent, events)
    assert ("incomplete" in fl) == leaves and a.unjoined == (1 if leaves else 0)
    if not leaves:  # control: the off-by-one leave, at the age
        (fl,), _ = run_agent(LeavesAtTheAge, events)
        assert fl.get("incomplete") is True


def test_a_frame_time_step_counts_at_most_flow_idle_s():
    # A quiet spell: one step of 100 s counts 10 s, so the record (its end due) is still pending.
    events = [("ft", 0), ("rec", rec(-1, 0, first=True)), ("ft", 100), ("end", End(-1))]
    (fl,), _ = run_agent(m.Agent, events)
    assert "incomplete" not in fl
    (fl,), _ = run_agent(Uncapped, events)  # control: an uncapped step, which ages the record out
    assert fl.get("incomplete") is True


@pytest.mark.parametrize("form, joins, killed_by", [
    ("client-server from the node", True, None),
    ("midstream, an ACK as the node", False, FlagOnSrcOnly),
    ("client-server, a SYN as the relay", False, FlagOnDirectionOnly),
])
def test_an_entrys_first_record_joins_only_an_end_begun_at_the_nodes_syn(form, joins, killed_by):
    # B' (Y-34): the record's start equals the end's in each form.
    end = {"client-server from the node": End(5), "midstream, an ACK as the node": End(5, syn=False),
           "client-server, a SYN as the relay": End(5, src=m.RELAY[0])}[form]
    events = [("rec", rec(5, 6, first=True)), ("end", end)]
    (fl,), _ = run_agent(m.Agent, events)
    assert ("incomplete" not in fl) == joins
    if killed_by:  # controls: the test on `src` alone, or on `client-server` alone, joins it
        (fl,), _ = run_agent(killed_by, events)
        assert "incomplete" not in fl
    (fl,), _ = run_agent(m.Agent, [("rec", rec(5, 6, first=False)), ("end", end)])
    assert "incomplete" not in fl  # a later portion's record is not flagged, and joins any end of its start


# --- the agent's mutants, as hr24-conditions.tsv names them ---------------------------------------

class RefuseNewest(m.Agent):
    """Refusing the newest at the bound (the bit set for the refused record)."""

    def record(self, r, cap):
        if len(self.pending) >= self.bound:
            self.bits.add(r[0])
            self._count(cap, refused=1)
            return
        super().record(r, cap)


class BeforeIssue888(m.Agent):
    """The rule before issue #888: refuse the newest, and no bit."""

    def record(self, r, cap):
        if len(self.pending) >= self.bound:
            self._count(cap, refused=1)
            return
        super().record(r, cap)


class RemoveNewestHeld(m.Agent):
    def remove(self, cap):
        x = self.pending.pop(-1)
        self.bits.add(x["key"])
        self._count(cap, refused=1)


class StartOrder(m.Agent):
    def remove(self, cap):
        x = self.pending.pop(min(range(len(self.pending)), key=lambda i: self.pending[i]["start"]))
        self.bits.add(x["key"])
        self._count(cap, refused=1)


class Uncounted(m.Agent):
    """A record dropped at the bound without being counted."""

    def remove(self, cap):
        x = self.pending.pop(0)
        self.bits.add(x["key"])


class Unmarked(m.Agent):
    """An agent that leaves an `end` no record joined unmarked (no mechanism 2)."""

    def end(self, c, fl, cap):
        super().end(c, fl, cap)
        if "to_device_overlap_octets" not in fl and not (c.key in self.marked):
            fl.pop("incomplete", None)

    def mark(self, key):
        self.marked = getattr(self, "marked", set())
        bit = super().mark(key)
        if bit:
            self.marked.add(key)
        else:
            self.marked.discard(key)
        return bit


class OldestSlot(m.Agent):
    """A buffer full by the records it holds, which removes by slot, the oldest first, whether or not the slot still
    holds a record: after a removal spent on an emptied slot it admits the arrival anyway, one record past the bound
    (D4's N1 on #908). A ring kept full by slots, which X does not kill, is D4's control of Y-7."""

    def __init__(self, *a):
        super().__init__(*a)
        self.slots = []

    def remove(self, cap):
        s = self.slots.pop(0)
        if any(x is s for x in self.pending):
            self.pending = [x for x in self.pending if x is not s]
            self.bits.add(s["key"])
        self._count(cap, refused=1)

    def record(self, r, cap):
        super().record(r, cap)
        self.slots.append(self.pending[-1])


def bounded(d):
    class Bound(m.Agent):
        bound = B + d
    Bound.__name__ = f"Bound{d:+d}"
    return Bound


KILLS = {
    "hr24-ovl-43": [RefuseNewest, BeforeIssue888, RemoveNewestHeld, StartOrder, bounded(-1), bounded(1)],
    "hr24-ovl-44": [RefuseNewest, BeforeIssue888, bounded(-1), bounded(1)],
    "hr24-ovl-45": [RefuseNewest, BeforeIssue888, RemoveNewestHeld, StartOrder, bounded(-1), bounded(1)],
    "hr24-ovl-46": [RefuseNewest, RemoveNewestHeld, BeforeIssue888, Uncounted, bounded(-1), bounded(1)],
    "hr24-ovl-47": [bounded(-1)],
    "hr24-ovl-48": [RefuseNewest, RemoveNewestHeld, StartOrder, BeforeIssue888, bounded(-1), bounded(1)],
    "hr24-ovl-49": [OldestSlot, RefuseNewest],
}
# Mutants of the written rule that a leg does not kill, by design (D6's 7651866575 on #888): within one key every
# removal sets that key's bit, so the order controls change O1 to O3's head no more (in O1 and O3 they keep M, which
# joins with count 0 beside incomplete, choice 16, and so are killed by the end's fields, not the head); no bit on a
# removal is killed by test_a_removal_at_the_bound_sets_the_removed_records_bit and Y-32's legs, and mechanism 2
# alone by ovl-23 and -24.
SURVIVES = {
    "hr24-ovl-43": [NoBitOnRemoval],
    "hr24-ovl-45": [NoBitOnRemoval],
    "hr24-ovl-46": [StartOrder, NoBitOnRemoval, Unmarked],
    "hr24-ovl-48": [NoBitOnRemoval],
}


FIRST = 125  # part 5b's first case number: the cases of parts 1 to 5a come before it (hr24_cases.assemble)


def pinned(cid):
    """A part 5b case as hr24.sha256 pins it, at its own case number."""
    return next(c for c in p5.build(FIRST) if c.id == cid)


def test_mechanism_two_alone_is_held_by_ovl_23_not_s1(monkeypatch):
    # S1's bit marks its end, so Unmarked survives it (SURVIVES); ovl-23's end, with no record and no bit, reads
    # neither a count nor incomplete under it, against its label `unjudged M5:incomplete M6b:incomplete`.
    assert t3.judged_end("hr24-ovl-23").get("incomplete") is True
    monkeypatch.setattr(m, "Agent", Unmarked)
    end = t3.judged_end("hr24-ovl-23")
    assert "incomplete" not in end and "to_device_overlap_octets" not in end


@pytest.mark.parametrize("cid", sorted(KILLS))
def test_each_buffer_leg_is_failed_by_its_named_mutants(cid, monkeypatch):
    hc.case_doc(pinned(cid))  # the rule: every check the case states holds
    for mutant in KILLS[cid]:
        with monkeypatch.context() as mp:
            mp.setattr(m, "Agent", mutant)
            with pytest.raises(AssertionError):
                hc.case_doc(pinned(cid))
    for mutant in SURVIVES.get(cid, []):
        with monkeypatch.context() as mp:
            mp.setattr(m, "Agent", mutant)
            hc.case_doc(pinned(cid))


# --- the pairs and the misses: the comparison each label rests on -------------------------------

def derived(cid):
    """The case's document, and its flows' `end` records by flow name."""
    c = pinned(cid)
    doc, _ = hc.case_doc(c)
    by_seq = {e["frame"]["seq"]: e["frame"] for e in doc["stream"] if e["frame"].get("type") == "observation"}
    ends = {k[:-4]: [by_seq[q] for q in v if q in by_seq] for k, v in doc["records"].items() if k.endswith(".end")}
    return c, doc, ends


def to_device(c, ends):
    return sum(e["flow"]["orig_payload"] if e["ip"]["src"] in c.node_ips else e["flow"]["resp_payload"] for e in ends)


def alerts(value, bound, op=">"):
    """A comparison as design section 3 states it (alerts only on more), or its `>=` mutant."""
    return value > bound if op == ">" else value >= bound


@pytest.mark.parametrize("at, above", [("hr24-bound-39", "hr24-bound-40")])
def test_the_credit_pair_sits_at_m6bs_bound(at, above):
    for cid, more in ((at, 0), (above, 1)):
        c, doc, ends = derived(cid)
        ov = sum(e["flow"]["to_device_overlap_octets"] for e in ends["R1"])
        rexmit = c.runs[0]["result"]["session"]["telnet"]["rexmit_octets"]
        assert (ov, rexmit) == (28 + more, 28) and alerts(ov, rexmit) == bool(more)
        if more:  # control: the bound + 1 misses the case above
            assert not alerts(ov, rexmit + 1)
        else:  # controls: `>=` and the bound - 1 alert on the case at the bound
            assert alerts(ov, rexmit, ">=") and alerts(ov, rexmit - 1)


def test_the_pooled_pair_sits_at_m3s_bound_with_m2_within():
    for cid, more in (("hr24-bound-41", 0), ("hr24-bound-42", 1)):
        c, doc, ends = derived(cid)
        n, octets = hc.snmp_sent(c.runs[0])
        (e,) = ends["R1"]
        assert e["flow"]["orig_pkts"] == n - 1 and e["flow"]["orig_payload"] == octets + more
        assert alerts(e["flow"]["orig_payload"], octets) == bool(more)
        assert not more or not alerts(e["flow"]["orig_payload"], octets + 1)  # control: the bound + 1
        assert more or alerts(e["flow"]["orig_payload"], octets, ">=")  # control: `>=`
        assert c.runs[0]["result"]["error"]["code"] == "failed.timeout"  # the run made to fail: U = 1, R = 1


def test_the_forced_cut_pair_sits_at_the_bound_with_the_cuts_slack():
    for cid, more in (("hr24-bound-43", 0), ("hr24-bound-44", 1)):
        c, doc, ends = derived(cid)
        run = c.runs[0]
        cuts = len(ends["R1"]) - 1
        bound = run["_bound_to"] + run["_slack"] * cuts
        assert cuts == 1 and to_device(c, ends["R1"]) == bound + more
        assert alerts(to_device(c, ends["R1"]), bound) == bool(more)
        assert more or alerts(to_device(c, ends["R1"]), bound - run["_slack"])  # control: no slack for the cut
        assert ends["R1"][1]["ip"]["src"] == m.RELAY[0]  # the later portion opens on the relay's reply


def test_each_miss_rests_on_the_rule_its_row_names():
    c, _, ends = derived("hr24-bound-45")  # section 5 item 1: at M3's bound, so `>=` would alert
    assert to_device(c, ends["S"]) == c.runs[0]["_bound_to"] and alerts(c.runs[0]["_bound_to"], c.runs[0]["_bound_to"], ">=")
    c, _, ends = derived("hr24-bound-46")  # item 4: the relay's octets pass a read-to-EOF bound by 100
    rx = sum(len(x) for d, _, x in p3.segments(c.runs[0]["result"]) if d == "rx")
    assert sum(e["flow"]["resp_payload"] for e in ends["R1"]) - (rx + len(hc.IAC_OFFERS)) == 100
    assert c.runs[0]["result"]["session"]["telnet"]["read_to_eof"] is False
    c, doc, ends = derived("hr24-bound-47")  # item 5: twice the run's datagrams; without the doubling M2 alerts
    n, octets = hc.snmp_sent(c.runs[0])
    assert (ends["R1"][0]["flow"]["orig_pkts"], ends["R1"][0]["flow"]["orig_payload"]) == (2 * n, 2 * octets)
    assert max(h["frame"]["counters"]["prp_table_full"] for h in doc["stream"] if h["frame"].get("type") == "heartbeat") > 0
    c, _, ends = derived("hr24-bound-48")  # item 6: complete, no payload past the run's own
    assert ends["R1"][0]["flow"]["end"] == "fin" and "incomplete" not in ends["R1"][0]["flow"]
    c, doc, _ = derived("hr24-bound-49")  # item 8: the step is in the case's sensor clock
    assert doc["sensor"]["clock_steps"][0]["step_ns"] == -5 * m.SECOND
    c, doc, ends = derived("hr24-ovl-50")  # item 2: a count above what the collector resent, on a full table
    assert ends["R1"][0]["flow"]["to_device_overlap_octets"] > 0 == c.runs[0]["result"]["session"]["telnet"]["rexmit_octets"]
    assert ends["R1"][0]["flow"]["rexmit_inconsistent"] == 0
    c, doc, ends = derived("hr24-bound-50")  # item 1, SNMPv3: the run's sizes exactly, so `>=` on M2 or M3 alerts
    n, octets = hc.snmp_sent(c.runs[0])
    (e,) = ends["S"]
    assert (e["flow"]["orig_pkts"], e["flow"]["orig_payload"]) == (n, octets) and alerts(octets, octets, ">=")
    assert not ends["R1"] and doc["ties"] == [{"flow": "S", "route": "T2", "run": "R1", "tie": "connection"}]


@pytest.mark.parametrize("cid, k", [("hr24-ovl-51", 3), ("hr24-ovl-52", 1)])
def test_every_command_substituted_is_funded_by_its_own_dropped_resends(cid, k):
    # D3's B1 on #908, point 2, measured (D1's ruling on #908): eight lines, 42 octets, each substituted ACK-first.
    c, doc, ends = derived(cid)
    run = c.runs[0]
    (e,) = ends["R1"]
    ov, rexmit = e["flow"]["to_device_overlap_octets"], run["result"]["session"]["telnet"]["rexmit_octets"]
    assert (ov, rexmit) == (42, 42 * k) and not alerts(ov, rexmit)  # M6b on the flow's totals: the miss
    assert not alerts(to_device(c, ends["R1"]), run["_bound_to"]) and e["flow"]["rexmit_inconsistent"] == 0  # M3, M6a
    assert "incomplete" not in e["flow"] and doc["expected"]["candidate"] == []
    assert alerts(ov, 0)  # mutant: M6b with no credit for the collector's resends alerts on both
    assert alerts(ov, rexmit, ">=") == (k == 1)  # mutant: `>=` alerts at M6b's bound, on ovl-52 only


@pytest.mark.parametrize("cid, k", [("hr24-ovl-51", 3), ("hr24-ovl-52", 1)])
def test_the_resends_let_through_to_the_tap_end_the_miss(cid, k):
    # Control of the construction: the collector's resends, seen by the sensor, count as overlap too, 42 x (k + 1)
    # against the 42 x k it states, which M6b alerts on; so the miss rests on the resends dropped upstream.
    c = pinned(cid)
    dropped = [f for f in c.frames if not f.seen]
    assert len(dropped) == 8 * k
    for f in dropped:
        f.seen = True
    with pytest.raises(AssertionError, match=f"over its end records: built {42 * (k + 1)}, stated 42$"):
        hc.case_doc(c)


# --- the build, the captures, and what does not move ---------------------------------------------

def test_part_five_b_builds_its_cases_with_their_checks():
    assert [c.id for c in hc.assemble()][FIRST:] == NEW  # numbered after every earlier case
    cases = p5.build(600)
    assert [c.id for c in cases] == NEW
    assert all(g == w for c in cases for _, g, w in c.checks)
    assert all(c.agent_groups for c in cases if c.id in KILLS) and not any(
        c.agent_groups for c in cases if c.id not in KILLS)


@pytest.mark.parametrize("cid", [f"hr24-bound-{i}" for i in range(39, 51)] + [f"hr24-ovl-{i}" for i in range(43, 53)])
def test_part_five_bs_captures_hold_correct_checksums(cid):
    frames = [f.data for f in hc.case_doc(pinned(cid))[1]]
    read, wrong, frags = t3.checksums([b for b in frames if b[12:14] == b"\x08\x00"])
    assert (wrong, frags) == (0, 0) and read > 0


def earlier(path, new_ids, restore=None):
    """The file's SHA-256 with the new ids' lines taken out, and each pin in `restore` put back to its value."""
    with open(path, "rb") as f:
        lines = f.read().replace(b"\r\n", b"\n").split(b"\n")
    keep = [ln for ln in lines if not any(ln.split(b"\t")[0].endswith(i.encode()) or
                                          ln.endswith((i + ".json").encode()) or ln.endswith((i + ".pcap").encode())
                                          for i in new_ids)]
    for name, pin in (restore or {}).items():
        keep = [f"{pin}  {name}".encode() if ln.endswith(b"  " + name.encode()) else ln for ln in keep]
    return hashlib.sha256(b"\n".join(keep)).hexdigest()


NEW = ([f"hr24-bound-{i}" for i in range(39, 50)] + [f"hr24-ovl-{i}" for i in range(43, 51)] + ["hr24-bound-50"] +
       ["hr24-ovl-51", "hr24-ovl-52"])
# The files as part 5a left them on main (74c43b86).
BEFORE = {"hr24-cases.tsv": "de1b28c4601d5203131c08cbdbda75d0afb86f7944a334052394de8d9b0d4028",
          "hr24.sha256": "3ddc617e427337d66a2ce7dfc8c8514823f76795fdb33f952372e6e6522f6fbf"}
# Choice 16 (D4's B1 on #908, option (a)): an `end` that takes more than one record carries its joined record's count
# beside `incomplete`. One such `end` in each of these documents gains `to_device_overlap_octets: 0`, and so does the
# one `end` of each of tel-30's runs. No capture, label or other own-run digest moves. The values are main's.
MOVED = {"hr24-ovl-26.json": "0ed3fdf89a383a47e31c8d86e0d8c1c030335ad36c2a964ffb727c766a808b7f",
         "hr24-ovl-27.json": "fe61b1445e02990dd8b0ab781f397dfd58e65de4b328bff412a3d40367c3e3c0",
         "hr24-ovl-28.json": "2e0776195e45dc0ec2124054e5b98840b6cb2d85b4810159bf17d72027d1d3c8",
         "hr24-ovl-29.json": "37728794275b037e5d1c92616511cb10bf96fc4653f07d59a564f873c338121b",
         "hr24-route-07.json": "de194c67f69a0ec617ba855b2bde549b425a96e152224d938facede8d3ff14e9"}
TEL30_RUNS = "01613edec466a8777e301cd3d126f3b1a8ee22b6982761e22f2d11ea40cd14b9"
OWNRUN_BEFORE = "db5c5e0d4ebb1efb79665f2993d527095ebb05e02750fb9b431b3b567942b917"


@pytest.mark.parametrize("name", sorted(BEFORE))
def test_no_earlier_label_or_pin_moves_but_choice_16s(name):
    restore = MOVED if name == "hr24.sha256" else {}
    assert earlier(os.path.join(FIX, name), NEW, restore) == BEFORE[name]
    with pytest.raises(AssertionError):  # control: one earlier case's line taken out with the new ones
        assert earlier(os.path.join(FIX, name), NEW + ["hr24-ovl-42"], restore) == BEFORE[name]
    if restore:  # control: the five pins did move
        assert earlier(os.path.join(FIX, name), NEW) != BEFORE[name]
        with open(os.path.join(FIX, name), encoding="utf-8") as f:
            pins = dict(reversed(ln.split()) for ln in f if ln.strip())
        assert all(pins[n] != v for n, v in MOVED.items())


def test_only_tel_30s_runs_move_among_the_own_runs():
    with open(os.path.join(FIX, "hr24-ownrun.tsv"), "rb") as f:
        lines = f.read().replace(b"\r\n", b"\n").split(b"\n")
    (i,) = [j for j, ln in enumerate(lines) if ln.startswith(b"hr24-ownrun-tel-30\t")]
    assert lines[i].split(b"\t")[-1] != TEL30_RUNS.encode()  # it moved
    lines[i] = b"\t".join(lines[i].split(b"\t")[:-1] + [TEL30_RUNS.encode()])
    assert hashlib.sha256(b"\n".join(lines)).hexdigest() == OWNRUN_BEFORE
