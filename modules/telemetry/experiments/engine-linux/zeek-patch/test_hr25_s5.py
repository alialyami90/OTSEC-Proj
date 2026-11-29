"""Tests of hr25_s5.py (HR25-S5) and of hr25_unit.py's deliverable 7.

The captures are built at a small size here (the builders and the packing
are the same at every size); the full-size counts are checked as
arithmetic against D6's rows. A run's reading is made up as Zeek would
leave it, so the validity checks, the metric, the leg and the verdicts are
shown on known values, each with a named control that must fail: an input
built wrong, a baseline with one bad chunk CRC, a run without the proof, a
metric that skips the header-only subtraction or takes a mean, and a leg
below its bound. Evidence class: `desk`.

Run: python -m pytest -q modules/telemetry/experiments/engine-linux/zeek-patch/test_hr25_s5.py
"""
import hashlib
import json
import os
import shutil
import statistics
import subprocess
import sys

import pytest

import hr25_s5 as s5
import hr25_unit as u

HERE = os.path.dirname(os.path.abspath(__file__))
SMALL = 4096


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    d = tmp_path_factory.mktemp("s5pcaps")
    return str(d), s5.write(str(d), size=SMALL)


def cap(pcaps, name):
    return os.path.join(pcaps, name, name + ".pcap")


# --- the builds ---------------------------------------------------------------

UNIT = {1: 16, 2: 26, 3: 13, 4: 13, 5: 2, 6: 8, 7: 292, 8: 26}


def test_each_inputs_units_and_their_number_at_s5_size():
    # s5-size's counts: (1) 1,048,576 throws of 16, (2) and (8) 645,277 pairs of 26, (3) and (4) 1,290,555 frames
    # of 13, (5) 8,388,608 of 2, (6) 2,097,152 of 8, (7) 57,456 of 292, and a baseline 113,359 sessions of 148.
    want = {1: 1048576, 2: 645277, 3: 1290555, 4: 1290555, 5: 8388608, 6: 2097152, 7: 57456, 8: 645277}
    for l4 in s5.L4S:
        for n in range(1, 9):
            units = s5.input_units(n, l4, s5.flow(l4), SMALL)
            assert {len(x) for x in units} == {UNIT[n]}, (n, l4)
            assert s5.SIZE // UNIT[n] == want[n]
            if l4 == "udp":
                assert s5.per_packet(n, l4) == (1460 if n == 7 else 1472) // UNIT[n]
    assert s5.SIZE // 148 == 113359 and 2 * (s5.SIZE // 148) == 226718
    assert s5.RUNS == 7 and s5.RATIO == 5 and s5.LEG == 1.5


def test_each_input_is_built_as_its_row_states(built):
    pcaps, plan = built
    import resync_cases as rc
    for l4 in s5.L4S:
        src = rc.MASTER[l4][2]
        for n in range(1, 9):
            p = plan[f"s5-in{n}-{l4}"]
            pl = s5.payloads(cap(pcaps, f"s5-in{n}-{l4}"))
            m = [x for fm, x in pl if fm]
            body = b"".join(m if n == 4 else m[1:])
            # P R first, each a packet of its own, except on (4), which never confirms.
            if n != 4:
                assert [fm for fm, _ in pl[:2]] == [True, False] and len(m[0]) == 18, (n, l4)
            assert not [x for fm, x in pl[2 if n != 4 else 0:] if not fm], (n, l4)
            assert len(body) == p["counted"] == p["units"] * UNIT[n], (n, l4)
            units = [body[i:i + UNIT[n]] for i in range(0, len(body), UNIT[n])]
            if n in (2, 8):
                for pair in units:
                    fir, other = pair[:13], pair[13:]
                    assert fir[10] & 0xC0 == 0x40 and rc.candidate(fir, 0) and rc.candidate(other, 0)
                    assert s5.dnp3.crc(fir[10:11]) == fir[11:13] and fir[6] == src
                    if n == 2:
                        assert s5.dnp3.crc(other[10:11]) != other[11:13]
                    else:
                        assert other[10] & 0xC0 == 0 and s5.dnp3.crc(other[10:11]) == other[11:13]
                        assert other[10] & 0x3F == ((fir[10] & 0x3F) + 2) % 64
            if n in (3, 4):
                assert all(x[10] & 0xC0 == 0 and s5.dnp3.crc(x[10:11]) == x[11:13] for x in units)
            if n == 5:
                assert set(units) == {b"\x05\x64"}
            if n == 6:
                assert set(units) == {rc.pinned("builder-c1-udp-4")}
            if n == 7:
                assert set(units) == {rc.s5_7_frame(l4)}
            if n == 1:
                assert set(len(x) for x in units) == {16} and all(x[10] & 0xC0 == 0xC0 for x in units)
            # Packing: whole units to a datagram on UDP, full but the last; 1,460 on TCP.
            data = m if n == 4 else m[1:]
            if l4 == "udp":
                per = s5.per_packet(n, l4) * UNIT[n]
                assert all(len(x) == per for x in data[:-1]) and 0 < len(data[-1]) <= per
                assert all(len(x) % UNIT[n] == 0 for x in data)
                assert p["runs"] == len(data)
            else:
                assert all(len(x) == 1460 for x in data[:-1]) and p["runs"] == 1


def test_each_capture_is_one_connection_1_ms_apart(built):
    pcaps, _ = built
    for name in s5.names():
        if name == s5.HEADER:
            assert s5.pcapfile.read(cap(pcaps, name)) == []
            continue
        frames = s5.pcapfile.read(cap(pcaps, name))
        assert all(b.ns - a.ns == 1_000_000 for a, b in zip(frames, frames[1:])), name
        tuples = set()
        for fr in frames:
            d = fr.data
            t = 14 + (d[14] & 0x0F) * 4
            ends = sorted([(d[26:30], d[t:t + 2]), (d[30:34], d[t + 2:t + 4])])
            tuples.add((d[23], tuple(ends)))
        assert len(tuples) == 1, name


def test_a_baseline_answers_only_what_was_sent_whole(built):
    # s5-size (D4's B2 on #810): o's next packet goes once m has sent the whole of every request it answers.
    for l4 in s5.L4S:
        f = s5.flow(l4)
        m_units, o_units = [], []
        for _ in range(40):
            for req in ("P", "W", "Q"):
                q = f.request(req)
                m_units.append(q.frames[0])
                o_units.append(f.response(q).frames[0])
        seq = s5.interleave(m_units, o_units, l4)
        assert b"".join(x for fm, x in seq if fm) == b"".join(m_units)
        assert b"".join(x for fm, x in seq if not fm) == b"".join(o_units)
        sent_m, sent_o, ends_m, ends_o = 0, 0, [], []
        for x in m_units:
            ends_m.append((ends_m or [0])[-1] + len(x))
        for x in o_units:
            ends_o.append((ends_o or [0])[-1] + len(x))
        for fm, x in seq:
            if fm:
                sent_m += len(x)
                continue
            sent_o += len(x)
            touched = max(k for k, e in enumerate(ends_o) if (ends_o[k - 1] if k else 0) < sent_o)
            assert sent_m >= ends_m[touched], l4
        limit = 1472 if l4 == "udp" else 1460
        assert all(len(x) <= limit for _, x in seq)


def test_every_udp_capture_reaches_the_analyzer_and_its_control(built, tmp_path):
    pcaps, _ = built
    for name in s5.names():
        if name.endswith("-udp"):
            assert s5.attach_ok(cap(pcaps, name)), name
    # The controls, at each edge of #807's check: 99 datagrams before the first that starts 05 64 pass and 100 do
    # not; 1,023 octets before it pass and 1,024 do not; none that starts 05 64 fails.
    for before, ok in (([b"\x11"] * 99, True), ([b"\x11"] * 100, False), ([b"\x11" * 1000, b"\x11" * 23], True),
                       ([b"\x11" * 1000, b"\x11" * 24], False), ([b"\x11"], None)):
        c = s5.synth.UDPConv(s5.synth.Host("02:00:00:00:00:14", "192.0.2.14", 20000),
                             s5.synth.Host("02:00:00:00:00:20", "192.0.2.20", 20000), s5.synth.Clock())
        for d in before:
            c.send(True, d)
        if ok is not None:
            c.send(True, s5.short("udp", 0x40))
        p = str(tmp_path / f"late-{len(before)}-{sum(map(len, before))}.pcap")
        s5.pcapfile.write(p, c.frames)
        assert s5.attach_ok(p) is bool(ok), (len(before), ok)


# --- readings, as a run leaves them ----------------------------------------------

def good(p, cpu=1.0):
    """The reading of a run that meets capture p's validity."""
    counts = {"m": [0] * 14, "o": [0] * 14}
    scanned = {"m": 0, "o": 0}
    fc = p.get("fc") or p.get("fc_pr") or {"m": s5.fc_digest([]), "o": s5.fc_digest([])}
    if p["kind"] == "input":
        n = p["n"]
        for c in {1: ["app_parse"], 2: ["chunk_crc"], 3: ["first_chunk_missing"], 4: ["first_chunk_missing"],
                  5: ["header_crc"], 6: ["link_length"], 7: ["chunk_crc", "embedded_header"],
                  8: ["transport_seq"]}[n]:
            counts["m"][s5.CAUSES.index(c)] = p["runs"] if n in (5, 6) else p["units"]
        if n in (5, 6):
            scanned["m"] = p["counted"] - 9 * p["runs"]
    return dict(status="0", wall_ms=10, proof=True, cpu=cpu, counts=counts, scanned=scanned, budget_rows=0,
                resync_rows=1, fc=fc, weirds={}, viol=0)


def all_good(plan, cpus=None):
    return {c: [good(plan[c], (cpus or {}).get(c, [None] * 7)[k] or (0.1 if c == s5.HEADER else 1.0 + k * 0.01))
                for k in range(7)] for c in s5.names()}


def with_leg(rd, plan):
    """The leg at twice the baseline's net median, so every ratio is judged."""
    for t in s5.L4S:
        rd[f"s5-leg-{t}"] = [good(plan[f"s5-leg-{t}"], 2.0 + k * 0.01) for k in range(7)]
    return rd


def test_a_valid_reading_reads_valid_and_every_ratio_is_judged(built):
    pcaps, plan = built
    rd = with_leg(all_good(plan), plan)
    ms, verdicts, legs, unjudged, concluded = s5.judge(plan, rd, pcaps)
    assert unjudged == [] and concluded
    assert all(not ms[c]["invalid"] for c in s5.names())
    assert all("within val-ratio" in v for v in verdicts.values())


def bump(r, end, cause, by=1):
    r["counts"][end][s5.CAUSES.index(cause)] += by
    return r


WRONG = [
    # (input, how its reading is wrong): each is a run whose counts do not match how the input was built.
    (1, lambda r: bump(r, "m", "app_parse", -1)),
    (2, lambda r: bump(r, "m", "chunk_crc", -1)),
    (2, lambda r: bump(r, "m", "fir_restart")),
    (2, lambda r: dict(r, fc={"m": [r["fc"]["m"][0] + 1, r["fc"]["m"][1]], "o": r["fc"]["o"]})),
    (3, lambda r: bump(r, "m", "first_chunk_missing", -1)),
    (3, lambda r: dict(r, budget_rows=1)),
    (4, lambda r: dict(r, budget_rows=1)),
    (5, lambda r: bump(r, "m", "header_crc")),
    (5, lambda r: dict(r, scanned={"m": r["scanned"]["m"] - 1, "o": 0})),
    (5, lambda r: bump(r, "o", "magic")),
    (5, lambda r: dict(r, budget_rows=1)),
    (6, lambda r: bump(r, "m", "link_length", -1)),
    (6, lambda r: dict(r, budget_rows=1)),
    (6, lambda r: dict(r, scanned={"m": r["scanned"]["m"] + 1, "o": 0})),
    (6, lambda r: bump(r, "o", "magic")),
    (7, lambda r: bump(r, "m", "embedded_header", -1)),
    (8, lambda r: bump(r, "m", "transport_seq", -1)),
    (8, lambda r: bump(r, "m", "first_chunk_missing")),
]


@pytest.mark.parametrize("n,wrong", WRONG, ids=[f"input-{n}-{i}" for i, (n, _) in enumerate(WRONG)])
def test_an_input_whose_counts_do_not_match_its_build_reads_invalid(built, n, wrong):
    pcaps, plan = built
    for t in s5.L4S:
        rd = with_leg(all_good(plan), plan)
        rd[f"s5-in{n}-{t}"][3] = wrong(rd[f"s5-in{n}-{t}"][3])
        ms, verdicts, _, _, concluded = s5.judge(plan, rd, pcaps)
        assert ms[f"s5-in{n}-{t}"]["invalid"].startswith("run 4: ") and verdicts[n, t] == "invalid: not judged"
        assert not concluded
        # D3's N1 on #812: an invalid capture's net median is printed as -.
        row = next(x for x in s5.report(plan, rd, pcaps, env={})[0].split("\n") if x.startswith(f"| ({n}) | {t} |"))
        assert row.split(" | ")[3] == "-", row


def test_an_input_built_wrong_in_its_bytes_reads_invalid(built, tmp_path):
    # D3's B3 on #810: input (7)'s layout is read from the capture. The control: zeros over its offsets 10 to 281,
    # with the row's last 10 octets kept, which give the same counts; and a capture that is not the one written.
    pcaps, plan = built
    d = tmp_path / "p"
    shutil.copytree(pcaps, d)
    for t in s5.L4S:
        name = f"s5-in7-{t}"
        frames = s5.pcapfile.read(cap(str(d), name))
        fr = s5.rc.s5_7_frame(t)
        z = fr[:10] + bytes(272) + fr[282:]
        frames = [s5.pcapfile.Frame(x.ns, x.data.replace(fr, z, 1)) for x in frames]
        s5.pcapfile.write(cap(str(d), name), frames)
        assert not s5.layout_ok(cap(str(d), name), t)
        p = dict(plan[name], sha256=s5.hashlib.sha256(open(cap(str(d), name), "rb").read()).hexdigest())
        assert "builder-s5-7's frames" in s5.valid_run(p, good(p), cap(str(d), name))
        # The written hash refuses the changed capture too.
        assert s5.capture_problems(plan[name], cap(str(d), name)) == ["the capture's SHA-256 is not the one written"]


def test_a_baseline_with_one_bad_chunk_crc_reads_invalid(built):
    # B1 on #808: a baseline is valid only on every cause 0, no dnp3_ weird, no violation and the fragments it was
    # built with. One bad chunk CRC on m: chunk_crc 1, its weird, and one fragment fewer parsed.
    pcaps, plan = built
    for t in s5.L4S:
        for kind in ("base", "leg"):
            name = f"s5-{kind}-{t}"
            rd = with_leg(all_good(plan), plan)
            r = bump(rd[name][0], "m", "chunk_crc")
            r["weirds"] = {"dnp3_corrupt_app_chunk_checksum": 1}
            r["fc"] = {"m": [plan[name]["fc"]["m"][0] - 1, "0" * 64], "o": r["fc"]["o"]}
            ms, verdicts, _, unjudged, concluded = s5.judge(plan, rd, pcaps)
            assert "m chunk_crc 1" in ms[name]["invalid"] and "fragments parsed" in ms[name]["invalid"]
            assert not concluded
            if kind == "base":
                assert all(verdicts[n, t].startswith("its baseline is invalid") for n in range(1, 9))
            else:
                assert any("leg" in x and "invalid" in x for x in unjudged)
            assert f"| {name} | {ms[name]['invalid']} | - |" in s5.report(plan, rd, pcaps, env={})[0]
            # Each fact alone reads invalid too, a cause on o among them (D6's N1 on #812).
            for one in ({"weirds": {"dnp3_x": 1}}, {"viol": 1}):
                rd = with_leg(all_good(plan), plan)
                rd[name][2].update(one)
                assert s5.judge(plan, rd, pcaps)[0][name]["invalid"]
            rd = with_leg(all_good(plan), plan)
            bump(rd[name][2], "o", "chunk_crc")
            assert "o chunk_crc 1" in s5.judge(plan, rd, pcaps)[0][name]["invalid"]


SCRIPTS = ("/exp/probe.zeek", "/exp/zeek-patch/viol.zeek", "/exp/zeek-patch/resync.zeek")


def times_text(shell, children):
    """A `times` reading as dash prints it: the shell's user and system
    seconds, then its waited-for children's."""
    return "".join("%dm%.6fs %dm%.6fs\n" % (int(u // 60), u % 60, int(s // 60), s % 60) for u, s in (shell, children))


def write_run(d, meta, status="0", cpu=(0.5, 0.25), scripts=SCRIPTS, probe=(), weirds=(), viol=0):
    os.makedirs(d, exist_ok=True)
    os.makedirs(meta, exist_ok=True)
    if status is not None:
        open(os.path.join(d, "exit-code"), "w").write(status + "\n")
    open(os.path.join(meta, "wall-ms"), "w").write("1234\n")
    with open(os.path.join(d, "loaded_scripts.log"), "w") as fh:
        for x in ("/usr/local/zeek/share/zeek/base/init-bare.zeek",) + tuple(scripts):
            fh.write(json.dumps({"name": "  " + x}) + "\n")
    if cpu is not None:
        # in-container.sh's two readings: the basename and mkdir before zeek are in both.
        open(os.path.join(d, "times-before"), "w").write(times_text((0.01, 0.0), (0.02, 0.01)))
        open(os.path.join(d, "times-after"), "w").write(times_text((0.01, 0.0), (0.02 + cpu[0], 0.01 + cpu[1])))
    with open(os.path.join(d, "otsec_probe.log"), "w") as fh:
        for r in probe:
            fh.write(json.dumps(r, separators=(",", ":")) + "\n")
    with open(os.path.join(d, "weird.log"), "w") as fh:
        for w in weirds:
            fh.write(json.dumps({"name": w, "addl": "SECRET-ADDL"}) + "\n")
    with open(os.path.join(d, "otsec_viol.log"), "w") as fh:
        for _ in range(viol):
            fh.write('{"analyzer":"DNP3_UDP","reason":"SECRET-REASON"}\n')


def resync(end, why, counts, scanned=0):
    return {"kind": "resync", "is_orig": end == "m", "why": why, "cause": "x",
            "counts": [counts.get(c, 0) for c in s5.CAUSES], "scanned_octets": scanned}


def test_reduce_reads_counts_proof_and_cpu_and_no_text(tmp_path):
    d, meta = tmp_path / "o", tmp_path / "m"
    probe = [{"kind": "link", "is_orig": True}, {"kind": "fc", "is_orig": True, "fc": 250},
             {"kind": "fc", "is_orig": False, "fc": 251}, resync("m", "first", {"chunk_crc": 1}),
             resync("m", "end", {"chunk_crc": 3}, 40), resync("o", "budget", {"magic": 2}),
             {"kind": "resync", "why": "overflow", "overflow": 5, "is_orig": True}]
    write_run(str(d), str(meta), probe=probe, weirds=["dnp3_a", "dnp3_a", "other"], viol=2)
    r = s5.reduce(str(d), str(meta))
    assert r["status"] == "0" and r["proof"] and r["cpu"] == pytest.approx(0.75) and r["wall_ms"] == 1234
    assert r["counts"]["m"][s5.CAUSES.index("chunk_crc")] == 3 and r["scanned"]["m"] == 40
    assert r["counts"]["o"][s5.CAUSES.index("magic")] == 2 and r["budget_rows"] == 1
    assert r["fc"]["m"] == s5.fc_digest([250]) and r["fc"]["o"] == s5.fc_digest([251])
    assert r["weirds"] == {"dnp3_a": 2} and r["viol"] == 2
    assert "SECRET" not in json.dumps(r)


def test_reduce_on_a_run_that_left_nothing(tmp_path):
    # A run cut by the watchdog, and one whose container died, leave no exit code, no proof and no CPU time: never
    # read as a pass.
    meta = tmp_path / "m"
    meta.mkdir()
    (meta / "container-exit").write_text("137\n")
    r = s5.reduce(str(tmp_path / "none"), str(meta))
    assert r == {"status": "no exit code (container exit 137)", "wall_ms": None}
    (meta / "killed").write_text("")
    assert s5.reduce(str(tmp_path / "none"), str(meta))["status"] == "killed at the time limit"
    d = tmp_path / "bad"
    write_run(str(d), str(meta))
    (d / "times-after").write_text("not a reading\n")
    assert s5.reduce(str(d), str(meta))["cpu"] is None
    (d / "times-after").unlink()
    assert s5.reduce(str(d), str(meta))["cpu"] is None
    assert s5.load_readings(str(tmp_path / "no-readings"))["s5-in1-udp"] == [None] * 7


def test_times_readings_in_dash_and_bash_forms(tmp_path):
    p = tmp_path / "t"
    p.write_text("0m0.004000s 0m0.000000s\n1m2.500000s 0m0.250000s\n")
    assert s5.children_cpu(str(p)) == pytest.approx(62.75)
    p.write_text("0m0.004s 0m0.000s\n0m1.230s 0m0.020s\n")
    assert s5.children_cpu(str(p)) == pytest.approx(1.25)


CUT = '{"kind":"fc","is_orig":tr'


def test_a_run_that_did_not_end_is_read_for_its_status_only(tmp_path):
    # D1's ruling item 3 (D6's B2, D3's B1): a killed or crashed run whose logs end in a cut line is read for its
    # status and duration and never raises.
    for status, killed in ((None, True), ("139", False)):
        d, meta = tmp_path / f"o{status}", tmp_path / f"m{status}"
        write_run(str(d), str(meta), status=status)
        for f in ("otsec_probe.log", "loaded_scripts.log", "weird.log", "otsec_viol.log"):
            with open(d / f, "a") as fh:
                fh.write(CUT)
        if killed:
            (meta / "killed").write_text("")
        r = s5.reduce(str(d), str(meta))
        assert r == {"status": "killed at the time limit" if killed else "139", "wall_ms": 1234}


def test_an_exit_0_run_with_one_cut_line_is_refused(built, tmp_path):
    pcaps, plan = built
    # Cut anywhere in a row, a row reduce reads or one it skips, and a row whole but for its newline.
    for k, cut in enumerate((CUT, '{"ts":1.5,"ki', '{"name":"x"}')):
        for f in ("otsec_probe.log", "loaded_scripts.log", "weird.log", "otsec_viol.log"):
            d, meta = tmp_path / f"{k}-{f}" / "o", tmp_path / f"{k}-{f}" / "m"
            write_run(str(d), str(meta))
            with open(d / f, "a") as fh:
                fh.write(cut)
            r = s5.reduce(str(d), str(meta))
            assert r.get("unreadable") and not r["proof"] and r["cpu"] is None, (cut, f)
    rd = with_leg(all_good(plan), plan)
    rd["s5-in2-udp"][4] = r
    ms, verdicts, _, _, concluded = s5.judge(plan, rd, pcaps)
    assert ms["s5-in2-udp"]["refused"] == 1 and verdicts[2, "udp"] == "not measured: not judged" and not concluded


def test_a_run_whose_own_output_lacks_the_proof_is_refused(built, tmp_path):
    # s5-metric: the proof is read from the run's own output, loaded_scripts.log, never from its command line;
    # viol.zeek is in it too (D6's N3 on #812).
    pcaps, plan = built
    for k in range(len(SCRIPTS)):
        scripts = SCRIPTS[:k] + SCRIPTS[k + 1:]
        d, meta = tmp_path / str(k) / "o", tmp_path / str(k) / "m"
        write_run(str(d), str(meta), scripts=scripts)
        assert not s5.reduce(str(d), str(meta))["proof"], scripts
    write_run(str(tmp_path / "none" / "o"), str(tmp_path / "none" / "m"), scripts=())
    assert not s5.reduce(str(tmp_path / "none" / "o"), str(tmp_path / "none" / "m"))["proof"]
    write_run(str(tmp_path / "ok" / "o"), str(tmp_path / "ok" / "m"))
    assert s5.reduce(str(tmp_path / "ok" / "o"), str(tmp_path / "ok" / "m"))["proof"]
    # A refused run leaves its capture unmeasured: an input is then not judged, and on the header-only capture or
    # a baseline no ratio of the dispatch is.
    for name in ("s5-in3-udp", s5.HEADER, "s5-base-tcp"):
        rd = with_leg(all_good(plan), plan)
        rd[name][5]["proof"] = False
        ms, verdicts, _, unjudged, concluded = s5.judge(plan, rd, pcaps)
        assert ms[name]["refused"] == 1 and ms[name]["median"] is None and not concluded
        if name.startswith("s5-in"):
            assert verdicts[3, "udp"] == "not measured: not judged"
        else:
            assert any(name in x for x in unjudged)


def test_a_run_with_no_cpu_time_is_refused(built):
    pcaps, plan = built
    rd = with_leg(all_good(plan), plan)
    rd["s5-in1-tcp"][0]["cpu"] = None
    assert s5.judge(plan, rd, pcaps)[0]["s5-in1-tcp"]["refused"] == 1


# --- the metric ----------------------------------------------------------------

HDR = [0.10, 0.11, 0.12, 0.13, 0.14, 0.15, 0.90]   # median 0.13, mean about 0.2214
BASE = [1.0, 1.0, 1.0, 1.0, 1.0, 1.0, 3.0]        # median 1.0, mean about 1.2857
IN1 = [3.0, 3.1, 2.9, 3.0, 3.0, 9.0, 3.0]          # median 3.0, mean about 3.857


def metric_case(plan):
    rd = with_leg(all_good(plan), plan)
    rd[s5.HEADER] = [good(plan[s5.HEADER], x) for x in HDR]
    rd["s5-base-udp"] = [good(plan["s5-base-udp"], x) for x in BASE]
    rd["s5-leg-udp"] = [good(plan["s5-leg-udp"], 2 * x) for x in BASE]
    rd["s5-in1-udp"] = [good(plan["s5-in1-udp"], x) for x in IN1]
    return rd


def check_metric(plan, pcaps):
    # s5-metric: each capture's median of its 7 runs, the header-only median subtracted from the input's median
    # and from the baseline's, then their ratio.
    verdict = s5.judge(plan, metric_case(plan), pcaps)[1][1, "udp"]
    ratio = float(verdict.split(":")[0])
    assert ratio == pytest.approx((3.0 - 0.13) / (1.0 - 0.13), rel=1e-12), verdict


def test_the_metric_subtracts_the_header_only_median_from_medians(built):
    pcaps, plan = built
    check_metric(plan, pcaps)


def test_the_metric_control_a_mean_is_caught(built, monkeypatch):
    pcaps, plan = built
    monkeypatch.setattr(s5, "median", statistics.mean)
    with pytest.raises(AssertionError):
        check_metric(plan, pcaps)


def test_the_metric_control_no_header_subtraction_is_caught(built, monkeypatch):
    pcaps, plan = built
    monkeypatch.setattr(s5, "net", lambda m, header: m["median"])
    with pytest.raises(AssertionError):
        check_metric(plan, pcaps)


def test_a_ratio_above_five_is_above_and_near_five_is_reported_as_it_is(built):
    pcaps, plan = built
    rd = metric_case(plan)
    for x, want in ((0.13 + 4.9999 * 0.87, "within"), (0.13 + 5.0001 * 0.87, "above")):
        rd["s5-in1-udp"] = [good(plan["s5-in1-udp"], x) for _ in range(7)]
        v = s5.judge(plan, rd, pcaps)[1][1, "udp"]
        assert v.endswith(f"{want} val-ratio"), v
        assert v.split(":")[0] == repr(float(v.split(":")[0]))


# --- the sensitivity leg and the dispatch's faults ------------------------------------

def test_a_leg_below_its_bound_leaves_every_ratio_unjudged(built):
    pcaps, plan = built
    for t in s5.L4S:
        for k, ok in ((1.51, True), (1.49, False)):
            rd = metric_case(plan)
            # Base net 0.87 on UDP; on TCP the base median is 1.03 and the header's 0.13, so its net is 0.90.
            nb = 0.87 if t == "udp" else 0.90
            rd[f"s5-leg-{t}"] = [good(plan[f"s5-leg-{t}"], 0.13 + k * nb) for _ in range(7)]
            ms, verdicts, legs, unjudged, concluded = s5.judge(plan, rd, pcaps)
            if ok:
                assert unjudged == [] and concluded, (t, unjudged)
            else:
                assert any("sensitivity leg" in x for x in unjudged) and not concluded
                assert all(v == "not judged (see below)" for v in verdicts.values()), t


def test_a_net_median_not_above_zero_judges_no_ratio(built):
    pcaps, plan = built
    rd = metric_case(plan)
    rd["s5-in5-tcp"] = [good(plan["s5-in5-tcp"], 0.13) for _ in range(7)]
    ms, verdicts, _, unjudged, concluded = s5.judge(plan, rd, pcaps)
    assert any("s5-in5-tcp" in x for x in unjudged) and not concluded
    assert all(v == "not judged (see below)" for v in verdicts.values())


def test_a_baseline_and_leg_net_median_below_zero_judge_no_ratio(built):
    # D6's N1 on #812 (D3's B4 on #810): a baseline's net -0.2 s and its leg's -0.1 s judge no ratio.
    pcaps, plan = built
    rd = with_leg(all_good(plan), plan)
    rd[s5.HEADER] = [good(plan[s5.HEADER], 1.0) for _ in range(7)]
    rd["s5-base-udp"] = [good(plan["s5-base-udp"], 0.8) for _ in range(7)]
    rd["s5-leg-udp"] = [good(plan["s5-leg-udp"], 0.9) for _ in range(7)]
    ms, verdicts, _, unjudged, concluded = s5.judge(plan, rd, pcaps)
    assert "udp: a net median of a baseline is not above 0" in unjudged and not concluded
    assert all(v == "not judged (see below)" for v in verdicts.values())


def test_a_udp_capture_no_analyzer_would_attach_to_reads_invalid_in_the_judge(built, tmp_path):
    # D6's N1 on #812: #807's check is read through measure, with the capture's written hash kept matching.
    pcaps, plan = built
    d = tmp_path / "p"
    shutil.copytree(pcaps, d)
    name = "s5-in3-udp"
    c = s5.synth.UDPConv(s5.synth.Host("02:00:00:00:00:14", "192.0.2.14", 20000),
                         s5.synth.Host("02:00:00:00:00:20", "192.0.2.20", 20000), s5.synth.Clock())
    for _ in range(100):
        c.send(True, b"\x11")
    c.send(True, s5.short("udp", 0x40))
    s5.pcapfile.write(cap(str(d), name), c.frames)
    plan2 = dict(plan)
    plan2[name] = dict(plan[name], sha256=s5.hashlib.sha256(open(cap(str(d), name), "rb").read()).hexdigest())
    ms, verdicts, _, _, concluded = s5.judge(plan2, with_leg(all_good(plan2), plan2), str(d))
    assert ms[name]["invalid"].startswith("no DNP3 analyzer would attach (#807's check)")
    assert verdicts[3, "udp"] == "invalid: not judged" and not concluded


def test_a_header_only_capture_not_the_one_written_leaves_s5_open(built, tmp_path):
    # D6's N1 on #812: 40 octets appended to the header-only capture.
    pcaps, plan = built
    d = tmp_path / "p"
    shutil.copytree(pcaps, d)
    with open(cap(str(d), s5.HEADER), "ab") as fh:
        fh.write(bytes(40))
    rd = with_leg(all_good(plan), plan)
    ms, verdicts, _, unjudged, concluded = s5.judge(plan, rd, str(d))
    assert ms[s5.HEADER]["invalid"] == "the capture's SHA-256 is not the one written"
    assert any(x.startswith(f"{s5.HEADER}: invalid") for x in unjudged) and not concluded
    assert all(v == "not judged (see below)" for v in verdicts.values())
    text, concluded = s5.report(plan, rd, str(d), env={})
    assert "Header-only capture: the capture's SHA-256 is not the one written; median - s" in text and not concluded


def test_the_causes_are_the_unit_runs_list():
    assert s5.CAUSES is u.CAUSES


def test_the_step_summary_over_the_limit_is_one_line():
    # D6's N1 on #812: step_summary's fallback, when the rest is still over the limit.
    text = "\n".join(["| a row |"] * 100)
    assert u.step_summary(text, limit=50) == f"The summary would be {len(text)} bytes, over GitHub's limit; " \
                                             "the artifact holds the report.\n"
    assert u.step_summary(text, limit=len(text)) == text


def test_a_run_that_does_not_end_is_above_on_an_input_and_a_fault_elsewhere(built):
    pcaps, plan = built
    rd = metric_case(plan)
    rd["s5-in1-tcp"][2] = dict(rd["s5-in1-tcp"][2], status="killed at the time limit", wall_ms=600123)
    rd["s5-in1-tcp"][3:] = [None] * 4   # a capture's later runs are skipped
    ms, verdicts, _, unjudged, concluded = s5.judge(plan, rd, pcaps)
    assert verdicts[1, "tcp"].startswith("above val-ratio: a run did not end (killed at the time limit)")
    assert unjudged == [] and concluded and ms["s5-in1-tcp"]["failed"] == ("killed at the time limit", 600123)
    text, _ = s5.report(plan, rd, pcaps, env={})
    assert "- s5-in1-tcp run 3: killed at the time limit, 600123 ms" in text
    for name in ("s5-base-udp", "s5-leg-tcp", s5.HEADER):
        rd = metric_case(plan)
        rd[name][0] = dict(rd[name][0], status="139")
        ms, verdicts, _, unjudged, concluded = s5.judge(plan, rd, pcaps)
        assert any(name in x and "harness fault" in x for x in unjudged) and not concluded


def test_the_report_names_the_image_the_digest_and_each_capture(built):
    pcaps, plan = built
    text, concluded = s5.report(plan, with_leg(all_good(plan), plan), pcaps,
                                env={"ImageOS": "ubuntu24", "ImageVersion": "20261101.1", "HR25_C2A_IMAGE": "sha256:ab"})
    assert concluded and text.rstrip().endswith("S5 concludes.")
    assert "ImageOS ubuntu24, ImageVersion 20261101.1; C2A sha256:ab" in text
    for c in s5.names():
        p = plan[c]
        assert f"| {c} | {p['sha256']} | {p['file_octets']} | {p['counted']} | {p['packets']} |" in text
    assert f"Time limit per run: {s5.LIMIT_S} s." in text
    # The step summary of the report is the report itself, under the limit.
    assert u.step_summary(text) == text


# The allowances of the fit (D1's ruling 7244660844 on #812, item 2): the steps before S5's, the build among
# them (27 min 44 s in run 46100366626), 30 minutes; each run's overhead outside its time limit, the container's
# check, start and removal and its reading (run 46100366626 made 4,992 containers in 41 min 14 s, about 0.5 s
# each), 10 s; the captures' writing (34 s on the owner's PC), the check's controls and the report, 15 minutes.
BEFORE_S, OVERHEAD_S, SETUP_S = 30 * 60, 10, 15 * 60


def fits(limit_s, minutes):
    return BEFORE_S + len(s5.names()) * s5.RUNS * (limit_s + OVERHEAD_S) + SETUP_S <= minutes * 60


def job_minutes():
    wf = open(os.path.join(HERE, "..", "..", "..", "..", "..", ".github", "workflows", "d4-engine-linux-eval.yml"),
              encoding="utf-8").read()
    return int(wf.split("  hr23:\n", 1)[1].split("timeout-minutes: ", 1)[1].split("\n", 1)[0])


def test_the_time_limit_fits_the_job_with_every_run_at_the_limit():
    assert len(s5.names()) * s5.RUNS == 147 and job_minutes() == 330
    assert fits(s5.LIMIT_S, job_minutes())


def test_the_time_limit_control_the_old_limit_does_not_fit():
    # The control: 300 s, the limit at eb531aa0, and 110 s do not fit with every run at the limit.
    assert not fits(300, job_minutes()) and not fits(110, job_minutes())


def test_run_sh_loads_the_same_scripts_on_every_timed_run():
    with open(os.path.join(HERE, "..", "run.sh"), encoding="utf-8") as fh:
        t = fh.read().replace("\r", "")
    block = t[t.index('if [ "$mode" = hr25-s5 ]; then'):]
    block = block[:block.index("\nfi\n")]
    runs = [ln for ln in block.split("\n") if "sh /exp/in-container.sh zeek" in ln]
    assert len(runs) == 1 and '"$HR25_C2A_IMAGE"' in runs[0] and '"$cfg"' in runs[0]
    # s5-metric's scripts, and no other (D6's B1 on #812): misc/loaded-scripts by its absolute path in the image.
    assert ("/exp/probe.zeek /exp/zeek-patch/viol.zeek /exp/zeek-patch/resync.zeek \\\n"
            '        "$ls_zeek" \\\n'
            '        >> "$u/engine.log" || rc=$?') in block
    assert block.count("ls_zeek=/usr/local/zeek/share/zeek/policy/misc/loaded-scripts.zeek\n") == 1
    assert "cfg=s5-r$k" in block and ".zeek" not in block.replace("/exp/probe.zeek", "").replace(
        "/exp/zeek-patch/viol.zeek", "").replace("/exp/zeek-patch/resync.zeek", "").replace(
        "/usr/local/zeek/share/zeek/policy/misc/loaded-scripts.zeek", "")
    assert not os.path.exists(os.path.join(HERE, "s5cpu.zeek"))


def test_the_build_records_c2a_lines_and_a_missing_one_is_named(tmp_path):
    lines, missing = s5.record_lines(BUILD_RECORD)
    assert missing == [] and len(lines) == 5 and "zeek binary sha256: 55" in lines and "zeek binary sha256: 44" not in lines
    # The control: a record without A's patch line, and one without the c2a section.
    no_patch = BUILD_RECORD.replace("patch: hr25-resync.patch", "x: hr25-resync.patch")
    assert s5.record_lines(no_patch)[1] == ["patch: "]
    assert s5.record_lines(BUILD_RECORD.split("## c2a")[0])[1] == ["## c2a: ", "zeek binary sha256: "]
    p = tmp_path / "rec.txt"
    p.write_text(no_patch)
    assert s5.main(["build", str(p)]) == 1
    p.write_text(BUILD_RECORD)
    assert s5.main(["build", str(p)]) == 0


# --- in-container.sh's S5 reading (D1's ruling 7244660844 on #812, item 1) ---------------

SH = shutil.which("sh")
IC = os.path.join(HERE, "..", "in-container.sh")
# in-container.sh at 945c2c58 (main before #812), its line ends LF.
IC_MAIN_SHA256 = "493fcb194c747269efa97f843079fc8a3e22541eec8eaa1dbdedf5e72a94f2a8"
IC_ADDED = [
    '''# HR25-S5 (D1's ruling 7244660844 on #812): under engine zeek and a
# configuration s5-r<k>, which only run.sh's hr25-s5 mode uses, this shell
# reads the zeek -r process's CPU time after the process exits: `times`
# before and after it, whose second line is the user and system time of the
# shell's waited-for children, so the difference is that one child's, every
# thread from its start to its exit, the writers' last rows and the teardown
# after zeek_done included. Every other engine and configuration runs the
# case below as before.
s5cpu() {
  times > times-before
  zeek -C -r "$p" LogAscii::use_json=T "$@" > zeek.stderr 2>&1
  r=$?
  times > times-after
  return "$r"
}
''',
    '''  if [ "$eng" = zeek ] && [ "${cfg#s5-r}" != "$cfg" ]; then s5cpu "$@"; else
''',
    '''  esac
  fi
''',
]


def ic_text():
    with open(IC, encoding="utf-8") as fh:
        return fh.read().replace("\r", "")


def ic_rest_sha256(text):
    """The SHA-256 of in-container.sh without S5's lines; each must be there once."""
    for a in IC_ADDED:
        assert text.count(a) == 1, a
        text = text.replace(a, "  esac\n" if a.startswith("  esac") else "")
    return hashlib.sha256(text.encode()).hexdigest()


def test_in_container_runs_every_other_mode_as_before():
    # Without S5's lines the script is main's, byte for byte: every other engine and configuration runs as before.
    assert ic_rest_sha256(ic_text()) == IC_MAIN_SHA256


def test_in_container_control_a_changed_line_is_caught():
    t = ic_text()
    with pytest.raises(AssertionError):
        ic_rest_sha256(t.replace('[ "${cfg#s5-r}" != "$cfg" ]', "true"))
    assert ic_rest_sha256(t.replace("zeek-pipe) cat", "zeek-pipe) cat -u")) != IC_MAIN_SHA256


ZEEK_STUB = """#!/bin/sh
# A stand-in for zeek -r: work up to its zeek_done, the reading s5cpu.zeek took there, then work after it (the
# writers' last rows and the teardown), and its own reading at exit.
burn() { i=0; while [ "$i" -lt "$S5_BURN" ]; do i=$((i + 1)); done; }
burn
times > at-zeek-done
burn
times > at-exit
echo "$@" > args
"""


def shell_cpu(path):
    """The first line of a `times` reading: the shell's own user plus system seconds."""
    v = [int(m) * 60 + float(s) for m, s in s5.TIMES.findall(open(path).read())]
    return v[0] + v[1]


def run_ic(tmp_path, text, cfg, burn=1):
    pcaps, out, b = tmp_path / "pcaps", tmp_path / "out", tmp_path / "bin"
    for x in (pcaps, out, b):
        x.mkdir(parents=True, exist_ok=True)
    (pcaps / "t.pcap").write_bytes(b"")
    (b / "zeek").write_text(ZEEK_STUB, newline="\n")
    os.chmod(b / "zeek", 0o755)
    for old, new in (("for p in /pcaps/*", 'for p in "$PCAPS"/*'), ("d=/out/$n/$cfg", 'd="$OUT/$n/$cfg"')):
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    script = tmp_path / f"ic-{cfg}.sh"
    script.write_text(text, newline="\n")
    fwd = lambda p: str(p).replace("\\", "/")
    env = dict(os.environ, PCAPS=fwd(pcaps), OUT=fwd(out), S5_BURN=str(burn),
               PATH=fwd(b) + os.pathsep + os.environ.get("PATH", ""))
    r = subprocess.run([SH, fwd(script), "zeek", cfg, "all", "/exp/probe.zeek"], env=env, capture_output=True,
                       text=True, timeout=300)
    assert r.returncode == 0, r.stdout + r.stderr
    return out / "t" / cfg


def covers(reading, at_exit):
    """Whether a reading holds the process's CPU time to its exit, within two clock ticks."""
    return reading is not None and reading >= at_exit - 0.02


@pytest.mark.skipif(SH is None, reason="no sh on PATH")
def test_the_s5_time_includes_the_work_after_zeek_done(tmp_path):
    for k, burn in enumerate((300000, 1200000, 4800000)):
        d = run_ic(tmp_path / str(k), ic_text(), "s5-r1", burn=burn)
        done, end = shell_cpu(d / "at-zeek-done"), shell_cpu(d / "at-exit")
        if end - done >= 0.1:
            break
    assert end - done >= 0.1, (done, end)   # the work after zeek_done is measurable
    s5time = s5.cpu_time(str(d))
    assert covers(s5time, end), (s5time, done, end)
    assert (d / "exit-code").read_text().strip() == "0" and (d / "args").read_text().split() == [
        "-C", "-r", f"{str(d.parents[2] / 'pcaps').replace(chr(92), '/')}/t.pcap", "LogAscii::use_json=T",
        "/exp/probe.zeek"]
    # The control: the old reading, taken at zeek_done, leaves that work out.
    assert not covers(done, end)


@pytest.mark.skipif(SH is None, reason="no sh on PATH")
def test_only_an_s5_configuration_takes_the_reading(tmp_path):
    for cfg, timed in (("zeek-probe", False), ("zeek-hr25-c2a", False), ("s5-r7", True)):
        d = run_ic(tmp_path, ic_text(), cfg)
        assert ((d / "times-before").exists() and (d / "times-after").exists()) is timed, cfg
        assert (d / "exit-code").read_text().strip() == "0" and (d / "zeek.stderr").exists()


@pytest.mark.skipif(SH is None, reason="no sh on PATH")
def test_only_an_s5_configuration_control_the_reading_on_every_zeek_run(tmp_path):
    t = ic_text().replace('[ "$eng" = zeek ] && [ "${cfg#s5-r}" != "$cfg" ]', '[ "$eng" = zeek ]')
    d = run_ic(tmp_path, t, "zeek-probe")
    assert (d / "times-before").exists()


def test_run_sh_names_an_s5_configuration_only_in_its_s5_block():
    with open(os.path.join(HERE, "..", "run.sh"), encoding="utf-8") as fh:
        t = fh.read().replace("\r", "")
    i = t.index('if [ "$mode" = hr25-s5 ]; then')
    j = t.index("\nfi\n", i)
    assert not [ln for ln in (t[:i] + t[j:]).split("\n") if "s5-r" in ln and not ln.startswith("#")]


# --- run.sh's S5 block, run under sh with Docker and the engine stubbed -----------------

# Python on Windows writes CRLF, which dash keeps in a command substitution and bash drops: LF only, so that the
# block reads the same lists under either shell (on Linux this changes nothing).
FAKE_S5 ="""import os, sys
sys.stdout.reconfigure(newline="\\n")
sys.path.insert(0, %r)
import hr25_s5
if sys.argv[1:2] == ["write"]:
    hr25_s5.write(sys.argv[2], size=%d)
elif sys.argv[1:] == ["limit"]:
    print(2)
else:
    sys.exit(hr25_s5.main(sys.argv[1:]))
"""
FAKE_UNIT = """import sys
sys.stdout.reconfigure(newline="\\n")
sys.path.insert(0, %r)
import hr25_unit
sys.stdout.write(hr25_unit.step_summary(open(sys.argv[2], encoding="utf-8").read()))
"""
STUBS = r'''set -eu
exec 9>&2
docker() {
  case $1 in
    ps) [ ! -e "$work/running" ] || echo c1 ;;
    kill) echo "$2" >> "$work/killed" ;;
    # The check of misc/loaded-scripts in C2A, as the runs' user: docker run --rm --network none --user U IMAGE ...
    run) shift 4; echo "$@" > "$work/checked"; [ ! -e "$work/no-loaded-scripts" ] ;;
  esac
}
# A file is deleted only by the user that wrote it: a container with no --user writes as the image's user, root,
# whose files the runner's user cannot delete (run 46190201054). S5_FAIL=rm makes every delete of a run's logs fail.
rm() {
  for a; do :; done
  case $a in
    "$u"/out/*)
      if [ "${S5_FAIL:-}" = rm ] || [ "$(cat "$work/owner/${a#"$u"/out/}" 2> /dev/null)" != "$(id -u):$(id -g)" ]; then
        echo "rm: cannot remove '$a/conn.log': Permission denied" >&2
        return 1
      fi ;;
  esac
  command rm "$@"
}
mc_selftest() { echo "selftest table" > "$work/mountcheck-$mode.md"; }
# One container: the run's output as Zeek leaves it, and its check record.
mc_run() {
  cfg=$(echo "$@" | sed 's/.* zeek \(s5-r[0-9]*\) .*/\1/')
  c=$(echo "$@" | sed 's|.*/pcaps/\([a-z0-9-]*\)\.pcap.*|\1|')
  d=$u/out/$c/$cfg
  mkdir -p "$d" "$mc/1" "$work/owner/$c"
  owner=root
  case " $* " in *" --user "*) owner=$(echo "$@" | sed 's/.* --user \([^ ]*\) .*/\1/') ;; esac
  echo "$owner" > "$work/owner/$c/$cfg"
  # S5_FAIL=mc_stop: a rule of the check fails on this container, and run.sh's own mc_stop ends the mode.
  if [ "${S5_FAIL:-}" = mc_stop ]; then echo "rule read-only failed (container 1): stub" > "$mc/FAILED"; mc_stop; fi
  printf '%s\n' '{"help":"  $ZEEKPATH | file search path (.:/usr/local/zeek/share/zeek)\n  $ZEEK_PLUGIN_PATH | plugin search path (/usr/local/zeek/lib/zeek/plugins)"}' > "$mc/image-c2a-zeek.json"
  printf '%s\n' '{"/exp":["aa  probe.zeek"],"/pcaps":["'"$c"'"]}' > "$mc/1/before.json"
  echo '["--network","none"]' > "$mc/1/create.json"
  printf '{"name":"/exp/probe.zeek"}\n{"name":"/exp/zeek-patch/viol.zeek"}\n{"name":"/exp/zeek-patch/resync.zeek"}\n' > "$d/loaded_scripts.log"
  printf '0m0.00s 0m0.00s\n0m0.10s 0m0.00s\n' > "$d/times-before"
  if [ "$c" = s5-in3-tcp ] && [ "$cfg" = s5-r2 ]; then
    # Cut where the watchdog's kill cut the writers: each log ends mid-line (D6's B2 on #812).
    printf '{"name":"/exp/zeek-pat' >> "$d/loaded_scripts.log"
    printf '{"kind":"fc","is_orig":tr' > "$d/otsec_probe.log"
    touch "$work/running"; sleep 4; rm -f "$work/running"; return 137
  fi
  echo 0 > "$d/exit-code"
  printf '0m0.00s 0m0.00s\n0m0.85s 0m0.00s\n' > "$d/times-after"
  echo '{"exit":0,"path":null,"lines":null}' > "$mc/1/after.json"
}
'''
BUILD_RECORD = """base image: debian@sha256:00
tarball: https://download.zeek.org/zeek-9.0.1.tar.gz sha256 11
signature: AA 1
patch: hr23-fc-dispatch.patch sha256 22 (C2 and C2A)
patch: hr25-resync.patch sha256 33 (C2A only, applied after hr23-fc-dispatch.patch)

## c2: image sha256:c2
zeek binary sha256: 44

## c2a: image sha256:00
zeek --version: zeek version 9.0.1
zeek binary sha256: 55
"""


def runner_user():
    """The user `id -u`:`id -g` gives under SH, as run.sh's S5 block reads it."""
    if SH is None:
        return None
    return subprocess.run([SH, "-c", 'echo "$(id -u):$(id -g)"'], capture_output=True, text=True).stdout.strip()


USER = runner_user()


@pytest.mark.skipif(SH is None, reason="no sh on PATH")
def test_run_sh_s5_block_stops_as_a_harness_fault_without_loaded_scripts(tmp_path):
    # D3's N3 on #812: the stubbed check finds no misc/loaded-scripts in C2A, so no run is made, no input is
    # judged, and the mode exits 1 with its report naming the fault.
    p, work = s5_block(tmp_path, missing=True)
    rep = (work / "hr25-s5.md").read_text()
    assert p.returncode == 1 and (work / "checked").read_text().split() == [
        "--user", USER, "sha256:00", "sh", "-c", 'cd', '/tmp', '&&', 'test', '-r', '"$1"', '&&', 'zeek', '"$1"', '>',
        '/dev/null', "sh", "/usr/local/zeek/share/zeek/policy/misc/loaded-scripts.zeek"]
    assert not os.listdir(work / "hr25-s5" / "readings")
    assert "A harness fault: /usr/local/zeek/share/zeek/policy/misc/loaded-scripts.zeek" in rep
    assert "S5 stays open" in rep and "val-ratio" not in rep and "| (" not in rep


def s5_block(tmp_path, missing=False, fail=None):
    """run.sh's S5 block under sh with Docker and the engine stubbed: (the process, WORK). FAIL names a step
    that is made to fail: limit, mc_stop (a rule of the mount check), summary (a run's mount record), reduce,
    rm (the delete of a run's logs), or mounts (the report)."""
    with open(os.path.join(HERE, "..", "run.sh"), encoding="utf-8") as fh:
        t = fh.read().replace("\r", "")
    block = t[t.index('if [ "$mode" = hr25-s5 ]; then'):]
    block = block[:block.index("\nfi\n") + 4]
    mc_stop = t[t.index("mc_stop() {\n"):]
    mc_stop = mc_stop[:mc_stop.index("\n}\n") + 3]
    exp = tmp_path / "exp"
    (exp / "zeek-patch").mkdir(parents=True)
    shutil.copy(os.path.join(HERE, "..", "mountcheck.py"), exp / "mountcheck.py")
    (exp / "zeek-patch" / "hr25_s5.py").write_text(FAKE_S5 % (HERE.replace("\\", "/"), SMALL))
    (exp / "zeek-patch" / "hr25_unit.py").write_text(FAKE_UNIT % HERE.replace("\\", "/"))
    work = tmp_path / "w"
    work.mkdir()
    (work / "zeek-build.txt").write_text(BUILD_RECORD)
    if missing:
        (work / "no-loaded-scripts").write_text("")
    py = sys.executable.replace("\\", "/")
    script = (STUBS + mc_stop + f'python3() {{ [ "${{S5_FAIL:-}}" != "${{3:-}}" ] || return 1; "{py}" "$@"; }}\nmode=hr25-s5\nwork="{str(work).replace(chr(92), "/")}"\n'
              f'here="{str(exp).replace(chr(92), "/")}"\nHR25_C2A_IMAGE=sha256:00\nZEEK_IMAGE=z\n' + block)
    (tmp_path / "s5.sh").write_text(script, newline="\n")
    env = dict(os.environ, GITHUB_STEP_SUMMARY=str(tmp_path / "summary.md"), S5_FAIL=fail or "")
    return subprocess.run([SH, str(tmp_path / "s5.sh")], capture_output=True, text=True, env=env, timeout=600), work


@pytest.mark.skipif(SH is None, reason="no sh on PATH")
def test_run_sh_s5_block_runs_each_capture_and_cuts_a_run_at_the_limit(tmp_path):
    p, work = s5_block(tmp_path)
    rep = (work / "hr25-s5.md").read_text()
    assert (work / "checked").read_text().split()[-1] == "/usr/local/zeek/share/zeek/policy/misc/loaded-scripts.zeek"
    readings = sorted(os.listdir(work / "hr25-s5" / "readings"))
    # Every capture's 7 runs, but s5-in3-tcp's after its second, which the watchdog cut.
    assert len(readings) == 21 * 7 - 5, readings
    assert "s5-in3-tcp-s5-r3.json" not in readings and (work / "killed").read_text().split() == ["c1"]
    r2 = json.load(open(work / "hr25-s5" / "readings" / "s5-in3-tcp-s5-r2.json"))
    assert set(r2) == {"status", "wall_ms"} and r2["status"] == "killed at the time limit"
    # Each run's logs are deleted once read, and the report and the step summary are written. The cut run's logs,
    # which end mid-line, did not stop the mode (D6's B2 on #812): its input reads above val-ratio.
    assert not any(os.listdir(work / "hr25-s5" / "out" / c) for c in os.listdir(work / "hr25-s5" / "out"))
    assert "- s5-in3-tcp run 2: killed at the time limit" in rep and "S5 stays open" in rep
    row = next(x for x in rep.split("\n") if x.startswith("| (3) | tcp |"))
    assert row.endswith("| above val-ratio: a run did not end (killed at the time limit); a crash or overload finding |")
    assert "mount check: 142 run(s), each" in rep
    # D7's N1: C2A's lines of the build record; D6's N4: the search path and each mount's hash sets over every run.
    for ln in ("tarball: https://download.zeek.org/zeek-9.0.1.tar.gz sha256 11",
               "patch: hr23-fc-dispatch.patch sha256 22 (C2 and C2A)",
               "patch: hr25-resync.patch sha256 33 (C2A only, applied after hr23-fc-dispatch.patch)",
               "## c2a: image sha256:00", "zeek binary sha256: 55",
               "mount check, search path from the image's own zeek --help (c2a): "
               "$ZEEKPATH=.:/usr/local/zeek/share/zeek; $ZEEK_PLUGIN_PATH=/usr/local/zeek/lib/zeek/plugins; in 142 run(s)",
               f"mount check, /exp: hash set {s5.hashlib.sha256(b'aa  probe.zeek').hexdigest()} in 142 container(s)"):
        assert ln in rep.split("\n"), ln
    assert "zeek binary sha256: 44" not in rep
    pc = next(x for x in rep.split("\n") if x.startswith("mount check, /pcaps: "))
    assert pc.count("hash set ") == 21 and pc.count(" in 7 container(s)") == 20, pc
    assert (tmp_path / "summary.md").read_text() == u.step_summary(rep)
    assert p.returncode == 1, p.stderr[-2000:]   # S5 does not conclude on these made-up readings


@pytest.mark.skipif(SH is None, reason="no sh on PATH")
def test_run_sh_s5_block_deletes_each_runs_logs_its_container_wrote(tmp_path):
    # Run 46190201054: the containers ran as the image's user (root), so the runner's user could not delete a
    # run's logs, and set -eu ended the mode before hr25-s5.md was written. Every S5 container runs as the
    # runner's user, so each run's logs are deleted and the report is written.
    p, work = s5_block(tmp_path)
    owners = {(work / "owner" / c / f).read_text().strip()
              for c in os.listdir(work / "owner") for f in os.listdir(work / "owner" / c)}
    assert owners == {USER}, owners
    assert "Permission denied" not in p.stderr, p.stderr[-2000:]
    assert not any(os.listdir(work / "hr25-s5" / "out" / c) for c in os.listdir(work / "hr25-s5" / "out"))
    rep = (work / "hr25-s5.md").read_text()
    assert "A harness fault" not in rep and "mount check: 142 run(s), each" in rep


@pytest.mark.skipif(SH is None, reason="no sh on PATH")
@pytest.mark.parametrize("fail,step,at", [
    ("limit", "the start of the runs", None),
    ("mc_stop", "the run's container under the mount check (mountcheck.py run)", 0),
    ("summary", "the run's mount record (mountcheck.py summary)", 0),
    ("reduce", "the reading of the run (hr25_s5.py reduce)", 0),
    ("rm", "the delete of the run's logs", 0),
    # The report step fails after check has printed its verdicts: the fault report replaces them, so the trap is
    # cleared only once the report is complete (D6's mutant on #817).
    ("mounts", "the report", -1),
])
def test_run_sh_s5_block_a_step_that_fails_still_writes_the_report(tmp_path, fail, step, at):
    # A step from the start of the runs to the report that fails is a harness fault: the mode ends there,
    # non-zero, and its report, which names the fault and judges no input, is still written, printed and copied
    # to the step summary, under bash (Git Bash's sh) and dash (Ubuntu's sh) alike (D3's and D6's N1 on #817).
    p, work = s5_block(tmp_path, fail=fail)
    assert p.returncode != 0
    rep = (work / "hr25-s5.md").read_text()
    where = ("before the first run" if at is None else
             f"after {s5.names()[at]} run {1 if at == 0 else s5.RUNS} (s5-r{1 if at == 0 else s5.RUNS})")
    assert f"A harness fault: {step} failed (exit 1), {where}. The mode ended there." in rep, rep
    assert "No input is judged." in rep and "S5 stays open (s5-conclusion)." in rep
    assert "val-ratio" not in rep and "| (" not in rep and "concludes" not in rep
    assert (tmp_path / "summary.md").read_text() == rep and rep in p.stdout
    assert "input file is output file" not in p.stderr, p.stderr[-2000:]
    meta = os.listdir(work / "hr25-s5" / "meta")
    assert len(meta) == {None: 0, 0: 1, -1: len(s5.names())}[at], "the mode went on after the fault"


# --- hr25_unit.py, deliverable 7 -------------------------------------------------------

def unit_report(rows=64, block=3239971, total=3278919):
    """A unit report of run 46100366626's size: its table, the count lines,
    the mount check's lines, and the fenced block of per-container lines of
    `block` octets, the whole `total` octets."""
    head = ["# HR-25: D4's unit tests", "", "| input | rule | C2A | controls | C2 | result |", "| --- | --- | --- | --- | --- | --- |"]
    table = [f"| d4u-hr25-x{i} | a rule | met | m: not met | ran | pass |" for i in range(rows)]
    counts = ["", "cells read through the completion proof: 3", "exit codes, runs not judged: 0 \u00d74836"]
    mount = ["", "controls table", "mount check (docs/release.md section 8.4 item 3): 4992 container(s) checked; "
             "every rule held"]
    pre = "\n".join(head + table + counts + mount) + "\n\n" + u.RECORD + "\n\n"
    line = "container 1: exit 0; /exp " + "a" * 16 + "; docker create --network none x"
    inner = block - len("```\n") - len("```\n")
    lines, n = [], 0
    while n + len(line) + 1 <= inner:
        lines.append(line)
        n += len(line) + 1
    lines.append("b" * (inner - n - 1))
    fenced = "```\n" + "\n".join(lines) + "\n```\n"
    assert len(fenced) == block
    post = "x" * (total - len(pre.encode()) - block - 1) + "\n"
    text = pre + fenced + post
    assert len(text.encode("utf-8")) == total
    return text, table, counts


def check_summary(text, table, counts):
    s = u.step_summary(text)
    assert len(s.encode("utf-8")) <= u.SUMMARY_LIMIT
    for ln in table + [c for c in counts if c] + [x for x in text.split("\n") if x.startswith("mount check")]:
        assert ln in s.split("\n"), ln


def test_the_unit_reports_summary_is_under_the_limit_with_every_row():
    text, table, counts = unit_report()
    assert len(text.encode("utf-8")) > u.SUMMARY_LIMIT   # the control: the whole report is over it
    check_summary(text, table, counts)


def test_the_summary_control_the_whole_report_is_refused(monkeypatch):
    text, table, counts = unit_report()
    monkeypatch.setattr(u, "step_summary", lambda t, limit=u.SUMMARY_LIMIT: t)
    with pytest.raises(AssertionError):
        check_summary(text, table, counts)
    monkeypatch.undo()
    monkeypatch.setattr(u, "RECORD", "a heading the record does not use")
    with pytest.raises(AssertionError):
        check_summary(text, table, counts)


def write_cell(d, code="0", probe=True, conn=True):
    os.makedirs(d, exist_ok=True)
    if code is not None:
        open(os.path.join(d, "exit-code"), "w").write(code)
    if conn:
        open(os.path.join(d, "conn.log"), "w").write('{"uid":"C1"}\n')
    if probe:
        open(os.path.join(d, "otsec_probe.log"), "w").write("")


def count_fixture(tmp_path):
    """Two rows' cells: C2A of one read through the proof, one named control
    read through the proof, one with its log; and the runs not judged: C2
    of each (0 and 1), a control the row does not name (139), and one with
    no exit code."""
    out = tmp_path / "out"
    rows = [r for r in u.EXPECT if r[4]][:2]
    a, b = rows
    write_cell(out / a[0] / u.C2A, probe=False)
    write_cell(out / a[0] / ("zeek-hr25-m-" + a[4][0]), probe=False)
    for m in a[4][1:]:
        write_cell(out / a[0] / ("zeek-hr25-m-" + m))
    write_cell(out / b[0] / u.C2A)
    for m in b[4]:
        write_cell(out / b[0] / ("zeek-hr25-m-" + m))
    write_cell(out / a[0] / u.C2)
    write_cell(out / b[0] / u.C2, code="1")
    other = next(m for m in u.controls() if m not in a[4])
    write_cell(out / a[0] / ("zeek-hr25-m-" + other), code="139")
    write_cell(out / b[0] / "zeek-hr25-m-none", code=None)
    return str(out), rows


def check_counts(tmp_path, capsys):
    out, rows = count_fixture(tmp_path)
    capsys.readouterr()
    orig = u.EXPECT
    try:
        u.EXPECT = rows
        u.check(out)
    finally:
        u.EXPECT = orig
    lines = capsys.readouterr().out.split("\n")
    assert "cells read through the completion proof: 2" in lines
    assert "exit codes, runs not judged: 0 \u00d71, 1 \u00d71, 139 \u00d71, none \u00d71" in lines


def test_the_unit_reports_count_lines_equal_the_cells(tmp_path, capsys):
    check_counts(tmp_path, capsys)


def test_the_count_lines_control_a_wrong_count_is_caught(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(u, "through_proof", lambda d: False)
    with pytest.raises(AssertionError):
        check_counts(tmp_path / "a", capsys)
    monkeypatch.undo()
    real = u.unjudged_codes
    monkeypatch.setattr(u, "unjudged_codes", lambda out, judged: real(out, set()))
    with pytest.raises(AssertionError):
        check_counts(tmp_path / "b", capsys)
