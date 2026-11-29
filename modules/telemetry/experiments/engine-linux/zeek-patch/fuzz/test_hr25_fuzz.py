"""HR-25's sanitizer fuzz run (D4, brief HR25-B3): unit tests of the mutator
(hr25-mutator.cc), the harness patch's gap flag, the seed conversion
(hr25_seeds.py), the bit-7 check, the coverage judge and site map, the
summary and its verdicts (hr25_judge.py), the script and the workflow
(hr25_fuzz.sh, d4-zeek-dnp3-hr25-fuzz.yml), the settings against the fuzz-
rows, and HR-23's fuzz files left as on `main`.

Each rule has a control: a named mutation, built here, that the rule's own
check must reject (`test_*_control_*`). The mutator is compiled with the
host's C++ compiler (HR25_NO_LIBFUZZER) and called through ctypes; with no
compiler those tests skip. Run:
python -m pytest -q modules/telemetry/experiments/engine-linux/zeek-patch/fuzz/test_hr25_fuzz.py
"""
import csv
import ctypes
import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", "..", ".."))
GT = os.path.join(ROOT, "tests", "integration", "gt_pcap")
sys.path.insert(0, GT)
sys.path.insert(0, HERE)
import dnp3  # noqa: E402
import pcapfile  # noqa: E402
import synth  # noqa: E402

MAGIC = b"\x01PKT"
MUTATOR = os.path.join(HERE, "hr25-mutator.cc")
HARNESS = os.path.join(HERE, "hr25-fuzz-harness.patch")
SEEDS = os.path.join(HERE, "hr25_seeds.py")
JUDGE = os.path.join(HERE, "hr25_judge.py")
SCRIPT = os.path.join(HERE, "hr25_fuzz.sh")
ENVF = os.path.join(HERE, "hr25_fuzz.env")
WORKFLOW = os.path.join(ROOT, ".github", "workflows", "d4-zeek-dnp3-hr25-fuzz.yml")
SMOKE = os.path.join(ROOT, ".github", "workflows", "d4-zeek-dnp3-hr25-fuzz-smoke.yml")
CXX = next((c for c in ("c++", "clang++", "g++") if shutil.which(c)), None)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read().replace("\r\n", "\n")


def load(path, name, edit=None):
    """A module from a source file, after an optional (old, new) edit."""
    src = read(path)
    if edit:
        assert src.count(edit[0]) == 1, edit[0]
        src = src.replace(*edit)
    spec = importlib.util.spec_from_loader(name, loader=None)
    mod = importlib.util.module_from_spec(spec)
    mod.__file__ = path
    exec(compile(src, path, "exec"), mod.__dict__)
    return mod


def env_file(text=None):
    return dict(re.findall(r"^(HR25_FUZZ_[A-Z0-9_]+)=(\S*)$", read(ENVF) if text is None else text, re.M))


# --- HR-23's fuzz files, as on main ---------------------------------------

# D1's ruling on D6's B2 on #822 (D4-134 item 3.4): HR-25 has its own files,
# and HR-23's eight stay byte for byte as on main (at 48dae1a3), line ends
# normalized.
HR23_FILES = {
    ".github/workflows/d4-zeek-dnp3-fuzz.yml": "HR23_WORKFLOW",
    "modules/telemetry/experiments/engine-linux/zeek-patch/fuzz/fuzz.sh": "HR23_SH",
    "modules/telemetry/experiments/engine-linux/zeek-patch/fuzz/fuzz.env": "HR23_ENV",
    "modules/telemetry/experiments/engine-linux/zeek-patch/fuzz/fuzz_judge.py": "HR23_JUDGE",
    "modules/telemetry/experiments/engine-linux/zeek-patch/fuzz/hr23-crc-mutator.cc": "HR23_MUTATOR",
    "modules/telemetry/experiments/engine-linux/zeek-patch/fuzz/hr23-fuzz-harness.patch": "HR23_HARNESS",
    "modules/telemetry/experiments/engine-linux/zeek-patch/fuzz/seeds.py": "HR23_SEEDS",
    "modules/telemetry/experiments/engine-linux/zeek-patch/fuzz/test_hr23_fuzz.py": "HR23_TEST",
}
HR23_SHA256 = {
    "HR23_WORKFLOW": "c46dac7c90150204b105c1979a60c524de96fad1f45b74bdacf95741b929434e",
    "HR23_SH": "d0e1adf4fe5655f0a8fd58aab06989a7b2e0a4ef586c36a950d61a45590d6c0a",
    "HR23_ENV": "40f5194072bd8b1a89876a67f49e6f9b0ca208de6207421a422e81d903b65b9d",
    "HR23_JUDGE": "303dac90591e3d52f1335df78f935a220ea11a50f439a36cc2b66806224a2173",
    "HR23_MUTATOR": "1074f64da57b24c66bc87297e4fd72402783668d0c1c00a98aea0d1ee9cf6bcf",
    "HR23_HARNESS": "9a08488bd66f4ac7d59b9964332e7a9a4a4d34afe60e1a301e0482a30952b8e3",
    "HR23_SEEDS": "51b75996677b8ded51a81f9cb4104a3dab1c5938c6178bed5af00757b6bc02b8",
    "HR23_TEST": "538b4004fb38e4a5dbd14b2b9b27e0dda4b0bfbd427535a4e4d1eadaf9d3167c",
}


def sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def check_hr23_unchanged(texts):
    for rel, key in HR23_FILES.items():
        assert sha(texts[rel]) == HR23_SHA256[key], rel


def test_hr23_fuzz_files_are_mains():
    check_hr23_unchanged({rel: read(os.path.join(ROOT, rel)) for rel in HR23_FILES})


def test_hr23_fuzz_files_control_one_changed_value_fails():
    texts = {rel: read(os.path.join(ROOT, rel)) for rel in HR23_FILES}
    rel = "modules/telemetry/experiments/engine-linux/zeek-patch/fuzz/fuzz.env"
    texts[rel] = texts[rel].replace("HR23_FUZZ_TIMEOUT=25", "HR23_FUZZ_TIMEOUT=10")
    with pytest.raises(AssertionError):
        check_hr23_unchanged(texts)


# --- The settings against the fuzz- rows ----------------------------------

def tsv_rows():
    lines = [x for x in read(os.path.join(GT, "resync-conditions.tsv")).split("\n") if x and not x.startswith("#")]
    return {r["id"]: r for r in csv.DictReader(lines, delimiter="\t", quoting=csv.QUOTE_NONE)}


# Each fuzz- row and the hr25_fuzz.env key that carries its value.
ROW_KEYS = {"fuzz-max-len": "HR25_FUZZ_MAX_LEN", "fuzz-timeout": "HR25_FUZZ_TIMEOUT",
            "fuzz-rss": "HR25_FUZZ_RSS_LIMIT_MB", "fuzz-lsan": "HR25_FUZZ_DETECT_LEAKS",
            "fuzz-seed": "HR25_FUZZ_SEED", "fuzz-badcrc": "HR25_FUZZ_BADCRC",
            "fuzz-seqshare": "HR25_FUZZ_SEQ_P", "fuzz-time": "HR25_FUZZ_SECONDS"}


def check_options(env, rows):
    for row, key in ROW_KEYS.items():
        assert rows[row]["op"] == "=", row
        assert float(env[key]) == float(rows[row]["value"]), (row, key)
    # LSan on in both places (row fuzz-lsan), and HR-23's detect_leaks=0
    # not carried over.
    asan = env["HR25_FUZZ_ASAN_OPTIONS"].split(":")
    assert "detect_leaks=1" in asan and "detect_leaks=0" not in asan
    assert env["HR25_FUZZ_DETECT_LEAKS"] == "1"


def test_hr25_options_are_the_fuzz_rows():
    check_options(env_file(), tsv_rows())


@pytest.mark.parametrize("key,value", [("HR25_FUZZ_TIMEOUT", "25"), ("HR25_FUZZ_MAX_LEN", "8192"),
                                       ("HR25_FUZZ_SEED", "1"), ("HR25_FUZZ_BADCRC", "0.25"),
                                       ("HR25_FUZZ_SEQ_P", "0"), ("HR25_FUZZ_RSS_LIMIT_MB", "4096"),
                                       ("HR25_FUZZ_SECONDS", "60"), ("HR25_FUZZ_DETECT_LEAKS", "0"),
                                       ("HR25_FUZZ_ASAN_OPTIONS",
                                        "halt_on_error=1:abort_on_error=1:detect_leaks=0:symbolize=0")])
def test_hr25_options_control_one_changed_value_fails(key, value):
    with pytest.raises(AssertionError):
        check_options(dict(env_file(), **{key: value}), tsv_rows())


def check_script_uses_its_options(src):
    # The script reads hr25_fuzz.env and never HR-23's settings.
    assert '. "$here/hr25_fuzz.env"' in src and "fuzz.env\"" not in src.replace("hr25_fuzz.env\"", "")
    assert "HR23_FUZZ_" not in src
    for k in ("TIMEOUT", "RSS_LIMIT_MB", "MAX_LEN", "SEED", "DETECT_LEAKS"):
        assert f"=$HR25_FUZZ_{k} " in src or f"=$HR25_FUZZ_{k}\"" in src, k
    assert 'ASAN_OPTIONS="${ASAN:-$HR25_FUZZ_ASAN_OPTIONS}"' in src
    # The two shares reach the mutator through the build's CXXFLAGS.
    assert 'shares="-DHR25_FUZZ_BADCRC=$HR25_FUZZ_BADCRC -DHR25_FUZZ_SEQ_P=$HR25_FUZZ_SEQ_P"' in src
    assert 'CXXFLAGS="$cov $shares"' in src


def test_script_uses_hr25s_options_only():
    check_script_uses_its_options(read(SCRIPT))


@pytest.mark.parametrize("edit", [
    ('. "$here/hr25_fuzz.env"', '. "$here/fuzz.env"'),
    ("-seed=$HR25_FUZZ_SEED ", "-seed=$HR23_FUZZ_SEED "),
    ('CXXFLAGS="$cov $shares"', 'CXXFLAGS="$cov"'),
], ids=["hr23-env", "hr23-seed", "no-shares"])
def test_script_options_control_fails(edit):
    src = read(SCRIPT)
    assert src.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check_script_uses_its_options(src.replace(*edit))


# --- The mutator -----------------------------------------------------------

def build_mutator(tmp_path, edit=None):
    if CXX is None:
        pytest.skip("no C++ compiler on this host")
    src = read(MUTATOR)
    if edit:
        assert src.count(edit[0]) == 1, edit[0]
        src = src.replace(*edit)
    cc = tmp_path / "m.cc"
    cc.write_text(src)
    so = tmp_path / "m.so"
    subprocess.run([CXX, "-std=c++17", "-O1", "-shared", "-fPIC", "-DHR25_NO_LIBFUZZER", "-o", str(so), str(cc)],
                   check=True)
    lib = ctypes.CDLL(str(so))
    lib.hr25_fix_buffer.restype = ctypes.c_size_t
    lib.hr25_fix_buffer.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint64, ctypes.c_double,
                                    ctypes.c_double]

    def fix(data, seed, badcrc, seq_p):
        buf = ctypes.create_string_buffer(bytes(data), len(data))
        lib.hr25_fix_buffer(buf, len(data), seed, badcrc, seq_p)
        return buf.raw
    return fix


def frame(tseg, user=b"", src=1, dest=10):
    return dnp3.link(dest, src, True, bytes([tseg]) + user)


def crc_spans(fr):
    spans = [(0, 8)]
    j, user = 10, fr[2] - 5
    while user > 0:
        b = min(16, user)
        spans.append((j, b))
        j += b + 2
        user -= b
    return spans


def corrupt(fr):
    out = bytearray(fr)
    for s, n in crc_spans(fr):
        out[s + n] ^= 0xFF
        out[s + n + 1] ^= 0x5A
    return bytes(out)


def fb(*chunks):
    return b"".join(MAGIC + bytes([o]) + c for o, c in chunks)


def chunks_of(data):
    out, pos = [], data.find(MAGIC)
    while pos != -1:
        nxt = data.find(MAGIC, pos + 5)
        out.append((data[pos + 4], data[pos + 5:nxt if nxt != -1 else len(data)]))
        pos = nxt
    return out


def frames_in(octets):
    out, i = [], 0
    while i + 10 <= len(octets):
        if octets[i:i + 2] != b"\x05\x64":
            i += 1
            continue
        user = octets[i + 2] - 5
        n = 10 + user + 2 * ((user + 15) // 16)
        out.append(octets[i:i + n])
        i += n
    return out


USER = b"\xA5" * 39  # filler; with the transport octet, three blocks: 16, 16 and 8


def check_badcrc_share(fix, share):
    """Every CRC of 8 frames in 4 chunks corrupted; over 1,200 seeds the share
    left bad is the pinned share, and the rest are right."""
    frs = [corrupt(frame(0x40 | k, USER)) for k in range(8)]
    data = fb(*[(k & 1, frs[2 * k] + frs[2 * k + 1]) for k in range(4)])
    bad = total = 0
    for seed in range(1, 1201):
        for _, c in chunks_of(fix(data, seed, share, 0.0)):
            for fr in frames_in(c):
                for s, n in crc_spans(fr):
                    total += 1
                    bad += fr[s + n:s + n + 2] != dnp3.crc(fr[s:s + n])
    assert total == 1200 * 8 * 4
    assert abs(bad / total - share) < 0.01, bad / total


def check_seq_share(fix, p):
    """On each end, a FIR frame and then frames without FIR whose numbers
    are wrong. With every CRC fixed, the share of those frames renumbered to
    the previous frame on their own end + 1 is 1 - p; a renumbered frame's
    CRCs are right; and FIR frames keep their numbers."""
    def run(seed):
        m = [frame(0x40 | 5, USER)] + [frame(0x00 | 30, USER) for _ in range(5)]
        o = [frame(0x40 | 60, USER, 10, 1)] + [frame(0x00 | 40, USER, 10, 1) for _ in range(5)]
        data = fb(*[x for k in range(6) for x in ((1, m[k]), (0, o[k]))])
        return chunks_of(fix(data, seed, 0.0, p))
    moved = total = 0
    for seed in range(1, 801):
        prev = {}
        for flag, c in run(seed):
            (fr,) = frames_in(c)
            for s, n in crc_spans(fr):
                assert fr[s + n:s + n + 2] == dnp3.crc(fr[s:s + n])
            t, end = fr[10], flag & 1
            if t & 0x40:
                assert (t & 0x3F) in (5, 60)
            else:
                total += 1
                moved += (t & 0x3F) == (prev[end] + 1) % 64
            prev[end] = t & 0x3F
    assert abs((total - moved) / total - p) < 0.015, (total - moved) / total


def pinned_shares():
    e = env_file()
    return float(e["HR25_FUZZ_BADCRC"]), float(e["HR25_FUZZ_SEQ_P"])


def test_mutator_leaves_the_pinned_bad_crc_share(tmp_path):
    check_badcrc_share(build_mutator(tmp_path), pinned_shares()[0])


def test_mutator_keeps_the_pinned_sequence_share_per_end(tmp_path):
    check_seq_share(build_mutator(tmp_path), pinned_shares()[1])


def test_mutator_is_deterministic_in_its_seed(tmp_path):
    fix = build_mutator(tmp_path)
    data = fb((1, corrupt(frame(0x40, USER)) + corrupt(frame(0x03, USER))))
    assert fix(data, 7, 0.5, 0.5) == fix(data, 7, 0.5, 0.5)
    assert len({fix(data, s, 0.5, 0.5) for s in range(1, 30)}) > 1


MUTATOR_CONTROLS = [
    # Every CRC fixed, as HR-23's mutator does.
    ("every-header-crc-fixed", ("        if ( ! r.chance(badcrc) )\n            put_crc(d + i, 8);",
                                "        r.chance(badcrc);\n            put_crc(d + i, 8);"), "badcrc"),
    ("every-block-crc-fixed", ("            if ( ! r.chance(badcrc) )\n                put_crc(d + j, b);",
                               "            r.chance(badcrc);\n                put_crc(d + j, b);"), "badcrc"),
    ("badcrc-inverted", ("        if ( ! r.chance(badcrc) )\n            put_crc(d + i, 8);",
                         "        if ( r.chance(badcrc) )\n            put_crc(d + i, 8);"), "badcrc"),
    ("seq-share-inverted", ("&& ! r.chance(seq_p) )", "&& r.chance(seq_p) )"), "seq"),
    ("seq-shared-across-ends", ("(ends.prev[end] + 1) & 0x3F", "(ends.prev[end ^ 1] + 1) & 0x3F"), "seq"),
    ("no-mod64", ("((ends.prev[end] + 1) & 0x3F)", "((ends.prev[end] + 1) & 0x7F)"), "seq"),
    ("no-renumber", ("        if ( user > 0 && j < n ) {", "        if ( false ) {"), "seq"),
]


@pytest.mark.parametrize("name,edit,which", MUTATOR_CONTROLS, ids=[c[0] for c in MUTATOR_CONTROLS])
def test_mutator_control_fails(tmp_path, name, edit, which):
    fix = build_mutator(tmp_path, edit)
    badcrc, p = pinned_shares()
    with pytest.raises(AssertionError):
        if which == "badcrc":
            check_badcrc_share(fix, badcrc)
        else:
            check_seq_share(fix, p)


def check_seq_first_on_its_end(fix, p):
    """D6's N1 on #823: an end's first frame lacks FIR and comes after the
    other end's first frame. It follows no frame on its own end, so it keeps
    its number on every seed."""
    data = fb((0, frame(0x40 | 60, USER, 10, 1)), (1, frame(0x00 | 30, USER)))
    for seed in range(1, 201):
        (_, c), (_, d) = chunks_of(fix(data, seed, 0.0, p))
        assert frames_in(d)[0][10] == 30, seed


def check_seq_after_a_split_frame(fix, p):
    """D2's N4 on #823: a frame whose transport octet lies past its chunk's
    end leaves its end with no number, so the next frame without FIR on that
    end keeps its number on every seed, not the split frame's own one."""
    head = frame(0x40 | 5, USER)[:10]  # a header that announces user data, and nothing after it
    data = fb((1, frame(0x40 | 5, USER)), (1, head), (1, frame(0x00 | 30, USER)))
    for seed in range(1, 201):
        got = chunks_of(fix(data, seed, 0.0, p))
        assert frames_in(got[2][1])[0][10] == 30, seed


def test_mutator_leaves_an_ends_first_frame_without_fir(tmp_path):
    check_seq_first_on_its_end(build_mutator(tmp_path), pinned_shares()[1])


def test_mutator_leaves_the_frame_after_a_split_one(tmp_path):
    check_seq_after_a_split_frame(build_mutator(tmp_path), pinned_shares()[1])


SEQ_END_CONTROLS = [
    # D6's N1: the surviving mutant of CI python job 141293721622, and the
    # condition dropped.
    ("seq-one-end", ("ends.prev[end] >= 0 && ! r.chance", "ends.prev[0] >= 0 && ! r.chance"), check_seq_first_on_its_end),
    ("seq-no-previous-frame", ("ends.prev[end] >= 0 && ! r.chance", "! r.chance"), check_seq_first_on_its_end),
    # D2's N4: the split frame's end keeps the older number.
    ("split-frame-keeps-number", ("        else if ( user > 0 )\n            ends.prev[end] = -1;\n", ""),
     check_seq_after_a_split_frame),
]


@pytest.mark.parametrize("name,edit,check", SEQ_END_CONTROLS, ids=[c[0] for c in SEQ_END_CONTROLS])
def test_mutator_seq_end_control_fails(tmp_path, name, edit, check):
    fix = build_mutator(tmp_path, edit)
    with pytest.raises(AssertionError):
        check(fix, pinned_shares()[1])


def test_mutator_takes_libfuzzers_seed_and_the_pinned_shares():
    src = read(MUTATOR)
    body = src[src.index("LLVMFuzzerCustomMutator(uint8_t*"):]
    assert "(void)seed" not in body
    assert body.index("LLVMFuzzerMutate(data, size, max_size)") < body.index(
        "hr25_fix_buffer(data, size, seed, HR25_FUZZ_BADCRC, HR25_FUZZ_SEQ_P)")
    assert '#error "HR25_FUZZ_BADCRC and HR25_FUZZ_SEQ_P must be defined"' in src


# --- The harness patch: the gap flag ---------------------------------------

def added(patch_text):
    return [x[1:] for x in patch_text.split("\n") if x.startswith("+") and not x.startswith("+++")]


def check_harness(text):
    a = [x.strip() for x in added(text)]
    assert "rval.gap = begin[0] & 0x80; // OTSEC, HR-25's fuzz run: the gap flag" in a
    assert "analyzer->NextUndelivered(seq, chunk.size, chunk.is_orig);" in a
    assert "seq += chunk.size;" in a
    # The UDP target's NextChunk is not changed: it ignores the flag.
    assert "analyzer->NextPacket(chunk.size, chunk.data.get(), chunk.is_orig);" not in "\n".join(
        x for x in text.split("\n") if x.startswith(("+", "-")))
    assert "add_generic_analyzer_fuzz_target(dnp3_udp udp)" in a
    assert "target_sources(${_hr25_target} PRIVATE hr25-mutator.cc)" in a
    assert "zeek_target_enable_sanitizers(binpac_static)" in a


def test_harness_patch_gap_flag_and_targets():
    check_harness(read(HARNESS))


def check_zero_length_gap(text):
    """D3's N3 on #823: no gap of length 0 reaches NextUndelivered, because
    FuzzBuffer::Next returns no chunk of size 0 and the patch removes no line
    of Zeek's harness; the header states it."""
    assert "No gap of length 0 reaches NextUndelivered" in text.split("\n--- a/", 1)[0]
    assert "its `if ( rval.size )`" in text
    removed = [x for x in text.split("\n") if x.startswith("-") and not x.startswith("---")]
    assert removed == ["-        analyzer->NextStream(chunk.size, chunk.data.get(), chunk.is_orig);"], removed


def test_harness_patch_no_zero_length_gap():
    check_zero_length_gap(read(HARNESS))


def test_harness_patch_zero_length_gap_control_fails():
    # The control: a patch that also removes FuzzBuffer::Next's size check.
    text = read(HARNESS).replace(
        "     begin += 1;\n", "     begin += 1;\n-    if ( rval.size ) {\n")
    with pytest.raises(AssertionError):
        check_zero_length_gap(text)


def zeek_like_seeds(d):
    """Seeds set as D6 reads Zeek's dnp3_tcp corpus: 0x00 on originator
    chunks and 0x02 on responder chunks."""
    for t in ("dnp3_tcp", "dnp3_udp"):
        os.makedirs(os.path.join(d, t), exist_ok=True)
        with open(os.path.join(d, t, "zeek-x.pkt"), "wb") as fh:
            fh.write(fb((0x00, b"\x05\x64ab"), (0x02, b"\x05\x64cd")))


def test_bit7_check_passes_zeek_like_seeds(tmp_path):
    zeek_like_seeds(tmp_path / "s")
    judge = load(JUDGE, "hr25_judge_z")
    assert judge.bit7(str(tmp_path), str(tmp_path / "s"), str(tmp_path), HARNESS) == 0


def test_gap_flag_control_reading_bit_1_fails_on_zeek_like_seeds(tmp_path, capsys):
    # T12's control: a harness whose gap mask is bit 1 flags Zeek's
    # responder chunks, and the job's check refuses it. The smoke run runs
    # the same control on Zeek's own corpus (hr25_fuzz.sh bit7-control).
    zeek_like_seeds(tmp_path / "s")
    bit1 = tmp_path / "bit1.patch"
    bit1.write_text(read(HARNESS).replace("rval.gap = begin[0] & 0x80;", "rval.gap = begin[0] & 0x02;"))
    judge = load(JUDGE, "hr25_judge_z1")
    assert judge.bit7(str(tmp_path), str(tmp_path / "s"), str(tmp_path), str(bit1)) == 1
    assert (tmp_path / "bit7").read_text() == "failed\n"
    with pytest.raises(AssertionError):
        check_harness(read(HARNESS).replace("& 0x80; // OTSEC", "& 0x02; // OTSEC"))


def check_bit7_control(judge, tmp_path, capsys):
    """D6's N3 on #823: the smoke run's bit-1 control passes only when its
    refusals include inputs from Zeek's corpus, counted on their own."""
    zeek_like_seeds(tmp_path / "s")
    bit1 = tmp_path / "bit1.patch"
    bit1.write_text(read(HARNESS).replace("rval.gap = begin[0] & 0x80;", "rval.gap = begin[0] & 0x02;"))
    capsys.readouterr()
    assert judge.bit7_control(str(tmp_path), str(tmp_path / "s"), str(tmp_path), str(bit1)) == 0
    assert capsys.readouterr().out == "bit7-control: inputs checked 2, inputs refused 2, of them from Zeek's corpus 2\n"
    # The harness as pinned is not refused, so its control does not pass.
    assert judge.bit7_control(str(tmp_path), str(tmp_path / "s"), str(tmp_path), HARNESS) == 1
    # The bit-7 check's own line carries the same count.
    judge.bit7(str(tmp_path), str(tmp_path / "s"), str(tmp_path), str(bit1))
    assert "of them from Zeek's corpus 2\n" in capsys.readouterr().out


def test_bit7_control_counts_zeeks_corpus(tmp_path, capsys):
    check_bit7_control(load(JUDGE, "hr25_judge_b7k"), tmp_path, capsys)


def test_bit7_control_without_zeeks_count_fails(tmp_path, capsys):
    judge = load(JUDGE, "hr25_judge_b7k_ctl", ('zeek += bool(flagged) and stem.startswith("zeek-")', "zeek += 0"))
    with pytest.raises(AssertionError):
        check_bit7_control(judge, tmp_path, capsys)


# --- The seed conversion ---------------------------------------------------

M = synth.Host("02:00:00:00:00:0e", "192.0.2.14", 20000)
O = synth.Host("02:00:00:00:00:14", "192.0.2.20", 20000)
# Frames whose user data after the transport octet is filler.
MSGS = [(True, frame(0x40 | 0x80, b"\xA5\xA5")), (False, frame(0xC0, b"\x5A\x5A\x5A\x5A", 10, 1)),
        (True, frame(0xC1, b"\xA5\xA5"))]


def udp_capture(path, msgs):
    conv = synth.UDPConv(M, O, synth.Clock())
    for from_m, data in msgs:
        conv.send(from_m, data)
    pcapfile.write(str(path), conv.frames)


def tcp_capture(path, msgs, lost=()):
    conv = synth.TCPConv(synth.Host(M.mac, M.ip, 41000), O, synth.Clock())
    conv.handshake()
    for k, (from_m, data) in enumerate(msgs):
        out = conv.send(from_m, data)
        if k in lost:
            conv.frames.remove(out[0])
    conv.close()
    pcapfile.write(str(path), conv.frames)


def check_udp(seeds, tmp_path):
    udp_capture(tmp_path / "u.pcap", MSGS)
    out = seeds.convert(str(tmp_path / "u.pcap"), 4096)
    (data,) = out.values()
    assert [(fl & 1 == 1, c) for fl, c in chunks_of(data)] == MSGS
    assert all(not fl & 0x80 for fl, _ in chunks_of(data))


def check_tcp_hole(seeds, tmp_path):
    """A lost segment, and the peer's ACK past it: one GAP chunk of its
    length, in its place, on its end; and nothing else flagged."""
    msgs = MSGS + [(True, frame(0xC2, b"\xA5\xA5"))]
    tcp_capture(tmp_path / "t.pcap", msgs, lost=(2,))
    (data,) = seeds.convert(str(tmp_path / "t.pcap"), 4096).values()
    got = chunks_of(data)
    assert [(fl, len(c)) for fl, c in got] == [(1, len(msgs[0][1])), (0, len(msgs[1][1])),
                                               (0x81, len(msgs[2][1])), (1, len(msgs[3][1]))]
    assert got[2][1] == b"\x00" * len(msgs[2][1]) and got[3][1] == msgs[3][1]


def check_tcp_hole_at_the_end(seeds, tmp_path):
    """The last segment lost: the hole is seen only from the peer's ACK."""
    tcp_capture(tmp_path / "e.pcap", MSGS, lost=(2,))
    (data,) = seeds.convert(str(tmp_path / "e.pcap"), 4096).values()
    assert [fl for fl, _ in chunks_of(data)] == [1, 0, 0x81]


def test_seeds_udp_capture(tmp_path):
    check_udp(load(SEEDS, "s"), tmp_path)


def test_seeds_tcp_hole_is_one_gap_chunk(tmp_path):
    check_tcp_hole(load(SEEDS, "s"), tmp_path)


def test_seeds_tcp_hole_at_the_end_from_the_ack(tmp_path):
    check_tcp_hole_at_the_end(load(SEEDS, "s"), tmp_path)


def refused(seeds, chunks, max_len):
    try:
        seeds.fuzzbuffer(chunks, max_len)
    except seeds.NotConverted:
        return True
    return False


def check_not_cut(seeds):
    one = (True, False, b"\x05" * 95)  # 100 octets with its magic and flag
    assert not refused(seeds, [one] * 3, 300) and len(seeds.fuzzbuffer([one] * 3, 300)) == 300
    assert refused(seeds, [one] * 3, 299)
    assert refused(seeds, [(True, False, b"x")] * 65, 1 << 20)
    assert not refused(seeds, [(True, False, b"x")] * 64, 1 << 20)
    assert len(chunks_of(seeds.fuzzbuffer([(True, False, b"x")] * 64, 1 << 20))) == 64


def test_seeds_never_cut_an_input(tmp_path):
    check_not_cut(load(SEEDS, "s"))


def reason(seeds, path, name=None):
    """The reason a capture's one input (or the input `name`) is not
    converted, or None if it is."""
    out = seeds.convert(str(path), 4096)
    got = out[name] if name else next(iter(out.values()))
    return str(got) if isinstance(got, seeds.NotConverted) else None


SERVER = synth.Host("02:00:00:00:00:14", "192.0.2.20", 20000)
CLIENT = synth.Host("02:00:00:00:00:0e", "192.0.2.14", 41019)


def check_zeek_roles(seeds, tmp_path):
    """D2's B1 on #823, option (b): a 5-tuple whose roles Zeek swaps when it
    creates the connection is listed, not converted; one it does not swap
    is converted."""
    flip = "Zeek makes the first packet's receiver the originator"
    # UDP: the first sender on 20000, the receiver on a port not in the set.
    conv = synth.UDPConv(SERVER, CLIENT, synth.Clock())
    conv.send(True, MSGS[1][1])
    conv.send(False, MSGS[0][1])
    pcapfile.write(str(tmp_path / "u.pcap"), conv.frames)
    assert reason(seeds, tmp_path / "u.pcap") == flip
    # TCP with no SYN seen, the first segment from 20000: swapped.
    conv = synth.TCPConv(SERVER, CLIENT, synth.Clock())
    conv.send(True, MSGS[1][1])
    conv.send(False, MSGS[0][1])
    pcapfile.write(str(tmp_path / "t.pcap"), conv.frames)
    assert reason(seeds, tmp_path / "t.pcap") == flip
    # TCP from a SYN on 20000: the SYN's sender is the originator.
    conv = synth.TCPConv(SERVER, CLIENT, synth.Clock())
    conv.handshake()
    conv.send(True, MSGS[1][1])
    pcapfile.write(str(tmp_path / "s.pcap"), conv.frames)
    assert reason(seeds, tmp_path / "s.pcap") is None
    # TCP whose first packet seen is the SYN-ACK from 20000: swapped.
    conv = synth.TCPConv(CLIENT, SERVER, synth.Clock())
    conv.handshake()
    conv.send(True, MSGS[0][1])
    pcapfile.write(str(tmp_path / "sa.pcap"), conv.frames[1:])
    assert reason(seeds, tmp_path / "sa.pcap") == flip
    # The master first, to 20000: not swapped (check_udp's capture).
    udp_capture(tmp_path / "m.pcap", MSGS)
    assert reason(seeds, tmp_path / "m.pcap") is None


def check_whole_captures(seeds, tmp_path):
    """D2's N1 on #823: a frame that is not IPv4 TCP or UDP, or an IP
    fragment, lists the capture whole under its own name."""
    conv = synth.UDPConv(M, O, synth.Clock())
    conv.send(True, MSGS[0][1])
    arp = pcapfile.Frame(conv.clock.tick(), synth.eth("ff:ff:ff:ff:ff:ff", M.mac, 0x0806, b"\x00" * 28))
    pcapfile.write(str(tmp_path / "arp.pcap"), conv.frames + [arp])
    assert seeds.convert(str(tmp_path / "arp.pcap"), 4096).keys() == {"arp"}
    assert reason(seeds, tmp_path / "arp.pcap") == "a frame that is not IPv4"
    fr = bytearray(conv.frames[0].data)
    fr[14 + 6] |= 0x20  # MF
    pcapfile.write(str(tmp_path / "frag.pcap"), [pcapfile.Frame(conv.frames[0].ns, bytes(fr))])
    assert reason(seeds, tmp_path / "frag.pcap") == "an IP fragment"


def check_zeek_entries(seeds, tmp_path):
    """D2's N2 on #823: a Zeek corpus entry over the chunk limit is listed,
    and two entries with one name stop the run."""
    z = tmp_path / "c.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("a/x.pkt", fb(*[(1, b"\x05\x64")] * 65))
        zf.writestr("a/y.pkt", fb(*[(1, b"\x05\x64")] * 64))
    caps = tmp_path / "caps"
    caps.mkdir(exist_ok=True)
    assert seeds.main(["--max-len", "4096", "--zeek-corpus", str(z), str(tmp_path / "o"), str(caps)]) == 0
    assert (tmp_path / "o" / "not-converted.txt").read_text() == "zeek-x\t65 chunks, above 64\n"
    with zipfile.ZipFile(z, "a") as zf:
        zf.writestr("b/y.pkt", fb((1, b"\x05\x64")))
    try:
        seeds.main(["--max-len", "4096", "--zeek-corpus", str(z), str(tmp_path / "o2"), str(caps)])
    except ValueError as e:
        assert str(e) == "two inputs named zeek-y", e
    else:
        raise AssertionError("two entries named zeek-y were both taken")


def check_hole_bound(seeds, tmp_path):
    """D2's N3 on #823: a hole longer than --max-len is refused before its
    octets are made."""
    msgs = [MSGS[0], (True, frame(0x01, b"\xA5" * 60)), (True, frame(0xC2, b"\xA5\xA5"))]
    tcp_capture(tmp_path / "h.pcap", msgs, lost=(1,))
    out = seeds.convert(str(tmp_path / "h.pcap"), 40)
    (got,) = out.values()
    assert isinstance(got, seeds.NotConverted) and str(got).startswith("a hole of "), got


def test_seeds_zeeks_roles(tmp_path):
    check_zeek_roles(load(SEEDS, "s"), tmp_path)


def test_seeds_whole_captures(tmp_path):
    check_whole_captures(load(SEEDS, "s"), tmp_path)


def test_seeds_zeek_entries(tmp_path):
    check_zeek_entries(load(SEEDS, "s"), tmp_path)


def test_seeds_hole_bound(tmp_path):
    check_hole_bound(load(SEEDS, "s"), tmp_path)


SEEDS_CONTROLS = [
    ("is-orig-inverted", ("[(p[\"src\"] == first, False, p[\"payload\"])", "[(p[\"src\"] != first, False, p[\"payload\"])"),
     check_udp),
    ("gap-not-flagged", ("| (GAP if gap else 0)", ""), check_tcp_hole),
    ("hole-from-ack-dropped", ("            hole(peer, p[\"ack\"])", "            pass"), check_tcp_hole_at_the_end),
    ("cut-to-fit", ("    if len(out) > max_len:\n        raise", "    if False:\n        raise"), None),
    ("chunks-65", ("if len(chunks) > MAX_CHUNKS:", "if len(chunks) > MAX_CHUNKS + 1:"), None),
    ("chunks-64-refused", ("if len(chunks) > MAX_CHUNKS:", "if len(chunks) >= MAX_CHUNKS:"), None),
    ("max-len-refused", ("    if len(out) > max_len:", "    if len(out) >= max_len:"), None),
    # D2's B1, N1, N2 and N3 on #823.
    ("zeeks-roles-ignored", ("            if flipped(flow[0]):", "            if False:"), check_zeek_roles),
    ("tcp-syn-ack-read-as-syn", ("    if p[\"flags\"] & SYN and not p[\"flags\"] & ACK:", "    if p[\"flags\"] & SYN:"),
     check_zeek_roles),
    ("other-frames-skipped", ("            raise NotConverted(\"a frame that is not IPv4\")", "            return []"),
     check_whole_captures),
    ("fragments-read", ("            raise NotConverted(\"an IP fragment\")", "            pass"), check_whole_captures),
    ("zeek-chunks-unchecked", ("            elif chunk_count(data) > MAX_CHUNKS:", "            elif False:"),
     check_zeek_entries),
    ("zeek-names-overwrite", ("            if n in seeds or n in missed:\n                raise ValueError(f\"two inputs "
                              "named {n}\")\n            if len(data) > a.max_len:",
                              "            if len(data) > a.max_len:"), check_zeek_entries),
    ("hole-made-first", ("        if n > max_len:\n            raise NotConverted", "        if False:\n            raise "
                                                                                    "NotConverted"), check_hole_bound),
]


@pytest.mark.parametrize("name,edit,check", SEEDS_CONTROLS, ids=[c[0] for c in SEEDS_CONTROLS])
def test_seeds_control_fails(tmp_path, name, edit, check):
    seeds = load(SEEDS, "s_" + name.replace("-", "_"), edit)
    with pytest.raises(AssertionError):
        if check is None:
            check_not_cut(seeds)
        else:
            check(seeds, tmp_path)


def test_seeds_main_lists_what_is_not_converted_and_is_deterministic(tmp_path):
    seeds = load(SEEDS, "s")
    caps = tmp_path / "caps"
    caps.mkdir()
    udp_capture(caps / "a.pcap", MSGS)
    udp_capture(caps / "big.pcap", [(True, frame(0xC0, b"\xA5" * 200))] * 30)
    z = tmp_path / "c.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("x.pkt", fb((1, b"\x05\x64")))
        zf.writestr("y.pkt", b"\x00" * 5000)
    mans = []
    for k in range(2):
        out = tmp_path / f"o{k}"
        assert seeds.main(["--max-len", "4096", "--zeek-corpus", str(z), str(out), str(caps)]) == 0
        mans.append((out / "manifest.sha256").read_bytes())
        listed = (out / "not-converted.txt").read_text().splitlines()
        assert [x.split("\t")[0] for x in listed] == ["big@20000-20000", "zeek-y"]
    assert mans[0] == mans[1]
    names = [x.split(b"  ")[1] for x in mans[0].splitlines()]
    assert names == sorted(names) and b"dnp3_udp/a@20000-20000.pkt" in names and b"dnp3_tcp/zeek-x.pkt" in names


# --- The seeds of the real captures: bit 7 and cov-delete ------------------

@pytest.fixture(scope="module")
def real(tmp_path_factory):
    """GT-PCAP's HR-23 and dnp3-resync-* captures, converted as the job
    does, with a stand-in for Zeek's corpus (its flags as D6 reads them)."""
    d = tmp_path_factory.mktemp("real")
    for script, sub in (("hr23_cases.py", "hr23"), ("resync_cases.py", "resync")):
        subprocess.run([sys.executable, os.path.join(GT, script), str(d / sub)], check=True, capture_output=True)
    z = d / "zeek.zip"
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("dnp3_x.pkt", fb((0x00, b"\x05\x64ab"), (0x02, b"\x05\x64cd")))
    load(SEEDS, "s").main(["--max-len", env_file()["HR25_FUZZ_MAX_LEN"], "--zeek-corpus", str(z),
                           str(d / "seeds"), str(d / "hr23"), str(d / "resync")])
    return d


def run_bit7(real, tmp_path, harness=HARNESS, seeds=None):
    return load(JUDGE, "hr25_judge_b7").bit7(str(tmp_path), str(seeds or real / "seeds"), str(real / "resync"),
                                              harness)


def copy_seeds(real, tmp_path):
    out = tmp_path / "seeds"
    shutil.copytree(real / "seeds", out)
    return out


def flip(path, which, set_bit):
    data = bytearray(path.read_bytes())
    pos = [m.start() for m in re.finditer(re.escape(MAGIC), bytes(data))]
    k = which(pos, data)
    data[k + 4] = (data[k + 4] | 0x80) if set_bit else (data[k + 4] & 0x7F)
    path.write_bytes(bytes(data))


def test_bit7_check_passes_the_converted_cases(real, tmp_path, capsys):
    assert run_bit7(real, tmp_path) == 0
    out = capsys.readouterr().out
    assert out.startswith("bit7: ok;") and "labelled holes 0," not in out


def test_bit7_control_one_holes_bit_cleared_is_refused(real, tmp_path):
    seeds = copy_seeds(real, tmp_path)
    p = next((seeds / "dnp3_tcp").glob("dnp3-resync-tcp-gap-data@*.pkt"))
    flip(p, lambda pos, d: next(k for k in pos if d[k + 4] & 0x80), False)
    assert run_bit7(real, tmp_path, seeds=seeds) == 1


def test_bit7_control_bit7_on_a_chunk_that_is_not_a_hole_is_refused(real, tmp_path):
    seeds = copy_seeds(real, tmp_path)
    p = next((seeds / "dnp3_tcp").glob("dnp3-resync-tcp-gap-data@*.pkt"))
    flip(p, lambda pos, d: next(k for k in pos if not d[k + 4] & 0x80), True)
    assert run_bit7(real, tmp_path, seeds=seeds) == 1


def test_bit7_control_bit7_in_an_hr23_seed_is_refused(real, tmp_path):
    seeds = copy_seeds(real, tmp_path)
    p = next((seeds / "dnp3_udp").glob("dnp3-mal-*.pkt"))
    flip(p, lambda pos, d: pos[0], True)
    assert run_bit7(real, tmp_path, seeds=seeds) == 1


def check_delete_seeds(real_seeds):
    judge = load(JUDGE, "hr25_judge_del")
    want = int(env_file()["HR25_FUZZ_DELETE_SEEDS"])
    for t in judge.TARGETS:
        got = judge.delete_seeds(os.path.join(real_seeds, t))
        assert len(got) == want, got
        stems = {g.partition("@")[0] for g in got}
        assert {"dnp3-resync-udp-chunk-crc-open", "dnp3-resync-tcp-chunk-crc-open", "dnp3-resync-udp-fir-restart",
                "dnp3-resync-tcp-fir-restart"} <= stems
    listed = (real_seeds / "not-converted.txt").read_text()
    assert "chunk-crc-open" not in listed and "-fir-restart@" not in listed


def test_cov_delete_seeds_are_converted_not_listed(real):
    check_delete_seeds(real / "seeds")


def test_cov_delete_control_seeds_too_long_are_unknown(real, tmp_path):
    # The control: with a max-len that the cov-delete seeds do not fit, they
    # are listed, and the judge's cov-delete is `no`, so the run is unknown.
    out = tmp_path / "short"
    load(SEEDS, "s").main(["--max-len", "40", "--zeek-corpus", str(real / "zeek.zip"), str(out),
                           str(real / "resync")])
    with pytest.raises(AssertionError):
        check_delete_seeds(out)
    # Fewer seeds replayed than pinned, or one that exited non-zero, is `no`.
    for name, rows in (("none", ""), ("one-short", "dnp3_tcp\ts\t0\n"), ("report", None)):
        f = tmp_path / name
        (f / "private").mkdir(parents=True)
        n = int(env_file()["HR25_FUZZ_DELETE_SEEDS"])
        if rows is None:
            rows = "".join(f"{t}\ts{k}\t{1 if k == 0 else 0}\n" for t in ("dnp3_tcp", "dnp3_udp") for k in range(n))
        (f / "private" / "delete.tsv").write_text(rows)
        got = coverage_of(f)
        assert got[("cov-delete", "dnp3_tcp")] == "no", name


# --- The coverage judge and its site map -----------------------------------

def synthetic_dnp3cc(judge):
    """A DNP3.cc in which every site's line is at its number, inside its
    function, with earlier lines of the same text where an occurrence needs
    them."""
    need = {}
    for s in judge.SITES:
        need.setdefault(s[3], []).append((s[6], s[4], s[5]))
        if s[2] == "more":
            fn, rest = (s[7][1:], s[8:]) if s[7].startswith("@") else (s[3], s[7:])
            need.setdefault(fn, []).append((rest[2], rest[0], rest[1]))
    lines = [""] * 1000
    for fn, items in need.items():
        occ = {}
        for ln, text, k in items:
            occ.setdefault(text, set()).add(k)
            lines[ln - 1] = "    " + text
        fill = [text for text, ks in occ.items() for k in range(max(ks)) if k not in ks]
        lo = min(ln for ln, _, _ in items)
        for i, text in enumerate(fill):
            lines[lo - 2 - i] = "    " + text
        lines[lo - 2 - len(fill)] = f"void {fn}(int x) {{"
        lines[max(ln for ln, _, _ in items)] = "}"
    return "\n".join(lines) + "\n"


def lcov_text(judge, hit=(), skip=(), reach_not=()):
    """An lcov file for DNP3.cc in which every line site is met, except the
    sites named in `skip` (their line or arm not met); `reach_not` names
    cov-not sites that ran. The `both` sites are in json_text."""
    da = {}
    for s in judge.SITES:
        line = s[6]
        if s[2] == "not":
            da[line] = 1 if s[1] in reach_not else 0
        elif s[2] == "hit":
            da[line] = max(da.get(line, 0), 0 if s[1] in skip else 3)
        elif s[2] == "more":
            other = s[-1]
            da[line] = 2 if s[1] in skip else 5
            da[other] = max(da.get(other, 0), 2)
    # A `more` site's other line may also be a `hit` site's own line.
    for s in judge.SITES:
        if s[2] == "hit" and s[1] not in skip:
            da[s[6]] = max(da[s[6]], 3)
    out = ["SF:/w/c2a/zeek-9.0.1/src/analyzer/protocol/dnp3/DNP3.cc"]
    out += [f"DA:{k},{v}" for k, v in sorted(da.items())]
    out += ["end_of_record", "SF:/w/c2a/zeek-9.0.1/src/Conn.cc"] + [f"DA:{k},9" for k in sorted(da)] + ["end_of_record"]
    return "\n".join(out) + "\n"


def json_text(judge, skip=(), skip_false=(), entries=None):
    """An llvm-cov JSON export for DNP3.cc whose `both` sites are met, except
    those named in `skip` (true arm not taken) or `skip_false` (false arm not
    taken). Each such line has three entries, one per condition of the line,
    the named one not second, and the others with counts that would not
    read as met; `entries` replaces the named one's [(column shift, true,
    false)], so that it can be absent or ambiguous."""
    br = []
    for s in judge.SITES:
        if s[2] != "both":
            continue
        line, text = s[6], "    " + s[4]
        col = text.index(s[7]) + 1
        mine = entries if entries is not None else [(0, 0 if s[1] in skip else 1, 0 if s[1] in skip_false else 1)]
        others = [(text.index("SameSegment") + 1, 0, 3), (text.index("n == tseq") + 1, 5, 0)]
        br += [[line, c, line, c + 3, t, f, 0, 0, 4] for c, t, f in others]
        br += [[line, col + d, line, col + d + 10, t, f, 0, 0, 4] for d, t, f in mine]
    other = {"filename": "/w/c2a/zeek-9.0.1/src/Conn.cc", "branches": [[b[0], b[1], 0, 0, 9, 9, 0, 0, 4] for b in br]}
    return json.dumps({"data": [{"files": [
        {"filename": "/w/c2a/zeek-9.0.1/src/analyzer/protocol/dnp3/DNP3.cc", "branches": br}, other]}],
        "type": "llvm.coverage.json.export", "version": "2.0.1"})


def coverage_of(tmp_path, judge=None, per=None, patch=None, edit=None, js=None):
    """The coverage step's table. `js` maps a target to its JSON export's
    text, or to None for no file; by default every `both` site is met."""
    judge = judge or load(JUDGE, "hr25_judge_cov", edit)
    tmp_path.mkdir(parents=True, exist_ok=True)
    cc = tmp_path / "DNP3.cc"
    cc.write_text(synthetic_dnp3cc(judge))
    for t in judge.TARGETS:
        p = tmp_path / "private" / f"cov-{t}" / "lcov.info"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text((per or {}).get(t) or lcov_text(judge))
        j = (js or {}).get(t, json_text(judge))
        if j is not None:
            (p.parent / "branches.json").write_text(j)
    d = tmp_path / "private" / "delete.tsv"
    if not d.exists():
        d.write_text("".join(f"{t}\ts{k}\t0\n" for t in judge.TARGETS
                             for k in range(int(env_file()["HR25_FUZZ_DELETE_SEEDS"]))))
    judge.coverage(str(tmp_path), str(cc), patch or judge.SITEMAP_PATCH)
    got = {}
    for x in (tmp_path / "coverage.tsv").read_text().splitlines()[1:]:
        p = x.split("\t")
        got[tuple(p[:-1])] = p[-1]
    return got


def test_site_map_is_pinned_and_at_as_patch():
    judge = load(JUDGE, "j")
    assert env_file()["HR25_FUZZ_SITEMAP_SHA256"] == judge.sitemap_sha256()
    with open(os.path.join(HERE, "..", "build.env"), encoding="utf-8") as fh:
        assert f"HR25_PATCH_SHA256={judge.SITEMAP_PATCH}" in fh.read().replace("\r\n", "\n")
    # Every condition but cov-delete has sites; the rows' new contents
    # (design 3.3) are among them.
    rows = {s[0] for s in judge.SITES}
    assert rows == set(judge.CONDITIONS) - {"cov-delete"}
    names = {(s[0], s[1]) for s in judge.SITES}
    assert ("cov-causes", "transport_seq") in names and ("cov-not", "last-seg-length-check") in names
    assert {("cov-seq", n) for n in ("append", "retry-discarded-in-fragment", "retry-discarded-after-fin",
                                     "retry-check-both-ways")} <= names


def test_coverage_all_met(tmp_path):
    got = coverage_of(tmp_path)
    assert got[("site map",)] == "ok" and got[("cov-not sites reached",)] == "0"
    assert got[("retry-check branch entries",)] == "2"
    judge = load(JUDGE, "j")
    assert all(got[(r, t)] == "yes" for r in judge.CONDITIONS for t in judge.ROWS[r])


@pytest.mark.parametrize("site,row", [("transport_seq", "cov-causes"), ("keep", "cov-drop"),
                                      ("embedded-not-found", "cov-paths"), ("append", "cov-seq"),
                                      ("retry-check-both-ways", "cov-seq"), ("gap", "cov-tcp"),
                                      ("truncated", "cov-udp"), ("retry-discarded-after-fin", "cov-seq")])
def test_coverage_one_site_not_met(tmp_path, site, row):
    judge = load(JUDGE, "j")
    text, js = lcov_text(judge, skip={site}), json_text(judge, skip={site})
    got = coverage_of(tmp_path, judge, per={t: text for t in judge.TARGETS}, js={t: js for t in judge.TARGETS})
    for t in judge.ROWS[row]:
        assert got[(row, t)] == "no", (site, t)


def test_coverage_cov_not_reach_is_counted(tmp_path):
    judge = load(JUDGE, "j")
    text = lcov_text(judge, reach_not={"last-seg-length-check"})
    got = coverage_of(tmp_path, judge, per={"dnp3_tcp": text})
    assert got[("cov-not", "dnp3_tcp")] == "no" and got[("cov-not sites reached",)] == "1"


def test_coverage_site_map_not_reviewed_or_elsewhere_is_unknown(tmp_path):
    judge = load(JUDGE, "j")
    # Another patch's map.
    got = coverage_of(tmp_path / "a", judge, patch="0" * 64)
    assert got[("site map",)] == "does-not-resolve" and got[("cov-causes", "dnp3_tcp")] == "no"
    # A map edited after its review: its hash is not the pin.
    judge2 = load(JUDGE, "j2", ('("cov-causes", "magic", "hit", "DNP3_Base::HeaderCause", "return MAGIC;", 0, 335)',
                                '("cov-causes", "magic", "hit", "DNP3_Base::HeaderCause", "return MAGIC;", 0, 336)'))
    got = coverage_of(tmp_path / "b", judge2)
    assert got[("site map",)] == "not-reviewed"


def check_both_ways_false_arm(judge, tmp_path):
    """D6's N2 on #823: the both-ways check needs the false arm too (an
    identical repeat that is not a retry); with it alone not taken, cov-seq
    is not met."""
    js = json_text(judge, skip_false={"retry-check-both-ways"})
    got = coverage_of(tmp_path, judge, js={t: js for t in judge.TARGETS})
    for t in judge.ROWS["cov-seq"]:
        assert got[("cov-seq", t)] == "no", t


def test_coverage_both_ways_false_arm_not_met(tmp_path):
    check_both_ways_false_arm(load(JUDGE, "j"), tmp_path)


def test_coverage_both_ways_control_retry_arm_only_fails(tmp_path):
    judge = load(JUDGE, "hr25_judge_bw", ("        return m[0][2] > 0 and m[0][3] > 0", "        return m[0][2] > 0"))
    with pytest.raises(AssertionError):
        check_both_ways_false_arm(judge, tmp_path)


def check_branch_by_column(judge, tmp_path):
    """D1's ruling on D6's B2 on #823, option (i): the retry check is read
    from the entry at link_retry's column, whatever the entries' order (here
    it is third, after two entries that would read as not met); an entry
    that is ambiguous or absent, or no export, reads `unknown`."""
    got = coverage_of(tmp_path / "order", judge)
    assert all(got[("cov-seq", t)] == "yes" for t in judge.ROWS["cov-seq"]), got
    cases = {"ambiguous": json_text(judge, entries=[(0, 1, 1), (0, 1, 1)]),
             "absent": json_text(judge, entries=[(2, 1, 1)]),
             "no-export": None, "not-json": "{"}
    for name, js in cases.items():
        got = coverage_of(tmp_path / name, judge, js={t: js for t in judge.TARGETS})
        assert all(got[("cov-seq", t)] == "unknown" for t in judge.ROWS["cov-seq"]), (name, got)
        assert got[("retry-check branch entries",)] == ("4" if name == "ambiguous" else "0"), (name, got)


def test_coverage_retry_check_by_column(tmp_path):
    check_branch_by_column(load(JUDGE, "j"), tmp_path)


BY_COLUMN_CONTROLS = [
    # The judge at 3928c2a4 read the line's second pair: by index.
    ("by-index", ('    return [e for e in entries or () if col > 0 and e[0] == line and e[1] == col]',
                  '    return [e for e in entries or () if e[0] == line][1:2]')),
    ("ambiguous-read-first", ("        if entries is None or len(m) != 1:", "        if entries is None or not m:")),
    ("absent-read-no", ("        if entries is None or len(m) != 1:\n            return None",
                        "        if entries is None or len(m) != 1:\n            return False")),
]


@pytest.mark.parametrize("name,edit", BY_COLUMN_CONTROLS, ids=[c[0] for c in BY_COLUMN_CONTROLS])
def test_coverage_retry_check_by_column_control_fails(tmp_path, name, edit):
    judge = load(JUDGE, "hr25_judge_col_" + name.replace("-", "_"), edit)
    with pytest.raises(AssertionError):
        check_branch_by_column(judge, tmp_path)


def check_unknown_condition_in_summary(judge, f):
    """A condition that reads `unknown` makes the verdict `unknown`, and the
    table shows it as `unknown`."""
    run_judge(f)
    text = (f / "coverage.tsv").read_text().replace("cov-seq\tdnp3_udp\tyes", "cov-seq\tdnp3_udp\tunknown")
    (f / "coverage.tsv").write_text(text)
    out = summary_of(judge, f)
    assert "Verdict: **unknown**" in out and "| cov-seq | dnp3_udp | unknown |" in out, out


def test_summary_unknown_condition(tmp_path):
    check_unknown_condition_in_summary(load(JUDGE, "j"), tmp_path)


def test_summary_unknown_condition_control_fails(tmp_path):
    judge = load(JUDGE, "hr25_judge_uc", ('cov.get((r, t)) == "yes" for r', 'cov.get((r, t)) != "no" for r'))
    with pytest.raises(AssertionError):
        check_unknown_condition_in_summary(judge, tmp_path)


COV_CONTROLS = [
    ("more-read-as-hit", ('        return da.get(line, 0) > da.get(other, 0)', '        return da.get(line, 0) > 0'),
     "keep"),
    ("both-one-way", ("        return m[0][2] > 0 and m[0][3] > 0", "        return m[0][3] > 0"), "retry-check-both-ways"),
    ("any-source-file", ('cur = x[3:].endswith("analyzer/protocol/dnp3/DNP3.cc")', "cur = True"), "transport_seq"),
]


@pytest.mark.parametrize("name,edit,site", COV_CONTROLS, ids=[c[0] for c in COV_CONTROLS])
def test_coverage_control_fails(tmp_path, name, edit, site):
    judge = load(JUDGE, "hr25_judge_covctl", edit)
    text, js = lcov_text(judge, skip={site}), json_text(judge, skip={site})
    with pytest.raises(AssertionError):
        got = coverage_of(tmp_path, judge, per={t: text for t in judge.TARGETS}, js={t: js for t in judge.TARGETS})
        row = next(s[0] for s in judge.SITES if s[1] == site)
        assert got[(row, "dnp3_tcp")] == "no"


# --- The summary: verdicts, classes and disclosure -------------------------

TRACE = "==4242==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000011"
INPUT_B64 = "Base64: AVBLVAEFZAUAAAAAAAA="
INPUT_HEX = "0x1,0x50,0x4b,0x54,0x1,0x5,0x64,"
ART = "crash-0123456789abcdef0123456789abcdef01234567"


def campaign(f, b, t, rc=0, secs=1800, execs=12345, artifacts=(), stats=True):
    d = f / "private" / b / t
    (d / "artifacts").mkdir(parents=True)
    (d / "exit-code").write_text(f"{rc}\n")
    (d / "seconds").write_text(f"{secs}\n")
    stat = f"stat::number_of_executed_units: {execs}\n" if stats else ""
    (d / "log").write_text(f"INFO: Seed: 1\n{TRACE}\n{INPUT_HEX}\n{INPUT_B64}\n"
                           f"artifact_prefix='./'; Test unit written to ./{ART}\n{stat}stat::peak_rss_mb: 900\n")
    for a in artifacts:
        (d / "artifacts" / a).write_bytes(b"\x01PKT\x01\x05\x64secret-input")


def write_coverage(f, judge, all_yes=True, site="ok", reached=0):
    (f / "coverage.tsv").write_text("condition\ttarget\tmet\n" + "".join(
        f"{r}\t{t}\t{'yes' if all_yes else 'no'}\n" for r in judge.CONDITIONS for t in judge.ROWS[r])
        + f"site map\t{site}\ncov-not sites reached\t{reached}\n")


def run_judge(f, *rows, cov=True, cov_rc=None, bit7="ok", edit=None):
    """Campaigns; the bit-7 file; and with `cov` not None the coverage
    step's files: its conditions, and each target's coverage replay exit
    code (0 unless `cov_rc` names one, None for no exit-code file)."""
    judge = load(JUDGE, "hr25_judge_s", edit)
    for t in judge.TARGETS:
        for b in judge.BUILDS:
            spec = next((r for r in rows if r[:2] == (b, t)), None)
            campaign(f, b, t, **(spec[2] if spec else {}))
    if bit7 is not None:
        (f / "bit7").write_text(bit7 + "\n")
    if cov is not None:
        write_coverage(f, judge, all_yes=cov)
        for t in judge.TARGETS:
            rc = (cov_rc or {}).get(t, 0)
            d = f / "private" / f"cov-{t}"
            d.mkdir(parents=True, exist_ok=True)
            if rc is not None:
                (d / "exit-code").write_text(f"{rc}\n")
    return judge


def write_replay(f, *rows):
    (f / "private" / "replay.tsv").write_text("".join("\t".join(r) + "\n" for r in rows))


def summary_of(judge, f, capsys=None):
    import io
    buf = io.StringIO()
    old, sys.stdout = sys.stdout, buf
    try:
        judge.summary(str(f))
    finally:
        sys.stdout = old
    return buf.getvalue()


def check_no_leak(out):
    for leak in (TRACE, "AddressSanitizer", "heap-buffer-overflow", INPUT_B64, "AVBLVAEF", INPUT_HEX, ART,
                 "crash-", "secret-input", "peak_rss"):
        assert leak not in out, leak


def test_summary_pass_and_holds_no_input_trace_or_name(tmp_path):
    judge = run_judge(tmp_path)
    out = summary_of(judge, tmp_path)
    assert "Verdict: **pass**" in out and "| dnp3_udp | c2a | ran | 1800 | 12345 | 0 |" in out
    check_no_leak(out)
    f = tmp_path / "r"
    judge = run_judge(f, *[(b, t, {"rc": 77, "artifacts": (ART,)}) for t in judge.TARGETS for b in judge.BUILDS])
    write_replay(f, *[(t, b, "77", "77", "77") for t in judge.TARGETS for b in judge.BUILDS])
    check_no_leak(summary_of(judge, f))


LEAK_CONTROLS = [
    ("log-in-table", ('"-" if ex is None else str(ex)', 'open(os.path.join(d, "log")).read()')),
    ("artifact-names", ('f"{no_input}."', 'f"{no_input}." + " ".join(os.listdir(os.path.join(priv, "c2a", '
                                          '"dnp3_tcp", "artifacts")))')),
]


@pytest.mark.parametrize("name,edit", LEAK_CONTROLS, ids=[c[0] for c in LEAK_CONTROLS])
def test_summary_disclosure_control_fails(tmp_path, name, edit):
    # Against A only, so that the rows print.
    judge = run_judge(tmp_path, ("c2a", "dnp3_tcp", {"rc": 77, "artifacts": (ART,)}), edit=edit)
    write_replay(tmp_path, ("dnp3_tcp", "c2a", "0", "0", "77"))
    with pytest.raises(AssertionError):
        check_no_leak(summary_of(judge, tmp_path))


# One case per branch of deliverable 7: (campaign specs, replay rows, verdict, a line the summary holds).
REPORT = {"rc": 77, "secs": 1800, "artifacts": (ART,)}
BRANCHES = {
    "a-against-a": ([("c2a", "dnp3_tcp", REPORT)], [("dnp3_tcp", "c2a", "0", "0", "77")], "fail",
                    "- Against A (reproduces on C2A, not on C2): 1; of them, reproducing on C1p too (stock Zeek "
                    "9.0.1's source; held for the owner's disclosure decision): 0."),
    "a-against-a-and-stock": ([("c2a", "dnp3_tcp", REPORT)], [("dnp3_tcp", "c2a", "77", "0", "77")], "fail",
                              "- Against A (reproduces on C2A, not on C2): 1; of them, reproducing on C1p too "
                              "(stock Zeek 9.0.1's source; held for the owner's disclosure decision): 1."),
    "b-against-i": ([("c2", "dnp3_udp", REPORT)], [("dnp3_udp", "c2", "0", "77", "77")], "fail",
                    "also a finding against HR-23's patch): 1."),
    "b-against-i-not-a": ([("c2", "dnp3_udp", REPORT)], [("dnp3_udp", "c2", "0", "77", "0")], "fail",
                          "also a finding against HR-23's patch): 1."),
    "c-stock": ([("c1p", "dnp3_tcp", REPORT)], [("dnp3_tcp", "c1p", "77", "77", "77")], "pass",
                "disclosure decision): 1."),
    "c-stock-not-a": ([("c2", "dnp3_tcp", REPORT)], [("dnp3_tcp", "c2", "77", "77", "0")], "pass",
                      "- Reproduces on C1p and C2, not on C2A (held likewise): 1."),
    "c-c1p-only": ([("c1p", "dnp3_udp", REPORT)], [("dnp3_udp", "c1p", "77", "0", "0")], "pass",
                   "- Reproduces on C1p only (held likewise): 1."),
    "c-none": ([("c2a", "dnp3_udp", REPORT)], [("dnp3_udp", "c2a", "0", "0", "0")], "unknown",
               "(`unknown`, counted): 1."),
    "c-not-on-own": ([("c2a", "dnp3_udp", REPORT)], [("dnp3_udp", "c2a", "77", "77", "0")], "unknown",
                     "(`unknown`, counted): 1."),
    "e-early": ([("c2a", "dnp3_tcp", dict(REPORT, secs=40))], [("dnp3_tcp", "c2a", "77", "77", "77")], "unknown",
                "ended by a report before their time: 1;"),
    "no-input": ([("c1p", "dnp3_tcp", {"rc": 1})], [], "unknown", "reports that left no input: 1."),
    "not-replayed": ([("c2a", "dnp3_tcp", REPORT)], [], "unknown", "- Reports: 1; replayed alone on the three "
                                                                    "builds: 0;"),
}


def check_branch(judge, f, name):
    specs, replay, verdict, line = BRANCHES[name]
    run_judge(f, *specs)
    if replay:
        write_replay(f, *replay)
    out = summary_of(judge, f)
    assert f"Verdict: **{verdict}**" in out, (name, out)
    assert line in out, (name, out)
    check_no_leak(out)


@pytest.mark.parametrize("name", sorted(BRANCHES))
def test_summary_branch(tmp_path, name):
    check_branch(load(JUDGE, "j"), tmp_path, name)


BRANCH_CONTROLS = [
    ("a-against-a", ('    if r["c2a"] and not r["c2"]:\n        return "against-a"\n', "")),
    ("a-against-a-and-stock", ('                a_c1p += k == "against-a" and r["c1p"]\n', "")),
    ("b-against-i", ('classes["against-a"] or classes["against-i"] or reached', 'classes["against-a"] or reached')),
    ("c-stock", ('    if r["c1p"] and r["c2"] and r["c2a"]:\n        return "stock"\n', "")),
    ("c-stock-not-a", ('    if r["c1p"] and r["c2"]:\n        return "stock-not-a"\n', "")),
    ("c-not-on-own", ("    if not r[own]:\n", '    if not r["c2a"] and not r["c2"] and not r["c1p"]:\n')),
    ("e-early", ("unknown or early or cov_bad", "unknown or cov_bad")),
    ("no-input", ("classes[\"unknown\"] or no_input or", "classes[\"unknown\"] or")),
    ("not-replayed", ("or reached is None or replayed + no_input < total):", "or reached is None):")),
]


@pytest.mark.parametrize("name,edit", BRANCH_CONTROLS, ids=[c[0] for c in BRANCH_CONTROLS])
def test_summary_branch_control_fails(tmp_path, name, edit):
    judge = load(JUDGE, "hr25_judge_bc_" + name.replace("-", "_"), edit)
    with pytest.raises(AssertionError):
        check_branch(judge, tmp_path, name)


def check_early_bound(judge, f):
    # A campaign that stopped on a report at exactly its pinned time ran its
    # whole time; one second short of it ended early.
    pin = int(env_file()["HR25_FUZZ_SECONDS"])
    for secs, want in ((pin, 0), (pin - 1, 1)):
        g = f / str(secs)
        run_judge(g, ("c2a", "dnp3_tcp", dict(REPORT, secs=secs)))
        write_replay(g, ("dnp3_tcp", "c2a", "77", "77", "77"))
        assert f"ended by a report before their time: {want};" in summary_of(judge, g)


def test_summary_early_stop_bound(tmp_path):
    check_early_bound(load(JUDGE, "j"), tmp_path)


def test_summary_early_stop_control_off_by_one_fails(tmp_path):
    judge = load(JUDGE, "hr25_judge_eb", ("secs < seconds_pin", "secs <= seconds_pin"))
    with pytest.raises(AssertionError):
        check_early_bound(judge, tmp_path)


def check_cov_not_fails(judge, f):
    # (d): a cov-not site reached fails the run, with every campaign clean.
    run_judge(f)
    write_coverage(f, judge, reached=1)
    out = summary_of(judge, f)
    assert "Verdict: **fail**" in out and "`cov-not` sites reached: 1." in out


def test_summary_cov_not_reach_fails(tmp_path):
    check_cov_not_fails(load(JUDGE, "j"), tmp_path)


def test_summary_cov_not_control_fails(tmp_path):
    judge = load(JUDGE, "hr25_judge_cn", ('classes["against-i"] or reached:', 'classes["against-i"]:'))
    with pytest.raises(AssertionError):
        check_cov_not_fails(judge, tmp_path)


def check_site_map_unknown(judge, f):
    # (f): a site map not reviewed, or missing, gives unknown.
    for site in ("not-reviewed", "does-not-resolve", None):
        g = f / str(site)
        run_judge(g)
        if site is None:
            (g / "coverage.tsv").write_text((g / "coverage.tsv").read_text().replace("site map\tok\n", ""))
        else:
            write_coverage(g, judge, site=site)
        out = summary_of(judge, g)
        assert "Verdict: **unknown**" in out, site


def test_summary_site_map_not_reviewed_is_unknown(tmp_path):
    check_site_map_unknown(load(JUDGE, "j"), tmp_path)


def test_summary_site_map_control_fails(tmp_path):
    judge = load(JUDGE, "hr25_judge_sm", (' or site != "ok"', ""))
    with pytest.raises(AssertionError):
        check_site_map_unknown(judge, tmp_path)


def check_bit7_unknown(judge, f):
    # (g): a failed bit-7 check, or none, stops the job before any campaign;
    # its verdict is unknown, stated in its own line.
    # Every other file is that of a clean run, which would pass.
    for state, line in (("failed", "failed; no campaign ran."), (None, "did not run; no campaign ran.")):
        g = f / str(state)
        run_judge(g, bit7=state)
        out = summary_of(judge, g)
        assert "Verdict: **unknown**" in out and f"- Bit-7 check before the campaigns: {line}" in out, state


def test_summary_failed_bit7_is_unknown(tmp_path):
    check_bit7_unknown(load(JUDGE, "j"), tmp_path)


def test_summary_bit7_control_fails(tmp_path):
    judge = load(JUDGE, "hr25_judge_b7c", ('    if b7 != "ok":\n        verdict = "unknown"\n    elif', "    if"))
    with pytest.raises(AssertionError):
        check_bit7_unknown(judge, tmp_path)


def check_rows_withheld(judge, f):
    """The rows print only when every campaign has a result, every report
    was replayed on the three builds, and every report is against A; the
    coverage conditions only with the rows and every coverage replay at 0."""
    no_result = {"rc": 137, "secs": 95, "stats": False}
    cases = {
        "against-i": ([("c2", "dnp3_udp", REPORT)], [("dnp3_udp", "c2", "0", "77", "77")]),
        "stock": ([("c1p", "dnp3_tcp", REPORT)], [("dnp3_tcp", "c1p", "77", "77", "77")]),
        "stock-not-a": ([("c2", "dnp3_tcp", REPORT)], [("dnp3_tcp", "c2", "77", "77", "0")]),
        "c1p-only": ([("c1p", "dnp3_udp", REPORT)], [("dnp3_udp", "c1p", "77", "0", "0")]),
        "none": ([("c2a", "dnp3_udp", REPORT)], [("dnp3_udp", "c2a", "0", "0", "0")]),
        "not-replayed": ([("c2a", "dnp3_tcp", REPORT)], []),
        "killed": ([("c2a", "dnp3_tcp", no_result)], []),
        # D6's B1 on #823: against A, and on C1p too, so on stock Zeek's
        # source; not against A alone.
        "against-a-and-c1p": ([("c2a", "dnp3_tcp", REPORT)], [("dnp3_tcp", "c2a", "77", "0", "77")]),
        # D3's B2 on #823: clean campaigns, and a cov-delete seed that gave a
        # report on C2A on one target.
        "delete-report": ([], []),
    }
    for name, (specs, replay) in cases.items():
        g = f / name
        run_judge(g, *specs)
        if replay:
            write_replay(g, *replay)
        if name == "delete-report":
            (g / "private" / "delete.tsv").write_text("dnp3_tcp\ts0\t0\ndnp3_udp\ts0\t1\n")
        out = summary_of(judge, g)
        assert not [t for t in judge.TARGETS if t in out], (name, out)
        assert "| target | build |" not in out and "Each campaign's row is withheld" in out, name
        assert "| coverage condition" not in out and "The coverage conditions are withheld" in out, name
    g = f / "against-a"
    run_judge(g, ("c2a", "dnp3_udp", REPORT))
    write_replay(g, ("dnp3_udp", "c2a", "0", "0", "77"))
    out = summary_of(judge, g)
    assert "| dnp3_udp | c2a | ran |" in out and "| cov-seq | dnp3_tcp | yes |" in out and "withheld" not in out
    g = f / "cov-bad"
    run_judge(g, cov_rc={"dnp3_udp": 1})
    out = summary_of(judge, g)
    assert "| coverage condition" not in out and "Verdict: **unknown**" in out


def test_summary_withholds_rows_unless_every_report_is_against_a(tmp_path):
    check_rows_withheld(load(JUDGE, "j"), tmp_path)


ROWS_RULE = '    withheld = unknown or del_bad or replayed != total or classes["against-a"] - a_c1p != total\n'
WITHHELD_CONTROLS = [
    ("rows-always", ("    if withheld:\n", "    if False:\n")),
    ("against-term-dropped", (' or classes["against-a"] - a_c1p != total\n', "\n")),
    ("against-or-i", (ROWS_RULE, '    withheld = unknown or del_bad or replayed != total or '
                                 'classes["against-a"] + classes["against-i"] - a_c1p != total\n')),
    # D6's B1 on #823: the rule as it was, against A whatever C1p does.
    ("against-a-with-c1p", (ROWS_RULE, '    withheld = unknown or del_bad or replayed != total or '
                                       'classes["against-a"] != total\n')),
    # D3's B2 on #823: the cov-delete replays not counted.
    ("delete-reports-dropped", (ROWS_RULE, '    withheld = unknown or replayed != total or '
                                           'classes["against-a"] - a_c1p != total\n')),
    ("conditions-without-rows", ("    if cov_bad or withheld:\n", "    if cov_bad:\n")),
]


@pytest.mark.parametrize("name,edit", WITHHELD_CONTROLS, ids=[c[0] for c in WITHHELD_CONTROLS])
def test_summary_withheld_control_fails(tmp_path, name, edit):
    judge = load(JUDGE, "hr25_judge_wh_" + name.replace("-", "_"), edit)
    with pytest.raises(AssertionError):
        check_rows_withheld(judge, tmp_path)


# --- The script: disclosure, network, limits -------------------------------

def check_script(src):
    lines = src.split("\n")
    calls = [x for x in lines if re.search(r"\bfuzzer (c2a|leak|\$b|\$rb) ", x)]
    # campaign, replay, cov-delete replay, coverage, and lsan-control's two.
    assert len(calls) == 6, calls
    for x in calls:
        assert re.search(r'> "\$(d|priv)/[^"]*" 2>&1', x), x
    corpus = [x for x in calls if '/corpus"' in x]
    assert len(corpus) == 2
    for x in corpus:
        assert re.search(r'-artifact_prefix="\$d/[^"]*" ', x), x
    # D3's N2 on #823: libFuzzer writes a crashing input to its prefix even
    # when it runs one file, so every call names a prefix in the private
    # folder.
    for x in calls:
        assert re.search(r' -artifact_prefix="\$(d|priv)/[^"]*" ', x), x
    assert all(x.strip().startswith("d=$priv/") for x in lines if re.match(r"\s*d=", x))
    for x in lines:
        if x.lstrip().startswith("#"):
            continue
        assert not re.search(r'\b(cat|head|tail|sed|grep|less|tee|od|xxd|base64|strings)\b[^|]*'
                             r'("\$(priv|d)/|private)', x), x
    body = src[src.index("\nfuzzer() {"):]
    body = body[:body.index("\n}\n")]
    assert re.search(r"^\s*nonet env ZEEKPATH=", body, re.M)
    assert re.search(r'^    timeout -k "\$HR25_FUZZ_KILL_SECONDS" "\$fz_lim" \\\n    "\$f/\$fz_b/zeek-9\.0\.1/', body, re.M)
    for want in ('fuzzer $b $t $((HR25_FUZZ_SECONDS + HR25_FUZZ_PAD_SECONDS / 2)) -max_total_time=',
                 'fuzzer $rb $t "$HR25_FUZZ_RUN_LIMIT" -artifact_prefix="$priv/replay-" "$a" ',
                 'fuzzer c2a $t "$HR25_FUZZ_RUN_LIMIT" -artifact_prefix="$priv/replay-" "$f/seeds/$t/$sd" ',
                 'fuzzer c2a $t "$HR25_FUZZ_COVERAGE_LIMIT" -runs=0 '):
        assert sum(want in x for x in calls) == 1, want
    tool = 'timeout -k "$HR25_FUZZ_KILL_SECONDS" "$HR25_FUZZ_TOOL_LIMIT" \\\n               llvm-'
    assert src.count("      if ! { " + tool + "profdata-$V merge ") == 1
    assert src.count(" &&\n             " + tool + "cov-$V export ") == 1
    # The JSON export for the branch columns (D1's ruling on D6's B2 on
    # #823): under the tool limit, DNP3.cc only, into the private folder.
    assert src.count('      if ! timeout -k "$HR25_FUZZ_KILL_SECONDS" "$HR25_FUZZ_TOOL_LIMIT" \\\n'
                     '             llvm-cov-$V export -format=text ') == 1
    assert ('             "$s/src/analyzer/protocol/dnp3/DNP3.cc" > "$d/branches.json" 2>> "$d/tools.log"; then\n'
            '        rm -f "$d/branches.json"\n') in src
    assert ('  python3 -I "$here/hr25_judge.py" coverage "$f" "$s/src/analyzer/protocol/dnp3/DNP3.cc" '
            '"$HR25_PATCH_SHA256"\n  pad $((step0 + HR25_FUZZ_COVERAGE_PAD_SECONDS))\n') in src
    assert src.count("./configure") == 1 and '(cd "$s" && nonet env CC=clang-$V ' in src
    ninja = [x for x in lines if re.search(r"\bninja -C ", x)]
    assert ninja and all(x.lstrip().startswith("nonet env ") for x in ninja)
    assert re.search(r'\n  python3 -I "\$here/hr25_judge\.py" flags "\$s/build/build\.ninja" ', src)
    # The bit-7 check runs before any campaign and stops the job, and a
    # campaign refuses to run without it.
    assert '"$here/hr25-fuzz-harness.patch" \\\n    || fail "the bit-7 check failed; no campaign runs"' in src
    assert '[ "$(cat "$f/bit7" 2> /dev/null)" = ok ] || fail' in src
    # The smoke run's bit-1 control passes only through the judge's own mode,
    # which needs refusals from Zeek's corpus (D6's N3 on #823).
    assert ('  python3 -I "$here/hr25_judge.py" bit7-control "$f/bit7-control" "$f/seeds" "$f/caps/resync" '
            '"$f/bit1-harness.patch" \\\n    || fail "bit7-control: ') in src
    # The patches, in their order, per build.
    assert "case $b in c2|c2a|leak) patch" in src and "case $b in c2a|leak) patch" in src


def test_script_sends_every_run_to_a_private_file():
    check_script(read(SCRIPT))


SCRIPT_CONTROLS = [
    ("campaign-to-the-job-log", ('"$d/corpus" > "$d/log" 2>&1 || rc=$?', '"$d/corpus" || rc=$?')),
    ("replay-log-printed", ('  rm -f "$priv/replay.log"', '  cat "$priv/replay.log"')),
    ("private-by-another-path", ('  rm -f "$priv/replay.log"', '  cat "$f/private/replay.log"')),
    ("campaign-no-artifact-prefix", (' -artifact_prefix="$d/artifacts/" ', ' ')),
    ("coverage-outside-private", ("d=$priv/cov-$t", "d=$f/cov-$t")),
    ("fuzzer-with-network", ("  nonet env ZEEKPATH=", "  env ZEEKPATH=")),
    ("configure-with-network", ('(cd "$s" && nonet env CC=', '(cd "$s" && env CC=')),
    ("no-flags-check", ('python3 -I "$here/hr25_judge.py" flags', 'true')),
    ("fuzzer-without-timeout", ('    timeout -k "$HR25_FUZZ_KILL_SECONDS" "$fz_lim" \\\n', "")),
    ("campaign-limit-seconds", ("$((HR25_FUZZ_SECONDS + HR25_FUZZ_PAD_SECONDS / 2))", "$((HR25_FUZZ_SECONDS))")),
    ("replay-limit-coverage", ('fuzzer $rb $t "$HR25_FUZZ_RUN_LIMIT"', 'fuzzer $rb $t "$HR25_FUZZ_COVERAGE_LIMIT"')),
    ("pad-above-the-judge",
     ('  python3 -I "$here/hr25_judge.py" coverage "$f" "$s/src/analyzer/protocol/dnp3/DNP3.cc" "$HR25_PATCH_SHA256"\n'
      '  pad $((step0 + HR25_FUZZ_COVERAGE_PAD_SECONDS))\n',
      '  pad $((step0 + HR25_FUZZ_COVERAGE_PAD_SECONDS))\n'
      '  python3 -I "$here/hr25_judge.py" coverage "$f" "$s/src/analyzer/protocol/dnp3/DNP3.cc" "$HR25_PATCH_SHA256"\n')),
    ("bit7-not-stopping", ('    || fail "the bit-7 check failed; no campaign runs"', '    || true')),
    ("replay-default-prefix", (' -artifact_prefix="$priv/replay-" "$a" ', ' "$a" ')),
    ("delete-default-prefix", (' -artifact_prefix="$priv/replay-" "$f/seeds/$t/$sd" ', ' "$f/seeds/$t/$sd" ')),
    ("lsan-default-prefix", (' -detect_leaks=0 -artifact_prefix="$priv/lsan-" ', ' -detect_leaks=0 ')),
    ("json-export-unbounded", ('      if ! timeout -k "$HR25_FUZZ_KILL_SECONDS" "$HR25_FUZZ_TOOL_LIMIT" \\\n'
                               '             llvm-cov-$V export -format=text', '      if ! llvm-cov-$V export -format=text')),
    ("json-export-every-file", (' \\\n             "$s/src/analyzer/protocol/dnp3/DNP3.cc" > "$d/branches.json"',
                                ' > "$d/branches.json"')),
    ("bit7-control-any-refusal", ('hr25_judge.py" bit7-control "$f/bit7-control"', 'hr25_judge.py" bit7 "$f/bit7-control"')),
    ("campaign-without-bit7", ('  [ "$(cat "$f/bit7" 2> /dev/null)" = ok ] || fail "the bit-7 check has not passed"\n',
                               "")),
]


@pytest.mark.parametrize("name,edit", SCRIPT_CONTROLS, ids=[c[0] for c in SCRIPT_CONTROLS])
def test_script_control_fails(name, edit):
    src = read(SCRIPT)
    assert src.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check_script(src.replace(*edit))


# --- The workflow ----------------------------------------------------------

def check_workflow(wf):
    assert "upload-artifact" not in wf and "actions/cache" not in wf
    assert re.search(r"^on:\n  workflow_dispatch:\npermissions:", wf, re.M)  # dispatch only, no input
    assert "pull_request" not in wf and "push:" not in wf and "schedule:" not in wf and "inputs:" not in wf
    assert "private" not in wf
    assert re.search(r"^permissions:\n  contents: read\njobs:", wf, re.M)
    uses = re.findall(r"uses: (\S+)", wf)
    assert uses and all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in uses), uses
    # One job, so that no step and no job's conclusion shows a target.
    assert len(re.findall(r"^  [\w-]+:\n    runs-on:", wf, re.M)) == 1
    assert wf.count("campaign \"$RUNNER_TEMP/hr25-fuzz\" ") == 2
    assert "hr25-fuzz" in wf and "fuzz/fuzz.sh" not in wf


def test_workflow_uploads_nothing_and_is_dispatch_only():
    check_workflow(read(WORKFLOW))


WORKFLOW_CONTROLS = [
    ("upload-artifact", ("      - name: Summary and verdict\n",
                         "      - uses: actions/upload-artifact@v4\n        with:\n          path: x\n"
                         "      - name: Summary and verdict\n")),
    ("push-trigger", ("on:\n  workflow_dispatch:\n", "on:\n  workflow_dispatch:\n  push:\n")),
    ("an-input", ("  workflow_dispatch:\n", "  workflow_dispatch:\n    inputs:\n      t:\n        type: string\n")),
    ("contents-write", ("  contents: read\n", "  contents: write\n")),
    ("action-by-tag", ("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@v7")),
    ("a-job-per-target", ("      - name: dnp3_udp, 30 minutes on each build\n",
                          "  udp:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: dnp3_udp, 30 minutes on each build\n")),
]


@pytest.mark.parametrize("name,edit", WORKFLOW_CONTROLS, ids=[c[0] for c in WORKFLOW_CONTROLS])
def test_workflow_control_fails(name, edit):
    wf = read(WORKFLOW)
    assert wf.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check_workflow(wf.replace(*edit))


def check_smoke_workflow(wf):
    """D1's ruling 7253799891 on #823: the temporary smoke workflow runs on
    a push to smoke/hr25-b3 only, and is held to the campaign's disclosure
    rule (D3)."""
    assert "upload-artifact" not in wf and "actions/cache" not in wf
    assert re.search(r"^on:\n  push:\n    branches:\n      - smoke/hr25-b3\npermissions:", wf, re.M)
    for trigger in ("pull_request", "workflow_dispatch", "schedule:", "inputs:", "tags:", "workflow_run",
                    "branches-ignore"):
        assert trigger not in wf, trigger
    assert "private" not in wf and "secrets." not in wf and "GITHUB_TOKEN" not in wf
    assert re.search(r"^permissions:\n  contents: read\njobs:", wf, re.M)
    uses = re.findall(r"uses: (\S+)", wf)
    assert uses and all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in uses), uses
    assert len(re.findall(r"^  [\w-]+:\n    runs-on:", wf, re.M)) == 1
    assert wf.count("campaign \"$RUNNER_TEMP/hr25-fuzz\" ") == 2
    # Only the summary prints results; every other step runs the script.
    runs = re.findall(r"^        run: (.*)$", wf, re.M)
    assert all(r.startswith('sh "$FUZZ" ') or r == "|" for r in runs), runs


def test_smoke_workflow_runs_on_its_branch_only_and_uploads_nothing():
    check_smoke_workflow(read(SMOKE))


SMOKE_CONTROLS = [
    ("upload-artifact", ("      - name: Summary (smoke)\n",
                         "      - uses: actions/upload-artifact@v4\n        with:\n          path: x\n"
                         "      - name: Summary (smoke)\n")),
    ("pr-branch", ("      - smoke/hr25-b3\n", "      - agent/telemetry-hr25-b3\n")),
    ("any-branch", ("    branches:\n      - smoke/hr25-b3\n", "")),
    ("pull-request", ("on:\n  push:\n", "on:\n  pull_request:\n  push:\n")),
    ("dispatch", ("on:\n  push:\n", "on:\n  workflow_dispatch:\n  push:\n")),
    ("contents-write", ("  contents: read\n", "  contents: write\n")),
    ("a-secret", ("        run: sh \"$FUZZ\" replay ", "        env:\n          K: ${{ secrets.K }}\n"
                                                    "        run: sh \"$FUZZ\" replay ")),
    ("action-by-tag", ("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@v7")),
    ("a-job-per-target", ("      - name: dnp3_udp, smoke\n",
                          "  udp:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: dnp3_udp, smoke\n")),
    ("log-printed", ("        run: sh \"$FUZZ\" lsan-control ", "        run: cat \"$RUNNER_TEMP/hr25-fuzz/fuzz/x\"; sh "
                                                                "\"$FUZZ\" lsan-control ")),
]


@pytest.mark.parametrize("name,edit", SMOKE_CONTROLS, ids=[c[0] for c in SMOKE_CONTROLS])
def test_smoke_workflow_control_fails(name, edit):
    wf = read(SMOKE)
    assert wf.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check_smoke_workflow(wf.replace(*edit))


# --- The pads and the job's time -------------------------------------------

def check_time(env, wf):
    """Each pad exceeds what the runs in its step can take (HR-23's rule),
    and the job's steps fit timeout-minutes, which is below GitHub's 360."""
    v = {k: int(x) for k, x in env.items() if x.isdigit()}
    overrun = 10 + 1.5 * v["HR25_FUZZ_TIMEOUT"] + 1
    kill = v["HR25_FUZZ_KILL_SECONDS"]
    assert v["HR25_FUZZ_PAD_SECONDS"] // 2 > overrun
    assert v["HR25_FUZZ_PAD_SECONDS"] - v["HR25_FUZZ_PAD_SECONDS"] // 2 > kill + 30
    assert v["HR25_FUZZ_RUN_LIMIT"] > overrun
    # At most one input per campaign (2 targets x 3 builds), each on 3
    # builds, and the cov-delete seeds of both targets on C2A.
    replays = 2 * 3 * 3 + 2 * v["HR25_FUZZ_DELETE_SEEDS"]
    # D3's N1 on #823: strictly above the bound, by at least the margin for
    # what no limit bounds (sudo, unshare and setpriv per run, the
    # delete-seeds calls, the coverage judge), which is itself at least 60 s.
    margin = v["HR25_FUZZ_PAD_MARGIN_SECONDS"]
    assert margin >= 60
    for pad, bound in ((v["HR25_FUZZ_REPLAY_PAD_SECONDS"], replays * (v["HR25_FUZZ_RUN_LIMIT"] + kill)),
                       (v["HR25_FUZZ_COVERAGE_PAD_SECONDS"], 2 * (v["HR25_FUZZ_COVERAGE_LIMIT"] + kill + 3 * (
                           v["HR25_FUZZ_TOOL_LIMIT"] + kill)))):
        assert pad > bound and pad - bound >= margin, (pad, bound, margin)
    minutes = (v["HR25_FUZZ_BUILD_MINUTES"] + v["HR25_FUZZ_SETUP_MINUTES"]
               + (2 * (v["HR25_FUZZ_SECONDS"] + v["HR25_FUZZ_PAD_SECONDS"]) + v["HR25_FUZZ_REPLAY_PAD_SECONDS"]
                  + v["HR25_FUZZ_COVERAGE_PAD_SECONDS"]) / 60)
    limit = int(re.search(r"^    timeout-minutes: (\d+)$", wf, re.M).group(1))
    assert minutes < limit < 360, (minutes, limit)
    return minutes


def test_pads_and_the_job_fit_360_minutes():
    assert check_time(env_file(), read(WORKFLOW)) < 310


TIME_CONTROLS = [("pad-below-the-overrun", "HR25_FUZZ_PAD_SECONDS", "40"),
                 # D3's N1: the pads as they were, equal to their bounds.
                 ("replay-pad-at-its-bound", "HR25_FUZZ_REPLAY_PAD_SECONDS", "2100"),
                 ("coverage-pad-at-its-bound", "HR25_FUZZ_COVERAGE_PAD_SECONDS", "3080"),
                 # The pad before the JSON export (D1's ruling on D6's B2).
                 ("coverage-pad-for-two-tools", "HR25_FUZZ_COVERAGE_PAD_SECONDS", "2580"),
                 ("no-margin", "HR25_FUZZ_PAD_MARGIN_SECONDS", "0"),
                 ("replay-pad-for-two-builds", "HR25_FUZZ_REPLAY_PAD_SECONDS", "1260"),
                 ("coverage-pad-short", "HR25_FUZZ_COVERAGE_PAD_SECONDS", "600"),
                 ("builds-longer", "HR25_FUZZ_BUILD_MINUTES", "200")]


@pytest.mark.parametrize("name,key,value", TIME_CONTROLS, ids=[c[0] for c in TIME_CONTROLS])
def test_time_control_fails(name, key, value):
    with pytest.raises(AssertionError):
        check_time(dict(env_file(), **{key: value}), read(WORKFLOW))


def test_time_control_timeout_at_360_fails():
    with pytest.raises(AssertionError):
        check_time(env_file(), read(WORKFLOW).replace("timeout-minutes: 340", "timeout-minutes: 360"))


# --- The script's steps, run with stand-in tools ---------------------------

def step_rig(src, tmp_path, fuzzer_body, env=None, python3_body="exit 0"):
    """A WORK folder with fake fuzzers of the three builds (and of the
    fuzz-lsan control's) and both targets, one seed each, a passed bit-7
    check, and stand-ins on PATH: `date` reads a clock file, `sleep` prints
    its argument and refuses a negative one, `sudo`, `unshare` and `setpriv`
    run the command, `python3` runs python3_body (by default it does
    nothing)."""
    work, clock, bin_ = tmp_path / "w", tmp_path / "clock", tmp_path / "bin"
    f = work / "fuzz"
    clock.write_text("1000\n")
    bin_.mkdir()

    def tool(path, body):
        path.write_text("#!/bin/sh\n" + body + "\n", newline="\n")
        path.chmod(0o755)

    drop = 'while [ "$1" != "--" ]; do shift; done\nshift\nexec "$@"'
    tool(bin_ / "unshare", drop)
    tool(bin_ / "setpriv", drop)
    tool(bin_ / "sudo", 'shift\nexec "$@"')
    tool(bin_ / "date", f"cat '{clock.as_posix()}'")
    tool(bin_ / "python3", python3_body)
    tool(bin_ / "sleep", 'case $1 in -*) echo "negative sleep $1" >&2; exit 1 ;; esac\necho "slept $1"')
    for b in ("c1p", "c2", "c2a", "leak"):
        d = f / b / "zeek-9.0.1" / "build" / "src" / "fuzzers"
        d.mkdir(parents=True)
        for t in ("dnp3_tcp", "dnp3_udp"):
            tool(d / f"zeek-{t}-fuzzer", fuzzer_body.replace("CLOCK", clock.as_posix()))
        (f / b / "zeekpath").write_text("/nonexistent")
        (f / b / "sharedlib").write_text("lib.so\n")
    for t in ("dnp3_tcp", "dnp3_udp"):
        (f / "seeds" / t).mkdir(parents=True)
        (f / "seeds" / t / "s1").write_bytes(b"x")
    (f / "bit7").write_text("ok\n")
    script = tmp_path / "fuzz" / "hr25_fuzz.sh"
    script.parent.mkdir()
    script.write_text(src, newline="\n")
    text = read(ENVF)
    for k, v in (env or {}).items():
        text, n = re.subn(rf"^{k}=\S*$", f"{k}={v}", text, flags=re.M)
        assert n == 1, k
    (script.parent / "hr25_fuzz.env").write_text(text, newline="\n")
    (tmp_path / "build.env").write_text("HR25_PATCH_SHA256=x\n")
    run_env = dict(os.environ, PATH=bin_.as_posix() + os.pathsep + os.environ["PATH"])

    def run(mode, *args, timeout=30):
        with open(tmp_path / "out", "w") as out, open(tmp_path / "err", "w") as err:
            rc = subprocess.run(["sh", script.as_posix(), mode, work.as_posix(), *args], stdout=out, stderr=err,
                                env=run_env, timeout=timeout).returncode
        return rc, (tmp_path / "out").read_text(), (tmp_path / "err").read_text()
    return run, work


def check_campaign_pad(src, tmp_path):
    e = env_file()
    run, work = step_rig(src, tmp_path, "echo 1040 > 'CLOCK'")
    rc, out, err = run("campaign", "dnp3_tcp")
    assert rc == 0, err
    assert out == (f"slept {int(e['HR25_FUZZ_SECONDS']) + int(e['HR25_FUZZ_PAD_SECONDS']) - 40}\n"
                   "hr25_fuzz.sh: campaign dnp3_tcp done on the three builds\n"), out
    for b in ("c1p", "c2", "c2a"):
        rc_file = work / "fuzz" / "private" / b / "dnp3_tcp" / "exit-code"
        assert rc_file.exists() and rc_file.read_text().strip() == "0", b


def check_campaign_overrun(src, tmp_path):
    # The fuzzers end past the pad: the step does not sleep, prints its line
    # and exits 0, so the later steps run.
    e = env_file()
    end = 1000 + int(e["HR25_FUZZ_SECONDS"]) + int(e["HR25_FUZZ_PAD_SECONDS"]) + 100
    run, _ = step_rig(src, tmp_path, f"echo {end} > 'CLOCK'")
    rc, out, err = run("campaign", "dnp3_tcp")
    assert rc == 0, err
    assert out == "hr25_fuzz.sh: campaign dnp3_tcp done on the three builds\n", out


def check_replay_pad(src, tmp_path):
    e = env_file()
    run, work = step_rig(src, tmp_path, 'echo $(($(cat CLOCK) + 30)) > CLOCK')
    art = work / "fuzz" / "private" / "c2" / "dnp3_tcp" / "artifacts"
    art.mkdir(parents=True)
    (art / "crash-a").write_bytes(b"x")
    rc, out, err = run("replay")
    assert rc == 0, err
    assert out == f"slept {int(e['HR25_FUZZ_REPLAY_PAD_SECONDS']) - 90}\nhr25_fuzz.sh: replay done\n", out


def check_coverage_pad(src, tmp_path):
    e = env_file()
    run, work = step_rig(src, tmp_path, 'echo $(($(cat CLOCK) + 5)) > CLOCK')
    for t in ("dnp3_tcp", "dnp3_udp"):
        (work / "fuzz" / "private" / "c2a" / t / "corpus").mkdir(parents=True)
    rc, out, err = run("coverage")
    assert rc == 0, err
    assert out == f"slept {int(e['HR25_FUZZ_COVERAGE_PAD_SECONDS']) - 10}\nhr25_fuzz.sh: coverage done\n", out


needs_sh = pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")


@needs_sh
@pytest.mark.parametrize("check", [check_campaign_pad, check_campaign_overrun, check_replay_pad, check_coverage_pad],
                         ids=["campaign", "campaign-overrun", "replay", "coverage"])
def test_script_step_pads_from_its_start(tmp_path, check):
    check(read(SCRIPT), tmp_path)


PAD_CONTROLS = [
    ("campaign-from-the-end", check_campaign_pad,
     ("  pad $((step0 + HR25_FUZZ_SECONDS", "  pad $(($(date +%s) + HR25_FUZZ_SECONDS")),
    ("replay-no-pad", check_replay_pad, ("  pad $((step0 + HR25_FUZZ_REPLAY_PAD_SECONDS))\n", "")),
    ("coverage-no-pad", check_coverage_pad, ("  pad $((step0 + HR25_FUZZ_COVERAGE_PAD_SECONDS))\n", "")),
    ("campaign-two-builds", check_campaign_pad, ('BUILDS="c1p c2 c2a"', 'BUILDS="c1p c2"')),
    ("overrun-no-guard", check_campaign_overrun, ('  [ "$left" -le 0 ] || sleep "$left"', '  sleep "$left"')),
]


@needs_sh
@pytest.mark.parametrize("name,check,edit", PAD_CONTROLS, ids=[c[0] for c in PAD_CONTROLS])
def test_script_pad_control_fails(tmp_path, name, check, edit):
    src = read(SCRIPT)
    assert src.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check(src.replace(*edit), tmp_path)


needs_timeout = pytest.mark.skipif(
    not (shutil.which("sh") and subprocess.run(["sh", "-c", "command -v timeout && test -x /usr/bin/sleep"],
                                               capture_output=True).returncode == 0),
    reason="needs sh, timeout and /usr/bin/sleep")


def check_hung_fuzzer_stopped(src, tmp_path):
    run, work = step_rig(src, tmp_path, "exec /usr/bin/sleep 12",
                         env={"HR25_FUZZ_SECONDS": 1, "HR25_FUZZ_PAD_SECONDS": 4, "HR25_FUZZ_KILL_SECONDS": 1})
    try:
        rc, out, err = run("campaign", "dnp3_udp", timeout=9)
    except subprocess.TimeoutExpired:
        raise AssertionError("the hung fuzzer was not stopped")
    assert rc == 0, err
    for b in ("c1p", "c2", "c2a"):
        assert (work / "fuzz" / "private" / b / "dnp3_udp" / "exit-code").read_text().strip() == "124", b


@needs_timeout
def test_script_hung_fuzzer_is_stopped_below_the_pad(tmp_path):
    check_hung_fuzzer_stopped(read(SCRIPT), tmp_path)


@needs_timeout
def test_script_hung_fuzzer_control_no_timeout_fails(tmp_path):
    src = read(SCRIPT).replace('    timeout -k "$HR25_FUZZ_KILL_SECONDS" "$fz_lim" \\\n', "")
    with pytest.raises(AssertionError):
        check_hung_fuzzer_stopped(src, tmp_path)


def check_lsan_control_sums(src, tmp_path):
    """D3's B1 on #823: lsan-control prints its counts summed over both
    targets, so no printed line names a target, here with a fuzzer that
    reports on one target only."""
    run, _ = step_rig(src, tmp_path, 'case $0 in *dnp3_tcp*) exit 1 ;; esac\nexit 0',
                      python3_body='[ "$3" = delete-seeds ] && echo s1\nexit 0')
    rc, out, err = run("lsan-control")
    assert rc == 0, err
    for t in ("dnp3_tcp", "dnp3_udp"):
        assert t not in out and t not in err, (out, err)
    assert out == ("hr25_fuzz.sh: lsan-control, both targets: 2 seeds; reported under HR-25's options: 1; "
                   "with detect_leaks=0: 1\n"), out


@needs_sh
def test_script_lsan_control_prints_sums_only(tmp_path):
    check_lsan_control_sums(read(SCRIPT), tmp_path)


@needs_sh
def test_script_lsan_control_per_target_control_fails(tmp_path):
    # The control: the per-target line as it was at 456e6ae1.
    src = read(SCRIPT).replace(
        '      [ $rc = 0 ] || off=$((off + 1))\n    done\n  done\n',
        '      [ $rc = 0 ] || off=$((off + 1))\n    done\n'
        '    echo "hr25_fuzz.sh: lsan-control $t: $n seeds; reported under HR-25\'s options: $own; with '
        'detect_leaks=0: $off"\n  done\n')
    assert src != read(SCRIPT)
    with pytest.raises(AssertionError):
        check_lsan_control_sums(src, tmp_path)


# --- The pins move together ------------------------------------------------

def check_pins(env):
    """Design section 5, as amended: HR-25's harness, mutator and seed
    converter pins are their files' hashes, LF-normalized."""
    for key, path in (("HR25_FUZZ_HARNESS_SHA256", HARNESS), ("HR25_FUZZ_MUTATOR_SHA256", MUTATOR),
                      ("HR25_FUZZ_SEEDS_SHA256", SEEDS)):
        assert env[key] == sha(read(path)), key
    assert re.fullmatch(r"[0-9a-f]{64}", env["HR25_FUZZ_CORPUS_SHA256"])
    assert env["HR25_FUZZ_CORPUS_SHA256"] != "0" * 64


def test_hr25_pins_are_their_files():
    check_pins(env_file())


def test_hr25_pins_control_one_kept_fails():
    with pytest.raises(AssertionError):
        check_pins(dict(env_file(), HR25_FUZZ_MUTATOR_SHA256=sha(read(os.path.join(HERE, "hr23-crc-mutator.cc")))))
