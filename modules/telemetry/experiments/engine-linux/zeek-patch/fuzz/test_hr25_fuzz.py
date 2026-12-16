"""HR-25's sanitizer fuzz run (D4, brief HR25-B3): unit tests of the mutator
(hr25-mutator.cc), the harness patch's gap flag, the seed conversion
(hr25_seeds.py), the bit-7 check, the coverage judge and site map, the
summary and its verdicts, the campaigns' counts and lsan-control
(hr25_judge.py), the build tar and its hand-over (hr25_build.py), the script
and the workflows' two jobs (hr25_fuzz.sh, d4-zeek-dnp3-hr25-fuzz.yml,
its smoke and the smoke's fuzz job on an earlier run's archives), each job's time, the settings against the fuzz- rows, and
HR-23's fuzz files left as on `main`.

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
import io
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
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
REUSE = os.path.join(ROOT, ".github", "workflows", "d4-zeek-dnp3-hr25-fuzz-smoke-reuse.yml")
CXX = next((c for c in ("c++", "clang++", "g++") if shutil.which(c)), None)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read().replace("\r\n", "\n")


def load(path, name, edit=None):
    """A module from a source file, after an optional (old, new) edit, or a
    list of them."""
    src = read(path)
    for e in (edit if isinstance(edit, list) else [edit] if edit else []):
        assert src.count(e[0]) == 1, e[0]
        src = src.replace(*e)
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


def remake_lcov(judge, ran):
    """An lcov of DNP3.cc whose remake site (cov-drop's `remake`) ran or
    not, and some other line ran."""
    line = next(s[6] for s in judge.SITES if s[1] == "remake")
    return (f"SF:/w/c2a/zeek-9.0.1/src/analyzer/protocol/dnp3/DNP3.cc\nDA:{line},{3 if ran else 0}\n"
            f"DA:{line - 4},5\nend_of_record\nSF:/w/c2a/zeek-9.0.1/src/Conn.cc\nDA:{line},9\nend_of_record\n")


def coverage_of(tmp_path, judge=None, per=None, patch=None, edit=None, js=None, no_delete=()):
    """The coverage step's table. `js` maps a target to its JSON export's
    text, or to None for no file; by default every `both` site is met. The
    cov-delete replays' merged lcov of each target reaches the remake site,
    unless already written, or the target is in `no_delete` (no file)."""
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
    for t in judge.TARGETS:
        p = tmp_path / "private" / f"del-{t}" / "lcov.info"
        if not p.exists() and t not in no_delete:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(remake_lcov(judge, True))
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


def campaign(f, b, t, rc=0, secs=1800, execs=12345, artifacts=(), stats=True, inited=40, leak_off=False):
    """One campaign's private files; `inited` is the second at which its
    INITED line showed (None: never), `leak_off` whether libFuzzer turned
    off its leak check."""
    d = f / "private" / b / t
    (d / "artifacts").mkdir(parents=True)
    (d / "exit-code").write_text(f"{rc}\n")
    (d / "seconds").write_text(f"{secs}\n")
    stat = f"stat::number_of_executed_units: {execs}\n" if stats else ""
    init = "#1622\tINITED cov: 900 ft: 1800 corp: 1622/80Kb exec/s: 9 rss: 600Mb\n" if inited is not None else ""
    off = "INFO: libFuzzer disabled leak detection after every mutation.\n" if leak_off else ""
    (d / "log").write_text(f"INFO: Seed: 1\n{init}{off}{TRACE}\n{INPUT_HEX}\n{INPUT_B64}\n"
                           f"artifact_prefix='./'; Test unit written to ./{ART}\n{stat}stat::peak_rss_mb: 900\n")
    if inited is not None:
        (d / "inited").write_text(f"{inited}\n")
    for a in artifacts:
        (d / "artifacts" / a).write_bytes(b"\x01PKT\x01\x05\x64secret-input")


def write_coverage(f, judge, all_yes=True, site="ok", reached=0):
    (f / "coverage.tsv").write_text("condition\ttarget\tmet\n" + "".join(
        f"{r}\t{t}\t{'yes' if all_yes else 'no'}\n" for r in judge.CONDITIONS for t in judge.ROWS[r])
        + f"site map\t{site}\ncov-not sites reached\t{reached}\n")


def run_judge(f, *rows, cov=True, cov_rc=None, bit7="ok", edit=None, handover="ok", oom="0"):
    """Campaigns; the hand-over and bit-7 files; each campaign step's OOM
    count; and with `cov` not None the coverage step's files: its
    conditions, and each target's coverage replay exit code (0 unless
    `cov_rc` names one, None for no exit-code file)."""
    judge = load(JUDGE, "hr25_judge_s", edit)
    for t in judge.TARGETS:
        for b in judge.BUILDS:
            spec = next((r for r in rows if r[:2] == (b, t)), None)
            campaign(f, b, t, **(spec[2] if spec else {}))
        if oom is not None:
            (f / "private" / f"oom-{t}").write_text(oom + "\n")
    if handover is not None:
        (f / "handover-build").write_text(handover + "\n")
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
# A held class reads `unknown`, not `pass`: a report leaves the seed-pass condition not shown (D3's B2 on #823).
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
    "c-stock": ([("c1p", "dnp3_tcp", REPORT)], [("dnp3_tcp", "c1p", "77", "77", "77")], "unknown",
                "disclosure decision): 1."),
    "c-stock-not-a": ([("c2", "dnp3_tcp", REPORT)], [("dnp3_tcp", "c2", "77", "77", "0")], "unknown",
                      "- Reproduces on C1p and C2, not on C2A (held likewise): 1."),
    "c-c1p-only": ([("c1p", "dnp3_udp", REPORT)], [("dnp3_udp", "c1p", "77", "0", "0")], "unknown",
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


# These three cases leave a report, which reads `unknown` by itself (D3's B2 on #823); their controls drop that
# term too, so each shows its own term still decides.
OWN_REPORT_OFF = ("(seed_over or own_report)", "seed_over")
BRANCH_CONTROLS = [
    ("a-against-a", ('    if r["c2a"] and not r["c2"]:\n        return "against-a"\n', "")),
    ("a-against-a-and-stock", ('                a_c1p += k == "against-a" and r["c1p"]\n', "")),
    ("b-against-i", ('classes["against-a"] or classes["against-i"] or reached', 'classes["against-a"] or reached')),
    ("c-stock", ('    if r["c1p"] and r["c2"] and r["c2a"]:\n        return "stock"\n', "")),
    ("c-stock-not-a", ('    if r["c1p"] and r["c2"]:\n        return "stock-not-a"\n', "")),
    ("c-not-on-own", ("    if not r[own]:\n", '    if not r["c2a"] and not r["c2"] and not r["c1p"]:\n')),
    ("e-early", [("unknown or early or cov_bad", "unknown or cov_bad"), OWN_REPORT_OFF]),
    ("no-input", [("classes[\"unknown\"] or no_input or", "classes[\"unknown\"] or"), OWN_REPORT_OFF]),
    ("not-replayed", [("or replayed + no_input < total or (seed_over", "or (seed_over"), OWN_REPORT_OFF]),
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
    judge = load(JUDGE, "hr25_judge_b7c", ('    if not hand_ok or b7 != "ok":\n', '    if not hand_ok:\n'))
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
    assert "| dnp3_udp | c2a | ran |" in out and "| cov-seq | dnp3_tcp | yes |" in out
    assert "row is withheld" not in out and "conditions are withheld" not in out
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
    # campaign, replay, cov-delete replay, coverage, and lsan-control's four
    # (C2A's reach, and the leak build's three legs).
    assert len(calls) == 8, calls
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
                 'fuzzer c2a $t "$HR25_FUZZ_COVERAGE_LIMIT" -runs=0 ',
                 'fuzzer c2a $t "$HR25_FUZZ_RUN_LIMIT" -artifact_prefix="$d/" "$f/seeds/$t/$sd" ',
                 'fuzzer leak $t "$HR25_FUZZ_RUN_LIMIT" -artifact_prefix="$d/" "$f/seeds/$t/$sd" '):
        assert sum(want in x for x in calls) == 1, want
    assert sum('fuzzer leak $t "$HR25_FUZZ_RUN_LIMIT" -detect_leaks=0 -artifact_prefix="$d/" ' in x
               for x in calls) == 2
    # lsan-control's legs (D6's ruling on #823, section 2): the third with
    # libFuzzer's leak check off and ASan's kept; the fourth with both off,
    # its ASan options set and unset around that one call.
    leg = 'fuzzer leak $t "$HR25_FUZZ_RUN_LIMIT" -detect_leaks=0 -artifact_prefix="$d/" "$f/seeds/$t/$sd" > "$d/log" 2>&1'
    assert ('"$f/seeds/$t/$sd" > "$d/log" 2>&1 || own=$?\n      ' + leg + " || end=$?\n      # sh may keep") in src
    assert ("sed 's/detect_leaks=1/detect_leaks=0/')\n      " + leg + " || off=$?\n      unset ASAN\n") in src
    # Each replay's own profile on C2A, kept apart from the leak build's.
    assert ('      PROFILE=$d/%p.profraw\n      fuzzer c2a $t "$HR25_FUZZ_RUN_LIMIT" -artifact_prefix="$d/" '
            '"$f/seeds/$t/$sd" > "$d/log" 2>&1 || c2a=$?\n      unset PROFILE\n      lcov_c2a "$d" $t\n') in src
    # cov-delete's merged profiles per target (D6's finding, option (i)).
    assert '    PROFILE=$d/%p.profraw\n    for sd in ' in src
    assert '    unset PROFILE\n    lcov_c2a "$d" $t\n  done\n' in src
    lc = src[src.index("\nlcov_c2a() {"):]
    lc = lc[:lc.index("\n}\n")]
    assert lc.count('timeout -k "$HR25_FUZZ_KILL_SECONDS" "$HR25_FUZZ_TOOL_LIMIT" \\\n           llvm-') == 2
    assert '"$lc_s/src/analyzer/protocol/dnp3/DNP3.cc" > "$1/lcov.info"' in lc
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
    # The kernel's log (D3's 7669411253): read once, into a variable, and
    # counted; the count goes to the private folder and is never printed.
    assert src.count("dmesg") == 1 and "  k=$(sudo -n dmesg 2> /dev/null) || { echo -; return 0; }\n" in src
    assert "  printf '%s\\n' \"$k\" | grep -ci 'out of memory: killed process' || true\n" in src
    for x in lines:
        if re.search(r"\boom[01]\b", x) and not x.lstrip().startswith("#"):
            assert (re.fullmatch(r"\s*oom[01]=\$\(oom_lines\)", x) or x.lstrip().startswith("if [ \"$oom0\"")
                    or x.endswith('> "$priv/oom-$t"')), x
    # The seed pass's end (D6's ruling on #823, section 2(c)): the log read
    # only with grep -q, its watcher's output discarded.
    w = src[src.index("\nwatch_inited() {"):]
    w = w[:w.index("\n}\n")]
    assert "    if grep -Eqs \"$INITED_ERE\" \"$1/log\"; then\n" in w and w.count("$1/log") == 1
    assert src.count('      watch_inited "$d" "$s0" > /dev/null 2>&1 &\n') == 1
    # D6's N5 on #823: one df line at each job's peak, after the tar is
    # checked and its hash written, and after the hand-over passes.
    pk = src[src.index("\npack() {"):]
    pk = pk[:pk.index("\n}\n")]
    assert pk.endswith('>> "$GITHUB_OUTPUT"\n  # The build job\'s disk at its peak, the build folders and the tar (D6\'s N5).\n'
                       '  df -h "$work" | tail -1'), pk
    assert ('  echo "hr25_fuzz.sh: hand-over ($kind): the tar\'s hash, members, path, runner, binaries and libraries '
            'match"\n  # The fuzz job\'s disk at its peak before the campaigns (D6\'s N5).\n  df -h "$work" | tail -1\n'
            '  ;;\n') in src
    # The build job's checks run before the tar's hash is written out
    # (D3's conditions 1 and 2; D6's B1).
    assert ('  python3 -I "$here/hr25_build.py" show "$f/$b/needed.txt" "$f/$b/sonames.txt"\n'
            '  python3 -I "$here/hr25_build.py" links "$s/build/build.ninja" "$f/$b/needed.txt" "$f/$b/sonames.txt" \\\n'
            '    || fail ') in src
    # D7's statement of 2026-12-16 on #823: the soname list is written from
    # the build tree's own regular files, and the libraries the binaries
    # load are read whole, by `loaded`, in the record and after unpacking.
    assert ("list_sonames() {\n  (cd \"$1\" && find . -type f -name '*.so*' | LC_ALL=C sort | while read -r x; do\n"
            "    readelf -h \"$x\" > /dev/null 2>&1 || continue\n"
            "    readelf -d \"$x\" 2> /dev/null | sed -n ") in src
    assert '  list_sonames "$s/build" > "$f/$b/sonames.txt"\n' in src and src.count('"$f/$b/sonames.txt"') == 3
    # D6's N1 on #985: after each build, and as the fuzzers run, under env -i
    # (D3's N3).
    assert ('  ld=$(loaded_libs "$b") || { printf \'%s\\n\' "$ld"; fail "$b: a library the binaries load is refused; '
            'nothing is uploaded"; }\n') in src
    assert '(cd "$f/$b/zeek-9.0.1/build" && env -i PATH="$PATH" ldd "$x") || true\n' in src
    assert '    echo "$ld"\n    echo "glibc source: glibc' in src
    assert src.count('python3 -I "$here/hr25_build.py" loaded "$f/ldd.txt" "$f"') == 1
    assert ('  ld=$(loaded_libs "$@") || { printf \'%s\\n\' "$ld"; fail "a library the binaries load is refused; '
            'nothing is uploaded"; }\n') in src
    assert ('  python3 -I "$here/hr25_build.py" tar-check "$tarf" "$kind" "$work" \\\n'
            '    || fail "the build tar failed its checks; nothing is uploaded"\n'
            '  h=$(sha256sum < "$tarf" | cut -c1-64)\n') in src
    assert ("(cd \"$work\" && tar -cf \"$tarf\" $(for b in \"$@\"; do printf 'fuzz/%s ' \"$b\"; done) "
            "fuzz/glibc-src)") in src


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
    ("lsan-default-prefix", ('fuzzer leak $t "$HR25_FUZZ_RUN_LIMIT" -artifact_prefix="$d/" ',
                             'fuzzer leak $t "$HR25_FUZZ_RUN_LIMIT" ')),
    ("json-export-unbounded", ('      if ! timeout -k "$HR25_FUZZ_KILL_SECONDS" "$HR25_FUZZ_TOOL_LIMIT" \\\n'
                               '             llvm-cov-$V export -format=text', '      if ! llvm-cov-$V export -format=text')),
    ("json-export-every-file", (' \\\n             "$s/src/analyzer/protocol/dnp3/DNP3.cc" > "$d/branches.json"',
                                ' > "$d/branches.json"')),
    ("bit7-control-any-refusal", ('hr25_judge.py" bit7-control "$f/bit7-control"', 'hr25_judge.py" bit7 "$f/bit7-control"')),
    ("campaign-without-bit7", ('  [ "$(cat "$f/bit7" 2> /dev/null)" = ok ] || fail "the bit-7 check has not passed"\n',
                               "")),
    # D3's 7669411253: the OOM count or a kernel log line printed.
    ("oom-count-printed", ('    echo $((oom1 - oom0)) > "$priv/oom-$t"', '    echo $((oom1 - oom0))')),
    ("kernel-log-printed", ("  k=$(sudo -n dmesg 2> /dev/null) ||", "  sudo -n dmesg\n  k=$(sudo -n dmesg 2> /dev/null) ||")),
    # The INITED watcher printing the log, or into the job's log.
    ("inited-log-printed", ('    if grep -Eqs "$INITED_ERE" "$1/log"; then', '    if grep -E "$INITED_ERE" "$1/log"; then')),
    ("watcher-to-the-job-log", ('      watch_inited "$d" "$s0" > /dev/null 2>&1 &', '      watch_inited "$d" "$s0" &')),
    # lsan-control: the leak legs writing into C2A's profile, the end leg's
    # ASan check off too, and no per-replay reach.
    ("lsan-profile-kept", ('|| c2a=$?\n      unset PROFILE\n', '|| c2a=$?\n')),
    ("lsan-third-leg-asan-off", ('2>&1 || own=$?\n', '2>&1 || own=$?\n      ASAN=detect_leaks=0\n')),
    ("lsan-no-reach", ('      unset PROFILE\n      lcov_c2a "$d" $t\n', '      unset PROFILE\n')),
    # cov-delete: no merge of its replays' profiles.
    ("delete-no-merge", ('    unset PROFILE\n    lcov_c2a "$d" $t\n  done\n', '    unset PROFILE\n  done\n')),
    ("lcov-unbounded", ('  if ! { timeout -k "$HR25_FUZZ_KILL_SECONDS" "$HR25_FUZZ_TOOL_LIMIT" \\\n           llvm-profdata',
                        '  if ! { llvm-profdata')),
    # The build job's checks: none on the links, or the hash before them.
    ("no-links-check", ('python3 -I "$here/hr25_build.py" links', 'true')),
    ("hash-before-tar-check", ('  python3 -I "$here/hr25_build.py" tar-check "$tarf" "$kind" "$work" \\\n'
                               '    || fail "the build tar failed its checks; nothing is uploaded"\n',
                               '')),
    ("tar-of-fuzz", ("printf 'fuzz/%s ' \"$b\"; done) fuzz/glibc-src)", "printf 'fuzz/%s ' \"$b\"; done) fuzz)")),
    # D7's statement of 2026-12-16: no soname list, no build data printed
    # before the check, the record's libraries not read whole.
    ("links-without-sonames", (' "$f/$b/needed.txt" "$f/$b/sonames.txt" \\\n    || fail', ' "$f/$b/needed.txt" \\\n    || fail')),
    ("no-build-data-before-links", ('  python3 -I "$here/hr25_build.py" show "$f/$b/needed.txt" "$f/$b/sonames.txt"\n', "")),
    ("sonames-from-links-too", ("find . -type f -name '*.so*'", "find . -name '*.so*'")),
    ("sonames-without-the-elf-check", ('    readelf -h "$x" > /dev/null 2>&1 || continue\n', "")),
    ("loaded-not-read-after-each-build", ('  ld=$(loaded_libs "$b") || { printf \'%s\\n\' "$ld"; fail "$b: a library the binaries load '
                                          'is refused; nothing is uploaded"; }\n', "")),
    ("ldd-in-the-steps-environment", ('env -i PATH="$PATH" ldd "$x"', 'ldd "$x"')),
    ("record-without-the-libraries", ('    echo "$ld"\n    echo "glibc source: glibc', '    echo "glibc source: glibc')),
    ("record-libraries-unread", ('  ld=$(loaded_libs "$@") || { printf \'%s\\n\' "$ld"; fail "a library the binaries load is '
                                 'refused; nothing is uploaded"; }\n', '  ld=$(loaded_libs "$@" || true)\n')),
    # D6's N5 on #823: no df line after pack, or after the hand-over.
    ("no-df-after-pack", ('the build folders and the tar (D6\'s N5).\n  df -h "$work" | tail -1\n',
                          'the build folders and the tar (D6\'s N5).\n')),
    ("no-df-after-unpack", ('before the campaigns (D6\'s N5).\n  df -h "$work" | tail -1\n',
                            'before the campaigns (D6\'s N5).\n')),
]


@pytest.mark.parametrize("name,edit", SCRIPT_CONTROLS, ids=[c[0] for c in SCRIPT_CONTROLS])
def test_script_control_fails(name, edit):
    src = read(SCRIPT)
    assert src.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check_script(src.replace(*edit))


# --- The workflows: the two jobs and the hand-over -------------------------

UPLOAD = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
DOWNLOAD = "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333"
PADDED = ("campaign", "replay", "coverage")


def jobs_of(wf):
    body = wf.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([\w-]+):\n", body, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def steps_of(job):
    return [x for x in re.split(r"^      - ", job.split("\n    steps:\n", 1)[1], flags=re.M) if x.strip()]


def mode_of(step):
    m = re.search(r'sh "\$FUZZ" ([\w-]+) ', step)
    return m.group(1) if m else None


def check_layout(wf, smoke=False):
    """D1's ruling 7669590487 on #823, option C, with D3's conditions 1 to 5
    on 7669411253, D7's pins and record conditions on 7669368152, and D6's
    L1 to L3 on 7669580206: the build jobs, the fuzz job and the hand-over."""
    if smoke:
        assert re.search(r"^on:\n  push:\n    branches:\n      - smoke/hr25-b3\npermissions:", wf, re.M)
        for trigger in ("workflow_dispatch", "tags:", "branches-ignore"):
            assert trigger not in wf, trigger
    else:
        assert re.search(r"^on:\n  workflow_dispatch:\npermissions:", wf, re.M)
        assert "push:" not in wf
    for word in ("pull_request", "schedule:", "inputs:", "workflow_run", "secrets.", "GITHUB_TOKEN", "github-token",
                 "actions/cache", "private", "run-id", "repository:", "pattern:", "merge-multiple"):
        assert word not in wf, word
    assert re.search(r"^permissions:\n  contents: read\n", wf, re.M) and wf.count("permissions:") == 1
    uses = re.findall(r"uses: (\S+)", wf)
    assert uses and all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in uses), uses
    assert {u.split("@")[0] for u in uses} == {"actions/checkout", "actions/upload-artifact",
                                               "actions/download-artifact"}
    jobs = jobs_of(wf)
    builds = {"build": ("build", "hr25-build")}
    if smoke:
        builds["build-leak"] = ("build-leak", "hr25-build-leak")
    assert set(jobs) == set(builds) | {"fuzz"}, set(jobs)
    install = None
    for name, job in jobs.items():
        assert re.search(r"^    runs-on: ubuntu-24.04$", job, re.M), name
        st = steps_of(job)
        inst = [s for s in st if "apt-get install" in s]
        assert len(inst) == 1 and "$HR25_FUZZ_PACKAGES" in inst[0], name
        install = install or inst[0]
        assert inst[0] == install, name  # D7's condition 2: one install, read by every job
        # No job follows the fuzz job (D3's condition 5).
        assert not re.search(r"^    needs: .*\bfuzz\b", job, re.M), name
    for name, (mode, art) in builds.items():
        job, st = jobs[name], steps_of(jobs[name])
        # D3's condition 1: a build job runs its build mode and nothing else.
        assert [mode_of(s) for s in st if mode_of(s)] == [mode], name
        assert "\n    outputs:\n      sha256: ${{ steps.build.outputs.sha256 }}\n    steps:" in job, name
        up = [s for s in st if "upload-artifact" in s]
        # D3's condition 3: one file, the tar, kept a day, an error if absent.
        assert len(up) == 1 and up[0] == (f"uses: {UPLOAD} # v7.0.2\n        with:\n          name: {art}\n"
                                          f"          path: ${{{{ runner.temp }}}}/hr25-fuzz/{art}.tar\n"
                                          f"          retention-days: 1\n          if-no-files-found: error\n"), name
        assert "download-artifact" not in job, name
    fz = jobs["fuzz"]
    assert "\n    outputs:" not in fz and "upload-artifact" not in fz
    assert re.search(r"^    needs: " + (r"\[build, build-leak\]" if smoke else "build") + "$", fz, re.M)
    st = steps_of(fz)
    downs = [s for s in st if "download-artifact" in s]
    # D3's condition 4: by exact name, with nothing else but its path.
    assert [d for d in downs] == [f"uses: {DOWNLOAD} # v8.0.2\n        with:\n          name: {art}\n"
                                  f"          path: ${{{{ runner.temp }}}}/hr25-download\n"
                                  for _, art in builds.values()], downs
    modes = [mode_of(s) for s in st if mode_of(s)]
    want = ["unpack"] * len(builds) + ["seeds"] + (["bit7-control"] if smoke else []) + [
        "campaign", "campaign", "replay", "coverage"] + (["lsan-control"] if smoke else []) + ["summary"]
    assert modes == want, modes
    # Exactly one job holds both campaign steps and the rest.
    assert fz.count('campaign "$RUNNER_TEMP/hr25-fuzz" ') == 2 and wf.count('campaign "$RUNNER_TEMP/hr25-fuzz" ') == 2
    # D3's Q3: every unpadded step runs before the first padded step or
    # after the last, with nothing between them.
    i = [k for k, m in enumerate(modes) if m in PADDED]
    assert modes[i[0]:i[-1] + 1] == [m for m in modes if m in PADDED] and i == list(range(i[0], i[-1] + 1))
    # The downloads come before the unpacking, each with its own job's hash.
    first_unpack = next(k for k, s in enumerate(st) if mode_of(s) == "unpack")
    assert all(st.index(d) < first_unpack for d in downs)
    for (name, (mode, art)), s in zip(builds.items(), [s for s in st if mode_of(s) == "unpack"]):
        kind = "build" if name == "build" else "leak"
        assert (f"TAR_SHA256: ${{{{ needs.{name}.outputs.sha256 }}}}\n" in s and
                f'unpack "$RUNNER_TEMP/hr25-fuzz" {kind} "$RUNNER_TEMP/hr25-download/{art}.tar" "$TAR_SHA256"' in s), s
    assert "        if: ${{ !cancelled() }}\n" in st[-1]
    if smoke:
        assert "sed -i 's/^HR25_FUZZ_SECONDS=1800$/HR25_FUZZ_SECONDS=900/' \"$FUZZ_ENV\"" in fz
        assert "HR25_FUZZ_SECONDS" not in jobs["build"] + jobs["build-leak"]
    assert "hr25-fuzz" in wf and "fuzz/fuzz.sh" not in wf


def test_workflow_two_jobs_and_the_hand_over():
    check_layout(read(WORKFLOW))


def test_smoke_workflow_two_build_jobs_and_the_hand_over():
    check_layout(read(SMOKE), smoke=True)


UP_TAIL = "          retention-days: 1\n          if-no-files-found: error\n"
WORKFLOW_CONTROLS = [
    ("push-trigger", ("on:\n  workflow_dispatch:\n", "on:\n  workflow_dispatch:\n  push:\n")),
    ("an-input", ("  workflow_dispatch:\n", "  workflow_dispatch:\n    inputs:\n      t:\n        type: string\n")),
    ("contents-write", ("  contents: read\n", "  contents: write\n")),
    ("action-by-tag", (UPLOAD, "actions/upload-artifact@v7")),
    ("a-secret", ('        run: sh "$FUZZ" replay ', '        env:\n          K: ${{ secrets.K }}\n'
                                                     '        run: sh "$FUZZ" replay ')),
    ("the-token", ('        run: sh "$FUZZ" replay ', '        env:\n          K: ${{ github.token }}${{ env.GITHUB_TOKEN }}\n'
                                                       '        run: sh "$FUZZ" replay ')),
    ("a-cache", ("      - name: Summary and verdict\n", "      - uses: actions/cache@0400d5f644dc74513175e3cd8d07132dd4860809\n"
                                                         "      - name: Summary and verdict\n")),
    ("a-job-per-target", ("      - name: dnp3_udp, 30 minutes on each build\n",
                          "  udp:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: dnp3_udp, 30 minutes on each build\n")),
    # D3's condition 1: a seeds step moved into the build job.
    ("seeds-in-the-build-job", ("        run: sh \"$FUZZ\" build \"$RUNNER_TEMP/hr25-fuzz\"\n",
                                "        run: sh \"$FUZZ\" build \"$RUNNER_TEMP/hr25-fuzz\"\n"
                                "      - run: sh \"$FUZZ\" seeds \"$RUNNER_TEMP/hr25-fuzz\"\n")),
    # D3's condition 3: an upload from the fuzz job, another path, no or a
    # longer retention, no error on no file.
    ("upload-from-the-fuzz-job", ("      - name: Summary and verdict\n",
                                  f"      - uses: {UPLOAD} # v7.0.2\n        with:\n          name: x\n"
                                  "          path: ${{ runner.temp }}/hr25-fuzz/summary.md\n" + UP_TAIL +
                                  "      - name: Summary and verdict\n")),
    ("upload-another-path", ("          path: ${{ runner.temp }}/hr25-fuzz/hr25-build.tar\n",
                             "          path: ${{ runner.temp }}/hr25-fuzz\n")),
    ("retention-missing", ("          retention-days: 1\n", "")),
    ("retention-longer", ("          retention-days: 1\n", "          retention-days: 2\n")),
    ("no-error-on-no-file", ("          if-no-files-found: error\n", "")),
    # D3's condition 4: a download with no name, or of every artifact.
    ("download-no-name", ("        with:\n          name: hr25-build\n          path: ${{ runner.temp }}/hr25-download\n",
                          "        with:\n          path: ${{ runner.temp }}/hr25-download\n")),
    ("download-a-pattern", ("          name: hr25-build\n          path: ${{ runner.temp }}/hr25-download\n",
                            "          pattern: hr25-*\n          path: ${{ runner.temp }}/hr25-download\n")),
    # D3's condition 5: outputs on the fuzz job, or a job after it.
    ("fuzz-job-outputs", ("    needs: build\n    runs-on: ubuntu-24.04\n",
                          "    needs: build\n    outputs:\n      v: ${{ steps.s.outputs.v }}\n    runs-on: ubuntu-24.04\n")),
    ("a-job-after-fuzz", ("\n      - name: Summary and verdict\n",
                          "\n      - name: Summary and verdict\n        run: true\n  after:\n    needs: fuzz\n"
                          "    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n      - name: Summary x\n")),
    # D3's Q3: an unpadded step between two padded steps.
    ("unpadded-between", ("      - name: Replay every input",
                          "      - name: x\n        run: sh \"$FUZZ\" seeds \"$RUNNER_TEMP/hr25-fuzz\"\n"
                          "      - name: Replay every input")),
    # D7's condition 2: the jobs install different lists.
    ("install-differs", ("  fuzz:\n    needs: build\n", "  fuzz:\n    needs: build\n    env:\n      X: y\n")),
    ("runs-on-latest", ("  fuzz:\n    needs: build\n    runs-on: ubuntu-24.04\n",
                        "  fuzz:\n    needs: build\n    runs-on: ubuntu-latest\n")),
    ("unpack-another-hash", ("TAR_SHA256: ${{ needs.build.outputs.sha256 }}", "TAR_SHA256: x")),
]


@pytest.mark.parametrize("name,edit", WORKFLOW_CONTROLS, ids=[c[0] for c in WORKFLOW_CONTROLS])
def test_workflow_control_fails(name, edit):
    wf = read(WORKFLOW)
    if name == "install-differs":
        # The fuzz job's install step with one more package.
        jobs = jobs_of(wf)
        new = jobs["fuzz"].replace("$HR25_FUZZ_PACKAGES", "$HR25_FUZZ_PACKAGES gdb")
        edit = (jobs["fuzz"], new)
    assert wf.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check_layout(wf.replace(*edit))


SMOKE_CONTROLS = [
    ("pr-branch", ("      - smoke/hr25-b3\n", "      - agent/telemetry-hr25-b3\n")),
    ("any-branch", ("    branches:\n      - smoke/hr25-b3\n", "")),
    ("pull-request", ("on:\n  push:\n", "on:\n  pull_request:\n  push:\n")),
    ("dispatch", ("on:\n  push:\n", "on:\n  workflow_dispatch:\n  push:\n")),
    ("contents-write", ("  contents: read\n", "  contents: write\n")),
    ("a-secret", ('        run: sh "$FUZZ" replay ', '        env:\n          K: ${{ secrets.K }}\n'
                                                     '        run: sh "$FUZZ" replay ')),
    ("action-by-tag", (DOWNLOAD + " # v8.0.2\n        with:\n          name: hr25-build-leak",
                       "actions/download-artifact@v8\n        with:\n          name: hr25-build-leak")),
    ("a-job-per-target", ("      - name: dnp3_udp, smoke\n",
                          "  udp:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: dnp3_udp, smoke\n")),
    ("log-printed", ("        run: sh \"$FUZZ\" lsan-control ", "        run: cat \"$RUNNER_TEMP/hr25-fuzz/fuzz/private/x\"; sh "
                                                                "\"$FUZZ\" lsan-control ")),
    # D3's condition 1: the leak build job runs another mode.
    ("leak-job-runs-seeds", ("        run: sh \"$FUZZ\" build-leak \"$RUNNER_TEMP/hr25-fuzz\"\n",
                             "        run: sh \"$FUZZ\" build-leak \"$RUNNER_TEMP/hr25-fuzz\"\n"
                             "      - run: sh \"$FUZZ\" lsan-control \"$RUNNER_TEMP/hr25-fuzz\"\n")),
    ("leak-upload-another-path", ("          path: ${{ runner.temp }}/hr25-fuzz/hr25-build-leak.tar\n",
                                  "          path: ${{ runner.temp }}/hr25-fuzz/fuzz\n")),
    # D3's Q3: lsan-control between the padded steps, as at 68871aed.
    ("lsan-control-between-pads", ("      - name: Smoke only - the fuzz-lsan control's replays, compared replay by "
                                   "replay, counts only\n        run: sh \"$FUZZ\" lsan-control \"$RUNNER_TEMP/hr25-fuzz\"\n", "")),
    ("smoke-at-120", ("HR25_FUZZ_SECONDS=900/' \"$FUZZ_ENV\"", "HR25_FUZZ_SECONDS=120/' \"$FUZZ_ENV\"")),
    ("fuzz-needs-one-build", ("    needs: [build, build-leak]\n", "    needs: build\n")),
]


@pytest.mark.parametrize("name,edit", SMOKE_CONTROLS, ids=[c[0] for c in SMOKE_CONTROLS])
def test_smoke_workflow_control_fails(name, edit):
    wf = read(SMOKE)
    assert wf.count(edit[0]) == 1, edit[0]
    wf = wf.replace(*edit)
    if name == "lsan-control-between-pads":
        wf = wf.replace("      - name: Coverage of C2A's final corpus",
                        "      - name: Smoke only - lsan\n        run: sh \"$FUZZ\" lsan-control \"$RUNNER_TEMP/hr25-fuzz\"\n"
                        "      - name: Coverage of C2A's final corpus")
    with pytest.raises(AssertionError):
        check_layout(wf, smoke=True)


# --- The smoke's fuzz job against run 49740815328's archives (D1's 7764929020) ---

REUSE_RUN = "49740815328"
# What that run's build jobs printed ("build tar: sha256 ...", jobs 153228796154
# and 153228796276); the archives expire on 2026-12-17.
REUSE_BUILD_SHA = "492663ae5ba05e8b7af3a0288b66d1ca82c977c6e106c459036e5b50cce0beaf"
REUSE_LEAK_SHA = "49079c4514d348104aea22c4e8bb834b58f7b49ce004d87706a56d0d69097b72"


def code_of(wf):
    return re.sub(r"^#.*\n", "", wf, flags=re.M)


def reuse_job_from(smoke_wf):
    """The smoke's `fuzz` job as the reuse workflow has it: no `needs`, the
    job's token `actions: read` besides `contents: read`, no credential kept
    by checkout, the two downloads naming the run and carrying the token, and
    the two hashes as literals; nothing else."""
    body = smoke_wf.split("\njobs:\n", 1)[1]
    fz = body[body.index("  fuzz:\n"):]
    subs = [("  fuzz:\n    needs: [build, build-leak]\n    runs-on: ubuntu-24.04\n    timeout-minutes: 250\n    steps:\n",
             "  fuzz:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 250\n    permissions:\n      actions: read\n"
             "      contents: read\n    steps:\n"),
            ("      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n",
             "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with:\n"
             "          persist-credentials: false\n"),
            ("TAR_SHA256: ${{ needs.build.outputs.sha256 }}", f"TAR_SHA256: {REUSE_BUILD_SHA}"),
            ("TAR_SHA256: ${{ needs.build-leak.outputs.sha256 }}", f"TAR_SHA256: {REUSE_LEAK_SHA}")]
    for art in ("hr25-build", "hr25-build-leak"):
        subs.append((f"          name: {art}\n          path: ${{{{ runner.temp }}}}/hr25-download\n",
                     f"          name: {art}\n          path: ${{{{ runner.temp }}}}/hr25-download\n"
                     f"          github-token: ${{{{ github.token }}}}\n          run-id: {REUSE_RUN}\n"))
    for old, new_ in subs:
        assert fz.count(old) == 1, old
        fz = fz.replace(old, new_)
    return fz


def check_reuse(wf, smoke_wf):
    code = code_of(wf)
    assert re.search(r"^on:\n  push:\n    branches:\n      - smoke/hr25-b3-reuse\npermissions:\n  contents: read\nenv:\n", code, re.M)
    for word in ("workflow_dispatch", "pull_request", "schedule:", "inputs:", "workflow_run", "tags:", "branches-ignore",
                 "secrets.", "GITHUB_TOKEN", "actions/cache", "upload-artifact", "outputs:", "needs:", "repository:",
                 "pattern:", "merge-multiple", "write"):
        assert word not in code, word
    # The token: `actions: read` at the job's level only, once, and read by
    # the two downloads only.
    assert code.count("permissions:") == 2 and code.count("actions: read") == 1
    assert code.count("${{ github.token }}") == 2 and code.count("github-token: ${{ github.token }}\n") == 2
    assert code.count(f"run-id: {REUSE_RUN}\n") == 2
    assert re.search(r"^    permissions:\n      actions: read\n      contents: read\n    steps:", code, re.M)
    assert re.findall(r"TAR_SHA256: (\S+)", code) == [REUSE_BUILD_SHA, REUSE_LEAK_SHA]
    assert set(jobs_of(code)) == {"fuzz"}
    # Every step of the smoke's fuzz job, as it is, except the listed changes.
    assert code.split("\njobs:\n", 1)[1] == reuse_job_from(code_of(smoke_wf))
    uses = re.findall(r"uses: (\S+)", code)
    assert uses and all(re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", u) for u in uses), uses
    assert {u.split("@")[0] for u in uses} == {"actions/checkout", "actions/download-artifact"}
    assert DOWNLOAD in code
    assert [mode_of(s) for s in steps_of(jobs_of(code)["fuzz"]) if mode_of(s)] == [
        "unpack", "unpack", "seeds", "bit7-control", "campaign", "campaign", "replay", "coverage", "lsan-control", "summary"]


def test_reuse_workflow_is_the_smokes_fuzz_job_on_run_49740815328s_archives():
    check_reuse(read(REUSE), read(SMOKE))


def test_reuse_workflow_job_fits_its_minutes():
    wf = read(REUSE)
    low = required_minutes(env_file(), wf, smoke=True)["fuzz"]
    assert low <= job_timeout(wf, "fuzz") <= 340


# The seven lines that run 49740815328's build job printed in its record
# ("tarball:" to "coverage flags:", job 153228796154, CI-Linux), which that
# run's tar holds. `unpack` checks this checkout's own against them, so the
# archives are used only while the pins on this branch are those of the build.
# Removed with the reuse workflow (HR25-B3-F).
OLD_RECORD_PINS = """tarball: sha256 fbee2eb5ee6ebd64ef0db830fbb9fa1d702d58807643c719e8338a59329197f2 (build.sh verify: signature by subkey E9690B2B7D8AC1A19F921C4AC68B494DF56ACC7E)
option (i)'s patch: sha256 493ddbdc3c0024c429593fca393f67ceb6acb3b724ac21f3371c39f2e7ec9410 (C2 and C2A)
A's patch: sha256 bf8fc9e8a4a5dfcce88cde8bb9cc70d03eb79c00c731e6a8840213811c359455 (C2A only)
harness patch: sha256 a89536e3affda62ec9d370eebeb9bdfa1eb24c222d1baa782a0fba4b31d7fdbd (all three)
mutator: sha256 228440c8ece46bf2cdc30212d6e66ba14aeaa826f089269a2f6eb5d474edcf0b, bad-CRC share 0.125, sequence share p 0.125 (all three)
sanitizers: address,undefined,fuzzer-no-link, UB checks bool,builtin,bounds,enum,float-cast-overflow,float-divide-by-zero,integer-divide-by-zero,nonnull-attribute,null,pointer-overflow,return,returns-nonnull-attribute,shift,signed-integer-overflow,unreachable,vla-bound,vptr,object-size, -fno-sanitize-recover for them; checked on the compile lines of binpac's runtime and DNP3.cc in each build
coverage flags: -fprofile-instr-generate -fcoverage-mapping (all three)
"""


def check_pin_lines(src, tmp_path):
    body = (f'. "{os.path.join(HERE, "..", "build.env").replace(os.sep, "/")}"\n. "{ENVF.replace(os.sep, "/")}"\n'
            + shell_function(src, "pin_lines") + "pin_lines\n")
    rc, out, err = run_shell(tmp_path, body, {})
    assert rc == 0, err
    assert out == OLD_RECORD_PINS, out


REUSE_CONTROLS = [
    ("actions-write", ("      actions: read\n", "      actions: write\n")),
    ("actions-at-the-top", ("permissions:\n  contents: read\nenv:", "permissions:\n  contents: read\n  actions: read\nenv:")),
    ("contents-write", ("      contents: read\n    steps:", "      contents: write\n    steps:")),
    ("the-token-in-a-run-step", ('        run: sh "$FUZZ" replay ', '        env:\n          K: ${{ github.token }}\n'
                                                                   '        run: sh "$FUZZ" replay ')),
    ("a-secret", ('        run: sh "$FUZZ" replay ', '        env:\n          K: ${{ secrets.K }}\n        run: sh "$FUZZ" replay ')),
    ("checkout-keeps-the-credential", ("          persist-credentials: false\n", "")),
    ("another-run", ("          run-id: " + REUSE_RUN + "\n          name: x", "")),
    ("a-hash-not-pinned", ("TAR_SHA256: " + REUSE_BUILD_SHA, "TAR_SHA256: ${{ needs.build.outputs.sha256 }}")),
    ("a-hash-of-63-digits", ("TAR_SHA256: " + REUSE_LEAK_SHA, "TAR_SHA256: " + REUSE_LEAK_SHA[:63])),
    ("the-smokes-branch", ("      - smoke/hr25-b3-reuse\n", "      - smoke/hr25-b3\n")),
    ("pull-request", ("on:\n  push:\n", "on:\n  pull_request:\n  push:\n")),
    ("an-upload", ("      - name: Summary (smoke)\n", f"      - uses: {UPLOAD} # v7.0.2\n        with:\n          name: x\n"
                                                        "          path: ${{ runner.temp }}/hr25-fuzz/summary.md\n" + UP_TAIL +
                                                        "      - name: Summary (smoke)\n")),
    ("a-need", ("    runs-on: ubuntu-24.04\n    timeout-minutes: 250\n", "    needs: x\n    runs-on: ubuntu-24.04\n    timeout-minutes: 250\n")),
    ("action-by-tag", (DOWNLOAD + " # v8.0.2\n        with:\n          name: hr25-build\n",
                       "actions/download-artifact@v8\n        with:\n          name: hr25-build\n")),
    ("a-step-changed", ("HR25_FUZZ_SECONDS=900/'", "HR25_FUZZ_SECONDS=120/'")),
    ("a-download-lost", ("      - uses: " + DOWNLOAD + " # v8.0.2\n        with:\n          name: hr25-build-leak\n"
                         "          path: ${{ runner.temp }}/hr25-download\n          github-token: ${{ github.token }}\n"
                         "          run-id: " + REUSE_RUN + "\n", "")),
]


@pytest.mark.parametrize("name,edit", REUSE_CONTROLS, ids=[c[0] for c in REUSE_CONTROLS])
def test_reuse_workflow_control_fails(name, edit):
    wf = read(REUSE)
    old, new_ = edit
    if name == "another-run":
        old, new_ = "          run-id: " + REUSE_RUN + "\n", "          run-id: 1\n"
        wf = wf.replace(old, new_, 1)
    else:
        assert wf.count(old) >= 1, old
        wf = wf.replace(old, new_, 1)
    with pytest.raises(AssertionError):
        check_reuse(wf, read(SMOKE))


# --- The pads and each job's time ------------------------------------------

def job_timeout(wf, job):
    return int(re.search(r"^    timeout-minutes: (\d+)$", jobs_of(wf)[job], re.M).group(1))


def required_minutes(env, wf, smoke=False):
    """Each job's lower bound on its timeout-minutes (D6's build condition per
    job, 7669580206): 1.25 times a build job's minutes; and the fuzz job's
    campaigns, pads, set-up and 20 more."""
    v = {k: int(x) for k, x in env.items() if x.isdigit()}
    secs = int(re.search(r"HR25_FUZZ_SECONDS=(\d+)/' \"\$FUZZ_ENV\"", wf).group(1)) if smoke else v["HR25_FUZZ_SECONDS"]
    out = {"build": 1.25 * (v["HR25_FUZZ_BUILD_MINUTES"] + v["HR25_FUZZ_PACK_MINUTES"]),
           "fuzz": (2 * (secs + v["HR25_FUZZ_PAD_SECONDS"]) + v["HR25_FUZZ_REPLAY_PAD_SECONDS"]
                    + v["HR25_FUZZ_COVERAGE_PAD_SECONDS"]) / 60 + v["HR25_FUZZ_SETUP_MINUTES"] + 20
           + (v["HR25_FUZZ_SMOKE_ONLY_MINUTES"] if smoke else 0)}
    if smoke:
        out["build-leak"] = 1.25 * (v["HR25_FUZZ_LEAK_BUILD_MINUTES"] + v["HR25_FUZZ_PACK_MINUTES"])
    return out


def check_time(env, wf, smoke=False):
    """Each pad exceeds what the runs in its step can take (HR-23's rule),
    and each job's minutes fit its own timeout-minutes, which is at most
    340."""
    v = {k: int(x) for k, x in env.items() if x.isdigit()}
    overrun = 10 + 1.5 * v["HR25_FUZZ_TIMEOUT"] + 1
    kill = v["HR25_FUZZ_KILL_SECONDS"]
    assert v["HR25_FUZZ_PAD_SECONDS"] // 2 > overrun
    assert v["HR25_FUZZ_PAD_SECONDS"] - v["HR25_FUZZ_PAD_SECONDS"] // 2 > kill + 30
    assert v["HR25_FUZZ_RUN_LIMIT"] > overrun
    # At most one input per campaign (2 targets x 3 builds), each on 3
    # builds, the cov-delete seeds of both targets on C2A, and per target the
    # merge and export of those seeds' profiles (D6's finding, option (i)).
    replays = 2 * 3 * 3 + 2 * v["HR25_FUZZ_DELETE_SEEDS"]
    # D3's N1 on #823: strictly above the bound, by at least the margin for
    # what no limit bounds (sudo, unshare and setpriv per run, the
    # delete-seeds calls, the coverage judge), which is itself at least 60 s.
    margin = v["HR25_FUZZ_PAD_MARGIN_SECONDS"]
    assert margin >= 60
    tool = v["HR25_FUZZ_TOOL_LIMIT"] + kill
    for pad, bound in ((v["HR25_FUZZ_REPLAY_PAD_SECONDS"], replays * (v["HR25_FUZZ_RUN_LIMIT"] + kill) + 2 * 2 * tool),
                       (v["HR25_FUZZ_COVERAGE_PAD_SECONDS"], 2 * (v["HR25_FUZZ_COVERAGE_LIMIT"] + kill + 3 * tool))):
        assert pad > bound and pad - bound >= margin, (pad, bound, margin)
    # The build condition: the three builds at least as smoke run
    # 46253557550 measured them.
    assert v["HR25_FUZZ_BUILD_MINUTES"] >= 162 and v["HR25_FUZZ_LEAK_BUILD_MINUTES"] >= 54
    need = required_minutes(env, wf, smoke)
    for job, low in need.items():
        limit = job_timeout(wf, job)
        assert low <= limit <= 340, (job, low, limit)
    return need


def test_pads_and_each_job_fit_their_minutes():
    check_time(env_file(), read(WORKFLOW))


def test_smoke_pads_and_each_job_fit_their_minutes():
    check_time(env_file(), read(SMOKE), smoke=True)


TIME_CONTROLS = [("pad-below-the-overrun", "HR25_FUZZ_PAD_SECONDS", "40"),
                 # D3's N1: the pads as they were, equal to their bounds.
                 ("replay-pad-at-its-bound", "HR25_FUZZ_REPLAY_PAD_SECONDS", "2100"),
                 ("coverage-pad-at-its-bound", "HR25_FUZZ_COVERAGE_PAD_SECONDS", "3080"),
                 # The pad before the JSON export (D1's ruling on D6's B2).
                 ("coverage-pad-for-two-tools", "HR25_FUZZ_COVERAGE_PAD_SECONDS", "2580"),
                 # The replay pad at 68871aed, before cov-delete's tool runs.
                 ("replay-pad-without-the-delete-tools", "HR25_FUZZ_REPLAY_PAD_SECONDS", "2220"),
                 ("no-margin", "HR25_FUZZ_PAD_MARGIN_SECONDS", "0"),
                 ("replay-pad-for-two-builds", "HR25_FUZZ_REPLAY_PAD_SECONDS", "1260"),
                 ("coverage-pad-short", "HR25_FUZZ_COVERAGE_PAD_SECONDS", "600"),
                 # Below smoke run 46253557550's three builds.
                 ("builds-at-161", "HR25_FUZZ_BUILD_MINUTES", "161"),
                 ("builds-as-estimated-at-68871aed", "HR25_FUZZ_BUILD_MINUTES", "134")]


@pytest.mark.parametrize("name,key,value", TIME_CONTROLS, ids=[c[0] for c in TIME_CONTROLS])
def test_time_control_fails(name, key, value):
    with pytest.raises(AssertionError):
        check_time(dict(env_file(), **{key: value}), read(WORKFLOW))


def set_timeout(wf, job, minutes):
    jobs = jobs_of(wf)
    new = re.sub(r"^    timeout-minutes: \d+$", f"    timeout-minutes: {minutes}", jobs[job], flags=re.M)
    return wf.replace(jobs[job], new)


@pytest.mark.parametrize("smoke,job", [(False, "build"), (False, "fuzz"), (True, "build"), (True, "build-leak"),
                                       (True, "fuzz")])
def test_time_control_one_minute_short_or_over_340_fails(smoke, job):
    # D6's control: each job's timeout-minutes one minute below what its
    # condition needs, and one above 340, fails.
    wf = read(SMOKE if smoke else WORKFLOW)
    low = required_minutes(env_file(), wf, smoke)[job]
    for minutes in (math.ceil(low) - 1, 341):
        with pytest.raises(AssertionError):
            check_time(env_file(), set_timeout(wf, job, minutes), smoke)


# --- The script's steps, run with stand-in tools ---------------------------

def step_rig(src, tmp_path, fuzzer_body, env=None, python3_body="exit 0"):
    """A WORK folder with fake fuzzers of the three builds (and of the
    fuzz-lsan control's) and both targets, one seed each, a passed bit-7
    check, and stand-ins on PATH: `date` reads a clock file, `sleep` prints
    its argument and refuses a negative one, `sudo`, `unshare` and `setpriv`
    run the command, `dmesg` prints a kernel-log file (DMESG in a fuzzer's
    body), `python3` runs python3_body (by default it does nothing).
    `date` never prints nothing: a fuzzer's `echo N > CLOCK` empties the file
    before it writes N, and the other fuzzers' watchers run `date` all the
    while, so `date` reads the file again while it reads empty (up to 1000
    times). Without that, a watcher read the clock empty and stored -1000
    (#823's job 151128723151)."""
    work, clock, bin_, dmesg = tmp_path / "w", tmp_path / "clock", tmp_path / "bin", tmp_path / "dmesg"
    f = work / "fuzz"
    clock.write_text("1000\n")
    dmesg.write_text("[0.1] booted\n")
    bin_.mkdir()

    def tool(path, body):
        path.write_text("#!/bin/sh\n" + body + "\n", newline="\n")
        path.chmod(0o755)

    drop = 'while [ "$1" != "--" ]; do shift; done\nshift\nexec "$@"'
    tool(bin_ / "unshare", drop)
    tool(bin_ / "setpriv", drop)
    tool(bin_ / "sudo", 'shift\nexec "$@"')
    tool(bin_ / "date", f"n=0\nwhile v=$(cat '{clock.as_posix()}'); [ -z \"$v\" ] && [ $n -lt 1000 ]; do n=$((n+1)); done\n"
                        'echo "$v"')
    tool(bin_ / "dmesg", f"cat '{dmesg.as_posix()}'")
    tool(bin_ / "python3", python3_body)
    # The toolchain's executables, which `unpack` names to the owners rule.
    for clang in ("clang-18", "clang++-18", "llvm-profdata-18", "llvm-cov-18"):
        tool(bin_ / clang, 'case "$1" in -print-resource-dir) echo /nonexistent/clang ;; *) echo "LLVM version 18.1.3" ;; esac')
    tool(bin_ / "sleep", 'case $1 in -*) echo "negative sleep $1" >&2; exit 1 ;; esac\necho "slept $1"')
    for b in ("c1p", "c2", "c2a", "leak"):
        d = f / b / "zeek-9.0.1" / "build" / "src" / "fuzzers"
        d.mkdir(parents=True)
        for t in ("dnp3_tcp", "dnp3_udp"):
            tool(d / f"zeek-{t}-fuzzer", fuzzer_body.replace("CLOCK", clock.as_posix())
                 .replace("DMESG", dmesg.as_posix()))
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
    # build.env's pins, which `pin_lines` writes into the record and `unpack` checks against it.
    (tmp_path / "build.env").write_text("HR25_PATCH_SHA256=x\nHR23_PATCH_SHA256=y\nZEEK_TARBALL_SHA256=z\n"
                                        "ZEEK_SIGNING_SUBKEY_FPR=k\n")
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


def check_campaign_counts(src, tmp_path):
    """D4's 7669337290 section 2(a) as D3 and D6 conditioned it: each fuzzer
    shows libFuzzer's INITED line and the kernel's log gains an OOM line
    naming the target; the step writes the seed pass's second per campaign
    and the step's OOM count into the private folder, and prints neither
    the count nor any kernel-log line."""
    run, work = step_rig(src, tmp_path, "echo '#5\tINITED cov: 1 ft: 1 corp: 1/1b exec/s: 1 rss: 1Mb'\n"
                                        "echo '[9.9] Out of memory: Killed process 42 (zeek-dnp3_tcp-f)' >> 'DMESG'\n"
                                        "echo 1040 > 'CLOCK'")
    rc, out, err = run("campaign", "dnp3_tcp")
    assert rc == 0, err
    e = env_file()
    assert out == (f"slept {int(e['HR25_FUZZ_SECONDS']) + int(e['HR25_FUZZ_PAD_SECONDS']) - 40}\n"
                   "hr25_fuzz.sh: campaign dnp3_tcp done on the three builds\n"), out
    for x in ("Killed process", "Out of memory", "zeek-dnp3_tcp-f"):
        assert x not in out and x not in err, x
    priv = work / "fuzz" / "private"
    oom = priv / "oom-dnp3_tcp"
    assert oom.exists() and oom.read_text().strip() == "3"
    for b in ("c1p", "c2", "c2a"):
        p = priv / b / "dnp3_tcp" / "inited"
        assert p.exists() and p.read_text().strip().isdigit(), b


@needs_sh
def test_script_campaign_counts_seed_pass_and_oom_privately(tmp_path):
    check_campaign_counts(read(SCRIPT), tmp_path)


def check_inited_second(src, tmp_path):
    """D6's N1 on #823: the watcher records the second, from the fuzzer's
    start, at which the INITED line shows. Each fuzzer waits until all three
    have started (so that every campaign's start reads 1000), sets the clock
    601 s on, prints INITED, and waits for its `inited` file."""
    marks = (tmp_path / "marks").as_posix()
    body = ('for a; do last=$a; done\nd=${last%/corpus}\nmkdir -p ' + f"'{marks}'" + '\ntouch ' + f"'{marks}'" +
            '/$$\nn=0\nwhile [ "$(ls ' + f"'{marks}'" + ' | wc -l)" -lt 3 ] && [ $n -lt 200000 ]; do n=$((n+1)); done\n'
            "echo 1601 > 'CLOCK'\necho '#5\tINITED cov: 1 ft: 1 corp: 1/1b exec/s: 1 rss: 1Mb'\n"
            'n=0\nwhile [ ! -s "$d/inited" ] && [ $n -lt 200000 ]; do n=$((n+1)); done\n'
            "echo 'stat::number_of_executed_units: 1'")
    run, work = step_rig(src, tmp_path, body)
    rc, out, err = run("campaign", "dnp3_tcp", timeout=120)
    assert rc == 0, err
    for b in ("c1p", "c2", "c2a"):
        p = work / "fuzz" / "private" / b / "dnp3_tcp" / "inited"
        assert p.exists() and p.read_text().strip() == "601", (b, p.exists() and p.read_text())


@needs_sh
def test_script_inited_watcher_records_the_second(tmp_path):
    check_inited_second(read(SCRIPT), tmp_path)


@needs_sh
def test_script_inited_watcher_control_records_zero_fails(tmp_path):
    # The control: D6's mutant, which writes 0 whenever INITED shows.
    edit = ('      echo $(($(date +%s) - $2)) > "$1/inited"', '      echo 0 > "$1/inited"')
    src = read(SCRIPT)
    assert src.count(edit[0]) == 1
    with pytest.raises(AssertionError):
        check_inited_second(src.replace(*edit), tmp_path)


INITED_LINES = [("#1622\tINITED cov: 900 ft: 1800 corp: 1622/80Kb exec/s: 9 rss: 600Mb", True),
                ("#5\tINITED", True), ("INFO: INITED", False), ("#5\tINITEDX cov: 1", False),
                ("x #5\tINITED cov: 1", False), ("#\tINITED cov: 1", False)]


def check_one_inited_pattern(script_src, judge):
    """D6's N1 on #823: the watcher's grep and the judge match INITED by one
    pattern, which reads libFuzzer's line and not the word elsewhere."""
    m = re.search(r"^INITED_ERE='([^']*)'$", script_src, re.M)
    assert m and m.group(1) == judge.INITED_ERE, (m and m.group(1), judge.INITED_ERE)
    for line, want in INITED_LINES:
        assert (re.search(judge.INITED_ERE, "INFO: Seed: 1\n" + line + "\n", re.M) is not None) == want, line


def test_watcher_and_judge_match_inited_by_one_pattern():
    check_one_inited_pattern(read(SCRIPT), load(JUDGE, "j"))


@needs_sh
def test_watchers_pattern_reads_the_lines_as_the_judge_does(tmp_path):
    # The same lines through grep -E, as the watcher runs it.
    ere = re.search(r"^INITED_ERE='([^']*)'$", read(SCRIPT), re.M).group(1)
    for i, (line, want) in enumerate(INITED_LINES):
        p = tmp_path / f"log{i}"
        p.write_text("INFO: Seed: 1\n" + line + "\n", newline="\n")
        rc = subprocess.run(["sh", "-c", 'grep -Eqs "$1" "$2"', "sh", ere, p.as_posix()]).returncode
        assert (rc == 0) == want, line


INITED_PATTERN_CONTROLS = [
    ("watcher-any-inited", ("INITED_ERE='^#[0-9]+.INITED([^A-Za-z0-9_]|$)'", "INITED_ERE='INITED'"), None),
    ("judge-another-pattern", None, ('INITED_ERE = r"^#[0-9]+.INITED([^A-Za-z0-9_]|$)"', 'INITED_ERE = r"INITED"')),
]


@pytest.mark.parametrize("name,sedit,jedit", INITED_PATTERN_CONTROLS, ids=[c[0] for c in INITED_PATTERN_CONTROLS])
def test_one_inited_pattern_control_fails(name, sedit, jedit):
    src = read(SCRIPT)
    if sedit:
        assert src.count(sedit[0]) == 1
        src = src.replace(*sedit)
    with pytest.raises(AssertionError):
        check_one_inited_pattern(src, load(JUDGE, "hr25_judge_ip_" + name.replace("-", "_"), jedit))


CAMPAIGN_COUNT_CONTROLS = [
    ("oom-count-printed", ('    echo $((oom1 - oom0)) > "$priv/oom-$t"', '    echo $((oom1 - oom0))')),
    ("kernel-log-printed", ("  k=$(sudo -n dmesg 2> /dev/null) ||", "  sudo -n dmesg\n  k=$(sudo -n dmesg 2> /dev/null) ||")),
    ("no-watcher", ('      watch_inited "$d" "$s0" > /dev/null 2>&1 &\n', "")),
]


@needs_sh
@pytest.mark.parametrize("name,edit", CAMPAIGN_COUNT_CONTROLS, ids=[c[0] for c in CAMPAIGN_COUNT_CONTROLS])
def test_script_campaign_counts_control_fails(tmp_path, name, edit):
    src = read(SCRIPT)
    assert src.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check_campaign_counts(src.replace(*edit), tmp_path)


def check_lsan_control_sums(src, tmp_path):
    """D3's B1 on #823: lsan-control writes each replay's results to the
    private folder and prints only what the judge prints, summed over both
    targets, here with a fuzzer that reports on one target only; it does
    not run without the leak build's hand-over."""
    run, work = step_rig(src, tmp_path, 'case $0 in *dnp3_tcp*) exit 1 ;; esac\nexit 0',
                         python3_body='[ "$3" = delete-seeds ] && echo s1\n'
                                      '[ "$3" = lsan-control ] && echo "lsan-control, both targets: sums"\nexit 0')
    rc, out, err = run("lsan-control")
    assert rc != 0 and out == "", (out, err)
    (work / "fuzz" / "handover-leak").write_text("ok\n")
    rc, out, err = run("lsan-control")
    assert rc == 0, err
    for t in ("dnp3_tcp", "dnp3_udp"):
        assert t not in out and t not in err, (out, err)
    assert out == "lsan-control, both targets: sums\n", out
    rows = (work / "fuzz" / "private" / "lsan.tsv").read_text().split("\n")
    assert rows[:2] == ["dnp3_tcp\t1\t1\t1\t1\t1", "dnp3_udp\t1\t0\t0\t0\t0"], rows


@needs_sh
def test_script_lsan_control_prints_sums_only(tmp_path):
    check_lsan_control_sums(read(SCRIPT), tmp_path)


@needs_sh
def test_script_lsan_control_per_target_control_fails(tmp_path):
    # The control: a per-target line, as at 456e6ae1.
    edit = ('      echo "$t	$i	$c2a	$own	$end	$off" >> "$priv/lsan.tsv"\n',
            '      echo "$t	$i	$c2a	$own	$end	$off" >> "$priv/lsan.tsv"\n'
            '      echo "hr25_fuzz.sh: lsan-control $t: reported $own"\n')
    src = read(SCRIPT)
    assert src.count(edit[0]) == 1
    with pytest.raises(AssertionError):
        check_lsan_control_sums(src.replace(*edit), tmp_path)


def check_unpack_refuses_before_unpacking(src, tmp_path):
    """D3's condition 4 and D6's L3 on #823: a tar refused on its hash, on
    the form of the hash it is given, or on the checks that read it whole
    (here the member list, from the checker) is not unpacked, and the
    hand-over file holds the refusal."""
    run, work = step_rig(src, tmp_path, "exit 0", python3_body='[ "$3" = pre ] && { echo "the tar was refused on '
                                                              'its member list"; exit 1; }\nexit 0')
    tarf = tmp_path / "t.tar"
    with tarfile.open(tarf, "w") as tf:
        info = tarfile.TarInfo("fuzz/c1p/marker")
        info.size = 1
        tf.addfile(info, io.BytesIO(b"m"))
    good = hashlib.sha256(tarf.read_bytes()).hexdigest()
    marker = work / "fuzz" / "c1p" / "marker"
    for want, reason in (("0" * 64, "the tar was refused on its hash"),
                         (good[:63], "the tar's hash from the build job is not 64 hex digits"),
                         (good.upper(), "the tar's hash from the build job is not 64 hex digits"),
                         (good, "the tar was refused on its member list")):
        rc, out, err = run("unpack", "build", tarf.as_posix(), want)
        assert rc != 0, (want, out, err)
        ho = work / "fuzz" / "handover-build"
        assert ho.exists() and ho.read_text().strip() == reason, want
        assert not marker.exists(), want
        assert (work / "fuzz" / "c2a" / "zeekpath").exists(), want


@needs_sh
def test_script_unpack_refuses_before_unpacking(tmp_path):
    check_unpack_refuses_before_unpacking(read(SCRIPT), tmp_path)


def check_unpack_refuses_on_post(src, tmp_path):
    """D6's N6 on #823: when `post` refuses (the binaries or the libraries
    they load differ from the record), the hand-over file holds its refusal,
    not `ok`, and the step fails; when it passes, the hand-over reads `ok`
    and one df line follows the match line (D6's N5)."""
    for case, body in (("refused", '[ "$3" = post ] && { echo "the binaries differ from the record"; exit 1; }\n'
                                    'exit 0'), ("passed", "exit 0")):
        t = tmp_path / case
        t.mkdir()
        run, work = step_rig(src, t, "exit 0", python3_body=body)
        for name, tool in (("ldd", "exit 0"), ("df", 'echo "df $*"')):
            (t / "bin" / name).write_text("#!/bin/sh\n" + tool + "\n", newline="\n")
            (t / "bin" / name).chmod(0o755)
        tarf = t / "t.tar"
        with tarfile.open(tarf, "w") as tf:
            for b in ("c1p", "c2", "c2a"):
                info = tarfile.TarInfo(f"fuzz/{b}/sharedlib")
                info.size = 7
                tf.addfile(info, io.BytesIO(b"lib.so\n"))
        want = hashlib.sha256(tarf.read_bytes()).hexdigest()
        # GNU tar reads "C:/..." as a remote host; Git Bash's form of the path
        # on Windows, the path itself elsewhere.
        tp = re.sub(r"^([A-Za-z]):/", lambda m: "/" + m.group(1).lower() + "/", tarf.as_posix())
        rc, out, err = run("unpack", "build", tp, want)
        hof = work / "fuzz" / "handover-build"
        assert hof.exists(), (case, rc, out, err)
        ho = hof.read_text().strip()
        if case == "refused":
            assert rc != 0 and ho == "the binaries differ from the record", (ho, out, err)
            assert "df " not in out, out
        else:
            assert rc == 0 and ho == "ok", (ho, out, err)
            last = out.rstrip("\n").split("\n")[-2:]
            assert len(last) == 2 and last[0].endswith("libraries match") and re.fullmatch(r"df -h /\S+/w", last[1]), out


@needs_sh
def test_script_unpack_refuses_when_post_refuses(tmp_path):
    check_unpack_refuses_on_post(read(SCRIPT), tmp_path)


UNPACK_POST_CONTROLS = [
    # D6's mutant: the line that refuses the hand-over when post fails, dropped.
    ("post-refusal-dropped", ('  [ $r = 0 ] || refuse "$(printf \'%s\\n\' "$out" | head -1)"\n  # D7\'s rule for the libraries just read',
                              '  # D7\'s rule for the libraries just read')),
    ("no-df-after-unpack", ('before the campaigns (D6\'s N5).\n  df -h "$work" | tail -1\n',
                            'before the campaigns (D6\'s N5).\n')),
]


@needs_sh
@pytest.mark.parametrize("name,edit", UNPACK_POST_CONTROLS, ids=[c[0] for c in UNPACK_POST_CONTROLS])
def test_script_unpack_post_control_fails(tmp_path, name, edit):
    src = read(SCRIPT)
    assert src.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check_unpack_refuses_on_post(src.replace(*edit), tmp_path)


@needs_sh
def test_script_unpack_control_unpacked_before_the_check_fails(tmp_path):
    # The control: the tar unpacked before its hash is checked.
    src = read(SCRIPT)
    first = '  printf \'%s\\n\' "$want" | grep -qx \'[0-9a-f]\\{64\\}\' || refuse'
    assert src.count(first) == 1
    src = src.replace(first, '  tar -xf "$tarf" -C "$work" --no-same-owner\n' + first)
    with pytest.raises(AssertionError):
        check_unpack_refuses_before_unpacking(src, tmp_path)


def check_unpack_packages(src, tmp_path):
    """D1's 7764929020: `unpack` names the toolchain's files to the owners
    rule before `pre` (a refusal there stops it before unpacking), hands
    `pre` the names and this checkout's pins, then names the loaded
    libraries to the rule and checks their packages against the build
    runner's list (and, for the leak build, the build job's), each refusal
    in the hand-over file."""
    for kind in ("build", "leak"):
        for case, body, reason in (
                ("toolchain", 'case "$4" in *toolchain-paths.txt) echo "no package owns a file the run reads: clang"; '
                              'exit 1 ;; esac\nexit 0', "no package owns a file the run reads: clang"),
                ("loaded", 'case "$4" in *loaded-paths-*) echo "no package owns a file the run reads: libc.so.6"; '
                           'exit 1 ;; esac\nexit 0', "no package owns a file the run reads: libc.so.6"),
                ("check", '[ "$3" = packages-check ] && { echo "the build runner and the fuzz runner differ"; exit 1; }\n'
                          'exit 0', "the build runner and the fuzz runner differ"),
                ("passed", "exit 0", None)):
            t = tmp_path / f"{kind}-{case}"
            t.mkdir()
            log = t / "calls"
            run, work = step_rig(src, t, "exit 0", python3_body=f'echo "$*" >> {log.as_posix()}\n' + body)
            for name, tool in (("ldd", "exit 0"), ("df", 'echo "df $*"')):
                (t / "bin" / name).write_text("#!/bin/sh\n" + tool + "\n", newline="\n")
                (t / "bin" / name).chmod(0o755)
            root = "c1p c2 c2a" if kind == "build" else "leak"
            tarf = t / "t.tar"
            with tarfile.open(tarf, "w") as tf:
                for b in root.split():
                    info = tarfile.TarInfo(f"fuzz/{b}/sharedlib")
                    info.size = 7
                    tf.addfile(info, io.BytesIO(b"lib.so\n"))
                info = tarfile.TarInfo(f"fuzz/{root.split()[0]}/marker")
                info.size = 1
                tf.addfile(info, io.BytesIO(b"m"))
            tp = re.sub(r"^([A-Za-z]):/", lambda m: "/" + m.group(1).lower() + "/", tarf.as_posix())
            rc, out, err = run("unpack", kind, tp, hashlib.sha256(tarf.read_bytes()).hexdigest())
            ho = (work / "fuzz" / f"handover-{kind}").read_text().strip()
            calls = log.read_text().split("\n")
            pre = [c for c in calls if " pre " in c]
            if case == "toolchain":
                assert rc != 0 and ho == reason and not pre, (kind, case, ho, out, err)
                assert not (work / "fuzz" / root.split()[0] / "marker").exists(), (kind, case)
                continue
            assert (work / "fuzz" / root.split()[0] / "marker").exists(), (kind, case)
            # `pre` is given the names and the pins, after the owners rule ran on the toolchain.
            assert len(pre) == 1 and re.search(rf"relevant-{kind}\.txt \S*pins-{kind}\.txt \S*c1p/record\.txt$", pre[0]), pre
            assert [c for c in calls if " owners " in c][0].split()[3].endswith("toolchain-paths.txt"), calls
            if case in ("loaded", "check"):
                assert rc != 0 and ho == reason, (kind, case, ho, out, err)
                continue
            assert rc == 0 and ho == "ok", (kind, ho, out, err)
            checks = [c for c in calls if " packages-check " in c]
            lists = checks[0].split()[5:]
            want = [f"fuzz/{'c1p' if kind == 'build' else 'leak'}/packages.txt"] + (["fuzz/c1p/packages.txt"] if kind == "leak" else [])
            assert [re.sub(r"^.*/(fuzz/[^/]+/packages.txt)$", r"\1", x) for x in lists] == want, lists
            assert any(" list-diff " in c for c in calls), calls
            loaded = [c.split() for c in calls if " owners " in c and "loaded-paths-" in c]
            assert len(loaded) == 1 and len(loaded[0]) == 7 and loaded[0][6].endswith("/fuzz/"), loaded
            assert "this runner:" in out and "kernel (recorded, not compared):" in out, out


@needs_sh
def test_script_unpack_names_the_packages_that_matter(tmp_path):
    check_unpack_packages(read(SCRIPT), tmp_path)


UNPACK_PACKAGES_CONTROLS = [
    ("toolchain-refusal-dropped", ('  out=$(relevant_names "$f/relevant-$kind.txt") || r=$?\n  printf \'%s\\n\' "$out"\n'
                                   '  [ $r = 0 ] || refuse "$(printf \'%s\\n\' "$out" | head -1)"\n',
                                   '  out=$(relevant_names "$f/relevant-$kind.txt") || r=$?\n  printf \'%s\\n\' "$out"\n')),
    ("loaded-refusal-dropped", ('"$f/loaded-names-$kind.txt" "$f/") || r=$?\n  printf \'%s\\n\' "$out"\n'
                                '  [ $r = 0 ] || refuse "$(printf \'%s\\n\' "$out" | head -1)"\n',
                                '"$f/loaded-names-$kind.txt" "$f/") || r=$?\n  printf \'%s\\n\' "$out"\n')),
    ("check-refusal-dropped", ('$lists) || r=$?\n  printf \'%s\\n\' "$out"\n  [ $r = 0 ] || refuse "$(printf \'%s\\n\' "$out" | head -1)"\n',
                               '$lists) || r=$?\n  printf \'%s\\n\' "$out"\n')),
    ("leak-not-against-the-build-job", ('  [ $kind = build ] || lists="$lists $f/c1p/packages.txt"\n', '')),
    ("pre-without-the-names", ('"$f/relevant-$kind.txt" "$f/pins-$kind.txt" "$f/c1p/record.txt"', '"$f/pins-$kind.txt" "$f/c1p/record.txt"')),
    ("loaded-in-the-build-tree-not-left-out", ('"$f/loaded-names-$kind.txt" "$f/")', '"$f/loaded-names-$kind.txt")')),
]


@needs_sh
@pytest.mark.parametrize("name,edit", UNPACK_PACKAGES_CONTROLS, ids=[c[0] for c in UNPACK_PACKAGES_CONTROLS])
def test_script_unpack_packages_control_fails(tmp_path, name, edit):
    src = read(SCRIPT)
    assert src.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check_unpack_packages(src.replace(*edit), tmp_path)


# --- The packages that matter (D1's 7764929020) --------------------------------

def owners_fixture(tmp_path):
    """A dpkg info folder of a few packages, a clang resource folder with one
    file that no package owns, and the path lines the script writes."""
    info = tmp_path / "info"
    info.mkdir(parents=True)
    res = tmp_path / "res"
    (res / "include").mkdir(parents=True)
    (res / "include" / "a.h").write_text("x")
    (res / "stray.txt").write_text("x")
    link = res / "lib"
    # dpkg names a multi-arch package's file list with an arch (libc6:amd64.list),
    # which Windows cannot hold in a file name: the names here have none, and
    # a test of the arch form is for POSIX only.
    pkgs = {"libc6": ["/usr/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"],
            "libstdc++6": ["/usr/lib/x86_64-linux-gnu/libstdc++.so.6.0.33", "/usr/lib/x86_64-linux-gnu/libstdc++.so.6"],
            "clang-18": ["/usr/bin/clang-18"],
            "libclang-common-18-dev": [(res / "include" / "a.h").as_posix()],
            "zlib1g": ["/usr/lib/x86_64-linux-gnu/libz.so.1"]}
    for p, files in pkgs.items():
        (info / f"{p}.list").write_text("/usr\n" + "".join(x + "\n" for x in files))
    (info / "not-a-list.txt").write_text("/usr/lib/x86_64-linux-gnu/libz.so.1\n")
    return info, res, link


def run_owners(tmp_path, strict, sweeps=(), exclude=None, mod=None, resolve=None):
    info, res, _ = owners_fixture(tmp_path)
    paths = tmp_path / "paths.txt"
    paths.write_text("".join(f"strict\t{x}\n" for x in strict) + "".join(f"sweep\t{(res if s is True else s).as_posix()}\n" for s in sweeps))
    mod = mod or load(BUILD, "hr25_build_o")
    out = tmp_path / "names.txt"
    kw = {"resolve": resolve} if resolve else {"resolve": lambda p: p}
    line = mod.owner_names(str(paths), str(info), str(out), exclude, **kw)
    return line, out.read_text().split()


def check_owners(tmp_path, mod=None):
    """The rule: the owners of the named files, by the forms a dpkg list may
    hold a path in (a folder merged into /usr, a symlink's target); a named
    file with no owner is refused, a swept folder's file without one is
    counted; the build tree's own files are left out."""
    strict = ["/lib/x86_64-linux-gnu/libc.so.6", "/lib64/../lib/x86_64-linux-gnu/ld-linux-x86-64.so.2".replace("/lib64/..", ""),
              "/usr/lib/x86_64-linux-gnu/libstdc++.so.6", "/usr/bin/clang-18", "/home/runner/fuzz/c1p/build/libhilti.so"]
    line, names = run_owners(tmp_path / "ok", strict, [True], exclude="/home/runner/fuzz/", mod=mod)
    assert names == ["clang-18", "libc6", "libclang-common-18-dev", "libstdc++6"], names
    assert line.endswith("1 swept files have no owner and are not compared by this rule)"), line
    # The symlink named by its target only.
    _, names = run_owners(tmp_path / "t", ["/usr/lib/x86_64-linux-gnu/libz.so.1"], mod=mod,
                          resolve=lambda p: p.replace("libz.so.1", "libz.so.1"))
    assert names == ["zlib1g"], names
    # A named file with no owner is refused, by its name.
    m = mod or load(BUILD, "hr25_build_o2")
    with pytest.raises(m.Refused, match="no package owns a file the run reads: libfoo.so.1"):
        run_owners(tmp_path / "lost", ["/usr/lib/x86_64-linux-gnu/libfoo.so.1", "/usr/bin/clang-18"], mod=m)
    # Not a file in the build tree: the same file, not excluded, is refused.
    with pytest.raises(m.Refused, match="no package owns a file the run reads: libhilti.so"):
        run_owners(tmp_path / "tree", ["/home/runner/fuzz/c1p/build/libhilti.so"], mod=m)
    # A line that is neither strict nor sweep is refused.
    info, _, _ = owners_fixture(tmp_path / "form")
    (tmp_path / "form" / "p.txt").write_text("other\t/usr/bin/x\n")
    with pytest.raises(m.Refused, match="a path line is not in its form"):
        m.owner_names(str(tmp_path / "form" / "p.txt"), str(info), str(tmp_path / "form" / "o.txt"))


def test_owners_rule(tmp_path):
    check_owners(tmp_path)


@pytest.mark.skipif(os.name != "posix", reason="a file name with a colon")
def test_owners_rule_names_a_multi_arch_package_with_its_arch(tmp_path):
    info = tmp_path / "info"
    info.mkdir()
    (info / "libc6:amd64.list").write_text("/usr/lib/x86_64-linux-gnu/libc.so.6\n")
    (info / "Bad Name.list").write_text("/usr/lib/x86_64-linux-gnu/libc.so.6\n")
    paths = tmp_path / "p"
    paths.write_text("strict\t/lib/x86_64-linux-gnu/libc.so.6\n")
    mod = load(BUILD, "hr25_build_ma")
    mod.owner_names(str(paths), str(info), str(tmp_path / "o"), resolve=lambda p: p)
    assert (tmp_path / "o").read_text() == "libc6:amd64\n"


OWNERS_MUTANTS = [
    ("strict-unowned-passes", ("        if not o:\n            b = posixpath.basename(p)", "        if False:\n            b = posixpath.basename(p)")),
    ("merged-usr-not-tried", ("    if path.startswith(ALIASED):\n", "    if False:\n")),
    ("build-tree-not-left-out", ("            if not (exclude and p.startswith(exclude)):\n", "            if True:\n")),
    ("swept-files-not-owned", ("    for p in swept:\n        o = own(p)\n        names |= o\n", "    for p in swept:\n        o = own(p)\n")),
    ("non-list-files-read", ('        if not fn.endswith(".list"):\n', "        if False:\n")),
    ("sweep-refuses-unowned", ("        unowned += not o\n", "        unowned += not o\n        ownerless.append('x') if not o else None\n")),
]


@pytest.mark.parametrize("name,edit", OWNERS_MUTANTS, ids=[c[0] for c in OWNERS_MUTANTS])
def test_owners_control_fails(tmp_path, name, edit):
    mod = load(BUILD, "hr25_build_om", edit)
    with pytest.raises(BaseException):
        check_owners(tmp_path, mod)


def test_packages_check_and_list_diff(tmp_path):
    mod = load(BUILD, "hr25_build_pc")
    here, build, other, names = (tmp_path / n for n in ("here", "build", "other", "names"))
    here.write_text("libssl3t64:amd64=3.0.13-0ubuntu3.18\nlibc6:amd64=2.39-0ubuntu8.12\nlinux-azure=7.0.0-1020\n")
    build.write_text("libssl3t64:amd64=3.0.13-0ubuntu3.18\nlibc6:amd64=2.39-0ubuntu8.12\nlinux-aws=7.0.0-1018\n")
    other.write_text("libssl3t64:amd64=3.0.13-0ubuntu3.19\nlibc6:amd64=2.39-0ubuntu8.12\n")
    names.write_text("libc6:amd64\nlibssl3t64:amd64\n")
    assert mod.packages_check(str(here), str(names), [str(build)]).startswith("packages that matter: equal")
    with pytest.raises(mod.Refused) as r:
        mod.packages_check(str(here), str(names), [str(build), str(other)])
    assert str(r.value) == ("the build runner and the fuzz runner differ\n  libssl3t64:amd64=3.0.13-0ubuntu3.18\n"
                            "  libssl3t64:amd64=3.0.13-0ubuntu3.19")
    buf = io.StringIO()
    old, sys.stdout = sys.stdout, buf
    try:
        assert mod.main(["list-diff", str(build), str(here)]) == 0
        assert mod.main(["list-diff", str(here), str(here)]) == 0
    finally:
        sys.stdout = old
    assert buf.getvalue() == ("the whole package lists differ in 2 lines (recorded, not compared):\n  linux-aws=7.0.0-1018\n"
                              "  linux-azure=7.0.0-1020\nthe whole package lists are equal\n")


def check_packages_check_refuses(mod, tmp_path):
    here, build, other, names = (tmp_path / n for n in ("here", "build", "other", "names"))
    here.write_text("libc6:amd64=2.39-0ubuntu8.12\n")
    build.write_text("libc6:amd64=2.39-0ubuntu8.12\n")
    other.write_text("libc6:amd64=2.39-0ubuntu8.13\n")
    names.write_text("libc6:amd64\n")
    try:
        mod.packages_check(str(here), str(names), [str(build), str(other)])
    except mod.Refused:
        return
    raise AssertionError("not refused")


PACKAGES_CHECK_MUTANTS = [
    ("only-the-first-build-list", ("    d = sorted({x for b in builds for x in relevant_diff(text(b), h, w)})\n",
                                   "    d = sorted({x for b in builds[:1] for x in relevant_diff(text(b), h, w)})\n")),
    ("nothing-compared", ("    if d:\n        raise Refused(\"the build runner and the fuzz runner differ\" + list_lines(d))\n    return \"packages that matter",
                          "    if False:\n        raise Refused(\"the build runner and the fuzz runner differ\" + list_lines(d))\n    return \"packages that matter")),
]


def test_packages_check_refuses_a_second_builds_difference(tmp_path):
    check_packages_check_refuses(load(BUILD, "hr25_build_pc2"), tmp_path)


@pytest.mark.parametrize("name,edit", PACKAGES_CHECK_MUTANTS, ids=[c[0] for c in PACKAGES_CHECK_MUTANTS])
def test_packages_check_control_fails(tmp_path, name, edit):
    with pytest.raises(AssertionError):
        check_packages_check_refuses(load(BUILD, "hr25_build_pcm", edit), tmp_path)


# --- The host a job runs on: recorded, not compared ----------------------------

def check_host_state(src, tmp_path):
    root = tmp_path / "root"
    for p, v in (("proc/sys/kernel/randomize_va_space", "2\n"), ("proc/sys/vm/mmap_rnd_bits", "32\n"),
                 ("proc/sys/vm/max_map_count", "1048576\n"), ("proc/sys/kernel/yama/ptrace_scope", "1\n"),
                 ("sys/kernel/mm/transparent_hugepage/enabled", "always [madvise] never\n"),
                 ("proc/cpuinfo", "processor : 0\nmodel name\t: AMD EPYC 7763 64-Core Processor\nflags\t\t: fpu sse avx2 \n"),
                 ("proc/meminfo", "MemTotal:       16379000 kB\nMemFree: 1 kB\n")):
        (root / p).parent.mkdir(parents=True, exist_ok=True)
        (root / p).write_text(v)
    body = shell_function(src, "host_state") + f'host_state "{root.as_posix()}"\n'
    rc, out, err = run_shell(tmp_path, body, {"uname": "echo 7.0.0-1020-azure", "nproc": "echo 4"})
    assert rc == 0, err
    lines = out.split("\n")
    assert lines[0] == "kernel (recorded, not compared): 7.0.0-1020-azure", out
    assert lines[1] == ("kernel settings (recorded, not compared): randomize_va_space 2, mmap_rnd_bits 32, mmap_rnd_compat_bits "
                        "unavailable, ptrace_scope 1, transparent_hugepage madvise, max_map_count 1048576, overcommit_memory unavailable"), out
    flags = hashlib.sha256(b"avx2\nfpu\nsse\n").hexdigest()  # sorted, one per line, the trailing space dropped
    assert lines[2] == (f"cpu (recorded, not compared): model AMD EPYC 7763 64-Core Processor, flags sha256 {flags}, cpus 4, "
                        "memory 16379000 kB"), out


@needs_sh
def test_script_host_state_records_the_hosts_settings(tmp_path):
    check_host_state(read(SCRIPT), tmp_path)


HOST_STATE_MUTANTS = [
    ("thp-not-the-bracketed-word", ("sed -n 's/.*\\[\\(.*\\)\\].*/\\1/p'", "sed -n 's/^\\(.*\\) .*/\\1/p'")),
    ("flags-not-sorted", ("LC_ALL=C sort | sha256sum", "sha256sum")),
    ("ptrace-scope-not-read", ("ptrace_scope $(hv /proc/sys/kernel/yama/ptrace_scope), ", "")),
    ("mmap-rnd-bits-not-read", ("mmap_rnd_bits $(hv /proc/sys/vm/mmap_rnd_bits), ", "")),
    ("cpu-model-not-read", ("model $( { sed -n 's/^model name", "model $( { sed -n 's/^vendor name")),
]


@needs_sh
@pytest.mark.parametrize("name,edit", HOST_STATE_MUTANTS, ids=[c[0] for c in HOST_STATE_MUTANTS])
def test_script_host_state_control_fails(tmp_path, name, edit):
    src = read(SCRIPT)
    assert src.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check_host_state(src.replace(*edit), tmp_path)


def check_toolchain_paths(src, tmp_path):
    """The files the owners rule is given before unpacking: each tool, found
    and fully resolved, and the libraries and loader that ldd names for it
    (as strict lines), clang's resource folder and its GCC installation
    (as swept folders)."""
    bin_ = tmp_path / "bin"
    ldd = ('printf "\\tlinux-vdso.so.1 (0x00007ffc)\\n\\tlibLLVM.so.18.1 => /lib/x86_64-linux-gnu/libLLVM.so.18.1 (0x00007f01)\\n'
           '\\t/lib64/ld-linux-x86-64.so.2 (0x00007f02)\\n\\tlibgone.so => not found\\n"')
    clang = ('case "$1" in -print-resource-dir) echo /usr/lib/llvm-18/lib/clang/18 ;; '
             '-v) echo "Selected GCC installation: /usr/lib/gcc/x86_64-linux-gnu/14" >&2 ;; esac')
    stubs = {"ldd": ldd, "clang-18": clang, "clang++-18": clang, "llvm-profdata-18": clang, "llvm-cov-18": clang}
    body = shell_function(src, "toolchain_paths") + 'V=18\ntoolchain_paths\n'
    rc, out, err = run_shell(tmp_path, body, stubs)
    assert rc == 0, err
    lines = out.split("\n")
    for t in ("clang-18", "clang++-18", "llvm-profdata-18", "llvm-cov-18"):
        assert any(x.startswith("strict\t") and x.endswith("/" + t) for x in lines), (t, out)
    assert lines.count("strict\t/lib/x86_64-linux-gnu/libLLVM.so.18.1") == 4, out
    assert lines.count("strict\t/lib64/ld-linux-x86-64.so.2") == 4, out
    assert not any("vdso" in x or "gone" in x for x in lines), out
    assert lines.count("sweep\t/usr/lib/llvm-18/lib/clang/18") == 1 and lines.count("sweep\t/usr/lib/gcc/x86_64-linux-gnu/14") == 1, out


@needs_sh
def test_script_toolchain_paths(tmp_path):
    check_toolchain_paths(read(SCRIPT), tmp_path)


TOOLCHAIN_MUTANTS = [
    ("loader-not-named", ("s|^[[:space:]]*\\(/[^ ]*\\) (0x[0-9a-f]*)\\$|strict${tab}\\1|p\"\n  done", "\"\n  done")),
    ("one-tool-only", ("for t in clang-$V clang++-$V llvm-profdata-$V llvm-cov-$V; do\n    x=$(command", "for t in clang-$V; do\n    x=$(command")),
    ("no-gcc-folder", ("  [ -z \"$g\" ] || printf 'sweep\\t%s\\n' \"$g\"\n", "")),
    ("no-resource-folder", ("  printf 'sweep\\t%s\\n' \"$(clang-$V -print-resource-dir)\"\n", "")),
]


@needs_sh
@pytest.mark.parametrize("name,edit", TOOLCHAIN_MUTANTS, ids=[c[0] for c in TOOLCHAIN_MUTANTS])
def test_script_toolchain_paths_control_fails(tmp_path, name, edit):
    src = read(SCRIPT)
    assert src.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check_toolchain_paths(src.replace(*edit), tmp_path)


@needs_sh
def test_script_pin_lines_are_those_of_the_archives_record(tmp_path):
    check_pin_lines(read(SCRIPT), tmp_path)


@needs_sh
def test_script_pin_lines_control_a_changed_line_fails(tmp_path):
    src = read(SCRIPT)
    old = '  echo "A\'s patch: sha256 $HR25_PATCH_SHA256 (C2A only)"\n'
    assert src.count(old) == 1
    with pytest.raises(AssertionError):
        check_pin_lines(src.replace(old, old.replace("C2A only", "C2A")), tmp_path)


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


# --- The summary's campaign counts and the hand-over (#823's rulings) ------

def summary_lines(judge, f):
    out = summary_of(judge, f)
    check_no_leak(out)
    for t in judge.TARGETS:
        assert t not in out or "| target | build |" in out, t
    return out


def check_count_line_missing(judge, f):
    """D1's ruling 7669590487 item 4: a campaign that exits 0 without
    libFuzzer's count line has no result, and the run reads `unknown`."""
    run_judge(f, ("c2", "dnp3_udp", {"rc": 0, "stats": False}))
    out = summary_lines(judge, f)
    assert "campaigns with no result: 1." in out and "Verdict: **unknown**" in out, out


def test_summary_count_line_missing_is_no_result(tmp_path):
    check_count_line_missing(load(JUDGE, "j"), tmp_path)


def test_summary_count_line_control_fails(tmp_path):
    judge = load(JUDGE, "hr25_judge_cl", ("            if rc is None or ex is None:", "            if rc is None:"))
    with pytest.raises(AssertionError):
        check_count_line_missing(judge, tmp_path)


def check_exit_counts(judge, f):
    """TERM (124), KILL (137), libFuzzer's leak check turned off, and the
    OOM kills, as totals over the six campaigns."""
    run_judge(f, ("c1p", "dnp3_tcp", {"rc": 124, "stats": False, "inited": None}),
              ("c2a", "dnp3_udp", {"rc": 137, "stats": False}), ("c2", "dnp3_tcp", {"leak_off": True}),
              ("c1p", "dnp3_udp", {"rc": 137, "stats": False}), oom="1")
    out = summary_lines(judge, f)
    assert ("- Campaigns ended by `timeout`'s TERM (exit 124): 1; ended by KILL (exit 137): 2; OOM kills in the "
            "kernel's log during the campaign steps: 2.") in out, out
    assert "turned off its leak check after each input (counted; no verdict of its own): 1." in out, out
    assert "Verdict: **unknown**" in out


def test_summary_exit_and_oom_counts(tmp_path):
    check_exit_counts(load(JUDGE, "j"), tmp_path)


EXIT_COUNT_CONTROLS = [
    ("kill-read-as-term", ("            kill += rc == 137", "            kill += rc == 124")),
    ("leak-off-not-counted", ('            leak_off += "INFO: libFuzzer disabled leak detection after every '
                              'mutation." in log', "            leak_off += 0")),
    ("oom-per-target", ("        oom = oom + int(v) if oom is not None and v.isdigit() else None",
                        "        oom = int(v) if v.isdigit() else None")),
]


@pytest.mark.parametrize("name,edit", EXIT_COUNT_CONTROLS, ids=[c[0] for c in EXIT_COUNT_CONTROLS])
def test_summary_exit_count_control_fails(tmp_path, name, edit):
    judge = load(JUDGE, "hr25_judge_ec_" + name.replace("-", "_"), edit)
    with pytest.raises(AssertionError):
        check_exit_counts(judge, tmp_path)


def check_leak_off_no_verdict(judge, f):
    """D6's ruling on #823 section 2(c): the leak check turned off is counted
    in every campaign, with no verdict of its own."""
    run_judge(f, *[(b, t, {"leak_off": True}) for t in judge.TARGETS for b in judge.BUILDS])
    out = summary_lines(judge, f)
    assert "Verdict: **pass**" in out and "(counted; no verdict of its own): 6." in out, out


def test_summary_leak_check_off_has_no_verdict(tmp_path):
    check_leak_off_no_verdict(load(JUDGE, "j"), tmp_path)


def test_summary_leak_check_off_control_fails(tmp_path):
    judge = load(JUDGE, "hr25_judge_lo", ("or oom is None or oom):", "or oom is None or oom or leak_off):"))
    with pytest.raises(AssertionError):
        check_leak_off_no_verdict(judge, tmp_path)


def check_seed_pass_bound(judge, f):
    """D6's ruling on #823 section 2(c): a seed pass that ends at the bound
    counts as within it; one second over, a negative second, or a log with
    no INITED line, is counted and reads `unknown`."""
    bound = int(env_file()["HR25_FUZZ_SEED_PASS_SECONDS"])
    # 0 is a pass that ended within the first second; a negative second is no time since the start.
    for at, want, verdict in ((bound, 0, "pass"), (0, 0, "pass"), (bound + 1, 1, "unknown"), (None, 1, "unknown"),
                              (-1, 1, "unknown"), (-1000, 1, "unknown")):
        g = f / str(at)
        run_judge(g, ("c2a", "dnp3_tcp", {"inited": at}))
        out = summary_lines(judge, g)
        assert f"did not end within {bound} s of the fuzzer's start (a log with no INITED line counts): {want}." \
            in out, (at, out)
        assert f"Verdict: **{verdict}**" in out, (at, out)


def test_summary_seed_pass_bound(tmp_path):
    check_seed_pass_bound(load(JUDGE, "j"), tmp_path)


SEED_PASS_CONTROLS = [
    ("off-by-one", ("or at > bound", "or at >= bound")),
    ("count-ignored", (" or (seed_over or own_report)", " or own_report")),
    ("negative-passes", ("or at < 0 or at > bound", "or at > bound")),
    ("no-inited-not-counted", ("            seed_over += not has_inited or at is None or bound is None or at < 0 or at > bound",
                               "            seed_over += at is not None and at > bound")),
]


@pytest.mark.parametrize("name,edit", SEED_PASS_CONTROLS, ids=[c[0] for c in SEED_PASS_CONTROLS])
def test_summary_seed_pass_control_fails(tmp_path, name, edit):
    judge = load(JUDGE, "hr25_judge_sp_" + name.replace("-", "_"), edit)
    with pytest.raises(AssertionError):
        check_seed_pass_bound(judge, tmp_path)


def check_inited_withheld(judge, f):
    """D3's condition on 7669411253, with D3's B1 and D6's B1 on #823: the
    two seed-pass counts print when no campaign ended by the fuzzer's own
    report, and both are withheld when one did (a report exit and an input
    left). No printed line is read from an INITED line or an `inited` file
    then: the summary is the same whether the reporting campaign's log has
    its INITED line or not, and whatever second its `inited` file holds.
    D3's B2 on #823: the verdict too, so a report at or after its pinned
    time, in a held class, with all else clean, reads `unknown` each way."""
    run_judge(f / "clean")
    out = summary_lines(judge, f / "clean")
    assert "- Campaigns whose seed pass ended (libFuzzer's INITED line): 6." in out, out
    assert "(a log with no INITED line counts): 0." in out, out
    withheld = "withheld, since a campaign ended by the fuzzer's own report."
    outs = []
    for name, at in (("none", None), ("in-time", 40), ("late", 9999)):
        g = f / ("report-" + name)
        run_judge(g, ("c2a", "dnp3_udp", {"rc": 77, "artifacts": (ART,), "inited": at}))
        write_replay(g, ("dnp3_udp", "c2a", "0", "0", "77"))
        out = summary_lines(judge, g)
        assert "- Campaigns whose seed pass ended (libFuzzer's INITED line): " + withheld in out, out
        assert "(a log with no INITED line counts): " + withheld in out, out
        outs.append(out)
    assert outs[0] == outs[1] == outs[2], outs
    outs = []
    for name, at in (("none", None), ("in-time", 40), ("late", 9999)):
        g = f / ("held-" + name)
        run_judge(g, ("c2a", "dnp3_udp", {"rc": 77, "artifacts": (ART,), "inited": at}))
        write_replay(g, ("dnp3_udp", "c2a", "77", "77", "77"))
        out = summary_lines(judge, g)
        assert "Verdict: **unknown**" in out and "- Campaigns ended by a report before their time: 0;" in out, out
        assert "- Campaigns whose seed pass ended (libFuzzer's INITED line): " + withheld in out, out
        outs.append(out)
    assert outs[0] == outs[1] == outs[2], outs


def test_summary_inited_count_withheld_beside_a_report(tmp_path):
    check_inited_withheld(load(JUDGE, "j"), tmp_path)


INITED_CONTROLS = [
    ("printed-anyway", ('"withheld, since a campaign ended by the fuzzer\'s own report." if own_report else f"{inited}."',
                        '"withheld, since a campaign ended by the fuzzer\'s own report." if False else f"{inited}."')),
    ("seed-pass-count-printed-anyway", (
        '"withheld, since a campaign ended by the fuzzer\'s own report." if own_report else f"{seed_over}."',
        '"withheld, since a campaign ended by the fuzzer\'s own report." if False else f"{seed_over}."')),
    ("verdict-reads-seed-pass", ("(seed_over or own_report)", "seed_over")),
    ("artifact-not-a-report", ("            own_report += (rc is not None and rc not in (0, 124, 137)) or n > 0",
                               "            own_report += False")),
]


@pytest.mark.parametrize("name,edit", INITED_CONTROLS, ids=[c[0] for c in INITED_CONTROLS])
def test_summary_inited_withheld_control_fails(tmp_path, name, edit):
    judge = load(JUDGE, "hr25_judge_iw_" + name.replace("-", "_"), edit)
    with pytest.raises(AssertionError):
        check_inited_withheld(judge, tmp_path)


def check_oom_unknown(judge, f):
    # An OOM kill, or a kernel log that could not be read, reads `unknown`.
    for oom, shown in (("2", "4"), ("-", "-")):
        g = f / ("n" if oom == "-" else oom)
        run_judge(g, oom=oom)
        out = summary_lines(judge, g)
        assert "Verdict: **unknown**" in out and f"during the campaign steps: {shown}." in out, (oom, out)


def test_summary_oom_is_unknown(tmp_path):
    check_oom_unknown(load(JUDGE, "j"), tmp_path)


def test_summary_oom_control_fails(tmp_path):
    judge = load(JUDGE, "hr25_judge_oom", ("\n          or oom is None or oom):", "):"))
    with pytest.raises(AssertionError):
        check_oom_unknown(judge, tmp_path)


def check_handover(judge, f):
    """D6's L1 to L3 on #823: a hand-over refused, or not run, reads
    `unknown`, stated; so does the smoke's leak build's."""
    for name, build, leak, line in (("refused", "the tar was refused on its hash", None, "refused; no campaign ran."),
                                    ("missing", None, None, "did not run; no campaign ran."),
                                    ("leak", "ok", "the leak build's runner differs from the build job's",
                                     "refused; no campaign ran.")):
        g = f / name
        run_judge(g, handover=build)
        if leak:
            (g / "handover-leak").write_text(leak + "\n")
        out = summary_lines(judge, g)
        assert "Verdict: **unknown**" in out and f"- Hand-over from the build job: {line}" in out, (name, out)
        assert "runner differs" not in out and "refused on its hash" not in out
    g = f / "ok"
    run_judge(g)
    (g / "handover-leak").write_text("ok\n")
    assert "- Hand-over from the build job: ok." in summary_lines(judge, g)


def test_summary_refused_hand_over_is_unknown(tmp_path):
    check_handover(load(JUDGE, "j"), tmp_path)


HANDOVER_CONTROLS = [
    ("verdict-ignores-it", ('    if not hand_ok or b7 != "ok":', '    if b7 != "ok":')),
    ("leak-ignored", ('hand["build"] == "ok" and hand["leak"] in (None, "ok")', 'hand["build"] == "ok"')),
]


@pytest.mark.parametrize("name,edit", HANDOVER_CONTROLS, ids=[c[0] for c in HANDOVER_CONTROLS])
def test_summary_hand_over_control_fails(tmp_path, name, edit):
    judge = load(JUDGE, "hr25_judge_ho_" + name.replace("-", "_"), edit)
    with pytest.raises(AssertionError):
        check_handover(judge, tmp_path)


# --- cov-delete's reach, measured in the job (D6's finding, option (i)) -----

def check_delete_reach(judge, tmp_path):
    """On each target, the merged profile of its cov-delete replays on C2A
    shows the remake site run; a target whose replays all exit 0 without it,
    or with no profile, is `no`."""
    got = coverage_of(tmp_path / "both", judge)
    assert got[("cov-delete", "dnp3_tcp")] == "yes" and got[("cov-delete", "dnp3_udp")] == "yes", got
    g = tmp_path / "udp-not"
    (g / "private" / "del-dnp3_udp").mkdir(parents=True)
    (g / "private" / "del-dnp3_udp" / "lcov.info").write_text(remake_lcov(judge, False))
    got = coverage_of(g, judge)
    assert got[("cov-delete", "dnp3_tcp")] == "yes" and got[("cov-delete", "dnp3_udp")] == "no", got
    got = coverage_of(tmp_path / "no-profile", judge, no_delete={"dnp3_tcp"})
    assert got[("cov-delete", "dnp3_tcp")] == "no" and got[("cov-delete", "dnp3_udp")] == "yes", got


def test_coverage_cov_delete_needs_the_remake_reached(tmp_path):
    check_delete_reach(load(JUDGE, "j"), tmp_path)


DELETE_REACH_CONTROLS = [
    ("exits-only", (" and dele[t][1] == want and reach\n", " and dele[t][1] == want\n")),
    ("any-line", ("    return da.get(line, 0) >= 1\n", "    return any(v > 0 for v in da.values())\n")),
]


@pytest.mark.parametrize("name,edit", DELETE_REACH_CONTROLS, ids=[c[0] for c in DELETE_REACH_CONTROLS])
def test_coverage_cov_delete_reach_control_fails(tmp_path, name, edit):
    judge = load(JUDGE, "hr25_judge_dr_" + name.replace("-", "_"), edit)
    with pytest.raises(AssertionError):
        check_delete_reach(judge, tmp_path)


# --- lsan-control, replay by replay (D6's ruling on #823, section 2) --------

def lsan_case(judge, f, rows, missing=()):
    """lsan.tsv from rows (target, n, reach, own, end, off), each replay's
    lcov from its reach, and the judge's printed line and exit code."""
    (f / "private").mkdir(parents=True)
    cc = f / "DNP3.cc"
    cc.write_text(synthetic_dnp3cc(judge))
    tsv = ""
    for t, n, reach, own, end, off in rows:
        tsv += f"{t}\t{n}\t0\t{77 if own else 0}\t{77 if end else 0}\t{77 if off else 0}\n"
        if (t, n) not in missing:
            p = f / "private" / f"lsan-{t}-{n}" / "lcov.info"
            p.parent.mkdir(parents=True)
            p.write_text(remake_lcov(judge, reach))
    (f / "private" / "lsan.tsv").write_text(tsv)
    buf = io.StringIO()
    old, sys.stdout = sys.stdout, buf
    try:
        rc = judge.lsan_control(str(f), str(cc), judge.SITEMAP_PATCH)
    finally:
        sys.stdout = old
    out = buf.getvalue()
    for t in judge.TARGETS:
        assert t not in out, out
    return rc, out


def all_rows(over=None):
    """Every replay reaching and reported on both leak legs, except those
    `over` gives as (reach, own, end, off)."""
    n = int(env_file()["HR25_FUZZ_DELETE_SEEDS"])
    rows = [[t, k, True, True, True, False] for t in ("dnp3_tcp", "dnp3_udp") for k in range(1, n + 1)]
    for (t, k), v in (over or {}).items():
        rows[[r[:2] for r in rows].index([t, k])] = [t, k, *v]
    return rows


def check_lsan_control(judge, f):
    rc, out = lsan_case(judge, f / "met", all_rows())
    assert rc == 0 and out.endswith("reach unknown: 0. lsan-control: met\n"), out
    assert "replays 12; reaching the remake site on C2A: 12; reported under HR-25's options: 12;" in out, out
    # Equal totals that hide one mismatch each way: not met (D6: compare each
    # replay, not the totals). The third leg follows the reach here.
    rows = all_rows({("dnp3_tcp", 1): (True, False, True, False), ("dnp3_udp", 2): (False, True, False, False)})
    rc, out = lsan_case(judge, f / "each-way", rows)
    assert rc == 1 and "reaching and not reported: 1; reported and not reaching: 1;" in out, out
    # A target with no reaching replay.
    rows = all_rows({("dnp3_udp", k): (False, False, False, False) for k in range(1, 7)})
    rc, out = lsan_case(judge, f / "no-target", rows)
    assert rc == 1 and "targets with no reaching replay: 1;" in out, out
    # The third leg (libFuzzer's leak check off, ASan's on) misses one.
    rows = all_rows({("dnp3_tcp", 3): (True, True, False, False)})
    rc, out = lsan_case(judge, f / "third", rows)
    assert rc == 1 and "ASan's on, reaching and not reported: 1, reported and not reaching: 0;" in out, out
    # A report under detect_leaks=0.
    rows = all_rows({("dnp3_udp", 4): (True, True, True, True)})
    rc, out = lsan_case(judge, f / "off", rows)
    assert rc == 1 and "reported under detect_leaks=0: 1;" in out, out
    # A replay with no profile: its reach is unknown.
    rc, out = lsan_case(judge, f / "unknown", all_rows(), missing={("dnp3_tcp", 6)})
    assert rc == 1 and "reach unknown: 1." in out, out
    # Fewer replays than the pin.
    rc, out = lsan_case(judge, f / "short", all_rows()[:-1])
    assert rc == 1 and "replays 11;" in out, out


def test_lsan_control_compares_each_replay(tmp_path):
    check_lsan_control(load(JUDGE, "j"), tmp_path)


LSAN_CONTROLS = [
    ("totals", ("    met = (want > 0 and n == len(TARGETS) * want and a == 0 and b == 0 and t == 0",
                "    met = (want > 0 and n == len(TARGETS) * want and r == p and t == 0")),
    ("no-target-rule", (" and a == 0 and b == 0 and t == 0 and ", " and a == 0 and b == 0 and ")),
    ("no-third-leg", (" and ea == 0 and eb == 0\n", "\n")),
    ("off-ignored", ("           and off == 0 and unk == 0", "           and unk == 0")),
    ("unknown-ignored", ("           and off == 0 and unk == 0", "           and off == 0")),
    ("count-not-pinned", ("want > 0 and n == len(TARGETS) * want and", "want > 0 and")),
]


@pytest.mark.parametrize("name,edit", LSAN_CONTROLS, ids=[c[0] for c in LSAN_CONTROLS])
def test_lsan_control_control_fails(tmp_path, name, edit):
    judge = load(JUDGE, "hr25_judge_lc_" + name.replace("-", "_"), edit)
    with pytest.raises(AssertionError):
        check_lsan_control(judge, tmp_path)


# --- The build tar: links, notices, record, glibc and the hand-over --------

BUILD = os.path.join(HERE, "hr25_build.py")
TEMPLATE = os.path.join(HERE, "hr25-build-README.txt")
MANIFEST = os.path.join(HERE, "hr25-licence-files.sha256")
RUN_ID, COMMIT = "46253557550", "68871aed799bae80f8e67d49427854d3b8ef8838"


def h(data):
    return hashlib.sha256(data).hexdigest()


NINJA = """rule CXX_COMPILER__zeek_Debug
  command = clang++
build src/CMakeFiles/zeek.dir/a.cc.o: CXX_COMPILER__zeek_Debug {tree}/src/a.cc || cmake_object_order_depends_target_zeek
  FLAGS = -O1
build auxil/c-ares/CMakeFiles/c-ares.dir/b.c.o: C_COMPILER__c-ares_Debug ../auxil/c-ares/src/lib/b.c
build src/libzeek_fuzzer_shared.so: CXX_SHARED_LIBRARY_LINKER__zeek_fuzzer_shared_Debug src/CMakeFiles/zeek.dir/a.cc.o | auxil/c-ares/libcares.a /usr/lib/x86_64-linux-gnu/libpcap.so
  LINK_FLAGS = -fsanitize=address,undefined -fprofile-instr-generate
  LINK_LIBRARIES = auxil/c-ares/libcares.a  auxil/broker/libbroker/libbroker.so.4  auxil/spicy/lib/libhilti.so  auxil/spicy/lib/libspicy.so  /usr/lib/x86_64-linux-gnu/libpcap.so  /usr/lib/x86_64-linux-gnu/libssl.so  /usr/lib/x86_64-linux-gnu/libcrypto.so  -ldl  -lpthread  -lresolv
  LINK_PATH = -L{tree}/build/auxil
build auxil/broker/libbroker/libbroker.so.2.8 | auxil/broker/libbroker/libbroker.so.4 auxil/broker/libbroker/libbroker.so: CXX_SHARED_LIBRARY_LINKER__broker_Debug auxil/broker/libbroker/CMakeFiles/broker.dir/b.cc.o
  LINK_LIBRARIES = auxil/broker/3rdparty/caf/libcaf_core.a  /usr/lib/x86_64-linux-gnu/libssl.so  /usr/lib/x86_64-linux-gnu/libcrypto.so  -lrt
build auxil/spicy/lib/libhilti.so: CXX_SHARED_LIBRARY_LINKER__hilti_Debug auxil/spicy/hilti/CMakeFiles/hilti.dir/h.cc.o
  LINK_LIBRARIES = auxil/spicy/3rdparty/libjustrx.a  -lm
build auxil/spicy/lib/libspicy.so: CXX_SHARED_LIBRARY_LINKER__spicy_Debug auxil/spicy/spicy/CMakeFiles/spicy.dir/s.cc.o | auxil/spicy/lib/libhilti.so
  LINK_LIBRARIES = auxil/spicy/lib/libhilti.so  auxil/spicy/3rdparty/libfiber.a  -ldl
build src/fuzzers/zeek-dnp3_tcp-fuzzer: CXX_EXECUTABLE_LINKER__zeek-dnp3_tcp-fuzzer_Debug src/fuzzers/CMakeFiles/t.dir/x.cc.o | src/libzeek_fuzzer_shared.so
  LINK_LIBRARIES = -Wl,-rpath,{tree}/build/src:  src/libzeek_fuzzer_shared.so  -lstdc++
build src/fuzzers/zeek-dnp3_udp-fuzzer: CXX_EXECUTABLE_LINKER__zeek-dnp3_udp-fuzzer_Debug src/fuzzers/CMakeFiles/u.dir/x.cc.o | src/libzeek_fuzzer_shared.so
  LINK_LIBRARIES = -Wl,-rpath,{tree}/build/src:  src/libzeek_fuzzer_shared.so
"""
NEEDED = """== ./src/libzeek_fuzzer_shared.so
 0x0000000000000001 (NEEDED)             Shared library: [libbroker.so.4]
 0x0000000000000001 (NEEDED)             Shared library: [libhilti.so]
 0x0000000000000001 (NEEDED)             Shared library: [libspicy.so]
 0x0000000000000001 (NEEDED)             Shared library: [libpcap.so.0.8]
 0x0000000000000001 (NEEDED)             Shared library: [libssl.so.3]
 0x0000000000000001 (NEEDED)             Shared library: [libcrypto.so.3]
 0x0000000000000001 (NEEDED)             Shared library: [libstdc++.so.6]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
== src/fuzzers/zeek-dnp3_tcp-fuzzer
 0x0000000000000001 (NEEDED)             Shared library: [libzeek_fuzzer_shared.so]
 0x0000000000000001 (NEEDED)             Shared library: [libbroker.so.4]
 0x0000000000000001 (NEEDED)             Shared library: [libgcc_s.so.1]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
== src/fuzzers/zeek-dnp3_udp-fuzzer
 0x0000000000000001 (NEEDED)             Shared library: [libzeek_fuzzer_shared.so]
 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]
"""
# The build tree's shared objects by soname, as hr25_fuzz.sh writes them.
SONAMES = ("libzeek_fuzzer_shared.so\tsrc/libzeek_fuzzer_shared.so\n"
           "libbroker.so.4\tauxil/broker/libbroker/libbroker.so.2.8\n"
           "libhilti.so\tauxil/spicy/lib/libhilti.so\n"
           "libspicy.so\tauxil/spicy/lib/libspicy.so\n"
           "libkqueue.so.0\tlibkqueue-build/libkqueue.so.0\n")


def check_links(tmp_path, ninja=NINJA, needed=NEEDED, mod=None, refused=None, sonames=SONAMES):
    """links on the fixture: with refused None it must pass; otherwise it
    must refuse in exactly those words (one line for each thing refused, in
    any stage), which name what it refused (D6's N4 on #823)."""
    mod = mod or load(BUILD, "hr25_build_l")
    b = tmp_path / "zeek-9.0.1" / "build"
    b.mkdir(parents=True, exist_ok=True)
    # The tree as the runner names it, so that the test reads the same on a
    # host whose paths are not POSIX.
    tree = "/home/runner/work/_temp/hr25-fuzz/fuzz/c1p/zeek-9.0.1"
    (b / "build.ninja").write_text(ninja.replace("{tree}", tree))
    (b / "needed.txt").write_text(needed)
    (b / "sonames.txt").write_text(sonames)
    try:
        mod.links(str(b / "build.ninja"), str(b / "needed.txt"), str(b / "sonames.txt"), tree)
    except mod.Refused as r:
        assert refused is not None, str(r)
        assert str(r) == refused.replace("{tree}", tree), str(r)
        return
    assert refused is None, "links passed"


def test_links_compile_link_and_needed_within_the_statement(tmp_path):
    check_links(tmp_path)


COMPILE_REFUSED = "a compile edge has a source under a copyleft path: "
LINK_REFUSED = ("a link line names a library outside the build tree, the compiler runtime and the listed runner "
                "libraries: ")
LINK_CONTROLS = [
    # D6's B1 (a): one added compile edge under a copyleft path, relative,
    # or absolute as CMake writes a source inside the tree (D6's N3 on #823).
    ("copyleft-compiled", ("build auxil/c-ares/CMakeFiles", "build auxil/libunistd/CMakeFiles/u.dir/r.cpp.o: "
                           "CXX_COMPILER__unistd_Debug ../auxil/libunistd/uuid/randutils.cpp\nbuild auxil/c-ares/CMakeFiles"),
     COMPILE_REFUSED + "auxil/libunistd/uuid/randutils.cpp"),
    ("copyleft-compiled-absolute", (
        "build auxil/c-ares/CMakeFiles", "build auxil/libunistd/CMakeFiles/u.dir/r.cpp.o: "
        "CXX_COMPILER__unistd_Debug {tree}/auxil/libunistd/uuid/randutils.cpp\nbuild auxil/c-ares/CMakeFiles"),
     COMPILE_REFUSED + "auxil/libunistd/uuid/randutils.cpp"),
    # (b): one added archive from /usr/lib, or another runner library.
    ("archive-from-usr-lib", ("-ldl  -lpthread", "/usr/lib/x86_64-linux-gnu/libfoo.a  -ldl  -lpthread"),
     LINK_REFUSED + "/usr/lib/x86_64-linux-gnu/libfoo.a"),
    ("static-runner-library", ("-ldl  -lpthread", "/usr/lib/x86_64-linux-gnu/libpcap.a  -ldl  -lpthread"),
     LINK_REFUSED + "/usr/lib/x86_64-linux-gnu/libpcap.a"),
    ("another-l-library", ("  -lstdc++\n", "  -lstdc++  -lfoo\n"), LINK_REFUSED + "-lfoo"),
    ("an-outside-rpath", ("-Wl,-rpath,{tree}/build/src:  src/libzeek_fuzzer_shared.so  -lstdc++",
                          "-Wl,-rpath,/opt/x/lib:  src/libzeek_fuzzer_shared.so  -lstdc++"),
     LINK_REFUSED + "-Wl,-rpath,/opt/x/lib:"),
    # D6's B2 on #823: the same archive in LINK_FLAGS, alone or in a
    # -Wl,--whole-archive token, and an -l part of a -Wl, token.
    ("archive-from-usr-lib-in-link-flags", (
        "  LINK_FLAGS = -fsanitize=address,undefined -fprofile-instr-generate\n",
        "  LINK_FLAGS = -fsanitize=address,undefined -fprofile-instr-generate /usr/lib/x86_64-linux-gnu/libfoo.a\n"),
     LINK_REFUSED + "/usr/lib/x86_64-linux-gnu/libfoo.a"),
    ("whole-archive-in-link-flags", (
        "  LINK_FLAGS = -fsanitize=address,undefined -fprofile-instr-generate\n",
        "  LINK_FLAGS = -fsanitize=address,undefined -fprofile-instr-generate "
        "-Wl,--whole-archive,/usr/lib/x86_64-linux-gnu/libfoo.a,--no-whole-archive\n"),
     LINK_REFUSED + "-Wl,--whole-archive,/usr/lib/x86_64-linux-gnu/libfoo.a,--no-whole-archive"),
    ("an-l-part-in-link-flags", (
        "  LINK_FLAGS = -fsanitize=address,undefined -fprofile-instr-generate\n",
        "  LINK_FLAGS = -fsanitize=address,undefined -fprofile-instr-generate -Wl,--whole-archive,-lfoo\n"),
     LINK_REFUSED + "-Wl,--whole-archive,-lfoo"),
    ("a-link-edge-missing", ("build src/fuzzers/zeek-dnp3_udp-fuzzer:", "build src/fuzzers/zeek-dnp3_udp-other:"),
     "a link edge of the fuzzers or of libzeek_fuzzer_shared.so is missing"),
]


@pytest.mark.parametrize("name,edit,refused", LINK_CONTROLS, ids=[c[0] for c in LINK_CONTROLS])
def test_links_control_fails(tmp_path, name, edit, refused):
    # Each control is refused, in the words that name what it added.
    assert NINJA.count(edit[0]) == 1, edit[0]
    check_links(tmp_path, ninja=NINJA.replace(*edit), refused=refused)
    with pytest.raises(AssertionError):
        check_links(tmp_path, ninja=NINJA.replace(*edit))


LINK_CHECK_MUTANTS = [
    # D6's B2: LINK_FLAGS not read, as at e8cb4a47.
    ("link-flags-not-read", ('for k in ("LINK_FLAGS", "LINK_LIBRARIES", "LINK_PATH")',
                             'for k in ("LINK_LIBRARIES", "LINK_PATH")'), "archive-from-usr-lib-in-link-flags"),
    ("whole-archive-parts-not-read", ('                   if p and (not p.startswith("-") or p.startswith("-l")))',
                                      '                   if False)'), "whole-archive-in-link-flags"),
    # D6's N3: the absolute-path branch broken.
    ("absolute-source-not-read", ('rel = posixpath.relpath(i, tree) if i.startswith("/")',
                                  'rel = i if i.startswith("/")'), "copyleft-compiled-absolute"),
    # D6's N4: a refusal that names nothing.
    ("refusal-names-nothing", ('"listed runner libraries: " + ", ".join(bad))', '"listed runner libraries")'),
     "archive-from-usr-lib"),
]


@pytest.mark.parametrize("name,edit,case", LINK_CHECK_MUTANTS, ids=[c[0] for c in LINK_CHECK_MUTANTS])
def test_links_mutant_fails_its_control(tmp_path, name, edit, case):
    mod = load(BUILD, "hr25_build_lm_" + name.replace("-", "_"), edit)
    _, cedit, refused = next(c for c in LINK_CONTROLS if c[0] == case)
    check_links(tmp_path / "good", mod=mod)
    with pytest.raises(AssertionError):
        check_links(tmp_path / "bad", ninja=NINJA.replace(*cedit), mod=mod, refused=refused)


@pytest.mark.parametrize("name,edit,refused", [
    # (c): one added NEEDED entry, named (D6's N4 on #823), or the entries
    # not read.
    ("one-added-entry", ("[libgcc_s.so.1]\n", "[libgcc_s.so.1]\n 0x01 (NEEDED)  Shared library: [libfoo.so.1]\n"),
     "a NEEDED entry is outside the listed runner libraries: libfoo.so.1 (in zeek-dnp3_tcp-fuzzer)"),
    ("one-binary-not-read", ("== src/fuzzers/zeek-dnp3_udp-fuzzer\n", ""),
     "the NEEDED entries of the three binaries were not read"),
], ids=["one-added-entry", "one-binary-not-read"])
def test_needed_control_fails(tmp_path, name, edit, refused):
    check_links(tmp_path, needed=NEEDED.replace(*edit), refused=refused)
    with pytest.raises(AssertionError):
        check_links(tmp_path, needed=NEEDED.replace(*edit))


# --- D7's statement of 2026-12-16 on #823: the build tree's shared objects --

def sonames_without(*names):
    return "".join(x for x in SONAMES.splitlines(True) if x.split("\t")[0] not in names)


NOT_IN_TREE = "a NEEDED build-tree library has no file of its soname in the build tree: "
RUNNER_NAME_IN_TREE = "a file in the build tree carries a runner library's soname: "
OUTSIDE = "a NEEDED entry is outside the listed runner libraries: "
def more_needed():
    """C5's fixture: three names outside the list, over the three binaries
    (libfoo.so.1 in two, libkrb5.so.3 among them)."""
    udp = ("== src/fuzzers/zeek-dnp3_udp-fuzzer\n 0x0000000000000001 (NEEDED)             "
           "Shared library: [libzeek_fuzzer_shared.so]\n")
    assert NEEDED.count(udp) == 1
    return (NEEDED.replace("[libpcap.so.0.8]\n", "[libpcap.so.0.8]\n 0x01 (NEEDED)  Shared library: [libbar.so.2]\n")
            .replace("[libgcc_s.so.1]\n", "[libgcc_s.so.1]\n 0x01 (NEEDED)  Shared library: [libfoo.so.1]\n")
            .replace(udp, udp + " 0x01 (NEEDED)  Shared library: [libfoo.so.1]\n"
                     " 0x01 (NEEDED)  Shared library: [libkrb5.so.3]\n"))

# The refusals of D1's 7760378573: each refused entry of each binary, in one
# run (C1 to C5 of D7's change).
SONAME_CONTROLS = [
    # C1: Broker NEEDED, and no file in the build tree carries its soname
    # (a runner's file of the name is not in the tree, so it never counts).
    ("c1-no-file-for-broker", dict(sonames=sonames_without("libbroker.so.4")), NOT_IN_TREE + "libbroker.so.4"),
    # C2: the same for Spicy's two.
    ("c2-no-file-for-hilti-and-spicy", dict(sonames=sonames_without("libhilti.so", "libspicy.so")),
     NOT_IN_TREE + "libhilti.so\n" + NOT_IN_TREE + "libspicy.so"),
    ("c2-no-file-for-the-fuzz-library", dict(sonames=sonames_without("libzeek_fuzzer_shared.so")),
     NOT_IN_TREE + "libzeek_fuzzer_shared.so"),
    # C3: a file in the build tree that carries a runner library's soname.
    ("c3-runner-soname-in-the-tree", dict(sonames=SONAMES + "libssl.so.3\tauxil/x/libssl.so.3\n"),
     RUNNER_NAME_IN_TREE + "libssl.so.3 (auxil/x/libssl.so.3)"),
    # C4: the runner's library of Broker's name, on a link line.
    ("c4-runner-broker-on-the-link-line",
     dict(ninja=("-ldl  -lpthread", "/usr/lib/x86_64-linux-gnu/libbroker.so  -ldl  -lpthread")),
     LINK_REFUSED + "/usr/lib/x86_64-linux-gnu/libbroker.so"),
    ("c4-l-broker-on-the-link-line", dict(ninja=("-ldl  -lpthread", "-lbroker  -ldl  -lpthread")),
     LINK_REFUSED + "-lbroker"),
    ("c4-runner-hilti-on-the-link-line",
     dict(ninja=("-ldl  -lpthread", "/usr/lib/x86_64-linux-gnu/libhilti.so  -ldl  -lpthread")),
     LINK_REFUSED + "/usr/lib/x86_64-linux-gnu/libhilti.so"),
    # C5: three names outside the list, over the three binaries: each named
    # once, with the binaries that need it; any other soname is refused,
    # `libkrb5.so.3` among them.
    ("c5-every-offender-of-every-binary", dict(needed=more_needed()),
     OUTSIDE + "libbar.so.2 (in libzeek_fuzzer_shared.so)\n"
     + OUTSIDE + "libfoo.so.1 (in zeek-dnp3_tcp-fuzzer, zeek-dnp3_udp-fuzzer)\n"
     + OUTSIDE + "libkrb5.so.3 (in zeek-dnp3_udp-fuzzer)"),
    # All stages in one run: a copyleft source, a link token, an offender, a
    # missing file.
    ("every-stage-in-one-run", dict(
        ninja=("build auxil/c-ares/CMakeFiles", "build auxil/libunistd/CMakeFiles/u.dir/r.cpp.o: "
               "CXX_COMPILER__unistd_Debug ../auxil/libunistd/uuid/randutils.cpp\nbuild auxil/c-ares/CMakeFiles"),
        needed=("[libgcc_s.so.1]\n", "[libgcc_s.so.1]\n 0x01 (NEEDED)  Shared library: [libfoo.so.1]\n"),
        sonames=sonames_without("libspicy.so")),
     COMPILE_REFUSED + "auxil/libunistd/uuid/randutils.cpp\n" + OUTSIDE + "libfoo.so.1 (in zeek-dnp3_tcp-fuzzer)\n"
     + NOT_IN_TREE + "libspicy.so"),
]


def soname_case(kw):
    out = {}
    for k, v in kw.items():
        if k == "ninja":
            assert NINJA.count(v[0]) == 1, v[0]
            out[k] = NINJA.replace(*v)
        elif k == "needed" and isinstance(v, tuple):
            assert NEEDED.count(v[0]) == 1, v[0]
            out[k] = NEEDED.replace(*v)
        else:
            out[k] = v
    return out


@pytest.mark.parametrize("name,kw,refused", SONAME_CONTROLS, ids=[c[0] for c in SONAME_CONTROLS])
def test_links_soname_control_fails(tmp_path, name, kw, refused):
    check_links(tmp_path, refused=refused, **soname_case(kw))
    with pytest.raises(AssertionError):
        check_links(tmp_path, **soname_case(kw))


def test_links_fixture_has_the_build_trees_shared_objects(tmp_path):
    mod = load(BUILD, "hr25_build_bs")
    assert mod.BUILD_SONAMES == {"libzeek_fuzzer_shared.so", "libbroker.so.4", "libhilti.so", "libspicy.so"}
    assert not mod.BUILD_SONAMES & mod.RUNNER_SONAMES
    # Their stems are never runner libraries, so no link line names the
    # runner's file of the same name.
    assert not {"broker", "hilti", "spicy"} & mod.RUNNER_L
    check_links(tmp_path, mod=mod)


SONAME_MUTANTS = [
    ("tie-not-read", ("        if n not in so:\n", "        if False:\n"), "c1-no-file-for-broker"),
    ("tie-not-read-for-spicy", ("        if n not in so:\n", "        if False:\n"), "c2-no-file-for-hilti-and-spicy"),
    ("runner-soname-in-the-tree-not-read", ("for n in sorted(set(so) & RUNNER_SONAMES):", "for n in []:"),
     "c3-runner-soname-in-the-tree"),
    ("broker-listed-as-a-runner-library", ('RUNNER_L = {"c", ', 'RUNNER_L = {"broker", "c", '),
     "c4-l-broker-on-the-link-line"),
    ("hilti-path-as-a-runner-library", ('RUNNER_L = {"c", ', 'RUNNER_L = {"hilti", "c", '),
     "c4-runner-hilti-on-the-link-line"),
    ("first-offender-only", ("    for n in sorted(off):\n", "    for n in sorted(off)[:1]:\n"),
     "c5-every-offender-of-every-binary"),
    ("binaries-not-named", ("(in {', '.join(off[n])})", "(in {len(off[n])})"), "c5-every-offender-of-every-binary"),
    ("first-stage-only", ('        msgs.append("a compile edge has a source under a copyleft path: " + ", ".join(bad))',
                          '        raise Refused("a compile edge has a source under a copyleft path: " + ", ".join(bad))'),
     "every-stage-in-one-run"),
]


@pytest.mark.parametrize("name,edit,case", SONAME_MUTANTS, ids=[c[0] for c in SONAME_MUTANTS])
def test_links_soname_mutant_fails_its_control(tmp_path, name, edit, case):
    mod = load(BUILD, "hr25_build_sm_" + name.replace("-", "_"), edit)
    _, kw, refused = next(c for c in SONAME_CONTROLS if c[0] == case)
    check_links(tmp_path / "good", mod=mod)
    with pytest.raises(AssertionError):
        check_links(tmp_path / "bad", mod=mod, refused=refused, **soname_case(kw))


def test_links_old_list_refuses_the_good_fixture(tmp_path):
    # The list as it was at c6a3328d refuses Broker, as the run did.
    mod = load(BUILD, "hr25_build_old", ('BUILD_SONAMES = {"libzeek_fuzzer_shared.so", "libbroker.so.4", "libhilti.so", '
                                         '"libspicy.so"}', 'BUILD_SONAMES = {"libzeek_fuzzer_shared.so"}'))
    with pytest.raises(AssertionError):
        check_links(tmp_path, mod=mod)


def test_links_sonames_not_in_their_form_are_refused(tmp_path):
    mod = load(BUILD, "hr25_build_sf")
    for bad in ("libbroker.so.4 auxil/x\n", "libbroker.so.4\t/abs/libbroker.so.4\n", "libbroker.so.4\t../x/libbroker.so\n",
                "lib broker.so\tx/y\n"):
        with pytest.raises(AssertionError):
            check_links(tmp_path, mod=mod, sonames=bad)
        with pytest.raises(mod.Refused, match="not in its form"):
            mod.read_sonames(bad)


def test_show_prints_build_data_in_fixed_words(tmp_path):
    """D1's 7760378573: before the check, each binary's NEEDED entries and
    run path and the build tree's shared objects by soname, in fixed words;
    a value that fails its form is never echoed."""
    mod = load(BUILD, "hr25_build_show")
    needed = (NEEDED + "== src/fuzzers/zeek-dnp3_udp-other\n"
              " 0x000000000000001d (RUNPATH)            Library runpath: [/home/runner/work/_temp/hr25-fuzz/fuzz/c1p/"
              "zeek-9.0.1/build/src:/home/runner/work/_temp/hr25-fuzz/fuzz/c1p/zeek-9.0.1/build/auxil/broker/libbroker]\n"
              " 0x000000000000000f (RPATH)              Library rpath: [$ORIGIN/../lib]\n"
              " 0x000000000000001d (RUNPATH)            Library runpath: [two words here]\n")
    got = mod.build_data(needed, SONAMES + "libx.so\tbad path\n")
    want = """build data: libzeek_fuzzer_shared.so
build data:   NEEDED: libbroker.so.4
build data:   NEEDED: libhilti.so
build data:   NEEDED: libspicy.so
build data:   NEEDED: libpcap.so.0.8
build data:   NEEDED: libssl.so.3
build data:   NEEDED: libcrypto.so.3
build data:   NEEDED: libstdc++.so.6
build data:   NEEDED: libc.so.6
build data: zeek-dnp3_tcp-fuzzer
build data:   NEEDED: libzeek_fuzzer_shared.so
build data:   NEEDED: libbroker.so.4
build data:   NEEDED: libgcc_s.so.1
build data:   NEEDED: libc.so.6
build data: zeek-dnp3_udp-fuzzer
build data:   NEEDED: libzeek_fuzzer_shared.so
build data:   NEEDED: libc.so.6
build data: zeek-dnp3_udp-other
build data:   RUNPATH: /home/runner/work/_temp/hr25-fuzz/fuzz/c1p/zeek-9.0.1/build/src:/home/runner/work/_temp/hr25-fuzz/fuzz/c1p/zeek-9.0.1/build/auxil/broker/libbroker
build data:   RPATH: $ORIGIN/../lib
build data:   RUNPATH: (value not in its form)
build data: soname libzeek_fuzzer_shared.so is src/libzeek_fuzzer_shared.so
build data: soname libbroker.so.4 is auxil/broker/libbroker/libbroker.so.2.8
build data: soname libhilti.so is auxil/spicy/lib/libhilti.so
build data: soname libspicy.so is auxil/spicy/lib/libspicy.so
build data: soname libkqueue.so.0 is libkqueue-build/libkqueue.so.0
build data: soname (entry not in its form)
"""
    assert got == want, got
    for secret in ("two words here", "bad path"):
        assert secret not in got
    # The CLI prints the same, and nothing else.
    f = tmp_path / "n.txt"
    f.write_text(needed)
    g = tmp_path / "s.txt"
    g.write_text(SONAMES)
    proc = subprocess.run([sys.executable, "-I", BUILD, "show", str(f), str(g)], capture_output=True, text=True)
    assert proc.returncode == 0 and proc.stderr == "" and proc.stdout.startswith("build data: libzeek_fuzzer_shared.so\n")


SHOW_MUTANTS = [
    ("value-echoed", ('                v = m.group(1) if form.fullmatch(m.group(1)) else "(value not in its form)"',
                      "                v = m.group(1)")),
    ("soname-entry-echoed", ('(f"{name} is {path}" if ok else "(entry not in its form)")',
                             '(f"{name} is {path}")')),
]


@pytest.mark.parametrize("name,edit", SHOW_MUTANTS, ids=[c[0] for c in SHOW_MUTANTS])
def test_show_mutant_fails(name, edit):
    mod = load(BUILD, "hr25_build_shm_" + name.replace("-", "_"), edit)
    with pytest.raises(AssertionError):
        check_show_secrets(mod)


def check_show_secrets(mod):
    needed = " 0x1d (RUNPATH)  Library runpath: [two words here]\n"
    got = mod.build_data("== a/b\n" + needed, "libx.so\tbad path\n")
    assert "two words here" not in got and "bad path" not in got, got


def test_show_hides_values_that_fail_their_form():
    check_show_secrets(load(BUILD, "hr25_build_shs"))


# C6: the libraries the binaries load, after the build and after unpacking.
FUZZ = "/home/runner/work/_temp/hr25-fuzz/fuzz"
OWN = FUZZ + "/c1p/zeek-9.0.1/build/"
LDD = f"""== c1p ./src/libzeek_fuzzer_shared.so
\tlinux-vdso.so.1 (0x00007ffc1)
\tlibbroker.so.4 => {OWN}auxil/broker/libbroker/libbroker.so.4 (0x00007f01)
\tlibhilti.so => {OWN}auxil/spicy/lib/libhilti.so (0x00007f02)
\tlibspicy.so => {OWN}auxil/spicy/lib/libspicy.so (0x00007f03)
\tlibpcap.so.0.8 => /lib/x86_64-linux-gnu/libpcap.so.0.8 (0x00007f04)
\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f05)
\t/lib64/ld-linux-x86-64.so.2 (0x00007f06)
== c1p src/fuzzers/zeek-dnp3_tcp-fuzzer
\tlibzeek_fuzzer_shared.so => {OWN}src/libzeek_fuzzer_shared.so (0x00007f07)
\tlibbroker.so.4 => {OWN}auxil/broker/libbroker/libbroker.so.4 (0x00007f01)
\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f05)
"""
LDD_FILES = {OWN + "auxil/broker/libbroker/libbroker.so.4": b"broker", OWN + "auxil/spicy/lib/libhilti.so": b"hilti",
             OWN + "auxil/spicy/lib/libspicy.so": b"spicy", OWN + "src/libzeek_fuzzer_shared.so": b"fuzz",
             "/lib/x86_64-linux-gnu/libpcap.so.0.8": b"pcap", "/lib/x86_64-linux-gnu/libc.so.6": b"libc"}


def check_loaded(tmp_path, ldd=LDD, files=LDD_FILES, mod=None, refused=None):
    """`loaded` on the fixture: with refused None it must pass and print the
    runner's libraries and the build tree's; otherwise it must refuse in
    exactly those words."""
    mod = mod or load(BUILD, "hr25_build_ld")
    p = tmp_path / "ldd.txt"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(ldd)

    def read(path):
        if path not in files:
            raise OSError(path)
        return files[path]
    try:
        out = mod.loaded(str(p), FUZZ, read)
    except mod.Refused as r:
        assert refused is not None, str(r)
        assert str(r) == refused, str(r)
        return None
    assert refused is None, "loaded passed"
    return out


def test_loaded_prints_the_runners_libraries_and_the_build_trees(tmp_path):
    out = check_loaded(tmp_path)
    want = (f"library: libc.so.6 {h(b'libc')}\nlibrary: libpcap.so.0.8 {h(b'pcap')}\n"
            f"binary: c1p {h(b'broker')} auxil/broker/libbroker/libbroker.so.4\n"
            f"binary: c1p {h(b'hilti')} auxil/spicy/lib/libhilti.so\n"
            f"binary: c1p {h(b'spicy')} auxil/spicy/lib/libspicy.so\n"
            f"binary: c1p {h(b'fuzz')} src/libzeek_fuzzer_shared.so\n")
    assert sorted(out.split("\n")) == sorted(want.split("\n")), out
    # The hash is of the file: another file gives another line.
    other = check_loaded(tmp_path / "o", files=dict(LDD_FILES, **{OWN + "auxil/broker/libbroker/libbroker.so.4": b"x"}))
    assert other != out and h(b"x") in other


LOADED_CONTROLS = [
    # C6: Broker's name resolved in the runner's folders, not found, a
    # runner library's name resolved in the build tree, a file that cannot
    # be read, a binary with no library listed.
    ("c6-broker-outside-the-tree", (f"libbroker.so.4 => {OWN}auxil/broker/libbroker/libbroker.so.4 (0x00007f01)\n"
                                    "\tlibhilti.so", "libbroker.so.4 => /usr/lib/x86_64-linux-gnu/libbroker.so.4 (0x00007f01)\n"
                                    "\tlibhilti.so"),
     "a build-tree library resolved outside the build tree: libbroker.so.4 -> /usr/lib/x86_64-linux-gnu/libbroker.so.4"),
    ("c6-not-found", (f"libhilti.so => {OWN}auxil/spicy/lib/libhilti.so (0x00007f02)", "libhilti.so => not found"),
     "a library the binaries load was not found: libhilti.so (for libzeek_fuzzer_shared.so in c1p)"),
    ("c6-runner-name-in-the-tree", ("libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f05)\n\t/lib64",
                                    f"libc.so.6 => {OWN}auxil/x/libc.so.6 (0x00007f05)\n\t/lib64"),
     "a runner library's name resolved inside the build tree: libc.so.6 -> auxil/x/libc.so.6"),
    ("c6-another-build-folder", (f"libzeek_fuzzer_shared.so => {OWN}src/", f"libzeek_fuzzer_shared.so => {FUZZ}/c2/zeek-9.0.1/build/src/"),
     "a library resolved into another build folder: libzeek_fuzzer_shared.so (for c1p)"),
    ("c6-nothing-listed", ("== c1p src/fuzzers/zeek-dnp3_tcp-fuzzer\n", "== c1p src/fuzzers/zeek-dnp3_udp-fuzzer\n"
                           "== c1p src/fuzzers/zeek-dnp3_tcp-fuzzer\n"),
     "ldd listed no library for zeek-dnp3_udp-fuzzer in c1p"),
]


def loaded_case(edit):
    assert LDD.count(edit[0]) == 1, edit[0]
    return LDD.replace(*edit)


@pytest.mark.parametrize("name,edit,refused", LOADED_CONTROLS, ids=[c[0] for c in LOADED_CONTROLS])
def test_loaded_control_fails(tmp_path, name, edit, refused):
    bad = loaded_case(edit)
    check_loaded(tmp_path, ldd=bad, refused=refused)
    with pytest.raises(AssertionError):
        check_loaded(tmp_path / "x", ldd=bad)


def test_loaded_refuses_a_file_it_cannot_read(tmp_path):
    files = {k: v for k, v in LDD_FILES.items() if "libspicy" not in k}
    check_loaded(tmp_path, files=files, refused="a library the binaries load cannot be read: libspicy.so")


LOADED_MUTANTS = [
    ("outside-the-tree-not-read", ("        if name in BUILD_SONAMES and not inside:\n", "        if False:\n"),
     "c6-broker-outside-the-tree"),
    ("not-found-not-read", ("        if nf:\n", "        if False:\n"), "c6-not-found"),
    ("runner-name-inside-not-read", ("        if name in RUNNER_SONAMES and inside:\n", "        if False:\n"),
     "c6-runner-name-in-the-tree"),
    ("other-folder-not-read", ('        if npath.startswith(root + "/") and not inside:\n', "        if False:\n"),
     "c6-another-build-folder"),
    ("empty-listing-not-read", ("        if n == 0:\n", "        if False:\n"), "c6-nothing-listed"),
]


@pytest.mark.parametrize("name,edit,case", LOADED_MUTANTS, ids=[c[0] for c in LOADED_MUTANTS])
def test_loaded_mutant_fails_its_control(tmp_path, name, edit, case):
    mod = load(BUILD, "hr25_build_lm2_" + name.replace("-", "_"), edit)
    _, cedit, refused = next(c for c in LOADED_CONTROLS if c[0] == case)
    check_loaded(tmp_path / "good", mod=mod)
    with pytest.raises(AssertionError):
        check_loaded(tmp_path / "bad", ldd=loaded_case(cedit), mod=mod, refused=refused)


def test_loaded_mutant_hash_not_recorded_fails(tmp_path):
    mod = load(BUILD, "hr25_build_lm3", ('bins.add(f"binary: {b} {digest} {npath[len(own):]}")',
                                          'bins.add(f"binary: {b} {\'0\' * 64} {npath[len(own):]}")'))
    with pytest.raises(AssertionError):
        check_loaded_hashes(mod, tmp_path)


def check_loaded_hashes(mod, tmp_path):
    out = check_loaded(tmp_path, mod=mod)
    other = check_loaded(tmp_path / "o", mod=mod,
                         files=dict(LDD_FILES, **{OWN + "auxil/broker/libbroker/libbroker.so.4": b"x"}))
    assert other != out


def test_loaded_hash_is_recorded(tmp_path):
    check_loaded_hashes(load(BUILD, "hr25_build_lh"), tmp_path)


def test_hand_over_after_unpacking_compares_the_build_trees_libraries(tmp_path):
    """The build tree's libraries are `binary:` lines, so post compares them
    with the record: another hash, or a library dropped, is a refusal."""
    mod = load(BUILD, "hr25_build_postlib")
    lib = f"library: libc.so.6 {'a' * 64}\n"
    b1 = f"binary: c1p {'b' * 64} ./src/libzeek_fuzzer_shared.so\n"
    b2 = f"binary: c1p {'c' * 64} auxil/broker/libbroker/libbroker.so.4\n"
    b3 = f"binary: c1p {'d' * 64} auxil/spicy/lib/libhilti.so\n"
    rec = tmp_path / "record.txt"
    rec.write_text(lib + b1 + b2 + b3)
    for name, binl, want in (("same", b1 + b2 + b3, None),
                             ("another-hash", b1 + b2.replace("c" * 64, "e" * 64) + b3, "the binaries differ"),
                             ("dropped", b1 + b3, "the binaries differ")):
        (tmp_path / "l.txt").write_text(lib)
        (tmp_path / "b.txt").write_text(binl)
        if want is None:
            assert mod.post(str(rec), str(tmp_path / "l.txt"), str(tmp_path / "b.txt")) == 0
        else:
            with pytest.raises(mod.Refused, match=want):
                mod.post(str(rec), str(tmp_path / "l.txt"), str(tmp_path / "b.txt"))


def check_unpack_loaded(src, tmp_path):
    """C6 in the script: when `loaded` refuses, the hand-over file holds its
    first line, every line is in the job's log, `post` does not run and the
    step fails; when it passes, its `library:` lines are the libraries file
    and its `binary:` lines go with the binaries."""
    for case, body in (("refused", '[ "$3" = loaded ] && { echo "a library the binaries load was not found: '
                                    'libbroker.so.4 (for x in c1p)"; echo "second"; exit 1; }\n'
                                    '[ "$3" = post ] && { echo "post ran"; exit 1; }\nexit 0'),
                       ("passed", '[ "$3" = loaded ] && { echo "library: libc.so.6 aaa"; '
                                  'echo "binary: c1p bbb auxil/x/libbroker.so.4"; exit 0; }\nexit 0')):
        t = tmp_path / case
        t.mkdir()
        run, work = step_rig(src, t, "exit 0", python3_body=body)
        for name, tool in (("ldd", 'echo "ldd $*"'), ("df", 'echo "df $*"')):
            (t / "bin" / name).write_text("#!/bin/sh\n" + tool + "\n", newline="\n")
            (t / "bin" / name).chmod(0o755)
        tarf = t / "t.tar"
        with tarfile.open(tarf, "w") as tf:
            for b in ("c1p", "c2", "c2a"):
                info = tarfile.TarInfo(f"fuzz/{b}/sharedlib")
                info.size = 7
                tf.addfile(info, io.BytesIO(b"lib.so\n"))
        want = hashlib.sha256(tarf.read_bytes()).hexdigest()
        tp = re.sub(r"^([A-Za-z]):/", lambda m: "/" + m.group(1).lower() + "/", tarf.as_posix())
        rc, out, err = run("unpack", "build", tp, want)
        hof = work / "fuzz" / "handover-build"
        ho = hof.read_text().strip() if hof.exists() else None
        if case == "refused":
            assert rc != 0 and ho == "a library the binaries load was not found: libbroker.so.4 (for x in c1p)", (ho, out, err)
            assert "second" in out and "post ran" not in out, out
        else:
            assert rc == 0 and ho == "ok", (ho, out, err)
            assert (work / "fuzz" / "libraries-build.txt").read_text() == "library: libc.so.6 aaa\n"
            assert "binary: c1p bbb auxil/x/libbroker.so.4" in (work / "fuzz" / "binaries-build.txt").read_text().split("\n")


@needs_sh
def test_script_unpack_reads_the_loaded_libraries(tmp_path):
    check_unpack_loaded(read(SCRIPT), tmp_path)


UNPACK_LOADED_CONTROLS = [
    ("loaded-refusal-dropped", ('  if [ $r != 0 ]; then\n    printf \'%s\\n\' "$ld"\n'
                                '    refuse "$(printf \'%s\\n\' "$ld" | head -1)"\n  fi\n', "")),
    ("build-libraries-not-compared", ("  { binaries $roots; printf '%s\\n' \"$ld\" | grep '^binary:' || true; } > ",
                                      "  { binaries $roots; } > ")),
    ("runner-libraries-not-compared", ("  printf '%s\\n' \"$ld\" | grep '^library:' > ", "  : > ")),
]


@needs_sh
@pytest.mark.parametrize("name,edit", UNPACK_LOADED_CONTROLS, ids=[c[0] for c in UNPACK_LOADED_CONTROLS])
def test_script_unpack_loaded_control_fails(tmp_path, name, edit):
    src = read(SCRIPT)
    assert src.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check_unpack_loaded(src.replace(*edit), tmp_path)


# --- D6's B1, B2 and N2 and D3's N1 to N4 on #985 ---------------------------

BROKER_EDGE = NINJA[NINJA.index("build auxil/broker/libbroker/libbroker.so.2.8"):NINJA.index("build auxil/spicy/lib/libhilti.so")]
SPICY_EDGES = NINJA[NINJA.index("build auxil/spicy/lib/libhilti.so"):NINJA.index("build src/fuzzers/zeek-dnp3_tcp-fuzzer")]
USR = "/usr/lib/x86_64-linux-gnu/"
LOST = "a link edge of a build-tree library is missing: "
TREE = "/home/runner/work/_temp/hr25-fuzz/fuzz/c1p/zeek-9.0.1"
RUN_PATH = " 0x000000000000001d ({key})            Library {word}: [{value}]\n"
HILTI_ENTRY = " 0x0000000000000001 (NEEDED)             Shared library: [libhilti.so]\n"
OUTSIDE_SONAME = "a shared object in the build tree has a soname outside the listed ones: "
NO_SONAME = "a shared object in the build tree has no soname: "
GCC_ENTRY = " Shared library: [libgcc_s.so.1]\n"
RUN_PATH_REFUSED = "a {key} element is empty or relative: "


def run_path(key, value):
    """One readelf -d line of the run path (the test's RUN_PATH is the form)."""
    return RUN_PATH.format(key=key, word="runpath" if key == "RUNPATH" else "rpath", value=value)


UDP_ENTRIES = ("== src/fuzzers/zeek-dnp3_udp-fuzzer\n 0x0000000000000001 (NEEDED)             Shared library: "
               "[libzeek_fuzzer_shared.so]\n 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n")

# Each fails with its exact refusal, and passes without the fault.
EDGE_CONTROLS = [
    # D6's B1: each needed build-tree library's own link edge is read by the
    # fuzzers' rule, and a missing edge is a refusal.
    ("b1-archive-on-brokers-edge", dict(ninja=("auxil/broker/3rdparty/caf/libcaf_core.a", USR + "libfoo.a")),
     LINK_REFUSED + USR + "libfoo.a"),
    ("b1-archive-on-hiltis-edge", dict(ninja=("auxil/spicy/3rdparty/libjustrx.a", USR + "libfoo.a")),
     LINK_REFUSED + USR + "libfoo.a"),
    ("b1-archive-on-spicys-edge", dict(ninja=("auxil/spicy/3rdparty/libfiber.a", USR + "libfoo.a")),
     LINK_REFUSED + USR + "libfoo.a"),
    ("b1-latomic-on-brokers-edge", dict(ninja=(USR + "libcrypto.so  -lrt", USR + "libcrypto.so  -latomic  -lrt")),
     LINK_REFUSED + "-latomic"),
    ("b1-brokers-edge-missing", dict(ninja=(BROKER_EDGE, "")),
     LOST + "libbroker.so.4 (auxil/broker/libbroker/libbroker.so.2.8)"),
    ("b1-brokers-edge-is-not-a-link", dict(ninja=("CXX_SHARED_LIBRARY_LINKER__broker_Debug", "CUSTOM_COMMAND")),
     LOST + "libbroker.so.4 (auxil/broker/libbroker/libbroker.so.2.8)"),
    ("b1-hilti-and-spicy-edges-missing", dict(ninja=(SPICY_EDGES, "")),
     LOST + "libhilti.so (auxil/spicy/lib/libhilti.so), libspicy.so (auxil/spicy/lib/libspicy.so)"),
    # D6's B2: any other shared object in the tree is refused, and one with
    # no soname; libkqueue.so.0 may sit there but is refused as NEEDED.
    ("b2-another-soname", dict(sonames=SONAMES + "libextra.so.9\tauxil/x/libextra.so.9\n"),
     OUTSIDE_SONAME + "libextra.so.9 (auxil/x/libextra.so.9)"),
    ("b2-a-copied-krb5", dict(sonames=SONAMES + "libkrb5.so.3\tauxil/x/libkrb5.so.3\n"),
     OUTSIDE_SONAME + "libkrb5.so.3 (auxil/x/libkrb5.so.3)"),
    ("b2-no-soname", dict(sonames=SONAMES + "\tauxil/x/libnone.so\n"), NO_SONAME + "auxil/x/libnone.so"),
    ("b2-kqueue-as-needed", dict(needed=(GCC_ENTRY, GCC_ENTRY + " 0x01 (NEEDED)  Shared library: [libkqueue.so.0]\n")),
     OUTSIDE + "libkqueue.so.0 (in zeek-dnp3_tcp-fuzzer)"),
    # D6's N3: an empty NEEDED entry. N2's three: a binary with nothing
    # listed, an entry before any binary's name.
    ("n3-empty-needed-entry", dict(needed=(GCC_ENTRY, GCC_ENTRY + " 0x01 (NEEDED)  Shared library: []\n")),
     OUTSIDE + "(empty) (in zeek-dnp3_tcp-fuzzer)"),
    # D6's N5: the edge of an accepted library that no binary names in
    # NEEDED (it loads through libspicy.so) is read too.
    ("n5-archive-on-hiltis-edge-when-only-spicy-needs-hilti",
     dict(needed=(HILTI_ENTRY, ""), ninja=("auxil/spicy/3rdparty/libjustrx.a", USR + "libfoo.a")),
     LINK_REFUSED + USR + "libfoo.a"),
    # D3's N5: an empty or relative element of a binary's own run path.
    ("n5-relative-runpath-element", dict(needed=(GCC_ENTRY, GCC_ENTRY + run_path("RUNPATH", TREE + "/build/src:build/src"))),
     RUN_PATH_REFUSED.format(key="RUNPATH") + "build/src (in zeek-dnp3_tcp-fuzzer)"),
    ("n5-dot-in-an-rpath", dict(needed=(GCC_ENTRY, GCC_ENTRY + run_path("RPATH", "."))),
     RUN_PATH_REFUSED.format(key="RPATH") + ". (in zeek-dnp3_tcp-fuzzer)"),
    ("n5-leading-empty-element", dict(needed=(GCC_ENTRY, GCC_ENTRY + run_path("RUNPATH", ":" + TREE + "/build/src"))),
     RUN_PATH_REFUSED.format(key="RUNPATH") + "(empty) (in zeek-dnp3_tcp-fuzzer)"),
    ("n5-doubled-colon", dict(needed=(GCC_ENTRY, GCC_ENTRY + run_path("RUNPATH", TREE + "/build/src::" + TREE + "/build/x"))),
     RUN_PATH_REFUSED.format(key="RUNPATH") + "(empty) (in zeek-dnp3_tcp-fuzzer)"),
    ("n5-empty-run-path", dict(needed=(GCC_ENTRY, GCC_ENTRY + run_path("RUNPATH", ""))),
     RUN_PATH_REFUSED.format(key="RUNPATH") + "(empty) (in zeek-dnp3_tcp-fuzzer)"),
    ("n5-run-path-before-any-binary", dict(needed=run_path("RUNPATH", "lib") + NEEDED),
     RUN_PATH_REFUSED.format(key="RUNPATH") + "lib (in no binary)"),
    ("n5-element-not-in-its-form", dict(needed=(GCC_ENTRY, GCC_ENTRY + run_path("RUNPATH", "two words"))),
     RUN_PATH_REFUSED.format(key="RUNPATH") + "(not in its form) (in zeek-dnp3_tcp-fuzzer)"),
    ("n2-binary-without-entries", dict(needed=(UDP_ENTRIES, "== src/fuzzers/zeek-dnp3_udp-fuzzer\n")),
     "the NEEDED entries of the three binaries were not read"),
    ("n2-entry-before-any-binary", dict(needed=" 0x01 (NEEDED)  Shared library: [libfoo.so.1]\n" + NEEDED),
     OUTSIDE + "libfoo.so.1 (in no binary)"),
]


@pytest.mark.parametrize("name,kw,refused", EDGE_CONTROLS, ids=[c[0] for c in EDGE_CONTROLS])
def test_links_edge_control_fails(tmp_path, name, kw, refused):
    check_links(tmp_path, refused=refused, **soname_case(kw))
    with pytest.raises(AssertionError):
        check_links(tmp_path / "x", **soname_case(kw))


EDGE_MUTANTS = [
    ("edges-of-the-needed-libraries-not-read",
     ("    wanted = {p: n for n in sorted(BUILD_SONAMES) for p in so.get(n, []) if n not in LINKED}\n", "    wanted = {}\n"),
     ("b1-archive-on-brokers-edge", "b1-archive-on-hiltis-edge", "b1-archive-on-spicys-edge", "b1-latomic-on-brokers-edge",
      "b1-brokers-edge-missing", "b1-hilti-and-spicy-edges-missing")),
    ("edges-of-the-needed-libraries-only", ("for n in sorted(BUILD_SONAMES) for p in so.get(n, [])",
                                           "for n in sorted(needs) for p in so.get(n, [])"),
     ("n5-archive-on-hiltis-edge-when-only-spicy-needs-hilti",)),
    ("missing-edge-not-refused", ("    if lost:\n", "    if False:\n"),
     ("b1-brokers-edge-missing", "b1-brokers-edge-is-not-a-link", "b1-hilti-and-spicy-edges-missing")),
    ("any-rule-is-a-link", ('    link_rule = r"C(XX)?_(EXECUTABLE|SHARED_LIBRARY)_LINKER"\n', '    link_rule = r".*"\n'),
     ("b1-brokers-edge-is-not-a-link",)),
    ("other-sonames-not-read", ("    for n in sorted(set(so) - RUNNER_SONAMES - BUILD_SONAMES - SHIPPED_NOT_NEEDED - {\"\"}):\n",
                                "    for n in []:\n"), ("b2-another-soname", "b2-a-copied-krb5")),
    ("no-soname-not-read", ('    for p in so.get("", []):\n', "    for p in []:\n"), ("b2-no-soname",)),
    ("kqueue-allowed-as-needed", ("    allowed = RUNNER_SONAMES | BUILD_SONAMES\n",
                                  "    allowed = RUNNER_SONAMES | BUILD_SONAMES | SHIPPED_NOT_NEEDED\n"), ("b2-kqueue-as-needed",)),
    ("run-paths-not-read", ("    for b, key, value in read_run_paths(text(needed)):\n", "    for b, key, value in []:\n"),
     ("n5-relative-runpath-element", "n5-dot-in-an-rpath", "n5-leading-empty-element", "n5-doubled-colon",
      "n5-empty-run-path", "n5-run-path-before-any-binary", "n5-element-not-in-its-form")),
    ("every-run-path-is-fine", ('not (e.startswith("/") or', 'not (True or'),
     ("n5-relative-runpath-element", "n5-dot-in-an-rpath", "n5-leading-empty-element", "n5-doubled-colon",
      "n5-empty-run-path", "n5-run-path-before-any-binary", "n5-element-not-in-its-form")),
    ("empty-value-is-no-element", ('    parts = value.split(":")\n', '    parts = value.split(":") if value else []\n'),
     ("n5-empty-run-path",)),
    ("empty-needed-entry-skipped", ('\\[([^\\]]*)\\]", x)\n        if m:\n            if cur is None:',
                                    '\\[([^\\]]+)\\]", x)\n        if m:\n            if cur is None:'),
     ("n3-empty-needed-entry",)),
    ("entries-before-any-binary-not-read", ('    for b, names in [("", stray)] + sorted(per.items()):\n',
                                            "    for b, names in sorted(per.items()):\n"), ("n2-entry-before-any-binary",)),
    ("binary-without-entries-passes", ("    if len(per) != len(LINKED) or not all(per.values()):\n",
                                       "    if len(per) != len(LINKED):\n"), ("n2-binary-without-entries",)),
]


@pytest.mark.parametrize("name,edit,cases", EDGE_MUTANTS, ids=[c[0] for c in EDGE_MUTANTS])
def test_links_edge_mutant_fails_its_controls(tmp_path, name, edit, cases):
    mod = load(BUILD, "hr25_build_em_" + name.replace("-", "_"), edit)
    check_links(tmp_path / "good", mod=mod)
    for case in cases:
        _, kw, refused = next(c for c in EDGE_CONTROLS if c[0] == case)
        with pytest.raises(AssertionError):
            check_links(tmp_path / case, mod=mod, refused=refused, **soname_case(kw))


GOOD_RUN_PATHS = (
    # CMake's build-tree form, `-Wl,-rpath,DIR:DIR:`, with its trailing empty
    # element; $ORIGIN forms; an absolute path inside the tree and outside it.
    run_path("RUNPATH", TREE + "/build/src:" + TREE + "/build/auxil/spicy/lib:")
    + run_path("RPATH", "$ORIGIN:$ORIGIN/../lib:${ORIGIN}/x")
    + run_path("RUNPATH", "/usr/lib/llvm-18/lib/clang/18/lib/linux:" + TREE + "/build/src"))


def good_run_paths():
    return NEEDED.replace(GCC_ENTRY, GCC_ENTRY + GOOD_RUN_PATHS)


def test_links_run_paths_of_a_good_build_pass(tmp_path):
    """D3's N5: the form CMake writes for a build tree is not refused, nor is
    an absolute or $ORIGIN element; `show` prints them."""
    check_links(tmp_path, needed=good_run_paths())


RUN_PATH_GOOD_MUTANTS = [
    ("trailing-empty-element-refused", ('    if len(parts) > 1 and parts[-1] == "":\n', "    if False:\n")),
    ("origin-refused", ("|ORIGIN)", "|ORIGINX)")),
    ("absolute-refused", ('not (e.startswith("/") or', 'not (e.startswith("//") or')),
]


@pytest.mark.parametrize("name,edit", RUN_PATH_GOOD_MUTANTS, ids=[c[0] for c in RUN_PATH_GOOD_MUTANTS])
def test_links_run_path_mutant_refuses_a_good_build(tmp_path, name, edit):
    mod = load(BUILD, "hr25_build_rp_" + name.replace("-", "_"), edit)
    with pytest.raises(AssertionError):
        check_links(tmp_path, needed=good_run_paths(), mod=mod)


def test_links_kqueue_is_listed_as_shipped_and_not_needed(tmp_path):
    """D1's ruling 7761053116 item 2: libkqueue.so.0 in the tree passes, as
    NEEDED it does not; without it on the list the good fixture is refused."""
    mod = load(BUILD, "hr25_build_kq")
    assert mod.SHIPPED_NOT_NEEDED == {"libkqueue.so.0"} and not mod.SHIPPED_NOT_NEEDED & mod.BUILD_SONAMES
    check_links(tmp_path / "ok", mod=mod)
    gone = load(BUILD, "hr25_build_kq0", ('SHIPPED_NOT_NEEDED = {"libkqueue.so.0"}', "SHIPPED_NOT_NEEDED = set()"))
    with pytest.raises(AssertionError):
        check_links(tmp_path / "gone", mod=gone)


def test_libkqueue_licence_is_in_the_manifest():
    """The licence file of libkqueue.so.0, read from the pinned tarball (D7's
    statement on #823): it is in every build folder through the manifest."""
    lines = read(os.path.join(HERE, "hr25-licence-files.sha256")).splitlines()
    assert "dd05507c97341fd961827155f48761385893302162b15440c538b5342f94d768  auxil/libkqueue/LICENSE" in lines


# D3's N1 and N2 on `loaded`, and D6's N2's empty ldd file.
LDD_FILES[OWN + "auxil/x/libfoo.so.9"] = b"foo"
LDD_FILES[OWN + "../../x/libbroker.so.4"] = b"broker"
LDD_FILES2 = [
    ("n1-path-climbs-out-of-the-tree",
     (f"libbroker.so.4 => {OWN}auxil/broker/libbroker/libbroker.so.4 (0x00007f01)\n\tlibhilti.so",
      f"libbroker.so.4 => {OWN}../../x/libbroker.so.4 (0x00007f01)\n\tlibhilti.so"),
     "a library resolved into another build folder: libbroker.so.4 (for c1p)"),
    ("n2-ldd-line-of_another-form",
     (f"libhilti.so => {OWN}auxil/spicy/lib/libhilti.so (0x00007f02)",
      f"libhilti.so => {OWN}auxil/spicy/lib dir/libhilti.so (0x00007f02)"),
     "an ldd line was not read: libhilti.so (for libzeek_fuzzer_shared.so in c1p)"),
    # D3's N6: a line that ends in the arrow is not read either.
    ("n6-ldd-line-ending-in-the-arrow",
     (f"libhilti.so => {OWN}auxil/spicy/lib/libhilti.so (0x00007f02)", "libhilti.so =>"),
     "an ldd line was not read: libhilti.so (for libzeek_fuzzer_shared.so in c1p)"),
    ("b2-library-in-the-tree-not-listed",
     (f"libspicy.so => {OWN}auxil/spicy/lib/libspicy.so (0x00007f03)\n",
      f"libspicy.so => {OWN}auxil/spicy/lib/libspicy.so (0x00007f03)\n\tlibfoo.so.9 => {OWN}auxil/x/libfoo.so.9 (0x00007f09)\n"),
     "a library resolved inside the build tree is not one of the listed ones: libfoo.so.9 -> auxil/x/libfoo.so.9"),
]


@pytest.mark.parametrize("name,edit,refused", LDD_FILES2, ids=[c[0] for c in LDD_FILES2])
def test_loaded_edge_control_fails(tmp_path, name, edit, refused):
    bad = loaded_case(edit)
    check_loaded(tmp_path, ldd=bad, refused=refused)
    with pytest.raises(AssertionError):
        check_loaded(tmp_path / "x", ldd=bad)


def test_loaded_hashes_the_path_it_classifies(tmp_path):
    """D3's N6: a path that climbs and returns inside the tree is read, and
    printed, as its normalised form; the files are known by that form only."""
    raw = loaded_case((f"libbroker.so.4 => {OWN}auxil/broker/libbroker/libbroker.so.4 (0x00007f01)\n\tlibhilti.so",
                       f"libbroker.so.4 => {OWN}auxil/broker/libbroker/../libbroker/libbroker.so.4 (0x00007f01)\n\tlibhilti.so"))
    assert check_loaded(tmp_path / "a", ldd=raw) == check_loaded(tmp_path / "b")
    mod = load(BUILD, "hr25_build_nr", ("            digest = sha(read(npath))\n", "            digest = sha(read(path))\n"))
    with pytest.raises(AssertionError):
        check_loaded(tmp_path / "c", ldd=raw, mod=mod)


def test_loaded_refuses_an_empty_ldd_file(tmp_path):
    check_loaded(tmp_path, ldd="", refused="ldd was not read for any binary")
    with pytest.raises(AssertionError):
        check_loaded(tmp_path / "x", ldd="")


LDD_MUTANTS2 = [
    ("path-not-normalised", ("        npath = posixpath.normpath(path)\n", "        npath = path\n"),
     "n1-path-climbs-out-of-the-tree"),
    ("other-ldd-lines-skipped", ('            if "=>" in x:\n', "            if False:\n"), "n2-ldd-line-of_another-form"),
    ("the-arrow-needs-its-spaces", ('            if "=>" in x:\n', '            if " => " in x:\n'),
     "n6-ldd-line-ending-in-the-arrow"),
    ("tree-library-not-listed-passes", ("        if inside and name not in BUILD_SONAMES:\n", "        if False:\n"),
     "b2-library-in-the-tree-not-listed"),
]


@pytest.mark.parametrize("name,edit,case", LDD_MUTANTS2, ids=[c[0] for c in LDD_MUTANTS2])
def test_loaded_edge_mutant_fails_its_control(tmp_path, name, edit, case):
    mod = load(BUILD, "hr25_build_lm4_" + name.replace("-", "_"), edit)
    _, cedit, refused = next(c for c in LDD_FILES2 if c[0] == case)
    check_loaded(tmp_path / "good", mod=mod)
    with pytest.raises(AssertionError):
        check_loaded(tmp_path / "bad", ldd=loaded_case(cedit), mod=mod, refused=refused)


def test_loaded_mutant_empty_ldd_file_passes_fails(tmp_path):
    mod = load(BUILD, "hr25_build_lm5", ("    if not listed:\n", "    if False:\n"))
    with pytest.raises(AssertionError):
        check_loaded(tmp_path, ldd="", mod=mod, refused="ldd was not read for any binary")


def test_loaded_mutant_binary_without_libraries_passes_fails(tmp_path):
    mod = load(BUILD, "hr25_build_lm6", ("        if n == 0:\n", "        if False:\n"))
    bad = LDD.replace("== c1p src/fuzzers/zeek-dnp3_tcp-fuzzer\n", "== c1p src/fuzzers/zeek-dnp3_udp-fuzzer\n"
                      "== c1p src/fuzzers/zeek-dnp3_tcp-fuzzer\n")
    with pytest.raises(AssertionError):
        check_loaded(tmp_path, ldd=bad, mod=mod, refused="ldd listed no library for zeek-dnp3_udp-fuzzer in c1p")


# The script's two new shell steps, run on stand-ins (D6's N2: the sed line,
# the reading of every binary of every build).

def shell_function(src, name):
    m = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", src, re.M | re.S)
    assert m, name
    return m.group(0)


def run_shell(tmp_path, body, stubs, env=None):
    bin_ = tmp_path / "bin"
    bin_.mkdir(parents=True, exist_ok=True)
    for name, text_ in stubs.items():
        (bin_ / name).write_text("#!/bin/sh\n" + text_ + "\n", newline="\n")
        (bin_ / name).chmod(0o755)
    drv = tmp_path / "driver.sh"
    drv.write_text(body, newline="\n")
    run_env = dict(os.environ, PATH=bin_.as_posix() + os.pathsep + os.environ["PATH"], **(env or {}))
    proc = subprocess.run(["sh", drv.as_posix()], capture_output=True, text=True, env=run_env, timeout=60)
    return proc.returncode, proc.stdout, proc.stderr


READELF = 'case $1 in -h) grep -q "^ELF" "$2" ;; -d) grep -v "^ELF" "$2" ;; esac'


def check_list_sonames(src, tmp_path):
    tree = tmp_path / "tree"
    for rel, body in (
            ("auxil/broker/libbroker/libbroker.so.2.8",
             "ELF\n 0x000000000000000e (SONAME)             Library soname: [libbroker.so.4]\n"
             " 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n"),
            ("libkqueue-build/libkqueue.so.0", "ELF\n 0x000000000000000e (SONAME)  Library soname: [libkqueue.so.0]\n"),
            ("x/libnone.so", "ELF\n 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n"),
            ("x/notelf.so.txt", "text\n")):
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        (tree / rel).write_text(body, newline="\n")
    body = shell_function(src, "list_sonames") + f'list_sonames "{tree.as_posix()}"\n'
    rc, out, err = run_shell(tmp_path, body, {"readelf": READELF})
    assert rc == 0, err
    assert out == ("libbroker.so.4\tauxil/broker/libbroker/libbroker.so.2.8\n"
                   "libkqueue.so.0\tlibkqueue-build/libkqueue.so.0\n\tx/libnone.so\n"), out


@needs_sh
def test_script_list_sonames_reads_soname_and_no_soname_and_only_elf(tmp_path):
    check_list_sonames(read(SCRIPT), tmp_path)


LIST_SONAMES_MUTANTS = [
    ("reads-needed-for-soname", ("sed -n \"s|.*(SONAME)", "sed -n \"s|.*(NEEDED)")),
    ("lists-a-file-that-is-not-elf", ('    readelf -h "$x" > /dev/null 2>&1 || continue\n', "")),
    ("file-without-soname-not-listed", ("""| grep . || printf '\\t%s\\n' "${x#./}\"""", "")),
]


@needs_sh
@pytest.mark.parametrize("name,edit", LIST_SONAMES_MUTANTS, ids=[c[0] for c in LIST_SONAMES_MUTANTS])
def test_script_list_sonames_mutant_fails(tmp_path, name, edit):
    src = read(SCRIPT)
    assert src.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check_list_sonames(src.replace(*edit), tmp_path)


def check_loaded_libs(src, tmp_path):
    f = tmp_path / "fuzz"
    for b in ("c1p", "c2", "c2a"):
        (f / b).mkdir(parents=True)
        (f / b / "sharedlib").write_text("./src/libzeek_fuzzer_shared.so\n")
    here = tmp_path / "here"
    here.mkdir()
    for b in ("c1p", "c2", "c2a"):
        (f / b / "zeek-9.0.1" / "build").mkdir(parents=True)
    body = (shell_function(src, "loaded_libs")
            + f'f="{f.as_posix()}"\nhere="{here.as_posix()}"\nTARGETS="dnp3_tcp dnp3_udp"\nloaded_libs c1p c2 c2a\n')
    stubs = {"ldd": 'echo "ldd $1 leak=${HR25_LEAK:-none}"', "python3": "exit 0"}
    rc, out, err = run_shell(tmp_path, body, stubs, env={"HR25_LEAK": "1"})
    assert rc == 0, err
    want = "".join(f"== {b} {x}\nldd {x} leak=none\n" for b in ("c1p", "c2", "c2a")
                   for x in ("./src/libzeek_fuzzer_shared.so", "src/fuzzers/zeek-dnp3_tcp-fuzzer",
                             "src/fuzzers/zeek-dnp3_udp-fuzzer"))
    assert (f / "ldd.txt").read_text() == want, (f / "ldd.txt").read_text()


@needs_sh
def test_script_loaded_libs_reads_every_binary_of_every_build_without_the_steps_environment(tmp_path):
    check_loaded_libs(read(SCRIPT), tmp_path)


LOADED_LIBS_MUTANTS = [
    ("first-build-only", ('  for b in "$@"; do\n    for x in "$(cat "$f/$b/sharedlib")" $(for t in $TARGETS; do '
                          'printf \'src/fuzzers/zeek-%s-fuzzer \' "$t"; done); do\n      echo "== $b $x"',
                          '  for b in "$1"; do\n    for x in "$(cat "$f/$b/sharedlib")" $(for t in $TARGETS; do '
                          'printf \'src/fuzzers/zeek-%s-fuzzer \' "$t"; done); do\n      echo "== $b $x"')),
    ("shared-library-only", ('    for x in "$(cat "$f/$b/sharedlib")" $(for t in $TARGETS; do printf \'src/fuzzers/zeek-%s-fuzzer \' '
                             '"$t"; done); do\n      echo "== $b $x"', '    for x in "$(cat "$f/$b/sharedlib")"; do\n      echo "== $b $x"')),
    ("one-target-only", ('$(for t in $TARGETS; do printf \'src/fuzzers/zeek-%s-fuzzer \' "$t"; done); do\n      echo "== $b $x"',
                         '$(for t in dnp3_tcp; do printf \'src/fuzzers/zeek-%s-fuzzer \' "$t"; done); do\n      echo "== $b $x"')),
    ("the-steps-environment", ('env -i PATH="$PATH" ldd "$x"', 'ldd "$x"')),
]


@needs_sh
@pytest.mark.parametrize("name,edit", LOADED_LIBS_MUTANTS, ids=[c[0] for c in LOADED_LIBS_MUTANTS])
def test_script_loaded_libs_mutant_fails(tmp_path, name, edit):
    src = read(SCRIPT)
    assert src.count(edit[0]) == 1, edit[0]
    with pytest.raises(AssertionError):
        check_loaded_libs(src.replace(*edit), tmp_path)


def test_readme_is_the_template_with_two_fields():
    """D3-b: the README is the committed template, with the run id (digits)
    and the commit (40 hex digits) and nothing else; it names no target, no
    seed, corpus, case or converter, no count or result, and states no hold."""
    mod = load(BUILD, "hr25_build_r")
    t = read(TEMPLATE)
    got = mod.readme(TEMPLATE, RUN_ID, COMMIT)
    assert got == t.replace("@RUN_ID@", RUN_ID).replace("@COMMIT@", COMMIT)
    low = t.lower()
    for word in ("dnp3", "seed", "corpus", "case", "converter", "hr25_seeds", "report", "crash", "held", "hold",
                 "verdict", "result"):
        assert not re.search(rf"\b{word}", low), word
    for bad in (("x" + RUN_ID, COMMIT), (RUN_ID, COMMIT[:39]), (RUN_ID, COMMIT.upper()), ("", COMMIT)):
        with pytest.raises(mod.Refused):
            mod.readme(TEMPLATE, *bad)


# The fixture tar: the build folders with a small licence manifest, the
# notices, the record, and glibc's source with its .dsc.
FAKE_LICENCES = {"COPYING": b"zeek copying\n", "COPYING-3rdparty": b"third party\n",
                 "auxil/x/LICENSE": b"x licence\n", "auxil/vcpkg/NOTICE.txt": b"notice\n"}
WORK = "/home/runner/work/_temp/hr25-fuzz"
CRT = b"compiler-rt\nUniversity of Illinois/NCSA\nOpen Source License\n"
GLIBC = {"glibc_2.39.orig.tar.xz": b"orig" * 10, "glibc_2.39-0ubuntu8.13.debian.tar.xz": b"deb" * 7}
RUNNER = ("runner image: ubuntu24 20261201.1\nclang: Ubuntu clang version 18.1.3 (1ubuntu1)\n"
          "llvm-profdata: Ubuntu LLVM version 18.1.3\nllvm-cov: Ubuntu LLVM version 18.1.3\n"
          "gcc installation: /usr/lib/gcc/x86_64-linux-gnu/13\n"
          "packages: clang-18=1:18.1.3-1ubuntu1 bison=2:3.8.2+dfsg-1build2 flex=2.6.4-8.2build1 "
          "libc6-dev=2.39-0ubuntu8.13 \n")
PACKAGES = "bison=2:3.8.2+dfsg-1build2\nlibc6-dev:amd64=2.39-0ubuntu8.13\nzlib1g:amd64=1:1.3.dfsg-3.1ubuntu2\n"
# The packages that matter on the fuzz runner (hr25_build.py `owners` writes
# them), and the sources and settings of this checkout as the record writes
# them (hr25_fuzz.sh pin_lines). The record is in the form of run
# 49740815328's, written before these two existed: it has neither a line for
# the packages that matter nor the host's settings besides the kernel.
NAMES = "bison\nlibc6-dev:amd64\nzlib1g:amd64\n"
PIN_LINES = ("tarball: sha256 " + "1" * 64 + " (build.sh verify: signature by subkey X)\n"
             "harness patch: sha256 " + "2" * 64 + " (all three)\n"
             "sanitizers: address,undefined, UB checks all, -fno-sanitize-recover for them; checked\n")
KERNEL_RECORD = "kernel (recorded, not compared): 7.0.0-1018-aws\n"
KERNEL_HERE = "kernel (recorded, not compared): 7.0.0-1020-azure\n"
HOST_PACKAGES = ("linux-azure=7.0.0-1020.21~24.04.2\nlinux-image-azure=7.0.0-1020.21~24.04.2\n"
                 "liblldb-17t64=1:17.0.6-9ubuntu1\nlibboost-thread1.83.0:amd64=1.83.0-2.1ubuntu3.2\n"
                 "walinuxagent=2.15.0.1-0ubuntu1~24.04.1\n")
BUILD_HOST_PACKAGES = "linux-aws=7.0.0-1018.19~24.04.1\nec2-hibinit-agent=1.0.0-0ubuntu16.24.04.1\n"


def runner_text(packages=PACKAGES, runner=RUNNER):
    return runner + f"package list: sha256 {h(packages.encode())} ({packages.count(chr(10))} packages)\n"


def build_files(mod, tmp_path, kind="build"):
    """{member name: bytes} of a good tar, and the paths the check reads."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    man = tmp_path / "manifest.sha256"
    man.write_text("".join(f"{h(v)}  {k}\n" for k, v in sorted(FAKE_LICENCES.items())))
    mod.MANIFEST = str(man)
    mod.env = lambda: {"HR25_FUZZ_COMPILER_RT_LICENSE_SHA256": h(CRT)}
    docs = {}
    for n in mod.COPYRIGHT:
        p = tmp_path / "doc" / n
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"Format: copyright\nFiles: *\n" + n.encode() + b"\n")
        docs[n] = str(p)
    lic = tmp_path / "LICENSE.md"
    lic.write_bytes(b"All rights reserved.\n")
    files, rec_notice = {}, ""
    for b in mod.ROOTS[kind]:
        for k, v in FAKE_LICENCES.items():
            files[f"fuzz/{b}/zeek-9.0.1/{k}"] = v
        files[f"fuzz/{b}/zeek-9.0.1/build/src/fuzzers/zeek-dnp3_tcp-fuzzer"] = b"\x7fELF" + b.encode()
        notes = {"LICENSE.md": lic.read_bytes(), "README": mod.readme(TEMPLATE, RUN_ID, COMMIT).encode(),
                 "compiler-rt-LICENSE.TXT": CRT}
        notes.update({n: open(p, "rb").read() for n, p in docs.items()})
        for n, v in notes.items():
            files[f"fuzz/{b}/notices/{n}"] = v
            rec_notice += f"notice: {b} {h(v)} {n}\n"
    dsc = ("Format: 3.0 (quilt)\nSource: glibc\nChecksums-Sha256:\n" + "".join(
        f" {h(v)} {len(v)} {k}\n" for k, v in GLIBC.items()) + "Files:\n x\n").encode()
    for k, v in dict(GLIBC, **{"glibc_2.39-0ubuntu8.13.dsc": dsc}).items():
        files[f"fuzz/glibc-src/{k}"] = v
    rec = (runner_text() + PIN_LINES + KERNEL_RECORD + f"work: {WORK}\nlibrary: libc.so.6 {'a' * 64}\nglibc source: glibc 2.39-0ubuntu8.13\n"
           + "".join(f"glibc source file: {h(v)} {k.split('/')[-1]}\n" for k, v in files.items()
                     if k.startswith("fuzz/glibc-src/")) + rec_notice)
    first = mod.ROOTS[kind][0]
    files[f"fuzz/{first}/record.txt"] = rec.encode()
    files[f"fuzz/{first}/packages.txt"] = PACKAGES.encode()
    return files, docs, str(lic)


def write_tar(path, files, links=()):
    with tarfile.open(path, "w") as tf:
        for k, v in files.items():
            info = tarfile.TarInfo(k)
            info.size = len(v)
            tf.addfile(info, io.BytesIO(v))
        for name, target in links:
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tf.addfile(info)
    return str(path)


def check_tar(tmp_path, kind="build", mutate=None, links=(), docs_edit=None):
    mod = load(BUILD, "hr25_build_t")
    files, docs, lic = build_files(mod, tmp_path, kind)
    if mutate:
        mutate(files)
    if docs_edit:
        docs_edit(docs)
    tar = write_tar(tmp_path / "t.tar", files, links)
    try:
        mod.tar_check(tar, kind, WORK, RUN_ID, COMMIT, copyright_sources=docs, license_md=lic)
    except mod.Refused as r:
        raise AssertionError(str(r))


@pytest.mark.parametrize("kind", ["build", "leak"])
def test_tar_check_passes_a_good_tar(tmp_path, kind):
    check_tar(tmp_path, kind, links=[(f"fuzz/{'c2' if kind == 'build' else 'leak'}/zeek-9.0.1/build/l",
                                      "../COPYING")])


def drop(name):
    return lambda fs: fs.pop(name)


def change(name, data=None):
    def go(fs):
        fs[name] = data if data is not None else fs[name][:-1] + bytes([fs[name][-1] ^ 1])
    return go


def edit_record(old, new, first="c1p"):
    def go(fs):
        k = f"fuzz/{first}/record.txt"
        assert fs[k].decode().count(old) == 1, old
        fs[k] = fs[k].decode().replace(old, new).encode()
    return go


def add(name, data=b"x"):
    return lambda fs: fs.__setitem__(name, data)


TAR_CONTROLS = [
    # D3's condition 2: a tar of fuzz/ (the private folder in it).
    ("tar-of-fuzz", "build", add("fuzz/private/c2a/dnp3_tcp/log")),
    ("a-root-outside", "build", add("fuzz/seeds/dnp3_tcp/x.pkt")),
    ("a-path-up", "build", add("fuzz/c1p/../../etc/x")),
    # D7's condition 1 with D6's N1.
    ("copying-missing-in-the-last-folder", "build", drop("fuzz/c2a/zeek-9.0.1/COPYING")),
    ("copying-missing-in-leak", "leak", drop("fuzz/leak/zeek-9.0.1/COPYING")),
    ("copying-one-byte-changed", "build", change("fuzz/c2/zeek-9.0.1/COPYING")),
    ("copying-3rdparty-missing", "build", drop("fuzz/c1p/zeek-9.0.1/COPYING-3rdparty")),
    ("component-licence-removed", "build", drop("fuzz/c2/zeek-9.0.1/auxil/x/LICENSE")),
    ("component-licence-changed", "leak", change("fuzz/leak/zeek-9.0.1/auxil/x/LICENSE")),
    ("notice-file-removed", "build", drop("fuzz/c2a/zeek-9.0.1/auxil/vcpkg/NOTICE.txt")),
    # D3-a: a sixth file in notices/.
    ("a-sixth-notice", "build", add("fuzz/c2/notices/extra")),
    # D3-b and D6's N2: the README with one extra word, or another commit.
    ("readme-extra-word", "build", lambda fs: fs.__setitem__("fuzz/c1p/notices/README",
                                                             fs["fuzz/c1p/notices/README"] + b"extra\n")),
    ("readme-wrong-commit", "leak", lambda fs: fs.__setitem__("fuzz/leak/notices/README", fs[
        "fuzz/leak/notices/README"].replace(COMMIT.encode(), b"0" * 40))),
    ("license-md-another-file", "build", change("fuzz/c2/notices/LICENSE.md", b"MIT\n")),
    ("copyright-another-text", "build", change("fuzz/c2a/notices/libc6-dev.copyright", b"Files: *\n")),
    # D6's B3: LLVM's text not at its pin.
    ("compiler-rt-other", "build", change("fuzz/c1p/notices/compiler-rt-LICENSE.TXT")),
    # D6's N2: a notice's hash in the record that is not the file's.
    ("record-notice-hash-other", "build", edit_record(f"notice: c2 {h(b'All rights reserved.' + chr(10).encode())}",
                                                      "notice: c2 " + "0" * 64)),
    # D6's N3 and D7's condition 3: the record's lines.
    ("record-without-gcc", "build", edit_record("gcc installation: /usr/lib/gcc/x86_64-linux-gnu/13\n", "")),
    ("record-gcc-not-a-path", "build", edit_record("gcc installation: /usr/lib/gcc/x86_64-linux-gnu/13",
                                                   "gcc installation: gcc 13")),
    ("record-without-libc6-dev", "build", edit_record("libc6-dev=2.39-0ubuntu8.13 ", "")),
    ("record-without-flex", "leak", edit_record("flex=2.6.4-8.2build1 ", "", "leak")),
    ("record-image-unknown", "build", edit_record("runner image: ubuntu24 20261201.1",
                                                  "runner image: unknown unknown")),
    ("record-missing", "build", drop("fuzz/c1p/record.txt")),
    ("record-another-work", "build", edit_record(f"work: {WORK}", "work: /tmp/x")),
    # D1's ruling 7669747140: glibc's source removed, changed, or another.
    ("glibc-removed", "build", lambda fs: [fs.pop(k) for k in list(fs) if k.startswith("fuzz/glibc-src/")]),
    ("glibc-dsc-removed", "leak", drop("fuzz/glibc-src/glibc_2.39-0ubuntu8.13.dsc")),
    ("glibc-orig-changed", "build", change("fuzz/glibc-src/glibc_2.39.orig.tar.xz")),
    ("glibc-extra-file", "build", add("fuzz/glibc-src/glibc_2.39.orig.tar.xz.asc")),
    ("glibc-another-version", "build", edit_record("glibc source: glibc 2.39-0ubuntu8.13",
                                                   "glibc source: glibc 2.39-0ubuntu8.12")),
]


@pytest.mark.parametrize("name,kind,mutate", TAR_CONTROLS, ids=[c[0] for c in TAR_CONTROLS])
def test_tar_check_control_fails(tmp_path, name, kind, mutate):
    with pytest.raises(AssertionError):
        check_tar(tmp_path, kind, mutate)


@pytest.mark.parametrize("kind", ["build", "leak"])
def test_tar_check_control_record_without_bison_fails(tmp_path, kind):
    # D6's N2 on #823: the record's packages line without bison's version.
    first = "c1p" if kind == "build" else "leak"
    with pytest.raises(AssertionError, match="^the record's packages line lacks a version it must name$"):
        check_tar(tmp_path, kind, edit_record("bison=2:3.8.2+dfsg-1build2 ", "", first))


@pytest.mark.parametrize("kind,b", [("build", "c1p"), ("build", "c2"), ("build", "c2a"), ("leak", "leak")])
@pytest.mark.parametrize("n", ["LICENSE.md", "README", "compiler-rt-LICENSE.TXT", "libc6-dev.copyright",
                               "libclang-rt-18-dev.copyright"])
def test_tar_check_control_a_notice_missing_fails(tmp_path, kind, b, n):
    # D6's N2: each of the five files missing from each build folder.
    with pytest.raises(AssertionError):
        check_tar(tmp_path, kind, drop(f"fuzz/{b}/notices/{n}"))


def test_tar_check_control_copyright_source_missing_fails(tmp_path):
    # D6's N2: the copyright file's source path missing fails the check.
    def gone(docs):
        os.remove(docs["libc6-dev.copyright"])
    with pytest.raises(AssertionError):
        check_tar(tmp_path, docs_edit=gone)


def test_tar_check_control_a_link_out_of_the_roots_fails(tmp_path):
    with pytest.raises(AssertionError):
        check_tar(tmp_path, links=[("fuzz/c1p/zeek-9.0.1/x", "/etc")])
    with pytest.raises(AssertionError):
        check_tar(tmp_path / "b", links=[("fuzz/c1p/zeek-9.0.1/x", "../../../private")])


def check_pre(tmp_path, kind="build", mutate=None, runner=None, packages=PACKAGES, build_record=None, names=NAMES,
              pins=PIN_LINES, build_packages=PACKAGES):
    """D6's L1 to L3 and D7's conditions, with D1's ruling 7764929020: before
    unpacking, the member list, the path, this checkout's sources and
    settings against the record's, and the record's runner against this
    one's: equal image, clang, tools, GCC and named packages, and equal
    versions of the packages in `names` against the tar's whole list (not the
    whole list); for the leak build also against the build job's record and
    list. `packages` is this runner's whole list, `build_packages` the build
    job's (the leak build's tar holds its own, PACKAGES)."""
    mod = load(BUILD, "hr25_build_p")
    files, _, _ = build_files(mod, tmp_path, kind)
    if mutate:
        mutate(files)
    tar = write_tar(tmp_path / "t.tar", files)
    (tmp_path / "runner.txt").write_text(runner or runner_text(packages) + KERNEL_HERE)
    (tmp_path / "packages.txt").write_text(packages)
    (tmp_path / "names.txt").write_text(names)
    (tmp_path / "pins.txt").write_text(pins)
    job = tmp_path / "buildjob"
    job.mkdir()
    (job / "record.txt").write_text(build_record or runner_text(build_packages))
    (job / "packages.txt").write_text(build_packages)
    buf = io.StringIO()
    old, sys.stdout = sys.stdout, buf
    try:
        rc = mod.main(["pre", tar, kind, WORK, str(tmp_path / "runner.txt"), str(tmp_path / "packages.txt"),
                       str(tmp_path / "names.txt"), str(tmp_path / "pins.txt"), str(job / "record.txt")])
    finally:
        sys.stdout = old
    return rc, buf.getvalue()


@pytest.mark.parametrize("kind", ["build", "leak"])
def test_hand_over_before_unpacking_passes(tmp_path, kind):
    assert check_pre(tmp_path, kind) == (0, "")


ZLIB, ZLIB3 = "zlib1g:amd64=1:1.3.dfsg-3.1ubuntu2", "zlib1g:amd64=1:1.3.dfsg-3.1ubuntu3"
WHOLE = "the whole package lists differ in {n} lines (recorded, not compared):"


def check_host_packages_are_not_compared(tmp_path):
    """D1's 7764929020: two hosts of one image version differ in host
    packages (kernels, cloud agents, storage and LLDB libraries, Boost's),
    and the whole list's hash with them; none of them is a package that
    matters, so the hand-over passes, and the build runner's list holds
    others the other way."""
    rc, out = check_pre(tmp_path, packages=PACKAGES + HOST_PACKAGES, build_packages=PACKAGES + BUILD_HOST_PACKAGES,
                        mutate=lambda fs: fs.__setitem__("fuzz/c1p/packages.txt", (PACKAGES + BUILD_HOST_PACKAGES).encode()))
    assert (rc, out) == (0, ""), out


def test_hand_over_ignores_the_hosts_own_packages_and_kernel(tmp_path):
    check_host_packages_are_not_compared(tmp_path)


def test_hand_over_before_unpacking_refusals(tmp_path):
    """Each refusal, with its fixed line; a changed package's lines name
    packages only."""
    moved = PACKAGES.replace("zlib1g:amd64=1:1.3.dfsg-3.1ubuntu2", "zlib1g:amd64=1:1.3.dfsg-3.1ubuntu3")
    zl = f"\n  {ZLIB}\n  {ZLIB3}"
    cases = {
        "runner": ({"packages": moved}, "the build runner and the fuzz runner differ" + zl + "\n"
                   + WHOLE.format(n=2) + zl + "\n"),
        "clang": ({"runner": runner_text().replace("(1ubuntu1)", "(1ubuntu2)") + KERNEL_HERE},
                  "the build runner and the fuzz runner differ\n"),
        "named": ({"runner": runner_text().replace("bison=2:3.8.2+dfsg-1build2", "bison=2:3.8.2+dfsg-1build3") + KERNEL_HERE},
                  "the build runner and the fuzz runner differ\n"),
        "unknown-here": ({"runner": runner_text().replace("ubuntu24 20261201.1", "unknown unknown") + KERNEL_HERE},
                         "a record field is empty or unknown\n"),
        "path": ({"mutate": edit_record(f"work: {WORK}", "work: /tmp/w")}, "the tar was refused on its path\n"),
        "members": ({"mutate": add("fuzz/private/x")}, "the tar was refused on its member list\n"),
        "no-record": ({"mutate": drop("fuzz/c1p/record.txt")}, "the record is missing\n"),
        "leak-vs-build": ({"kind": "leak", "build_record": runner_text().replace("20261201.1", "20261208.2")},
                          "the leak build's runner differs from the build job's\n"),
        # D7's rule on the leak build: a package that matters, in the build
        # job's list and not at the leak build's, with the records equal.
        "leak-list-vs-build": ({"kind": "leak", "build_packages": PACKAGES.replace(ZLIB.split("=")[1], ZLIB3.split("=")[1])},
                               "the leak build's runner differs from the build job's\n"),
        # The tar's record names other sources or settings than this checkout's.
        "pins": ({"pins": PIN_LINES.replace("2" * 64, "3" * 64)},
                 "the build was made from other sources or settings than this checkout's\n"),
        "pin-missing": ({"mutate": edit_record("sanitizers: address,undefined", "sanitizers: address")},
                        "the build was made from other sources or settings than this checkout's\n"),
        "a-package-that-matters-is-missing-here": ({"packages": PACKAGES.replace(ZLIB + "\n", "")},
                                                   "a package that the run reads is not in this runner's list\n"),
        "name-not-in-its-form": ({"names": NAMES + "Bad Name\n"}, "a package name is not in its form\n"),
        "no-name": ({"names": ""}, "no package is named for the comparison\n"),
        "line-not-in-its-form": ({"packages": PACKAGES.replace(ZLIB, "zlib1g:amd64=")}, "a package line is not in its form\n"),
    }
    for name, (kw, want) in cases.items():
        rc, out = check_pre(tmp_path / name, **kw)
        assert (rc, out) == (1, want), (name, out)


HAND_OVER_MUTANTS = [
    # A runner compared only on its image, or the leak build not against the
    # build job's record.
    ("image-only", ('    for k in RUNNER_KEYS:\n', '    for k in RUNNER_KEYS[:1]:\n')),
    ("leak-not-compared", ('    if kind == "leak":\n', '    if False:\n')),
    ("unknown-equal", ('if len(v) != 1 or not v[0] or "unknown" in v[0].split():', 'if len(v) != 1:')),
    # D1's 7764929020: the whole list compared again, so that host packages
    # refuse; the packages that matter not compared; the leak build's list
    # not against the build job's; the sources and settings not checked; a
    # name that this runner lacks passing.
    ("whole-list-compared", ('NOT_COMPARED = ("package list",)\n', 'NOT_COMPARED = ()\n')),
    ("relevant-packages-not-compared", ('    d = relevant_diff(build_pk, here_pk, wanted)\n    if d:\n', '    d = []\n    if d:\n')),
    ("leak-list-not-compared", ("            if relevant_diff(text(os.path.join(", "            if False and relevant_diff(text(os.path.join(")),
    ("pins-not-checked", ('    check_pins(rec.decode("utf-8", "replace"), text(pins))\n', '')),
    ("pins-any-line", ('    if any(x not in have for x in pins.split("\\n") if x):', '    if not any(x in have for x in pins.split("\\n") if x):')),
    ("missing-here-passes", ("    if here_must_hold and keys - {", "    if False and keys - {")),
    ("name-form-not-checked", ('            if not re.fullmatch(NAME_FORM, n):\n', '            if False:\n')),
    ("line-form-not-checked", ('        if any(not re.fullmatch(LIST_LINE, x) for x in sel):\n', '        if False:\n')),
    # The host's own kernel compared (it is recorded, never compared).
    ("kernel-compared", ('"package list")\n# The whole', '"package list", "kernel (recorded, not compared)")\n# The whole')),
]


@pytest.mark.parametrize("name,edit", HAND_OVER_MUTANTS, ids=[c[0] for c in HAND_OVER_MUTANTS])
def test_hand_over_before_unpacking_control_fails(tmp_path, monkeypatch, name, edit):
    real = load

    def edited(path, mod_name, e=None):
        return real(path, mod_name, edit if path == BUILD else e)
    monkeypatch.setitem(globals(), "load", edited)
    with pytest.raises(AssertionError):
        test_hand_over_before_unpacking_refusals(tmp_path / "r")
        check_host_packages_are_not_compared(tmp_path / "h")
        assert check_pre(tmp_path / "p") == (0, "")


def test_hand_over_after_unpacking(tmp_path):
    """D7's condition 4: the binaries and the runner libraries they load, as
    recomputed after unpacking, against the record."""
    mod = load(BUILD, "hr25_build_post")
    rec = tmp_path / "record.txt"
    rec.write_text(f"library: libc.so.6 {'a' * 64}\nbinary: c1p {'b' * 64} ./src/libzeek_fuzzer_shared.so\n")
    for name, lib, binl, want in (
            ("same", f"library: libc.so.6 {'a' * 64}\n", f"binary: c1p {'b' * 64} ./src/libzeek_fuzzer_shared.so\n",
             None),
            ("library", f"library: libc.so.6 {'c' * 64}\n", f"binary: c1p {'b' * 64} ./src/libzeek_fuzzer_shared.so\n",
             "the runner libraries the binaries load differ from the record"),
            ("binary", f"library: libc.so.6 {'a' * 64}\n", f"binary: c1p {'d' * 64} ./src/libzeek_fuzzer_shared.so\n",
             "the binaries differ from the record"),
            ("none", "", "", "the runner libraries the binaries load differ from the record")):
        (tmp_path / "l.txt").write_text(lib)
        (tmp_path / "b.txt").write_text(binl)
        if want is None:
            assert mod.post(str(rec), str(tmp_path / "l.txt"), str(tmp_path / "b.txt")) == 0
        else:
            with pytest.raises(mod.Refused, match=re.escape(want)):
                mod.post(str(rec), str(tmp_path / "l.txt"), str(tmp_path / "b.txt"))


def test_glibc_source_against_its_dsc(tmp_path):
    """D1's ruling 7669747140: glibc's source package as fetched, checked
    against its .dsc before any upload; a package removed, a file changed or
    one more fails."""
    mod = load(BUILD, "hr25_build_g")
    files, _, _ = build_files(mod, tmp_path)
    d = tmp_path / "glibc-src"
    d.mkdir()
    for k, v in files.items():
        if k.startswith("fuzz/glibc-src/"):
            (d / k.split("/")[-1]).write_bytes(v)
    assert mod.dsc_dir(str(d)) == "glibc_2.39-0ubuntu8.13.dsc"
    assert sorted(mod.dsc_files((d / "glibc_2.39-0ubuntu8.13.dsc").read_text())) == sorted(GLIBC)
    for name, go in (("removed", lambda g: [os.remove(p) for p in g.iterdir()]),
                     ("changed", lambda g: (g / "glibc_2.39.orig.tar.xz").write_bytes(b"other")),
                     ("one-more", lambda g: (g / "x.patch").write_bytes(b"x"))):
        g = tmp_path / name
        shutil.copytree(d, g)
        go(g)
        with pytest.raises(mod.Refused):
            mod.dsc_dir(str(g))


def test_licence_manifest_is_d7s_reading():
    """D7's statement 7669681360 with D6's N1: the pinned manifest of the
    pinned tarball's licence files (each COPYING, LICENSE, NOTICE or
    COPYRIGHT file at any depth, and the files under a LICENSES folder),
    COPYING at build.env's pin, COPYING-3rdparty and each component's file at
    the hash D7 read, and every NOTICE file in it."""
    lines = [x.split("  ", 1) for x in read(MANIFEST).split("\n") if x]
    got = {p: hv for hv, p in lines}
    assert len(got) == len(lines) == 120 and [p for _, p in lines] == sorted(p for _, p in lines)
    with open(os.path.join(HERE, "..", "build.env"), encoding="utf-8") as fh:
        assert f"COPYING_SHA256={got['COPYING']}" in fh.read().replace("\r\n", "\n")
    d7 = {"COPYING-3rdparty": ("b815419a", "8a4a"), "auxil/broker/COPYING": ("ee77dcf6", ""),
          "auxil/broker/caf/LICENSE": ("69e2960b", ""), "auxil/c-ares/LICENSE.md": ("460f5e76", ""),
          "auxil/highwayhash/LICENSE": ("8c6db340", ""), "auxil/libkqueue/LICENSE": ("dd05507c", ""),
          "auxil/paraglob/COPYING": ("151ab49a", ""), "auxil/paraglob/auxil/libaca/LICENSE": ("d8f79e40", ""),
          "auxil/prometheus-cpp/LICENSE": ("631da256", ""),
          "auxil/prometheus-cpp/3rdparty/civetweb/LICENSE.md": ("bc24af9f", ""),
          "auxil/rapidjson/license.txt": ("a140e5d4", ""), "auxil/expected-lite/LICENSE.txt": ("c9bff757", ""),
          "auxil/out_ptr/LICENSE": ("fc11c112", ""), "auxil/spicy/LICENSE": ("3d28e0ca", ""),
          "auxil/spicy/3rdparty/LICENSE.3rdparty": ("4d954b17", ""),
          "src/cluster/websocket/auxil/IXWebSocket/LICENSE.txt": ("9cc46d42", ""),
          "src/iosource/pcapng/auxil/LightPcapNg/LICENSE": ("c999c213", ""),
          "src/cluster/backend/zeromq/auxil/cppzmq/LICENSE": ("7e6db90e", ""),
          "auxil/zeek-aux/COPYING": ("47c023eb", "")}
    for p, (pre, post) in d7.items():
        assert got[p].startswith(pre) and got[p].endswith(post), p
    assert {"auxil/vcpkg/NOTICE.txt", "auxil/vcpkg/NOTICE_pt.txt"} <= set(got)
    assert all(re.fullmatch(r"[0-9a-f]{64}", v) for v in got.values())


def test_compiler_rt_licence_pin_is_d7s_reading():
    # D6's B3: LLVM's compiler-rt/LICENSE.TXT at the runner's LLVM tag, at
    # the hash D7 read (1a8f1058...7e8d).
    e = env_file()
    assert e["HR25_FUZZ_COMPILER_RT_LICENSE_URL"] == (
        "https://raw.githubusercontent.com/llvm/llvm-project/llvmorg-18.1.3/compiler-rt/LICENSE.TXT")
    pin = e["HR25_FUZZ_COMPILER_RT_LICENSE_SHA256"]
    assert re.fullmatch(r"[0-9a-f]{64}", pin) and pin.startswith("1a8f1058") and pin.endswith("7e8d")
