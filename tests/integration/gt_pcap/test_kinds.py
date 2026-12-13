"""Self-tests of GT-PCAP's missing kinds (D6, brief P4-4-SB-G1). Stdlib only
and no tshark, so they run in the pytest job. Tshark's half, which reads
every label row and runs the checker's controls, is a6-gt-pcap.yml's
`kinds` job (kinds_tshark.py).

The committed hashes and labels are what D4 accepts, so the builder must
give them byte for byte."""

import csv
import ipaddress
import os
import struct

import kinds
import pcapfile
import synth

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "fixtures", "network", "gt-pcap")
NET = ipaddress.ip_network("192.0.2.0/24")


def rows(path):
    with open(path, encoding="utf-8") as f:
        lines = [ln for ln in f.read().split("\n") if ln and not ln.startswith("#")]
    return list(csv.DictReader(lines, delimiter="\t", quoting=csv.QUOTE_NONE))


def note(r):
    return dict(kv.split("=", 1) for kv in r["note"].split(";") if "=" in kv)


def test_the_builder_gives_the_committed_hashes_and_labels(tmp_path):
    kinds.main(str(tmp_path))
    for k in kinds.KINDS:
        with open(os.path.join(FIX, k, k + ".sha256"), "rb") as f:
            assert (tmp_path / k / (k + ".sha256")).read_bytes() == f.read(), k
        for line in (tmp_path / k / (k + ".sha256")).read_text().splitlines():
            label = line.split()[1].replace(".pcap", ".tsv")
            with open(os.path.join(FIX, k, label), "rb") as f:
                assert (tmp_path / k / label).read_bytes() == f.read(), label


def test_every_frame_has_good_checksums_and_test_addresses():
    for cap in kinds.build():
        for i, fr in enumerate(cap.frames, 1):
            d = fr.data
            assert d[0] & 0x02 and d[6] & 0x02, f"{cap.name} {i}: MACs are locally administered"
            ihl = (d[14] & 0x0F) * 4
            total = struct.unpack("!H", d[16:18])[0]
            assert synth.checksum(d[14:14 + ihl]) == 0, f"{cap.name} {i}: IPv4 checksum"
            src, dst = d[26:30], d[30:34]
            for a in (src, dst):
                assert ipaddress.ip_address(a) in NET, f"{cap.name} {i}: {ipaddress.ip_address(a)}"
            seg = d[14 + ihl:14 + total]
            pseudo = src + dst + struct.pack("!BBH", 0, d[23], len(seg))
            assert synth.checksum(pseudo + seg) == 0, f"{cap.name} {i}: L4 checksum"


def test_every_slot_is_inside_its_payload_and_holds_a_secret_no_other_capture_holds():
    caps = list(kinds.build())
    secrets = {}
    for cap in caps:
        for r in rows_of(cap):
            if r["kind"] != "secret-slot":
                continue
            nt = note(r)
            d = cap.frames[int(r["frames"]) - 1].data
            off, n = int(nt["offset"]), int(nt["length"])
            end = 14 + struct.unpack("!H", d[16:18])[0]
            assert kinds.payload_offset(d) <= off and off + n <= end, f"{cap.name}: slot outside the payload"
            secrets.setdefault(d[off:off + n], set()).add(cap.name)
    # 18 slots hold 15 test secrets: the session cookie (Set-Cookie and
    # Cookie) and the v1 and v2c GET communities (request and response)
    # each fill two.
    assert len(secrets) == 15
    for value, names in secrets.items():
        assert len(names) == 1, f"{value!r} is in {names}"
        for cap in caps:
            if cap.name not in names:
                assert not any(value in fr.data for fr in cap.frames), f"{value!r} also in {cap.name}"


def rows_of(cap):
    from gtlabel import COLUMNS
    return [dict(zip(COLUMNS, r)) for r in cap.rows]


def test_each_row_cites_frames_of_its_capture_and_their_hashes():
    for cap in kinds.build():
        for r in rows_of(cap):
            nums = [int(n) for n in r["frames"].split(",")]
            want = [kinds.sha(cap.frames[n - 1].data) for n in nums]
            assert r["frame_sha256"].split(",") == want, f"{cap.name}: {r['kind']}"


def test_the_own_telnet_runs_carry_their_markers_and_password_lines():
    for cap in kinds.build(("telnet",)):
        rs = rows_of(cap)
        case = next(r for r in rs if r["kind"] == "case")
        nt = note(case)
        slots = [r for r in rs if r["kind"] == "secret-slot"]
        assert int(nt["password_lines"]) == len(slots) == int(note(next(r for r in rs if r["kind"] == "insecure"))["attempts"])
        to_device = b"".join(fr.data for fr in cap.frames if fr.data[26:30] == bytes([192, 0, 2, 5]))
        from_device = b"".join(fr.data for fr in cap.frames if fr.data[26:30] == bytes([192, 0, 2, 40]))
        for m in nt["markers_to_device"].split(","):
            assert m.encode() in to_device and m.encode() not in from_device
        marker = nt["marker_from_device"].encode()
        assert marker in from_device and marker not in to_device


def test_the_committed_files_are_pcap_free_and_every_label_has_a_source_row():
    for k in kinds.KINDS:
        names = sorted(os.listdir(os.path.join(FIX, k)))
        assert not [n for n in names if n.endswith(".pcap")], k
        with open(os.path.join(FIX, k, "SOURCE.md"), encoding="utf-8") as f:
            source = f.read()
        for line in open(os.path.join(FIX, k, k + ".sha256"), encoding="ascii"):
            assert f"`{line.split()[1]}`" in source, line


def test_pcapfile_reads_back_what_the_builder_writes(tmp_path):
    cap = next(kinds.build(("ftp",)))
    path = str(tmp_path / "x.pcap")
    pcapfile.write(path, cap.frames)
    assert [f.data for f in pcapfile.read(path)] == [f.data for f in cap.frames]
