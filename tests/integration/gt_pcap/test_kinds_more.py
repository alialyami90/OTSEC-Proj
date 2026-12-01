"""Self-tests of G1's later kinds (D6, brief P4-4-SB-G1, part 2 on). Stdlib
only and no tshark, so they run in the pytest job; tshark's half is
a6-gt-pcap.yml's `kinds` job (kinds_tshark.py), as for part 1's kinds in
test_kinds.py."""

import ipaddress
import os
import struct

import kinds
import prp
from test_kinds import FIX, note, rows_of

NET = ipaddress.ip_network("192.0.2.0/24")


def test_the_builder_gives_the_committed_hashes_and_labels(tmp_path):
    kinds.main(str(tmp_path), kinds.MORE)
    for k in kinds.MORE:
        with open(os.path.join(FIX, k, k + ".sha256"), "rb") as f:
            assert (tmp_path / k / (k + ".sha256")).read_bytes() == f.read(), k
        for line in (tmp_path / k / (k + ".sha256")).read_text().splitlines():
            label = line.split()[1].replace(".pcap", ".tsv")
            with open(os.path.join(FIX, k, label), "rb") as f:
                assert (tmp_path / k / label).read_bytes() == f.read(), label


def test_every_ip_frame_has_good_checksums_and_test_addresses():
    for cap in kinds.build(kinds.MORE):
        for i, fr in enumerate(cap.frames, 1):
            d = fr.data
            assert d[0] & 0x02 and d[6] & 0x02, f"{cap.name} {i}: MACs are locally administered"
            ihl = (d[14] & 0x0F) * 4
            total = struct.unpack("!H", d[16:18])[0]
            assert kinds.synth.checksum(d[14:14 + ihl]) == 0, f"{cap.name} {i}: IPv4 checksum"
            src, dst = d[26:30], d[30:34]
            for a in (src, dst):
                assert ipaddress.ip_address(a) in NET, f"{cap.name} {i}: {ipaddress.ip_address(a)}"
            seg = d[14 + ihl:14 + total]
            pseudo = src + dst + struct.pack("!BBH", 0, d[23], len(seg))
            assert kinds.synth.checksum(pseudo + seg) == 0, f"{cap.name} {i}: L4 checksum"


def test_each_row_cites_frames_of_its_capture_and_their_hashes():
    for cap in kinds.build(kinds.MORE):
        for r in rows_of(cap):
            nums = [int(n) for n in r["frames"].split(",")]
            assert r["frame_sha256"].split(",") == [kinds.sha(cap.frames[n - 1].data) for n in nums], cap.name


def payload(d):
    return kinds.payload_offset(d), 14 + struct.unpack("!H", d[16:18])[0]


def test_every_slot_is_inside_its_payload_and_a_not_placed_one_is_the_whole_payload():
    for cap in kinds.build(kinds.MORE):
        for r in rows_of(cap):
            if r["kind"] != "secret-slot":
                continue
            nt = note(r)
            off, n = int(nt["offset"]), int(nt["length"])
            for f in r["frames"].split(","):
                start, end = payload(cap.frames[int(f) - 1].data)
                assert start <= off and off + n <= end, f"{cap.name}: slot outside the payload"
                if nt["reason"] == "slot-not-placed":
                    assert (off, off + n) == (start, end), f"{cap.name}: not the whole payload"
                else:
                    assert nt["reason"] == "credential", cap.name


def secrets_of(cap):
    """The test secrets a capture's credential slots hold. A slot split over
    frames one octet each (byte-per-frame, echo) is joined back."""
    out, parts = set(), []
    for r in rows_of(cap):
        nt = note(r)
        if r["kind"] != "secret-slot" or nt["reason"] != "credential":
            continue
        d = cap.frames[int(r["frames"].split(",")[0]) - 1].data
        v = d[int(nt["offset"]):int(nt["offset"]) + int(nt["length"])]
        if len(v) == 1:
            if r["src"] != "192.0.2.40":
                parts.append(v)
        else:
            out.add(v.replace(b"\xff\xff", b""))
    if parts:
        out.add(b"".join(parts))
    return out


def test_each_test_secret_is_in_one_capture_only():
    caps = list(kinds.build(kinds.ALL))
    owner = {}
    for cap in caps:
        for v in secrets_of(cap):
            assert owner.setdefault(v, cap.name) == cap.name, f"{v!r} in {owner[v]} and {cap.name}"
    for v, name in owner.items():
        for cap in caps:
            if cap.name != name:
                assert not any(v in fr.data for fr in cap.frames), f"{v!r} also in {cap.name}"


def test_the_secret_set_holds_each_of_plan_2d_s_cases():
    caps = {c.name: c for c in kinds.build(("secret",))}
    reasons = {name: [note(r)["reason"] for r in rows_of(c) if r["kind"] == "secret-slot"] for name, c in caps.items()}
    assert len(caps) == 17
    for name in ("secret-telnet-midstream", "secret-telnet-before-prompt", "secret-http-chunked",
                 "secret-http-cookie-split", "secret-http-lost-segment", "secret-http-cookies-17",
                 "secret-http-set-cookies-17", "secret-http-set-cookie-split", "secret-http-set-cookie-lost"):
        assert "slot-not-placed" in reasons[name], name
    assert reasons["secret-http-cookies-16"] == ["credential"] * 16
    assert reasons["secret-http-cookies-17-split"] == ["credential"] * 17
    assert reasons["secret-http-cookies-17"] == ["slot-not-placed"]
    assert reasons["secret-http-set-cookies-17"] == ["slot-not-placed"]
    # The typed-ahead password is in the frame that fails closed, and the
    # line after the prompt that a naive reading would redact is QUI.
    cap = caps["secret-telnet-before-prompt"]
    row = next(r for r in rows_of(cap) if r["kind"] == "secret-slot")
    assert b"G1sTelEarly8h" in cap.frames[int(row["frames"]) - 1].data
    # The retransmission and the PRP copies: each password row lists both.
    for name in ("secret-telnet-retransmit", "secret-telnet-prp"):
        row = next(r for r in rows_of(caps[name]) if r["kind"] == "secret-slot")
        a, b = (caps[name].frames[int(n) - 1].data for n in row["frames"].split(","))
        assert a != b and kinds.payload_offset(a) == kinds.payload_offset(b), name


def test_the_prp_copies_pair_up():
    cap = next(c for c in kinds.build(("secret",)) if c.name == "secret-telnet-prp")
    assert cap.prp and cap.enable == ["prp"] and len(cap.frames) % 2 == 0
    for a, b in zip(cap.frames[::2], cap.frames[1::2]):
        sa, la, _ = struct.unpack("!HHH", a.data[-6:])
        sb, lb, _ = struct.unpack("!HHH", b.data[-6:])
        assert sa == sb and la >> 12 == prp.LAN_A and lb >> 12 == prp.LAN_B and a.data[:-6] == b.data[:-6]


def test_the_committed_files_are_pcap_free_and_every_label_has_a_source_row():
    for k in kinds.MORE:
        names = sorted(os.listdir(os.path.join(FIX, k)))
        assert not [n for n in names if n.endswith(".pcap")], k
        with open(os.path.join(FIX, k, "SOURCE.md"), encoding="utf-8") as f:
            source = f.read()
        for line in open(os.path.join(FIX, k, k + ".sha256"), encoding="ascii"):
            assert f"`{line.split()[1]}`" in source, line
