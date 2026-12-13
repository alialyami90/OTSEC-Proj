"""Self-tests of G1's later kinds (D6, brief P4-4-SB-G1, part 2 on). Stdlib
only and no tshark, so they run in the pytest job; tshark's half is
a6-gt-pcap.yml's `kinds` job (kinds_tshark.py), as for part 1's kinds in
test_kinds.py."""

import ipaddress
import os
import struct

import dnp3_cases
import kinds
import kinds_r6_benign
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


MULTICAST = {bytes.fromhex("010ccd010001"), bytes.fromhex("0180c200000e")}  # GOOSE's and LLDP's


def test_every_ip_frame_has_good_checksums_and_test_addresses():
    """AP-30's frames are exempt: their defects are the point, and
    test_ap30_twins_and_defects checks them. So are the idx set's, whose
    encapsulations and fragments test_kinds_idx.py reads, and the hr26
    set's, whose fragments and TEST-NET-2 hosts test_kinds_hr26.py reads."""
    for cap in kinds.build(tuple(k for k in kinds.MORE if k not in ("ap30", "idx", "hr26"))):
        for i, fr in enumerate(cap.frames, 1):
            d = fr.data
            assert (d[0] & 0x02 or d[:6] in MULTICAST) and d[6] & 0x02, f"{cap.name} {i}: MACs"
            b = 18 if d[12:14] == b"\x81\x00" else 14
            if d[b - 2:b] != b"\x08\x00":
                continue
            ihl = (d[b] & 0x0F) * 4
            total = struct.unpack("!H", d[b + 2:b + 4])[0]
            assert kinds.synth.checksum(d[b:b + ihl]) == 0, f"{cap.name} {i}: IPv4 checksum"
            src, dst = d[b + 12:b + 16], d[b + 16:b + 20]
            for a in (src, dst):
                assert ipaddress.ip_address(a) in NET, f"{cap.name} {i}: {ipaddress.ip_address(a)}"
            seg = d[b + ihl:b + total]
            pseudo = src + dst + struct.pack("!BBH", 0, d[b + 9], len(seg))
            assert kinds.synth.checksum(pseudo + seg) == 0, f"{cap.name} {i}: L4 checksum"


def test_each_row_cites_frames_of_its_capture_and_their_hashes():
    for cap in kinds.build(kinds.MORE):
        for r in rows_of(cap):
            nums = [int(n) for n in r["frames"].split(",")]
            assert r["frame_sha256"].split(",") == [kinds.sha(cap.frames[n - 1].data) for n in nums], cap.name


def payload(d):
    b = 18 if d[12:14] == b"\x81\x00" else 14
    return kinds_r6_benign.payload_at(d), b + struct.unpack("!H", d[b + 2:b + 4])[0]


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


def test_ap30_twins_and_defects():
    """Each malformed capture's defect differs from its twin, every twin is a
    well-formed frame from test addresses, and each oversized frame is the
    size its name gives, its stored length and MTU following from it."""
    for cap in kinds.build(("ap30",)):
        rs = rows_of(cap)
        twins = [cap.frames[int(r["frames"]) - 1].data for r in rs if note(r)["frame"] == "twin"]
        defects = [cap.frames[int(r["frames"]) - 1].data for r in rs if note(r)["frame"] == "defect"]
        for d in twins + defects:
            assert d[6] & 0x02, f"{cap.name}: source MAC"
        for t in twins:
            assert t not in defects, cap.name
            if t[12:14] == b"\x08\x00":
                assert kinds.synth.checksum(t[14:34]) == 0 and ipaddress.ip_address(t[26:30]) in NET, cap.name
        if cap.name.startswith("ap30-oversize-"):
            (r,) = rs
            n = int(cap.name.rsplit("-", 1)[1])
            assert len(cap.frames[int(r["frames"]) - 1].data) == n
            assert note(r)["stored_len"] == str(min(n, 2048)) and note(r)["mtu"] == str(n - 14)
            # The SYN and SYN-ACK each carry an MSS of the MTU less 40, so the
            # reply's segment is lawful (RFC 9293 section 3.7.1).
            for syn in cap.frames[:2]:
                assert syn.data[46] >> 4 == 6 and syn.data[54:58] == struct.pack("!BBH", 2, 4, n - 54), cap.name
        else:
            assert len(twins) >= 1 and len(defects) == 1, cap.name


def test_ap30_rows_give_tshark_protocol_and_rule():
    """D4's B1 on #861: `tshark` is none or a finding, never clean; `protocol`
    is valid on every twin, part and oversized frame, and on a defect
    invalid, valid for the PRP trailer alone, or ambiguous for the overlap
    alone; every defect, and nothing else, has a `rule`."""
    seen = {}
    for cap in kinds.build(("ap30",)):
        for r in rows_of(cap):
            nt = note(r)
            assert nt["tshark"] != "clean", cap.name
            if nt["frame"] != "defect":
                assert nt["protocol"] == "valid" and "rule" not in nt, cap.name
                continue
            seen[cap.name] = (nt["tshark"], nt["protocol"], nt["rule"])
            want = {"ap30-ipv4-frag-overlap": "ambiguous", "ap30-prp-lsdu-wrong": "valid"}.get(cap.name, "invalid")
            assert nt["protocol"] == want and nt["rule"], cap.name
    assert seen["ap30-prp-lsdu-wrong"][1:] == ("valid", "prp-lsdu-mismatch")
    assert seen["ap30-modbus-length-zero"] == ("none", "invalid", "mbap-length-below-2")
    assert seen["ap30-snmp-ber-length"] == ("none", "invalid", "ber-length-past-datagram")
    assert seen["ap30-ipv4-option-length"] == ("warning", "invalid", "ipv4-option-length-below-4")
    assert seen["ap30-eth-runt"][2] == seen["ap30-vlan-runt"][2] == "eth-below-minimum"
    assert len(seen) == 18


def test_the_undecoded_rows_name_their_keys():
    """IP keys have basis none and the flow's ends; layer-2 keys basis
    ethertype, the source MAC and every frame of it."""
    for cap in kinds.build(("undecoded",)):
        for r in rows_of(cap):
            if r["kind"] != "seen-not-decoded":
                continue
            if r["l4"]:
                assert note(r) == {"basis": "none"} and r["dport"] in ("2404", "102"), cap.name
            else:
                et = int(note(r)["ethertype"], 16)
                want = [i for i, fr in enumerate(cap.frames, 1) if fr.data[12:14] == struct.pack("!H", et)]
                assert note(r)["basis"] == "ethertype" and [int(n) for n in r["frames"].split(",")] == want
    # GOOSE's t is the time of the last state change: it moves with stNum.
    goose = next(c for c in kinds.build(("undecoded",)) if c.name == "undecoded-goose")
    t_of = {}
    for fr in goose.frames:
        at = fr.data.index(bytes([0x84, 8]))
        t_of.setdefault(fr.data[fr.data.index(bytes([0x85, 1])) + 2], set()).add(fr.data[at + 2:at + 10])
    assert len(t_of[1]) == len(t_of[2]) == 1 and t_of[1] != t_of[2]


def r6_keys(cap):
    """The pairs, services and functions a series would teach a baseline:
    every flow but the node's own (tied flows are not learned)."""
    rs = rows_of(cap)
    pairs = {(r["src"], r["dst"], r["l4"], r["dport"], r["protocol"]) for r in rs
             if r["kind"] == "flow" and r["note"] != "platform-own"}
    services = {(r["dst"], r["l4"], r["dport"], r["protocol"]) for r in rs if r["kind"] == "service"}
    functions = {(r["src"], r["dst"], r["dport"], r["code"]) for r in rs if r["kind"] == "function"}
    return pairs, services, functions


def test_r6_benign_training_covers_the_held_out_series_in_the_dnp3_windows():
    """Plan section 3: the training series covers every pair, service and
    function the held-out one uses; each series lies in its DNP3 series'
    window, and the held-out one is recorded after the training one."""
    train, held = kinds.builder("r6-benign")()
    assert (train.name, held.name) == ("r6-benign-train", "r6-benign-heldout")
    for t, h in zip(r6_keys(train), r6_keys(held)):
        assert h and h <= t
    for cap, (seed, start, secs) in zip((train, held), dnp3_cases.SERIES.values()):
        assert start <= cap.frames[0].ns and cap.frames[-1].ns <= start + secs * 1_000_000_000, cap.name
    assert held.frames[0].ns > train.frames[-1].ns
    for cap in (train, held):
        own = [r for r in rows_of(cap) if r["kind"] == "case"]
        assert len(own) == 4 + 12 and all(r["rules"] == "" and r["context"] == "own-session-window" for r in own)


def test_r6_pairs_and_the_dnp3_cases_hold_a_sample_of_every_rule_but_hr24s():
    """Each of D4's nine rules has a malicious sample here or in the DNP3
    set; own-session-mismatch's are HR-24's (hr24/). Each R6.3 capture has a
    near-miss row or a malicious one, and every rule named is one C13 knows."""
    import json
    with open(os.path.join(FIX, "dnp3", "dnp3-cases.json"), encoding="utf-8") as f:
        dnp3 = {rule for rows in json.load(f)["cases"].values() for r in rows for rule in r["rules"]}
    rows = [r for cap in kinds.build(("r6-pairs",)) for r in rows_of(cap) if r["kind"] == "case"]
    here = {rule for r in rows for rule in r["rules"].split(",") if rule}
    nine = {"unknown-pair", "new-service", "new-function", "unauthorized-write", "own-session-outside-record",
            "node-address-spoofed", "own-session-unseen", "unresolved-address", "sa-failed"}
    assert dnp3 | here == nine
    assert here >= {"unauthorized-write", "new-function", "new-service", "unknown-pair", "unresolved-address",
                    "own-session-outside-record", "node-address-spoofed", "own-session-unseen"}
    assert any(r["rules"] == "" for r in rows) and all(r["context"] for r in rows)


def test_r6_pairs_fix_round_on_862():
    """D2's B1 and D4's B1 to B4 on #862: 7Dh is built to S22 Table E.30
    with control word 0x0000; every untied flow from the node's address to
    R1:23 lists the baseline's rules too; one session record has one local
    address; and each own-session-unseen capture runs past the record's end
    plus tie_grace_s, its rows keyed to R1."""
    caps = {c.name: c for c in kinds.build(("r6-pairs",))}
    for name in ("r6-pairs-modbus-reader-writes", "r6-pairs-modbus-writer-writes"):
        rs = [r for r in rows_of(caps[name]) if r["kind"] == "case" and note(r)["code"] == "125"]
        for n in rs[0]["frames"].split(","):
            d = caps[name].frames[int(n) - 1].data
            # The MBAP after its transaction ID: protocol 0, length 5, unit 1;
            # then 7Dh, the control word (request) or status word (response)
            # 0x0000, and the embedded 7Eh NOP.
            assert d[kinds.payload_offset(d) + 2:] == struct.pack("!HHB", 0, 5, 1) + bytes([0x7D, 0, 0, 0x7E]), name
    untied = {"own-session-outside-record", "unknown-pair", "unresolved-address", "new-service"}
    for name, cap in caps.items():
        for r in rows_of(cap):
            rules = set(filter(None, r["rules"].split(",")))
            if r["kind"] == "case" and r["src"] == "192.0.2.5" and r["dport"] == "23" and rules:
                assert rules >= untied, (name, rules)
    for name in ("r6-pairs-own-telnet-second", "r6-pairs-own-telnet-attacker-first"):
        assert len({note(r)["local"] for r in rows_of(caps[name]) if r["kind"] == "case"}) == 1, name
    for name in ("r6-pairs-own-unseen", "r6-pairs-own-unseen-never-seen"):
        cap = caps[name]
        rs = [r for r in rows_of(cap) if r["kind"] == "case"]
        for r in rs:
            nt = note(r)
            assert nt["tie_grace_s"] == "30" and nt["alert_asset"] == kinds.ASSETS["192.0.2.40"], name
            end = int(nt["window"].split("-")[1])
        later = [fr.ns for fr in cap.frames if fr.ns >= end + 35_000_000_000 and fr.data[26:30] != bytes([192, 0, 2, 5])]
        assert later and all(not (fr.data[30:34] == bytes([192, 0, 2, 40]) and fr.data[36:38] == b"\x00\x17")
                             for fr in cap.frames), name


def test_r6_benign_snmpv3_engine_time_advances_with_the_clock():
    """D2's N1 on #862: S1's engine time is kinds.TIME at the clock's origin
    and one more each second, in the request and the response; each run's
    encrypted row gives the agent's."""
    for cap in kinds.builder("r6-benign")():
        times = []
        for r in rows_of(cap):
            if r["kind"] != "encrypted":
                continue
            for n in r["frames"].split(","):
                fr = cap.frames[int(n) - 1]
                want = kinds.TIME + (fr.ns - kinds_r6_benign.CLOCK_ORIGIN_NS) // 1_000_000_000
                assert snmp_time(fr.data) == want, cap.name
                if fr.data[26:30] == bytes([192, 0, 2, 42]):
                    assert note(r)["time"] == str(want), cap.name
            times.append(int(note(r)["time"]))
        assert len(times) == 12 and times == sorted(times) and len(set(times)) == 12, cap.name


def snmp_time(d):
    """msgAuthoritativeEngineTime of an SNMPv3 message in an untagged UDP
    frame: the third INTEGER of the USM's SEQUENCE, read after the engine ID."""
    p = d[kinds.payload_offset(d):]
    usm = p.index(b"\x04\x10" + kinds.ENGINE_ID) + 2 + len(kinds.ENGINE_ID)
    boots_len = p[usm + 1]
    t = usm + 2 + boots_len
    assert p[t] == 0x02
    return int.from_bytes(p[t + 2:t + 2 + p[t + 1]], "big")
