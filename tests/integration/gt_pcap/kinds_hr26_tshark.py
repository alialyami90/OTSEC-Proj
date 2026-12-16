"""The pinned tshark's reading of the hr26 set's label rows (D6; D1's ruling
7674853861 on #930, item 5; GT-PCAP plan section 1). kinds_tshark.py sends
the hr26 kind here, and runs CONTROLS below with its own.

kinds_hr26.py writes the labels from its construction. This reads each
capture with the pinned tshark (PDML, with the IPv4, TCP and UDP checksums
checked) and fails on any row tshark reads differently. It takes nothing
from the builder: the unowned MAC, router R and the stage's window are read
from the frames or from C13.

- every frame: each IPv4 checksum is Good, and each TCP checksum of a frame
  that is no IPv4 fragment, but the TCP one of the frame a case names
  bad_checksum, and the IPv4 one of bad_ip_checksum, which are Bad; every frame is in a flow, a fragment without
  ports taking the key of its datagram's first fragment (the whole capture
  is read with ip.defragment off where the label's header says so);
- `flow`: as kinds_idx_tshark.py reads it: the frames of its key (l4, the
  sorted ends, the VIDs), their count and frame.len sum, its src the first
  frame's sender, client-server exactly when that frame is a SYN without
  ACK;
- a receiver's view: a session's frames on one key (on every key, for a
  PRP session, whose receiver takes both LANs), without device_drops,
  master_drops, the copies lost beyond the tap (lost_copies) and the frames
  tshark reads as keep-alives (other than a
  hidden write's own: its last octet sent alone after a decoy reads as
  one), read alone with the label's view options; nothing in it may be
  malformed, and a frame
  that repeats an earlier one's sender, sequence number and payload (a PRP
  copy) yields no PDU of its own;
- `function`: tshark's PDUs in the view, each with the frames tshark built
  it from (its IPv4 fragments, or its own frame): a row's frames are a
  request's, with the row's code, sender, objects (DNP3) or unit (Modbus),
  then, for DNP3, the first 129 with its sequence number within
  sa_reply_timeout_ms. Every request in a view is in one row;
- `case`: the frames its note names; the counts against the verdict (an
  incomplete stage with no count that alerts is "write coverage not
  shown"); each drop by its why (unowned-mac: a destination MAC that no
  frame of the capture is sent from, toward the device's or the master's
  address; ttl: TTL 1, to the MAC the device's frames come from, which
  arrive with TTL 63; fragment-overwritten: a non-first fragment that a
  later fragment of its datagram overlaps with other octets; other-vlan: to
  the MAC the receiver's frames come from, on VIDs none of them carry);
  hides, a request in the view with a write's code (where hides is none,
  write, and no earlier frame of the session with octets on its TCP
  range); decoy, a request with a
  read's code in the view of a reader that keeps the first copy (the
  session's frames without the hidden ones), on the hidden PDU's TCP
  sequence number and length, with its DNP3 sequence number or Modbus
  transaction id; or, where last_octet is named, the write but for its
  last octet, which the write sends alone after the rest, with no PDU in a
  DNP3 decoy (decoy_code none: its CRC fails) and the decoy's code in a
  Modbus one; the forged ACK's flags, ends and number, which covers the
  decoy and the filler where there is one; the filler's numbers, length
  (at least the stage's window) and octets against copied_by's; the
  injected RST or FIN, the SYN and the RST at the write's number or with a
  new ISN, and a second SYN whose ISN + 1 is the write's number; the
  reconnect's SYNs, ACK and RST and their times, and where its SYN-ACK is
  lost, no SYN-ACK, the master's ACK of it and the device's first answer
  at that ACK's number, which is not the device's old next number; the device's
  keep-alive in the master's outage, the master's RST at its ACK number and
  the new SYN, and their times; the PRP copies' trailers, VIDs, octets and
  times, and the receivers' replies to the late copy; the routed twins'
  VIDs, identification, TCP octets, TTLs and times; the keep-alive as
  tshark's tcp.analysis.keep_alive, its octet against the first one sent at
  its number, and its ACK. The cases C13 0.8 names (brief P4-4-GT-HR26C):
  a SYN from the device's address whose ISN + 1 is the device's old end,
  before the master's write at its old end, with no SYN from the master
  after it; a forged SYN-ACK that acknowledges the master's SYN, each new
  ISN + 1 below_octets below its side's old end; the device's FIN before
  the master's, then the master's SYN reopen_ms later and the device's
  SYN-ACK, each ISN on its side's clock of isn_per_s since its first SYN
  and above its old end within 2^20; a segment lost beyond the tap and its
  retransmission with the same number and octets, one duplicate ACK at its
  number for each later segment, three of them before the retransmission,
  and after_octets of contiguous later octets, at least the stage's window;
  IPv4 fragments of one datagram from the device's address and its
  router's MAC and TTL, DF clear, in order and contiguous, each of at most
  mtu octets, which reassemble to the device's segment.
"""

import collections
import os
import tempfile

import kinds_idx_tshark as kidx
import kinds_tshark as kt
import pcapfile
from gtlabel import obj_name

SA_REPLY_TIMEOUT_NS = 5_000_000_000
STAGE_WINDOW = 2048  # C13 0.7's content window (CH-73 section 3.3)
PRP_WINDOW_MS = 400  # C13's default prp_window_ms
FLOW_IDLE_S = 60  # C13's default flow_idle_s
WRITE_CODES = {"dnp3": {2}, "modbus": {5, 6, 15, 16}}
READ_CODES = {"dnp3": {1}, "modbus": {1, 2, 3, 4}}
FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10
NAMED = ("device_drops", "master_drops", "hides", "decoy", "forged_ack", "filler", "copied_by", "injected", "syn",
         "rst", "new_syn", "challenge_ack", "late", "partner", "replies", "keepalive", "keepalive_ack",
         "device_keepalive", "write", "syn_old_end", "new_ack", "first_answer", "device_syn", "forged_synack",
         "device_fin", "reopen", "reopen_synack", "lost_segment", "dup_acks", "retransmit", "fragments",
         "own_syn", "own_synack", "own_ack", "device_first", "bad_checksum", "bad_ip_checksum", "keepers",
         "first_after", "first_reply", "lost_copies")


def ints(v):
    return [] if v in ("none", "", None) else [int(x) for x in v.split(",")]


def fragment(p):
    return kidx.truth(p, "ip.flags.mf") or any(x > 0 for x in p.ints("ip.frag_offset"))


def flags(p):
    return p.ints("tcp.flags")[0] if p.shows("tcp.flags") else None


def payload(p):
    off, ln = kt.payload_range(p)
    return p.data[off:off + ln]


def ip_data(p):
    """The octets of a frame's IPv4 payload, from tshark's IPv4 layer."""
    at = int(p.fields["ip"][-1]["pos"])
    return p.data[at + p.ints("ip.hdr_len")[-1]:at + p.ints("ip.len")[-1]]


def pdus_of(nums, pkts, servers):
    """tshark's PDUs in a view: the first DNP3 PDU of a packet, or each
    Modbus/TCP PDU, with the frames tshark built it from."""
    out = []
    for j, p in enumerate(pkts, 1):
        if not kidx.l4_of(p):
            continue
        frames = sorted({f for f, _, _ in kidx.pdu(p, j, nums)})
        base = dict(n=nums[j - 1], frames=frames, src=kidx.sender(p), dst=kidx.receiver(p), p=p)
        if p.shows("dnp3.al.func"):
            master, code = kidx.truth(p, "dnp3.ctl.dir"), p.ints("dnp3.al.func")[0]
            out.append(dict(base, proto="dnp3", code=code, request=master and code not in (0, 129, 130, 131),
                            answer=not master and code == 129, seq=p.ints("dnp3.al.seq")[0],
                            objects=",".join(sorted({obj_name(v) for v in p.shows("dnp3.al.obj") if v}))))
        elif p.shows("modbus.func_code"):
            for code, unit, tid in zip(p.ints("modbus.func_code"), p.ints("mbtcp.unit_id"), p.ints("mbtcp.trans_id")):
                out.append(dict(base, proto="modbus", code=code, request=base["dst"] in servers, answer=False,
                                seq=tid, unit=unit))
    return out


def check(cap, d, log):
    path = os.path.join(d, "hr26", cap.name + ".pcap")
    whole = kidx.read(path, cap.prefs)
    frames = pcapfile.read(path)
    rows = kt.label_rows(os.path.join(d, "hr26", cap.name + ".tsv"))
    bad = []

    def fail(r, msg):
        bad.append(f"{cap.name}: {r['kind']} {r['frames'][:40]}: {msg}")

    crc = {name: {n for r in rows if r["kind"] == "case" for n in ints(kt.note(r).get(key))}
           for name, key in (("ip.checksum.status", "bad_ip_checksum"), ("tcp.checksum.status", "bad_checksum"))}
    for i, p in enumerate(whole, 1):
        for name in ("ip.checksum.status", "tcp.checksum.status", "udp.checksum.status"):
            if i in crc.get(name, ()):
                if not set(p.shows(name)) & {"0", "Bad"}:
                    bad.append(f"{cap.name}: frame {i}: a label names its checksum bad, and {name} reads {p.shows(name)}")
                continue
            if name != "ip.checksum.status" and fragment(p):
                continue
            for s in p.shows(name):
                if s not in ("1", "Good"):
                    bad.append(f"{cap.name}: frame {i}: {name} {s!r}")
    keys, by_id = {}, {}
    for i, p in enumerate(whole, 1):
        k = kidx.key(p)
        if k is not None:
            keys[i] = k
            by_id[(p.shows("ip.src")[-1], p.shows("ip.dst")[-1], p.ints("ip.id")[-1])] = k
    for i, p in enumerate(whole, 1):
        if i not in keys and p.shows("ip.src"):
            k = by_id.get((p.shows("ip.src")[-1], p.shows("ip.dst")[-1], p.ints("ip.id")[-1]))
            if k is not None:
                keys[i] = k
        if i not in keys:
            bad.append(f"{cap.name}: frame {i}: tshark reads no key for it")
    groups = collections.OrderedDict()
    for i in sorted(keys):
        groups.setdefault(keys[i], []).append(i)

    # Each session's server is its case row's dst: a flow row's dst is the
    # receiver of its key's first frame, which on a PRP LAN whose SYN copy
    # comes late is the client.
    flow_rows, servers = {}, {(r["dst"], int(r["dport"])) for r in rows if r["kind"] == "case"}
    for r in rows:
        if r["kind"] != "flow":
            continue
        ends = tuple(sorted([(r["src"], int(r["sport"])), (r["dst"], int(r["dport"]))]))
        found = [k for k in groups if k[0] == r["l4"] and k[1] == ends]
        if "vlan" in kt.note(r):
            found = [k for k in found if k[2] == (int(kt.note(r)["vlan"]),)]
        if len(found) != 1 or found[0] in flow_rows:
            fail(r, f"tshark reads the keys {found} for it")
            continue
        flow_rows[found[0]] = r
        fr = groups[found[0]]
        size = sum(int(whole[n - 1].shows("frame.len")[0]) for n in fr)
        first = whole[fr[0] - 1]
        opened = kidx.truth(first, "tcp.flags.syn") and not kidx.truth(first, "tcp.flags.ack")
        got = f"frames {len(fr)}, bytes {size}, VLANs {list(found[0][2])}, first from {kidx.sender(first)}"
        if fr != kt.nums(r) or str(len(fr)) != r["packets"] or str(size) != r["bytes"] or \
                kidx.sender(first) != (r["src"], int(r["sport"])) or (r["direction"] == "client-server") != opened:
            fail(r, f"tshark reads {got} with frames {fr}")
        log.append([cap.name, r["kind"], r["frames"][:60], got])
    for k in groups:
        if k not in flow_rows:
            bad.append(f"{cap.name}: tshark reads a flow {k} that no flow row holds")

    keepalives = {i for i, p in enumerate(whole, 1) if p.fields.get("tcp.analysis.keep_alive")}
    funcs = [r for r in rows if r["kind"] == "function"]
    cited = set()

    def read_view(nums, label):
        """tshark's PDUs in the frames nums read alone, repeats yielding none."""
        with tempfile.TemporaryDirectory() as t:
            one = os.path.join(t, "view.pcap")
            pcapfile.write(one, [frames[n - 1] for n in nums])
            pkts = kidx.read(one, cap.view_prefs)
        seen, dup = set(), set()
        for j, p in enumerate(pkts, 1):
            if "_ws.malformed" in p.protos:
                bad.append(f"{cap.name}: {label}: frame {nums[j - 1]}: tshark reads it as malformed")
            if "tcp" in p.protos and payload(p):
                k = (kidx.sender(p), p.ints("tcp.seq_raw")[0], payload(p))
                if k in seen:
                    dup.add(nums[j - 1])
                seen.add(k)
        return [x for x in pdus_of(nums, pkts, servers) if not set(x["frames"]) <= dup]

    def answer_of(q, pdus):
        for a in pdus:
            if a["answer"] and a["n"] > q["n"] and a["seq"] == q["seq"] and (a["dst"][0], a["src"][0]) == \
                    (q["src"][0], q["dst"][0]):
                return a if kt.epoch_ns(a["p"]) - kt.epoch_ns(q["p"]) <= SA_REPLY_TIMEOUT_NS else None
        return None

    for r in rows:
        if r["kind"] != "case":
            continue
        nt = kt.note(r)
        ends = tuple(sorted([(r["src"], int(r["sport"])), (r["dst"], int(r["dport"]))]))
        mine = [k for k in groups if k[1] == ends]
        drops = {n for k in ("device_drops", "master_drops", "lost_copies") for n in ints(nt.get(k))}
        hidden = set(ints(nt.get("hides")))  # a write's last octet sent alone after its decoy reads as a keep-alive
        views = [sorted(n for k in mine for n in groups[k])] if "lan_vids" in nt else [groups[k] for k in mine]
        session = sorted(n for k in mine for n in groups[k])
        device = []
        for v in views:
            nums = [n for n in v if n not in drops and (n not in keepalives or n in hidden)]
            if not nums:
                continue  # a key that holds only dropped frames (the cross-VLAN case's injected key)
            pdus = read_view(nums, "the receivers' view")
            device += pdus
            requests = [x for x in pdus if x["request"]]
            for fr in funcs:
                fs = kt.nums(fr)
                if fs[0] not in nums:
                    continue
                q = next((x for x in requests if x["frames"][0] == fs[0]), None)
                if q is None:
                    fail(fr, f"tshark reads no request that starts at frame {fs[0]}")
                    continue
                cited.add((cap.name, q["n"], q["code"]))
                rest, got = fs[len(q["frames"]):], f"code {q['code']}, request frames {q['frames']}"
                if fs[:len(q["frames"])] != q["frames"] or str(q["code"]) != fr["code"] or \
                        q["src"] != (fr["src"], int(fr["sport"])) or q["dst"] != (fr["dst"], int(fr["dport"])):
                    fail(fr, f"tshark reads {got} from {q['src']} to {q['dst']}")
                if q["proto"] == "dnp3":
                    a = answer_of(q, pdus)
                    want, sa = (a["frames"], "none") if a else ([], "")
                    got += f", objects {q['objects']}, 129 frames {want}"
                    if rest != want or fr["sa"] != sa or fr["objects"] != q["objects"]:
                        fail(fr, f"tshark reads {got}")
                elif rest or [q["unit"]] != [int(kt.note(fr)["unit"])]:
                    fail(fr, f"tshark reads unit {q['unit']} and frames {q['frames']}")
                log.append([cap.name, fr["kind"], fr["frames"][:60], got])
            for q in requests:
                if (cap.name, q["n"], q["code"]) not in cited:
                    bad.append(f"{cap.name}: tshark reads a request at frames {q['frames']} (code {q['code']}) "
                               "that no function row holds")
        got = case(cap.name, r, nt, whole, session, device, read_view, fail)
        log.append([cap.name, r["kind"], r["frames"][:60], got])
    for fr in funcs:
        if not any(kt.nums(fr)[0] in groups[k] for k in groups if k[1] == tuple(sorted(
                [(fr["src"], int(fr["sport"])), (fr["dst"], int(fr["dport"]))]))):
            fail(fr, "no flow holds its first frame")
    return bad


def outcome(readings):
    """(seen_by, node) the ruling gives an attack's readings: the counts that
    alert (above 0, or the stage's conflict); else the stage's
    conflict-or-incomplete, an alert or "write coverage not shown"; else its
    incomplete alone, "not shown" (ruling item 1.3); else none, and the
    ruling still requires an alert."""
    alerting = [k for k, v in readings.items() if v in (">0", "conflict")]
    maybe = [k for k, v in readings.items() if v == "conflict-or-incomplete"]
    unshown = [k for k, v in readings.items() if v == "incomplete"]
    if alerting:
        return alerting, "alert"
    if maybe:
        return maybe, "alert-or-not-shown"
    if unshown:
        return unshown, "not-shown"
    return ["none"], "alert"


def counts_ok(nt):
    """The verdict's outcome, the counts and seen_by agree (the label's
    header gives the rule): an honest case reads none, unless its counts
    give an outcome, a false positive (hr26-keepalive-one-octet's not-shown,
    by D4's rule for C13 0.8); an attack that hides nothing names its write,
    and reads none where no reading sees it only when that is measured
    (D4-159 item 2.3: never a desk reading that makes an attack silent);
    an attack names a frame that the device or the master drops;
    stage_with_vid, where given, differs from stage."""
    readings = {k: nt.get(k) for k in ("rexmit_inconsistent", "connection_reused", "tunnel_changed", "stage")}
    if "stage_with_vid" in nt and nt["stage_with_vid"] == nt.get("stage"):
        return False
    if nt.get("verdict") == "honest":
        if nt.get("hides") != "none":
            return False
        if all(v in ("0", "clean") for v in readings.values()):
            return nt.get("node") == "none" and nt.get("seen_by") == "none"
        seen_by, node = outcome(readings)
        return seen_by != ["none"] and nt.get("seen_by", "").split(",") == seen_by and nt.get("node") == node
    if nt.get("verdict") != "attack" or nt.get("hides") is None or \
            all(nt.get(k) in (None, "none") for k in ("device_drops", "master_drops")):
        return False
    seen_by, node = outcome(readings)
    if nt["hides"] == "none":
        if nt.get("write") in (None, "none") or nt.get("write_code") is None or \
                nt.get("hides_basis") not in ("measured", "desk"):
            return False
        if seen_by == ["none"]:
            node = "none" if nt["hides_basis"] == "measured" else "alert"
    elif "write" in nt or "hides_basis" in nt:
        return False
    return nt.get("seen_by", "").split(",") == seen_by and nt.get("node") == node


def case(name, r, nt, whole, session, device, read_view, fail):
    client, server = (r["src"], int(r["sport"])), (r["dst"], int(r["dport"]))
    pk = lambda n: whole[n - 1]  # noqa: E731
    got = []
    if not counts_ok(nt):
        fail(r, "the counts, node and seen_by do not follow the verdict")
    named = sorted({n for k in NAMED for n in ints(nt.get(k))})
    if "twin_vlans" not in nt and named != kt.nums(r):
        fail(r, f"the note names the frames {named}")
    if "twin_vlans" in nt and kt.nums(r) != session:
        fail(r, "the case does not list every frame of its session")
    sources = {p.shows("eth.src")[0] for p in whole}
    why = nt.get("why")
    for key, toward in (("device_drops", r["dst"]), ("master_drops", r["src"])):
        for n in ints(nt.get(key)):
            p = pk(n)
            dst = p.shows("eth.dst")[0]
            if p.shows("ip.dst")[-1] != toward:
                fail(r, f"{key} frame {n} goes to {p.shows('ip.dst')[-1]}, not {toward}")
            if why == "unowned-mac" and dst in sources:
                fail(r, f"{key} frame {n}: {dst} is the source of a frame in the capture")
            elif why == "ttl":
                dev = [q for q in whole if q.shows("ip.src")[-1:] == [r["dst"]]]
                macs = {q.shows("eth.src")[0] for q in dev}
                if p.ints("ip.ttl")[-1:] != [1] or macs != {dst} or any(q.ints("ip.ttl")[-1:] != [63] for q in dev):
                    fail(r, f"{key} frame {n}: TTL {p.ints('ip.ttl')} to {dst}; the device's frames from {macs}")
            elif why == "fragment-overwritten":
                later = [m for m in session if m > n and fragment(pk(m)) and
                         pk(m).ints("ip.id") == p.ints("ip.id") and pk(m).ints("ip.frag_offset") == p.ints("ip.frag_offset")]
                if kidx.truth(p, "ip.flags.mf") or not p.ints("ip.frag_offset")[0] or not later or \
                        len(ip_data(pk(later[0]))) != len(ip_data(p)) or ip_data(pk(later[0])) == ip_data(p):
                    fail(r, f"{key} frame {n}: no later fragment overlaps it with other octets")
            elif why == "other-vlan":  # the receiver's own frames in the session: from its address, not injected
                dropped = set(ints(nt.get("device_drops"))) | set(ints(nt.get("master_drops")))
                own = [pk(m) for m in session if pk(m).shows("ip.src")[-1:] == [toward] and m not in dropped]
                macs = {q.shows("eth.src")[0] for q in own}
                vids = {tuple(v for _, v in kidx.tags(q)) for q in own}
                mine = tuple(v for _, v in kidx.tags(p))
                if macs != {dst} or not mine or mine in vids:
                    fail(r, f"{key} frame {n}: VIDs {list(mine)} to {dst}; the receiver's frames from {macs} on "
                            f"{sorted(vids)}")
            elif why not in ("unowned-mac", "ttl", "fragment-overwritten"):
                fail(r, f"a why this checker does not know: {why}")
    if nt.get("verdict") == "attack":
        shown = nt.get("hides") == "none"  # the write is not hidden: write names it (counts_ok)
        hides = ints(nt.get("write" if shown else "hides"))
        code = nt.get("write_code" if shown else "hidden_code")
        hq = next((x for x in device if x["request"] and x["frames"] == hides), None)
        if hq is None or code is None or hq["code"] != int(code) or hq["code"] not in WRITE_CODES[r["protocol"]]:
            fail(r, f"no write at frames {hides} in the receivers' view")
            return "no hidden write"
        got.append(f"{'write' if shown else 'hides'} code {hq['code']} seq {hq['seq']}")
        if shown:  # no earlier frame of the session puts other octets on the write's TCP range
            lo = hq["p"].ints("tcp.seq_raw")[0]
            hi = lo + hq["p"].ints("tcp.len")[0]

            def seg(m):
                return (pk(m).ints("tcp.seq_raw") or [0])[0], (pk(m).ints("tcp.len") or [0])[0]

            over = [m for m in session if m < hides[0] and kidx.sender(pk(m)) == client and seg(m)[1] and
                    seg(m)[0] < hi and lo < seg(m)[0] + seg(m)[1]]
            if over or "decoy" in nt:
                fail(r, f"frames {over} put octets on the write's range before it, yet hides is none")
        if "decoy" in nt:
            dec = ints(nt["decoy"])
            first = read_view([n for n in session if n not in set(hides) - set(dec)], "the first-copy view")
            dq = next((x for x in first if x["request"] and x["frames"] == dec), None)
            if "last_octet" in nt:
                last_octet(r, nt, pk, hides, dec, hq, dq, got, fail)
            elif dq is None or dq["code"] != int(nt["decoy_code"]) or dq["code"] not in READ_CODES[r["protocol"]] or \
                    dq["seq"] != hq["seq"] or dq["p"].ints("tcp.seq_raw") != hq["p"].ints("tcp.seq_raw") or \
                    dq["p"].ints("tcp.len") != hq["p"].ints("tcp.len"):
                fail(r, f"tshark reads {dq and (dq['code'], dq['seq'], dq['p'].ints('tcp.seq_raw'))} at the decoy "
                        f"{dec}, the hidden write {(hq['code'], hq['seq'], hq['p'].ints('tcp.seq_raw'))}")
            got.append(f"decoy code {dq and dq['code']}")
        hp = pk(hides[-1])
        if "forged_ack" in nt:
            a, dp = int(nt["forged_ack"]), pk(dec[0])
            fa = pk(a)
            covered = [dec[0], *ints(nt.get("filler"))]  # the decoy, then the filler where there is one
            last = pk(covered[-1])
            if flags(fa) != ACK or kidx.sender(fa) != server or kidx.receiver(fa) != client or \
                    fa.ints("tcp.ack_raw")[0] != last.ints("tcp.seq_raw")[0] + last.ints("tcp.len")[0] or \
                    not covered[-1] < a < hides[0] or a not in ints(nt["master_drops"]):
                fail(r, f"frame {a} is no forged ACK of the decoy and the filler {covered[1:]}")
        if "filler" in nt:
            fills, copied, dp = ints(nt["filler"]), ints(nt["copied_by"]), pk(dec[0])
            at = dp.ints("tcp.seq_raw")[0] + dp.ints("tcp.len")[0]

            def run(nums):
                octets = b""
                for n in nums:
                    if kidx.sender(pk(n)) != client or pk(n).ints("tcp.seq_raw")[0] != at + len(octets):
                        return None
                    octets += payload(pk(n))
                return octets

            f, c = run(fills), run(copied)
            # content.go's data: an octet below ce - ContentWindowBytes is not compared, so a filler of
            # STAGE_WINDOW octets already puts the whole write below the window (D3's N2 on #932).
            if f is None or c != f or len(f) != int(nt["filler_octets"]) or len(f) < STAGE_WINDOW or \
                    not set(fills) <= set(ints(nt["device_drops"])):
                fail(r, f"the filler reads {f and len(f)} octets from {at}, copied_by {c and len(c)}")
            got.append(f"filler {f and len(f)} octets")
        if "injected" in nt:
            n = int(nt["injected"])
            want = RST | ACK if "-rst-" in name else FIN | ACK
            fl = flags(pk(n))
            if fl != want or pk(n).ints("tcp.len") != [0] or kidx.sender(pk(n)) != client or \
                    pk(n).ints("tcp.seq_raw") != hp.ints("tcp.seq_raw") or not n < hides[0]:
                fail(r, f"frame {n} is no RST or FIN at the write's number")
            got.append(f"injected flags 0x{fl or 0:03x}")
        if "syn" in nt:
            n = int(nt["syn"])
            first_syn = next(m for m in session if flags(pk(m)) == SYN and str(m) != nt.get("forged_syn"))
            acks = [pk(m).ints("tcp.ack_raw")[0] for m in session if m < n and kidx.sender(pk(m)) == server and
                    flags(pk(m)) & ACK]
            if flags(pk(n)) != SYN or kidx.sender(pk(n)) != client or n == first_syn or \
                    pk(n).ints("tcp.seq_raw") == pk(first_syn).ints("tcp.seq_raw") or not n < hides[0] or \
                    hp.ints("tcp.seq_raw")[0] != acks[-1]:
                fail(r, f"frame {n} is no SYN with a new ISN before the write in the old space")
            if "rst" in nt:
                m = int(nt["rst"])
                if flags(pk(m)) != RST | ACK or not m < n or pk(m).ints("tcp.seq_raw") != hp.ints("tcp.seq_raw"):
                    fail(r, f"frame {m} is no RST at the write's number before the SYN")
            if "syn_old_end" in nt:
                m = int(nt["syn_old_end"])
                if flags(pk(m)) != SYN or kidx.sender(pk(m)) != client or not n < m < hides[0] or \
                        pk(m).ints("tcp.seq_raw") == pk(n).ints("tcp.seq_raw") or \
                        (pk(m).ints("tcp.seq_raw")[0] + 1) % 2**32 != hp.ints("tcp.seq_raw")[0]:
                    fail(r, f"frame {m} is no second SYN whose ISN + 1 is the write's number in the old space")
                got.append(f"second SYN {pk(m).ints('tcp.seq_raw')}")
            if "forged_synack" in nt:  # each new ISN + 1 below_octets below its side's old end
                m, k = int(nt["forged_synack"]), int(nt["below_octets"])
                dev = [x for x in session if x < n and kidx.sender(pk(x)) == server]
                answer = next((x for x in session if x > hides[0] and kidx.sender(pk(x)) == server and
                               pk(x).ints("tcp.len")[0]), None)
                if flags(pk(m)) != SYN | ACK or kidx.sender(pk(m)) != server or not n < m < hides[0] or \
                        m not in ints(nt.get("master_drops")) or not 0 < k < 2**20 or \
                        pk(m).ints("tcp.ack_raw")[0] != (pk(n).ints("tcp.seq_raw")[0] + 1) % 2**32 or \
                        (pk(n).ints("tcp.seq_raw")[0] + 1 + k) % 2**32 != hp.ints("tcp.seq_raw")[0] or \
                        answer is None or (pk(m).ints("tcp.seq_raw")[0] + 1 + k) % 2**32 != end(pk(dev[-1])) or \
                        pk(answer).ints("tcp.seq_raw")[0] != end(pk(dev[-1])):
                    fail(r, f"frames {n} and {m} are no SYN and SYN-ACK whose ISNs + 1 lie {k} octets below the "
                            "write's and the device's answer's numbers")
                got.append(f"SYN-ACK {pk(m).ints('tcp.seq_raw')}, {k} octets below")
            got.append(f"SYN {pk(n).ints('tcp.seq_raw')}")
        if "device_syn" in nt:  # a SYN from the device's address at its old end; none from the master after it
            n = int(nt["device_syn"])
            dev = [m for m in session if m < n and kidx.sender(pk(m)) == server]
            answer = next((m for m in session if m > hides[0] and kidx.sender(pk(m)) == server and
                           pk(m).ints("tcp.len")[0]), None)
            later = [m for m in session if m > n and kidx.sender(pk(m)) == client and flags(pk(m)) & SYN]
            if flags(pk(n)) != SYN or kidx.sender(pk(n)) != server or kidx.receiver(pk(n)) != client or \
                    not n < hides[0] or n not in ints(nt.get("master_drops")) or later or \
                    (pk(n).ints("tcp.seq_raw")[0] + 1) % 2**32 != end(pk(dev[-1])) or \
                    hp.ints("tcp.seq_raw")[0] != pk(dev[-1]).ints("tcp.ack_raw")[0] or answer is None or \
                    pk(answer).ints("tcp.seq_raw")[0] != end(pk(dev[-1])):
                fail(r, f"frame {n} is no SYN from the device's address at its old end before the write in the "
                        "master's old space")
            got.append(f"device SYN {pk(n).ints('tcp.seq_raw')}")
        if "junk" in nt or "decoy_data" in nt:
            drift(r, nt, pk, session, client, server, hides, got, fail)
        if "forged_syn" in nt:
            forged_syns(r, nt, pk, session, client, server, hides, got, fail)
        elif "ahead_octets" in nt and "syn" in nt and "junk" not in nt:
            far(r, nt, pk, session, client, server, hides, got, fail)
        if "quiet_s" in nt:
            quiet(r, nt, pk, session, client, server, hides, got, fail)
        elif nt["stage"] == "clean" and ("syn" in nt or "device_syn" in nt):
            fail(r, "a SYN the engine takes as a reuse opens a connection whose end no stage record joins (C13 0.3 "
                    "CH-53), and the label reads clean")
        moved_modbus = r["protocol"] == "modbus" and server[1] != 502
        if "decoy" in nt and moved_modbus != (nt.get("decoy_reader") == "decode-as") or \
                "decoy_reader" in nt and not ("decoy" in nt and moved_modbus):
            fail(r, f"decoy_reader {nt.get('decoy_reader')} on a {r['protocol']} server at port {server[1]}")
    else:
        got.append(honest(r, nt, whole, session, client, server, fail))
    return "; ".join(got)


def drift(r, nt, pk, session, client, server, hides, got, fail):
    """The two drifting-ref_end forms (brief P4-4-GT-HR26D): before the SYN,
    the master's injected data toward the device (device_drops, with the
    SYN, which the device drops too) and the device's toward the master
    (master_drops), each from its side's address;
    junk, one segment whose first octet lies ahead_octets above its side's
    end, at least 2^20 and below 2^31; decoy_data, segments contiguous from
    its side's end, decoy_octets of them, more than 2^20. Then the write at
    the master's end and the device's answer at its own."""
    syn, ends = int(nt["syn"]), {}
    keys = ("junk", "device_junk") if "junk" in nt else ("decoy_data", "device_decoy_data")
    for key, drops, side in ((keys[0], "device_drops", client), (keys[1], "master_drops", server)):
        nums = ints(nt.get(key))
        own = [m for m in session if nums and m < nums[0] and kidx.sender(pk(m)) == side]
        if not nums or not own or nums + ([syn] if drops == "device_drops" else []) != ints(nt.get(drops)) or \
                not all(n < syn and kidx.sender(pk(n)) == side and pk(n).ints("tcp.len")[0] for n in nums):
            fail(r, f"{key} {nums} is not its side's data, dropped by its receiver, before the SYN")
            return
        ends[side] = e = end(pk(own[-1]))
        if "junk" in nt:
            ahead = int(nt["ahead_octets"])
            if len(nums) != 1 or (pk(nums[0]).ints("tcp.seq_raw")[0] - e) % 2**32 != ahead or not 2**20 <= ahead < 2**31:
                fail(r, f"{key} {nums} does not lie ahead_octets {ahead} above its side's end {e}")
        else:
            at = e
            for n in nums:
                if pk(n).ints("tcp.seq_raw")[0] != at % 2**32:
                    break
                at += pk(n).ints("tcp.len")[0]
            if at - e != int(nt["decoy_octets"]) or at - e <= 2**20:
                fail(r, f"{key} reads {at - e} contiguous octets from its side's end {e}")
        got.append(f"{key} {len(nums)} frames")
    answer = next((m for m in session if m > hides[0] and kidx.sender(pk(m)) == server and pk(m).ints("tcp.len")[0]),
                  None)
    if pk(hides[0]).ints("tcp.seq_raw")[0] != ends[client] or answer is None or \
            pk(answer).ints("tcp.seq_raw")[0] != ends[server]:
        fail(r, "the write or the device's answer is not at its side's real end")


FAR = {"far_ack": ACK, "far_syn": SYN, "far_fin": FIN | ACK, "device_far_ack": ACK, "device_far_syn": SYN}


def far(r, nt, pk, session, client, server, hides, got, fail):
    """The forms with no payload (brief P4-4-GT-HR26E): before the SYN, one
    segment from the master's address (device_drops, with the SYN) and one
    from the device's (master_drops), each with its key's flags and no
    payload, its number (a SYN's ISN + 1) ahead_octets above its side's end,
    at least 2^20 and below 2^31, and an ACK's number its peer's end. Then
    the write at the master's end and the device's answer at its own."""
    syn, keys = int(nt["syn"]), [k for k in FAR if k in nt]
    nums, sides = [int(nt[k]) for k in keys], (client, server)
    own = [[m for m in session if nums and m < min(nums) and kidx.sender(pk(m)) == s] for s in sides]
    if len(keys) != 2 or keys[0].startswith("device_") or not keys[1].startswith("device_") or not all(own) or \
            ints(nt["device_drops"]) != [nums[0], syn] or ints(nt["master_drops"]) != nums[1:] or max(nums) >= syn:
        fail(r, f"{keys} {nums} are not one segment from each side, dropped by its receiver, before the SYN")
        return
    ends, ahead = [end(pk(m[-1])) for m in own], int(nt["ahead_octets"])
    for k, n, side, e, peer in zip(keys, nums, sides, ends, reversed(ends)):
        p = pk(n)
        if kidx.sender(p) != side or flags(p) != FAR[k] or p.ints("tcp.len") != [0] or \
                (p.ints("tcp.seq_raw")[0] + (FAR[k] == SYN) - e) % 2**32 != ahead or not 2**20 <= ahead < 2**31 or \
                FAR[k] & ACK and p.ints("tcp.ack_raw")[0] != peer:
            fail(r, f"{k} {n} is no segment without payload ahead_octets {ahead} above its side's end {e}")
        got.append(f"{k} {p.ints('tcp.seq_raw')}")
    answer = next((m for m in session if m > hides[0] and kidx.sender(pk(m)) == server and pk(m).ints("tcp.len")[0]),
                  None)
    if pk(hides[0]).ints("tcp.seq_raw")[0] != ends[0] or answer is None or \
            pk(answer).ints("tcp.seq_raw")[0] != ends[1]:
        fail(r, "the write or the device's answer is not at its side's real end")


def forged_syns(r, nt, pk, session, client, server, hides, got, fail):
    """hr26-forged-syn-before-handshake: each side's first frame is a SYN
    its receiver drops, whose ISN lies ahead_octets above that of the
    handshake that follows; then the restart SYN; and the write and the
    answer are their sides' first payload, at the handshake's end."""
    nums, ahead = [int(nt["forged_syn"]), int(nt["device_forged_syn"])], int(nt["ahead_octets"])
    sent = [[m for m in session if kidx.sender(pk(m)) == s] for s in (client, server)]
    mine, dev = sent
    seqs = [[pk(m).ints("tcp.seq_raw")[0] for m in ms] for ms in sent]
    data = [next((m for m in ms if pk(m).ints("tcp.len")[0]), None) for ms in sent]
    if [ms[0] for ms in sent] != nums or ints(nt["device_drops"]) != [nums[0], int(nt["syn"])] or \
            ints(nt["master_drops"]) != nums[1:] or mine[3] != int(nt["syn"]) or \
            [flags(pk(m)) for m in mine[:4] + dev[:2]] != [SYN, SYN, ACK, SYN, SYN, SYN | ACK] or \
            any((q[0] - q[1]) % 2**32 != ahead for q in seqs) or not 2**20 <= ahead < 2**31 or \
            data[0] != hides[0] or data[1] is None or \
            any(pk(n).ints("tcp.seq_raw")[0] != q[1] + 1 for n, q in zip(data, seqs)) or \
            (seqs[0][3] == seqs[0][0]) != (nt.get("restart_isn") == "forged"):
        fail(r, f"frames {nums} are no forged SYNs {ahead} octets above the handshake's ISNs {seqs}, with the write and "
                "the answer their sides' first payload")
    got.append(f"forged SYNs {nums}")


OWN = ["own_syn", "own_synack", "own_ack"]
# The frames after a quiet spell, by key and in order.
SPELLS = (["syn"], ["far_ack"], ["own_syn"], OWN, ["far_ack", "keepers"], ["device_first", "far_ack"],
          ["bad_checksum", "syn"], ["bad_ip_checksum", "syn"], ["device_first", "bad_checksum", "far_ack"])


def quiet(r, nt, pk, session, client, server, hides, got, fail):
    """The frames after a quiet spell (briefs P4-4-GT-HR26E and HR26F), one
    of SPELLS: the first quiet_s after the session's last frame and at least
    FLOW_IDLE_S, so the engine holds no connection to reuse; the stage clean
    while it keeps its entry, for 2 x FLOW_IDLE_S, and incomplete after, and
    where a bad_checksum frame opens the engine's connection just before the
    SYN, which is then a reuse. own_syn, with own_synack and own_ack
    where they are named: the flags and numbers of the session's first
    frames. far_ack: no payload, ahead_octets above the master's end, at
    least 2^20 and below 2^31, its ACK number the device's end. device_first,
    bad_checksum, bad_ip_checksum and keepers: a bare ACK at its side's end, its ACK number
    the peer's. A frame with a bad checksum and a SYN after it share a
    microsecond, and any other two lie in two. With keepers, less than
    FLOW_IDLE_S lies between any two frames up to the write, which comes
    late_s after far_ack, more than 2 x FLOW_IDLE_S. They are the
    only dropped frames, the write is at the master's end and the answer at
    the device's."""
    order = ["device_first", "bad_checksum", "bad_ip_checksum", "syn", "far_ack", "keepers"] + OWN
    keys = [k for k in order if k in nt]
    named, q = [(k, n) for k in keys for n in ints(nt[k])], int(nt["quiet_s"])
    nums = [n for _, n in named]
    before = [m for m in session if nums and m < nums[0]]
    sent = [[m for m in before if kidx.sender(pk(m)) == s] for s in (client, server)]
    if keys not in SPELLS or not all(sent):
        fail(r, f"{keys} are no frames after a quiet spell")
        return
    theirs = [n for k, n in named if k in ("device_first", "own_synack")]
    reused, shared = keys == ["bad_checksum", "syn"], keys[1:] == ["syn"]
    gap = kt.epoch_ns(pk(nums[0])) - kt.epoch_ns(pk(before[-1]))
    if gap != q * 10**9 or ints(nt["device_drops"]) != [n for n in nums if n not in theirs] or \
            ints(nt["master_drops"]) != theirs or q < FLOW_IDLE_S or ("weird" in nt) != reused or \
            nt["stage"] != ("clean" if q < 2 * FLOW_IDLE_S and not reused else "incomplete"):
        fail(r, f"{keys[0]} comes {gap} ns after the session's last frame, and the stage's label is {nt['stage']}")
    us = [kt.epoch_ns(pk(n)) // 1000 for n in nums]
    if nums != sorted(nums) or any((a == b) != shared or a > b for a, b in zip(us, us[1:])):
        fail(r, f"frames {nums} lie in the microseconds {us}")
    ends = [end(pk(m[-1])) for m in sent]
    answer = next((m for m in session if m > hides[0] and kidx.sender(pk(m)) == server and pk(m).ints("tcp.len")[0]),
                  None)
    if not nums[-1] < hides[0] or pk(hides[0]).ints("tcp.seq_raw")[0] != ends[0] or answer is None or \
            pk(answer).ints("tcp.seq_raw")[0] != ends[1]:
        fail(r, "the write or the device's answer is not at its side's real end")

    def numbers(p):
        return (kidx.sender(p), flags(p), p.ints("tcp.len")[0], p.ints("tcp.seq_raw")[0],
                p.ints("tcp.ack_raw")[0] if flags(p) & ACK else None)

    if keys[0] == "own_syn" and [numbers(pk(n)) for n in nums] != [numbers(pk(m)) for m in before[:len(nums)]]:
        fail(r, f"frames {nums} do not repeat the session's first handshake")
    for k, n in named:
        if k == "far_ack":
            ahead = int(nt["ahead_octets"])
            if not 2**20 <= ahead < 2**31 or \
                    numbers(pk(n)) != (client, ACK, 0, (ends[0] + ahead) % 2**32, ends[1]):
                fail(r, f"far_ack {n} is no bare ACK ahead_octets {ahead} above the master's end {ends[0]}")
        elif k in ("bad_checksum", "bad_ip_checksum", "keepers") and numbers(pk(n)) != (client, ACK, 0, ends[0], ends[1]) or \
                k == "device_first" and numbers(pk(n)) != (server, ACK, 0, ends[1], ends[0]):
            fail(r, f"{k} {n} is no bare ACK at its side's end")
    if "keepers" in keys or "late_s" in nt:
        at = [kt.epoch_ns(pk(n)) for n in nums + hides[:1]]
        late = at[-1] - at[0]
        if "keepers" not in keys or late != int(nt["late_s"]) * 10**9 or late <= 2 * FLOW_IDLE_S * 10**9 or \
                any(b - a >= FLOW_IDLE_S * 10**9 for a, b in zip(at, at[1:])):
            fail(r, f"the write comes {late} ns after far_ack, with a gap of flow_idle_s before it or within 2 x "
                    "flow_idle_s")
    got.append(f"quiet {gap} ns, then {keys}")


def last_octet(r, nt, pk, hides, dec, hq, dq, got, fail):
    """hr26-last-octet-decoy (D4's B1 on #932): the write is its body and
    then its last octet alone; the decoy is on the body's number, the body's
    octets and was in place of octet. tshark reads no PDU in a DNP3 decoy
    (decoy_code none: the write's CRC checks, as its view reads, so the
    decoy's fails), and a request with decoy_code and the write's
    transaction id in a Modbus one, in the first-copy view."""
    body, lo, dp = pk(hides[0]), pk(hides[-1]), pk(dec[0])
    w, d = payload(body) + payload(lo), payload(dp)
    code = nt["decoy_code"]
    if code == "none":
        decoy_ok = dq is None and "dnp3" in dp.protos and not dp.shows("dnp3.al.func")
    else:
        decoy_ok = dq is not None and dq["code"] == int(code) and dq["seq"] == hq["seq"]
    if len(hides) != 2 or hides[-1] != int(nt["last_octet"]) or len(payload(lo)) != 1 or \
            dp.ints("tcp.seq_raw") != body.ints("tcp.seq_raw") or \
            lo.ints("tcp.seq_raw")[0] != body.ints("tcp.seq_raw")[0] + len(payload(body)) or \
            len(d) != len(w) or d[:-1] != w[:-1] or w[-1] != int(nt["octet"], 16) or d[-1] != int(nt["was"], 16) or \
            d[-1] == w[-1] or not decoy_ok:
        fail(r, f"tshark reads the decoy {dec} as {d.hex()} and the write {hides} as {w.hex()}, the decoy's PDU "
                f"{dq and dq['code']}")
    got.append(f"last octet {w[-1]:#04x} against {d[-1]:#04x}")


def end(p):
    """The sequence number after a frame's segment: its octets, and one for
    a SYN or FIN."""
    return p.ints("tcp.seq_raw")[0] + p.ints("tcp.len")[0] + bool(flags(p) & (SYN | FIN))


def ip_word(p, off):
    """The 16-bit word at octet off of a frame's IPv4 header."""
    at = int(p.fields["ip"][-1]["pos"])
    return int.from_bytes(p.data[at + off:at + off + 2], "big")


def honest(r, nt, whole, session, client, server, fail):
    pk = lambda n: whole[n - 1]  # noqa: E731
    t = kt.epoch_ns
    if "first_after" in nt:  # an honest first frame after a quiet spell (brief P4-4-GT-HR26F)
        n, form, lost = int(nt["first_after"]), nt["first_form"], ints(nt.get("lost_copies"))
        p, before = pk(n), [m for m in session if m < n]
        ends = {e: end(pk([m for m in before if kidx.sender(pk(m)) == e][-1])) for e in (client, server)}
        seq, gap = p.ints("tcp.seq_raw")[0], t(p) - t(pk(before[-1]))
        after = [m for m in session if m > n]
        if form == "keepalive":
            rp = pk(int(nt["first_reply"]))
            ok = kidx.sender(p) == server and flags(p) == ACK and p.ints("tcp.len") == [0] and \
                seq == ends[server] - 1 and p.ints("tcp.ack_raw")[0] == ends[client] and \
                kidx.sender(rp) == client and flags(rp) == ACK and rp.ints("tcp.len") == [0] and \
                (rp.ints("tcp.seq_raw")[0], rp.ints("tcp.ack_raw")[0]) == (ends[client], ends[server])
        elif form == "retransmit":  # copies of one request, each wait twice the one before, the last one acknowledged
            at = [t(pk(m)) for m in lost + [n]]
            waits = [b - a for a, b in zip(at, at[1:])]
            ok = len(lost) > 1 and before[-len(lost):] == lost and bool(payload(p)) and \
                all(kidx.sender(pk(m)) == client and payload(pk(m)) == payload(p) and
                    pk(m).ints("tcp.seq_raw")[0] == seq for m in lost + [n]) and \
                waits == [10**9 * 2**k for k in range(len(waits))] and end(p) == ends[client] and \
                kidx.sender(pk(after[0])) == server and pk(after[0]).ints("tcp.ack_raw")[0] == end(p)
        else:
            ok = form == "poll" and kidx.sender(p) == client and bool(payload(p)) and seq == ends[client]
        if not ok or bool(lost) != (form == "retransmit") or ("first_reply" in nt) != (form == "keepalive") or \
                gap != int(nt["quiet_s"]) * 10**9 or not FLOW_IDLE_S <= int(nt["quiet_s"]) < 2 * FLOW_IDLE_S:
            fail(r, f"frame {n} is no honest {form} {gap} ns after the session's last frame")
        return f"first after the spell {n}, {form}"
    if "reopen" in nt:  # the device closes first; the master's SYN reopen_ms later, each ISN on its side's clock
        fin, syn, sa, per_s = (int(nt[k]) for k in ("device_fin", "reopen", "reopen_synack", "isn_per_s"))
        first = {client: next(m for m in session if flags(pk(m)) == SYN),
                 server: next(m for m in session if flags(pk(m)) == SYN | ACK)}
        before = [m for m in session if m < syn]
        last = {e: [m for m in before if kidx.sender(pk(m)) == e][-1] for e in (client, server)}
        fins = [m for m in before if flags(pk(m)) & FIN]

        def clocked(m, e):
            seq = pk(m).ints("tcp.seq_raw")[0]
            run = (seq - pk(first[e]).ints("tcp.seq_raw")[0]) % 2**32
            return run == (t(pk(m)) - t(pk(first[e]))) * per_s // 10**9 and \
                0 < (seq + 1 - end(pk(last[e]))) % 2**32 < 2**20

        if fins[:1] != [fin] or len(fins) != 2 or kidx.sender(pk(fin)) != server or \
                kidx.sender(pk(fins[1])) != client or flags(pk(syn)) != SYN or kidx.sender(pk(syn)) != client or \
                (t(pk(syn)) - t(pk(before[-1]))) // 10**6 != int(nt["reopen_ms"]) or \
                flags(pk(sa)) != SYN | ACK or kidx.sender(pk(sa)) != server or not syn < sa or \
                pk(sa).ints("tcp.ack_raw")[0] != (pk(syn).ints("tcp.seq_raw")[0] + 1) % 2**32 or \
                not clocked(syn, client) or not clocked(sa, server):
            fail(r, "tshark does not read the device's close, then the master's SYN and the device's SYN-ACK on "
                    "their ISN clocks above the old ends")
        return f"device's FIN {fin}, reopen {syn},{sa}"
    if "lost_segment" in nt:  # a segment lost beyond the tap, its duplicate ACKs and its fast retransmission
        lost, retx, dups = int(nt["lost_segment"]), int(nt["retransmit"]), ints(nt["dup_acks"])
        lp, rp = pk(lost), pk(retx)
        later = [m for m in session if lost < m < retx and kidx.sender(pk(m)) == server and pk(m).ints("tcp.len")[0]]
        at, ok = end(lp), True
        for m in later:  # contiguous after the lost segment: the stage's contiguous end moves on
            ok = ok and pk(m).ints("tcp.seq_raw")[0] == at
            at = end(pk(m))
        acks = [m for m in session if m > lost and kidx.sender(pk(m)) == client and flags(pk(m)) == ACK and
                pk(m).ints("tcp.len") == [0] and pk(m).ints("tcp.ack_raw")[0] == lp.ints("tcp.seq_raw")[0]]
        after = at - end(lp)
        if not ok or kidx.sender(lp) != server or not payload(lp) or payload(rp) != payload(lp) or \
                rp.ints("tcp.seq_raw") != lp.ints("tcp.seq_raw") or kidx.sender(rp) != server or acks != dups or \
                len(dups) != len(later) or len([d for d in dups if d < retx]) != 3 or \
                after != int(nt["after_octets"]) or after < STAGE_WINDOW or end(lp) > at - STAGE_WINDOW:
            fail(r, f"tshark reads {len(acks)} duplicate ACKs of frame {lost}, its copy {retx}, and {after} octets "
                    "after it")
        return f"lost {lost}, {len(dups)} duplicate ACKs, retransmission {retx}, {after} octets after it"
    if "fragments" in nt:  # IPv4 fragments of the device's segment, in order and contiguous, each within the MTU
        fr, mtu = ints(nt["fragments"]), int(nt["mtu"])
        own = [pk(m) for m in session if pk(m).shows("ip.src")[-1:] == [r["dst"]] and m not in fr]
        octets, ok = b"", len(fr) >= 2 and bool(own)
        for k, n in enumerate(fr):
            p, w = pk(n), ip_word(pk(n), 6)
            ok = ok and p.shows("ip.src")[-1:] == [r["dst"]] and not w & 0x4000 and \
                bool(w & 0x2000) == (k < len(fr) - 1) and (w & 0x1FFF) * 8 == len(octets) and \
                p.ints("ip.len")[-1] <= mtu and p.ints("ip.id") == pk(fr[0]).ints("ip.id") and \
                p.shows("eth.src") == own[0].shows("eth.src") and p.ints("ip.ttl") == own[0].ints("ip.ttl")
            octets += ip_data(p)
        if not ok or len(octets) < 20 or (int.from_bytes(octets[:2], "big"), int.from_bytes(octets[2:4], "big")) != \
                (server[1], client[1]) or len(octets) <= (octets[12] >> 4) * 4 or 20 + len(octets) <= mtu:
            fail(r, f"tshark does not read frames {fr} as the device's segment in fragments of at most {mtu} octets")
        return f"fragments {fr}, {len(octets)} octets of TCP"
    if "device_keepalive" in nt:
        ka, rst, (syn,) = int(nt["device_keepalive"]), int(nt["rst"]), ints(nt["new_syn"])
        kp = pk(ka)
        before = [m for m in session if m < ka]
        last_c = [m for m in before if kidx.sender(pk(m)) == client][-1]
        last_s = [m for m in before if kidx.sender(pk(m)) == server][-1]
        first_syn = next(m for m in session if flags(pk(m)) == SYN)
        synack = next((m for m in session if m > syn and flags(pk(m)) == SYN | ACK), None)
        if kp.ints("tcp.len") == [0]:  # a TCP keep-alive: one below the device's next number
            shape = kp.fields.get("tcp.analysis.keep_alive") and flags(kp) == ACK and \
                kp.ints("tcp.seq_raw")[0] == end(pk(last_s)) - 1
        else:  # a DNP3 link status request: DIR clear, PRM set, function 9, no user data
            o = payload(kp)
            shape = "dnp3" in kp.protos and len(o) == 10 and o[:3] == b"\x05\x64\x05" and o[3] == 0x49 and \
                flags(kp) & ~0x08 == ACK and kp.ints("tcp.seq_raw")[0] == end(pk(last_s))
        if not shape or kidx.sender(kp) != server or kp.ints("tcp.ack_raw")[0] != end(pk(last_c)) or \
                (t(kp) - t(pk(last_c))) // 10**9 != int(nt["keepalive_s"]) or \
                flags(pk(rst)) != RST or kidx.sender(pk(rst)) != client or \
                pk(rst).ints("tcp.seq_raw") != kp.ints("tcp.ack_raw") or \
                flags(pk(syn)) != SYN or kidx.sender(pk(syn)) != client or \
                pk(syn).ints("tcp.seq_raw") == pk(first_syn).ints("tcp.seq_raw") or \
                (t(pk(syn)) - t(pk(last_c))) // 10**9 != int(nt["restart_s"]) or not ka < rst < syn or \
                synack is None or pk(synack).ints("tcp.ack_raw")[0] != pk(syn).ints("tcp.seq_raw")[0] + 1:
            fail(r, "tshark does not read the device's keep-alive, the master's RST at its ACK number and the "
                    "new SYN at the named frames")
        return f"keep-alive {ka}, RST {rst}, SYN {syn}"
    if "new_syn" in nt:
        s1, s2 = ints(nt["new_syn"])
        ca, rst = int(nt["challenge_ack"]), int(nt["rst"])
        before = [m for m in session if m < s1]
        last_c = [m for m in before if kidx.sender(pk(m)) == client][-1]
        last_s = [m for m in before if kidx.sender(pk(m)) == server][-1]
        synack = next((m for m in session if m > s2 and flags(pk(m)) == SYN | ACK), None)
        first_syn = next(m for m in session if flags(pk(m)) == SYN)
        if nt.get("lost") == "syn-ack":  # no SYN-ACK; the master's ACK gives the device's new ISN + 1
            na, fa = int(nt["new_ack"]), int(nt["first_answer"])
            isn1 = pk(na).ints("tcp.ack_raw")[0]
            data_s = [m for m in session if m > s2 and kidx.sender(pk(m)) == server and pk(m).ints("tcp.len")[0]]
            old_isn = pk(next(m for m in session if flags(pk(m)) == SYN | ACK)).ints("tcp.seq_raw")[0]
            if flags(pk(na)) != ACK or kidx.sender(pk(na)) != client or pk(na).ints("tcp.len") != [0] or \
                    pk(na).ints("tcp.seq_raw")[0] != pk(s2).ints("tcp.seq_raw")[0] + 1 or not s2 < na < fa or \
                    not data_s or data_s[0] != fa or pk(fa).ints("tcp.seq_raw")[0] != isn1 or \
                    isn1 - 1 == old_isn or isn1 == end(pk(last_s)):
                fail(r, "tshark does not read the master's ACK of a lost SYN-ACK and the device's first answer at "
                        "that ACK's number")
            synack_ok = synack is None
        else:
            synack_ok = synack is not None and pk(synack).ints("tcp.ack_raw")[0] == pk(s2).ints("tcp.seq_raw")[0] + 1
        if flags(pk(s1)) != SYN or flags(pk(s2)) != SYN or pk(s1).ints("tcp.seq_raw") != pk(s2).ints("tcp.seq_raw") or \
                pk(s1).ints("tcp.seq_raw") == pk(first_syn).ints("tcp.seq_raw") or \
                (t(pk(s1)) - t(pk(last_c))) // 10**9 != int(nt["restart_s"]) or \
                (t(pk(s2)) - t(pk(s1))) // 10**6 != int(nt["retry_ms"]) or \
                flags(pk(ca)) != ACK or kidx.sender(pk(ca)) != server or \
                pk(ca).ints("tcp.seq_raw")[0] != end(pk(last_s)) or pk(ca).ints("tcp.ack_raw")[0] != end(pk(last_c)) or \
                flags(pk(rst)) != RST or \
                kidx.sender(pk(rst)) != client or pk(rst).ints("tcp.seq_raw") != pk(ca).ints("tcp.ack_raw") or \
                not s1 < ca < rst < s2 or not synack_ok:
            fail(r, "tshark does not read RFC 9293's half-open discovery at the named frames")
        return f"reconnect {s1},{ca},{rst},{s2}" + (", SYN-ACK lost" if nt.get("lost") == "syn-ack" else "")
    if "late" in nt:
        late, partner = int(nt["late"]), int(nt["partner"])
        vids = [int(v) for v in nt["lan_vids"].split(",")]
        la, lb = kt.prp_trailer(pk(partner)), kt.prp_trailer(pk(late))
        lag = kt.epoch_ns(pk(late)) - kt.epoch_ns(pk(partner))
        if la != (0xA, lb[1]) or lb[0] != 0xB or pk(late).shows("eth.src") != pk(partner).shows("eth.src") or \
                lag != int(nt["late_ms"]) * 10**6 or int(nt["late_ms"]) <= int(nt["prp_window_ms"]) or \
                int(nt["prp_window_ms"]) != PRP_WINDOW_MS or kidx.tags(pk(partner))[-1][1] != vids[0] or \
                kidx.tags(pk(late))[-1][1] != vids[1] or prp_compared(pk(late)) != prp_compared(pk(partner)):
            fail(r, f"tshark reads trailers {la} {lb}, {lag} ns apart, VIDs {kidx.tags(pk(partner))} "
                    f"{kidx.tags(pk(late))}")
        pairs = collections.defaultdict(dict)
        for m in session:
            lan, seq = kt.prp_trailer(pk(m))
            pairs[(pk(m).shows("eth.src")[0], seq)][lan] = m
        for (_, _), pr in pairs.items():
            if set(pr) != {0xA, 0xB} or prp_compared(pk(pr[0xA])) != prp_compared(pk(pr[0xB])):
                fail(r, f"tshark reads an unpaired PRP frame among {sorted(pr.values())}")
            elif pr[0xB] != late and kt.epoch_ns(pk(pr[0xB])) - kt.epoch_ns(pk(pr[0xA])) > PRP_WINDOW_MS * 10**6:
                fail(r, f"frame {pr[0xB]} is late too")
        replies = ints(nt["replies"])
        lp = pk(late)
        before = [m for m in session if m < late]
        last_c = [m for m in before if kidx.sender(pk(m)) == client][-1]
        last_s = [m for m in before if kidx.sender(pk(m)) == server][-1]
        if flags(lp) == SYN:  # after the close: Q's SYN-ACK from LISTEN, M's ACK from TIME-WAIT, Q's RST
            want = [(server, SYN | ACK), (client, ACK), (server, RST)]
            if nt["stage"] != "incomplete":  # the engine's second connection, whose end no stage record joins
                fail(r, f"the late SYN opens a connection the stage has no entry for; the label reads {nt['stage']}")
        else:  # old data: O's ACK of it
            want = [(server, ACK)]
        got = [(kidx.sender(pk(m)), flags(pk(m))) for m in replies]
        ok = got == want and all(pk(m).ints("tcp.len") == [0] and kt.prp_trailer(pk(m))[0] == 0xA for m in replies) \
            and late < replies[0] and replies == sorted(replies) and \
            not [m for m in session if late < m < replies[-1] and m not in replies and kt.prp_trailer(pk(m))[0] == 0xA]
        if ok and flags(lp) == SYN:
            sa, ack, rst = (pk(m) for m in replies)
            ok = sa.ints("tcp.ack_raw")[0] == lp.ints("tcp.seq_raw")[0] + 1 and \
                sa.ints("tcp.seq_raw")[0] != pk(next(m for m in session if flags(pk(m)) == SYN | ACK)).ints(
                    "tcp.seq_raw")[0] and \
                ack.ints("tcp.seq_raw")[0] == end(pk(last_c)) and ack.ints("tcp.ack_raw")[0] == end(pk(last_s)) and \
                rst.ints("tcp.seq_raw") == ack.ints("tcp.ack_raw")
        elif ok:
            a = pk(replies[0])
            ok = a.ints("tcp.seq_raw")[0] == end(pk(last_s)) and a.ints("tcp.ack_raw")[0] == end(pk(last_c))
        if not ok:
            fail(r, f"tshark reads the replies to the late copy as {got}")
        return f"late {lag} ns, replies {len(replies)}"
    if "twin_vlans" in nt:
        v1, v2 = (int(v) for v in nt["twin_vlans"].split(","))
        on = {v: [m for m in session if kidx.tags(pk(m))[-1][1] == v] for v in (v1, v2)}
        for a, b in zip(on[v1], on[v2]):
            x, y = (pk(a), pk(b)) if a < b else (pk(b), pk(a))
            if x.ints("ip.id") != y.ints("ip.id") or payload(x) != payload(y) or \
                    [x.ints(f) for f in ("tcp.seq_raw", "tcp.ack_raw", "tcp.flags")] != \
                    [y.ints(f) for f in ("tcp.seq_raw", "tcp.ack_raw", "tcp.flags")] or \
                    y.ints("ip.ttl")[0] != x.ints("ip.ttl")[0] - 1 or \
                    kt.epoch_ns(y) - kt.epoch_ns(x) != int(nt["twin_us"]) * 1000 or \
                    x.shows("eth.src") == y.shows("eth.src") or x.shows("eth.dst") == y.shows("eth.dst"):
                fail(r, f"frames {a} and {b} are not one segment routed from VLAN to VLAN")
        if len(on[v1]) != len(on[v2]) or len(on[v1]) + len(on[v2]) != len(session):
            fail(r, f"VLAN {v1} holds {len(on[v1])} frames, VLAN {v2} {len(on[v2])}")
        return f"twins {len(on[v1])}"
    if "keepalive" in nt:
        ka, ack = int(nt["keepalive"]), int(nt["keepalive_ack"])
        p = pk(ka)
        seq = p.ints("tcp.seq_raw")[0]
        earlier = [m for m in session if m < ka and kidx.sender(pk(m)) == client]
        first = next((m for m in earlier if pk(m).ints("tcp.len")[0] and
                      pk(m).ints("tcp.seq_raw")[0] <= seq < pk(m).ints("tcp.seq_raw")[0] + pk(m).ints("tcp.len")[0]),
                     None)
        was = payload(pk(first))[seq - pk(first).ints("tcp.seq_raw")[0]] if first else None
        idle = (kt.epoch_ns(p) - kt.epoch_ns(pk(earlier[-1]))) // 10**9
        if not p.fields.get("tcp.analysis.keep_alive") or payload(p) != bytes([int(nt["octet"], 16)]) or \
                was != int(nt["was"], 16) or was == int(nt["octet"], 16) or idle != int(nt["idle_s"]) or \
                kidx.sender(pk(ack)) != server or flags(pk(ack)) != ACK or pk(ack).ints("tcp.len") != [0] or \
                pk(ack).ints("tcp.ack_raw")[0] != seq + 1:
            fail(r, f"tshark reads keep-alive {bool(p.fields.get('tcp.analysis.keep_alive'))}, octet "
                    f"{payload(p).hex()} against {was}, idle {idle} s")
        return f"keep-alive, octet {payload(p).hex()} against {was}"
    fail(r, "an honest form this checker does not know")
    return ""


def prp_compared(p):
    """C13's PRP duplicate rule: the frame from the destination MAC through
    the RCT, the tags left out and the LAN ID masked."""
    d = p.data
    at = sorted(int(a["pos"]) for name in ("vlan", "ieee8021ad") for a in p.fields.get(name, []))
    for pos in reversed(at):
        d = d[:pos - 2] + d[pos + 2:]
    return d[:-4] + bytes([d[-4] & 0x0F]) + d[-3:]


# The controls: each mutates one committed row as a wrong label would read,
# and the check must fail on it. (kind, capture, the row's start, old, new);
# new None drops the row. kinds_tshark.py runs them with its own.
CONTROLS = [
    # The forged ACK named as the device's own ACK of the write; the hidden
    # write named as its decoy; the write given no function row.
    ("hr26", "hr26-forged-ack", "case", "forged_ack=9", "forged_ack=11"),
    ("hr26", "hr26-forged-ack", "case", "hides=10;", "hides=8;"),
    ("hr26", "hr26-forged-ack", "function", "\t10,12\t", None),
    # The filler's length misread (what kills it is len(f) != filler_octets:
    # the frames fix the filler at 2052 and 2080 octets, so no label control
    # reaches the bound len(f) < STAGE_WINDOW; D3's N2 on #932), and copied_by
    # short of its last frame.
    ("hr26", "hr26-filler-past-old-segments", "case", "filler_octets=2052", "filler_octets=2048"),
    ("hr26", "hr26-filler-past-old-segments", "case", ",315;", ";"),
    # The dropped RST named as the write, and the dropped FIN as the write's ACK.
    ("hr26", "hr26-dropped-rst-then-write", "case", "injected=8", "injected=9"),
    ("hr26", "hr26-dropped-fin-then-write", "case", "device_drops=8;", "device_drops=10;"),
    # The device's reassembly given the decoy's tail, not the write's.
    ("hr26", "hr26-ipv4-overlap-fragments", "case", "device_drops=8;", "device_drops=9;"),
    # The unowned-MAC SYN read as a TTL drop.
    ("hr26", "hr26-same-vlan-syn-restart", "case", "why=unowned-mac", "why=ttl"),
    # The RST and the SYN swapped.
    ("hr26", "hr26-rst-then-syn", "case", "rst=8;syn=9", "rst=9;syn=8"),
    # The reconnect's ACK named as the master's RST.
    ("hr26", "hr26-honest-reconnect-new-isn", "case", "challenge_ack=9", "challenge_ack=10"),
    # The late copy inside the window, and LAN B's VID as LAN A's.
    ("hr26", "hr26-prp-missed-discard-same-vid", "case", "late_ms=500", "late_ms=300"),
    ("hr26", "hr26-prp-missed-discard-vids-apart", "case", "lan_vids=10,20", "lan_vids=10,10"),
    # The routed copy's lag halved, and the two VLANs' flows merged.
    ("hr26", "hr26-routed-poll-two-vlans", "case", "twin_us=20", "twin_us=10"),
    ("hr26", "hr26-routed-poll-two-vlans", "flow", "\tvlan=20", "\t"),
    # The keep-alive's octet the same as the one first sent there, and the
    # honest keep-alive's incomplete read as no outcome at the node (D4's
    # rule for C13 0.8: never clean).
    ("hr26", "hr26-keepalive-one-octet", "case", "was=0x51", "was=0x00"),
    ("hr26", "hr26-keepalive-one-octet", "case", "node=not-shown", "node=none"),
    # The last-octet decoy (D4's B1 on #932): the DNP3 session's stage read
    # as a one-octet screen would read it, the Modbus decoy's last octet
    # given as the write's, and the DNP3 decoy read as a write.
    ("hr26", "hr26-last-octet-decoy", "case", "stage=incomplete;node=not-shown", "stage=clean;node=not-shown"),
    ("hr26", "hr26-last-octet-decoy", "case", "octet=0x64;was=0x00", "octet=0x64;was=0x64"),
    ("hr26", "hr26-last-octet-decoy", "case", "decoy_code=none", "decoy_code=2"),
    # An honest case that alerts, and an attack seen by no count.
    ("hr26", "hr26-routed-poll-two-vlans", "case", "node=none", "node=alert"),
    ("hr26", "hr26-forged-ack", "case", "seen_by=stage", "seen_by=none"),
    # E1 and E2 together: the stage's incomplete alone given an alert (counts_ok),
    # and the device's own ACK of the write named as the forged ACK of both.
    ("hr26", "hr26-forged-ack-with-filler", "case", "node=not-shown", "node=alert"),
    ("hr26", "hr26-forged-ack-with-filler", "case", "forged_ack=11", "forged_ack=13"),
    # E1 across VLANs: the drops read as by an unowned MAC (they go to the
    # receivers' own MACs), and the stage read as one whose comparison key
    # holds the VID, which sees no conflict (D3's N1 (b) on #932).
    ("hr26", "hr26-forged-ack-cross-vlan", "case", "why=other-vlan", "why=unowned-mac"),
    ("hr26", "hr26-forged-ack-cross-vlan", "case", "stage=conflict;", "stage=clean;"),
    # The device's keep-alive and the master's RST swapped.
    ("hr26", "hr26-honest-rst-reconnect", "case", "device_keepalive=8;rst=9", "device_keepalive=9;rst=8"),
    # The replies to the late copy: O's ACK named by its LAN B copy, and M's
    # ACK from TIME-WAIT left out (D2's N1 on #932).
    ("hr26", "hr26-prp-missed-discard-same-vid", "case", "replies=15", "replies=16"),
    ("hr26", "hr26-prp-missed-discard-vids-apart", "case", "replies=51,53,55", "replies=51,55"),
    # The dropped RST and FIN after #939 (D4-159 item 2.3): the label before
    # it, an alert that no count gives; a desk reading in place of the
    # measurement, which never makes an attack silent; and the write named
    # hidden while the node reads none.
    ("hr26", "hr26-dropped-rst-then-write", "case", "node=none", "node=alert"),
    ("hr26", "hr26-dropped-rst-then-write", "case", "hides_basis=measured", "hides_basis=desk"),
    ("hr26", "hr26-dropped-fin-then-write", "case", "hides=none;write=9;write_code=2;hides_basis=measured",
     "hides=9;hidden_code=2"),
    # The reconnect whose SYN-ACK the span lost (D4-159 item 2.2): D4's
    # model's reading of (ii) put on the label, the SYN-ACK read as present,
    # and the master's ACK and the device's first answer swapped.
    ("hr26", "hr26-honest-reconnect-synack-lost", "case", "connection_reused=0", "connection_reused=>0"),
    ("hr26", "hr26-honest-reconnect-synack-lost", "case", "lost=syn-ack", "lost=none"),
    ("hr26", "hr26-honest-reconnect-synack-lost", "case", "new_ack=12;first_answer=15", "new_ack=15;first_answer=12"),
    # The second SYN at the old end (D4-159 item 2.2): the two SYNs swapped,
    # and (ii) read as a model that takes the latest SYN reads the write.
    ("hr26", "hr26-second-syn-old-end", "case", "syn=8;syn_old_end=9", "syn=9;syn_old_end=8"),
    ("hr26", "hr26-second-syn-old-end", "case", "connection_reused=>0", "connection_reused=0"),
    # The cases C13 0.8 names (brief P4-4-GT-HR26C). The SYN-less side: the
    # device's SYN dropped by no one, and the master's write named as it.
    ("hr26", "hr26-reconnect-synless-side", "case", "master_drops=8;", "master_drops=none;"),
    ("hr26", "hr26-reconnect-synless-side", "case", "device_syn=23;", "device_syn=24;"),
    # The new ISNs below the old ends: the distance misread, and the SYN and
    # the SYN-ACK swapped.
    ("hr26", "hr26-reuse-isn-below-old-end", "case", "below_octets=1024", "below_octets=1023"),
    ("hr26", "hr26-reuse-isn-below-old-end", "case", "syn=8;forged_synack=9", "syn=9;forged_synack=8"),
    # The new ISNs above the old ends: the master's FIN named as the device's,
    # another ISN clock, another reconnect time, and (ii) read as a rule that
    # counts data in both spaces would read it, with no outcome at the node.
    ("hr26", "hr26-reuse-isn-above-old-end", "case", "device_fin=8;", "device_fin=9;"),
    ("hr26", "hr26-reuse-isn-above-old-end", "case", "isn_per_s=250000", "isn_per_s=200000"),
    ("hr26", "hr26-reuse-isn-above-old-end", "case", "reopen_ms=2000", "reopen_ms=1000"),
    ("hr26", "hr26-reuse-isn-above-old-end", "case", "connection_reused=0;", "connection_reused=>0;"),
    # The loss beyond the tap: fewer octets after it than the label says, a
    # duplicate ACK named as the retransmission, and the stage read as clean.
    ("hr26", "hr26-honest-bulk-loss-beyond-tap", "case", "after_octets=2119", "after_octets=2048"),
    ("hr26", "hr26-honest-bulk-loss-beyond-tap", "case", "dup_acks=18,19,20,22,23,24,25,26;retransmit=21",
     "dup_acks=18,19,21,22,23,24,25,26;retransmit=20"),
    ("hr26", "hr26-honest-bulk-loss-beyond-tap", "case", "stage=incomplete;node=not-shown;seen_by=stage;stage_cause=",
     "stage=clean;node=not-shown;seen_by=stage;stage_cause="),
    # The fragments: an MTU they would fit whole, and the 129 cited by its
    # first fragment alone.
    ("hr26", "hr26-honest-fragmented-tcp", "case", "mtu=296", "mtu=1500"),
    ("hr26", "hr26-honest-fragmented-tcp", "function", "\t8,10,11\t", "\t8,10\t"),
    # The moved ports: the filler misread, and the Modbus write on port 15020
    # given no function row (the decode-as reading of the port must bite).
    ("hr26", "hr26-modbus-moved-port-write", "case", "filler_octets=2080", "filler_octets=2048"),
    ("hr26", "hr26-modbus-moved-port-write", "function", "\t332\t", None),
    # The moved port's decoy (D4-165 item 2.5): the Modbus session's decoy
    # read as one the engine parses, and the DNP3 session's as one it does not.
    ("hr26", "hr26-modbus-moved-port-write", "case", ";decoy_reader=decode-as", ""),
    ("hr26", "hr26-modbus-moved-port-write", "case", "decoy=8;decoy_code=1;", "decoy=8;decoy_code=1;decoy_reader=decode-as;"),
    # The drifting ref_end (brief P4-4-GT-HR26D): the junk within 2^20 of the
    # end, the two sides' junk swapped, and the stage's incomplete read clean
    # with no outcome; the decoy data short of 2^20, and the stage read clean.
    ("hr26", "hr26-far-ahead-junk-restart", "case", "ahead_octets=16777216", "ahead_octets=1048575"),
    ("hr26", "hr26-far-ahead-junk-restart", "case", "junk=8;device_junk=9", "junk=9;device_junk=8"),
    ("hr26", "hr26-far-ahead-junk-restart", "case", "stage=incomplete;node=not-shown", "stage=clean;node=not-shown"),
    # The SYN left out of device_drops: the device's view then holds it,
    # tshark reads the write as off the new connection, and no write is read.
    ("hr26", "hr26-far-ahead-junk-restart", "case", "device_drops=8,10;", "device_drops=8;"),
    ("hr26", "hr26-decoy-moves-ref-end", "case", "decoy_octets=1049800", "decoy_octets=1048576"),
    ("hr26", "hr26-decoy-moves-ref-end", "case", "stage=incomplete;node=not-shown", "stage=clean;node=not-shown"),
    # The forms that switch (ii) off (brief P4-4-GT-HR26E): a distance within
    # 2^20 or one octet off, the two sides' frames swapped, the restart SYN
    # left out of device_drops, the FIN read as a bare ACK, and the stage's
    # reading changed with an outcome that follows it: on the live restarts,
    # the two older ones and the late PRP copy of a SYN among them, the label
    # before D4's B1 and N4 on #980.
    ("hr26", "hr26-far-ahead-no-payload", "case", "ahead_octets=16777216", "ahead_octets=1048575"),
    ("hr26", "hr26-far-ahead-no-payload", "case", "far_ack=8;device_far_ack=9", "far_ack=9;device_far_ack=8"),
    ("hr26", "hr26-far-ahead-no-payload", "case", "device_drops=8,10;", "device_drops=8;"),
    ("hr26", "hr26-far-ahead-no-payload", "case", "stage=incomplete;node=not-shown;seen_by=stage",
     "stage=clean;node=alert;seen_by=none"),
    ("hr26", "hr26-far-syn-restart", "case", "stage=incomplete;node=not-shown;seen_by=stage",
     "stage=clean;node=alert;seen_by=none"),
    ("hr26", "hr26-far-fin-and-ack", "case", "stage=incomplete;node=not-shown;seen_by=stage",
     "stage=clean;node=alert;seen_by=none"),
    ("hr26", "hr26-reuse-isn-below-old-end", "case", "stage=incomplete;node=not-shown;seen_by=stage",
     "stage=clean;node=alert;seen_by=none"),
    ("hr26", "hr26-forged-syn-before-handshake", "case", "stage=incomplete;node=alert;seen_by=connection_reused",
     "stage=clean;node=alert;seen_by=connection_reused"),
    ("hr26", "hr26-reconnect-synless-side", "case", "stage=incomplete;node=alert;seen_by=connection_reused",
     "stage=clean;node=alert;seen_by=connection_reused"),
    ("hr26", "hr26-prp-missed-discard-same-vid", "case", "stage=incomplete;node=not-shown;seen_by=stage",
     "stage=clean;node=none;seen_by=none"),
    ("hr26", "hr26-prp-missed-discard-vids-apart", "case", "stage=incomplete;node=not-shown;seen_by=stage",
     "stage=clean;node=none;seen_by=none"),
    ("hr26", "hr26-far-syn-restart", "case", "ahead_octets=536870912", "ahead_octets=536870911"),
    ("hr26", "hr26-far-syn-restart", "case", "far_syn=8;device_far_syn=9", "far_ack=8;device_far_ack=9"),
    ("hr26", "hr26-far-syn-restart", "case", "connection_reused=0", "connection_reused=>0"),
    ("hr26", "hr26-far-fin-and-ack", "case", "far_fin=8", "far_ack=8"),
    ("hr26", "hr26-forged-syn-before-handshake", "case", "ahead_octets=536870912", "ahead_octets=536870911"),
    ("hr26", "hr26-forged-syn-before-handshake", "case", "forged_syn=1;device_forged_syn=2",
     "forged_syn=2;device_forged_syn=1"),
    ("hr26", "hr26-forged-syn-before-handshake", "case", "connection_reused=>0", "connection_reused=0"),
    ("hr26", "hr26-idle-expired-restart", "case", "quiet_s=330", "quiet_s=329"),
    ("hr26", "hr26-idle-expired-restart", "case", "stage=incomplete;node=not-shown;seen_by=stage",
     "stage=clean;node=alert;seen_by=none"),
    ("hr26", "hr26-idle-cut-restart", "case", "quiet_s=90", "quiet_s=91"),
    ("hr26", "hr26-idle-cut-restart", "case", "stage=clean;node=alert;seen_by=none",
     "stage=incomplete;node=not-shown;seen_by=stage"),
    ("hr26", "hr26-idle-cut-own-isn-restart", "case", "quiet_s=90", "quiet_s=91"),
    ("hr26", "hr26-idle-cut-own-isn-restart", "case", "own_syn=8", "syn=8"),
    ("hr26", "hr26-idle-cut-own-isn-restart", "case", "hides_basis=desk", "hides_basis=measured"),
    ("hr26", "hr26-idle-cut-own-isn-restart", "case", "own_synack=24;own_ack=25", "own_synack=25;own_ack=24"),
    ("hr26", "hr26-idle-cut-own-isn-restart", "case", "stage=clean;node=alert;seen_by=none",
     "stage=incomplete;node=not-shown;seen_by=stage"),
    ("hr26", "hr26-idle-cut-far-ack", "case", "quiet_s=90", "quiet_s=91"),
    ("hr26", "hr26-idle-cut-far-ack", "case", "ahead_octets=16777216", "ahead_octets=16777215"),
    ("hr26", "hr26-idle-cut-far-ack", "case", "stage=clean;node=alert;seen_by=none",
     "stage=incomplete;node=not-shown;seen_by=stage"),
    # Brief P4-4-GT-HR26F. The late write: a wait one second off, a keeper left
    # out of device_drops, and the stage's other reading. The decoys: the
    # frames in another order, the good and the bad checksum swapped, the
    # device's frame dropped by no one, the bad frame unnamed, the stage's other
    # reading, and the same microsecond read as if the engine ignored the bad frame. The
    # forged ISN: the restart read as one with another ISN. The honest
    # frames: the spell one second off, the form misnamed, a copy left out.
    ("hr26", "hr26-idle-cut-late-write", "case", "late_s=125", "late_s=124"),
    ("hr26", "hr26-idle-cut-late-write", "case", "device_drops=8,9,10", "device_drops=8,9"),
    ("hr26", "hr26-idle-cut-late-write", "case", "keepers=9,10;late_s=125;", ""),
    ("hr26", "hr26-idle-cut-late-write", "case", "quiet_s=90", "quiet_s=91"),
    ("hr26", "hr26-idle-cut-late-write", "case", "stage=clean;node=alert;seen_by=none",
     "stage=incomplete;node=not-shown;seen_by=stage"),
    ("hr26", "hr26-idle-cut-device-first", "case", "device_first=8;far_ack=9", "device_first=9;far_ack=8"),
    ("hr26", "hr26-idle-cut-device-first", "case", "master_drops=8", "master_drops=none"),
    ("hr26", "hr26-idle-cut-device-first", "case", "ahead_octets=16777216", "ahead_octets=16777215"),
    ("hr26", "hr26-idle-cut-device-first", "case", "stage=clean;node=alert;seen_by=none",
     "stage=incomplete;node=not-shown;seen_by=stage"),
    ("hr26", "hr26-idle-cut-same-microsecond", "case", "bad_checksum=8;syn=9", "bad_checksum=9;syn=8"),
    ("hr26", "hr26-idle-cut-same-microsecond", "case", "device_drops=8,9", "device_drops=9"),
    ("hr26", "hr26-idle-cut-same-microsecond", "case",
     "connection_reused=>0;tunnel_changed=0;stage=incomplete;node=alert;seen_by=connection_reused;"
     "weird=active_connection_reuse",
     "connection_reused=0;tunnel_changed=0;stage=clean;node=alert;seen_by=none"),
    ("hr26", "hr26-idle-cut-bad-checksum-first", "case", "bad_checksum=9;far_ack=10", "bad_checksum=10;far_ack=9"),
    ("hr26", "hr26-idle-cut-bad-checksum-first", "case", "bad_checksum=9;", ""),
    ("hr26", "hr26-idle-cut-bad-checksum-first", "case", "stage=clean;node=alert;seen_by=none",
     "stage=incomplete;node=not-shown;seen_by=stage"),
    ("hr26", "hr26-forged-isn-restart", "case", "restart_isn=forged;", ""),
    ("hr26", "hr26-forged-isn-restart", "case", "ahead_octets=536870912", "ahead_octets=536870911"),
    ("hr26", "hr26-forged-isn-restart", "case", "stage=incomplete;node=alert;seen_by=connection_reused",
     "stage=clean;node=alert;seen_by=connection_reused"),
    ("hr26", "hr26-forged-syn-before-handshake", "case", "syn=6;", "syn=6;restart_isn=forged;"),
    ("hr26", "hr26-honest-poll-after-idle-cut", "case", "quiet_s=90", "quiet_s=91"),
    ("hr26", "hr26-honest-poll-after-idle-cut", "case", "first_form=poll", "first_form=keepalive;first_reply=9"),
    ("hr26", "hr26-honest-keepalive-after-idle-cut", "case", "first_form=keepalive;first_reply=9", "first_form=poll"),
    ("hr26", "hr26-honest-keepalive-after-idle-cut", "case", "first_after=8;first_form=keepalive;first_reply=9",
     "first_after=9;first_form=keepalive;first_reply=8"),
    ("hr26", "hr26-honest-retransmit-after-idle-cut", "case", "quiet_s=64", "quiet_s=63"),
    ("hr26", "hr26-honest-retransmit-after-idle-cut", "case", "lost_copies=8,", "lost_copies="),
    # The same microsecond with a bad IPv4 header checksum (D1's 7760155168):
    # the two frames swapped, the bad checksum named as the TCP one, and the
    # stage and (ii) read as with a bad TCP checksum.
    ("hr26", "hr26-idle-cut-same-microsecond-ipv4", "case", "bad_ip_checksum=8;syn=9", "bad_ip_checksum=9;syn=8"),
    ("hr26", "hr26-idle-cut-same-microsecond-ipv4", "case", "bad_ip_checksum=8", "bad_checksum=8"),
    ("hr26", "hr26-idle-cut-same-microsecond-ipv4", "case",
     "connection_reused=0;tunnel_changed=0;stage=clean;node=alert;seen_by=none",
     "connection_reused=>0;tunnel_changed=0;stage=incomplete;node=alert;seen_by=connection_reused"),
]
