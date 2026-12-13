"""The pinned tshark's reading of the hr26 set's label rows (D6; D1's ruling
7674853861 on #930, item 5; GT-PCAP plan section 1). kinds_tshark.py sends
the hr26 kind here, and runs CONTROLS below with its own.

kinds_hr26.py writes the labels from its construction. This reads each
capture with the pinned tshark (PDML, with the IPv4, TCP and UDP checksums
checked) and fails on any row tshark reads differently. It takes nothing
from the builder: the unowned MAC, router R and the stage's window are read
from the frames or from C13.

- every frame: each IPv4 checksum is Good, and each TCP checksum of a frame
  that is no IPv4 fragment; every frame is in a flow, a fragment without
  ports taking the key of its datagram's first fragment (the whole capture
  is read with ip.defragment off where the label's header says so);
- `flow`: as kinds_idx_tshark.py reads it: the frames of its key (l4, the
  sorted ends, the VIDs), their count and frame.len sum, its src the first
  frame's sender, client-server exactly when that frame is a SYN without
  ACK;
- a receiver's view: a session's frames on one key (on every key, for a
  PRP session, whose receiver takes both LANs), without device_drops,
  master_drops and the frames tshark reads as keep-alives, read alone with
  the label's view options; nothing in it may be malformed, and a frame
  that repeats an earlier one's sender, sequence number and payload (a PRP
  copy) yields no PDU of its own;
- `function`: tshark's PDUs in the view, each with the frames tshark built
  it from (its IPv4 fragments, or its own frame): a row's frames are a
  request's, with the row's code, sender, objects (DNP3) or unit (Modbus),
  then, for DNP3, the first 129 with its sequence number within
  sa_reply_timeout_ms. Every request in a view is in one row;
- `case`: the frames its note names; the counts against the verdict; each
  drop by its why (unowned-mac: a destination MAC that no frame of the
  capture is sent from, toward the device's or the master's address; ttl:
  TTL 1, to the MAC the device's frames come from, which arrive with TTL
  63; fragment-overwritten: a non-first fragment that a later fragment of
  its datagram overlaps with other octets); hides, a request in the view
  with a write's code; decoy, a request with a read's code in the view of a
  reader that keeps the first copy (the session's frames without the
  hidden ones), on the hidden PDU's TCP sequence number and length, with
  its DNP3 sequence number or Modbus transaction id; the forged ACK's
  flags, ends and number; the filler's numbers, length and octets against
  copied_by's; the injected RST or FIN, the SYN and the RST at the write's
  number or with a new ISN; the reconnect's SYNs, ACK and RST and their
  times; the PRP copies' trailers, VIDs, octets and times; the routed
  twins' VIDs, identification, TCP octets, TTLs and times; the keep-alive
  as tshark's tcp.analysis.keep_alive, its octet against the first one sent
  at its number, and its ACK.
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
WRITE_CODES = {"dnp3": {2}, "modbus": {5, 6, 15, 16}}
READ_CODES = {"dnp3": {1}, "modbus": {1, 2, 3, 4}}
FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10
NAMED = ("device_drops", "master_drops", "hides", "decoy", "forged_ack", "filler", "copied_by", "injected", "syn",
         "rst", "new_syn", "challenge_ack", "late", "partner", "keepalive", "keepalive_ack")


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

    for i, p in enumerate(whole, 1):
        for name in ("ip.checksum.status", "tcp.checksum.status", "udp.checksum.status"):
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
        drops = set(ints(nt.get("device_drops"))) | set(ints(nt.get("master_drops")))
        views = [sorted(n for k in mine for n in groups[k])] if "lan_vids" in nt else [groups[k] for k in mine]
        session = sorted(n for k in mine for n in groups[k])
        device = []
        for v in views:
            nums = [n for n in v if n not in drops and n not in keepalives]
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


def counts_ok(nt):
    """The verdict's outcome, the counts and seen_by agree (the label's
    header gives the rule)."""
    readings = {k: nt.get(k) for k in ("rexmit_inconsistent", "connection_reused", "tunnel_changed", "stage")}
    alerting = [k for k, v in readings.items() if v in (">0", "conflict")]
    maybe = [k for k, v in readings.items() if v == "conflict-or-incomplete"]
    if nt.get("verdict") == "honest":
        return nt.get("node") == "none" and nt.get("seen_by") == "none" and nt.get("hides") == "none" and \
            all(v in ("0", "clean") for v in readings.values())
    if nt.get("verdict") != "attack" or nt.get("hides") in (None, "none") or nt.get("device_drops") in (None, "none"):
        return False
    return nt.get("seen_by", "").split(",") == (alerting or maybe or ["none"]) and \
        nt.get("node") == ("alert-or-not-shown" if maybe and not alerting else "alert")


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
            elif why not in ("unowned-mac", "ttl", "fragment-overwritten"):
                fail(r, f"a why this checker does not know: {why}")
    if nt.get("verdict") == "attack":
        hides = ints(nt["hides"])
        hq = next((x for x in device if x["request"] and x["frames"] == hides), None)
        if hq is None or hq["code"] != int(nt["hidden_code"]) or hq["code"] not in WRITE_CODES[r["protocol"]]:
            fail(r, f"no write at frames {hides} in the receivers' view")
            return "no hidden write"
        got.append(f"hides code {hq['code']} seq {hq['seq']}")
        if "decoy" in nt:
            dec = ints(nt["decoy"])
            first = read_view([n for n in session if n not in set(hides) - set(dec)], "the first-copy view")
            dq = next((x for x in first if x["request"] and x["frames"] == dec), None)
            if dq is None or dq["code"] != int(nt["decoy_code"]) or dq["code"] not in READ_CODES[r["protocol"]] or \
                    dq["seq"] != hq["seq"] or dq["p"].ints("tcp.seq_raw") != hq["p"].ints("tcp.seq_raw") or \
                    dq["p"].ints("tcp.len") != hq["p"].ints("tcp.len"):
                fail(r, f"tshark reads {dq and (dq['code'], dq['seq'], dq['p'].ints('tcp.seq_raw'))} at the decoy "
                        f"{dec}, the hidden write {(hq['code'], hq['seq'], hq['p'].ints('tcp.seq_raw'))}")
            got.append(f"decoy code {dq and dq['code']}")
        hp = pk(hides[-1])
        if "forged_ack" in nt:
            a, dp = int(nt["forged_ack"]), pk(dec[0])
            fa = pk(a)
            if flags(fa) != ACK or kidx.sender(fa) != server or kidx.receiver(fa) != client or \
                    fa.ints("tcp.ack_raw")[0] != dp.ints("tcp.seq_raw")[0] + dp.ints("tcp.len")[0] or \
                    not dec[0] < a < hides[0] or a not in ints(nt["master_drops"]):
                fail(r, f"frame {a} is no forged ACK of the decoy")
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
            if f is None or c != f or len(f) != int(nt["filler_octets"]) or len(f) <= STAGE_WINDOW or \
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
            first_syn = next(m for m in session if flags(pk(m)) == SYN)
            acks = [pk(m).ints("tcp.ack_raw")[0] for m in session if m < n and kidx.sender(pk(m)) == server]
            if flags(pk(n)) != SYN or kidx.sender(pk(n)) != client or n == first_syn or \
                    pk(n).ints("tcp.seq_raw") == pk(first_syn).ints("tcp.seq_raw") or not n < hides[0] or \
                    hp.ints("tcp.seq_raw")[0] != acks[-1]:
                fail(r, f"frame {n} is no SYN with a new ISN before the write in the old space")
            if "rst" in nt:
                m = int(nt["rst"])
                if flags(pk(m)) != RST | ACK or not m < n or pk(m).ints("tcp.seq_raw") != hp.ints("tcp.seq_raw"):
                    fail(r, f"frame {m} is no RST at the write's number before the SYN")
            got.append(f"SYN {pk(n).ints('tcp.seq_raw')}")
    else:
        got.append(honest(r, nt, whole, session, client, server, fail))
    return "; ".join(got)


def honest(r, nt, whole, session, client, server, fail):
    pk = lambda n: whole[n - 1]  # noqa: E731
    if "new_syn" in nt:
        s1, s2 = ints(nt["new_syn"])
        ca, rst = int(nt["challenge_ack"]), int(nt["rst"])
        before = [m for m in session if m < s1]
        last_c = [m for m in before if kidx.sender(pk(m)) == client][-1]
        last_s = [m for m in before if kidx.sender(pk(m)) == server][-1]
        synack = next(m for m in session if m > s2 and flags(pk(m)) == SYN | ACK)

        def end(m):
            return pk(m).ints("tcp.seq_raw")[0] + pk(m).ints("tcp.len")[0] + bool(flags(pk(m)) & (SYN | FIN))

        first_syn = next(m for m in session if flags(pk(m)) == SYN)
        t = kt.epoch_ns
        if flags(pk(s1)) != SYN or flags(pk(s2)) != SYN or pk(s1).ints("tcp.seq_raw") != pk(s2).ints("tcp.seq_raw") or \
                pk(s1).ints("tcp.seq_raw") == pk(first_syn).ints("tcp.seq_raw") or \
                (t(pk(s1)) - t(pk(last_c))) // 10**9 != int(nt["restart_s"]) or \
                (t(pk(s2)) - t(pk(s1))) // 10**6 != int(nt["retry_ms"]) or \
                flags(pk(ca)) != ACK or kidx.sender(pk(ca)) != server or pk(ca).ints("tcp.seq_raw")[0] != end(last_s) or \
                pk(ca).ints("tcp.ack_raw")[0] != end(last_c) or flags(pk(rst)) != RST or \
                kidx.sender(pk(rst)) != client or pk(rst).ints("tcp.seq_raw") != pk(ca).ints("tcp.ack_raw") or \
                not s1 < ca < rst < s2 or pk(synack).ints("tcp.ack_raw")[0] != pk(s2).ints("tcp.seq_raw")[0] + 1:
            fail(r, "tshark does not read RFC 9293's half-open discovery at the named frames")
        return f"reconnect {s1},{ca},{rst},{s2}"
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
        return f"late {lag} ns"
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
    # The filler at the window's size, and copied_by short of its last frame.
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
    # The keep-alive's octet the same as the one first sent there.
    ("hr26", "hr26-keepalive-one-octet", "case", "was=0x51", "was=0x00"),
    # An honest case that alerts, and an attack seen by no count.
    ("hr26", "hr26-routed-poll-two-vlans", "case", "node=none", "node=alert"),
    ("hr26", "hr26-forged-ack", "case", "seen_by=stage", "seen_by=none"),
]
