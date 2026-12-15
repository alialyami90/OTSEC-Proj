"""The pinned tshark's reading of the idx set's label rows (D6, brief
P4-4-RIG-IDX; GT-PCAP plan section 1). kinds_tshark.py sends the idx kind
here, and runs CONTROLS below with its own.

kinds_idx.py writes the labels from its construction. This reads each
capture with the pinned tshark (PDML, with the IPv4, TCP and UDP checksums
checked, and the capture's own preferences) and fails on any row tshark
reads differently:

- every frame: every IPv4, TCP and UDP checksum tshark checks, outer and
  inner, is Good, and every frame is in a flow;
- a frame's tags: each layer tshark dissects as one (`vlan`, and
  `ieee8021ad` for an 88A8h tag), its TPID the two octets before the
  layer's position and its VID the low 12 bits of the two at it, a `vlan`
  layer's equal to its vlan.id;
- a frame's key: its innermost IPv4 addresses, its TCP or UDP ports and its
  tags' VIDs. A first fragment, which holds no ports tshark reads, takes the
  key of the frame whose ip.fragment list holds it (a single pass sets no
  ip.reassembled_in on it). Each flow is then read alone,
  from a capture of its own frames, so two flows of one five-tuple on two
  VLANs are never dissected as one, and nothing in it may be malformed. A
  flow's frames in a tunnel (their outer IPv4 addresses) are read apart
  from its plain frames, so a tunnelled frame on a plain session's
  five-tuple is read as a reader that keys on the tunnel reads it, and the
  plain session's stream as its two ends sent it;
- `flow`: the frames of its key, their count and the sum of frame.len; its
  first frame is src's; client-server exactly when that frame is a SYN
  without ACK, and none for UDP. A row's note vlan picks the key's VLAN
  where two flows share a five-tuple. Every key has one flow row;
- `service`: each cited frame is in a flow whose server is the row's, and
  tshark decodes the row's protocol in it, or reads a PDU of that protocol
  from its octets (a segment held for a reassembly that tshark delivers at
  a later frame); every flow's server has one row. A flow's server is the
  protocol's: the end its requests go to (DNP3's outstation, the Modbus/TCP
  end that answers), whichever end opened it, and its TCP server only when
  it carries no request;
- `function`: tshark's PDUs, each with the frames tshark built it from (its
  TCP segments, its IPv4 fragments or its DNP3 transport segments, else its
  own frame; for Modbus/TCP, of the octets each PDU spans by its MBAP
  length, since one reassembly can deliver two PDUs). A row's frames are a
  request's, with the row's code, objects and sender (DNP3: dnp3.ctl.dir
  set; Modbus: a PDU whose mbtcp.trans_id no request from the other end
  awaits, with mbtcp.unit_id the row's unit; the PDU from the other end
  that carries it back is the answer. The client sets the identifier and
  the server copies it, so this holds whichever end opened the connection
  and whatever its ports, where tshark's own query or response reading goes
  by port 502), then, for DNP3, the first 129 with its sequence number
  within sa_reply_timeout_ms, when sa is none, and nothing, when sa is
  empty. Every request tshark reads is in one row;
- `insecure`: the protocol is decoded in the flow, and the frames are the
  flow's frames that carry TCP payload;
- `case`: the form, from tshark's fields: the segments tshark reassembles
  the PDU from and the payload range of each (tcp-split, tcp-gap-filled),
  with tcp.analysis.lost_segment on out_of_order and fills ending where it
  starts; the item and the harmless request, each read from its own frame
  alone and both delivered at fills (tcp-gap-harmless-fill); the requests
  and the times, and the first frame of any flow past the timeout
  (sa-timeout); ip.flags.mf,
  ip.frag_offset, ip.id and the frames tshark reassembles (ipv4-fragments);
  the keys' VLANs (one-tuple-two-vlans); the frame's tags, with IPv4
  (vlan.etype 0800h) after the last (tags); mpls.label and mpls.bottom by direction (mpls); the PPPoE
  session and PPP protocol 0021h (pppoe); gre.proto with the outer
  addresses (gre); the GRE frame's key, outer addresses, and TCP sequence
  and acknowledgement numbers against the plain segment's
  (gre-on-plain-tuple); frame.time_epoch, each frame's lag behind the
  latest time before it (time-back); dnp3.len against tcp.len for each
  segment, with the DNP3 transport segments' ranges and the code's octet
  (dnp3-fragment-segments); and the flow's first frame, a SYN without ACK
  from src, every request on the flow sent by the end the SYN went to, and
  each one's answer by src (reversed-originator).
"""

import collections
import os
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET

import kinds_tshark as kt
import pcapfile
from gtlabel import obj_name

CODE_OFFSET = {"dnp3": 12, "modbus": 7}  # as kinds_idx.py states them, from each protocol's header layout
SA_REPLY_TIMEOUT_NS = 5_000_000_000
RANGE = re.compile(r"Frame: (\d+), payload: (\d+)-(\d+)")


def read(path, prefs):
    cmd = ["tshark", "-o", "ip.check_checksum:TRUE", "-o", "tcp.check_checksum:TRUE", "-o", "udp.check_checksum:TRUE",
           *prefs, "-r", path, "-T", "pdml"]
    xml = subprocess.run(cmd, check=True, capture_output=True).stdout
    frames = pcapfile.read(path)
    pkts = [kt.Packet(el, frames[i].data) for i, el in enumerate(ET.fromstring(xml).iter("packet"))]
    if len(pkts) != len(frames):
        raise SystemExit(f"{path}: tshark read {len(pkts)} packets, the file has {len(frames)}")
    return pkts


def l4_of(p):
    return "tcp" if "tcp" in p.protos else "udp" if "udp" in p.protos else ""


def sender(p):
    l4 = l4_of(p)
    return (p.shows("ip.src")[-1], p.ints(l4 + ".srcport")[0])


def receiver(p):
    l4 = l4_of(p)
    return (p.shows("ip.dst")[-1], p.ints(l4 + ".dstport")[0])


def tags(p):
    """[(TPID, VID)] of the layers tshark dissects as tags, outer first."""
    at = sorted(int(a["pos"]) for name in ("vlan", "ieee8021ad") for a in p.fields.get(name, []))
    out = [(int.from_bytes(p.data[i - 2:i], "big"), int.from_bytes(p.data[i:i + 2], "big") & 0x0FFF) for i in at]
    vlan = sorted(int(a["pos"]) for a in p.fields.get("vlan", []))
    if [v for (_, v), i in zip(out, at) if i in vlan] != p.ints("vlan.id"):
        raise SystemExit(f"tags at {at} read VIDs {out}, tshark's vlan.id {p.ints('vlan.id')}")
    return out


def key(p):
    if not l4_of(p) or not p.shows("ip.src"):
        return None
    return (l4_of(p), tuple(sorted([sender(p), receiver(p)])), tuple(v for _, v in tags(p)))


def truth(p, name):
    return any(s in ("1", "True") for s in p.shows(name))


def encap(p):
    """The outer IPv4 address pairs of a frame's tunnels, each sorted,
    outermost first: () for a plain frame."""
    return tuple(tuple(sorted(x)) for x in zip(p.shows("ip.src")[:-1], p.shows("ip.dst")[:-1]))


def link_octets(length):
    """A DNP3 link frame's octets from its header's length field: the
    10-octet header, then the user data in 16-octet blocks, each with a CRC."""
    user = length - 5
    return 10 + user + 2 * -(-user // 16)


def pdu(p, j, nums):
    """The PDU tshark dissects in local frame j (1-based): [(global frame,
    first octet, last octet)] of the TCP segments, IPv4 fragments or DNP3
    transport segments it was built from, or the frame itself, unranged."""
    for name in ("tcp.segment", "ip.fragment", "dnp3.al.fragment"):
        if p.fields.get(name):
            out = []
            for f in p.fields[name]:
                m = RANGE.match(f.get("showname", ""))
                out.append((nums[int(f["show"]) - 1], int(m[2]) if m else -1, int(m[3]) if m else -1))
            return out
    return [(nums[j - 1], -1, -1)]


class View:
    """One flow, or its frames in one tunnel, read alone: its global frame
    numbers and tshark's PDUs in it."""

    def __init__(self, k, nums, pkts):
        self.key, self.nums, self.pkts, self.pdus = k, nums, pkts, []
        awaited = {}  # a Modbus/TCP transaction identifier awaiting its answer: its request's sender
        for j, p in enumerate(pkts, 1):
            parts = pdu(p, j, nums)
            base = dict(n=nums[j - 1], key=k, frames=sorted({f for f, _, _ in parts}), ranges=parts,
                        src=sender(p) if l4_of(p) else None, dst=receiver(p) if l4_of(p) else None)
            if p.shows("dnp3.al.func"):
                master = truth(p, "dnp3.ctl.dir")
                code = p.ints("dnp3.al.func")[0]
                objs = sorted({obj_name(v) for v in p.shows("dnp3.al.obj") if v})
                self.pdus.append(dict(base, proto="dnp3", request=master and code not in (0, 129, 130, 131),
                                      code=code, seq=p.ints("dnp3.al.seq")[0], objects=",".join(objs),
                                      answer=not master and code == 129))
            elif p.shows("modbus.func_code"):
                # Each Modbus/TCP PDU in the packet, with the frames holding the
                # octets its MBAP length gives it in the reassembled data. It is
                # a request unless the other end awaits its transaction
                # identifier, and then it is that request's answer.
                start = 0
                fields = [p.ints(name) for name in ("modbus.func_code", "mbtcp.unit_id", "mbtcp.len",
                                                    "mbtcp.trans_id")]
                if len({len(x) for x in fields}) != 1:
                    raise SystemExit(f"frame {base['n']}: tshark reads {fields} as Modbus codes, units, lengths and "
                                     "transaction identifiers")
                for code, unit, length, tid in zip(*fields):
                    end = start + 6 + length - 1
                    held = sorted({f for f, lo, hi in parts if lo < 0 or (lo <= end and hi >= start)})
                    answers = awaited.get(tid) not in (None, base["src"])
                    if answers:
                        del awaited[tid]
                    else:
                        awaited[tid] = base["src"]
                    self.pdus.append(dict(base, frames=held, proto="modbus", request=not answers, code=code,
                                          unit=[unit], tid=tid, answer=False))
                    start = end + 1


def check(cap, d, log):
    path = os.path.join(d, "idx", cap.name + ".pcap")
    whole = read(path, cap.prefs)
    frames = pcapfile.read(path)
    rows = kt.label_rows(os.path.join(d, "idx", cap.name + ".tsv"))
    bad = []

    def fail(r, msg):
        bad.append(f"{cap.name}: {r['kind']} {r['frames'][:40]}: {msg}")

    for i, p in enumerate(whole, 1):
        for name in ("ip.checksum.status", "tcp.checksum.status", "udp.checksum.status"):
            for s in p.shows(name):
                if s not in ("1", "Good"):
                    bad.append(f"{cap.name}: frame {i}: {name} {s!r}")
    keys, built_in = {}, {}
    for i, p in enumerate(whole, 1):
        for f in p.ints("ip.fragment"):
            built_in[f] = i
    for i, p in enumerate(whole, 1):
        k = key(p)
        if k is None and i in built_in:
            k = key(whole[built_in[i] - 1])
        if k is None:
            bad.append(f"{cap.name}: frame {i}: tshark reads no key for it")
        else:
            keys[i] = k
    groups = collections.OrderedDict()
    for i, k in keys.items():
        groups.setdefault(k, []).append(i)

    flow_rows = {}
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
    for k in groups:
        if k not in flow_rows:
            bad.append(f"{cap.name}: tshark reads a flow {k} that no flow row holds")

    alone = collections.OrderedDict()
    for k, nums in groups.items():
        for n in nums:
            alone.setdefault((k, encap(whole[n - 1])), []).append(n)
    views, view_of = {}, {}
    with tempfile.TemporaryDirectory() as t:
        for i, ((k, e), nums) in enumerate(alone.items()):
            one = os.path.join(t, f"{i}.pcap")
            pcapfile.write(one, [frames[n - 1] for n in nums])
            v = views[(k, e)] = View(k, nums, read(one, cap.prefs))
            view_of.update(dict.fromkeys(nums, v))
            for j, p in enumerate(v.pkts, 1):
                if "_ws.malformed" in p.protos:
                    bad.append(f"{cap.name}: frame {nums[j - 1]}: tshark reads it as malformed")
    pdus = sorted((x for v in views.values() for x in v.pdus), key=lambda x: x["n"])
    requests = [x for x in pdus if x["request"]]
    cited = set()
    # Each flow's server by the protocol: the end its requests go to, else
    # its TCP server.
    server = {}
    for k, fr in flow_rows.items():
        to = sorted({x["dst"] for x in requests if x["key"] == k})
        if len(to) > 1:
            bad.append(f"{cap.name}: tshark reads requests to {to} on one flow")
        server[k] = to[0] if to else (fr["dst"], int(fr["dport"]))

    def ns(n):
        return kt.epoch_ns(whole[n - 1])

    def answer_of(q):
        """The first 129 after request q on its pair and its VLANs with its
        sequence number, within sa_reply_timeout_ms."""
        pair = (q["src"][0], q["dst"][0])
        for a in pdus:
            if a["answer"] and (a["dst"][0], a["src"][0]) == pair and a["key"][2] == q["key"][2] and \
                    a["seq"] == q["seq"] and a["n"] > q["n"]:
                return a if ns(a["n"]) - ns(q["n"]) <= SA_REPLY_TIMEOUT_NS else None
        return None

    for r in rows:
        nt, fs, got = kt.note(r), kt.nums(r), ""
        if r["kind"] == "flow":
            k = next((k for k, x in flow_rows.items() if x is r), None)
            if k is None:
                log.append([cap.name, r["kind"], r["frames"][:60], "no key"])
                continue
            fr = groups[k]
            size = sum(int(whole[n - 1].shows("frame.len")[0]) for n in fr)
            got = f"frames {len(fr)}, bytes {size}, VLANs {list(k[2])}"
            if fr != fs or str(len(fr)) != r["packets"] or str(size) != r["bytes"]:
                fail(r, f"tshark reads {got} with frames {fr}")
            first = whole[fr[0] - 1]
            if sender(first) != (r["src"], int(r["sport"])):
                fail(r, f"the first frame is {sender(first)}'s, not src's")
            opened = truth(first, "tcp.flags.syn") and not truth(first, "tcp.flags.ack")
            if (r["direction"] == "client-server") != opened or (r["l4"] == "udp") != (r["direction"] == "none"):
                fail(r, f"direction {r['direction']}, but the first frame's SYN-without-ACK is {opened}")
        elif r["kind"] == "service":
            proto = kt.PROTO.get(r["protocol"], r["protocol"])
            for n in fs:
                v = view_of.get(n)
                fr = flow_rows.get(v.key) if v else None
                shown = v and (proto in v.pkts[v.nums.index(n)].protos or
                               any(n in x["frames"] and x["proto"] == r["protocol"] for x in v.pdus))
                if not fr or (*server[v.key], fr["l4"]) != (r["dst"], int(r["dport"]), r["l4"]) or not shown:
                    fail(r, f"frame {n}: no {proto} from a flow whose server is {r['dst']}:{r['dport']}")
            got = f"{proto} in frames {fs}"
        elif r["kind"] == "function":
            q = next((x for x in requests if x["frames"][0] == fs[0]), None)
            if q is None:
                fail(r, f"tshark reads no request that starts at frame {fs[0]}")
                log.append([cap.name, r["kind"], r["frames"][:60], "no request"])
                continue
            cited.add(id(q))
            rest = fs[len(q["frames"]):]
            got = f"code {q['code']}, request frames {q['frames']}"
            if fs[:len(q["frames"])] != q["frames"] or str(q["code"]) != r["code"] or \
                    q["src"] != (r["src"], int(r["sport"])) or q["dst"] != (r["dst"], int(r["dport"])):
                fail(r, f"tshark reads {got} from {q['src']} to {q['dst']}")
            if q["proto"] == "dnp3":
                a = answer_of(q)
                want, sa = (a["frames"], "none") if a else ([], "")
                got += f", objects {q['objects']}, 129 frames {want}"
                if rest != want or r["sa"] != sa or r["objects"] != q["objects"]:
                    fail(r, f"tshark reads {got}")
            elif rest or q["unit"] != [int(nt["unit"])]:
                fail(r, f"tshark reads unit {q['unit']} and frames {q['frames']}")
        elif r["kind"] == "insecure":
            k = keys.get(fs[0])
            want = [n for n in groups.get(k, []) if whole[n - 1].ints("tcp.len")[:1] not in ([], [0])]
            proto = kt.PROTO.get(r["protocol"], r["protocol"])
            got = f"payload frames {want}"
            decoded = any(proto in p.protos for (vk, _), v in views.items() if vk == k for p in v.pkts)
            if fs != want or nt.get("reason") != "modbus-tcp" or not decoded:
                fail(r, f"tshark reads {got}, {proto} decoded: {decoded}")
        elif r["kind"] == "case":
            got = case(r, nt, fs, whole, keys, groups, requests, pdus, answer_of, ns, fail)
        else:
            fail(r, "a row kind this checker does not know")
        log.append([cap.name, r["kind"], r["frames"][:60], got])
    want = {(server[k][0], str(server[k][1]), x["l4"], x["protocol"]) for k, x in flow_rows.items()}
    have = sorted((x["dst"], x["dport"], x["l4"], x["protocol"]) for x in rows if x["kind"] == "service")
    if have != sorted(want):
        bad.append(f"{cap.name}: the service rows are {have}; the flows' servers are {sorted(want)}")
    for q in requests:
        if id(q) not in cited:
            bad.append(f"{cap.name}: tshark reads a request at frames {q['frames']} (code {q['code']}) that no "
                       "function row holds")
    return bad


def case(r, nt, fs, whole, keys, groups, requests, pdus, answer_of, ns, fail):
    form = nt.get("form")
    if form in ("tcp-split", "tcp-gap-filled"):
        q = next((x for x in requests if x["n"] == int(nt["completes"])), None)
        if q is None:
            fail(r, f"tshark completes no request at frame {nt['completes']}")
            return "no request"
        off = int(nt["code_offset"])
        holder = [f for f, lo, hi in q["ranges"] if lo <= off <= hi]
        got = f"segments {q['ranges']}"
        if q["frames"] != fs or len(q["ranges"]) != 2 or off != CODE_OFFSET[q["proto"]] or \
                holder != [int(nt["code_in"])]:
            fail(r, f"tshark reads {got}; the code's octet {off} in {holder}")
        if form == "tcp-gap-filled":
            late, again = whole[int(nt["out_of_order"]) - 1], whole[int(nt["fills"]) - 1]
            ends_at = again.ints("tcp.seq_raw")[0] + again.ints("tcp.len")[0]
            if not late.fields.get("tcp.analysis.lost_segment") or ends_at != late.ints("tcp.seq_raw")[0] or \
                    int(nt["out_of_order"]) > int(nt["fills"]):
                fail(r, "tshark reads no lost segment before out_of_order that fills ends at")
        return got
    if form == "sa-timeout":
        u, n = (next((x for x in requests if x["frames"][0] == int(nt[f])), None) for f in ("unanswered", "next"))
        if u is None or n is None:
            fail(r, "tshark reads no request at unanswered or next")
            return "no requests"
        later = [x for x in requests if keys[x["n"]] == keys[u["n"]] and x["n"] > u["n"]]
        after = (ns(n["n"]) - ns(u["n"])) // 1_000_000
        got = f"after {after} ms; answered {bool(answer_of(u))}, {bool(answer_of(n))}"
        between = [int(nt["between"])] if "between" in nt else []
        if fs != [u["n"], n["n"]] or not later or later[0] is not n or answer_of(u) or not answer_of(n) or \
                str(after) != nt["after_ms"] or after <= int(nt["sa_reply_timeout_ms"]):
            fail(r, f"tshark reads {got}")
        if any(a["answer"] and a["seq"] == u["seq"] and (a["dst"][0], a["src"][0]) == (u["src"][0], u["dst"][0])
               for a in pdus):
            fail(r, "a 129 with the unanswered request's sequence number is in the capture")
        if between:
            # The first frame of any flow at or after the timeout is another
            # flow's, and the key's own first frame then is the next request.
            due = ns(u["n"]) + int(nt["sa_reply_timeout_ms"]) * 1_000_000
            past = [m for m in range(1, len(whole) + 1) if ns(m) >= due]
            own = [m for m in past if keys.get(m) == keys[u["n"]]]
            got += f"; first past the timeout {past[:1]}, the key's first {own[:1]}"
            if past[:1] != between or keys.get(between[0]) == keys[u["n"]] or own[:1] != [n["n"]]:
                fail(r, f"tshark reads {got}")
        return got
    if form == "tcp-gap-harmless-fill":
        o, fl = int(nt["out_of_order"]), int(nt["fills"])
        held = {f: [(x["code"], x["n"]) for x in requests if x["frames"] == [f]] for f in (o, fl)}
        late, again = whole[o - 1], whole[fl - 1]
        ends_at = again.ints("tcp.seq_raw")[0] + again.ints("tcp.len")[0]
        got = f"requests held wholly by out_of_order {held[o]} and by fills {held[fl]}, as (code, delivered at)"
        if fs != [o, fl] or o > fl or held[o] != [(int(nt["item_code"]), fl)] or \
                held[fl] != [(int(nt["fill_code"]), fl)] or not late.fields.get("tcp.analysis.lost_segment") or \
                ends_at != late.ints("tcp.seq_raw")[0]:
            fail(r, f"tshark reads {got}")
        return got
    if form == "gre-on-plain-tuple":
        e, nx = int(nt["encapsulated"]), int(nt["same_seq_as"])
        pe, pn = whole[e - 1], whole[nx - 1]
        plain = [m for m in groups.get(keys.get(e), []) if m != e]
        got = (f"GRE {pe.ints('gre.proto')}, outer {encap(pe)}, seq and ack {pe.ints('tcp.seq_raw')} "
               f"{pe.ints('tcp.ack_raw')} against {pn.ints('tcp.seq_raw')} {pn.ints('tcp.ack_raw')}")
        if fs != [e] or e > nx or nx not in plain or any(encap(whole[m - 1]) for m in plain) or \
                pe.ints("gre.proto")[:1] != [0x0800] or pe.ints("ip.proto")[:1] != [47] or \
                encap(pe) != (tuple(nt["outer"].split(",")),) or sender(pe) != sender(pn) or \
                pe.ints("tcp.seq_raw") != pn.ints("tcp.seq_raw") or pe.ints("tcp.ack_raw") != pn.ints("tcp.ack_raw"):
            fail(r, f"tshark reads {got}")
        return got
    if form == "time-back":
        top, behind = 0, []
        for m in range(1, len(whole) + 1):
            if ns(m) < top:
                behind.append((m, top - ns(m)))
            top = max(top, ns(m))
        in_order = all(ns(a) <= ns(b) for g in groups.values() for a, b in zip(g, g[1:]))
        got = f"behind {behind} ns; each flow in time order {in_order}"
        if fs != [m for m, _ in behind] or not in_order or \
                [d for _, d in behind] != [int(x) * 1_000_000 for x in nt["behind_ms"].split(",")]:
            fail(r, f"tshark reads {got}")
        return got
    if form == "dnp3-fragment-segments":
        q = next((x for x in requests if x["n"] == int(nt["completes"])), None)
        if q is None:
            fail(r, f"tshark completes no request at frame {nt['completes']}")
            return "no request"
        whole_links = [whole[m - 1].ints("tcp.len")[:1] == [link_octets(x) for x in whole[m - 1].ints("dnp3.len")]
                       for m in fs]
        first, off = whole[int(nt["code_in"]) - 1], int(nt["code_offset"])
        code_at = first.data[int(first.fields["dnp3"][0]["pos"]) + off] if first.fields.get("dnp3") else None
        holder = [f for f, lo, hi in q["ranges"] if lo <= 1 <= hi]  # the APDU's octet 1, its function code
        got = f"transport segments {q['ranges']}; one whole link frame each {whole_links}; octet {off}: {code_at}"
        if q["frames"] != fs or len(fs) != int(nt["link_frames"]) or len(q["ranges"]) != len(fs) or \
                not all(whole_links) or off != CODE_OFFSET["dnp3"] or code_at != q["code"] or \
                holder != [int(nt["code_in"])] or fs[-1] != q["n"]:
            fail(r, f"tshark reads {got}")
        return got
    if form == "reversed-originator":
        syn = int(nt["syn"])
        want_req, want_ans = ([int(x) for x in nt[f].split(",")] for f in ("requests", "responses"))
        first, k = whole[syn - 1], keys.get(syn)
        opener, listener = sender(first), receiver(first)
        reqs = [x for x in requests if x["key"] == k]
        others = [x for x in pdus if x["key"] == k and not x["request"]]
        answers = [answer_of(q) if q["proto"] == "dnp3" else
                   next((x for x in others if x["tid"] == q["tid"] and x["n"] > q["n"]), None) for q in reqs]
        got = (f"SYN {syn} from {opener}; requests {[(x['n'], x['src']) for x in reqs]}; answers "
               f"{[(a['n'], a['src']) if a else None for a in answers]}; other PDUs {[x['n'] for x in others]}")
        if groups.get(k, [])[:1] != [syn] or not truth(first, "tcp.flags.syn") or truth(first, "tcp.flags.ack") or \
                opener != (r["src"], int(r["sport"])) or [x["n"] for x in reqs] != want_req or \
                any(x["src"] != listener for x in reqs) or None in answers or \
                [a["n"] for a in answers] != want_ans or [x["n"] for x in others] != want_ans or \
                any(a["src"] != opener for a in answers) or fs != sorted([syn, *want_req, *want_ans]):
            fail(r, f"tshark reads {got}")
        return got
    if form == "ipv4-fragments":
        a, b = whole[int(nt["first"]) - 1], whole[int(nt["non_first"]) - 1]
        got = (f"mf {a.shows('ip.flags.mf')} {b.shows('ip.flags.mf')}, offsets {a.shows('ip.frag_offset')} "
               f"{b.shows('ip.frag_offset')}, ids {a.ints('ip.id')} {b.ints('ip.id')}, reassembled from "
               f"{b.ints('ip.fragment')}")
        if not (truth(a, "ip.flags.mf") and not truth(b, "ip.flags.mf") and a.ints("ip.frag_offset") == [0] and
                b.ints("ip.frag_offset")[0] > 0 and a.ints("ip.id") == b.ints("ip.id") == [int(nt["ip_id"], 0)] and
                "udp" not in a.protos and "udp" in b.protos and b.ints("ip.fragment") == fs == [int(nt["first"]),
                                                                                                 int(nt["non_first"])]):
            fail(r, f"tshark reads {got}")
        return got
    if form == "one-tuple-two-vlans":
        k = keys[fs[0]]
        same = sorted(x for x in groups if x[:2] == k[:2])
        got = f"VLANs {[list(x[2]) for x in same]}"
        if [list(x[2]) for x in same] != [[int(v)] for v in nt["vlans"].split(",")] or \
                fs != sorted(n for x in same for n in groups[x]):
            fail(r, f"tshark reads {got}")
        return got
    if form not in ("tags", "mpls", "pppoe", "gre"):
        fail(r, f"a form this checker does not know: {form}")
        return ""
    if fs != groups.get(keys.get(fs[0]), []):
        fail(r, "the case does not list every frame of its flow")
    seen = set()
    for n in fs:
        p = whole[n - 1]
        if form == "tags":
            seen.add((",".join("0x%04x" % t for t, _ in tags(p)), ",".join(str(v) for _, v in tags(p)),
                      p.ints("vlan.etype")[-1:] == [0x0800]))
        elif form == "mpls":
            up = p.shows("ip.dst")[-1] == r["dst"]
            stack = p.ints("mpls.label")
            bottoms = [s in ("1", "True") for s in p.shows("mpls.bottom")]
            seen.add(("to_server" if up else "to_client", ",".join(map(str, stack)),
                      bottoms == [False] * (len(stack) - 1) + [True]))
        elif form == "pppoe":
            seen.add(((p.ints("pppoe.session_id") or p.ints("pppoes.session_id"))[:1] == [int(nt["session"], 0)],
                      0x0021 in p.ints("ppp.protocol"), "pppoes" in p.protos))
        else:
            seen.add((p.ints("gre.proto")[:1] == [0x0800], p.ints("ip.proto")[:1] == [47],
                      ",".join(sorted(p.shows("ip.src")[:1] + p.shows("ip.dst")[:1]))))
    want = {"tags": {(nt.get("tpids"), nt.get("vids"), True)},
            "mpls": {("to_server", nt.get("labels_to_server"), True), ("to_client", nt.get("labels_to_client"), True)},
            "pppoe": {(True, True, True)},
            "gre": {(True, True, nt.get("outer"))}}[form]
    if seen != want:
        fail(r, f"tshark reads {sorted(seen)}")
    return f"{sorted(seen)}"


# The controls: each mutates one committed row as a wrong label would read,
# and the check must fail on it. (kind, capture, the row's start, old, new);
# new None drops the row. kinds_tshark.py runs them with its own.
CONTROLS = [
    # A split PDU cited by its completing segment alone, and its code placed
    # in the segment that completes it.
    ("idx", "idx-modbus-write-split", "function", "\t8,9\t", "\t9\t"),
    ("idx", "idx-dnp3-request-split", "case", "code_in=8", "code_in=9"),
    # The gap: the retransmission cited without the segment it completes, and
    # the two swapped.
    ("idx", "idx-dnp3-gap-filled", "function", "\t8,10,12\t", "\t10,12\t"),
    ("idx", "idx-dnp3-gap-filled", "case", "out_of_order=8;fills=10", "out_of_order=10;fills=8"),
    # The unanswered request given sa none, and a timeout equal to the gap,
    # which the gap does not pass (the boundary).
    ("idx", "idx-dnp3-timeout-tcp", "function", "\tg60v1,g60v2,g60v3,g60v4\t\t", "\tg60v1,g60v2,g60v3,g60v4\tnone\t"),
    ("idx", "idx-dnp3-timeout-udp", "case", "sa_reply_timeout_ms=5000", "sa_reply_timeout_ms=6000"),
    # The fragmented 129 cited by its first fragment alone, and the datagram
    # counted once in the flow's packets.
    ("idx", "idx-udp-ip-fragments", "function", "\t1,2,3\t", "\t1,2\t"),
    ("idx", "idx-udp-ip-fragments", "flow", "\t5\t1824\t", "\t4\t1824\t"),
    # The two VLANs' flows merged into one five-tuple's, and their VLANs swapped.
    ("idx", "idx-tuple-two-vlans", "flow", "vlan=20", None),
    ("idx", "idx-tuple-two-vlans", "flow", "\tvlan=10", "\tvlan=20"),
    # Each encapsulation as a wrong label would state it.
    ("idx", "idx-tags-four", "case", "vids=100,101,102,103", "vids=100,101,102"),
    ("idx", "idx-tags-three", "case", "tpids=0x88a8,", "tpids=0x8100,"),
    ("idx", "idx-tag-9100", "case", "tpids=0x9100", "tpids=0x8100"),
    ("idx", "idx-mpls", "case", "labels_to_client=1002,2002", "labels_to_client=1001,2001"),
    ("idx", "idx-pppoe", "case", "session=0x0042", "session=0x0043"),
    ("idx", "idx-dnp3-gre", "case", "outer=192.0.2.130,192.0.2.131", "outer=192.0.2.110,192.0.2.120"),
    # The item cited by the frame that fills the gap, which holds none of its
    # octets, and the item and the harmless request swapped.
    ("idx", "idx-modbus-gap-harmless-fill", "function", "\t4\t", "\t6\t"),
    ("idx", "idx-modbus-gap-harmless-fill", "case", "item_code=16;fill_code=3", "item_code=3;fill_code=16"),
    # The service shown by the server's duplicate ACK, which holds no Modbus.
    ("idx", "idx-modbus-gap-harmless-fill", "service", "\t4,6\t", "\t4,5\t"),
    # The GRE frame left out of the plain flow, its operate given no row, and
    # its sequence numbers matched to another plain frame of the same sender.
    ("idx", "idx-gre-on-plain-tuple", "flow", ",7,8,9,", ",7,9,"),
    ("idx", "idx-gre-on-plain-tuple", "function", "\t8\t", None),
    ("idx", "idx-gre-on-plain-tuple", "case", "same_seq_as=9", "same_seq_as=12"),
    # A frame that goes back left out, and a lag one millisecond short.
    ("idx", "idx-two-if-time-back", "case", "\t6,7,8,13,14,15,16\t", "\t7,8,13,14,15,16\t"),
    ("idx", "idx-two-if-time-back", "case", "behind_ms=4,", "behind_ms=3,"),
    # The fragment cited by its completing segment alone, and its code placed
    # in that segment.
    ("idx", "idx-dnp3-fragment-three-segments", "function", "\t8,9,10,12\t", "\t10,12\t"),
    ("idx", "idx-dnp3-fragment-three-segments", "case", "code_in=8", "code_in=10"),
    # The first frame past the timeout named as the other flow's second frame.
    ("idx", "idx-dnp3-timeout-interleaved", "case", "between=6", "between=7"),
    # The sessions the device opens read by TCP role: a function row from the
    # device to the master's listening port, a service row there, and the
    # device's answers named as the requests.
    ("idx", "idx-reversed-originator", "function", "\t192.0.2.110\t192.0.2.120\t20000\t47119\t",
     "\t192.0.2.120\t192.0.2.110\t47119\t20000\t"),
    ("idx", "idx-reversed-originator", "function", "\t192.0.2.110\t192.0.2.121\t502\t47219\t",
     "\t192.0.2.121\t192.0.2.110\t47219\t502\t"),
    ("idx", "idx-reversed-originator", "service", "\t192.0.2.120\t\t47119\t", "\t192.0.2.110\t\t20000\t"),
    ("idx", "idx-reversed-originator", "service", "\t192.0.2.121\t\t47219\t", "\t192.0.2.110\t\t502\t"),
    ("idx", "idx-reversed-originator", "case", "requests=18,22;responses=20,24", "requests=20,24;responses=18,22"),
    # D3's N1 on #949. Each case row with the master named as the SYN's
    # sender (fails only opener != src); the function-6 echo named as the
    # write and the write as its answer (the request, answer and other-PDU
    # lists); the requests out of order (the request list alone); the case's
    # frames without the SYN (the frames alone). No label control reaches
    # the lines that read the frames only: the SYN's place (one SYN per
    # flow, at its start), View's DIR, 129 and identifier rules, and
    # answer_of's match of a 129's sequence number to its request's
    # (test_kinds_idx.py's twins of these have controls that edit octets;
    # the last's is "an answer no request awaits").
    # The SYN's flags follow from its place and the flow row's check; a
    # request from the listener and an answer from the opener each follow
    # from the other, with no unanswered request, as View pairs a request
    # only with a PDU from the other end; and the answer and other-PDU lists
    # are one list here.
    ("idx", "idx-reversed-originator", "case", "\t192.0.2.120\t192.0.2.110\t47119\t20000\t",
     "\t192.0.2.110\t192.0.2.120\t20000\t47119\t"),
    ("idx", "idx-reversed-originator", "case", "\t192.0.2.121\t192.0.2.110\t47219\t502\t",
     "\t192.0.2.110\t192.0.2.121\t502\t47219\t"),
    ("idx", "idx-reversed-originator", "case", "requests=18,22;responses=20,24", "requests=18,24;responses=20,22"),
    ("idx", "idx-reversed-originator", "case", "requests=4,8;", "requests=8,4;"),
    ("idx", "idx-reversed-originator", "case", "\t15,18,20,22,24\t", "\t18,20,22,24\t"),
]
