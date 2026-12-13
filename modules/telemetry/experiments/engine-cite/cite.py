"""P4-4-C13-08's measurement (D4): which frames an engine line's fields name.

Usage: python3 cite.py WORK

WORK holds what measure.sh wrote: caps.tsv (name, pcap, label), the engine's
output for each capture in out/<name>/<mode>/ (zeek.stderr, which holds the
stream's lines, and exit-code), modes.txt, connkey.txt and version.txt. It
writes WORK/cite.md, the tables for the step summary and the PR body.

For each line of the stream (stream.zeek's start, log and done lines) and
each time field it carries (ts, req_ts, and a conn line's end, ts plus
duration), it lists the capture's frames in that field's microsecond:
those on the line's own key (the engine's five-tuple, frames.py's deep
reading), whether the ring index's key (frames.py's index reading) would
find them, and frames of other keys in that microsecond. Each named frame
shows its direction (o, from the connection's originator; r, the other
way), its L4 payload length and the GT-PCAP label rows that name it.

It reports what it reads and never fails on a finding. It exits 1 only when
the measurement itself is not sound: an engine run that failed, a capture
with no stream line, or a capture whose labelled flow rows frames.py's deep
reading does not reproduce. Evidence class: simulated.
"""

import collections
import decimal
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import frames as fr  # noqa: E402
import labels as lb  # noqa: E402

D = decimal.Decimal
PROTO = {"tcp": 6, "udp": 17, "icmp": 1}
UNITS = {"day": 86400, "days": 86400, "hr": 3600, "hrs": 3600, "min": 60, "mins": 60, "sec": 1, "secs": 1,
         "msec": D("0.001"), "msecs": D("0.001"), "usec": D("0.000001"), "usecs": D("0.000001"),
         "nsec": D("0.000000001"), "nsecs": D("0.000000001")}


def us_of(t):
    return int((D(t) * 1000000).to_integral_value(rounding=decimal.ROUND_HALF_UP))


def interval(s):
    """Zeek's interval text, such as "8.0 msecs 0.135422 usecs", in seconds."""
    tok = str(s).split()
    if len(tok) % 2:
        raise ValueError("interval %r" % s)
    return sum(D(tok[i]) * D(UNITS[tok[i + 1]]) for i in range(0, len(tok), 2))


def conn_key(cid):
    p = cid["orig_p"]
    proto = PROTO.get(p["proto"], -1)
    return fr.key(proto, cid["orig_h"], p["port"], cid["resp_h"], cid["resp_p"]["port"]), (cid["orig_h"], p["port"])


def lines(path):
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            if raw.startswith('{"kind":'):
                out.append(json.loads(raw, parse_float=D))
    return out


def row_label(ln):
    if ln["kind"] == "done":
        return "zeek_done"
    if ln["kind"] != "log":
        return ln["kind"]
    rec, path = ln["rec"], ln["path"]
    if path == "otsec_probe":
        k = rec.get("kind")
        if k == "done":
            return "probe done/" + rec.get("done", "?")
        if k == "fc":
            return "probe fc " + ("request" if rec.get("ev", "").endswith("request_header") else "response")
        return "probe " + str(k)
    if path == "modbus":
        return "modbus.log " + str(rec.get("pdu_type", ""))
    if path == "weird":
        return "weird " + str(rec.get("name", ""))
    return path + ".log"


FEEDS = {  # D4's reading, desk: which C13 kind each row would feed. The proposal fixes it.
    "start": "flow (first sight)", "conn.log": "flow end; service; insecure", "probe fc request": "function",
    "probe fc response": "function (its 129)", "probe done/response": "function's sa",
    "probe done/replaced": "function's sa", "probe done/timeout": "function's sa",
    "probe link": "function (link)", "probe obj": "function (objects)",
    "probe snmp": "insecure, encrypted, identity (SNMP)", "snmp.log": "insecure, encrypted (SNMP)",
    "modbus.log REQ": "function", "modbus.log RESP": "function (response)", "dnp3.log": "function",
}


def fields(ln):
    """(field name, microsecond) for each time field of a line."""
    rec = ln.get("rec", ln)
    out = []
    if "ts" in rec:
        out.append(("ts", us_of(rec["ts"])))
    if "req_ts" in rec:
        out.append(("req_ts", us_of(rec["req_ts"])))
    if ln.get("path") == "conn" and "duration" in rec:
        out.append(("end", us_of(D(rec["ts"]) + interval(rec["duration"]))))
    return out


class Capture:
    def __init__(self, name, pcap, label):
        self.name = name
        self.frames = fr.read(pcap)
        self.rows = lb.read(label)
        self.roles = lb.roles(self.rows)
        self.bad = lb.check_flows(self.frames, self.rows)
        self.t0 = self.frames[0].us
        self.by_us = collections.defaultdict(list)
        for f in self.frames:
            self.by_us[f.us].append(f)

    def ms(self, us):
        return "%.3f" % ((us - self.t0) / 1000)

    def show(self, f, orig):
        d = "o" if f.src == orig else "r"
        r = ",".join(self.roles.get(f.n, []))
        return "%d:%s:%s%s" % (f.n, d, f.paylen, "[" + r + "]" if r else "")


def measure(cap, lns):
    """One result per (line, field)."""
    ids = {}
    for ln in lns:
        if ln["kind"] == "start":
            ids[ln["uid"]] = ln["id"]
    res = []
    for i, ln in enumerate(lns, 1):
        rec = ln.get("rec", ln)
        cid = rec.get("id") if isinstance(rec.get("id"), dict) else ids.get(rec.get("uid"))
        k, orig = conn_key(cid) if cid else (None, None)
        for name, us in fields(ln):
            at = cap.by_us.get(us, [])
            own = [f for f in at if k is not None and f.deep == k]
            idx = [f for f in at if k is not None and f.index == k]
            other = [f for f in at if f not in own]
            note = ""
            if k is not None and not own:
                prev = [f for f in cap.frames if f.deep == k and f.us < us]
                nxt = [f for f in cap.frames if f.deep == k and f.us > us]
                if prev:
                    note = "own key's last earlier frame %d, %.3f ms before" % (prev[-1].n, (us - prev[-1].us) / 1000)
                if nxt:
                    note += ("; " if note else "") + "next %d, %.3f ms after" % (nxt[0].n, (nxt[0].us - us) / 1000)
            res.append({
                "i": i, "row": row_label(ln), "field": name, "us": us, "key": k, "orig": orig,
                "own": own, "idx": idx, "other": other, "note": note, "ln": ln, "uid": rec.get("uid", ""),
            })
    return res


def fmt_frames(cap, fs, orig):
    return " ".join(cap.show(f, orig) for f in fs) or "-"


def detail(cap, res):
    out = ["", "#### %s" % cap.name, "",
           "| line | row | uid | field | ms | own key's frames (n:dir:L4 payload[labels]) | index finds | other keys' frames | note |",
           "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in res:
        extra = ""
        rec = r["ln"].get("rec", {})
        if "fc" in rec:
            extra = " fc=%s" % rec["fc"]
        if r["row"].startswith("modbus.log"):
            extra = " %s" % rec.get("func", "")
        if r["idx"] == r["own"]:
            ix = "same" if r["own"] else "-"
        else:
            ix = fmt_frames(cap, r["idx"], r["orig"])
        out.append("| %d | %s%s | %s | %s | %s | %s | %s | %s | %s |" % (
            r["i"], r["row"], extra, r["uid"][:8], r["field"], cap.ms(r["us"]),
            fmt_frames(cap, r["own"], r["orig"]), ix, fmt_frames(cap, r["other"], r["orig"]) if r["other"] else "-",
            r["note"]))
    return out


def summary_table(allres):
    agg = collections.OrderedDict()
    for cap, res in allres:
        for r in res:
            a = agg.setdefault((r["row"], r["field"]), collections.Counter())
            a["lines"] += 1
            a["own>=1"] += bool(r["own"])
            a["own=1"] += len(r["own"]) == 1
            a["own 0, other key"] += (not r["own"]) and bool(r["other"])
            a["no frame"] += not r["own"] and not r["other"]
            a["index differs"] += r["idx"] != r["own"]
            for f in r["own"]:
                for role in cap.roles.get(f.n, []):
                    if role in lb.FRAME_ROLES:
                        a["names " + role] += 1
    out = ["| row | field | feeds (D4's reading, desk) | lines | own key's frame in the microsecond | exactly one | none, other key's | no frame at all | index lookup differs | named case frames |",
           "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for (row, field), a in sorted(agg.items()):
        roles = ", ".join("%s %d" % (k[6:], v) for k, v in sorted(a.items()) if k.startswith("names "))
        out.append("| %s | %s | %s | %d | %d | %d | %d | %d | %d | %s |" % (
            row, field, FEEDS.get(row, "-"), a["lines"], a["own>=1"], a["own=1"], a["own 0, other key"],
            a["no frame"], a["index differs"], roles or "-"))
    return out


def by_name(allres, name):
    for cap, res in allres:
        if cap.name == name:
            return cap, res
    return None, []


def sec_connkey(allres, connkey):
    out = ["### The engine's conn key", ""]
    ctx = collections.Counter()
    for cap, res in allres:
        for r in res:
            ln = r["ln"]
            if ln["kind"] == "start" and r["field"] == "ts":
                ctx[json.dumps(ln["id"].get("ctx"), sort_keys=True)] += 1
    out.append("- `ctx` of every start line's id: " + ", ".join("`%s` x%d" % kv for kv in ctx.items()))
    out.append("- Script-level names matching ConnKey or conn_key in the pinned image (connkey.zeek): " +
               ("`" + "`; `".join(connkey) + "`" if connkey else "none printed"))
    cap, res = by_name(allres, "idx-tuple-two-vlans")
    if cap:
        flows = [r for r in cap.rows if r.get("kind") == "flow"]
        starts = [r for r in res if r["row"] == "start"]
        conns = [r for r in res if r["row"] == "conn.log" and r["field"] == "ts"]
        out.append("- `idx-tuple-two-vlans`: the label has %d flow rows on one five-tuple (%s); the engine wrote %d start line(s) (vlan %s) and %d conn line(s)." % (
            len(flows), ", ".join("vlan=%s" % lb.flow_vlan(f) for f in flows), len(starts),
            ", ".join(str(s["ln"].get("vlan", "-")) for s in starts), len(conns)))
        weirds = sorted(set(r["row"] for r in res if r["row"].startswith("weird")))
        out.append("  - weirds in it: %s; its stream's function rows: %s." % (
            ", ".join(weirds) or "none",
            "; ".join("%s fc=%s at frame %s" % (r["row"], r["ln"]["rec"].get("fc"), ",".join(str(f.n) for f in r["own"]) or "-")
                      for r in res if r["row"].startswith("probe fc") and r["field"] == "ts") or "none"))
    fac = [c for c in connkey if c.startswith("ConnKey::factory:")]
    out.append("- **The factory the pinned image runs: %s.** Whether VIDs count is read from it and from `ctx`, never from the count of start lines alone: a second connection on one five-tuple can also come from a SYN that reuses it (the weirds above)." % (
        "`" + fac[0] + "`" if fac else "not printed"))
    return out


def sec_never(allres):
    out = ["### Forms whose five-tuple the index never holds", "",
           "| capture | engine's keys (start lines) | label frames on that key | index entries with that key | frames without a five-tuple in the index |",
           "| --- | --- | --- | --- | --- |"]
    for name in ("idx-tag-9100", "idx-mpls", "idx-pppoe", "idx-dnp3-gre", "idx-gre-on-plain-tuple", "idx-udp-ip-fragments"):
        cap, res = by_name(allres, name)
        if not cap:
            continue
        keys = []
        for r in res:
            if r["row"] == "start" and r["key"] not in keys:
                keys.append(r["key"])
        for k in keys or [None]:
            deep = [f.n for f in cap.frames if k is not None and f.deep == k]
            ix = [f.n for f in cap.frames if k is not None and f.index == k]
            why = collections.Counter(f.index_why for f in cap.frames if f.index is None or f.index != f.deep)
            out.append("| %s | %s | %s | %s | %s |" % (name, k, ",".join(map(str, deep)) or "-", ",".join(map(str, ix)) or "none",
                                                      "; ".join("%s x%d" % kv for kv in why.items()) or "-"))
    return out


def rows_of(res, *labels):
    return [r for r in res if any(r["row"].startswith(x) for x in labels)]


def brief(cap, rs):
    out = []
    for r in rs:
        rec = r["ln"].get("rec", {})
        what = r["row"] + (" fc=%s" % rec["fc"] if "fc" in rec else "") + (
            " %s" % rec.get("func", "") if r["row"].startswith("modbus") else "")
        out.append("  - line %d, %s, `%s` %s ms, key %s: names %s%s" % (
            r["i"], what, r["field"], cap.ms(r["us"]), r["key"], fmt_frames(cap, r["own"], r["orig"]),
            " (" + r["note"] + ")" if r["note"] else ""))
    return out


def sec_cases(allres):
    out = []
    want = [
        ("U-3's two-key citation (CH-50), `dnp3-udp-temp-port`", "dnp3-udp-temp-port", ("probe fc", "probe done")),
        ("`idx-gre-on-plain-tuple`: which PDU the engine keeps where frames 8 and 9 share a sequence range", "idx-gre-on-plain-tuple", ("probe fc", "probe done")),
        ("The filled gap, the item's own segment lost (`idx-dnp3-gap-filled`)", "idx-dnp3-gap-filled", ("probe fc", "probe done")),
        ("The filled gap, a harmless segment lost (`idx-modbus-gap-harmless-fill`)", "idx-modbus-gap-harmless-fill", ("modbus.log",)),
        ("A Modbus write in two segments (`idx-modbus-write-split`)", "idx-modbus-write-split", ("modbus.log",)),
        ("A DNP3 request in two segments (`idx-dnp3-request-split`)", "idx-dnp3-request-split", ("probe fc", "probe done")),
        ("A DNP3 fragment in three segments (`idx-dnp3-fragment-three-segments`)", "idx-dnp3-fragment-three-segments", ("probe fc", "probe done")),
        ("A retry with the same sequence number (`dnp3-reused-seq`)", "dnp3-reused-seq", ("probe fc", "probe done")),
        ("Timer-raised rows, TCP (`idx-dnp3-timeout-tcp`)", "idx-dnp3-timeout-tcp", ("probe fc request", "probe done")),
        ("Timer-raised rows, UDP (`idx-dnp3-timeout-udp`)", "idx-dnp3-timeout-udp", ("probe fc request", "probe done")),
        ("Timer-raised rows with another flow between (`idx-dnp3-timeout-interleaved`)", "idx-dnp3-timeout-interleaved", ("probe fc request", "probe done", "start")),
        ("A UDP datagram in two IP fragments (`idx-udp-ip-fragments`)", "idx-udp-ip-fragments", ("probe fc", "probe done", "start")),
        ("Times going back (`idx-two-if-time-back`)", "idx-two-if-time-back", ("start", "probe fc", "probe done", "modbus.log", "conn.log")),
    ]
    for title, name, kinds in want:
        cap, res = by_name(allres, name)
        if not cap:
            continue
        out += ["", "**%s.** Case rows: %s" % (title, "; ".join(
            r.get("note", "") or r.get("frames", "") for r in cap.rows if r.get("kind") == "case") or "none")]
        out += brief(cap, rows_of(res, *kinds))
    cap, res = by_name(allres, "idx-two-if-time-back")
    if cap:
        back = []
        last = None
        for r in res:
            if r["field"] == "ts" and r["ln"]["kind"] in ("start", "log") and r["ln"].get("path") != "packet_filter":
                if last is not None and r["us"] < last[0]:
                    back.append("line %d (%s, %s ms) after line %d (%s ms)" % (r["i"], r["row"], cap.ms(r["us"]), last[1], cap.ms(last[0])))
                last = (r["us"], r["i"])
        miss = [r for r in res if r["key"] is not None and not r["own"]]
        out.append("- Lines whose `ts` is earlier than the line before them: %s" % ("; ".join(back) or "none"))
        out.append("- Fields in this capture that name no frame of their own key: %d of %d" % (len(miss), len(res)))
    snmp = [(cap, rows_of(res, "snmp.log", "probe snmp")) for cap, res in allres if cap.name.startswith("snmp-")]
    out += ["", "**SNMP: the probe's rows and `snmp.log`.**"]
    for cap, rs in snmp:
        out += ["- %s:" % cap.name] + brief(cap, rs)
    tel = [(cap, [r for r in res if r["row"] not in ("start", "conn.log")]) for cap, res in allres
           if "telnet" in cap.name]
    out += ["", "**Telnet: stream lines other than start and conn.**"]
    for cap, rs in tel:
        out.append("- %s: %s" % (cap.name, ", ".join(sorted(set(r["row"] for r in rs))) or "none"))
    return out


def sec_counts(allres):
    out = ["### The engine's `orig_pkts + resp_pkts` against the label's frames", "",
           "| capture | conn uid | key | engine | label flow frames | own key's frames in the capture | own key's frames in [ts, end] | index entries with that key in [ts, end] |",
           "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for cap, res in allres:
        for r in res:
            if r["row"] != "conn.log" or r["field"] != "ts":
                continue
            rec = r["ln"]["rec"]
            end = [x for x in res if x["i"] == r["i"] and x["field"] == "end"]
            e = end[0]["us"] if end else r["us"]
            eng = int(rec.get("orig_pkts", 0)) + int(rec.get("resp_pkts", 0))
            lab = [len(lb.frames_of(f)) for f in cap.rows if f.get("kind") == "flow" and lb.row_key(f) == r["key"]]
            whole = sum(1 for f in cap.frames if f.deep == r["key"])
            own = sum(1 for f in cap.frames if f.deep == r["key"] and r["us"] <= f.us <= e)
            ix = sum(1 for f in cap.frames if f.index == r["key"] and r["us"] <= f.us <= e)
            flag = "" if [eng] == lab and own == eng and ix == eng else " **differs**"
            out.append("| %s | %s | %s | %d%s | %s | %d | %d | %d |" % (cap.name, r["uid"][:8], r["key"], eng, flag,
                                                                      "+".join(map(str, lab)) or "-", whole, own, ix))
    return out


def canon(lns):
    return collections.Counter(json.dumps(ln, sort_keys=True, default=str) for ln in lns)


def main(work):
    with open(os.path.join(work, "modes.txt"), encoding="utf-8") as f:
        modes = f.read().split()
    caps = []
    with open(os.path.join(work, "caps.tsv"), encoding="utf-8") as f:
        for line in f:
            name, pcap, label = line.rstrip("\n").split("\t")
            caps.append(Capture(name, pcap, label))
    unsound = []
    per_mode = {}
    for m in modes:
        allres = []
        for cap in caps:
            d = os.path.join(work, "out", cap.name, m)
            try:
                with open(os.path.join(d, "exit-code"), encoding="utf-8") as f:
                    rc = f.read().strip()
            except OSError:
                rc = "missing"
            if rc != "0":
                unsound.append("%s (%s): engine exit %s" % (cap.name, m, rc))
                continue
            lns = lines(os.path.join(d, "zeek.stderr"))
            if not lns:
                unsound.append("%s (%s): no stream line" % (cap.name, m))
            allres.append((cap, measure(cap, lns)))
        per_mode[m] = allres
    for cap in caps:
        if cap.bad:
            unsound.append("%s: frames.py's deep reading differs from the label's flow rows: %s" % (cap.name, cap.bad))
    connkey = []
    try:
        with open(os.path.join(work, "connkey.txt"), encoding="utf-8") as f:
            connkey = [x.strip() for x in f if x.strip()]
    except OSError:
        pass
    with open(os.path.join(work, "version.txt"), encoding="utf-8") as f:
        version = f.read().strip()
    out = ["## P4-4-C13-08: which frames an engine line names (`simulated`)", "",
           "Engine: %s. Scripts, in order: `probe.zeek`, `zeek-patch/viol.zeek`, `engine-stream/stream.zeek` (as the z21 job's start-line step loads them; `resync.zeek` needs the patched build and is not loaded). Each capture is read from a file in a container with `--network none`, with `-D`. Modes: %s. Captures: %d. Every result is `simulated`." % (
               version, ", ".join("`%s`" % m for m in modes), len(caps)),
           "",
           "Key: a frame is `n:dir:L4 payload[labels]`. `dir` is `o` from the connection's originator and `r` the other way. `labels` are the GT-PCAP rows that name the frame (flow rows left out). \"Own key\" is the line's five-tuple, read through every encapsulation; \"index finds\" is the same key looked up in a model of the ring index (frames.py: the frame stage's tag read, the outer IP header, no ports in a non-first fragment).",
           ""]
    if unsound:
        out += ["**The measurement is not sound:**", ""] + ["- " + u for u in unsound] + [""]
    first = modes[0]
    out += sec_connkey(per_mode[first], connkey) + [""]
    for m in modes:
        out += ["### Each row kind and field, mode `%s`" % m, ""] + summary_table(per_mode[m]) + [""]
    out += sec_never(per_mode[first]) + [""]
    out += ["### The named forms, mode `%s`" % first] + sec_cases(per_mode[first]) + [""]
    for m in modes:
        out += sec_counts(per_mode[m]) + ["", "(mode `%s`)" % m, ""]
    if len(modes) > 1:
        out += ["### `%s` against `%s`" % (modes[0], modes[1]), ""]
        diffs = []
        a = dict((cap.name, res) for cap, res in per_mode[modes[0]])
        b = dict((cap.name, res) for cap, res in per_mode[modes[1]])
        for name in a:
            # packet_filter.log's ts is the wall clock, so it differs on every run.
            la = canon(r["ln"] for r in a[name] if r["field"] == "ts" and r["ln"].get("path") != "packet_filter")
            lb_ = canon(r["ln"] for r in b.get(name, []) if r["field"] == "ts" and r["ln"].get("path") != "packet_filter")
            if la != lb_:
                diffs.append("- %s: %d line(s) only under `%s`, %d only under `%s`" % (
                    name, sum((la - lb_).values()), modes[0], sum((lb_ - la).values()), modes[1]))
        out += diffs or ["- Every capture's stream lines are the same in both modes (packet_filter.log, whose `ts` is the wall clock, left out)."]
        out.append("")
    out += ["### Detail, mode `%s`" % first]
    for cap, res in per_mode[first]:
        out += detail(cap, res)
    with open(os.path.join(work, "cite.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(out) + "\n")
    for u in unsound:
        print("unsound: " + u)
    return 1 if unsound else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
