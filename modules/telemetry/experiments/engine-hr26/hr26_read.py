"""HR-26's measurement (D4, P4-4-L8; D4-154 item 8.3): reads the engine's
output over GT-PCAP's hr26 set and the bad-checksum captures, and compares
each session's counts with its label.

  hr26_read.py read WORK BUILD OUT.json   one build's readings (WORK/out, as
                                     measure.sh made it)
  hr26_read.py table STOCK.json PATCHED.json   the tables, as Markdown on stdout

Exits 1 from `read` when the measurement is not sound: an engine exit other
than 0, a capture with no hr26.log, a label row whose session no engine line
names, or a connection_reused whose SYN reached tcp_packet first (the
tracker's assumption). It never exits 1 on a finding.

The label side is tests/fixtures/network/gt-pcap/hr26/*.tsv: each session's
`case` row, whose note holds the counts D6 gave (rexmit_inconsistent,
connection_reused and tunnel_changed, each 0 or >0), the PDU the attack
hides, the decoy, and the weird the engine should raise. A reading and a label
match when both are zero or both are above zero. Evidence class: simulated,
CI-Linux. Stdlib only; run with python3 -I.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "tests", "integration", "gt_pcap"))

import pcapfile  # noqa: E402

LABELS = os.path.join(ROOT, "tests", "fixtures", "network", "gt-pcap", "hr26")
CFGS = ("c", "old")  # the default tcp_max_old_segments, and 1000 (informational)
PROBE_FC = "fc"


def jlines(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line.startswith("{"):
                out.append(json.loads(line))
    return out


def us(ts):
    return int(round(ts * 1e6))


def key(a, ap, b, bp):
    return frozenset(((str(a), int(ap)), (str(b), int(bp))))


def case_rows(name):
    """The `case` rows of hr26-<name>.tsv: dicts with the session's ends, its
    frame numbers and its note's key=value pairs."""
    rows = []
    with open(os.path.join(LABELS, name + ".tsv"), encoding="utf-8") as f:
        for line in f:
            if line.startswith("#") or line.startswith("kind\t"):
                continue
            c = line.rstrip("\n").split("\t")
            if c[0] != "case":
                continue
            note = dict(p.split("=", 1) for p in c[-1].split(";") if "=" in p)
            rows.append(dict(src=c[1], dst=c[2], sport=int(c[3]), dport=int(c[4]), protocol=c[6],
                             frames=[int(n) for n in c[10].split(",")], note=note))
    return rows


def nums(text):
    return [] if text in (None, "", "none") else [int(n) for n in text.split(",")]


def raw_reuse(note):
    for part in note.get("raw", "").split(","):
        if part.startswith("connection_reused:"):
            return int(part.split(":")[1])
    return 0


def parsed_at(frames, fr_us, probe, modbus):
    """What the engine parsed at the given frames' times: DNP3 `fc` rows and
    Modbus rows, as text, or "-"."""
    want = {fr_us[n] for n in frames}
    got = []
    for r in probe:
        if r.get("kind") == PROBE_FC and us(r["ts"]) in want:
            got.append("fc%s" % r.get("fc"))
    for r in modbus:
        if us(r["ts"]) in want:
            got.append("modbus:%s" % r.get("func"))
    return ",".join(got) or "-"


def session(sel, run, fr_us, probe, modbus, weird, conn):
    """One session's readings in one run (a capture and a configuration)."""
    ends = key(sel["src"], sel["sport"], sel["dst"], sel["dport"])
    mine = [r for r in run["hr26"] if key(r["orig_h"], r["orig_p"], r["resp_h"], r["resp_p"]) == ends]
    uids = {r["uid"] for r in conn if key(r["id.orig_h"], r["id.orig_p"], r["id.resp_h"], r["id.resp_p"]) == ends}
    kinds = lambda k: [r for r in mine if r["kind"] == k]
    reused = kinds("connection_reused")
    old = {r["n"] for r in kinds("old_space_data")}
    wd = [r["name"] for r in weird if r.get("uid") in uids]
    note = sel["note"]
    p = [r for r in probe if r.get("uid") in uids]
    m = [r for r in modbus if r.get("uid") in uids]
    # The tracker assumes connection_reused precedes its SYN's tcp_packet:
    # no SYN row of the tuple, at the reuse's time, may come before the reuse.
    order_ok = all(not any(s["kind"] == "syn" and s["ts"] == r["ts"] for s in mine[:mine.index(r)]) for r in reused)
    return dict(
        i=len(kinds("rexmit_inconsistency")),
        reuse_events=len(reused),
        ii=len(old & {r["n"] for r in reused}),
        ambiguous=len({r["n"] for r in kinds("ambiguous_space_data")}),
        tunnel=len(kinds("tunnel_changed")),
        syns=len(kinds("syn")),
        weirds=sorted(set(wd)),
        hidden=parsed_at(nums(note.get("hides")), fr_us, p, m) if note.get("hides", "none") != "none" else "n/a",
        decoy=parsed_at(nums(note.get("decoy")), fr_us, p, m) if note.get("decoy") else "n/a",
        order_ok=order_ok)


def read_build(work, build):
    out = dict(build=build, version=open(os.path.join(work, "version.txt"), encoding="utf-8").read().strip(),
               hr26=[], crc=[], unsound=[])
    names = sorted(os.path.basename(n)[:-5] for n in os.listdir(os.path.join(LABELS)) if n.endswith(".tsv"))
    for name in names:
        frames = pcapfile.read(os.path.join(work, "gt", "hr26", name + ".pcap"))
        fr_us = {i + 1: us(f.ns / 1e9) for i, f in enumerate(frames)}
        runs = {}
        for cfg in CFGS:
            d = os.path.join(work, "out", name, cfg)
            rc = open(os.path.join(d, "exit-code"), encoding="utf-8").read().strip() if os.path.exists(
                os.path.join(d, "exit-code")) else "missing"
            runs[cfg] = dict(rc=rc, hr26=jlines(os.path.join(d, "hr26.log")), d=d)
            if rc != "0":
                out["unsound"].append("%s %s: engine exit %s" % (name, cfg, rc))
            if not os.path.exists(os.path.join(d, "hr26.log")):
                out["unsound"].append("%s %s: no hr26.log" % (name, cfg))
        for sel in case_rows(name):
            row = dict(capture=name, protocol=sel["protocol"], verdict=sel["note"].get("verdict"),
                       label=dict(i=sel["note"].get("rexmit_inconsistent"), ii=sel["note"].get("connection_reused"),
                                  tunnel=sel["note"].get("tunnel_changed"), raw_reuse=raw_reuse(sel["note"]),
                                  weird=sel["note"].get("weird", "none"), hides=sel["note"].get("hides", "none"),
                                  seen_by=sel["note"].get("seen_by")), runs={})
            for cfg in CFGS:
                r = runs[cfg]
                s = session(sel, r, fr_us, jlines(os.path.join(r["d"], "otsec_probe.log")),
                            jlines(os.path.join(r["d"], "modbus.log")), jlines(os.path.join(r["d"], "weird.log")),
                            jlines(os.path.join(r["d"], "conn.log")))
                if not s["order_ok"]:
                    out["unsound"].append("%s %s: a SYN's tcp_packet came before connection_reused" % (name, cfg))
                if s["syns"] == 0:
                    out["unsound"].append("%s %s: no engine row names the %s session" % (name, cfg, sel["protocol"]))
                row["runs"][cfg] = s
            out["hr26"].append(row)
    out["crc"] = read_crc(work)
    return out


def read_crc(work):
    meta = json.load(open(os.path.join(work, "crc", "crc.json"), encoding="utf-8"))
    res = []
    for m in meta:
        d = os.path.join(work, "out", m["capture"], "c")
        probe = [r for r in jlines(os.path.join(d, "otsec_probe.log")) if r.get("kind") == PROBE_FC]
        by_us = {}
        for r in probe:
            by_us.setdefault(us(r["ts"]), []).append(r)
        want = lambda lst: [(n, us(ns / 1e9)) for n, ns in lst]
        req, resp = want(m["requests"]), want(m["responses"])
        bad = us(m["bad"][1] / 1e9) if m["bad"] else None
        parsed = lambda lst: [n for n, t in lst if t in by_us]
        rows_after = sum(1 for r in probe if bad is not None and us(r["ts"]) > bad)
        weird = jlines(os.path.join(d, "weird.log"))
        viol = jlines(os.path.join(d, "otsec_viol.log"))
        analyzer = jlines(os.path.join(d, "analyzer.log"))
        dnp3 = jlines(os.path.join(d, "dnp3.log"))
        res.append(dict(
            capture=m["capture"], bad_frame=m["bad"][0] if m["bad"] else None,
            valid_requests=[n for n, _ in req], parsed_requests=parsed(req),
            valid_responses=[n for n, _ in resp], parsed_responses=parsed(resp),
            fc_rows=len(probe), fc_rows_after_bad=rows_after,
            weirds=sorted({r["name"] for r in weird}), viol=sorted({r.get("reason", "") for r in viol}),
            analyzer_log=sorted({"%s: %s" % (r.get("analyzer_name"), r.get("failure_reason", "")) for r in analyzer}),
            dnp3_log_rows=len(dnp3)))
    return res


def table(stock, patched):
    def cell(r, build, f):
        b = r["runs"].get(build)
        return "not run" if b is None else f(b)

    out = []
    ok = lambda lab, n: "?" if lab in (None, "?") else ("yes" if (n > 0) == (lab == ">0") else "NO")
    out.append("### Counts per session, at the default tcp_max_old_segments (each cell: stock / patched)\n")
    out.append("| capture, session | verdict | label (i), (ii), tunnel | (i) rexmit_inconsistency | (ii) reuse with old-space data | "
               "reuse events (label raw) | tunnel_changed | match (i), (ii), tunnel | engine parsed the hidden PDU | engine parsed the decoy |")
    out.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    builds = [("stock", stock), ("patched", patched)]
    n = {b: {(r["capture"], r["protocol"]): r for r in (d["hr26"] if d else [])} for b, d in builds}
    anyb = stock or patched
    for r in anyb["hr26"]:
        kk = (r["capture"], r["protocol"])
        L = r["label"]
        g = lambda f: " / ".join(f(n[b][kk]["runs"]["c"]) if kk in n[b] else "not run" for b, _ in builds)
        mt = lambda s: "%s, %s, %s" % (ok(L["i"], s["i"]), ok(L["ii"], s["ii"]), ok(L["tunnel"], s["tunnel"]))
        out.append("| %s, %s | %s | %s, %s, %s | %s | %s | %s (%s) | %s | %s | %s | %s |" % (
            r["capture"].replace("hr26-", ""), r["protocol"], r["verdict"], L["i"], L["ii"], L["tunnel"],
            g(lambda s: str(s["i"])), g(lambda s: str(s["ii"]) + (" (+%d ambiguous)" % s["ambiguous"] if s["ambiguous"] else "")),
            g(lambda s: str(s["reuse_events"])), L["raw_reuse"], g(lambda s: str(s["tunnel"])),
            g(mt), g(lambda s: s["hidden"]), g(lambda s: s["decoy"])))
    out.append("\n### (i) at tcp_max_old_segments=1000 (not asked; informational), stock / patched, against the default\n")
    out.append("| capture, session | (i) default | (i) at 1000 |")
    out.append("| --- | --- | --- |")
    for r in anyb["hr26"]:
        kk = (r["capture"], r["protocol"])
        a = " / ".join(str(n[b][kk]["runs"]["c"]["i"]) if kk in n[b] else "not run" for b, _ in builds)
        o = " / ".join(str(n[b][kk]["runs"]["old"]["i"]) if kk in n[b] else "not run" for b, _ in builds)
        out.append("| %s, %s | %s | %s |" % (r["capture"].replace("hr26-", ""), r["protocol"], a, o))
    out.append("\n### Weirds on the session's connection, against the label's `weird=` (stock / patched)\n")
    out.append("| capture, session | label weird | engine weirds |")
    out.append("| --- | --- | --- |")
    for r in anyb["hr26"]:
        kk = (r["capture"], r["protocol"])
        out.append("| %s, %s | %s | %s |" % (r["capture"].replace("hr26-", ""), r["protocol"], r["label"]["weird"],
                   " / ".join(",".join(n[b][kk]["runs"]["c"]["weirds"]) or "none" if kk in n[b] else "not run"
                              for b, _ in builds)))
    out.append("\n### The bad-checksum captures (default tcp_max_old_segments), stock / patched\n")
    out.append("| capture | bad frame | valid requests | parsed (stock / patched) | valid responses | parsed (stock / patched) | "
               "fc rows after the bad frame | weirds | otsec_viol reasons | analyzer.log | dnp3.log rows |")
    out.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    c = {b: {x["capture"]: x for x in (d["crc"] if d else [])} for b, d in builds}
    for x in anyb["crc"]:
        nm = x["capture"]
        both = lambda f: " / ".join(f(c[b][nm]) if nm in c[b] else "not run" for b, _ in builds)
        out.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            nm, x["bad_frame"] or "none", ",".join(map(str, x["valid_requests"])),
            both(lambda y: ",".join(map(str, y["parsed_requests"])) or "none"), ",".join(map(str, x["valid_responses"])),
            both(lambda y: ",".join(map(str, y["parsed_responses"])) or "none"), both(lambda y: str(y["fc_rows_after_bad"])),
            both(lambda y: ",".join(y["weirds"]) or "none"), both(lambda y: "; ".join(y["viol"]) or "none"),
            both(lambda y: "; ".join(y["analyzer_log"]) or "none"), both(lambda y: str(y["dnp3_log_rows"]))))
    return "\n".join(out) + "\n"


def main(argv):
    if len(argv) == 5 and argv[1] == "read":
        d = read_build(argv[2], argv[3])
        with open(argv[4], "w", encoding="utf-8", newline="\n") as f:
            json.dump(d, f, indent=1)
            f.write("\n")
        for u in d["unsound"]:
            print("UNSOUND: " + u)
        print("%s: %d sessions read, %d crc captures; %d unsound" % (argv[3], len(d["hr26"]), len(d["crc"]), len(d["unsound"])))
        return 1 if d["unsound"] else 0
    if len(argv) == 4 and argv[1] == "table":
        ld = lambda p: json.load(open(p, encoding="utf-8")) if os.path.exists(p) else None
        s, p = ld(argv[2]), ld(argv[3])
        if s is None and p is None:
            print("no readings")
            return 1
        sys.stdout.write(table(s, p))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
