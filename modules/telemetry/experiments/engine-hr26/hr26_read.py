"""HR-26's measurement (D4, P4-4-L8; D4-154 item 8.3): reads the engine's
output over GT-PCAP's hr26 set and the bad-checksum captures, and compares
each session's counts with its label.

  hr26_read.py read WORK BUILD OUT.json   one build's readings (WORK/out, as
                                     measure.sh made it)
  hr26_read.py table STOCK.json PATCHED.json   the tables, as Markdown on stdout;
                                     a path of `-` means that build is not asked for

Exits 1 from `read` when the measurement is not sound: an engine exit other
than 0, a capture with no hr26.log, a label row whose session no engine line
names, or a connection_reused whose SYN reached new_packet first (the
tracker's assumption). It never exits 1 on a finding. `table` exits 1 when a
readings file it is given does not exist, when it is given none, and when a
file it is given lists an unsound measurement (each `UNSOUND:` line is printed
above the table and on stderr): a table is never printed from a measurement
that was not sound, or with a build's column missing, without the job failing.

The label side is tests/fixtures/network/gt-pcap/hr26/*.tsv: each session's
`case` row, whose note holds the counts D6 gave (rexmit_inconsistent,
connection_reused and tunnel_changed, each 0 or >0), the PDU the attack
hides, the decoy, and the weird the engine should raise. A reading and a label
match when both are zero or both are above zero. Evidence class: simulated,
CI-Linux. Stdlib only; run with python3 -I.

Count (ii) is read four ways (hr26.zeek): by C13 0.8 section 6's rule (the
`ref_end` a side that sent nothing keeps, and the refinement), and by each
rule's control, the rule turned off alone: `unrefined` (the rule without the refinement),
`reset` (without the `ref_end` rule) and `synless` (a SYN-less side is never in
the old space, J-31's control of D6's N20). The table sets each against the label, so the run shows each control
failing where it should (J-31).

The PDU the engine is asked about is the label's `hides`, or its `write` when
`hides` is `none` (the write the engine parsed, a dropped-RST or FIN form, or a
session whose hiding the label does not claim).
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


def hidden_of(note):
    """The frames and the function code the label asks the engine about: the
    hidden PDU's, or the write's when the label says `hides=none`."""
    if note.get("hides", "none") == "none":
        return nums(note.get("write")), note.get("write_code")
    return nums(note.get("hides")), note.get("hidden_code")


def raw_reuse(note):
    for part in note.get("raw", "").split(","):
        if part.startswith("connection_reused:"):
            return int(part.split(":")[1])
    return 0


# The closed set of causes of the patch's counts, in the order of the
# `dnp3_resync` event's `counts` vector (zeek-patch/hr25-resync.patch,
# cause_name; docs/phase4/D4-hr25-design.md section 2.8).
CAUSES = ("magic", "header_crc", "link_length", "chunk_crc", "embedded_header", "first_chunk_missing", "fir_restart",
          "transport_seq", "fragment_limit", "app_parse", "gap", "truncated", "budget", "invariant")


def resync_row(r):
    """One `kind == resync` row of otsec_probe.log (patched build only), the
    counts named, the zeros left out."""
    counts = r.get("counts") or []
    return dict(why=r.get("why"), orig=r.get("is_orig"), cause=r.get("cause"), scanned=r.get("scanned_octets"),
                overflow=r.get("overflow"),
                counts={(CAUSES[i] if i < len(CAUSES) else "#%d" % i): n for i, n in enumerate(counts) if n})


def resync_read(probe, frame_of):
    """The resync rows and the `resync_cause` marks on fc rows of one set of
    probe rows. `frame_of` maps a time (us) to a capture frame number."""
    rows = [resync_row(r) for r in probe if r.get("kind") == "resync"]
    marks = [dict(frame=frame_of.get(us(r["ts"])), fc=r.get("fc"), orig=r.get("is_orig"), cause=r["resync_cause"])
             for r in probe if r.get("kind") == PROBE_FC and r.get("resync_cause")]
    return rows, marks


def resync_cell(rows, marks):
    """The cell the tables show: each row as why/direction, cause, counts and
    scanned octets, then each mark as frame, fc and cause."""
    d = lambda o: "orig" if o else "resp"
    a = "; ".join("%s %s %s counts %s scanned %s%s" % (r["why"], d(r["orig"]), r["cause"],
                                                      ",".join("%s=%d" % kv for kv in r["counts"].items()) or "none",
                                                      r["scanned"], " overflow %s" % r["overflow"] if r["overflow"] else "")
                  for r in rows) or "no resync row"
    b = "; ".join("frame %s fc%s %s" % (m["frame"], m["fc"], m["cause"]) for m in marks) or "no resync_cause"
    return "%s. %s" % (a, b)


MODBUS = {3: "READ_HOLDING_REGISTERS", 6: "WRITE_SINGLE_REGISTER"}  # Zeek's names for the codes the set uses


def parsed_at(frames, code, fr_us, probe, modbus):
    """Did the engine parse a PDU with the label's function code at these
    frames' times: "yes", or "no (parsed X)" with what it parsed there instead
    (DNP3 `fc` rows from the probe, Modbus rows from modbus.log), or "n/a" when
    the label has no such PDU. The function code only: no object, value or
    length is compared, so "yes" means the application header was read."""
    if not frames or code in (None, "", "none"):
        return "n/a"
    want = {fr_us[n] for n in frames}
    got = [("fc%s" % r.get("fc"), "dnp3", int(r["fc"])) for r in probe if r.get("kind") == PROBE_FC and us(r["ts"]) in want]
    got += [("modbus:%s" % r.get("func"), "modbus", r.get("func")) for r in modbus if us(r["ts"]) in want]
    c = int(code)
    if any(p == "dnp3" and v == c or p == "modbus" and v == MODBUS.get(c) for _, p, v in got):
        return "yes"
    return "no (parsed %s)" % (",".join(g[0] for g in got) or "nothing")


def session(sel, run, fr_us, probe, modbus, weird, conn):
    """One session's readings in one run (a capture and a configuration)."""
    ends = key(sel["src"], sel["sport"], sel["dst"], sel["dport"])
    mine = [r for r in run["hr26"] if key(r["orig_h"], r["orig_p"], r["resp_h"], r["resp_p"]) == ends]
    uids = {r["uid"] for r in conn if key(r["id.orig_h"], r["id.orig_p"], r["id.resp_h"], r["id.resp_p"]) == ends}
    kinds = lambda k: [r for r in mine if r["kind"] == k]
    reused = kinds("connection_reused")
    old = {r["n"] for r in kinds("old_space_data")}
    reuse_n = {r["n"] for r in reused}
    hides, hidden_code = hidden_of(sel["note"])
    wd = [r["name"] for r in weird if r.get("uid") in uids]
    note = sel["note"]
    p = [r for r in probe if r.get("uid") in uids]
    m = [r for r in modbus if r.get("uid") in uids]
    # The tracker assumes connection_reused precedes its SYN's new_packet:
    # no SYN row of the tuple, at the reuse's time, may come before the reuse.
    rs, marks = resync_read(p, {v: k for k, v in fr_us.items()})
    order_ok = all(not any(s["kind"] == "syn" and s["ts"] == r["ts"] for s in mine[:mine.index(r)]) for r in reused)
    return dict(
        i=len(kinds("rexmit_inconsistency")),
        reuse_events=len(reused),
        ii=len(old & reuse_n),
        ii_unrefined=len({r["n"] for r in kinds("old_space_data_unrefined")} & reuse_n),
        ii_reset=len({r["n"] for r in kinds("old_space_data_reset")} & reuse_n),
        amb_unrefined=len({r["n"] for r in kinds("ambiguous_space_data_unrefined")}),
        amb_reset=len({r["n"] for r in kinds("ambiguous_space_data_reset")}),
        ii_synless=len({r["n"] for r in kinds("old_space_data_synless")} & reuse_n),
        amb_synless=len({r["n"] for r in kinds("ambiguous_space_data_synless")}),
        ii_b=len((old | {r["n"] for r in kinds("first_data_off_isn")}) & {r["n"] for r in reused}),
        ambiguous=len({r["n"] for r in kinds("ambiguous_space_data")}),
        tunnel=len(kinds("tunnel_changed")),
        syns=len(kinds("syn")),
        weirds=sorted(set(wd)),
        weirds_noconn=sorted({r["name"] for r in weird if not r.get("uid")}),
        hidden=parsed_at(hides, hidden_code, fr_us, p, m),
        decoy=parsed_at(nums(note.get("decoy")), note.get("decoy_code"), fr_us, p, m),
        order_ok=order_ok, resync=rs, resync_marks=marks,
        resync_overflow=sum(1 for r in probe if r.get("kind") == "resync" and r.get("why") == "overflow"))


def read_build(work, build):
    out = dict(build=build, version=open(os.path.join(work, "version.txt"), encoding="utf-8").read().strip(),
               hr26=[], crc=[], unsound=[])
    names = sorted(os.path.basename(n)[:-4] for n in os.listdir(os.path.join(LABELS)) if n.endswith(".tsv"))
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
                    out["unsound"].append("%s %s: a SYN's new_packet came before connection_reused" % (name, cfg))
                if s["syns"] == 0:
                    out["unsound"].append("%s %s: no engine row names the %s session" % (name, cfg, sel["protocol"]))
                row["runs"][cfg] = s
            out["hr26"].append(row)
    out["crc"] = read_crc(work)
    out["extra"] = read_extra(work)
    return out


EXTRA = ("idx-gre-on-plain-tuple", "idx-tuple-two-vlans")  # #928's two forms of HR-26, from GT-PCAP's idx set


def read_extra(work):
    """The counts over a whole capture, for the idx captures that show
    HR-26's two forms as #928 measured them. Their labels (the idx set's) hold
    no count readings, so nothing here is compared with a label."""
    res = []
    for name in EXTRA:
        row = dict(capture=name, runs={})
        for cfg in CFGS:
            d = os.path.join(work, "out", name, cfg)
            rows, weird, conn = (jlines(os.path.join(d, f)) for f in ("hr26.log", "weird.log", "conn.log"))
            k = lambda r: key(r["orig_h"], r["orig_p"], r["resp_h"], r["resp_p"])
            reused = {(k(r), r["n"]) for r in rows if r["kind"] == "connection_reused"}
            old = {(k(r), r["n"]) for r in rows if r["kind"] == "old_space_data"}
            off = {(k(r), r["n"]) for r in rows if r["kind"] == "first_data_off_isn"}
            amb = [r for r in rows if r["kind"] == "ambiguous_space_data"]
            offd = [r for r in rows if r["kind"] == "first_data_off_isn"]
            row["runs"][cfg] = dict(
                i=sum(1 for r in rows if r["kind"] == "rexmit_inconsistency"), reuse_events=len(reused), ii=len(reused & old),
                ii_b=len(reused & (old | off)), ambiguous=len({(k(r), r["n"]) for r in amb}),
                ambiguous_detail="; ".join(sorted({r.get("detail", "") for r in amb})) or "none",
                off_detail="; ".join(sorted({r.get("detail", "") for r in offd})) or "none",
                tunnel=sum(1 for r in rows if r["kind"] == "tunnel_changed"), connections=len(conn),
                weirds=sorted({r["name"] for r in weird}))
        res.append(row)
    return res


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
        rs, marks = resync_read(jlines(os.path.join(d, "otsec_probe.log")),
                                {us(ns / 1e9): n for n, ns in m["requests"] + m["responses"]})
        weird = jlines(os.path.join(d, "weird.log"))
        viol = jlines(os.path.join(d, "otsec_viol.log"))
        analyzer = jlines(os.path.join(d, "analyzer.log"))
        dnp3 = jlines(os.path.join(d, "dnp3.log"))
        res.append(dict(
            capture=m["capture"], bad_frame=m["bad"][0] if m["bad"] else None,
            valid_requests=[n for n, _ in req], parsed_requests=parsed(req),
            valid_responses=[n for n, _ in resp], parsed_responses=parsed(resp),
            fc_rows=len(probe), fc_rows_after_bad=rows_after,
            rexmit={cfg: sum(1 for r in jlines(os.path.join(work, "out", m["capture"], cfg, "hr26.log"))
                             if r["kind"] == "rexmit_inconsistency") for cfg in CFGS},
            weirds=sorted({r["name"] for r in weird}), viol=sorted({r.get("reason", "") for r in viol}),
            analyzer_log=sorted({"%s: %s" % (r.get("analyzer_name"), r.get("failure_reason", "")) for r in analyzer}),
            dnp3_log_rows=len(dnp3), resync=rs, resync_marks=marks))
    return res


def summary(d):
    """One build's roll-up, at the default tcp_max_old_segments: the sessions
    whose three counts all match the label, the honest sessions on which a
    count is above zero (a false positive of that count), and the attack
    sessions on which no count is above zero (not seen by (i), (ii) or
    tunnel_changed)."""
    rows = d["hr26"]
    ok = lambda lab, n: lab in (None, "?") or (n > 0) == (lab == ">0")
    nm = lambda r: "%s (%s)" % (r["capture"].replace("hr26-", ""), r["protocol"])
    match = [r for r in rows if all(ok(r["label"][k], r["runs"]["c"][f]) for k, f in (("i", "i"), ("ii", "ii"), ("tunnel", "tunnel")))]
    fp = [nm(r) for r in rows if r["verdict"] == "honest" and (r["runs"]["c"]["i"] or r["runs"]["c"]["ii"] or r["runs"]["c"]["tunnel"])]
    blind = [nm(r) for r in rows if r["verdict"] == "attack" and not (r["runs"]["c"]["i"] or r["runs"]["c"]["ii"] or r["runs"]["c"]["tunnel"])]
    return ("- **%s** (%s): %d of %d sessions match their label on (i), (ii) and tunnel_changed. Honest sessions with a count above 0: %s. "
            "Attack sessions with no count above 0: %s." % (d["build"], d["version"], len(match), len(rows), ", ".join(fp) or "none",
                                                           ", ".join(blind) or "none"))


VARIANTS = (("the rule (ref_end kept, refined)", "ii", "ambiguous"),
            ("control: without the refinement", "ii_unrefined", "amb_unrefined"),
            ("control: without the ref_end rule (reset)", "ii_reset", "amb_reset"),
            ("control: a SYN-less side never in the old space", "ii_synless", "amb_synless"))


def ii_match(label, n):
    """Whether a count of (ii) and its label are both zero or both above zero;
    a label of `?` or none asks nothing."""
    return label in (None, "?") or (n > 0) == (label == ">0")


def controls(d):
    """One build's roll-up of count (ii) read four ways (VARIANTS), at the
    default tcp_max_old_segments: for each reading, the sessions on which it
    disagrees with the label."""
    out = []
    for name, f, _ in VARIANTS:
        bad = ["%s (%s)" % (r["capture"].replace("hr26-", ""), r["protocol"]) for r in d["hr26"]
               if not ii_match(r["label"]["ii"], r["runs"]["c"][f])]
        out.append("  - %s: disagrees with the label on %s." % (name, ", ".join(bad) or "no session"))
    return "- **%s** (%s), (ii) read four ways:\n%s" % (d["build"], d["version"], "\n".join(out))


def s8_table(anyb, builds, n, c):
    """D3's S8: what the patch writes for a counted resync (kind `resync` rows
    of otsec_probe.log, and `resync_cause` on the next fc row of the end), on
    the four bad-checksum captures and the DNP3 form of the last-octet decoy,
    and on any other session that has such a row. Stock has no resync script,
    so its column reads "no resync row" by construction."""
    out = ["\n### S8: the resync rows and `resync_cause` marks the patched build writes (stock / patched; stock's script has neither)\n",
           "| capture, session | bad or hidden frame | stock / patched |", "| --- | --- | --- |"]
    shown = lambda r, kk: ("last-octet-decoy" in r["capture"] and r["protocol"] == "dnp3") or any(
        kk in n[b] and (n[b][kk]["runs"]["c"]["resync"] or n[b][kk]["runs"]["c"]["resync_marks"]) for b, _ in builds)
    cellof = lambda x: resync_cell(x["resync"], x["resync_marks"])
    others = 0
    for r in anyb["hr26"]:
        kk = (r["capture"], r["protocol"])
        if not shown(r, kk):
            others += 1
            continue
        out.append("| %s, %s | %s | %s |" % (r["capture"].replace("hr26-", ""), r["protocol"], r["label"]["hides"],
                   " / ".join(cellof(n[b][kk]["runs"]["c"]) if kk in n[b] else "not run" for b, _ in builds)))
    for x in anyb["crc"]:
        nm = x["capture"]
        out.append("| %s | %s | %s |" % (nm, x["bad_frame"] or "none",
                   " / ".join(cellof(c[b][nm]) if nm in c[b] else "not run" for b, _ in builds)))
    out.append("\nThe other %d hr26 sessions have no resync row and no `resync_cause` mark on either build.\n" % others)
    ov = sum(n[b][(r["capture"], r["protocol"])]["runs"]["c"]["resync_overflow"] for b, _ in builds for r in anyb["hr26"]
             if (r["capture"], r["protocol"]) in n[b])
    out.append("`overflow` rows on the hr26 captures, both builds: %d." % ov)
    return out


def table(stock, patched):
    def cell(r, build, f):
        b = r["runs"].get(build)
        return "not run" if b is None else f(b)

    out = ["### Roll-up at the default tcp_max_old_segments\n"]
    out += [summary(d) for d in (stock, patched) if d]
    out.append("")
    ok = lambda lab, n: "?" if lab in (None, "?") else ("yes" if (n > 0) == (lab == ">0") else "NO")
    out.append("### Counts per session, at the default tcp_max_old_segments (each cell: stock / patched)\n")
    out.append("| capture, session | verdict | label (i), (ii), tunnel | (i) rexmit_inconsistency | (ii) reuse with old-space data | "
               "(ii-B) as (ii), or first data off ISN+1 (informational) | reuse events (label raw) | tunnel_changed | match (i), (ii), tunnel | engine parsed the hidden PDU, or the write when the label says `hides=none` (function code only) | engine parsed the decoy (function code only) |")
    out.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    builds = [("stock", stock), ("patched", patched)]
    n = {b: {(r["capture"], r["protocol"]): r for r in (d["hr26"] if d else [])} for b, d in builds}
    anyb = stock or patched
    for r in anyb["hr26"]:
        kk = (r["capture"], r["protocol"])
        L = r["label"]
        g = lambda f: " / ".join(f(n[b][kk]["runs"]["c"]) if kk in n[b] else "not run" for b, _ in builds)
        mt = lambda s: "%s, %s, %s" % (ok(L["i"], s["i"]), ok(L["ii"], s["ii"]), ok(L["tunnel"], s["tunnel"]))
        out.append("| %s, %s | %s | %s, %s, %s | %s | %s | %s | %s (%s) | %s | %s | %s | %s |" % (
            r["capture"].replace("hr26-", ""), r["protocol"], r["verdict"], L["i"], L["ii"], L["tunnel"],
            g(lambda s: str(s["i"])), g(lambda s: str(s["ii"]) + (" (+%d ambiguous)" % s["ambiguous"] if s["ambiguous"] else "")),
            g(lambda s: str(s["ii_b"])),
            g(lambda s: str(s["reuse_events"])), L["raw_reuse"], g(lambda s: str(s["tunnel"])),
            g(mt), g(lambda s: s["hidden"]), g(lambda s: s["decoy"])))
    out.append("\n### (ii) read with each rule off, against the label (J-31; each cell: stock / patched, `(+n ambiguous)` is a segment in both spaces)\n")
    out += [controls(d) for d in (stock, patched) if d]
    out.append("")
    out.append("| capture, session | verdict | label (ii) | the rule | match | without the refinement | match | "
               "without the ref_end rule (reset) | match | a SYN-less side never in the old space | match |")
    out.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for r in anyb["hr26"]:
        kk = (r["capture"], r["protocol"])
        L = r["label"]
        cells = []
        for _, f, amb in VARIANTS:
            val = lambda x, f=f, amb=amb: str(x[f]) + (" (+%d ambiguous)" % x[amb] if x[amb] else "")
            cells.append(" / ".join(val(n[b][kk]["runs"]["c"]) if kk in n[b] else "not run" for b, _ in builds))
            cells.append(" / ".join(("yes" if ii_match(L["ii"], n[b][kk]["runs"]["c"][f]) else "NO") if kk in n[b] else "not run"
                                    for b, _ in builds))
        out.append("| %s, %s | %s | %s | %s |" % (r["capture"].replace("hr26-", ""), r["protocol"], r["verdict"], L["ii"],
                                                  " | ".join(cells)))
    out.append("\n### (i) at tcp_max_old_segments=1000 (not asked; informational), stock / patched, against the default\n")
    out.append("| capture, session | (i) default | (i) at 1000 |")
    out.append("| --- | --- | --- |")
    for r in anyb["hr26"]:
        kk = (r["capture"], r["protocol"])
        a = " / ".join(str(n[b][kk]["runs"]["c"]["i"]) if kk in n[b] else "not run" for b, _ in builds)
        o = " / ".join(str(n[b][kk]["runs"]["old"]["i"]) if kk in n[b] else "not run" for b, _ in builds)
        out.append("| %s, %s | %s | %s |" % (r["capture"].replace("hr26-", ""), r["protocol"], a, o))
    out.append("\n### Weirds on the session's connection, against the label's `weird=` (stock / patched)\n")
    out.append("| capture, session | label weird | engine weirds on the session's connections | weirds on no connection (whole capture) |")
    out.append("| --- | --- | --- | --- |")
    for r in anyb["hr26"]:
        kk = (r["capture"], r["protocol"])
        out.append("| %s, %s | %s | %s | %s |" % (r["capture"].replace("hr26-", ""), r["protocol"], r["label"]["weird"],
                   " / ".join(",".join(n[b][kk]["runs"]["c"]["weirds"]) or "none" if kk in n[b] else "not run"
                              for b, _ in builds),
                   " / ".join(",".join(n[b][kk]["runs"]["c"]["weirds_noconn"]) or "none" if kk in n[b] else "not run"
                              for b, _ in builds)))
    out.append("\n### The bad-checksum captures (default tcp_max_old_segments), stock / patched\n")
    out.append("| capture | bad frame | valid requests | parsed (stock / patched) | valid responses | parsed (stock / patched) | "
               "fc rows after the bad frame | (i) at the default, at 1000 | weirds | otsec_viol reasons | analyzer.log | dnp3.log rows |")
    out.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    c = {b: {x["capture"]: x for x in (d["crc"] if d else [])} for b, d in builds}
    for x in anyb["crc"]:
        nm = x["capture"]
        both = lambda f: " / ".join(f(c[b][nm]) if nm in c[b] else "not run" for b, _ in builds)
        out.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            nm, x["bad_frame"] or "none", ",".join(map(str, x["valid_requests"])),
            both(lambda y: ",".join(map(str, y["parsed_requests"])) or "none"), ",".join(map(str, x["valid_responses"])),
            both(lambda y: ",".join(map(str, y["parsed_responses"])) or "none"), both(lambda y: str(y["fc_rows_after_bad"])),
            both(lambda y: "%d, %d" % (y["rexmit"]["c"], y["rexmit"]["old"])), both(lambda y: ",".join(y["weirds"]) or "none"), both(lambda y: "; ".join(y["viol"]) or "none"),
            both(lambda y: "; ".join(y["analyzer_log"]) or "none"), both(lambda y: str(y["dnp3_log_rows"]))))
    out += s8_table(anyb, builds, n, c)
    out.append("\n### #928's two HR-26 forms, whole captures (the idx set's labels hold no count readings), stock / patched\n")
    out.append("| capture | (i) default, at 1000 | reuse events | (ii) reuse with old-space data (ambiguous) | (ii-B) | tunnel_changed | connections | weirds | ambiguous rows | first data off ISN+1 |")
    out.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    e = {b: {x["capture"]: x for x in (d.get("extra", []) if d else [])} for b, d in builds}
    for x in anyb.get("extra", []):
        nm = x["capture"]
        both = lambda f: " / ".join(f(e[b][nm]["runs"]) if nm in e[b] else "not run" for b, _ in builds)
        out.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            nm, both(lambda r: "%d, %d" % (r["c"]["i"], r["old"]["i"])), both(lambda r: str(r["c"]["reuse_events"])),
            both(lambda r: "%d (%d)" % (r["c"]["ii"], r["c"]["ambiguous"])), both(lambda r: str(r["c"]["ii_b"])),
            both(lambda r: str(r["c"]["tunnel"])), both(lambda r: str(r["c"]["connections"])),
            both(lambda r: ",".join(r["c"]["weirds"]) or "none"), both(lambda r: r["c"]["ambiguous_detail"]), both(lambda r: r["c"]["off_detail"])))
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
        # A path of "-" is a build not asked for. A path that is given and does
        # not exist is a measurement that did not happen: exit 1, no table.
        missing = [p for p in argv[2:4] if p != "-" and not os.path.isfile(p)]
        for p in missing:
            print("MISSING readings file: " + p)
        if missing or argv[2:4] == ["-", "-"]:
            if not missing:
                print("no readings asked for")
            return 1
        ld = lambda p: None if p == "-" else json.load(open(p, encoding="utf-8"))
        stock, patched = ld(argv[2]), ld(argv[3])
        # A readings file without its `unsound` list is not read as sound.
        bad = ["%s: %s" % (b, u) for b, d in (("stock", stock), ("patched", patched)) if d
               for u in (d["unsound"] if isinstance(d.get("unsound"), list) else ["the readings file has no unsound list"])]
        for u in bad:
            print("UNSOUND: " + u)
            print("UNSOUND: " + u, file=sys.stderr)
        sys.stdout.write(table(stock, patched))
        return 1 if bad else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
