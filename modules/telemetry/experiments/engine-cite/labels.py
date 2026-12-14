"""GT-PCAP label rows (gtlabel.py's columns, read by header name), and the
check that frames.py's deep reading reproduces every labelled flow row.
Stdlib only."""

import re

from frames import key

INT_LIST = re.compile(r"^\d+(,\d+)*$")
# The case notes' keys whose values are frame numbers (the idx set's header).
FRAME_ROLES = ("code_in", "completes", "out_of_order", "fills", "unanswered", "next", "between", "first",
               "non_first", "encapsulated", "same_seq_as")


def read(path):
    rows, cols = [], None
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("#"):
                continue
            cells = line.rstrip("\n").split("\t")
            if cols is None:
                cols = cells
                continue
            rows.append(dict(zip(cols, cells + [""] * (len(cols) - len(cells)))))
    return rows


def frames_of(row):
    v = row.get("frames", "")
    return [int(x) for x in v.split(",")] if INT_LIST.match(v) else []


def note(row):
    """A case row's note as a dict, e.g. form=tcp-split;code_in=8."""
    out = {}
    for part in row.get("note", "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k] = v
    return out


def row_key(row):
    proto = {"tcp": 6, "udp": 17}.get(row.get("l4"))
    if proto is None or not row.get("sport") or not row.get("dport"):
        return None
    return key(proto, row["src"], int(row["sport"]), row["dst"], int(row["dport"]))


def roles(rows):
    """Frame number -> short labels of the rows that name it (flow rows,
    which list every frame, left out): `function 5`, `case code_in`."""
    out = {}
    for r in rows:
        k = r.get("kind")
        if k == "flow":
            continue
        if k == "case":
            for name, v in note(r).items():
                if name in FRAME_ROLES and INT_LIST.match(v):
                    for n in v.split(","):
                        out.setdefault(int(n), []).append(name)
            continue
        tag = k + (" " + r["code"] if r.get("code") else "")
        for n in frames_of(r):
            out.setdefault(n, []).append(tag)
    return out


def flow_vlan(row):
    m = re.search(r"vlan=(\d+)", row.get("note", ""))
    return int(m.group(1)) if m else None


def check_flows(frames, rows):
    """Every flow row's frame list equals the frames whose deep key is the
    row's key (and whose tags hold the row's vlan, where it names one).
    Returns a list of mismatches, empty when all agree."""
    bad = []
    for r in rows:
        if r.get("kind") != "flow":
            continue
        k, v = row_key(r), flow_vlan(r)
        if k is None:
            continue
        got = [f.n for f in frames if f.deep == k and (v is None or any(t[1] == v for t in f.vids))]
        if got != frames_of(r):
            bad.append((r["src"], r["sport"], r["dst"], r["dport"], r["l4"], v, frames_of(r), got))
    return bad
