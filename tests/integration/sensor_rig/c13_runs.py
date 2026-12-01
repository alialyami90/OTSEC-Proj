"""The runs the two-way test source offers (D6, P4-4-SB-R1 item 2; C13 0.2
section 15, "Changes owed to the rig").

Four GT-PCAP captures, each one run with its own run counter, 1 to 4, as
C13 0.3 records: the 0.1 records of c13_source.py, which reads the labels
and the captures' frames and decodes nothing, with the fields 0.2 and 0.3
add (C13 0.2 section 11; C13 0.3 CH-52 to CH-54):

  - every record: `otsec.netobs/0.3`; the coverage statement's
    `config_digest` and `settings.prp_window_ms`;
  - an observation: `made_utc` (its last frame's time: the source makes a
    record when a sensor reading the capture could), and `l2.vlan` 0, an
    untagged frame's required key;
  - a DNP3 function: `sa` `unknown` where the label states none (C13 0.3
    section 15.2), and `objects_unread` false, since the label read every
    object header (no row of these captures has the label's `?`, which
    would be true: section 15.3);
  - a flow's `end`: its payload octets and packets each way, counted from
    the label row's frames, `rexmit_inconsistent` 0 on TCP, and on TCP
    `incomplete`, since no frame-stage record joins a flow between
    addresses the node does not list (CH-53);
  - a heartbeat: 0.2's new counters, `interfaces`, `agent` with its closes
    by reason, and 0.3's `frame_stage` and the agent's two overlap counts.

The last run is the current one. The c13peer program (Go) offers them on
the link. A result that used this source ran without a sensor and is not
V-M6 evidence.

Usage: python c13_runs.py OUT   (rewrites the committed runs file)
"""

import hashlib
import json
import os
import struct
import sys

import c13_source
import c13_stream

SCHEMA = "otsec.netobs/0.3"
CAPTURES = ("dnp3-sa", "dnp3-reused-seq", "dnp3-sa-failed-master", "dnp3-udp")
DIGEST = "sha256:" + hashlib.sha256(b"otsec-rig c13 test source, P4-4-SB-R1").hexdigest()
PRP_WINDOW_MS = 400
HERE = os.path.dirname(os.path.abspath(__file__))
COMMITTED = os.path.join(HERE, "c13peer", "testdata", "runs-0.3.json")
NEW_COUNTERS = ("drops_driver", "drops_holder", "frames_overlong", "frames_outgoing", "prp_mismatched",
                "prp_table_full", "prp_tag_differs", "prp_wrong_lan", "engine_lines_refused")
AGENT_CLOSES = ("handshake", "node-hello", "node-hello-timeout", "binding", "ack", "type", "idle",
                "frame-too-large", "superseded", "run-complete", "shutdown")


def l4_payload(data):
    """(IPv4 source address, layer-4 payload octets) of an untagged IPv4
    TCP or UDP frame."""
    ihl = (data[14] & 0x0F) * 4
    total = struct.unpack("!H", data[16:18])[0]
    src = ".".join(str(b) for b in data[26:30])
    l4 = data[14 + ihl:]
    if data[23] == 6:
        return src, total - ihl - (l4[12] >> 4) * 4
    return src, struct.unpack("!H", l4[4:6])[0] - 8


def directions(row, frames):
    """CH-52's four counts for a flow row: the originator is its src."""
    out = {"orig_payload": 0, "resp_payload": 0, "orig_pkts": 0, "resp_pkts": 0}
    for n in (int(x) for x in row["frames"].split(",")):
        src, octets = l4_payload(frames[n - 1].data)
        side = "orig" if src == row["src"] else "resp"
        out[side + "_payload"] += octets
        out[side + "_pkts"] += 1
    return out


def coverage(c):
    return dict(c, config_digest=DIGEST, settings=dict(c["settings"], prp_window_ms=PRP_WINDOW_MS))


def to03(rec, rows, frames):
    """One 0.1 record of c13_source as its 0.3 form."""
    rec = dict(rec, schema=SCHEMA, coverage=coverage(rec["coverage"]))
    if rec["type"] == "heartbeat":
        rec["counters"] = dict(rec["counters"], **dict.fromkeys(NEW_COUNTERS, 0))
        rec["interfaces"] = [{"name": "mon0", "carrier": "up", "packets": rec["counters"]["packets"]}]
        rec["agent"] = {"closes": dict.fromkeys(AGENT_CLOSES, 0), "taken_ahead": 0, "sync_late": 0,
                        "entries_unreadable": 0, "overlap_join_refused": 0, "overlap_unjoined": 0}
        rec["frame_stage"] = {"overlap_table_full": 0}
        return rec
    rec["made_utc"] = rec["last_utc"]
    rec["l2"] = dict(rec["l2"], vlan=0)
    if "function" in rec:
        assert not any(r["kind"] == "function" and "?" in r["objects"].split(",") for r in rows)
        rec["function"] = dict(rec["function"], objects_unread=False)
        rec["function"].setdefault("sa", "unknown")
    flow = rec.get("flow")
    if flow and flow["phase"] == "end":
        ip = rec["ip"]
        row = next(r for r in rows if r["kind"] == "flow" and r["l4"] == ip["l4"] and r["src"] == ip["src"]
                   and int(r["sport"]) == ip["sport"] and r["dst"] == ip["dst"] and int(r["dport"]) == ip["dport"])
        flow = dict(flow, **directions(row, frames))
        if ip["l4"] == "tcp":
            flow.update(rexmit_inconsistent=0, incomplete=True)
        rec["flow"] = flow
    return rec


def runs():
    """[{counter, run_id, current, previous_end, started_by, records}]."""
    out = []
    for i, name in enumerate(CAPTURES):
        rows, frames, sha = c13_stream.load(name)
        recs = c13_source.Source(rows, frames, sha, run_id=c13_stream.run_id(16 + i)).records()
        out.append({"counter": i + 1, "run_id": c13_stream.run_id(16 + i), "current": i == len(CAPTURES) - 1,
                    "previous_end": "clean", "started_by": "engine", "capture": name,
                    "records": [to03(r, rows, frames) for r in recs]})
    return out


def text():
    return json.dumps(runs(), indent=1, sort_keys=True, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    with open(sys.argv[1], "w", encoding="utf-8", newline="\n") as f:
        f.write(text())
