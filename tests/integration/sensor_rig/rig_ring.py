"""The ring, read by the rig (D6, brief P4-4-RIG-IDX, PR 2; D4-151 item
4; D6's comment 7665982476 on #921, section 1): what the exact and
rotation legs (r2, r5) will check a citation against.

Those legs wait on the ring index: S3b part (3) writes it, and C13 0.8
gives its entry, its header, the "no citable frame" form and a citation
across ring files k and k+1. Nothing here reads an index or a citation
yet. A cited frame is (k, n, sha256): ring file k, its 1-based frame n,
and the SHA-256 the citation gives for it.

- frames(path): ring file k, read with GT-PCAP's own pcap reader
  (pcapfile.py), which assumes S3b writes classic pcap. If S3b part (3)
  writes another form, this reader changes with it, and the checks below
  do not.
- ring_problems(cited, ring): the oracle's second source. Each cited
  frame is frame n of ring file k, and those bytes hash to its sha256.
  This binds the position to the bytes, which gt_checker._cites checks
  only for file: captures.
- order_problems(cited): the cited frames rise in ring order, (k, n),
  across a rotation too.
- exact_problems(cited, row, total): the exact leg. With the ring one file
  larger than the replay and a case with no PRP pair, every cited frame is
  in ring file 1, its n is one of the label's frame numbers for its hash
  (two byte-identical frames share a hash), and the list is the label
  row's first min(total, 8) frames, in order.

Stdlib only. Used by no product code. It reads files and sends nothing.
"""

import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "gt_pcap"))

import pcapfile  # noqa: E402

MAX_CITED = 8  # C13: a citation lists at most a flow's first 8 frames


def frames(path):
    """[(n, frame bytes, sha256 hex)] of one ring file, n from 1."""
    return [(n, f.data, hashlib.sha256(f.data).hexdigest()) for n, f in enumerate(pcapfile.read(path), 1)]


def ring_problems(cited, ring):
    """cited: [(k, n, sha256)]; ring: {k: path of ring file k}. Returns the
    problems; [] passes."""
    out, read = [], {}
    for k, n, sha in cited:
        if k not in ring:
            out.append(f"ring file {k} is cited and the rig holds no such file")
            continue
        read.setdefault(k, frames(ring[k]))
        if not 1 <= n <= len(read[k]):
            out.append(f"frame {n} of ring file {k} is cited, and the file holds {len(read[k])} frames")
        elif read[k][n - 1][2] != sha:
            got = read[k][n - 1][2]
            out.append(f"frame {n} of ring file {k} hashes to {got[:12]}, and its citation gives {sha[:12]}")
    return out


def order_problems(cited):
    """The cited frames rise in (k, n), each once. [] passes."""
    pos = [(k, n) for k, n, _ in cited]
    return [] if all(a < b for a, b in zip(pos, pos[1:])) else [f"the cited frames are not in ring order: {pos}"]


def exact_problems(cited, row, total):
    """The exact leg against one GT-PCAP label row (its `frames` and
    `frame_sha256`, comma-separated) and the label's count of the item's
    frames. Returns the problems; [] passes."""
    nums = [int(x) for x in row["frames"].split(",")]
    hashes = row["frame_sha256"].split(",")
    want = list(zip(nums, hashes))[:min(total, MAX_CITED)]
    out = [f"frame {n} is cited from ring file {k}; the exact leg's ring has one file" for k, n, _ in cited if k != 1]
    by_hash = {}  # each hash to every frame number the label gives it: byte-identical frames share one
    for h, n in zip(hashes, nums):
        by_hash.setdefault(h, []).append(n)
    for _, n, sha in cited:
        if sha in by_hash and n not in by_hash[sha]:
            out.append(f"frame {n} is cited, and the label has that frame as {' or '.join(map(str, by_hash[sha]))}")
    got = [(n, sha) for _, n, sha in cited]
    if got != want:
        out.append(f"the citation lists {[n for n, _ in got]}; the label's first {len(want)} frames are "
                   f"{[n for n, _ in want]}")
    return out
