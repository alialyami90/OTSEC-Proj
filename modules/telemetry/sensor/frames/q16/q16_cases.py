"""Q-16 leg (i)'s own cases (C13 0.4 section 9; D4, P4-4-SB-S3a).

Writes three captures and q16-cases.json into OUTDIR, from GT-PCAP's own
DNP3 builders (tests/integration/gt_pcap), so every frame is the
simulators' and none is a device's:

- w7-case2.pcap: W-7's case 2, dnp3-sa-failed-master up to and including
  the outstation's challenge (function 131): a direct operate that the
  outstation challenges, with no reply to the challenge, as #849's W-7 arm
  wrote it.
- w7-case3.pcap: W-7's case 3 (C13 0.3, CH-57): a direct operate with no
  acknowledgement (function 6) from M2 to O1, which runs no SA, and no
  reply. M2 is the read-only master of dnp3-unauthorized-operate.
- d2-frame.pcap: dnp3-authorized-operate, whose response (function 129)
  q16-cases.json names as the frame a stalled socket holder holds for
  12 s (D2's N2 on #849): stamped before a clock frame would be written,
  delivered after.

Nothing is sent. Usage: python q16_cases.py OUTDIR
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GT = os.path.normpath(os.path.join(HERE, "..", "..", "..", "..", "..", "tests", "integration", "gt_pcap"))
sys.path.insert(0, GT)

import dnp3  # noqa: E402
import dnp3_cases  # noqa: E402
import pcapfile  # noqa: E402
import synth  # noqa: E402

DIRECT_OPERATE_NR = 6
STALL_S = 12


def case(name):
    return next(c for c in dnp3_cases.cases() if c[0] == name)


def main(outdir):
    os.makedirs(outdir, exist_ok=True)
    _, frames, rows = case("dnp3-sa-failed-master")
    chal = rows[0]["frames"][1]
    pcapfile.write(os.path.join(outdir, "w7-case2.pcap"), frames[:chal])

    clock = synth.Clock(start_ns=1_762_570_000_000_000_000)
    s = dnp3_cases.Session("M2", clock, 41020)
    s.conv.handshake()
    s.request(DIRECT_OPERATE_NR, dnp3.crob(3))
    pcapfile.write(os.path.join(outdir, "w7-case3.pcap"), s.frames())

    _, frames, rows = case("dnp3-authorized-operate")
    pcapfile.write(os.path.join(outdir, "d2-frame.pcap"), frames)
    meta = {"d2-frame": {"stall_frame": rows[0]["frames"][1], "stall_s": STALL_S}}
    with open(os.path.join(outdir, "q16-cases.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(meta, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"q16_cases: w7-case2 ({chal} frames), w7-case3, d2-frame (frame {meta['d2-frame']['stall_frame']} held {STALL_S} s)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
