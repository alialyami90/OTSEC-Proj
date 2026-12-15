"""HR-26's DNP3 bad-checksum measurement (D4, P4-4-L8; D4-154 item 8.3, from
D4's B1 on #932): does one DNP3 frame whose data-block CRC fails stop the
engine's DNP3 parsing for the rest of the flow? Four small synthesized
captures of one DNP3/TCP session each, for this measurement only (they are
not GT-PCAP and have no pinned hashes; every run rebuilds them):

  crc-ctl   a control: open, six integrity polls, each answered, close;
  crc-req   after two polls, a request whose last data block's CRC is wrong
            (the device answers nothing), then three valid polls;
  crc-resp  after two polls, a poll whose answer has a wrong CRC, then three
            valid polls;
  crc-inj   after two polls, the poll that follows is sent twice on one
            sequence range: first a copy whose CRC is wrong, to an unowned MAC
            (the device drops it, as in hr26-last-octet-decoy), then the valid
            poll, which the device answers; then three valid polls.

The checksum is flipped in one octet of the last data block's CRC; nothing
else changes. Stdlib only, on tests/integration/gt_pcap's builders (kinds_hr26's
Sess, Dnp3Kit and Capture; kinds.py's writer). Frames are documentation
addresses (RFC 5737) and locally administered MACs, never sent.

Usage: python3 hr26_crc.py OUTDIR   writes OUTDIR/<name>.pcap and OUTDIR/crc.json,
which gives, per capture, the frames each receiver accepts (valid
requests, valid responses) and the bad frame's number and time.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GT = os.path.join(HERE, "..", "..", "..", "..", "tests", "integration", "gt_pcap")
sys.path.insert(0, GT)

import kinds_hr26 as k  # noqa: E402
import pcapfile  # noqa: E402
import synth  # noqa: E402

CASES = ("crc-ctl", "crc-req", "crc-resp", "crc-inj")


def bad(octets):
    """octets with the last data block's CRC wrong in one octet."""
    return octets[:-1] + bytes([octets[-1] ^ 0xFF])


def build(i, name):
    cap = k.Capture(40 + i, name, "one DNP3/TCP session for the bad-checksum measurement (D4, P4-4-L8)")
    cap.name = name
    kit = k.Dnp3Kit()
    client = synth.Host(k.MAC[k.M], k.M, 47501 + i)
    server = synth.Host(k.MAC[k.O], k.O, kit.port)
    s = k.Sess(cap, kit, client, server, 5000 + 20_000 * i, 0x3000 + 0x100 * i)
    s.open()
    ok_req, ok_resp, bad_frame = [], [], None

    def poll():
        octets, info = kit.harmless()
        ok_req.append(s.send(True, octets)[0])
        ok_resp.append(s.send(False, kit.answer(info))[0])

    poll()
    poll()
    if name == "crc-req":
        octets, _ = kit.harmless()
        bad_frame = s.send(True, bad(octets))[0]
    elif name == "crc-resp":
        octets, info = kit.harmless()
        ok_req.append(s.send(True, octets)[0])
        bad_frame = s.send(False, bad(kit.answer(info)))[0]
    elif name == "crc-inj":
        octets, info = kit.harmless()
        bad_frame = s.inject(True, synth.PSH | synth.ACK, bad(octets))
        ok_req.append(s.send(True, octets)[0])
        ok_resp.append(s.send(False, kit.answer(info))[0])
    else:
        poll()
    for _ in range(3):
        poll()
    s.close()
    return cap, dict(
        capture=name,
        client=[k.M, client.port],
        server=[k.O, server.port],
        requests=[[n, cap.frames[n - 1].ns] for n in ok_req],
        responses=[[n, cap.frames[n - 1].ns] for n in ok_resp],
        bad=None if bad_frame is None else [bad_frame, cap.frames[bad_frame - 1].ns])


def main(outdir):
    os.makedirs(outdir, exist_ok=True)
    meta = []
    for i, name in enumerate(CASES):
        cap, m = build(i, name)
        pcapfile.write(os.path.join(outdir, name + ".pcap"), cap.frames)
        meta.append(m)
    with open(os.path.join(outdir, "crc.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(meta, f, indent=1)
        f.write("\n")
    print("crc: %d captures" % len(meta))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
