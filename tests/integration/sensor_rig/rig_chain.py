"""The sensor's capture chain on the rig, on LAN A and LAN B (D6, brief
P4-4-RIG-IDX, PR 2; D4-151 item 4.3; D6's comment 7665982476 on #921,
rows r3 and r4).

Two socket holders, cmd/otsec-sensor-holder, one on each monitoring
interface of rig_netns.Rig(lans=2): mon0 is slot 1 on LAN a, and mon1 is
slot 2 on LAN b, PRP's second LAN. The frame stage, cmd/otsec-sensor-frames,
runs in a network namespace of its own with no interface but loopback, and
reads both pipes 1. The engine is a process that copies pipe 2 into a file,
so that it can be paused (SIGSTOP) and resumed (SIGCONT) as an engine
process can be: that is how the rig forces drops_decoder. The real engine
takes its place in the legs that read its lines. Pipe 3 is read here as the
agent reads it, from the format's text in the package comment of
modules/telemetry/sensor/internal/pipe3/pipe3.go, not with its code.

The binaries are the release form, CGO_ENABLED=0 go build -trimpath
(docs/release.md section 1), built by the job as the runner's user and
named by OTSEC_RIG_HOLDER and OTSEC_RIG_FRAMES. Every process runs as
root, the test's user in the rig job: the holders' and the stage's own
accounts are S6's, and are not what these legs test.

pause_problems() and prp_problems() are the legs' checks. They are pure,
so test_rig_idx_logic.py runs them on any machine, each with the defect it
must report.

Linux and root only for the chain. Stdlib only. Used by no product code.
Every frame comes from this rig; nothing touches a real NIC.
"""

import collections
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "gt_pcap"))

import pcapfile  # noqa: E402
import rig_netns  # noqa: E402
from rig_netns import MON, MON_B, TAP, TAP_B  # noqa: E402

HOLDER_ENV, FRAMES_ENV = "OTSEC_RIG_HOLDER", "OTSEC_RIG_FRAMES"

# Pipe 3 (pipe3.go's package comment): a start record of 16 octets, the
# magic and the version, then records of 128 octets: kind, slot and flags,
# five reserved octets, and fifteen little-endian 64-bit words.
P3_MAGIC, P3_VERSION, P3_START, P3_RECORD = b"OTSECP3\n", 3, 16, 128
KIND_STAGE, KIND_INTERFACE = 1, 2
FLAG_HOLDER = 1
STAGE_WORDS = ("packets", "bytes", "drops_decoder", "prp_discards", "prp_mismatched", "prp_table_full",
               "prp_tag_differs", "prp_wrong_lan", "clock_frames", "behind_clock", "lans_seen", "last_frame_ns",
               "prp_unchecked", "overlap_table_full")
IFACE_WORDS = ("packets", "bytes", "received", "drops_holder", "frames_overlong", "frames_outgoing", "drops_driver")
LANS_AB = 0b11  # LANsSeen: bit 0 LAN A, bit 1 LAN B

# A clock frame (frames/doc.go, "Clock frames"): 60 octets, EtherType 0x88B5.
CLOCK_LEN, CLOCK_TYPE = 60, 0x88B5

SLOTS = ((1, "a", MON, TAP), (2, "b", MON_B, TAP_B))  # slot, lan, monitoring interface, the rig's tap


def binaries():
    """((holder, frames), '') from the environment, or (None, why not)."""
    holder, frames = os.environ.get(HOLDER_ENV, ""), os.environ.get(FRAMES_ENV, "")
    if not (holder and frames):
        return None, f"{HOLDER_ENV} and {FRAMES_ENV} are not both set"
    for p in (holder, frames):
        if not (os.path.isabs(p) and os.access(p, os.X_OK)):
            return None, f"{p} is not an executable named by an absolute path"
    return (holder, frames), ""


def decode_record(rec):
    """(kind, slot, flags, words) of one pipe 3 record; a reserved octet
    that is not zero is refused."""
    if len(rec) != P3_RECORD or any(rec[3:8]):
        raise ValueError(f"not a pipe 3 record: {rec[:8].hex()}")
    return rec[0], rec[1], rec[2], struct.unpack("<15Q", rec[8:])


def _full(f, n):
    """n octets from f; None at an end before the first; an end inside
    them is refused."""
    b = b""
    while len(b) < n:
        c = f.read(n - len(b))
        if not c:
            if b:
                raise ValueError(f"pipe 3 ended inside a record, {len(b)} of {n} octets")
            return None
        b += c
    return b


class Pipe3:
    """Pipe 3 read as the agent reads it, on a thread of its own: the
    start record, then whole records. It keeps the last stage record and
    the last record of each slot, as dicts of the words named above, and
    (monotonic ns when read, packets) for every stage record."""

    def __init__(self, path):
        self.stage, self.iface, self.stages, self.error = {}, {}, [], None
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._read, args=(path,), daemon=True)
        self.thread.start()

    def _read(self, path):
        try:
            with open(path, "rb", buffering=0) as f:
                start = _full(f, P3_START)
                if (start is None or start[:8] != P3_MAGIC or struct.unpack("<H", start[8:10])[0] != P3_VERSION
                        or any(start[10:])):
                    raise ValueError(f"no pipe 3 start record of version {P3_VERSION}: {start!r}")
                while (rec := _full(f, P3_RECORD)) is not None:
                    kind, slot, flags, w = decode_record(rec)
                    with self.lock:
                        if kind == KIND_STAGE:
                            self.stage = dict(zip(STAGE_WORDS, w))
                            self.stages.append((time.monotonic_ns(), w[0]))
                        elif kind == KIND_INTERFACE:
                            self.iface[slot] = dict(zip(IFACE_WORDS, w), holder=bool(flags & FLAG_HOLDER))
        except Exception as e:  # noqa: BLE001 - kept, and raised by wait() and Chain.stop()
            self.error = e

    def snapshot(self):
        with self.lock:
            return dict(self.stage), {k: dict(v) for k, v in self.iface.items()}

    def wait(self, what, cond, timeout_s=15, why=lambda: ""):
        """Polls until cond(stage, interfaces) holds; raises on a pipe 3
        that ended or a timeout, with why() appended."""
        deadline = time.monotonic() + timeout_s
        while True:
            st, ifs = self.snapshot()
            if cond(st, ifs):
                return st, ifs
            if self.error or not self.thread.is_alive():
                raise RuntimeError(f"pipe 3 ended ({self.error}) before {what}; stage {st}; {why()}")
            if time.monotonic() > deadline:
                raise RuntimeError(f"no {what} within {timeout_s} s; stage {st}, interfaces {ifs}; {why()}")
            time.sleep(0.02)


class Chain:
    """Two holders, the frame stage, the engine and pipe 3's reader, on a
    Rig(lans=2) that is up. Use as a context manager; stop() ends the run
    as the holders' ends end it, and the context's exit kills whatever is
    left and removes the stage's namespace."""

    def __init__(self, rig, holder, frames, args=()):
        self.rig, self.holder, self.frames_bin, self.args = rig, holder, frames, list(args)
        self.stage_ns = rig.sensor_ns.replace("otsec-sen-", "otsec-stg-")
        self.dir = tempfile.mkdtemp(prefix="otsec-chain-")
        self.procs, self.engine, self.stage, self.p3 = {}, None, None, None
        self.ip, self.cat = shutil.which("ip"), shutil.which("cat")

    def __enter__(self):
        try:
            return self._start()
        except BaseException:
            self.__exit__()
            raise

    def _run(self, name, ns, argv):
        err = open(os.path.join(self.dir, name + ".err"), "wb")
        p = subprocess.Popen([self.ip, "netns", "exec", ns, *argv], env={}, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=err)
        err.close()
        self.procs[name] = p
        return p

    def status(self):
        """Each process's state and the end of its standard error."""
        out = []
        for name, p in self.procs.items():
            path, tail = os.path.join(self.dir, name + ".err"), ""
            if os.path.exists(path):
                with open(path, "rb") as f:
                    tail = f.read()[-300:].decode(errors="replace")
            out.append(f"{name}: {'running' if p.poll() is None else f'exit {p.returncode}'} {tail!r}")
        return "; ".join(out)

    def _start(self):
        rig_netns.sh(self.ip, "netns", "add", self.stage_ns)
        p = {n: os.path.join(self.dir, n) for n in ("p1a", "p1b", "p2", "p3")}
        for path in p.values():
            os.mkfifo(path, 0o600)
        self.engine_out = os.path.join(self.dir, "engine.pcap")
        # Each open waits for its other end: the readers first, then the
        # holders, and the frame stage, which opens every pipe, last.
        self.p3 = Pipe3(p["p3"])
        with open(self.engine_out, "wb") as out:
            self.engine = subprocess.Popen([self.cat, p["p2"]], stdin=subprocess.DEVNULL, stdout=out,
                                           stderr=subprocess.DEVNULL)
        self.procs["engine"] = self.engine
        for slot, _, mon, _ in SLOTS:
            self._run(f"holder{slot}", self.rig.sensor_ns,
                      [self.holder, "-interface", mon, "-slot", str(slot), "-pipe", p["p1a" if slot == 1 else "p1b"]])
        self.stage = self._run("stage", self.stage_ns,
                               [self.frames_bin, "-in", f"1,a,{p['p1a']}", "-in", f"2,b,{p['p1b']}",
                                "-engine", p["p2"], "-agent", p["p3"], *self.args])
        self.p3.wait("both holders' counters on pipe 3",
                     lambda st, ifs: all(ifs.get(s, {}).get("holder") for s, _, _, _ in SLOTS), why=self.status)
        return self

    def pause_engine(self):
        self.engine.send_signal(signal.SIGSTOP)

    def resume_engine(self):
        self.engine.send_signal(signal.SIGCONT)

    def wait_packets(self, n, what, timeout_s=15):
        """Until the stage has read n frames (pipe 3's packets)."""
        return self.p3.wait(what, lambda st, _: st.get("packets", 0) >= n, timeout_s, why=self.status)

    def stop(self, timeout_s=10):
        """Ends both holders. The stage must then end by itself with
        ExitEnd (0), and the engine and pipe 3 at their ends."""
        self.resume_engine()
        for slot, _, _, _ in SLOTS:
            self.procs[f"holder{slot}"].send_signal(signal.SIGTERM)
        try:
            code = self.stage.wait(timeout_s)
            self.engine.wait(timeout_s)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"the chain did not end when its inputs ended: {self.status()}") from None
        if code != 0:
            raise RuntimeError(f"the frame stage ended with {code}, not ExitEnd (0): {self.status()}")
        self.p3.thread.join(timeout_s)
        if self.p3.error or self.p3.thread.is_alive():
            raise RuntimeError(f"pipe 3 did not end cleanly: {self.p3.error}")
        return self.p3.snapshot()

    def engine_frames(self):
        """The engine's whole stream, read once it has ended: pcapfile
        refuses a record cut short."""
        return [f.data for f in pcapfile.read(self.engine_out)]

    def __exit__(self, *exc):
        for p in self.procs.values():
            if p.poll() is None:
                p.send_signal(signal.SIGCONT)
                p.kill()
                p.wait()
        subprocess.run([self.ip or "ip", "netns", "del", self.stage_ns], capture_output=True)
        shutil.rmtree(self.dir, ignore_errors=True)


def is_clock(frame):
    return len(frame) == CLOCK_LEN and struct.unpack("!H", frame[12:14])[0] == CLOCK_TYPE


def pause_problems(sent, engine, stage, ifaces, read_while_paused, paused_upto):
    """r3's frames half: the engine paused mid-flow forces drops_decoder,
    and every frame read is either at the engine or counted there.

    sent: the frames sent on LAN A's tap, in order, each unique; engine:
    the frames the engine read, in order; stage and ifaces: pipe 3's last
    records; read_while_paused: the largest packets pipe 3 showed while
    the engine was paused; paused_upto: the frames sent before the resume.
    Returns the problems; [] passes."""
    out = []
    if stage["packets"] != len(sent):
        out.append(f"packets {stage['packets']}, want the {len(sent)} frames sent")
    if stage["drops_decoder"] == 0:
        out.append("drops_decoder 0: the engine's pause forced no frame out of its pipe")
    if read_while_paused < paused_upto:
        out.append(f"while the engine was paused pipe 3 showed packets {read_while_paused}, below the {paused_upto} "
                   f"frames sent by then: the stage stalled")
    for slot, _, _, _ in SLOTS:
        if ifaces.get(slot, {}).get("drops_holder", 0):
            out.append(f"slot {slot}: drops_holder {ifaces[slot]['drops_holder']}: the stage stopped reading pipe 1")
    index = {f: i for i, f in enumerate(sent)}
    data = [f for f in engine if f in index]
    other = [f for f in engine if f not in index]
    if len(other) != stage["clock_frames"] or not all(is_clock(f) for f in other):
        out.append(f"the engine read {len(other)} frames that were not sent, and pipe 3 counts {stage['clock_frames']} "
                   f"clock frames")
    order = [index[f] for f in data]
    if order != sorted(set(order)):
        out.append("the engine read a frame twice or out of the order sent")
    if len(data) + stage["drops_decoder"] != stage["packets"] - stage["prp_discards"]:
        out.append(f"the engine read {len(data)} frames; packets {stage['packets']} less prp_discards "
                   f"{stage['prp_discards']} and drops_decoder {stage['drops_decoder']} is "
                   f"{stage['packets'] - stage['prp_discards'] - stage['drops_decoder']}: a frame lost without a count")
    return out


def prp_problems(pairs, engine, stage, ifaces):
    """r4's frames half: each pair's LAN B copy is read on the second
    interface, slot 2 on LAN b, and judged against LAN A's copy as the
    pair's label says. A copy the label discards never reaches the engine,
    and the kept copy is LAN A's.

    pairs: GT-PCAP's prp_pairs.pairs(), [(name, [(LAN, frame)] with LAN
    A's copy first, claim)]; engine: the frames the engine read; stage and
    ifaces: pipe 3's last records. Returns the problems; [] passes."""
    out = []
    for k in ("prp_discards", "prp_tag_differs", "prp_mismatched"):
        want = sum(claim[k] for _, _, claim in pairs)
        if stage[k] != want:
            out.append(f"{k} {stage[k]}, want {want} (the pairs' labels)")
    for k in ("prp_wrong_lan", "prp_table_full", "prp_unchecked", "drops_decoder"):
        if stage[k]:
            out.append(f"{k} {stage[k]}, want 0")
    if stage["lans_seen"] != LANS_AB:
        out.append(f"lans_seen {stage['lans_seen']:#x}, want LAN A and LAN B")
    copies = [c for _, cs, _ in pairs for c in cs]
    for slot, lan, mon, _ in SLOTS:
        want = sum(1 for rct, _ in copies if rct == (0xA if lan == "a" else 0xB))
        got = ifaces.get(slot, {}).get("packets", 0)
        if got != want:
            out.append(f"slot {slot} ({mon}, LAN {lan}) read {got} frames, want the {want} copies whose RCT names "
                       f"LAN {lan.upper()}")
    seen = collections.Counter(engine)
    for name, cs, claim in pairs:
        (_, a), (_, b) = cs
        want = collections.Counter([a] if claim["verdict"] == "second-discarded" else [a, b])
        got = collections.Counter({f: seen[f] for f in (a, b) if seen[f]})
        if got != want:
            out.append(f"pair {name}: the engine read LAN A's copy {got[a]} times and the second copy "
                       f"{got[b] if b != a else 0} times; its label says {claim['verdict']}")
    return out
