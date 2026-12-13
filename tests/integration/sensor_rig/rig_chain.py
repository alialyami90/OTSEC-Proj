"""The sensor's capture chain on the rig, on LAN A and LAN B (D6, brief
P4-4-RIG-IDX, PR 2; D4-151 item 4.3; D6's comment 7665982476 on #921,
rows r3 and r4).

Two socket holders, cmd/otsec-sensor-holder, one on each monitoring
interface of rig_netns.Rig(lans=2): mon0 is slot 1 on LAN a, and mon1 is
slot 2 on LAN b, PRP's second LAN. The frame stage, cmd/otsec-sensor-frames,
runs in a network namespace of its own with no interface but loopback, and
reads both pipes 1. The engine is a process that copies pipe 2 into a file,
so that it can be paused (SIGSTOP) and resumed (SIGCONT) as an engine
process can be: that is how the rig forces drops_decoder. It runs in the
stage's empty namespace, as SL-T19 has the engine run (D3's N1 on #926).
The real engine takes its place in the legs that read its lines. Pipe 3 is
read here as the agent reads it, from the format's text in the package
comment of modules/telemetry/sensor/internal/pipe3/pipe3.go, not with its
code.

The binaries are the release form, CGO_ENABLED=0 go build -trimpath
(docs/release.md section 1), built by the job as the runner's user and
named by OTSEC_RIG_HOLDER and OTSEC_RIG_FRAMES. Each process runs under
the account and grant rig_holder.py gives it, as its unit would (D3's N2
on #926): each holder as HOLDER_UID with GRANT, its unit's two
capabilities, in its ambient and bounding sets; the stage and the engine
as STAGE_UID with no capability in any set. Each FIFO takes holder doc.go's
mode: owned by root, with a POSIX ACL for its writer and its reader alone.
Chain refuses to run a leg until /proc shows every process in its own
namespace and account (account_problems()). The accounts themselves, and
the units that grant them, are S6's.

pause_problems(), prp_problems(), holder_problems() and account_problems()
are the legs' checks. They are pure, so test_rig_idx_logic.py runs them on
any machine, each with the defect it must report.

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
import rig_caps  # noqa: E402
import rig_netns  # noqa: E402
from rig_holder import GRANT, HOLDER_UID, SETPRIV, STAGE_UID  # noqa: E402
from rig_netns import MON, MON_B, TAP, TAP_B  # noqa: E402

HOLDER_ENV, FRAMES_ENV = "OTSEC_RIG_HOLDER", "OTSEC_RIG_FRAMES"

CAP_SETPCAP = 8
HOLDER_CAPS = 1 << CAP_SETPCAP | 1 << rig_caps.CAP_NET_RAW  # GRANT's two capabilities
CAP_SETS = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")

# A POSIX access ACL as the kernel stores it in its extended attribute
# (include/uapi/linux/posix_acl_xattr.h): version 2, then (tag, perm, id)
# entries in tag order, the named users by id.
ACL_XATTR, ACL_VERSION, ACL_NO_ID = "system.posix_acl_access", 2, 0xFFFFFFFF
ACL_USER_OBJ, ACL_USER, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER = 0x01, 0x02, 0x04, 0x10, 0x20
R, W = 4, 2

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
    if not SETPRIV:
        return None, "setpriv is not on the PATH"
    return (holder, frames), ""


def hand(path, users):
    """Gives a FIFO holder doc.go's mode: owned by root:root, with the ACL
    user::rw-, user:<uid>:<bits> for each uid of `users`, group::---, a
    mask of their bits, other::---. A filesystem without POSIX ACLs refuses
    it, and the chain does not start."""
    os.chown(path, 0, 0)
    mask = 0
    for bits in users.values():
        mask |= bits
    entries = [(ACL_USER_OBJ, R | W, ACL_NO_ID), *((ACL_USER, b, u) for u, b in sorted(users.items())),
               (ACL_GROUP_OBJ, 0, ACL_NO_ID), (ACL_MASK, mask, ACL_NO_ID), (ACL_OTHER, 0, ACL_NO_ID)]
    os.setxattr(path, ACL_XATTR, struct.pack("<I", ACL_VERSION) + b"".join(struct.pack("<HHI", *e) for e in entries))


def as_account(uid, grant):
    """setpriv's prefix that runs a program as uid with only `grant` (''
    for none) in its inheritable, ambient and bounding sets, as
    rig_holder.Holder runs the holder."""
    caps = (["--inh-caps", grant, "--ambient-caps", grant, "--bounding-set", "-all," + grant] if grant
            else ["--inh-caps", "-all", "--bounding-set", "-all"])
    return [SETPRIV, "--reuid", str(uid), "--regid", str(uid), "--clear-groups", *caps, "--"]


def ns_id(name):
    """A named network namespace's (st_dev, st_ino), as `ip netns
    identify` compares them."""
    st = os.stat(f"/run/netns/{name}")
    return st.st_dev, st.st_ino


def reading(pid, exe, timeout_s=5):
    """What the kernel records of process pid once it runs exe: its
    network namespace, its uid, gid and group lines, and its five
    capability sets. Waits until /proc/<pid>/exe is exe, so that `ip` or
    setpriv, before their exec, is never read for it."""
    want, deadline = os.stat(exe), time.monotonic() + timeout_s
    while True:
        st = os.stat(f"/proc/{pid}/exe")
        if (st.st_dev, st.st_ino) == (want.st_dev, want.st_ino):
            break
        if time.monotonic() > deadline:
            raise RuntimeError(f"process {pid} did not come to run {exe} within {timeout_s} s")
        time.sleep(0.02)
    ns, status = os.stat(f"/proc/{pid}/ns/net"), rig_caps.status(pid)
    return {"netns": (ns.st_dev, ns.st_ino), **{k: status[k] for k in ("Uid", "Gid", "Groups", *CAP_SETS)}}


def account_problems(name, got, netns, uid, caps):
    """Why process `name`, as reading() read it, is not in the network
    namespace netns ((st_dev, st_ino)), under account uid alone (real,
    effective, saved and file uid and gid, no other group), holding no
    capability outside the mask caps in any of its five sets. [] passes."""
    out = []
    if got["netns"] != netns:
        out.append(f"{name}: in network namespace {got['netns'][1]}, not {netns[1]}")
    if got["Uid"].split() != [str(uid)] * 4 or got["Gid"].split() != [str(uid)] * 4 or got["Groups"]:
        out.append(f"{name}: uid {got['Uid'].split()}, gid {got['Gid'].split()}, groups {got['Groups']!r}; "
                   f"want {uid} alone")
    out += [f"{name}: {k} is {got[k]}, outside its grant {caps:#x}" for k in CAP_SETS if int(got[k], 16) & ~caps]
    return out


WHY = {"drops_holder": "the stage stopped reading pipe 1", "frames_outgoing": "the monitoring interface sent frames"}


def holder_problems(ifaces, words):
    """Each slot's holder words in `words`, read only under FlagHolder:
    without it they are 0 and mean unknown, never zero (pipe 3's text,
    CH-26; D4's N2 on #926). Each must be 0. [] passes."""
    out = []
    for slot, _, _, _ in SLOTS:
        rec = ifaces.get(slot)
        if not (rec and rec.get("holder")):
            out.append(f"slot {slot}: no holder counts on pipe 3 (FlagHolder clear): {', '.join(words)} unknown")
            continue
        out += [f"slot {slot}: {w} {rec[w]}: {WHY[w]}" for w in words if rec[w]]
    return out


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
        self.procs, self.want, self.engine, self.stage, self.p3 = {}, {}, None, None, None
        self.ip, self.cat = shutil.which("ip"), shutil.which("cat")

    def __enter__(self):
        try:
            return self._start()
        except BaseException:
            self.__exit__()
            raise

    def _run(self, name, ns, uid, grant, argv, stdout=subprocess.DEVNULL):
        """argv in namespace ns as uid with `grant` (GRANT, or '' for no
        capability). `ip netns exec` and setpriv each exec in place, so the
        process's pid is the program's, and a signal sent to it reaches the
        program."""
        err = open(os.path.join(self.dir, name + ".err"), "wb")
        p = subprocess.Popen([self.ip, "netns", "exec", ns, *as_account(uid, grant), *argv], env={},
                             stdin=subprocess.DEVNULL, stdout=stdout, stderr=err)
        err.close()
        self.procs[name] = p
        self.want[name] = (ns, uid, HOLDER_CAPS if grant else 0, argv[0])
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
        os.chmod(self.dir, 0o711)
        p = {n: os.path.join(self.dir, n) for n in ("p1a", "p1b", "p2", "p3")}
        for path in p.values():
            os.mkfifo(path, 0o600)
        for n in ("p1a", "p1b"):
            hand(p[n], {HOLDER_UID: W, STAGE_UID: R})
        hand(p["p2"], {STAGE_UID: R | W})  # the stage writes it and the engine reads it, both STAGE_UID here
        hand(p["p3"], {STAGE_UID: W})  # the test reads it as root, its owner
        self.engine_out = os.path.join(self.dir, "engine.pcap")
        # Each open waits for its other end: the readers first, then the
        # holders, and the frame stage, which opens every pipe, last.
        self.p3 = Pipe3(p["p3"])
        with open(self.engine_out, "wb") as out:
            self.engine = self._run("engine", self.stage_ns, STAGE_UID, "", [self.cat, p["p2"]], stdout=out)
        for slot, _, mon, _ in SLOTS:
            self._run(f"holder{slot}", self.rig.sensor_ns, HOLDER_UID, GRANT,
                      [self.holder, "-interface", mon, "-slot", str(slot), "-pipe", p["p1a" if slot == 1 else "p1b"]])
        self.stage = self._run("stage", self.stage_ns, STAGE_UID, "",
                               [self.frames_bin, "-in", f"1,a,{p['p1a']}", "-in", f"2,b,{p['p1b']}",
                                "-engine", p["p2"], "-agent", p["p3"], *self.args])
        self.p3.wait("both holders' counters on pipe 3",
                     lambda st, ifs: all(ifs.get(s, {}).get("holder") for s, _, _, _ in SLOTS), why=self.status)
        _, bad = self.accounts()
        if bad:
            raise RuntimeError(f"a process of the chain runs outside its namespace or account: {bad}")
        return self

    def accounts(self):
        """({name: reading()}, account_problems() of every process) now."""
        got, bad = {}, []
        for name, (ns, uid, caps, exe) in self.want.items():
            got[name] = reading(self.procs[name].pid, exe)
            bad += account_problems(name, got[name], ns_id(ns), uid, caps)
        return got, bad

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
    and every frame read is either at the engine or counted there. The
    stage kept reading pipe 1, and neither monitoring interface sent a
    frame (drops_holder and frames_outgoing 0 on both slots).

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
    out += holder_problems(ifaces, ("drops_holder", "frames_outgoing"))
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
    and the kept copy is LAN A's. Neither monitoring interface sent a
    frame (frames_outgoing 0 on both slots).

    The kept copy is LAN A's because the stage reads it first, not by a
    stage rule. The stage keeps the first copy it reads, and frames from
    two interfaces are written in the order they are read, not in
    capture-time order (frames/doc.go). The leg sends LAN A's copy 5 ms
    before LAN B's, so LAN A's is read first. r4's owed citation half
    (`lan: a`) depends on the same order.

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
    out += holder_problems(ifaces, ("frames_outgoing",))
    seen = collections.Counter(engine)
    for name, cs, claim in pairs:
        (_, a), (_, b) = cs
        want = collections.Counter([a] if claim["verdict"] == "second-discarded" else [a, b])
        got = collections.Counter({f: seen[f] for f in (a, b) if seen[f]})
        if got != want:
            out.append(f"pair {name}: the engine read LAN A's copy {got[a]} times and the second copy "
                       f"{got[b] if b != a else 0} times; its label says {claim['verdict']}")
    return out
