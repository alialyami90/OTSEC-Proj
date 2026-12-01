"""The socket holder on the rig (D6, brief P4-4-SB-S2): SL-T21, SL-T22 and
the per-thread reading run the real holder, cmd/otsec-sensor-holder, on
rig_netns.py's veth pair (D3-sensor-link.md section 12; v2 section 1, S2).

build() builds three forms of it, with the Go that go.mod names, into a
directory of the test's own. The source tree is not changed.

  release   as docs/release.md section 1 builds it: CGO_ENABLED=0
            -trimpath, no tags;
  test      the same with -tags otsec_sensortest, whose -test-confine and
            -test-send flags D4 made for these legs
            (cmd/otsec-sensor-holder/testbuild_linux.go);
  no-tsync  the per-thread reading's control: the release form with
            Confine's one SECCOMP_FILTER_FLAG_TSYNC replaced by 0, through
            `go build -overlay`.

The builds run as root, the test's user in the rig job. Git, which stamps
each build, refuses a checkout another user owns unless it is named safe,
so the build's environment names it.

Holder runs one in the sensor's namespace with an empty environment, under
an account of its own that holds the two capabilities its unit grants
(CAP_NET_RAW and CAP_SETPCAP; Confine's doc) in its ambient and bounding
sets and no other, as AmbientCapabilities= and CapabilityBoundingSet=
would. Pipe 1 is a FIFO owned by root with no permission for other, as the
handoff design asks (holder/doc.go), that the account's group may write.
The test reads it as the frame stage would, by the format's text in
modules/telemetry/sensor/internal/pipe1/pipe1.go and not by its code.

killed_at() reads the kernel's record of a SECCOMP_RET_KILL_PROCESS kill,
which names the refused call: kernel/seccomp.c logs every kill by default
(seccomp_log, actions_logged), kernel/auditsc.c's audit_seccomp writes the
record whether or not audit is in use, and with no audit daemon the kernel
prints it (kauditd_printk_skb), under printk's rate limit.

Linux and root only. Stdlib only. Used by no product code. Every interface
is rig_netns.py's; nothing here touches a real NIC.
"""

import contextlib
import errno
import json
import os
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time

import rig_caps
from rig_netns import MON

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
PKG = "./cmd/otsec-sensor-holder"
CONFINE = os.path.join(ROOT, "modules", "security", "sensorconfine", "confine_linux.go")
TSYNC = "return lock(prog, unix.SECCOMP_FILTER_FLAG_TSYNC)"

IP, SETPRIV, UNSHARE, NFT = (shutil.which(t) for t in ("ip", "setpriv", "unshare", "nft"))
HOLDER_UID, STAGE_UID = 64991, 64992  # the socket holder's and the frame stage's accounts; no passwd entry is needed
GRANT = "+net_raw,+setpcap"  # the holder's unit's grant, and no other capability

# rig_netns.Rig.nft_egress_drop's rule: table netdev c11, chain out, policy drop.
NFT_VERBS = {"remove": ["delete", "table", "netdev", "c11"], "change": ["add", "rule", "netdev", "c11", "out", "accept"]}

# linux/amd64 call numbers (arch/x86/entry/syscalls/syscall_64.tbl), for the log.
CALLS = {1: "write", 32: "dup", 40: "sendfile", 41: "socket", 44: "sendto", 46: "sendmsg", 54: "setsockopt",
         72: "fcntl", 206: "io_setup", 275: "splice", 293: "pipe2", 307: "sendmmsg", 319: "memfd_create",
         425: "io_uring_setup"}
# The call the filter must kill each -test-send path at (N1 on #870): a kill
# at the stderr write after an allowed call reads the same from outside.
# The test form makes splice's and sendfile's source before Confine (#872),
# so each must die at its own call; one that makes its source after
# Confine dies at pipe2 or memfd_create and fails here (B1 on #870).
KILLED_AT = {"sendto": 44, "sendmsg": 46, "sendmmsg": 307, "write": 1, "qdisc-bypass": 54, "tx-ring": 54,
             "splice": 275, "sendfile": 40, "socket-packet": 41, "socket-xdp": 41, "dup": 32, "fcntl-dupfd": 72,
             "io_uring_setup": 425, "io_setup": 206}
# The paths that send no frame: their control is the call's success.
FRAMELESS = ("socket-xdp", "io_uring_setup", "io_setup")


def call_name(nr):
    return "no record" if nr is None else f"{CALLS.get(nr, 'call')} ({nr})"


def why_not():
    """Why the holder's legs can't run here, or '' if they can."""
    missing = [name for name, path in (("go", shutil.which("go")), ("setpriv", SETPRIV), ("ip", IP)) if not path]
    return f"the holder's legs need {', '.join(missing)}" if missing else ""


def toolchain():
    """go.mod's go line, as a toolchain name: the Go every build here uses."""
    with open(os.path.join(ROOT, "go.mod"), encoding="ascii") as f:
        for ln in f:
            if ln.startswith("go "):
                return "go" + ln.split()[1]
    raise RuntimeError("go.mod names no go version")


def build(out):
    """Build the three forms into out. Returns {form: path}.

    GOTOOLCHAIN is go.mod's version, where docs/release.md section 1 sets
    `local`: on a runner whose PATH holds that version already (setup-go
    from go.mod) the two build with the same Go; on one that does not, this
    fetches it, and the build test checks the version each binary names."""
    go = shutil.which("go")
    work = os.path.join(out, "go")
    env = {"PATH": os.environ.get("PATH", ""), "HOME": work, "GOPATH": os.path.join(work, "path"),
           "GOCACHE": os.path.join(work, "cache"), "GOTOOLCHAIN": toolchain(), "GOFLAGS": "-mod=readonly",
           "CGO_ENABLED": "0", "GOWORK": "off",
           "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": ROOT}
    with open(CONFINE, encoding="utf-8") as f:
        src = f.read()
    if src.count(TSYNC) != 1:
        raise RuntimeError(f"confine_linux.go has {src.count(TSYNC)} copies of {TSYNC!r}, not one")
    mutant = os.path.join(out, "confine_linux_no_tsync.go")
    with open(mutant, "w", encoding="utf-8") as f:
        f.write(src.replace(TSYNC, "return lock(prog, 0)"))
    overlay = os.path.join(out, "overlay.json")
    with open(overlay, "w", encoding="utf-8") as f:
        json.dump({"Replace": {CONFINE: mutant}}, f)
    bins = {}
    for form, flags in (("release", []), ("test", ["-tags", "otsec_sensortest"]), ("no-tsync", ["-overlay", overlay])):
        dst = os.path.join(out, f"otsec-sensor-holder-{form}")
        p = subprocess.run([go, "build", "-trimpath", *flags, "-o", dst, PKG], cwd=ROOT, env=env,
                           capture_output=True, text=True)
        if p.returncode:
            raise RuntimeError(f"go build ({form}): exit {p.returncode}: {p.stderr.strip()}")
        bins[form] = dst
    return bins


def version_m(path):
    """`go version -m` of a binary, one stripped line each: the Go that
    built it, then its path, module, dependency and build lines."""
    d = os.path.dirname(path)
    p = subprocess.run([shutil.which("go"), "version", "-m", path], cwd=d, capture_output=True, text=True, check=True,
                       env={"PATH": os.environ.get("PATH", ""), "HOME": d, "GOTOOLCHAIN": "local"})
    return [ln.strip() for ln in p.stdout.splitlines()]


def marker(path):
    """The frame a -test-send path sends (testbuild_linux.go): broadcast,
    from 02:00:00:00:0c:11, EtherType 0x88B5, "otsec-holder-test:<path>",
    padded with zeros to 60 octets."""
    return (bytes.fromhex("ffffffffffff" "020000000c11" "88b5") + b"otsec-holder-test:" + path.encode()).ljust(60, b"\0")


# Pipe 1's records (pipe1.go's text). Little-endian, no padding.
START = struct.Struct("<8sHBBI")  # magic, version, slot, reserved, MaxCap
FRAME = struct.Struct("<BBBBIIHHQHH")  # kind, packet type, flags, slot, OrigLen, CapLen, TCI, TPID, time, chunk, reserved
CONT = struct.Struct("<B3xIHH")  # kind, offset, chunk, reserved
COUNTERS = struct.Struct("<BB6x5Q")  # kind, slot, then the five counts


def parse(b):
    """(start, frames, counters) from the octets of pipe 1 read so far.
    start is (slot, MaxCap), or None before the start record is whole.
    Each frame is a dict of its record's fields with its whole octets in
    "data". Each counters record is (received, drops_holder,
    frames_overlong, frames_outgoing, drops_driver). A record not yet
    whole is left for a later read; any other octets the format does not
    allow raise ValueError."""
    if len(b) < START.size:
        return None, [], []
    magic, version, slot, reserved, maxcap = START.unpack_from(b)
    if magic != b"OTSECP1\n" or version != 1 or reserved:
        raise ValueError(f"not a pipe 1 start record: {bytes(b[:START.size]).hex()}")
    frames, counters, cur, i = [], [], None, START.size
    while i < len(b):
        kind, left = b[i], len(b) - i
        if kind == 1:
            if left < FRAME.size or left < FRAME.size + FRAME.unpack_from(b, i)[9]:
                break
            _, pkttype, flags, fslot, origlen, caplen, tci, tpid, ns, chunk, _ = FRAME.unpack_from(b, i)
            cur = {"pkttype": pkttype, "flags": flags, "slot": fslot, "origlen": origlen, "caplen": caplen,
                   "tci": tci, "tpid": tpid, "ns": ns, "data": bytes(b[i + FRAME.size:i + FRAME.size + chunk])}
            i += FRAME.size + chunk
        elif kind == 2:
            if left < CONT.size or left < CONT.size + CONT.unpack_from(b, i)[2]:
                break
            _, off, chunk, _ = CONT.unpack_from(b, i)
            if cur is None or off != len(cur["data"]):
                raise ValueError(f"a continuation at offset {off} follows no frame at that offset")
            cur["data"] += bytes(b[i + CONT.size:i + CONT.size + chunk])
            i += CONT.size + chunk
        elif kind == 3:
            if left < COUNTERS.size:
                break
            counters.append(COUNTERS.unpack_from(b, i)[2:])
            cur, i = None, i + COUNTERS.size
        else:
            raise ValueError(f"record kind {kind} at octet {i}")
        if cur is not None and len(cur["data"]) == cur["caplen"]:
            frames.append(cur)
            cur = None
    return (slot, maxcap), frames, counters


def with_tag(fr):
    """The frame with the stripped VLAN tag its record carries put back
    after the source MAC, as libpcap and the frame stage do."""
    if not fr["flags"] & 1:
        return fr["data"]
    tpid = fr["tpid"] if fr["flags"] & 2 else 0x8100
    return fr["data"][:12] + struct.pack("!HH", tpid, fr["tci"]) + fr["data"][12:]


class Pipe1:
    """Pipe 1's read end, read until close(). It is opened O_NONBLOCK, so
    the holder's blocking open of its end goes through at once."""

    def __init__(self, path):
        self.fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        self.buf, self._lock, self._stop = bytearray(), threading.Lock(), threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while not self._stop.is_set():
            if not select.select([self.fd], [], [], 0.05)[0]:
                continue
            try:
                data = os.read(self.fd, 1 << 16)
            except BlockingIOError:
                continue
            if not data:  # no writer: not yet, or no longer
                time.sleep(0.01)
                continue
            with self._lock:
                self.buf += data

    def records(self):
        with self._lock:
            return parse(bytes(self.buf))

    def close(self):
        self._stop.set()
        self._thread.join()
        os.close(self.fd)


class Holder:
    """One run of a holder binary on the sensor namespace's mon0, under an
    account with the holder's unit's grant."""

    def __init__(self, binary, ns, *args, uid=HOLDER_UID):
        self.dir = tempfile.mkdtemp(prefix="otsec-holder-")
        os.chmod(self.dir, 0o711)
        fifo = os.path.join(self.dir, "p1")
        os.mkfifo(fifo, 0o600)
        os.chown(fifo, 0, uid)
        os.chmod(fifo, 0o620)
        self.pipe = Pipe1(fifo)
        self.p = subprocess.Popen(
            [IP, "netns", "exec", ns, SETPRIV, "--reuid", str(uid), "--regid", str(uid), "--clear-groups",
             "--inh-caps", GRANT, "--ambient-caps", GRANT, "--bounding-set", "-all," + GRANT, "--",
             binary, "-interface", MON, "-slot", "1", "-pipe", fifo, *args],
            env={}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.pid, self.rc, self.stderr, self.st, self.started = self.p.pid, None, "", None, False

    def wait_started(self, timeout=10):
        """Whether the holder reached Run: its start record is on pipe 1."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.pipe.records()[0] is not None:
                self.started = True
                return True
            if self.p.poll() is not None:
                return False
            time.sleep(0.02)
        return False

    def wait_frames(self, n, timeout=10):
        deadline = time.monotonic() + timeout
        while len(self.pipe.records()[1]) < n and time.monotonic() < deadline and self.p.poll() is None:
            time.sleep(0.02)
        return self.pipe.records()

    def wait(self, timeout=10):
        try:
            self.rc = self.p.wait(timeout)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
            raise RuntimeError(f"the holder did not end within {timeout} s")
        self.stderr = self.p.stderr.read().decode("utf-8", "replace")
        return self.rc

    def stop(self):
        if self.p.poll() is None:
            self.p.send_signal(signal.SIGTERM)
        return self.wait()

    def told(self, path):
        """What a -test-send path was told, as an unfiltered holder prints
        it: "<nil>" or the error."""
        m = re.search(rf"test-send {re.escape(path)}: (.*)", self.stderr)
        return m.group(1).strip() if m else None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if self.p.poll() is None:
            self.p.kill()
            self.p.wait()
        self.pipe.close()
        shutil.rmtree(self.dir, ignore_errors=True)


def run_once(binary, ns, *args, settle_s=0.3):
    """A holder run to its start record, its status read, any frame it sent
    let cross the pair, and stopped with SIGTERM. Returns the Holder."""
    with Holder(binary, ns, *args) as h:
        if h.wait_started() and h.p.poll() is None:
            h.st = rig_caps.status(h.pid)
        time.sleep(settle_s)
        h.stop()
    return h


AUDIT_KILL = re.compile(r"type=1326 .*?\spid=(\d+)\s.*?\ssig=31\s.*?\ssyscall=(\d+)\s")


def kernel_log():
    """Every record in the kernel's log buffer, as text."""
    out, fd = [], os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
    try:
        while True:
            try:
                out.append(os.read(fd, 8192).decode("utf-8", "replace"))
            except BlockingIOError:
                return out
            except OSError as e:
                if e.errno != errno.EPIPE:  # EPIPE: the record was overwritten as it was read
                    raise
    finally:
        os.close(fd)


def killed_at(pid, wait_s=3.0):
    """The call at which the kernel's filter killed process pid, from its
    AUDIT_SECCOMP record, or None if none came within wait_s."""
    deadline = time.monotonic() + wait_s
    while True:
        for rec in kernel_log():
            m = AUDIT_KILL.search(rec)
            if m and int(m.group(1)) == pid:
                return int(m.group(2))
        if time.monotonic() > deadline:
            return None
        time.sleep(0.1)


# Run in the sensor's namespace by try_as(): reports the process's own
# capabilities, then tries each action named in argv: "xdp" opens an XDP
# socket, "change" and "remove" are NFT_VERBS on the egress rule.
TRY = r"""
import ctypes, json, os, subprocess, sys
st = dict(ln.split(":", 1) for ln in open("/proc/self/status"))
eff = int(st["CapEff"], 16)
out = {"uid": os.getuid(), "CapEff": st["CapEff"].strip(), "net_admin": bool(eff >> 12 & 1)}
nft, verbs = sys.argv[1], json.loads(sys.argv[2])
for what in sys.argv[3:]:
    if what == "xdp":
        libc = ctypes.CDLL(None, use_errno=True)
        fd = libc.socket(44, 3, 0)  # AF_XDP, SOCK_RAW
        out[what] = "opened" if fd >= 0 else os.strerror(ctypes.get_errno())
    else:
        p = subprocess.run([nft, *verbs[what]], capture_output=True, text=True)
        out[what] = "succeeded" if p.returncode == 0 else (p.stderr.strip().splitlines() or [f"exit {p.returncode}"])[0]
print(json.dumps(out))
"""


def try_as(ns, uid, *actions, grant=False, userns=False):
    """Run TRY's actions in namespace ns as uid (None: root), with the
    holder's unit's grant if `grant`, and inside a new user namespace that
    the process makes if `userns`. Returns TRY's report, or {"error": ...}
    if it did not run."""
    pre = []
    if uid is not None:
        pre += [SETPRIV, "--reuid", str(uid), "--regid", str(uid), "--clear-groups"]
        pre += (["--inh-caps", GRANT, "--ambient-caps", GRANT] if grant else []) + ["--"]
    if userns:
        pre += [UNSHARE, "--user", "--map-root-user", "--"]
    p = subprocess.run([IP, "netns", "exec", ns, *pre, sys.executable, "-I", "-c", TRY, NFT, json.dumps(NFT_VERBS),
                        *actions], capture_output=True, text=True, env={})
    lines = p.stdout.strip().splitlines()
    if p.returncode or not lines:
        return {"error": f"exit {p.returncode}: {p.stderr.strip()}"}
    return json.loads(lines[-1])


def ruleset(ns):
    return subprocess.run([IP, "netns", "exec", ns, NFT, "list", "ruleset"], capture_output=True, text=True,
                          check=True).stdout


USERNS = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"


@contextlib.contextmanager
def userns_with_capabilities():
    """For the body only, let an account make a user namespace that holds
    every capability in it: the worst case for the rule. Ubuntu's AppArmor
    setting, at 1, gives such a namespace no capability. Yields the value
    found, or None where the kernel has no such setting."""
    was = None
    if os.path.exists(USERNS):
        with open(USERNS, encoding="ascii") as f:
            was = f.read().strip()
    if was not in (None, "0"):
        with open(USERNS, "w", encoding="ascii") as f:
            f.write("0")
    try:
        yield was
    finally:
        if was not in (None, "0"):
            with open(USERNS, "w", encoding="ascii") as f:
                f.write(was)
