"""The fault-injecting disk (D6, P4-4-SB-R1 item 4; C13 0.2 section 15, B-1 to B-6).

A file of the runner's own disk, made a loop device, under a device-mapper
device of its own, with ext4 on it, mounted in a temporary directory. A
test points the program under test at the mount, and switches the disk's
table under it:

  ok          linear: the disk keeps what it is given;
  power cut   dm-flakey with drop_writes: every write from that moment is
              acknowledged and lost. After restart() (unmount, the table
              back to linear, mount) the disk holds what a power cut at
              that moment would have left: what had reached it, and
              nothing written after (B-2, B-5);
  refuse      dm-flakey with error_writes: every write fails, reads work
              (B-3);
  slow        dm-delay: every write waits the given time (B-3's
              sync_late).

Each table is loaded with `dmsetup suspend --nolockfs`, so loading it does
not flush the file system's dirty pages: what was written and not synced
before a power cut is lost with it, as it would be.

Linux and root, with dmsetup, losetup and mkfs.ext4. Where the runner has
no device-mapper, or no flakey or delay target, the result is unknown on
that runner (why_not(), Unavailable): a counted skip, never a pass, and
B-2 stays an H-row (H-28). Nothing here touches a disk but the loop file it
makes, and it is removed afterwards. Used by no product code.
"""

import errno
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from rig_netns import Unavailable, sh

TOOLS = ("dmsetup", "losetup", "mkfs.ext4", "mount", "umount")
HIDE = "OTSEC_RIG_NO_DM"  # set to 1: act as a runner without device-mapper (the skip path's own check)


def why_not():
    """Why this runner has no device-mapper for the disk, or '' if it has.
    Linux and root are the rig's own conditions (rig_netns.why_not())."""
    if os.environ.get(HIDE) == "1":
        return f"device-mapper hidden from this run ({HIDE}=1), to show that its absence is a counted unknown"
    missing = [t for t in TOOLS if not shutil.which(t)]
    if missing:
        return f"no {', '.join(missing)} on this runner"
    if not os.path.exists("/dev/mapper/control"):
        return "no /dev/mapper/control: the kernel has no device-mapper"
    return ""


def need_target(name):
    """Load dm-<name> if it is not loaded, or raise Unavailable."""
    if name in targets():
        return
    subprocess.run(["modprobe", f"dm-{name}"], capture_output=True)
    if name not in targets():
        raise Unavailable(f"the kernel has no device-mapper {name} target (dm-{name})")


def targets():
    return {ln.split()[0] for ln in sh("dmsetup", "targets").splitlines() if ln.strip()}


class FaultDisk:
    """The disk, as a context manager. `mnt` is its mount point."""

    def __init__(self, size_mb=64):
        self.name = f"otsec-rig-{os.getpid()}-{time.monotonic_ns() % 100000}"
        self.sectors = size_mb * 1024 * 1024 // 512
        self.loop, self.mounted, self.mode = None, False, "ok"

    def __enter__(self):
        try:
            return self._make()
        except BaseException:
            self.__exit__()  # a set-up that failed part-way leaves no device behind
            raise

    def _make(self):
        self.dir = tempfile.mkdtemp(prefix="otsec-rig-disk-")
        self.file, self.mnt = os.path.join(self.dir, "disk.img"), os.path.join(self.dir, "mnt")
        os.mkdir(self.mnt)
        with open(self.file, "wb") as f:
            f.truncate(self.sectors * 512)
        self.loop = sh("losetup", "--find", "--show", self.file).strip()
        sh("dmsetup", "create", self.name, "--table", self._linear())
        self.dev = f"/dev/mapper/{self.name}"
        sh("mkfs.ext4", "-q", "-F", self.dev)
        self._mount()
        return self

    def _linear(self):
        return f"0 {self.sectors} linear {self.loop} 0"

    def _flakey(self, feature):
        # Up for 0 s, down for 180 s, repeated: always down, so the feature
        # holds from the load until the next load.
        return f"0 {self.sectors} flakey {self.loop} 0 0 180 1 {feature}"

    def _load(self, table, mode):
        sh("dmsetup", "suspend", "--nolockfs", self.name)
        try:
            sh("dmsetup", "load", self.name, "--table", table)
        finally:
            sh("dmsetup", "resume", self.name)
        self.mode = mode

    def _mount(self):
        sh("mount", self.dev, self.mnt)
        self.mounted = True

    def cut_power(self):
        need_target("flakey")
        self._load(self._flakey("drop_writes"), "power cut")

    def refuse_writes(self):
        need_target("flakey")
        self._load(self._flakey("error_writes"), "refuse")

    def slow_writes(self, ms):
        need_target("delay")
        # Reads at no delay, writes at ms (dm-delay's separate write device).
        self._load(f"0 {self.sectors} delay {self.loop} 0 0 {self.loop} 0 {ms}", f"slow {ms} ms")

    def heal(self):
        """The table back to linear, so the device takes writes again. The
        file system may not: a refusal that met a journal commit (a sync,
        or ext4's own commit every 5 s) has aborted ext4's journal, and
        ext4 is then read-only, each write told EROFS, until restart().
        So a leg that recovers from a refusal calls restart() (D5's N3 on
        #846; the self-test after a refusal shows both)."""
        self._load(self._linear(), "ok")

    def restart(self):
        """The power comes back: the file system is unmounted (whatever that
        writes is lost while the power is cut), the disk keeps what it
        holds, and the file system is mounted again, which replays its
        journal."""
        if self.mounted:
            sh("umount", self.mnt)
            self.mounted = False
        self.heal()
        self._mount()

    def __exit__(self, *exc):
        if self.mode != "ok" and self.loop:
            subprocess.run(["dmsetup", "resume", self.name], capture_output=True)
            subprocess.run(["dmsetup", "load", self.name, "--table", self._linear()], capture_output=True)
            subprocess.run(["dmsetup", "suspend", "--nolockfs", self.name], capture_output=True)
            subprocess.run(["dmsetup", "resume", self.name], capture_output=True)
        if self.mounted and subprocess.run(["umount", self.mnt], capture_output=True).returncode:
            subprocess.run(["umount", "-l", self.mnt], capture_output=True)
        if os.path.exists(f"/dev/mapper/{self.name}"):
            subprocess.run(["dmsetup", "resume", self.name], capture_output=True)
            subprocess.run(["dmsetup", "remove", "--retry", self.name], capture_output=True)
        if self.loop:
            subprocess.run(["losetup", "-d", self.loop], capture_output=True)
        if getattr(self, "dir", None):
            shutil.rmtree(self.dir, ignore_errors=True)


def write(path, data, sync=True):
    """Write a whole file, and with sync, fsync it and its directory."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data)
        if sync:
            os.fsync(fd)
    finally:
        os.close(fd)
    if sync:
        d = os.open(os.path.dirname(path), os.O_RDONLY)
        try:
            os.fsync(d)
        finally:
            os.close(d)


def read(path):
    """A file's bytes, or None if it is not there."""
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None


def open_files(pid, mnt):
    """The regular files process pid holds open, read from /proc/<pid>/fd,
    as (on, off): the paths on the file system mounted at mnt, and those
    off it. A disk leg asserts, at the moment of its fault, that the
    program under test holds files on the disk and none off it, so that
    the fault met the files it writes (D5's N2 on #846). A program left at
    its default data directory, or a store that writes beside the
    directory it was given, would otherwise take its fault on an idle
    disk, and pass. Descriptors 0 to 2 are left out: they are the streams
    the harness gave the process, such as the slice's log files, and not
    files the program chose (the rig's first run showed a writer's stderr,
    pytest's capture file, there)."""
    dev, on, off = os.stat(mnt).st_dev, [], []
    fds = f"/proc/{pid}/fd"
    for fd in os.listdir(fds):
        if int(fd) <= 2:
            continue
        try:
            st, path = os.stat(os.path.join(fds, fd)), os.readlink(os.path.join(fds, fd))
        except OSError:  # closed meanwhile
            continue
        if stat.S_ISREG(st.st_mode):
            (on if st.st_dev == dev else off).append(path)
    return sorted(on), sorted(off)


def hold(directory):
    """The writer of open_files()'s self-test (`python rig_disk.py hold
    DIR`): one file, DIR/held, made and synced, then held open. Each line
    on stdin writes 4 KiB of new bytes over it and syncs, and prints what
    the write and its sync were told, the milliseconds they took, and the
    bytes' SHA-256. It closes the file and ends when stdin ends."""
    path = os.path.join(directory, "held")
    write(path, b"")
    fd = os.open(path, os.O_WRONLY)
    print("ready", flush=True)
    for _ in sys.stdin:
        data, t = os.urandom(4096), time.monotonic()
        try:
            os.pwrite(fd, data, 0)
            os.fsync(fd)
            told = "accepted"
        except OSError as e:
            told = errno.errorcode.get(e.errno, str(e.errno))
        print(told, round((time.monotonic() - t) * 1000), hashlib.sha256(data).hexdigest(), flush=True)
    os.close(fd)


def power_cut_problems(kept, synced, after, unsynced):
    """The check on a power cut. `kept` is {name: bytes or None} read after
    restart(); `synced` is {name: bytes} written and synced before the cut,
    `after` the same written and synced after it, and `unsynced` written
    before it without a sync. A disk cut as a power cut would cut it keeps
    every synced file whole and nothing else. Returns the problems; []
    passes."""
    out = [f"{n}: synced before the cut, and not kept whole" for n, d in synced.items() if kept.get(n) != d]
    out += [f"{n}: written after the cut, and kept" for n, d in after.items() if kept.get(n) == d]
    out += [f"{n}: never synced, and kept" for n, d in unsynced.items() if kept.get(n) == d]
    return out


if __name__ == "__main__":
    if sys.argv[1:2] == ["hold"]:
        hold(sys.argv[2])
    else:
        print(why_not() or "device-mapper available", file=sys.stderr)
