"""R2a's rehearsal on the rig: the test-built node, the real link and the
slice (D6, brief P4-4-SB-R2a; D4-140 items 1.2 and 1.3; D4-141 item 4.1).

One Rehearsal is one run:

  - the rig's namespaces (rig_netns.Rig) and the node's (rig_node), every
    one at the forwarding pins (D4-142 item 4.8);
  - the slice in the node's namespace (slicerun.Slice): the recording
    simulator as the SEL-751, the collector (the untagged product build,
    D4-141 item 4.1.7), the RELP receiver and the node, the node being the
    test-built one: cmd/otsec's TestRigNode in a binary built with go test
    -c and the rig's tag (W0, #869), which reads the rig's file named by
    OTSEC_RIG_NODE. rignode gives its configuration the network_sensor
    section, the link key and the collector's sensor kinds;
  - c13peer as the sensor, in the sensor's namespace on the link, with its
    key made before the node starts, so the rig's file can name its pin;
  - the enrolment: an administrator-signed node.sensor_enrol left in
    admin_dir, relayed by the node to the collector, which checks it, and
    acted on through W0's hand-off, after which the node dials the source.
    The kinds pass through the node's own guards; nothing is skipped.

Every result is G1's label: "test-built node (<tags>) at <commit>",
simulated, read from the binary (rig_rehearsal.py). A rehearsal closes
nothing (D4-140 item 1.3).

W0's hand-off waits up to 5 s for the sensor manager's step lock, and past
that leaves the part pending, "held its step past 5s", tried again at the
next relay (sensorrig.go, rigHand). That wait is the test-built node's, not
PR 8's (D3's point 2 and D6's point 2 on #869). So each run counts the
status writes that show it (held()), and a leg takes no act, relay or
revocation latency from a run where it appears (D1, 2026-12-01).

What the test-built node does not do, so a leg here does not show it
(sensorrig.go's own list, read by D6 at main dff6002d): the dialled link is
a link of its own, so the scheduler's Dispatch and Result, the intake hold,
and status's sensor section (its lock wait, its timeouts, its drop counts,
its unreachable timer) are the intake link's, which no record crosses. The
legs read only what the dialled link's records reach: the stores, the
detector, the alarms the link raises, the audit and health streams, the
forwarded messages, and SER and Syslog collection.

Linux and root only. Used by no product code.
"""

import contextlib
import datetime
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(HERE, "..", "slice"))

import harness  # noqa: E402
import rig_netns  # noqa: E402
import rig_node  # noqa: E402
import rig_rehearsal  # noqa: E402
import slicerun  # noqa: E402

BIN = os.environ.get("OTSEC_RIG_BIN", "")  # otsec, otsec-collector, slicehelper, rignode, c13peer
NODE_BIN = os.environ.get("OTSEC_RIG_NODE_BIN", "")  # the test-built node
SENSOR_ID = "5d6f0c1a-7b2e-4c3d-9a4f-6e8b0d2c4f61"  # c13_source's: every committed record names it
SENSOR_PORT = 4790
DEVICE = "127.0.0.2"  # the SEL-751 asset's Syslog sender address (slicehelper)
RUNS = os.path.join(HERE, "c13peer", "testdata", "runs-0.3.json")
EVERY = 60  # the slice's SER schedule, MinIntervalSeconds


def why_not():
    """Why a rehearsal can't run here, or ''."""
    why = rig_netns.why_not()
    if not why and not (BIN and NODE_BIN):
        why = "OTSEC_RIG_BIN and OTSEC_RIG_NODE_BIN must name the binaries the job built"
    if not why and not shutil.which("go"):
        why = "go is not on PATH, to read the node binary's build settings (G1, G2)"
    return why


def exe(name):
    return os.path.join(BIN, name)


def now_utc():
    return datetime.datetime.now(datetime.timezone.utc)


def parse_utc(s):
    """An RFC 3339 UTC time with up to nanoseconds, to a datetime."""
    s = s.rstrip("Z")
    head, _, frac = s.partition(".")
    t = datetime.datetime.strptime(head, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    return t + datetime.timedelta(microseconds=int((frac + "000000")[:6])) if frac else t


# Runs files the source offers, made at run time from the committed one.

def committed_runs():
    with open(RUNS, encoding="utf-8") as f:
        return json.load(f)


def current_only(run):
    """One run, the current and only one, counter 1: so the node sees no
    earlier run, and an alert the flood's labelled case raises is the first
    of its key."""
    return [dict(run, counter=1, current=True)]


def labelled_case():
    """GT-PCAP's dnp3-sa-failed-master as its observations, run 3 of the
    committed runs: the labelled case sent in the middle of the flood. Its
    function record's SA failed, which the baseline-free rule sa-failed
    alerts on before any baseline is acknowledged (netobs.BaselineFree)."""
    run = next(r for r in committed_runs() if r["capture"] == "dnp3-sa-failed-master")
    return [r for r in run["records"] if r["type"] != "heartbeat"]


def two_interfaces(runs):
    """runs with every record's coverage naming mon0 and mon1, and every
    heartbeat counting both, mon1 at 0: the blind leg's two interfaces."""
    out = json.loads(json.dumps(runs))
    for run in out:
        for rec in run["records"]:
            ifs = rec["coverage"]["interfaces"]
            if not any(i["name"] == "mon1" for i in ifs):
                ifs.append(dict(ifs[0], name="mon1"))
            if rec["type"] == "heartbeat":
                rec["interfaces"].append({"carrier": "up", "name": "mon1", "packets": 0})
    return out


# The source.

class Source:
    """c13peer in a namespace: its events, read from its stdout's file, and
    its stdin for the generator's mark and stop lines."""

    def __init__(self, d, name, ns, listen, runs, node_pin, key, extra=()):
        self.events_path = os.path.join(d, name + ".jsonl")
        self.runs_path = os.path.join(d, name + "-runs.json")
        with open(self.runs_path, "w", encoding="utf-8") as f:
            json.dump(runs, f)
        self.argv = [exe("c13peer"), "-listen", listen, "-runs", self.runs_path, "-node-pin", node_pin, "-key", key,
                     "-sensor-id", SENSOR_ID, "-generation", "1", *extra]
        self.ns, self.p = ns, None

    def start(self):
        out = open(self.events_path, "ab")
        with rig_netns.in_ns(self.ns):
            self.p = subprocess.Popen(self.argv, stdin=subprocess.PIPE, stdout=out, stderr=subprocess.STDOUT)
        assert harness.wait_for(lambda: self.events("ready"), 10), "c13peer did not start: " + self.text()
        return self

    def text(self):
        with open(self.events_path, "rb") as f:
            return f.read().decode("utf-8", "replace")

    def events(self, kind=None):
        out = []
        for line in self.text().splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if kind is None or e.get("event") == kind:
                out.append(e)
        return out

    def send(self, line):
        self.p.stdin.write(line.encode() + b"\n")
        self.p.stdin.flush()

    def stop(self):
        if self.p and self.p.poll() is None:
            with contextlib.suppress(OSError):
                self.p.stdin.close()
            try:
                self.p.wait(10)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait(10)


def sensor_key(d):
    """The source's key file and its pin, made before the node starts: one
    start of c13peer that prints its pin, then stops."""
    key = os.path.join(d, "sensor.key")
    p = subprocess.Popen([exe("c13peer"), "-key", key, "-runs", RUNS, "-listen", "127.0.0.1:0"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    line = p.stdout.readline()
    p.stdin.close()
    p.wait(10)
    return key, json.loads(line)["pin"]


# The slice with the test-built node.

class RigSlice(slicerun.Slice):
    """The slice, its node the test-built one. Slice.start calls
    start_receiver right after slicehelper's setup and before the collector
    and the node start, so ready() runs there, once."""

    def __init__(self, d, ready):
        super().__init__(d, bin_dir=BIN)
        self.ready, self.readied = ready, False
        self.spec_path = os.path.join(d, "rig-node.json")

    def start_receiver(self):
        if not self.readied:
            self.readied = True
            self.ready(self)
        return super().start_receiver()

    def spawn(self, name, argv, env=None):
        if name == "node" and argv[:2] == [self.exe("otsec"), "node"]:
            argv = [NODE_BIN, "-test.run", "^TestRigNode$", "-test.v", "-test.timeout", "0"]
            env = dict(os.environ if env is None else env, OTSEC_RIG_NODE=self.spec_path)
        return super().spawn(name, argv, env)


class Rehearsal:
    """One run of the rehearsal (the module docstring).

    runs: the source's runs (committed_runs() by default); peer: c13peer's
    extra flags; setup: slicehelper's extra setup flags (small quotas);
    obs_quota and alert_quota: the network classes' quotas; tmpfs_mib: when
    set, the slice's folder, the node's store in it, is a tmpfs of that
    many MiB, a volume a flood can fill (control (4)); sysctls: (namespace,
    key, value), namespace "node" or "sensor", each set once the slice is
    up and before the source starts, so the node's connection to the
    source, made after the enrolment, takes it, and the slice's own do
    not."""

    def __init__(self, tmp, runs=None, peer=(), setup=(), obs_quota=64 << 20, alert_quota=16 << 20, tmpfs_mib=None,
                 sysctls=()):
        self.sysctls = tuple(sysctls)
        self.d = str(tmp)
        self.runs = runs if runs is not None else committed_runs()
        self.peer_args, self.setup_args = tuple(peer), tuple(setup)
        self.obs_quota, self.alert_quota, self.tmpfs_mib = obs_quota, alert_quota, tmpfs_mib
        self.revision = rig_rehearsal.head_revision(REPO)
        self.label = rig_rehearsal.label(NODE_BIN, self.revision)
        self.stack = contextlib.ExitStack()
        self.syslog_sent = []
        self.source = None
        self.held_seen = set()

    def __enter__(self):
        try:
            return self._start()
        except BaseException:
            self.__exit__()
            raise

    def _start(self):
        self.rig = self.stack.enter_context(rig_netns.Rig())
        self.node = self.stack.enter_context(rig_node.NodeNamespace(self.rig))
        self.key, self.sensor_pin = sensor_key(self.d)
        slice_dir = os.path.join(self.d, "slice")
        if self.tmpfs_mib:
            os.makedirs(slice_dir)
            rig_netns.sh("mount", "-t", "tmpfs", "-o", f"size={self.tmpfs_mib}m,mode=0700", "tmpfs", slice_dir)
            self.stack.callback(subprocess.run, ["umount", "-l", slice_dir], capture_output=True)
        self.slice = RigSlice(slice_dir, self.ready)
        self.stack.callback(self.slice.stop)
        with self.node.inside():
            self.udp, self.tcp = harness.free_port(udp=True), harness.free_port()
            self.slice.start(setup_extra=("-syslog-udp", str(self.udp), "-syslog-tcp", str(self.tcp), *self.setup_args))
        self.started = time.monotonic()
        stop = threading.Event()
        watcher = threading.Thread(target=self._watch_held, args=(stop,), daemon=True)
        watcher.start()
        self.stack.callback(watcher.join)
        self.stack.callback(stop.set)
        print(f"REHEARSAL {self.label}")
        for ns, key, value in self.sysctls:
            rig_netns.sysctl({"node": self.node.name, "sensor": self.rig.sensor_ns}[ns], key, value)
        self.source = Source(self.d, "sensor-a", self.rig.sensor_ns, f"{rig_node.SENSOR_ADDR}:{SENSOR_PORT}", self.runs,
                             self.link_pin, self.key, self.peer_args).start()
        self.stack.callback(self.source.stop)
        self.enrol()
        return self

    def __exit__(self, *exc):
        self.stack.close()

    def ready(self, s):
        """After slicehelper's setup: rignode's setup, and the rig's file."""
        out = subprocess.run([exe("rignode"), "setup", "-layout", os.path.join(s.root, "layout.json"), "-sensor-id",
                              SENSOR_ID, "-node-addr", rig_node.NODE_ADDR, "-obs-quota", str(self.obs_quota),
                              "-alert-quota", str(self.alert_quota)], capture_output=True, text=True)
        assert out.returncode == 0, "rignode setup: " + out.stderr
        self.link_pin = json.loads(out.stdout)["link_pin"]
        with open(s.spec_path, "w", encoding="utf-8") as f:
            json.dump({"config": s.layout["node_config"], "sensor_address": f"{rig_node.SENSOR_ADDR}:{SENSOR_PORT}",
                       "sensor_spki": self.sensor_pin, "revision": self.revision}, f)

    def request(self, kind, name, reason, generation="1"):
        """An administrator-signed sensor request left in admin_dir."""
        argv = [exe("rignode"), "request", "-layout", os.path.join(self.slice.root, "layout.json"), "-kind", kind,
                "-name", name, "-sensor-id", SENSOR_ID, "-generation", generation, "-sensor-pin", self.sensor_pin,
                "-reason", reason]
        if kind == "enrol":
            argv += ["-sensor-addr", f"{rig_node.SENSOR_ADDR}:{SENSOR_PORT}", "-node-pin", self.link_pin,
                     "-node-addr", rig_node.NODE_ADDR]
        out = subprocess.run(argv, capture_output=True, text=True)
        assert out.returncode == 0, f"rignode request {kind}: {out.stderr}"
        return json.loads(out.stdout)

    def node_part(self, file):
        for a in self.status().get("admin_requests") or []:
            if a.get("file") == file:
                return a.get("state", ""), a.get("node_part", "")
        return "", ""

    def enrol(self):
        """The enrolment through the relay and the collector, then the
        source's first hello."""
        f = self.request("enrol", "rig-enrol-1", "new")["file"]
        ok = harness.wait_for(lambda: self.node_part(f) == ("accepted", "done"), 90, step=1.0)
        assert ok, f"the enrolment was not acted on: {self.node_part(f)}; alarms {self.alarm_codes()}\n{self.node_log()}"
        assert harness.wait_for(lambda: self.source.events("hello"), 120, step=1.0), \
            f"the node never reached the source's hello: {self.source.text()[-3000:]}\n{self.node_log()}"
        self.enrolled = time.monotonic()

    HELD = "held its step past"

    def _watch_held(self, stop):
        """Every status write that shows an admin request's part pending
        because the hand-off held the manager's step past its bound, by the
        file and the write's time."""
        while not stop.wait(0.5):
            st = self.status()
            for a in st.get("admin_requests") or []:
                if self.HELD in (a.get("detail") or ""):
                    self.held_seen.add((a.get("file"), st.get("written")))

    def held(self):
        """How many status writes showed the hand-off's wait past 5 s."""
        return len(self.held_seen)

    # Readers.

    def status(self):
        try:
            with open(os.path.join(self.slice.layout["store_dir"], "status.json"), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def alarms(self, since=None):
        out = self.status().get("alarms") or []
        return [a for a in out if since is None or parse_utc(a["at"]) >= since]

    def alarm_codes(self, since=None):
        return sorted({a["code"] for a in self.alarms(since)})

    def audit(self):
        """The node's audit records, read from its audit database read-only
        while it runs (as test_slice_admin_relay_e2e.py reads it): the
        slice's forward target carries no audit (audit: false)."""
        path = os.path.join(self.slice.layout["store_dir"], "audit.db")
        try:
            db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            try:
                return [json.loads(ev) for (ev,) in db.execute("SELECT event FROM events WHERE stream = 'audit' ORDER BY seq")]
            finally:
                db.close()
        except sqlite3.Error as e:
            print(f"rig: the audit database was not read: {e}")
            return []

    def _network(self, query, args=()):
        """query's rows in the node's network database, read read-only
        while the node runs; None when it can't be read."""
        path = os.path.join(self.slice.layout["store_dir"], "network.db")
        try:
            db = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=1)
            try:
                return db.execute(query, args).fetchall()
            finally:
                db.close()
        except sqlite3.Error:
            return None

    def class_bytes(self, cls="network-observation"):
        """The bytes the node's store counts for cls in the network
        database: its class_bytes row, the count the quota check reads."""
        rows = self._network("SELECT bytes FROM class_bytes WHERE class = ?", (cls,))
        return None if rows is None else (rows[0][0] if rows else 0)

    def network_rows(self, after_id):
        """The network database's events after row id after_id, in order:
        [(id, stream, seq, committed_at, event text)], or None. With
        after_id None, the last row id alone, as an int."""
        if after_id is None:
            rows = self._network("SELECT COALESCE(MAX(id), 0) FROM events")
            return None if rows is None else rows[0][0]
        rows = self._network("SELECT id, stream, seq, committed_at, event FROM events WHERE id > ? ORDER BY id LIMIT 5000",
                             (after_id,))
        return None if rows is None else [(i, s, q, c, e.decode("utf-8", "replace") if isinstance(e, bytes) else str(e))
                                          for i, s, q, c, e in rows]

    def observation_head(self):
        """The observation stream's last committed seq, or None."""
        rows = self._network("SELECT MAX(seq) FROM events WHERE stream = ?", ("network-observation/" + SENSOR_ID,))
        return None if not rows else rows[0][0]

    def node_link(self):
        """The node's TCP states toward the source's address and port, read
        in the node's namespace (ss): [] once it holds no connection."""
        with self.node.inside():
            out = subprocess.run(["ss", "-tanH", "dst", f"{rig_node.SENSOR_ADDR}:{SENSOR_PORT}"],
                                 capture_output=True, text=True).stdout
        return [ln.split()[0] for ln in out.splitlines() if ln.strip()]

    def node_socks(self):
        """The node's connections toward the source, read in its namespace
        with their memory and timers (ss -tanmi): parse_ss's sockets."""
        with self.node.inside():
            out = subprocess.run(["ss", "-tanmiH", "dst", f"{rig_node.SENSOR_ADDR}:{SENSOR_PORT}"],
                                 capture_output=True, text=True).stdout
        return parse_ss(out)

    def node_log(self, tail=4000):
        return self.slice.text("node")[-tail:]

    def forwarded(self):
        """Every message the receiver acknowledged, parsed: {kind, htype,
        rcv, hd, audit, raw}."""
        out = []
        for m in self.slice.received():
            t = m.decode("utf-8", "replace")
            d = {"raw": t, "htype": _param(t, "htype"), "rcv": _param(t, "rcv"),
                 "hd": dict(kv.split("=", 1) for kv in re.findall(r'hd="([^"]*)"', t)), "audit": None}
            if " AUDIT [" in t:
                body = t[t.index("] ", t.index(" AUDIT [")) + 2:]
                with contextlib.suppress(ValueError):
                    d["audit"] = json.loads(body)
            out.append(d)
        return out

    def send_syslog(self, tag):
        """One message over UDP and one over TCP from the device's address,
        inside the node's namespace; kept for the pass condition."""
        with self.node.inside():
            u = f"<13>otsec-rig r2a udp {tag}".encode()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind((DEVICE, 0))
                s.sendto(u, ("127.0.0.1", self.udp))
            t = f"<13>otsec-rig r2a tcp {tag}".encode()
            with socket.create_connection(("127.0.0.1", self.tcp), timeout=10, source_address=(DEVICE, 0)) as s:
                s.sendall(str(len(t)).encode() + b" " + t)
        self.syslog_sent += [u, t]

    def run_until(self, pred, limit, every=15.0):
        """Waits until pred() holds or limit seconds pass, sending a Syslog
        pair every `every` seconds meanwhile. Returns whether pred held."""
        end, nxt = time.monotonic() + limit, 0.0
        while time.monotonic() < end:
            if time.monotonic() >= nxt:
                self.send_syslog(f"{time.time_ns()}")
                nxt = time.monotonic() + every
            if pred():
                return True
            time.sleep(1.0)
        return False

    def run_for(self, seconds, every=15.0):
        self.run_until(lambda: False, seconds, every)

    def absolute(self, since, settle=EVERY + 30):
        """Section 1.9 item 8's pass conditions, absolute (D6's B7), over
        the leg from since (a UTC datetime): {name: (passed, what was
        measured)}. It waits up to settle seconds for the last run's report
        and the Syslog sent to be forwarded first."""
        sent = list(self.syslog_sent)
        harness.wait_for(lambda: all(any(m in r for r in self.slice.received()) for m in sent), settle, step=1.0)
        msgs = self.forwarded()
        runs = sorted(parse_utc(m["rcv"]) for m in msgs if m["htype"] == "collection.run" and m["rcv"]
                      and parse_utc(m["rcv"]) >= since)
        missed = [m for m in msgs if m["htype"] == "collection.missed" and m["rcv"] and parse_utc(m["rcv"]) >= since]
        gaps = [(b - a).total_seconds() for a, b in zip(runs, runs[1:])]
        span = (now_utc() - since).total_seconds()
        want = int(span // EVERY) - 1
        collection = [f"{a['code']} ({a.get('database', '')})" for a in self.alarms(since)
                      if a["code"].startswith("collection-")
                      or a["code"].startswith("store-") and not (a.get("database") or "").startswith("network")]
        received = self.slice.received()
        lost = [m for m in sent if not any(m in r for r in received)]
        refused = {}
        for a in self.audit():
            if a.get("action") == "sensor.link_refused" and parse_utc(a["time"]["utc"]) >= since:
                k = f"{(a.get('sensor') or {}).get('generation', '')}:{a.get('reason_code', '')}"
                refused[k] = refused.get(k, 0) + 1
        sensor = self.status().get("sensor") or {}
        return {
            "scheduled runs stored, none missed": (len(runs) >= want and not missed and all(g <= EVERY * 1.5 for g in gaps),
                                                   f"{len(runs)} collection.run reports in {span:.0f} s (want at least {want}), "
                                                   f"largest gap {max(gaps, default=0):.0f} s, {len(missed)} collection.missed"),
            "no collection alarm": (not collection, f"{collection}"),
            "Syslog received equals sent": (not lost, f"{len(sent) - len(lost)} of {len(sent)} forwarded"),
            "health events below the ceiling": (sensor.get("health_held", 0) == 0, f"health_held {sensor.get('health_held', 0)}"),
            "sensor.link_refused within the cap": (all(v <= 1 for v in refused.values()),
                                                   f"records by generation:reason {refused}"),
        }


def parse_ss(text):
    """ss -tanmiH's sockets, in order: [{"state", "recv_q", "send_q",
    "local"}, with each skmem field (w, the queued bytes' memory; tb, the
    send buffer; ...) and lastrcv, lastsnd and lastack (ms) as ints]. A
    line that starts with a state begins a socket; the indented line after
    it holds its skmem and -i fields."""
    socks = []
    for line in text.splitlines():
        if not line.strip():
            continue
        rest = line
        if not line[0].isspace():
            f = line.split()
            socks.append({"state": f[0], "recv_q": int(f[1]), "send_q": int(f[2]), "local": f[3]})
            rest = " ".join(f[5:])
        if socks:
            m = re.search(r"skmem:\(([^)]*)\)", rest)
            if m:
                socks[-1].update({k: int(v) for k, v in re.findall(r"([a-z]+)(\d+)", m.group(1))})
            socks[-1].update({k: int(v) for k, v in re.findall(r"\b(lastrcv|lastsnd|lastack):(\d+)", rest)})
    return socks


def write_waits(s):
    """Whether socket s (parse_ss) is open with a write of the node's
    waiting for room: its queued bytes' memory at or above its send buffer
    (skmem w >= tb, the kernel's own condition for a write to wait), bytes
    the end has not taken (Send-Q), and bytes received that the node has
    not read (Recv-Q)."""
    return s["state"] == "ESTAB" and "w" in s and "tb" in s and s["w"] >= s["tb"] and s["send_q"] > 0 and s["recv_q"] > 0


def write_held(samples, n=5):
    """Whether the node's write is held, over the last n samples of one
    connection (parse_ss sockets, taken 0.5 s apart): each write_waits,
    Send-Q unchanged (the node wrote nothing more) and Recv-Q never falling
    (the node read nothing). A node waiting in its read has Recv-Q 0, and
    one that reads lets it fall."""
    last = samples[-n:]
    return (len(last) == n and all(write_waits(s) for s in last) and len({s["send_q"] for s in last}) == 1
            and all(a["recv_q"] <= b["recv_q"] for a, b in zip(last, last[1:])))


def _param(text, name):
    m = re.search(rf' {name}="([^"]*)"', text)
    return m.group(1) if m else ""


def report(name, conds):
    """Prints each condition, and returns the ones that failed."""
    bad = []
    for k, (ok, what) in conds.items():
        print(f"{'PASS' if ok else 'FAIL'} {name}: {k}: {what}")
        if not ok:
            bad.append(f"{k}: {what}")
    return bad
