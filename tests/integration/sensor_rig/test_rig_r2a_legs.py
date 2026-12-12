"""R2a's legs on the test-built node, over the real link (D6, brief
P4-4-SB-R2a; docs/phase4/D5-sensor-node.md section 1.9 item 8; F-027's
"Still owed"). A rehearsal that closes nothing: each leg runs again on
PR 8's head (D4-140 items 1.2 and 1.3).

Each leg is one Rehearsal (rig_r2a.py): the slice in the node's namespace
with small platform and audit quotas, SER collected from the simulator on
its 60 s schedule, Syslog sent over UDP and TCP every 15 s, and c13peer as
the sensor, enrolled through the relay and the collector. Each checks
section 1.9 item 8's absolute pass conditions (Rehearsal.absolute) and its
own:

  (a) 8a-flood: flow starts at the link's full rate, each citing eight
      full-size frames, half to an asset's
      address (the slice asset's Syslog sender, 127.0.0.2: a collection
      endpoint must be loopback, D2-10) and half between addresses no
      asset holds, from the first hello, with GT-PCAP's
      dnp3-sa-failed-master case in the middle of a flood of at least twice
      the time the observation class took to fill (store.network-full):
      the case is sent at the first Tick's prune at least 60 s after the
      fill, M s after the first hello, and the flood runs M s more (the
      node prunes confirmed observations above 0.8 of the quota at each
      Tick, and a full class drops records as class-full until then). The
      case's records are the next the source sends after the mark, and the
      link's buffers are 64 KiB (FLOOD_BUFFERS), so a few of the flood's
      records are ahead of them, not the class's room. The
      case's responder is the same asset's address, so its records draw
      nothing from the unresolved budget, which the flood's unresolved
      half keeps empty. Its sa-failed alert is stored and forwarded, its
      latency is the alert's rcv less the case's send, on the runner's one
      clock, and when that latency is above 60 s, network-detector-lag
      stood (F3, section 1.9 item 3). The class's byte count, sampled
      throughout, never passes its quota. The node's store is a tmpfs, a
      volume the flood would take without the class's quota (control (4)).
  (b) 8b-cut-stall: a kill of the connection tried every 5 s for 10
      minutes; the link stalled; every packet dropped (D4-136 item 3.2);
      then a peer at the enrolled address that accepts TCP and never
      completes TLS. The node serves the link again after each, and its
      dials stay bounded. (b)'s and (h)'s dial bounds come from a back-off
      that never resets here, since no serve function returns a ConnEnd;
      at PR 8's head the same legs measure the reset and the redial floor,
      which is a different thing (D5's N2 on #879).
  (c) 8c-blind: heartbeats every 10 s whose packets rise (the leg's
      control: no sensor-blind), then flat on mon0 (sensor-blind, naming
      mon0 and not mon1), then flat on both.
  (f) 8f-skew: the source's sensor_utc and its records' times 10 s ahead,
      across 20 scheduled runs. The offset reaches the node: sensor-clock-
      skew is raised at the first hello, its E within 2 s of -10 s, read
      from status's alarms without the leg's since (the enrolment waits
      for that hello). Its control runs first: the same source at offset
      0 for 180 s raises none. Not exercised here: (f)'s purpose on the
      node, the runs' ties refused under the skew (section 1.5;
      standingLocked), since the scheduler's Dispatch and Result use the
      intake link, which holds no runs. That half is owed at PR 8's head.
  (h) 8h-close-loop: a source that closes cleanly after every hello: the
      node's dials stay within 10 a minute. Then a source with another key
      at the enrolled address, whose every dial the dialer refuses as
      peer_key, so the sensor.link_refused cap is exercised (control (3)).
  sl-t10/revoke-close-unread (D4-136 item 3.4): an end that stops reading
      while the node writes to it, until the node's write is held: its
      queued bytes at or above its send buffer, its unsent bytes steady and
      its received bytes unread (rig_r2a.write_held). The source keeps the
      kernel's receive buffer, from a tcp_rmem of 16 KiB in its namespace,
      and the node's namespace has a tcp_wmem of 8 KiB, so the node's acks
      fill its buffer in about a minute (SMALL_BUFFERS). Its control: the
      first held write, with no revocation, ends only at the write's own
      30 s, the node closing it. On the second, the revocation is written
      at once: the node's revocation fast path closes the connection before
      the write's deadline, the act follows through the relay, and the
      node dials nothing after. The close is read every 0.05 s. It crosses
      the act hand-off, so G2 marks it not-counted on the test-built node.

The controls (long-r2a-controls, rig_control.py): (4) the observation
class's quota check removed, on (a); (3) the time cap removed, on (h); and
(h)'s own, no back-off between dials, which stands in for control (5)
here (D1 on #879, 7305809109).

Owed at PR 8's head, not run here (D1's rulings on #879, 7305809109):
(a)'s F4 half and control (2), since on the test-built node the
scheduler's calls take the intake link's lock, which no record crosses
(sensorrig.go: the dialled link is a link of its own), so a zero there is
true by construction; (f)'s tie half, the runs' ties refused under the
skew, for the same reason; (g), since main's node runs one sensor
(D5-sensor-node.md section 1.2), and F-027 does not close on a
conditional leg; and control (5), the redial floor removed, since no
serve function on main returns a sensorlink.ConnEnd, so the dialer never
reaches the floor (nor resets its back-off). The rig's half of (g), the
second sensor's namespace and link, is test_rig_r2a_selftest.py's. And
control (1), the ceiling removed, in a leg that binds the ceiling (D4-144
item 5.3): on (a) and (b) health_held stays 0, since the pool bounds the
sensor's events, so removing the ceiling changes nothing these legs see.

Linux and root; OTSEC_RIG_REQUIRED=1 turns a leg that can't run into a
failure. Evidence class: CI-Linux, simulated, under G1's label.
"""

import json
import os
import re
import subprocess
import threading
import time

import pytest

import rig_node
import rig_r2a
import rig_rehearsal

REQUIRED = os.environ.get("OTSEC_RIG_REQUIRED") == "1"
# Small platform and audit quotas (section 1.9 item 8). The platform quota
# is above the floor C + S for one 60 s schedule and outage_hours 1:
# 491,520 + 200,704 bytes (sensorceiling.go, PlatformFloor).
QUOTAS = ("-quota", "platform=2097152,audit=4194304")
# 8 MiB. The node prunes the class back to 0.8 of its quota at each Tick
# (60 s), so the class fills again only when the flood adds more than a
# fifth of the quota between Ticks. Measured: about 9 MB in the flood's
# first minute, then about 2 MB a minute; so at 16, 32 and 64 MiB the class
# never filled in 600 s (jobs 142542257321, 142512428622, 142500975609), and
# at 8 MiB it filled 105 s after the first hello, three runs of three, and
# came back to its quota every minute (jobs 142526034120, 142526034061,
# 142526033939).
OBS_QUOTA = int(os.environ.get("OTSEC_R2A_OBS_QUOTA", str(8 << 20)))
SETTLE = 60  # seconds after the fill before the case waits for a prune
# "fill" is D1's B2 (i) on #879: one run with the case marked at the first
# prune after the fill, as at 06b16fd2 (job 142526033939), measuring where
# a missed alert is lost; it ends as an UNKNOWN, never a pass. a6-sensor-
# rig.yml's dispatch input r2a_case sets it for the 8a_flood job alone.
CASE = os.environ.get("OTSEC_R2A_CASE") or "settled"
FULL_NEAR = 16 << 10  # within this of its quota the class takes no flood record (about 14 KB)
PRUNE_TARGET = 0.8  # Runtime's PruneTarget: the class is pruned back to this share of its quota
# (a)'s store is a tmpfs of this many MiB: a volume the flood takes when the
# observation class's quota check is removed (control (4)), and that the
# class's quota keeps it from otherwise.
TMPFS_MIB = int(os.environ.get("OTSEC_R2A_TMPFS_MIB", "192"))
FILL_LIMIT = 600  # seconds the flood is given to fill the class
# (a)'s link: the source's send buffer and the node's receive buffer at 64
# KiB in their namespaces, so that a few of the flood's records are on the
# link at once, and its backlog waits at the source, where the mark's
# records go ahead of it (c13peer's gen.go). The node stores a link's
# records in order (Link.commitOne), so what is ahead of the case is what
# fills the class before the case's record: with the kernel's own buffers,
# autotuned, the record was stored 18.7 to 20.2 s after the mark, and in 2
# of 19 runs it was not (D5 on #887, 7320985196). Stopping the flood at the
# mark stops only records behind the case.
FLOOD_BUFFERS = (("sensor", "net.ipv4.tcp_wmem", "4096 65536 65536"), ("node", "net.ipv4.tcp_rmem", "4096 65536 65536"))


class ClassSampler:
    """Samples the observation class's byte count every half second while
    a leg runs (Rehearsal.class_bytes), timed from t0 (monotonic): its
    largest value and each minute's. Once watch is set (at the mark), it
    also reads each event the network database commits after that, in row
    order, and notes the first whose netobs is of kind function, which
    only the labelled case has (case: its stream, seq, when it was seen,
    its committed_at, and the class's byte count sampled in the same half
    second); sample is the first observation event's text it read."""

    def __init__(self, r, t0):
        self.r, self.t0, self.samples, self.stop = r, t0, [], threading.Event()
        self.watch, self.last_id, self.case, self.sample = threading.Event(), None, None, None
        self.rows, self.unparsed = 0, 0
        self.t = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        while not self.stop.wait(0.5):
            n = self.r.class_bytes()
            if n is not None:
                self.samples.append((time.monotonic() - self.t0, n))
            if self.watch.is_set():
                self._read(n)

    def _read(self, n):
        if self.last_id is None:
            self.last_id = self.r.network_rows(None)
            return
        for rid, stream, seq, committed, text in self.r.network_rows(self.last_id) or []:
            self.last_id, self.rows = rid, self.rows + 1
            try:
                kind = (json.loads(text).get("netobs") or {}).get("kind")
            except ValueError:
                self.unparsed += 1
                continue
            if kind and self.sample is None:
                self.sample = text[:200]
            if kind == "function" and self.case is None:
                self.case = {"stream": stream, "seq": seq, "at": time.monotonic(), "committed_at": committed,
                             "class_bytes": n}

    def __enter__(self):
        self.t.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.t.join()

    def most(self):
        return max((n for _, n in self.samples), default=None)

    def minutes(self):
        out = {}
        for at, n in self.samples:
            out[int(at // 60)] = max(out.get(int(at // 60), 0), n)
        return [out[k] for k in sorted(out)]


@pytest.fixture(autouse=True)
def need_rig():
    why = rig_r2a.why_not()
    if why and REQUIRED:
        pytest.fail(f"OTSEC_RIG_REQUIRED=1, and {why}")
    if why:
        pytest.skip(why)


def leg(request, name):
    line = rig_rehearsal.record(request.node.name, name, rig_r2a.NODE_BIN, rig_rehearsal.head_revision(rig_r2a.REPO))
    print(f"LEG {name}: {rig_rehearsal.LEGS[name]}; {line['label']}; not-counted: {line['not_counted']}")


def finish(name, conds, r=None):
    if r is not None:
        print(f"MEASURED {name}: the hand-off held the manager's step past 5 s in {r.held()} status writes")
    bad = rig_r2a.report(name, conds)
    assert not bad, "LEG-CONDITION " + name + ": " + "; ".join(bad)


def faults(tmp_path, **f):
    p = tmp_path / "faults.json"
    p.write_text(json.dumps(f))
    return str(p)


def dnp3_udp():
    return next(r for r in rig_r2a.committed_runs() if r["capture"] == "dnp3-udp")


def accepts_per_minute(source):
    """The most connections the source accepted in any 60 s from an accept:
    a sliding window, linear in the accepts. (h)'s no-backoff control makes
    some 10^5 of them, and counted pairwise its mutant run took 28 minutes
    against the unmutated run's 10 (job 142500975239)."""
    ts = sorted(rig_r2a.parse_utc(e["at"]).timestamp() for e in source.events("accept"))
    most, hi = 0, 0
    for lo, t in enumerate(ts):
        while hi < len(ts) and ts[hi] < t + 60:
            hi += 1
        most = max(most, hi - lo)
    return most


def acked_after(source, t):
    """Whether the source got an ack after t (a UTC datetime)."""
    return any(rig_r2a.parse_utc(e["at"]) > t for e in source.events("ack"))


def test_8a_flood(tmp_path, request):
    leg(request, "8a-flood")
    lab = tmp_path / "labelled.json"
    # The case's responder is the slice asset's address, as the flood's
    # resolved half is, so it draws nothing from the unresolved budget.
    lab.write_text(json.dumps([dict(rec, ip=dict(rec["ip"], dst=rig_r2a.DEVICE)) for rec in rig_r2a.labelled_case()]))
    with rig_r2a.Rehearsal(tmp_path, runs=rig_r2a.current_only(dnp3_udp()), setup=QUOTAS, obs_quota=OBS_QUOTA,
                           tmpfs_mib=TMPFS_MIB, sysctls=FLOOD_BUFFERS,
                           peer=("-flood", "-flood-frames", "8", "-resolved-dst", rig_r2a.DEVICE, "-heartbeat-every", "10s",
                                 "-labelled", str(lab))) as r:
        since = rig_r2a.now_utc()
        start = r.enrolled  # the flood begins at the first hello on the current run
        sampler = ClassSampler(r, start).__enter__()
        r.stack.callback(sampler.__exit__)
        # A sensor database's store alarm is a health event, not a status
        # alarm (Runtime.storeAlarm): the class's fill is store.network-full,
        # forwarded.
        full_events = lambda: [m for m in r.forwarded() if m["htype"] == "store.network-full"
                               and m["hd"].get("class") == "network-observation"]
        full = r.run_until(lambda: bool(full_events()), FILL_LIMIT)
        fill = time.monotonic() - start
        pruned = marked = marked_utc = None
        middle = fill
        if full:
            # From its fill the class drops records as class-full until the
            # next Tick's prune takes it back to 0.8 of its quota, and in the
            # flood's first minutes it takes that fifth back within seconds:
            # in one run of three at 8 MiB the case, marked at the first
            # prune after the fill, raised no alert (job 142526033939). So
            # the case is marked at the first prune at least SETTLE s after
            # the fill, at `middle`, and the flood runs as long again after
            # it: the case is in the middle of a flood of at least twice the
            # fill time.
            assert CASE in ("settled", "fill"), CASE
            if CASE == "settled":
                r.run_for(SETTLE)
            at_target = lambda n: n is not None and n <= PRUNE_TARGET * OBS_QUOTA
            back = r.run_until(lambda: at_target(r.class_bytes()), 75)
            middle = time.monotonic() - start
            pruned = middle - fill if back else None
            sampler.watch.set()
            time.sleep(1.5)  # the watch's first read: the row id it reads after
            marked, marked_utc = time.monotonic(), rig_r2a.now_utc()
            r.source.send("mark")
            r.run_for(middle)
        # A class that never filled has no middle: no case is sent, and the
        # leg fails on its fill condition below.
        r.source.send("stop")
        made = r.source.events("labelled-made")
        fn_seq = made[0]["first_seq"] + next(i for i, rec in enumerate(rig_r2a.labelled_case()) if rec.get("kind") == "function") \
            if made else None
        alert = lambda: [m for m in r.forwarded() if m["htype"] == "netobs.alert" and m["hd"].get("rule") == "sa-failed"]
        if full:
            r.run_until(lambda: alert(), 1200)
        sent = [e for e in r.source.events("labelled-sent") if e.get("seq") == fn_seq]
        alerts = alert()
        latency = (rig_r2a.parse_utc(alerts[0]["rcv"]) - rig_r2a.parse_utc(sent[0]["at"])).total_seconds() \
            if alerts and sent else None
        lag = [a for a in r.alarms(since) if a["code"] == "network-detector-lag"]
        lag_before = alerts and any(rig_r2a.parse_utc(a["at"]) <= rig_r2a.parse_utc(alerts[0]["rcv"]) for a in lag)
        acks = r.source.events("ack")
        detector = (r.status().get("sensor") or {}).get("detector") or {}
        conds = r.absolute(since)
        made_total = r.source.events("flood-stopped")
        full_alarms = full_events()
        htypes = sorted({m["htype"] for m in r.forwarded() if m["htype"]})
        codes = r.alarm_codes(since)
        dbs = {n: os.path.getsize(os.path.join(r.slice.layout["store_dir"], n))
               for n in os.listdir(r.slice.layout["store_dir"]) if n.startswith("network")}
        elapsed = time.monotonic() - start
        volume = subprocess.run(["df", "-B1", "--output=used,size", os.path.join(r.d, "slice")],
                                capture_output=True, text=True).stdout.split()[-2:]
        head = r.observation_head()
        nf_status = [a["at"] for a in r.alarms(since) if a["code"] == "network-full"]
        sampler.__exit__()
        most, minutes = sampler.most(), sampler.minutes()
        # Around the case's send: the class's samples from the mark for 30 s.
        m0 = marked - start if marked else None
        near = [n for at, n in sampler.samples if m0 is not None and m0 <= at <= m0 + 30]
        full_near = sum(1 for n in near if n > OBS_QUOTA - FULL_NEAR)
        stored = round(sampler.case["at"] - marked, 1) if sampler.case and marked else None
        # After the fill, the share of samples with the class within 16 KiB
        # of its quota, where a flood record (about 14 KB) no longer fits.
        after = [n for at, n in sampler.samples if at >= fill]
        at_quota = sum(1 for n in after if n > OBS_QUOTA - (16 << 10)) / len(after) if after else None
    print(f"MEASURED {r.label}: the observation class (quota {OBS_QUOTA} bytes) filled {fill:.0f} s after the first hello "
          f"(store.network-full {full}, forwarded {len(full_alarms)} times); flood stopped after {made_total[0]['made'] if made_total else '?'} "
          f"records made; highest ack seq {max((e.get('seq', 0) for e in acks), default=0)}; detector took "
          f"{detector.get('through')} ({elapsed:.0f} s from the first hello); the store's volume used {volume[0] if volume else '?'} of "
          f"{volume[1] if volume else '?'} bytes; the labelled case's function at seq {fn_seq}, its sa-failed alert's latency "
          f"{latency if latency is None else round(latency, 3)} s on the runner's clock; network-detector-lag raised "
          f"{len(lag)} times, before the alert: {bool(lag_before)}; health types forwarded {htypes}; status alarms {codes}; "
          f"the network database's files {dbs}; the class's byte count at most {most} in {len(sampler.samples)} samples, "
          f"each minute's most {minutes}; after the fill, the class within 16 KiB of its quota in "
          f"{at_quota if at_quota is None else round(100 * at_quota)}% of the samples; the class back at its prune target "
          f"and the case marked {pruned if pruned is None else round(pruned, 1)} s after the fill (None: not within "
          f"{SETTLE + 75} s), {middle:.0f} s after the first hello")
    nf_forwarded = [m["rcv"] for m in full_alarms]
    if alerts:
        verdict = "no loss: the alert was stored and forwarded"
    elif sampler.case:
        verdict = ("DETECTOR-SIDE: the case's function record was stored, and no alert came; "
                   f"refused by the detector {detector.get('observations_refused_by')}, not judged {detector.get('not_judged')}")
    elif made:
        verdict = ("STORE-SIDE: the case's function record never reached the network database"
                   + (f", with the class within 16 KiB of its quota in {full_near} of the {len(near)} samples of the 30 s "
                      "from the mark" if near else ""))
    else:
        verdict = "no case was made"
    # The margin at the case's store, and its spans on the runner's one
    # clock: the mark to the function record's send, the send to its commit
    # (the store's committed_at), and the commit to the alert's rcv.
    cs = sampler.case or {}
    at_store = cs.get("class_bytes")
    span = lambda a, b: None if a is None or b is None else round(b - a, 3)
    t_mark = marked_utc.timestamp() if marked_utc else None
    t_sent = rig_r2a.parse_utc(sent[0]["at"]).timestamp() if sent else None
    t_commit = cs["committed_at"] / 1e9 if cs.get("committed_at") else None
    t_alert = rig_r2a.parse_utc(alerts[0]["rcv"]).timestamp() if alerts else None
    print(f"MEASURED {r.label}: the case's store: the class's byte count {at_store} of its quota {OBS_QUOTA} "
          f"(room {None if at_store is None else OBS_QUOTA - at_store} bytes), sampled in the half second its function record "
          f"was read stored; the mark's records went ahead of {made[0].get('moved_behind') if made else None} made records "
          f"not yet sent; the mark to the function record's send {span(t_mark, t_sent)} s, the send to its commit "
          f"{span(t_sent, t_commit)} s, the commit to the alert's rcv {span(t_commit, t_alert)} s")
    case_line = (f"MEASURED {r.label}: the case ({CASE}): the class at the mark {near[0] if near else None} bytes, within 16 KiB of "
          f"its quota in {full_near} of {len(near)} samples in the 30 s from it; the case's function record in the network "
          f"database: {sampler.case and {k: v for k, v in sampler.case.items() if k != 'at'}}, {stored} s after the mark "
          f"({sampler.rows} rows read after the mark, {sampler.unparsed} unparsed; the first observation read: "
          f"{sampler.sample!r}); store.network-full forwarded at {nf_forwarded}; status network-full at {nf_status}; "
          f"the detector through {detector.get('through')} of the stream's head {head}, alerts {detector.get('alerts')}, "
          f"not stored {detector.get('alerts_not_stored')}, refused {detector.get('observations_refused')} by "
          f"{detector.get('observations_refused_by')}, not judged {detector.get('not_judged')}, lag {detector.get('lag_s')} s; "
          f"the dialled link's class-full count: not read, since on the test-built node its drop counts reach no status "
          f"or health event (tickSensor reports the intake link's); verdict: {verdict}")
    print(case_line)
    if CASE == "fill":
        # The skip's reason is what pytest shows of a skipped test, so the
        # measurement goes in it.
        pytest.skip(f"UNKNOWN: D1's B2 (i) on #879, the case at the old timing: a measurement, never a pass: {verdict}. "
                    f"{case_line}")
    print("NOT MEASURED here: F4's half of (a), the longest scheduler wait on the link's lock and dispatch_timeouts and "
          "result_timeouts, since the test-built node's scheduler takes the intake link's lock, which no record crosses "
          "(status reads that link). Owed at PR 8's head, with control (2) (D1 on #879).")
    conds["(a) the observation class filled, so the flood ran twice its fill time"] = (
        full, f"filled at {fill:.0f} s, the case at {middle:.0f} s of a {2 * middle:.0f} s flood" if full
        else f"not filled in {fill:.0f} s, so no case was sent")
    conds["(a) the observation class held at most its quota"] = (
        most is not None and most <= OBS_QUOTA, f"at most {most} of {OBS_QUOTA} bytes in {len(sampler.samples)} samples")
    conds["(a) the labelled case's sa-failed alert stored and forwarded"] = (bool(alerts), f"latency {latency} s")
    conds["(a) F3: above 60 s of latency, network-detector-lag stood"] = (
        latency is not None and (latency <= 60 or bool(lag_before)), f"latency {latency} s, lag alarm before it {bool(lag_before)}")
    finish("8a-flood", conds, r)


def test_8b_cut_and_stall(tmp_path, request):
    leg(request, "8b-cut-stall")
    with rig_r2a.Rehearsal(tmp_path, runs=rig_r2a.current_only(dnp3_udp()), setup=QUOTAS,
                           peer=("-flood-rate", "20", "-heartbeat-every", "10s", "-idle", "10m")) as r:
        since = rig_r2a.now_utc()
        kills, end, nxt = 0, time.monotonic() + 600, 0.0

        def kill_due():
            """Every 5 s, the source's end of the connection destroyed in
            the sensor's namespace (ss -K): the node's end gets a reset."""
            nonlocal kills, nxt
            if time.monotonic() >= nxt:
                with rig_r2a.rig_netns.in_ns(r.rig.sensor_ns):
                    p = subprocess.run(["ss", "-K", "dst", rig_node.NODE_ADDR], capture_output=True, text=True)
                kills += p.returncode == 0
                nxt = time.monotonic() + 5
            return time.monotonic() >= end
        r.run_until(kill_due, 620)
        killed = len([e for e in r.source.events("close") if rig_r2a.parse_utc(e["at"]) >= since])
        after_kills = rig_r2a.now_utc()
        served = {"kills": r.run_until(lambda: acked_after(r.source, after_kills), 180)}
        for name, fault in (("stall", lambda: r.node.stall(30)), ("drop", r.node.drop)):
            fault()
            r.run_for(120)
            counts = r.node.fault_counts()
            r.node.clear()
            t = rig_r2a.now_utc()
            served[name] = (r.run_until(lambda: acked_after(r.source, t), 180), counts)
        dials_live = accepts_per_minute(r.source)
        r.source.stop()
        never = rig_r2a.Source(r.d, "never-tls", r.rig.sensor_ns, f"{rig_node.SENSOR_ADDR}:{rig_r2a.SENSOR_PORT}",
                               r.runs, r.link_pin, r.key, ("-never-tls",)).start()
        r.stack.callback(never.stop)
        r.run_for(300)
        never_dials = accepts_per_minute(never)
        conds = r.absolute(since)
        closes = sorted({e.get("reason") for e in r.source.events("close")})
    print(f"MEASURED {r.label}: {kills} kill attempts in 600 s (ss -K runs that returned 0, which it does whether or not "
          f"it found a socket), {killed} connections the source saw end; the link served again after the kills, the stall and the drop: "
          f"{ {k: v if isinstance(v, bool) else v[0] for k, v in served.items()} }; netem's counts while on "
          f"{ {k: v[1] for k, v in served.items() if not isinstance(v, bool)} }; at most {dials_live} connections in a "
          f"minute; the source's closes {closes}; the peer that never speaks TLS: at most {never_dials} connections in a minute")
    conds["(b) the link served again after the kills, the stall and the drop"] = (
        served["kills"] and served["stall"][0] and served["drop"][0], f"{served}")
    conds["(b) the dials to a peer that never speaks TLS stay bounded (at most 10 a minute)"] = (
        0 < never_dials <= 10, f"{never_dials} in the busiest minute")
    finish("8b-cut-stall", conds, r)


def test_8c_blind(tmp_path, request):
    leg(request, "8c-blind")
    runs = rig_r2a.two_interfaces(rig_r2a.current_only(dnp3_udp()))
    with rig_r2a.Rehearsal(tmp_path, runs=runs, setup=QUOTAS, peer=("-heartbeat-every", "10s")) as r:
        since = rig_r2a.now_utc()
        phases = {}
        for name, flat in (("rising", ""), ("mon0 flat", "mon0"), ("both flat", "mon0,mon1")):
            t = rig_r2a.now_utc()
            r.source.send("flat " + flat)
            r.run_for(360)
            phases[name] = [a for a in r.alarms(t) if a["code"] == "sensor-blind"]
        forwarded = [m["hd"] for m in r.forwarded() if "blind" in m["htype"]]
        conds = r.absolute(since)
    one = phases["mon0 flat"]
    print(f"MEASURED {r.label}: sensor-blind while every interface rose (the control): {len(phases['rising'])}; "
          f"with mon0 flat: {[a.get('detail') for a in one]}; with both flat: {[a.get('detail') for a in phases['both flat']]}; "
          f"forwarded blind events: {forwarded}")
    conds.update({
        "(c) no sensor-blind while every interface rises (the leg's control)": (not phases["rising"], f"{phases['rising']}"),
        "(c) sensor-blind with mon0 flat, naming mon0 and not mon1": (
            bool(one) and all("mon0" in a.get("detail", "") and "mon1" not in a.get("detail", "") for a in one),
            f"{[a.get('detail') for a in one]}"),
        "(c) both named once both are flat": (any("mon0" in str(h) and "mon1" in str(h) for h in forwarded)
                                              or any("mon0" in a.get("detail", "") and "mon1" in a.get("detail", "")
                                                     for a in phases["both flat"]), f"{forwarded}")})
    finish("8c-blind", conds, r)


SKEW_CONTROL = 180  # seconds (f)'s control at offset 0 runs: 18 ticks
SKEW_E = re.compile(r"the estimate E is (-?[0-9.]+)(ns|us|µs|ms|s)\b")


def skew_raised(r):
    """sensor-clock-skew's raises in status's alarms, unfiltered: the one at
    the first hello comes before any leg's since, since the enrolment waits
    for that hello (D5's B2 on #879)."""
    return [a for a in r.alarms() if a["code"] == "sensor-clock-skew"]


def skew_estimate(a):
    """E, in seconds, read from a sensor-clock-skew raise's detail (skew.go:
    "the estimate E is <Go duration>, above 2s"), or None."""
    m = SKEW_E.search(a.get("detail") or "")
    if not m:
        return None
    return float(m.group(1)) * {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "ms": 1e-3, "s": 1.0}[m.group(2)]


def test_8f_skew(tmp_path, request):
    leg(request, "8f-skew")
    peer = ("-flood-rate", "5", "-heartbeat-every", "10s")
    runs = rig_r2a.current_only(dnp3_udp())
    # The control first: the same source at offset 0 raises no
    # sensor-clock-skew, read the same way. (a) is no control: its flood
    # queues the ticks behind its records and raises it with no offset.
    (tmp_path / "control").mkdir()
    with rig_r2a.Rehearsal(tmp_path / "control", runs=runs, setup=QUOTAS, peer=peer) as c:
        c.run_for(SKEW_CONTROL)
        control = skew_raised(c)
        control_acks = len(c.source.events("ack"))
    (tmp_path / "offset").mkdir()
    with rig_r2a.Rehearsal(tmp_path / "offset", runs=runs, setup=QUOTAS,
                           peer=peer + ("-faults", faults(tmp_path, clock_offset="10s"))) as r:
        hello = r.source.events("hello")[0]["at"]
        since = rig_r2a.now_utc()
        # Read at the start as well as at the end: status keeps its last
        # 200 alarms (MaxStatusAlarms).
        early = skew_raised(r)
        r.run_for(20 * rig_r2a.EVERY + 30)
        conds = r.absolute(since)
        codes = r.alarm_codes(since)
        raised = list({(a["at"], a.get("detail")): a for a in early + skew_raised(r)}.values())
        acks = len(r.source.events("ack"))
    es = [skew_estimate(a) for a in raised]
    print(f"MEASURED {c.label}: (f)'s control, offset 0 at 5 records a second for {SKEW_CONTROL} s: sensor-clock-skew "
          f"raised {[(a['at'], a.get('detail')) for a in control]}; {control_acks} acks")
    print(f"MEASURED {r.label}: a sensor_utc offset of 10 s for {20 * rig_r2a.EVERY + 30} s; the source's first hello at "
          f"{hello}; sensor-clock-skew raised {[(a['at'], a.get('detail')) for a in raised]}, E {es} s; alarms raised "
          f"after the hello {codes}; {acks} acks")
    conds["(f) the control at offset 0 raised no sensor-clock-skew, its link running"] = (
        not control and control_acks > 0, f"{len(control)} raised, {control_acks} acks")
    conds["(f) the offset reached the node: sensor-clock-skew raised, E within 2 s of -10 s"] = (
        bool(raised) and all(e is not None and abs(e + 10) <= 2 for e in es), f"E {es} s")
    conds["(f) the link went on under the offset"] = (acks > 0, f"{acks} acks")
    finish("8f-skew", conds, r)


def test_8h_close_loop(tmp_path, request):
    leg(request, "8h-close-loop")
    with rig_r2a.Rehearsal(tmp_path, setup=QUOTAS, peer=("-faults", faults(tmp_path, close_after_hello=True))) as r:
        since = rig_r2a.now_utc()
        r.run_for(300)
        busiest = accepts_per_minute(r.source)
        ts = [rig_r2a.parse_utc(e["at"]).timestamp() for e in r.source.events("accept")]
        # Then a source with another key at the enrolled address: each dial's
        # handshake ends in the dialer's peer_key refusal, so the
        # sensor.link_refused cap is exercised (control (3), the cap removed).
        r.source.stop()
        other = rig_r2a.Source(r.d, "other-key", r.rig.sensor_ns, f"{rig_node.SENSOR_ADDR}:{rig_r2a.SENSOR_PORT}",
                               r.runs, r.link_pin, os.path.join(r.d, "other.key")).start()
        r.stack.callback(other.stop)
        r.run_for(300)
        other_dials = len(other.events("accept"))
        refused = [a for a in r.audit() if a.get("action") == "sensor.link_refused"]
        conds = r.absolute(since)
    gaps = [round(b - a, 1) for a, b in zip(ts, ts[1:])]
    print(f"MEASURED {r.label}: {len(ts)} connections in about 300 s, at most {busiest} in a minute; the gaps between "
          f"them {gaps[:40]}{' ...' if len(gaps) > 40 else ''} s; then {other_dials} dials to a source with another key, and sensor.link_refused records "
          f"{[(a.get('reason_code'), (a.get('sensor') or {}).get('count')) for a in refused]}")
    conds["(h) the dials stay within 10 a minute"] = (0 < busiest <= 10, f"{busiest} in the busiest minute")
    conds["(h) another key's dials refused as peer_key, more than once"] = (
        other_dials >= 2 and any(a.get("reason_code") == "peer_key" for a in refused), f"{other_dials} dials")
    finish("8h-close-loop", conds, r)


# The buffers of D4-136 item 3.4's leg: the source's receive buffer left
# at the kernel's, from its namespace's tcp_rmem (c13peer's
# keep_read_buffer), so its TCP still takes the node's acknowledgements
# while its window is shut; and the node's send buffer at 8 KiB in its
# namespace, so the node's small acks fill it in about a minute. With
# c13peer's 4096-octet buffer the source drops the node's segments, the
# records stop, and the node waits in its read (D5's B1 on #879).
SMALL_BUFFERS = (("sensor", "net.ipv4.tcp_rmem", "4096 16384 16384"), ("node", "net.ipv4.tcp_wmem", "4096 8192 8192"))
POLL = 0.05  # seconds between the reads that time the revocation's close


def node_conn(r, local=None):
    """The node's open connection toward the source (parse_ss), the one
    from local when it is given, or None."""
    return next((s for s in r.node_socks() if s["state"] == "ESTAB" and local in (None, s["local"])), None)


def wait_held(r, limit):
    """Samples the node's open connection every 0.5 s until its write is
    held (rig_r2a.write_held) or limit seconds pass. Returns (the samples
    of that connection, the UTC time the hold was seen, or None)."""
    samples, end = [], time.monotonic() + limit
    while time.monotonic() < end:
        s = node_conn(r)
        if s is None or samples and samples[-1]["local"] != s["local"]:
            samples = []
        if s is not None:
            samples.append(s)
        if rig_r2a.write_held(samples):
            return samples, rig_r2a.now_utc()
        time.sleep(0.5)
    return samples, None


def brief(s):
    return None if s is None else {k: s.get(k) for k in ("recv_q", "send_q", "w", "tb", "lastrcv", "lastsnd")}


def secs(a, b):
    return None if a is None or b is None else round((a - b).total_seconds(), 3)


def test_sl_t10_revoke_close_unread(tmp_path, request):
    leg(request, "sl-t10/revoke-close-unread")
    with rig_r2a.Rehearsal(tmp_path, runs=rig_r2a.current_only(dnp3_udp()), setup=QUOTAS, sysctls=SMALL_BUFFERS,
                           peer=("-flood", "-idle", "10m", "-faults",
                                 faults(tmp_path, stop_reading=True, keep_read_buffer=True))) as r:
        since = rig_r2a.now_utc()
        # The control: a held write with no revocation ends only at the
        # write's own deadline (sensorlink.IdleTimeout, 30 s, then
        # CloseBound), the node closing it, since the source never closes.
        s1, held1 = wait_held(r, 300)
        close1 = None
        while held1 and close1 is None and secs(rig_r2a.now_utc(), held1) < 60:
            if node_conn(r, s1[-1]["local"]) is None:
                close1 = rig_r2a.now_utc()
            time.sleep(0.25)
        # The node dials again, and its write is held again: the revocation
        # is written at once. The node's revocation fast path closes the
        # connection of a sensor that a pending node.sensor_revoke names
        # (sensorrevoke.go, every 15 s) and then raises sensor-revoke-pending;
        # the act follows at the relay. The close is read every POLL s from
        # the node's socket table.
        s2, held2 = wait_held(r, 300)
        f = r.request("revoke", "rig-revoke-1", "compromised")["file"] if held2 else None
        asked = rig_r2a.now_utc()
        last_open = last_open_at = close2 = act = None
        while f and (close2 is None or act is None) and secs(rig_r2a.now_utc(), asked) < 60:
            if close2 is None:
                c = node_conn(r, s2[-1]["local"])
                if c is None:
                    close2 = rig_r2a.now_utc()
                else:
                    last_open, last_open_at = c, rig_r2a.now_utc()
            if act is None:
                st = r.status()
                if any(a.get("file") == f and (a.get("state"), a.get("node_part")) == ("accepted", "done")
                       for a in st.get("admin_requests") or []):
                    act = rig_r2a.parse_utc(st["written"])
            time.sleep(POLL)
        pending = [rig_r2a.parse_utc(a["at"]) for a in r.alarms(asked) if a["code"] == "sensor-revoke-pending"]
        accepts_before = len(r.source.events("accept"))
        r.run_for(90)
        accepts_after = len(r.source.events("accept"))
        revoked = [a for a in r.audit() if a.get("action") == "sensor.revoked"]
        conds = r.absolute(since)
    held = r.held()
    ctl = secs(close1, held1)
    since_held = secs(close2, held2)
    pend = pending[0] if pending else None
    # No revocation latency is taken from a run where the hand-off held its
    # step past 5 s (D1); the close's order against the deadline still is.
    lat = (lambda v: v) if not held else (lambda v: "not taken")
    print(f"MEASURED {r.label}: the node's tcp_wmem {SMALL_BUFFERS[1][2]}, the source's tcp_rmem {SMALL_BUFFERS[0][2]}; "
          f"the first hold seen at {held1}, its last samples {[brief(x) for x in s1[-5:]]}; the control, no revocation: "
          f"the node closed that connection {ctl} s after the hold was seen; the second hold seen at {held2}, its last "
          f"samples {[brief(x) for x in s2[-5:]]}; the revocation written at {asked}; the connection last read open "
          f"{brief(last_open)}, gone at the next read, {secs(close2, last_open_at) if last_open else None} s later (reads "
          f"every {POLL} s): {lat(secs(close2, asked))} s after the revocation was written and {since_held} s after the "
          f"hold was seen; sensor-revoke-pending raised {lat(secs(pend, close2))} s from the close (the node's own time, "
          f"once the fast path's close was waited for); the act's status write {lat(secs(act, close2))} s from the "
          f"close; connections "
          f"after: {accepts_after - accepts_before}; sensor.revoked "
          f"{[(a.get('outcome'), (a.get('sensor') or {}).get('generation')) for a in revoked]}")
    conds["(sl-t10) the node's write held behind the end that does not read, twice (w at or above its send buffer, "
          "Send-Q steady, Recv-Q unread)"] = (held1 is not None and held2 is not None,
                                              f"{brief(s1[-1] if s1 else None)}; {brief(s2[-1] if s2 else None)}")
    conds["(sl-t10) the control: with no revocation, the held write ended only at its own deadline, the node closing "
          "it"] = (ctl is not None and 24 <= ctl <= 32, f"{ctl} s after the hold was seen")
    conds["(sl-t10) the write still held at the last read before the revocation's close"] = (
        last_open is not None and rig_r2a.write_waits(last_open), f"{brief(last_open)}")
    # The held write's own deadline falls 27.5 s or more after the hold is
    # seen (seen 2 to 2.5 s after it began): a close before 26 s is not it.
    conds["(sl-t10) the revocation closed the held connection before the write's own deadline"] = (
        close2 is not None and close2 > asked and since_held < 26,
        f"{since_held} s after the hold was seen; sensor-revoke-pending at {pend}; the act's status write at {act}")
    if held:
        # The hand-off waited past its bound in this run: its revocation
        # latency is the test-built node's, so none is taken (D1).
        print(f"NOT MEASURED the revocation's latency: the hand-off held its step past 5 s in {held} status writes")
    conds["(sl-t10) the revocation acted on through the relay"] = (act is not None, f"{act}")
    conds["(sl-t10) no dial after the close"] = (accepts_after == accepts_before, f"{accepts_after - accepts_before}")
    conds["(sl-t10) sensor.revoked written"] = (bool(revoked), f"{len(revoked)}")
    finish("sl-t10/revoke-close-unread", conds, r)
