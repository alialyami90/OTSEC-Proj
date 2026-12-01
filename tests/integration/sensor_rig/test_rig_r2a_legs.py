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

  (a) 8a-flood: flow starts at the link's full rate, half to an asset's
      address (the slice asset's Syslog sender, 127.0.0.2: a collection
      endpoint must be loopback, D2-10) and half between addresses no
      asset holds, from the first
      hello until twice the time the observation class took to fill
      (network-full), with GT-PCAP's dnp3-sa-failed-master case sent at the
      fill, the middle. Its sa-failed alert is stored and forwarded, its
      latency is the alert's rcv less the case's send, on the runner's one
      clock, and when that latency is above 60 s, network-detector-lag
      stood (F3, section 1.9 item 3).
  (b) 8b-cut-stall: the connection killed every 5 s for 10 minutes; the
      link stalled; every packet dropped (D4-136 item 3.2); then a peer at
      the enrolled address that accepts TCP and never completes TLS. The
      node serves the link again after each, and its dials stay bounded.
  (c) 8c-blind: heartbeats every 10 s whose packets rise (the leg's
      control: no sensor-blind), then flat on mon0 (sensor-blind, naming
      mon0 and not mon1), then flat on both.
  (f) 8f-skew: the source's sensor_utc and its records' times 10 s ahead,
      across 20 scheduled runs.
  (h) 8h-close-loop: a source that closes cleanly after every hello: the
      node's dials stay within 10 a minute.
  sl-t10/revoke-close-unread (D4-136 item 3.4): an end that stops reading
      while the node writes to it, then the enrolment revoked through the
      relay: the node closes the connection within 10 s of acting on it,
      and dials nothing after. It crosses the act hand-off, so G2 marks it
      not-counted on the test-built node.

Not here, and why (each a "For D1" on the PR): (a)'s F4 half and control
(2), since on the test-built node the scheduler's calls take the intake
link's lock, which no record crosses (sensorrig.go: the dialled link is a
link of its own); and (g), since main's node runs one sensor
(D5-sensor-node.md section 1.2). The rig's half of (g), the second sensor's
namespace and link, is test_rig_r2a_selftest.py's.

Linux and root; OTSEC_RIG_REQUIRED=1 turns a leg that can't run into a
failure. Evidence class: CI-Linux, simulated, under G1's label.
"""

import json
import os
import subprocess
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
OBS_QUOTA = int(os.environ.get("OTSEC_R2A_OBS_QUOTA", str(64 << 20)))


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
    """The most connections the source accepted in any 60 s."""
    ts = sorted(rig_r2a.parse_utc(e["at"]).timestamp() for e in source.events("accept"))
    return max((sum(1 for u in ts if t <= u < t + 60) for t in ts), default=0)


def acked_after(source, t):
    """Whether the source got an ack after t (a UTC datetime)."""
    return any(rig_r2a.parse_utc(e["at"]) > t for e in source.events("ack"))


def test_8a_flood(tmp_path, request):
    leg(request, "8a-flood")
    lab = tmp_path / "labelled.json"
    lab.write_text(json.dumps(rig_r2a.labelled_case()))
    with rig_r2a.Rehearsal(tmp_path, runs=rig_r2a.current_only(dnp3_udp()), setup=QUOTAS, obs_quota=OBS_QUOTA,
                           peer=("-flood", "-resolved-dst", rig_r2a.DEVICE, "-heartbeat-every", "10s", "-labelled", str(lab))) as r:
        since = rig_r2a.now_utc()
        start = r.enrolled  # the flood begins at the first hello on the current run
        full = r.run_until(lambda: "network-full" in r.alarm_codes(since), 900)
        fill = time.monotonic() - start
        r.source.send("mark")
        r.run_for(fill)
        r.source.send("stop")
        made = r.source.events("labelled-made")
        fn_seq = made[0]["first_seq"] + next(i for i, rec in enumerate(rig_r2a.labelled_case()) if rec.get("kind") == "function") \
            if made else None
        alert = lambda: [m for m in r.forwarded() if m["htype"] == "netobs.alert" and m["hd"].get("rule") == "sa-failed"]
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
        full_alarms = [a for a in r.alarms(since) if a["code"] == "network-full"]
    print(f"MEASURED {r.label}: the observation class (quota {OBS_QUOTA} bytes) filled {fill:.0f} s after the first hello "
          f"(network-full {full}, raised {len(full_alarms)} times); flood stopped after {made_total[0]['made'] if made_total else '?'} "
          f"records made; highest ack seq {max((e.get('seq', 0) for e in acks), default=0)}; detector took "
          f"{detector.get('through')}; the labelled case's function at seq {fn_seq}, its sa-failed alert's latency "
          f"{latency if latency is None else round(latency, 3)} s on the runner's clock; network-detector-lag raised "
          f"{len(lag)} times, before the alert: {bool(lag_before)}")
    print("NOT MEASURED here: F4's half of (a), the longest scheduler wait on the link's lock and dispatch_timeouts and "
          "result_timeouts, since the test-built node's scheduler takes the intake link's lock, which no record crosses "
          "(status reads that link). For D1 on the PR.")
    conds["(a) the observation class filled, so the flood ran twice its fill time"] = (full, f"{fill:.0f} s")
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
    print(f"MEASURED {r.label}: {kills} kills in 600 s, {killed} connections the source saw end; the link served again after the kills, the stall and the drop: "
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


def test_8f_skew(tmp_path, request):
    leg(request, "8f-skew")
    with rig_r2a.Rehearsal(tmp_path, runs=rig_r2a.current_only(dnp3_udp()), setup=QUOTAS,
                           peer=("-flood-rate", "5", "-heartbeat-every", "10s", "-faults",
                                 faults(tmp_path, clock_offset="10s"))) as r:
        since = rig_r2a.now_utc()
        r.run_for(20 * rig_r2a.EVERY + 30)
        conds = r.absolute(since)
        codes = r.alarm_codes(since)
        acks = len(r.source.events("ack"))
    print(f"MEASURED {r.label}: a sensor_utc offset of 10 s for {20 * rig_r2a.EVERY + 30} s; alarms raised {codes}; "
          f"{acks} acks")
    conds["(f) the link went on under the offset"] = (acks > 0, f"{acks} acks")
    finish("8f-skew", conds, r)


def test_8h_close_loop(tmp_path, request):
    leg(request, "8h-close-loop")
    with rig_r2a.Rehearsal(tmp_path, setup=QUOTAS, peer=("-faults", faults(tmp_path, close_after_hello=True))) as r:
        since = rig_r2a.now_utc()
        r.run_for(300)
        busiest = accepts_per_minute(r.source)
        ts = [rig_r2a.parse_utc(e["at"]).timestamp() for e in r.source.events("accept")]
        conds = r.absolute(since)
    gaps = [round(b - a, 1) for a, b in zip(ts, ts[1:])]
    print(f"MEASURED {r.label}: {len(ts)} connections in about 300 s, at most {busiest} in a minute; the gaps between "
          f"them {gaps} s")
    conds["(h) the dials stay within 10 a minute"] = (0 < busiest <= 10, f"{busiest} in the busiest minute")
    finish("8h-close-loop", conds, r)


def test_sl_t10_revoke_close_unread(tmp_path, request):
    leg(request, "sl-t10/revoke-close-unread")
    with rig_r2a.Rehearsal(tmp_path, runs=rig_r2a.current_only(dnp3_udp()), setup=QUOTAS,
                           peer=("-flood", "-idle", "10m", "-faults", faults(tmp_path, stop_reading=True))) as r:
        since = rig_r2a.now_utc()
        r.run_for(60)  # the node's writes back up behind the end that does not read
        before = [e["at"] for e in r.source.events("close")]
        written = rig_r2a.now_utc()
        f = r.request("revoke", "rig-revoke-1", "compromised")["file"]
        acted = r.run_until(lambda: r.node_part(f) == ("accepted", "done"), 120)
        acted_at = rig_r2a.now_utc()
        later = lambda: [rig_r2a.parse_utc(e["at"]) for e in r.source.events("close") if rig_r2a.parse_utc(e["at"]) >= written]
        closed = r.run_until(lambda: bool(later()), 30)
        close_at = min(later(), default=None)
        accepts_before = len(r.source.events("accept"))
        r.run_for(90)
        accepts_after = len(r.source.events("accept"))
        revoked = [m["audit"] for m in r.forwarded() if m["audit"] and m["audit"].get("action") == "sensor.revoked"]
        conds = r.absolute(since)
    held = r.held()
    after = (close_at - acted_at).total_seconds() if close_at and not held else None
    print(f"MEASURED {r.label}: closes before the revocation was written {before}; the revocation acted on {acted}; the "
          f"connection closed {after} s after status showed it done (negative: before status was read, at most 1 s "
          f"apart); connections after the close: {accepts_after - accepts_before}; "
          f"sensor.revoked forwarded: {[(a.get('outcome'), (a.get('sensor') or {}).get('generation')) for a in revoked]}")
    conds["(sl-t10) the revocation acted on through the relay"] = (acted, f"{acted}")
    if held:
        # The hand-off waited past its bound in this run: its revocation
        # latency is the test-built node's, so none is taken (D1).
        print(f"NOT MEASURED the revocation's close latency: the hand-off held its step past 5 s in {held} status writes")
        conds["(sl-t10) the connection closed, the end not reading"] = (closed and before == [], f"closes before {before}")
    else:
        conds["(sl-t10) the connection closed within 10 s, the end not reading"] = (
            closed and before == [] and after is not None and -2 <= after <= 10, f"{after} s; closes before {before}")
    conds["(sl-t10) no dial after the close"] = (accepts_after == accepts_before, f"{accepts_after - accepts_before}")
    conds["(sl-t10) sensor.revoked written and forwarded"] = (bool(revoked), f"{len(revoked)}")
    finish("sl-t10/revoke-close-unread", conds, r)
