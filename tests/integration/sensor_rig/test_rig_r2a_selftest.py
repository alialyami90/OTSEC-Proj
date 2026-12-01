"""Self-tests of R2a's rig (D6, brief P4-4-SB-R2a), each with its control:

  - the forwarding pins (D4-142 item 4.8): every namespace the rig makes
    is at ip_forward 0 and rp_filter 1 on every conf entry, read back;
    control: a namespace left at the runner's values, and one set to the
    other values, fail the same check, naming each value;
  - the second sensor's namespace and link (D4-141 item 5.4): the node's
    namespace reaches each sensor over its own link and nothing else;
    control: a listener in the first sensor's namespace at the second
    sensor's address is not reached;
  - G2's marking (D4-141 item 4.1.5): over every leg the rig knows, the
    product binary (no tags) marks nothing, and the test-built node marks
    exactly the four families G2 names, read from each binary;
  - the rehearsal itself: the test-built node, enrolled through the real
    relay and collector, dials the source, which offers the committed
    runs, and the node acks them to the end and raises the labelled
    dnp3-sa-failed-master case's sa-failed alert, which is forwarded.
    Control: before the enrolment the node never reaches the source. It
    crosses readAdminFile's kind check and the act hand-off, so it is
    recorded under C7-5's family and G2 marks it not-counted: a rig check,
    not C7-5 evidence (D3's N2 on #879).

Each test writes its line for rig_counts.py --legs, its G1 label.

Linux and root, except the marking's test, which needs only the two
binaries and go. OTSEC_RIG_REQUIRED=1 turns a test that can't run into a
failure. Evidence class: CI-Linux, simulated; the rehearsal's results are
G1's label's.
"""

import os
import socket
import subprocess
import time

import pytest

import rig_netns
import rig_node
import rig_r2a
import rig_rehearsal

REQUIRED = os.environ.get("OTSEC_RIG_REQUIRED") == "1"


def need(why):
    if why and REQUIRED:
        pytest.fail(f"OTSEC_RIG_REQUIRED=1, and {why}")
    if why:
        pytest.skip(why)


def leg(request, name):
    """The test's line for rig_counts.py --legs: G1's label and G2's
    marking (D3's N1 on #879)."""
    line = rig_rehearsal.record(request.node.name, name, rig_r2a.NODE_BIN, rig_rehearsal.head_revision(rig_r2a.REPO))
    print(f"LEG {name}: {rig_rehearsal.LEGS[name]}; {line['label']}; not-counted: {line['not_counted']}")


def test_every_namespace_is_at_the_forwarding_pins_and_the_check_catches_one_that_is_not(request):
    need(rig_netns.why_not())
    leg(request, "selftest/forwarding-pins")
    with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node, rig_node.SecondSensor(node) as b:
        made = (rig.rig_ns, rig.sensor_ns, node.name, b.name)
        states = {ns: rig_netns.forwarding_state(ns) for ns in made}
        runner = rig_netns.forwarding_state()
        bare = rig.rig_ns.replace("otsec-rig-", "otsec-bare-")
        rig_netns.sh("ip", "netns", "add", bare)
        try:
            unpinned = rig_netns.forwarding_state(bare)
            as_runner = rig_netns.forwarding_problems(unpinned)
            for key in ("net.ipv4.ip_forward", "net.ipv4.conf.all.rp_filter", "net.ipv4.conf.default.rp_filter"):
                rig_netns.sysctl(bare, key, 1 if key.endswith("forward") else 2)
            with pytest.raises(RuntimeError) as other:
                rig_netns.check_forwarding(bare)
            rig_netns.pin_forwarding(bare)
            rig_netns.check_forwarding(bare)
        finally:
            subprocess.run(["ip", "netns", "del", bare], capture_output=True)
    pick = ("net.ipv4.ip_forward", "net.ipv4.conf.all.rp_filter", "net.ipv4.conf.default.rp_filter")
    print(f"MEASURED the runner's own: { {k: runner[k] for k in pick} }; a namespace made and left alone: "
          f"{ {k: unpinned[k] for k in pick} }; the rig's {len(made)} namespaces: "
          f"{ {ns: sorted(set(st.values())) for ns, st in states.items()} } over {sum(map(len, states.values()))} values")
    print(f"CONTROL a namespace left at the runner's values: the check names {as_runner or 'nothing (the runner is at the pins)'}; "
          f"one set to ip_forward 1 and rp_filter 2: refused with {other.value}")
    for ns, st in states.items():
        assert rig_netns.forwarding_problems(st) == [], (ns, st)
    assert {k: unpinned[k] for k in pick} == {k: runner[k] for k in pick}, \
        "a new namespace did not take the runner's values: the reason for the pins is not what was measured"
    for key in pick:
        assert key in str(other.value), f"the check did not name {key}"


def test_the_node_reaches_each_sensor_over_its_own_link(request):
    need(rig_netns.why_not())
    leg(request, "selftest/second-link")
    with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node, rig_node.SecondSensor(node) as b:
        listeners = {}
        for name, ns, addr in (("a", rig.sensor_ns, rig_node.SENSOR_ADDR), ("b", b.name, rig_node.SENSOR_B_ADDR)):
            with rig_netns.in_ns(ns):
                s = socket.socket()
                s.bind((addr, 0))
                s.listen(4)
            listeners[name] = s
        # The control's listener: in the first sensor's namespace, on an
        # address of its own and the second sensor's port.
        port_b = listeners["b"].getsockname()[1]
        with rig_netns.in_ns(rig.sensor_ns):
            rig_netns.sh("ip", "addr", "add", rig_node.SENSOR_B_ADDR + "/32", "dev", "lo")
            decoy = socket.socket()
            decoy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            decoy.bind((rig_node.SENSOR_B_ADDR, port_b))
            decoy.listen(4)
        decoy.settimeout(2)
        got = {}
        with node.inside():
            for name, addr in (("a", rig_node.SENSOR_ADDR), ("b", rig_node.SENSOR_B_ADDR)):
                with socket.create_connection((addr, listeners[name].getsockname()[1]), timeout=5):
                    pass
                listeners[name].settimeout(5)
                c, peer = listeners[name].accept()
                got[name] = peer[0]
                c.close()
            interfaces, routes = node.interfaces(), node.routes()
        try:
            c, _ = decoy.accept()
            reached_decoy = True
            c.close()
        except socket.timeout:
            reached_decoy = False
        for s in (*listeners.values(), decoy):
            s.close()
    print(f"MEASURED the node's namespace: interfaces {interfaces}, routes {routes}; sensor A saw {got['a']}, "
          f"sensor B saw {got['b']}")
    print(f"CONTROL a listener in sensor A's namespace at sensor B's address and port: reached {reached_decoy}")
    assert got == {"a": rig_node.NODE_ADDR, "b": rig_node.NODE_B_ADDR}
    assert interfaces == ["lnk1", "lnk3", "lo"]
    assert len(routes) == 2 and all(" dev lnk1 " in r or " dev lnk3 " in r for r in routes), routes
    assert not reached_decoy, "the second sensor's address reached the first sensor's namespace"


def test_g2_marks_the_four_families_on_the_test_built_node_and_nothing_on_the_product(request):
    need("" if rig_r2a.BIN and rig_r2a.NODE_BIN and rig_r2a.shutil.which("go") else
         "OTSEC_RIG_BIN, OTSEC_RIG_NODE_BIN and go are needed")
    leg(request, "selftest/g2-marking")
    product, tagged = rig_r2a.exe("otsec"), rig_r2a.NODE_BIN
    tags = {b: rig_rehearsal.build_tags(b) for b in (product, tagged)}
    marks = {b: rig_rehearsal.not_counted(rig_rehearsal.LEGS, tags[b]) for b in (product, tagged)}
    rev = rig_rehearsal.head_revision(rig_r2a.REPO)
    print(f"MEASURED the test-built node {tagged}: tags {tags[tagged]}, marked {marks[tagged]}; "
          f"label: {rig_rehearsal.label(tagged, rev)}")
    print(f"CONTROL the product binary {product}: tags {tags[product]}, marked {marks[product]}; "
          f"label: {rig_rehearsal.label(product, rev)}")
    assert tags[product] == [] and marks[product] == []
    assert tags[tagged] and sorted({rig_rehearsal.family(m) for m in marks[tagged]}) == sorted(rig_rehearsal.HANDOFF_FAMILIES)
    assert all(rig_rehearsal.family(leg) in rig_rehearsal.HANDOFF_FAMILIES for leg in marks[tagged])


def test_the_rehearsal_enrols_through_the_relay_and_streams_the_runs(tmp_path, request):
    need(rig_r2a.why_not())
    leg(request, "c7-5-end-to-end/selftest-enrol")
    with rig_r2a.Rehearsal(tmp_path) as r:
        hello_after = None if r.held() else r.enrolled - r.started
        runs = rig_r2a.committed_runs()
        last = runs[-1]
        acked = lambda: any(e.get("run") == 4 and e.get("seq") == len(last["records"]) for e in r.source.events("ack"))
        streamed = rig_r2a.harness.wait_for(acked, 240, step=1.0)
        alert = rig_r2a.harness.wait_for(lambda: [m for m in r.forwarded() if m["htype"] == "netobs.alert"
                                                  and m["hd"].get("rule") == "sa-failed"], 120, step=1.0)
        alerts = [m for m in r.forwarded() if m["htype"] == "netobs.alert"]
        detector = (r.status().get("sensor") or {}).get("detector") or {}
        closes = [e.get("reason") for e in r.source.events("close")]
        accepts = len(r.source.events("accept"))
    when = "not taken: the hand-off held its step past 5 s" if hello_after is None else f"{hello_after:.0f} s after the slice started"
    print(f"MEASURED {r.label}: enrolled and first hello {when}; "
          f"{accepts} connections, closes {closes}; run 4 acked to its last record: {streamed}; detector took "
          f"{detector.get('through')}; alerts forwarded {[(m['hd'].get('rule'), m['hd'].get('asset_id')) for m in alerts]}")
    assert streamed, "the node did not ack the current run to its last record"
    assert alert, "the labelled case's sa-failed alert was not forwarded"
    assert closes.count("run-complete") >= 3, closes


def test_the_source_is_never_reached_before_the_enrolment(tmp_path, request):
    """The rehearsal's control: the same arrangement with no enrolment file.
    The node holds the configuration's entry, and dials nothing."""
    need(rig_r2a.why_not())
    leg(request, "selftest/no-dial-before-enrol")
    r = rig_r2a.Rehearsal(tmp_path)
    r.enrol = lambda: None
    with r:
        time.sleep(90)
        accepts = r.source.events("accept")
        codes = r.alarm_codes()
    print(f"CONTROL {r.label}: no enrolment: {len(accepts)} connections in 90 s; alarms {codes}")
    assert accepts == []
