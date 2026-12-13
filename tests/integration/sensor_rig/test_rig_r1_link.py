"""Self-tests of the rig for the real link, item 2's network half (D6,
P4-4-SB-R1; v2 section 1 R1 on #841): the link's faults, and the two-way
source across the link in the namespaces R2a will use.

  - cut, stall and drop-every-packet on the link (rig_node.py), each shown
    to stop what crosses it while on and to let it through once cleared,
    with a UDP probe from the node's namespace to the sensor's, and netem's
    own counts showing the probe met it; control: a fault put on an
    interface the link does not use, which the same check must catch as
    not in force;
  - a stall under a burst of three times netem's default queue delays
    every packet and drops none; control: the same with the default
    queue drops the burst;
  - a fresh dial across a cut, a drop and a stall longer than ARP's probes
    ends at the dialer's own bound; control: with the link's permanent
    neighbour entries taken away, it ends sooner, on the kernel's failed
    ARP;
  - c13peer, the two-way C13 0.3 source, in the sensor's namespace on the
    link address, and the node's end in the node's namespace: TLS 1.3 with
    the link's ALPN, both keys pinned, node-hello, the first run whole and
    its run-complete close, then a second run held by a cut and going on
    once it clears;
  - c13peer -never-tls on the link: the node's handshake ends at its own
    timeout, after the address accepted (SL-T23 (b));
  - c13peer's -key and -handshake across a start: two starts on one key
    file state one pin (control: without it, two pins), and -handshake
    sets the hello deadline (control: the default does not close in 2 s).

The source's own faults, its agent-side closes, its pins and its mode
that stops reading are tested on loopback by c13peer's Go tests, which run
in ci.yml's go jobs and in the rig job. Linux and root, with tc's netem;
a kernel without netem is a counted UNKNOWN. OTSEC_RIG_C13PEER names the
built c13peer (the rig job builds it as the runner's user); without it
the test builds it with go. Evidence class: CI-Linux, simulated.
"""

import errno
import hashlib
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))

import c13_runs  # noqa: E402
import rig_netns  # noqa: E402
import rig_node  # noqa: E402

REQUIRED = os.environ.get("OTSEC_RIG_REQUIRED") == "1"
PEER = os.environ.get("OTSEC_RIG_C13PEER")
ALPN = "otsec.netobs/0"
STALL_S = 1.0


def why_not():
    return rig_netns.why_not() or ("" if shutil.which("openssl") else "no openssl, to make the node's test key")


@pytest.fixture(autouse=True)
def need_rig():
    why = why_not()
    if why and REQUIRED:
        pytest.fail(f"OTSEC_RIG_REQUIRED=1, and {why}")
    if why:
        pytest.skip(why)


def unknown_on_this_runner(why):
    pytest.skip(f"UNKNOWN on this runner, not measured: {why}")


@pytest.fixture(scope="module")
def peer_bin(tmp_path_factory):
    if why_not():
        (pytest.fail if REQUIRED else pytest.skip)(why_not())
    if PEER:
        return PEER
    if not shutil.which("go"):
        pytest.fail("no OTSEC_RIG_C13PEER and no go, to build c13peer")
    out = str(tmp_path_factory.mktemp("c13peer") / "c13peer")
    subprocess.run(["go", "build", "-o", out, "./tests/integration/sensor_rig/c13peer"], cwd=REPO, check=True)
    return out


# The link's faults.

def echo_server(ns):
    """A UDP echo on the sensor's link address, in its namespace."""
    with rig_netns.in_ns(ns):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((rig_node.SENSOR_ADDR, 0))
    s.settimeout(0.2)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                data, peer = s.recvfrom(2048)
                s.sendto(data, peer)
            except socket.timeout:
                continue

    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1], lambda: (stop.set(), s.close())


def probe(node, port, timeout):
    """The round trip of one datagram from the node's namespace to the
    echo, in seconds, or None when nothing came back in time."""
    with node.inside():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    with s:
        s.settimeout(timeout)
        tag = os.urandom(8)
        t = time.monotonic()
        try:
            s.sendto(tag, (rig_node.SENSOR_ADDR, port))
            while True:
                data, _ = s.recvfrom(2048)
                if data == tag:
                    return time.monotonic() - t
        except OSError:  # a timeout, or the link down under the send
            return None


def link_problems(got):
    """The check on the link's faults: {mode: round trip or None}, and
    {mode counts: rig_node's fault_counts()} read while each netem fault
    was on. Before and after each fault the probe is answered at once;
    under a cut and a drop it is not answered; under a stall of STALL_S it
    is answered, no sooner than the stall each way. The link's own netem
    shows the probe met it: dropped at the node's end under a drop, and
    sent at both ends, none dropped, under a stall (D5's N4 on #851)."""
    out = [f"{m}: not answered" for m in ("before", "after cut", "after drop", "after stall") if got.get(m) is None]
    out += [f"{m}: answered in {got[m]:.3f} s, so the fault was not in force" for m in ("cut", "drop") if got.get(m) is not None]
    st = got.get("stall")
    if st is None or st < 2 * STALL_S * 0.95:
        out.append(f"stall: {'not answered' if st is None else f'answered in {st:.3f} s'}, not held {STALL_S} s each way")
    drop = got.get("drop counts", {}).get(rig_node.LINK_NODE, {})
    if not drop.get("dropped"):
        out.append(f"drop: the node's end of the link dropped nothing: {drop}")
    stall = got.get("stall counts", {})
    if not stall or any(not c["netem"] or not c["sent"] or c["dropped"] for c in stall.values()):
        out.append(f"stall: the link's queues did not each pass the probe, dropping none: {stall}")
    return out


def run_faults(rig, node, cut, drop, stall):
    port, close = echo_server(rig.sensor_ns)
    try:
        got = {"before": probe(node, port, 2)}
        for name, on in (("cut", cut), ("drop", drop), ("stall", stall)):
            on()
            got[name] = probe(node, port, 1.5 if name != "stall" else 4 * STALL_S)
            got[f"{name} counts"] = node.fault_counts()
            node.clear()
            got[f"after {name}"] = probe(node, port, 5)
        return got
    finally:
        close()


def test_link_cut_stall_and_drop_each_hold_the_link_and_clear():
    try:
        with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node:
            got = run_faults(rig, node, node.cut, node.drop, lambda: node.stall(STALL_S))
    except rig_netns.Unavailable as e:
        unknown_on_this_runner(e)
    shown = {k: v if "counts" in k or v is None else round(v, 4) for k, v in got.items()}
    print(f"MEASURED the link's faults, round trips in seconds (None: no answer), and netem's counts: {shown}")
    assert link_problems(got) == []


def test_link_control_a_fault_off_the_link_is_caught():
    """The rig broken on purpose: each fault put where the link is not, the
    node's loopback, so the link carries on. The same check must fail."""
    def off(*args):
        return lambda: rig_netns.need("tc", "-n", node.name, "qdisc", "replace", "dev", "lo", "root", "netem", *args)

    try:
        with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node:
            got = run_faults(rig, node, off("loss", "100%"), off("loss", "100%"), off("delay", f"{round(STALL_S * 1000)}ms"))
    except rig_netns.Unavailable as e:
        unknown_on_this_runner(e)
    problems = link_problems(got)
    print(f"CONTROL faults off the link: the check reports {problems}")
    assert {p.split(":")[0] for p in problems} == {"cut", "drop", "stall"}, problems


# The source across the link.

def _tlv(b, i):
    """(tag, start of the value, end of the value) of a DER element at i."""
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n, i = int.from_bytes(b[i:i + k], "big"), i + k
    return tag, i, i + n


def spki_pin(der):
    """A certificate's pin: "sha256:" and the hex SHA-256 of its DER
    SubjectPublicKeyInfo (CH-1), read from the certificate's DER."""
    _, tbs, _ = _tlv(der, 0)
    _, i, _ = _tlv(der, tbs)
    if der[i] == 0xA0:  # [0] version
        i = _tlv(der, i)[2]
    for _ in range(5):  # serialNumber, signature, issuer, validity, subject
        i = _tlv(der, i)[2]
    return "sha256:" + hashlib.sha256(der[i:_tlv(der, i)[2]]).hexdigest()


def node_key(d):
    """The node's test key and certificate, made here, and its pin."""
    key, crt = os.path.join(d, "node.key"), os.path.join(d, "node.crt")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=otsec-rig-node"], check=True,
                   capture_output=True)
    with open(crt, encoding="ascii") as f:
        return crt, key, spki_pin(ssl.PEM_cert_to_DER_cert(f.read()))


class Peer:
    """c13peer in the sensor's namespace, on the link address."""

    def __init__(self, binary, ns, *args):
        self.p = subprocess.Popen(["ip", "netns", "exec", ns, binary, "-listen", f"{rig_node.SENSOR_ADDR}:0", *args],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.ready = json.loads(self.p.stdout.readline())
        self.port = int(self.ready["addr"].rsplit(":", 1)[1])
        self.events = []
        threading.Thread(target=lambda: [self.events.append(json.loads(ln)) for ln in self.p.stdout], daemon=True).start()

    def stop(self):
        self.p.stdin.close()
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()


def connect(node, port, crt, key, timeout):
    with node.inside():
        raw = socket.create_connection((rig_node.SENSOR_ADDR, port), timeout=timeout)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # the sensor's key is checked by its pin below
    ctx.set_alpn_protocols([ALPN])
    ctx.load_cert_chain(crt, key)
    try:
        return ctx.wrap_socket(raw)
    except BaseException:
        raw.close()
        raise


def put(s, m):
    b = json.dumps(m).encode()
    s.sendall(struct.pack("!I", len(b)) + b)


def take(s):
    """One frame from the source, or None at its close."""
    head = b""
    while len(head) < 4:
        more = s.recv(4 - len(head))
        if not more:
            return None
        head += more
    n, body = struct.unpack("!I", head)[0], b""
    while len(body) < n:
        more = s.recv(n - len(body))
        if not more:
            return None
        body += more
    return json.loads(body)


def frames_within(s, seconds):
    """How many frames arrive in the next `seconds`."""
    n, end = 0, time.monotonic() + seconds
    while (left := end - time.monotonic()) > 0:
        s.settimeout(left)
        try:
            if take(s) is None:
                break
        except (TimeoutError, OSError):
            break
        n += 1
    return n


def node_hello(taken=None):
    m = {"schema": "otsec.netobs/0.2", "type": "node-hello", "sensor_id": "5d6f0c1a-7b2e-4c3d-9a4f-6e8b0d2c4f61",
         "generation": "1"}
    if taken:
        m["taken"] = dict(zip(("run_counter", "run_id", "seq"), taken))
    return m


def test_the_source_serves_across_the_link_and_a_cut_holds_it(peer_bin, tmp_path):
    crt, key, pin = node_key(str(tmp_path))
    with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node:
        peer = Peer(peer_bin, rig.sensor_ns, "-runs", c13_runs.COMMITTED, "-node-pin", pin, "-tick", "200ms")
        try:
            s = connect(node, peer.port, crt, key, 5)
            got = {"alpn": s.selected_alpn_protocol(), "pin_ok": spki_pin(s.getpeercert(binary_form=True)) == peer.ready["pin"]}
            put(s, node_hello())
            hello, frames = take(s), []
            while (f := take(s)) is not None:  # run 1 is old: it closes at the ack of its newest record
                frames.append(f)
                if f["type"] != "tick":
                    put(s, {"schema": "otsec.netobs/0.2", "type": "ack", "run_counter": hello["run_counter"],
                            "run_id": hello["run_id"], "seq": f["seq"]})
            s.close()
            got["run1"] = (hello["run_counter"], "prior" in hello, [f["seq"] for f in frames if f["type"] != "tick"])
            s = connect(node, peer.port, crt, key, 5)
            put(s, node_hello((hello["run_counter"], hello["run_id"], hello["newest_seq"])))
            hello2 = take(s)
            got["before_cut"] = frames_within(s, 1.0)  # its records, and a tick every 200 ms
            node.cut()
            frames_within(s, 0.3)  # what had crossed before the cut
            got["during_cut"] = frames_within(s, 1.5)
            node.clear()
            got["after_cut"] = frames_within(s, 5.0)
            s.close()
            got["run2"] = hello2["run_counter"]
        finally:
            peer.stop()
    closes = [e["reason"] for e in peer.events if e["event"] == "close"]
    print(f"MEASURED the source across the link: ALPN {got['alpn']}, its key its pin {got['pin_ok']}; run 1: "
          f"counter {got['run1'][0]}, prior {got['run1'][1]}, seqs {got['run1'][2]}; the source's closes {closes}; "
          f"run 2: {got['before_cut']} frames in the second before a cut, {got['during_cut']} in 1.5 s under it, "
          f"{got['after_cut']} in 5 s after it cleared")
    want = [str(i) for i in range(1, len(json.load(open(c13_runs.COMMITTED, encoding="utf-8"))[0]["records"]) + 1)]
    assert got["alpn"] == ALPN and got["pin_ok"]
    assert got["run1"] == ("1", True, want), got["run1"]
    assert closes[:1] == ["run-complete"], closes
    assert got["run2"] == "2"
    assert got["before_cut"] >= 3 and got["during_cut"] == 0 and got["after_cut"] >= 3, got


def test_a_peer_that_never_speaks_tls_holds_the_handshake_until_the_nodes_timeout(peer_bin, tmp_path):
    crt, key, _ = node_key(str(tmp_path))
    with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node:
        peer = Peer(peer_bin, rig.sensor_ns, "-never-tls")
        try:
            t = time.monotonic()
            try:
                connect(node, peer.port, crt, key, 1.0).close()
                outcome = "handshake completed"
            except (socket.timeout, TimeoutError):
                outcome = "timeout"
            took = time.monotonic() - t
        finally:
            peer.stop()
    accepted = sum(1 for e in peer.events if e["event"] == "accept")
    print(f"MEASURED a peer that never speaks TLS, across the link: the handshake ended with {outcome} after "
          f"{took:.2f} s; the peer accepted {accepted} connection")
    assert outcome == "timeout" and accepted == 1


# netem's queue under load (D5's N1 on #851).

SO_SNDBUFFORCE, SO_RCVBUFFORCE = 32, 33
BURST = 3000  # datagrams sent within one stall: three times netem's default queue


def burst_under_stall(rig, node, limit):
    """BURST datagrams from the node's namespace to a sink in the sensor's,
    sent at once under a stall of STALL_S with netem's queue at limit.
    Returns how many reached the sink, and netem's counts while the stall
    held them."""
    with rig_netns.in_ns(rig.sensor_ns):
        sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sink.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, 64 << 20)
    sink.bind((rig_node.SENSOR_ADDR, 0))
    sink.settimeout(0.2)
    got, stop = [0], threading.Event()

    def count():
        while not stop.is_set():
            try:
                sink.recv(64)
                got[0] += 1
            except socket.timeout:
                continue

    counter = threading.Thread(target=count, daemon=True)
    counter.start()
    try:
        node.stall(STALL_S, limit=limit)
        with node.inside():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        with s:
            s.setsockopt(socket.SOL_SOCKET, SO_SNDBUFFORCE, 64 << 20)
            for i in range(BURST):
                s.sendto(i.to_bytes(4, "big"), (rig_node.SENSOR_ADDR, sink.getsockname()[1]))
        counts = node.fault_counts()
        end = time.monotonic() + 2 * STALL_S + 3
        while got[0] < BURST and time.monotonic() < end:
            time.sleep(0.1)
        node.clear()
        return got[0], counts
    finally:
        stop.set()
        counter.join()  # before the close, so the count never reads a closed socket
        sink.close()


def test_link_a_stall_under_load_delays_every_packet_and_drops_none():
    try:
        with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node:
            arrived, counts = burst_under_stall(rig, node, rig_node.NETEM_LIMIT)
    except rig_netns.Unavailable as e:
        unknown_on_this_runner(e)
    print(f"MEASURED a stall of {STALL_S} s with netem's queue at {rig_node.NETEM_LIMIT}: {BURST} datagrams sent at once, "
          f"{arrived} arrived; netem's counts under the stall {counts}")
    assert arrived == BURST and counts[rig_node.LINK_NODE]["dropped"] == 0, (arrived, counts)


def test_link_control_a_stall_with_netems_default_queue_drops_the_burst():
    """The rig broken on purpose: the same burst under the same stall with
    netem's default queue of 1000. The same check must fail."""
    try:
        with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node:
            arrived, counts = burst_under_stall(rig, node, 1000)
    except rig_netns.Unavailable as e:
        unknown_on_this_runner(e)
    print(f"CONTROL the same stall with netem's default queue of 1000: {arrived} of {BURST} arrived; netem's counts {counts}")
    assert arrived < BURST and counts[rig_node.LINK_NODE]["dropped"] > 0, (arrived, counts)


# A fresh dial across each fault (D5's B1 on #851).

DIAL_S, LONG_STALL_S = 5.0, 4.0  # the dialer's own bound; a stall each way longer than ARP's 3 s of probes


def dial(node, port):
    """A fresh TCP dial from the node's namespace to the sensor's end of
    the link, bounded at DIAL_S: (outcome, seconds). The outcome is
    accepted, ETIMEDOUT at the bound, or the errno the kernel gave."""
    with node.inside():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    with s:
        s.settimeout(DIAL_S)
        t = time.monotonic()
        try:
            s.connect((rig_node.SENSOR_ADDR, port))
            told = "accepted"
        except socket.timeout:
            told = "ETIMEDOUT"
        except OSError as e:
            told = errno.errorcode.get(e.errno, str(e.errno))
        return told, round(time.monotonic() - t, 3)


def run_dials(rig, node, forget):
    """A dial before the faults, one under each fault, and one after each
    is cleared. With forget, the neighbour entries are taken away once the
    fault is on, as on a link with dynamic neighbours."""
    with rig_netns.in_ns(rig.sensor_ns):
        ln = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    with ln:
        ln.bind((rig_node.SENSOR_ADDR, 0))
        ln.listen(16)
        port = ln.getsockname()[1]
        got = {"before": dial(node, port)}
        for name, on in (("cut", node.cut), ("drop", node.drop), ("stall", lambda: node.stall(LONG_STALL_S))):
            on()
            if forget:
                node.forget_neighbours()
            got[name] = dial(node, port)
            node.clear()
            got[f"after {name}"] = dial(node, port)
        return got


def dial_problems(got):
    """The check: a dial under each fault ends at the dialer's own bound,
    as the node's would on a cut or a black hole, and not sooner on an
    error of the kernel's."""
    return [f"{m}: {got[m][0]} after {got[m][1]} s, not the dialer's own bound of {DIAL_S} s"
            for m in ("cut", "drop", "stall") if got[m][0] != "ETIMEDOUT" or got[m][1] < 0.95 * DIAL_S]


def test_link_a_dial_across_each_fault_ends_at_the_dialers_own_bound():
    try:
        with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node:
            got = run_dials(rig, node, forget=False)
    except rig_netns.Unavailable as e:
        unknown_on_this_runner(e)
    print(f"MEASURED a fresh dial from the node's namespace, permanent neighbours, bound {DIAL_S} s, stall "
          f"{LONG_STALL_S} s each way: {got}")
    assert dial_problems(got) == []
    assert all(got[m][0] == "accepted" for m in ("before", "after cut", "after drop", "after stall")), got


def test_link_control_with_the_neighbours_forgotten_a_dial_fails_on_arp():
    """The rig broken on purpose: the neighbour entries taken away under
    each fault, as on a link with dynamic ones. The dial ends on the
    kernel's failed ARP, sooner than its bound, and the same check must
    fail on each fault."""
    try:
        with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node:
            got = run_dials(rig, node, forget=True)
    except rig_netns.Unavailable as e:
        unknown_on_this_runner(e)
    problems = dial_problems(got)
    print(f"CONTROL the same dials with the neighbour entries forgotten: {got}; the check reports {problems}")
    assert {p.split(":")[0] for p in problems} == {"cut", "drop", "stall"}, problems


def cut_and_clear(node):
    """Both ends' neighbour states before a cut, and after the cut and
    clear()."""
    before = node.neighbour_states()
    node.cut()
    node.clear()
    return before, node.neighbour_states()


def neighbour_problems(states):
    return [f"{dev}: its entry for the other end is {state}, not PERMANENT" for dev, state in states.items()
            if state != "PERMANENT"]


def test_link_a_cut_and_clear_leave_both_ends_permanent_entries():
    """D5's re-review of #851 (7296160634): taking lnk0 down flushes its
    permanent entry, so clear() puts both ends' entries back. Without it a
    later stall past ARP's probes would read as a black hole from the
    sensor's end."""
    with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node:
        before, after = cut_and_clear(node)
    print(f"MEASURED neighbour states before a cut {before}, after the cut and clear() {after}")
    assert neighbour_problems(before) == [] and neighbour_problems(after) == []


def test_link_control_clear_without_the_re_add_leaves_the_sensor_end_without_its_entry(monkeypatch):
    """The rig broken on purpose: clear() with its re-add made a no-op. The
    same check must fail at the sensor's end, whose entry the cut flushed."""
    with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node:
        monkeypatch.setattr(node, "permanent_neighbours", lambda: None)
        before, after = cut_and_clear(node)
    problems = neighbour_problems(after)
    print(f"CONTROL clear() without the re-add: before {before}, after {after}; the check reports {problems}")
    assert neighbour_problems(before) == [], before
    assert any(p.startswith(rig_node.LINK_SENSOR) for p in problems), problems


# c13peer's flags across a start (D4's N1, D5's N2 on #851).

def test_two_starts_on_one_key_file_state_one_pin(peer_bin, tmp_path):
    """-key: the source's key, made at run time in the rig's temporary
    directory, mode 0600, and read again by the next start. Control: two
    starts without -key state two pins."""
    key = str(tmp_path / "sensor.key")
    with rig_netns.Rig() as rig:
        pins = {}
        for name, args in (("with", ("-key", key)), ("with", ("-key", key)), ("without", ()), ("without", ())):
            peer = Peer(peer_bin, rig.sensor_ns, "-runs", c13_runs.COMMITTED, "-node-pin", "sha256:" + "0" * 64, *args)
            pins.setdefault(name, []).append(peer.ready["pin"])
            peer.stop()
    mode = os.stat(key).st_mode & 0o777
    print(f"MEASURED two starts on one key file: pins {pins['with']}, the file mode {oct(mode)}")
    print(f"CONTROL two starts without -key: pins {pins['without']}")
    assert pins["with"][0] == pins["with"][1] and mode == 0o600
    assert pins["without"][0] != pins["without"][1]


def test_the_handshake_flag_sets_the_sources_hello_deadline(peer_bin, tmp_path):
    """-handshake 300ms: a node that completes TLS and sends no node-hello
    is closed as node-hello-timeout within a second. Control: without the
    flag, the default 10 s, the same node is not closed in two seconds."""
    crt, key, pin = node_key(str(tmp_path))
    got = {}
    with rig_netns.Rig() as rig, rig_node.NodeNamespace(rig) as node:
        for name, args in (("-handshake 300ms", ("-handshake", "300ms")), ("default", ())):
            peer = Peer(peer_bin, rig.sensor_ns, "-runs", c13_runs.COMMITTED, "-node-pin", pin, *args)
            try:
                s, t = connect(node, peer.port, crt, key, 5), time.monotonic()
                while time.monotonic() - t < 2 and not [e for e in peer.events if e["event"] == "close"]:
                    time.sleep(0.02)
                closes = [e["reason"] for e in peer.events if e["event"] == "close"]
                got[name] = (closes, round(time.monotonic() - t, 2))
                s.close()
            finally:
                peer.stop()
    print(f"MEASURED a node that sends no node-hello, with -handshake 300ms: the source closed {got['-handshake 300ms']}")
    print(f"CONTROL the same without the flag: closes {got['default']}")
    assert got["-handshake 300ms"][0] == ["node-hello-timeout"] and got["-handshake 300ms"][1] < 1.5
    assert got["default"][0] == []
