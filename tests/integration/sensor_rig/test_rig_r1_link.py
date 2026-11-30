"""Self-tests of the rig for the real link, item 2's network half (D6,
P4-4-SB-R1; v2 section 1 R1 on #841): the link's faults, and the two-way
source across the link in the namespaces R2a will use.

  - cut, stall and drop-every-packet on the link (rig_node.py), each shown
    to stop what crosses it while on and to let it through once cleared,
    with a UDP probe from the node's namespace to the sensor's; control: a
    fault put on an interface the link does not use, which the same check
    must catch as not in force;
  - c13peer, the two-way C13 0.3 source, in the sensor's namespace on the
    link address, and the node's end in the node's namespace: TLS 1.3 with
    the link's ALPN, both keys pinned, node-hello, the first run whole and
    its run-complete close, then a second run held by a cut and going on
    once it clears;
  - c13peer -never-tls on the link: the node's handshake ends at its own
    timeout, after the address accepted (SL-T23 (b)).

The source's own faults, its agent-side closes, its pins and its mode
that stops reading are tested on loopback by c13peer's Go tests, which run
in ci.yml's go jobs and in the rig job. Linux and root, with tc's netem;
a kernel without netem is a counted UNKNOWN. OTSEC_RIG_C13PEER names the
built c13peer (the rig job builds it as the runner's user); without it
the test builds it with go. Evidence class: CI-Linux, simulated.
"""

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
    """The check on the link's faults: {mode: round trip or None}. Before
    and after each fault the probe is answered at once; under a cut and a
    drop it is not answered; under a stall of STALL_S it is answered, no
    sooner than the stall each way."""
    out = [f"{m}: not answered" for m in ("before", "after cut", "after drop", "after stall") if got.get(m) is None]
    out += [f"{m}: answered in {got[m]:.3f} s, so the fault was not in force" for m in ("cut", "drop") if got.get(m) is not None]
    st = got.get("stall")
    if st is None or st < 2 * STALL_S * 0.95:
        out.append(f"stall: {'not answered' if st is None else f'answered in {st:.3f} s'}, not held {STALL_S} s each way")
    return out


def run_faults(rig, node, cut, drop, stall):
    port, close = echo_server(rig.sensor_ns)
    try:
        got = {"before": probe(node, port, 2)}
        for name, on in (("cut", cut), ("drop", drop), ("stall", stall)):
            on()
            got[name] = probe(node, port, 1.5 if name != "stall" else 4 * STALL_S)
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
    shown = {k: None if v is None else round(v, 4) for k, v in got.items()}
    print(f"MEASURED the link's faults, round trips in seconds (None: no answer): {shown}")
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
