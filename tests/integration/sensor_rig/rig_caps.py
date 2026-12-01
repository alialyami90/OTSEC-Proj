"""Does a running process hold a capability? (D6, P4-4-R1, deliverable 5)

Item 4's gate asks that the sensor hold no capability once its capture
socket is open (CAP_NET_RAW dropped). The check reads the kernel's own
record of the process, /proc/<pid>/status, while the process is capturing:

- its permitted, effective, inheritable and ambient sets are all empty, so
  it holds nothing now; and
- it can't get one back by running a program: NoNewPrivs is 1, or its
  bounding set is empty.

A process that fails either line is reported with the sets that hold a
capability. Linux only; reading another user's process needs root.

The per-thread reading (D6, brief P4-4-SB-S2; v2 section 1, S2): the
socket holder's call filter and its drop are per thread, so the reading
is made for each thread, from /proc/<pid>/task/<tid>/status. Every thread
must show Seccomp 2 (a filter), NoNewPrivs 1, and its four sets empty.
"""

import os

CAP_NET_ADMIN, CAP_NET_RAW = 12, 13
SETS = ("CapInh", "CapPrm", "CapEff", "CapAmb")


def _read(path):
    out = {}
    with open(path, encoding="ascii") as f:
        for ln in f:
            k, _, v = ln.partition(":")
            out[k] = v.strip()
    return out


def status(pid):
    return _read(f"/proc/{pid}/status")


def threads(pid):
    """{tid: that thread's status}, for every thread of the process. A
    thread that ends while it is read is left out."""
    out = {}
    for tid in os.listdir(f"/proc/{pid}/task"):
        try:
            out[int(tid)] = _read(f"/proc/{pid}/task/{tid}/status")
        except FileNotFoundError:
            pass
    return out


def thread_problems(per_thread):
    """Why the threads of threads()'s result do not meet the per-thread
    reading, or [] if every one does."""
    if not per_thread:
        return ["no thread was read"]
    bad = []
    for tid, st in sorted(per_thread.items()):
        if st.get("Seccomp") != "2":
            bad.append(f"thread {tid}: Seccomp is {st.get('Seccomp')}, not 2: it runs without the filter")
        if st.get("NoNewPrivs") != "1":
            bad.append(f"thread {tid}: NoNewPrivs is {st.get('NoNewPrivs')}, not 1")
        bad += [f"thread {tid}: {name} is {st[name]}: it holds a capability" for name in SETS if int(st[name], 16)]
    return bad


def problems(st):
    """Why the process with this status does not meet the gate's line, or
    [] if it does. `st` is status()'s result, so the rule is testable on
    any machine."""
    bad = [f"{name} is {st[name]}: the process holds a capability" + (
        " (CAP_NET_RAW among them)" if int(st[name], 16) >> CAP_NET_RAW & 1 else "")
        for name in SETS if int(st[name], 16)]
    if st.get("NoNewPrivs") != "1" and int(st["CapBnd"], 16):
        bad.append(f"NoNewPrivs is {st.get('NoNewPrivs')} and CapBnd is {st['CapBnd']}: "
                   "a program it runs could give a capability back")
    return bad
