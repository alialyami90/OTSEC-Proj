"""The rig workflow's terms, shown and checked in its own log (D6,
P4-4-SB-R1; v2 section 1, "CI"; D7's finding 6 on #841).

Usage: python rig_terms.py WORKFLOW_FILE [PACKAGE ...]

It prints what the leg ran on: the runner image (ImageOS, ImageVersion),
the kernel, the event, whether the `full-ci` label is on the pull request,
and the installed version of each named Debian package. Then it checks the
workflow file, line by line, against the brief's terms:

  - every job runs on ubuntu-24.04, and has its own timeout-minutes;
  - every `uses:` names a full commit (40 hex digits);
  - every `docker pull` names its image by digest (@sha256:, 64 hex);
  - every job whose name starts with `long` runs on a pull request only
    under the `full-ci` label: its `if:` names the label;
  - the token is read-only: the top-level `permissions:` is
    `contents: read` and nothing else, and no job sets its own;
  - no `pull_request_target` or `workflow_run` trigger;
  - no `${{` in any `run:`, comments included, since Actions expands it
    before the shell reads the line (D3's N1 on #846);
  - G4 (D4-141 item 4.1.5; brief P4-4-SB-R2a): nothing a job builds, the
    test-built node among them, leaves the job: no step uses an upload or
    cache action, and every setup-go says `cache: false`. Its control is
    D6's wf_testc_upload on #869: go test -c and then upload-artifact of
    the binary (test_rig_r2a_logic.py).

It exits 1 on any problem, so a workflow that drifts from its terms fails
its own first step. It reads YAML as lines, not with a parser: the
standard library has none, and the checks are on single lines.
"""

import json
import os
import platform
import re
import subprocess
import sys

COMMIT = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}\b")


def jobs(text):
    """{job name: its lines} for the workflow's top-level `jobs:`."""
    out, name, inside = {}, None, False
    for ln in text.splitlines():
        if re.match(r"^\S", ln):
            inside, name = ln.rstrip() == "jobs:", None
            continue
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", ln)
        if inside and m:
            name = m.group(1)
            out[name] = []
        elif inside and name:
            out[name].append(ln)
    return out


def problems(text):
    """The workflow's departures from its terms; [] passes."""
    out = []
    lines = [ln for ln in text.splitlines() if not ln.strip().startswith("#")]
    for ln in lines:
        m = re.search(r"\buses:\s*([^\s@#]+)@([^\s#]+)", ln)
        if m and not COMMIT.match(m.group(2)):
            out.append(f"{m.group(1)}@{m.group(2)}: not pinned to a full commit")
        if re.search(r"\buses:\s*[^\s@#]+\s*(#|$)", ln):
            out.append(f"{ln.strip()}: no version at all")
        if re.search(r"\bdocker\s+pull\b", ln) and not DIGEST.search(ln):
            out.append(f"{ln.strip()}: docker pull not by digest")
    for name, body in jobs(text).items():
        body = [ln for ln in body if not ln.strip().startswith("#")]
        runs = [ln.split(":", 1)[1].strip() for ln in body if re.match(r"^    runs-on:", ln)]
        if runs != ["ubuntu-24.04"]:
            out.append(f"job {name}: runs-on {runs or 'missing'}, not ubuntu-24.04")
        if not any(re.match(r"^    timeout-minutes:\s*\S", ln) for ln in body):
            out.append(f"job {name}: no timeout-minutes of its own")
        if name.startswith("long"):
            cond = _if_text(body)
            if "full-ci" not in cond:
                out.append(f"job {name}: a long leg whose if: does not hold it to the full-ci label")
    if not jobs(text):
        out.append("no jobs")
    out += _token_and_trigger_problems(text)
    out += g4_problems(text)
    out += [f"a run: block holds ${{{{: {ln.strip()}" for ln in _run_lines(text) if "${{" in ln]
    return out


UPLOAD_OR_CACHE = re.compile(r"\buses:\s*[^\s@#]*/(upload-artifact|upload-pages-artifact|cache)(/[^\s@#]*)?@")


def g4_problems(text):
    """G4's term: no upload or cache action, and setup-go's cache off."""
    out = []
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        if ln.strip().startswith("#"):
            continue
        if UPLOAD_OR_CACHE.search(ln):
            out.append(f"G4: a step uploads or caches what the job built: {ln.strip()}")
        if re.search(r"\buses:\s*actions/setup-go@", ln):
            indent = len(ln) - len(ln.lstrip())
            body = []
            for more in lines[i + 1:]:
                if more.strip() and len(more) - len(more.lstrip()) <= indent:
                    break
                body.append(more.strip())
            if "cache: false" not in body:
                out.append(f"G4: setup-go without cache: false: {ln.strip()}")
    return out


def _top(text, key):
    """The lines of a top-level key: its own line, and those indented under it."""
    out, inside = [], False
    for ln in text.splitlines():
        if re.match(r"^[^\s#]", ln):
            inside = re.match(rf"^[\"']?{key}[\"']?:", ln) is not None
        if inside and not ln.strip().startswith("#"):
            out.append(ln)
    return out


def _token_and_trigger_problems(text):
    out = []
    perms = [ln.strip() for ln in _top(text, "permissions") if ln.strip()]
    if perms != ["permissions:", "contents: read"]:
        out.append(f"top-level permissions {perms or 'missing'}, not contents: read alone")
    for name, body in jobs(text).items():
        if any(re.match(r"^    permissions:", ln) for ln in body):
            out.append(f"job {name}: sets its own permissions")
    on = " ".join(_top(text, "on"))
    for trigger in ("pull_request_target", "workflow_run"):
        if re.search(rf"\b{trigger}\b", on):
            out.append(f"a {trigger} trigger")
    return out


def _run_lines(text):
    """Every line of every `run:` value, a block's lines included."""
    out, col = [], None
    for ln in text.splitlines():
        if col is not None:
            if not ln.strip() or len(ln) - len(ln.lstrip()) > col:
                out.append(ln)
                continue
            col = None
        m = re.match(r"^(\s*(?:-\s+)?)run:(.*)$", ln)
        if m:
            out.append(m.group(2))
            col = len(m.group(1))
    return out


def _if_text(body):
    """The job's `if:`, joined across a folded block."""
    for i, ln in enumerate(body):
        m = re.match(r"^    if:\s*(.*)$", ln)
        if m:
            rest = [m.group(1)]
            for more in body[i + 1:]:
                if not re.match(r"^      ", more):
                    break
                rest.append(more.strip())
            return " ".join(rest)
    return ""


def shown(packages):
    """What the leg runs on, as lines for the log."""
    event = {}
    path = os.environ.get("GITHUB_EVENT_PATH")
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            event = json.load(f)
    labels = [lb["name"] for lb in event.get("pull_request", {}).get("labels", [])]
    out = [f"runner image: ImageOS={os.environ.get('ImageOS', '?')} ImageVersion={os.environ.get('ImageVersion', '?')}",
           f"kernel: {platform.release()}",
           f"event: {os.environ.get('GITHUB_EVENT_NAME', '?')}, action {event.get('action', '-')}, "
           f"full-ci label: {'yes' if 'full-ci' in labels else 'no'}"]
    for p in packages:
        r = subprocess.run(["dpkg-query", "-W", "-f", "${Version}", p], capture_output=True, text=True)
        out.append(f"package {p}: {r.stdout.strip() if r.returncode == 0 and r.stdout.strip() else 'not installed'}")
    return out


def main(argv):
    with open(argv[1], encoding="utf-8") as f:
        text = f.read()
    for ln in shown(argv[2:]):
        print("TERMS " + ln)
    bad = problems(text)
    for p in bad:
        print(f"::error::{p}")
    print(f"TERMS {argv[1]}: {len(jobs(text))} jobs, " + ("every term holds" if not bad else f"{len(bad)} problems"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
