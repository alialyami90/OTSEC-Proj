"""HR-25's fuzz run: the build tar and its hand-over from the build job to the
fuzz job (brief HR25-B3; D1's rulings 7669590487, 7669723340 and 7669747140
on #823, with the conditions of D3, D6 and D7 they adopt). hr25_fuzz.sh
calls it; it reads only build output made from pinned public inputs before
any fuzzer runs, and prints fixed words, file and package names and hashes,
never a run's output.

`links NINJA NEEDED SONAMES` (D6's B1; D7's statement on #823 of 2026-12-16,
D1's 7760378573): in build.ninja, no compile edge has a source under a
copyleft path the licence statement lists as not compiled; the link lines of
the two fuzzers and of libzeek_fuzzer_shared.so name only the build tree,
LLVM's compiler runtime and the listed runner libraries; every NEEDED entry
of the three (readelf -d, as hr25_fuzz.sh writes NEEDED) is a listed runner
library or one of the build tree's own shared objects; and each of the
latter is tied to a file in the build tree that carries that soname, as
SONAMES lists them (hr25_fuzz.sh writes it from readelf -d of every regular
*.so* ELF file under build/, one with no soname included), while no file in
the build tree carries a runner library's soname. The link edge of each of
those in the tree is read by the fuzzers' rule, a library that no binary
names included, and a missing edge is refused (D6's B1 and N5 on #985). Any other shared object in the tree is
refused, libkqueue.so.0 excepted: built beside the static archive that Zeek
links, shipped and not loaded (D1's 7761053116), and refused as NEEDED
(D6's B2). An empty or relative element of a binary's RUNPATH or RPATH is
refused, a $ORIGIN form and an absolute path passing, and so does a single
empty element at the end (D3's N5 on #985; see run_path_bad). Every refusal
of every stage is reported in one run.

`show NEEDED SONAMES` prints, before `links`, the build data a failed try
would otherwise hide: each binary's NEEDED entries and run path, and the
build tree's shared objects by soname. Fixed words and values that pass a
form check; nothing a fuzzer wrote.

`loaded LDD ROOT` (D6's L1, extended): after each build, after the three,
and again after unpacking, the libraries the binaries load: the runner's by soname and
SHA-256 (`library:`), the build tree's own by SHA-256 and path
(`binary:`, compared with the record's like the binaries); a library not
found, a build-tree soname that resolves outside the build tree and a runner
soname that resolves inside it are refused.

`readme TEMPLATE` prints the notices README: the committed template with
@RUN_ID@ and @COMMIT@ replaced by GITHUB_RUN_ID (digits) and GITHUB_SHA (40
hex digits) and nothing else (D3-b).

`dsc DIR` and `dsc-files DSC`: glibc's source package (D1's ruling
7669747140): DIR holds one .dsc and exactly the files its Checksums-Sha256
lists, each of that size and hash.

`tar-check TAR KIND WORK` (D3's conditions 1 to 5 on 7669411253; D7's three
conditions on 7669681360 with D6's N1 to N3, B3, D3-a and D3-b): the member
list, the licence files, `notices/`, the record and glibc's source, all read
from the tar itself. KIND is `build` (roots fuzz/c1p, fuzz/c2, fuzz/c2a) or
`leak` (fuzz/leak), each with fuzz/glibc-src.

`pre TAR KIND WORK RUNNER PACKAGES NAMES PINS [BUILDRECORD]` (D6's L1 to L3,
D7's record conditions 1 to 5, D1's ruling 7764929020): before unpacking,
the member list, the work path the record names, the sources and settings
the record names against this checkout's (PINS), and the runner the record
names against this one's. What is compared of the runner: the image, clang,
the LLVM tools, the GCC installation and the named packages, each equal; and
the version of each package in NAMES, the packages that matter by the rule
below, against the build runner's whole list in the tar. The whole list is
recorded and not compared: its differences are printed, as package lines
only. For `leak`, its record's runner and its list's relevant packages
against the build job's too. A record written before NAMES and PINS existed
(the build tar of run 49740815328) is compared the same way, since both
come from this runner and the tar's own list, not from a new record line.

`owners PATHS INFO OUT [EXCLUDE]` is the rule that finds the packages that
matter, computed by each job on its own runner: the dpkg owners (INFO's
*.list files) of the files PATHS names. A `strict` line names a file that
must have an owner (a refusal otherwise); a `sweep` line names a folder
whose files are counted when they have none. hr25_fuzz.sh names the
toolchain's executables and the libraries `ldd` finds for them (strict),
clang's resource folder and its GCC installation (swept), and, after
unpacking, the runner libraries and the loader that the binaries load
(strict; the build tree's own files are EXCLUDEd). OUT gets the owners'
names.

`packages-check HERE NAMES BUILD...`: the versions of NAMES's packages in
each BUILD list against HERE's, equal, else the differing lines.

`list-diff BUILD HERE` prints the whole lists' differing lines, package
lines only, and refuses nothing.

`post RECORD LIBRARIES BINARIES`: after unpacking, the binaries and the
runner libraries they load against the record.

Every refusal prints one fixed line and exits 1.

Usage: python -I hr25_build.py links NINJA NEEDED SONAMES
       python -I hr25_build.py show NEEDED SONAMES
       python -I hr25_build.py loaded LDD ROOT
       python -I hr25_build.py readme TEMPLATE
       python -I hr25_build.py dsc DIR
       python -I hr25_build.py dsc-files DSC
       python -I hr25_build.py tar-check TAR KIND WORK
       python -I hr25_build.py pre TAR KIND WORK RUNNER PACKAGES NAMES PINS [BUILDRECORD]
       python -I hr25_build.py owners PATHS INFO OUT [EXCLUDE]
       python -I hr25_build.py packages-check HERE NAMES BUILD...
       python -I hr25_build.py list-diff BUILD HERE
       python -I hr25_build.py post RECORD LIBRARIES BINARIES
"""
import hashlib
import os
import posixpath
import re
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", "..", "..", ".."))
ENV = os.path.join(HERE, "hr25_fuzz.env")
MANIFEST = os.path.join(HERE, "hr25-licence-files.sha256")
TEMPLATE = os.path.join(HERE, "hr25-build-README.txt")
LICENSE_MD = os.path.join(ROOT, "LICENSE.md")
ROOTS = {"build": ("c1p", "c2", "c2a"), "leak": ("leak",)}
GLIBC = "glibc-src"
TARGETS = ("dnp3_tcp", "dnp3_udp")
# notices/ in each build folder: D7's four files (7669681360, condition 2)
# and LLVM's compiler-rt/LICENSE.TXT at the pin (D6's B3, D1's addendum
# 7669723340), copied by name from these sources only.
COPYRIGHT = {"libclang-rt-18-dev.copyright": "/usr/share/doc/libclang-rt-18-dev/copyright",
             "libc6-dev.copyright": "/usr/share/doc/libc6-dev/copyright"}
NOTICES = ("LICENSE.md", "README", "compiler-rt-LICENSE.TXT") + tuple(COPYRIGHT)
NCSA = "University of Illinois/NCSA"
# The record's lines that describe the runner; each must be present, not
# empty and not `unknown`, and equal across jobs (D7's conditions 1 and 3).
RUNNER_KEYS = ("runner image", "clang", "llvm-profdata", "llvm-cov", "gcc installation", "packages", "package list")
# The whole package list's line is recorded and its form checked, and it is
# not compared: two GitHub-hosted hosts that name one image version differ in
# about 60 host packages (kernels, cloud agents, storage libraries), none of
# which a run reads (D1's 7764929020). The packages that matter are compared
# by the rule of `owners`.
NOT_COMPARED = ("package list",)
# D6's B1: what the statement lists as copyleft and not compiled.
COPYLEFT = ("auxil/libunistd/", "auxil/c-ares/m4/", "auxil/c-ares/LICENSES/")
# D7's runner libraries (7669681360, section 1), with glibc's and GCC's
# runtime parts the statement covers: by -l name, and by soname.
RUNNER_L = {"c", "m", "dl", "pthread", "rt", "resolv", "stdc++", "gcc", "gcc_s", "ssl", "crypto", "pcap",
            "maxminddb", "uv", "z"}
RUNNER_SONAMES = {"libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0", "librt.so.1", "libresolv.so.2",
                  "ld-linux-x86-64.so.2", "libstdc++.so.6", "libgcc_s.so.1", "libssl.so.3", "libcrypto.so.3",
                  "libpcap.so.0.8", "libmaxminddb.so.0", "libuv.so.1", "libz.so.1"}
# The build tree's own shared objects (D7's statement of 2026-12-16 on #823):
# the fuzz library, Broker (shared unless --enable-static-broker; its CAF,
# prometheus-cpp, civetweb and SQLite are inside it), and Spicy's hilti and
# spicy (shared because Zeek sets BUILD_SHARED_LIBS before it adds Spicy).
BUILD_SONAMES = {"libzeek_fuzzer_shared.so", "libbroker.so.4", "libhilti.so", "libspicy.so"}
# Built in the tree and so in the tar, and loaded by nothing (D1's ruling
# 7761053116 item 2, on D6's B2): cmake/FindKqueue.cmake's ExternalProject
# runs a plain `ninja` in libkqueue-build, and auxil/libkqueue/CMakeLists.txt
# has ENABLE_SHARED on (SOVERSION 0), beside the static archive that Zeek
# links. Its LICENSE is in the manifest. It is refused as a NEEDED entry.
SHIPPED_NOT_NEEDED = {"libkqueue.so.0"}
COMPILER_RT = "/usr/lib/llvm-18/lib/clang/18/lib/linux/"
LINKED = ("src/fuzzers/zeek-dnp3_tcp-fuzzer", "src/fuzzers/zeek-dnp3_udp-fuzzer", "libzeek_fuzzer_shared.so")


class Refused(Exception):
    """A refusal, whose text is one fixed line."""


def env():
    with open(ENV, encoding="ascii") as fh:
        return dict(re.findall(r"^(HR25_FUZZ_[A-Z0-9_]+)=(\S*)$", fh.read(), re.M))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def text(path, errors="strict"):
    with open(path, encoding="utf-8", errors=errors) as fh:
        return fh.read().replace("\r\n", "\n")


# --- links and NEEDED (D6's B1) ---------------------------------------------

def ninja_edges(src):
    """[(outputs, rule, explicit and implicit inputs, {variable: value})]."""
    lines = src.replace("$\n", "").split("\n")
    edges, cur = [], None
    for x in lines:
        if x.startswith("build "):
            head = x[len("build "):].replace("$ ", "\0").replace("$:", "\1")
            outs, _, rest = head.partition(":")
            parts = rest.split()
            rule, ins = (parts[0], parts[1:]) if parts else ("", [])
            if "||" in ins:
                ins = ins[:ins.index("||")]
            ins = [i for i in ins if i != "|"]
            fix = lambda v: v.replace("\0", " ").replace("\1", ":")  # noqa: E731
            cur = ([fix(o) for o in outs.split() if o != "|"], rule, [fix(i) for i in ins], {})
            edges.append(cur)
        elif cur is not None and x.startswith("  ") and "=" in x:
            k, _, v = x.strip().partition("=")
            cur[3][k.strip()] = v.strip()
        elif not x.startswith(" "):
            cur = None
    return edges


def in_tree(path, tree, cwd=None):
    """Whether path (a relative one taken from cwd) lies in tree."""
    p = posixpath.normpath(path if path.startswith("/") else posixpath.join(cwd or tree, path))
    return p == tree or p.startswith(tree + "/")


def link_token_ok(tok, tree):
    """Whether one link-line token names only the build tree (tree: the
    unpacked source, which holds build/), LLVM's compiler runtime or a listed
    runner library. A -Wl, token's parts are read by the same rule (an
    -l part among them), so that --whole-archive's archive is read too."""
    if tok.startswith("-l"):
        return tok[2:] in RUNNER_L
    if tok.startswith("-Wl,"):
        return all(link_token_ok(p, tree) for p in tok[4:].split(",")
                   if p and (not p.startswith("-") or p.startswith("-l")))
    if tok.startswith("-"):
        return True
    for d in (x for x in tok.split(":") if x):  # one path, or an rpath list
        if in_tree(d, tree, tree + "/build"):
            continue
        if not d.startswith("/"):
            return False
        name = posixpath.basename(d)
        if d.startswith(COMPILER_RT) and name.startswith("libclang_rt."):
            continue
        m = re.fullmatch(r"lib(.+?)\.so(\.[0-9.]+)?", name)
        if not (m and m.group(1) in RUNNER_L):
            return False
    return True


def read_sonames(t):
    """{soname: [path relative to build/]} of SONAMES' `soname<TAB>path` lines;
    an ELF file with no soname has an empty one (key "")."""
    out = {}
    for x in t.split("\n"):
        if not x:
            continue
        name, sep, path = x.partition("\t")
        if (not sep or not re.fullmatch(r"[A-Za-z0-9_.+-]*", name) or not re.fullmatch(r"[A-Za-z0-9_./+-]+", path)
                or path.startswith("/") or ".." in path.split("/")):
            raise Refused("the build tree's soname list is not in its form")
        out.setdefault(name, []).append(path)
    return out


def read_needed(t):
    """({binary: [NEEDED sonames]}, [NEEDED entries before any binary's name])."""
    per, stray, cur = {}, [], None
    for x in t.split("\n"):
        if x.startswith("== "):
            cur = x[3:].strip()
            per.setdefault(cur, [])
            continue
        m = re.search(r"\(NEEDED\)\s+Shared library: \[([^\]]*)\]", x)
        if m:
            if cur is None:
                stray.append(m.group(1))
            else:
                per[cur].append(m.group(1))
    return per, stray


def read_run_paths(t):
    """[(binary, "RUNPATH" or "RPATH", value)] of readelf -d's run path lines,
    the binary being "" before any binary's name."""
    out, cur = [], ""
    for x in t.split("\n"):
        if x.startswith("== "):
            cur = x[3:].strip()
            continue
        m = re.search(r"\((RUNPATH|RPATH)\)\s+Library (?:runpath|rpath): \[([^\]]*)\]", x)
        if m:
            out.append((cur, m.group(1), m.group(2)))
    return out


def run_path_bad(value):
    """The elements of one run path that are refused: an empty one (a leading
    or doubled colon, or a whole value that is empty) and a relative one. An
    absolute path and a $ORIGIN form pass, and so does one empty element at
    the end after another. CMake's build-tree link lines carry
    `-Wl,-rpath,DIR:DIR:` (this file's fixtures do), and ld keeps the string
    as given, so a good build's run path can end in a colon; refusing that
    could refuse a good build (an inference, not read from a build: `show`
    prints the real value). Zeek's own CMake sets only CMAKE_INSTALL_RPATH
    (cmake/SetupRPATH.cmake), applied at install and not in the build tree,
    and no CMAKE_BUILD_RPATH, so the build tree's run path is CMake's own:
    absolute directories (D3's N5 on #985)."""
    parts = value.split(":")
    if len(parts) > 1 and parts[-1] == "":
        parts = parts[:-1]
    return [e for e in dict.fromkeys(parts)
            if not (e.startswith("/") or re.fullmatch(r"\$(\{ORIGIN\}|ORIGIN)(/.*)?", e))]


def links(ninja, needed, sonames, tree=None):
    """D6's B1 (a) to (c) and D7's tie; raises Refused, once, with one line
    for each thing refused in any stage (D1's 7760378573: each try is a
    30-minute build). tree is the unpacked source, zeek-9.0.1, which holds
    build/ (by default, from NINJA's path). A link line is its inputs,
    LINK_FLAGS, LINK_LIBRARIES and LINK_PATH (D6's B2 on #823), as CMake's
    Ninja link rules pass them. A refusal names the source path, token or
    soname it refused (D6's N4 on #823): public build data from the pinned
    inputs, read before any fuzzer runs."""
    tree = tree or posixpath.dirname(posixpath.dirname(ninja.replace("\\", "/")))
    edges = ninja_edges(text(ninja))
    so = read_sonames(text(sonames))
    msgs, bad = [], []
    for outs, rule, ins, _ in edges:
        if re.match(r"C(XX)?_COMPILER", rule):
            for i in ins:
                rel = posixpath.relpath(i, tree) if i.startswith("/") else posixpath.normpath(
                    posixpath.join("build", i))
                if any(rel.startswith(c) for c in COPYLEFT) and rel not in bad:
                    bad.append(rel)
    if bad:
        msgs.append("a compile edge has a source under a copyleft path: " + ", ".join(bad))
    per, stray = read_needed(text(needed))
    needs = {n for names in per.values() for n in names} & BUILD_SONAMES
    # D6's B1 on #985: the link edge of each build-tree library is read by
    # the same rule as the fuzzers' (a static archive linked into one of them
    # ships in the tar and leaves no NEEDED entry). D6's N5: of every
    # accepted soname, not only those a binary names (one can load through
    # another). Each is found by its file's path from SONAMES; a missing edge
    # is a refusal. libzeek_fuzzer_shared.so is read with LINKED.
    wanted = {p: n for n in sorted(BUILD_SONAMES) for p in so.get(n, []) if n not in LINKED}
    found, bad = set(), []
    link_rule = r"C(XX)?_(EXECUTABLE|SHARED_LIBRARY)_LINKER"
    for outs, rule, ins, var in edges:
        hit = {w for w in LINKED for o in outs if o == w or o.endswith("/" + w)}
        also = {p for p in wanted if p in outs}
        if not (hit or also) or not re.match(link_rule, rule):
            continue
        found |= hit
        wanted = {p: n for p, n in wanted.items() if p not in also}
        for tok in ins + [t for k in ("LINK_FLAGS", "LINK_LIBRARIES", "LINK_PATH") for t in var.get(k, "").split()]:
            if not link_token_ok(tok, tree) and tok not in bad:
                bad.append(tok)
    lost = [f"{n} ({p})" for p, n in sorted(wanted.items())]  # no link edge found for these
    if bad:
        msgs.append("a link line names a library outside the build tree, the compiler runtime and the "
                    "listed runner libraries: " + ", ".join(bad))
    if found != set(LINKED):
        msgs.append("a link edge of the fuzzers or of libzeek_fuzzer_shared.so is missing")
    if lost:
        msgs.append("a link edge of a build-tree library is missing: " + ", ".join(lost))
    allowed = RUNNER_SONAMES | BUILD_SONAMES
    off = {}
    for b, names in [("", stray)] + sorted(per.items()):
        for n in names:
            if n not in allowed:
                where = off.setdefault(n, [])
                if (posixpath.basename(b) or "no binary") not in where:
                    where.append(posixpath.basename(b) or "no binary")
    for n in sorted(off):
        msgs.append(f"a NEEDED entry is outside the listed runner libraries: {n or '(empty)'} (in {', '.join(off[n])})")
    # D3's N5 on #985: the ELF's own RUNPATH and RPATH. An element that is
    # empty (the trailing one aside) or relative is refused; see run_path_bad.
    odd = {}
    for b, key, value in read_run_paths(text(needed)):
        for e in run_path_bad(value):
            where = odd.setdefault((key, e), [])
            if (posixpath.basename(b) or "no binary") not in where:
                where.append(posixpath.basename(b) or "no binary")
    for key, e in sorted(odd):
        shown = "(empty)" if not e else e if re.fullmatch(r"[A-Za-z0-9_.+/$@-]+", e) else "(not in its form)"
        msgs.append(f"a {key} element is empty or relative: {shown} (in {', '.join(odd[(key, e)])})")
    # The tie: a build-tree soname needs a file of that soname in the build
    # tree (a runner's library of the same name is not one), and no file in
    # the build tree may carry a runner library's soname.
    for n in sorted(needs):
        if n not in so:
            msgs.append(f"a NEEDED build-tree library has no file of its soname in the build tree: {n}")
    for n in sorted(set(so) & RUNNER_SONAMES):
        msgs.append(f"a file in the build tree carries a runner library's soname: {n} ({so[n][0]})")
    # D6's B2 on #985: any other shared object in the tree is refused, with
    # its path, whether or not a binary needs it; one without a soname too.
    for p in so.get("", []):
        msgs.append(f"a shared object in the build tree has no soname: {p}")
    for n in sorted(set(so) - RUNNER_SONAMES - BUILD_SONAMES - SHIPPED_NOT_NEEDED - {""}):
        msgs.append(f"a shared object in the build tree has a soname outside the listed ones: {n} ({so[n][0]})")
    if len(per) != len(LINKED) or not all(per.values()):
        msgs.append("the NEEDED entries of the three binaries were not read")
    if msgs:
        raise Refused("\n".join(msgs))


def build_data(needed, sonames):
    """The lines `show` prints, from the two files' texts. Values that fail their form are not echoed."""
    form = re.compile(r"[A-Za-z0-9_.+:/$@-]*")
    out, cur = [], None
    for x in needed.split("\n"):
        if x.startswith("== "):
            cur = posixpath.basename(x[3:].strip())
            if not form.fullmatch(cur):
                cur = "(name not in its form)"
            out.append(f"build data: {cur}")
            continue
        for key, pat in (("NEEDED", r"\(NEEDED\)\s+Shared library: \[([^\]]*)\]"),
                         ("RUNPATH", r"\(RUNPATH\)\s+Library runpath: \[([^\]]*)\]"),
                         ("RPATH", r"\(RPATH\)\s+Library rpath: \[([^\]]*)\]")):
            m = re.search(pat, x)
            if m:
                v = m.group(1) if form.fullmatch(m.group(1)) else "(value not in its form)"
                out.append(f"build data:   {key}: {v}")
    for x in sonames.split("\n"):
        if x:
            name, _, path = x.partition("\t")
            ok = form.fullmatch(name) and form.fullmatch(path)
            if ok and not name:
                out.append(f"build data: no soname: {path}")
            else:
                out.append("build data: soname " + (f"{name} is {path}" if ok else "(entry not in its form)"))
    return "\n".join(out) + "\n"


def read_file(path):
    with open(path, "rb") as fh:
        return fh.read()


def loaded(lddfile, root, read=read_file):
    """The libraries the binaries load, from the concatenated `ldd` output
    (`== BUILD BINARY` before each binary's), with ROOT the work's fuzz
    folder; prints `library:` and `binary:` lines (see the module doc). A
    path is normalised before it is read as inside a build tree or not (D3's
    N1 on #985), and a `=>` line that is neither the found form nor the not
    found form is refused (D3's N2)."""
    msgs, libs, bins, listed, cur = [], set(), set(), {}, None

    def refuse(m):
        if m not in msgs:
            msgs.append(m)

    for x in text(lddfile).split("\n"):
        if x.startswith("== "):
            b, _, binary = x[3:].partition(" ")
            cur = (b, binary)
            listed[cur] = 0
            continue
        if cur is None:
            continue
        b, binary = cur
        nf = re.fullmatch(r"\s*(\S+) => not found", x)
        m = re.fullmatch(r"\s*(\S+) => (/\S*) \(0x[0-9a-f]+\)", x)
        if nf:
            listed[cur] += 1
            refuse(f"a library the binaries load was not found: {nf.group(1)} (for {posixpath.basename(binary)} in {b})")
            continue
        if not m:
            if "=>" in x:
                first = x.split("=>")[0].strip()
                listed[cur] += 1
                refuse("an ldd line was not read: "
                       + (first if re.fullmatch(r"[A-Za-z0-9_.+-]+", first) else "(name not in its form)")
                       + f" (for {posixpath.basename(binary)} in {b})")
            continue
        listed[cur] += 1
        name, path = m.groups()
        npath = posixpath.normpath(path)
        own = f"{root}/{b}/zeek-9.0.1/build/"
        inside = npath.startswith(own)
        if npath.startswith(root + "/") and not inside:
            refuse(f"a library resolved into another build folder: {name} (for {b})")
            continue
        if name in BUILD_SONAMES and not inside:
            refuse(f"a build-tree library resolved outside the build tree: {name} -> {npath}")
            continue
        if name in RUNNER_SONAMES and inside:
            refuse(f"a runner library's name resolved inside the build tree: {name} -> {npath[len(own):]}")
            continue
        if inside and name not in BUILD_SONAMES:
            refuse(f"a library resolved inside the build tree is not one of the listed ones: {name} -> {npath[len(own):]}")
            continue
        try:
            digest = sha(read(npath))
        except OSError:
            refuse(f"a library the binaries load cannot be read: {name}")
            continue
        if inside:
            bins.add(f"binary: {b} {digest} {npath[len(own):]}")
        else:
            libs.add(f"library: {name} {digest}")
    for (b, binary), n in listed.items():
        if n == 0:
            refuse(f"ldd listed no library for {posixpath.basename(binary)} in {b}")
    if not listed:
        refuse("ldd was not read for any binary")
    if msgs:
        raise Refused("\n".join(msgs))
    return "".join(x + "\n" for x in sorted(libs) + sorted(bins))


# --- the README (D3-b) --------------------------------------------------------

def readme(template, run_id, commit):
    if not re.fullmatch(r"[0-9]+", run_id or "") or not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        raise Refused("the run id or the commit is not in its form")
    t = text(template)
    if t.count("@RUN_ID@") != 1 or t.count("@COMMIT@") != 1 or len(re.findall(r"@[A-Z_]+@", t)) != 2:
        raise Refused("the README template does not hold exactly its two fields")
    return t.replace("@RUN_ID@", run_id).replace("@COMMIT@", commit)


# --- glibc's source package (D1's ruling 7669747140) ---------------------------

def dsc_files(t):
    """{name: (size, sha256)} of a .dsc's text, from its Checksums-Sha256."""
    out, on = {}, False
    for x in t.replace("\r\n", "\n").split("\n"):
        if x.startswith("Checksums-Sha256:"):
            on = True
            continue
        if on and x.startswith(" "):
            h, size, name = x.split()
            if not re.fullmatch(r"[0-9a-f]{64}", h) or not re.fullmatch(r"[A-Za-z0-9.+~_-]+", name):
                raise Refused("glibc's .dsc lists a file not in its form")
            out[name] = (int(size), h)
        elif on:
            break
    if not out:
        raise Refused("glibc's .dsc lists no file")
    return out


def check_dsc(files):
    """files maps each name in glibc-src to its bytes. Returns the .dsc's
    name; raises Refused."""
    dscs = [n for n in files if n.endswith(".dsc")]
    if len(dscs) != 1 or not dscs[0].startswith("glibc_"):
        raise Refused("glibc's source package has not exactly one .dsc")
    want = dsc_files(files[dscs[0]].decode("utf-8", "replace"))
    if set(files) != set(want) | {dscs[0]}:
        raise Refused("glibc's source package does not hold exactly the files its .dsc lists")
    for name, (size, h) in want.items():
        if len(files[name]) != size or sha(files[name]) != h:
            raise Refused("glibc's source package does not match its .dsc")
    return dscs[0]


def dsc_dir(d):
    files = {}
    for n in os.listdir(d):
        p = os.path.join(d, n)
        if not os.path.isfile(p):
            raise Refused("glibc's source package holds a folder")
        with open(p, "rb") as fh:
            files[n] = fh.read()
    return check_dsc(files)


# --- the record -----------------------------------------------------------------

def record_fields(t):
    """{key: [values]} of a record's `key: value` lines."""
    out = {}
    for x in t.split("\n"):
        k, sep, v = x.partition(": ")
        if sep and not x.startswith("#"):
            out.setdefault(k, []).append(v.strip())
    return out


def runner_lines(fields):
    """The runner keys' values; raises Refused when one is absent, empty or
    unknown."""
    out = {}
    for k in RUNNER_KEYS:
        v = fields.get(k, [])
        if len(v) != 1 or not v[0] or "unknown" in v[0].split():
            raise Refused("a record field is empty or unknown")
        out[k] = v[0]
    return out


def check_record(t):
    """D7's condition 3 with D6's N3: the GCC line holds a path or `none`, and
    libc6-dev's, bison's and flex's versions are on the packages line."""
    fields = record_fields(t)
    runner_lines(fields)
    gcc = fields["gcc installation"][0]
    if gcc != "none" and not gcc.startswith("/"):
        raise Refused("the record's GCC installation is neither a path nor none")
    for p in ("libc6-dev", "bison", "flex"):
        if not re.search(rf"(^| ){re.escape(p)}=\S", fields["packages"][0]):
            raise Refused("the record's packages line lacks a version it must name")
    if not re.fullmatch(r"sha256 [0-9a-f]{64} \(\d+ packages\)", fields["package list"][0]):
        raise Refused("the record's package list line is not in its form")
    return fields


# --- the tar ----------------------------------------------------------------------

def check_members(tf, kind, work):
    """D3's condition 2 and D1's ruling 7669747140: every member lies under
    one of the roots; links stay inside them. Returns {name: member}."""
    roots = ["fuzz/" + r for r in ROOTS[kind]] + ["fuzz/" + GLIBC]
    seen, out = set(), {}
    for m in tf.getmembers():
        n = m.name.rstrip("/")
        parts = n.split("/")
        if n.startswith("/") or ".." in parts or not any(n == r or n.startswith(r + "/") for r in roots):
            raise Refused("the tar was refused on its member list")
        if not (m.isfile() or m.isdir() or m.issym() or m.islnk()):
            raise Refused("the tar was refused on its member list")
        if m.issym():
            tgt = m.linkname if m.linkname.startswith("/") else posixpath.join(work, posixpath.dirname(n),
                                                                                m.linkname)
            if not any(in_tree(tgt, posixpath.join(work, r)) for r in roots):
                raise Refused("the tar was refused on its member list")
        if m.islnk() and not any(m.linkname == r or m.linkname.startswith(r + "/") for r in roots):
            raise Refused("the tar was refused on its member list")
        seen.add(next(r for r in roots if n == r or n.startswith(r + "/")))
        out[n] = m
    if seen != set(roots):
        raise Refused("the tar was refused on its member list")
    return out


def read_member(tf, members, name):
    m = members.get(name)
    if m is None or not m.isfile():
        return None
    return tf.extractfile(m).read()


def manifest():
    out = []
    for x in text(MANIFEST).split("\n"):
        if x:
            h, _, p = x.partition("  ")
            out.append((p, h))
    return out


def tar_check(tar, kind, work, run_id, commit, copyright_sources=None, license_md=LICENSE_MD):
    """The build job's checks on its own tar, before the upload; raises
    Refused."""
    src = copyright_sources or COPYRIGHT
    e = env()
    with tarfile.open(tar, "r:") as tf:
        members = check_members(tf, kind, work)
        first = ROOTS[kind][0]
        rec = read_member(tf, members, f"fuzz/{first}/record.txt")
        if rec is None:
            raise Refused("the record is missing")
        fields = check_record(rec.decode("utf-8", "replace"))
        if fields.get("work") != [work]:
            raise Refused("the record's work path is not this job's")
        want_notice = set()
        for b in ROOTS[kind]:
            # D7's condition 1 with D6's N1: every licence file of the pinned
            # manifest, hashed as read from this folder in the tar.
            for p, h in manifest():
                data = read_member(tf, members, f"fuzz/{b}/zeek-9.0.1/{p}")
                if data is None:
                    raise Refused(f"a licence file is missing in {b}: {p}")
                if sha(data) != h:
                    raise Refused(f"a licence file differs from its pin in {b}: {p}")
            # D7's condition 2 with D3-a, D3-b, D6's N2 and B3.
            names = {n[len(f"fuzz/{b}/notices/"):] for n, m in members.items()
                     if n.startswith(f"fuzz/{b}/notices/") and n != f"fuzz/{b}/notices"}
            if names != set(NOTICES):
                raise Refused(f"notices/ in {b} does not hold exactly its five files")
            got = {n: read_member(tf, members, f"fuzz/{b}/notices/{n}") for n in NOTICES}
            if any(v is None for v in got.values()):
                raise Refused(f"notices/ in {b} does not hold exactly its five files")
            if got["README"].decode("utf-8", "replace") != readme(TEMPLATE, run_id, commit):
                raise Refused(f"the README in {b} is not the template with the run id and commit")
            with open(license_md, "rb") as fh:
                lic = fh.read()
            if got["LICENSE.md"] != lic:
                raise Refused(f"LICENSE.md in {b} is not the checkout's")
            for n, p in src.items():
                if not os.path.isfile(p):
                    raise Refused(f"the copyright file's source path is missing: {p}")
                with open(p, "rb") as fh:
                    if got[n] != fh.read() or not got[n]:
                        raise Refused(f"{n} in {b} is not the runner's file")
            crt = got["compiler-rt-LICENSE.TXT"]
            if sha(crt) != e.get("HR25_FUZZ_COMPILER_RT_LICENSE_SHA256") or NCSA.encode() not in crt:
                raise Refused(f"compiler-rt-LICENSE.TXT in {b} is not LLVM's text at the pin")
            for n in NOTICES:
                want_notice.add(f"{b} {sha(got[n])} {n}")
        # D6's N2: the record's hashes of notices/ are the files in the tar.
        if set(fields.get("notice", [])) != want_notice:
            raise Refused("the record's notices hashes differ from the files in the tar")
        # glibc's source, from the tar, against its .dsc and the record.
        files = {n[len(f"fuzz/{GLIBC}/"):]: read_member(tf, members, n) for n, m in members.items()
                 if n.startswith(f"fuzz/{GLIBC}/")}
        if any(v is None or "/" in k for k, v in files.items()):
            raise Refused("glibc's source package holds a folder")
        dsc = check_dsc(files)
        ver = dsc[len("glibc_"):-len(".dsc")]
        libc = re.search(r"(?:^| )libc6-dev=(\S+)", fields["packages"][0]).group(1)
        if fields.get("glibc source") != [f"glibc {libc}"] or libc.split(":", 1)[-1] != ver:
            raise Refused("glibc's source package is not at the version the record names")
        if set(fields.get("glibc source file", [])) != {f"{sha(v)} {k}" for k, v in files.items()}:
            raise Refused("the record's glibc source files differ from the tar's")
    return 0


# --- the hand-over (D6's L1 to L3; D7's conditions 1 to 5) -----------------------

def compare_runner(a, b):
    """Equal runner lines of two records, else Refused; the whole package
    list's line is not compared (see NOT_COMPARED)."""
    ra, rb = runner_lines(a), runner_lines(b)
    if {k: v for k, v in ra.items() if k not in NOT_COMPARED} != {k: v for k, v in rb.items() if k not in NOT_COMPARED}:
        raise Refused("the build runner and the fuzz runner differ")


LIST_LINE = r"[a-z0-9.+:-]+=[A-Za-z0-9.+~:-]+"
NAME_FORM = r"[a-z0-9][a-z0-9.+-]*(:[a-z0-9-]+)?"
ALIASED = ("/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/")


def package_diff(build_list, here_list):
    """The lines that differ between two package lists, package=version only."""
    a = {x for x in build_list.split("\n") if re.fullmatch(LIST_LINE, x)}
    b = {x for x in here_list.split("\n") if re.fullmatch(LIST_LINE, x)}
    return sorted(a ^ b)


def list_lines(diff):
    return "".join("\n  " + x for x in diff)


def relevant_diff(build_list, here_list, names, here_must_hold=True):
    """The differing lines of the packages in NAMES (one per line; an
    architecture suffix is not part of the match) between two package lists.
    Refuses a name or a line that is not in its form, and a name that this
    runner's list lacks (a name comes from this runner's dpkg), unless
    here_must_hold is false (two build jobs' lists)."""
    keys = set()
    for n in names.split("\n"):
        if n:
            if not re.fullmatch(NAME_FORM, n):
                raise Refused("a package name is not in its form")
            keys.add(n.split(":")[0])
    if not keys:
        raise Refused("no package is named for the comparison")
    picked = []
    for t in (build_list, here_list):
        sel = [x for x in t.split("\n") if x.split("=")[0].split(":")[0] in keys]
        if any(not re.fullmatch(LIST_LINE, x) for x in sel):
            raise Refused("a package line is not in its form")
        picked.append("\n".join(sel))
    if here_must_hold and keys - {x.split("=")[0].split(":")[0] for x in picked[1].split("\n")}:
        raise Refused("a package that the run reads is not in this runner's list")
    return package_diff(*picked)


def candidates(path, resolve):
    """The forms of a path that a dpkg file list may hold it under: as given,
    under /usr when its first folder is merged into /usr (and a /usr form
    also without it, for a list written the older way), with its folder
    resolved, and fully resolved."""
    d, b = posixpath.split(path)
    out = [path, posixpath.join(resolve(d), b), resolve(path)]
    if path.startswith(ALIASED):
        out.append("/usr" + path)
    out = [c.replace("\\", "/") for c in out]
    return out + [c[len("/usr"):] for c in out if c.startswith("/usr/") and c[len("/usr"):].startswith(ALIASED)]


def owner_names(paths, info, out, exclude=None, resolve=os.path.realpath):
    """The packages that own the files PATHS names (see the module doc);
    writes their names to OUT and returns the line to print."""
    strict, swept = [], []
    for x in text(paths).split("\n"):
        if not x:
            continue
        k, _, p = x.partition("\t")
        if k not in ("strict", "sweep") or not (p.startswith("/") or os.path.isabs(p)):
            raise Refused("a path line is not in its form")
        if k == "strict":
            if not (exclude and p.startswith(exclude)):
                strict.append(p)
        else:
            for d, dirs, files in os.walk(p):
                swept.extend(os.path.join(d, n).replace("\\", "/") for n in files + [n for n in dirs
                                                                                  if os.path.islink(os.path.join(d, n))])
    want = {c: None for p in strict + swept for c in candidates(p, resolve)}
    held = {}
    for fn in sorted(os.listdir(info)):
        if not fn.endswith(".list"):
            continue
        pkg = fn[:-len(".list")]
        if not re.fullmatch(NAME_FORM, pkg):
            continue
        # A file name that is not UTF-8 is not a refusal: the bytes are kept
        # as they are and match no wanted path.
        for line in text(os.path.join(info, fn), "surrogateescape").split("\n"):
            if line in want:
                held.setdefault(line, set()).add(pkg)

    def own(p):
        return set().union(*(held.get(c, set()) for c in candidates(p, resolve)))

    names, ownerless = set(), []
    for p in strict:
        o = own(p)
        names |= o
        if not o:
            b = posixpath.basename(p)
            ownerless.append("no package owns a file the run reads: "
                        + (b if re.fullmatch(r"[A-Za-z0-9_.+~-]+", b) else "(name not in its form)"))
    unowned = 0
    for p in swept:
        o = own(p)
        names |= o
        unowned += not o
    if ownerless:
        raise Refused("\n".join(sorted(set(ownerless))[:20]))
    with open(out, "w", encoding="ascii", newline="\n") as fh:
        fh.write("".join(n + "\n" for n in sorted(names)))
    return (f"packages that own what the run reads: {len(names)} (from {len(strict)} named files and "
            f"{len(swept)} in swept folders; {unowned} swept files have no owner and are not compared by this rule)")


def packages_check(here, names, builds):
    """Equal versions of NAMES's packages in each build list and this one."""
    h, w = text(here), text(names)
    d = sorted({x for b in builds for x in relevant_diff(text(b), h, w)})
    if d:
        raise Refused("the build runner and the fuzz runner differ" + list_lines(d))
    return "packages that matter: equal in the build runner's list and this one's"


def check_pins(record, pins):
    """Every line of PINS (the sources and settings of this checkout, as the
    record writes them) is a line of the record: a build made from other
    patches, mutator, sanitizer or coverage flags is refused."""
    have = set(record.split("\n"))
    if any(x not in have for x in pins.split("\n") if x):
        raise Refused("the build was made from other sources or settings than this checkout's")


def differ(build_list, here_list, relevant):
    """The refusal of a runner difference: the packages that matter, then the
    whole lists' other differences, as package lines only."""
    whole = package_diff(build_list, here_list)
    return Refused("the build runner and the fuzz runner differ" + list_lines(relevant)
                   + (f"\nthe whole package lists differ in {len(whole)} lines (recorded, not compared):"
                      + list_lines(whole) if whole else ""))


def pre(tar, kind, work, runner, packages, names, pins, build_record=None):
    with tarfile.open(tar, "r:") as tf:
        members = check_members(tf, kind, work)
        first = ROOTS[kind][0]
        rec = read_member(tf, members, f"fuzz/{first}/record.txt")
        pk = read_member(tf, members, f"fuzz/{first}/packages.txt")
    if rec is None or pk is None:
        raise Refused("the record is missing")
    fields = record_fields(rec.decode("utf-8", "replace"))
    if fields.get("work") != [work]:
        raise Refused("the tar was refused on its path")
    check_pins(rec.decode("utf-8", "replace"), text(pins))
    here, build_pk, here_pk, wanted = record_fields(text(runner)), pk.decode("utf-8", "replace"), text(packages), text(names)
    try:
        compare_runner(fields, here)
    except Refused as r:
        if "differ" not in str(r):
            raise
        raise differ(build_pk, here_pk, relevant_diff(build_pk, here_pk, wanted))
    d = relevant_diff(build_pk, here_pk, wanted)
    if d:
        raise differ(build_pk, here_pk, d)
    if kind == "leak":
        try:
            compare_runner(fields, record_fields(text(build_record)))
            if relevant_diff(text(os.path.join(os.path.dirname(build_record), "packages.txt")), build_pk, wanted, False):
                raise Refused("the build runner and the fuzz runner differ")
        except Refused as r:
            raise Refused("the leak build's runner differs from the build job's" if "differ" in str(r) else str(r))
    return 0


def post(record, libraries, binaries):
    fields = record_fields(text(record))
    lib = record_fields(text(libraries)).get("library", [])
    if not lib or sorted(fields.get("library", [])) != sorted(lib):
        raise Refused("the runner libraries the binaries load differ from the record")
    binl = record_fields(text(binaries)).get("binary", [])
    if not binl or sorted(fields.get("binary", [])) != sorted(binl):
        raise Refused("the binaries differ from the record")
    return 0


def main(argv):
    try:
        if len(argv) == 4 and argv[0] == "links":
            links(argv[1], argv[2], argv[3])
            sys.stdout.write("links: ok\n")
            return 0
        if len(argv) == 3 and argv[0] == "show":
            sys.stdout.write(build_data(text(argv[1]), text(argv[2])))
            return 0
        if len(argv) == 3 and argv[0] == "loaded":
            sys.stdout.write(loaded(argv[1], argv[2]))
            return 0
        if len(argv) == 2 and argv[0] == "readme":
            sys.stdout.write(readme(argv[1], os.environ.get("GITHUB_RUN_ID"), os.environ.get("GITHUB_SHA")))
            return 0
        if len(argv) == 2 and argv[0] == "dsc":
            dsc_dir(argv[1])
            return 0
        if len(argv) == 2 and argv[0] == "dsc-files":
            sys.stdout.write("".join(n + "\n" for n in sorted(dsc_files(text(argv[1])))))
            return 0
        if len(argv) == 4 and argv[0] == "tar-check" and argv[2] in ROOTS:
            tar_check(argv[1], argv[2], argv[3], os.environ.get("GITHUB_RUN_ID"), os.environ.get("GITHUB_SHA"))
            sys.stdout.write("tar-check: ok\n")
            return 0
        if len(argv) in (8, 9) and argv[0] == "pre" and argv[2] in ROOTS:
            return pre(*argv[1:])
        if len(argv) in (4, 5) and argv[0] == "owners":
            sys.stdout.write(owner_names(*argv[1:]) + "\n")
            return 0
        if len(argv) >= 4 and argv[0] == "packages-check":
            sys.stdout.write(packages_check(argv[1], argv[2], argv[3:]) + "\n")
            return 0
        if len(argv) == 3 and argv[0] == "list-diff":
            d = package_diff(text(argv[1]), text(argv[2]))
            sys.stdout.write(f"the whole package lists differ in {len(d)} lines (recorded, not compared):"
                             + list_lines(d) + "\n" if d else "the whole package lists are equal\n")
            return 0
        if len(argv) == 4 and argv[0] == "post":
            return post(*argv[1:])
    except Refused as r:
        sys.stdout.write(str(r) + "\n")
        return 1
    sys.stderr.write(__doc__.split("Usage:")[1])
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
