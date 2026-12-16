#!/bin/sh
# HR-25's sanitizer fuzz run (brief HR25-B3; docs/phase4/D4-hr25-design.md,
# section 5). D4 wrote it; D1 dispatches it from
# .github/workflows/d4-zeek-dnp3-hr25-fuzz.yml on GitHub-hosted runners,
# never on the owner's PC, and a D6 instance judges it. HR-23's fuzz.sh is a
# separate file and unchanged; this reads only hr25_fuzz.env and build.env.
#
# Two jobs (D1's ruling 7669590487 on #823, option C): the build job runs
# `build` and nothing else, and uploads the one tar it makes; the fuzz job
# runs `unpack` and the modes after it. The first smoke run's second build job
# (run 49740815328; its workflow is removed, HR25-B3-F) ran `build-leak` and
# nothing else; the second smoke run (49767196633) had one job, `fuzz`, and ran
# no build. No workflow runs that mode now.
#
# Usage: hr25_fuzz.sh build WORK   checks every input (build.sh verify, then
#                                  hr25_fuzz.env's pins), fetches glibc's
#                                  source package and LLVM's compiler-rt
#                                  licence, builds C1p, C2 and C2A's two fuzz
#                                  targets with ASan, UBSan and coverage,
#                                  checks their compile, link and NEEDED
#                                  lines, writes notices/ and the build
#                                  record, and packs and checks the build
#                                  tar, WORK/hr25-build.tar, whose SHA-256 it
#                                  writes to GITHUB_OUTPUT
#        hr25_fuzz.sh unpack WORK KIND TAR SHA256
#                                  checks TAR (KIND build, or leak, which
#                                  only the removed smoke workflow used)
#                                  against SHA256, its member list,
#                                  its path, the record's sources and
#                                  settings against this checkout's, and the
#                                  record's runner against this one's (the
#                                  packages that matter by D7's rule, not the
#                                  whole list), then unpacks it and checks
#                                  the binaries, the libraries they load and
#                                  those libraries' packages against the
#                                  record and the build runner's list
#        hr25_fuzz.sh seeds WORK   writes the captures, converts them with
#                                  hr25_seeds.py, checks the corpus pin, and
#                                  runs the bit-7 check (row fuzz-bit7)
#        hr25_fuzz.sh campaign WORK TARGET
#                                  runs TARGET (dnp3_tcp or dnp3_udp) on the
#                                  three builds at once, for
#                                  HR25_FUZZ_SECONDS, and ends
#                                  HR25_FUZZ_SECONDS plus
#                                  HR25_FUZZ_PAD_SECONDS after it began
#        hr25_fuzz.sh replay WORK  replays every input that gave a report,
#                                  alone, on the three builds, then each
#                                  cov-delete seed alone on C2A with its
#                                  profiles merged per target, and ends
#                                  HR25_FUZZ_REPLAY_PAD_SECONDS after it began
#        hr25_fuzz.sh coverage WORK
#                                  replays C2A's final corpus of each target
#                                  for coverage, writes the coverage
#                                  condition without printing it, and ends
#                                  HR25_FUZZ_COVERAGE_PAD_SECONDS after it
#                                  began
#        hr25_fuzz.sh summary WORK prints the summary: the verdict and counts
#   The smoke runs' acceptance tests only (runs 49740815328 and 49767196633;
#   the smoke workflow is removed and the campaign never runs them; no
#   workflow runs these three modes now, and they are kept as measured):
#        hr25_fuzz.sh build-leak WORK
#                                  builds the fuzz-lsan control (C2A with
#                                  the interpreter's delete on remake left
#                                  out of Drop), and packs and checks its
#                                  tar, WORK/hr25-build-leak.tar, as `build`
#        hr25_fuzz.sh lsan-control WORK
#                                  replays each cov-delete seed alone on C2A
#                                  with its own profile, for its reach of the
#                                  remake site, and on that build under
#                                  HR-25's options, with libFuzzer's leak
#                                  check off and ASan's on, and under
#                                  detect_leaks=0; the judge compares them
#                                  replay by replay and prints the counts,
#                                  summed over both targets (D6's ruling on
#                                  #823, section 2)
#        hr25_fuzz.sh bit7-control WORK
#                                  runs the bit-7 check with a harness that
#                                  reads bit 1, which must refuse, Zeek's
#                                  corpus among what it refuses
#
# Disclosure (HR-23 design section 4.6; owner items 18 and 20). Everything a
# fuzzer, a replay or a sanitizer writes goes to WORK/fuzz/private, which no
# step prints or uploads; every fuzzer call names an artifact prefix there,
# since libFuzzer writes a crashing input to its prefix even when it runs one
# file (D3's N2 on #823). Only `summary` and `lsan-control` print results,
# and they print only what hr25_judge.py writes: fixed words, counts and
# pinned hashes (test_hr25_fuzz.py). The kernel's log is read only for a
# count, into the private folder (D3's 7669411253). The build tar holds only
# the build folders and glibc's source, made before any fuzzer runs
# (hr25_build.py). The build step prints build data, before any fuzzer runs
# and from pinned inputs only: each binary's NEEDED entries and run path and
# the build tree's shared objects by soname (hr25_build.py `show`), and the
# refusals of `links` and `loaded`, each naming the soname, token or path it
# refused (D6's N4 on #823; D7's statement of 2026-12-16). Every build, campaign and replay runs with no network
# (`nonet`). Nothing here captures traffic or contacts a device.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
patchdir=$(cd "$here/.." && pwd)
root=$(cd "$here/../../../../../.." && pwd)
mode=$1
work=$2
. "$patchdir/build.env"
. "$here/hr25_fuzz.env"
mkdir -p "$work"
work=$(cd "$work" && pwd)
f=$work/fuzz
priv=$f/private
mkdir -p "$priv"
chmod 700 "$priv"
fail() { echo "hr25_fuzz.sh: $*" >&2; exit 1; }
pin() {
  h=$(sha256sum < "$1" | cut -c1-64)
  [ "$h" = "$2" ] || fail "$(basename "$1") has SHA-256 $h, not the pin $2"
}
V=$HR25_FUZZ_CLANG
TARGETS="dnp3_tcp dnp3_udp"
BUILDS="c1p c2 c2a"

# The command with no network: a new network namespace, as the caller's
# own user. The environment is only what the caller names after `env`.
nonet() {
  if [ "$(id -u)" = 0 ]; then
    unshare --net -- env -i HOME="$HOME" PATH="$PATH" "$@"
  else
    sudo -n unshare --net -- setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups -- \
      env -i HOME="$HOME" PATH="$PATH" "$@"
  fi
}

# The pad: sleep until the second $1 since the epoch, so that a step's
# length does not show whether a run in it stopped on a report. A step
# already past its end does not sleep (GNU sleep refuses a negative time).
pad() {
  left=$(($1 - $(date +%s)))
  [ "$left" -le 0 ] || sleep "$left"
}

# The libFuzzer options of every campaign and replay (hr25_fuzz.env; the
# fuzz- rows).
fopts="-timeout=$HR25_FUZZ_TIMEOUT -rss_limit_mb=$HR25_FUZZ_RSS_LIMIT_MB -max_len=$HR25_FUZZ_MAX_LEN -seed=$HR25_FUZZ_SEED -detect_leaks=$HR25_FUZZ_DETECT_LEAKS -report_slow_units=$HR25_FUZZ_SLOW_UNITS -print_final_stats=1"

# One build's fuzzer TARGET, under nonet, stopped at LIMIT seconds by
# `timeout` inside nonet; the caller redirects its output into
# WORK/fuzz/private. ASAN names the sanitizer options (HR-25's unless the
# caller gives others: lsan-control only).
# Usage: fuzzer BUILD TARGET LIMIT ARGS...
fuzzer() {
  fz_b=$1 fz_t=$2 fz_lim=$3
  shift 3
  zp=$(cat "$f/$fz_b/zeekpath")
  nonet env ZEEKPATH="$zp" ASAN_OPTIONS="${ASAN:-$HR25_FUZZ_ASAN_OPTIONS}" UBSAN_OPTIONS="$HR25_FUZZ_UBSAN_OPTIONS" \
    LLVM_PROFILE_FILE="${PROFILE:-$priv/discard-%p.profraw}" \
    timeout -k "$HR25_FUZZ_KILL_SECONDS" "$fz_lim" \
    "$f/$fz_b/zeek-9.0.1/build/src/fuzzers/zeek-$fz_t-fuzzer" $fopts "$@"
}

# The lcov export, DNP3.cc only, of C2A's profiles in folder $1 for target
# $2, each tool stopped at HR25_FUZZ_TOOL_LIMIT; a failure leaves no
# lcov.info, which the judge reads as not reached or unknown.
lcov_c2a() {
  lc_s=$f/c2a/zeek-9.0.1
  ls "$1/"*.profraw > /dev/null 2>&1 || return 0
  if ! { timeout -k "$HR25_FUZZ_KILL_SECONDS" "$HR25_FUZZ_TOOL_LIMIT" \
           llvm-profdata-$V merge -sparse "$1/"*.profraw -o "$1/merged.profdata" > "$1/tools.log" 2>&1 &&
         timeout -k "$HR25_FUZZ_KILL_SECONDS" "$HR25_FUZZ_TOOL_LIMIT" \
           llvm-cov-$V export -format=lcov -instr-profile="$1/merged.profdata" \
           "$lc_s/build/src/fuzzers/zeek-$2-fuzzer" -object "$lc_s/build/$(cat "$f/c2a/sharedlib")" \
           "$lc_s/src/analyzer/protocol/dnp3/DNP3.cc" > "$1/lcov.info" 2>> "$1/tools.log"; }; then
    rm -f "$1/lcov.info"
  fi
}

# The runner's state as each job reads it on its own runner (D7's
# conditions 1 to 3 on #823): $1 is this runner's whole package list. The
# list is recorded, with its hash, and is not compared: GitHub-hosted hosts
# of one image version differ in host packages (kernels, cloud agents,
# storage libraries) that no run reads (D1's 7764929020). What is compared:
# these lines, and the versions of the packages that matter, found by
# toolchain_paths, loaded_paths and hr25_build.py `owners` on each job's own
# runner.
dpkg_list() { dpkg-query -W -f '${binary:Package}=${Version}\n' | LC_ALL=C sort; }
runner_state() {
  echo "runner image: ${ImageOS:-unknown} ${ImageVersion:-unknown}"
  echo "clang: $(clang-$V --version | head -1)"
  echo "llvm-profdata: $(llvm-profdata-$V --version 2>&1 | grep -i 'llvm version' | head -1 | sed 's/^ *//')"
  echo "llvm-cov: $(llvm-cov-$V --version 2>&1 | grep -i 'llvm version' | head -1 | sed 's/^ *//')"
  echo "gcc installation: $(clang-$V -v 2>&1 | sed -n 's/^Selected GCC installation: //p' | head -1 | grep . || echo none)"
  # shellcheck disable=SC2086
  echo "packages: $(dpkg-query -W -f '${Package}=${Version} ' $HR25_FUZZ_PACKAGES libc6-dev 2> /dev/null)"
  echo "package list: sha256 $(sha256sum < "$1" | cut -c1-64) ($(wc -l < "$1") packages)"
}

# The sources and settings the binaries were built from, as the record
# writes them and as `pre` checks them against this checkout's (so that a
# build tar made at another commit is refused).
pin_lines() {
  echo "tarball: sha256 $ZEEK_TARBALL_SHA256 (build.sh verify: signature by subkey $ZEEK_SIGNING_SUBKEY_FPR)"
  echo "option (i)'s patch: sha256 $HR23_PATCH_SHA256 (C2 and C2A)"
  echo "A's patch: sha256 $HR25_PATCH_SHA256 (C2A only)"
  echo "harness patch: sha256 $HR25_FUZZ_HARNESS_SHA256 (all three)"
  echo "mutator: sha256 $HR25_FUZZ_MUTATOR_SHA256, bad-CRC share $HR25_FUZZ_BADCRC, sequence share p $HR25_FUZZ_SEQ_P (all three)"
  echo "sanitizers: $HR25_FUZZ_SANITIZERS, UB checks $HR25_FUZZ_UB_CHECKS, -fno-sanitize-recover for them; checked on the compile lines of binpac's runtime and DNP3.cc in each build"
  echo "coverage flags: $HR25_FUZZ_COVERAGE_FLAGS (all three)"
}

# The host a job runs on, recorded and not compared (D7 on #823): what can
# change how a run behaves or how fast it goes, and never what the binaries
# are. ROOT ($1, empty on a runner) is the root of /proc and /sys.
host_state() {
  hr=${1:-}
  hv() { { cat "$hr$1" 2> /dev/null || echo unavailable; } | head -1 | tr -cd 'A-Za-z0-9 ._()@:/-' ; }
  # The kernel creates the two ASLR files readable by root only (mode 0600).
  hs() { { sudo -n cat "$hr$1" 2> /dev/null || echo unavailable; } | head -1 | tr -cd 'A-Za-z0-9 ._()@:/-' ; }
  echo "kernel (recorded, not compared): $(uname -r)"
  echo "kernel settings (recorded, not compared): randomize_va_space $(hv /proc/sys/kernel/randomize_va_space), mmap_rnd_bits $(hs /proc/sys/vm/mmap_rnd_bits), mmap_rnd_compat_bits $(hs /proc/sys/vm/mmap_rnd_compat_bits), ptrace_scope $(hv /proc/sys/kernel/yama/ptrace_scope), transparent_hugepage $( { sed -n 's/.*\[\(.*\)\].*/\1/p' "$hr/sys/kernel/mm/transparent_hugepage/enabled" 2> /dev/null | head -1 | grep . || echo unavailable; } | tr -cd 'a-z'), max_map_count $(hv /proc/sys/vm/max_map_count), overcommit_memory $(hv /proc/sys/vm/overcommit_memory)"
  echo "cpu (recorded, not compared): model $( { sed -n 's/^model name[[:space:]]*: //p' "$hr/proc/cpuinfo" 2> /dev/null | head -1 | grep . || echo unavailable; } | tr -cd 'A-Za-z0-9 ._()@-'), flags sha256 $( { sed -n 's/^flags[[:space:]]*: //p' "$hr/proc/cpuinfo" 2> /dev/null | head -1 | tr ' ' '\n' | grep . | LC_ALL=C sort | sha256sum | cut -c1-64; } ), cpus $(nproc 2> /dev/null || echo unavailable), memory $( { sed -n 's/^MemTotal:[[:space:]]*//p' "$hr/proc/meminfo" 2> /dev/null | head -1 | grep . || echo unavailable; } | tr -cd 'A-Za-z0-9 ')"
}

# The files whose packages matter before unpacking (D7's rule, D1's
# 7764929020): the toolchain's executables and the libraries ldd finds for
# them (`strict`: each must have a package owner), and clang's resource
# folder and its GCC installation (`sweep`: files with no owner are counted).
# The loaded libraries' files are named after unpacking (loaded_paths).
toolchain_paths() {
  tab=$(printf '\t')
  for t in clang-$V clang++-$V llvm-profdata-$V llvm-cov-$V; do
    x=$(command -v $t) || { echo "$t is not installed"; return 1; }
    r=$(readlink -f "$x")
    printf 'strict\t%s\nstrict\t%s\n' "$x" "$r"
    ldd "$r" 2> /dev/null | sed -n "s|^[[:space:]]*[^ ]* => \(/[^ ]*\) (0x[0-9a-f]*)\$|strict${tab}\1|p; s|^[[:space:]]*\(/[^ ]*\) (0x[0-9a-f]*)\$|strict${tab}\1|p"
  done
  printf 'sweep\t%s\n' "$(clang-$V -print-resource-dir)"
  g=$(clang-$V -v 2>&1 | sed -n 's/^Selected GCC installation: //p' | head -1)
  [ -z "$g" ] || printf 'sweep\t%s\n' "$g"
}

# The libraries the binaries load, in the files ldd.txt names (the runner's
# and the dynamic loader; hr25_build.py `owners` leaves out the build tree).
loaded_paths() {
  tab=$(printf '\t')
  sed -n "s|^[[:space:]]*[^ ]* => \(/[^ ]*\) (0x[0-9a-f]*)\$|strict${tab}\1|p; s|^[[:space:]]*\(/[^ ]*\) (0x[0-9a-f]*)\$|strict${tab}\1|p" "$f/ldd.txt" | LC_ALL=C sort -u
}

# The names of the packages that matter before unpacking, in file $1: the
# owners of toolchain_paths, and the named packages.
relevant_names() {
  toolchain_paths > "$f/toolchain-paths.txt" || { cat "$f/toolchain-paths.txt"; return 1; }
  python3 -I "$here/hr25_build.py" owners "$f/toolchain-paths.txt" /var/lib/dpkg/info "$1" || return 1
  # shellcheck disable=SC2086
  printf '%s\n' $HR25_FUZZ_PACKAGES libc6-dev >> "$1"
}

# The libraries that the builds' binaries load (D6's L1, extended by D7's
# statement of 2026-12-16 on #823): `ldd` of each, read whole by
# hr25_build.py `loaded`, which prints the runner's shared libraries by
# soname and SHA-256 (`library:`) and the build tree's own by SHA-256 and
# path (`binary:`), and refuses a library not found, a build-tree soname
# resolved outside the build tree and a runner soname resolved inside it.
loaded_libs() {
  for b in "$@"; do
    for x in "$(cat "$f/$b/sharedlib")" $(for t in $TARGETS; do printf 'src/fuzzers/zeek-%s-fuzzer ' "$t"; done); do
      echo "== $b $x"
      # As the fuzzers run, under `env -i` (D3's N3 on #985).
      (cd "$f/$b/zeek-9.0.1/build" && env -i PATH="$PATH" ldd "$x") || true
    done
  done > "$f/ldd.txt"
  python3 -I "$here/hr25_build.py" loaded "$f/ldd.txt" "$f"
}

# The shared objects of the build tree $1: `soname<TAB>path under it` for each
# regular `*.so*` file that is an ELF file, an empty soname for one that has
# none (hr25_build.py `links` refuses it, D6's B2 on #985; a non-ELF file is
# not listed, a symlink has no entry).
list_sonames() {
  (cd "$1" && find . -type f -name '*.so*' | LC_ALL=C sort | while read -r x; do
    readelf -h "$x" > /dev/null 2>&1 || continue
    readelf -d "$x" 2> /dev/null | sed -n "s|.*(SONAME)[^[]*\[\(.*\)\].*|\1	${x#./}|p" | grep . || printf '\t%s\n' "${x#./}"
  done)
}

# Each build's two fuzzers and shared library, by SHA-256.
binaries() {
  for b in "$@"; do
    (cd "$f/$b/zeek-9.0.1/build" && sha256sum "$(cat "$f/$b/sharedlib")" $(for t in $TARGETS; do printf 'src/fuzzers/zeek-%s-fuzzer ' "$t"; done)) |
      while read -r h p; do echo "binary: $b $h $p"; done
  done
}

# The sources the tar carries beside the builds, fetched before any nonet
# step: Ubuntu's glibc source package at libc6-dev's version, checked
# against its .dsc (D1's ruling 7669747140 on #823), and LLVM's
# compiler-rt licence at its pin (D6's B3).
fetch_sources() {
  gs=$f/glibc-src
  rm -rf "$gs"
  mkdir -p "$gs"
  src=$(dpkg-query -W -f '${source:Package}' libc6-dev)
  ver=$(dpkg-query -W -f '${source:Version}' libc6-dev)
  [ "$src" = glibc ] || fail "libc6-dev's source package is not glibc"
  printf '%s\n' "$ver" | grep -qx '[0-9A-Za-z.+~:-]\{1,\}' || fail "libc6-dev's source version is not in its form"
  base=https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/glibc/$ver
  dsc=glibc_${ver#*:}.dsc
  curl -fsSL --retry 3 -o "$gs/$dsc" "$base/$dsc"
  for x in $(python3 -I "$here/hr25_build.py" dsc-files "$gs/$dsc"); do
    curl -fsSL --retry 3 -o "$gs/$x" "$base/$x"
  done
  python3 -I "$here/hr25_build.py" dsc "$gs" || fail "glibc's source package does not match its .dsc; nothing is uploaded"
  curl -fsSL --retry 3 -o "$f/compiler-rt-LICENSE.TXT" "$HR25_FUZZ_COMPILER_RT_LICENSE_URL"
  pin "$f/compiler-rt-LICENSE.TXT" "$HR25_FUZZ_COMPILER_RT_LICENSE_SHA256"
}

# One build, b: the tarball, its patches in their fixed order, the harness
# and the mutator, then the two targets. Object files are removed after the
# build, which the run does not read, so that three builds fit the runner.
build_one() {
  b=$1
  tarball=$work/zeek-src/$(basename "$ZEEK_TARBALL_URL")
  cov=$HR25_FUZZ_COVERAGE_FLAGS
  rm -rf "$f/$b"
  mkdir -p "$f/$b"
  tar xzf "$tarball" -C "$f/$b"
  s=$f/$b/zeek-9.0.1
  case $b in c2|c2a|leak) patch -d "$s" -p1 --fuzz=0 --no-backup-if-mismatch < "$patchdir/hr23-fc-dispatch.patch" > /dev/null ;; esac
  case $b in c2a|leak) patch -d "$s" -p1 --fuzz=0 --no-backup-if-mismatch < "$patchdir/hr25-resync.patch" > /dev/null ;; esac
  if [ $b = leak ]; then
    # The fuzz-lsan control: Drop's delete of the old interpreter, left out.
    dc=$s/src/analyzer/protocol/dnp3/DNP3.cc
    [ "$(grep -c '^        delete endp->interp;$' "$dc")" = 1 ] || fail "leak: not one delete in Drop"
    sed -i '/^        delete endp->interp;$/d' "$dc"
  fi
  patch -d "$s" -p1 --fuzz=0 --no-backup-if-mismatch < "$here/hr25-fuzz-harness.patch" > /dev/null
  cp "$here/hr25-mutator.cc" "$s/src/fuzzers/"
  shares="-DHR25_FUZZ_BADCRC=$HR25_FUZZ_BADCRC -DHR25_FUZZ_SEQ_P=$HR25_FUZZ_SEQ_P"
  (cd "$s" && nonet env CC=clang-$V CXX=clang++-$V LIB_FUZZING_ENGINE=-fsanitize=fuzzer ZEEK_TAILORED_UB_CHECKS=1 \
    CFLAGS="$cov" CXXFLAGS="$cov $shares" LDFLAGS="$cov -fsanitize=address,undefined" \
    ./configure --build-dir=build --generator=Ninja --build-type=debug \
      --sanitizers="$HR25_FUZZ_SANITIZERS" --enable-fuzzers \
      --enable-static-binpac \
      --disable-btest-pcaps --disable-broker-tests --disable-cpp-tests \
      --disable-zkg --disable-zeekctl --disable-javascript --disable-python \
      --disable-cluster-backend-zeromq --disable-af-packet) > "$f/$b/configure.log" 2>&1 \
    || { grep -A8 "CMake Error" "$f/$b/configure.log" | head -60 >&2; fail "$b: configure failed"; }
  nonet env ASAN_OPTIONS=detect_leaks=0:detect_odr_violation=1 ninja -C "$s/build" $(for t in $TARGETS; do printf 'zeek-%s-fuzzer ' "$t"; done) > "$f/$b/ninja.log" 2>&1 \
    || { grep -E 'error|FAILED' "$f/$b/ninja.log" | head -40 >&2; fail "$b: build failed"; }
  sh -c ". '$s/build/zeek-path-dev.sh' && printf '%s' \"\$ZEEKPATH\"" > "$f/$b/zeekpath"
  (cd "$s/build" && find . -name libzeek_fuzzer_shared.so -type f) > "$f/$b/sharedlib"
  [ "$(wc -l < "$f/$b/sharedlib")" = 1 ] || fail "$b: not exactly one libzeek_fuzzer_shared.so in the build"
  python3 -I "$here/hr25_judge.py" flags "$s/build/build.ninja" "$HR25_FUZZ_SANITIZERS" "$HR25_FUZZ_UB_CHECKS" \
    || fail "$b: the compile lines of binpac's runtime or DNP3.cc lack the run's sanitizer flags"
  # D6's B1 on #823: what is compiled, linked and loaded, before any upload.
  (cd "$s/build" && for x in "$(cat "$f/$b/sharedlib")" $(for t in $TARGETS; do printf 'src/fuzzers/zeek-%s-fuzzer ' "$t"; done); do
    echo "== $x"
    readelf -d "$x"
  done) > "$f/$b/needed.txt"
  # The build tree's shared objects by soname (the tie of D7's statement).
  list_sonames "$s/build" > "$f/$b/sonames.txt"
  # What a refusal would otherwise hide, as fixed public build data before
  # the check: each binary's NEEDED entries and run path, and the build
  # tree's shared objects by soname (hr25_build.py `show`; it prints no
  # value that fails its form, and nothing a fuzzer wrote).
  python3 -I "$here/hr25_build.py" show "$f/$b/needed.txt" "$f/$b/sonames.txt"
  python3 -I "$here/hr25_build.py" links "$s/build/build.ninja" "$f/$b/needed.txt" "$f/$b/sonames.txt" \
    || fail "$b: a compile, link or NEEDED line is outside the licence statement's list; nothing is uploaded"
  # What the binaries load, read after this build (D6's N1 on #985): a
  # refusal costs one build, not three.
  ld=$(loaded_libs "$b") || { printf '%s\n' "$ld"; fail "$b: a library the binaries load is refused; nothing is uploaded"; }
  (cd "$s" && sha256sum src/analyzer/protocol/dnp3/DNP3.cc src/analyzer/protocol/dnp3/DNP3.h $(cd "$s" && find build -name 'dnp3_pac.cc' -o -name 'dnp3_pac.h' | sort)) > "$f/$b/generated.sha256"
  find "$s/build" -name '*.o' -type f -delete
  df -h "$work" | tail -1
}

# notices/ in build folder $1 (D7's condition 2, D3-a and D3-b, D6's B3): the
# two copyright files from their named paths only, the checkout's
# LICENSE.md, LLVM's compiler-rt licence at its pin, and the README
# template with the run id and the commit.
notices() {
  n=$f/$1/notices
  rm -rf "$n"
  mkdir -p "$n"
  cp /usr/share/doc/libclang-rt-$V-dev/copyright "$n/libclang-rt-$V-dev.copyright"
  cp /usr/share/doc/libc6-dev/copyright "$n/libc6-dev.copyright"
  cp "$root/LICENSE.md" "$n/LICENSE.md"
  cp "$f/compiler-rt-LICENSE.TXT" "$n/compiler-rt-LICENSE.TXT"
  python3 -I "$here/hr25_build.py" readme "$here/hr25-build-README.txt" > "$n/README" \
    || fail "the README's run id or commit is not in its form"
}

# The build record, inside the tar's first root $1 (D6's N4: it reaches the
# fuzz job inside the tar, whose hash the build job's output carries), for
# the builds after it; and the runner's whole package list beside it.
record() {
  rf=$1
  shift
  dpkg_list > "$f/$rf/packages.txt"
  rec=$f/$rf/record.txt
  ld=$(loaded_libs "$@") || { printf '%s\n' "$ld"; fail "a library the binaries load is refused; nothing is uploaded"; }
  {
    runner_state "$f/$rf/packages.txt"
    host_state
    echo "work: $work"
    echo "$ld"
    echo "glibc source: glibc $(dpkg-query -W -f '${source:Version}' libc6-dev)"
    (cd "$f/glibc-src" && for x in *; do echo "glibc source file: $(sha256sum < "$x" | cut -c1-64) $x"; done)
    echo "compiler-rt licence: sha256 $HR25_FUZZ_COMPILER_RT_LICENSE_SHA256 ($HR25_FUZZ_COMPILER_RT_LICENSE_URL)"
    pin_lines
    echo "against the shipped image: clang $V, debug with -O1, the runner image above and its library versions. The result speaks for the source and the patches, not for the shipped binary (hr25_fuzz.env)"
    for b in "$@"; do
      echo "## $b"
      echo "DNP3 sources:"
      cat "$f/$b/generated.sha256"
      binaries "$b"
      (cd "$f/$b/notices" && for x in *; do echo "notice: $b $(sha256sum < "$x" | cut -c1-64) $x"; done)
    done
  } > "$rec"
  cat "$rec"
}

# The build tar, NAME.tar in WORK, of the build folders given and glibc's
# source, checked before the upload (hr25_build.py tar-check); its SHA-256
# is the build job's one output.
pack() {
  name=$1 kind=$2
  shift 2
  tarf=$work/$name.tar
  rm -f "$tarf"
  (cd "$work" && tar -cf "$tarf" $(for b in "$@"; do printf 'fuzz/%s ' "$b"; done) fuzz/glibc-src)
  python3 -I "$here/hr25_build.py" tar-check "$tarf" "$kind" "$work" \
    || fail "the build tar failed its checks; nothing is uploaded"
  h=$(sha256sum < "$tarf" | cut -c1-64)
  echo "build tar: sha256 $h, $(wc -c < "$tarf") octets"
  [ -z "${GITHUB_OUTPUT:-}" ] || echo "sha256=$h" >> "$GITHUB_OUTPUT"
  # The build job's disk at its peak, the build folders and the tar (D6's N5).
  df -h "$work" | tail -1
}

# Checks every input and fetches the sources the tar carries, before any
# nonet step.
inputs() {
  sh "$patchdir/build.sh" verify "$work"
  pin "$here/hr25-fuzz-harness.patch" "$HR25_FUZZ_HARNESS_SHA256"
  pin "$here/hr25-mutator.cc" "$HR25_FUZZ_MUTATOR_SHA256"
  for p in clang-$V clang++-$V llvm-profdata-$V llvm-cov-$V readelf curl; do
    command -v $p > /dev/null || fail "$p is not installed"
  done
  fetch_sources
}

# The kernel's OOM-kill lines, counted and never printed (D3's 7669411253):
# a number, or `-` when the log cannot be read.
oom_lines() {
  k=$(sudo -n dmesg 2> /dev/null) || { echo -; return 0; }
  printf '%s\n' "$k" | grep -ci 'out of memory: killed process' || true
}

# The second, from the fuzzer's start, at which libFuzzer's INITED line
# (the seed pass's end) first shows in folder $1's log (D6's ruling on #823,
# section 2(c)); nothing when it never does. It reads the log only with
# grep -q, by the pattern hr25_judge.py's INITED_ERE holds (D6's N1 on #823;
# test_hr25_fuzz.py checks that the two are one).
INITED_ERE='^#[0-9]+.INITED([^A-Za-z0-9_]|$)'
watch_inited() {
  while :; do
    ended=0
    [ ! -f "$1/exit-code" ] || ended=1
    if grep -Eqs "$INITED_ERE" "$1/log"; then
      echo $(($(date +%s) - $2)) > "$1/inited"
      return 0
    fi
    [ $ended = 0 ] || return 0
    sleep 1
  done
}

case $mode in
build)
  inputs
  for b in $BUILDS; do build_one $b; done
  # The three builds differ in their DNP3 sources: C2 in option (i)'s
  # parser and DNP3.cc, C2A in A's DNP3.cc and DNP3.h besides.
  ! cmp -s "$f/c1p/generated.sha256" "$f/c2/generated.sha256" || fail "C1p and C2 have the same DNP3 sources"
  ! cmp -s "$f/c2/generated.sha256" "$f/c2a/generated.sha256" || fail "C2 and C2A have the same DNP3 sources"
  for b in $BUILDS; do notices $b; done
  record c1p $BUILDS
  pack hr25-build build $BUILDS
  ;;
build-leak)
  inputs
  build_one leak
  notices leak
  record leak leak
  pack hr25-build-leak leak leak
  ;;
unpack)
  kind=$3 tarf=$4 want=$5
  case $kind in build) roots=$BUILDS ;; leak) roots=leak ;; *) fail "unknown kind $kind" ;; esac
  first=${roots%% *}
  ho=$f/handover-$kind
  rm -f "$ho"
  refuse() { echo "$1" > "$ho"; fail "hand-over refused: $1"; }
  # D3's condition 4, D6's L3: the hash first, before anything is unpacked.
  printf '%s\n' "$want" | grep -qx '[0-9a-f]\{64\}' || refuse "the tar's hash from the build job is not 64 hex digits"
  [ -f "$tarf" ] || refuse "the tar is missing"
  [ "$(sha256sum < "$tarf" | cut -c1-64)" = "$want" ] || refuse "the tar was refused on its hash"
  # D6's L1: the record's runner against this one, read from the tar before
  # it is unpacked; the member list and the path are checked with it.
  dpkg_list > "$f/packages-$kind.txt"
  runner_state "$f/packages-$kind.txt" > "$f/runner-$kind.txt"
  pin_lines > "$f/pins-$kind.txt"
  r=0
  out=$(relevant_names "$f/relevant-$kind.txt") || r=$?
  printf '%s\n' "$out"
  [ $r = 0 ] || refuse "$(printf '%s\n' "$out" | head -1)"
  r=0
  out=$(python3 -I "$here/hr25_build.py" pre "$tarf" "$kind" "$work" "$f/runner-$kind.txt" "$f/packages-$kind.txt" \
    "$f/relevant-$kind.txt" "$f/pins-$kind.txt" "$f/c1p/record.txt") || r=$?
  if [ $r != 0 ]; then
    printf '%s\n' "$out"
    refuse "$(printf '%s\n' "$out" | head -1)"
  fi
  for b in $roots; do rm -rf "$f/$b"; done
  tar -xf "$tarf" -C "$work" --no-same-owner
  rm -f "$tarf"
  # D7's condition 4: the binaries, and the libraries they load here.
  r=0
  ld=$(loaded_libs $roots) || r=$?
  if [ $r != 0 ]; then
    printf '%s\n' "$ld"
    refuse "$(printf '%s\n' "$ld" | head -1)"
  fi
  printf '%s\n' "$ld" | grep '^library:' > "$f/libraries-$kind.txt" || true
  { binaries $roots; printf '%s\n' "$ld" | grep '^binary:' || true; } > "$f/binaries-$kind.txt"
  r=0
  out=$(python3 -I "$here/hr25_build.py" post "$f/$first/record.txt" "$f/libraries-$kind.txt" "$f/binaries-$kind.txt") || r=$?
  [ $r = 0 ] || refuse "$(printf '%s\n' "$out" | head -1)"
  # D7's rule for the libraries just read (D1's 7764929020): the owners of
  # what the binaries load, here, at the versions of the build runner's list
  # (and, for the leak build, the build job's too).
  loaded_paths > "$f/loaded-paths-$kind.txt"
  r=0
  out=$(python3 -I "$here/hr25_build.py" owners "$f/loaded-paths-$kind.txt" /var/lib/dpkg/info "$f/loaded-names-$kind.txt" "$f/") || r=$?
  printf '%s\n' "$out"
  [ $r = 0 ] || refuse "$(printf '%s\n' "$out" | head -1)"
  lists="$f/$first/packages.txt"
  [ $kind = build ] || lists="$lists $f/c1p/packages.txt"
  r=0
  # shellcheck disable=SC2086
  out=$(python3 -I "$here/hr25_build.py" packages-check "$f/packages-$kind.txt" "$f/loaded-names-$kind.txt" $lists) || r=$?
  printf '%s\n' "$out"
  [ $r = 0 ] || refuse "$(printf '%s\n' "$out" | head -1)"
  python3 -I "$here/hr25_build.py" list-diff "$f/$first/packages.txt" "$f/packages-$kind.txt"
  echo "this runner:"
  host_state
  echo ok > "$ho"
  echo "hr25_fuzz.sh: hand-over ($kind): the tar's hash, members, path, runner, binaries and libraries match"
  # The fuzz job's disk at its peak before the campaigns (D6's N5).
  df -h "$work" | tail -1
  ;;
seeds)
  [ "$(cat "$f/handover-build" 2> /dev/null)" = ok ] || fail "the build's hand-over has not passed; no campaign runs"
  pin "$here/hr25_seeds.py" "$HR25_FUZZ_SEEDS_SHA256"
  caps=$f/caps
  rm -rf "$caps" "$f/seeds"
  mkdir -p "$caps/hr23" "$caps/resync"
  python3 "$root/tests/integration/gt_pcap/hr23_cases.py" "$caps/hr23" > /dev/null
  python3 "$root/tests/integration/gt_pcap/resync_cases.py" "$caps/resync" > /dev/null
  # Zeek's corpus, from the pinned tarball as unpacked in C1p; the corpus
  # pin below checks what is converted from it.
  python3 -I "$here/hr25_seeds.py" --max-len "$HR25_FUZZ_MAX_LEN" \
    --zeek-corpus "$f/c1p/zeek-9.0.1/src/fuzzers/corpora/dnp3_tcp-corpus.zip" \
    "$f/seeds" "$caps/hr23" "$caps/resync"
  h=$(sha256sum < "$f/seeds/manifest.sha256" | cut -c1-64)
  echo "corpus: sha256 $h, $(wc -l < "$f/seeds/manifest.sha256") seeds"
  [ "$h" = "$HR25_FUZZ_CORPUS_SHA256" ] || fail "the corpus has SHA-256 $h, not the pin $HR25_FUZZ_CORPUS_SHA256"
  python3 -I "$here/hr25_judge.py" bit7 "$f" "$f/seeds" "$caps/resync" "$here/hr25-fuzz-harness.patch" \
    || fail "the bit-7 check failed; no campaign runs"
  ;;
bit7-control)
  sed 's/rval\.gap = begin\[0\] & 0x80;/rval.gap = begin[0] \& 0x02;/' "$here/hr25-fuzz-harness.patch" > "$f/bit1-harness.patch"
  mkdir -p "$f/bit7-control"
  python3 -I "$here/hr25_judge.py" bit7-control "$f/bit7-control" "$f/seeds" "$f/caps/resync" "$f/bit1-harness.patch" \
    || fail "bit7-control: a harness reading bit 1 was not refused on Zeek's corpus"
  echo "hr25_fuzz.sh: bit7-control: a harness reading bit 1 is refused, on Zeek's corpus among the rest"
  ;;
campaign)
  step0=$(date +%s)
  t=$3
  case " $TARGETS " in *" $t "*) ;; *) fail "unknown target $t" ;; esac
  [ "$(cat "$f/bit7" 2> /dev/null)" = ok ] || fail "the bit-7 check has not passed"
  for b in $BUILDS; do
    d=$priv/$b/$t
    rm -rf "$d"
    mkdir -p "$d/corpus" "$d/artifacts"
    cp "$f/seeds/$t/"* "$d/corpus/"
  done
  oom0=$(oom_lines)
  for b in $BUILDS; do
    d=$priv/$b/$t
    (
      s0=$(date +%s)
      rc=0
      watch_inited "$d" "$s0" > /dev/null 2>&1 &
      fuzzer $b $t $((HR25_FUZZ_SECONDS + HR25_FUZZ_PAD_SECONDS / 2)) -max_total_time="$HR25_FUZZ_SECONDS" -artifact_prefix="$d/artifacts/" "$d/corpus" > "$d/log" 2>&1 || rc=$?
      echo $rc > "$d/exit-code"
      echo $(($(date +%s) - s0)) > "$d/seconds"
      wait
    ) &
  done
  wait
  oom1=$(oom_lines)
  if [ "$oom0" = - ] || [ "$oom1" = - ]; then
    echo - > "$priv/oom-$t"
  else
    echo $((oom1 - oom0)) > "$priv/oom-$t"
  fi
  pad $((step0 + HR25_FUZZ_SECONDS + HR25_FUZZ_PAD_SECONDS))
  echo "hr25_fuzz.sh: campaign $t done on the three builds"
  ;;
replay)
  step0=$(date +%s)
  : > "$priv/replay.tsv"
  : > "$priv/delete.tsv"
  for t in $TARGETS; do
    for b in $BUILDS; do
      for a in "$priv/$b/$t/artifacts/"*; do
        [ -f "$a" ] || continue
        line="$t	$b"
        for rb in $BUILDS; do
          rc=0
          fuzzer $rb $t "$HR25_FUZZ_RUN_LIMIT" -artifact_prefix="$priv/replay-" "$a" > "$priv/replay.log" 2>&1 || rc=$?
          line="$line	$rc"
        done
        echo "$line" >> "$priv/replay.tsv"
      done
    done
  done
  # Row cov-delete: each of its seeds alone on C2A, under ASan, with the
  # replays' profiles of each target merged, so that the coverage judge
  # reads whether one of them reaches the remake site (D6's finding on #823,
  # option (i); D1's ruling 7669590487, item 7).
  for t in $TARGETS; do
    d=$priv/del-$t
    rm -rf "$d"
    mkdir -p "$d"
    PROFILE=$d/%p.profraw
    for sd in $(python3 -I "$here/hr25_judge.py" delete-seeds "$f/seeds/$t"); do
      rc=0
      fuzzer c2a $t "$HR25_FUZZ_RUN_LIMIT" -artifact_prefix="$priv/replay-" "$f/seeds/$t/$sd" > "$priv/replay.log" 2>&1 || rc=$?
      echo "$t	$sd	$rc" >> "$priv/delete.tsv"
    done
    unset PROFILE
    lcov_c2a "$d" $t
  done
  rm -f "$priv/replay.log"
  pad $((step0 + HR25_FUZZ_REPLAY_PAD_SECONDS))
  echo "hr25_fuzz.sh: replay done"
  ;;
lsan-control)
  # Replay by replay (D6's ruling on #823, section 2; D1's ruling
  # 7669590487, item 6): each cov-delete seed alone on C2A with its own
  # profile, then on the leak build under HR-25's options, with libFuzzer's
  # leak check off and ASan's kept, and under detect_leaks=0. Each replay's
  # results go to the private folder; the judge prints only sums over both
  # targets (D3's B1 on #823).
  [ "$(cat "$f/handover-leak" 2> /dev/null)" = ok ] || fail "lsan-control: the leak build's hand-over has not passed; not run"
  : > "$priv/lsan.tsv"
  for t in $TARGETS; do
    i=0
    for sd in $(python3 -I "$here/hr25_judge.py" delete-seeds "$f/seeds/$t"); do
      i=$((i + 1))
      d=$priv/lsan-$t-$i
      rm -rf "$d"
      mkdir -p "$d"
      c2a=0 own=0 end=0 off=0
      PROFILE=$d/%p.profraw
      fuzzer c2a $t "$HR25_FUZZ_RUN_LIMIT" -artifact_prefix="$d/" "$f/seeds/$t/$sd" > "$d/log" 2>&1 || c2a=$?
      unset PROFILE
      lcov_c2a "$d" $t
      fuzzer leak $t "$HR25_FUZZ_RUN_LIMIT" -artifact_prefix="$d/" "$f/seeds/$t/$sd" > "$d/log" 2>&1 || own=$?
      fuzzer leak $t "$HR25_FUZZ_RUN_LIMIT" -detect_leaks=0 -artifact_prefix="$d/" "$f/seeds/$t/$sd" > "$d/log" 2>&1 || end=$?
      # sh may keep an assignment made before a function call, so ASAN is
      # set and unset around the one call.
      ASAN=$(printf '%s' "$HR25_FUZZ_ASAN_OPTIONS" | sed 's/detect_leaks=1/detect_leaks=0/')
      fuzzer leak $t "$HR25_FUZZ_RUN_LIMIT" -detect_leaks=0 -artifact_prefix="$d/" "$f/seeds/$t/$sd" > "$d/log" 2>&1 || off=$?
      unset ASAN
      echo "$t	$i	$c2a	$own	$end	$off" >> "$priv/lsan.tsv"
    done
  done
  python3 -I "$here/hr25_judge.py" lsan-control "$f" "$f/c2a/zeek-9.0.1/src/analyzer/protocol/dnp3/DNP3.cc" "$HR25_PATCH_SHA256"
  ;;
coverage)
  step0=$(date +%s)
  lib=$(cat "$f/c2a/sharedlib")
  s=$f/c2a/zeek-9.0.1
  for t in $TARGETS; do
    d=$priv/cov-$t
    rm -rf "$d"
    mkdir -p "$d"
    rc=0
    PROFILE=$d/%p.profraw fuzzer c2a $t "$HR25_FUZZ_COVERAGE_LIMIT" -runs=0 -artifact_prefix="$d/" "$priv/c2a/$t/corpus" > "$d/log" 2>&1 || rc=$?
    echo $rc > "$d/exit-code"
    if ls "$d/"*.profraw > /dev/null 2>&1; then
      if ! { timeout -k "$HR25_FUZZ_KILL_SECONDS" "$HR25_FUZZ_TOOL_LIMIT" \
               llvm-profdata-$V merge -sparse "$d/"*.profraw -o "$d/merged.profdata" > "$d/tools.log" 2>&1 &&
             timeout -k "$HR25_FUZZ_KILL_SECONDS" "$HR25_FUZZ_TOOL_LIMIT" \
               llvm-cov-$V export -format=lcov -instr-profile="$d/merged.profdata" \
               "$s/build/src/fuzzers/zeek-$t-fuzzer" -object "$s/build/$lib" > "$d/lcov.info" 2>> "$d/tools.log"; }; then
        rm -f "$d/lcov.info"
      fi
      # The branch entries with their columns, DNP3.cc only (row cov-seq's
      # retry check; D1's ruling on D6's B2 on #823). A failed export leaves
      # no file, and the check reads unknown.
      if ! timeout -k "$HR25_FUZZ_KILL_SECONDS" "$HR25_FUZZ_TOOL_LIMIT" \
             llvm-cov-$V export -format=text -instr-profile="$d/merged.profdata" \
             "$s/build/src/fuzzers/zeek-$t-fuzzer" -object "$s/build/$lib" \
             "$s/src/analyzer/protocol/dnp3/DNP3.cc" > "$d/branches.json" 2>> "$d/tools.log"; then
        rm -f "$d/branches.json"
      fi
    fi
  done
  python3 -I "$here/hr25_judge.py" coverage "$f" "$s/src/analyzer/protocol/dnp3/DNP3.cc" "$HR25_PATCH_SHA256"
  pad $((step0 + HR25_FUZZ_COVERAGE_PAD_SECONDS))
  echo "hr25_fuzz.sh: coverage done"
  ;;
summary)
  python3 -I "$here/hr25_judge.py" summary "$f"
  ;;
*)
  fail "unknown mode $mode"
  ;;
esac
