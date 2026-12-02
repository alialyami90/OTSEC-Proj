#!/bin/sh
# HR-25's sanitizer fuzz run (brief HR25-B3; docs/phase4/D4-hr25-design.md,
# section 5). D4 wrote it; D1 dispatches it from
# .github/workflows/d4-zeek-dnp3-hr25-fuzz.yml on a GitHub-hosted runner,
# never on the owner's PC, and a D6 instance judges it. HR-23's fuzz.sh is a
# separate file and unchanged; this reads only hr25_fuzz.env and build.env.
#
# Usage: hr25_fuzz.sh build WORK   checks every input (build.sh verify, then
#                                  hr25_fuzz.env's pins), builds C1p, C2 and
#                                  C2A's two fuzz targets with ASan, UBSan
#                                  and coverage, and writes the build record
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
#                                  cov-delete seed alone on C2A, and ends
#                                  HR25_FUZZ_REPLAY_PAD_SECONDS after it began
#        hr25_fuzz.sh coverage WORK
#                                  replays C2A's final corpus of each target
#                                  for coverage, writes the coverage
#                                  condition without printing it, and ends
#                                  HR25_FUZZ_COVERAGE_PAD_SECONDS after it
#                                  began
#        hr25_fuzz.sh summary WORK prints the summary: the verdict and counts
#   The smoke run's acceptance tests only (the PR's smoke workflow, never the
#   campaign's):
#        hr25_fuzz.sh build-leak WORK
#                                  builds the fuzz-lsan control: C2A with
#                                  the interpreter's delete on remake left
#                                  out of Drop
#        hr25_fuzz.sh lsan-control WORK
#                                  replays the cov-delete seeds on that
#                                  build, under HR-25's options and under
#                                  detect_leaks=0, and prints the counts,
#                                  summed over both targets (D3's B1 on #823)
#        hr25_fuzz.sh bit7-control WORK
#                                  runs the bit-7 check with a harness that
#                                  reads bit 1, which must refuse, Zeek's
#                                  corpus among what it refuses
#
# Disclosure (HR-23 design section 4.6; owner items 18 and 20). Everything a
# fuzzer, a replay or a sanitizer writes goes to WORK/fuzz/private, which no
# step prints or uploads; every fuzzer call names an artifact prefix there,
# since libFuzzer writes a crashing input to its prefix even when it runs one
# file (D3's N2 on #823). Only `summary` prints results, and it prints only
# what hr25_judge.py writes: fixed words, counts and pinned hashes
# (test_hr25_fuzz.py). Every build, campaign and replay runs with no network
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
  (cd "$s" && sha256sum src/analyzer/protocol/dnp3/DNP3.cc src/analyzer/protocol/dnp3/DNP3.h $(cd "$s" && find build -name 'dnp3_pac.cc' -o -name 'dnp3_pac.h' | sort)) > "$f/$b/generated.sha256"
  find "$s/build" -name '*.o' -type f -delete
  df -h "$work" | tail -1
}

case $mode in
build)
  sh "$patchdir/build.sh" verify "$work"
  pin "$here/hr25-fuzz-harness.patch" "$HR25_FUZZ_HARNESS_SHA256"
  pin "$here/hr25-mutator.cc" "$HR25_FUZZ_MUTATOR_SHA256"
  for p in clang-$V clang++-$V llvm-profdata-$V llvm-cov-$V; do
    command -v $p > /dev/null || fail "$p is not installed"
  done
  for b in $BUILDS; do build_one $b; done
  # The three builds differ in their DNP3 sources: C2 in option (i)'s
  # parser and DNP3.cc, C2A in A's DNP3.cc and DNP3.h besides.
  ! cmp -s "$f/c1p/generated.sha256" "$f/c2/generated.sha256" || fail "C1p and C2 have the same DNP3 sources"
  ! cmp -s "$f/c2/generated.sha256" "$f/c2a/generated.sha256" || fail "C2 and C2A have the same DNP3 sources"
  rec=$f/record.txt
  {
    echo "runner image: ${ImageOS:-unknown} ${ImageVersion:-unknown}"
    echo "clang: $(clang-$V --version | head -1)"
    echo "packages: $(dpkg-query -W -f '${Package}=${Version} ' clang-$V libclang-rt-$V-dev llvm-$V libpcap-dev libssl-dev flex libfl-dev bison cmake ninja-build libmaxminddb-dev libuv1-dev zlib1g-dev 2> /dev/null)"
    echo "tarball: sha256 $ZEEK_TARBALL_SHA256 (build.sh verify: signature by subkey $ZEEK_SIGNING_SUBKEY_FPR)"
    echo "option (i)'s patch: sha256 $HR23_PATCH_SHA256 (C2 and C2A)"
    echo "A's patch: sha256 $HR25_PATCH_SHA256 (C2A only)"
    echo "harness patch: sha256 $HR25_FUZZ_HARNESS_SHA256 (all three)"
    echo "mutator: sha256 $HR25_FUZZ_MUTATOR_SHA256, bad-CRC share $HR25_FUZZ_BADCRC, sequence share p $HR25_FUZZ_SEQ_P (all three)"
    echo "sanitizers: $HR25_FUZZ_SANITIZERS, UB checks $HR25_FUZZ_UB_CHECKS, -fno-sanitize-recover for them; checked on the compile lines of binpac's runtime and DNP3.cc in each build"
    echo "coverage flags: $HR25_FUZZ_COVERAGE_FLAGS (all three)"
    echo "against the shipped image: clang $V, debug with -O1, the runner image above and its library versions. The result speaks for the source and the patches, not for the shipped binary (hr25_fuzz.env)"
    for b in $BUILDS; do
      echo "## $b"
      echo "DNP3 sources:"
      cat "$f/$b/generated.sha256"
      echo "binaries (sha256):"
      (cd "$f/$b/zeek-9.0.1/build" && sha256sum "$(cat "$f/$b/sharedlib")" $(for t in $TARGETS; do printf 'src/fuzzers/zeek-%s-fuzzer ' "$t"; done))
    done
  } > "$rec"
  cat "$rec"
  ;;
build-leak)
  pin "$here/hr25-fuzz-harness.patch" "$HR25_FUZZ_HARNESS_SHA256"
  pin "$here/hr25-mutator.cc" "$HR25_FUZZ_MUTATOR_SHA256"
  build_one leak
  echo "hr25_fuzz.sh: the fuzz-lsan control build is done"
  ;;
seeds)
  pin "$here/hr25_seeds.py" "$HR25_FUZZ_SEEDS_SHA256"
  caps=$f/caps
  rm -rf "$caps" "$f/seeds"
  mkdir -p "$caps/hr23" "$caps/resync"
  python3 "$root/tests/integration/gt_pcap/hr23_cases.py" "$caps/hr23" > /dev/null
  python3 "$root/tests/integration/gt_pcap/resync_cases.py" "$caps/resync" > /dev/null
  rm -rf "$f/zeek-corpus"
  mkdir -p "$f/zeek-corpus"
  tar xzf "$work/zeek-src/$(basename "$ZEEK_TARBALL_URL")" -C "$f/zeek-corpus" zeek-9.0.1/src/fuzzers/corpora/dnp3_tcp-corpus.zip
  python3 -I "$here/hr25_seeds.py" --max-len "$HR25_FUZZ_MAX_LEN" \
    --zeek-corpus "$f/zeek-corpus/zeek-9.0.1/src/fuzzers/corpora/dnp3_tcp-corpus.zip" \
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
  for b in $BUILDS; do
    d=$priv/$b/$t
    (
      s0=$(date +%s)
      rc=0
      fuzzer $b $t $((HR25_FUZZ_SECONDS + HR25_FUZZ_PAD_SECONDS / 2)) -max_total_time="$HR25_FUZZ_SECONDS" -artifact_prefix="$d/artifacts/" "$d/corpus" > "$d/log" 2>&1 || rc=$?
      echo $rc > "$d/exit-code"
      echo $(($(date +%s) - s0)) > "$d/seconds"
    ) &
  done
  wait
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
  # Row cov-delete: each of its seeds alone on C2A, under ASan.
  for t in $TARGETS; do
    for sd in $(python3 -I "$here/hr25_judge.py" delete-seeds "$f/seeds/$t"); do
      rc=0
      fuzzer c2a $t "$HR25_FUZZ_RUN_LIMIT" -artifact_prefix="$priv/replay-" "$f/seeds/$t/$sd" > "$priv/replay.log" 2>&1 || rc=$?
      echo "$t	$sd	$rc" >> "$priv/delete.tsv"
    done
  done
  rm -f "$priv/replay.log"
  pad $((step0 + HR25_FUZZ_REPLAY_PAD_SECONDS))
  echo "hr25_fuzz.sh: replay done"
  ;;
lsan-control)
  # Sums over both targets only: a line per target would name the target
  # of a report (D3's B1 on #823).
  n=0 own=0 off=0
  for t in $TARGETS; do
    for sd in $(python3 -I "$here/hr25_judge.py" delete-seeds "$f/seeds/$t"); do
      n=$((n + 1))
      rc=0
      fuzzer leak $t "$HR25_FUZZ_RUN_LIMIT" -artifact_prefix="$priv/lsan-" "$f/seeds/$t/$sd" > "$priv/lsan.log" 2>&1 || rc=$?
      [ $rc = 0 ] || own=$((own + 1))
      rc=0
      # sh may keep an assignment made before a function call, so ASAN is
      # set and unset around the one call.
      ASAN=$(printf '%s' "$HR25_FUZZ_ASAN_OPTIONS" | sed 's/detect_leaks=1/detect_leaks=0/')
      fuzzer leak $t "$HR25_FUZZ_RUN_LIMIT" -detect_leaks=0 -artifact_prefix="$priv/lsan-" "$f/seeds/$t/$sd" > "$priv/lsan.log" 2>&1 || rc=$?
      unset ASAN
      [ $rc = 0 ] || off=$((off + 1))
    done
  done
  echo "hr25_fuzz.sh: lsan-control, both targets: $n seeds; reported under HR-25's options: $own; with detect_leaks=0: $off"
  rm -f "$priv/lsan.log"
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
