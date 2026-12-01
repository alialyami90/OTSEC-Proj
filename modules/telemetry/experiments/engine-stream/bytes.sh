#!/bin/sh
# P4-4-SB-S1 (D4; D4-140 item 1.5): the byte-equal test. The counted
# scripts' logs must be byte-equal with and without stream.zeek loaded after
# them, over GT-PCAP and both case sets (HR-23's and HR-25's), on each image
# the counted runs use. Each engine runs in its container with no network,
# over files only; nothing captures a network or contacts a device.
#
# Usage:
#   bytes.sh cases WORK CACHE   rebuild the sets into WORK/pcaps/<set>/ with
#                               D6's builders, each checked against its
#                               committed hashes and count; CACHE holds the
#                               public captures fetch_captures.sh fetched
#   bytes.sh run WORK IMAGE NAME [SCRIPT...]
#                               on IMAGE (a digest or an image ID reporting
#                               zeek version 9.0.1), the counted SCRIPTs as
#                               paths under /exp (engine-linux), run through
#                               engine-linux's in-container.sh, the counted
#                               runs' command line, with -D added:
#                               - base: the counted set;
#                               - stream: the counted set, then stream.zeek;
#                               every set, every capture; then over the dnp3
#                               set only
#                               - again: the counted set a second time
#                                 (the runs are deterministic, so a
#                                 difference is the stream's);
#                               - control: stream.zeek and
#                                 controls/drops-one-conn-row.zeek, which
#                                 must fail the comparison, from engines
#                                 that ran on every capture;
#                               - broken: controls/fails-to-load.zeek, an
#                                 engine that fails on every capture, which
#                                 must not pass as a control that failed
#                                 (D6's B1 on #849).
#                               Every comparison is held to the set's
#                               count in its committed hash file, and a
#                               count one too high is a control too.
#                               Appends compare.py's lines to WORK/bytes.md.
#                               Exits 1 unless base and stream are equal on
#                               every set, again equals base, the control
#                               fails from engines that ran, and the
#                               broken engine and the wrong count are
#                               refused.
#
# -D seeds Zeek's random numbers with zero, so that connection uids are the
# same from run to run; without it two runs of one configuration differ.
# The engines' own output (in-container.sh's lines, which can name a
# capture) goes to WORK/engine-NAME.log, which is neither printed nor
# uploaded: HR-23's cases are judged in counts only (D4-112 item 1.3).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
el=$(cd "$here/../engine-linux" && pwd)
root=$(cd "$here/../../../.." && pwd)
gt=$root/tests/integration/gt_pcap
fx=$root/tests/fixtures/network/gt-pcap
. "$el/pins.env"
mode=$1
work=$2
mkdir -p "$work"
work=$(cd "$work" && pwd)
sets="dnp3 prp-derived prp-pairs modbus fp hr23 resync"

# Each set's committed hash file.
hashes() {
  case $1 in
    dnp3) echo "$fx/dnp3/dnp3.sha256" ;;
    prp-derived) echo "$fx/prp-derived.sha256" ;;
    prp-pairs) echo "$fx/prp-pairs/prp-pairs.sha256" ;;
    modbus) echo "$fx/modbus/modbus-moved-port.sha256" ;;
    fp) echo "$fx/fp/fp.sha256" ;;
    hr23) echo "$fx/hr23/hr23.sha256" ;;
    resync) echo "$fx/resync/resync.sha256" ;;
  esac
}
# The number of captures a set's hash file lists.
count() { grep -c '\.pcap$' "$(hashes "$1")"; }

# D6's builders import their sibling modules, so they run without -I.
# The pcaps in DIR must be exactly the ones HASHES lists, at those hashes
# (a hash file may also list a builder's label file).
check() {
  (cd "$1" && sha256sum -c --quiet "$2") || { echo "bytes.sh: $1 does not match $2" >&2; exit 1; }
  n=$(ls "$1"/*.pcap | wc -l)
  w=$(grep -c '\.pcap$' "$2")
  [ "$n" -eq "$w" ] || { echo "bytes.sh: $1 holds $n captures, $2 lists $w" >&2; exit 1; }
}

if [ "$mode" = cases ]; then
  cache=$3
  p=$work/pcaps
  rm -rf "$p"
  python3 -B "$gt/dnp3_cases.py" "$p/dnp3" > /dev/null
  check "$p/dnp3" "$(hashes dnp3)"
  for f in dnp3-read dnp3-write dnp3-select-operate dnp3-malformed dnp3-digitalbond-part1 dnp3-digitalbond-part2 modbus modbus-digitalbond-part1 modbus-digitalbond-part2; do
    python3 -B "$gt/prp.py" "$cache/$f.pcap" "$p/prp-derived" > /dev/null
  done
  check "$p/prp-derived" "$(hashes prp-derived)"
  python3 -B "$gt/prp_pairs.py" "$p/prp-pairs" > /dev/null
  check "$p/prp-pairs" "$(hashes prp-pairs)"
  python3 -B "$gt/movedport.py" "$cache/modbus.pcap" "$p/modbus" > /dev/null
  check "$p/modbus" "$(hashes modbus)"
  python3 -B "$gt/fp_set.py" "$p/fp" > /dev/null
  check "$p/fp" "$(hashes fp)"
  python3 -B "$gt/hr23_cases.py" "$p/hr23" > /dev/null
  check "$p/hr23" "$(hashes hr23)"
  python3 -B "$gt/resync_cases.py" "$p/resync" > /dev/null
  check "$p/resync" "$(hashes resync)"
  for s in $sets; do echo "$s: $(ls "$p/$s"/*.pcap | wc -l) captures, checked against the committed hashes"; done
  exit 0
fi

[ "$mode" = run ] || { echo "usage: bytes.sh cases WORK CACHE | bytes.sh run WORK IMAGE NAME [SCRIPT...]" >&2; exit 2; }
img=$3
name=$4
shift 4
v=$(docker run --rm --network none "$img" zeek --version)
[ "$v" = "$ZEEK_VERSION" ] || { echo "bytes.sh: $img is not $ZEEK_VERSION: $v" >&2; exit 1; }
log=$work/engine-$name.log
: > "$log"
o=$work/out-$name
rm -rf "$o"

# One container per set and configuration, all at once.
arm() {
  cfg=$1 cs=$2
  shift 2
  mkdir -p "$o/$cs"
  docker run --rm --network none -v "$work/pcaps/$cs:/pcaps:ro" -v "$o/$cs:/out" -v "$el:/exp:ro" -v "$here:/stream:ro" \
    "$img" sh /exp/in-container.sh zeek "$cfg" all -D "$@" > "$log.$cfg.$cs" 2>&1
}
pids=
for s in $sets; do
  arm base "$s" "$@" & pids="$pids $!"
  arm stream "$s" "$@" /stream/stream.zeek & pids="$pids $!"
done
arm again dnp3 "$@" & pids="$pids $!"
arm control dnp3 "$@" /stream/stream.zeek /stream/controls/drops-one-conn-row.zeek & pids="$pids $!"
arm broken dnp3 "$@" /stream/stream.zeek /stream/controls/fails-to-load.zeek & pids="$pids $!"
rc=0
for p in $pids; do wait "$p" || rc=1; done
cat "$log".* >> "$log"
rm -f "$log".*
[ "$rc" = 0 ] || { echo "bytes.sh: a container failed on $name (its output is in WORK, not printed)" >&2; exit 1; }

rc=0
{
  echo "## $name: $img"
  echo
  echo "Scripts: $* (under /exp, engine-linux), then /stream/stream.zeek; command line: in-container.sh's, with -D."
  echo
  for s in $sets; do
    held=
    [ "$s" != hr23 ] || held=--held
    python3 -I -B "$here/compare.py" "$o/$s" base stream "$s" --count "$(count "$s")" $held || rc=1
  done
  n=$(count dnp3)
  python3 -I -B "$here/compare.py" "$o/dnp3" base again "dnp3 (determinism)" --count "$n" || rc=1
  python3 -I -B "$here/compare.py" "$o/dnp3" base control "dnp3 (control: must differ, from engines that ran)" --count "$n" --expect-differ || rc=1
  # The controls of the check itself: each must be refused.
  if python3 -I -B "$here/compare.py" "$o/dnp3" base broken "dnp3 (an engine that fails on every capture: must be refused)" --count "$n" --expect-differ; then
    echo "an engine that failed on every capture passed as a control that failed"
    rc=1
  fi
  if python3 -I -B "$here/compare.py" "$o/dnp3" base stream "dnp3 (the hash file's count plus one: must be refused)" --count $((n + 1)); then
    echo "a set short of its hash file's count passed"
    rc=1
  fi
  echo
  [ "$rc" = 0 ] && echo "$name: byte-equal on every set, and the controls fail: PASS" || echo "$name: FAIL"
  echo
} | tee -a "$work/bytes.md"
grep -q "^$name: byte-equal on every set, and the controls fail: PASS$" "$work/bytes.md"
