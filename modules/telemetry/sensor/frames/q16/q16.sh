#!/bin/sh
# Q-16 leg (i) (C13 0.4 section 9; D4, P4-4-SB-S3a): only timer rows change
# when the frame stage writes clock frames. Each engine runs in its
# container with no network, over files only; nothing captures a network or
# contacts a device. Evidence class: simulated, CI-Linux.
#
# Usage: q16.sh WORK IMAGE
#   WORK/pcaps holds GT-PCAP's dnp3, prp-derived, prp-pairs, modbus, fp,
#   hr23 and resync sets, rebuilt and checked by
#   modules/telemetry/experiments/engine-stream/bytes.sh cases. G1's kinds
#   sets and HR-24's sets are not among them (D6's N6 on #884). IMAGE is
#   the pinned stock image (pins.env's ZEEK_IMAGE).
#
# 1. q16_cases.py adds the q16 set: W-7's cases 2 and 3, and D2's frame.
# 2. TestQ16Write runs every capture through the frame stage on a test
#    clock (frames/q16_test.go) and writes two arms: base (no clock frame)
#    and clock (clock frames in every gap longer than SensorTickInterval,
#    and through a 130 s tail).
# 3. The control's arm: the same writer built with clock() stamping the
#    clock now and ungated by the watermark (a clock frame stamped ahead
#    of the capture clock), over the q16 set.
# 4. The engine, as bytes.sh runs it (in-container.sh, -D, probe.zeek and
#    zeek-patch/viol.zeek), over every arm.
# 5. q16_compare.py: on every set, base against clock, equal except the
#    ts of timer rows; W-7's bound in frame time on cases 2 and 3, with no
#    clock frame as their control; and the control arm must differ on D2's
#    frame. HR-23's set is judged in counts only (D4-112 item 1.3).
# Appends the lines to WORK/q16.md. Exits 1 unless every line holds.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../../.." && pwd)
el=$root/modules/telemetry/experiments/engine-linux
fx=$root/tests/fixtures/network/gt-pcap
. "$el/pins.env"
work=$(cd "$1" && pwd)
img=$2
v=$(docker run --rm --network none "$img" zeek --version)
[ "$v" = "$ZEEK_VERSION" ] || { echo "q16.sh: $img is not $ZEEK_VERSION: $v" >&2; exit 1; }
sets="dnp3 prp-derived prp-pairs modbus fp hr23 resync q16"
count() {
  case $1 in
    dnp3) h=$fx/dnp3/dnp3.sha256 ;; prp-derived) h=$fx/prp-derived.sha256 ;;
    prp-pairs) h=$fx/prp-pairs/prp-pairs.sha256 ;; modbus) h=$fx/modbus/modbus-moved-port.sha256 ;;
    fp) h=$fx/fp/fp.sha256 ;; hr23) h=$fx/hr23/hr23.sha256 ;; resync) h=$fx/resync/resync.sha256 ;;
    q16) echo 3; return ;;
  esac
  grep -c '\.pcap$' "$h"
}

python3 -B "$here/q16_cases.py" "$work/pcaps/q16"
for s in $sets; do
  [ "$(ls "$work/pcaps/$s"/*.pcap | wc -l)" -eq "$(count "$s")" ] || { echo "q16.sh: $s does not hold $(count "$s") captures" >&2; exit 1; }
done
rm -rf "$work/q16" "$work/q16ctl" "$work/q16in-ctl" "$work/z"
# writer IN OUT: TestQ16Write, printing only its result and its count line
# (a failure can name a capture of HR-23's set, which is not printed).
writer() {
  w=0
  (cd "$root" && OTSEC_Q16_IN="$1" OTSEC_Q16_OUT="$2" go test -count=1 -run '^TestQ16Write$' -v ./modules/telemetry/sensor/frames) > "$work/writer.log" 2>&1 || w=1
  grep -E '^(--- |ok|FAIL|PASS)|Q-16:' "$work/writer.log" || true
  return "$w"
}
writer "$work/pcaps" "$work/q16"

st=$root/modules/telemetry/sensor/frames/stage.go
perl -0pi -e 's/if t <= 0 \|\| uint64\(t\) <= s\.lastTS \{/if t = s.now().UnixNano(); uint64(t) <= s.lastTS {/' "$st"
if git -C "$root" diff --quiet -- "$st"; then echo "q16.sh: the control's mutation did not apply" >&2; exit 1; fi
mkdir -p "$work/q16in-ctl"
cp -r "$work/pcaps/q16" "$work/q16in-ctl/q16"
rc=0
writer "$work/q16in-ctl" "$work/q16ctl" || rc=1
git -C "$root" checkout -- "$st"
[ "$rc" = 0 ] || { echo "q16.sh: the control's writer failed" >&2; exit 1; }

log=$work/engine-q16.log
: > "$log"
# arm DIR SET CFG: the engine over DIR's captures into WORK/z/SET/<capture>/CFG.
arm() {
  mkdir -p "$work/z/$2"
  docker run --rm --network none -v "$1:/pcaps:ro" -v "$work/z/$2:/out" -v "$el:/exp:ro" \
    "$img" sh /exp/in-container.sh zeek "$3" all -D /exp/probe.zeek /exp/zeek-patch/viol.zeek > "$log.$2.$3" 2>&1
}
pids=
for s in $sets; do
  arm "$work/q16/base/$s" "$s" base & pids="$pids $!"
  arm "$work/q16/clock/$s" "$s" clock & pids="$pids $!"
done
arm "$work/q16ctl/clock/q16" q16 ctl & pids="$pids $!"
for p in $pids; do wait "$p" || rc=1; done
cat "$log".* >> "$log"
rm -f "$log".*
[ "$rc" = 0 ] || { echo "q16.sh: a container failed (its output is in WORK, not printed)" >&2; exit 1; }

{
  echo "## Q-16 leg (i): $img"
  echo
  for s in $sets; do
    held=
    w7=
    [ "$s" != hr23 ] || held=--held
    [ "$s" != q16 ] || w7="--w7 w7-case2 w7-case3"
    python3 -I -B "$here/q16_compare.py" "$work/z/$s" base clock "$s" --count "$(count "$s")" $held $w7 || rc=1
  done
  python3 -I -B "$here/q16_compare.py" "$work/z/q16" base ctl "q16 (control: a clock frame stamped ahead of the capture clock; must differ on d2-frame)" \
    --count 3 --only d2-frame --expect-differ || rc=1
  if python3 -I -B "$here/q16_compare.py" "$work/z/q16" base ctl "q16 (the control read as a leg: must fail)" --count 3 --only d2-frame; then
    echo "the control's difference was not found"; rc=1
  fi
  echo
  [ "$rc" = 0 ] && echo "Q-16 leg (i): only timer rows change, W-7 holds in frame time, and the control fails: PASS" || echo "Q-16 leg (i): FAIL"
  echo
} | tee -a "$work/q16.md"
grep -q "^Q-16 leg (i): only timer rows change, W-7 holds in frame time, and the control fails: PASS$" "$work/q16.md"
