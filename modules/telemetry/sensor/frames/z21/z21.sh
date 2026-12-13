#!/bin/sh
# Z-21's engine leg (C13 0.6 section 3.2 and section 9; D4, P4-4-SB-S4
# part 1): what the engine gives for IP behind three and four tags, and for
# an IPv4 protocol it makes no connection for (OSPF, 89). The engine runs in
# its container with no network, over files only, as q16.sh runs it
# (in-container.sh, -D, probe.zeek and zeek-patch/viol.zeek); nothing
# captures a network or contacts a device. Evidence class: simulated,
# CI-Linux.
#
# Usage: z21.sh WORK IMAGE
#   IMAGE is the pinned stock image (pins.env's ZEEK_IMAGE).
# Writes WORK/z21.md. Exits 1 unless z21.py's judge passes.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../../.." && pwd)
el=$root/modules/telemetry/experiments/engine-linux
. "$el/pins.env"
mkdir -p "$1"
work=$(cd "$1" && pwd)
img=$2
v=$(docker run --rm --network none "$img" zeek --version)
[ "$v" = "$ZEEK_VERSION" ] || { echo "z21.sh: $img is not $ZEEK_VERSION: $v" >&2; exit 1; }
rm -rf "$work/pcaps" "$work/z"
python3 -I -B "$here/z21.py" write "$work/pcaps"
mkdir -p "$work/z"
docker run --rm --network none -v "$work/pcaps:/pcaps:ro" -v "$work/z:/out" -v "$el:/exp:ro" \
  "$img" sh /exp/in-container.sh zeek z21 all -D /exp/probe.zeek /exp/zeek-patch/viol.zeek > "$work/engine.log" 2>&1 \
  || { cat "$work/engine.log"; echo "z21.sh: the container failed" >&2; exit 1; }
cat "$work/engine.log"
{ echo "Engine: $v ($img)"; echo; } > "$work/z21.md"
rc=0
python3 -I -B "$here/z21.py" judge "$work/z" >> "$work/z21.md" || rc=1
cat "$work/z21.md"
exit "$rc"
