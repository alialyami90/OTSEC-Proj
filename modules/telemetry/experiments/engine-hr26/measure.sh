#!/bin/sh
# HR-26's measurement (D4, P4-4-L8; D4-154 item 8.3): the counts of D1's
# ruling 7674853861 on #930 over GT-PCAP's hr26 set, and the DNP3
# bad-checksum captures of hr26_crc.py, on one engine build.
# Usage: measure.sh WORK IMAGE VERSION BUILD     BUILD is stock or patched
#
# Rebuilds the hr26 set with its own builder and checks it, and its labels,
# against the committed files (the count of captures is the set's own), and two
# captures of the idx set; builds hr26_crc.py's four captures; runs the engine
# over each in a container with --network none over files only, twice:
# at the default tcp_max_old_segments (config c, as in-container.sh runs it,
# with -C) and with tcp_max_old_segments=1000 (config old, informational). The
# script is the project's (probe.zeek, zeek-patch/viol.zeek, and on the patched
# build zeek-patch/resync.zeek), then hr26.zeek, then engine-stream/stream.zeek.
# Then hr26_read.py writes WORK/readings-BUILD.json. This script uploads
# nothing; the workflow uploads the readings, each capture's hr26.log (lengths
# and sequence numbers) and, from the patched build, the probe, weird and conn
# logs of seven captures (see .github/workflows/d4-hr26-measure.yml). No capture
# file leaves the runner. Evidence class: simulated, CI-Linux.
set -eu
work=$1
image=$2
want=$3
build=$4
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
gt=$root/tests/integration/gt_pcap
pins=$root/tests/fixtures/network/gt-pcap
el=$root/modules/telemetry/experiments/engine-linux
es=$root/modules/telemetry/experiments/engine-stream
case $build in
  stock) scripts="/exp/probe.zeek /exp/zeek-patch/viol.zeek /h/hr26.zeek /stream/stream.zeek" ;;
  patched) scripts="/exp/probe.zeek /exp/zeek-patch/viol.zeek /exp/zeek-patch/resync.zeek /h/hr26.zeek /stream/stream.zeek" ;;
  *) echo "build: stock or patched"; exit 2 ;;
esac
rm -rf "$work"
mkdir -p "$work/gt" "$work/pcaps" "$work/out"

python3 "$gt/kinds.py" "$work/gt" hr26
(cd "$work/gt/hr26" && sha256sum -c --quiet "$pins/hr26/hr26.sha256")
for t in "$pins"/hr26/hr26-*.tsv; do
  cmp -s "$t" "$work/gt/hr26/$(basename "$t")" || { echo "label $(basename "$t") differs from the builder's"; exit 1; }
done
# The count is the set's own: the captures rebuilt, the labels and the hashes
# committed must be the same number, or the set and this check have parted.
n_pcap=$(ls "$work"/gt/hr26/*.pcap | wc -l)
n_tsv=$(ls "$pins"/hr26/hr26-*.tsv | wc -l)
n_sha=$(wc -l < "$pins/hr26/hr26.sha256")
[ "$n_pcap" -gt 0 ] && [ "$n_pcap" -eq "$n_tsv" ] && [ "$n_pcap" -eq "$n_sha" ] || {
  echo "hr26 set: $n_pcap captures rebuilt, $n_tsv labels, $n_sha hashes committed"; exit 1; }
echo "hr26 rebuilt: $n_pcap captures and their labels equal the committed files"
# #928's two forms of HR-26 (GRE on a plain tuple, one tuple on two VLANs), from
# the idx set, which is rebuilt whole and checked against its committed hashes.
python3 "$gt/kinds.py" "$work/gt" idx
(cd "$work/gt/idx" && sha256sum -c --quiet "$pins/idx/idx.sha256")
python3 -I "$here/hr26_crc.py" "$work/crc"
cp "$work"/gt/hr26/*.pcap "$work/crc"/*.pcap "$work/gt/idx/idx-gre-on-plain-tuple.pcap" "$work/gt/idx/idx-tuple-two-vlans.pcap" "$work/pcaps/"
echo "captures: $(ls "$work/pcaps" | wc -l)"

v=$(docker run --rm --network none "$image" zeek --version)
echo "$v ($image), build $build" > "$work/version.txt"
[ "$v" = "$want" ] || { echo "engine version: $v, want $want"; exit 1; }

run() { # run CONFIG [zeek redefs...]
  cfg=$1
  shift
  # shellcheck disable=SC2086
  docker run --rm --network none -v "$work/pcaps:/pcaps:ro" -v "$work/out:/out" -v "$el:/exp:ro" -v "$es:/stream:ro" -v "$here:/h:ro" \
    "$image" sh /exp/in-container.sh zeek "$cfg" all "$@" -D $scripts
}
run c
run old tcp_max_old_segments=1000

rc=0
python3 -I "$here/hr26_read.py" read "$work" "$build" "$work/readings-$build.json" || rc=$?
exit $rc
