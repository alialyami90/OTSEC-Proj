#!/bin/sh
# P4-4-C13-08 (D4): the measurement of which frames an engine line names.
# Usage: measure.sh WORK ZEEK_IMAGE ZEEK_VERSION
#
# Rebuilds the GT-PCAP sets it reads with their own builders and checks
# them against the committed hashes; takes the idx set whole and the reused
# cases its SOURCE.md names (dnp3-reused-seq, dnp3-udp-temp-port, the
# telnet set, the secret-telnet-* captures, the snmp set); runs the pinned
# Zeek with probe.zeek, zeek-patch/viol.zeek and engine-stream/stream.zeek
# over each capture, in a container with --network none over files only,
# twice: mode C under in-container.sh as the harness runs it (-C), and mode
# default with the same arguments without -C (D4-150 item 3.21). Then
# cite.py writes WORK/cite.md. Nothing is uploaded, and no capture or
# engine log leaves the runner. Evidence class: simulated, CI-Linux.
set -eu
work=$1
image=$2
want=$3
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
gt=$root/tests/integration/gt_pcap
pins=$root/tests/fixtures/network/gt-pcap
el=$root/modules/telemetry/experiments/engine-linux
es=$root/modules/telemetry/experiments/engine-stream
rm -rf "$work"
mkdir -p "$work/gt" "$work/pcaps" "$work/out"

python3 "$gt/dnp3_cases.py" "$work/gt/dnp3"
(cd "$work/gt/dnp3" && sha256sum -c --quiet "$pins/dnp3/dnp3.sha256")
python3 "$gt/kinds.py" "$work/gt/kinds" idx telnet snmp secret
for k in idx telnet snmp secret; do
  (cd "$work/gt/kinds/$k" && sha256sum -c --quiet "$pins/$k/$k.sha256")
done
echo "GT-PCAP rebuilt and checked against the committed hashes"

: > "$work/caps.tsv"
add() { # add PCAP LABEL
  n=$(basename "$1" .pcap)
  cp "$1" "$work/pcaps/"
  printf '%s\t%s\t%s\n' "$n" "$work/pcaps/$n.pcap" "$2" >> "$work/caps.tsv"
}
for p in "$work"/gt/kinds/idx/*.pcap; do add "$p" "$pins/idx/$(basename "$p" .pcap).tsv"; done
for n in dnp3-reused-seq dnp3-udp-temp-port; do add "$work/gt/dnp3/$n.pcap" "$pins/dnp3/$n.tsv"; done
for p in "$work"/gt/kinds/telnet/*.pcap "$work"/gt/kinds/secret/secret-telnet-*.pcap "$work"/gt/kinds/snmp/*.pcap; do
  k=$(basename "$(dirname "$p")")
  add "$p" "$pins/$k/$(basename "$p" .pcap).tsv"
done
echo "captures: $(wc -l < "$work/caps.tsv")"

v=$(docker run --rm --network none "$image" zeek --version)
echo "$v ($image)" > "$work/version.txt"
[ "$v" = "$want" ] || { echo "engine version: $v, want $want"; exit 1; }
docker run --rm --network none -v "$here:/cite:ro" "$image" zeek /cite/connkey.zeek > "$work/connkey.txt" 2>&1 || echo "connkey.zeek failed; its output is in the table"

printf 'C\ndefault\n' > "$work/modes.txt"
docker run --rm --network none -v "$work/pcaps:/pcaps:ro" -v "$work/out:/out" -v "$el:/exp:ro" -v "$es:/stream:ro" \
  "$image" sh /exp/in-container.sh zeek C all -D /exp/probe.zeek /exp/zeek-patch/viol.zeek /stream/stream.zeek
# Mode default: in-container.sh's zeek line, without -C.
docker run --rm --network none -v "$work/pcaps:/pcaps:ro" -v "$work/out:/out" -v "$el:/exp:ro" -v "$es:/stream:ro" \
  "$image" sh -c 'for p in /pcaps/*.pcap; do
    n=$(basename "$p" .pcap); d=/out/$n/default; mkdir -p "$d"; cd "$d" || exit 1
    zeek -r "$p" LogAscii::use_json=T -D /exp/probe.zeek /exp/zeek-patch/viol.zeek /stream/stream.zeek > zeek.stderr 2>&1
    echo $? > exit-code
  done'

python3 "$here/cite.py" "$work"
