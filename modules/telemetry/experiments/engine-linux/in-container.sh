#!/bin/sh
# Runs inside a pinned engine container with no network (run.sh starts it
# with --network none): one engine configuration over one capture in
# /pcaps, or over every capture there when CAPTURE is `all`, each into
# /out/<capture>/<config>/, with the engine's exit code in exit-code. A
# failure on one capture is printed with the tail of the engine's stderr,
# indented, and the loop goes on: that capture reads "not run". run.sh gives each Zeek
# container one capture, so that mountcheck.py's rules are read before every
# Zeek process (D1's ruling 6955678741 on #744); Suricata's take `all`.
# Usage: in-container.sh zeek|zeek-pipe|suricata|suricata-fifo CONFIG CAPTURE|all [engine arguments...]
#   zeek-pipe:     the capture reaches Zeek on stdin through a pipe,
#                  `cat FILE | zeek -r -`. run.sh records the pinned image's
#                  own `zeek --help` line for -r, which is the citation.
#   suricata-fifo: the capture reaches Suricata through a FIFO that `cat`
#                  writes, `suricata -r FIFO`: the engine under `timeout 60`,
#                  the writer under `timeout 30`, and after the first
#                  time-out every later capture is skipped, so a hang costs at
#                  most a minute and never the job (D6 on #630).
eng=$1
cfg=$2
cap=$3
shift 3
fifo() {
  rm -f in.fifo
  mkfifo in.fifo || return 125
  timeout 30 sh -c 'cat "$1" > in.fifo' sh "$p" &
  writer=$!
  timeout 60 suricata -c /cfg/suricata.yaml -r "$d/in.fifo" -l "$d" -k none --disable-detection "$@" > suricata-fifo.stderr 2>&1
  r=$?
  kill "$writer" 2> /dev/null
  wait "$writer" 2> /dev/null
  rm -f in.fifo
  return "$r"
}
# HR25-S5 (D1's ruling 7244660844 on #812): under engine zeek and a
# configuration s5-r<k>, which only run.sh's hr25-s5 mode uses, this shell
# reads the zeek -r process's CPU time after the process exits: `times`
# before and after it, whose second line is the user and system time of the
# shell's waited-for children, so the difference is that one child's, every
# thread from its start to its exit, the writers' last rows and the teardown
# after zeek_done included. Every other engine and configuration runs the
# case below as before.
s5cpu() {
  times > times-before
  zeek -C -r "$p" LogAscii::use_json=T "$@" > zeek.stderr 2>&1
  r=$?
  times > times-after
  return "$r"
}
timed_out=
for p in /pcaps/*; do
  case "$p" in *.pcap|*.pcapng|*.cap) ;; *) continue ;; esac
  [ "$cap" = all ] || [ "$p" = "$cap" ] || continue
  n=$(basename "$p")
  n=${n%.*}
  d=/out/$n/$cfg
  mkdir -p "$d"
  cd "$d" || exit 1
  if [ -n "$timed_out" ]; then
    echo skipped > exit-code
    continue
  fi
  if [ "$eng" = zeek ] && [ "${cfg#s5-r}" != "$cfg" ]; then s5cpu "$@"; else
  case $eng in
    zeek) zeek -C -r "$p" LogAscii::use_json=T "$@" > zeek.stderr 2>&1 ;;
    zeek-pipe) cat "$p" | zeek -C -r - LogAscii::use_json=T "$@" > zeek-pipe.stderr 2>&1 ;;
    suricata) suricata -c /cfg/suricata.yaml -r "$p" -l "$d" -k none --disable-detection "$@" > suricata.stderr 2>&1 ;;
    suricata-fifo) fifo "$@" ;;
    *) echo "unknown engine $eng" >&2; exit 2 ;;
  esac
  fi
  rc=$?
  echo "$rc" > exit-code
  [ "$eng" = suricata-fifo ] && [ "$rc" = 124 ] && timed_out=1
  # The tail is indented, so that no line of the engine's own stderr has the
  # form of the line above (table.py held-log; D6's B1 on #776).
  [ "$rc" = 0 ] || { echo "$eng failed on $n ($cfg), exit $rc:"; tail -5 "$eng.stderr" | sed 's/^/  /'; }
  # An engine that exits 0 can still warn about the capture (truncated,
  # unsupported, unreadable): print its first such lines either way.
  grep -iE '^[WE]: |warn|error|truncat|unknown file format' "$eng.stderr" 2> /dev/null | head -3 | sed "s|^|$eng $n ($cfg) says: |"
done
