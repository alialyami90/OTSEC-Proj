#!/usr/bin/env bash
# D6 scratch probe 2 for #869 at 4172f9c3, on a draft PR closed at once
# (D4-109 item 4). The base runs first at the same commit and flags; a
# mutant that does not apply or build is an error, never a kill; a kill is
# the named test's own failure (D4-85). Not for merge.
MUT=.d6probe/mut.py
SUM=()
note() { SUM+=("$1"); echo "## $1"; }
revert() { git checkout -q -- . ; git clean -fdq -- platform tests cmd .github; }
t() { # t <label> <regex>
  local out rc
  out=$(go test -count=1 -timeout 5m -tags otsec_rig -run "$2" -v ./platform/node 2>&1); rc=$?
  echo "$out" | grep -E '^\s*--- (PASS|FAIL|SKIP)|^(ok|FAIL)\s|^panic|_test\.go:[0-9]+:' | cut -c1-400
  if echo "$out" | grep -qE '^# |\[build failed\]|setup failed'; then note "$1: ERROR (build)"; return; fi
  if [ $rc -eq 0 ]; then note "$1: PASS"; else note "$1: FAIL"; fi
}
m() {
  echo "==================== mutant $1"
  if ! python3 "$MUT" . "$1"; then note "$1: ERROR (did not apply)"; return 1; fi
  go vet -tags otsec_rig ./platform/node ./platform/sensorlink || { note "$1: ERROR (vet)"; revert; return 1; }
}
git log --oneline -1
LINK='^TestRigServeOnTheManagersLink$'
STREAM='^TestRigServeStreams$'
OPTS='^TestRigWireReadsTheNodesOptions$'
echo "==================== base, unmutated"
t "base $LINK" "$LINK"
t "base $STREAM" "$STREAM"
t "base $OPTS" "$OPTS"
m rig_s2_off && { t "rig_s2_off $LINK" "$LINK"; t "rig_s2_off $STREAM" "$STREAM"; revert; }
m rig_stale_gen && { t "rig_stale_gen $LINK" "$LINK"; revert; }
m rig_wire_servesensor && { t "rig_wire_servesensor $STREAM" "$STREAM"; revert; }
m rig_wire_seamoff && { t "rig_wire_seamoff $OPTS" "$OPTS"; revert; }
m link_second_off && { t "link_second_off $LINK" "$LINK"; revert; }
m p2probe && {
  t "enrolKeepConn: TestZZD6P2KeepConn" '^TestZZD6P2KeepConn$'
  t "revokeAuditFirst: TestZZD6P2AuditFirst" '^TestZZD6P2AuditFirst$'
  t "revokeAuditFirst: TestZZD6P2AuditFirstStream" '^TestZZD6P2AuditFirstStream$'
  revert
}
echo; echo "==================== summary"; printf '%s\n' "${SUM[@]}"
git status --short
