#!/usr/bin/env bash
# D6 scratch probe for #869 (P4-4-SB-W0), on a draft PR closed at once
# (D4-109 item 4). Base runs first at the same commit; a mutant that does not
# apply or build is an error, never a kill; a kill is the named test's own
# failure (D4-85). Not for merge.
MUT=.d6probe/mut.py
SUM=()
note() { SUM+=("$1"); echo "## $1"; }
revert() { git checkout -q -- . ; git clean -fdq -- platform tests cmd .github; }
# t <label> <tags or -> <pkg> <regex>
t() {
  local label=$1 tags=$2 pkg=$3 re=$4 out rc
  if [ "$tags" = "-" ]; then out=$(go test -count=1 -run "$re" -v "$pkg" 2>&1); rc=$?
  else out=$(go test -count=1 -tags "$tags" -run "$re" -v "$pkg" 2>&1); rc=$?; fi
  echo "$out" | grep -E '^\s*--- (PASS|FAIL|SKIP)|^(ok|FAIL)\s|_test\.go:[0-9]+:' | grep -v 'collector: request decided' | cut -c1-400
  if echo "$out" | grep -qE '^(# |.*\[build failed\]|.*setup failed)'; then note "$label: ERROR (build)"; return; fi
  if [ $rc -eq 0 ]; then note "$label: PASS"; else note "$label: FAIL"; fi
}
m() { # m <mutant> <buildtags or -> then tests via t
  echo "==================== mutant $1"
  if ! python3 "$MUT" . "$1"; then note "$1: ERROR (did not apply)"; return 1; fi
  if [ "$2" = "-" ]; then go vet ./platform/node ./tests/security ./cmd/otsec || { note "$1: ERROR (vet)"; revert; return 1; }
  else go vet -tags "$2" ./platform/node ./tests/security ./cmd/otsec || { note "$1: ERROR (vet)"; revert; return 1; }; fi
  return 0
}
git log --oneline -1
SEC='^(TestD6SensorKindsNotRelayedByNode|TestD6NodeActsOnlyOnVerifiedAcceptance)$'
NR='^TestD6SensorKindsNotRelayedByNode$'
RIG='^(TestRigEnrolDials|TestRigCollectorRefusals|TestRigActOnlyOnVerified)$'
echo "==================== base, unmutated"
t "base P1 untagged $SEC" - ./tests/security "$SEC"
t "base P2 tagged $SEC" otsec_rig ./tests/security "$SEC"
t "base tagged $RIG" otsec_rig ./cmd/otsec "$RIG"

m p1_widen - && { t "p1_widen untagged NotRelayed" - ./tests/security "$NR"; revert; }
m k5_mapscopy - && { t "k5_mapscopy untagged NotRelayed" - ./tests/security "$NR"; revert; }
m k5_alias - && { t "k5_alias untagged NotRelayed" - ./tests/security "$NR"; revert; }
m init_tagged otsec_rig && { t "init_tagged tagged NotRelayed (P2's teeth)" otsec_rig ./tests/security "$NR"; revert; }
m p3 otsec_rig && { t "p3 tagged admission: TestZZD6P3NotRelayed" otsec_rig ./tests/security '^TestZZD6P3NotRelayed$'; t "p3 tagged admission: TestZZD6P3Gate" otsec_rig ./tests/security '^TestZZD6P3Gate$'; revert; }
for g in guard_taint guard_hash guard_binding guard_restored tf_installkey tf_undo_noop tf_seam_behav; do
  m $g otsec_rig && { t "$g tagged $RIG" otsec_rig ./cmd/otsec "$RIG"; revert; }
done
m pattern_node otsec_rig && {
  echo "-- C5's own command line, with a failing tagged platform/node test present"
  out=$(go test -count=1 -tags otsec_rig -run TestRig ./cmd/otsec ./tests/security 2>&1); rc=$?; echo "$out" | tail -4
  note "pattern_node: C5's command rc=$rc"
  t "pattern_node: the same test run directly" otsec_rig ./platform/node '^TestRigProbeNeverRun$'
  revert
}
echo; echo "==================== summary"; printf '%s\n' "${SUM[@]}"
git status --short
