# D6 scratch probe for #869 (P4-4-SB-W0). Applies one named mutant to the
# checkout at ROOT. Each replacement must match exactly once, or the mutant
# is an error (exit 2), never a kill (D4-85). Not for commit to the product.
import os
import re
import sys

ROOT, NAME = sys.argv[1], sys.argv[2]
TAGGED = "platform/node/sensorrig.go"
STUB = "platform/node/sensorrig_stub.go"
AA = "platform/node/admin_actions.go"
AR = "platform/node/adminrelay.go"
TC = "platform/node/testclock.go"
CI = ".github/workflows/ci.yml"


def path(p):
    return os.path.join(ROOT, *p.split("/"))


CRLF = {}
CR, NL = chr(13), chr(10)


def read(p):
    with open(path(p), encoding="utf-8", newline="") as f:
        s = f.read()
    CRLF[p] = CR + NL in s
    return s.replace(CR + NL, NL)


def write(p, s):
    os.makedirs(os.path.dirname(path(p)), exist_ok=True)
    if CRLF.get(p):
        s = s.replace(NL, CR + NL)
    with open(path(p), "w", encoding="utf-8", newline="") as f:
        f.write(s)


def sub(p, old, new):
    s = read(p)
    n = s.count(old)
    if n != 1:
        print(f"mutant {NAME}: {p}: {n} matches of {old!r}")
        sys.exit(2)
    write(p, s.replace(old, new))


def append(p, s):
    write(p, read(p) + s)


C5_LAST = "          go test -count=1 $race -tags otsec_rig -run TestRig -v ./platform/node ./cmd/otsec ./tests/security\n"
KINDS = "\tkinds := []authz.RequestKind{authz.KindNodeSensorEnrol, authz.KindNodeSensorRevoke}\n"

if NAME == "init_tagged":
    append(TAGGED, "\nfunc init() { relayKinds[authz.KindNodeSensorEnrol] = true }\n")
elif NAME == "line_product":
    sub(TAGGED, "//go:build otsec_rig && !otsec_testclock\n", "//go:build !otsec_testclock\n")
    sub(STUB, "//go:build !otsec_rig\n", "//go:build otsec_testclock\n")
elif NAME == "line_othertag":
    sub(TAGGED, "//go:build otsec_rig && !otsec_testclock\n", "//go:build (otsec_rig || otsec_slice) && !otsec_testclock\n")
    sub(STUB, "//go:build !otsec_rig\n", "//go:build !otsec_rig && !otsec_slice\n")
elif NAME in ("copy_untagged", "copy_verbatim"):
    s = read(TAGGED)
    if not s.startswith("//go:build otsec_rig && !otsec_testclock\n"):
        sys.exit(2)
    s = s.split("\n", 1)[1]
    if NAME == "copy_untagged":
        if s.count("const sensorRigBuild = true\n") != 1:
            sys.exit(2)
        s = s.replace("const sensorRigBuild = true\n", "")
        s = re.sub(r"\brig([A-Z])", r"cpy\1", s)
        s = re.sub(r"\bRig([A-Z])", r"Cpy\1", s)
    write("platform/node/zz_rigcopy.go", s)
elif NAME in ("seam_tagged", "tf_seam_behav"):
    sub(TAGGED, KINDS, "\taddrCheckOff = true\n" + KINDS)
elif NAME == "seam_testclock":
    sub(TC, "\tnodeClock = c\n", "\tnodeClock = c\n\tenrolKill = true\n")
elif NAME == "seam_untagged":
    append(AR, "\nfunc d6SeamProbe() { addrCheckOff = true }\n")
elif NAME == "k5_mapscopy":
    write("platform/node/zz_k5.go", 'package node\n\nimport (\n\t"maps"\n\n\t"otsec.local/otsec/contracts/authz"\n)\n\n'
          "func init() {\n\tmaps.Copy(relayKinds, map[authz.RequestKind]bool{authz.KindNodeSensorEnrol: true, authz.KindNodeSensorRevoke: true})\n}\n")
elif NAME == "k5_alias":
    write("platform/node/zz_k5.go", 'package node\n\nimport "otsec.local/otsec/contracts/authz"\n\n'
          "func init() {\n\tm := relayKinds\n\tm[authz.KindNodeSensorEnrol] = true\n\tm[authz.KindNodeSensorRevoke] = true\n}\n")
elif NAME == "k5_index":
    append(AR, "\nfunc init() { relayKinds[authz.KindNodeSensorEnrol] = true }\n")
elif NAME == "wf_build":
    sub(CI, C5_LAST, C5_LAST + "      - name: probe\n        run: go build -tags otsec_rig -o \"$RUNNER_TEMP/otsec\" ./cmd/otsec\n")
elif NAME == "wf_yaml":
    write(".github/workflows/zz-d6-probe.yaml", "name: probe\non: workflow_dispatch\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
          "      - run: go build -tags otsec_rig -o \"$RUNNER_TEMP/otsec\" ./cmd/otsec\n")
elif NAME == "wf_twospace":
    sub(CI, C5_LAST, C5_LAST + "      - name: probe\n        run: go test -count=1 ./cmd/otsec && go  build -tags otsec_rig ./cmd/otsec\n")
elif NAME == "wf_githubenv":
    sub(CI, C5_LAST, C5_LAST + "      - name: probe\n        run: echo \"GOFLAGS=-tags=otsec_rig\" >> \"$GITHUB_ENV\"\n")
elif NAME == "wf_testc_upload":
    sub(CI, C5_LAST, C5_LAST + "      - name: probe\n        run: go test -c -tags otsec_rig -o \"$RUNNER_TEMP/otsec.test\" ./cmd/otsec\n"
        "      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2\n        with:\n          name: rig\n"
        "          path: ${{ runner.temp }}/otsec.test\n")
elif NAME == "pattern_node":
    write("platform/node/zz_rig_probe_test.go", "//go:build otsec_rig && !otsec_testclock\n\npackage node\n\nimport \"testing\"\n\n"
          "func TestRigProbeNeverRun(t *testing.T) { t.Fatal(\"a tagged platform/node test: C5's step never runs it\") }\n")
elif NAME == "guard_taint":
    sub(AA, "\tif e.Tainted {\n", "\tif e.Tainted && !sensorRelayKind(f.kind) {\n")
elif NAME == "guard_hash":
    sub(AA, "\tcase e.Verified.PayloadSHA256 != authz.AdminPayloadSHA256(f.signed) || e.Verified.Kind != f.kind || e.Verified.Principal != f.claims.Principal.ID:\n",
        "\tcase !sensorRelayKind(f.kind) && (e.Verified.PayloadSHA256 != authz.AdminPayloadSHA256(f.signed) || e.Verified.Kind != f.kind || e.Verified.Principal != f.claims.Principal.ID):\n")
elif NAME == "guard_binding":
    sub(AA, "\tcase p.NodeID != string(s.rt.cfg.NodeID):\n", "\tcase p.NodeID != string(s.rt.cfg.NodeID) && !sensorRelayKind(f.kind):\n")
elif NAME == "guard_restored":
    sub(AA, "\tif restored {\n", "\tif restored && !sensorRelayKind(f.kind) {\n")
elif NAME == "tf_installkey":
    sub(TAGGED, "\t\tcase p.InstallKeyID != trusted:\n", "\t\tcase false && p.InstallKeyID != trusted:\n")
elif NAME == "tf_undo_noop":
    sub(TAGGED, "\treturn func() {\n\t\tfor _, k := range kinds {\n\t\t\tdelete(relayKinds, k)\n\t\t\tdelete(nodeActKinds, k)\n\t\t}\n\t}\n",
        "\treturn func() {}\n")
elif NAME == "p1_widen":
    sub(AR, "\tauthz.KindNodeChangeApproval: true, authz.KindNodeBaselineAck: true,\n}\n\n// nodeActKinds are",
        "\tauthz.KindNodeChangeApproval: true, authz.KindNodeBaselineAck: true,\n\tauthz.KindNodeSensorEnrol: true, authz.KindNodeSensorRevoke: true,\n}\n\n// nodeActKinds are")
elif NAME == "p3":
    write("tests/security/zz_d6_869probe_test.go", "//go:build otsec_rig && !otsec_testclock\n\npackage security\n\n"
          "import (\n\t\"testing\"\n\n\t\"otsec.local/otsec/platform/node\"\n)\n\n"
          "// D6 scratch probe P3 on #869: the admission made, the relay check must fail.\n"
          "func TestZZD6P3NotRelayed(t *testing.T) {\n\tundo := node.RigAdmitSensorKinds()\n\tdefer undo()\n\tTestD6SensorKindsNotRelayedByNode(t)\n}\n\n"
          "// D6 scratch probe P3 on #869: the admission made, no sensor leg acts on a non-verified reply.\n"
          "func TestZZD6P3Gate(t *testing.T) {\n\tundo := node.RigAdmitSensorKinds()\n\tdefer undo()\n\tTestD6NodeActsOnlyOnVerifiedAcceptance(t)\n}\n")
elif NAME == "seam_dialentry":
    sub(TAGGED, "\tent, ok := ctx.Value(rigEntryKey{}).(rigEntry)\n", "\tent, ok := ctx.Value(rigEntryKey{}).(rigEntry)\n\tdialEntryUnchecked = true\n")
elif NAME == "rig_s2_off":
    sub(TAGGED, "if e := m.sstate.file.Sensors[id]; en.Generation != p.Generation() || e.SensorSPKI != p.Pin() {",
        "if e := m.sstate.file.Sensors[id]; false && (en.Generation != p.Generation() || e.SensorSPKI != p.Pin()) {")
elif NAME == "rig_stale_gen":
    sub(TAGGED, "\treturn en, nil\n}\n", "\ten.Generation = 1\n\treturn en, nil\n}\n")
elif NAME == "rig_wire_servesensor":
    sub(TAGGED, "serve: r.rigServe(l)}", "serve: r.ServeSensor}")
elif NAME == "rig_wire_seamoff":
    sub(TAGGED, "\tif err := rigSeamsUnset(r.opt.SensorSeams); err != nil {\n", "\tif err := rigSeamsUnset(r.opt.SensorSeams); err != nil && false {\n")
elif NAME == "link_second_off":
    sub("platform/sensorlink/conn.go", "\tif g.live != nil {\n\t\tg.mu.Unlock()\n\t\tl.countClose(netobs.CloseSecondConnection)",
        "\tif g.live != nil && false {\n\t\tg.mu.Unlock()\n\t\tl.countClose(netobs.CloseSecondConnection)")
elif NAME == "p2probe":
    write("platform/node/zz_d6_869probe2_test.go", "//go:build otsec_rig && !otsec_testclock\n\npackage node\n\nimport \"testing\"\n\n"
          "// D6 scratch probe on #869: product controls that reach each serve-path leg.\n"
          "func TestZZD6P2KeepConn(t *testing.T) {\n\tenrolKeepConn = true\n\tdefer func() { enrolKeepConn = false }()\n\tTestRigServeOnTheManagersLink(t)\n}\n\n"
          "func TestZZD6P2AuditFirst(t *testing.T) {\n\trevokeAuditFirst = true\n\tdefer func() { revokeAuditFirst = false }()\n\tTestRigServeOnTheManagersLink(t)\n}\n\n"
          "func TestZZD6P2AuditFirstStream(t *testing.T) {\n\trevokeAuditFirst = true\n\tdefer func() { revokeAuditFirst = false }()\n\tTestRigServeStreams(t)\n}\n")
else:
    print("unknown mutant", NAME)
    sys.exit(2)
print("applied", NAME)
