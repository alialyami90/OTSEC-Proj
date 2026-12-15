"""SCRATCH (D5, P4-4-C5-FLOWHIGH): control mutants for C5 0.10's code PR.
apply <id>: rewrite the source as the mutant. check <id> <log>: the log shows each
expected test failed, and no build failure. Never merged."""
import json, re, sys

M = {
 # contracts/store
 "validate-evidence": ("./contracts/store", "TestDocumentInfoV10", ["TestDocumentInfoV10"], [
   ("contracts/store/commit.go", "SeriesIdentity, SeriesFinding, SeriesAdvisorySet, SeriesBaselineNetwork}",
    "SeriesIdentity, SeriesFinding, SeriesAdvisorySet, SeriesBaselineNetwork, SeriesNetCheckpointFlowHigh}")]),
 "validate-working-left-out": ("./contracts/store", "TestDocumentInfoV10", ["TestDocumentInfoV10"], [
   ("contracts/store/commit.go", "SeriesNetCheckpointIntake, SeriesNetCheckpointFlowHigh}\n\tdefault:", "SeriesNetCheckpointIntake}\n\tdefault:")]),
 "identifier-09": ("./contracts/store", "TestIdentifierV10|TestIdentifier$", ["TestIdentifierV10", "TestIdentifier"], [
   ("contracts/store/doc.go", 'const Identifier = "otsec.store/0.10"', 'const Identifier = "otsec.store/0.9"')]),
 "removable-left-out": ("./contracts/store", "TestRemovableSeriesV10", ["TestRemovableSeriesV10"], [
   ("contracts/store/remove.go", "SeriesNetCheckpointIntake, SeriesNetCheckpointFlowHigh}\n}", "SeriesNetCheckpointIntake}\n}")]),
 # platform/store
 "newest-over-stream": ("./platform/store", "TestRemoveConfigDetectorAndTableV10", ["TestRemoveConfigDetectorAndTableV10"], [
   ("platform/store/remove.go", "SELECT max(seq) FROM events WHERE stream = ? AND doc_series = ?", "SELECT max(seq) FROM events WHERE stream = ? AND (doc_series = ? OR 1)")]),
 "series-mismatch-removed": ("./platform/store", "TestRemoveConfigDetectorAndTableV10", ["TestRemoveConfigDetectorAndTableV10"], [
   ("platform/store/remove.go", "case got.String != series:", "case false && got.String != series:")]),
 "record-cap-below-table": ("./platform/store", "TestTableSizedRecordV10", ["TestTableSizedRecordV10"], [
   ("platform/store/v10_test.go", "d := flowDB(3 << 19)", "d := flowDB(400 << 10)")]),
 "configuration-groups": ("./platform/store", "TestTableCommitsAloneBesideIntakeRecordsV10", ["TestTableCommitsAloneBesideIntakeRecordsV10"], [
   ("contracts/store/commit.go", "if rec.Class == ClassConfiguration || size > l.opt.CommitBytes() {", "if size > l.opt.CommitBytes() {")]),
 # platform/node
 "series-collapsed": ("./platform/node", "TestConfigDocumentsHalvesV10", ["TestConfigDocumentsHalvesV10"], [
   ("platform/node/netcheckpointdoc.go", "Series: c5.SeriesNetCheckpointFlowHigh}, nil\n}", "Series: c5.SeriesNetCheckpointDetector}, nil\n}")]),
 "series-swapped": ("./platform/node", "TestConfigDocumentsHalvesV10", ["TestConfigDocumentsHalvesV10"], [
   ("platform/node/netcheckpointdoc.go", "Series: c5.SeriesNetCheckpointFlowHigh}, nil\n}", "Series: c5.SeriesNetCheckpointDetector}, nil\n}"),
   ("platform/node/netdetector.go", "Series: c5.SeriesNetCheckpointDetector}, nil\n}\n", "Series: c5.SeriesNetCheckpointFlowHigh}, nil\n}\n")]),
 "series-from-head-no-decode": ("./platform/node", "TestConfigDocumentsHalvesV10", ["TestConfigDocumentsHalvesV10"], [
   ("platform/node/netcheckpointdoc.go", "case netobs.HalfFlowHigh:\n\t\treturn checkFlowHighRecord(document, capture)",
    "case netobs.HalfFlowHigh:\n\t\treturn c5.DocumentInfo{Kind: c5.DocumentWorkingState, Series: c5.SeriesNetCheckpointFlowHigh}, nil")]),
 "default-branch-flowhigh": ("./platform/node", "TestConfigDocumentsHalvesV10", ["TestConfigDocumentsHalvesV10"], [
   ("platform/node/netcheckpointdoc.go", 'return c5.DocumentInfo{}, fmt.Errorf("configuration document: a network checkpoint of half %q is not stored (the halves stored are %s and %s)",\n\t\thead.Half, netobs.HalfDetector, netobs.HalfFlowHigh)',
    "return c5.DocumentInfo{Kind: c5.DocumentWorkingState, Series: c5.SeriesNetCheckpointFlowHigh}, nil")]),
 "decoder-cap-dropped": ("./platform/node", "TestFlowHighFitsTheClassV10", ["TestFlowHighFitsTheClassV10"], [
   ("contracts/netobs/flowhigh.go", 'func DecodeFlowHighCheckpoint(b []byte) (*FlowHighCheckpoint, error) {\n\tif len(b) > MaxFlowHighCheckpointBytes {\n\t\treturn nil, &Error{Code: CodeRange, Field: "checkpoint", Detail: fmt.Sprintf("%d bytes, above %d", len(b), MaxFlowHighCheckpointBytes)}\n\t}\n',
    'func DecodeFlowHighCheckpoint(b []byte) (*FlowHighCheckpoint, error) {\n')]),
 "decoder-cap-off-by-one": ("./platform/node", "TestFlowHighFitsTheClassV10", ["TestFlowHighFitsTheClassV10"], [
   ("contracts/netobs/flowhigh.go", "if len(b) > MaxFlowHighCheckpointBytes {", "if len(b) >= MaxFlowHighCheckpointBytes {")]),
 "entries-bound-off-by-one-low": ("./platform/node", "TestConfigDocumentsHalvesV10", ["TestConfigDocumentsHalvesV10"], [
   ("contracts/netobs/flowhigh.go", "len(k.Entries) > MaxFlowHigh {", "len(k.Entries) >= MaxFlowHigh {")]),
 "entries-bound-off-by-one-high": ("./platform/node", "TestConfigDocumentsHalvesV10", ["TestConfigDocumentsHalvesV10"], [
   ("contracts/netobs/flowhigh.go", "len(k.Entries) > MaxFlowHigh {", "len(k.Entries) > MaxFlowHigh+1 {")]),
 "table-cap-above-class-cap": ("./platform/node", "TestFlowHighFitsTheClassV10", ["TestFlowHighFitsTheClassV10"], [
   ("contracts/netobs/flowhigh.go", "MaxFlowHighCheckpointBytes = MaxFlowHigh*MaxFlowHighBytes + 1<<10", "MaxFlowHighCheckpointBytes = MaxFlowHigh*MaxFlowHighBytes*4 + 1<<10")]),
 "detector-reader-schema-alone": ("./platform/node", "TestFlowHighRecordIsPassedOverV10", ["TestFlowHighRecordIsPassedOverV10"], [
   ("platform/node/netdetector.go", "return err == nil && self.Accepts(got) && half == netobs.HalfDetector", "return err == nil && self.Accepts(got)")]),
 "intake-reader-schema-prefix": ("./platform/node", "TestFlowHighRecordIsPassedOverV10", ["TestFlowHighRecordIsPassedOverV10"], [
   ("platform/node/netintake.go", 'if !bytes.HasPrefix(st.Event, []byte(`{"schema":"`+IntakeSchema)) {', 'if !bytes.HasPrefix(st.Event, []byte(`{"schema":"otsec.netcheckpoint`)) {')]),
}

def apply(i):
    for path, old, new in M[i][3]:
        s = open(path, encoding="utf-8", newline="").read()
        if s.count(old) != 1:
            sys.exit("%s: pattern found %d times: %r" % (path, s.count(old), old[:70]))
        open(path, "w", encoding="utf-8", newline="").write(s.replace(old, new))

def check(i, log):
    t = open(log, encoding="utf-8", errors="replace").read()
    if re.search(r"\[build failed\]|\[setup failed\]", t):
        sys.exit("BUILD FAILED, not a kill:\n" + t[-1500:])
    bad = [n for n in M[i][2] if not re.search(r"^\s*--- FAIL: %s\b" % re.escape(n), t, re.M)]
    if bad:
        sys.exit("SURVIVED: %s did not fail" % bad)
    print("KILLED %s by %s" % (i, M[i][2]))

if __name__ == "__main__":
    c = sys.argv[1]
    if c == "list":
        print(json.dumps(sorted(M)))
    elif c == "pkg": print(M[sys.argv[2]][0])
    elif c == "run": print(M[sys.argv[2]][1])
    elif c == "apply": apply(sys.argv[2])
    elif c == "check": check(sys.argv[2], sys.argv[3])
