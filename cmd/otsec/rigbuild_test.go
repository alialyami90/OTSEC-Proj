package main

// The proof that the test-built node's wiring never reaches a product
// binary (brief P4-4-SB-W0; D4-141 items 4.1.1 to 4.1.4): C1 (a) and (b),
// C2, C3, C4, C5's pattern check, D3's K5, W0-2's build with both tags,
// and B2's check of this package's tests. Each has its control. They run
// without the tag, in the go jobs' go test step, on every PR. Evidence
// class: CI-Linux and CI-Windows where they run there; desk otherwise.

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The tagged file, its stub, and their build lines (C1 (a)).
const (
	w0File     = "sensorrig.go"
	w0StubFile = "sensorrig_stub.go"
	w0Line     = "otsec_rig && !otsec_testclock"
	w0StubLine = "!otsec_rig"
)

// w0Exports are the tagged file's exported functions (C2), all with the
// prefix Rig.
var w0Exports = []string{"RigAdmitSensorKinds", "RigSensorContext"}

// w0Targets are the release targets of docs/release.md section 1.
var w0Targets = []string{"windows/amd64", "linux/amd64", "linux/arm64"}

func rigNodeDir() string { return filepath.Join("..", "..", "platform", "node") }

// goCmd runs the go command from the module root with env added, and
// returns its combined output.
func goCmd(t *testing.T, env []string, args ...string) ([]byte, error) {
	t.Helper()
	cmd := exec.Command("go", args...)
	cmd.Dir = filepath.Join("..", "..")
	cmd.Env = append(os.Environ(), env...)
	return cmd.CombinedOutput()
}

// fileBuildLine is the expression of src's //go:build line, "" when it has
// none before the package clause or it does not parse.
func fileBuildLine(src string) string {
	for _, l := range strings.Split(src, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "package ") {
			return ""
		}
		if constraint.IsGoBuild(l) {
			x, err := constraint.Parse(l)
			if err != nil {
				return ""
			}
			return x.String()
		}
	}
	return ""
}

func readNodeFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(rigNodeDir(), name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestW0FileBuildLines is C1 (a): the tagged file's build line is exactly
// otsec_rig && !otsec_testclock, and its stub's exactly !otsec_rig.
// Control: a line written "// go:build", which Go reads as a comment (D3's
// route (c)), is found.
func TestW0FileBuildLines(t *testing.T) {
	for name, want := range map[string]string{w0File: w0Line, w0StubFile: w0StubLine} {
		if got := fileBuildLine(readNodeFile(t, name)); got != want {
			t.Errorf("%s: build line %q, want %q", name, got, want)
		}
	}
	src := strings.Replace(readNodeFile(t, w0File), "//go:build", "// go:build", 1)
	if got := fileBuildLine(src); got == w0Line {
		t.Errorf("control: a build line written as a comment read as %q", got)
	}
}

// TestW0FileOutOfUntaggedBuilds is C1 (b): without tags, go list names the
// stub and not the tagged file in platform/node, for each release target.
// Control: with -tags otsec_rig, it names the tagged file and not the stub.
func TestW0FileOutOfUntaggedBuilds(t *testing.T) {
	for _, target := range w0Targets {
		goos, goarch, _ := strings.Cut(target, "/")
		list := func(tags ...string) []string {
			args := []string{"list", "-f", "{{join .GoFiles \" \"}}"}
			if len(tags) > 0 {
				args = append(args, "-tags", strings.Join(tags, ","))
			}
			out, err := goCmd(t, []string{"GOOS=" + goos, "GOARCH=" + goarch, "CGO_ENABLED=0", "GOFLAGS="}, append(args, "./platform/node")...)
			if err != nil {
				t.Fatalf("%s: go list: %v\n%s", target, err, out)
			}
			return strings.Fields(string(out))
		}
		if got := list(); slices.Contains(got, w0File) || !slices.Contains(got, w0StubFile) {
			t.Errorf("%s: the untagged build compiles %s %t, %s %t", target, w0File, slices.Contains(got, w0File), w0StubFile, slices.Contains(got, w0StubFile))
		}
		if got := list("otsec_rig"); !slices.Contains(got, w0File) || slices.Contains(got, w0StubFile) {
			t.Errorf("control: %s: with otsec_rig, %s %t, %s %t", target, w0File, slices.Contains(got, w0File), w0StubFile, slices.Contains(got, w0StubFile))
		}
	}
}

// TestW0BothTagsDoNotCompile is W0-2: platform/node does not compile with
// both otsec_rig and otsec_testclock, since neither the tagged file nor its
// stub is in that build. Control: it compiles with otsec_rig alone. The
// package is a library, so the build writes no binary.
func TestW0BothTagsDoNotCompile(t *testing.T) {
	out, err := goCmd(t, nil, "build", "-tags", "otsec_rig,otsec_testclock", "./platform/node")
	if err == nil || !strings.Contains(string(out), "undefined: sensorRigBuild") {
		t.Errorf("a build with both tags: %v\n%s", err, out)
	}
	if out, err := goCmd(t, nil, "build", "-tags", "otsec_rig", "./platform/node"); err != nil {
		t.Errorf("control: the build with otsec_rig alone: %v\n%s", err, out)
	}
}

// rigActsOnlyWhenCalled is C2's check of src: no init, no package-level
// variable, exported functions exactly w0Exports, each with the prefix
// Rig, methods with exported names only on unexported types, and no import
// of crypto/tls or crypto/x509 (D3's section 4 item 4).
func rigActsOnlyWhenCalled(src string) (found []string, err error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, w0File, src, parser.ImportsOnly|parser.ParseComments)
	if err != nil {
		return nil, err
	}
	for _, im := range f.Imports {
		if p := strings.Trim(im.Path.Value, `"`); p == "crypto/tls" || p == "crypto/x509" {
			found = append(found, "imports "+p)
		}
	}
	if f, err = parser.ParseFile(fset, w0File, src, 0); err != nil {
		return nil, err
	}
	var exported []string
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.GenDecl:
			if d.Tok == token.VAR {
				found = append(found, fmt.Sprintf("%s: a package-level variable", fset.Position(d.Pos())))
			}
		case *ast.FuncDecl:
			switch {
			case d.Recv == nil && d.Name.Name == "init":
				found = append(found, fmt.Sprintf("%s: func init", fset.Position(d.Pos())))
			case d.Recv == nil && d.Name.IsExported():
				exported = append(exported, d.Name.Name)
				if !strings.HasPrefix(d.Name.Name, "Rig") {
					found = append(found, d.Name.Name+" lacks the prefix Rig")
				}
			case d.Recv != nil && d.Name.IsExported():
				typ := d.Recv.List[0].Type
				if s, ok := typ.(*ast.StarExpr); ok {
					typ = s.X
				}
				if id, ok := typ.(*ast.Ident); !ok || id.IsExported() {
					found = append(found, fmt.Sprintf("%s: method %s on an exported type", fset.Position(d.Pos()), d.Name.Name))
				}
			}
		}
	}
	sort.Strings(exported)
	if !slices.Equal(exported, w0Exports) {
		found = append(found, fmt.Sprintf("exported functions %q, want %q", exported, w0Exports))
	}
	return found, nil
}

// TestW0FileActsOnlyWhenCalled is C2. Controls: a copy with an init that
// widens relayKinds, one with a package-level variable, one importing
// crypto/tls, and one with another exported function are each found.
func TestW0FileActsOnlyWhenCalled(t *testing.T) {
	src := readNodeFile(t, w0File)
	if found, err := rigActsOnlyWhenCalled(src); err != nil || len(found) != 0 {
		t.Fatalf("%s: %q (%v)", w0File, found, err)
	}
	for name, mutant := range map[string]string{
		"init":     src + "\nfunc init() { relayKinds[authz.KindNodeSensorEnrol] = true }\n",
		"variable": src + "\nvar rigAdmitted bool\n",
		"tls":      strings.Replace(src, "import (\n", "import (\n\t\"crypto/tls\"\n", 1),
		"export":   src + "\nfunc RigDial() {}\n",
	} {
		if found, err := rigActsOnlyWhenCalled(mutant); err != nil || len(found) == 0 {
			t.Errorf("control %s: nothing found (%v)", name, err)
		}
	}
}

// rigKindWrites is K5's check: an index write of relayKinds or
// nodeActKinds in srcs, outside their declarations.
func rigKindWrites(srcs map[string]string) (found []string, err error) {
	fset := token.NewFileSet()
	for name, src := range srcs {
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			return nil, err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			a, ok := n.(*ast.AssignStmt)
			if !ok {
				return true
			}
			for _, l := range a.Lhs {
				if ix, ok := l.(*ast.IndexExpr); ok {
					if id, ok := ix.X.(*ast.Ident); ok && (id.Name == "relayKinds" || id.Name == "nodeActKinds") {
						found = append(found, fmt.Sprintf("%s: %s written", fset.Position(l.Pos()), id.Name))
					}
				}
			}
			return true
		})
	}
	return found, nil
}

// TestW0NoUntaggedKindWrites is D3's K5: no non-test file of platform/node
// but the tagged one (exempt by its path and only while its build line is
// exactly C1 (a)'s) writes an index of relayKinds or nodeActKinds.
// Control: the admission's line moved into adminrelay.go is found.
func TestW0NoUntaggedKindWrites(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(rigNodeDir(), "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	srcs := map[string]string{}
	for _, p := range files {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Base(p) == w0File && fileBuildLine(string(b)) == w0Line {
			continue
		}
		srcs[p] = string(b)
	}
	if len(srcs) < 10 {
		t.Fatalf("read %d files of platform/node; the check reads too little", len(srcs))
	}
	if found, err := rigKindWrites(srcs); err != nil || len(found) != 0 {
		t.Fatalf("index writes outside the tagged file: %q (%v)", found, err)
	}
	relay := filepath.Join(rigNodeDir(), "adminrelay.go")
	srcs[relay] += "\nfunc admit() { relayKinds[authz.KindNodeSensorEnrol] = true; nodeActKinds[authz.KindNodeSensorEnrol] = true }\n"
	if found, err := rigKindWrites(srcs); err != nil || len(found) != 2 {
		t.Errorf("control: the admission's lines in adminrelay.go: %q (%v)", found, err)
	}
}

// TestW0BuildSettingsRecordTags is C3 at W0: cmd/otsec built as
// docs/release.md section 1 builds it (CGO_ENABLED=0, -trimpath, no tags,
// GOFLAGS empty) records no -tags setting, which go version -m reads.
// Control (D3's K3): a build that sets the tag only through GOFLAGS
// records build -tags=otsec_rig. Both binaries are written to the test's
// temporary folder and removed with it (G4). The read is owed again at PR
// 8's head, in R3 and at release, on the binaries that ship.
func TestW0BuildSettingsRecordTags(t *testing.T) {
	dir := t.TempDir()
	exe := ""
	if runtime.GOOS == "windows" {
		exe = ".exe"
	}
	settings := func(name string, env []string) []string {
		out := filepath.Join(dir, name+exe)
		if b, err := goCmd(t, append([]string{"CGO_ENABLED=0"}, env...), "build", "-trimpath", "-o", out, "./cmd/otsec"); err != nil {
			t.Fatalf("%s: go build: %v\n%s", name, err, b)
		}
		b, err := goCmd(t, nil, "version", "-m", out)
		if err != nil {
			t.Fatalf("%s: go version -m: %v\n%s", name, err, b)
		}
		var tags []string
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) >= 2 && f[0] == "build" && strings.HasPrefix(f[1], "-tags") {
				tags = append(tags, f[1])
			}
		}
		if !bytes.Contains(b, []byte("-trimpath=true")) || !bytes.Contains(b, []byte("CGO_ENABLED=0")) {
			t.Errorf("%s: go version -m shows no -trimpath=true or CGO_ENABLED=0:\n%s", name, b)
		}
		return tags
	}
	if tags := settings("release", []string{"GOFLAGS="}); len(tags) != 0 {
		t.Errorf("the release form records %q", tags)
	}
	if tags := settings("goflags", []string{"GOFLAGS=-tags=otsec_rig"}); !slices.Contains(tags, "-tags=otsec_rig") {
		t.Errorf("control: a build with GOFLAGS=-tags=otsec_rig records %q", tags)
	}
}

// rigWorkflowLines is C4's check of one workflow's text: a line, other than
// a comment, that names otsec_rig must run go vet or go test (go test -c
// included), and never go build or go install.
func rigWorkflowLines(name, text string) (found []string) {
	for i, l := range strings.Split(text, "\n") {
		s := strings.TrimSpace(l)
		if strings.HasPrefix(s, "#") || !strings.Contains(s, "otsec_rig") {
			continue
		}
		if strings.Contains(s, "go build") || strings.Contains(s, "go install") || !strings.Contains(s, "go vet") && !strings.Contains(s, "go test") {
			found = append(found, fmt.Sprintf("%s:%d: %s", name, i+1, s))
		}
	}
	return found
}

// TestW0WorkflowsNeverBuildTheTag is C4 (D1's wording in D4-141 item
// 4.1.3). Controls: a go build -tags otsec_rig line, a go install line, and
// a GOFLAGS line naming the tag are each found.
func TestW0WorkflowsNeverBuildTheTag(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", ".github", "workflows", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflow read (%v)", err)
	}
	named := 0
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		named += strings.Count(string(b), "otsec_rig")
		if found := rigWorkflowLines(filepath.Base(p), string(b)); len(found) != 0 {
			t.Errorf("otsec_rig with no go vet or go test, or with go build or go install: %q", found)
		}
	}
	if named == 0 {
		t.Error("no workflow names otsec_rig, so C5's step is missing")
	}
	for _, l := range []string{
		"        run: go build -tags otsec_rig -o \"$bin/otsec\" ./cmd/otsec",
		"        run: go install -tags=otsec_rig ./cmd/otsec",
		"          GOFLAGS: -tags=otsec_rig",
	} {
		if len(rigWorkflowLines("control.yml", l)) != 1 {
			t.Errorf("control: %q not found", l)
		}
	}
}

// TestW0TaggedTestsMatchTheCIPattern is C5's pattern check: CI runs the
// tagged tests with -run TestRig (ci.yml, "test-built node (C5)"), so every
// test that only the otsec_rig build has must start with it, in each
// package the step tests. Control: at least one such test exists.
func TestW0TaggedTestsMatchTheCIPattern(t *testing.T) {
	list := func(pkg string, tags ...string) map[string]bool {
		args := []string{"test", "-list", "."}
		if len(tags) > 0 {
			args = append(args, "-tags", strings.Join(tags, ","))
		}
		out, err := goCmd(t, nil, append(args, pkg)...)
		if err != nil {
			t.Fatalf("go test -list %s: %v\n%s", pkg, err, out)
		}
		m := map[string]bool{}
		for _, l := range strings.Fields(string(out)) {
			if strings.HasPrefix(l, "Test") {
				m[l] = true
			}
		}
		return m
	}
	tagged := 0
	for _, pkg := range []string{"./platform/node", "./cmd/otsec", "./tests/security"} {
		release := list(pkg)
		for name := range list(pkg, "otsec_rig") {
			if release[name] {
				continue
			}
			tagged++
			if !strings.HasPrefix(name, "TestRig") {
				t.Errorf("%s: tagged test %s does not match -run TestRig, so CI never runs it", pkg, name)
			}
		}
	}
	if tagged == 0 {
		t.Error("no tagged test found, so the check proves nothing")
	}
}

// rigNodeVarWrites is B2's check of this package's tests: an assignment
// to, or the address of, an exported package-level variable of
// platform/node, named node.Name.
func rigNodeVarWrites(vars map[string]bool, srcs map[string]string) (found []string, err error) {
	fset := token.NewFileSet()
	isVar := func(e ast.Expr) bool {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		x, ok := sel.X.(*ast.Ident)
		return ok && x.Name == "node" && vars[sel.Sel.Name]
	}
	for name, src := range srcs {
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			return nil, err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				for _, l := range x.Lhs {
					if isVar(l) {
						found = append(found, fmt.Sprintf("%s: assigned", fset.Position(l.Pos())))
					}
				}
			case *ast.UnaryExpr:
				if x.Op == token.AND && isVar(x.X) {
					found = append(found, fmt.Sprintf("%s: address taken", fset.Position(x.Pos())))
				}
			}
			return true
		})
	}
	return found, nil
}

// TestW0HarnessSetsNoNodeVariable is B2's static half for package main (D6's
// 7294588545 section 1.2): no test file of cmd/otsec assigns an exported variable
// of platform/node (RelayTimeout, ConfigRules and the others), which needs
// no tag. Control: a file that sets node.RelayTimeout is found.
func TestW0HarnessSetsNoNodeVariable(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(rigNodeDir(), "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	vars := map[string]bool{}
	fset := token.NewFileSet()
	for _, p := range files {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.VAR {
				for _, s := range g.Specs {
					for _, n := range s.(*ast.ValueSpec).Names {
						if n.IsExported() {
							vars[n.Name] = true
						}
					}
				}
			}
		}
	}
	if !vars["RelayTimeout"] {
		t.Fatalf("node.RelayTimeout not found among %v; the check reads nothing", vars)
	}
	tests, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	srcs := map[string]string{}
	for _, p := range tests {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		srcs[p] = string(b)
	}
	if found, err := rigNodeVarWrites(vars, srcs); err != nil || len(found) != 0 {
		t.Fatalf("exported node variables set in cmd/otsec's tests: %q (%v)", found, err)
	}
	ctl := map[string]string{"control_test.go": "package main\nfunc f() { node.RelayTimeout = 0 }\n"}
	if found, err := rigNodeVarWrites(vars, ctl); err != nil || len(found) != 1 {
		t.Errorf("control: %q (%v)", found, err)
	}
}
