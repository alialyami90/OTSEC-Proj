package main

import (
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// The two files that define testFlags, each with the build line it must
// carry (D3's B1 on #865; W0's pattern, D4-141 item 4.1).
var testFlagsFiles = map[string]string{
	"release_linux.go":   "!otsec_sensortest",
	"testbuild_linux.go": "otsec_sensortest",
}

// TestTestFlagsBuildLines (C1 (a)): each file that defines testFlags
// carries exactly its build line, the two lines are complements, and each
// defines testFlags as a function, never as a variable another file could
// assign. Control: the parse reads the line it checks, so a file whose
// line differs, or that has none, fails here.
func TestTestFlagsBuildLines(t *testing.T) {
	for file, want := range testFlagsFiles {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, file, nil, parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		var got string
		for _, cg := range f.Comments {
			if cg.Pos() > f.Package {
				break
			}
			for _, c := range cg.List {
				if constraint.IsGoBuild(c.Text) {
					e, err := constraint.Parse(c.Text)
					if err != nil {
						t.Fatalf("%s: %v", file, err)
					}
					got = e.String()
				}
			}
		}
		if got != want {
			t.Errorf("%s: build line %q, want %q", file, got, want)
		}
		var fn bool
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.Name == "testFlags" {
					fn = true
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					if v, ok := s.(*ast.ValueSpec); ok {
						for _, n := range v.Names {
							if n.Name == "testFlags" {
								t.Errorf("%s: testFlags is a variable", file)
							}
						}
					}
				}
			}
		}
		if !fn {
			t.Errorf("%s: no func testFlags", file)
		}
	}
}

func goFiles(t *testing.T, target, tags string) []string {
	t.Helper()
	goos, goarch, _ := strings.Cut(target, "/")
	args := []string{"list", "-f", "{{join .GoFiles \" \"}}"}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	cmd := exec.Command("go", append(args, ".")...)
	cmd.Env = append(slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, "GOOS=") || strings.HasPrefix(kv, "GOARCH=") || strings.HasPrefix(kv, "GOFLAGS=")
	}), "GOOS="+goos, "GOARCH="+goarch, "GOFLAGS=")
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s for %s: %v", strings.Join(args, " "), target, err)
	}
	return strings.Fields(string(b))
}

// TestTestBuildFileNotInRelease (C1 (b)): for each Linux target of
// docs/release.md §1, `go list` with no tag lists release_linux.go and
// omits testbuild_linux.go. Control: with -tags otsec_sensortest it lists
// testbuild_linux.go and omits release_linux.go.
func TestTestBuildFileNotInRelease(t *testing.T) {
	for _, target := range []string{"linux/amd64", "linux/arm64"} {
		rel := goFiles(t, target, "")
		if !slices.Contains(rel, "release_linux.go") || slices.Contains(rel, "testbuild_linux.go") {
			t.Errorf("%s, no tag: %v", target, rel)
		}
		tst := goFiles(t, target, "otsec_sensortest")
		if !slices.Contains(tst, "testbuild_linux.go") || slices.Contains(tst, "release_linux.go") {
			t.Errorf("control, %s with otsec_sensortest: %v", target, tst)
		}
	}
}
