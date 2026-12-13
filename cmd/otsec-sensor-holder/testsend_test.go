package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// confineStepSource is the line of testbuild_linux.go's confine step that
// makes splice's and sendfile's source before the dispatch on -test-confine.
const confineStepSource = "if src, err = source(*path); err != nil {"

// tagged runs TestSourceBeforeConfine in the otsec_sensortest build, with
// testbuild_linux.go replaced by overlay when it is not empty.
func tagged(t *testing.T, overlay string) (string, error) {
	t.Helper()
	args := []string{"test", "-tags", "otsec_sensortest", "-count=1", "-v", "-run", "^TestSourceBeforeConfine$"}
	if overlay != "" {
		args = append(args, "-overlay", overlay)
	}
	b, err := exec.Command("go", append(args, ".")...).CombinedOutput()
	return string(b), err
}

// TestSourceBeforeConfineTagged runs TestSourceBeforeConfine, which only
// the otsec_sensortest build compiles, and requires its three subtests to
// pass (D4's B1 on #870). Control: a mutant whose confine step makes no
// source, as the build before this change made it only after confinement,
// fails the same test. Linux only: testbuild_linux.go builds for Linux.
func TestSourceBeforeConfineTagged(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("testbuild_linux.go builds for Linux only")
	}
	out, err := tagged(t, "")
	if err != nil {
		t.Fatalf("the tagged test failed: %v\n%s", err, out)
	}
	for _, sub := range []string{"splice", "sendfile", "write"} {
		if !strings.Contains(out, "--- PASS: TestSourceBeforeConfine/"+sub+" ") {
			t.Errorf("no pass for %s:\n%s", sub, out)
		}
	}

	src, err := os.ReadFile("testbuild_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(src), confineStepSource); n != 1 {
		t.Fatalf("testbuild_linux.go has %d copies of %q, want 1", n, confineStepSource)
	}
	dir := t.TempDir()
	mutant := filepath.Join(dir, "testbuild_linux.go")
	if err := os.WriteFile(mutant, []byte(strings.Replace(string(src), confineStepSource, "if src, err = -1, error(nil); err != nil {", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs("testbuild_linux.go")
	if err != nil {
		t.Fatal(err)
	}
	j, err := json.Marshal(map[string]map[string]string{"Replace": {abs: mutant}})
	if err != nil {
		t.Fatal(err)
	}
	overlay := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(overlay, j, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = tagged(t, overlay)
	if err == nil || !strings.Contains(out, "no source descriptor after the confine step") {
		t.Errorf("control: the mutant did not fail as expected (%v):\n%s", err, out)
	} else {
		t.Log("control: the mutant that makes no source in the confine step fails")
	}
}
