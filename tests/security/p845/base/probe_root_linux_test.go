package sensorconfine

// D6's scratch probe for #845 (never merged): TestConfine's privileged
// branch, run as root through sudo on the hosted runner. Evidence class:
// CI-Linux.

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestProbeConfineAsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("P845: already root")
	}
	if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
		t.Skipf("P845: no sudo: %v", err)
	}
	modcache, err := exec.Command("go", "env", "GOMODCACHE").Output()
	if err != nil {
		t.Fatal(err)
	}
	cache, err := os.MkdirTemp("", "p845-gocache-")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sudo", "-n", "env",
		"PATH="+os.Getenv("PATH"), "HOME="+os.Getenv("HOME"),
		"GOCACHE="+cache, "GOMODCACHE="+strings.TrimSpace(string(modcache)),
		"GOTOOLCHAIN=local", "GOFLAGS=-mod=mod",
		os.Args[0], "-test.run=^TestConfine$", "-test.v", "-test.count=1")
	out, err := cmd.CombinedOutput()
	t.Logf("P845: root run of TestConfine (err %v):\n%s", err, out)
	if err != nil || !strings.Contains(string(out), "--- PASS: TestConfine") {
		t.Fatal("P845: TestConfine failed as root")
	}
	if !strings.Contains(string(out), "P845: privileged branch ran") {
		t.Fatal("P845: the privileged branch did not run as root")
	}
}
