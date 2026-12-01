package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// sendSymbol matches a linked function that sends, or moves data into a
// descriptor, by its name: the build check of SL-T2 ("no send or inject
// call linked into the socket holder"). It is a cheap guard, labelled as
// one (v2 §1 S2; D6 §4 on #841): a raw syscall.Syscall with a send's
// number links no such name. The call filter and the rig's SL-T22 legs are
// the evidence.
// The packages are those that wrap system calls, and the project's own;
// the runtime's names (runtime.send is a channel send) are not calls.
var sendSymbol = regexp.MustCompile(`(?i)^(syscall|golang\.org/x/sys/unix|main|otsec\.local/[^ ]*)\.(send|sendto|sendmsg|sendmsgn|sendmmsg|sendfile|splice|vmsplice|tee|copy_file_range|sendpath)$`)

// build builds the holder for linux/amd64 as docs/release.md §1 builds a
// release (CGO_ENABLED=0 -trimpath, no tags), or with the given tags, and
// returns the binary's path.
func build(t *testing.T, tags string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "otsec-sensor-holder")
	args := []string{"build", "-trimpath", "-o", out}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	cmd := exec.Command("go", append(args, ".")...)
	cmd.Env = append(slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, "GOOS=") || strings.HasPrefix(kv, "GOARCH=") ||
			strings.HasPrefix(kv, "CGO_ENABLED=") || strings.HasPrefix(kv, "GODEBUG=")
	}), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, b)
	}
	return out
}

func sends(t *testing.T, bin string) []string {
	t.Helper()
	b, err := exec.Command("go", "tool", "nm", bin).Output()
	if err != nil {
		t.Fatalf("go tool nm: %v", err)
	}
	var found []string
	for _, ln := range strings.Split(string(b), "\n") {
		f := strings.Fields(ln)
		if len(f) >= 3 && strings.ContainsAny(f[1], "Tt") && sendSymbol.MatchString(f[2]) {
			found = append(found, f[2])
		}
	}
	return found
}

// TestReleaseBuildLinksNoSend: the holder built in its release form links
// no function named for a send, and its build information says
// CGO_ENABLED=0 and no tags. Control: the test build (the otsec_sensortest
// tag), which links the send paths of the rig's controls, is found by the
// same check, and its build information names its tag. Evidence class:
// CI-Linux and CI-Windows (cross-built for linux/amd64 on both).
func TestReleaseBuildLinksNoSend(t *testing.T) {
	if testing.Short() {
		t.Skip("builds two binaries")
	}
	rel := build(t, "")
	if found := sends(t, rel); len(found) != 0 {
		t.Errorf("the release build links %v", found)
	}
	info, err := exec.Command("go", "version", "-m", rel).Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"build\tCGO_ENABLED=0", "build\t-trimpath=true", "build\tGOOS=linux", "build\tGOARCH=amd64"} {
		if !strings.Contains(string(info), want) {
			t.Errorf("release build information lacks %q", want)
		}
	}
	if strings.Contains(string(info), "build\t-tags=") {
		t.Errorf("release build information names tags:\n%s", info)
	}

	tst := build(t, "otsec_sensortest")
	if found := sends(t, tst); len(found) == 0 {
		t.Error("control: the test build's send paths were not found")
	} else {
		t.Logf("control: the test build links %v", found)
	}
	info, err = exec.Command("go", "version", "-m", tst).Output()
	if err != nil || !strings.Contains(string(info), "build\t-tags=otsec_sensortest") {
		t.Errorf("control: the test build's information does not name its tag (%v)", err)
	}
}
