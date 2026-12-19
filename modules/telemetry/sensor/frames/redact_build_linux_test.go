package frames

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The redaction switch's build check (C13 CH-32 G-2; SL-22; SL-T15's build
// check, D6's point on #624). The site build has no switch to turn a slot
// off, and its command refuses a -redaction file that names one at start. A
// test build, made with the tag otsec_redaction_off, has the switch and the
// marker that the check searches the site binary for. The check shows the
// marker absent from the site binary, and its control shows it present in
// the test build, so a check that finds nothing in either is not passing.
// Evidence class: CI-Linux.

const redactionMarker = "test-redaction-off"

// buildFrames builds the frame stage's command in the release form
// (CGO_ENABLED=0, -trimpath) and returns its path.
func buildFrames(t *testing.T, tags string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "otsec-sensor-frames")
	args := []string{"build", "-trimpath", "-o", out}
	if tags != "" {
		args = append(args, "-tags", tags)
	}
	args = append(args, "otsec.local/otsec/cmd/otsec-sensor-frames")
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %v: %v\n%s", args, err, b)
	}
	return out
}

func TestSiteBuildCheck(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the command twice")
	}
	site, test := buildFrames(t, ""), buildFrames(t, "otsec_redaction_off")
	sb, err := os.ReadFile(site)
	if err != nil {
		t.Fatal(err)
	}
	tb, err := os.ReadFile(test)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sb, []byte(redactionMarker)) {
		t.Error("the site binary holds the redaction switch's marker")
	}
	if !bytes.Contains(tb, []byte(redactionMarker)) {
		t.Error("the check's control: the test build does not hold the marker, so the check would find nothing in any binary")
	}
	for bin, want := range map[string]string{site: "site", test: redactionMarker} {
		out, err := exec.Command(bin, "-build-form").Output()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Errorf("%s -build-form: %q, %v, want %q", bin, out, err, want)
		}
	}

	// G-2's site half: a file that turns a slot off is refused at start by
	// the site build, whose message says it has no switch; the test build
	// reads it and goes on to the flags it needs.
	var f strings.Builder
	for i, s := range RedactSlots {
		state := "on"
		if i == 3 {
			state = "off"
		}
		f.WriteString("redaction " + s + " " + state + "\n")
	}
	file := filepath.Join(t.TempDir(), "redaction")
	if err := os.WriteFile(file, []byte(f.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	for bin, want := range map[string]string{site: "no switch", test: "are required"} {
		cmd := exec.Command(bin, "-redaction", file)
		out, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 || !strings.Contains(string(out), want) {
			t.Errorf("%s -redaction with a slot off: %q, %v, want exit 1 and %q", bin, out, err, want)
		}
	}
}
