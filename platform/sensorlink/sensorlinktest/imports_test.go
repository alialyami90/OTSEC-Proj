package sensorlinktest

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// TestBinariesDoNotReachSensorlinktest (D3's N-a on #809): neither binary
// links this package, however deep, so no product code can make a Peer
// through it. Control: cmd/otsec importing it.
func TestBinariesDoNotReachSensorlinktest(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		gobin = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	const self = "otsec.local/otsec/platform/sensorlink/sensorlinktest"
	for _, bin := range []string{"otsec.local/otsec/cmd/otsec", "otsec.local/otsec/cmd/otsec-collector"} {
		out, err := exec.Command(gobin, "list", "-deps", bin).Output()
		if err != nil {
			t.Fatalf("go list %s: %v", bin, err)
		}
		deps := strings.Fields(string(out))
		if !slices.Contains(deps, "otsec.local/otsec/contracts/audit") {
			t.Fatalf("go list %s read %d packages, without contracts/audit", bin, len(deps))
		}
		if slices.Contains(deps, self) {
			t.Errorf("%s links %s", bin, self)
		}
	}
}
