//go:build !otsec_rig

package main

import "testing"

// TestRigNode is the test-build harness's stand-in in every build but the
// test-built node's (rig_test.go, otsec_rig; brief P4-4-SB-W0, W0-2's
// correction): it skips, so a run without the tag shows the harness as
// skipped, never as passed.
func TestRigNode(t *testing.T) {
	t.Skip("the test-build harness is compiled only with -tags otsec_rig (rig_test.go)")
}
