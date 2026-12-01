//go:build otsec_rig && !otsec_testclock

package security

// W0's owed P2 and P3 (D4-141 item 4.1.6; D6's 7294588545, section 1.4,
// and 7300870282 on #869), moved into brief P4-4-SB-R2a by D1: the
// relayKinds probe on the test-built node, one tagged test in this
// package, run by ci.yml's "test-built node (C5)" step (-run TestRig) on
// both operating systems.
//
//   - P3, with the admission made (node.RigAdmitSensorKinds): the request
//     files of both sensor kinds reach the collector, so
//     TestD6SensorKindsNotRelayedByNode's two checks fail for both kinds:
//     the seam's positive control. And the gate test's negative legs, now
//     relayed, still never act: a refused, unnamed, other-bytes or tainted
//     reply writes no sensor.enrolled and no sensor.revoked.
//   - P2, after the admission is undone, in the same binary: both tests
//     pass as they do untagged, so the tag alone, and an undone
//     admission, open nothing. P2 runs after P3 so that an undo that does
//     nothing is found (D6's 7300870282). Control: tf_undo_noop
//     (tests/integration/sensor_rig/controls/undo-noop.patch), which
//     a6-sensor-rig's controls job applies, must fail P2.
//
// This is D4-111 item 4.2's shape at rehearsal level, not its evidence,
// which stays at PR 7's head with D3's B3 mutants. It admits the kinds for
// its own run only and does not run in parallel with other tests. Every
// key is a test key, and no address but loopback is dialled. Evidence
// class: simulated; "test-built node (otsec_rig)", closing nothing (G1).

import (
	"strings"
	"testing"

	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/platform/node"
)

func TestRigRelayProbeP3ThenP2(t *testing.T) {
	undo := node.RigAdmitSensorKinds()
	undone := false
	t.Cleanup(func() {
		if !undone {
			undo()
		}
	})

	t.Run("P3/relayed", func(t *testing.T) {
		h, byFile, files := d6KindsNodeRelay(t)
		probs := d6KindsRelayProblems(h, byFile, files)
		for _, kind := range d6SensorKinds {
			if !h.seen(kind) {
				t.Errorf("P3: %s did not reach the collector with the kinds admitted", kind)
			}
		}
		// Both checks fail for both kinds, and the control holds.
		t.Logf("P3: the no-path test's checks with the kinds admitted: %q", probs)
		if len(probs) != 2*len(d6SensorKinds) {
			t.Errorf("P3: %d of the no-path test's checks failed, want both for each kind: %q", len(probs), probs)
		}
		for _, p := range probs {
			if strings.HasPrefix(p, "control:") {
				t.Errorf("P3: %s", p)
			}
		}
	})

	t.Run("P3/acts-only-on-verified", func(t *testing.T) {
		kinds := append([]authz.RequestKind{authz.KindNodeBaselineAck}, d6SensorKinds...)
		for _, leg := range []string{d6LegRefused, d6LegUnnamed, d6LegOther, d6LegTainted} {
			t.Run(leg, func(t *testing.T) {
				g := d6GateRunLeg(t, leg, kinds)
				for _, kind := range d6SensorKinds {
					f := g.files[kind]
					_, relayed := g.col.decided(f.nonce)
					if !relayed {
						t.Errorf("P3: %s was not relayed with the kinds admitted, so this leg would pass untested", kind)
					}
					if acts := g.acts(kind); len(acts) != 0 {
						t.Errorf("P3: %s: the node acted on a %s reply: %s", kind, leg, d6GateShow(acts))
					}
					if s := g.shown[f.name]; s.NodePart == "done" {
						t.Errorf("P3: %s: node part done on a %s reply: %+v", kind, leg, s)
					}
					t.Logf("P3: %s: relayed %t, status %+v", kind, relayed, g.shown[f.name])
				}
			})
		}
	})

	undo()
	undone = true
	t.Run("P2/not-relayed", TestD6SensorKindsNotRelayedByNode)
	t.Run("P2/acts-only-on-verified", TestD6NodeActsOnlyOnVerifiedAcceptance)
}
