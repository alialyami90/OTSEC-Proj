//go:build !otsec_rig

package node

import (
	"context"

	"otsec.local/otsec/contracts/authz"
)

// sensorRigBuild is false in every build but the test-built node's
// (sensorrig.go, otsec_rig; brief P4-4-SB-W0): applyAdminPart never calls
// rigSensorPart, and nodeActKinds lists no sensor kind, so neither is
// reached.
const sensorRigBuild = false

// rigSensorPart is never called in this build.
func (s *Scheduler) rigSensorPart(_ context.Context, f *adminFile, _ relayEntry, p *authz.AdminRequest, _, _ string) adminPart {
	return s.notApplied(f, "the node does no part of "+string(p.Kind))
}
