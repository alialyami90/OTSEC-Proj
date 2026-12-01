//go:build !otsec_sensortest

package main

import (
	"flag"

	"otsec.local/otsec/modules/security/sensorconfine"
)

// testFlags is the release build's: no test flag, sensorconfine.Confine,
// and nothing after it. It is a function, not a variable, so no other file
// of the package can replace it: an init that assigns it does not compile
// (D3's B1 on #865). A build with the otsec_sensortest tag compiles
// testbuild_linux.go instead, whose build line is this one's complement;
// TestTestFlagsBuildLines checks both.
func testFlags(*flag.FlagSet) (func(int, int) error, func()) {
	return sensorconfine.Confine, func() {}
}
