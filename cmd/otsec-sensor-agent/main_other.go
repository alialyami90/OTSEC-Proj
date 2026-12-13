//go:build !linux

// Command otsec-sensor-agent is the sensor's link agent. It runs on Linux
// only (ADR-0009, option (b)).
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "otsec-sensor-agent: Linux only")
	os.Exit(1)
}
