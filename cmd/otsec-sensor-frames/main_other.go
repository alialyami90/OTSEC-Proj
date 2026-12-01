//go:build !linux

// Command otsec-sensor-frames is the sensor's frame stage. It runs on
// Linux only (ADR-0009, option (b)).
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "otsec-sensor-frames: Linux only")
	os.Exit(1)
}
