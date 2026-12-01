//go:build !linux

// Command otsec-sensor-holder is the sensor's socket holder. It runs on
// Linux only (modules/telemetry/sensor/holder).
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "otsec-sensor-holder: Linux only")
	os.Exit(1)
}
