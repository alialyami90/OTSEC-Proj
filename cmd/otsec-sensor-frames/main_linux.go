// Command otsec-sensor-frames is the sensor's frame stage (SL-3 item 2;
// modules/telemetry/sensor/frames). It reads each socket holder's pipe 1,
// puts back the tags the kernel stripped, discards PRP duplicates, and
// writes the engine's pcap stream on pipe 2, and its counters and the
// overlap records of CH-53 on pipe 3.
// It holds no socket. Its unit runs it in an empty network namespace with
// no capability (S6). It is not wired: nothing starts it yet.
//
// Before the pipes are open an error is printed and the exit code is 1.
// After that it ends with one of frames' Exit codes and prints nothing.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"otsec.local/otsec/modules/telemetry/sensor/frames"
)

// inputs is the repeated -in flag: SLOT,LAN,PIPE.
type inputs []frames.Input

func (v *inputs) String() string { return fmt.Sprint(*v) }

func (v *inputs) Set(s string) error {
	f := strings.SplitN(s, ",", 3)
	if len(f) != 3 {
		return fmt.Errorf("want SLOT,LAN,PIPE")
	}
	slot, err := strconv.ParseUint(f[0], 10, 8)
	if err != nil {
		return fmt.Errorf("slot: %w", err)
	}
	*v = append(*v, frames.Input{Slot: frames.Slot{Slot: uint8(slot), LAN: f[1]}, Pipe: f[2]})
	return nil
}

func main() {
	fs := flag.NewFlagSet("otsec-sensor-frames", flag.ExitOnError)
	var cfg frames.RunConfig
	var in inputs
	fs.Var(&in, "in", "SLOT,LAN,PIPE: one socket holder's pipe 1, its slot and its lan (a, b, single or unknown); repeated")
	fs.StringVar(&cfg.Engine, "engine", "", "pipe 2's FIFO, to the engine")
	fs.StringVar(&cfg.Agent, "agent", "", "pipe 3's FIFO, to the agent")
	fs.IntVar(&cfg.PRPWindowMS, "prp-window-ms", frames.DefaultPRPWindow, "prp_window_ms")
	fs.IntVar(&cfg.PRPEntries, "prp-table-entries", frames.DefaultPRPEntries, "prp_table_entries")
	fs.IntVar(&cfg.EnginePipeSize, "engine-pipe-size", frames.DefaultEnginePipeSize, "pipe 2's size in octets")
	overlap := fs.String("overlap", "", "CH-53's lists: lines \"node <address>\" and \"endpoint <address> <port>\"; none tracks no flow")
	redaction := fs.String("redaction", "", "the redaction file: \"redaction <slot> on\" for each slot, \"port\" and \"prompt\" lines; none is the site default")
	form := fs.Bool("build-form", false, "print the build's form, site or a test build's, and exit")
	fs.IntVar(&cfg.Overlap.FlowIdleS, "flow-idle-s", frames.DefaultFlowIdleS, "flow_idle_s, the engine's tcp_inactivity_timeout")
	fs.Parse(os.Args[1:])
	if *form {
		fmt.Println(frames.BuildForm)
		os.Exit(0)
	}
	if *redaction != "" {
		if err := readRedaction(*redaction, &cfg.Redaction); err != nil {
			fmt.Fprintln(os.Stderr, "otsec-sensor-frames:", err)
			os.Exit(1)
		}
	}
	if *overlap != "" {
		if err := readOverlap(*overlap, &cfg.Overlap); err != nil {
			fmt.Fprintln(os.Stderr, "otsec-sensor-frames:", err)
			os.Exit(1)
		}
	}
	cfg.Inputs = in
	for _, i := range in {
		cfg.Slots = append(cfg.Slots, i.Slot)
	}
	cfg.ClockTick = frames.SensorTickInterval
	if err := cfg.Validate(); err != nil || cfg.Engine == "" || cfg.Agent == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "otsec-sensor-frames: -in, -engine and -agent are required, and no argument is taken:", err)
		os.Exit(1)
	}
	// With SIGPIPE ignored, a write to a pipe whose reader has ended
	// returns EPIPE, and the stage ends by its exit code.
	signal.Ignore(syscall.SIGPIPE)
	os.Exit(frames.Run(cfg))
}

// readRedaction reads the redaction file, once, at the start. The site
// build refuses a file that turns a slot off.
func readRedaction(path string, c *frames.RedactConfig) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	*c, err = frames.ReadRedactionConfig(f)
	return err
}

// readOverlap reads CH-53's lists, once, at the start.
func readOverlap(path string, c *frames.OverlapConfig) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	l, err := frames.ReadOverlapConfig(f)
	c.Nodes, c.Endpoints = l.Nodes, l.Endpoints
	return err
}
