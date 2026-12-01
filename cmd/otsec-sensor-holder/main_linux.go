// Command otsec-sensor-holder is the sensor's socket holder (SL-3 item 1;
// modules/telemetry/sensor/holder). It holds one packet socket on one
// monitoring interface and copies each frame, with the kernel's metadata,
// into pipe 1. Its unit starts it with CAP_NET_RAW and CAP_SETPCAP and an
// empty environment; Confine drops both before the first frame is read.
//
// Before Confine an error is printed and the exit code is 1. After it the
// holder can write only to pipe 1, so it ends with one of holder's Exit
// codes and prints nothing.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"otsec.local/otsec/modules/security/sensorconfine"
	"otsec.local/otsec/modules/telemetry/sensor/holder"
)

func main() {
	fs := flag.NewFlagSet("otsec-sensor-holder", flag.ExitOnError)
	var cfg holder.Config
	var slot uint
	fs.StringVar(&cfg.Interface, "interface", "", "the monitoring interface")
	fs.UintVar(&slot, "slot", 0, "the interface's configured slot, 0 to 255")
	fs.StringVar(&cfg.Pipe, "pipe", "", "pipe 1's FIFO")
	fs.IntVar(&cfg.PipeSize, "pipe-size", holder.DefaultPipeSize, "pipe 1's size in octets")
	fs.IntVar(&cfg.RcvBuf, "rcvbuf", 0, "the socket's SO_RCVBUF in octets; 0 keeps the kernel's default")
	confine, afterConfine := testFlags(fs)
	fs.Parse(os.Args[1:])
	if cfg.Interface == "" || cfg.Pipe == "" || slot > 255 || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "otsec-sensor-holder: -interface and -pipe are required, -slot is 0 to 255, and no argument is taken")
		os.Exit(1)
	}
	cfg.Slot = uint8(slot)

	h, err := holder.Open(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "otsec-sensor-holder:", err)
		os.Exit(1)
	}
	// Before Confine: the runtime's default handling of these signals makes
	// calls the filter refuses (Confine's rules). With SIGPIPE ignored, a
	// write to pipe 1 after the frame stage ends returns EPIPE (D3's N5 on
	// #865).
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	signal.Ignore(syscall.SIGPIPE)
	go func() {
		<-stop
		os.Exit(holder.ExitStop)
	}()
	if err := confine(holder.SocketFD, holder.PipeFD); err != nil {
		fmt.Fprintln(os.Stderr, "otsec-sensor-holder:", err)
		os.Exit(1)
	}
	afterConfine()
	os.Exit(h.Run())
}

// testFlags is the release build's: no test flag, sensorconfine.Confine,
// and nothing after it. A build with the otsec_sensortest tag replaces it
// (testbuild_linux.go).
var testFlags = func(*flag.FlagSet) (func(int, int) error, func()) {
	return sensorconfine.Confine, func() {}
}
