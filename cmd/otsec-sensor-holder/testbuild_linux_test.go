//go:build otsec_sensortest

package main

import (
	"bytes"
	"flag"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestSourceBeforeConfine: for splice and sendfile, the confine step makes
// the source descriptor, holding marker(path), before it dispatches on
// -test-confine, so before sensorconfine.Confine in the full mode. The
// test runs the step with an unknown mode, which returns at the dispatch
// and confines nothing; the descriptor exists all the same. Control: the
// write path, through the same step and the same checks, makes no source.
// TestSourceBeforeConfineTagged runs this test and its mutant.
func TestSourceBeforeConfine(t *testing.T) {
	for _, path := range []string{"splice", "sendfile", "write"} {
		t.Run(path, func(t *testing.T) {
			src = -1
			fs := flag.NewFlagSet("otsec-sensor-holder", flag.ContinueOnError)
			confine, _ := testFlags(fs)
			if err := fs.Parse([]string{"-test-confine", "unknown", "-test-send", path}); err != nil {
				t.Fatal(err)
			}
			if src != -1 {
				t.Fatalf("a source exists before the confine step: %d", src)
			}
			if err := confine(-1, -1); err == nil || !strings.Contains(err.Error(), `unknown -test-confine "unknown"`) {
				t.Fatalf("confine step: %v", err)
			}
			if path == "write" {
				if src != -1 {
					t.Errorf("control: write made a source %d", src)
				}
				return
			}
			if src < 0 {
				t.Fatal("no source descriptor after the confine step")
			}
			defer unix.Close(src)
			got := make([]byte, 61)
			var n int
			var err error
			if path == "sendfile" {
				n, err = unix.Pread(src, got, 0)
			} else {
				n, err = unix.Read(src, got)
			}
			if err != nil || !bytes.Equal(got[:n], marker(path)) {
				t.Errorf("the source holds %x (%v), want marker(%q)", got[:n], err, path)
			}
		})
	}
}
