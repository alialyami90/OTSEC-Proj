package sensorconfine

// D6's scratch probes for #845 (never merged). Evidence class: CI-Linux.

import (
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func probeFail(err error) {
	unix.Write(4, append([]byte{markError}, err.Error()...))
	syscall.Exit(7)
}

func probeChild(name string) {
	switch name {
	case "probe-tsyncfail":
		// One locked thread takes an allow-all filter of its own, without
		// TSYNC; then confine's TSYNC install must fail on that thread.
		ready := make(chan error)
		go func() {
			runtime.LockOSThread()
			if _, _, e := unix.RawSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
				ready <- e
				return
			}
			allow := []unix.SockFilter{{Code: opRetK, K: retAllow}}
			fprog := unix.SockFprog{Len: 1, Filter: &allow[0]}
			if _, _, e := syscall.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&fprog))); e != 0 {
				ready <- e
				return
			}
			ready <- nil
			select {}
		}()
		if err := <-ready; err != nil {
			probeFail(err)
		}
		if err := confine(3, 4, noDrop, nil); err != nil {
			probeFail(err)
		}
		unix.Write(4, []byte{markReady})
		syscall.Exit(0)
	case "probe-term", "probe-term-open", "probe-term-notify":
		if name == "probe-term-notify" {
			ch := make(chan os.Signal, 1)
			signal.Notify(ch, syscall.SIGTERM)
			go func() { <-ch; unix.Write(4, []byte{'T'}); os.Exit(3) }()
		}
		if name != "probe-term-open" {
			if err := confine(3, 4, noDrop, nil); err != nil {
				probeFail(err)
			}
		}
		unix.Write(4, []byte{markReady})
		waitGo()
		syscall.Exit(0)
	}
}

// TestProbeTSYNCFailure: a thread under another filter makes the TSYNC
// install fail, and confine must report it.
func TestProbeTSYNCFailure(t *testing.T) {
	c := start(t, "probe-tsyncfail")
	b, _ := c.next(t)
	if b != markError {
		t.Fatalf("P845: confine returned nil with a thread TSYNC cannot reach (mark %q)", b)
	}
	msg := c.rest()
	t.Logf("P845: confine refused: %q", msg)
	if !strings.Contains(msg, "could not take the filter") {
		t.Fatalf("P845: refused for another reason: %q", msg)
	}
}

// TestProbeSIGTERM: how a stop signal ends a confined child.
func TestProbeSIGTERM(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want string
	}{
		{"probe-term", "signal: bad system call"},
		{"probe-term-open", "signal: terminated"},
		{"probe-term-notify", "exit status 3"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			c := start(t, tc.mode)
			c.await(t, markReady)
			time.Sleep(200 * time.Millisecond)
			if err := c.cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			ws := c.status(t)
			got := c.cmd.ProcessState.String()
			t.Logf("P845: %s ended %q (signaled %v, signal %v, core %v)", tc.mode, got, ws.Signaled(), ws.Signal(), ws.CoreDump())
			if !strings.HasPrefix(got, tc.want) {
				t.Errorf("P845: %s ended %q, want %q", tc.mode, got, tc.want)
			}
		})
	}
}
