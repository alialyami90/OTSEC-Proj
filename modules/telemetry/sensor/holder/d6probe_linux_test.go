package holder

// D6 scratch probe for the review of #865. Not for merge; the branch is
// deleted after its one run.

import (
	"bytes"
	"syscall"
	"testing"
	"time"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe1"
)

// TestD6PausedHolder: the holder itself is stopped (SIGSTOP) for 2.5 s
// while 100 frames are replayed, then continued. A holder that carries the
// kernel's receive time passes; one that stamps a frame with its own clock
// when it reads the socket is off by the pause.
func TestD6PausedHolder(t *testing.T) {
	bin := rigBin(t)
	r := newRig(t, 1500)
	h, rd := startHolder(t, bin, r, nil)
	tap := packetSocket(t, r.rigNS, "tap0")
	time.Sleep(300 * time.Millisecond)
	if err := h.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	paused := time.Now()
	sent := timed(t, tap, 100, 60, 20*time.Millisecond)
	time.Sleep(time.Until(paused.Add(2500 * time.Millisecond)))
	if err := h.cmd.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	rd.waitFor(t, "100 frames", 10*time.Second, func(g []got, c []pipe1.Record) bool {
		return len(g) == 100 && last(c).Received == 100
	})
	frames, counters := rd.snapshot()
	if c := last(counters); c.DropsHolder != 0 || c.DropsDriver != 0 {
		t.Fatalf("counters %+v", c)
	}
	checkTimes(t, frames, sent, 50*time.Millisecond)
	h.stop(t)
}

// TestD6Jumbo: one 9,000-octet frame through the real holder, after its
// first counters record, so its continuations are encoded into the buffer
// the counters record used. It arrives whole.
func TestD6Jumbo(t *testing.T) {
	bin := rigBin(t)
	r := newRig(t, rigMTU)
	h, rd := startHolder(t, bin, r, nil)
	tap := packetSocket(t, r.rigNS, "tap0")
	rd.waitFor(t, "the first counters record", 5*time.Second, func(_ []got, c []pipe1.Record) bool { return len(c) >= 1 })
	f := numbered(0, 9000)
	for i := 20; i < len(f); i++ {
		f[i] = byte(i * 7)
	}
	send(t, tap, f)
	send(t, tap, numbered(1, 60))
	rd.waitFor(t, "two frames", 5*time.Second, func(g []got, _ []pipe1.Record) bool { return len(g) == 2 })
	frames, _ := rd.snapshot()
	if !bytes.Equal(frames[0].frame, f) {
		t.Fatalf("the jumbo frame differs (%d octets)", len(frames[0].frame))
	}
	h.stop(t)
}
