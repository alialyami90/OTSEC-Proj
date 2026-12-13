package node

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// heldWindow is how long a return check waits past its 2 s bound before it
// reads the call as held (P4-NODE-WIN2S). It is above F-016's worst
// measured hold of a store call on the hosted Windows runner (37.9 s;
// docs/verification.md, F-016), so a call that is only slow returns inside
// it. It costs time only when a call is past its bound.
const heldWindow = 60 * time.Second

// Controls of awaitReturn, each false but in TestAwaitReturnTellsApart:
// slowFails reads a return past the bound as a failure (the rule before
// P4-NODE-WIN2S); heldPasses reads no return within the window as a pass.
var slowFails, heldPasses bool

// awaitReturn waits for the call under check to send on done or close it.
// A return within bound passes silently. One within window more passes and
// logs an "F-016 reading:" line with the measured time, so that a green log
// still carries it (D4-139 item 4.1: slow, not held, is a reading under
// F-016). None within window fails as held.
//
// The limit: no gate is held, so a finite hold in the call's own path
// shorter than bound+window reads as slow. Where the test holds a gate for
// the whole wait, a return proves the call was not waiting on it.
func awaitReturn[T any](logf func(string, ...any), what string, bound, window time.Duration, done <-chan T) (T, error) {
	began := time.Now()
	select {
	case v := <-done:
		return v, nil
	case <-time.After(bound):
	}
	select {
	case v := <-done:
		took := time.Since(began).Round(time.Millisecond)
		if slowFails {
			return v, fmt.Errorf("%s did not return within %s; it took %s", what, bound, took)
		}
		logf("F-016 reading: %s returned in %s, past its %s bound: slow, not held", what, took, bound)
		return v, nil
	case <-time.After(window):
		var zero T
		if heldPasses {
			return zero, nil
		}
		return zero, fmt.Errorf("%s did not return within %s: held; it had not returned %s after it began", what, bound, time.Since(began).Round(time.Millisecond))
	}
}

// TestAwaitReturnTellsApart is awaitReturn's leg: a call within the bound
// passes with no reading; a call that returns at about 2.5 s, past the 2 s
// bound, passes and logs its F-016 reading; and a call that never returns
// fails as held. The held leg runs on a 200 ms bound and a 1 s window, so
// that it does not cost heldWindow. Each reading has its control, under
// which the call does not read so: slowFails for the slow call, and
// heldPasses for the held one.
func TestAwaitReturnTellsApart(t *testing.T) {
	var logged []string
	logf := func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	now := make(chan struct{})
	close(now)
	if _, err := awaitReturn(logf, "a call within the bound", 2*time.Second, heldWindow, now); err != nil || len(logged) != 0 {
		t.Fatalf("a call within the bound: %v, logged %q", err, logged)
	}
	slow := func() error {
		logged = nil
		done := make(chan error, 1)
		go func() { time.Sleep(2500 * time.Millisecond); done <- nil }()
		if _, err := awaitReturn(logf, "a slow call", 2*time.Second, heldWindow, done); err != nil {
			return err
		}
		if len(logged) != 1 || !strings.HasPrefix(logged[0], "F-016 reading: a slow call returned in ") {
			return fmt.Errorf("a slow call logged %q", logged)
		}
		t.Log(logged[0])
		return nil
	}
	held := func() error {
		never := make(chan error)
		_, err := awaitReturn(logf, "a held call", 200*time.Millisecond, time.Second, never)
		if err == nil || !strings.Contains(err.Error(), "held") {
			return fmt.Errorf("a held call: %v, want held", err)
		}
		t.Log(err)
		return nil
	}
	for _, c := range []struct {
		run     func() error
		control *bool
		cname   string
	}{{slow, &slowFails, "slowFails"}, {held, &heldPasses, "heldPasses"}} {
		if err := c.run(); err != nil {
			t.Fatal(err)
		}
		err := func() error {
			*c.control = true
			defer func() { *c.control = false }()
			return c.run()
		}()
		if err == nil {
			t.Fatalf("control %s: the check passed", c.cname)
		}
		t.Logf("control %s fails: %v", c.cname, err)
	}
}
