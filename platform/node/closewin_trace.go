package node

// d5-closewin: temporary trace of Close's phases (brief P4-NODE-CLOSEWIN).
// It prints one line for each Close that takes 1 s or more, and is removed
// before merge.

import (
	"fmt"
	"os"
	"strings"
	"time"
)

type closeTrace struct {
	t0, last time.Time
	b        strings.Builder
}

func closeTraceStart() *closeTrace {
	n := time.Now()
	return &closeTrace{t0: n, last: n}
}

func (c *closeTrace) mark(phase string) {
	n := time.Now()
	fmt.Fprintf(&c.b, " %s=%dms", phase, n.Sub(c.last).Milliseconds())
	c.last = n
}

func (c *closeTrace) print() {
	if d := time.Since(c.t0); d >= time.Second {
		fmt.Fprintf(os.Stderr, "d5-closewin: Close total=%dms%s\n", d.Milliseconds(), c.b.String())
	}
}
