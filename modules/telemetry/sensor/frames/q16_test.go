package frames

import (
	"encoding/binary"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// Q-16 leg (i)'s inputs (C13 0.4 section 9). TestQ16Write runs each capture
// under $OTSEC_Q16_IN through the stage, as the socket holder would
// deliver it, on a test clock, and writes the engine's stream twice under
// $OTSEC_Q16_OUT: base/<set>/<capture>.pcap with no clock frame, and
// clock/<set>/<capture>.pcap with them. modules/telemetry/sensor/frames/
// q16/q16.sh runs the engine over both and compares the logs. Without the
// variables the test skips: it is a writer, run by that job.
//
// The holder model: frame i is delivered 100 us after its time, in the
// capture's order; the holder writes a counters record every second,
// carrying the frames delivered by then; after each delivery the stage
// reads pipe 1 empty. After the last frame the run goes on for qTail, so
// the timers through a quiet spell fire on clock frames. A capture named
// in $OTSEC_Q16_IN/q16/q16-cases.json with a "stall_frame" is D2's case
// (N2 on #849): from that frame's time the holder is stalled for
// "stall_s", writing nothing and delivering that frame and the rest only
// afterwards.
const (
	q16Delay = 100 * time.Microsecond
	q16Tail  = 130 * time.Second // 2 x flow_idle_s + SensorTickInterval, as #849's W-7 arm
)

type q16Case struct {
	StallFrame int     `json:"stall_frame"` // 1-based
	StallS     float64 `json:"stall_s"`
}

type simFrame struct {
	ns   int64
	data []byte
}

// readPcapNS reads a classic pcap's frames with their times.
func readPcapNS(path string) ([]simFrame, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var bo binary.ByteOrder = binary.LittleEndian
	mul := int64(1000)
	switch binary.LittleEndian.Uint32(b) {
	case 0xa1b2c3d4:
	case 0xa1b23c4d:
		mul = 1
	case 0xd4c3b2a1:
		bo = binary.BigEndian
	case 0x4d3cb2a1:
		bo, mul = binary.BigEndian, 1
	default:
		return nil, os.ErrInvalid
	}
	var out []simFrame
	for b = b[24:]; len(b) >= 16; {
		incl := int(bo.Uint32(b[8:]))
		if len(b) < 16+incl {
			return nil, os.ErrInvalid
		}
		out = append(out, simFrame{int64(bo.Uint32(b))*1e9 + int64(bo.Uint32(b[4:]))*mul, b[16 : 16+incl]})
		b = b[16+incl:]
	}
	return out, nil
}

// simulate runs frames through a stage with clock frames every tick (0:
// none) and returns the engine's stream and pipe 3's octets.
func simulate(t *testing.T, frames []simFrame, tick time.Duration, c q16Case) ([]byte, []byte) {
	if len(frames) == 0 {
		return nil, nil
	}
	start := time.Unix(0, frames[0].ns).Add(-time.Second)
	clk := &clock{start}
	e, a := &engineLog{}, &agentLog{}
	s, err := NewStage(Config{Slots: []Slot{{1, "single"}}, PRPWindowMS: DefaultPRPWindow, PRPEntries: DefaultPRPEntries,
		ClockTick: tick}, clk.now, e, a)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Begin(); err != nil {
		t.Fatal(err)
	}
	p := newP1(1)
	mustRead(t, s, 1, p.take())
	// Delivery times, and the stall.
	deliver := make([]int64, len(frames))
	var stallFrom, stallTo int64
	if c.StallFrame > 0 {
		stallFrom = frames[c.StallFrame-1].ns
		stallTo = stallFrom + int64(c.StallS*1e9)
	}
	var prev int64
	for i, f := range frames {
		d := f.ns + q16Delay.Nanoseconds()
		if c.StallFrame > 0 && i >= c.StallFrame-1 && d < stallTo {
			d = stallTo + q16Delay.Nanoseconds()
		}
		deliver[i] = max(d, prev)
		prev = deliver[i]
	}
	end := deliver[len(deliver)-1] + q16Tail.Nanoseconds()
	nextCounters := start.UnixNano()
	next := start
	i := 0
	for now := start.UnixNano(); now <= end; {
		clk.t = time.Unix(0, now)
		delivered := false
		for i < len(frames) && deliver[i] <= now {
			p.frame(frames[i].ns, frames[i].data)
			i++
			delivered = true
		}
		if now >= nextCounters {
			if now < stallFrom || now >= stallTo || c.StallFrame == 0 {
				p.counters()
				delivered = true
			}
			nextCounters += HolderTick.Nanoseconds()
		}
		if delivered {
			mustRead(t, s, 1, p.take())
			s.Empty(1, clk.t)
		}
		if !clk.t.Before(next) || delivered {
			if next, err = s.Tick(clk.t); err != nil {
				t.Fatal(err)
			}
		}
		// The next event: a delivery, a counters record or the stage's due time.
		n := min(nextCounters, next.UnixNano(), end+1)
		if i < len(frames) {
			n = min(n, deliver[i])
		}
		now = max(n, now+1)
	}
	if err := s.Finish(); err != nil {
		t.Fatal(err)
	}
	return e.b, a.b
}

func TestQ16Write(t *testing.T) {
	in, out := os.Getenv("OTSEC_Q16_IN"), os.Getenv("OTSEC_Q16_OUT")
	if in == "" || out == "" {
		t.Skip("OTSEC_Q16_IN and OTSEC_Q16_OUT are not set: Q-16's writer runs in q16.sh")
	}
	cases := map[string]q16Case{}
	if b, err := os.ReadFile(filepath.Join(in, "q16", "q16-cases.json")); err == nil {
		if err := json.Unmarshal(b, &cases); err != nil {
			t.Fatal(err)
		}
	}
	n, clocks, behind := 0, uint64(0), uint64(0)
	err := filepath.WalkDir(in, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".pcap") {
			return err
		}
		rel, _ := filepath.Rel(in, path)
		frames, err := readPcapNS(path)
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		c := cases[strings.TrimSuffix(filepath.Base(path), ".pcap")]
		for arm, tick := range map[string]time.Duration{"base": 0, "clock": SensorTickInterval} {
			eng, agt := simulate(t, frames, tick, c)
			p := filepath.Join(out, arm, rel)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(p, eng, 0o644); err != nil {
				return err
			}
			if arm == "clock" {
				a := agentLog{agt}
				st, _ := a.last(t)
				behind += st.W[pipe3.SBehindClock]
				clocks += st.W[pipe3.SClockFrames]
			}
		}
		n++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatalf("no capture under %s", in)
	}
	// BehindClock is reported, not judged: the control arm (q16.sh) runs this
	// writer under a mutant that makes it rise; TestClockFrameD2 judges it.
	t.Logf("Q-16: %d captures written twice; %d clock frames in the clock arm; BehindClock %d", n, clocks, behind)
}
