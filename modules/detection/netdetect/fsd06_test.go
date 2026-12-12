package netdetect

import (
	"slices"
	"testing"

	"otsec.local/otsec/contracts/netobs"
)

// Z-37's D4 half (C13 0.6 §4, D1's ruling 7652481074 item 1.4): the
// own-session check and the learner ignore first-sights-deferred, which
// concerns layer-2 first sights only, and still react to every other
// degraded value beside it (D6's R1, the mixed twin). D5's half, the hold,
// is platform/sensorlink's. Constructed fixtures, desk only.

// fsdQuiet is owQuiet stamped 0.6, its coverage carrying degraded.
func fsdQuiet(t testing.TB, degraded ...string) *netobs.Observation {
	o := owQuiet(t)
	o.Schema, o.Coverage.Degraded = netobs.Identifier06, degraded
	return o
}

// Z-37, own-session-unseen: a flood that defers first sights in every
// interval, so every record carries first-sights-deferred only, beside an
// enrolled session that is not seen: the session is judged and fires, and
// none is dropped as not-covered. The mixed twin, first-sights-deferred
// with drops-decoder: the session goes to not-covered and nothing fires.
// Controls: Detector.track reacting to any degraded value (main's rule),
// under which the first leg fires nothing; a track that ignores any list
// containing first-sights-deferred, under which the twin fires.
func TestZ37OwnSessionIgnoresFirstSightsDeferred(t *testing.T) {
	for _, base := range [][]byte{nil, accept(t, dxBaseline(t))} {
		for _, tc := range []struct {
			name      string
			degraded  []string
			want      []string
			uncovered int64
		}{
			{"first-sights-deferred only", []string{netobs.DegradedFirstSightsDeferred}, []string{lxRelay}, 0},
			{"the mixed twin", []string{netobs.DegradedFirstSightsDeferred, "drops-decoder"}, nil, 1},
		} {
			r := newOwRun(t, base)
			r.obs(fsdQuiet(t, tc.degraded...), 0)
			r.obs(fsdQuiet(t, tc.degraded...), 15)
			must0(t, r.session(owSession(1, 1, lxRelay, owRelay, true, 10, 20)))
			r.obs(fsdQuiet(t, tc.degraded...), 100)
			if got := r.unseen(); !slices.Equal(got, tc.want) || r.d.Uncovered() != tc.uncovered {
				t.Errorf("baseline %v, %s: unseen %v, not-covered %d; want %v and %d", base != nil, tc.name, got, r.d.Uncovered(), tc.want, tc.uncovered)
			}
		}
	}
}

// Z-37, the learner: an IP record whose degraded holds only
// first-sights-deferred is folded, counted as a flow and not as degraded;
// the mixed twin is left out and counted in period.degraded. Controls:
// Learner.Observe leaving out any record with a degraded value (main's
// rule), under which the first is left out; a learner that ignores any
// list containing first-sights-deferred, under which the twin is folded.
func TestZ37LearnerIgnoresFirstSightsDeferred(t *testing.T) {
	for _, tc := range []struct {
		name       string
		degraded   []string
		flow, left int64
	}{
		{"first-sights-deferred only", []string{netobs.DegradedFirstSightsDeferred}, 1, 0},
		{"the mixed twin", []string{netobs.DegradedFirstSightsDeferred, "drops-decoder"}, 0, 1},
	} {
		l, err := NewLearner(lxConfig())
		if err != nil {
			t.Fatal(err)
		}
		o := lxObs(t, netobs.KindFlow, "192.0.2.10", "192.0.2.20", 20000)
		o.Schema, o.Coverage.Degraded = netobs.Identifier06, tc.degraded
		if err := o.ValidateStored(); err != nil {
			t.Fatalf("fixture: %v", err)
		}
		if err := l.Observe(1, o); err != nil {
			t.Fatal(err)
		}
		if l.period.Observations.Flow != tc.flow || l.period.Degraded != tc.left {
			t.Errorf("%s: flows %d, degraded %d; want %d and %d", tc.name, l.period.Observations.Flow, l.period.Degraded, tc.flow, tc.left)
		}
	}
}
