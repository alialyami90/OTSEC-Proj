package contract

// C13 §6's counter names pinned by value (D6 on #566, D4-72), with the
// eight C13 0.2 adds (CH-26, CH-29, CH-34) and C4 0.4 accepts from 0.4 on
// (C4-0.4-1; P4-4-CC deliverable 2). The counters a C4 sensor.counters
// event may carry as diff.<name> are the heartbeat's counters. The lists
// below are copied from C13 §6, in its order, and from C4 0.4 §2's table,
// in its order. netobs.Counters' JSON names, the heartbeat the node reads
// them from (D3 on #566), must be the thirteen then the eight;
// event.SensorCounters, the names C4 accepts at every minor from 0.3, the
// thirteen (D6's S1 and S2 on #566); and event.SensorCounters04, the names
// it accepts from 0.4, the eight. A name that drifts on either side would
// refuse the node's own events. C13 0.5 adds one counter, prp_unchecked
// (CH-63), and C4 0.7 accepts it as diff.prp_unchecked
// (docs/phase4/D4-c13-0.5-proposal.md §2.3, C4-0.7-1; brief
// P4-4-C13-05-CODE): netobs.Counters' JSON names end with it, and
// event.SensorCounters07 is it alone. C13 0.6 adds one counter,
// first_sights_deferred (CH-71), and C4 0.8 accepts it as
// diff.first_sights_deferred (docs/phase4/D4-c13-0.6-proposal.md §4 and
// §5, C4-0.8-1; brief P4-4-C13-06-CODE): netobs.Counters' JSON names end
// with it, and event.SensorCounters08 is it alone. Ground truth: GT-HAND,
// from the contract text. Evidence class: desk.

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
)

var c13Counters = []string{"packets", "bytes", "drops_driver", "drops_decoder", "drops_channel", "decoder_errors",
	"sessions_unparsed", "table_evictions", "dnp3_pending_overflows", "dnp3_seq_reused", "prp_discards",
	"redactions", "logins_not_placed"}

var c13Counters02 = []string{"drops_holder", "frames_overlong", "frames_outgoing", "prp_mismatched",
	"prp_table_full", "prp_tag_differs", "prp_wrong_lan", "engine_lines_refused"}

var c13Counters05 = []string{"prp_unchecked"}

var c13Counters06 = []string{"first_sights_deferred"}

func TestSensorCountersByValue(t *testing.T) {
	if !slices.Equal(event.SensorCounters, c13Counters) {
		t.Errorf("event.SensorCounters %v, C13 §6 lists %v", event.SensorCounters, c13Counters)
	}
	if !slices.Equal(event.SensorCounters04, c13Counters02) {
		t.Errorf("event.SensorCounters04 %v, C4 0.4 §2 lists %v", event.SensorCounters04, c13Counters02)
	}
	if !slices.Equal(event.SensorCounters07, c13Counters05) {
		t.Errorf("event.SensorCounters07 %v, C4 0.7 (C4-0.7-1) lists %v", event.SensorCounters07, c13Counters05)
	}
	if !slices.Equal(event.SensorCounters08, c13Counters06) {
		t.Errorf("event.SensorCounters08 %v, C4 0.8 (C4-0.8-1) lists %v", event.SensorCounters08, c13Counters06)
	}
	var tags []string
	ty := reflect.TypeOf(netobs.Counters{})
	for i := range ty.NumField() {
		name, _, _ := strings.Cut(ty.Field(i).Tag.Get("json"), ",")
		tags = append(tags, name)
	}
	if want := slices.Concat(c13Counters, c13Counters02, c13Counters05, c13Counters06); !slices.Equal(tags, want) {
		t.Errorf("netobs.Counters' JSON names %v, C13 §6, C13 0.2, C13 0.5 and C13 0.6 list %v", tags, want)
	}
}
