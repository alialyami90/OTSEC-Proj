package store

import (
	"slices"
	"testing"

	"otsec.local/otsec/contracts/version"
)

// C5 0.10 (docs/phase4/D5-c5-0.10.md section 1 and tests 1 to 3): the
// series netcheckpoint.flowhigh. Evidence class: desk. The expected sets
// below are written out from the approved text, and not read from the
// package's own lists.

func TestIdentifierV10(t *testing.T) {
	if Identifier != "otsec.store/0.10" {
		t.Errorf("identifier %q", Identifier)
	}
	id, err := version.Parse(Identifier)
	if err != nil || id.Name != "store" || id.Major != 0 || id.Minor != 10 {
		t.Errorf("version.Parse(%q) = %+v, %v; want minor 10", Identifier, id, err)
	}
}

func TestSeriesNameV10(t *testing.T) {
	if SeriesNetCheckpointFlowHigh != "netcheckpoint.flowhigh" {
		t.Errorf("series %q", SeriesNetCheckpointFlowHigh)
	}
}

// v10Pairs are the fourteen pairs of the closed table: the thirteen of 0.9
// and netcheckpoint.flowhigh as working state.
var v10Pairs = map[[2]string]bool{
	{"evidence", "config.snapshot"}:               true,
	{"evidence", "config.difference"}:             true,
	{"evidence", "baseline.event"}:                true,
	{"evidence", "identity"}:                      true,
	{"evidence", "finding"}:                       true,
	{"evidence", "advisory.set"}:                  true,
	{"evidence", "baseline.network"}:              true,
	{"working-state", "eventcheckpoint.learner"}:  true,
	{"working-state", "eventcheckpoint.detector"}: true,
	{"working-state", "identity.read"}:            true,
	{"working-state", "netcheckpoint.learner"}:    true,
	{"working-state", "netcheckpoint.detector"}:   true,
	{"working-state", "netcheckpoint.intake"}:     true,
	{"working-state", "netcheckpoint.flowhigh"}:   true,
}

// Every kind against every series, the fourteen and near-misses: exactly
// the fourteen pass, every other is refused as invalid, evidence with the
// new series included, so the table is never evidence and a typo fails
// closed.
func TestDocumentInfoV10(t *testing.T) {
	series := []string{
		"config.snapshot", "config.difference", "baseline.event", "identity", "finding", "advisory.set", "baseline.network",
		"eventcheckpoint.learner", "eventcheckpoint.detector", "identity.read",
		"netcheckpoint.learner", "netcheckpoint.detector", "netcheckpoint.intake", "netcheckpoint.flowhigh",
		// near-misses of the new name
		"netcheckpoint.flowhighs", "netcheckpoint.FlowHigh", "netcheckpoint.Flowhigh", "flowhigh", "netcheckpoint.flowhigh.",
		" netcheckpoint.flowhigh", "netcheckpoint.flow-high", "netcheckpoint.flowhig", "netcheckpoint", "", "baseline.flowhigh",
	}
	passed := 0
	for _, k := range []string{"evidence", "working-state", "", "Evidence", "working_state", "workingstate"} {
		for _, s := range series {
			err := DocumentInfo{Kind: DocumentKind(k), Series: s}.Validate()
			want := v10Pairs[[2]string{k, s}]
			if (err == nil) != want {
				t.Errorf("(%q, %q): %v, want pass %v", k, s, err, want)
			}
			if err != nil && !isCode(err, CodeInvalid) {
				t.Errorf("(%q, %q): %v, want CodeInvalid", k, s, err)
			}
			if err == nil {
				passed++
			}
		}
	}
	if passed != len(v10Pairs) || passed != 14 {
		t.Errorf("%d pairs pass, want 14", passed)
	}
}

// RemovableSeries is exactly the eight: 0.9's seven first, in their order,
// and the new series appended; a fresh slice each call. CheckRemoveConfig
// takes the new series and still refuses every series that is never
// removable and the near-misses.
func TestRemovableSeriesV10(t *testing.T) {
	want := []string{"config.snapshot", "eventcheckpoint.learner", "eventcheckpoint.detector", "identity.read",
		"netcheckpoint.learner", "netcheckpoint.detector", "netcheckpoint.intake", "netcheckpoint.flowhigh"}
	got := RemovableSeries()
	if !slices.Equal(got, want) {
		t.Fatalf("RemovableSeries %v, want %v", got, want)
	}
	got[len(got)-1] = "identity"
	if again := RemovableSeries(); !slices.Equal(again, want) {
		t.Errorf("RemovableSeries shares its slice: %v", again)
	}
	const s StreamID = "netbaseline/s1"
	for _, n := range []int{1, RemoveConfigStep} {
		seqs := make([]Seq, n)
		for i := range seqs {
			seqs[i] = Seq(i + 3)
		}
		if err := CheckRemoveConfig(s, SeriesNetCheckpointFlowHigh, seqs); err != nil {
			t.Errorf("flowhigh, %d seqs: %v", n, err)
		}
	}
	if err := CheckRemoveConfig(s, SeriesNetCheckpointFlowHigh, make([]Seq, RemoveConfigStep+1)); !isCode(err, CodeInvalid) {
		t.Errorf("flowhigh, one over a step: %v, want CodeInvalid", err)
	}
	for _, series := range []string{"baseline.network", "baseline.event", "config.difference", "identity", "finding", "advisory.set",
		"netcheckpoint.flowhighs", "netcheckpoint.FlowHigh", "flowhigh", ""} {
		if err := CheckRemoveConfig(s, series, []Seq{3}); !isCode(err, CodeInvalid) {
			t.Errorf("CheckRemoveConfig(%q): %v, want CodeInvalid", series, err)
		}
	}
}
