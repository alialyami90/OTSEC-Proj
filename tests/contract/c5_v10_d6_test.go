package contract

import (
	"maps"
	"slices"
	"testing"

	"otsec.local/otsec/contracts/store"
)

// C5 0.10 (docs/phase4/D5-c5-0.10.md sections 1 and 7; D1's ruling
// 7725142596 item 3 on #947), D6's contract tests, written from the approved
// text. Ground truth: the frozen 0.9 table, c5v9Pairs, and the one pair
// section 1 adds. Evidence class: desk.

// Every kind against every series of the table and the new series'
// near-misses (section 7 item 2): exactly the thirteen 0.9 pairs and
// working state with netcheckpoint.flowhigh pass, so the 0.10 table is the
// 0.9 table plus exactly one pair and the new series is never evidence.
func TestC5v10KindSeriesProduct(t *testing.T) {
	pairs := maps.Clone(c5v9Pairs)
	pairs[[2]string{"working-state", "netcheckpoint.flowhigh"}] = true
	kinds := []string{"evidence", "working-state", "", "Evidence", "working_state"}
	series := []string{"netcheckpoint.flowhighs", "netcheckpoint.FlowHigh", "flowhigh", "netcheckpoint.flowhigh.", ""}
	for p := range pairs {
		if !slices.Contains(series, p[1]) {
			series = append(series, p[1])
		}
	}
	passed := 0
	for _, k := range kinds {
		for _, s := range series {
			err := store.DocumentInfo{Kind: store.DocumentKind(k), Series: s}.Validate()
			want := pairs[[2]string{k, s}]
			if (err == nil) != want {
				t.Errorf("(%q, %q): %v, want pass %v", k, s, err, want)
			}
			if err == nil {
				passed++
			}
		}
	}
	if passed != len(c5v9Pairs)+1 {
		t.Errorf("%d pairs pass, want the 0.9 table's %d plus one", passed, len(c5v9Pairs))
	}
}
