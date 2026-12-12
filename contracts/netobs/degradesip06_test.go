package netobs

import "testing"

// DegradesIP's table (C13 0.6 section 4; CH-35 item 4; D3's N1 on #909): a
// list holding only first-sights-deferred is not degraded, nor is an empty
// one; any other value is, a later minor's unknown one included, so a real
// loss cannot hide behind the value. Control, run as a pushed commit that
// CI fails: d != DegradedFirstSightsDeferred && contains(Degraded, d),
// which reads the unknown value as not degraded (rows 4 and 5). Desk only.
func TestDegradesIP(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want bool
	}{
		{nil, false},
		{[]string{}, false},
		{[]string{DegradedFirstSightsDeferred}, false},
		{[]string{"condition-added-later"}, true},
		{[]string{DegradedFirstSightsDeferred, "condition-added-later"}, true},
		{[]string{"drops-decoder"}, true},
	} {
		if got := DegradesIP(c.in); got != c.want {
			t.Errorf("DegradesIP(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}
