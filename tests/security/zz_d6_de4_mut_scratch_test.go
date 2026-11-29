package security

import "testing"

// D6 scratch, never merged (draft PR): TestD6NodeActsOnlyOnVerifiedAcceptance
// under each mutant set of P4-4-DE PR 4. Each set names the sites the product
// code's d6Mut switches off.
func TestD6DE4Mutants(t *testing.T) {
	for _, m := range []string{"A1,A2", "B1,B2", "A1,A2,B1,B2", "C1,C2", "C2", "D1,D2", "D1", "E1"} {
		t.Run(m, func(t *testing.T) {
			t.Setenv("D6_DE4_MUT", m)
			TestD6NodeActsOnlyOnVerifiedAcceptance(t)
		})
	}
}
