package contract

// C4 otsec.event/0.7 (docs/phase4/D4-c13-0.5-proposal.md §2.3, option (A),
// approved with C13 0.5 in D4-146 item 2.2): D6's row E7-3, its in-process
// half (C13 0.5 §9; brief P4-4-C13-05-CODE). C4 0.6's refusal at judging
// on the network path (C4-0.6-3, docs/phase4/D4-c4-0.6-proposal.md §3.1)
// applies to 0.7: a build whose C4 minor is 0.6 refuses a
// network-observation and a collection.run stamped otsec.event/0.7 with
// ErrLaterMinor, and accepts the same two stamped 0.6 or 0.5 (C13 0.5
// §1.4, its C4 0.7 paragraph).
//
// The 0.6 build's check is netobs's checkEventMinor at reader minor 6:
// CheckEventMinor is checkEventMinor(e.Schema, the build's C4 minor), and
// E7-3 names checkEventMinor(schema, 6). checkEventMinor is unexported, and
// tests/contract may not use contracts/netobs's test helpers, so it is
// reached by its linker name with go:linkname. That calls the package's
// own code, unchanged. go:linkname binds by name only, so this declaration
// is not type-checked against the function. A rename of checkEventMinor
// fails the link of this package. A change of its signature fails the
// build at D4's typed pin of it in contracts/netobs.
//
// Each event is D6's fixture in testdata/c4-v06 (see
// c4_v06_old_readers_d6_test.go), its C4 stamp set to each minor, read by
// event.Decode as the node reads a stored event, then checked. The minors
// are E7-3's own (0.7 refused, 0.6 and 0.5 accepted, by reader 0.6), and
// at reader 0.7 (below) 0.8 refused, 0.7 and 0.6 accepted. None is a later
// minor of this code, so they are fixed, not computed.
//
// Owed: E7-3's alarm half, network-observation-refused for the refused
// observation and network-session-refused for the refused run, needs a 0.6
// node. It runs on R4 (c23b2f1c) beside Y-11 and Q-14, in the C13
// old-reader workflow of D4-120 item 3.4, which does not exist yet (C13 0.5
// §1.1 and §9).
//
// Control (E7-3's, C13 0.5 §9): checkEventMinor comparing the event's
// minor against C13's (self.Minor) in place of the reader's C4 minor, which
// refuses the 0.6 case. Its commit, job and output are in #900's body. At a
// reader whose minor equals C13's that control answers as the code does,
// and C13 0.6's code (brief P4-4-C13-06-CODE) moves C13's minor to 6,
// E7-3's reader's. So the same check also runs at reader 7, the C4 0.7
// build's (effc4fef), which refuses a network-observation and a
// collection.run stamped otsec.event/0.8 and accepts the same two stamped
// 0.7 or 0.6 (docs/phase4/D4-c13-0.6-proposal.md §1.3, its C4 bullet).
// C13's minor can equal at most one of the two readers' minors, and at the
// other the control refuses the reader's own minor (C13's below it) or
// accepts the later one (C13's above it), so it fails this test whatever
// C13's minor, and no guard on C13's minor is needed.
//
// Ground truth: GT-HAND, from the approved text. Every value is
// constructed; none is device output. Evidence class: desk, and CI-Linux
// and CI-Windows for this test on the PR.

import (
	"encoding/json"
	"errors"
	"testing"
	_ "unsafe" // for go:linkname

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/contracts/version"
)

// c4v7CheckEventMinor is netobs's checkEventMinor(schema, minor):
// CheckEventMinor against a reader's C4 minor, passed in.
//
//go:linkname c4v7CheckEventMinor otsec.local/otsec/contracts/netobs.checkEventMinor
func c4v7CheckEventMinor(schema string, minor int) error

// c4v7Reader is the C4 minor of the build E7-3 reads with: C4 0.6.
// c4v8Reader is the C4 0.7 build's, which reads C4 0.8 (C13 0.6 §1.3).
const (
	c4v7Reader = 6
	c4v8Reader = 7
)

func TestC4v07E73LaterMinorAtJudging(t *testing.T) {
	c4, err := version.Parse(event.Identifier)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		file string
		kind event.Kind
		typ  string
	}{
		{"event-0.6-network-observation.json", event.KindNetworkObservation, ""},
		{"event-0.6-collection-run.json", event.KindHealth, "collection.run"},
	} {
		for _, reader := range []int{c4v7Reader, c4v8Reader} {
			for _, c := range []struct {
				minor int
				later bool
			}{{reader + 1, true}, {reader, false}, {reader - 1, false}} {
				schema := version.ID{Name: c4.Name, Major: c4.Major, Minor: c.minor}.String()
				m := c4v6Tree(t, c4v6Read(t, f.file)).(map[string]any)
				m["schema"] = schema
				b, err := json.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				e, err := event.Decode(b)
				if err != nil || e.Kind != f.kind || (f.typ != "" && e.Health.Type != f.typ) {
					t.Errorf("%s stamped %s: event.Decode: %v, want a valid %s event", f.file, schema, err, f.kind)
					continue
				}
				err = c4v7CheckEventMinor(e.Schema, reader)
				x, one := err.(*netobs.Error)
				switch {
				case c.later && (!one || x.Code != netobs.CodeSchema || x.Field != "schema" || !errors.Is(err, netobs.ErrLaterMinor)):
					t.Errorf("%s stamped %s, read by C4 minor %d: %v (%T), want one *netobs.Error, schema at schema, with ErrLaterMinor", f.file, schema, reader, err, err)
				case !c.later && err != nil:
					t.Errorf("%s stamped %s, read by C4 minor %d: %v, want accepted", f.file, schema, reader, err)
				}
			}
		}
	}
}
