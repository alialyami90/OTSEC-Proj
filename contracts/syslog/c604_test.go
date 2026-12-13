package syslog

import (
	"slices"
	"testing"

	"otsec.local/otsec/contracts/event"
	"otsec.local/otsec/contracts/netobs"
)

// Q-17 (C13 0.4 §4.5, CH-47; C6 0.4): a netobs.alert's assets_total above
// 32 is forwarded as the bound 33..N under v=otsec.syslog/0.4, and 32 and
// below as the plain decimal. The boundary is 32, so 33 is 33..33 (D6's N1
// on #868). Another health type's assets_total, and every other detail, is
// written as it is. Constructed details on the C4 golden netobs.alert,
// desk only. Controls: the forwarder's text with 40 as a count
// (hd assets_total=40); a renderer that tests above 33 instead of above 32,
// which fails the 33 leg; one that bounds every numeric detail.
func TestQ17AssetsTotalBound(t *testing.T) {
	if Identifier != "otsec.syslog/0.4" {
		t.Fatalf("Identifier %s, want otsec.syslog/0.4", Identifier)
	}
	if exactAssetsTotal != netobs.MaxAggregateAssetsHeld {
		t.Fatalf("exactAssetsTotal %d is not C13's MaxAggregateAssetsHeld %d", exactAssetsTotal, netobs.MaxAggregateAssetsHeld)
	}
	tg := loadTarget(t, "tls-best-effort")
	render := func(htype, total string) *Message {
		t.Helper()
		e := loadEvent(t, "health-netobs-alert")
		if e.Health.Type = htype; htype != event.HealthNetobsAlert {
			e.Source.Asset = nil // observed-address binds a netobs.alert only
		}
		e.Health.Details["assets_total"] = total
		b, _, err := Render(e, tg)
		if err != nil {
			t.Fatal(err)
		}
		m, err := ParseMessage(b)
		if err != nil {
			t.Fatal(err)
		}
		if v, _ := m.Get("v"); v != "otsec.syslog/0.4" {
			t.Errorf("v %q, want otsec.syslog/0.4", v)
		}
		return m
	}
	for _, tc := range []struct{ total, want string }{
		{"40", "assets_total=33..40"}, {"33", "assets_total=33..33"}, {"32", "assets_total=32"}, {"1", "assets_total=1"},
	} {
		m := render(event.HealthNetobsAlert, tc.total)
		if hd := m.All("hd"); !slices.Contains(hd, tc.want) || !slices.Contains(hd, "rule=unknown-pair") {
			t.Errorf("assets_total %s: hd %q, want %s beside rule=unknown-pair", tc.total, hd, tc.want)
		}
	}
	if hd := render("ser.gap", "40").All("hd"); !slices.Contains(hd, "assets_total=40") {
		t.Errorf("a ser.gap detail assets_total=40: hd %q, want it as it is", hd)
	}
	// Another numeric detail of a netobs.alert above 32 is written as it is
	// (D6's N2 on #882). Control: the bound applied to every detail.
	e := loadEvent(t, "health-netobs-alert")
	e.Health.Details["hits"] = "40"
	b, _, err := Render(e, tg)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseMessage(b)
	if err != nil {
		t.Fatal(err)
	}
	if hd := m.All("hd"); !slices.Contains(hd, "hits=40") {
		t.Errorf("a netobs.alert detail hits=40: hd %q, want it as it is", hd)
	}
}
