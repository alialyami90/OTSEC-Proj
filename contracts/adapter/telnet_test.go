package adapter

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// mutated decodes a golden, applies f to it as JSON, and decodes the result
// with DecodeResult.
func mutated(t *testing.T, path string, f func(r, session map[string]any)) error {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{"testdata"}, strings.Split(path, "/")...)...))
	if err != nil {
		t.Fatal(err)
	}
	var r map[string]any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&r); err != nil {
		t.Fatal(err)
	}
	f(r, r["session"].(map[string]any))
	if b, err = json.Marshal(r); err != nil {
		t.Fatal(err)
	}
	_, err = DecodeResult(b)
	return err
}

func telnetOf(s map[string]any) map[string]any { return s["telnet"].(map[string]any) }

// Each rule of session.telnet (0.10, D2-c2-0.10 §2), with its twin that
// passes. want "" is the control: the same golden, one step short of the
// rule, which must decode.
func TestTelnetRules(t *testing.T) {
	const ok10, snmp10 = "results/valid/ok-0.10.json", "snmp/results/valid/ok-0.10.json"
	set := func(k string, v any) func(_, s map[string]any) {
		return func(_, s map[string]any) { telnetOf(s)[k] = v }
	}
	drop := func(k string) func(_, s map[string]any) { return func(_, s map[string]any) { delete(telnetOf(s), k) } }
	schema := func(v string, then func(r, s map[string]any)) func(r, s map[string]any) {
		return func(r, s map[string]any) { r["schema"] = v; then(r, s) }
	}
	telnet := map[string]any{"refusals": 0, "command_octets_received": 0, "read_to_eof": false, "rexmit_octets": 0}
	for _, c := range []struct {
		name, golden string
		f            func(r, s map[string]any)
		want         string
	}{
		// Rule 1: presence.
		{"ok", ok10, func(_, _ map[string]any) {}, ""},
		{"connected telnet without it", ok10, func(_, s map[string]any) { delete(s, "telnet") }, "carries session.telnet from 0.10"},
		{"0.12 without it reads forward", ok10, schema("otsec.adapter/0.12", func(_, s map[string]any) { delete(s, "telnet") }), ""},
		{"0.9 with it", ok10, schema("otsec.adapter/0.9", func(_, _ map[string]any) {}), "session.telnet is new in 0.10, so a 0.9 result cannot carry it"},
		{"0.9 without it", ok10, schema("otsec.adapter/0.9", func(_, s map[string]any) { delete(s, "telnet") }), ""},
		{"snmp without it", snmp10, func(_, _ map[string]any) {}, ""},
		{"snmp with it", snmp10, func(_, s map[string]any) { s["telnet"] = telnet }, "belongs to a connected session that is not SNMPv3"},
		{"not connected with it", "results/valid/failed.connect.json", schema("otsec.adapter/0.10", func(_, s map[string]any) { s["telnet"] = telnet }),
			"belongs to a connected session that is not SNMPv3"},
		{"not connected without it", "results/valid/failed.connect.json", schema("otsec.adapter/0.10", func(_, _ map[string]any) {}), ""},
		// Rule 2: present, and in range.
		{"no refusals", ok10, drop("refusals"), "session.telnet.refusals is required"},
		{"no command octets", ok10, drop("command_octets_received"), "session.telnet.command_octets_received is required"},
		{"no read_to_eof", ok10, drop("read_to_eof"), "session.telnet.read_to_eof is required"},
		{"refusals null", ok10, set("refusals", nil), "session.telnet.refusals is required"},
		{"negative refusals", ok10, set("refusals", -1), "refusals -1 is outside"},
		{"refusals 2^53", ok10, func(_, s map[string]any) {
			telnetOf(s)["refusals"], telnetOf(s)["command_octets_received"] = int64(1)<<53, int64(1)<<53
		}, "refusals 9007199254740992 is outside"},
		{"counts 2^53 - 1", ok10, func(_, s map[string]any) {
			telnetOf(s)["refusals"], telnetOf(s)["command_octets_received"] = 0, int64(MaxTelnetCount)
		}, ""},
		{"command octets 2^53", ok10, set("command_octets_received", int64(1)<<53), "command_octets_received 9007199254740992 is outside"},
		{"fractional count", ok10, set("refusals", json.Number("1.5")), "cannot unmarshal"},
		// Rule 3: at least three command octets a refusal.
		{"command octets 3 x refusals - 1", ok10, func(_, s map[string]any) {
			telnetOf(s)["refusals"], telnetOf(s)["command_octets_received"] = 3, 8
		}, "command_octets_received 8 is less than 3 x refusals 3"},
		{"command octets 3 x refusals", ok10, func(_, s map[string]any) {
			telnetOf(s)["refusals"], telnetOf(s)["command_octets_received"] = 3, 9
		}, ""},
		// Rule 4: EOF only after QUI.
		{"read_to_eof without QUI", "results/valid/ok-0.10-read-to-eof.json", func(_, s map[string]any) { s["quit_sent"] = false },
			"read_to_eof needs quit_sent"},
		{"read_to_eof with QUI", "results/valid/ok-0.10-read-to-eof.json", func(_, _ map[string]any) {}, ""},
		// Rule 5: exactly one of the count and the token.
		{"both", ok10, set("rexmit_unknown", "in-flight"), "exactly one of rexmit_octets and rexmit_unknown"},
		{"neither", ok10, drop("rexmit_octets"), "exactly one of rexmit_octets and rexmit_unknown"},
		{"count null beside a token", "results/valid/ok-0.10-rexmit-in-flight.json", set("rexmit_octets", nil), ""},
		// "" is present, not absent: only null is absent (D6 on #684).
		{"empty token beside a count", ok10, set("rexmit_unknown", ""), "rexmit_unknown is empty; only null is absent"},
		{"empty token beside a count at 0.12", ok10, schema("otsec.adapter/0.12", set("rexmit_unknown", "")),
			"rexmit_unknown is empty; only null is absent"},
		{"empty token alone", ok10, func(_, s map[string]any) { telnetOf(s)["rexmit_unknown"] = ""; delete(telnetOf(s), "rexmit_octets") },
			"rexmit_unknown is empty; only null is absent"},
		{"null token beside a count", ok10, set("rexmit_unknown", nil), ""},
		{"count null alone", ok10, set("rexmit_octets", nil), "exactly one of rexmit_octets and rexmit_unknown"},
		{"negative count", ok10, set("rexmit_octets", -1), "rexmit_octets -1 is outside"},
		{"count 2^53", ok10, set("rexmit_octets", int64(1)<<53), "rexmit_octets 9007199254740992 is outside"},
		{"count 2^53 - 1", ok10, set("rexmit_octets", int64(MaxTelnetCount)), ""},
		{"fractional rexmit", ok10, set("rexmit_octets", json.Number("0.5")), "cannot unmarshal"},
		{"token outside the three", "results/valid/ok-0.10-rexmit-in-flight.json", set("rexmit_unknown", "no-socket"),
			`rexmit_unknown "no-socket" is not one of the otsec.adapter/0.11 tokens`},
		{"later token at 0.12", "results/valid/ok-0.10-rexmit-in-flight.json",
			schema("otsec.adapter/0.12", set("rexmit_unknown", "no-socket")), ""},
		{"later token of 32 octets", "results/valid/ok-0.10-rexmit-in-flight.json",
			schema("otsec.adapter/0.12", set("rexmit_unknown", strings.Repeat("a", 32))), ""},
		{"later token of 33 octets", "results/valid/ok-0.10-rexmit-in-flight.json",
			schema("otsec.adapter/0.12", set("rexmit_unknown", strings.Repeat("a", 33))), "is not lowercase letters and hyphens, at most 32 octets"},
		{"later token off the form", "results/valid/ok-0.10-rexmit-in-flight.json",
			schema("otsec.adapter/0.12", set("rexmit_unknown", "No_Socket")), "is not lowercase letters and hyphens"},
		// Strictness inside the object.
		{"unknown field at 0.10", ok10, set("added_in_0_12", 1), `key "added_in_0_12" is not a field name`},
		{"unknown field at 0.11", ok10, schema("otsec.adapter/0.11", set("added_in_0_12", 1)), `key "added_in_0_12" is not a field name`},
		{"unknown field at 0.12", ok10, schema("otsec.adapter/0.12", set("added_in_0_12", 1)), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := mutated(t, c.golden, c.f)
			switch {
			case c.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case c.want != "" && err == nil:
				t.Errorf("accepted, want %q", c.want)
			case c.want != "" && !strings.Contains(err.Error(), c.want):
				t.Errorf("error does not mention %q:\n%v", c.want, err)
			}
		})
	}
}

// session.telnet.sent_digest (0.11, D2-c2-0.11 §5), C2 0.11 §9 tests 1 to
// 5. Each refusal has its twin that passes: want "" is the control.
func TestSentDigestRules(t *testing.T) {
	const (
		ok11     = "results/valid/ok-0.11.json"
		inFlight = "results/valid/ok-0.11-rexmit-in-flight.json"
		noDigest = "results/valid/ok-0.11-no-digest.json"
		ok10     = "results/valid/ok-0.10.json"
		lower    = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	)
	set := func(k string, v any) func(_, s map[string]any) {
		return func(_, s map[string]any) { telnetOf(s)[k] = v }
	}
	schema := func(v string, then func(r, s map[string]any)) func(r, s map[string]any) {
		return func(r, s map[string]any) { r["schema"] = v; then(r, s) }
	}
	// token replaces the count with a rexmit_unknown token, the digest kept.
	token := func(v string) func(_, s map[string]any) {
		return func(_, s map[string]any) { delete(telnetOf(s), "rexmit_octets"); telnetOf(s)["rexmit_unknown"] = v }
	}
	none := func(_, _ map[string]any) {}
	cases := []struct {
		name, golden string
		f            func(r, s map[string]any)
		want         string
	}{
		// Test 1, rule 1: new in 0.11.
		{"0.10 with it", ok11, schema("otsec.adapter/0.10", none), "session.telnet.sent_digest is new in 0.11, so a 0.10 result cannot carry it"},
		{"0.10 with it, a 0.10 golden", ok10, set("sent_digest", lower), "session.telnet.sent_digest is new in 0.11"},
		{"0.11 with it (control)", ok11, none, ""},
		{"0.11 with it, a 0.10 golden stamped 0.11 (control)", ok10, schema("otsec.adapter/0.11", set("sent_digest", lower)), ""},
		// Test 2, rule 2: the form.
		{"upper case", ok11, set("sent_digest", strings.ToUpper(lower)), "is not 64 lowercase hexadecimal characters"},
		{"one upper-case character", ok11, set("sent_digest", lower[:63]+"F"), "is not 64 lowercase hexadecimal characters"},
		{"63 characters", ok11, set("sent_digest", lower[:63]), "is not 64 lowercase hexadecimal characters"},
		{"65 characters", ok11, set("sent_digest", lower+"0"), "is not 64 lowercase hexadecimal characters"},
		{"a non-hex character", ok11, set("sent_digest", lower[:63]+"g"), "is not 64 lowercase hexadecimal characters"},
		{"a line end after it", ok11, set("sent_digest", lower+"\n"), "is not 64 lowercase hexadecimal characters"},
		{"empty", ok11, set("sent_digest", ""), "is not 64 lowercase hexadecimal characters"},
		{"64 lowercase (control)", ok11, set("sent_digest", lower), ""},
		{"null beside a count, absent (control)", ok11, set("sent_digest", nil), ""},
		{"a number", ok11, set("sent_digest", 1), "cannot unmarshal"},
		// Test 3, rule 3: only beside a count.
		{"beside in-flight", ok11, token(RexmitInFlight), "sent_digest is present only beside rexmit_octets"},
		{"beside call-failed", ok11, token(RexmitCallFailed), "sent_digest is present only beside rexmit_octets"},
		{"beside unsupported", ok11, token(RexmitUnsupported), "sent_digest is present only beside rexmit_octets"},
		{"beside a count (control)", ok11, none, ""},
		{"in-flight without it (control)", inFlight, none, ""},
		// Test 4, rule 4: optional beside a count.
		{"a count and no digest", noDigest, none, ""},
		{"a count and a null digest", noDigest, set("sent_digest", nil), ""},
		// Test 5, rule 5: a later minor is held to rules 2 and 3.
		{"0.12 malformed", ok11, schema("otsec.adapter/0.12", set("sent_digest", strings.ToUpper(lower))), "is not 64 lowercase hexadecimal characters"},
		{"0.12 empty", ok11, schema("otsec.adapter/0.12", set("sent_digest", "")), "is not 64 lowercase hexadecimal characters"},
		{"0.12 beside a later token", ok11, schema("otsec.adapter/0.12", token("no-socket")), "sent_digest is present only beside rexmit_octets"},
		{"0.12 well formed (control)", ok11, schema("otsec.adapter/0.12", none), ""},
		{"0.12 later token without it (control)", inFlight, schema("otsec.adapter/0.12", set("rexmit_unknown", "no-socket")), ""},
		// Strictness inside the object at 0.11.
		{"unknown field at 0.11", ok11, set("added_in_0_12", 1), `key "added_in_0_12" is not a field name`},
		{"unknown field at 0.12 (control)", ok11, schema("otsec.adapter/0.12", set("added_in_0_12", 1)), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := mutated(t, c.golden, c.f)
			switch {
			case c.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case c.want != "" && err == nil:
				t.Errorf("accepted, want %q", c.want)
			case c.want != "" && !strings.Contains(err.Error(), c.want):
				t.Errorf("error does not mention %q:\n%v", c.want, err)
			}
		})
	}
}

// The 0.11 golden's digest reads back as written, and a writer leaves an
// unset digest out.
func TestSentDigestRoundTrip(t *testing.T) {
	r := loadResult(t, "ok-0.11")
	if d := r.Session.Telnet.SentDigest; d == nil || len(*d) != 64 {
		t.Fatalf("ok-0.11 sent_digest read as %v", d)
	}
	r = loadResult(t, "ok-0.11-no-digest")
	if r.Session.Telnet.SentDigest != nil {
		t.Fatal("ok-0.11-no-digest carries a digest")
	}
	b, err := json.Marshal(r.Session.Telnet)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "sent_digest") {
		t.Errorf("an unset digest is written: %s", b)
	}
}

// A writer leaves out what it has not set, and never writes null.
func TestTelnetFactsMarshal(t *testing.T) {
	n, f := int64(0), false
	b, err := json.Marshal(TelnetFacts{Refusals: &n, CommandOctetsReceived: &n, ReadToEOF: &f, RexmitUnknown: RexmitUnsupported})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"refusals":0,"command_octets_received":0,"read_to_eof":false,"rexmit_unknown":"unsupported"}`; string(b) != want {
		t.Errorf("%s, want %s", b, want)
	}
}
