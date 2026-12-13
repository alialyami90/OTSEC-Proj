//go:build a6_c2_old_reader

// Package c2oldreader holds C2's old-reader legs. Only the a6-c2-old-reader
// job builds it. The job copies this file into a worktree of an older
// minor's last code on main and runs one leg there, with its environment
// variable set to the head's contracts/adapter/testdata. So the adapter
// package below is the older minor's, and the goldens are the next minor's.
// The build tag keeps the file out of the head's own build. The legs:
//
//   - C2 0.10's test 6 (i) (docs/phase4/D2-c2-0.10-proposal.md section 8;
//     D1's 6862737844 on #671; D4-102 item 5 (b); brief P4-4-CC): the 0.9
//     reader over the 0.10 goldens (OTSEC_C2_010_GOLDENS), in
//     TestOldReaderIs09, TestOldReaderReads010Goldens and
//     TestOldReaderRefusesBroken010Golden;
//   - C2 0.11's test 5, its second bullet (docs/phase4/D2-c2-0.11-proposal.md
//     sections 8 and 9; D4-150; brief P4-IED-C211): the 0.10 reader over the
//     0.11 goldens (OTSEC_C2_011_GOLDENS), in TestOldReaderIs010,
//     TestOldReaderReads011Goldens and TestOldReaderRefusesBroken011Golden.
//
// Ground truth: GT-HAND. Evidence class: desk.
package c2oldreader

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"otsec.local/otsec/contracts/adapter"
)

type golden struct {
	rel string
	b   []byte
	has bool // it carries the field the reader's minor does not know
}

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var m map[string]any
	if err := d.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

// goldensOf is every result golden of the schema under a results/valid
// directory, at any depth, of the testdata the environment variable names,
// with has set by the field the reader must ignore, and how many have it.
func goldensOf(t *testing.T, env, schema string, has func(m map[string]any) bool) ([]golden, int) {
	t.Helper()
	dir := os.Getenv(env)
	if dir == "" {
		t.Fatalf("%s is not set: the job sets it to the head's contracts/adapter/testdata", env)
	}
	var out []golden
	n := 0
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if !strings.Contains("/"+rel, "/results/valid/") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		m := decode(t, b)
		if m["schema"] != schema {
			return nil
		}
		g := golden{rel: rel, b: b, has: has(m)}
		if g.has {
			n++
		}
		out = append(out, g)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out, n
}

func session(m map[string]any) map[string]any { return m["session"].(map[string]any) }

// telnetOf is the result's session.telnet, if it has one.
func telnetOf(m map[string]any) (map[string]any, bool) {
	tn, ok := session(m)["telnet"].(map[string]any)
	return tn, ok
}

// goldens010 is every 0.10 result golden, has marking session.telnet.
func goldens010(t *testing.T) []golden {
	t.Helper()
	out, n := goldensOf(t, "OTSEC_C2_010_GOLDENS", "otsec.adapter/0.10", func(m map[string]any) bool {
		_, has := session(m)["telnet"]
		return has
	})
	// At 0f10fa02: five SEL Telnet goldens and one SNMPv3.
	if len(out) < 6 || n < 5 {
		t.Fatalf("%d 0.10 goldens, %d with session.telnet; want at least 6 and 5", len(out), n)
	}
	return out
}

// goldens011 is every 0.11 result golden, has marking
// session.telnet.sent_digest.
func goldens011(t *testing.T) []golden {
	t.Helper()
	out, n := goldensOf(t, "OTSEC_C2_011_GOLDENS", "otsec.adapter/0.11", func(m map[string]any) bool {
		tn, _ := telnetOf(m)
		_, has := tn["sent_digest"]
		return has
	})
	// At a13881ca: three SEL Telnet goldens (C2 0.11 section 8), one with
	// sent_digest.
	if len(out) < 3 || n < 1 {
		t.Fatalf("%d 0.11 goldens, %d with session.telnet.sent_digest; want at least 3 and 1", len(out), n)
	}
	return out
}

func edit(t *testing.T, b []byte, f func(m map[string]any)) []byte {
	t.Helper()
	m := decode(t, b)
	f(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// view is what the reader made of a result.
func view(t *testing.T, r adapter.Result) string {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The reader under test is the 0.9 code, so a run against any other tree
// fails here.
func TestOldReaderIs09(t *testing.T) {
	if adapter.Contract != "otsec.adapter/0.9" {
		t.Fatalf("the reader is %s, want otsec.adapter/0.9", adapter.Contract)
	}
}

// Each 0.10 golden decodes under the 0.9 code, which ignores
// session.telnet: the result reads the same without it, and with one that
// breaks every 0.10 rule.
func TestOldReaderReads010Goldens(t *testing.T) {
	for _, g := range goldens010(t) {
		r, err := adapter.DecodeResult(g.b)
		if err != nil {
			t.Errorf("%s: %v", g.rel, err)
			continue
		}
		if !g.has {
			continue
		}
		without := edit(t, g.b, func(m map[string]any) { delete(session(m), "telnet") })
		r0, err := adapter.DecodeResult(without)
		if err != nil {
			t.Errorf("%s without session.telnet: %v", g.rel, err)
			continue
		}
		if view(t, r) != view(t, r0) {
			t.Errorf("%s: the 0.9 reader reads something from session.telnet", g.rel)
		}
		broken := edit(t, g.b, func(m map[string]any) {
			session(m)["telnet"] = map[string]any{
				"refusals":       json.Number("-1"),
				"read_to_eof":    "no",
				"rexmit_unknown": "NOT A TOKEN",
				"rexmit_octets":  json.Number("0.5"),
				"added_in_0_11":  true,
			}
		})
		rx, err := adapter.DecodeResult(broken)
		if err != nil {
			t.Errorf("%s with a session.telnet that breaks every 0.10 rule: %v, want it ignored", g.rel, err)
			continue
		}
		if view(t, rx) != view(t, r0) {
			t.Errorf("%s: the 0.9 reader reads something from a broken session.telnet", g.rel)
		}
	}
}

// tenDigits is the same instant with ten fractional digits.
func tenDigits(t *testing.T, v any) string {
	t.Helper()
	s, ok := v.(string)
	if !ok || !strings.HasSuffix(s, "Z") {
		t.Fatalf("started_at %v is not a UTC time", v)
	}
	whole, frac, _ := strings.Cut(strings.TrimSuffix(s, "Z"), ".")
	return whole + "." + frac + strings.Repeat("0", 10-len(frac)) + "Z"
}

// The control: a 0.10 golden that breaks a 0.9 rule is refused. The rule is
// D4-61's, from 0.9: every result's times, of any minor, have at most nine
// fractional digits.
func TestOldReaderRefusesBroken010Golden(t *testing.T) {
	for _, g := range goldens010(t) {
		b := edit(t, g.b, func(m map[string]any) { m["started_at"] = tenDigits(t, m["started_at"]) })
		if _, err := adapter.DecodeResult(b); err == nil || !strings.Contains(err.Error(), "nine fractional digits") {
			t.Errorf("%s with ten fractional digits in started_at: %v, want refused", g.rel, err)
		}
	}
}

// The 0.10 leg's reader is the 0.10 code, so a run against any other tree
// fails here.
func TestOldReaderIs010(t *testing.T) {
	if adapter.Contract != "otsec.adapter/0.10" {
		t.Fatalf("the reader is %s, want otsec.adapter/0.10", adapter.Contract)
	}
}

// Each 0.11 golden decodes under the 0.10 code, which ignores
// session.telnet.sent_digest: the result reads the same without it, and with
// one that breaks 0.11's form (section 5 rule 2).
func TestOldReaderReads011Goldens(t *testing.T) {
	for _, g := range goldens011(t) {
		r, err := adapter.DecodeResult(g.b)
		if err != nil {
			t.Errorf("%s: %v", g.rel, err)
			continue
		}
		if !g.has {
			continue
		}
		without := edit(t, g.b, func(m map[string]any) {
			tn, _ := telnetOf(m)
			delete(tn, "sent_digest")
		})
		r0, err := adapter.DecodeResult(without)
		if err != nil {
			t.Errorf("%s without sent_digest: %v", g.rel, err)
			continue
		}
		if view(t, r) != view(t, r0) {
			t.Errorf("%s: the 0.10 reader reads something from sent_digest", g.rel)
		}
		broken := edit(t, g.b, func(m map[string]any) {
			tn, _ := telnetOf(m)
			tn["sent_digest"] = "NOT A DIGEST"
		})
		rx, err := adapter.DecodeResult(broken)
		if err != nil {
			t.Errorf("%s with a sent_digest that breaks 0.11's form: %v, want it ignored", g.rel, err)
			continue
		}
		if view(t, rx) != view(t, r0) {
			t.Errorf("%s: the 0.10 reader reads something from a malformed sent_digest", g.rel)
		}
	}
}

// The control: a 0.11 golden that breaks a 0.10 rule is refused. The rule
// is new in 0.10 and holds a later minor too (C2 0.10 section 2 rule 3):
// command_octets_received is at least 3 x refusals. A reader that ignored
// session.telnet, as 0.9's does, would accept it.
func TestOldReaderRefusesBroken011Golden(t *testing.T) {
	n := 0
	for _, g := range goldens011(t) {
		if tn, _ := telnetOf(decode(t, g.b)); tn == nil {
			continue
		}
		n++
		b := edit(t, g.b, func(m map[string]any) {
			tn, _ := telnetOf(m)
			tn["refusals"], tn["command_octets_received"] = json.Number("2"), json.Number("5")
		})
		if _, err := adapter.DecodeResult(b); err == nil || !strings.Contains(err.Error(), "3 x refusals") {
			t.Errorf("%s with 2 refusals and 5 command octets: %v, want refused", g.rel, err)
		}
	}
	if n < 3 {
		t.Errorf("%d 0.11 goldens with session.telnet; want at least 3", n)
	}
}
