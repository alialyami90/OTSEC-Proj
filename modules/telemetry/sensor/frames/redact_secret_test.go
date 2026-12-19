package frames

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The redactor over GT-PCAP's secret cases (G1, tests/fixtures/network/
// gt-pcap/secret), which d4-sensor-holder-replay.yml rebuilds under
// OTSEC_HOLDER_PCAPS/kinds/secret and checks against their committed hashes.
// Each case's frames go through one redactor in order, and each
// secret-slot label is held to the one property AP-33's key search holds
// the sensor to: every octet a label names is covered, as a credential or
// as part of a slot-not-placed entry, so that no slot octet is left outside
// every redaction (a leak, D6's plan section 1). The labels were written
// before C13 0.7's CH-74, so the redactor covers more than they say, and
// never less: the client's line through its CR LF, and a line with an
// octet outside 0x20 to 0x7E as not placed. Where a label is called stale
// below, the reviewers' ruling has changed what it should say and D6
// amends it. Evidence class: simulated (GT-PCAP is synthesized).

func secretPCAPs(t *testing.T) string {
	t.Helper()
	d := os.Getenv("OTSEC_HOLDER_PCAPS")
	if d == "" {
		if os.Getenv("OTSEC_HOLDER_RIG_REQUIRED") == "1" {
			t.Fatal("OTSEC_HOLDER_PCAPS is not set")
		}
		t.Skip("OTSEC_HOLDER_PCAPS is not set")
	}
	return filepath.Join(d, "kinds", "secret")
}

// slotRow is one secret-slot label.
type slotRow struct {
	frames []int
	reason string
	offset int
	length int
}

// readSlotRows reads a label file's secret-slot rows.
func readSlotRows(t *testing.T, path string) []slotRow {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rows []slotRow
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "secret-slot\t") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) < 12 {
			t.Fatalf("%s: a secret-slot row of %d columns", path, len(cols))
		}
		var r slotRow
		for _, n := range strings.Split(cols[10], ",") {
			i, err := strconv.Atoi(n)
			if err != nil {
				t.Fatalf("%s: frame %q", path, n)
			}
			r.frames = append(r.frames, i)
		}
		for _, kv := range strings.Split(cols[len(cols)-1], ";") {
			k, v, _ := strings.Cut(kv, "=")
			switch k {
			case "reason":
				r.reason = v
			case "offset":
				r.offset, _ = strconv.Atoi(v)
			case "length":
				r.length, _ = strconv.Atoi(v)
			}
		}
		rows = append(rows, r)
	}
	return rows
}

// covered says which octets of a frame the redactions cover.
func covered(n int, reds []Redaction) []bool {
	c := make([]bool, n)
	for _, r := range reds {
		for i := r.Offset; i < r.Offset+r.Length && i < n; i++ {
			c[i] = true
		}
	}
	return c
}

func TestRedactSecret(t *testing.T) {
	dir := secretPCAPs(t)
	labels, err := filepath.Glob(filepath.Join("..", "..", "..", "..", "tests", "fixtures", "network", "gt-pcap", "secret", "secret-*.tsv"))
	if err != nil || len(labels) < 17 {
		t.Fatalf("%d label files, %v", len(labels), err)
	}
	// secret-http-lost-segment's label says the request's header frame is
	// not placed too. D1 ruled that no frame is held, so only the frame
	// after the gap is covered (7321228210, D6's point (a)); D6 amends the
	// label, and until then only its last row is checked.
	stale := map[string]bool{"secret-http-lost-segment": true}
	for _, lf := range labels {
		id := strings.TrimSuffix(filepath.Base(lf), ".tsv")
		t.Run(id, func(t *testing.T) {
			frames, err := readPcapNS(filepath.Join(dir, id+".pcap"))
			if err != nil {
				t.Fatal(err)
			}
			r := NewRedactor(RedactConfig{})
			outs := make([][]byte, len(frames))
			redss := make([][]Redaction, len(frames))
			for i, f := range frames {
				o, reds := r.Frame(f.data, min(len(f.data), 2048), f.ns)
				outs[i], redss[i] = bytes.Clone(o), slices.Clone(reds)
			}
			rows := readSlotRows(t, lf)
			if len(rows) == 0 {
				t.Fatal("no secret-slot row")
			}
			if stale[id] {
				rows = rows[len(rows)-1:]
			}
			for _, row := range rows {
				fs := row.frames
				for _, n := range fs {
					if n < 1 || n > len(frames) {
						t.Fatalf("frame %d of %d", n, len(frames))
					}
					c := covered(len(frames[n-1].data), redss[n-1])
					for i := row.offset; i < row.offset+row.length; i++ {
						if i >= len(c) || !c[i] {
							t.Errorf("frame %d: octet %d of its %s slot is left outside every redaction", n, i, row.reason)
							break
						}
					}
				}
			}
			// The lines that are not slots stay: QUI, sent at a command
			// prompt after the reply (D6's trap in secret-telnet-before-
			// prompt, where a redactor that takes the first client line
			// after a prompt covers QUI and stores the password). D3's
			// version 2 of the Telnet rule decides both captures exactly
			// (D3's N4 on #974): in third-party the QUI line is untouched;
			// in before-prompt the line typed ahead was not placed and the
			// access command's prompt stayed unspent, so the prompt that came
			// next is read as one the rule did not know once the reply has
			// disarmed it, and QUI is covered whole as slot-not-placed (never
			// as a credential): evidence lost and no credential shown.
			if id == "secret-telnet-third-party" || id == "secret-telnet-before-prompt" {
				found := false
				for i, f := range frames {
					if at := bytes.Index(f.data, []byte("QUI\r\n")); at >= 0 {
						found = true
						var want []Redaction
						if id == "secret-telnet-before-prompt" {
							want = []Redaction{np(at, len("QUI\r\n"))}
						}
						if !slices.Equal(redss[i], want) {
							t.Errorf("frame %d, the QUI line: redactions %v, want %v", i+1, redss[i], want)
						}
					}
				}
				if !found {
					t.Error("no QUI line in the capture")
				}
			}
		})
	}
}
