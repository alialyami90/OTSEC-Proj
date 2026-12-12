package frames

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The frame stage over GT-PCAP's HR-24 cases (tests/fixtures/network/
// gt-pcap/hr24), which d4-sensor-holder-replay.yml rebuilds and checks
// against their committed hashes before it runs these with
// OTSEC_HOLDER_PCAPS set. Each case's pcap is read in process (readPcapNS, q16_test.go), frame by
// frame at its own time, under the case's own lists (node.frame_stage_lists)
// and flow_idle_s. Where OTSEC_HOLDER_PCAPS is not set they skip, unless
// OTSEC_HOLDER_RIG_REQUIRED is 1. Evidence class: simulated (GT-PCAP is
// synthesized).

// hr24Dir returns the directory of the HR-24 cases.
func hr24Dir(t *testing.T) string {
	t.Helper()
	d := os.Getenv("OTSEC_HOLDER_PCAPS")
	if d == "" {
		if os.Getenv("OTSEC_HOLDER_RIG_REQUIRED") == "1" {
			t.Fatal("OTSEC_HOLDER_PCAPS is not set")
		}
		t.Skip("OTSEC_HOLDER_PCAPS is not set")
	}
	return filepath.Join(d, "hr24")
}

// hr24Case is what these tests read of a case's document.
type hr24Case struct {
	Node struct {
		Lists struct {
			Endpoints []string `json:"endpoints"`
			NodeAddrs []string `json:"node_addrs"`
		} `json:"frame_stage_lists"`
		Settings struct {
			FlowIdleS int `json:"flow_idle_s"`
		} `json:"settings"`
	} `json:"node"`
	Stream []struct {
		Frame json.RawMessage `json:"frame"`
	} `json:"stream"`
	Agent json.RawMessage `json:"agent"` // filler records stated at the agent (hr24_model.py rule 17)
}

func (c *hr24Case) config(t *testing.T) OverlapConfig {
	t.Helper()
	oc := OverlapConfig{FlowIdleS: c.Node.Settings.FlowIdleS}
	for _, a := range c.Node.Lists.NodeAddrs {
		oc.Nodes = append(oc.Nodes, netip.MustParseAddr(a))
	}
	for _, e := range c.Node.Lists.Endpoints {
		oc.Endpoints = append(oc.Endpoints, netip.MustParseAddrPort(e))
	}
	return oc
}

// runHR24 runs one case through a stage and returns its writes.
func runHR24(t *testing.T, dir, id string) ([]item, *hr24Case) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, id+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var c hr24Case
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	fs, err := readPcapNS(filepath.Join(dir, id+".pcap"))
	if err != nil {
		t.Fatal(err)
	}
	o := newOStage(t, c.config(t))
	for _, f := range fs {
		o.p.frame(f.ns, f.data)
		mustRead(t, o.s, 1, o.p.take())
	}
	return o.end(), &c
}

// TestLegF is leg F (D1's ruling 7318765646 on #888, item 2): on ovl-26 to
// -29, the frame stage writes M, the record that joins the old end (the
// portion from the first SYN, written at the close), before L, the late
// record flagged incomplete, on one pipe 3. Its control is the mutant "L
// before M" in d4-sensor-holder-replay.yml, which writes the close's
// record only after the late one.
func TestLegF(t *testing.T) {
	dir := hr24Dir(t)
	for _, id := range []string{"hr24-ovl-26", "hr24-ovl-27", "hr24-ovl-28", "hr24-ovl-29"} {
		its, _ := runHR24(t, dir, id)
		rs := overlaps(its)
		m, l := -1, -1
		for i, r := range rs {
			switch {
			case r.incomplete && l < 0:
				l = i
			case !r.incomplete && m < 0:
				m = i
			}
		}
		if m < 0 || l < 0 {
			t.Errorf("%s: no M or no L in %v", id, rs)
			continue
		}
		if rs[m].node != rs[l].node || rs[m].ep != rs[l].ep || rs[m].start >= rs[l].start {
			t.Errorf("%s: M %v and L %v: want one key, M's start first", id, rs[m], rs[l])
		}
		if m > l {
			t.Errorf("%s: L (%v) written before M (%v)", id, rs[l], rs[m])
			continue
		}
		t.Logf("%s: M %v, then L %v", id, rs[m], rs[l])
	}
}

// The cases TestHR24Records leaves out, asserted exactly.
const (
	hr24LeftRestartOrPRP = 19 // cases left out for a restart, the PRP table full or copies mismatched
	hr24LeftAgentConv    = 7  // cases with filler records at the agent: ovl-43 to -49
)

// TestHR24Records is a development check against GT-PCAP's HR-24 model
// (hr24_model.py's rule 5): for every case, each TCP end in the case's
// stream that carries to_device_overlap_octets with no incomplete has the
// frame stage's record on its key, its start the end's first_utc in
// microseconds, the same count, unflagged. And the converse (D6 on #897):
// no TCP end that the model reads incomplete is one the stage's records
// would join complete, that is with exactly one record of its key starting
// in its span, that record unflagged and starting at the end's first_utc.
// The span is the end's own times, and for a fin or rst end it runs on to
// the next end of the key, as the agent's span runs until it reads the end
// (CH-53, "An end's span"). It counts for nothing toward
// HR-24's counted run, which reads the agent's join. Two conditions a case
// states are not reproduced by one stage reading one pcap, so the cases
// that state them are left out, and counted: a sensor restart (rule 11,
// more than one run_id in the stream), and the PRP table full or copies
// mismatched (a heartbeat's prp_table_full or prp_mismatched above 0;
// rule 15), under which the model passes duplicates that this stage, its
// table never full here and the copies identical, discards. A third
// condition leaves out only the converse: filler records stated at the
// agent (the case's agent object; hr24_model.py rule 17), which can remove
// a record from the agent's buffer and so make an end incomplete that the
// stage's records alone would join complete. Such a case's complete ends
// are still checked. Both counts are asserted exactly, so that a new case
// does not join either left-out set unnoticed.
func TestHR24Records(t *testing.T) {
	dir := hr24Dir(t)
	ids, err := filepath.Glob(filepath.Join(dir, "hr24-*.json"))
	if err != nil || len(ids) == 0 {
		t.Fatalf("no HR-24 case under %s: %v", dir, err)
	}
	checked, left, conversed, agentCases, agentEnds := 0, 0, 0, 0, 0
	for _, p := range ids {
		id := strings.TrimSuffix(filepath.Base(p), ".json")
		its, c := runHR24(t, dir, id)
		if c.restartOrPRPFull(t) {
			left++
			continue
		}
		agent := true // control: the skip rule taken for every case
		if agent {
			agentCases++
		}
		rs := overlaps(its)
		ends := c.ends(t)
		for i, e := range ends {
			if !e.incomplete {
				continue
			}
			if agent {
				agentEnds++
				continue
			}
			to := e.last
			if e.cause == "fin" || e.cause == "rst" {
				to = 1<<63 - 1
				for _, n := range ends[i+1:] {
					if n.key == e.key {
						to = n.first - 1
						break
					}
				}
			}
			var in []orec
			for _, r := range rs {
				if okeyOf(r) == e.key && r.start >= e.first && r.start <= to {
					in = append(in, r)
				}
			}
			if len(in) == 1 && !in[0].incomplete && in[0].start == e.first {
				t.Errorf("%s: %v alone in the span of an end the model reads incomplete, from %d", id, in[0], e.first)
			}
			conversed++
		}
		for _, s := range c.Stream {
			var f struct {
				FirstUTC string `json:"first_utc"`
				IP       struct {
					Src, Dst     string
					Sport, Dport uint16
					L4           string
				} `json:"ip"`
				Flow struct {
					Phase      string  `json:"phase"`
					Overlap    *uint64 `json:"to_device_overlap_octets"`
					Incomplete *bool   `json:"incomplete"`
				} `json:"flow"`
			}
			if json.Unmarshal(s.Frame, &f) != nil || f.Flow.Phase != "end" || f.Flow.Overlap == nil || f.Flow.Incomplete != nil {
				continue
			}
			at, err := time.Parse(time.RFC3339Nano, f.FirstUTC)
			if err != nil {
				t.Fatalf("%s: %v", id, err)
			}
			src := netip.AddrPortFrom(netip.MustParseAddr(f.IP.Src), f.IP.Sport)
			dst := netip.AddrPortFrom(netip.MustParseAddr(f.IP.Dst), f.IP.Dport)
			found := false
			for _, r := range rs {
				if ((r.node == src && r.ep == dst) || (r.node == dst && r.ep == src)) && r.start == at.UnixMicro() {
					found = true
					if r.count != *f.Flow.Overlap || r.incomplete {
						t.Errorf("%s: %v, the model's end counts %d complete", id, r, *f.Flow.Overlap)
					}
				}
			}
			if !found {
				t.Errorf("%s: no record for the end %v>%v from %s, which counts %d", id, src, dst, f.FirstUTC, *f.Flow.Overlap)
			}
			checked++
		}
	}
	t.Logf("%d complete ends and %d incomplete ends over %d cases; %d cases left out for a restart, the PRP table full or copies mismatched",
		checked, conversed, len(ids)-left, left)
	t.Logf("%d cases with filler records at the agent, their %d incomplete ends left out of the converse", agentCases, agentEnds)
	if left != hr24LeftRestartOrPRP || agentCases != hr24LeftAgentConv {
		t.Errorf("left out: %d cases for a restart or the PRP table, want %d; %d cases' converse for fillers at the agent, want %d",
			left, hr24LeftRestartOrPRP, agentCases, hr24LeftAgentConv)
	}
	if checked == 0 || conversed == 0 {
		t.Fatal("no complete end or no incomplete end checked")
	}
}

// hr24End is a TCP end of a case's stream, on the frame stage's key.
type hr24End struct {
	key         [2]netip.AddrPort // node end, then endpoint end, unordered as read
	first, last int64             // microseconds
	cause       string
	incomplete  bool
}

// okeyOf is a record's key in hr24End's form.
func okeyOf(r orec) [2]netip.AddrPort { return sortedPair(r.node, r.ep) }

func sortedPair(a, b netip.AddrPort) [2]netip.AddrPort {
	if a.Compare(b) > 0 {
		a, b = b, a
	}
	return [2]netip.AddrPort{a, b}
}

// ends returns the case's TCP ends, in stream order.
func (c *hr24Case) ends(t *testing.T) []hr24End {
	t.Helper()
	var out []hr24End
	for _, s := range c.Stream {
		var f struct {
			FirstUTC string `json:"first_utc"`
			LastUTC  string `json:"last_utc"`
			IP       struct {
				Src, Dst     string
				Sport, Dport uint16
				L4           string
			} `json:"ip"`
			Flow struct {
				Phase      string `json:"phase"`
				End        string `json:"end"`
				Incomplete *bool  `json:"incomplete"`
			} `json:"flow"`
		}
		if json.Unmarshal(s.Frame, &f) != nil || f.Flow.Phase != "end" || f.IP.L4 != "tcp" {
			continue
		}
		a, err1 := time.Parse(time.RFC3339Nano, f.FirstUTC)
		b, err2 := time.Parse(time.RFC3339Nano, f.LastUTC)
		if err1 != nil || err2 != nil {
			t.Fatalf("an end's times: %v, %v", err1, err2)
		}
		out = append(out, hr24End{
			key: sortedPair(netip.AddrPortFrom(netip.MustParseAddr(f.IP.Src), f.IP.Sport),
				netip.AddrPortFrom(netip.MustParseAddr(f.IP.Dst), f.IP.Dport)),
			first: a.UnixMicro(), last: b.UnixMicro(), cause: f.Flow.End,
			incomplete: f.Flow.Incomplete != nil && *f.Flow.Incomplete,
		})
	}
	return out
}

// restartOrPRPFull says whether the case states a sensor restart, the PRP
// table full or copies mismatched (TestHR24Records).
func (c *hr24Case) restartOrPRPFull(t *testing.T) bool {
	t.Helper()
	runs := map[string]bool{}
	for _, s := range c.Stream {
		var f struct {
			RunID    string `json:"run_id"`
			Counters *struct {
				PRPTableFull  json.Number `json:"prp_table_full"`
				PRPMismatched json.Number `json:"prp_mismatched"`
			} `json:"counters"`
		}
		if err := json.Unmarshal(s.Frame, &f); err != nil {
			t.Fatal(err)
		}
		if f.RunID != "" {
			runs[f.RunID] = true
		}
		nz := func(n json.Number) bool { return n != "" && n != "0" }
		if c := f.Counters; c != nil && (nz(c.PRPTableFull) || nz(c.PRPMismatched)) {
			return true
		}
	}
	return len(runs) > 1
}
