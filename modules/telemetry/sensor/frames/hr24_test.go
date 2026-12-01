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

// TestHR24Records is a development check against GT-PCAP's HR-24 model
// (hr24_model.py's rule 5): for every case, each TCP end in the case's
// stream that carries to_device_overlap_octets with no incomplete has the
// frame stage's record on its key, its start the end's first_utc in
// microseconds, the same count, unflagged. It counts for nothing toward
// HR-24's counted run, which reads the agent's join. Two conditions a case
// states are not reproduced by one stage reading one pcap, so the cases
// that state them are left out, and counted: a sensor restart (rule 11,
// more than one run_id in the stream), and the PRP table full or copies
// mismatched (a heartbeat's prp_table_full or prp_mismatched above 0;
// rule 15), under which the model passes duplicates that this stage, its
// table never full here and the copies identical, discards.
func TestHR24Records(t *testing.T) {
	dir := hr24Dir(t)
	ids, err := filepath.Glob(filepath.Join(dir, "hr24-*.json"))
	if err != nil || len(ids) == 0 {
		t.Fatalf("no HR-24 case under %s: %v", dir, err)
	}
	checked, left := 0, 0
	for _, p := range ids {
		id := strings.TrimSuffix(filepath.Base(p), ".json")
		its, c := runHR24(t, dir, id)
		if c.restartOrPRPFull(t) {
			left++
			continue
		}
		rs := overlaps(its)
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
	t.Logf("%d complete ends over %d cases; %d cases left out for a restart, the PRP table full or copies mismatched", checked, len(ids)-left, left)
	if checked == 0 {
		t.Fatal("no complete end checked")
	}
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
