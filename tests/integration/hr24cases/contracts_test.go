// Package hr24cases checks HR-24's stage-2 cases against the contract
// versions they are pinned to (D6, brief P4-4-HR24-S2): every C2 result and
// invocation decodes under contracts/adapter at otsec.adapter/0.10 and
// passes the check that binds a result to its register (CheckLines for a
// Telnet run, CheckSNMP for an SNMPv3 run, against the committed register
// examples), every frame of every C13 stream decodes strictly on the channel
// at otsec.netobs/0.3, and every expected own-session-mismatch head matches
// CH-51's grammar through Alert.Validate. It imports the contract packages
// only, never an owner's test helper.
//
// The cases are not committed: tests/integration/gt_pcap/hr24_cases.py
// writes them, and tests/fixtures/network/gt-pcap/hr24/hr24.sha256 pins
// them. OTSEC_HR24_CASES names the builder's output directory; a6-gt-pcap's
// hr24 job sets it. Without it the test skips, and with it every case the
// hash list names must be present and must pass.
package hr24cases

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"otsec.local/otsec/contracts/adapter"
	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/contracts/register"
)

const (
	c2Version  = "otsec.adapter/0.10"
	c13Version = "otsec.netobs/0.3"
	hashList   = "../../fixtures/network/gt-pcap/hr24/hr24.sha256"
	// The register examples the runs' results and invocations come from.
	telnetRegister = "../../../contracts/register/testdata/sel-751-rev4.json"
	snmpRegister   = "../../../contracts/adapter/testdata/snmp/register.json"
)

// registers are the two committed register packages a run is checked
// against (D2's N5 on #881): the SEL-751's for Telnet, the SNMPv3
// example's for SNMPv3.
type registers struct{ telnet, snmp *register.Package }

func loadRegisters(t *testing.T) registers {
	t.Helper()
	var r registers
	for _, x := range []struct {
		path string
		p    **register.Package
	}{{telnetRegister, &r.telnet}, {snmpRegister, &r.snmp}} {
		b, err := os.ReadFile(x.path)
		if err != nil {
			t.Fatal(err)
		}
		if *x.p, err = register.Decode(b); err != nil {
			t.Fatalf("%s: %v", x.path, err)
		}
	}
	return r
}

// checkRegister is the check that binds a result to its register: CheckSNMP
// for an SNMPv3 result, CheckLines for any other.
func checkRegister(regs registers, res adapter.Result, inv adapter.Invocation) error {
	if res.Session.SNMP != nil {
		return res.CheckSNMP(regs.snmp, inv)
	}
	return res.CheckLines(regs.telnet, inv)
}

// caseFile is the part of a case this test reads.
type caseFile struct {
	ID        string            `json:"id"`
	Contracts map[string]string `json:"contracts"`
	Runs      []struct {
		Name       string          `json:"name"`
		Invocation json.RawMessage `json:"invocation"`
		Result     json.RawMessage `json:"result"`
	} `json:"runs"`
	Stream []struct {
		Frame json.RawMessage `json:"frame"`
	} `json:"stream"`
	Expected struct {
		Candidate []expectedAlert `json:"candidate"`
		Control   []expectedAlert `json:"control"`
	} `json:"expected"`
}

type expectedAlert struct {
	Rule string `json:"rule"`
	Head string `json:"head"`
}

// alertTemplate is a valid 0.3 own-session-mismatch alert, every value
// illustrative; the test replaces its observation with each expected head.
const alertTemplate = `{"Schema":"otsec.netobs/0.3","Rule":"own-session-mismatch","AssetID":"2b7d4e10-8c3f-4a5b-9e21-7c4f0d6a8b13","Baseline":"","BaselineVersion":0,"KeyText":"own-session-mismatch for 2b7d4e10-8c3f-4a5b-9e21-7c4f0d6a8b13","Params":null,"BaselineValue":"the run's profile","Observation":"","Clock":"capture","AtUTC":"2026-11-07T10:04:00.000001Z","WindowStartUTC":"2026-11-07T10:00:00.000001Z","Hits":1,"Sources":1,"Related":[{"node_id":"site-a-node1","stream":"network-observation/5f0c2a7e-3b1d-4c8e-9a2f-6d4e8b1c7a90","seq":7}],"RelatedTotal":1,"Cites":[{"capture_id":"ring:0b9e4c6d-1a2f-4e3b-8c7d-5f6a7b8c9d0e:3","frames":[{"n":17,"sha256":"4bf5122f344554c53bde2ebb8cd2b7e3d1600ad631c385a5d7cce23c7785459a"}]}],"Capture":"70079127a39c33b6996777731e84af3d07b20bdee8d343ddebb0db1d99d9d2a1","FramesMissing":0,"Coverage":{"sensor_version":"0.1.0","engine":{"name":"test-engine","version":"1"},"interfaces":[{"name":"eth1","attachment":"span","lan":"single"}],"prp":{"lans_seen":[],"duplicates_discarded":false},"hsr":"not-decoded","vlans_seen":[10],"vlans_overflow":false,"untagged_seen":true,"decodes":["dnp3","modbus","telnet"],"degraded":[],"settings":{"sa_reply_timeout_ms":5000,"max_pending_dnp3":4096,"flow_idle_s":60},"since_utc":"2026-11-07T08:00:00.000000Z"},"Assets":null,"AssetsTotal":0}`

// pinnedCases returns the case files hr24.sha256 names, in its order.
func pinnedCases(t *testing.T) []string {
	t.Helper()
	f, err := os.Open(hashList)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		_, name, ok := strings.Cut(sc.Text(), "  ")
		if ok && strings.HasSuffix(name, ".json") {
			out = append(out, name)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatalf("%s names no case", hashList)
	}
	return out
}

// TestHR24CasesAgainstContracts decodes every pinned case's C2 runs, C13
// stream and expected heads under the contract versions it names.
func TestHR24CasesAgainstContracts(t *testing.T) {
	dir := os.Getenv("OTSEC_HR24_CASES")
	if dir == "" {
		t.Skip("OTSEC_HR24_CASES is not set: a6-gt-pcap's hr24 job runs this on the builder's output")
	}
	var tmpl netobs.Alert
	if err := json.Unmarshal([]byte(alertTemplate), &tmpl); err != nil {
		t.Fatal(err)
	}
	names := pinnedCases(t)
	regs := loadRegisters(t)
	checked := 0
	for _, name := range names {
		if checkCase(t, dir, name, strings.TrimSuffix(name, ".json"), tmpl, regs) {
			checked++
		}
	}
	t.Logf("%d of %d pinned cases checked against %s and %s", checked, len(names), c2Version, c13Version)
	if checked != len(names) {
		t.Errorf("checked %d cases, the hash list names %d", checked, len(names))
	}
}

// checkCase decodes one case file's C2 runs, C13 stream and expected heads
// under the contract versions it names, checks each run against its
// register, and reports whether it was read.
func checkCase(t *testing.T, dir, name, wantID string, tmpl netobs.Alert, regs registers) bool {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return false
	}
	var c caseFile
	if err := json.Unmarshal(b, &c); err != nil {
		t.Errorf("%s: %v", name, err)
		return false
	}
	if c.ID != wantID {
		t.Errorf("%s: its id is %q", name, c.ID)
	}
	if c.Contracts["c2"] != c2Version || c.Contracts["c13"] != c13Version {
		t.Errorf("%s: pinned to %v, want c2 %s and c13 %s", name, c.Contracts, c2Version, c13Version)
	}
	for _, r := range c.Runs {
		inv, invErr := adapter.DecodeInvocation(r.Invocation)
		if invErr != nil {
			t.Errorf("%s run %s: invocation: %v", c.ID, r.Name, invErr)
		}
		res, err := adapter.DecodeResult(r.Result)
		if err != nil {
			t.Errorf("%s run %s: result: %v", c.ID, r.Name, err)
			continue
		}
		if invErr == nil {
			if err := checkRegister(regs, res, inv); err != nil {
				t.Errorf("%s run %s: against its register: %v", c.ID, r.Name, err)
			}
		}
		if res.Schema != c2Version {
			t.Errorf("%s run %s: result schema %q, want %s", c.ID, r.Name, res.Schema, c2Version)
		}
		if res.InvocationID != inv.InvocationID || res.OperationID != inv.OperationID {
			t.Errorf("%s run %s: the result does not answer its invocation", c.ID, r.Name)
		}
	}
	if len(c.Stream) == 0 {
		t.Errorf("%s: no C13 stream", c.ID)
	}
	conn := ""
	for i, f := range c.Stream {
		m, err := netobs.DecodeFromSensorIn(f.Frame, conn)
		if err != nil {
			t.Errorf("%s stream[%d] (%s): %v", c.ID, i, m.Type, err)
			continue
		}
		if m.Hello != nil {
			if m.Hello.Schema != c13Version {
				t.Errorf("%s stream[%d]: hello schema %q, want %s", c.ID, i, m.Hello.Schema, c13Version)
			}
			conn = m.Hello.Schema
		} else if conn == "" {
			t.Errorf("%s stream[%d]: a %s before any sensor-hello", c.ID, i, m.Type)
		}
	}
	for _, set := range [][]expectedAlert{c.Expected.Candidate, c.Expected.Control} {
		for _, e := range set {
			if !slices.Contains(netobs.Rules, netobs.Rule(e.Rule)) {
				t.Errorf("%s: expected rule %q is not a rule", c.ID, e.Rule)
			}
			if e.Rule != string(netobs.RuleOwnSessionMismatch) {
				continue
			}
			a := tmpl
			a.Observation = e.Head + ": excess stated by the detector"
			if err := a.Validate(); err != nil {
				t.Errorf("%s: expected head %q: %v", c.ID, e.Head, err)
			}
		}
	}
	return true
}

// TestHR24OwnRunsAgainstContracts decodes a sample of the own-run cells
// (design 6.6): the first seeded run of every cell, which hr24_ownrun.py's
// `sample` writes, under the same contract versions. OTSEC_HR24_OWNRUN names
// the directory; a6-gt-pcap's hr24 job sets it, and without it the test
// skips. Every cell's own runs are built by the same code, so a run that
// decodes stands for the form of its cell's runs; their bytes are pinned by
// hr24-ownrun.tsv.
func TestHR24OwnRunsAgainstContracts(t *testing.T) {
	dir := os.Getenv("OTSEC_HR24_OWNRUN")
	if dir == "" {
		t.Skip("OTSEC_HR24_OWNRUN is not set: a6-gt-pcap's hr24 job runs this on the generator's sample")
	}
	var tmpl netobs.Alert
	if err := json.Unmarshal([]byte(alertTemplate), &tmpl); err != nil {
		t.Fatal(err)
	}
	names, err := filepath.Glob(filepath.Join(dir, "hr24-ownrun-*.json"))
	if err != nil || len(names) == 0 {
		t.Fatalf("no own-run sample in %s (%v)", dir, err)
	}
	regs := loadRegisters(t)
	checked := 0
	for _, path := range names {
		name := filepath.Base(path)
		if checkCase(t, dir, name, strings.TrimSuffix(name, ".json"), tmpl, regs) {
			checked++
		}
	}
	t.Logf("%d own-run samples checked against %s and %s", checked, c2Version, c13Version)
	if checked != len(names) {
		t.Errorf("checked %d own-run samples of %d", checked, len(names))
	}
}

// TestHR24HeadControl shows the head check able to fail: a head out of
// CH-51's order is refused by the same template.
func TestHR24HeadControl(t *testing.T) {
	var a netobs.Alert
	if err := json.Unmarshal([]byte(alertTemplate), &a); err != nil {
		t.Fatal(err)
	}
	a.Observation = "comparison M3: x"
	if err := a.Validate(); err != nil {
		t.Fatalf("the template with a valid head: %v", err)
	}
	a.Observation = "comparison M6b M3: x"
	if a.Validate() == nil {
		t.Fatal("a head out of order was accepted: the head check cannot fail")
	}
}

// TestHR24RegisterControl shows the register check able to fail: the
// committed 0.10 Telnet example passes against its invocation and the
// SEL-751 register, and fails when it names another register revision.
func TestHR24RegisterControl(t *testing.T) {
	regs := loadRegisters(t)
	read := func(p string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "contracts", "adapter", "testdata", p))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	inv, err := adapter.DecodeInvocation(read("invocations/valid/sel-ser-read.json"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := adapter.DecodeResult(read("results/valid/ok-0.10.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkRegister(regs, res, inv); err != nil {
		t.Fatalf("the committed example against its register: %v", err)
	}
	res.RegisterVersion++
	if checkRegister(regs, res, inv) == nil {
		t.Fatal("a result of another register revision was accepted: the register check cannot fail")
	}
}
