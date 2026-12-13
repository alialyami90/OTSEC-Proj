package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"otsec.local/otsec/contracts/netobs"
)

// A sensor's configuration root for the manifest's tests (desk): the
// agent's configuration, another configuration file, an engine script and CH-53's
// lists, and four stand-in program files outside the root. Nothing in it
// is a real sensor's.
type fxRoot struct {
	root, bin string
	files     map[string]string // under root, by CH-32 path
	progs     map[string]string // by program name, its content
}

func hexSum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func newRoot(t testing.TB) *fxRoot {
	t.Helper()
	d := t.TempDir()
	r := &fxRoot{root: filepath.Join(d, "etc"), bin: filepath.Join(d, "bin"), files: map[string]string{}, progs: map[string]string{}}
	r.files["frames.conf"] = "a stand-in configuration file\n"
	r.files["zeek/stream.zeek"] = "# a stand-in script\n"
	r.files["lists.txt"] = "node 192.0.2.10\nendpoint 192.0.2.20 23\n"
	r.files["egress.nft"] = "# a stand-in egress rule set\n"
	for _, p := range []string{"agent", "socket-holder", "frame-stage", "engine"} {
		r.progs[p] = "stand-in " + p + "\n"
	}
	r.files["agent.conf"] = r.conf(nil)
	r.write(t)
	return r
}

// conf is the agent's configuration, with edit applied to its lines.
func (r *fxRoot) conf(edit func([]string) []string) string {
	l := []string{"sensor_id " + fxSensor, "sensor_version 0.1.0", "engine zeek 9.0.1",
		"interface 1 eth1 tap a", "interface 2 eth2 tap b", "decodes dnp3 modbus"}
	for _, s := range []string{"prp_window_ms 400", "prp_table_entries 4096", "sa_reply_timeout_ms 5000", "max_pending_dnp3 4096",
		"flow_idle_s 60", "buffer_bytes 2147483648", "buffer_sync_ms 1000", "ring_bytes 0"} {
		l = append(l, "setting "+s)
	}
	for _, s := range RedactionSlots {
		l = append(l, "redaction "+s+" on")
	}
	for _, p := range Programs {
		l = append(l, "program "+p+" "+filepath.Join(r.bin, p))
	}
	l = append(l, "file frames.conf", "file zeek/stream.zeek", "lists lists.txt", "egress egress.nft")
	if edit != nil {
		l = edit(l)
	}
	return strings.Join(l, "\n") + "\n"
}

func (r *fxRoot) write(t testing.TB) {
	t.Helper()
	for p, v := range r.files {
		writeFile(t, filepath.Join(r.root, filepath.FromSlash(p)), v)
	}
	for p, v := range r.progs {
		writeFile(t, filepath.Join(r.bin, p), v)
	}
}

// manifest reads the root's configuration and builds M.
func (r *fxRoot) manifest(t testing.TB) (*Config, []byte, error) {
	t.Helper()
	c, err := ReadConfigAt(r.root, "agent.conf")
	if err != nil {
		t.Fatal(err)
	}
	m, err := Manifest(c, r.root, "agent.conf", filepath.Join(r.bin, "agent"))
	return c, m, err
}

// M is CH-32's: program, file, setting and redaction lines, sorted by
// their bytes, each ended by a line feed; the agent's own program is the
// running executable's file (SL-T12's leg); the configuration file itself
// CH-53's lists and the egress rule set are file lines; config_digest is
// its SHA-256.
func TestManifest(t *testing.T) {
	r := newRoot(t)
	_, m, err := r.manifest(t)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"file agent.conf sha256:" + hexSum(r.files["agent.conf"]),
		"file egress.nft sha256:" + hexSum(r.files["egress.nft"]),
		"file frames.conf sha256:" + hexSum(r.files["frames.conf"]),
		"file lists.txt sha256:" + hexSum(r.files["lists.txt"]),
		"file zeek/stream.zeek sha256:" + hexSum(r.files["zeek/stream.zeek"]),
		"program agent sha256:" + hexSum(r.progs["agent"]),
		"program engine sha256:" + hexSum(r.progs["engine"]),
		"program frame-stage sha256:" + hexSum(r.progs["frame-stage"]),
		"program socket-holder sha256:" + hexSum(r.progs["socket-holder"]),
		"redaction ftp-pass on", "redaction http-basic on", "redaction http-cookie on", "redaction http-form-body on",
		"redaction http-set-cookie on", "redaction snmp-community on", "redaction telnet-password on",
		"setting buffer_bytes 2147483648", "setting buffer_sync_ms 1000", "setting flow_idle_s 60", "setting max_pending_dnp3 4096",
		"setting prp_table_entries 4096", "setting prp_window_ms 400", "setting ring_bytes 0", "setting sa_reply_timeout_ms 5000",
	}
	if got, w := string(m), strings.Join(want, "\n")+"\n"; got != w {
		t.Fatalf("M:\n%s\nwant:\n%s", got, w)
	}
	if d := Digest(m); d != "sha256:"+hexSum(string(m)) {
		t.Fatalf("digest %s", d)
	}
}

// The digest moves with each part M covers (SL-T12's digest legs, desk
// form): a configuration file edited, a redaction slot switched off (a
// test build's configuration), a setting, the agent's own executable
// (which holds the allow-list today: it is compiled in), and an engine
// script.
func TestManifestDigestMoves(t *testing.T) {
	r := newRoot(t)
	_, m0, err := r.manifest(t)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(r *fxRoot){
		"a configuration file": func(r *fxRoot) { r.files["frames.conf"] += "edited\n" },
		"telnet-password off": func(r *fxRoot) {
			r.files["agent.conf"] = strings.Replace(r.files["agent.conf"], "telnet-password on", "telnet-password off", 1)
		},
		"flow_idle_s 30": func(r *fxRoot) {
			r.files["agent.conf"] = strings.Replace(r.files["agent.conf"], "flow_idle_s 60", "flow_idle_s 30", 1)
		},
		"the agent's own file": func(r *fxRoot) { r.progs["agent"] += "patched\n" },
		"an engine script":     func(r *fxRoot) { r.files["zeek/stream.zeek"] += "redef x = 1;\n" },
		"the egress rule set":  func(r *fxRoot) { r.files["egress.nft"] += "edited\n" },
	} {
		r := newRoot(t)
		change(r)
		r.write(t)
		_, m, err := r.manifest(t)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if Digest(m) == Digest(m0) {
			t.Fatalf("%s: the digest did not move", name)
		}
	}
}

// Every configuration the agent refuses at its start, and the edges it
// takes.
func TestConfigRefusals(t *testing.T) {
	r := newRoot(t)
	drop := func(prefix string) func([]string) []string {
		return func(l []string) []string {
			var out []string
			for _, s := range l {
				if !strings.HasPrefix(s, prefix) {
					out = append(out, s)
				}
			}
			return out
		}
	}
	add := func(extra ...string) func([]string) []string {
		return func(l []string) []string { return append(l, extra...) }
	}
	swap := func(old, new string) func([]string) []string {
		return func(l []string) []string {
			for i, s := range l {
				l[i] = strings.Replace(s, old, new, 1)
			}
			return l
		}
	}
	long := strings.Repeat("a", 255)
	for name, c := range map[string]struct {
		edit func([]string) []string
		ok   bool
	}{
		"as built":                       {nil, true},
		"an unknown key":                 {add("ring on"), false},
		"a repeated line":                {add("file frames.conf"), false},
		"no sensor_id":                   {drop("sensor_id"), false},
		"a second sensor_id":             {add("sensor_id 6f0c2a7e-3b1d-4c8e-9a2f-6d4e8b1c7a90"), false},
		"an uppercase sensor_id":         {swap(fxSensor, strings.ToUpper(fxSensor)), false},
		"a setting missing":              {drop("setting ring_bytes"), false},
		"a setting not CH-32's":          {add("setting first_sight_budget 64"), false},
		"a setting with a zero lead":     {swap("flow_idle_s 60", "flow_idle_s 060"), false},
		"a redaction slot missing":       {drop("redaction ftp-pass"), false},
		"a redaction neither on nor off": {swap("ftp-pass on", "ftp-pass maybe"), false},
		"a redaction slot not CH-32's":   {add("redaction ssh-key on"), false},
		"a program missing":              {drop("program engine"), false},
		"a relative program":             {swap("program engine "+filepath.Join(r.bin, "engine"), "program engine bin/engine"), false},
		"a .. segment":                   {add("file zeek/../x"), false},
		"an absolute file":               {add("file /etc/x"), false},
		"a path of 255 octets":           {add("file " + long), true},
		"a path of 256 octets":           {add("file a" + long), false},
		"slot 0":                         {swap("interface 1 eth1", "interface 0 eth1"), false},
		"slot 01":                        {swap("interface 1 eth1", "interface 01 eth1"), false},
		"a slot twice":                   {swap("interface 2 eth2", "interface 1 eth2"), false},
		"an interface twice":             {swap("interface 2 eth2", "interface 2 eth1"), false},
		"an interface name of 16":        {swap("eth2 tap", "eth2abcdefghijkl tap"), false},
		"an interface name of 15":        {swap("eth2 tap", "eth2abcdefghijk tap"), true},
		"an attachment not C13's":        {swap("eth2 tap", "eth2 mirror"), false},
		"eight interfaces":               {add("interface 3 eth3 tap a", "interface 4 eth4 tap a", "interface 5 eth5 tap a", "interface 6 eth6 tap a", "interface 7 eth7 tap a", "interface 8 eth8 tap a"), true},
		"nine interfaces":                {add("interface 3 eth3 tap a", "interface 4 eth4 tap a", "interface 5 eth5 tap a", "interface 6 eth6 tap a", "interface 7 eth7 tap a", "interface 8 eth8 tap a", "interface 9 eth9 tap a"), false},
		"a decode twice":                 {swap("decodes dnp3 modbus", "decodes dnp3 dnp3"), false},
		"a second lists":                 {add("lists other.txt"), false},
		"no egress":                      {drop("egress"), false},
		"a second egress":                {add("egress other.nft"), false},
		"an egress out of form":          {swap("egress egress.nft", "egress /etc/egress.nft"), false},
	} {
		_, err := ReadConfig(strings.NewReader(r.conf(c.edit)))
		if (err == nil) != c.ok {
			t.Errorf("%s: %v, want accepted %v", name, err, c.ok)
		}
	}
}

// A file M names that cannot be read, or one path named twice, refuses
// the start.
func TestManifestRefusals(t *testing.T) {
	for name, edit := range map[string]func([]string) []string{
		"a file missing":   func(l []string) []string { return append(l, "file missing.txt") },
		"a path twice":     func(l []string) []string { return append(l, "file lists.txt") },
		"the config again": func(l []string) []string { return append(l, "file agent.conf") },
		"egress as a file": func(l []string) []string { return append(l, "file egress.nft") },
	} {
		r := newRoot(t)
		r.files["agent.conf"] = r.conf(edit)
		r.write(t)
		f, err := os.Open(filepath.Join(r.root, "agent.conf"))
		if err != nil {
			t.Fatal(err)
		}
		c, err := ReadConfig(f)
		f.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := Manifest(c, r.root, "agent.conf", filepath.Join(r.bin, "agent")); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	r := newRoot(t)
	if err := os.Remove(filepath.Join(r.bin, "agent")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.manifest(t); err == nil {
		t.Fatal("the agent's own file unreadable: accepted")
	}
}

// The configuration's coverage statement, with the digest of its M, makes
// a heartbeat the node's decoder accepts.
func TestConfigHeartbeat(t *testing.T) {
	r := newRoot(t)
	c, m, err := r.manifest(t)
	if err != nil {
		t.Fatal(err)
	}
	cov := c.Coverage("2026-11-07T08:00:00.000000000Z", Digest(m))
	run := NewRun(c.SensorID, fxRun, cov, c.Slots, newJoin(t))
	takeAll(t, run, batchOf(0, true)...)
	h, err := run.Heartbeat(1, fxAt, CheckOK, []string{"up", "up"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := netobs.DecodeFromSensorIn(b, netobs.SelfIdentifier()); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if h.Coverage.ConfigDigest != Digest(m) || h.Coverage.Settings.FlowIdleS != 60 || h.Coverage.Interfaces[1].LAN != "b" {
		t.Fatalf("coverage %+v", h.Coverage)
	}
}

// padded is the root's configuration with distinct file lines added
// until it is exactly n octets long.
func (r *fxRoot) padded(t *testing.T, n int) string {
	t.Helper()
	s := r.conf(nil)
	for i := 0; n-len(s) > 250; i++ {
		s += fmt.Sprintf("file p%05d/%s\n", i, strings.Repeat("a", 187)) // 200 octets
	}
	if k := n - len(s); k >= 7 {
		s += "file q" + strings.Repeat("a", k-7) + "\n"
	}
	if len(s) != n {
		t.Fatalf("padded to %d octets, want %d", len(s), n)
	}
	return s
}

// A configuration of MaxConfig octets is read whole; one octet more is
// refused, never cut (D6's N3 on #925).
func TestConfigSize(t *testing.T) {
	r := newRoot(t)
	c, err := ReadConfig(strings.NewReader(r.padded(t, MaxConfig)))
	if err != nil {
		t.Fatalf("%d octets: %v", MaxConfig, err)
	}
	if last := c.Files[len(c.Files)-1]; !strings.HasPrefix(last, "q") {
		t.Fatalf("%d octets: the last line read is file %s, not the last line", MaxConfig, last)
	}
	if _, err := ReadConfig(strings.NewReader(r.padded(t, MaxConfig+1))); !errors.Is(err, ErrConfigTooLong) {
		t.Fatalf("%d octets: %v, want ErrConfigTooLong", MaxConfig+1, err)
	}
}

// ReadConfigAt refuses a path outside CH-32's form before it opens it, so
// no line of a file it was not to read shows in its error (D3's N4 on
// #925).
func TestReadConfigAt(t *testing.T) {
	d := t.TempDir()
	writeFile(t, filepath.Join(d, "secret"), "topsecret line\n")
	if err := os.Mkdir(filepath.Join(d, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"../secret", filepath.ToSlash(filepath.Join(d, "secret"))} {
		_, err := ReadConfigAt(filepath.Join(d, "etc"), p)
		if err == nil || strings.Contains(err.Error(), "topsecret") || !strings.Contains(err.Error(), "CH-32's form") {
			t.Fatalf("%s: %v, want a refusal of the path alone", p, err)
		}
	}
	r := newRoot(t)
	if _, err := ReadConfigAt(r.root, "agent.conf"); err != nil {
		t.Fatalf("a path in form: %v", err)
	}
}
