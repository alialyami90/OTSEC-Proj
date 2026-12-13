package agent

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"otsec.local/otsec/contracts/netobs"
)

// Settings are CH-32's setting lines, in the manifest's closed list (C13
// 0.2 CH-32; 0.3 keeps the list closed).
var Settings = []string{"prp_window_ms", "prp_table_entries", "sa_reply_timeout_ms", "max_pending_dnp3",
	"flow_idle_s", "buffer_bytes", "buffer_sync_ms", "ring_bytes"}

// RedactionSlots are CH-32's redaction slots, closed.
var RedactionSlots = []string{"telnet-password", "ftp-pass", "snmp-community", "http-basic",
	"http-cookie", "http-set-cookie", "http-form-body"}

// Programs are the programs of SL-3 that the configuration names by path.
// The fourth, agent, is the running executable.
var Programs = []string{"socket-holder", "frame-stage", "engine"}

// Config is the agent's configuration: one file of lines "<key> <fields>"
// separated by single spaces, read once at the start (CH-32: each program
// reads its configuration only at its start). It is strict: an unknown
// key, a repeated line, a missing or repeated setting, redaction slot or
// program, no egress line, a field out of form, or a file longer than
// MaxConfig refuses the start.
//
//	sensor_id <uuid>
//	sensor_version <token>
//	engine <name> <version>
//	interface <slot> <name> <attachment> <lan>     1 to 8, slots 1 to 255
//	decodes [<token> ...]
//	setting <name> <decimal>                       each of Settings once
//	redaction <slot> on|off                        each of RedactionSlots once
//	program <name> <absolute path>                 each of Programs once
//	file <path>                                    a configuration file to hash
//	lists <path>                                   CH-53's lists file, at most once
//	egress <path>                                  the egress rule set (SL-26), once
//
// A path is relative to the configuration root, in CH-32's form. The
// egress rule set is named by its role, so that M always has its file
// line, the control CH-27 names for the rule the agent cannot read (W-6;
// D6's N4 on #925). The socket holder's call-filter profile has no file:
// it is compiled into the holder (modules/security/sensorconfine), so
// "program socket-holder" covers it.
type Config struct {
	SensorID      string
	SensorVersion string
	Engine        netobs.Engine
	Interfaces    []netobs.Interface
	Slots         []uint8 // Slots[i] is Interfaces[i]'s slot on pipe 3
	Decodes       []string
	Settings      map[string]uint64
	Redaction     map[string]bool // true for on
	Programs      map[string]string
	Files         []string
	Lists         string
	Egress        string
}

var (
	pathForm = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`)
	decForm  = regexp.MustCompile(`^(0|[1-9][0-9]{0,19})$`)
)

// checkPath applies CH-32's rule to a path relative to the root.
func checkPath(p string) error {
	if len(p) > 255 || !pathForm.MatchString(p) || slices.Contains(strings.Split(p, "/"), "..") {
		return fmt.Errorf("agent: path %q is not in CH-32's form", p)
	}
	return nil
}

// MaxConfig is the longest configuration the agent reads, in octets.
const MaxConfig = 64 << 10

// ErrConfigTooLong refuses a configuration longer than MaxConfig: it is
// never cut and read in part (D6's N3 on #925).
var ErrConfigTooLong = errors.New("agent: the configuration is longer than 64 KiB")

// ReadConfigAt reads the agent's configuration at path under root. The
// path is checked against CH-32's form before the file is opened, so a
// path outside it is refused with nothing read (D3's N4 on #925).
func ReadConfigAt(root, path string) (*Config, error) {
	if err := checkPath(path); err != nil {
		return nil, err
	}
	f, err := os.Open(filepath.Join(root, filepath.FromSlash(path)))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadConfig(f)
}

// ReadConfig reads the agent's configuration from r.
func ReadConfig(r io.Reader) (*Config, error) {
	c := &Config{Settings: map[string]uint64{}, Redaction: map[string]bool{}, Programs: map[string]string{}}
	seen, once := map[string]bool{}, map[string]bool{}
	all, err := io.ReadAll(io.LimitReader(r, MaxConfig+1))
	if err != nil {
		return nil, err
	}
	if len(all) > MaxConfig {
		return nil, ErrConfigTooLong
	}
	sc := bufio.NewScanner(bytes.NewReader(all))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if seen[line] {
			return nil, fmt.Errorf("agent: config line %d repeats a line", n)
		}
		seen[line] = true
		if err := c.line(strings.Split(line, " "), once); err != nil {
			return nil, fmt.Errorf("agent: config line %d: %w", n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for _, k := range []string{"sensor_id", "sensor_version", "engine", "decodes", "egress"} {
		if !once[k] {
			return nil, fmt.Errorf("agent: config has no %s line", k)
		}
	}
	if len(c.Interfaces) == 0 {
		return nil, errors.New("agent: config has no interface line")
	}
	for _, s := range Settings {
		if _, ok := c.Settings[s]; !ok {
			return nil, fmt.Errorf("agent: config has no setting %s", s)
		}
	}
	for _, s := range RedactionSlots {
		if _, ok := c.Redaction[s]; !ok {
			return nil, fmt.Errorf("agent: config has no redaction %s", s)
		}
	}
	for _, p := range Programs {
		if _, ok := c.Programs[p]; !ok {
			return nil, fmt.Errorf("agent: config has no program %s", p)
		}
	}
	return c, nil
}

func (c *Config) line(f []string, once map[string]bool) error {
	single := func(k string) error {
		if once[k] {
			return fmt.Errorf("a second %s line", k)
		}
		once[k] = true
		return nil
	}
	want := map[string]int{"sensor_id": 2, "sensor_version": 2, "engine": 3, "interface": 5, "setting": 3, "redaction": 3, "program": 3, "file": 2, "lists": 2, "egress": 2}
	if n, ok := want[f[0]]; ok && len(f) != n {
		return fmt.Errorf("%s takes %d fields", f[0], n-1)
	}
	switch f[0] {
	case "sensor_id":
		if !netobs.ValidUUID(f[1]) {
			return fmt.Errorf("%q is not a lowercase UUID", f[1])
		}
		c.SensorID = f[1]
		return single(f[0])
	case "sensor_version":
		if !netobs.ValidToken(f[1]) {
			return fmt.Errorf("%q is not a token", f[1])
		}
		c.SensorVersion = f[1]
		return single(f[0])
	case "engine":
		if !netobs.ValidToken(f[1]) || !netobs.ValidToken(f[2]) {
			return errors.New("the engine's name and version are tokens")
		}
		c.Engine = netobs.Engine{Name: f[1], Version: f[2]}
		return single(f[0])
	case "interface":
		slot, err := strconv.ParseUint(f[1], 10, 8)
		if err != nil || slot == 0 || !decForm.MatchString(f[1]) {
			return fmt.Errorf("slot %q is not 1 to 255", f[1])
		}
		if !netobs.ValidToken(f[2]) || len(f[2]) > netobs.MaxInterfaceName {
			return fmt.Errorf("interface name %q is not a token of at most %d octets", f[2], netobs.MaxInterfaceName)
		}
		if !slices.Contains([]string{"span", "tap", "unknown"}, f[3]) || !slices.Contains([]string{"a", "b", "single", "unknown"}, f[4]) {
			return fmt.Errorf("interface %s: attachment %q or lan %q out of C13's sets", f[2], f[3], f[4])
		}
		for i, in := range c.Interfaces {
			if in.Name == f[2] || c.Slots[i] == uint8(slot) {
				return fmt.Errorf("interface %s or slot %d named twice", f[2], slot)
			}
		}
		if len(c.Interfaces) == netobs.MaxInterfaces {
			return fmt.Errorf("more than %d interfaces", netobs.MaxInterfaces)
		}
		c.Interfaces = append(c.Interfaces, netobs.Interface{Name: f[2], Attachment: f[3], LAN: f[4]})
		c.Slots = append(c.Slots, uint8(slot))
		return nil
	case "decodes":
		for _, d := range f[1:] {
			if !netobs.ValidToken(d) || slices.Contains(c.Decodes, d) {
				return fmt.Errorf("decode %q is not a token named once", d)
			}
			c.Decodes = append(c.Decodes, d)
		}
		if c.Decodes == nil {
			c.Decodes = []string{}
		}
		return single(f[0])
	case "setting":
		if !slices.Contains(Settings, f[1]) {
			return fmt.Errorf("setting %q is not one of CH-32's", f[1])
		}
		v, err := strconv.ParseUint(f[2], 10, 64)
		if err != nil || !decForm.MatchString(f[2]) {
			return fmt.Errorf("setting %s: %q is not a decimal", f[1], f[2])
		}
		if _, ok := c.Settings[f[1]]; ok {
			return fmt.Errorf("setting %s twice", f[1])
		}
		c.Settings[f[1]] = v
		return nil
	case "redaction":
		if !slices.Contains(RedactionSlots, f[1]) || (f[2] != "on" && f[2] != "off") {
			return fmt.Errorf("redaction %q %q is not a slot of CH-32's, on or off", f[1], f[2])
		}
		if _, ok := c.Redaction[f[1]]; ok {
			return fmt.Errorf("redaction %s twice", f[1])
		}
		c.Redaction[f[1]] = f[2] == "on"
		return nil
	case "program":
		if !slices.Contains(Programs, f[1]) || !filepath.IsAbs(f[2]) {
			return fmt.Errorf("program %q at %q: one of %v, at an absolute path", f[1], f[2], Programs)
		}
		if _, ok := c.Programs[f[1]]; ok {
			return fmt.Errorf("program %s twice", f[1])
		}
		c.Programs[f[1]] = f[2]
		return nil
	case "file":
		if err := checkPath(f[1]); err != nil {
			return err
		}
		c.Files = append(c.Files, f[1])
		return nil
	case "lists":
		if err := checkPath(f[1]); err != nil {
			return err
		}
		c.Lists = f[1]
		return single(f[0])
	case "egress":
		if err := checkPath(f[1]); err != nil {
			return err
		}
		c.Egress = f[1]
		return single(f[0])
	}
	return fmt.Errorf("unknown key %q", f[0])
}

// Coverage is the run's coverage statement as far as the configuration
// gives it: Run.Heartbeat sets prp.lans_seen and degraded. vlans_seen,
// vlans_overflow and untagged_seen come from the engine's lines, which
// this code does not map yet (S4 part 2's PR 3), so they read empty.
func (c *Config) Coverage(since, digest string) netobs.Coverage {
	var cv netobs.Coverage
	cv.SensorVersion, cv.Engine, cv.Interfaces = c.SensorVersion, c.Engine, c.Interfaces
	cv.PRP = netobs.PRP{LANsSeen: []string{}, DuplicatesDiscarded: true}
	cv.HSR, cv.VLANsSeen, cv.Decodes, cv.Degraded = netobs.HSRNotDecoded, []int{}, c.Decodes, []string{}
	cv.Settings.SAReplyTimeoutMS = int(c.Settings["sa_reply_timeout_ms"])
	cv.Settings.MaxPendingDNP3 = int(c.Settings["max_pending_dnp3"])
	cv.Settings.FlowIdleS = int(c.Settings["flow_idle_s"])
	cv.Settings.PRPWindowMS = int(c.Settings["prp_window_ms"])
	cv.SinceUTC, cv.ConfigDigest = since, digest
	return cv
}

// hashFile is the hex SHA-256 of the file at path.
func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Manifest is M (C13 0.2 CH-32): UTF-8 lines, each ended by "\n", sorted
// by their bytes, with no duplicate. It hashes the files on disk at the
// run's start: agentExe as "program agent", each of c.Programs, and as
// "file" lines c's own file (self, relative to root), c.Files, c.Lists
// and c.Egress. A file that cannot be read, or a path named twice,
// refuses the start. On Linux the command passes /proc/self/exe as
// agentExe, the image that is running (D3's N1 on #925).
func Manifest(c *Config, root, self, agentExe string) ([]byte, error) {
	var lines []string
	progs := map[string]string{"agent": agentExe}
	for k, v := range c.Programs {
		progs[k] = v
	}
	for name, path := range progs {
		h, err := hashFile(path)
		if err != nil {
			return nil, fmt.Errorf("agent: program %s: %w", name, err)
		}
		lines = append(lines, "program "+name+" sha256:"+h)
	}
	files := append([]string{self}, c.Files...)
	if c.Lists != "" {
		files = append(files, c.Lists)
	}
	files = append(files, c.Egress)
	for i, p := range files {
		if err := checkPath(p); err != nil {
			return nil, err
		}
		if slices.Index(files, p) != i {
			return nil, fmt.Errorf("agent: file %s named twice", p)
		}
		h, err := hashFile(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			return nil, fmt.Errorf("agent: file %s: %w", p, err)
		}
		lines = append(lines, "file "+p+" sha256:"+h)
	}
	for _, s := range Settings {
		lines = append(lines, "setting "+s+" "+strconv.FormatUint(c.Settings[s], 10))
	}
	for _, s := range RedactionSlots {
		v := "off"
		if c.Redaction[s] {
			v = "on"
		}
		lines = append(lines, "redaction "+s+" "+v)
	}
	slices.Sort(lines)
	var b bytes.Buffer
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	return b.Bytes(), nil
}

// Digest is config_digest: "sha256:" and the hex SHA-256 of m.
func Digest(m []byte) string {
	h := sha256.Sum256(m)
	return "sha256:" + hex.EncodeToString(h[:])
}
