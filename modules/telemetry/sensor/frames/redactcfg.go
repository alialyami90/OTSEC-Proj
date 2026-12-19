package frames

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// The bounds of the -redaction file's added lines.
const (
	MaxRedactPorts   = 64
	MaxRedactPrompts = 16
	MaxPromptLen     = 32
)

// ReadRedactionConfig reads the -redaction file, once, at the stage's start
// (D1's 7320822731 Q6 and 7321228210 Q2 item 4; C13 CH-32). Its lines are:
//
//	redaction <slot> on         each of RedactSlots, once
//	port <telnet|ftp|http> <tcp|udp> <n>
//	prompt <text>               a configured password prompt
//
// The reader is strict: a line not of these forms, a repeated line, a slot
// missing or named twice, a port outside 1 to 65535 or on SNMP's UDP ports,
// and a prompt that is not printable ASCII of 1 to 32 octets, are refused,
// and a TCP port line on 21, 23 or 80, which the stage reads already, and a
// second line for a port and transport already named (a line that reads
// port 23 as HTTP would turn the Telnet slot off; D6's B5 on #974), are
// refused, and the stage does not start. "redaction <slot> off" is refused by the
// site build, which has no switch to turn a slot off (SL-22, C13 CH-32 G-2);
// a test build reads it (redactcfg_off.go).
func ReadRedactionConfig(r io.Reader) (RedactConfig, error) {
	var c RedactConfig
	seen, slots, ports := map[string]bool{}, map[string]bool{}, map[uint32]bool{}
	sc := bufio.NewScanner(io.LimitReader(r, 64<<10))
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if seen[line] {
			return c, fmt.Errorf("frames: redaction line %d repeats a line", n)
		}
		seen[line] = true
		f := strings.Split(line, " ")
		switch {
		case len(f) == 3 && f[0] == "redaction":
			i := slices.Index(RedactSlots[:], f[1])
			if i < 0 || slots[f[1]] {
				return c, fmt.Errorf("frames: redaction line %d: %q is not a slot, or is named twice", n, f[1])
			}
			slots[f[1]] = true
			switch f[2] {
			case "on":
			case "off":
				if !c.setOff(i) {
					return c, fmt.Errorf("frames: redaction line %d: this build has no switch to turn %s off", n, f[1])
				}
			default:
				return c, fmt.Errorf("frames: redaction line %d: %q is not on or off", n, f[2])
			}
		case len(f) == 4 && f[0] == "port":
			p, err := readPort(f)
			if err != nil {
				return c, fmt.Errorf("frames: redaction line %d: %w", n, err)
			}
			if err := checkPort(p, ports); err != nil {
				return c, fmt.Errorf("frames: redaction line %d: %w", n, err)
			}
			if len(c.Ports) >= MaxRedactPorts {
				return c, fmt.Errorf("frames: more than %d port lines", MaxRedactPorts)
			}
			c.Ports = append(c.Ports, p)
		case f[0] == "prompt" && len(line) > len("prompt "):
			t := line[len("prompt "):]
			if len(t) > MaxPromptLen || t != strings.TrimSpace(t) || strings.ContainsFunc(t, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
				return c, fmt.Errorf("frames: redaction line %d: a prompt is 1 to %d printable octets, with no space at either end", n, MaxPromptLen)
			}
			if len(c.Prompts) >= MaxRedactPrompts {
				return c, fmt.Errorf("frames: more than %d prompt lines", MaxRedactPrompts)
			}
			c.Prompts = append(c.Prompts, t)
		default:
			return c, fmt.Errorf("frames: redaction line %d is not redaction, port or prompt", n)
		}
	}
	if err := sc.Err(); err != nil {
		return c, err
	}
	if len(slots) != len(RedactSlots) {
		return c, fmt.Errorf("frames: the redaction file names %d slots, want each of the %d once", len(slots), len(RedactSlots))
	}
	return c, nil
}

func readPort(f []string) (RedactPort, error) {
	var p RedactPort
	switch f[1] {
	case "telnet", "ftp", "http":
		p.Proto = f[1]
	default:
		return p, fmt.Errorf("%q is not telnet, ftp or http", f[1])
	}
	switch f[2] {
	case "tcp":
	case "udp":
		p.UDP = true
	default:
		return p, fmt.Errorf("%q is not tcp or udp", f[2])
	}
	n, err := strconv.ParseUint(f[3], 10, 16)
	if err != nil || n == 0 || f[3] != strconv.FormatUint(n, 10) {
		return p, fmt.Errorf("port %q", f[3])
	}
	if p.UDP && (n == 161 || n == 162) {
		return p, fmt.Errorf("UDP port %d is SNMP's", n)
	}
	p.Port = uint16(n)
	return p, nil
}

// checkPort refuses a TCP port that the stage reads already, and a port and
// transport that ports holds: a line that names one again would turn a
// default slot into another protocol's, which fails open (D6's B5 on #974).
// It records the port in ports.
func checkPort(p RedactPort, ports map[uint32]bool) error {
	if !p.UDP && (p.Port == 21 || p.Port == 23 || p.Port == 80) {
		return fmt.Errorf("TCP port %d is a default redaction port and is not named again", p.Port)
	}
	k := portKey(p.UDP, p.Port)
	if ports[k] {
		return fmt.Errorf("port %d is named twice for one transport", p.Port)
	}
	ports[k] = true
	return nil
}

// validate checks a configuration made in code, as the reader checks a
// file's.
func (c *RedactConfig) validate() error {
	if len(c.Ports) > MaxRedactPorts || len(c.Prompts) > MaxRedactPrompts {
		return fmt.Errorf("frames: more than %d ports or %d prompts in the redaction configuration", MaxRedactPorts, MaxRedactPrompts)
	}
	ports := map[uint32]bool{}
	for _, p := range c.Ports {
		if (p.Proto != "telnet" && p.Proto != "ftp" && p.Proto != "http") || p.Port == 0 || (p.UDP && (p.Port == 161 || p.Port == 162)) {
			return fmt.Errorf("frames: redaction port %+v", p)
		}
		if err := checkPort(p, ports); err != nil {
			return fmt.Errorf("frames: redaction port %+v: %w", p, err)
		}
	}
	for _, t := range c.Prompts {
		if t == "" || len(t) > MaxPromptLen {
			return fmt.Errorf("frames: redaction prompt %q", t)
		}
	}
	return nil
}
