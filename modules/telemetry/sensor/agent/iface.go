package agent

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The values of interface_check (C13 0.2 CH-27).
const (
	CheckOK      = "ok"
	CheckBound   = "bound"
	CheckUnknown = "unknown"
)

// iffNoARP is Linux's IFF_NOARP in an interface's flags.
const iffNoARP = 0x80

// Host is where the agent reads the host's interface state: the roots of
// sysfs and procfs, and a call that counts an interface's addresses. The
// agent runs in the host's network namespace, with no capability, and
// reads through sysfs and rtnetlink (CH-27). LinuxHost is the host's; a
// test gives a tree of its own.
type Host struct {
	Sys, Proc string
	Addrs     func(name string) (int, error)
}

// LinuxHost reads /sys and /proc, and counts addresses through the
// kernel's address list (rtnetlink, which needs no capability).
var LinuxHost = Host{Sys: "/sys", Proc: "/proc", Addrs: kernelAddrs}

func kernelAddrs(name string) (int, error) {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return 0, err
	}
	a, err := ifi.Addrs()
	return len(a), err
}

// readUint reads a sysfs or procfs value: one number and a line feed.
// Anything else, an empty file included, is an error, never 0.
func readUint(path string, base int) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	s := strings.TrimSuffix(string(b), "\n")
	if base == 16 {
		s = strings.TrimPrefix(s, "0x")
	}
	return strconv.ParseUint(s, base, 64)
}

// verdict gathers CH-27's conditions: any that fails makes bound, and
// any that cannot be read makes unknown.
type verdict struct{ bound, unknown bool }

func (v *verdict) add(fails bool, err error) {
	if err != nil {
		v.unknown = true
		return
	}
	if fails {
		v.bound = true
	}
}

// Check is interface_check over the monitoring interfaces (CH-27): ok
// when, for every one, it has no IPv4 or IPv6 address, ARP is off and
// IPv6 is disabled on it, it has no master, and it is the lower device
// of no other interface, and the host forwards no IP traffic; bound when
// any of these fails; unknown when one cannot be read. Bound is given
// before unknown: a way to transmit that was read is reported even when
// another condition could not be.
func (h Host) Check(names []string) string {
	var v verdict
	ipv6, err := h.ipv6()
	v.add(false, err)
	for _, n := range names {
		if n == "" || n == "." || n == ".." || strings.Contains(n, "/") {
			v.add(false, errors.New("agent: not an interface name"))
			continue
		}
		dir := filepath.Join(h.Sys, "class", "net", n)
		a, err := h.Addrs(n)
		v.add(a > 0, err)
		fl, err := readUint(filepath.Join(dir, "flags"), 16)
		v.add(fl&iffNoARP == 0, err)
		if ipv6 {
			d, err := readUint(filepath.Join(h.Proc, "sys", "net", "ipv6", "conf", n, "disable_ipv6"), 10)
			v.add(d != 1, err)
		}
		_, err = os.Lstat(filepath.Join(dir, "master"))
		switch {
		case err == nil:
			v.add(true, nil)
		case !errors.Is(err, fs.ErrNotExist):
			v.add(false, err)
		}
		ents, err := os.ReadDir(dir)
		upper := false
		for _, e := range ents {
			upper = upper || strings.HasPrefix(e.Name(), "upper_")
		}
		v.add(upper, err)
	}
	f, err := readUint(filepath.Join(h.Proc, "sys", "net", "ipv4", "ip_forward"), 10)
	v.add(f != 0, err)
	if ipv6 {
		f, err := readUint(filepath.Join(h.Proc, "sys", "net", "ipv6", "conf", "all", "forwarding"), 10)
		v.add(f != 0, err)
	}
	switch {
	case v.bound:
		return CheckBound
	case v.unknown:
		return CheckUnknown
	}
	return CheckOK
}

// ipv6 reports whether the kernel has IPv6: a kernel without it has no
// /proc/sys/net/ipv6, and then no interface can have it on.
func (h Host) ipv6() (bool, error) {
	_, err := os.Stat(filepath.Join(h.Proc, "sys", "net", "ipv6"))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Carrier is an interface's link state for the heartbeat (CH-31): up or
// down from sysfs's carrier, down when that cannot be read and the
// interface's operstate is down (Linux refuses the read of carrier on an
// interface that is administratively down), and otherwise unknown.
func (h Host) Carrier(name string) string {
	dir := filepath.Join(h.Sys, "class", "net", name)
	switch c, err := readUint(filepath.Join(dir, "carrier"), 10); {
	case err == nil && c == 1:
		return "up"
	case err == nil && c == 0:
		return "down"
	case err == nil:
		return "unknown"
	}
	if b, err := os.ReadFile(filepath.Join(dir, "operstate")); err == nil && string(b) == "down\n" {
		return "down"
	}
	return "unknown"
}
