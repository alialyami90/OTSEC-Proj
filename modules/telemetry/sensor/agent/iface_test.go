package agent

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// CH-27's interface_check on a test's own sysfs and procfs tree (desk;
// the rig's leg on a kernel is TestRigInterfaceCheck). Each condition
// that fails gives bound; each that cannot be read gives unknown; bound
// is given before unknown.
func TestCheck(t *testing.T) {
	names := []string{"eth1", "eth2"}
	if got := fakeHost(t).Check(names); got != CheckOK {
		t.Fatalf("every condition holds: %s, want ok", got)
	}
	type edit func(t *testing.T, h *Host)
	file := func(p, v string) edit {
		return func(t *testing.T, h *Host) {
			writeFile(t, filepath.Join(filepath.Dir(h.Sys), filepath.FromSlash(p)), v)
		}
	}
	gone := func(p string) edit {
		return func(t *testing.T, h *Host) {
			if err := os.RemoveAll(filepath.Join(filepath.Dir(h.Sys), filepath.FromSlash(p))); err != nil {
				t.Fatal(err)
			}
		}
	}
	addrs := func(n int, err error) edit {
		return func(t *testing.T, h *Host) {
			h.Addrs = func(name string) (int, error) {
				if name == "eth2" {
					return n, err
				}
				return 0, nil
			}
		}
	}
	for _, c := range []struct {
		name  string
		want  string
		edits []edit
	}{
		{"an address", CheckBound, []edit{addrs(1, nil)}},
		{"ARP on", CheckBound, []edit{file("sys/class/net/eth2/flags", "0x1003\n")}},
		{"IPv6 on", CheckBound, []edit{file("proc/sys/net/ipv6/conf/eth2/disable_ipv6", "0\n")}},
		{"a master", CheckBound, []edit{file("sys/class/net/eth2/master", "")}},
		{"an upper device", CheckBound, []edit{file("sys/class/net/eth2/upper_eth2.5", "")}},
		{"IPv4 forwarding", CheckBound, []edit{file("proc/sys/net/ipv4/ip_forward", "1\n")}},
		{"IPv6 forwarding", CheckBound, []edit{file("proc/sys/net/ipv6/conf/all/forwarding", "1\n")}},
		{"IPv4 forwarding on lo only", CheckBound, []edit{file("proc/sys/net/ipv4/conf/lo/forwarding", "1\n")}},
		{"IPv4 forwarding by default", CheckBound, []edit{file("proc/sys/net/ipv4/conf/default/forwarding", "1\n")}},
		{"IPv6 forwarding on eth1 only", CheckBound, []edit{file("proc/sys/net/ipv6/conf/eth1/forwarding", "1\n")}},
		{"IPv6 force_forwarding", CheckBound, []edit{file("proc/sys/net/ipv6/conf/lo/force_forwarding", "1\n")}},
		{"IPv6 force_forwarding 0", CheckOK, []edit{file("proc/sys/net/ipv6/conf/lo/force_forwarding", "0\n")}},
		{"an interface's forwarding empty", CheckUnknown, []edit{file("proc/sys/net/ipv4/conf/eth1/forwarding", "")}},
		{"force_forwarding empty", CheckUnknown, []edit{file("proc/sys/net/ipv6/conf/lo/force_forwarding", "")}},
		{"no ipv4/conf/all", CheckUnknown, []edit{gone("proc/sys/net/ipv4/conf/all")}},
		{"no ipv4/conf", CheckUnknown, []edit{gone("proc/sys/net/ipv4/conf")}},
		{"addresses unreadable", CheckUnknown, []edit{addrs(0, errors.New("no"))}},
		{"flags empty", CheckUnknown, []edit{file("sys/class/net/eth2/flags", "")}},
		{"flags not a number", CheckUnknown, []edit{file("sys/class/net/eth2/flags", "up\n")}},
		{"disable_ipv6 missing", CheckUnknown, []edit{gone("proc/sys/net/ipv6/conf/eth2")}},
		{"the interface missing", CheckUnknown, []edit{gone("sys/class/net/eth2")}},
		{"ip_forward missing", CheckUnknown, []edit{gone("proc/sys/net/ipv4/ip_forward")}},
		{"bound before unknown", CheckBound, []edit{file("sys/class/net/eth1/master", ""), file("sys/class/net/eth2/flags", "")}},
		{"no IPv6 in the kernel", CheckOK, []edit{gone("proc/sys/net/ipv6")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := fakeHost(t)
			for _, e := range c.edits {
				e(t, &h)
			}
			if got := h.Check(names); got != c.want {
				t.Fatalf("%s, want %s", got, c.want)
			}
		})
	}
	for _, n := range []string{"", ".", "..", "../eth1"} {
		if got := fakeHost(t).Check([]string{n}); got != CheckUnknown {
			t.Fatalf("name %q: %s, want unknown", n, got)
		}
	}
}

// CH-31's carrier: up or down from carrier; down from operstate when
// carrier cannot be read; otherwise unknown.
func TestCarrier(t *testing.T) {
	for _, c := range []struct {
		carrier, operstate string // "" removes the file
		want               string
	}{
		{"1\n", "up\n", "up"},
		{"0\n", "up\n", "down"},
		{"", "down\n", "down"},
		{"", "up\n", "unknown"},
		{"", "", "unknown"},
		{"2\n", "up\n", "unknown"},
	} {
		h := fakeHost(t)
		dir := filepath.Join(h.Sys, "class", "net", "eth1")
		for f, v := range map[string]string{"carrier": c.carrier, "operstate": c.operstate} {
			if v == "" {
				if err := os.Remove(filepath.Join(dir, f)); err != nil {
					t.Fatal(err)
				}
				continue
			}
			writeFile(t, filepath.Join(dir, f), v)
		}
		if got := h.Carrier("eth1"); got != c.want {
			t.Fatalf("carrier %q, operstate %q: %s, want %s", c.carrier, c.operstate, got, c.want)
		}
	}
}
