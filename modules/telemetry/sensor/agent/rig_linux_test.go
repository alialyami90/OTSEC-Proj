package agent

import (
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The agent's rig legs (brief P4-4-SB-S4 part 2, PR 4): C13 0.2's W-2,
// W-4 and W-6 on the hosted runner's kernel. They need root. Without
// OTSEC_AGENT_RIG=1 they skip; with OTSEC_AGENT_RIG_REQUIRED=1 a skip
// fails. TestRigInterfaceCheck runs in a network namespace of its own,
// under `ip netns exec`, which mounts that namespace's sysfs: it makes a
// veth pair there and changes only that namespace. TestRigW6EgressUnread
// asks the kernel for nf_tables' tables and changes nothing. No frame is
// sent anywhere, and no real NIC is touched. Evidence class: CI-Linux,
// `simulated`.

func rigOn(t *testing.T) {
	t.Helper()
	why := ""
	switch {
	case os.Getenv("OTSEC_AGENT_RIG") != "1":
		why = "OTSEC_AGENT_RIG is not 1"
	case os.Geteuid() != 0:
		why = "the rig needs root"
	}
	if why != "" {
		if os.Getenv("OTSEC_AGENT_RIG_REQUIRED") == "1" {
			t.Fatalf("required rig leg cannot run: %s", why)
		}
		t.Skip(why)
	}
}

func sh(t *testing.T, args ...string) {
	t.Helper()
	if b, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, b)
	}
}

func sysctl(t *testing.T, path, v string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join("/proc/sys/net", path), []byte(v), 0o644); err != nil {
		t.Fatal(err)
	}
}

// W-2 and W-4 (CH-27), and CH-31's carrier: an address, ARP on, IPv6 on,
// a bridge master, a VLAN sub-interface with an address, a macvlan, and
// forwarding (ip_forward, all, and one interface's switch) each read
// bound, and ok once restored; an attribute made unreadable reads
// unknown; the carrier follows the peer's link; and the check run as uid
// 65534 with no capability reads ok, then bound. Its controls, in the
// workflow: a check with the master and upper-device conditions removed;
// one that reads only conf/all's forwarding switch; and a child that
// cannot read procfs. Each must fail here.
func TestRigInterfaceCheck(t *testing.T) {
	rigOn(t)
	if _, err := os.Stat("/sys/class/net/eth0"); err == nil {
		t.Fatal("eth0 is in this namespace's sysfs: run the leg under ip netns exec")
	}
	h, names := LinuxHost, []string{"mon0"}
	sh(t, "ip", "link", "add", "mon0", "type", "veth", "peer", "name", "peer0")
	t.Cleanup(func() { exec.Command("ip", "link", "del", "mon0").Run() })
	sysctl(t, "ipv6/conf/mon0/disable_ipv6", "1")
	sysctl(t, "ipv4/ip_forward", "0")
	sysctl(t, "ipv6/conf/all/forwarding", "0")
	sh(t, "ip", "link", "set", "mon0", "arp", "off", "up")
	sh(t, "ip", "link", "set", "peer0", "up")
	want := func(what, check, carrier string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			c, k := h.Check(names), h.Carrier("mon0")
			if c == check && (carrier == "" || k == carrier) {
				t.Logf("%s: interface_check %s, carrier %s", what, c, k)
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: interface_check %s, carrier %s; want %s, %s", what, c, k, check, carrier)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	want("as set up", CheckOK, "up")
	// D3's N3 on #925: the same check as the agent's user, uid 65534 with
	// no capability, reads ok as set up and bound with an address. Its
	// control (OTSEC_W2_CHILD_CONTROL=1) gives the child a procfs root it
	// cannot read, so the child reads unknown and this leg must fail.
	childCheck(t, "as set up", CheckOK)
	sh(t, "ip", "addr", "add", "192.0.2.1/32", "dev", "mon0")
	childCheck(t, "an IPv4 address", CheckBound)
	sh(t, "ip", "addr", "del", "192.0.2.1/32", "dev", "mon0")
	for _, c := range []struct {
		name          string
		apply, revert [][]string
	}{
		{"an IPv4 address", [][]string{{"ip", "addr", "add", "192.0.2.1/32", "dev", "mon0"}}, [][]string{{"ip", "addr", "del", "192.0.2.1/32", "dev", "mon0"}}},
		{"ARP on", [][]string{{"ip", "link", "set", "mon0", "arp", "on"}}, [][]string{{"ip", "link", "set", "mon0", "arp", "off"}}},
		{"a bridge master", [][]string{{"ip", "link", "add", "br0", "type", "bridge"}, {"ip", "link", "set", "mon0", "master", "br0"}},
			[][]string{{"ip", "link", "set", "mon0", "nomaster"}, {"ip", "link", "del", "br0"}}},
		{"a VLAN sub-interface with an address", [][]string{{"ip", "link", "add", "link", "mon0", "name", "mon0.5", "type", "vlan", "id", "5"}, {"ip", "addr", "add", "192.0.2.2/32", "dev", "mon0.5"}},
			[][]string{{"ip", "link", "del", "mon0.5"}}},
		{"a macvlan", [][]string{{"ip", "link", "add", "link", "mon0", "name", "mv0", "type", "macvlan"}}, [][]string{{"ip", "link", "del", "mv0"}}},
	} {
		for _, a := range c.apply {
			sh(t, a...)
		}
		want(c.name, CheckBound, "")
		for _, a := range c.revert {
			sh(t, a...)
		}
		want(c.name+", restored", CheckOK, "")
	}
	// D2's B1 on #925: a forwarding switch of one interface, peer0, which
	// is not monitored, set to 1 with ip_forward and all 0. Where the
	// kernel has IPv6's force_forwarding, it is set too. Only the switch is
	// read: no frame is forwarded here, so its effect is not measured.
	sysctls := []struct{ name, path string }{
		{"IPv6 on", "ipv6/conf/mon0/disable_ipv6"},
		{"IPv4 forwarding", "ipv4/ip_forward"},
		{"IPv6 forwarding", "ipv6/conf/all/forwarding"},
		{"IPv4 forwarding on peer0", "ipv4/conf/peer0/forwarding"},
		{"IPv6 forwarding on peer0", "ipv6/conf/peer0/forwarding"},
	}
	if _, err := os.Stat("/proc/sys/net/ipv6/conf/peer0/force_forwarding"); err == nil {
		sysctls = append(sysctls, struct{ name, path string }{"IPv6 force_forwarding on peer0", "ipv6/conf/peer0/force_forwarding"})
	} else {
		t.Logf("this kernel has no ipv6/conf/peer0/force_forwarding: %v", err)
	}
	for _, c := range sysctls {
		on, off := "0", "1"
		if c.path != "ipv6/conf/mon0/disable_ipv6" {
			on, off = "1", "0"
		}
		sysctl(t, c.path, on)
		want(c.name, CheckBound, "")
		sysctl(t, c.path, off)
		want(c.name+", restored", CheckOK, "")
	}
	// W-4: flags made unreadable, by an empty file mounted over it in
	// this namespace's own mounts.
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	sh(t, "mount", "--bind", empty, "/sys/class/net/mon0/flags")
	want("flags unreadable", CheckUnknown, "")
	sh(t, "umount", "/sys/class/net/mon0/flags")
	want("flags readable again", CheckOK, "")
	if got := h.Check([]string{"mon0", "nosuch0"}); got != CheckUnknown {
		t.Fatalf("an interface that does not exist: %s, want unknown", got)
	}
	sh(t, "ip", "link", "set", "peer0", "down")
	want("the peer down", CheckOK, "down")
	sh(t, "ip", "link", "set", "peer0", "up")
	want("the peer up", CheckOK, "up")
}

// asNobody runs this test binary's test as uid and gid 65534, with its
// groups cleared and, unless caps names some, no capability, with env as
// its whole environment, and returns what it printed. The binary is
// copied where that user can run it.
func asNobody(t *testing.T, test string, env []string, caps []uintptr) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "otsec-nobody-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "agent.test")
	if err := os.WriteFile(bin, b, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-test.run", "^"+test+"$", "-test.count", "1")
	cmd.Env, cmd.Dir = env, dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}, AmbientCaps: caps}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the child: %v\n%s", err, out)
	}
	return string(out)
}

// TestRigCheckChild is TestRigInterfaceCheck's child, run as the agent's
// user: it prints its effective capabilities and what interface_check
// reads for mon0.
func TestRigCheckChild(t *testing.T) {
	if os.Getenv("OTSEC_CHECK_CHILD") != "1" {
		t.Skip("run only as TestRigInterfaceCheck's child")
	}
	h := LinuxHost
	if p := os.Getenv("OTSEC_CHECK_CHILD_PROC"); p != "" {
		h.Proc = p
	}
	st, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(st), "\n") {
		if strings.HasPrefix(l, "CapEff:") {
			os.Stdout.WriteString("CHECK-CHILD " + strings.Join(strings.Fields(l), " ") + "\n")
		}
	}
	os.Stdout.WriteString("CHECK-CHILD check " + h.Check([]string{"mon0"}) + "\n")
}

// childCheck runs TestRigCheckChild as uid 65534 and fails unless it has
// no effective capability and reads want.
func childCheck(t *testing.T, what, want string) {
	t.Helper()
	env := []string{"OTSEC_CHECK_CHILD=1"}
	if os.Getenv("OTSEC_W2_CHILD_CONTROL") == "1" {
		env = append(env, "OTSEC_CHECK_CHILD_PROC="+t.TempDir()) // 0700, root's
	}
	out := asNobody(t, "TestRigCheckChild", env, nil)
	t.Logf("the check as uid 65534, %s: %s", what, strings.TrimSpace(out))
	if !strings.Contains(out, "CHECK-CHILD CapEff: 0000000000000000\n") {
		t.Fatalf("the child as uid 65534, %s, holds a capability:\n%s", what, out)
	}
	if !strings.Contains(out, "CHECK-CHILD check "+want+"\n") {
		t.Fatalf("the check as uid 65534 with no capability, %s: not %s\n%s", what, want, out)
	}
}

// nftRead asks the kernel for nf_tables' tables over netfilter's netlink,
// as `nft list tables` does, and returns the error the request got: nil
// when it was answered.
func nftRead() error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_NETFILTER)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	const nfnlSubsysNFTables, nftMsgGetTable = 10, 1
	msg := make([]byte, unix.NLMSG_HDRLEN+4) // nlmsghdr, then nfgenmsg: family AF_UNSPEC, version 0, res_id 0
	binary.NativeEndian.PutUint32(msg[0:], uint32(len(msg)))
	binary.NativeEndian.PutUint16(msg[4:], nfnlSubsysNFTables<<8|nftMsgGetTable)
	binary.NativeEndian.PutUint16(msg[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(msg[8:], 1)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}
	buf := make([]byte, 1<<16)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return err
	}
	if n < unix.NLMSG_HDRLEN+4 {
		return io.ErrUnexpectedEOF
	}
	if binary.NativeEndian.Uint16(buf[4:]) == unix.NLMSG_ERROR {
		if e := int32(binary.NativeEndian.Uint32(buf[unix.NLMSG_HDRLEN:])); e != 0 {
			return syscall.Errno(-e)
		}
	}
	return nil
}

// TestRigW6Child is TestRigW6EgressUnread's child, run as the agent's user: it
// prints what its read of nf_tables got.
func TestRigW6Child(t *testing.T) {
	if os.Getenv("OTSEC_W6_CHILD") != "1" {
		t.Skip("run only as TestRigW6EgressUnread's child")
	}
	err := nftRead()
	if err == nil {
		os.Stdout.WriteString("W6-CHILD read\n")
		return
	}
	os.Stdout.WriteString("W6-CHILD " + err.Error() + "\n")
}

// W-6 (CH-27): whether the link agent, with no capability, can read that
// the egress rule is loaded. Root's read of nf_tables is answered (the
// probe works); the same read as an unprivileged user with no capability,
// as SL-3 runs the agent, is refused with EPERM. So the agent cannot read
// it, and no heartbeat carries egress_check (TestHeartbeatAccepted), the
// visibility limit CH-27 states. Its control, in the workflow, runs the
// child with CAP_NET_ADMIN (OTSEC_W6_CONTROL=1): its read is answered, and
// this leg must fail.
func TestRigW6EgressUnread(t *testing.T) {
	rigOn(t)
	if err := nftRead(); err != nil {
		t.Fatalf("root's read of nf_tables: %v; the probe does not work", err)
	}
	var caps []uintptr
	if os.Getenv("OTSEC_W6_CONTROL") == "1" {
		caps = []uintptr{unix.CAP_NET_ADMIN}
	}
	out := asNobody(t, "TestRigW6Child", []string{"OTSEC_W6_CHILD=1"}, caps)
	t.Logf("the child, as uid 65534: %s", strings.TrimSpace(out))
	if !strings.Contains(out, "W6-CHILD "+unix.EPERM.Error()+"\n") {
		t.Fatalf("an unprivileged user's read of nf_tables was not refused with EPERM: the agent could read the egress rule, and CH-27's visibility limit does not hold as stated\n%s", out)
	}
}
