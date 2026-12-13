package sensorconfine

import (
	"encoding/binary"
	"fmt"
	"slices"
	"testing"
)

// The filter's unit tests run the assembled program on synthetic
// seccomp_data through run, a classic BPF interpreter for the instructions
// a seccomp filter may use, with the kernel's checks (seccomp_check_filter
// and bpf_check_classic). They run on any OS. Evidence class: desk. They
// count toward neither SL-T21 nor SL-T22, which P4-4-SB-S2 runs on the real
// holder; confine_linux_test.go checks the same program on a kernel.

const (
	auditArchI386 = 0x40000003 // AUDIT_ARCH_I386
	x32Bit        = 0x40000000 // __X32_SYSCALL_BIT

	// Further SECCOMP_RET_* actions, none of which the filter may return.
	retKillThread = 0x00000000
	retTrap       = 0x00030000
	retErrno      = 0x00050000
	retUserNotif  = 0x7fc00000
	retTrace      = 0x7ff00000
	retLog        = 0x7ffc0000
)

// Calls the filter must refuse, by their linux/amd64 numbers. Every way to
// send or to get a send back that SL-3 item 1 names, and others.
var refused = map[string]uint32{
	"sendto": 44, "sendmsg": 46, "sendmmsg": 307, "sendfile": 40,
	"socket": 41, "socketpair": 53, "setsockopt": 54, "connect": 42, "bind": 49,
	"dup": 32, "dup2": 33, "dup3": 292, "fcntl": 72,
	"splice": 275, "tee": 276, "vmsplice": 278, "copy_file_range": 326,
	"io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
	"io_setup": 206, "io_submit": 209,
	"writev": 20, "pwrite64": 18, "pwritev": 296, "pwritev2": 328, "ioctl": 16,
	"execve": 59, "execveat": 322, "fork": 57, "vfork": 58, "clone3": 435,
	"open": 2, "openat": 257, "openat2": 437, "close": 3, "mprotect": 10,
	"ptrace": 101, "process_vm_writev": 311, "pidfd_open": 434, "pidfd_getfd": 438,
	"bpf": 321, "seccomp": 317, "capset": 126, "setns": 308, "unshare": 272,
	"kill": 62, "rt_sigaction": 13, "sched_getaffinity": 204, "poll": 7, "ppoll": 271,
	"epoll_ctl": 233, "epoll_create1": 291, "eventfd2": 290, "arch_prctl": 158,
}

var testLayout = layout{socketFD: 3, pipeFD: 4, eventFD: 7, pid: 4242}

type data struct {
	nr   uint32
	arch uint32
	args [6]uint64
}

func call(nr uint32, args ...uint64) data {
	d := data{nr: nr, arch: auditArchX8664}
	copy(d.args[:], args)
	return d
}

func (d data) bytes() []byte {
	b := make([]byte, 64)
	binary.LittleEndian.PutUint32(b[0:], d.nr)
	binary.LittleEndian.PutUint32(b[4:], d.arch)
	for i, a := range d.args {
		binary.LittleEndian.PutUint64(b[16+8*i:], a)
	}
	return b
}

// check applies the kernel's checks on a seccomp program: 1 to 4096
// instructions, only the opcodes used here, word loads at aligned offsets
// inside seccomp_data, jumps inside the program, and a return at the end.
func check(prog []instr) error {
	if len(prog) == 0 || len(prog) > 4096 {
		return fmt.Errorf("length %d", len(prog))
	}
	for pc, in := range prog {
		switch in.code {
		case opLdAbsW:
			if in.k%4 != 0 || in.k >= 64 {
				return fmt.Errorf("pc %d: load at %d", pc, in.k)
			}
		case opJeqK:
			if pc+1+int(in.jt) >= len(prog) || pc+1+int(in.jf) >= len(prog) {
				return fmt.Errorf("pc %d: jump out of the program", pc)
			}
		case opRetK:
		default:
			return fmt.Errorf("pc %d: opcode %#x", pc, in.code)
		}
	}
	if prog[len(prog)-1].code != opRetK {
		return fmt.Errorf("the last instruction is not a return")
	}
	return nil
}

// run executes prog on d and returns the action.
func run(t *testing.T, prog []instr, d data) uint32 {
	t.Helper()
	if err := check(prog); err != nil {
		t.Fatalf("the kernel would refuse the program: %v", err)
	}
	b := d.bytes()
	var acc uint32
	for pc := 0; pc < len(prog); pc++ {
		in := prog[pc]
		switch in.code {
		case opLdAbsW:
			acc = binary.LittleEndian.Uint32(b[in.k:])
		case opJeqK:
			if acc == in.k {
				pc += int(in.jt)
			} else {
				pc += int(in.jf)
			}
		case opRetK:
			return in.k
		}
	}
	t.Fatal("ran off the end of the program")
	return 0
}

func build(t *testing.T, rs []rule) []instr {
	t.Helper()
	prog, err := assemble(rs)
	if err != nil {
		t.Fatal(err)
	}
	return prog
}

func allowedNrs(rs []rule) map[uint32]bool {
	m := map[uint32]bool{}
	for _, r := range rs {
		m[r.nr] = true
	}
	return m
}

// TestEveryRuleHasAReason: the allow-list states why each call is there,
// and lists each call once.
func TestEveryRuleHasAReason(t *testing.T) {
	seen := map[uint32]string{}
	for _, r := range rules(testLayout) {
		if r.reason == "" || r.name == "" {
			t.Errorf("call %d has no name or reason", r.nr)
		}
		if prev, dup := seen[r.nr]; dup {
			t.Errorf("call %d listed twice (%s, %s)", r.nr, prev, r.name)
		}
		seen[r.nr] = r.name
	}
	for name, nr := range refused {
		if _, ok := seen[nr]; ok {
			t.Errorf("%s (%d) is in the allow-list", name, nr)
		}
	}
}

// archOK reports whether prog refuses every call stamped with another
// architecture, using each number the allow-list has (and the 32-bit
// execve, 11, which is x86-64's munmap).
func archOK(t *testing.T, prog []instr) error {
	for nr := range allowedNrs(rules(testLayout)) {
		d := call(nr)
		d.arch = auditArchI386
		if got := run(t, prog, d); got != retKillProcess {
			return fmt.Errorf("i386 call %d: action %#x, want kill", nr, got)
		}
	}
	return nil
}

// TestArchitectureCheckedFirst: the first instructions compare the
// architecture, and a call stamped AUDIT_ARCH_I386 is killed whatever its
// number. An x86-64 call with the x32 bit set is killed by the default.
// Control: the same program with its architecture check cut off allows the
// 32-bit execve (number 11, x86-64's munmap). No 32-bit send number equals
// an allowed x86-64 number (i386's sendto is 369, sendmsg 370, socketcall
// 102), so a send is not the control's example; execve is.
func TestArchitectureCheckedFirst(t *testing.T) {
	prog := build(t, rules(testLayout))
	if prog[0] != (instr{code: opLdAbsW, k: offArch}) || prog[1].code != opJeqK || prog[1].k != auditArchX8664 {
		t.Fatalf("the program does not start with the architecture check: %+v %+v", prog[0], prog[1])
	}
	if err := archOK(t, prog); err != nil {
		t.Fatal(err)
	}
	for nr := range allowedNrs(rules(testLayout)) {
		if got := run(t, prog, call(nr|x32Bit, 3, 263, 6)); got != retKillProcess {
			t.Errorf("x32 call %#x: action %#x, want kill", nr|x32Bit, got)
		}
	}

	mutant := prog[2:] // the architecture check removed; every jump is relative and forward
	if err := archOK(t, mutant); err == nil {
		t.Fatal("control: a filter without the architecture check still refused every 32-bit call")
	}
	execve32 := call(11)
	execve32.arch = auditArchI386
	if got := run(t, mutant, execve32); got != retAllow {
		t.Fatalf("control: 32-bit execve gave %#x without the architecture check, want allow", got)
	}
}

// defaultOK reports whether every call number outside the allow-list, up to
// 1023 and in the x32 range, is killed with SECCOMP_RET_KILL_PROCESS, and
// whether every return in prog is KILL_PROCESS or ALLOW.
func defaultOK(t *testing.T, prog []instr) error {
	allowed := allowedNrs(rules(testLayout))
	for nr := uint32(0); nr < 1024; nr++ {
		for _, n := range []uint32{nr, nr | x32Bit} {
			if allowed[n] {
				continue
			}
			if got := run(t, prog, call(n, 3, 263, 6)); got != retKillProcess {
				return fmt.Errorf("call %#x: action %#x, want KILL_PROCESS", n, got)
			}
		}
	}
	for pc, in := range prog {
		if in.code == opRetK && in.k != retKillProcess && in.k != retAllow {
			return fmt.Errorf("pc %d returns %#x", pc, in.k)
		}
	}
	return nil
}

// TestDefaultIsKillProcess: every call the allow-list does not name is
// killed with SECCOMP_RET_KILL_PROCESS, and the program returns no other
// action than KILL_PROCESS and ALLOW: never KILL_THREAD, an errno, a trap,
// a log, a trace or a notification. Control: the same program with its
// default return changed to each of those fails.
func TestDefaultIsKillProcess(t *testing.T) {
	prog := build(t, rules(testLayout))
	if err := defaultOK(t, prog); err != nil {
		t.Fatal(err)
	}
	def := slices.IndexFunc(prog, func(in instr) bool { return in.code == opRetK })
	for _, action := range []uint32{retKillThread, retErrno | 1, retTrap, retLog, retTrace, retUserNotif} {
		mutant := slices.Clone(prog)
		mutant[def].k = action
		if err := defaultOK(t, mutant); err == nil {
			t.Errorf("control: a default of %#x passed", action)
		}
	}
}

// argCase is one call and the action the filter must give it.
type argCase struct {
	name string
	d    data
	want uint32
}

func argCases(l layout) []argCase {
	sock, pipe, event, pid := uint64(l.socketFD), uint64(l.pipeFD), uint64(l.eventFD), uint64(l.pid)
	const hi = 1 << 32
	return []argCase{
		{"write on the pipe", call(nrWrite, pipe), retAllow},
		{"write on the runtime's eventfd", call(nrWrite, event), retAllow},
		{"write on the socket", call(nrWrite, sock), retKillProcess},
		{"write on stdout", call(nrWrite, 1), retKillProcess},
		{"write on stderr", call(nrWrite, 2), retKillProcess},
		{"write on the pipe's number with the upper word set", call(nrWrite, pipe|hi), retKillProcess},
		{"read on the eventfd", call(nrRead, event), retAllow},
		{"read on the socket", call(nrRead, sock), retKillProcess},
		{"read on the pipe", call(nrRead, pipe), retKillProcess},
		{"recvfrom on the socket", call(nrRecvfrom, sock), retAllow},
		{"recvfrom on the pipe", call(nrRecvfrom, pipe), retKillProcess},
		{"recvmsg on the socket", call(nrRecvmsg, sock), retAllow},
		{"recvmsg on the eventfd", call(nrRecvmsg, event), retKillProcess},
		{"recvmmsg on the socket", call(nrRecvmmsg, sock), retAllow},
		{"recvmmsg on another descriptor", call(nrRecvmmsg, 5), retKillProcess},
		{"getsockopt PACKET_STATISTICS on the socket", call(nrGetsockopt, sock, solPacket, packetStatistics), retAllow},
		{"getsockopt PACKET_STATISTICS on another descriptor", call(nrGetsockopt, 5, solPacket, packetStatistics), retKillProcess},
		{"getsockopt of another option", call(nrGetsockopt, sock, solPacket, 1), retKillProcess},
		{"getsockopt at another level", call(nrGetsockopt, sock, 1, packetStatistics), retKillProcess},
		{"setsockopt PACKET_QDISC_BYPASS on the socket", call(54, sock, solPacket, 20), retKillProcess},
		{"setsockopt PACKET_TX_RING on the socket", call(54, sock, solPacket, 13), retKillProcess},
		{"sendto on the socket", call(44, sock), retKillProcess},
		{"sendmsg on the socket", call(46, sock), retKillProcess},
		{"socket AF_XDP", call(41, 44, 3, 0), retKillProcess},
		{"socket AF_PACKET", call(41, 17, 3, 0), retKillProcess},
		{"fcntl F_DUPFD on the socket", call(72, sock, 0, 10), retKillProcess},
		{"fcntl F_DUPFD_CLOEXEC on the socket", call(72, sock, 1030, 10), retKillProcess},
		{"fcntl F_GETFL", call(72, pipe, 3), retKillProcess},
		{"dup2 the socket onto the pipe's number", call(33, sock, pipe), retKillProcess},
		{"splice into the socket", call(275, pipe, 0, sock), retKillProcess},
		{"mmap anonymous read-write", call(nrMmap, 0, 4096, protReadWrite, 0x22, anonFD, 0), retAllow},
		{"mmap anonymous reserve", call(nrMmap, 0, 4096, protNone, 0x22, anonFD, 0), retAllow},
		{"mmap executable", call(nrMmap, 0, 4096, protReadWrite|0x4, 0x22, anonFD, 0), retKillProcess},
		{"mmap of the socket (a ring)", call(nrMmap, 0, 4096, protReadWrite, 0x1, sock, 0), retKillProcess},
		{"clone with the runtime's flags", call(nrClone, runtimeCloneFlags), retAllow},
		{"clone as fork", call(nrClone, 17), retKillProcess},
		{"clone into a new network namespace", call(nrClone, runtimeCloneFlags|0x40000000), retKillProcess},
		{"tgkill a thread of this process", call(nrTgkill, pid, 4243, 23), retAllow},
		{"tgkill another process", call(nrTgkill, pid+1, pid+1, 9), retKillProcess},
		{"prctl naming a mapping", call(nrPrctl, prSetVMA, prSetVMAAnonName), retAllow},
		{"prctl PR_SET_VMA, another sub-option", call(nrPrctl, prSetVMA, 1), retKillProcess},
		{"prctl raising an ambient capability", call(nrPrctl, 47, 2, 13), retKillProcess},
		{"prctl PR_SET_NO_NEW_PRIVS", call(nrPrctl, 38, 1), retKillProcess},
		{"prctl PR_SET_DUMPABLE 0 (the option alone differs)", call(nrPrctl, 4, prSetVMAAnonName), retKillProcess},
		{"futex wait, private", call(nrFutex, 0x1234, futexWaitPrivate), retAllow},
		{"futex wake, private", call(nrFutex, 0x1234, futexWakePrivate), retAllow},
		{"futex wait, shared", call(nrFutex, 0x1234, 0), retKillProcess},
		{"futex lock PI, private", call(nrFutex, 0x1234, 0x86), retKillProcess},
		{"futex compare and requeue, private", call(nrFutex, 0x1234, 0x84), retKillProcess},
		{"futex wait, private, with the upper word set", call(nrFutex, 0x1234, futexWaitPrivate|hi), retKillProcess},
		{"exit_group", call(nrExitGroup, 0), retAllow},
	}
}

func argsOK(t *testing.T, prog []instr, l layout) error {
	for _, c := range argCases(l) {
		if got := run(t, prog, c.d); got != c.want {
			return fmt.Errorf("%s: action %#x, want %#x", c.name, got, c.want)
		}
	}
	return nil
}

// TestPerArgumentChecks: each allowed call that takes a descriptor is
// allowed on its own descriptor only (write on the pipe and the runtime's
// eventfd, the receive calls and getsockopt(PACKET_STATISTICS) on the
// socket), fcntl is refused whatever its command, and the runtime's mmap,
// clone, tgkill, prctl and futex are held to what the runtime passes. Control: a
// filter whose write rule checks no argument allows write on the socket.
func TestPerArgumentChecks(t *testing.T) {
	for _, l := range []layout{testLayout, {socketFD: 9, pipeFD: 3, eventFD: 4, pid: 1}} {
		if err := argsOK(t, build(t, rules(l)), l); err != nil {
			t.Fatalf("layout %+v: %v", l, err)
		}
	}

	rs := rules(testLayout)
	i := slices.IndexFunc(rs, func(r rule) bool { return r.nr == nrWrite })
	rs[i].args = nil
	mutant := build(t, rs)
	if err := argsOK(t, mutant, testLayout); err == nil {
		t.Fatal("control: a write rule with no argument check passed")
	}
	if got := run(t, mutant, call(nrWrite, uint64(testLayout.socketFD))); got != retAllow {
		t.Fatalf("control: write on the socket gave %#x, want allow", got)
	}
}

// TestSendPathsRefused: every call in refused is killed, with the socket's
// descriptor as its first argument.
func TestSendPathsRefused(t *testing.T) {
	prog := build(t, rules(testLayout))
	for name, nr := range refused {
		if got := run(t, prog, call(nr, uint64(testLayout.socketFD), solPacket, packetStatistics)); got != retKillProcess {
			t.Errorf("%s: action %#x, want kill", name, got)
		}
	}
}

// TestAssembleRefusesBadRules: a rule with an argument index past 5, or
// with no value, is an error, as is an empty list.
func TestAssembleRefusesBadRules(t *testing.T) {
	for _, rs := range [][]rule{
		nil,
		{{"x", 1, "r", []argIn{in(6, 1)}}},
		{{"x", 1, "r", []argIn{in(-1, 1)}}},
		{{"x", 1, "r", []argIn{{idx: 0}}}},
	} {
		if _, err := assemble(rs); err == nil {
			t.Errorf("assemble(%+v) succeeded", rs)
		}
	}
}
