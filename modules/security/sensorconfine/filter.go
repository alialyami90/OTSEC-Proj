// Package sensorconfine confines the sensor's socket holder (SL-3 item 1 in
// docs/phase4/D3-sensor-link.md): once the holder has opened its packet
// socket and placed it and pipe 1's write end on fixed descriptor numbers,
// Confine drops every capability and installs a system-call filter that the
// holder cannot lift. After it, the holder can receive on the socket, write
// to the pipe, read the socket's statistics, and let the Go runtime run.
// Every other call, every way to send among them, kills the process.
//
// The filter is built here as a classic BPF program, by hand, because
// golang.org/x/sys gives the seccomp and prctl calls and no filter builder.
// This file builds it and runs on any OS, so the filter's unit tests run
// on synthetic seccomp_data through an interpreter everywhere. Confine
// itself is Linux-only (confine_linux.go). The sensor targets linux/amd64
// only (D4-140 item 1.7), and so does the filter: it refuses any other
// architecture first.
package sensorconfine

import (
	"errors"
	"fmt"
)

// System-call numbers for linux/amd64 (arch/x86/entry/syscalls/
// syscall_64.tbl). TestSyscallNumbers checks each against x/sys/unix on
// Linux.
const (
	nrRead           = 0
	nrWrite          = 1
	nrMmap           = 9
	nrMunmap         = 11
	nrRtSigprocmask  = 14
	nrRtSigreturn    = 15
	nrSchedYield     = 24
	nrMadvise        = 28
	nrNanosleep      = 35
	nrGetpid         = 39
	nrRecvfrom       = 45
	nrRecvmsg        = 47
	nrGetsockopt     = 55
	nrClone          = 56
	nrExit           = 60
	nrSigaltstack    = 131
	nrPrctl          = 157
	nrGettid         = 186
	nrFutex          = 202
	nrRestartSyscall = 219
	nrClockGettime   = 228
	nrExitGroup      = 231
	nrTgkill         = 234
	nrEpollPwait     = 281
	nrRecvmmsg       = 299
)

// Kernel values the rules compare (include/uapi). TestSyscallNumbers checks
// each against x/sys/unix on Linux.
const (
	auditArchX8664 = 0xc000003e // AUDIT_ARCH_X86_64

	retKillProcess = 0x80000000 // SECCOMP_RET_KILL_PROCESS
	retAllow       = 0x7fff0000 // SECCOMP_RET_ALLOW

	solPacket        = 263 // SOL_PACKET
	packetStatistics = 6   // PACKET_STATISTICS

	prSetVMA         = 0x53564d41 // PR_SET_VMA
	prSetVMAAnonName = 0          // PR_SET_VMA_ANON_NAME

	protNone      = 0x0 // PROT_NONE
	protReadWrite = 0x3 // PROT_READ|PROT_WRITE

	// The only futex operations Go 1.27.3's runtime passes on linux/amd64:
	// futexsleep and futexwakeup in runtime/os_linux.go, which runtime·futex
	// moves with MOVL, so the upper half is zero. x/sys has no FUTEX_
	// constants; TestRuntimeLivesUnderFilter measures these on the kernel.
	futexWaitPrivate = 0x80 // FUTEX_WAIT|FUTEX_PRIVATE_FLAG
	futexWakePrivate = 0x81 // FUTEX_WAKE|FUTEX_PRIVATE_FLAG

	// runtimeCloneFlags is what Go 1.27.3's runtime·clone passes on
	// linux/amd64 for every new thread: cloneFlags in runtime/os_linux.go
	// (CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_SYSVSEM|
	// CLONE_THREAD), with CLONE_SETTLS added in sys_linux_amd64.s.
	runtimeCloneFlags = 0xd0f00

	// anonFD is the descriptor argument of the runtime's own mmap calls:
	// -1, moved with MOVL in sys_linux_amd64.s, so the upper half is zero.
	anonFD = 0xffffffff
)

// Offsets in struct seccomp_data (include/uapi/linux/seccomp.h): nr, arch,
// instruction_pointer, then args[6]. linux/amd64 is little-endian, so an
// argument's low word comes first.
const (
	offNr   = 0
	offArch = 4
	offArgs = 16
)

// layout holds the numbers the rules compare that are known only at run
// time: the two fixed descriptors, the runtime's own wake-up descriptor and
// the process id.
type layout struct {
	socketFD int // the packet socket
	pipeFD   int // pipe 1's write end
	eventFD  int // the runtime's netpoll eventfd
	pid      int
}

// argIn requires argument idx to equal one of the values, compared in full
// (both 32-bit words). Comparing both words is never weaker than the
// kernel, which reads a descriptor's low word only.
type argIn struct {
	idx    int
	values []uint64
}

// rule allows one system call, on condition that every argument check
// holds. reason says why the holder needs it after Confine.
type rule struct {
	name   string
	nr     uint32
	reason string
	args   []argIn
}

func in(idx int, values ...uint64) argIn { return argIn{idx, values} }

// rules is the allow-list. It was read from Go 1.27.3's runtime for
// linux/amd64 with CGO_ENABLED=0 (sys_linux_amd64.s, internal/runtime/
// syscall/linux, netpoll_epoll.go, mem_linux.go, set_vma_name_linux.go,
// os_linux.go and proc.go) and from what SL-3 item 1 lets the holder do.
// TestRuntimeLivesUnderFilter measures it on the kernel: a binary built
// with CGO_ENABLED=0 -trimpath runs the runtime's work under the filter and
// is not killed. Anything not listed is killed: in particular every send
// call, write on the socket, every setsockopt, socket of any family, the
// calls that copy a descriptor (dup, dup2, dup3, fcntl), the calls that
// move data between descriptors (splice, tee, vmsplice, sendfile,
// copy_file_range), and the set-up of both asynchronous interfaces
// (io_uring_setup, io_setup).
func rules(l layout) []rule {
	sock, pipe, event := uint64(l.socketFD), uint64(l.pipeFD), uint64(l.eventFD)
	return []rule{
		// What the holder does (SL-3 item 1).
		{"recvfrom", nrRecvfrom, "receive a frame, on the socket only", []argIn{in(0, sock)}},
		{"recvmsg", nrRecvmsg, "receive a frame with the kernel's metadata, on the socket only", []argIn{in(0, sock)}},
		{"recvmmsg", nrRecvmmsg, "receive several frames with their metadata, on the socket only", []argIn{in(0, sock)}},
		{"getsockopt", nrGetsockopt, "read the kernel's drop count: PACKET_STATISTICS on the socket only", []argIn{in(0, sock), in(1, solPacket), in(2, packetStatistics)}},
		{"write", nrWrite, "write frames and counts to pipe 1; the runtime's netpollBreak writes its eventfd", []argIn{in(0, pipe, event)}},
		// What the Go runtime does after start-up.
		{"read", nrRead, "the runtime's netpoll drains its eventfd", []argIn{in(0, event)}},
		{"epoll_pwait", nrEpollPwait, "the runtime's netpoll waits for its timers", nil},
		{"futex", nrFutex, "the runtime's locks and thread sleeps: private wait and wake only", []argIn{in(1, futexWaitPrivate, futexWakePrivate)}},
		{"nanosleep", nrNanosleep, "sysmon's usleep", nil},
		{"sched_yield", nrSchedYield, "the runtime's osyield in spin loops", nil},
		{"restart_syscall", nrRestartSyscall, "the kernel restarts a sleep a signal interrupted", nil},
		{"clock_gettime", nrClockGettime, "the runtime's clock when the vDSO cannot answer", nil},
		{"mmap", nrMmap, "the runtime's heap and stacks: anonymous, never executable", []argIn{in(2, protNone, protReadWrite), in(4, anonFD)}},
		{"munmap", nrMunmap, "the runtime frees memory", nil},
		{"madvise", nrMadvise, "the runtime's scavenger returns memory", nil},
		{"prctl", nrPrctl, "the runtime names its mappings (decoratemappings, on by default)", []argIn{in(0, prSetVMA), in(1, prSetVMAAnonName)}},
		{"clone", nrClone, "the runtime starts a thread, with its own flags only", []argIn{in(0, runtimeCloneFlags)}},
		{"gettid", nrGettid, "a new thread reads its id", nil},
		{"rt_sigprocmask", nrRtSigprocmask, "the runtime masks signals around a new thread", nil},
		{"sigaltstack", nrSigaltstack, "a new thread sets its signal stack", nil},
		{"rt_sigreturn", nrRtSigreturn, "return from a signal handler, the preemption signal among them", nil},
		{"getpid", nrGetpid, "the runtime signals one of its threads to preempt it", nil},
		{"tgkill", nrTgkill, "the runtime signals one of its own threads, never another process", []argIn{in(0, uint64(l.pid))}},
		{"exit", nrExit, "a thread ends", nil},
		{"exit_group", nrExitGroup, "the process ends", nil},
	}
}

// Classic BPF opcodes (include/uapi/linux/bpf_common.h and filter.h).
const (
	opLdAbsW = 0x20 // BPF_LD | BPF_W | BPF_ABS
	opJeqK   = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	opRetK   = 0x06 // BPF_RET | BPF_K
)

// instr is one classic BPF instruction, laid out as struct sock_filter.
type instr struct {
	code   uint16
	jt, jf uint8
	k      uint32
}

// asm assembles a program whose jumps name labels. A label is placed at
// the next instruction. Classic BPF jumps forward only, by at most 255.
type asm struct {
	prog   []instr
	labels map[string]int
	jumps  []jump
}

type jump struct {
	at     int
	jt, jf string // "" is the next instruction
}

func (a *asm) label(name string) { a.labels[name] = len(a.prog) }

func (a *asm) load(off uint32) { a.prog = append(a.prog, instr{code: opLdAbsW, k: off}) }

func (a *asm) ret(action uint32) { a.prog = append(a.prog, instr{code: opRetK, k: action}) }

func (a *asm) jeq(k uint32, jt, jf string) {
	a.jumps = append(a.jumps, jump{len(a.prog), jt, jf})
	a.prog = append(a.prog, instr{code: opJeqK, k: k})
}

func (a *asm) resolve() ([]instr, error) {
	offset := func(from int, to string) (uint8, error) {
		if to == "" {
			return 0, nil
		}
		at, ok := a.labels[to]
		if !ok {
			return 0, fmt.Errorf("sensorconfine: no label %q", to)
		}
		d := at - from - 1
		if d < 0 || d > 255 {
			return 0, fmt.Errorf("sensorconfine: jump to %q out of range (%d)", to, d)
		}
		return uint8(d), nil
	}
	for _, j := range a.jumps {
		var err error
		if a.prog[j.at].jt, err = offset(j.at, j.jt); err != nil {
			return nil, err
		}
		if a.prog[j.at].jf, err = offset(j.at, j.jf); err != nil {
			return nil, err
		}
	}
	return a.prog, nil
}

// assemble builds the filter:
//
//  1. the architecture first: anything not AUDIT_ARCH_X86_64 is killed, so
//     that a 32-bit call (int 0x80) is never matched against x86-64
//     numbers;
//  2. the call number against each rule, in order;
//  3. SECCOMP_RET_KILL_PROCESS for every other number, never KILL_THREAD,
//     which would leave a runtime that may hang with the socket open;
//  4. each rule's argument checks, which end in allow or kill.
//
// An x32 call carries __X32_SYSCALL_BIT in its number, and no rule's number
// has it, so it falls to the default.
func assemble(rs []rule) ([]instr, error) {
	if len(rs) == 0 {
		return nil, errors.New("sensorconfine: no rules")
	}
	a := &asm{labels: map[string]int{}}
	a.load(offArch)
	a.jeq(auditArchX8664, "", "kill")
	a.load(offNr)
	for i, r := range rs {
		target := "allow"
		if len(r.args) > 0 {
			target = fmt.Sprintf("rule%d", i)
		}
		a.jeq(r.nr, target, "")
	}
	a.ret(retKillProcess)
	for i, r := range rs {
		if len(r.args) == 0 {
			continue
		}
		a.label(fmt.Sprintf("rule%d", i))
		for c, chk := range r.args {
			if chk.idx < 0 || chk.idx > 5 || len(chk.values) == 0 {
				return nil, fmt.Errorf("sensorconfine: rule %s: bad argument check", r.name)
			}
			pass := "allow"
			if c+1 < len(r.args) {
				pass = fmt.Sprintf("rule%darg%d", i, c+1)
			}
			lo := uint32(offArgs + 8*chk.idx)
			for v, val := range chk.values {
				fail := "kill"
				if v+1 < len(chk.values) {
					fail = fmt.Sprintf("rule%darg%dv%d", i, c, v+1)
				}
				if c > 0 && v == 0 {
					a.label(fmt.Sprintf("rule%darg%d", i, c))
				}
				if v > 0 {
					a.label(fmt.Sprintf("rule%darg%dv%d", i, c, v))
				}
				a.load(lo + 4)
				a.jeq(uint32(val>>32), "", fail)
				a.load(lo)
				a.jeq(uint32(val), pass, fail)
			}
		}
	}
	a.label("allow")
	a.ret(retAllow)
	a.label("kill")
	a.ret(retKillProcess)
	return a.resolve()
}
