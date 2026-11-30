package sensorconfine

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// These tests load the filter into a kernel. Each runs a stand-in child:
// this package's test binary, built again with CGO_ENABLED=0 -trimpath as
// docs/release.md §1 builds a release, and started with childEnv set, so
// that TestMain runs the child's mode and never the tests. The child gets
// one end of an AF_UNIX datagram socket pair on descriptor 3, in place of
// the packet socket, and a pipe's write end on descriptor 4. The filter
// compares descriptor numbers, not socket families. Evidence class:
// CI-Linux, on the hosted runner's kernel. A stand-in is not the holder:
// they count toward neither SL-T21 nor SL-T22, which P4-4-SB-S2 runs on the
// real holder on the rig.

const childEnv = "OTSEC_SENSORCONFINE_CHILD"

// Markers the child writes to the pipe.
const (
	markReady = 'R' // confined, waiting for the parent's datagram
	markDone  = 'D' // the work ended and the child is alive
	markCall  = 'S' // the call under test returned
	markError = 'E' // followed by an error's text; the child exits 7
)

func TestMain(m *testing.M) {
	if mode := os.Getenv(childEnv); mode != "" {
		runChild(mode)
	}
	code := m.Run()
	if childBin != "" {
		os.RemoveAll(filepath.Dir(childBin))
	}
	os.Exit(code)
}

// TestSyscallNumbers: every number and value filter.go defines equals
// x/sys/unix's for linux/amd64.
func TestSyscallNumbers(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Fatalf("the filter is for linux/amd64; this is %s", runtime.GOARCH)
	}
	for _, c := range []struct {
		name      string
		got, want uint64
	}{
		{"read", nrRead, unix.SYS_READ}, {"write", nrWrite, unix.SYS_WRITE},
		{"mmap", nrMmap, unix.SYS_MMAP}, {"munmap", nrMunmap, unix.SYS_MUNMAP},
		{"rt_sigprocmask", nrRtSigprocmask, unix.SYS_RT_SIGPROCMASK}, {"rt_sigreturn", nrRtSigreturn, unix.SYS_RT_SIGRETURN},
		{"sched_yield", nrSchedYield, unix.SYS_SCHED_YIELD}, {"madvise", nrMadvise, unix.SYS_MADVISE},
		{"nanosleep", nrNanosleep, unix.SYS_NANOSLEEP}, {"getpid", nrGetpid, unix.SYS_GETPID},
		{"recvfrom", nrRecvfrom, unix.SYS_RECVFROM}, {"recvmsg", nrRecvmsg, unix.SYS_RECVMSG},
		{"getsockopt", nrGetsockopt, unix.SYS_GETSOCKOPT}, {"clone", nrClone, unix.SYS_CLONE},
		{"exit", nrExit, unix.SYS_EXIT}, {"sigaltstack", nrSigaltstack, unix.SYS_SIGALTSTACK},
		{"prctl", nrPrctl, unix.SYS_PRCTL}, {"gettid", nrGettid, unix.SYS_GETTID},
		{"futex", nrFutex, unix.SYS_FUTEX}, {"restart_syscall", nrRestartSyscall, unix.SYS_RESTART_SYSCALL},
		{"clock_gettime", nrClockGettime, unix.SYS_CLOCK_GETTIME}, {"exit_group", nrExitGroup, unix.SYS_EXIT_GROUP},
		{"tgkill", nrTgkill, unix.SYS_TGKILL}, {"epoll_pwait", nrEpollPwait, unix.SYS_EPOLL_PWAIT},
		{"recvmmsg", nrRecvmmsg, unix.SYS_RECVMMSG},
		{"AUDIT_ARCH_X86_64", auditArchX8664, unix.AUDIT_ARCH_X86_64}, {"AUDIT_ARCH_I386", auditArchI386, unix.AUDIT_ARCH_I386},
		{"SECCOMP_RET_KILL_PROCESS", retKillProcess, unix.SECCOMP_RET_KILL_PROCESS}, {"SECCOMP_RET_ALLOW", retAllow, unix.SECCOMP_RET_ALLOW},
		{"SECCOMP_RET_KILL_THREAD", retKillThread, unix.SECCOMP_RET_KILL_THREAD}, {"SECCOMP_RET_ERRNO", retErrno, unix.SECCOMP_RET_ERRNO},
		{"SECCOMP_RET_TRAP", retTrap, unix.SECCOMP_RET_TRAP}, {"SECCOMP_RET_LOG", retLog, unix.SECCOMP_RET_LOG},
		{"SECCOMP_RET_TRACE", retTrace, unix.SECCOMP_RET_TRACE}, {"SECCOMP_RET_USER_NOTIF", retUserNotif, unix.SECCOMP_RET_USER_NOTIF},
		{"SOL_PACKET", solPacket, unix.SOL_PACKET}, {"PACKET_STATISTICS", packetStatistics, unix.PACKET_STATISTICS},
		{"PR_SET_VMA", prSetVMA, unix.PR_SET_VMA}, {"PR_SET_VMA_ANON_NAME", prSetVMAAnonName, unix.PR_SET_VMA_ANON_NAME},
		{"PROT_READ|PROT_WRITE", protReadWrite, unix.PROT_READ | unix.PROT_WRITE},
		{"runtime clone flags", runtimeCloneFlags, unix.CLONE_VM | unix.CLONE_FS | unix.CLONE_FILES | unix.CLONE_SIGHAND | unix.CLONE_SYSVSEM | unix.CLONE_THREAD | unix.CLONE_SETTLS},
		{"BPF_LD|BPF_W|BPF_ABS", opLdAbsW, unix.BPF_LD | unix.BPF_W | unix.BPF_ABS},
		{"BPF_JMP|BPF_JEQ|BPF_K", opJeqK, unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K},
		{"BPF_RET|BPF_K", opRetK, unix.BPF_RET | unix.BPF_K},
	} {
		if c.got != c.want {
			t.Errorf("%s: filter.go has %#x, x/sys/unix %#x", c.name, c.got, c.want)
		}
	}
	for name, want := range map[string]uint64{
		"sendto": unix.SYS_SENDTO, "sendmsg": unix.SYS_SENDMSG, "sendmmsg": unix.SYS_SENDMMSG, "sendfile": unix.SYS_SENDFILE,
		"socket": unix.SYS_SOCKET, "socketpair": unix.SYS_SOCKETPAIR, "setsockopt": unix.SYS_SETSOCKOPT, "connect": unix.SYS_CONNECT, "bind": unix.SYS_BIND,
		"dup": unix.SYS_DUP, "dup2": unix.SYS_DUP2, "dup3": unix.SYS_DUP3, "fcntl": unix.SYS_FCNTL,
		"splice": unix.SYS_SPLICE, "tee": unix.SYS_TEE, "vmsplice": unix.SYS_VMSPLICE, "copy_file_range": unix.SYS_COPY_FILE_RANGE,
		"io_uring_setup": unix.SYS_IO_URING_SETUP, "io_uring_enter": unix.SYS_IO_URING_ENTER, "io_uring_register": unix.SYS_IO_URING_REGISTER,
		"io_setup": unix.SYS_IO_SETUP, "io_submit": unix.SYS_IO_SUBMIT,
		"writev": unix.SYS_WRITEV, "pwrite64": unix.SYS_PWRITE64, "pwritev": unix.SYS_PWRITEV, "pwritev2": unix.SYS_PWRITEV2, "ioctl": unix.SYS_IOCTL,
		"execve": unix.SYS_EXECVE, "execveat": unix.SYS_EXECVEAT, "fork": unix.SYS_FORK, "vfork": unix.SYS_VFORK, "clone3": unix.SYS_CLONE3,
		"open": unix.SYS_OPEN, "openat": unix.SYS_OPENAT, "openat2": unix.SYS_OPENAT2, "close": unix.SYS_CLOSE, "mprotect": unix.SYS_MPROTECT,
		"ptrace": unix.SYS_PTRACE, "process_vm_writev": unix.SYS_PROCESS_VM_WRITEV, "pidfd_open": unix.SYS_PIDFD_OPEN, "pidfd_getfd": unix.SYS_PIDFD_GETFD,
		"bpf": unix.SYS_BPF, "seccomp": unix.SYS_SECCOMP, "capset": unix.SYS_CAPSET, "setns": unix.SYS_SETNS, "unshare": unix.SYS_UNSHARE,
		"kill": unix.SYS_KILL, "rt_sigaction": unix.SYS_RT_SIGACTION, "sched_getaffinity": unix.SYS_SCHED_GETAFFINITY, "poll": unix.SYS_POLL, "ppoll": unix.SYS_PPOLL,
		"epoll_ctl": unix.SYS_EPOLL_CTL, "epoll_create1": unix.SYS_EPOLL_CREATE1, "eventfd2": unix.SYS_EVENTFD2, "arch_prctl": unix.SYS_ARCH_PRCTL,
	} {
		got, ok := refused[name]
		if !ok || uint64(got) != want {
			t.Errorf("refused[%q] = %d, x/sys/unix %d", name, got, want)
		}
	}
	if len(refused) != 55 {
		t.Errorf("refused has %d calls; this test checks 55", len(refused))
	}
}

// ---- the child ----

var sink atomic.Pointer[[]byte]

func runChild(mode string) {
	fail := func(err error) {
		msg := append([]byte{markError}, err.Error()...)
		unix.Write(4, msg)
		syscall.Exit(7)
	}
	if bi, ok := debug.ReadBuildInfo(); !ok || !slices.Contains(bi.Settings, debug.BuildSetting{Key: "CGO_ENABLED", Value: "0"}) {
		fail(errors.New("the stand-in is not a CGO_ENABLED=0 build"))
	}
	name, arg, _ := strings.Cut(mode, ":")
	switch name {
	case "confine":
		if err := Confine(3, 4); err != nil {
			fail(err)
		}
		unix.Write(4, []byte{markReady})
		waitGo()
		syscall.Exit(0)
	case "confine-unix":
		fail(confine(3, 4, noAux, dropCapabilities, nil))
	case "confine-packet", "confine-packet-noaux":
		// A packet socket of protocol 0 receives no frame: it is bound to
		// no protocol, so it touches no network.
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			fail(err)
		}
		if name == "confine-packet" {
			if err := unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1); err != nil {
				fail(err)
			}
		}
		if err := unix.Dup3(fd, 3, 0); err != nil { // in place of the stand-in socket
			fail(err)
		}
		unix.Close(fd)
		block := make(chan struct{})
		for range 4 { // threads that exist before Confine, each to be dropped
			go func() { runtime.LockOSThread(); <-block }()
		}
		time.Sleep(50 * time.Millisecond)
		if err := Confine(3, 4); err != nil {
			fail(err)
		}
		unix.Write(4, []byte{markReady})
		waitGo() // no frame comes; the parent kills the child
		syscall.Exit(0)
	case "swap":
		fail(Confine(4, 3))
	case "term", "term-nonotify", "term-dumpable":
		stop := make(chan os.Signal, 1)
		if name == "term" {
			signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
		}
		var err error
		if name == "term-dumpable" { // confine without noCoreDump
			var l layout
			if l, err = prepare(3, 4); err == nil {
				var prog []instr
				if prog, err = assemble(rules(l)); err == nil {
					err = lock(prog, unix.SECCOMP_FILTER_FLAG_TSYNC)
				}
			}
		} else {
			err = confine(3, 4, noAux, noDrop, nil)
		}
		if err != nil {
			fail(err)
		}
		unix.Write(4, []byte{markReady})
		if name == "term" {
			<-stop
			os.Exit(0)
		}
		waitGo()
		syscall.Exit(0)
	case "tsync-fail":
		// One thread takes a filter of its own that allows everything,
		// without TSYNC. The kernel then cannot give that thread confine's
		// filter, and confine must refuse.
		own := make(chan error)
		go func() {
			runtime.LockOSThread()
			if _, _, e := syscall.Syscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
				own <- e
				return
			}
			allow := []unix.SockFilter{{Code: opRetK, K: retAllow}}
			fprog := unix.SockFprog{Len: 1, Filter: &allow[0]}
			if _, _, e := syscall.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0, uintptr(unsafe.Pointer(&fprog))); e != 0 {
				own <- e
				return
			}
			own <- nil
			select {} // keep the thread
		}()
		if err := <-own; err != nil {
			fail(err)
		}
		if err := confine(3, 4, noAux, noDrop, nil); err != nil {
			fail(err)
		}
		unix.Write(4, []byte{markReady})
		syscall.Exit(0)
	case "live", "live-notsync", "live-nofutex":
		block := make(chan struct{})
		for range 4 { // threads that exist before the filter, for TSYNC
			go func() { runtime.LockOSThread(); <-block }()
		}
		time.Sleep(50 * time.Millisecond)
		if err := confineLive(name); err != nil {
			fail(err)
		}
		unix.Write(4, []byte{markReady})
		waitGo()
		work()
		unix.Write(4, []byte{markDone})
		syscall.Exit(0)
	case "send", "send-open":
		if name == "send" {
			if err := confine(3, 4, noAux, noDrop, nil); err != nil {
				fail(err)
			}
		}
		unix.Write(4, []byte{markReady})
		if err := sendPath(arg); err != nil {
			fail(err)
		}
		unix.Write(4, []byte{markCall})
		syscall.Exit(0)
	}
	fail(fmt.Errorf("unknown mode %q", mode))
}

// noDrop stands in for the capability drop, which an unprivileged user
// cannot make: its bounding set is full and it lacks CAP_SETPCAP.
func noDrop() error { return nil }

// noAux stands in for the PACKET_AUXDATA check, which the stand-in's
// AF_UNIX socket cannot pass.
func noAux(int) error { return nil }

// confineLive confines a live mode's child as Confine does, without the
// capability drop, or as its control: without futex in the list, or
// without TSYNC.
func confineLive(mode string) error {
	switch mode {
	case "live-nofutex":
		return confine(3, 4, noAux, noDrop, func(rs []rule) []rule {
			return slices.DeleteFunc(rs, func(r rule) bool { return r.nr == nrFutex })
		})
	case "live-notsync":
		l, err := prepare(3, 4)
		if err != nil {
			return err
		}
		prog, err := assemble(rules(l))
		if err != nil {
			return err
		}
		return lock(prog, 0)
	}
	return confine(3, 4, noAux, noDrop, nil)
}

func waitGo() {
	b := make([]byte, 8)
	unix.Recvfrom(3, b, 0)
}

// work runs what the Go runtime does in a long-lived holder, for three
// seconds, while the child receives, writes and reads statistics as the
// holder would: allocation and collection, timers, async preemption of a
// loop with no call in it, threads that start and end, memory returned
// to the kernel, and sysmon's once-a-second checks.
func work() {
	stop := time.Now().Add(3 * time.Second)
	var halt atomic.Bool
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for !halt.Load() {
				b := make([]byte, 1<<16)
				sink.Store(&b)
			}
		})
	}
	wg.Go(func() {
		for !halt.Load() { // no call: GC must preempt it with a signal
		}
	})
	wg.Go(func() {
		for !halt.Load() {
			var inner sync.WaitGroup
			for range 8 {
				inner.Go(func() { runtime.LockOSThread(); time.Sleep(time.Millisecond) }) // the thread ends with it
			}
			inner.Wait()
		}
	})
	wg.Go(func() {
		for !halt.Load() {
			t := time.AfterFunc(time.Millisecond, func() {})
			time.Sleep(5 * time.Millisecond)
			t.Stop()
			runtime.GC()
			debug.FreeOSMemory()
		}
	})
	buf, oob := make([]byte, 64), make([]byte, 64)
	for i := 0; time.Now().Before(stop); i++ {
		if i%2 == 0 {
			unix.Recvmsg(3, buf, oob, 0)
		} else {
			unix.Recvfrom(3, buf, 0)
		}
		unix.Write(4, []byte{'f'})
		unix.GetsockoptTpacketStats(3, unix.SOL_PACKET, unix.PACKET_STATISTICS) // fails on AF_UNIX; the filter allows it
	}
	halt.Store(true)
	wg.Wait()
}

func sendPath(path string) error {
	switch path {
	case "sendto":
		return unix.Sendto(3, []byte("x"), 0, nil)
	case "sendmsg":
		return unix.Sendmsg(3, []byte("x"), nil, nil, 0)
	case "write":
		_, err := unix.Write(3, []byte("x"))
		return err
	case "setsockopt":
		return unix.SetsockoptInt(3, unix.SOL_SOCKET, unix.SO_SNDBUF, 8192)
	case "socket":
		_, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
		return err
	case "dup":
		_, err := unix.Dup(3)
		return err
	}
	return fmt.Errorf("unknown path %q", path)
}

// ---- the parent ----

var (
	buildOnce sync.Once
	childBin  string
	buildErr  error
)

// standIn builds this package's tests with CGO_ENABLED=0 -trimpath, once.
func standIn(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "d3-sbs2d3-")
		if err != nil {
			buildErr = err
			return
		}
		childBin = filepath.Join(dir, "sensorconfine.test")
		cmd := exec.Command("go", "test", "-c", "-trimpath", "-o", childBin, ".")
		cmd.Env = append(slices.DeleteFunc(os.Environ(), func(kv string) bool {
			return strings.HasPrefix(kv, "CGO_ENABLED=") || strings.HasPrefix(kv, "GODEBUG=")
		}), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("%v\n%s", err, out)
		}
	})
	if buildErr != nil {
		t.Fatalf("building the stand-in: %v", buildErr)
	}
	return childBin
}

type child struct {
	cmd    *exec.Cmd
	peer   int        // the parent's end of the socket pair
	marks  chan byte  // what the child writes to the pipe; closed at its end
	waited chan error // cmd.Wait's result
	stderr *bytes.Buffer
}

func start(t *testing.T, mode string, env ...string) *child {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fds[0]) })
	theirs := os.NewFile(uintptr(fds[1]), "socket")
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	c := &child{peer: fds[0], marks: make(chan byte, 1<<16), waited: make(chan error, 1), stderr: &bytes.Buffer{}}
	c.cmd = exec.Command(standIn(t))
	c.cmd.Env = append([]string{childEnv + "=" + mode}, env...) // nothing else: no GODEBUG
	c.cmd.ExtraFiles = []*os.File{theirs, pw}                   // descriptors 3 and 4
	c.cmd.Stderr = c.stderr
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	theirs.Close()
	pw.Close()
	go func() {
		r := bufio.NewReader(pr)
		for {
			b, err := r.ReadByte()
			if err != nil {
				close(c.marks)
				pr.Close()
				return
			}
			c.marks <- b
		}
	}()
	go func() { c.waited <- c.cmd.Wait() }()
	t.Cleanup(func() { c.cmd.Process.Kill(); <-c.waited })
	return c
}

// next returns the child's next mark, or false at the pipe's end.
func (c *child) next(t *testing.T) (byte, bool) {
	t.Helper()
	select {
	case b, ok := <-c.marks:
		return b, ok
	case <-time.After(30 * time.Second):
		t.Fatal("no mark from the child in 30 s")
	}
	return 0, false
}

// await reads marks until want arrives. An error mark, or the pipe's end,
// fails the test with what the child said.
func (c *child) await(t *testing.T, want byte) {
	t.Helper()
	timeout := time.After(30 * time.Second)
	for {
		select {
		case b, ok := <-c.marks:
			if !ok {
				t.Fatalf("the child ended before %q; stderr:\n%s", want, c.stderr)
			}
			if b == markError {
				t.Fatalf("the child failed: %s", c.rest())
			}
			if b == want {
				return
			}
		case <-timeout:
			t.Fatalf("no %q from the child in 30 s", want)
		}
	}
}

// rest reads the remaining marks, up to the pipe's end.
func (c *child) rest() string {
	var s []byte
	for b := range c.marks {
		s = append(s, b)
	}
	return string(s)
}

func (c *child) send(t *testing.T, msg string) {
	t.Helper()
	if err := unix.Send(c.peer, []byte(msg), 0); err != nil {
		t.Fatal(err)
	}
}

// status waits for the child's end and returns how it ended.
func (c *child) status(t *testing.T) syscall.WaitStatus {
	t.Helper()
	select {
	case err := <-c.waited:
		c.waited <- err // for the cleanup
		var ee *exec.ExitError
		if err != nil && !errors.As(err, &ee) {
			t.Fatal(err)
		}
		return c.cmd.ProcessState.Sys().(syscall.WaitStatus)
	case <-time.After(30 * time.Second):
		t.Fatal("the child did not end in 30 s")
	}
	return 0
}

// received reports whether a datagram arrives on the parent's end within
// half a second.
func (c *child) received(t *testing.T) bool {
	t.Helper()
	pfd := []unix.PollFd{{Fd: int32(c.peer), Events: unix.POLLIN}}
	n, err := unix.Poll(pfd, 500)
	if err != nil && err != unix.EINTR {
		t.Fatal(err)
	}
	return n > 0
}

// tasks reads the status file of each of pid's threads.
func tasks(t *testing.T, pid int) []map[string]string {
	t.Helper()
	dir := fmt.Sprintf("/proc/%d/task", pid)
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]string
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(dir, e.Name(), "status"))
		if errors.Is(err, os.ErrNotExist) {
			continue // the thread ended
		}
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]string{"tid": e.Name()}
		for line := range strings.SplitSeq(string(b), "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				m[k] = strings.TrimSpace(v)
			}
		}
		out = append(out, m)
	}
	return out
}

// TestRuntimeLivesUnderFilter is the allow-list's measurement: the
// stand-in, built with CGO_ENABLED=0 -trimpath on the pinned Go, is
// confined (filter only) and then runs the runtime's work for three
// seconds while it receives, writes and reads statistics, and it is not
// killed. Before the work, every one of its threads reads Seccomp: 2 and
// NoNewPrivs: 1. Controls: without futex in the list the child is killed
// by SIGSYS; without TSYNC a thread reads Seccomp: 0.
func TestRuntimeLivesUnderFilter(t *testing.T) {
	c := start(t, "live")
	c.await(t, markReady)
	ts := tasks(t, c.cmd.Process.Pid)
	if len(ts) < 5 {
		t.Fatalf("%d threads; the child started at least five before the filter", len(ts))
	}
	for _, s := range ts {
		if s["Seccomp"] != "2" || s["NoNewPrivs"] != "1" {
			t.Errorf("thread %s: Seccomp %q, NoNewPrivs %q", s["tid"], s["Seccomp"], s["NoNewPrivs"])
		}
	}
	c.send(t, "go")
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if unix.Send(c.peer, []byte("frame"), 0) != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	c.await(t, markDone)
	close(stop)
	if ws := c.status(t); !ws.Exited() || ws.ExitStatus() != 0 {
		t.Fatalf("the child ended with %v; stderr:\n%s", ws, c.stderr)
	}

	t.Run("control: no futex", func(t *testing.T) {
		c := start(t, "live-nofutex")
		c.send(t, "go") // queued; the child may be killed before it reads it

		if ws := c.status(t); !ws.Signaled() || ws.Signal() != syscall.SIGSYS {
			t.Fatalf("the child ended with %v, want killed by SIGSYS", ws)
		}
	})
	t.Run("control: no TSYNC", func(t *testing.T) {
		c := start(t, "live-notsync")
		c.await(t, markReady)
		unfiltered := 0
		for _, s := range tasks(t, c.cmd.Process.Pid) {
			if s["Seccomp"] == "0" {
				unfiltered++
			}
		}
		if unfiltered == 0 {
			t.Fatal("every thread is filtered without TSYNC")
		}
	})
}

// TestKernelKillsSendPaths: under the filter, each of the stand-in's calls
// on descriptor 3 is killed by SIGSYS and no datagram reaches the parent's
// end. Control for each: the same call with no filter returns, and for the
// three sends the datagram arrives.
func TestKernelKillsSendPaths(t *testing.T) {
	for _, path := range []string{"sendto", "sendmsg", "write", "setsockopt", "socket", "dup"} {
		sends := path == "sendto" || path == "sendmsg" || path == "write"
		t.Run(path, func(t *testing.T) {
			c := start(t, "send:"+path)
			c.await(t, markReady)
			if ws := c.status(t); !ws.Signaled() || ws.Signal() != syscall.SIGSYS {
				t.Fatalf("the child ended with %v, want killed by SIGSYS; marks %q", ws, c.rest())
			}
			if c.received(t) {
				t.Fatal("a datagram arrived from the confined child")
			}
		})
		t.Run(path+" control", func(t *testing.T) {
			c := start(t, "send-open:"+path)
			c.await(t, markCall)
			if ws := c.status(t); !ws.Exited() || ws.ExitStatus() != 0 {
				t.Fatalf("the open child ended with %v", ws)
			}
			if sends && !c.received(t) {
				t.Fatal("no datagram arrived from the open child")
			}
		})
	}
}

// holdsSetpcap reports whether this process has CAP_SETPCAP effective.
func holdsSetpcap(t *testing.T) bool {
	t.Helper()
	ts := tasks(t, os.Getpid())
	var eff uint64
	if _, err := fmt.Sscanf(ts[0]["CapEff"], "%x", &eff); err != nil {
		t.Fatal(err)
	}
	return eff&(1<<unix.CAP_SETPCAP) != 0
}

// requireSetpcapEnv, set to 1, makes TestConfine's privileged branch fail
// rather than skip when the process lacks CAP_SETPCAP: ci.yml's root step
// sets it.
const requireSetpcapEnv = "OTSEC_SENSORCONFINE_REQUIRE_SETPCAP"

// TestConfine runs Confine itself.
//
// privileged: a process that holds CAP_SETPCAP (root, as in ci.yml's root
// step) confines a child that holds a packet socket with PACKET_AUXDATA set
// and four threads made before Confine. Every thread must end with all five
// capability sets empty, Seccomp: 2 and NoNewPrivs: 1; the log shows each
// thread's reading. The same child without PACKET_AUXDATA set is refused.
//
// unprivileged: a user whose bounding set is full and who lacks
// CAP_SETPCAP (the hosted runner's case) is refused at the bounding set,
// and left with no filter, so the holder exits before its first frame.
//
// inputs: Confine refuses a set GODEBUG, swapped descriptors, and a socket
// that is not a packet socket.
func TestConfine(t *testing.T) {
	t.Run("privileged", func(t *testing.T) {
		if !holdsSetpcap(t) {
			if os.Getenv(requireSetpcapEnv) == "1" {
				t.Fatalf("%s=1, and this process lacks CAP_SETPCAP", requireSetpcapEnv)
			}
			t.Skip("needs CAP_SETPCAP; ci.yml's Linux go job runs it as root")
		}
		c := start(t, "confine-packet")
		c.await(t, markReady)
		ts := tasks(t, c.cmd.Process.Pid)
		if len(ts) < 5 {
			t.Fatalf("%d threads; the child started at least five before Confine", len(ts))
		}
		for _, s := range ts {
			t.Logf("thread %s: CapInh %s CapPrm %s CapEff %s CapBnd %s CapAmb %s Seccomp %s NoNewPrivs %s",
				s["tid"], s["CapInh"], s["CapPrm"], s["CapEff"], s["CapBnd"], s["CapAmb"], s["Seccomp"], s["NoNewPrivs"])
			for _, k := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
				if s[k] != "0000000000000000" {
					t.Errorf("thread %s: %s %s", s["tid"], k, s[k])
				}
			}
			if s["Seccomp"] != "2" || s["NoNewPrivs"] != "1" {
				t.Errorf("thread %s: Seccomp %q, NoNewPrivs %q", s["tid"], s["Seccomp"], s["NoNewPrivs"])
			}
		}

		c = start(t, "confine-packet-noaux")
		refusedWith(t, c, "PACKET_AUXDATA is not set")
	})
	t.Run("unprivileged", func(t *testing.T) {
		if holdsSetpcap(t) {
			t.Skip("this process holds CAP_SETPCAP")
		}
		refusedWith(t, start(t, "confine-unix"), "drop bounding capability")
	})
	t.Run("inputs", func(t *testing.T) {
		for _, tc := range []struct {
			mode string
			env  []string
			want string
		}{
			{"confine", []string{"GODEBUG="}, "GODEBUG is set"},
			{"swap", nil, "has type"},
			{"confine", nil, "read PACKET_AUXDATA"}, // the stand-in's AF_UNIX socket
		} {
			t.Run(tc.mode+" "+tc.want, func(t *testing.T) {
				refusedWith(t, start(t, tc.mode, tc.env...), tc.want)
			})
		}
	})
}

// refusedWith checks that the child's first mark is an error that contains
// want, and that it exits 7 without a filter kill.
func refusedWith(t *testing.T, c *child, want string) {
	t.Helper()
	if b, _ := c.next(t); b != markError {
		t.Fatalf("Confine did not refuse (mark %q)", b)
	}
	if msg := c.rest(); !strings.Contains(msg, want) {
		t.Fatalf("refused with %q, want %q", msg, want)
	}
	if ws := c.status(t); !ws.Exited() || ws.ExitStatus() != 7 {
		t.Fatalf("the child ended with %v", ws)
	}
}

// TestTSYNCFailure: when one thread already holds a filter of its own, the
// kernel cannot give it confine's filter with TSYNC, returns that thread's
// id, and confine must refuse rather than report the process confined.
// The child never writes its ready mark.
func TestTSYNCFailure(t *testing.T) {
	refusedWith(t, start(t, "tsync-fail"), "could not take the filter")
}

// coreChecks reports whether pid's core limit is 0, soft and hard, and,
// when this test is not root, whether /proc/<pid>/status belongs to root,
// which the kernel does for a process that is not dumpable. (The /proc/<pid>
// directory itself always shows the process's own uid: task_dump_owner.)
func coreChecks(t *testing.T, pid int) error {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/limits", pid))
	if err != nil {
		t.Fatal(err)
	}
	var soft, hard string
	for line := range strings.SplitSeq(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "Max core file size"); ok {
			if f := strings.Fields(rest); len(f) >= 2 {
				soft, hard = f[0], f[1]
			}
		}
	}
	t.Logf("child %d: core limit %q/%q", pid, soft, hard)
	if soft != "0" || hard != "0" {
		return fmt.Errorf("core limit %q/%q, want 0/0", soft, hard)
	}
	if os.Getuid() != 0 {
		var st unix.Stat_t
		if err := unix.Stat(fmt.Sprintf("/proc/%d/status", pid), &st); err != nil {
			t.Fatal(err)
		}
		t.Logf("child %d: /proc/%d/status owned by %d", pid, pid, st.Uid)
		if st.Uid != 0 {
			return fmt.Errorf("/proc/%d/status is owned by %d, so the child is dumpable", pid, st.Uid)
		}
	}
	return nil
}

// TestNoCoreDump: a confined child is not dumpable and has a core limit of
// 0, and when the filter kills it, no core is dumped. The kill comes from
// SIGTERM with no signal.Notify (TestStopNeedsNotify). Control: the same
// child confined without noCoreDump fails coreChecks.
func TestNoCoreDump(t *testing.T) {
	c := start(t, "term-nonotify")
	c.await(t, markReady)
	if err := coreChecks(t, c.cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	if err := c.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	ws := c.status(t)
	if !ws.Signaled() || ws.Signal() != syscall.SIGSYS {
		t.Fatalf("the child ended with %v, want killed by SIGSYS", ws)
	}
	if ws.CoreDump() {
		t.Fatal("the confined child dumped core")
	}

	t.Run("control: without noCoreDump", func(t *testing.T) {
		c := start(t, "term-dumpable")
		c.await(t, markReady)
		if err := coreChecks(t, c.cmd.Process.Pid); err == nil {
			t.Fatal("coreChecks passed for a child confined without noCoreDump")
		}
		c.cmd.Process.Signal(syscall.SIGTERM)
		t.Logf("without noCoreDump the child ended with %v", c.status(t))
	})
}

// TestStopNeedsNotify: a confined child that called signal.Notify for
// SIGTERM before the filter ends on SIGTERM with exit status 0. Control:
// without signal.Notify the runtime's default handling calls rt_sigaction,
// and the filter kills the child with SIGSYS.
func TestStopNeedsNotify(t *testing.T) {
	for _, tc := range []struct {
		mode string
		ok   func(syscall.WaitStatus) bool
		want string
	}{
		{"term", func(ws syscall.WaitStatus) bool { return ws.Exited() && ws.ExitStatus() == 0 }, "exit status 0"},
		{"term-nonotify", func(ws syscall.WaitStatus) bool { return ws.Signaled() && ws.Signal() == syscall.SIGSYS }, "killed by SIGSYS (control)"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			c := start(t, tc.mode)
			c.await(t, markReady)
			if err := c.cmd.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if ws := c.status(t); !tc.ok(ws) {
				t.Fatalf("the child ended with %v, want %s; stderr:\n%s", ws, tc.want, c.stderr)
			}
		})
	}
}
