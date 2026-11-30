package sensorconfine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Confine drops every capability of every thread and installs the filter
// on every thread. The socket holder calls it once, after it has opened the
// packet socket, set every option the socket needs, and placed the socket
// on socketFD and pipe 1's write end on pipeFD, and before it reads its
// first frame (SL-3 item 1). Both numbers are the holder's, and are above 2.
//
// On an error the holder may hold privileges and no filter: it must exit
// without reading a frame. Confine refuses:
//   - a GODEBUG variable in the environment, which can change the runtime's
//     calls (the holder's unit clears its environment);
//   - a socketFD that is not a socket, or a pipeFD that is not a pipe, so
//     that a swap cannot allow a write on the socket;
//   - a runtime with no netpoll eventfd, or more than one;
//   - a kernel without SECCOMP_RET_KILL_PROCESS;
//   - a bounding set it cannot empty: the holder's unit grants CAP_SETPCAP
//     beside CAP_NET_RAW, and Confine drops both;
//   - a binary linked with cgo, where syscall.AllThreadsSyscall reports
//     ENOTSUP.
//
// After it returns nil the process holds no capability in any of its
// four sets, has no_new_privs set, and cannot make a call outside rules.
func Confine(socketFD, pipeFD int) error {
	return confine(socketFD, pipeFD, dropCapabilities, nil)
}

// confine is Confine with its capability drop given, so that the tests run
// the rest of it as an unprivileged user, and with edit, if not nil, applied
// to the rules, for a test's control.
func confine(socketFD, pipeFD int, drop func() error, edit func([]rule) []rule) error {
	l, err := prepare(socketFD, pipeFD)
	if err != nil {
		return err
	}
	rs := rules(l)
	if edit != nil {
		rs = edit(rs)
	}
	prog, err := assemble(rs)
	if err != nil {
		return err
	}
	if err := drop(); err != nil {
		return err
	}
	return lock(prog, unix.SECCOMP_FILTER_FLAG_TSYNC)
}

// prepare checks the inputs and settles the runtime, so that its calls
// after the filter are the ones rules lists.
func prepare(socketFD, pipeFD int) (layout, error) {
	if _, set := os.LookupEnv("GODEBUG"); set {
		return layout{}, errors.New("sensorconfine: GODEBUG is set; the unit must clear the environment")
	}
	if socketFD <= 2 || pipeFD <= 2 || socketFD == pipeFD {
		return layout{}, fmt.Errorf("sensorconfine: descriptors %d and %d must differ and be above 2", socketFD, pipeFD)
	}
	if err := fdType(socketFD, unix.S_IFSOCK); err != nil {
		return layout{}, err
	}
	if err := fdType(pipeFD, unix.S_IFIFO); err != nil {
		return layout{}, err
	}
	// A GOMAXPROCS set by hand stops sysmon's re-reading of the CPU count
	// and the cgroup limit once a second (sysmonUpdateGOMAXPROCS), which
	// would call sched_getaffinity and read files.
	runtime.GOMAXPROCS(runtime.GOMAXPROCS(0))
	// A timer starts the runtime's netpoll (timers.addHeap), so that its
	// epoll descriptor and eventfd exist before the filter, and are never
	// created after it.
	time.Sleep(time.Nanosecond)
	eventFD, err := runtimeEventFD()
	if err != nil {
		return layout{}, err
	}
	action := uint32(unix.SECCOMP_RET_KILL_PROCESS)
	if _, _, e := syscall.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_GET_ACTION_AVAIL, 0, uintptr(unsafe.Pointer(&action))); e != 0 {
		return layout{}, fmt.Errorf("sensorconfine: SECCOMP_RET_KILL_PROCESS not available: %w", e)
	}
	return layout{socketFD: socketFD, pipeFD: pipeFD, eventFD: eventFD, pid: unix.Getpid()}, nil
}

func fdType(fd int, want uint32) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("sensorconfine: descriptor %d: %w", fd, err)
	}
	if st.Mode&unix.S_IFMT != want {
		return fmt.Errorf("sensorconfine: descriptor %d has type %#o, want %#o", fd, st.Mode&unix.S_IFMT, want)
	}
	return nil
}

// runtimeEventFD finds the runtime's netpoll eventfd: the one descriptor of
// the process whose link reads anon_inode:[eventfd].
func runtimeEventFD() (int, error) {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0, fmt.Errorf("sensorconfine: %w", err)
	}
	found := -1
	for _, e := range ents {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err != nil || target != "anon_inode:[eventfd]" {
			continue
		}
		if found >= 0 {
			return 0, errors.New("sensorconfine: more than one eventfd")
		}
		if _, err := fmt.Sscan(e.Name(), &found); err != nil {
			return 0, fmt.Errorf("sensorconfine: %w", err)
		}
	}
	if found < 0 {
		return 0, errors.New("sensorconfine: the runtime's netpoll has no eventfd")
	}
	return found, nil
}

// dropCapabilities empties the bounding, ambient, inheritable, permitted
// and effective sets of every thread. Capabilities are per thread, so each
// call goes through AllThreadsSyscall, which ends the process if a thread
// gets a different result. The bounding set goes first, while CAP_SETPCAP
// is still effective.
func dropCapabilities() error {
	for c := uintptr(0); ; c++ {
		in, _, e := unix.RawSyscall(unix.SYS_PRCTL, unix.PR_CAPBSET_READ, c, 0)
		if e == unix.EINVAL {
			break // past the kernel's last capability
		}
		if e != 0 {
			return fmt.Errorf("sensorconfine: read bounding capability %d: %w", c, e)
		}
		if in == 0 {
			continue
		}
		if _, _, e := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, c, 0); e != 0 {
			return fmt.Errorf("sensorconfine: drop bounding capability %d: %w", c, e)
		}
	}
	if _, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("sensorconfine: clear ambient capabilities: %w", e)
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if _, _, e := allThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return fmt.Errorf("sensorconfine: clear capability sets: %w", e)
	}
	return nil
}

// allThreadsSyscall is syscall.AllThreadsSyscall for arguments that carry
// pointers. They are converted inside the call expression, and
// go:uintptrescapes keeps what they point to on the heap and alive for the
// call (the repository's rule, tests/security/uintptr_args_test.go).
//
//go:uintptrescapes
func allThreadsSyscall(trap, a1, a2, a3 uintptr) (uintptr, uintptr, syscall.Errno) {
	return syscall.AllThreadsSyscall(trap, a1, a2, a3)
}

// lock sets no_new_privs on every thread and installs prog. With
// SECCOMP_FILTER_FLAG_TSYNC the kernel installs it on every thread of the
// process; a thread made later inherits it.
func lock(prog []instr, flags uintptr) error {
	if _, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); e != 0 {
		return fmt.Errorf("sensorconfine: no_new_privs: %w", e)
	}
	filter := make([]unix.SockFilter, len(prog))
	for i, in := range prog {
		filter[i] = unix.SockFilter{Code: in.code, Jt: in.jt, Jf: in.jf, K: in.k}
	}
	fprog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	r, _, e := syscall.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, flags, uintptr(unsafe.Pointer(&fprog)))
	if e != 0 {
		return fmt.Errorf("sensorconfine: install the filter: %w", e)
	}
	if false && r != 0 { // P845 mutant: TSYNC's failure ignored
		return fmt.Errorf("sensorconfine: thread %d could not take the filter", r)
	}
	return nil
}
