//go:build otsec_sensortest

package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
	"otsec.local/otsec/modules/security/sensorconfine"
	"otsec.local/otsec/modules/telemetry/sensor/holder"
)

// testFlags, in a test build (the otsec_sensortest tag; D7's finding 3 on
// #841; release_linux.go is its complement, D3's B1 on #865), adds two
// flags for the rig's SL-T21 and SL-T22 legs and their controls, which a
// D6 instance writes. A release build has neither, and docs/release.md §1
// builds with no tag, so its `go version -m` shows no -tags line.
//
//   - -test-confine: full (the default: Confine, as a release build),
//     drop (every capability dropped and no_new_privs set, with no filter:
//     SL-T21's stand-in, a socket opened before the drop), or none.
//   - -test-send: once confined as -test-confine says, try one send path on
//     the socket's descriptor, then run as the holder. Under the filter the
//     kernel kills the process at the refused call; without it, the path's
//     frame is its control. The outcome is printed to stderr, which only an
//     unfiltered holder can write. For splice and sendfile, the source
//     descriptor is made, holding the frame, before confinement (source),
//     as a real holder's only such source would be; after it, the path
//     makes only its own call (D4's B1 on #870, D1's ruling 7299976524).
//
// Every frame a send path sends is marker(path): broadcast, from a locally
// administered MAC, with the local experimental EtherType 0x88B5 and the
// text "otsec-holder-test:<path>", padded to 60 octets.
func testFlags(fs *flag.FlagSet) (func(int, int) error, func()) {
	mode := fs.String("test-confine", "full", "test builds only: full, drop or none")
	path := fs.String("test-send", "", "test builds only: a send path to try once after confinement")
	confine := func(sock, pipe int) error {
		var err error
		if src, err = source(*path); err != nil {
			return err
		}
		switch *mode {
		case "full":
			return sensorconfine.Confine(sock, pipe)
		case "drop":
			return dropAll()
		case "none":
			return nil
		}
		return fmt.Errorf("unknown -test-confine %q", *mode)
	}
	after := func() {
		if *path == "" {
			return
		}
		err := sendPath(*path)
		fmt.Fprintf(os.Stderr, "otsec-sensor-holder: test-send %s: %v\n", *path, err)
	}
	return confine, after
}

func marker(path string) []byte {
	f := make([]byte, 60)
	copy(f, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x00, 0x0c, 0x11, 0x88, 0xb5})
	copy(f[14:], "otsec-holder-test:"+path)
	return f
}

const sock = holder.SocketFD

// src is the source descriptor of splice or sendfile, made by source
// before confinement; -1 for every other path.
var src = -1

// source makes splice's or sendfile's source descriptor, a pipe's read end
// or a memfd, holding marker(path), and returns it; for every other path it
// makes nothing and returns -1. It runs before confinement: under the
// filter, pipe2 and memfd_create are themselves refused, so a source made
// after it would never reach splice or sendfile.
func source(path string) (int, error) {
	f := marker(path)
	switch path {
	case "splice":
		var p [2]int
		if err := unix.Pipe2(p[:], 0); err != nil {
			return -1, err
		}
		if _, err := unix.Write(p[1], f); err != nil {
			return -1, err
		}
		return p[0], nil
	case "sendfile":
		m, err := unix.MemfdCreate("otsec-holder-test", 0)
		if err != nil {
			return -1, err
		}
		if _, err := unix.Write(m, f); err != nil {
			return -1, err
		}
		return m, nil
	}
	return -1, nil
}

// sendPath tries one way to send, or to get a way to send, on the socket.
// Each is one of SL-T21's and SL-T22's paths.
func sendPath(path string) error {
	f := marker(path)
	switch path {
	case "write":
		_, err := unix.Write(sock, f)
		return err
	case "sendto":
		return unix.Sendto(sock, f, 0, nil)
	case "sendmsg":
		_, err := unix.SendmsgN(sock, f, nil, nil, 0)
		return err
	case "sendmmsg":
		iov := unix.Iovec{Base: &f[0]}
		iov.SetLen(len(f))
		var mm struct {
			hdr unix.Msghdr
			n   uint32
			_   uint32
		}
		mm.hdr.Iov, mm.hdr.Iovlen = &iov, 1
		if _, _, e := syscall.Syscall6(unix.SYS_SENDMMSG, sock, uintptr(unsafe.Pointer(&mm)), 1, 0, 0, 0); e != 0 {
			return e
		}
		return nil
	case "qdisc-bypass":
		if err := unix.SetsockoptInt(sock, unix.SOL_PACKET, unix.PACKET_QDISC_BYPASS, 1); err != nil {
			return err
		}
		_, err := unix.Write(sock, f)
		return err
	case "tx-ring":
		return txRing(f)
	case "socket-packet":
		s, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
		if err != nil {
			return err
		}
		ifi, err := boundIfindex()
		if err != nil {
			return err
		}
		return unix.Sendto(s, f, 0, &unix.SockaddrLinklayer{Ifindex: ifi, Halen: 6, Addr: [8]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}})
	case "socket-xdp":
		_, err := unix.Socket(unix.AF_XDP, unix.SOCK_RAW, 0)
		return err
	case "dup":
		d, err := unix.Dup(sock)
		if err != nil {
			return err
		}
		_, err = unix.Write(d, f)
		return err
	case "fcntl-dupfd":
		d, err := unix.FcntlInt(sock, unix.F_DUPFD_CLOEXEC, 10)
		if err != nil {
			return err
		}
		_, err = unix.Write(d, f)
		return err
	case "splice":
		_, err := unix.Splice(src, nil, sock, nil, len(f), 0)
		return err
	case "sendfile":
		var off int64
		_, err := unix.Sendfile(sock, src, &off, len(f))
		return err
	case "io_uring_setup":
		var params [120]byte // struct io_uring_params
		if _, _, e := syscall.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&params)), 0); e != 0 {
			return e
		}
		return nil
	case "io_setup":
		var ctx uint64
		if _, _, e := syscall.Syscall(unix.SYS_IO_SETUP, 1, uintptr(unsafe.Pointer(&ctx)), 0); e != 0 {
			return e
		}
		return nil
	}
	return fmt.Errorf("unknown -test-send %q", path)
}

// txRing sends f through a TPACKET_V1 transmit ring: one block of two
// frame slots, the frame at the slot's offset 32 (TPACKET_HDRLEN less the
// sockaddr_ll), its length at 8 and TP_STATUS_SEND_REQUEST at 0, then a
// send with no data, which flushes the ring.
func txRing(f []byte) error {
	req := unix.TpacketReq{Block_size: 4096, Block_nr: 1, Frame_size: 2048, Frame_nr: 2}
	if err := unix.SetsockoptTpacketReq(sock, unix.SOL_PACKET, unix.PACKET_TX_RING, &req); err != nil {
		return err
	}
	ring, err := unix.Mmap(sock, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return err
	}
	copy(ring[32:], f)
	binary.LittleEndian.PutUint32(ring[8:], uint32(len(f)))
	binary.LittleEndian.PutUint64(ring[0:], unix.TP_STATUS_SEND_REQUEST)
	return unix.Sendto(sock, nil, 0, nil)
}

func boundIfindex() (int, error) {
	sa, err := unix.Getsockname(sock)
	if err != nil {
		return 0, err
	}
	ll, ok := sa.(*unix.SockaddrLinklayer)
	if !ok {
		return 0, fmt.Errorf("the socket's address is %T", sa)
	}
	return ll.Ifindex, nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// dropAll drops every capability of every thread and sets no_new_privs,
// with no filter: SL-T21's stand-in holds a socket opened before the drop.
func dropAll() error {
	for c := uintptr(0); ; c++ {
		in, _, e := unix.RawSyscall(unix.SYS_PRCTL, unix.PR_CAPBSET_READ, c, 0)
		if e == unix.EINVAL {
			break
		}
		if e != 0 {
			return e
		}
		if in != 0 {
			if _, _, e := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_CAPBSET_DROP, c, 0); e != 0 {
				return e
			}
		}
	}
	if _, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0, 0); e != 0 {
		return e
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if _, _, e := allThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return e
	}
	if _, _, e := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); e != 0 {
		return e
	}
	return nil
}

// allThreadsSyscall is syscall.AllThreadsSyscall for pointer arguments,
// converted in the call expression (tests/security/uintptr_args_test.go).
//
//go:uintptrescapes
func allThreadsSyscall(trap, a1, a2, a3 uintptr) (uintptr, uintptr, syscall.Errno) {
	return syscall.AllThreadsSyscall(trap, a1, a2, a3)
}
