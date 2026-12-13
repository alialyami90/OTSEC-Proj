//go:build linux

package holder

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe1"
)

// The fixed descriptor numbers the call filter compares (SL-3 item 1).
const (
	SocketFD = 3
	PipeFD   = 4
)

// DefaultPipeSize is pipe 1's size: Linux's default pipe-max-size, which an
// unprivileged process may set.
const DefaultPipeSize = 1 << 20

// Tick is the longest the holder goes without a counters record while it
// can write one. It is also the socket's receive timeout, so a quiet
// interface still gets its counts out.
const Tick = time.Second

// tagRoom is the octets of the buffer beyond the MTU: the Ethernet header
// and two VLAN tags (SL-3 item 1: the interface's largest frame with its
// tags).
const tagRoom = 14 + 8

// Exit codes after Confine, where the holder can write nothing to stderr.
// Each is a stop that the frame stage sees as the end of pipe 1.
const (
	ExitStop  = 0 // SIGTERM, SIGINT or SIGHUP
	ExitPipe  = 3 // EPIPE: the frame stage ended
	ExitRecv  = 4 // a receive failed other than by its timeout
	ExitWrite = 5 // a write to pipe 1 failed other than for room, or a record was refused
	ExitMeta  = 6 // a frame came without its timestamp or its PACKET_AUXDATA
	ExitStats = 7 // PACKET_STATISTICS could not be read: drops_driver would be unknown
)

// Config is what the holder's unit gives it.
type Config struct {
	Interface string // the monitoring interface
	Slot      uint8  // the interface's configured slot, carried in every record
	Pipe      string // pipe 1's FIFO, made by the host's set-up
	PipeSize  int    // pipe 1's size; 0 is DefaultPipeSize
	RcvBuf    int    // SO_RCVBUF; 0 keeps the kernel's default
}

// Holder holds the socket on SocketFD and pipe 1's write end on PipeFD.
// Every buffer is made in Open, so Run allocates nothing per frame.
type Holder struct {
	slot    uint8
	pipe    int // PipeFD; a unit test sets its own pipe
	maxCap  int
	rec     []byte // a frame record: its header, then the whole frame
	out     []byte // a continuation or counters record
	oob     []byte
	sa      unix.RawSockaddrLinklayer
	iov     unix.Iovec
	msg     unix.Msghdr
	counts  pipe1.Record
	lastOut time.Time
}

// Open opens pipe 1 and then the packet socket on cfg.Interface, sets every
// option either needs (the filter refuses setsockopt and fcntl after
// Confine), and places them on SocketFD and PipeFD. It needs CAP_NET_RAW.
// Every descriptor is a raw one (unix.Open, unix.Socket, unix.Dup3), never
// an os.File, whose finalizer would call close after Confine (D3's N4 on
// #865). The caller then calls signal.Notify and signal.Ignore(SIGPIPE),
// then sensorconfine.Confine(SocketFD, PipeFD), then Run.
func Open(cfg Config) (*Holder, error) {
	for _, fd := range []int{SocketFD, PipeFD} {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); !errors.Is(err, unix.EBADF) {
			return nil, fmt.Errorf("holder: descriptor %d is already open", fd)
		}
	}
	// Pipe 1 first, opened blocking: the open waits for the frame stage's.
	// The socket comes after it, so the holder holds a socket that can send,
	// with no filter, only for its own straight-line code (D3's N6 on #865).
	p, err := unix.Open(cfg.Pipe, unix.O_WRONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("holder: pipe 1: %w", err)
	}
	if p, err = place(p, PipeFD); err != nil {
		return nil, err
	}
	if err := checkPipe(p); err != nil {
		return nil, err
	}
	size := cfg.PipeSize
	if size == 0 {
		size = DefaultPipeSize
	}
	if got, err := unix.FcntlInt(uintptr(p), unix.F_SETPIPE_SZ, size); err != nil || got < size {
		return nil, fmt.Errorf("holder: pipe 1's size %d: got %d, %v", size, got, err)
	}
	if err := unix.SetNonblock(p, true); err != nil {
		return nil, fmt.Errorf("holder: pipe 1 O_NONBLOCK: %w", err)
	}

	// Protocol 0 receives nothing until the bind names the interface, so
	// no frame of another interface is ever queued.
	s, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("holder: packet socket: %w", err)
	}
	if s, err = place(s, SocketFD); err != nil {
		return nil, err
	}
	ifr, err := unix.NewIfreq(cfg.Interface)
	if err != nil {
		return nil, fmt.Errorf("holder: interface %q: %w", cfg.Interface, err)
	}
	if err := unix.IoctlIfreq(s, unix.SIOCGIFINDEX, ifr); err != nil {
		return nil, fmt.Errorf("holder: interface %q: %w", cfg.Interface, err)
	}
	index := int(ifr.Uint32())
	if err := unix.IoctlIfreq(s, unix.SIOCGIFMTU, ifr); err != nil {
		return nil, fmt.Errorf("holder: MTU of %q: %w", cfg.Interface, err)
	}
	maxCap := int(ifr.Uint32()) + tagRoom
	if maxCap > pipe1.MaxCapLen {
		return nil, fmt.Errorf("holder: MTU of %q is %d; pipe 1 carries frames of at most %d octets", cfg.Interface, maxCap-tagRoom, pipe1.MaxCapLen)
	}
	if err := unix.Bind(s, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: index}); err != nil {
		return nil, fmt.Errorf("holder: bind to %q: %w", cfg.Interface, err)
	}
	opts := []struct {
		name string
		set  func() error
	}{
		{"PACKET_AUXDATA", func() error { return unix.SetsockoptInt(s, unix.SOL_PACKET, unix.PACKET_AUXDATA, 1) }},
		{"SO_TIMESTAMPNS", func() error { return unix.SetsockoptInt(s, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1) }},
		{"promiscuous membership", func() error {
			return unix.SetsockoptPacketMreq(s, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP,
				&unix.PacketMreq{Ifindex: int32(index), Type: unix.PACKET_MR_PROMISC})
		}},
		{"SO_RCVTIMEO", func() error {
			tv := unix.NsecToTimeval(Tick.Nanoseconds())
			return unix.SetsockoptTimeval(s, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
		}},
	}
	if cfg.RcvBuf > 0 {
		opts = append(opts, struct {
			name string
			set  func() error
		}{"SO_RCVBUF", func() error { return unix.SetsockoptInt(s, unix.SOL_SOCKET, unix.SO_RCVBUF, cfg.RcvBuf) }})
	}
	for _, o := range opts {
		if err := o.set(); err != nil {
			return nil, fmt.Errorf("holder: %s: %w", o.name, err)
		}
	}

	h := &Holder{
		slot:   cfg.Slot,
		pipe:   PipeFD,
		maxCap: maxCap,
		rec:    make([]byte, pipe1.FrameHeaderLen+maxCap),
		out:    make([]byte, pipe1.MaxRecord),
		// SCM_TIMESTAMPNS (16 octets) and PACKET_AUXDATA (20), each after a
		// 16-octet header, with room for one more the kernel may add.
		oob:    make([]byte, 3*unix.CmsgSpace(32)),
		counts: pipe1.Record{Kind: pipe1.KindCounters, Slot: cfg.Slot},
	}
	h.iov.Base = &h.rec[pipe1.FrameHeaderLen]
	h.iov.SetLen(maxCap)
	h.msg.Name = (*byte)(unsafe.Pointer(&h.sa))
	h.msg.Iov = &h.iov
	h.msg.Iovlen = 1
	h.msg.Control = &h.oob[0]
	return h, nil
}

// place moves fd to the fixed number want, unless it is there already.
func place(fd, want int) (int, error) {
	if fd == want {
		return fd, nil
	}
	if err := unix.Dup3(fd, want, unix.O_CLOEXEC); err != nil {
		return 0, fmt.Errorf("holder: move descriptor %d to %d: %w", fd, want, err)
	}
	unix.Close(fd)
	return want, nil
}

// checkPipe is the holder's guard on its end of the handoff (the package
// comment): a FIFO, owned by root, with no permission bit for other.
func checkPipe(fd int) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("holder: pipe 1: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return errors.New("holder: pipe 1 is not a FIFO")
	}
	if st.Uid != 0 || st.Mode&0o007 != 0 {
		return fmt.Errorf("holder: pipe 1 is owned by %d with mode %#o; want root and no permission for other", st.Uid, st.Mode&0o777)
	}
	return nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// Run copies frames from the socket into pipe 1 until it must stop, and
// returns the exit code. Call it only after Confine. It writes the start
// record and a first counters record, then for each frame: one frame
// record, and continuations for a frame longer than one record. It never
// waits on the pipe: a frame it has no room for is dropped and counted.
func (h *Holder) Run() int {
	start := pipe1.Record{Kind: pipe1.KindStart, Version: pipe1.Version, Slot: h.slot, MaxCap: uint32(h.maxCap)}
	n, err := start.Encode(h.out)
	if err != nil {
		return ExitWrite
	}
	if code := h.write(h.out[:n]); code != 0 {
		if code == codeFull {
			return ExitWrite // a stream must begin with its start record
		}
		return code
	}
	if code := h.counters(); code > 0 {
		return code
	}
	for {
		if time.Since(h.lastOut) >= Tick {
			if code := h.counters(); code > 0 {
				return code
			}
		}
		h.msg.SetControllen(len(h.oob))
		h.msg.Namelen = uint32(unsafe.Sizeof(h.sa))
		r, _, e := syscall.Syscall(unix.SYS_RECVMSG, SocketFD, uintptr(unsafe.Pointer(&h.msg)), unix.MSG_TRUNC)
		if e == unix.EAGAIN || e == unix.EINTR {
			continue
		}
		if e != 0 {
			return ExitRecv
		}
		if code := h.frame(int(r)); code > 0 {
			return code
		}
	}
}

// codeFull is write's result for a pipe with no room. It is never an exit
// code.
const codeFull = -1

// frame handles one received frame of length n (its length on the wire,
// MSG_TRUNC), which sits at h.rec[FrameHeaderLen:].
func (h *Holder) frame(n int) int {
	c := &h.counts
	c.Received++
	if h.sa.Pkttype == unix.PACKET_OUTGOING {
		c.FramesOutgoing++
	}
	if n > h.maxCap {
		c.FramesOverlong++ // counted from the kernel's length, never passed cut
		return 0
	}
	ts, aux, ok := meta(h.oob[:h.msg.Controllen])
	if !ok || h.msg.Flags&unix.MSG_CTRUNC != 0 {
		return ExitMeta
	}
	r := pipe1.Record{Kind: pipe1.KindFrame, PktType: h.sa.Pkttype, Slot: h.slot, OrigLen: aux.Len,
		CapLen: uint32(n), TimeNS: uint64(ts), Data: h.rec[pipe1.FrameHeaderLen : pipe1.FrameHeaderLen+min(n, pipe1.MaxFirstChunk)]}
	if aux.Status&unix.TP_STATUS_VLAN_VALID != 0 {
		r.Flags |= pipe1.FlagVLAN
		r.VLANTCI = aux.Vlan_tci
	}
	if aux.Status&unix.TP_STATUS_VLAN_TPID_VALID != 0 {
		r.Flags |= pipe1.FlagTPID
		r.VLANTPID = aux.Vlan_tpid
	}
	return h.emit(&r, h.rec[pipe1.FrameHeaderLen:pipe1.FrameHeaderLen+n])
}

// emit writes a frame record and its continuations. A pipe with no room
// for any one of them drops the frame there and counts it once: the frame
// stage discards a frame whose continuations stop (pipe 1's stream rules).
func (h *Holder) emit(r *pipe1.Record, frame []byte) int {
	n, err := r.Encode(h.rec)
	if err != nil {
		return ExitWrite
	}
	if code := h.write(h.rec[:n]); code != 0 {
		return h.dropped(code)
	}
	for off := pipe1.MaxFirstChunk; off < len(frame); {
		c := min(len(frame)-off, pipe1.MaxContChunk)
		cont := pipe1.Record{Kind: pipe1.KindCont, Offset: uint32(off), Data: frame[off : off+c]}
		n, err := cont.Encode(h.out)
		if err != nil {
			return ExitWrite
		}
		if code := h.write(h.out[:n]); code != 0 {
			return h.dropped(code)
		}
		off += c
	}
	return 0
}

func (h *Holder) dropped(code int) int {
	if code == codeFull {
		h.counts.DropsHolder++
		return 0
	}
	return code
}

// counters reads the kernel's drop count and writes a counters record. A
// full pipe skips the record, never the count: every count is cumulative.
func (h *Holder) counters() int {
	st, err := unix.GetsockoptTpacketStats(SocketFD, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	if err != nil {
		return ExitStats
	}
	h.counts.DropsDriver += uint64(st.Drops) // a read resets the kernel's count (C13 0.2, A1)
	h.lastOut = time.Now()
	n, err := h.counts.Encode(h.out)
	if err != nil {
		return ExitWrite
	}
	if code := h.write(h.out[:n]); code > 0 {
		return code
	}
	return 0
}

// write writes one record with one write(2). A record is at most PIPE_BUF
// octets, so the kernel writes it whole or not at all: codeFull, never a
// part.
func (h *Holder) write(b []byte) int {
	for {
		n, err := unix.Write(h.pipe, b)
		switch {
		case err == unix.EINTR:
			continue
		case err == unix.EAGAIN:
			return codeFull
		case err == unix.EPIPE:
			return ExitPipe
		case err != nil || n != len(b):
			return ExitWrite
		}
		return 0
	}
}

// meta reads the receive timestamp (SCM_TIMESTAMPNS) and PACKET_AUXDATA
// from a control buffer laid out as linux/amd64's cmsghdr: an 8-octet
// length, the level and the type, then the data at 16. These are the
// kernel's own records about the frame; the frame's bytes are not read.
func meta(b []byte) (ts int64, aux unix.TpacketAuxdata, ok bool) {
	var haveTS, haveAux bool
	le := binary.LittleEndian
	for len(b) >= unix.SizeofCmsghdr {
		l := le.Uint64(b)
		if l < unix.SizeofCmsghdr || l > uint64(len(b)) {
			return 0, aux, false
		}
		level, typ, data := int32(le.Uint32(b[8:])), int32(le.Uint32(b[12:])), b[unix.SizeofCmsghdr:l]
		switch {
		case level == unix.SOL_SOCKET && typ == unix.SCM_TIMESTAMPNS && len(data) >= 16:
			ts = int64(le.Uint64(data))*1e9 + int64(le.Uint64(data[8:]))
			haveTS = true
		case level == unix.SOL_PACKET && typ == unix.PACKET_AUXDATA && len(data) >= 20: // struct tpacket_auxdata
			aux = unix.TpacketAuxdata{Status: le.Uint32(data), Len: le.Uint32(data[4:]), Snaplen: le.Uint32(data[8:]),
				Mac: le.Uint16(data[12:]), Net: le.Uint16(data[14:]), Vlan_tci: le.Uint16(data[16:]), Vlan_tpid: le.Uint16(data[18:])}
			haveAux = true
		}
		next := (l + 7) &^ 7
		if next >= uint64(len(b)) {
			break
		}
		b = b[next:]
	}
	return ts, aux, haveTS && haveAux
}
