//go:build linux

package frames

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// Input is one pipe 1 and its interface.
type Input struct {
	Slot
	Pipe string // the FIFO the socket holder writes
}

// RunConfig is the command's configuration.
type RunConfig struct {
	Config
	Inputs         []Input
	Engine         string // pipe 2's FIFO, to the engine
	Agent          string // pipe 3's FIFO, to the agent
	EnginePipeSize int    // pipe 2's size; 0 is DefaultEnginePipeSize
}

// DefaultEnginePipeSize is pipe 2's size, as the holder's pipe 1. Setting
// it needs no capability up to /proc/sys/fs/pipe-max-size.
const DefaultEnginePipeSize = 1 << 20

// The exit codes. Every end of the stage ends its two outputs, so the
// engine and the agent read end-of-input (SL-3: each stage ends when its
// input ends).
const (
	ExitEnd     = 0 // a pipe 1 ended at a record's end
	ExitOpen    = 1 // a pipe could not be opened or set up
	ExitRefused = 2 // a pipe 1 stream was refused, or ended inside a record
	ExitAgent   = 3 // pipe 3 could not be written
	ExitEngine  = 4 // pipe 2 failed other than for room, or a record was torn
	ExitRead    = 5 // a read of a pipe 1 failed
)

var (
	errAgent  = errors.New("frames: pipe 3")
	errEngine = errors.New("frames: pipe 2")
)

// openFIFO opens path with a raw call, blocking and close-on-exec, as the
// holder's design asks of every program (holder doc.go, "The holder's
// end"), and checks it is a FIFO.
func openFIFO(path string, mode int) (int, error) {
	fd, err := unix.Open(path, mode|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("frames: %s: %w", path, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		unix.Close(fd)
		return -1, fmt.Errorf("frames: %s is not a FIFO (%v)", path, err)
	}
	return fd, nil
}

// fifoEngine writes pipe 2. A record goes in whole or not at all, and
// O_NONBLOCK keeps a write from ever waiting:
//   - A record of at most PIPE_BUF octets is written whole or not at all
//     by the kernel: EAGAIN, with nothing written, when the pipe has no
//     room for it (pipe(7)).
//   - A longer record is written only into an empty pipe that has the pages
//     for it. Into a pipe that holds anything, the kernel's page use is not
//     known from FIONREAD's octets, and a write can be cut short (D6's B4
//     and D3's N4 on #884). Such a record is dropped while the engine has
//     anything unread, and counted in drops_decoder like any other.
//
// A write the kernel cut short anyway would tear the stream, and ends the
// stage.
type fifoEngine struct {
	fd, pages int
}

// pipeBuf is Linux's PIPE_BUF.
const pipeBuf = 4096

func pagesOf(n int) int { return (n + 4095) / 4096 }

func (e *fifoEngine) Write(rec []byte) (bool, error) {
	if len(rec) > pipeBuf {
		used, err := unix.IoctlGetInt(e.fd, unix.TIOCINQ) // FIONREAD
		if err != nil {
			return false, fmt.Errorf("%w: FIONREAD: %v", errEngine, err)
		}
		if used != 0 || pagesOf(len(rec)) > e.pages {
			return false, nil
		}
	}
	for {
		n, err := unix.Write(e.fd, rec)
		switch {
		case err == unix.EINTR:
			continue
		case err == unix.EAGAIN:
			return false, nil
		case err != nil:
			return false, fmt.Errorf("%w: %v", errEngine, err)
		case n != len(rec):
			return false, fmt.Errorf("%w: a record torn at %d of %d octets", errEngine, n, len(rec))
		}
		return true, nil
	}
}

// fifoAgent writes pipe 3, waiting for room.
type fifoAgent struct{ fd int }

func (a fifoAgent) Write(b []byte) error {
	for len(b) > 0 {
		n, err := unix.Write(a.fd, b)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("%w: %v", errAgent, err)
		}
		b = b[n:]
	}
	return nil
}

// Run runs the stage until an input ends or a pipe fails, and returns its
// exit code. It opens its pipes in the design's order, pipe 1 of each
// interface, then pipe 3, then pipe 2 (holder doc.go, "The order of the
// opens"); each open waits for its peer's.
func Run(cfg RunConfig) int {
	if len(cfg.Inputs) != len(cfg.Slots) {
		return ExitOpen
	}
	var in []int
	for _, i := range cfg.Inputs {
		fd, err := openFIFO(i.Pipe, unix.O_RDONLY)
		if err != nil {
			return ExitOpen
		}
		in = append(in, fd)
	}
	afd, err := openFIFO(cfg.Agent, unix.O_WRONLY)
	if err != nil {
		return ExitOpen
	}
	efd, err := openFIFO(cfg.Engine, unix.O_WRONLY)
	if err != nil {
		return ExitOpen
	}
	size := cfg.EnginePipeSize
	if size == 0 {
		size = DefaultEnginePipeSize
	}
	got, err := unix.FcntlInt(uintptr(efd), unix.F_SETPIPE_SZ, size)
	if err != nil || got < size {
		return ExitOpen
	}
	if unix.SetNonblock(efd, true) != nil {
		return ExitOpen
	}
	for _, fd := range in {
		if unix.SetNonblock(fd, true) != nil {
			return ExitOpen
		}
	}
	st, err := NewStage(cfg.Config, time.Now, &fifoEngine{fd: efd, pages: got / 4096}, fifoAgent{afd})
	if err != nil {
		return ExitOpen
	}
	if err := st.Begin(); err != nil {
		return code(err)
	}
	rc := st.loop(cfg, in)
	st.Flush()  // the open portions' records at the end of input (CH-53)
	st.Finish() // the last counts, if the agent still reads
	return rc
}

func code(err error) int {
	switch {
	case err == nil:
		return ExitEnd
	case errors.Is(err, ErrRefused):
		return ExitRefused
	case errors.Is(err, errAgent):
		return ExitAgent
	case errors.Is(err, errEngine):
		return ExitEngine
	}
	return ExitRead
}

// maxReads bounds the reads of one pipe 1 in one pass, so that a busy
// interface does not starve another.
const maxReads = 64

func (s *Stage) loop(cfg RunConfig, in []int) int {
	buf := make([]byte, 1<<16)
	pfd := make([]unix.PollFd, len(in))
	for i, fd := range in {
		pfd[i] = unix.PollFd{Fd: int32(fd), Events: unix.POLLIN}
	}
	for {
		for i, fd := range in {
			slot := cfg.Inputs[i].Slot.Slot
		reads:
			for range maxReads {
				at := time.Now() // before the read: a record read after an empty read was written after at
				n, err := unix.Read(fd, buf)
				switch {
				case err == unix.EINTR:
					continue
				case err == unix.EAGAIN:
					s.Empty(slot, at)
					break reads
				case err != nil:
					return ExitRead
				case n == 0:
					return code(s.End(slot))
				}
				if err := s.Read(slot, buf[:n]); err != nil {
					return code(err)
				}
			}
		}
		next, err := s.Tick(time.Now())
		if err != nil {
			return code(err)
		}
		wait := int(time.Until(next).Milliseconds()) + 1
		if wait < 0 {
			wait = 0
		}
		if _, err := unix.Poll(pfd, wait); err != nil && err != unix.EINTR {
			return ExitRead
		}
	}
}
