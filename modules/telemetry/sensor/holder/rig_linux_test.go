package holder

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe1"
)

// The rig legs that run with the holder alone (brief P4-4-SB-S2), on a
// veth pair between two network namespaces, as tests/integration/
// sensor_rig/rig_netns.py makes them: tap0 in the rig's namespace, mon0 in
// the sensor's, no address, IPv6 and ARP off. Nothing touches a real NIC.
// Every frame comes from a GT-PCAP file or from this file.
//
// The holder is the binary at $OTSEC_HOLDER_RIG, built as docs/release.md
// §1 builds a release, started by root under its call filter, reading
// mon0 and writing a FIFO this test reads as the frame stage would. Root
// is needed for the namespaces and the packet sockets. Without the
// variable the legs skip; with OTSEC_HOLDER_RIG_REQUIRED=1 a skip fails.
// Evidence class: CI-Linux, on the hosted runner's kernel, `simulated`.

const (
	rigBinEnv      = "OTSEC_HOLDER_RIG"
	rigPcapsEnv    = "OTSEC_HOLDER_PCAPS"
	rigRequiredEnv = "OTSEC_HOLDER_RIG_REQUIRED"
	rigMTU         = 9000
)

func rigBin(t *testing.T) string {
	t.Helper()
	bin := os.Getenv(rigBinEnv)
	why := ""
	switch {
	case bin == "":
		why = rigBinEnv + " is not set"
	case os.Geteuid() != 0:
		why = "the rig needs root"
	}
	if why != "" {
		if os.Getenv(rigRequiredEnv) == "1" {
			t.Fatalf("required rig leg cannot run: %s", why)
		}
		t.Skip(why)
	}
	return bin
}

func run(t *testing.T, args ...string) string {
	t.Helper()
	b, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, b)
	}
	return string(b)
}

type rig struct{ rigNS, senNS string }

// newRig makes the two namespaces and the pair, tap0's MTU rigMTU and
// mon0's monMTU, both up.
func newRig(t *testing.T, monMTU int) *rig {
	t.Helper()
	tag := fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano()%100000)
	r := &rig{"otsec-hrig-" + tag, "otsec-hsen-" + tag}
	t.Cleanup(func() {
		exec.Command("ip", "netns", "del", r.rigNS).Run()
		exec.Command("ip", "netns", "del", r.senNS).Run()
	})
	for _, ns := range []string{r.rigNS, r.senNS} {
		run(t, "ip", "netns", "add", ns)
		for _, scope := range []string{"all", "default"} {
			run(t, "ip", "netns", "exec", ns, "sysctl", "-q", "-w", "net.ipv6.conf."+scope+".disable_ipv6=1")
		}
	}
	run(t, "ip", "-n", r.rigNS, "link", "add", "tap0", "type", "veth", "peer", "name", "mon0", "netns", r.senNS)
	run(t, "ip", "-n", r.rigNS, "link", "set", "tap0", "arp", "off", "promisc", "on", "mtu", fmt.Sprint(rigMTU), "up")
	run(t, "ip", "-n", r.senNS, "link", "set", "mon0", "arp", "off", "promisc", "on", "mtu", fmt.Sprint(monMTU), "up")
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(run(t, "ip", "-n", r.senNS, "link", "show", "mon0"), "LOWER_UP") {
		if time.Now().After(deadline) {
			t.Fatal("mon0 never came up")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return r
}

// packetSocket opens a packet socket bound to ifname in namespace ns.
func packetSocket(t *testing.T, ns, ifname string) int {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	here, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(here)
	there, err := unix.Open("/run/netns/"+ns, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(there)
	if err := unix.Setns(there, unix.CLONE_NEWNET); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Setns(here, unix.CLONE_NEWNET); err != nil {
			panic(err) // the thread would stay in the rig's namespace
		}
	}()
	s, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	ifr, err := unix.NewIfreq(ifname)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlIfreq(s, unix.SIOCGIFINDEX, ifr); err != nil {
		t.Fatal(err)
	}
	if err := unix.Bind(s, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: int(ifr.Uint32())}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(s) })
	return s
}

// got is a frame read from pipe 1, with its stripped tag put back where
// it was, as libpcap does and as the frame stage will (S3a).
type got struct {
	frame []byte
	rec   pipe1.Record
}

func withTag(r pipe1.Record, data []byte) []byte {
	if r.Flags&pipe1.FlagVLAN == 0 {
		return bytes.Clone(data)
	}
	tpid := uint16(0x8100)
	if r.Flags&pipe1.FlagTPID != 0 {
		tpid = r.VLANTPID
	}
	out := append(bytes.Clone(data[:12]), byte(tpid>>8), byte(tpid), byte(r.VLANTCI>>8), byte(r.VLANTCI))
	return append(out, data[12:]...)
}

// reader reads pipe 1 as the frame stage would: the start record, then
// records through the Assembler, until end-of-input or an error.
type reader struct {
	mu       sync.Mutex
	frames   []got
	counters []pipe1.Record
	started  chan struct{}
	done     chan struct{}
	err      error // nil after a clean end-of-input
	f        *os.File
}

// newReader opens the FIFO (the open waits for the holder's), and reads
// once hold is closed. A nil hold reads at once.
func newReader(t *testing.T, fifo string, hold <-chan struct{}) *reader {
	r := &reader{started: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(r.done)
		f, err := os.Open(fifo)
		if err != nil {
			r.err = err
			return
		}
		r.mu.Lock()
		r.f = f
		r.mu.Unlock()
		defer f.Close()
		if hold != nil {
			<-hold
		}
		r.err = r.read(f)
	}()
	return r
}

func (r *reader) read(f io.Reader) error {
	var buf []byte
	chunk := make([]byte, 1<<16)
	fill := func() error {
		n, err := f.Read(chunk)
		buf = append(buf, chunk[:n]...)
		return err
	}
	for len(buf) < pipe1.StartLen {
		if err := fill(); err != nil {
			return fmt.Errorf("before the start record: %w", err)
		}
	}
	start, err := pipe1.DecodeStart(buf)
	if err != nil {
		return err
	}
	buf = buf[pipe1.StartLen:]
	close(r.started)
	a := pipe1.NewAssembler(start)
	for {
		rec, n, err := pipe1.Decode(buf)
		if errors.Is(err, pipe1.ErrShort) {
			if err := fill(); err == io.EOF {
				if len(buf) != 0 {
					return fmt.Errorf("end-of-input inside a record (%d octets)", len(buf))
				}
				return nil
			} else if err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		out, done, err := a.Add(rec)
		if err != nil {
			return err
		}
		buf = buf[n:]
		if !done {
			continue
		}
		r.mu.Lock()
		if out.Kind == pipe1.KindCounters {
			r.counters = append(r.counters, out)
		} else {
			r.frames = append(r.frames, got{withTag(out, out.Data), out})
		}
		r.mu.Unlock()
	}
}

func (r *reader) snapshot() ([]got, []pipe1.Record) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.frames), slices.Clone(r.counters)
}

// waitFor polls cond on the reader's records until it holds, or fails.
func (r *reader) waitFor(t *testing.T, what string, d time.Duration, cond func([]got, []pipe1.Record) bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		f, c := r.snapshot()
		if cond(f, c) {
			return
		}
		select {
		case <-r.done:
			if f, c := r.snapshot(); cond(f, c) {
				return
			}
			t.Fatalf("pipe 1 ended (%v) before %s; %d frames, last counters %+v", r.err, what, len(f), last(c))
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s within %v; %d frames, last counters %+v", what, d, len(f), last(c))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func last(c []pipe1.Record) pipe1.Record {
	if len(c) == 0 {
		return pipe1.Record{}
	}
	return c[len(c)-1]
}

type holderProc struct {
	cmd    *exec.Cmd
	stderr bytes.Buffer
}

// startHolder makes the FIFO as root, mode 0600, and starts the holder in
// the sensor's namespace with an empty environment, as its unit does.
func startHolder(t *testing.T, bin string, r *rig, hold <-chan struct{}, args ...string) (*holderProc, *reader) {
	t.Helper()
	fifo := filepath.Join(t.TempDir(), "p1")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	rd := newReader(t, fifo, hold)
	h := &holderProc{}
	h.cmd = exec.Command("ip", append([]string{"netns", "exec", r.senNS, bin, "-interface", "mon0", "-slot", "1", "-pipe", fifo}, args...)...)
	h.cmd.Env = []string{}
	h.cmd.Stderr = &h.stderr
	if err := h.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		h.cmd.Process.Kill()
		h.cmd.Wait()
	})
	if hold == nil {
		select {
		case <-rd.started:
		case <-rd.done:
			t.Fatalf("pipe 1 ended before its start record: %v; holder: %s", rd.err, h.stderr.String())
		case <-time.After(10 * time.Second):
			t.Fatalf("no start record; holder: %s", h.stderr.String())
		}
	}
	return h, rd
}

// stop ends the holder with SIGTERM and returns its exit status.
func (h *holderProc) stop(t *testing.T) syscall.WaitStatus {
	t.Helper()
	h.cmd.Process.Signal(syscall.SIGTERM)
	return h.wait(t)
}

func (h *holderProc) wait(t *testing.T) syscall.WaitStatus {
	t.Helper()
	done := make(chan struct{})
	go func() { h.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the holder did not end")
	}
	return h.cmd.ProcessState.Sys().(syscall.WaitStatus)
}

// numbered is a frame of the local experimental EtherType 0x88B5 from a
// locally administered MAC, carrying its index, n octets long.
func numbered(i, n int) []byte {
	f := make([]byte, n)
	copy(f, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x00, 0x0c, 0x11, 0x88, 0xb5})
	binary.BigEndian.PutUint32(f[14:], uint32(i))
	return f
}

func send(t *testing.T, s int, f []byte) {
	t.Helper()
	if _, err := unix.Write(s, f); err != nil {
		t.Fatalf("send %d octets: %v", len(f), err)
	}
}

// readPcap reads a classic pcap file of Ethernet frames, in microseconds or
// nanoseconds, either byte order.
func readPcap(path string) ([][]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) < 24 {
		return nil, errors.New("short header")
	}
	var bo binary.ByteOrder
	switch m := binary.LittleEndian.Uint32(b); m {
	case 0xa1b2c3d4, 0xa1b23c4d:
		bo = binary.LittleEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
		bo = binary.BigEndian
	default:
		return nil, fmt.Errorf("not a classic pcap (magic %#x)", m)
	}
	if lt := bo.Uint32(b[20:]); lt != 1 {
		return nil, fmt.Errorf("link type %d, not Ethernet", lt)
	}
	var frames [][]byte
	for b = b[24:]; len(b) > 0; {
		if len(b) < 16 {
			return nil, errors.New("short record header")
		}
		incl, orig := int(bo.Uint32(b[8:])), int(bo.Uint32(b[12:]))
		if incl != orig || len(b) < 16+incl {
			return nil, fmt.Errorf("a cut or short record (%d of %d)", incl, orig)
		}
		frames = append(frames, b[16:16+incl])
		b = b[16+incl:]
	}
	return frames, nil
}

// TestRigGTPCAP is the toolchain-bump guard (v2 §1 S2-D3 conditions; D3's
// answer 1 on #841) and W-1's holder half with nothing dropped: every
// GT-PCAP capture in $OTSEC_HOLDER_PCAPS replayed onto tap0, in batches
// that wait for the reader, through the holder under its filter. Every
// frame arrives once, complete and in order by hash, its stripped VLAN tag
// put back; the holder's counts balance (replayed = passed + drops_holder
// + frames_overlong + drops_driver, each loss 0); and the holder lives to
// the end and stops with ExitStop on SIGTERM, not by a kill. A holder that
// lost the tag fails the hash on every tagged frame, so the leg fails when
// the captures hold no tagged frame (D6's N5 on #865); the workflow's
// control runs it over a set with none.
//
// One frame is dropped by the kernel before any packet socket sees it, and
// the leg names it by hash (kernelDropped): it must be ap30-vlan-runt.pcap's
// frame 2, it must never arrive, and every other frame must arrive once and
// in order (D1's ruling 7301564247 on #872). Any other frame dropped fails
// the leg, and a failed leg names the first frame not read in order, by
// file, frame and hash; the workflow's control names no frame, so the leg
// fails naming the runt (D6's N2 on #872).
func TestRigGTPCAP(t *testing.T) {
	bin := rigBin(t)
	dir := os.Getenv(rigPcapsEnv)
	if dir == "" {
		t.Fatal(rigPcapsEnv + " is not set")
	}
	var files []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".pcap") {
			files = append(files, p)
		}
		return err
	})
	slices.Sort(files)
	if len(files) == 0 {
		t.Fatalf("no .pcap under %s", dir)
	}
	r := newRig(t, rigMTU)
	h, rd := startHolder(t, bin, r, nil)
	tap := packetSocket(t, r.rigNS, "tap0")
	var want [][32]byte
	var where, dropped []string
	defer func() {
		if t.Failed() {
			g, _ := rd.snapshot()
			for i := range want {
				if i >= len(g) || sha256.Sum256(g[i].frame) != want[i] {
					t.Logf("the first frame not read in order: %s, %x", where[i], want[i])
					break
				}
			}
		}
	}()
	tagged, replayed := 0, 0
	// A batch waits for the reader, so the socket's default buffer never
	// overflows: 32 frames of at most the pair's MTU fit in it.
	const batch = 32
	for _, p := range files {
		frames, err := readPcap(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		for i, f := range frames {
			if len(f) > rigMTU+18 {
				t.Fatalf("%s frame %d: %d octets, over the pair's MTU", p, i+1, len(f))
			}
			if et := binary.BigEndian.Uint16(f[12:]); et == 0x8100 || et == 0x88a8 {
				tagged++
			}
			send(t, tap, f)
			replayed++
			sum := sha256.Sum256(f)
			if hex.EncodeToString(sum[:]) == kernelDropped {
				dropped = append(dropped, fmt.Sprintf("%s frame %d", filepath.Base(p), i+1))
				continue
			}
			want = append(want, sum)
			where = append(where, fmt.Sprintf("%s frame %d", filepath.Base(p), i+1))
			if len(want)%batch == 0 {
				n := len(want)
				rd.waitFor(t, fmt.Sprintf("frame %d", n), 10*time.Second, func(g []got, _ []pipe1.Record) bool { return len(g) >= n })
			}
		}
		t.Logf("%s: %d frames", filepath.Base(p), len(frames))
	}
	if tagged == 0 {
		t.Fatalf("no VLAN-tagged frame in the captures under %s: the tag would go unchecked", dir)
	}
	if kernelDropped != "" && (len(dropped) != 1 || dropped[0] != "ap30-vlan-runt.pcap frame 2") {
		t.Fatalf("the frame named as dropped by the kernel (%s) was replayed as %v, want once, as ap30-vlan-runt.pcap frame 2", kernelDropped, dropped)
	}
	n := uint64(len(want))
	rd.waitFor(t, "the counters of every frame", 15*time.Second, func(g []got, c []pipe1.Record) bool {
		return len(g) >= len(want) && last(c).Received >= n
	})
	frames, counters := rd.snapshot()
	if len(frames) != len(want) {
		t.Fatalf("%d frames read for %d replayed", len(frames), len(want))
	}
	for i, g := range frames {
		if sum := sha256.Sum256(g.frame); hex.EncodeToString(sum[:]) == kernelDropped {
			t.Fatalf("frame %d is the one named as dropped by the kernel (%s): it arrived", i+1, kernelDropped)
		}
		if sha256.Sum256(g.frame) != want[i] {
			t.Fatalf("frame %d differs from what was replayed (tag flags %#x)", i+1, g.rec.Flags)
		}
	}
	c := last(counters)
	if c.Received != n || c.DropsHolder != 0 || c.FramesOverlong != 0 || c.FramesOutgoing != 0 || c.DropsDriver != 0 {
		t.Fatalf("counters %+v for %d replayed", c, n)
	}
	if ws := h.stop(t); !ws.Exited() || ws.ExitStatus() != ExitStop {
		t.Fatalf("the holder ended with %v; stderr %q", ws, h.stderr.String())
	}
	<-rd.done
	if rd.err != nil {
		t.Fatalf("pipe 1 after the stop: %v", rd.err)
	}
	t.Logf("%d captures, %d frames replayed (%d tagged); %d read in order by hash; dropped by the kernel before the socket, not read: %s (%v); counters %+v", len(files), replayed, tagged, n, kernelDropped, dropped, c)
}

// kernelDropped is the SHA-256 of ap30-vlan-runt.pcap's frame 2, a 16-octet
// 802.1Q frame with no inner EtherType (GT-PCAP's ap30 labels, case 2). The
// kernel drops it before any packet socket sees it (measured here, on the
// runner's kernel). By D4's reading of the kernel source (desk),
// skb_vlan_untag in __netif_receive_skb_core frees any 802.1Q or 802.1ad
// frame under 20 octets before the packet taps. None of the holder's
// counters counts it (doc.go, "What the holder cannot see").
const kernelDropped = "7a130fa01734508b24cd83bff0b4c4f634111d5a67db38feff0783a5c3caac64"

// timed replays count frames of size octets, one every gap, and returns
// each frame's send time (wall clock, read just before the send).
func timed(t *testing.T, s, count, size int, gap time.Duration) []int64 {
	t.Helper()
	sent := make([]int64, count)
	t0 := time.Now()
	for i := range count {
		if d := time.Until(t0.Add(time.Duration(i) * gap)); d > 0 {
			time.Sleep(d)
		}
		sent[i] = time.Now().UnixNano()
		send(t, s, numbered(i, size))
	}
	return sent
}

// checkTimes: each frame read carries the kernel's receive time, within
// bound after its send time. A holder that stamped frames with its own
// clock when it read the socket is off by the time it was stopped
// (TestRigStoppedHolder). The kernel sets the time before the holder
// reads, so the times cannot show whether the holder waited on pipe 1:
// drops_holder shows that (D6's N4 on #865).
func checkTimes(t *testing.T, frames []got, sent []int64, bound time.Duration) {
	t.Helper()
	for _, g := range frames {
		i := int(binary.BigEndian.Uint32(g.frame[14:]))
		if d := int64(g.rec.TimeNS) - sent[i]; d < 0 || d > bound.Nanoseconds() {
			t.Fatalf("frame %d: receive time %d ns from its send time, outside [0, %v]", i, d, bound)
		}
	}
}

// TestRigPausedReader is P-4's holder half: the reader opens pipe 1 and
// reads nothing for 2.5 s while 200 frames are replayed, one every 10 ms.
// Every frame then arrives with the kernel's receive time, within 50 ms
// after its send time, so the pause does not show in the times, and
// nothing is dropped (1 MiB of pipe holds them). The holder keeps reading
// here; TestRigStoppedHolder stops the holder itself.
func TestRigPausedReader(t *testing.T) {
	bin := rigBin(t)
	r := newRig(t, 1500)
	hold := make(chan struct{})
	h, rd := startHolder(t, bin, r, hold)
	tap := packetSocket(t, r.rigNS, "tap0")
	time.Sleep(300 * time.Millisecond) // the holder confined, its socket bound
	paused := time.Now()
	sent := timed(t, tap, 200, 200, 10*time.Millisecond)
	time.Sleep(time.Until(paused.Add(2500 * time.Millisecond)))
	close(hold)
	rd.waitFor(t, "200 frames", 10*time.Second, func(g []got, c []pipe1.Record) bool {
		return len(g) == 200 && last(c).Received == 200
	})
	frames, counters := rd.snapshot()
	checkTimes(t, frames, sent, 50*time.Millisecond)
	if c := last(counters); c.DropsHolder != 0 || c.DropsDriver != 0 {
		t.Fatalf("counters %+v", c)
	}
	h.stop(t)
}

// TestRigStoppedHolder is P-4's holder half for the holder's time source
// (D6's N3 on #865): the holder itself is stopped with SIGSTOP for 2.5 s
// while 100 frames are replayed, one every 10 ms, then continued. Every
// frame then carries the kernel's receive time, within 50 ms after its
// send time, and nothing is dropped. A holder that stamped frames with its
// own clock would be off by up to the stop; the workflow's control builds
// one and fails on it.
func TestRigStoppedHolder(t *testing.T) {
	bin := rigBin(t)
	r := newRig(t, 1500)
	h, rd := startHolder(t, bin, r, nil)
	tap := packetSocket(t, r.rigNS, "tap0")
	time.Sleep(300 * time.Millisecond) // the holder confined, its socket bound
	if err := h.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	stopped := time.Now()
	sent := timed(t, tap, 100, 200, 10*time.Millisecond)
	time.Sleep(time.Until(stopped.Add(2500 * time.Millisecond)))
	if err := h.cmd.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	rd.waitFor(t, "100 frames", 10*time.Second, func(g []got, c []pipe1.Record) bool {
		return len(g) == 100 && last(c).Received == 100
	})
	frames, counters := rd.snapshot()
	checkTimes(t, frames, sent, 50*time.Millisecond)
	if c := last(counters); c.DropsHolder != 0 || c.DropsDriver != 0 {
		t.Fatalf("counters %+v", c)
	}
	h.stop(t)
}

// TestRigContinuation (D6's N2 on #865): a 9,000-octet frame, sent after
// the holder's first counters record so that the holder's shared record
// buffer holds that record's octets, goes through the continuation path
// and arrives whole. The workflow's control builds a holder whose Encode
// leaves a continuation's reserved octets as the buffer holds them, and
// the leg fails on it with ErrReserved.
func TestRigContinuation(t *testing.T) {
	bin := rigBin(t)
	r := newRig(t, rigMTU)
	h, rd := startHolder(t, bin, r, nil)
	rd.waitFor(t, "the first counters record", 5*time.Second, func(_ []got, c []pipe1.Record) bool { return len(c) > 0 })
	tap := packetSocket(t, r.rigNS, "tap0")
	f := numbered(0, 9000)
	for i := 18; i < len(f); i++ {
		f[i] = byte(i) // so a chunk out of place shows
	}
	send(t, tap, f)
	rd.waitFor(t, "the 9,000-octet frame", 5*time.Second, func(g []got, _ []pipe1.Record) bool { return len(g) == 1 })
	frames, _ := rd.snapshot()
	if !bytes.Equal(frames[0].frame, f) {
		t.Fatalf("the frame arrived as %d octets, not the 9,000 sent", len(frames[0].frame))
	}
	if ws := h.stop(t); !ws.Exited() || ws.ExitStatus() != ExitStop {
		t.Fatalf("the holder ended with %v; stderr %q", ws, h.stderr.String())
	}
	<-rd.done
	if rd.err != nil {
		t.Fatalf("pipe 1 after the stop: %v", rd.err)
	}
}

// TestRigFullPipe is W-5's holder half and W-1's with drops forced in the
// holder: pipe 1 is one page and the reader reads nothing while 300
// frames of 1,000 octets are replayed, one every 2 ms. drops_holder rises,
// and replayed = passed + drops_holder + frames_overlong + drops_driver. It
// is drops_holder that shows the holder does not wait on the pipe: a
// holder that waited would lose nothing and count no drop. The passed
// frames' times, within 50 ms of their send times, are the kernel's and
// would hold either way (D6's N4 on #865).
func TestRigFullPipe(t *testing.T) {
	bin := rigBin(t)
	r := newRig(t, 1500)
	hold := make(chan struct{})
	h, rd := startHolder(t, bin, r, hold, "-pipe-size", "4096")
	tap := packetSocket(t, r.rigNS, "tap0")
	time.Sleep(300 * time.Millisecond)
	sent := timed(t, tap, 300, 1000, 2*time.Millisecond)
	time.Sleep(1500 * time.Millisecond) // a counters record waits too
	close(hold)
	rd.waitFor(t, "the counters of 300 frames", 10*time.Second, func(_ []got, c []pipe1.Record) bool {
		return last(c).Received == 300
	})
	frames, counters := rd.snapshot()
	c := last(counters)
	if c.DropsHolder == 0 {
		t.Fatalf("no drop counted with a one-page pipe: %+v", c)
	}
	if passed := uint64(len(frames)); passed+c.DropsHolder+c.FramesOverlong+c.DropsDriver != 300 {
		t.Fatalf("%d passed and counters %+v do not account for 300", passed, c)
	}
	checkTimes(t, frames, sent, 50*time.Millisecond)
	t.Logf("passed %d, counters %+v", len(frames), c)
	h.stop(t)
}

// TestRigOverlongOutgoing is W-5's other two holder halves. The holder
// sizes its buffer from mon0's MTU at its start (1,500, so 1,522 octets);
// mon0's MTU is then raised, and a frame of 3,000 octets is counted under
// frames_overlong and not passed, while a frame of 1,522 (the control) is
// passed whole. A frame sent out of mon0 is counted under frames_outgoing.
func TestRigOverlongOutgoing(t *testing.T) {
	bin := rigBin(t)
	r := newRig(t, 1500)
	h, rd := startHolder(t, bin, r, nil)
	run(t, "ip", "-n", r.senNS, "link", "set", "mon0", "mtu", fmt.Sprint(rigMTU))
	tap := packetSocket(t, r.rigNS, "tap0")
	send(t, tap, numbered(0, 3000))
	send(t, tap, numbered(1, 1522))
	mon := packetSocket(t, r.senNS, "mon0")
	send(t, mon, numbered(2, 60))
	rd.waitFor(t, "three frames counted", 5*time.Second, func(_ []got, c []pipe1.Record) bool {
		return last(c).Received == 3
	})
	frames, counters := rd.snapshot()
	c := last(counters)
	if c.FramesOverlong != 1 || c.FramesOutgoing != 1 || c.DropsHolder != 0 {
		t.Fatalf("counters %+v", c)
	}
	if len(frames) != 2 || len(frames[0].frame) != 1522 || frames[1].rec.PktType != unix.PACKET_OUTGOING {
		t.Fatalf("%d frames passed", len(frames))
	}
	h.stop(t)
}

// TestRigDriverDrops is W-3's holder half: with the smallest socket buffer
// (-rcvbuf 1; the kernel takes its minimum) and a burst of 5,000 frames,
// the kernel drops, and drops_driver, summed over the holder's reads,
// rises and never falls across its counters records, and received +
// drops_driver equals the burst.
func TestRigDriverDrops(t *testing.T) {
	bin := rigBin(t)
	r := newRig(t, 1500)
	h, rd := startHolder(t, bin, r, nil, "-rcvbuf", "1")
	tap := packetSocket(t, r.rigNS, "tap0")
	for i := range 5000 {
		send(t, tap, numbered(i, 1000))
		if i%100 == 99 {
			// Below the kernel's backlog (netdev_max_backlog, 1,000 by
			// default), whose drops come before the socket and are not
			// tp_drops: the burst must overflow the socket only.
			time.Sleep(time.Millisecond)
		}
	}
	rd.waitFor(t, "the burst accounted for", 10*time.Second, func(_ []got, c []pipe1.Record) bool {
		l := last(c)
		return l.Received+l.DropsDriver == 5000
	})
	time.Sleep(2 * Tick)
	_, counters := rd.snapshot()
	for i := 1; i < len(counters); i++ {
		if counters[i].DropsDriver < counters[i-1].DropsDriver {
			t.Fatalf("drops_driver fell: %d then %d", counters[i-1].DropsDriver, counters[i].DropsDriver)
		}
	}
	c := last(counters)
	if c.DropsDriver == 0 || c.Received+c.DropsDriver != 5000 {
		t.Fatalf("counters %+v for a burst of 5000", c)
	}
	t.Logf("%d counters records; last %+v", len(counters), c)
	h.stop(t)
}

// TestRigEPIPE (D3's N5 on #865): the reader ends; the holder's next write
// returns EPIPE and it ends by exit with ExitPipe, not by SIGSYS.
func TestRigEPIPE(t *testing.T) {
	bin := rigBin(t)
	r := newRig(t, 1500)
	h, rd := startHolder(t, bin, r, nil)
	rd.mu.Lock()
	rd.f.Close()
	rd.mu.Unlock()
	<-rd.done
	tap := packetSocket(t, r.rigNS, "tap0")
	send(t, tap, numbered(0, 60))
	ws := h.wait(t)
	if !ws.Exited() || ws.ExitStatus() != ExitPipe {
		t.Fatalf("the holder ended with %v (signal %v), want exit %d", ws, ws.Signal(), ExitPipe)
	}
}
