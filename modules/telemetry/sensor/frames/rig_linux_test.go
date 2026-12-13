package frames

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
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
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The frame stage's rig legs (brief P4-4-SB-S3a), on two veth pairs
// between namespaces as the holder's legs make one: tap0 and tap1 in the
// rig's namespace, mon0 (LAN A, slot 1) and mon1 (LAN B, slot 2) in the
// sensor's, no address, IPv6 and ARP off. The two socket holders are the
// binary at $OTSEC_HOLDER_RIG and the frame stage the binary at
// $OTSEC_FRAMES_RIG, both built as docs/release.md section 1 builds a
// release, the holders under their call filter, the frame stage in a
// namespace of its own with no interface but loopback (SL-3; its unit's
// setting, S6). This test reads pipe 2 as the engine and pipe 3 as the
// agent would. Root is needed for the namespaces and the sockets. Without
// the variables the legs skip; with OTSEC_HOLDER_RIG_REQUIRED=1 a skip
// fails. Nothing touches a real NIC; every frame comes from a GT-PCAP file
// or from this file. Evidence class: CI-Linux, on the hosted runner's
// kernel, `simulated`.

const (
	rigFramesEnv   = "OTSEC_FRAMES_RIG"
	rigHolderEnv   = "OTSEC_HOLDER_RIG"
	rigPcapsEnv    = "OTSEC_HOLDER_PCAPS"
	rigRequiredEnv = "OTSEC_HOLDER_RIG_REQUIRED"
	rigMTU         = 9000
)

func rigBins(t *testing.T) (holder, stage string) {
	t.Helper()
	holder, stage = os.Getenv(rigHolderEnv), os.Getenv(rigFramesEnv)
	why := ""
	switch {
	case holder == "" || stage == "":
		why = rigHolderEnv + " and " + rigFramesEnv + " are not both set"
	case os.Geteuid() != 0:
		why = "the rig needs root"
	}
	if why != "" {
		if os.Getenv(rigRequiredEnv) == "1" {
			t.Fatalf("required rig leg cannot run: %s", why)
		}
		t.Skip(why)
	}
	return holder, stage
}

func run(t *testing.T, args ...string) string {
	t.Helper()
	b, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, b)
	}
	return string(b)
}

type frig struct{ rigNS, senNS, stageNS string }

// newFrig makes the three namespaces and the two pairs.
func newFrig(t *testing.T) *frig {
	t.Helper()
	rigBins(t) // skips, or fails when required, before anything needs root
	tag := fmt.Sprintf("%d-%d", os.Getpid(), time.Now().UnixNano()%100000)
	r := &frig{"otsec-frig-" + tag, "otsec-fsen-" + tag, "otsec-fstg-" + tag}
	t.Cleanup(func() {
		for _, ns := range []string{r.rigNS, r.senNS, r.stageNS} {
			exec.Command("ip", "netns", "del", ns).Run()
		}
	})
	for _, ns := range []string{r.rigNS, r.senNS, r.stageNS} {
		run(t, "ip", "netns", "add", ns)
	}
	for _, ns := range []string{r.rigNS, r.senNS} {
		for _, scope := range []string{"all", "default"} {
			run(t, "ip", "netns", "exec", ns, "sysctl", "-q", "-w", "net.ipv6.conf."+scope+".disable_ipv6=1")
		}
	}
	for i := range 2 {
		tap, mon := fmt.Sprintf("tap%d", i), fmt.Sprintf("mon%d", i)
		run(t, "ip", "-n", r.rigNS, "link", "add", tap, "type", "veth", "peer", "name", mon, "netns", r.senNS)
		run(t, "ip", "-n", r.rigNS, "link", "set", tap, "arp", "off", "promisc", "on", "mtu", fmt.Sprint(rigMTU), "up")
		run(t, "ip", "-n", r.senNS, "link", "set", mon, "arp", "off", "promisc", "on", "mtu", fmt.Sprint(rigMTU), "up")
		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(run(t, "ip", "-n", r.senNS, "link", "show", mon), "LOWER_UP") {
			if time.Now().After(deadline) {
				t.Fatalf("%s never came up", mon)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	return r
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// packetSocket opens a packet socket bound to ifname in namespace ns: the
// rig's sender.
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

func send(t *testing.T, s int, f []byte) {
	t.Helper()
	if _, err := unix.Write(s, f); err != nil {
		t.Fatalf("send %d octets: %v", len(f), err)
	}
}

// engineReader reads pipe 2 as the engine would: the pcap header, then
// records. With hold, it opens the FIFO and reads nothing until released.
type engineReader struct {
	mu      sync.Mutex
	recs    []pcapRec
	done    chan struct{}
	release chan struct{}
	err     error
}

func readEngine(fifo string, hold bool) *engineReader {
	r := &engineReader{done: make(chan struct{}), release: make(chan struct{})}
	if !hold {
		close(r.release)
	}
	go func() {
		defer close(r.done)
		f, err := os.Open(fifo)
		if err != nil {
			r.err = err
			return
		}
		defer f.Close()
		<-r.release
		hdr := make([]byte, pcapHeaderLen)
		if _, err := io.ReadFull(f, hdr); err != nil {
			r.err = fmt.Errorf("pcap header: %w", err)
			return
		}
		if !bytes.Equal(hdr, pcapHeader()) {
			r.err = errors.New("not the stage's pcap header")
			return
		}
		rh := make([]byte, pcapRecordLen)
		le := binary.LittleEndian
		for {
			if _, err := io.ReadFull(f, rh); err != nil {
				if err != io.EOF {
					r.err = fmt.Errorf("record header: %w", err)
				}
				return
			}
			data := make([]byte, le.Uint32(rh[8:]))
			if _, err := io.ReadFull(f, data); err != nil {
				r.err = fmt.Errorf("record: %w", err)
				return
			}
			r.mu.Lock()
			r.recs = append(r.recs, pcapRec{ns: uint64(le.Uint32(rh))*1e9 + uint64(le.Uint32(rh[4:]))*1e3,
				orig: le.Uint32(rh[12:]), data: data, read: time.Now().UnixNano()})
			r.mu.Unlock()
		}
	}()
	return r
}

// waitFor polls until the engine has read at least n records. It paces a
// replay: pipe 3 is written once a second, the engine's pipe at once.
func (r *engineReader) waitFor(n int, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for {
		r.mu.Lock()
		got := len(r.recs)
		r.mu.Unlock()
		if got >= n {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (r *engineReader) snapshot() []pcapRec {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.recs)
}

// agentReader reads pipe 3 as the agent would, with pipe3's decoder and
// stream rules; any refusal is an error of the leg. While hold is set it reads
// nothing, as an agent that has stopped reading.
type agentReader struct {
	mu     sync.Mutex
	stage  pipe3.Record
	iface  map[uint8]pipe3.Record
	l2     []pipe3.Record // the first sights, in order
	counts pipe3.Record   // the last KindL2Counts
	n      int
	hold   atomic.Bool
	done   chan struct{}
	err    error
}

func readAgent(fifo string) *agentReader {
	r := &agentReader{iface: map[uint8]pipe3.Record{}, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		f, err := os.Open(fifo)
		if err != nil {
			r.err = err
			return
		}
		defer f.Close()
		b := make([]byte, pipe3.RecordLen)
		if _, err := io.ReadFull(f, b[:pipe3.StartLen]); err != nil {
			r.err = fmt.Errorf("start: %w", err)
			return
		}
		var s pipe3.Stream
		if err := s.Start(b); err != nil {
			r.err = err
			return
		}
		for {
			for r.hold.Load() {
				time.Sleep(time.Millisecond)
			}
			if _, err := io.ReadFull(f, b); err != nil {
				if err != io.EOF {
					r.err = err
				}
				return
			}
			rec, err := pipe3.Decode(b)
			if err == nil {
				err = s.Add(rec)
			}
			if err != nil {
				r.err = err
				return
			}
			r.mu.Lock()
			switch rec.Kind {
			case pipe3.KindStage:
				r.stage = rec
			case pipe3.KindInterface:
				r.iface[rec.Slot] = rec
			case pipe3.KindL2:
				r.l2 = append(r.l2, rec)
			case pipe3.KindL2Counts:
				r.counts = rec
			}
			r.n++
			r.mu.Unlock()
		}
	}()
	return r
}

func (r *agentReader) stageW() [pipe3.Words]uint64 { st, _ := r.snapshot(); return st.W }

func (r *agentReader) ifaceW(s uint8) [pipe3.Words]uint64 { _, in := r.snapshot(); return in[s].W }

func (r *agentReader) snapshot() (pipe3.Record, map[uint8]pipe3.Record) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stage, maps(r.iface)
}

func maps(m map[uint8]pipe3.Record) map[uint8]pipe3.Record {
	out := map[uint8]pipe3.Record{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// waitStage polls pipe 3 until cond holds on the stage's record.
func (r *agentReader) waitStage(t *testing.T, what string, d time.Duration, cond func(pipe3.Record, map[uint8]pipe3.Record) bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for {
		st, in := r.snapshot()
		if cond(st, in) {
			return
		}
		select {
		case <-r.done:
			t.Fatalf("pipe 3 ended (%v) before %s; stage %v", r.err, what, st.W[:12])
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s within %v; stage %v", what, d, st.W[:12])
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type proc struct {
	cmd    *exec.Cmd
	stderr bytes.Buffer
}

func (p *proc) start(t *testing.T, args []string, extra ...*os.File) {
	t.Helper()
	p.cmd = exec.Command(args[0], args[1:]...)
	p.cmd.Env = []string{}
	p.cmd.Stderr = &p.stderr
	p.cmd.ExtraFiles = extra
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		p.cmd.Process.Kill()
		p.cmd.Wait()
	})
}

// chain is two holders, a frame stage, and this test's engine and agent.
type chain struct {
	holders [2]proc
	stage   proc
	eng     *engineReader
	agt     *agentReader
	taps    [2]int
}

type chainOpts struct {
	holdEngine bool
	stageNS    string // the frame stage's namespace; "" is its own empty one
	extra      []*os.File
	args       []string
}

// startChain starts the four ends. The opens wait for one another in the
// holder design's order, so the chain is up once pipe 3's first record is
// read.
func (r *frig) startChain(t *testing.T, o chainOpts) *chain {
	t.Helper()
	holder, stage := rigBins(t)
	dir := t.TempDir()
	fifo := func(n string) string {
		p := filepath.Join(dir, n)
		if err := unix.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p1a, p1b, p2, p3 := fifo("p1a"), fifo("p1b"), fifo("p2"), fifo("p3")
	c := &chain{eng: readEngine(p2, o.holdEngine), agt: readAgent(p3)}
	for i, p := range []string{p1a, p1b} {
		c.holders[i].start(t, []string{"ip", "netns", "exec", r.senNS, holder, "-interface", fmt.Sprintf("mon%d", i),
			"-slot", fmt.Sprint(i + 1), "-pipe", p})
	}
	ns := o.stageNS
	if ns == "" {
		ns = r.stageNS
	}
	args := append([]string{"ip", "netns", "exec", ns, stage, "-in", "1,a," + p1a, "-in", "2,b," + p1b,
		"-engine", p2, "-agent", p3}, o.args...)
	c.stage.start(t, args, o.extra...)
	c.agt.waitStage(t, "pipe 3's first record", 15*time.Second, func(st pipe3.Record, in map[uint8]pipe3.Record) bool {
		return len(in) == 2 && in[1].Flags&pipe3.FlagHolder != 0 && in[2].Flags&pipe3.FlagHolder != 0
	})
	c.taps[0], c.taps[1] = packetSocket(t, r.rigNS, "tap0"), packetSocket(t, r.rigNS, "tap1")
	return c
}

// frames returns the engine's frames, the clock frames taken out: as many
// as pipe 3 says the stage wrote, each of clockFrame's bytes.
func (c *chain) frames(t *testing.T) [][]byte {
	t.Helper()
	st, _ := c.agt.snapshot()
	clocks := st.W[pipe3.SClockFrames]
	var out [][]byte
	for _, r := range c.eng.snapshot() {
		if clocks > 0 && bytes.Equal(r.data, clockFrame) {
			clocks--
			continue
		}
		out = append(out, r.data)
	}
	return out
}

// stop ends both holders; the stage must then end by itself, as each
// stage ends when its input ends, and its outputs with it.
func (c *chain) stop(t *testing.T) {
	t.Helper()
	for i := range c.holders {
		c.holders[i].cmd.Process.Signal(syscall.SIGTERM)
	}
	done := make(chan error, 1)
	go func() { done <- c.stage.cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("the frame stage did not end when its inputs ended")
	}
	ws := c.stage.cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ws.Exited() || ws.ExitStatus() != ExitEnd {
		t.Fatalf("the frame stage ended with %v; stderr %q", ws, c.stage.stderr.String())
	}
	for _, d := range []chan struct{}{c.eng.done, c.agt.done} {
		select {
		case <-d:
		case <-time.After(10 * time.Second):
			t.Fatalf("an output of the frame stage did not end")
		}
	}
	if c.eng.err != nil || c.agt.err != nil {
		t.Fatalf("pipe 2: %v; pipe 3: %v", c.eng.err, c.agt.err)
	}
}

// readPcap reads a classic pcap file of Ethernet frames.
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
	var frames [][]byte
	for b = b[24:]; len(b) >= 16; {
		incl := int(bo.Uint32(b[8:]))
		if len(b) < 16+incl {
			return nil, errors.New("short record")
		}
		frames = append(frames, b[16:16+incl])
		b = b[16+incl:]
	}
	return frames, nil
}

// kernelDropped is the 16-octet 802.1Q runt the kernel drops before any
// packet socket sees it (holder doc.go, "What the holder cannot see";
// D4-143 item 3.2): ap30-vlan-runt.pcap's frame 2.
const kernelDropped = "7a130fa01734508b24cd83bff0b4c4f634111d5a67db38feff0783a5c3caac64"

func pcapFiles(t *testing.T, skip ...string) []string {
	t.Helper()
	dir := os.Getenv(rigPcapsEnv)
	if dir == "" {
		t.Fatal(rigPcapsEnv + " is not set")
	}
	var files []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && slices.Contains(skip, d.Name()) {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.HasSuffix(p, ".pcap") {
			files = append(files, p)
		}
		return nil
	})
	slices.Sort(files)
	if len(files) == 0 {
		t.Fatalf("no .pcap under %s", dir)
	}
	return files
}

// TestRigFramesInOrder: SL-T22's "frames arrive complete and in order"
// leg at the frame stage. Every frame of every GT-PCAP capture but those
// that carry an RCT, which the discard would thin (P-2's legs replay
// those on their LANs), replayed onto tap0 through the holder: the frames
// that reach the engine are an in-order subsequence by hash of those
// replayed, short by exactly the stage's drops_decoder, each complete with
// its tag put back, so a frame replayed with a VLAN tag hashes as it was sent;
// pipe 3's counts balance with the holder's; and when the holders stop,
// the frame stage and both its outputs end. The 802.1Q runt the kernel
// drops is named and must be the only frame missing. Controls: a stage
// that passes the bare frame fails the hash of every tagged frame (the
// leg fails when no frame was tagged); a stage that outlives its input
// fails the stop.
func TestRigFramesInOrder(t *testing.T) {
	r := newFrig(t)
	c := r.startChain(t, chainOpts{})
	var want [][32]byte
	tagged := 0
	where := ""
	const batch = 32
	skipped := 0
	for _, p := range pcapFiles(t) {
		frames, err := readPcap(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		for i, f := range frames {
			if _, ok := findRCT(f); ok {
				skipped++ // a PRP copy: P-2's legs replay those on their LANs
				continue
			}
			if et := binary.BigEndian.Uint16(f[12:]); et == 0x8100 || et == 0x88a8 {
				tagged++
			}
			where = fmt.Sprintf("%s frame %d", filepath.Base(p), i+1)
			send(t, c.taps[0], f)
			sum := sha256.Sum256(f)
			if fmt.Sprintf("%x", sum) == kernelDropped {
				continue
			}
			want = append(want, sum)
			if len(want)%batch == 0 {
				// Pacing only, with slack for frames the stage drops: the
				// checks after the replay are exact.
				if !c.eng.waitFor(len(want)-batch, 10*time.Second) {
					t.Fatalf("pacing: the engine has %d records at frame %d (%s); %s", len(c.eng.snapshot()), len(want), where, c.state())
				}
			}
		}
	}
	if tagged == 0 {
		t.Fatal("no VLAN-tagged frame in the captures: the tag would go unchecked")
	}
	n := uint64(len(want))
	c.agt.waitStage(t, "every frame", 15*time.Second, func(st pipe3.Record, in map[uint8]pipe3.Record) bool {
		return st.W[pipe3.SPackets] >= n && in[1].W[pipe3.IReceived] >= n
	})
	c.stop(t)
	got := c.frames(t)
	// First, by content: every frame the engine read is one replayed, so a
	// stage that writes frames other than those read fails here, whether or
	// not a frame was also dropped (D6's run on #897 at c0dac66c, where one
	// drops_decoder put the frames-bare control's failure on the count).
	sent := make(map[[32]byte]bool, len(want))
	for _, w := range want {
		sent[w] = true
	}
	for i := range got {
		if !sent[sha256.Sum256(got[i])] {
			t.Fatalf("frame %d differs from what was replayed: no frame replayed has its octets", i+1)
		}
	}
	// Then the order: the frames read are an in-order subsequence of those
	// replayed, and the shortfall is the stage's drops_decoder, the frames
	// its designed drop-on-full path did not write (D3's N4 on #891: one
	// such drop on a slow runner is not a fault of the leg).
	st, in := c.agt.snapshot()
	j := 0
	for i := range got {
		h := sha256.Sum256(got[i])
		for j < len(want) && want[j] != h {
			j++
		}
		if j == len(want) {
			t.Fatalf("frame %d is out of the order replayed", i+1)
		}
		j++
	}
	if d := st.W[pipe3.SDropsDecoder]; uint64(len(want)-len(got)) != d {
		t.Fatalf("%d frames reached the engine for %d replayed, drops_decoder %d; pipe 3: stage %v, slot 1 %v", len(got), len(want), d, st.W[:12], in[1].W)
	}
	if st.W[pipe3.SPackets] != n || in[1].W[pipe3.IPackets] != n || in[2].W[pipe3.IPackets] != 0 ||
		in[1].W[pipe3.IReceived] != n || in[1].W[pipe3.IDropsHolder] != 0 || in[1].W[pipe3.IDropsDriver] != 0 ||
		st.W[pipe3.SPRPDiscards] != 0 || st.W[pipe3.SBehindClock] != 0 {
		t.Fatalf("pipe 3: stage %v, slot 1 %v", st.W[:12], in[1].W)
	}
	t.Logf("%d frames replayed (%d tagged), %d read in order by hash, %d dropped by the stage; %d frames with an RCT left out; the kernel's runt %s not read", n, tagged, len(got), st.W[pipe3.SDropsDecoder], skipped, kernelDropped)
}

// TestRigPRPPairs: P-2 on two monitoring interfaces. GT-PCAP's prp-pairs,
// each copy sent on the interface of its LAN as prp-pairs.json names it,
// and then a fresh pair with both copies sent on the LAN A interface
// within the window (GT-PCAP plan section 2C; D2's N1 on #884): its LAN B
// copy is judged by its RCT, not by its interface, so it is discarded
// and counted in prp_wrong_lan. The counts in pipe 3 equal the sums of the
// json's claims plus that pair's discard, and prp_wrong_lan is 1.
// Controls: TestPRPPairs' mutants, and two release-form mutants in
// d4-sensor-holder-replay.yml ("compares the tag", "judges by the
// interface") that must fail this leg.
func TestRigPRPPairs(t *testing.T) {
	rigBins(t)
	dir := os.Getenv(rigPcapsEnv)
	frames, err := readPcap(filepath.Join(dir, "prp-pairs", "prp-pairs.pcap"))
	if err != nil {
		t.Fatal(err)
	}
	var meta struct {
		Pairs []struct {
			Name       string
			Lans       []string
			Frames     []int
			Discards   uint64 `json:"prp_discards"`
			TagDiffers uint64 `json:"prp_tag_differs"`
			Mismatched uint64 `json:"prp_mismatched"`
		}
	}
	b, err := os.ReadFile(filepath.Join(dir, "prp-pairs", "prp-pairs.json"))
	if err == nil {
		err = json.Unmarshal(b, &meta)
	}
	if err != nil || len(meta.Pairs) == 0 {
		t.Fatalf("prp-pairs.json: %v", err)
	}
	r := newFrig(t)
	c := r.startChain(t, chainOpts{})
	var discards, tagDiffers, mismatched uint64
	for _, p := range meta.Pairs {
		for j, fno := range p.Frames {
			tap := c.taps[0]
			if p.Lans[j] == "B" {
				tap = c.taps[1]
			}
			send(t, tap, frames[fno-1])
		}
		discards, tagDiffers, mismatched = discards+p.Discards, tagDiffers+p.TagDiffers, mismatched+p.Mismatched
	}
	sent := uint64(2 * len(meta.Pairs))
	c.agt.waitStage(t, "the pairs", 10*time.Second, func(st pipe3.Record, _ map[uint8]pipe3.Record) bool { return st.W[pipe3.SPackets] >= sent })
	// A fresh pair, both copies on the LAN A interface, within the window.
	send(t, c.taps[0], prpFrame(7000, lanA))
	send(t, c.taps[0], prpFrame(7000, lanB))
	c.agt.waitStage(t, "the wrong-LAN pair", 10*time.Second, func(st pipe3.Record, _ map[uint8]pipe3.Record) bool { return st.W[pipe3.SPackets] >= sent+2 })
	c.stop(t)
	st, _ := c.agt.snapshot()
	w := st.W
	got := []uint64{w[pipe3.SPRPDiscards], w[pipe3.SPRPTagDiffers], w[pipe3.SPRPMismatched], w[pipe3.SPRPWrongLAN], w[pipe3.SPRPTableFull], w[pipe3.SLANsSeen]}
	want := []uint64{discards + 1, tagDiffers, mismatched, 1, 0, pipe3.LANA | pipe3.LANB}
	if !equal(got, want) {
		t.Fatalf("discards, tag_differs, mismatched, wrong_lan, table_full, lans_seen = %v, want %v", got, want)
	}
	if n := uint64(len(c.frames(t))); n != sent+2-(discards+1) {
		t.Fatalf("%d frames reached the engine, want %d", n, sent+2-(discards+1))
	}
	t.Logf("%d pairs: discards %d, tag_differs %d, mismatched %d; the wrong-LAN pair discarded, wrong_lan 1",
		len(meta.Pairs), discards, tagDiffers, mismatched)
}

// prpFrame is a PRP frame of the local experimental type, numbered i.
func prpFrame(i int, lan uint8) []byte {
	f := ether(0x20, 0x14, 0x88b5, make([]byte, 50))
	binary.BigEndian.PutUint32(f[14:], uint32(i))
	return withRCT(f, uint16(i), lan)
}

// TestRigPRPTableFull: P-3. With prp_table_entries 4, a burst of 20 LAN A
// copies then their 20 LAN B copies: 4 entries are made and their copies
// discarded; every other frame finds the table full, is passed unchecked
// and counted; no pair is lost, and only a checked pair loses a copy.
// Control: a stage that discards when full (TestPRPTableFull's mutant).
func TestRigPRPTableFull(t *testing.T) {
	r := newFrig(t)
	c := r.startChain(t, chainOpts{args: []string{"-prp-table-entries", "4"}})
	for i := range 20 {
		send(t, c.taps[0], prpFrame(i, lanA))
	}
	for i := range 20 {
		send(t, c.taps[1], prpFrame(i, lanB))
	}
	c.agt.waitStage(t, "the burst", 10*time.Second, func(st pipe3.Record, _ map[uint8]pipe3.Record) bool { return st.W[pipe3.SPackets] >= 40 })
	c.stop(t)
	st, _ := c.agt.snapshot()
	if st.W[pipe3.SPRPTableFull] != 32 || st.W[pipe3.SPRPDiscards] != 4 {
		t.Fatalf("table_full %d (want 32), discards %d (want 4)", st.W[pipe3.SPRPTableFull], st.W[pipe3.SPRPDiscards])
	}
	seen := map[uint32]int{}
	for _, f := range c.frames(t) {
		seen[binary.BigEndian.Uint32(f[14:])]++
	}
	for i := range 20 {
		if want := 2 - b2i(i < 4); seen[uint32(i)] != want {
			t.Fatalf("pair %d: %d copies reached the engine, want %d", i, seen[uint32(i)], want)
		}
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// TestRigDropsDecoder: W-1's drops_decoder leg. With the engine not
// reading and pipe 2 at its smallest, frames the pipe has no room for are
// counted in drops_decoder while pipe 1 keeps flowing: the holder drops
// nothing, and every frame is counted in packets. Once the engine reads,
// it reads a whole pcap stream of exactly packets - drops_decoder frames.
// Control: a stage that waited on pipe 2 would stop reading pipe 1, and
// drops_holder would rise.
func TestRigDropsDecoder(t *testing.T) {
	r := newFrig(t)
	c := r.startChain(t, chainOpts{holdEngine: true, args: []string{"-engine-pipe-size", "16384"}})
	const n = 600
	for i := range n {
		f := make([]byte, 1000)
		copy(f, ether(0x20, 0x14, 0x88b5, nil))
		binary.BigEndian.PutUint32(f[14:], uint32(i))
		send(t, c.taps[0], f)
		if i%32 == 31 {
			c.agt.waitStage(t, fmt.Sprintf("frame %d", i+1), 10*time.Second, func(st pipe3.Record, _ map[uint8]pipe3.Record) bool {
				return st.W[pipe3.SPackets] >= uint64(i+1)
			})
		}
	}
	c.agt.waitStage(t, "every frame", 10*time.Second, func(st pipe3.Record, in map[uint8]pipe3.Record) bool {
		return st.W[pipe3.SPackets] >= n && in[1].W[pipe3.IReceived] >= n
	})
	st, in := c.agt.snapshot()
	if st.W[pipe3.SDropsDecoder] == 0 || in[1].W[pipe3.IDropsHolder] != 0 || st.W[pipe3.SPackets] != n {
		t.Fatalf("drops_decoder %d (want above 0), drops_holder %d (want 0), packets %d (want %d)",
			st.W[pipe3.SDropsDecoder], in[1].W[pipe3.IDropsHolder], st.W[pipe3.SPackets], n)
	}
	close(c.eng.release)
	c.stop(t)
	st, _ = c.agt.snapshot()
	if got := uint64(len(c.frames(t))); got != n-st.W[pipe3.SDropsDecoder] {
		t.Fatalf("the engine read %d frames; packets %d - drops_decoder %d", got, n, st.W[pipe3.SDropsDecoder])
	}
	t.Logf("%d frames, drops_decoder %d, drops_holder 0", n, st.W[pipe3.SDropsDecoder])
}

// TestRigDropsDecoderJumbo: W-1's case for a record longer than PIPE_BUF
// (D6's B4 on #884). With the engine not reading and pipe 2 at 16 pages,
// 15 frames of 2,100 octets take 15 pages (each record of 2,116 octets
// takes a page of its own). A frame of 9,000 octets then has no room: it
// is dropped and counted in drops_decoder, and the stage keeps running.
// Once the engine reads, it reads the 15 frames whole, and the stage ends
// cleanly. Control: the reckoning by FIONREAD's octets lets the 9,016
// octets through, the kernel cuts the write short, and the stage ends
// with ExitEngine (the mutant in d4-sensor-holder-replay.yml).
func TestRigDropsDecoderJumbo(t *testing.T) {
	r := newFrig(t)
	c := r.startChain(t, chainOpts{holdEngine: true, args: []string{"-engine-pipe-size", "65536"}})
	const n = 15
	for i := range n + 1 {
		size := 2100
		if i == n {
			size = 9000
		}
		f := make([]byte, size)
		copy(f, ether(0x20, 0x14, 0x88b5, nil))
		binary.BigEndian.PutUint32(f[14:], uint32(i))
		send(t, c.taps[0], f)
		c.agt.waitStage(t, fmt.Sprintf("frame %d", i+1), 10*time.Second, func(st pipe3.Record, _ map[uint8]pipe3.Record) bool {
			return st.W[pipe3.SPackets] >= uint64(i+1)
		})
	}
	time.Sleep(2 * HolderTick) // the stage's counters after the write
	st, _ := c.agt.snapshot()
	if st.W[pipe3.SDropsDecoder] != 1 || !strings.Contains(c.state(), "the frame stage running") {
		t.Fatalf("the 9,000-octet frame into a pipe holding %d records: drops_decoder %d (want 1); %s", n, st.W[pipe3.SDropsDecoder], c.state())
	}
	close(c.eng.release)
	c.stop(t)
	recs := c.frames(t)
	if len(recs) != n {
		t.Fatalf("the engine read %d frames, want %d", len(recs), n)
	}
	for i, f := range recs {
		if len(f) != 2100 || binary.BigEndian.Uint32(f[14:]) != uint32(i) {
			t.Fatalf("frame %d: %d octets, numbered %d", i, len(f), binary.BigEndian.Uint32(f[14:]))
		}
	}
	t.Logf("%d frames of 2,100 octets whole; the 9,000-octet frame counted in drops_decoder", n)
}

// TestRigJumboWhole: D6's N10 on #884. A frame of 9,000 octets, a record
// over PIPE_BUF, into an empty pipe 2 that the engine reads reaches the
// engine whole, with drops_decoder 0. Control: a stage that drops every
// record over PIPE_BUF (the release-form mutant in
// d4-sensor-holder-replay.yml) fails it.
func TestRigJumboWhole(t *testing.T) {
	r := newFrig(t)
	c := r.startChain(t, chainOpts{})
	f := make([]byte, 9000)
	copy(f, ether(0x20, 0x14, 0x88b5, nil))
	for i := 14; i < len(f); i++ {
		f[i] = byte(i)
	}
	send(t, c.taps[0], f)
	c.agt.waitStage(t, "the frame", 10*time.Second, func(st pipe3.Record, _ map[uint8]pipe3.Record) bool { return st.W[pipe3.SPackets] >= 1 })
	c.stop(t)
	st, _ := c.agt.snapshot()
	got := c.frames(t)
	if st.W[pipe3.SDropsDecoder] != 0 || len(got) != 1 || !bytes.Equal(got[0], f) {
		t.Fatalf("the 9,000-octet frame into an empty pipe: drops_decoder %d (want 0), %d frames read (want 1, whole)", st.W[pipe3.SDropsDecoder], len(got))
	}
	t.Logf("a frame of 9,000 octets reached the engine whole; drops_decoder 0")
}

// TestRigPause: P-4's frame-stage half (owed by S2's brief). During a
// timed replay the frame stage is stopped for 2 s, between the two copies
// of a PRP pair sent 5 ms apart. Each frame's time in the engine's stream
// is its kernel receive time, within a bound of its send time, and the
// pause does not show in it; the pair is still discarded, and no frame is
// unchecked. Every frame sent on tap0 carries a LAN A RCT, as on a PRP LAN
// (D2's B1, D6's B2 on #884), so LAN A's backlog read after the pause
// moves its progress past the pair before LAN B's copy is read. Controls,
// the mutants in d4-sensor-holder-replay.yml: a stage that stamped frames
// when it read pipe 1 moves the times by about 2 s and keeps the pair; a
// stage whose PRP entries expire on the newest time read (4fceb4c6) keeps
// it too.
func TestRigPause(t *testing.T) {
	r := newFrig(t)
	c := r.startChain(t, chainOpts{})
	const count, gap, bound = 100, 30 * time.Millisecond, 100 * time.Millisecond
	sent := make([]int64, count)
	start := time.Now()
	paused := false
	var pairSent int64
	for i := range count {
		if d := time.Until(start.Add(time.Duration(i) * gap)); d > 0 {
			time.Sleep(d)
		}
		if i == 20 {
			// The pause falls between the pair's two copies: LAN A's is read
			// before it, LAN B's 5 ms later is read after it.
			pairSent = time.Now().UnixNano()
			send(t, c.taps[0], prpFrame(1000, lanA))
			time.Sleep(2 * time.Millisecond)
			c.stage.cmd.Process.Signal(syscall.SIGSTOP)
			paused = true
			time.Sleep(3 * time.Millisecond)
			send(t, c.taps[1], prpFrame(1000, lanB))
		}
		if paused && time.Since(start) > 20*gap+2*time.Second {
			c.stage.cmd.Process.Signal(syscall.SIGCONT)
			paused = false
		}
		f := ether(0x20, 0x14, 0x88b5, make([]byte, 46))
		binary.BigEndian.PutUint32(f[14:], uint32(i))
		sent[i] = time.Now().UnixNano()
		send(t, c.taps[0], withRCT(f, uint16(2000+i), lanA))
	}
	if paused {
		c.stage.cmd.Process.Signal(syscall.SIGCONT)
	}
	c.agt.waitStage(t, "every frame", 15*time.Second, func(st pipe3.Record, _ map[uint8]pipe3.Record) bool { return st.W[pipe3.SPackets] >= count+2 })
	c.stop(t)
	st, _ := c.agt.snapshot()
	if st.W[pipe3.SPRPDiscards] != 1 || st.W[pipe3.SPRPUnchecked] != 0 {
		t.Fatalf("the pair sent 5 ms apart during the pause: discards %d, want 1; unchecked %d, want 0",
			st.W[pipe3.SPRPDiscards], st.W[pipe3.SPRPUnchecked])
	}
	for _, rec := range c.eng.snapshot() {
		if bytes.Equal(rec.data, clockFrame) {
			continue
		}
		i := int(binary.BigEndian.Uint32(rec.data[14:]))
		ref := pairSent
		if i < count {
			ref = sent[i]
		}
		if d := int64(rec.ns) - ref; d < -1000 || d > bound.Nanoseconds() {
			t.Fatalf("frame %d: its time in the stream is %d ns from its send time, outside [0, %v]", i, d, bound)
		}
	}
	t.Logf("%d frames with LAN A RCTs, each within %v of its send time across a 2 s pause; the pair discarded, unchecked 0", count, bound)
}

// TestRigClockFrames: clock frames live, from the real holders' idle
// cadence (C13 0.4 section 2.4). One frame, then 25 s with none: the engine
// reads clock frames, each later than the last time before it and more than
// StampMargin earlier than the clock when the engine read it (D6's N3 on
// #884), none ahead of the frame after them, and pipe 3 counts them apart
// from every frame count. Control: a clock frame stamped with the clock
// now (the release-form mutant in d4-sensor-holder-replay.yml) fails it.
func TestRigClockFrames(t *testing.T) {
	r := newFrig(t)
	c := r.startChain(t, chainOpts{})
	send(t, c.taps[0], ether(0x20, 0x14, 0x88b5, make([]byte, 46)))
	time.Sleep(25 * time.Second)
	f := ether(0x20, 0x14, 0x88b5, make([]byte, 46))
	f[14] = 1
	send(t, c.taps[1], f)
	c.agt.waitStage(t, "the second frame", 10*time.Second, func(st pipe3.Record, _ map[uint8]pipe3.Record) bool { return st.W[pipe3.SPackets] >= 2 })
	c.stop(t)
	recs := c.eng.snapshot()
	st, in := c.agt.snapshot()
	clocks := 0
	for i, rec := range recs {
		if i > 0 && rec.ns <= recs[i-1].ns {
			t.Fatalf("record %d at %d is not after record %d at %d", i, rec.ns, i-1, recs[i-1].ns)
		}
		if bytes.Equal(rec.data, clockFrame) {
			clocks++
			if int64(rec.ns) >= rec.read-StampMargin.Nanoseconds() {
				t.Fatalf("clock frame %d at %d is not more than %v before the engine read it at %d", clocks, rec.ns, StampMargin, rec.read)
			}
		}
	}
	if clocks < 1 || uint64(clocks) != st.W[pipe3.SClockFrames] || st.W[pipe3.SPackets] != 2 ||
		in[1].W[pipe3.IPackets] != 1 || in[2].W[pipe3.IPackets] != 1 || st.W[pipe3.SBehindClock] != 0 {
		t.Fatalf("%d clock frames read, pipe 3 %v", clocks, st.W[:12])
	}
	if !bytes.Equal(recs[len(recs)-1].data, f) {
		t.Fatalf("the last record is not the frame after the quiet spell")
	}
	t.Logf("%d clock frames in 25 s, each in order; packets 2", clocks)
}

// socketsHeld lists the sockets among pid's descriptors.
func socketsHeld(pid int) ([]string, error) {
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		l, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err == nil && strings.HasPrefix(l, "socket:") {
			out = append(out, e.Name()+" "+l)
		}
	}
	return out, nil
}

// interfaces lists the interfaces in pid's network namespace other than
// loopback, and whether it has any route, IPv4's main table or any IPv6
// route (D6's N2 on #884: the stage's namespace keeps IPv6 on).
func interfaces(pid int) ([]string, bool, error) {
	v4, v6, ifs, err := routes(pid)
	return ifs, v4 || v6, err
}

// routes reads pid's /proc/net/route (IPv4's main table, after its header
// line) and /proc/net/ipv6_route (every table, no header), and its
// interfaces other than loopback.
func routes(pid int) (v4, v6 bool, ifs []string, err error) {
	ifs, v4, err = interfacesV4(pid)
	if err != nil {
		return false, false, nil, err
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/net/ipv6_route", pid))
	if err != nil {
		return false, false, nil, err
	}
	// Each line is dest, its length, src, its length, next hop, metric,
	// refcnt, use, flags and device. The kernel's null entry, an
	// unreachable route on lo, is in every namespace (run 46672574534): a
	// route with RTF_REJECT (0x0200) leads nowhere and is not counted.
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(l)
		var flags uint64
		if len(f) == 10 {
			fmt.Sscanf(f[8], "%x", &flags)
		}
		if len(f) == 10 && flags&0x0200 == 0 {
			v6 = true
		}
	}
	return v4, v6, ifs, nil
}

func interfacesV4(pid int) ([]string, bool, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/net/dev", pid))
	if err != nil {
		return nil, false, err
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n")[2:] {
		if name, _, ok := strings.Cut(strings.TrimSpace(l), ":"); ok && name != "lo" {
			out = append(out, name)
		}
	}
	rt, err := os.ReadFile(fmt.Sprintf("/proc/%d/net/route", pid))
	if err != nil {
		return nil, false, err
	}
	return out, strings.Count(string(rt), "\n") > 1, nil
}

// stagePID is the frame stage's own process: ip netns exec runs it by
// exec, so the command's process is the stage.
func stagePID(c *chain) int { return c.stage.cmd.Process.Pid }

// TestRigSLT2: SL-T2's descriptor and namespace check for the frame stage.
// It holds no socket of any kind, and its namespace has no interface but
// loopback and no route, IPv4 or IPv6. Controls, each must be found: a
// frame stage started with a socket among its descriptors, one started in
// a namespace with an IPv4 and an IPv6 route, and one started in the
// sensor's namespace, whose interfaces the check lists.
func TestRigSLT2(t *testing.T) {
	r := newFrig(t)
	c := r.startChain(t, chainOpts{})
	pid := stagePID(c)
	if s, err := socketsHeld(pid); err != nil || len(s) != 0 {
		t.Fatalf("the frame stage holds sockets %v (%v)", s, err)
	}
	if ifs, route, err := interfaces(pid); err != nil || len(ifs) != 0 || route {
		t.Fatalf("the frame stage's namespace has %v, route %v (%v)", ifs, route, err)
	}
	c.stop(t)

	t.Run("control: a socket among its descriptors", func(t *testing.T) {
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		f := os.NewFile(uintptr(fd), "control-socket")
		defer f.Close()
		c := r.startChain(t, chainOpts{extra: []*os.File{f}})
		if s, _ := socketsHeld(stagePID(c)); len(s) == 0 {
			t.Fatal("the check did not find the socket")
		}
		c.stop(t)
	})
	t.Run("control: a namespace with an IPv4 and an IPv6 route", func(t *testing.T) {
		ns := r.stageNS + "-rt"
		run(t, "ip", "netns", "add", ns)
		t.Cleanup(func() { exec.Command("ip", "netns", "del", ns).Run() })
		run(t, "ip", "-n", ns, "link", "set", "lo", "up")
		run(t, "ip", "-n", ns, "route", "add", "192.0.2.0/24", "dev", "lo")
		run(t, "ip", "-n", ns, "-6", "route", "add", "2001:db8::/32", "dev", "lo")
		c := r.startChain(t, chainOpts{stageNS: ns})
		if v4, v6, _, err := routes(stagePID(c)); err != nil || !v4 || !v6 {
			t.Fatalf("the check found IPv4 route %v, IPv6 route %v (%v)", v4, v6, err)
		}
		c.stop(t)
	})
	t.Run("control: the sensor's namespace", func(t *testing.T) {
		c := r.startChain(t, chainOpts{stageNS: r.senNS})
		if ifs, _, _ := interfaces(stagePID(c)); !slices.Contains(ifs, "mon0") {
			t.Fatalf("the check did not find mon0: %v", ifs)
		}
		c.stop(t)
	})
}

// state says whether the frame stage still runs, with pipe 3's last
// counts and its stderr: what a failed leg needs to tell a frame the
// stage dropped from a stage that ended.
func (c *chain) state() string {
	pid := c.stage.cmd.Process.Pid
	st := "running"
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err != nil {
		st = "gone"
	} else if f := strings.Fields(string(b)); len(f) > 2 && f[2] == "Z" {
		st = "exited"
	}
	return fmt.Sprintf("the frame stage %s; pipe 3: stage %v, slot 1 %v; stderr %q", st, c.agt.stageW(), c.agt.ifaceW(1), c.stage.stderr.String())
}

// TestRigFirstSightFlood: the flood leg of brief P4-4-SB-S4 part 1, Z-19's
// rig form (C13 0.6, CH-71). With the agent not reading pipe 3, a flood of
// frames from distinct source MACs on an unlisted ethertype, each a new
// first-sight key, goes through the holder on LAN A in bursts of 50, each
// burst waited for at the engine. The stage never stalls on pipe 3: the
// engine reads every frame of the flood while pipe 3 is unread, which holds
// only because the budget keeps the first sights to FirstSightBudget per
// SensorTickInterval. Once the agent reads again: at most that many first
// sights per interval the flood spanned, first_sights_deferred exactly the
// rest, no eviction, and no frame dropped by the holder or the decoder's
// pipe. The rate the flood reached is logged. Control: a stage with no
// budget writes a first sight for each frame, fills pipe 3 within its
// first 512 records, and stalls (the frames-no-budget mutant in
// d4-sensor-holder-replay.yml).
func TestRigFirstSightFlood(t *testing.T) {
	r := newFrig(t)
	c := r.startChain(t, chainOpts{})
	const n, burst, et = 5000, 50, 0x88b6
	flood := func(i int) []byte {
		f := make([]byte, 60)
		copy(f, []byte{2, 0, 0, 0, 0, 1, 2, 0x5a})
		binary.BigEndian.PutUint32(f[8:], uint32(i))
		binary.BigEndian.PutUint16(f[12:], et)
		return f
	}
	read := func() int {
		got := 0
		for _, rec := range c.eng.snapshot() {
			if len(rec.data) >= 14 && binary.BigEndian.Uint16(rec.data[12:]) == et {
				got++
			}
		}
		return got
	}
	c.agt.hold.Store(true)
	t.Cleanup(func() { c.agt.hold.Store(false) })
	start := time.Now()
	for i := 0; i < n; i += burst {
		for j := i; j < i+burst; j++ {
			send(t, c.taps[0], flood(j))
		}
		deadline := time.Now().Add(5 * time.Second)
		for read() < i+burst {
			if time.Now().After(deadline) {
				t.Fatalf("the stage stalled: the engine read %d of the %d flood frames sent within 5 s, with pipe 3 not read; %s",
					read(), i+burst, c.state())
			}
			time.Sleep(time.Millisecond)
		}
	}
	took := time.Since(start)
	c.agt.hold.Store(false)
	c.agt.waitStage(t, "the flood's counts", 15*time.Second, func(st pipe3.Record, in map[uint8]pipe3.Record) bool {
		return st.W[pipe3.SPackets] >= n && in[1].W[pipe3.IReceived] >= n
	})
	c.stop(t)
	c.agt.mu.Lock()
	sights, counts := 0, c.agt.counts
	for _, rec := range c.agt.l2 {
		if rec.W[pipe3.LTypeSrc]>>48 == et {
			sights++
		}
	}
	c.agt.mu.Unlock()
	st, in := c.agt.snapshot()
	intervals := int(took/SensorTickInterval) + 2
	t.Logf("flood: %d frames in %v (%.0f frames/s), pipe 3 unread; first sights %d over at most %d intervals, deferred %d, evictions %d",
		n, took, float64(n)/took.Seconds(), sights, intervals, counts.W[pipe3.CDeferred], counts.W[pipe3.CEvictions])
	if sights == 0 || sights > FirstSightBudget*intervals {
		t.Errorf("%d first sights of the flood, want 1 to %d", sights, FirstSightBudget*intervals)
	}
	if counts.W[pipe3.CDeferred] != uint64(n-sights) || counts.W[pipe3.CEvictions] != 0 {
		t.Errorf("first_sights_deferred %d, evictions %d; want %d and 0", counts.W[pipe3.CDeferred], counts.W[pipe3.CEvictions], n-sights)
	}
	if in[1].W[pipe3.IDropsHolder] != 0 || st.W[pipe3.SDropsDecoder] != 0 || st.W[pipe3.SPackets] != n {
		t.Errorf("drops_holder %d, drops_decoder %d, packets %d; want 0, 0 and %d",
			in[1].W[pipe3.IDropsHolder], st.W[pipe3.SDropsDecoder], st.W[pipe3.SPackets], n)
	}
}
