//go:build windows

// Package hr24retrans measures what Windows counts in TCP_INFO_v0's
// BytesRetrans under loss (D6, brief P4-4-HR24-S2; docs/phase4/D4-hr24-design.md
// section 3.1; docs/phase4/D2-c2-0.10-proposal.md section 1.4). The collector
// reads that count as C2 0.10's rexmit_octets, and the node subtracts it from
// the sensor's overlap count (M6b), so an over-count credits an injection and
// is a miss, while an under-count is noise. The proposal leaves three things
// unknown until measured: whether a tail-loss probe counts, how a
// repacketized retransmission counts, and whether a keep-alive probe counts.
//
// It runs only on a GitHub-hosted Windows runner, in a6-hr24-retrans, never on
// the owner's PC (D4-98). Every connection is on 127.0.0.1 between this test's
// own client and server. WinDivert, loaded from OTSEC_WINDIVERT_DIR after the
// workflow has checked its pinned SHA-256, sees every loopback packet of the
// test's port once, drops the ones a case names, and passes every other one
// unchanged; it is the capture each case's count is checked against. Without
// OTSEC_WINDIVERT_DIR the test skips; with it set off a GitHub-hosted runner,
// the test fails and loads nothing (windivertDir, D2-13).
//
// The pass condition (hr24-conditions.tsv, rexmit-windows): in each case,
// BytesRetrans, read once the peer's EOF is in and BytesInFlight is 0, is at
// most the payload octets the client sent again on the wire, by the capture.
// Two cases must also show what they measure (D4's B1 and N1 on #850):
// repacketized fails unless a retransmission carried new octets, and tail
// names each copy a tail-loss probe or an RTO (probeReading). Each case logs
// the client's data segments as the capture saw them.
// Evidence class: CI-Windows, simulated.
package hr24retrans

import (
	"encoding/binary"

	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sioTCPInfo is SIO_TCP_INFO, _WSAIORW(IOC_VENDOR, 39) (mstcpip.h), and
// tcpInfoV0 TCP_INFO_v0, written here from the SDK header, not taken from the
// collector's seam, so that the measurement does not rest on the code it
// informs.
const sioTCPInfo = windows.IOC_INOUT | windows.IOC_VENDOR | 39

type tcpInfoV0 struct {
	State             uint32
	Mss               uint32
	ConnectionTimeMs  uint64
	TimestampsEnabled uint8
	RttUs             uint32
	MinRttUs          uint32
	BytesInFlight     uint32
	Cwnd              uint32
	SndWnd            uint32
	RcvWnd            uint32
	RcvBuf            uint32
	BytesOut          uint64
	BytesIn           uint64
	BytesReordered    uint32
	BytesRetrans      uint32
	FastRetrans       uint32
	DupAcksIn         uint32
	TimeoutEpisodes   uint32
	SynRetrans        uint8
}

// sioKeepaliveVals is SIO_KEEPALIVE_VALS, _WSAIOW(IOC_VENDOR, 4) (mstcpip.h).
const sioKeepaliveVals = windows.IOC_IN | windows.IOC_VENDOR | 4

type tcpKeepalive struct{ OnOff, Time, Interval uint32 }

func tcpInfo(t *testing.T, c *net.TCPConn) tcpInfoV0 {
	t.Helper()
	info, err := readTCPInfo(c)
	if err != nil {
		t.Fatalf("SIO_TCP_INFO: %v", err)
	}
	return info
}

// readTCPInfo is tcpInfo without the test, for the capture's goroutine.
func readTCPInfo(c *net.TCPConn) (tcpInfoV0, error) {
	var info tcpInfoV0
	raw, err := c.SyscallConn()
	if err != nil {
		return info, err
	}
	var ioErr error
	err = raw.Control(func(fd uintptr) {
		version := uint32(0)
		var n uint32
		ioErr = windows.WSAIoctl(windows.Handle(fd), sioTCPInfo, (*byte)(unsafe.Pointer(&version)),
			uint32(unsafe.Sizeof(version)), (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), &n, nil, 0)
		if ioErr == nil && uintptr(n) < unsafe.Offsetof(info.BytesRetrans)+unsafe.Sizeof(info.BytesRetrans) {
			ioErr = fmt.Errorf("SIO_TCP_INFO returned %d octets, short of BytesRetrans", n)
		}
	})
	if err == nil {
		err = ioErr
	}
	return info, err
}

func keepalive(t *testing.T, c *net.TCPConn, idle, interval time.Duration) {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	ka := tcpKeepalive{1, uint32(idle.Milliseconds()), uint32(interval.Milliseconds())}
	var ioErr error
	if err := raw.Control(func(fd uintptr) {
		var n uint32
		ioErr = windows.WSAIoctl(windows.Handle(fd), sioKeepaliveVals, (*byte)(unsafe.Pointer(&ka)),
			uint32(unsafe.Sizeof(ka)), nil, 0, &n, nil, 0)
	}); err != nil || ioErr != nil {
		t.Fatalf("SIO_KEEPALIVE_VALS: %v %v", err, ioErr)
	}
}

// --- WinDivert 2.2 (windivert.h), loaded from the pinned directory ----------

type divert struct {
	h                               windows.Handle
	recv, send, shutdown, closeProc *windows.Proc
}

const (
	wdLayerNetwork  = 0
	wdShutdownBoth  = 3
	wdAddressLength = 80 // sizeof(WINDIVERT_ADDRESS); passed back to WinDivertSend unread
)

// windivertDir is the directory WinDivert loads from, behind D2-13's guard
// (D3's B1 on #850): only a GitHub-hosted Actions runner, where GITHUB_ACTIONS
// is true and RUNNER_ENVIRONMENT is github-hosted, gets one. With
// OTSEC_WINDIVERT_DIR unset it gives "" and no error; set anywhere else, ""
// and an error, so that the slip is loud and nothing is loaded. getenv is
// os.Getenv outside the control. The variables can be forged, so this guards
// against accident only.
func windivertDir(getenv func(string) string) (string, error) {
	dir := getenv("OTSEC_WINDIVERT_DIR")
	if dir == "" {
		return "", nil
	}
	if ga, re := getenv("GITHUB_ACTIONS"), getenv("RUNNER_ENVIRONMENT"); ga != "true" || re != "github-hosted" {
		return "", fmt.Errorf("OTSEC_WINDIVERT_DIR is set, but GITHUB_ACTIONS is %q and RUNNER_ENVIRONMENT is %q: WinDivert loads only on a GitHub-hosted runner (D2-13), never on the owner's PC; nothing was loaded", ga, re)
	}
	return dir, nil
}

// divertDir is windivertDir for a test: it skips without the variable and
// fails with it set off a GitHub-hosted runner.
func divertDir(t *testing.T) string {
	t.Helper()
	dir, err := windivertDir(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	if dir == "" {
		t.Skip("OTSEC_WINDIVERT_DIR is not set: a6-hr24-retrans runs this on a GitHub-hosted runner only")
	}
	return dir
}

func openDivert(t *testing.T, filter string) *divert {
	t.Helper()
	dir := divertDir(t)
	dll, err := windows.LoadDLL(filepath.Join(dir, "WinDivert.dll"))
	if err != nil {
		t.Fatalf("WinDivert.dll: %v", err)
	}
	proc := func(name string) *windows.Proc {
		p, err := dll.FindProc(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return p
	}
	open := proc("WinDivertOpen")
	f, err := windows.BytePtrFromString(filter)
	if err != nil {
		t.Fatal(err)
	}
	r, _, callErr := open.Call(uintptr(unsafe.Pointer(f)), wdLayerNetwork, 0, 0)
	if windows.Handle(r) == windows.InvalidHandle {
		t.Fatalf("WinDivertOpen(%q): %v", filter, callErr)
	}
	return &divert{h: windows.Handle(r), recv: proc("WinDivertRecv"), send: proc("WinDivertSend"),
		shutdown: proc("WinDivertShutdown"), closeProc: proc("WinDivertClose")}
}

// pkt is one loopback TCP packet as the capture saw it.
type pkt struct {
	at      time.Duration
	sport   uint16
	dport   uint16
	seq     uint32
	flags   uint8
	payload int
	dropped bool
	// timeouts is the sender's TimeoutEpisodes, read once the capture held
	// the packet (measure reads it for the client's data); -1 when unread.
	timeouts int32
}

func parse(b []byte) (pkt, bool) {
	if len(b) < 20 || b[0]>>4 != 4 || b[9] != 6 {
		return pkt{}, false
	}
	ihl := int(b[0]&0x0F) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if total > len(b) || ihl+20 > total {
		return pkt{}, false
	}
	tcp := b[ihl:total]
	off := int(tcp[12]>>4) * 4
	if off < 20 || off > len(tcp) {
		return pkt{}, false
	}
	return pkt{sport: binary.BigEndian.Uint16(tcp[0:2]), dport: binary.BigEndian.Uint16(tcp[2:4]),
		seq: binary.BigEndian.Uint32(tcp[4:8]), flags: tcp[13], payload: len(tcp) - off}, true
}

// run passes every packet unchanged except those drop asks to drop, and
// records each one, as drop may have annotated it, until stop.
func (d *divert) run(drop func(p *pkt, i int) bool) (stop func() []pkt) {
	var mu sync.Mutex
	var seen []pkt
	start := time.Now()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		addr := make([]byte, wdAddressLength)
		for i := 0; ; i++ {
			var n uint32
			r, _, _ := d.recv.Call(uintptr(d.h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
				uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&addr[0])))
			if r == 0 {
				return // shut down
			}
			p, ok := parse(buf[:n])
			p.at, p.timeouts = time.Since(start), -1
			if ok && drop(&p, i) {
				p.dropped = true
			} else {
				d.send.Call(uintptr(d.h), uintptr(unsafe.Pointer(&buf[0])), uintptr(n), 0,
					uintptr(unsafe.Pointer(&addr[0])))
			}
			if ok {
				mu.Lock()
				seen = append(seen, p)
				mu.Unlock()
			}
		}
	}()
	return func() []pkt {
		d.shutdown.Call(uintptr(d.h), wdShutdownBoth)
		<-done
		d.closeProc.Call(uintptr(d.h))
		mu.Lock()
		defer mu.Unlock()
		return seen
	}
}

// resent is the frame stage's overlap count over the client's segments as
// the capture saw them (a dropped copy was sent): for each segment, its
// payload octets at or below the highest sequence end sent before it, less a
// one-octet segment at that end less one (C13 0.3 CH-53). That is what the
// sensor counts, so a BytesRetrans above it credits an injection. probes
// counts the keep-alives: segments of at most one octet at that end less one.
// coalesced counts the octets above that end carried by a segment that also
// resends octets below it: new data in a retransmission, which the overlap
// count leaves out (D4's B1 on #850).
func resent(ps []pkt, client uint16) (c tally) {
	var hi, isn uint32
	var first time.Duration
	have := false
	for _, p := range ps {
		if p.sport != client {
			continue
		}
		if p.flags&0x02 != 0 { // SYN
			hi, isn, have = p.seq+1, p.seq+1, true
			continue
		}
		if !have || p.payload == 0 && p.seq != hi-1 {
			continue
		}
		below := int32(hi - p.seq)
		if p.payload <= 1 && below == 1 {
			c.probes++
		}
		s := seg{off: p.seq - isn, n: p.payload, dropped: p.dropped, timeouts: p.timeouts}
		if below > 0 && p.payload > 0 && !(p.payload == 1 && below == 1) {
			s.again = min(int(below), p.payload)
			c.octets += s.again
			c.copies++
			if p.payload > int(below) {
				s.coalesced = p.payload - int(below)
				c.coalesced += s.coalesced
			}
		}
		if p.payload > 0 {
			if len(c.segs) == 0 {
				first = p.at
			}
			s.at = p.at - first
			c.segs = append(c.segs, s)
		}
		if end := p.seq + uint32(p.payload); int32(end-hi) > 0 {
			hi = end
		}
	}
	return c
}

// tally is resent's reading of the client's segments.
type tally struct {
	octets, copies, probes, coalesced int
	segs                              []seg
}

// seg is one client segment that carries payload, as the capture saw it.
type seg struct {
	off       uint32        // sequence offset from the ISN + 1
	n         int           // payload octets
	at        time.Duration // since the client's first data segment
	dropped   bool
	again     int   // octets at or below the highest end sent before (counted)
	coalesced int   // octets above it, in a segment that also resends
	timeouts  int32 // the sender's TimeoutEpisodes once the capture held it; -1 unread
}

func (s seg) String() string {
	fate := "passed"
	if s.dropped {
		fate = "dropped"
	}
	return fmt.Sprintf("offset %d, %d octets (%d again, %d new in a retransmission), at %.3f ms, %s, TimeoutEpisodes %d",
		s.off, s.n, s.again, s.coalesced, float64(s.at.Microseconds())/1000, fate, s.timeouts)
}

// repacketized is the repacketized case's own requirement (D4's B1 on #850):
// some retransmission carried new octets with the old, or the case measured
// nothing about how a repacketized retransmission counts.
func repacketized(o outcome) error {
	if o.coalesced <= 0 {
		return fmt.Errorf("no retransmission carried new octets: not repacketized on this build: unknown")
	}
	return nil
}

// probeReading names each resent copy of a lone tail segment, for section
// 3.1's question whether BytesRetrans counts a tail-loss probe (D4's N1 on
// #850). No ACK reaches the client while the copies are lost, so a copy is
// sent either by the retransmission timer, which counts a timeout and backs
// off (RFC 6298 section 5.5), or by a tail-loss probe, which does neither
// (RFC 8985 section 7). A copy is "RTO" when the sender's TimeoutEpisodes
// had risen since the copy before it, "backed-off RTO" when it had not after
// an RTO, and "tail-loss probe" when no timeout had yet been counted. A count
// raised only after the capture holds its copy would read as a probe, so each
// copy's gap from the one before is printed beside 2 x SRTT, the probe
// timeout's base (RFC 8985 section 7.2), and an RTO's gap doubles.
func probeReading(segs []seg, srttUs uint32) string {
	if len(segs) == 0 || segs[0].again != 0 {
		return "unknown: no original send in the capture"
	}
	out := fmt.Sprintf("2xSRTT %.3f ms", float64(2*srttUs)/1000)
	prev, rto, probe, unread, k := segs[0], false, false, segs[0].timeouts < 0, 0
	for _, s := range segs[1:] {
		if s.again == 0 {
			continue
		}
		k++
		name := "tail-loss probe"
		switch {
		case s.timeouts < 0 || prev.timeouts < 0:
			name, unread = "unknown", true
		case s.timeouts > prev.timeouts:
			name, rto = "RTO", true
		case rto:
			name = "backed-off RTO"
		default:
			probe = true
		}
		out += fmt.Sprintf("; copy %d +%.3f ms after the one before, %s (TimeoutEpisodes %d)",
			k, float64((s.at-prev.at).Microseconds())/1000, name, s.timeouts)
		prev = s
	}
	switch {
	case k == 0 || unread:
		return out + ": unknown"
	case probe:
		return out + ": a tail-loss probe was sent"
	}
	return out + ": no tail-loss probe was sent"
}

// --- the cases -------------------------------------------------------------

type lossCase struct {
	name string
	// writes are the client's writes, each after its gap; nodelay sets
	// TCP_NODELAY (Nagle off).
	writes  []int
	gap     time.Duration
	nodelay bool
	// drop names the client's data packets to drop, by their order among
	// the client's packets that carry payload (from 0).
	drop map[int]bool
	// idle is how long the client and the server wait after the server's
	// reply, with keep-alives every interval when it is set.
	idle, kaIdle, kaInterval time.Duration
	// wantResent: the capture must show a retransmission, or the case
	// proves nothing.
	wantResent bool
	// wantCoalesced: a retransmission must carry new octets (repacketized).
	// readProbe: name each copy a tail-loss probe or an RTO (probeReading).
	wantCoalesced, readProbe bool
}

var cases = []lossCase{
	{name: "none", writes: []int{100, 100, 100}, gap: 20 * time.Millisecond, nodelay: true},
	{name: "middle", writes: []int{100, 100, 100}, gap: 20 * time.Millisecond, nodelay: true,
		drop: map[int]bool{1: true}, wantResent: true},
	{name: "tail", writes: []int{100}, nodelay: true, drop: map[int]bool{0: true, 1: true}, wantResent: true,
		readProbe: true},
	{name: "repacketized", writes: []int{50, 50}, gap: 5 * time.Millisecond, drop: map[int]bool{0: true},
		wantResent: true, wantCoalesced: true},
	{name: "keepalive", writes: []int{10}, nodelay: true, idle: 4 * time.Second, kaIdle: time.Second,
		kaInterval: 500 * time.Millisecond},
}

type outcome struct {
	bytesRetrans, inFlight, fastRetrans, timeouts, srttUs uint32
	resent, copies, probes, coalesced, dropped            int
	segs                                                  []seg
}

func measure(t *testing.T, lc lossCase) outcome {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	total := 0
	for _, n := range lc.writes {
		total += n
	}
	d := openDivert(t, fmt.Sprintf("loopback and tcp and (tcp.DstPort == %d or tcp.SrcPort == %d)", port, port))
	var mu sync.Mutex
	var conn atomic.Pointer[net.TCPConn]
	data := 0
	stop := d.run(func(p *pkt, _ int) bool {
		if p.dport != port || p.payload == 0 {
			return false
		}
		if c := conn.Load(); c != nil {
			if info, err := readTCPInfo(c); err == nil {
				p.timeouts = int32(info.TimeoutEpisodes)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		k := data
		data++
		return lc.drop[k]
	})
	srvErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer c.Close()
		if _, err := io.ReadFull(c, make([]byte, total)); err != nil {
			srvErr <- fmt.Errorf("server read: %w", err)
			return
		}
		if _, err := c.Write([]byte("ok")); err != nil {
			srvErr <- err
			return
		}
		time.Sleep(lc.idle)
		srvErr <- nil
	}()
	c, err := net.DialTimeout("tcp4", ln.Addr().String(), 5*time.Second)
	if err != nil {
		stop()
		t.Fatal(err)
	}
	tc := c.(*net.TCPConn)
	conn.Store(tc)
	defer tc.Close()
	if err := tc.SetNoDelay(lc.nodelay); err != nil {
		t.Fatal(err)
	}
	if lc.kaIdle > 0 {
		keepalive(t, tc, lc.kaIdle, lc.kaInterval)
	}
	for i, n := range lc.writes {
		if i > 0 {
			time.Sleep(lc.gap)
		}
		if _, err := tc.Write(make([]byte, n)); err != nil {
			t.Fatal(err)
		}
	}
	_ = tc.SetReadDeadline(time.Now().Add(60 * time.Second))
	reply, err := io.ReadAll(tc)
	if err != nil || string(reply) != "ok" {
		t.Fatalf("client read %q, %v: want the server's ok and its EOF", reply, err)
	}
	if err := <-srvErr; err != nil {
		t.Fatal(err)
	}
	info := tcpInfo(t, tc)
	time.Sleep(100 * time.Millisecond)
	ps := stop()
	client := uint16(tc.LocalAddr().(*net.TCPAddr).Port)
	o := outcome{bytesRetrans: info.BytesRetrans, inFlight: info.BytesInFlight, fastRetrans: info.FastRetrans,
		timeouts: info.TimeoutEpisodes, srttUs: info.RttUs}
	r := resent(ps, client)
	o.resent, o.copies, o.probes, o.coalesced, o.segs = r.octets, r.copies, r.probes, r.coalesced, r.segs
	for _, p := range ps {
		if p.dropped {
			o.dropped++
		}
	}
	return o
}

// within is the pass condition rexmit-windows: never more than the capture.
func within(o outcome) error {
	if int(o.bytesRetrans) > o.resent {
		return fmt.Errorf("BytesRetrans %d is above the %d octets the client sent again: an over-count, which credits an injection",
			o.bytesRetrans, o.resent)
	}
	return nil
}

// TestHR24RetransWindows measures each case on its own connection and
// writes one line per case to OTSEC_HR24_RETRANS_OUT, when set.
func TestHR24RetransWindows(t *testing.T) {
	divertDir(t)
	var lines []string
	for _, lc := range cases {
		t.Run(lc.name, func(t *testing.T) {
			o := measure(t, lc)
			segLog := "client data segments, as the capture saw them:"
			for i, s := range o.segs {
				segLog += fmt.Sprintf("\n  %d: %v", i, s)
			}
			t.Log(segLog)
			reading := "-"
			if lc.readProbe {
				reading = probeReading(o.segs, o.srttUs)
			}
			if lc.wantCoalesced {
				reading = "repacketized"
				if err := repacketized(o); err != nil {
					reading = err.Error()
					t.Error(err)
				}
			}
			line := fmt.Sprintf("%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s", lc.name, o.bytesRetrans, o.resent, o.copies,
				o.coalesced, o.probes, o.dropped, o.inFlight, o.fastRetrans, o.timeouts, reading)
			lines = append(lines, line)
			t.Logf("case\tBytesRetrans\tresent\tcopies\tcoalesced\tprobes\tdropped\tBytesInFlight\tFastRetrans\tTimeoutEpisodes\treading\n%s", line)
			if o.inFlight != 0 {
				t.Errorf("BytesInFlight %d after the peer's EOF: the read is not the collector's", o.inFlight)
			}
			if o.dropped != len(lc.drop) {
				t.Fatalf("dropped %d packets, the case names %d: the dropper did not act", o.dropped, len(lc.drop))
			}
			if lc.wantResent && o.copies == 0 {
				t.Fatalf("the capture shows no retransmission: the case would prove nothing")
			}
			if lc.name == "none" && (o.resent != 0 || o.bytesRetrans != 0) {
				t.Errorf("with no loss: resent %d, BytesRetrans %d; want 0 and 0", o.resent, o.bytesRetrans)
			}
			if err := within(o); err != nil {
				t.Error(err)
			}
		})
	}
	if p := os.Getenv("OTSEC_HR24_RETRANS_OUT"); p != "" {
		out := "case\tbytes_retrans\tresent_octets\tresent_copies\tcoalesced_octets\tkeepalive_probes\tdropped\tbytes_in_flight\tfast_retrans\ttimeout_episodes\treading\n"
		for _, l := range lines {
			out += l + "\n"
		}
		if err := os.WriteFile(p, []byte(out), 0o644); err != nil {
			t.Error(err)
		}
	}
}

// TestHR24RetransCountControls shows the capture's count and the pass
// condition able to fail, without WinDivert: a re-sent segment is counted,
// a keep-alive is a probe, and a count above the capture fails; a
// repacketization that carries no new data fails the repacketized case; and
// the tail reading names a probe and an RTO. It also shows
// D2-13's guard refusing the driver's directory off a GitHub-hosted runner.
func TestHR24RetransCountControls(t *testing.T) {
	for _, g := range []struct {
		name, actions, runner string
		ok                    bool
	}{
		{"hosted", "true", "github-hosted", true},
		{"self-hosted", "true", "self-hosted", false},
		{"runner-environment-empty", "true", "", false},
		{"github-actions-unset", "", "github-hosted", false},
	} {
		env := map[string]string{"OTSEC_WINDIVERT_DIR": `C:\wd`, "GITHUB_ACTIONS": g.actions, "RUNNER_ENVIRONMENT": g.runner}
		dir, err := windivertDir(func(k string) string { return env[k] })
		t.Logf("guard, %s: dir %q, err %v", g.name, dir, err)
		if g.ok && (dir != `C:\wd` || err != nil) || !g.ok && (dir != "" || err == nil) {
			t.Errorf("guard, %s: dir %q, err %v; want the directory on a GitHub-hosted runner only, and an error elsewhere",
				g.name, dir, err)
		}
	}
	if dir, err := windivertDir(func(string) string { return "" }); dir != "" || err != nil {
		t.Errorf("guard, OTSEC_WINDIVERT_DIR unset: dir %q, err %v; want none and no error, so that the test skips", dir, err)
	}

	ps := []pkt{
		{sport: 5, flags: 0x02, seq: 999},
		{sport: 5, seq: 1000, payload: 100},
		{sport: 5, seq: 1100, payload: 100},
		{sport: 5, seq: 1100, payload: 100}, // the same octets again
		{sport: 5, seq: 1150, payload: 100}, // 50 again, 50 new
		{sport: 5, seq: 1249, payload: 1},   // a keep-alive at the end less one
		{sport: 9, seq: 1, payload: 500},    // the server's: not counted
	}
	c := resent(ps, 5)
	if c.octets != 150 || c.copies != 2 || c.probes != 1 || c.coalesced != 50 {
		t.Fatalf("resent %d, copies %d, probes %d, coalesced %d; want 150, 2, 1 and 50 (the keep-alive left out, as CH-53 does)",
			c.octets, c.copies, c.probes, c.coalesced)
	}
	if within(outcome{bytesRetrans: 150, resent: 150}) != nil {
		t.Fatal("a count equal to the capture failed")
	}
	if within(outcome{bytesRetrans: 151, resent: 150}) == nil {
		t.Fatal("a count above the capture passed: the condition cannot fail")
	}

	// The repacketized case's requirement (D4's B1 on #850): a lost 50-octet
	// segment resent together with the 50 octets after it, which were sent
	// before, is a repacketization that carries no new data, and fails; the
	// same retransmission with the 50 after it never sent before passes.
	syn := pkt{sport: 5, flags: 0x02, seq: 999}
	for _, rc := range []struct {
		name         string
		ps           []pkt
		resent, coal int
		met          bool
	}{
		{"no-new-data", []pkt{syn, {sport: 5, seq: 1000, payload: 50, dropped: true}, {sport: 5, seq: 1050, payload: 50},
			{sport: 5, seq: 1000, payload: 100}}, 100, 0, false},
		{"new-data", []pkt{syn, {sport: 5, seq: 1000, payload: 50, dropped: true},
			{sport: 5, seq: 1000, payload: 100}}, 50, 50, true},
	} {
		c := resent(rc.ps, 5)
		err := repacketized(outcome{resent: c.octets, copies: c.copies, coalesced: c.coalesced})
		t.Logf("repacketization, %s: resent %d, coalesced %d, requirement: %v", rc.name, c.octets, c.coalesced, err)
		if c.octets != rc.resent || c.coalesced != rc.coal || (err == nil) != rc.met {
			t.Errorf("repacketization, %s: resent %d, coalesced %d, requirement %v; want %d, %d, met %v",
				rc.name, c.octets, c.coalesced, err, rc.resent, rc.coal, rc.met)
		}
	}

	// The tail reading (D4's N1 on #850): a copy sent before any timeout is
	// the probe; a copy at which TimeoutEpisodes rose is the RTO.
	for _, pc := range []struct {
		name  string
		te    [3]int32
		reads string
	}{
		{"probe-then-rto", [3]int32{0, 0, 1}, ": a tail-loss probe was sent"},
		{"rto-then-backoff", [3]int32{0, 1, 1}, ": no tail-loss probe was sent"},
		{"unread", [3]int32{0, -1, 1}, ": unknown"},
	} {
		ps := []pkt{syn}
		for i, te := range pc.te {
			ps = append(ps, pkt{sport: 5, seq: 1000, payload: 100, at: time.Duration(i) * 30 * time.Millisecond, timeouts: te})
		}
		got := probeReading(resent(ps, 5).segs, 50)
		t.Logf("tail reading, %s: %s", pc.name, got)
		if !strings.HasSuffix(got, pc.reads) {
			t.Errorf("tail reading, %s: %q; want it to end %q", pc.name, got, pc.reads)
		}
	}
}
