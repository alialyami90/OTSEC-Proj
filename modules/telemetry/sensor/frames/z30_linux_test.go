package frames

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"otsec.local/otsec/contracts/netobs"
)

// Z-30 (C13 0.6 §9; brief P4-4-SB-S4 part 2, PR 4), on the frame stage's
// rig: the two socket holders and the frame stage as TestRigFirstSightFlood
// runs them, with the link agent's command reading pipe 3 and writing its
// heartbeats to a file, and this test reading pipe 2 as the engine. A
// flood of frames from distinct source MACs on an unlisted ethertype
// (0x88b6), each a new first-sight key, is sent on LAN A at the rate
// OTSEC_Z30_RATE (frames a second, default 50,000), with an IP session and
// a DNP3 write on other flows sent among it. The same flood from one
// source MAC, which makes one first sight, is the run with no first-sight
// path; it is the baseline, and the budget is measured only after a
// baseline that dropped no frame at the driver (z30Clean). Pass: at most
// FirstSightBudget first sights per interval the flood
// spanned, read by the agent; counters.first_sights_deferred in the
// agent's last heartbeat equal to the rest; drops_holder no higher than
// the run with no first-sight path; and every frame of the session and of
// the write read by the engine; and the agent's interface_check ok
// with both carriers up. What the engine and the agent make of
// those frames, the session's records complete and the write's function
// record, needs the mapping, S4 part 2's PR 3, and is owed there. The
// rate reached is logged. Its control, in the workflow, is a frame stage
// with no budget. Evidence class: CI-Linux, `simulated`.
//
// This leg does not meet Z-30's row (D1's ruling 2 on #925, D6's option
// (ii)): the agent here counts first sights and writes none, so the leg
// is the first-sight budget's check. Z-30 is run whole in S4 part 2's
// PR 3, with the mapping.

const z30Ethertype = 0x88b6

// z30Flood is the flood's frame i: from a distinct source MAC when
// distinct, else always from the same one.
func z30Flood(i int, distinct bool) []byte {
	f := make([]byte, 60)
	copy(f, []byte{2, 0, 0, 0, 0, 1, 2, 0x5a})
	if distinct {
		binary.BigEndian.PutUint32(f[8:], uint32(i))
	}
	binary.BigEndian.PutUint16(f[12:], z30Ethertype)
	return f
}

func csum(b []byte, sum uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// tcpFrame is an Ethernet frame carrying IPv4 and TCP, with both
// checksums right. Addresses are RFC 5737's.
func tcpFrame(src, dst [4]byte, sport, dport uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	f := make([]byte, 14+20+20+len(payload))
	copy(f, []byte{2, 0, 0, 0, 0, dst[3], 2, 0, 0, 0, 0, src[3], 8, 0})
	ip := f[14:34]
	ip[0], ip[8], ip[9] = 0x45, 64, 6
	binary.BigEndian.PutUint16(ip[2:], uint16(40+len(payload)))
	copy(ip[12:], src[:])
	copy(ip[16:], dst[:])
	binary.BigEndian.PutUint16(ip[10:], csum(ip, 0))
	tcp := f[34:]
	binary.BigEndian.PutUint16(tcp[0:], sport)
	binary.BigEndian.PutUint16(tcp[2:], dport)
	binary.BigEndian.PutUint32(tcp[4:], seq)
	binary.BigEndian.PutUint32(tcp[8:], ack)
	tcp[12], tcp[13] = 5<<4, flags
	binary.BigEndian.PutUint16(tcp[14:], 65535)
	copy(tcp[20:], payload)
	pseudo := 6 + uint32(len(tcp))
	for i := 0; i < 4; i += 2 {
		pseudo += uint32(binary.BigEndian.Uint16(src[i:])) + uint32(binary.BigEndian.Uint16(dst[i:]))
	}
	binary.BigEndian.PutUint16(tcp[16:], csum(tcp, pseudo))
	return f
}

// dnp3CRC is DNP3's link-layer CRC, low octet first.
func dnp3CRC(b []byte) []byte {
	var c uint16
	for _, x := range b {
		c ^= uint16(x)
		for range 8 {
			if c&1 != 0 {
				c = c>>1 ^ 0xa6bc
			} else {
				c >>= 1
			}
		}
	}
	c = ^c
	return []byte{byte(c), byte(c >> 8)}
}

// z30IP is the IP traffic sent among the flood: a TCP session's eight
// frames, and a DNP3 write's five (its handshake, the request, which
// clears IIN1.7 with group 80 variation 1, and the outstation's ACK).
func z30IP() [][]byte {
	const (
		syn, fin, psh, ackf = 0x02, 0x01, 0x08, 0x10
	)
	c, s := [4]byte{192, 0, 2, 30}, [4]byte{192, 0, 2, 31}
	out := [][]byte{
		tcpFrame(c, s, 40000, 8080, 1000, 0, syn, nil),
		tcpFrame(s, c, 8080, 40000, 5000, 1001, syn|ackf, nil),
		tcpFrame(c, s, 40000, 8080, 1001, 5001, ackf, nil),
		tcpFrame(c, s, 40000, 8080, 1001, 5001, psh|ackf, []byte("hello\r\n")),
		tcpFrame(s, c, 8080, 40000, 5001, 1008, psh|ackf, []byte("ok\r\n")),
		tcpFrame(c, s, 40000, 8080, 1008, 5005, fin|ackf, nil),
		tcpFrame(s, c, 8080, 40000, 5005, 1009, fin|ackf, nil),
		tcpFrame(c, s, 40000, 8080, 1009, 5006, ackf, nil),
	}
	m, o := [4]byte{192, 0, 2, 40}, [4]byte{192, 0, 2, 41}
	hdr := []byte{0x05, 0x64, 14, 0xc4, 0x01, 0x00, 0x03, 0x00}
	user := []byte{0xc0, 0xc0, 0x02, 80, 1, 0x00, 7, 7, 0x00}
	req := append(append(append(hdr, dnp3CRC(hdr)...), user...), dnp3CRC(user)...)
	return append(out,
		tcpFrame(m, o, 40001, 20000, 7000, 0, syn, nil),
		tcpFrame(o, m, 20000, 40001, 9000, 7001, syn|ackf, nil),
		tcpFrame(m, o, 40001, 20000, 7001, 9001, ackf, nil),
		tcpFrame(m, o, 40001, 20000, 7001, 9001, psh|ackf, req),
		tcpFrame(o, m, 20000, 40001, 9001, 7001+uint32(len(req)), ackf, nil),
	)
}

// z30Pace is the sender's own account of one run: how evenly it kept the
// rate. Frames sent with no sleep between them are a burst, which the
// holder's socket must hold (D1's ruling on #929, option 2).
type z30Pace struct {
	sleeps   int           // times the sender slept to stay on schedule
	maxBurst int           // most flood frames sent with no sleep between them
	maxLag   time.Duration // longest the sender was behind its schedule when it sent
}

// z30Sample is the holder's packet socket's receive queue at one instant,
// read from /proc/<holder pid>/net/packet (Rmem is sk_rmem_alloc: octets
// the kernel charges to the socket, in skb truesize, not octets of frame
// data).
type z30Sample struct {
	at   time.Duration // since the sender started
	rmem uint64
}

// z30Queue reads the largest Rmem of the holder's namespace's packet
// sockets every 5 ms until stop is closed, then sends the samples on out.
// It reads one proc file and sends no frame.
func z30Queue(pid int, start time.Time, stop <-chan struct{}, out chan<- []z30Sample) {
	var s []z30Sample
	path := fmt.Sprintf("/proc/%d/net/packet", pid)
	tk := time.NewTicker(5 * time.Millisecond)
	defer tk.Stop()
	for {
		select {
		case <-stop:
			out <- s
			return
		case now := <-tk.C:
			b, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			var m uint64
			for i, line := range strings.Split(string(b), "\n") {
				// The header is line 0; Rmem is the seventh column.
				if f := strings.Fields(line); i > 0 && len(f) >= 7 {
					if v, err := strconv.ParseUint(f[6], 10, 64); err == nil {
						m = max(m, v)
					}
				}
			}
			s = append(s, z30Sample{now.Sub(start), m})
		}
	}
}

// z30QueueLine summarizes the samples: the peak and when it was read, how
// many samples were at or above 90% of rcvbuf, and each 100 ms of the run
// whose largest sample was not zero, as "seconds:octets".
func z30QueueLine(s []z30Sample, rcvbuf uint64) (peak uint64, line string) {
	var peakAt time.Duration
	near := 0
	buckets := map[int]uint64{}
	last := -1
	for _, x := range s {
		if x.rmem > peak {
			peak, peakAt = x.rmem, x.at
		}
		if rcvbuf > 0 && x.rmem*10 >= rcvbuf*9 {
			near++
		}
		k := int(x.at / (100 * time.Millisecond))
		buckets[k] = max(buckets[k], x.rmem)
		last = max(last, k)
	}
	var b strings.Builder
	for k := 0; k <= last; k++ {
		if buckets[k] > 0 {
			fmt.Fprintf(&b, " %.1f:%d", float64(k)/10, buckets[k])
		}
	}
	return peak, fmt.Sprintf("peak %d at %v, %d of %d samples at or above 90%% of rcvbuf %d; non-zero 100 ms maxima, seconds:octets:%s",
		peak, peakAt.Round(time.Millisecond), near, len(s), rcvbuf, b.String())
}

// z30Result is what one run measured.
type z30Result struct {
	took                        time.Duration
	sights, deferred, evictions uint64
	dropsHolder, dropsDecoder   uint64
	dropsDriver, packets        uint64
	beats                       int
	missing                     int // IP frames the engine did not read
	pace                        z30Pace
	peakRmem, rcvbuf            uint64 // the holder socket's fullest queue, and the kernel's default rcvbuf
}

// z30U formats a counter for the heartbeat log; a counter the agent could
// not read (nil) is "unknown", not 0.
func z30U(p *uint64) string {
	if p == nil {
		return "unknown"
	}
	return strconv.FormatUint(*p, 10)
}

var z30L2Read = regexp.MustCompile(`otsec-sensor-agent: ([0-9]+) layer-2 first sights read`)

// z30Run runs the chain once with the agent's command on pipe 3, sends n
// flood frames at rate with the IP traffic among them, stops the chain,
// and reads the agent's heartbeats and its count of first sights.
func (r *frig) z30Run(t *testing.T, agentBin string, n, rate int, distinct bool) z30Result {
	t.Helper()
	holder, stage := rigBins(t)
	dir := t.TempDir()
	fifo := func(name string) string {
		p := filepath.Join(dir, name)
		if err := unix.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	p1a, p1b, p2, p3 := fifo("p1a"), fifo("p1b"), fifo("p2"), fifo("p3")
	conf := fmt.Sprintf("sensor_id 5f0c2a7e-3b1d-4c8e-9a2f-6d4e8b1c7a90\nsensor_version 0.0.0-rig\nengine zeek 9.0.1\n"+
		"interface 1 mon0 tap a\ninterface 2 mon1 tap b\ndecodes dnp3\n"+
		"setting prp_window_ms %d\nsetting prp_table_entries %d\nsetting sa_reply_timeout_ms 5000\nsetting max_pending_dnp3 4096\n"+
		"setting flow_idle_s %d\nsetting buffer_bytes 2147483648\nsetting buffer_sync_ms 1000\nsetting ring_bytes 0\n"+
		"program socket-holder %s\nprogram frame-stage %s\nprogram engine %s\n",
		DefaultPRPWindow, DefaultPRPEntries, DefaultFlowIdleS, holder, stage, os.Args[0])
	for _, s := range []string{"telnet-password", "ftp-pass", "snmp-community", "http-basic", "http-cookie", "http-set-cookie", "http-form-body"} {
		conf += "redaction " + s + " on\n"
	}
	conf += "egress egress.nft\n"
	if err := os.WriteFile(filepath.Join(dir, "egress.nft"), []byte("# a stand-in egress rule set\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "agent.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out.c13")
	// The sensor's namespace forwards no IP, as CH-27 requires of a
	// sensor host; a new namespace can inherit forwarding from the host.
	for _, k := range []string{"net.ipv4.ip_forward=0", "net.ipv6.conf.all.forwarding=0"} {
		run(t, "ip", "netns", "exec", r.senNS, "sysctl", "-q", "-w", k)
	}
	eng := readEngine(p2, false)
	var holders [2]proc
	var stg, agt proc
	agt.start(t, []string{"ip", "netns", "exec", r.senNS, agentBin, "-root", dir, "-config", "agent.conf", "-pipe3", p3, "-out", out})
	for i, p := range []string{p1a, p1b} {
		holders[i].start(t, []string{"ip", "netns", "exec", r.senNS, holder, "-interface", fmt.Sprintf("mon%d", i),
			"-slot", fmt.Sprint(i + 1), "-pipe", p})
	}
	stg.start(t, []string{"ip", "netns", "exec", r.stageNS, stage, "-in", "1,a," + p1a, "-in", "2,b," + p1b, "-engine", p2, "-agent", p3})
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if st, err := os.Stat(out); err == nil && st.Size() > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no heartbeat from the agent within 30 s; agent %q; stage %q", agt.stderr.String(), stg.stderr.String())
		}
	}
	tap := packetSocket(t, r.rigNS, "tap0")
	ip := z30IP()
	every := n / (len(ip) + 1)
	// The sender holds its schedule frame by frame: it sleeps whenever it is
	// ahead of frame i's time, so a burst is as long as one sleep's overshoot
	// at the rate, not 1,000 frames (D1's ruling on #929, option 2).
	var res z30Result
	start := time.Now()
	stopQ, gotQ := make(chan struct{}), make(chan []z30Sample, 1)
	go z30Queue(holders[0].cmd.Process.Pid, start, stopQ, gotQ)
	burst := 0
	for i := range n {
		due := start.Add(time.Duration(i) * time.Second / time.Duration(rate))
		if d := time.Until(due); d > 0 {
			time.Sleep(d)
			res.pace.sleeps++
			burst = 0
		}
		burst++
		res.pace.maxBurst = max(res.pace.maxBurst, burst)
		res.pace.maxLag = max(res.pace.maxLag, time.Since(due))
		if k := i / every; i > 0 && i%every == 0 && k <= len(ip) {
			send(t, tap, ip[k-1])
		}
		send(t, tap, z30Flood(i, distinct))
	}
	res.took = time.Since(start)
	// The chain drains: the engine's count stops rising for a second.
	for last, deadline := -1, time.Now().Add(30*time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		got := len(eng.snapshot())
		if got == last {
			break
		}
		last = got
	}
	close(stopQ)
	if b, err := os.ReadFile("/proc/sys/net/core/rmem_default"); err == nil {
		res.rcvbuf, _ = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	var queue string
	res.peakRmem, queue = z30QueueLine(<-gotQ, res.rcvbuf)
	for i := range holders {
		holders[i].cmd.Process.Signal(syscall.SIGTERM)
	}
	for _, p := range []*proc{&stg, &agt} {
		done := make(chan error, 1)
		go func() { done <- p.cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s ended with %v; stderr %q", p.cmd.Args[4], err, p.stderr.String())
			}
		case <-time.After(20 * time.Second):
			t.Fatalf("%s did not end when its input ended; stderr %q", p.cmd.Args[4], p.stderr.String())
		}
	}
	<-eng.done
	if eng.err != nil {
		t.Fatalf("pipe 2: %v", eng.err)
	}
	seen := map[string]bool{}
	for _, rec := range eng.snapshot() {
		seen[string(rec.data)] = true
	}
	for _, f := range ip {
		if !seen[string(f)] {
			res.missing++
		}
	}
	m := z30L2Read.FindStringSubmatch(agt.stderr.String())
	if m == nil {
		t.Fatalf("the agent did not print its count of first sights: %q", agt.stderr.String())
	}
	res.sights, _ = strconv.ParseUint(m[1], 10, 64)
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var last *netobs.Heartbeat
	for rd := bytes.NewReader(b); ; res.beats++ {
		f, err := netobs.ReadFrame(rd)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		h, err := netobs.DecodeFromSensorIn(f, netobs.SelfIdentifier())
		if err != nil || h.Heartbeat == nil {
			t.Fatalf("the agent's record %d: %v", res.beats+1, err)
		}
		last = h.Heartbeat
		// The agent writes one heartbeat when it starts, one every
		// SensorTickInterval (10 s) and one at the end, so a run of about
		// five seconds has two; the queue samples below give the timing.
		c := h.Heartbeat.Counters
		t.Logf("heartbeat %d at %s: packets %d, drops_driver %s, drops_holder %s, drops_decoder %d",
			res.beats+1, h.Heartbeat.AtUTC, c.Packets, z30U(c.DropsDriver), z30U(c.DropsHolder), c.DropsDecoder)
	}
	if last.InterfaceCheck != "ok" || last.Interfaces[0].Carrier != "up" || last.Interfaces[1].Carrier != "up" {
		t.Errorf("the agent read interface_check %s, carriers %s and %s on the rig's sensor namespace; want ok, up and up",
			last.InterfaceCheck, last.Interfaces[0].Carrier, last.Interfaces[1].Carrier)
	}
	k := last.Counters
	res.deferred, res.evictions = *k.FirstSightsDeferred, *last.Agent.FirstSightEvictions
	res.dropsHolder, res.dropsDecoder = *k.DropsHolder, k.DropsDecoder
	res.dropsDriver, res.packets = *k.DropsDriver, k.Packets
	t.Logf("distinct %v: %d flood frames and %d IP frames in %v (%.0f frames/s); the agent's last heartbeat of %d: packets %d, "+
		"interface_check %s, carriers %s %s, first sights read %d, deferred %d, evictions %d, drops_driver %d, drops_holder %d, drops_decoder %d; "+
		"IP frames the engine did not read %d",
		distinct, n, len(ip), res.took, float64(n+len(ip))/res.took.Seconds(), res.beats, k.Packets, last.InterfaceCheck,
		last.Interfaces[0].Carrier, last.Interfaces[1].Carrier, res.sights, res.deferred, res.evictions, res.dropsDriver, res.dropsHolder,
		res.dropsDecoder, res.missing)
	t.Logf("sender, flood distinct sources %v: slept %d times in %d flood frames, longest burst %d frames, longest lag behind its schedule %v; "+
		"the holder socket's receive queue: %s", distinct, res.pace.sleeps, n, res.pace.maxBurst, res.pace.maxLag.Round(time.Microsecond), queue)
	return res
}

// z30Attempts is how many baselines the leg runs, at most, to get one
// the runner carried.
const z30Attempts = 3

// z30Clean reports whether a baseline measured the rig: it dropped no
// frame at the driver. The workflow's controls replace its body.
func z30Clean(base z30Result) bool {
	return base.dropsDriver == 0
}

func TestRigZ30(t *testing.T) {
	agentBin := os.Getenv("OTSEC_AGENT_BIN")
	if agentBin == "" {
		if os.Getenv(rigRequiredEnv) == "1" {
			t.Fatal("required rig leg cannot run: OTSEC_AGENT_BIN is not set")
		}
		t.Skip("OTSEC_AGENT_BIN is not set")
	}
	r := newFrig(t)
	const n = 100000
	rate := 50000
	if v := os.Getenv("OTSEC_Z30_RATE"); v != "" {
		var err error
		if rate, err = strconv.Atoi(v); err != nil || rate <= 0 {
			t.Fatalf("OTSEC_Z30_RATE %q", v)
		}
	}
	// The budget is measured only after a baseline the runner carried:
	// none of its frames dropped at the driver. A baseline that dropped is
	// run again, up to z30Attempts in all; if none is clean, the leg fails
	// with "budget not measured" and runs none of the budget's checks (D1's
	// ruling 7673586968 item 5 on #928).
	var base z30Result
	var dropped []uint64
	for a := 1; ; a++ {
		base = r.z30Run(t, agentBin, n, rate, false)
		if z30Clean(base) {
			t.Logf("attempt %d of %d: the baseline dropped no frame at the driver; the budget is measured on this attempt", a, z30Attempts)
			break
		}
		// What failed is the holder's packet socket, not the average rate:
		// the sender's average is logged beside the drops (D1's ruling on
		// #929; every failing run so far carried its average).
		dropped = append(dropped, base.dropsDriver)
		t.Logf("attempt %d of %d: the baseline's holder socket dropped %d of %d frames at the driver (drops_driver), at an average send rate of %.0f frames/s against %d asked; "+
			"fullest receive queue %d of rcvbuf %d octets, longest burst %d frames",
			a, z30Attempts, base.dropsDriver, n+len(z30IP()), float64(n+len(z30IP()))/base.took.Seconds(), rate, base.peakRmem, base.rcvbuf, base.pace.maxBurst)
		if a == z30Attempts {
			t.Fatalf("budget not measured: the baseline's holder socket dropped frames at the driver in all %d attempts (drops_driver %v of %d frames each), so no baseline measured the rig",
				z30Attempts, dropped, n+len(z30IP()))
		}
	}
	got := r.z30Run(t, agentBin, n, rate, true)
	// The rate must be one the rig carries with no first-sight path: every
	// frame sent read by the frame stage, none lost before it.
	if base.packets != uint64(n+len(z30IP())) {
		t.Errorf("the flood with no first-sight path: the frame stage read %d of %d frames (drops_driver %d): the rate is above what the rig carries",
			base.packets, n+len(z30IP()), base.dropsDriver)
	}
	if base.missing != 0 || base.sights != 1 || base.deferred != 0 {
		t.Errorf("the flood with no first-sight path: %d IP frames lost, %d first sights, %d deferred; want 0, 1 and 0",
			base.missing, base.sights, base.deferred)
	}
	intervals := uint64(got.took/SensorTickInterval) + 2
	if got.sights == 0 || got.sights > FirstSightBudget*intervals {
		t.Errorf("%d first sights over at most %d intervals, want 1 to %d", got.sights, intervals, FirstSightBudget*intervals)
	}
	if got.deferred != uint64(n)-got.sights || got.evictions != 0 {
		t.Errorf("first_sights_deferred %d, evictions %d; want %d and 0", got.deferred, got.evictions, uint64(n)-got.sights)
	}
	if got.dropsHolder > base.dropsHolder {
		t.Errorf("lost IP visibility: drops_holder %d, above the no-first-sight flood's %d", got.dropsHolder, base.dropsHolder)
	}
	if got.missing != 0 {
		t.Errorf("lost IP visibility: %d of the session's and the write's frames did not reach the engine", got.missing)
	}
}
