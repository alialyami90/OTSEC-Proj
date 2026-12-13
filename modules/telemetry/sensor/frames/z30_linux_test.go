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

// z30Result is what one run measured.
type z30Result struct {
	took                        time.Duration
	sights, deferred, evictions uint64
	dropsHolder, dropsDecoder   uint64
	dropsDriver, packets        uint64
	beats                       int
	missing                     int // IP frames the engine did not read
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
	start := time.Now()
	for i := range n {
		if i%1000 == 0 {
			if d := time.Until(start.Add(time.Duration(i) * time.Second / time.Duration(rate))); d > 0 {
				time.Sleep(d)
			}
		}
		if k := i / every; i > 0 && i%every == 0 && k <= len(ip) {
			send(t, tap, ip[k-1])
		}
		send(t, tap, z30Flood(i, distinct))
	}
	res := z30Result{took: time.Since(start)}
	// The chain drains: the engine's count stops rising for a second.
	for last, deadline := -1, time.Now().Add(30*time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		got := len(eng.snapshot())
		if got == last {
			break
		}
		last = got
	}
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
	for a := 1; ; a++ {
		base = r.z30Run(t, agentBin, n, rate, false)
		if z30Clean(base) {
			t.Logf("attempt %d of %d: the baseline dropped no frame at the driver; the budget is measured on this attempt", a, z30Attempts)
			break
		}
		t.Logf("attempt %d of %d: the baseline's drops_driver is %d, so the runner did not carry %d frames/s", a, z30Attempts, base.dropsDriver, rate)
		if a == z30Attempts {
			t.Fatalf("budget not measured: the baseline dropped frames at the driver in all %d attempts, so the runner did not carry %d frames/s", z30Attempts, rate)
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
