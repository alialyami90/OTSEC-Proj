package frames

import (
	"net/netip"
	"runtime"
	"testing"
	"unsafe"
)

// TestRedactTelnetCost is D6's N3 on #974: the Telnet rule's work for each
// octet, measured and logged, and the redactor's memory at its bound of
// RedactFlows Telnet flows. The bounds asserted are generous: the figures,
// in the job's log, are the evidence (CI-Linux; a figure on another machine
// is another figure). The content path's memory is TestContentBounds (X-14).
func TestRedactTelnetCost(t *testing.T) {
	devText := []byte("\r\nTERMINAL SERVER\r\n=\r\nPassword: ?\r\nLevel 1\r\n=>\r\nFID=SEL-751-X\r\n=>")
	cliText := []byte("ACC\r\nTest#pw-1\r\nID\r\nSER 5\r\nQUI\r\n")
	octets := len(devText) + len(cliText)
	r := testing.Benchmark(func(b *testing.B) {
		var tr telRule
		for i := 0; i < b.N; i++ {
			tail := tr.tail[:0]
			tr = telRule{tail: tail}
			for _, c := range devText {
				tr.dev(c, nil, false, 0)
			}
			for _, c := range cliText {
				tr.cli(c, 7001, 7001)
			}
		}
	})
	ns := float64(r.NsPerOp()) / float64(octets)
	t.Logf("N3: the Telnet rule takes %.1f ns an octet (%d octets of both sides a pass, %d passes), one promptEnds call for each device octet", ns, octets, r.N)
	if ns > 5000 {
		t.Errorf("N3: %.1f ns an octet, above 5000", ns)
	}

	// The redactor at its bound: RedactFlows flows, each with the three
	// frames of its handshake, a banner, ACC and its prompt, so that each
	// has allocated its reader and its prompt tail.
	cfg := RedactConfig{}
	rd := NewRedactor(cfg)
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	ns64 := int64(0)
	feed := func(f []byte) {
		ns64 += 1_000_000
		rd.Frame(f, len(f), ns64)
	}
	for i := range RedactFlows {
		k := newConn(netip.AddrPortFrom(nodeA, uint16(10000+i)), netip.AddrPortFrom(relayA, 23), 1000, 7000)
		feed(k.syn())
		feed(k.synAck())
		feed(k.ack())
		banner := []byte("\r\nTERMINAL SERVER\r\n=")
		feed(tcpSeg(k.s, k.c, k.snx, k.cnx, tcpACK|0x08, banner))
		k.snx += uint32(len(banner))
		feed(tcpSeg(k.c, k.s, k.cnx, k.snx, tcpACK|0x08, []byte("ACC\r\n")))
		k.cnx += 5
		feed(tcpSeg(k.s, k.c, k.snx, k.cnx, tcpACK|0x08, []byte("\r\nPassword: ?")))
	}
	runtime.GC()
	runtime.ReadMemStats(&m1)
	flows := len(rd.flows)
	held := int64(m1.HeapAlloc) - int64(m0.HeapAlloc)
	t.Logf("N3: the redactor holds %d flows in %d octets of heap, %d octets a flow (an rflow is %d bytes and a telRule %d, with a prompt tail of %d)",
		flows, held, held/int64(max(flows, 1)), unsafe.Sizeof(rflow{}), unsafe.Sizeof(telRule{}), promptWindow)
	if flows != RedactFlows {
		t.Errorf("N3: %d flows, want %d", flows, RedactFlows)
	}
	if held > 16<<20 {
		t.Errorf("N3: %d octets of heap at %d flows, above 16 MiB", held, flows)
	}
	runtime.KeepAlive(rd)
}
