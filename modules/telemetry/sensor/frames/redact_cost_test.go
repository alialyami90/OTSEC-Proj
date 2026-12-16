package frames

import (
	"bytes"
	"fmt"
	"net/netip"
	"runtime"
	"testing"
	"unsafe"
)

// TestRedactTelnetCost is D6's N3 on #974: the Telnet rule's work for each
// octet, measured and logged, and the redactor's memory at its bound of
// RedactFlows Telnet flows. Its text is short lines, which the prompt rule
// reads in a few octets each, so its figure is not a bound (D6's N9):
// TestRedactTelnetWorstCost is the bound. The bounds asserted are generous: the figures,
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
				tr.dev(c, nil, false)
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

// devOctet is one octet of the device's stream through the rule.
func devOctet(tr *telRule, b byte, extra [][]byte) { tr.dev(b, extra, false) }

// TestRedactTelnetWorstCost is D6's N9 on #974: the work for an octet of the
// text that costs most, measured with no configured prompt and with
// MaxRedactPrompts, and logged for both. The text is device text with no CR,
// LF, STX or ETX, so that the last line is the whole tail, the 128-octet
// window shifts at every octet, and the prompt rule reads all of it: three
// searches, the pw token loop, and each configured prompt, with no match to
// end one early. A sender that can write that text to the device's stream
// loses the stage sight of what follows and leaks nothing, and costs it no
// more than this (the figures are CI-Linux, in the job's log). The bound
// asserted is generous.
func TestRedactTelnetWorstCost(t *testing.T) {
	unit := []byte("pw pas pa pw  px pws p ")
	text := bytes.Repeat(unit, 4096/len(unit)+1)
	for _, n := range []int{0, MaxRedactPrompts} {
		var extra [][]byte
		for i := range n {
			extra = append(extra, []byte(fmt.Sprintf("prompt line %02d, no match in the text", i)))
		}
		r := testing.Benchmark(func(b *testing.B) {
			var tr telRule
			for i := 0; i < b.N; i++ {
				tail := tr.tail[:0]
				tr = telRule{tail: tail}
				for _, c := range text {
					devOctet(&tr, c, extra)
				}
			}
		})
		ns := float64(r.NsPerOp()) / float64(len(text))
		t.Logf("N9: the worst text, %d octets with no line end and %d configured prompts: %.1f ns an octet (%d passes)", len(text), n, ns, r.N)
		if ns > 20000 {
			t.Errorf("N9: %.1f ns an octet with %d configured prompts, above 20000", ns, n)
		}
	}
}
