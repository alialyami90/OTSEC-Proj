package frames

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"runtime"
	"slices"
	"testing"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The content path's tests: C13 0.7 section 9, X-11 to X-16 and X-18 to
// X-21, the frame stage's half. A verdict here is what CH-76 item 1 reads
// from the stage's fields against the collector's digest (C2 0.11): a
// conflict first, then the content, then the two digests. Evidence class:
// desk, on the test clock.

// tsess is one Telnet session from the node to the relay on the stage
// under test, with the collector's stream less its slot.
type tsess struct {
	o    *ostage
	k    *conn
	us   int64
	coll []byte
}

func newSess(t *testing.T) *tsess {
	s := newSessBare(t)
	s.banner()
	return s
}

// newSessBare is a session with no octet read from the relay yet.
func newSessBare(t *testing.T) *tsess {
	o := newOStage(t, ovlConfig())
	k := newConn(nodePort, relay, 1000, 7000)
	return &tsess{o: o, k: k, us: k.handshake(o, 0)}
}

// put reads one frame, 1 ms after the last.
func (s *tsess) put(f []byte) {
	s.o.send(s.us, f)
	s.us += 1000
}

// seg is b toward the device at the node's sequence number seq.
func (s *tsess) seg(seq uint32, flags uint8, b []byte) []byte {
	return tcpSeg(s.k.c, s.k.s, seq, s.k.snx, flags, b)
}

// line sends b toward the device at the node's next sequence number, and
// the collector hashes it. It returns b's sequence number.
func (s *tsess) line(b []byte) uint32 {
	s.coll = append(s.coll, b...)
	return s.secret(b)
}

// secret sends the password line, which the collector leaves out.
func (s *tsess) secret(b []byte) uint32 {
	at := s.k.cnx
	s.put(s.seg(at, tcpACK|0x08, b))
	s.k.cnx += uint32(len(b))
	return at
}

// dev sends b from the relay, acknowledging the node's next octet.
func (s *tsess) dev(b []byte) {
	s.put(tcpSeg(s.k.s, s.k.c, s.k.snx, s.k.cnx, tcpACK|0x08, b))
	s.k.snx += uint32(len(b))
}

// banner is the relay's first octets, read before the node's first line: a
// line sent before any is typed ahead (D3's section 3, row C1).
func (s *tsess) banner() { s.dev([]byte("\r\nTERMINAL SERVER\r\n=")) }

func (s *tsess) prompt() { s.dev([]byte("\r\nPassword: ?")) }

// login is the collector's: ACC, the relay's prompt, the secret, and the
// relay's reply, which the collector reads before it sends another line
// (a line sent before it is typed ahead: D3's B3 on #974).
func (s *tsess) login() {
	s.line([]byte("ACC\r\n"))
	s.prompt()
	s.secret([]byte("Test#pw-1\r\n"))
	s.dev([]byte("\r\n=>"))
}

// close is the honest close (the node's FIN, the relay's ACK of it with its
// own FIN, the node's ACK), then the overlap records.
func (s *tsess) close() []pipe3.Record {
	s.put(s.k.finC())
	s.put(s.k.finS())
	s.put(s.k.ack())
	return s.recs()
}

func (s *tsess) recs() []pipe3.Record {
	var out []pipe3.Record
	for _, it := range s.o.end() {
		if it.kind == "overlap" {
			out = append(out, it.rec)
		}
	}
	return out
}

// verdict is CH-76 item 1 on the entry's last record.
func (s *tsess) verdict(rs []pipe3.Record) string {
	s.o.t.Helper()
	if len(rs) == 0 {
		s.o.t.Fatal("no overlap record")
	}
	return verdictOf(rs[len(rs)-1], s.coll)
}

func verdictOf(r pipe3.Record, coll []byte) string {
	switch {
	case r.W[pipe3.OConflicts] > 0:
		return "comparison M7"
	case r.Flags&(pipe3.FlagContentOpen|pipe3.FlagContentIncomplete) != 0:
		return "unjudged"
	case digestOfRec(r) != sha256.Sum256(coll):
		return "comparison M7"
	}
	return "match"
}

// badSum gives f's TCP segment a checksum no stack accepts; the stage
// checks none.
func badSum(f []byte) []byte {
	_, at := ipOf(f)
	f[at+16], f[at+17] = 0xde, 0xad
	return f
}

// TestContentDecoys: X-11. Each decoy differs from the collector's copy of
// the octets under it, so the conflict count reads comparison M7: no
// keep-alive exemption on the content path.
func TestContentDecoys(t *testing.T) {
	for _, c := range []struct {
		name  string
		decoy func(s *tsess, at uint32)
	}{
		{"keep-alive-shaped, a bad checksum", func(s *tsess, at uint32) {
			s.put(badSum(s.seg(at+3, tcpACK, []byte{'X'})))
		}},
		{"keep-alive-shaped, to an absent MAC with a forged ACK", func(s *tsess, at uint32) {
			f := s.seg(at+3, tcpACK, []byte{'X'})
			f[5] = 0x99
			s.put(f)
			s.put(tcpSeg(s.k.s, s.k.c, s.k.snx, at+4, tcpACK, nil))
		}},
		{"the whole line, a bad checksum", func(s *tsess, at uint32) {
			s.put(badSum(s.seg(at, tcpACK|0x08, []byte("XX\r\n"))))
		}},
	} {
		s := newSess(t)
		s.login()
		c.decoy(s, s.line([]byte("ID\r\n")))
		if v := s.verdict(s.close()); v != "comparison M7" {
			t.Errorf("X-11 %s: %s, want comparison M7", c.name, v)
		}
	}
}

// TestContentOutOfOrderDecoy: X-12. The substitute's tail above a gap is
// held; a bad-checksum copy of the collector's line then fills the gap and
// differs from the held tail; the collector's line follows. The held copy
// is kept and compared, never replaced unread.
func TestContentOutOfOrderDecoy(t *testing.T) {
	s := newSess(t)
	s.login()
	at := s.k.cnx
	s.put(badSum(s.seg(at+1, tcpACK|0x08, []byte("Z\r\n"))))
	s.put(badSum(s.seg(at, tcpACK|0x08, []byte("ID\r\n"))))
	s.line([]byte("ID\r\n"))
	if v := s.verdict(s.close()); v != "comparison M7" {
		t.Errorf("X-12: %s, want comparison M7", v)
	}
}

// TestContentACKAhead: X-13. The relay acknowledges octets the stage never
// saw: incomplete at once. An honest close, the relay's ACK of the node's
// FIN + 1: complete and match. The relay's close first, the node's ACK of the
// relay's FIN + 1 on the tracked entry: match.
func TestContentACKAhead(t *testing.T) {
	s := newSess(t)
	s.login()
	s.put(tcpSeg(s.k.s, s.k.c, s.k.snx, s.k.cnx+4, tcpACK, nil))
	s.line([]byte("ID\r\n"))
	if v := s.verdict(s.close()); v != "unjudged" {
		t.Errorf("X-13, the attacker's line taken uncaptured: %s, want unjudged", v)
	}
	s = newSess(t)
	s.login()
	s.line([]byte("ID\r\n"))
	if v := s.verdict(s.close()); v != "match" {
		t.Errorf("X-13, an honest close: %s, want match", v)
	}

	// The relay closes first, and the node acknowledges its FIN before its
	// own: the device's FIN counts one once it lies at the device octets
	// read (D3's B1 (b) on #917), so match.
	s = newSess(t)
	s.login()
	s.line([]byte("ID\r\n"))
	s.put(s.k.finS())
	s.put(s.k.ack())
	s.put(s.k.finC())
	s.put(tcpSeg(s.k.s, s.k.c, s.k.snx, s.k.cnx, tcpACK, nil))
	if v := s.verdict(s.recs()); v != "match" {
		t.Errorf("X-13, the relay's close first: %s, want match", v)
	}

	// The same, with the node's data octet carrying the ACK of the relay's
	// FIN: the FIN counts one, so the ACK is not ahead of the octets read.
	s = newSess(t)
	s.line([]byte("I"))
	s.put(s.k.finS())
	s.line([]byte("D\r\n"))
	s.put(s.k.finC())
	s.put(tcpSeg(s.k.s, s.k.c, s.k.snx, s.k.cnx, tcpACK, nil))
	if v := s.verdict(s.recs()); v != "match" {
		t.Errorf("X-13, the relay's FIN acknowledged on a data octet: %s, want match", v)
	}
}

// TestContentBounds: X-14. A copy below the window, and the hold passing
// ContentHoldBytes, each incomplete; the hold at its bound, complete. At
// MaxOverlapFlows entries each with its first payload, the window and
// hold octets are at most 16 MiB, and all of the content path's memory is
// measured (D4-150 item 3.13, ruling 3). A half-open flood allocates
// nothing; a freed entry's window and hold read back zero.
func TestContentBounds(t *testing.T) {
	s := newSess(t)
	first := s.line(payload(100, 'a'))
	for range 21 {
		s.line(payload(100, 'b'))
	}
	s.put(s.seg(first, tcpACK|0x08, payload(1, 'a')))
	if v := s.verdict(s.close()); v != "unjudged" {
		t.Errorf("X-14, a copy below the window: %s, want unjudged", v)
	}
	for _, c := range []struct {
		above int
		want  string
	}{{ContentHoldBytes - 1, "match"}, {ContentHoldBytes, "unjudged"}} {
		s = newSess(t)
		at := s.k.cnx
		s.put(s.seg(at+1, tcpACK|0x08, payload(c.above, 'h')))
		s.put(s.seg(at, tcpACK|0x08, []byte{'g'}))
		s.k.cnx += uint32(1 + c.above)
		s.coll = append([]byte{'g'}, payload(c.above, 'h')...)
		if v := s.verdict(s.close()); v != c.want {
			t.Errorf("X-14, %d octets held above a gap: %s, want %s", c.above, v, c.want)
		}
	}

	// The memory, on the content path alone, every allocation it makes:
	// every entry's state from the handshake, its first payload toward the
	// device (the window, the hold and the presence map), and its first data
	// octet from the device (the promptWindow-octet tail; D6's B1 on #917).
	cs := make([]*content, MaxOverlapFlows)
	var m0, m1, m2, m3 runtime.MemStats
	runtime.ReadMemStats(&m0)
	for i := range cs {
		cs[i] = newContent(1000, 7001)
	}
	runtime.ReadMemStats(&m1)
	for _, c := range cs {
		c.data(1000, []byte{'a'})
	}
	runtime.ReadMemStats(&m2)
	for _, c := range cs {
		c.fromDevice(7001, []byte{'x'})
	}
	runtime.ReadMemStats(&m3)
	var octets, maps, tails int
	for _, c := range cs {
		octets += len(c.ring)
		maps += len(c.have)
		tails += cap(c.t.tail)
	}
	all := m3.TotalAlloc - m0.TotalAlloc
	t.Logf("X-14 at %d entries: window and hold %d octets; presence maps %d; tails %d; hash states and entry state %d; all of the content path %d octets allocated",
		len(cs), octets, maps, tails, m1.TotalAlloc-m0.TotalAlloc, all)
	if octets > 16<<20 {
		t.Errorf("X-14: %d octets of window and hold, above 16 MiB", octets)
	}
	if tails != promptWindow*len(cs) || m3.TotalAlloc-m2.TotalAlloc < uint64(tails) {
		t.Errorf("X-14: tails %d octets, %d allocated for them, want %d counted", tails, m3.TotalAlloc-m2.TotalAlloc, promptWindow*len(cs))
	}
	if all > 20<<20 {
		t.Errorf("X-14: the content path allocated %d octets at %d entries, above 20 MiB", all, len(cs))
	}

	// A half-open flood allocates nothing.
	o := newOStage(t, ovlConfig())
	for i := range 64 {
		k := newConn(nodeAt(uint16(20000+i)), relay, 1000, 7000)
		o.send(int64(i), k.syn())
	}
	for _, e := range o.s.ovl.table {
		if e.c != nil {
			t.Fatal("X-14: a half-open entry holds a content path")
		}
	}

	// A freed entry's window and hold read back zero, and so does the
	// device's tail, which can hold a server's echo of the password (D3's
	// N1 on #917).
	s = newSess(t)
	s.login()
	var ring, tail []byte
	for _, e := range s.o.s.ovl.table {
		ring, tail = e.c.ring, e.c.t.tail[:cap(e.c.t.tail)]
	}
	if !bytes.Contains(ring, []byte("Test#pw-1")) {
		t.Fatal("X-14: the window does not hold the slot octets")
	}
	if !bytes.Contains(tail, []byte("Password: ?")) {
		t.Fatal("X-14: the tail does not hold the device's octets")
	}
	s.o.send(s.us+3*10_000_000, other())
	if len(s.o.s.ovl.table) != 0 || bytes.Count(ring, []byte{0}) != len(ring) {
		t.Errorf("X-14: entries %d; the freed window and hold not zero", len(s.o.s.ovl.table))
	}
	if bytes.Count(tail, []byte{0}) != len(tail) {
		t.Error("X-14: the freed tail not zero")
	}
}

// TestContentWindowBound: X-14's window bound (CH-73 section 3.4 item 6;
// D3's B2 on #917). A copy at exactly ce - ContentWindowBytes is compared,
// so a differing octet there reads comparison M7; a copy one octet lower
// cannot be compared, so the content is incomplete.
func TestContentWindowBound(t *testing.T) {
	for _, c := range []struct {
		below int
		copy  byte
		want  string
	}{{ContentWindowBytes, 'X', "comparison M7"}, {ContentWindowBytes + 1, 'a', "unjudged"}} {
		s := newSess(t)
		first := s.line(payload(c.below-20*100, 'a'))
		for range 20 {
			s.line(payload(100, 'b'))
		}
		if got := int(s.k.cnx - first); got != c.below {
			t.Fatalf("X-14's window: the contiguous end %d above the copy, want %d", got, c.below)
		}
		s.put(s.seg(first, tcpACK|0x08, []byte{c.copy}))
		if v := s.verdict(s.close()); v != c.want {
			t.Errorf("X-14's window, a copy at the contiguous end - %d: %s, want %s", c.below, v, c.want)
		}
	}
}

// slotUnplaced runs one session per secret and asserts what CH-73 section
// 3.4 item 8 asks for when the slot cannot be placed: the content
// incomplete, with no digest. With the rule removed the secret reaches the
// digest, and X-18's slot assertion fails (D3's B1 on #917).
func slotUnplaced(t *testing.T, name string, run func(s *tsess, pw []byte) []pipe3.Record) {
	t.Helper()
	var d [2][32]byte
	for i, pw := range [][]byte{[]byte("Test#pw-1\r\n"), []byte("Other#pw-2\r\n")} {
		rs := run(newSess(t), pw)
		if len(rs) == 0 {
			t.Fatalf("%s: no overlap record", name)
		}
		r := rs[len(rs)-1]
		if r.Flags&pipe3.FlagContentIncomplete == 0 {
			t.Errorf("%s: flags %#x, want content incomplete", name, r.Flags)
		}
		d[i] = digestOfRec(r)
	}
	if d[0] != d[1] {
		t.Errorf("%s: a slot octet changed the digest", name)
	}
}

// TestContentSlotUnplaced: D3's B1 on #917, CH-73 section 3.4 item 8's
// causes. (a) An attacker's to-device octet, a bad checksum, held above a
// gap when the prompt arrives. (b) Two capture interfaces read out of
// order: the node's password segment before the relay's prompt, its ACK
// above the device octets read. (c) Ruling 4's gap: the relay's prompt
// not captured, the node's password segment carrying no newer ACK, and
// the relay's next segment showing the gap; the node ends with a bare RST,
// so no ACK of its own shows it. (d) The relay's FIN not captured and the
// node's ACK of it: one octet above.
func TestContentSlotUnplaced(t *testing.T) {
	// A banner is read before the injected octet, and the octet carries the
	// banner's end as its ACK: above the previous line's, and not above the
	// octets read, so neither ACK rule flags it, and only the gap does (D3's
	// B-2 on #974: an input whose held octet carries the access command's
	// ACK is flagged by the typed-ahead rule alone, and the check on the
	// gap is never tried). No line follows the password line: the held octet
	// makes the ACK a line is read with the banner's end, so a next line would
	// be flagged by the typed-ahead rule alone, and hide the check again.
	slotUnplaced(t, "B1 (a) an octet held above a gap at the prompt", func(s *tsess, pw []byte) []pipe3.Record {
		s.line([]byte("ACC\r\n"))
		s.dev([]byte("\r\nBanner\r\n"))
		s.put(badSum(s.seg(s.k.cnx+100, tcpACK, []byte{'X'})))
		s.prompt()
		s.secret(pw)
		// The flow ends with a bare RST: a FIN the relay acknowledges would
		// carry an ACK above the octets lost, which makes the digest
		// incomplete by itself (item 7) and hides the rule under test.
		s.put(tcpSeg(s.k.c, s.k.s, s.k.cnx, 0, tcpRST, nil))
		return s.recs()
	})
	slotUnplaced(t, "B1 (b) the password segment read before the prompt", func(s *tsess, pw []byte) []pipe3.Record {
		s.line([]byte("ACC\r\n"))
		p := []byte("\r\nPassword: ?")
		prompt := tcpSeg(s.k.s, s.k.c, s.k.snx, s.k.cnx, tcpACK|0x08, p)
		s.k.snx += uint32(len(p))
		s.secret(pw)
		s.put(prompt)
		s.line([]byte("ID\r\n"))
		return s.close()
	})
	slotUnplaced(t, "B1 (c) the relay's prompt not captured", func(s *tsess, pw []byte) []pipe3.Record {
		s.line([]byte("ACC\r\n"))
		read := s.k.snx
		s.k.snx += uint32(len("\r\nPassword: ?"))
		s.put(tcpSeg(s.k.c, s.k.s, s.k.cnx, read, tcpACK|0x08, pw))
		s.k.cnx += uint32(len(pw))
		s.dev([]byte("\r\n=>"))
		s.put(tcpSeg(s.k.c, s.k.s, s.k.cnx, 0, tcpRST, nil))
		return s.recs()
	})
	// The same with a banner read between the access command and the lost
	// prompt, so the password line's ACK is above the previous line's and
	// only the gap shows the prompt was missed (the ACK rule of D3's B3 on
	// #974 flags the case above by itself).
	slotUnplaced(t, "B1 (c) the relay's prompt not captured, a banner read before it", func(s *tsess, pw []byte) []pipe3.Record {
		s.line([]byte("ACC\r\n"))
		s.dev([]byte("\r\nBanner\r\n"))
		read := s.k.snx
		s.k.snx += uint32(len("\r\nPassword: ?"))
		s.put(tcpSeg(s.k.c, s.k.s, s.k.cnx, read, tcpACK|0x08, pw))
		s.k.cnx += uint32(len(pw))
		s.dev([]byte("\r\n=>"))
		s.put(tcpSeg(s.k.c, s.k.s, s.k.cnx, 0, tcpRST, nil))
		return s.recs()
	})
	// With no access command typed, the rule has no prompt armed, so the
	// password line is in step and stored; only the gap that the relay's next
	// segment shows makes the digest incomplete (the device's gap rule, S3).
	slotUnplaced(t, "B1 (c) the relay's prompt not captured, no access command", func(s *tsess, pw []byte) []pipe3.Record {
		read := s.k.snx
		s.k.snx += uint32(len("\r\nPassword: ?"))
		s.put(tcpSeg(s.k.c, s.k.s, s.k.cnx, read, tcpACK|0x08, pw))
		s.k.cnx += uint32(len(pw))
		s.dev([]byte("\r\n=>"))
		s.put(tcpSeg(s.k.c, s.k.s, s.k.cnx, 0, tcpRST, nil))
		return s.recs()
	})
	slotUnplaced(t, "B1 (d) the relay's FIN not captured, and a line that acknowledges it", func(s *tsess, pw []byte) []pipe3.Record {
		s.login()
		s.k.snx++
		s.line([]byte("ID\r\n"))
		s.put(s.k.finC())
		s.put(s.k.ack())
		s.o.send(s.us+11_000_000, other())
		return s.recs()
	})
	// A pure ACK of octets the stage did not read carries no line, so it
	// sets nothing (D1's 7759954832 item 3, C0); it is the data octet that
	// does.
	s := newSess(t)
	s.login()
	s.put(s.k.finC())
	s.k.snx++
	s.put(s.k.ack())
	s.o.send(s.us+11_000_000, other())
	if v := s.verdict(s.recs()); v != "match" {
		t.Errorf("B1 (d) a pure ACK of the relay's FIN not captured: %s, want match", v)
	}
	// One octet above, on a segment with a data octet that does not start a
	// line (the rest of "ID" after its "I"): only the ACK-ahead rule sees it.
	s = newSess(t)
	s.line([]byte("I"))
	s.k.snx++
	s.line([]byte("D\r\n"))
	s.put(tcpSeg(s.k.c, s.k.s, s.k.cnx, 0, tcpRST, nil))
	if v := s.verdict(s.recs()); v != "unjudged" {
		t.Errorf("B1 (b) the node read one octet of the relay's that the stage did not, on the rest of a line: %s, want unjudged", v)
	}
}

// nodeAt is the node's address at port p.
func nodeAt(p uint16) netip.AddrPort { return netip.AddrPortFrom(nodeA, p) }

// TestContentIncompleteCauses: X-15. Each cause makes the content
// incomplete, and every later record of the entry too, across an idle cut.
// A midstream start has no entry, so no record. URG first: a conflict after
// it still counts, so the flow reads comparison M7.
func TestContentIncompleteCauses(t *testing.T) {
	for _, c := range []struct {
		name  string
		cause func(s *tsess)
	}{
		{"URG with a substitute under it", func(s *tsess) {
			at := s.k.cnx
			s.put(s.seg(at, tcpACK|tcpURG|0x08, []byte("XX\r\n")))
			s.k.cnx += 4
		}},
		{"payload on a SYN", func(s *tsess) {
			s.put(s.seg(s.k.cisn, tcpSYN, []byte("x")))
		}},
		{"an IP fragment", func(s *tsess) {
			a, b := frags(s.seg(s.k.cnx, tcpACK|0x08, payload(40, 'f')))
			s.put(a)
			s.put(b)
		}},
		{"a frame short of its IP lengths", func(s *tsess) {
			s.put(badLen(s.seg(s.k.cnx, tcpACK|0x08, payload(4, 'l'))))
		}},
		{"the wrap mark", func(s *tsess) {
			s.put(s.seg(s.k.cnx+1<<30+1, tcpACK|0x08, payload(1, 'w')))
		}},
		{"slot-not-placed", func(s *tsess) {
			s.prompt()
			s.secret([]byte("Test\x01pw\r\n"))
		}},
	} {
		s := newSess(t)
		s.login()
		c.cause(s)
		s.o.send(s.us+11_000_000, other())
		s.us += 12_000_000
		s.line([]byte("ID\r\n"))
		rs := s.close()
		if len(rs) < 2 {
			t.Errorf("X-15 %s: %d records, want two portions", c.name, len(rs))
			continue
		}
		for i, r := range rs {
			if r.Flags&pipe3.FlagContentIncomplete == 0 {
				t.Errorf("X-15 %s: record %d of %d flags %#x, want content incomplete (sticky)", c.name, i+1, len(rs), r.Flags)
			}
		}
	}

	// A late frame on a kept entry, and a replaced kept entry.
	var rs []pipe3.Record
	s := newSess(t)
	s.login()
	s.put(s.k.finC())
	s.put(s.k.finS())
	s.put(s.k.ack())
	s.put(s.k.toDev(3))
	if rs = s.recs(); len(rs) != 2 || rs[1].Flags&pipe3.FlagContentIncomplete == 0 {
		t.Errorf("X-15, a late frame on a kept entry: %d records, want the late one content incomplete", len(rs))
	}
	s = newSess(t)
	s.login()
	s.put(s.k.rst())
	syn, synAck := s.k.redial(5000)
	s.put(syn)
	s.put(synAck)
	s.k.snx = s.k.sisn + 1
	s.put(s.k.ack())
	if rs = s.recs(); len(rs) < 2 || rs[1].Flags&pipe3.FlagContentIncomplete == 0 {
		t.Errorf("X-15, a replaced kept entry: %d records, want the replacement's flag content incomplete", len(rs))
	}

	// A midstream start: no entry, no record.
	o := newOStage(t, ovlConfig())
	k := newConn(nodePort, relay, 1000, 7000)
	o.send(0, k.toDev(5))
	o.send(1, k.fromDev(5))
	for _, it := range o.end() {
		if it.kind == "overlap" {
			t.Error("X-15: a midstream start wrote an overlap record")
		}
	}

	// URG first, then a conflicting copy of a held octet.
	s = newSess(t)
	s.login()
	s.put(s.seg(s.k.cnx, tcpACK|tcpURG|0x08, []byte("!")))
	s.k.cnx++
	at := s.line([]byte("ID\r\n"))
	s.put(s.seg(at, tcpACK|0x08, []byte("IX\r\n")))
	if r := s.close(); verdictOf(r[len(r)-1], s.coll) != "comparison M7" {
		t.Errorf("X-15, URG first: conflicts %d, want comparison M7", r[len(r)-1].W[pipe3.OConflicts])
	}
}

// pad fills f to 60 octets, as a NIC pads a short frame.
func pad(f []byte) []byte {
	if len(f) < 60 {
		f = append(f, make([]byte, 60-len(f))...)
	}
	return f
}

// TestContentBenign: X-16. Benign differences give match: a refusal and
// the wake in padded frames, with and without a PRP RCT; a resend cut
// differently; merged retransmissions; duplicate capture.
func TestContentBenign(t *testing.T) {
	refusal, wake := []byte{0xff, 0xfe, 0x01}, []byte("\r\n")
	for _, c := range []struct {
		name string
		send func(s *tsess)
	}{
		{"padded frames", func(s *tsess) {
			for _, b := range [][]byte{refusal, wake} {
				s.coll = append(s.coll, b...)
				s.put(pad(s.seg(s.k.cnx, tcpACK|0x08, b)))
				s.k.cnx += uint32(len(b))
			}
		}},
		{"padded frames with a PRP RCT", func(s *tsess) {
			for i, b := range [][]byte{refusal, wake} {
				s.coll = append(s.coll, b...)
				s.put(withRCT(pad(s.seg(s.k.cnx, tcpACK|0x08, b)), uint16(i+1), lanA))
				s.k.cnx += uint32(len(b))
			}
		}},
		{"a resend cut differently", func(s *tsess) {
			at := s.line([]byte("ID\r\n"))
			s.put(s.seg(at, tcpACK|0x08, []byte("I")))
			s.put(s.seg(at+1, tcpACK|0x08, []byte("D\r\n")))
		}},
		{"merged retransmissions", func(s *tsess) {
			at := s.line([]byte("ID"))
			s.line([]byte("\r\n"))
			s.put(s.seg(at, tcpACK|0x08, []byte("ID\r\n")))
		}},
		{"duplicate capture", func(s *tsess) {
			f := s.seg(s.k.cnx, tcpACK|0x08, []byte("ID\r\n"))
			s.coll = append(s.coll, "ID\r\n"...)
			s.k.cnx += 4
			s.put(f)
			s.put(f)
		}},
	} {
		s := newSess(t)
		s.login()
		c.send(s)
		if v := s.verdict(s.close()); v != "match" {
			t.Errorf("X-16 %s: %s, want match", c.name, v)
		}
	}

	// PRP duplicates: each frame on LAN A and on LAN B. The discard takes
	// the second copy; with the PRP table full, both copies pass (P-3's
	// rule), and the content path reads the second as a copy.
	for _, c := range []struct {
		name    string
		entries int
		both    bool // every copy past the first four passes
	}{{"PRP duplicates", DefaultPRPEntries, false}, {"PRP duplicates with a full PRP table", MinPRPTable, true}} {
		o := newPRPOStage(t, ovlConfig(), c.entries)
		k := newConn(nodePort, relay, 1000, 7000)
		s := &tsess{o: o, k: k, us: k.handshake(o, 0)}
		s.banner()
		s.login()
		s.line([]byte("ID\r\n"))
		s.put(s.k.finC())
		s.put(s.k.finS())
		s.put(s.k.ack())
		var rs []pipe3.Record
		frames := 0
		for _, it := range o.end() {
			switch it.kind {
			case "overlap":
				rs = append(rs, it.rec)
			case "frame":
				frames++
			}
		}
		want := int(o.rct)
		if c.both {
			want = 2*int(o.rct) - MinPRPTable
		}
		if frames != want {
			t.Errorf("X-16 %s: %d frames to the engine of %d sent on each LAN, want %d", c.name, frames, o.rct, want)
		}
		if v := s.verdict(rs); v != "match" {
			t.Errorf("X-16 %s: %s, want match", c.name, v)
		}
	}
}

// TestContentSBCommand: a command other than SE after IAC inside a
// subnegotiation ends it, as C2's stSBIAC reads it (modules/ied/telnet;
// D2's N1 on #917), so the prompt after it arms the slot and the run reads
// match. Read as still inside SB, the prompt is missed, the secret is
// hashed, and the run reads comparison M7.
func TestContentSBCommand(t *testing.T) {
	s := newSess(t)
	s.line([]byte("ACC\r\n"))
	s.dev([]byte("\xff\xfa\x18\xff\xfb\x01\r\nPassword: ?"))
	s.line([]byte{0xff, 0xfe, 0x01})
	s.secret([]byte("Test#pw-1\r\n"))
	s.dev([]byte("\r\n=>"))
	s.line([]byte("ID\r\n"))
	if v := s.verdict(s.close()); v != "match" {
		t.Errorf("an IAC WILL inside SB, then the prompt: %s, want match", v)
	}
}

// TestContentMetamorphic: X-18's header-only leg. Every payload octet
// replaced at random leaves to_device_overlap_octets as it was (design
// section 3.3); the slot legs are TestContentDigestLessSlot's.
func TestContentMetamorphic(t *testing.T) {
	run := func(fill func([]byte) []byte) uint64 {
		s := newSess(t)
		s.line(fill([]byte("ACC\r\n")))
		at := s.line(fill([]byte("ID\r\n")))
		s.put(s.seg(at, tcpACK|0x08, fill([]byte("ID\r\n"))))
		s.put(s.seg(at+3, tcpACK, fill([]byte("\n"))))
		rs := s.close()
		return rs[len(rs)-1].W[pipe3.OOverlap]
	}
	r := rand.New(rand.NewPCG(1, 2))
	same := run(func(b []byte) []byte { return b })
	for range 20 {
		if n := run(func(b []byte) []byte {
			for i := range b {
				b[i] = byte(r.Uint32())
			}
			return b
		}); n != same {
			t.Fatalf("X-18: overlap %d with the payload replaced, %d without", n, same)
		}
	}
}

// TestContentOfferAtPrompt: X-19, the digest's half. The relay offers WILL
// ECHO at the prompt and the node refuses before the password line: the
// refusal is outside the slot and hashed, and the run reads match. Each
// candidate line that is not printable ASCII through CR LF is
// slot-not-placed: content incomplete.
func TestContentOfferAtPrompt(t *testing.T) {
	s := newSess(t)
	s.line([]byte("ACC\r\n"))
	s.dev([]byte("\r\nPassword: ?\xff\xfb\x01"))
	s.line([]byte{0xff, 0xfe, 0x01})
	s.secret([]byte("Test#pw-1\r\n"))
	s.dev([]byte("\r\n=>"))
	s.line([]byte("ID\r\n"))
	if v := s.verdict(s.close()); v != "match" {
		t.Errorf("X-19, an offer at the prompt: %s, want match", v)
	}
	for _, l := range [][]byte{[]byte("Te\xff\xffst\r\n"), []byte("\xff\xffTest\r\n"), []byte("Test\x01\r\n"), []byte("Test\n"), []byte("Test\r\x00")} {
		s = newSess(t)
		s.line([]byte("ACC\r\n"))
		s.prompt()
		s.secret(l)
		s.line([]byte("ID\r\n"))
		if r := s.close(); r[len(r)-1].Flags&pipe3.FlagContentIncomplete == 0 {
			t.Errorf("X-19, the candidate line %q: flags %#x, want content incomplete", l, r[len(r)-1].Flags)
		}
	}
}

// TestContentFailedLogin: X-20. Three prompts and nothing sent after the
// first password: each later prompt opens a slot no line fills, and the
// content stays complete.
func TestContentFailedLogin(t *testing.T) {
	s := newSess(t)
	s.login()
	s.prompt()
	s.prompt()
	s.prompt()
	if v := s.verdict(s.close()); v != "match" {
		t.Errorf("X-20: %s, want match", v)
	}

	// A slot line that the flow's close leaves open (no line end yet) is not
	// a whole slot: the digest is open, never complete.
	s = newSess(t)
	s.line([]byte("ACC\r\n"))
	s.prompt()
	s.secret([]byte("Test#pw"))
	if v := s.verdict(s.close()); v != "unjudged" {
		t.Errorf("X-20, a slot line with no end: %s, want unjudged", v)
	}
}

// TestContentSerial: X-21. stage_entry rises by one per tracked entry from
// 1; a half-open entry takes none; a replacing handshake takes a new one.
// The conflict count is the entry's running total across an idle cut.
func TestContentSerial(t *testing.T) {
	o := newOStage(t, ovlConfig())
	a := newConn(nodeAt(30001), relay, 1000, 7000)
	b := newConn(nodeAt(30002), relay, 2000, 8000)
	h := newConn(nodeAt(30003), relay, 3000, 9000)
	us := a.handshake(o, 0)
	o.send(us, h.syn())
	us = b.handshake(o, us+1000)
	o.send(us, a.rst())
	syn, synAck := a.redial(5000)
	o.send(us+1000, syn)
	o.send(us+2000, synAck)
	o.send(us+3000, a.ack())
	o.send(us+4000, b.rst())
	o.send(us+5000, a.rst())
	var got []uint64
	var first []bool
	for _, it := range o.end() {
		if it.kind == "overlap" {
			got = append(got, it.rec.W[pipe3.OEntry])
			first = append(first, it.rec.Flags&pipe3.FlagFirst != 0)
		}
	}
	// a's close (1), a's replacement flag (1), b's close (2), the
	// replacing entry's close (3).
	if want := []uint64{1, 1, 2, 3}; !slices.Equal(got, want) {
		t.Errorf("X-21: stage_entry %v, want %v", got, want)
	}
	// Y-34, the frame stage's leg (B′): each entry's first record carries
	// FlagFirst, an entry that replaced a kept one included, and no later
	// record does.
	if want := []bool{true, false, true, true}; !slices.Equal(first, want) {
		t.Errorf("Y-34: FlagFirst %v, want %v", first, want)
	}

	s := newSess(t)
	s.login()
	at := s.line([]byte("ID\r\n"))
	s.put(s.seg(at, tcpACK|0x08, []byte("IX\r\n")))
	s.o.send(s.us+11_000_000, other())
	s.us += 12_000_000
	s.line([]byte("ID\r\n"))
	rs := s.close()
	if len(rs) != 2 || rs[0].W[pipe3.OConflicts] != 1 || rs[1].W[pipe3.OConflicts] != 1 {
		var n []uint64
		for _, r := range rs {
			n = append(n, r.W[pipe3.OConflicts])
		}
		t.Errorf("X-21, the running total: conflicts %v, want [1 1]", n)
	}
	if len(rs) == 2 && (rs[0].Flags&pipe3.FlagFirst == 0 || rs[1].Flags&pipe3.FlagFirst != 0) {
		t.Errorf("Y-34, across an idle cut: flags %#x then %#x, want FlagFirst on the first record only", rs[0].Flags, rs[1].Flags)
	}
}

// FuzzContent is the content path's fuzz target (SL-T25 (f); AP-30): a
// sequence of segments, each a 4-octet head (kind, a signed 16-bit offset,
// a length) and its payload, through one entry's content path. It never
// panics, and its invariants hold: the hashed end at most the contiguous
// end, the contiguous end at most the highest end, the unhashed octets of
// a complete entry within ContentHoldBytes, incomplete sticky, the ring
// nil or whole, and zero after release. Its coverage condition
// (d4-sensor-holder-replay.yml) is that every line content.go marks
// "cover:" is reached.
func FuzzContent(f *testing.F) {
	op := func(kind uint8, off int16, b []byte) []byte {
		return append([]byte{kind, byte(uint16(off) >> 8), byte(off), byte(len(b))}, b...)
	}
	cat := func(ops ...[]byte) []byte { return bytes.Join(ops, nil) }
	prompt := op(0, 0, []byte("\r\nPassword: ?"))
	for _, s := range [][]byte{
		cat(op(1|2, 0, []byte("x"))),
		cat(op(1|4, -1, []byte("x"))),
		cat(op(0x10, 5, nil)),
		cat(op(1, 0, payload(200, 'a')), op(1, 0, payload(200, 'a')), op(1, 200, payload(200, 'a')), op(1, 400, payload(200, 'a')), op(1, 600, payload(200, 'a')), op(1, 800, payload(200, 'a')), op(1, 1000, payload(200, 'a')), op(1, 1200, payload(200, 'a')), op(1, 1400, payload(200, 'a')), op(1, 1600, payload(200, 'a')), op(1, 1800, payload(200, 'a')), op(1, 2000, payload(200, 'a')), op(1, 2200, payload(200, 'a')), op(1, 0, []byte("a"))),
		cat(op(1, 0, []byte("ab")), op(1, 0, []byte("xb"))),
		cat(op(1, 2047, payload(255, 'h'))),
		cat(prompt, op(1, 0, []byte{0xff})),
		cat(prompt, op(1, 0, []byte{0xff, 0xff})),
		cat(prompt, op(1, 0, []byte{0xff, 0xfe, 0x01}), op(1, 3, []byte("pw\r"))),
		cat(prompt, op(1, 0, []byte("pw\rX"))),
		cat(prompt, op(1, 0, []byte("pw\r\nID\r\n"))),
		cat(prompt, op(1, 0, []byte("p\x01w\r\n"))),
		cat(op(0x20, 0, []byte("x"))),
		cat(op(1, 1, []byte("x")), prompt),
		cat(op(1|0x40, 0, []byte("x"))),
		cat(op(8, 0, nil), op(1|0x40, 0, []byte("x"))),
		// A line typed ahead of the relay's reply (CH-73 section 3.4 item 8),
		// and a slot line sent with an ACK below the prompt's end.
		cat(op(1, 0, []byte("a\r\nb"))),
		cat(op(1, 0, []byte("a\r"))),
		cat(prompt, op(1|0x80, 0, []byte("pw\r\n"))),
		cat(op(1, 0, []byte("a\r\n")), prompt, op(1|0x80, 3, []byte("pw\r\n"))),
		// A prompt the reply disarms with no line filled, and a line that
		// starts with an ACK below the end of the reply's first octet (D3's
		// B-1 on #974).
		cat(prompt, op(0, 0, []byte("\r\n=>")), op(1|0x80, 0, []byte("pw\r\n"))),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, ops []byte) {
		c := newContent(1000, 7001)
		for len(ops) >= 4 {
			kind, off, n := ops[0], int64(int16(binary.BigEndian.Uint16(ops[1:]))), int(ops[3])
			n = min(n, len(ops)-4)
			s := seg{flags: tcpACK, plen: n, pay: ops[4 : 4+n]}
			ops = ops[4+n:]
			toDev, syn := kind&1 != 0, kind&5 == 5
			if kind&2 != 0 {
				s.flags |= tcpURG
			}
			if syn {
				s.flags |= tcpSYN
			}
			if kind&8 != 0 {
				s.flags |= tcpFIN
			}
			if toDev {
				s.seq = uint32(1000 + off)
				s.ack = c.devNext + uint32(kind>>6&1) - uint32(kind>>7&1)*2
			} else {
				s.seq = c.devNext + uint32(kind>>5&1)
				s.ack = uint32(1000 + off)
			}
			was := c.incomplete
			c.segment(c.top, &s, toDev, syn)
			switch {
			case was && !c.incomplete:
				t.Fatal("incomplete cleared")
			case c.hashed > c.ce || c.ce > c.top:
				t.Fatalf("hashed %d, contiguous end %d, highest end %d", c.hashed, c.ce, c.top)
			case !c.incomplete && c.ce-c.hashed > ContentHoldBytes:
				t.Fatalf("%d octets unhashed", c.ce-c.hashed)
			case c.ring != nil && len(c.ring) != ringLen:
				t.Fatalf("a ring of %d", len(c.ring))
			}
		}
		if _, form, _ := c.state(false); form > contentIncomplete {
			t.Fatalf("content %d", form)
		}
		ring, tail := c.ring, c.t.tail[:cap(c.t.tail)]
		c.release()
		if bytes.Count(ring, []byte{0}) != len(ring) {
			t.Fatal("the ring not zero after release")
		}
		if bytes.Count(tail, []byte{0}) != len(tail) {
			t.Fatal("the tail not zero after release")
		}
	})
}
