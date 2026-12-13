package frames

import (
	"cmp"
	"net/netip"
	"slices"
	"strconv"
	"testing"
)

// FuzzOverlapOps is FuzzOverlap's frame order (D4-146 item 3.3; D6's
// 7322716385 section 4 on #891): the input is a list of typed operations on
// three tracked keys, each with its own time step, which the fuzzer orders. Its
// oracle is a model of CH-53 as corrected at 4bc0c395, kept by the harness
// from the operations it built, never from overlap.go's state: at every
// frame the stage must write exactly the records the model writes (key,
// start, count, incomplete), in the same order. The model takes the
// half-open and kept forms, the late frame, the MaxConnectTimeoutMS free
// only while no record is written, the free after 2 x flow_idle_s on the
// largest frame time, the wrap mark, the flag at a replacement, the
// replacing entry's mark and the starting point. After the operations,
// D3's liveness check: frames on an untracked flow for
// MaxConnectTimeoutUS + 2 x flow_idle_s leave the table empty. The seeds
// are a leg of each of Y-14's and Y-24's legs and of Y-22, Y-23 and Y-27 to
// Y-29, so plain go test runs them every time. Evidence class: simulated.

// The operations. Each is three octets: the operation and its key
// (op = b0 % fopN, key = b0 / fopN % 3), the time step before it (b1: an
// index into fsteps, backward when its high bit is set), and a parameter.
const (
	fopSYN        = iota // the node's SYN; p >= 128: with a new ISN
	fopSYNData           // a SYN with payload from near the highest end
	fopSYNACK            // the relay's SYN-ACK; p >= 128: with a new ISN
	fopACK               // the node's plain ACK; odd p: of the relay's next number, not its ISN + 1
	fopData              // payload toward the device: p's low nibble picks an offset from fofs, its high one the length
	fopReply             // payload from the device
	fopFrags             // a segment toward the device as two fragments
	fopFirst             // the first fragment alone; odd p: from the device
	fopSecond            // the second fragment alone, its ports unread; odd p: from the device
	fopDoff              // a data offset past the segment; odd p: from the device
	fopLen               // an IP length past the frame, the ports unread; odd p: from the device
	fopFINNode           // a FIN from the node
	fopFINRelay          // a FIN from the relay
	fopRSTNode           // an RST from the node
	fopRSTRelay          // an RST from the relay, at an offset
	fopOther             // a frame on another flow
	fopOtherFrags        // fragments between two other hosts
	fopN
)

var fsteps = []int64{0, 1, 1000, 100_000, 1_000_000, 5_000_000, idleUS - 1, idleUS, idleUS + 1, 2*idleUS - 1, 2 * idleUS,
	MaxConnectTimeoutUS - 1, MaxConnectTimeoutUS, 29_000_000}

var fofs = []int64{0, -1, -2, -7, -40, 1, 7, 1<<30 - 12, 1 << 30, 1<<31 - 8, 1<<31 + 6, -(1 << 30)}

// The model's records and frames.
type mrec struct {
	key   int
	start int64
	count uint64
	inc   bool
}

const (
	mNone    = iota // no listed key
	mWhole          // a whole TCP segment on a listed key
	mOnKey          // a fragment or a malformed header whose ports name a listed key
	mBetween        // a fragment or a malformed header, its ports unread, between two addresses
)

type mframe struct {
	kind     int
	key      int  // mWhole, mOnKey
	v6       bool // mBetween: the IPv6 pair (key 2), else the IPv4 pair (keys 0 and 1)
	toDev    bool
	flags    uint8
	seq, ack uint32
	plen     int
}

const (
	mHalf = iota + 1
	mTracked
	mKept
)

type mentry struct {
	st                         int
	made, ft, synT             int64
	pay, rec, held, devOK      bool
	dev                        uint32
	marked, wrapped, open, inc bool
	ref, hi, start             int64
	count                      uint64
	fin                        uint8
}

// model is CH-53's frame-stage rules over the harness's three keys.
type model struct {
	idleS int64
	e     [3]*mentry
	out   []mrec
}

func (m *model) emit(i int, start int64, e *mentry) {
	m.out = append(m.out, mrec{i, start, e.count, e.inc || e.marked || e.wrapped})
	e.count, e.inc, e.rec = 0, false, true
}

// secs is a time as the engine reads it (CH-53, "A frame at exactly the
// bound cuts the flow, in both programs").
func secs(us int64) float64 { return float64(us/1e6) + float64(us%1e6)/1e6 }

// timers: the idle cuts due at t, in the order of the entries' frame
// times, then the frees.
func (m *model) timers(t int64) {
	var cuts []int
	for i, e := range m.e {
		if e != nil && e.st == mTracked && e.open && secs(e.ft)+float64(m.idleS) <= secs(t) {
			cuts = append(cuts, i)
		}
	}
	slices.SortFunc(cuts, func(a, b int) int { return cmp.Or(cmp.Compare(m.e[a].ft, m.e[b].ft), cmp.Compare(a, b)) })
	for _, i := range cuts {
		m.emit(i, m.e[i].start, m.e[i])
		m.e[i].open, m.e[i].fin = false, 0
	}
	for i, e := range m.e {
		if e == nil {
			continue
		}
		connect := (e.st == mHalf || (e.st == mTracked && !e.pay)) && !e.rec
		if (connect && t-e.made >= MaxConnectTimeoutUS) || t-e.ft >= 2*m.idleS*1e6 {
			m.e[i] = nil
		}
	}
}

func (m *model) touch(e *mentry, t int64, pay bool) {
	if e.st == mTracked && !e.open {
		e.open, e.start = true, t
	}
	e.ft = max(e.ft, t)
	e.pay = e.pay || pay
}

// form is a frame of "Payload on a half-open entry"'s list.
func (m *model) form(i int, t int64) {
	switch e := m.e[i]; e.st {
	case mTracked:
		e.inc = true
	case mHalf:
		m.e[i] = nil
	case mKept:
		e.count, e.inc = 0, true
		m.emit(i, t, e)
		m.e[i] = nil
	}
}

func (m *model) frame(t int64, f mframe) {
	m.timers(t)
	switch f.kind {
	case mBetween:
		for i := range m.e {
			if m.e[i] != nil && (i == 2) == f.v6 {
				m.form(i, t)
			}
		}
	case mOnKey:
		if e := m.e[f.key]; e != nil {
			m.touch(e, t, false)
			m.form(f.key, t)
		}
	case mWhole:
		m.whole(t, f)
	}
}

func (m *model) whole(t int64, f mframe) {
	syn, ack := f.flags&tcpSYN != 0, f.flags&tcpACK != 0
	fin, rst := f.flags&tcpFIN != 0, f.flags&tcpRST != 0
	e := m.e[f.key]
	if e == nil {
		if syn && !ack && f.toDev && f.plen == 0 {
			m.e[f.key] = &mentry{st: mHalf, made: t, ft: t, synT: t}
		}
		return
	}
	m.touch(e, t, f.plen > 0)
	if e.st == mTracked {
		if f.toDev && f.plen > 0 {
			seq := f.seq
			if syn {
				seq++ // a SYN's payload starts at seq + 1
			}
			st := e.hi + int64(int32(seq-uint32(e.hi)))
			ov := min(max(e.hi-st, 0), int64(f.plen))
			if f.plen == 1 && e.hi-st == 1 {
				ov = 0
			}
			e.count += uint64(ov)
			e.hi = max(e.hi, st+int64(f.plen))
			e.wrapped = e.wrapped || e.hi-e.ref > 1<<30
		}
		if fin && f.toDev {
			e.fin |= 1
		} else if fin {
			e.fin |= 2
		}
		if rst || e.fin == 3 {
			m.emit(f.key, e.start, e)
			e.st, e.open, e.fin, e.held, e.devOK = mKept, false, 0, false, false
		}
		return
	}
	switch {
	case f.toDev && f.plen > 0:
		m.form(f.key, t)
	case syn && !ack && f.toDev:
		if e.st == mKept && !e.held {
			e.held, e.synT, e.devOK = true, t, false
		}
	case syn && ack && !f.toDev:
		e.dev, e.devOK = f.seq, true
	case f.toDev && ack && !syn && !fin && !rst && e.devOK && f.ack == e.dev+1 && (e.st == mHalf || e.held):
		repl := e.st == mKept
		if repl {
			m.out = append(m.out, mrec{f.key, e.synT, 0, true})
		}
		*e = mentry{st: mTracked, made: e.synT, ft: e.ft, pay: e.pay, rec: repl, marked: repl, open: true,
			start: e.synT, ref: int64(f.seq), hi: int64(f.seq)}
	}
}

// flush is the end of input: every open portion's record, by start.
func (m *model) flush() {
	var ks []int
	for i, e := range m.e {
		if e != nil && e.st == mTracked && e.open {
			ks = append(ks, i)
		}
	}
	slices.SortFunc(ks, func(a, b int) int { return cmp.Or(cmp.Compare(m.e[a].start, m.e[b].start), cmp.Compare(a, b)) })
	for _, i := range ks {
		m.emit(i, m.e[i].start, m.e[i])
		m.e[i].open = false
	}
}

// opsRun runs one input through a stage and the model.
type opsRun struct {
	t     *testing.T
	o     *ostage
	m     *model
	ks    [3]*conn
	seen  int // overlap records already compared
	maxUS int64
}

func newOpsRun(t *testing.T) *opsRun {
	return &opsRun{t: t, o: newOStage(t, ovlConfig()), m: &model{idleS: idleUS / 1e6}, ks: [3]*conn{
		newConn(netip.AddrPortFrom(nodeA, 40000), relay, 1000, 7000),
		newConn(netip.AddrPortFrom(nodeA, 40001), relay, 1<<32-3, 9000),
		newConn(netip.AddrPortFrom(node6, 40000), netip.AddrPortFrom(relay6, 23), 1<<31-2, 7000),
	}}
}

// send reads one frame in both and compares the records each wrote.
func (r *opsRun) send(us int64, f []byte, mf mframe) {
	r.t.Helper()
	r.maxUS = max(r.maxUS, us)
	r.o.send(us, f)
	r.m.frame(T0US+us, mf)
	r.compare("a frame at " + strconv.FormatInt(us, 10) + " us")
}

func (r *opsRun) compare(at string) {
	r.t.Helper()
	got := overlaps(r.o.log.items(r.t))[r.seen:]
	want := r.m.out
	r.m.out, r.seen = nil, r.seen+len(got)
	ok := len(got) == len(want)
	for i := 0; ok && i < len(got); i++ {
		w := want[i]
		ok = got[i].node == r.ks[w.key].c && got[i].ep == r.ks[w.key].s && got[i].start == w.start &&
			got[i].count == w.count && got[i].incomplete == w.inc
	}
	if !ok {
		r.t.Fatalf("%s: the stage wrote %v, CH-53's model %+v", at, got, want)
	}
}

// op builds the frames of one operation and their meaning.
func (r *opsRun) op(op, ki int, p byte) ([][]byte, []mframe) {
	k := r.ks[ki]
	whole := func(f []byte, toDev bool, flags uint8, seq, ack uint32, n int) ([][]byte, []mframe) {
		return [][]byte{f}, []mframe{{kind: mWhole, key: ki, toDev: toDev, flags: flags, seq: seq, ack: ack, plen: n}}
	}
	// seg is a whole data segment, toward the device or from it, that the
	// fragment and malformed forms are cut from.
	seg := func() []byte {
		if p&1 == 1 {
			return tcpSeg(k.s, k.c, k.snx, k.cnx, tcpACK|0x08, payload(7, 's'))
		}
		return tcpSeg(k.c, k.s, k.cnx, k.snx, tcpACK|0x08, payload(7, 'f'))
	}
	switch op {
	case fopSYN:
		if p >= 128 {
			k.cisn = uint32(p) * 0x01000193
			k.cnx = k.cisn + 1
		}
		return whole(k.syn(), true, tcpSYN, k.cisn, 0, 0)
	case fopSYNData:
		seq, n := k.cnx-1-uint32(p%3), 1+int(p>>2)%7
		return whole(k.synData(seq, n), true, tcpSYN, seq, 0, n)
	case fopSYNACK:
		if p >= 128 {
			k.sisn = uint32(p) * 0x00010003
			k.snx = k.sisn + 1
		}
		return whole(k.synAck(), false, tcpSYN|tcpACK, k.sisn, k.cisn+1, 0)
	case fopACK:
		a := k.sisn + 1
		if p&1 == 1 {
			a = k.snx
		}
		return whole(tcpSeg(k.c, k.s, k.cnx, a, tcpACK, nil), true, tcpACK, k.cnx, a, 0)
	case fopData:
		seq, n := k.cnx+uint32(fofs[int(p&0x0f)%len(fofs)]), 1+int(p>>4)%8
		if int32(seq+uint32(n)-k.cnx) > 0 {
			k.cnx = seq + uint32(n)
		}
		return whole(tcpSeg(k.c, k.s, seq, k.snx, tcpACK|0x08, payload(n, 'd')), true, tcpACK|0x08, seq, k.snx, n)
	case fopReply:
		n := 1 + int(p)%40
		f := k.fromDev(n)
		return whole(f, false, tcpACK|0x08, k.snx-uint32(n), k.cnx, n)
	case fopFrags:
		a, b := frags(tcpSeg(k.c, k.s, k.cnx, k.snx, tcpACK|0x08, payload(7, 'f')))
		return [][]byte{a, b}, []mframe{{kind: mOnKey, key: ki}, {kind: mBetween, v6: ki == 2}}
	case fopFirst:
		a, _ := frags(seg())
		return [][]byte{a}, []mframe{{kind: mOnKey, key: ki}}
	case fopSecond:
		_, b := frags(seg())
		return [][]byte{b}, []mframe{{kind: mBetween, v6: ki == 2}}
	case fopDoff:
		return [][]byte{badDoff(seg())}, []mframe{{kind: mOnKey, key: ki}}
	case fopLen:
		return [][]byte{badLen(seg())}, []mframe{{kind: mBetween, v6: ki == 2}}
	case fopFINNode:
		seq := k.cnx
		return whole(k.finC(), true, tcpFIN|tcpACK, seq, k.snx, 0)
	case fopFINRelay:
		seq := k.snx
		return whole(k.finS(), false, tcpFIN|tcpACK, seq, k.cnx, 0)
	case fopRSTNode:
		return whole(k.rst(), true, tcpRST, k.cnx, 0, 0)
	case fopRSTRelay:
		seq := k.snx + uint32(p)<<16
		return whole(tcpSeg(k.s, k.c, seq, 0, tcpRST, nil), false, tcpRST, seq, 0, 0)
	case fopOther:
		return [][]byte{other()}, []mframe{{kind: mNone}}
	default: // fopOtherFrags
		o := newConn(netip.AddrPortFrom(otherA, 5000), netip.AddrPortFrom(netip.MustParseAddr("192.0.2.52"), 23), 1, 1)
		a, b := frags(o.toDev(7))
		return [][]byte{a, b}, []mframe{{kind: mNone}, {kind: mNone}}
	}
}

// runOps runs an input: its operations, then the liveness check, then the
// end of input.
func runOps(t *testing.T, in []byte) {
	t.Helper()
	r := newOpsRun(t)
	us := int64(0)
	for i := 0; i+2 < len(in) && i < 3*64; i += 3 {
		step := fsteps[int(in[i+1]&0x7f)%len(fsteps)]
		if in[i+1]&0x80 != 0 {
			step = -step
		}
		us += step
		fs, ms := r.op(int(in[i])%fopN, int(in[i])/fopN%3, in[i+2])
		for j := range fs {
			r.send(us, fs[j], ms[j])
		}
	}
	// D3's liveness check.
	end := r.maxUS + MaxConnectTimeoutUS + 2*idleUS
	for at := r.maxUS + 1_000_000; at <= end; at += 1_000_000 {
		r.send(at, other(), mframe{kind: mNone})
	}
	r.send(end, other(), mframe{kind: mNone})
	if n := len(r.o.s.ovl.table); n != 0 || r.m.e != [3]*mentry{} {
		t.Fatalf("liveness: after MaxConnectTimeoutUS + 2 x flow_idle_s of frames on another flow the table holds %d", n)
	}
	r.o.end()
	r.m.flush()
	r.compare("the end of input")
}

// fo is one operation of a seed.
type fo struct {
	op, key int
	step    int // an index into fsteps
	p       byte
}

func ops(fs ...fo) []byte {
	var b []byte
	for _, f := range fs {
		b = append(b, byte(f.op+fopN*f.key), byte(f.step), f.p)
	}
	return b
}

// The steps by name.
const (
	sNow  = 0
	sMS   = 2
	sSec  = 4
	sIdle = 7
	sConn = 12
	sBack = 0x80 // backward
)

// opsSeeds is a leg of each row the oracle takes.
func opsSeeds() map[string][]byte {
	hs := func(key int) []fo {
		return []fo{{fopSYN, key, sMS, 0}, {fopSYNACK, key, sMS, 0}, {fopACK, key, sMS, 0}}
	}
	run := func(parts ...[]fo) []byte {
		var all []fo
		for _, p := range parts {
			all = append(all, p...)
		}
		return ops(all...)
	}
	tail := func(key int) []fo {
		return []fo{{fopData, key, sMS, 0x50}, {fopFINNode, key, sMS, 0}, {fopFINRelay, key, sMS, 0}}
	}
	synSA := func(key int) []fo { return []fo{{fopSYN, key, sMS, 0}, {fopSYNACK, key, sMS, 0}} }
	inj := func(op, key int, p byte) []fo { return []fo{{op, key, sMS, p}} }
	ack := func(key int) []fo { return []fo{{fopACK, key, sMS, 0}} }
	kept := func(key int) []fo { return append(hs(key), fo{fopData, key, sMS, 0x50}, fo{fopRSTNode, key, sMS, 0}) }
	held := func(key int) []fo { return []fo{{fopSYN, key, sSec, 0}, {fopSYNACK, key, sMS, 0}} }
	s := map[string][]byte{
		"Y-14 twin: no injection":              run(hs(0), tail(0)),
		"Y-14 twin: the relay's payload first": run(synSA(0), inj(fopReply, 0, 8), ack(0), tail(0)),
		"Y-14 twin: fragments between others":  run(synSA(0), inj(fopOtherFrags, 0, 0), ack(0), tail(0)),
		"Y-14: payload after the SYN-ACK, v4":  run(synSA(0), inj(fopData, 0, 0x50), ack(0), tail(0)),
		"Y-14: payload after the SYN-ACK, v6":  run(synSA(2), inj(fopData, 2, 0x50), ack(2), tail(2)),
		"Y-14: payload before the SYN-ACK":     run([]fo{{fopSYN, 0, sMS, 0}, {fopData, 0, sMS, 0x50}, {fopSYNACK, 0, sMS, 0}}, ack(0), tail(0)),
		"Y-14: a SYN with payload":             run(synSA(0), inj(fopSYNData, 0, 0x14), ack(0), tail(0)),
		"Y-14: two fragments, v4":              run(synSA(0), inj(fopFrags, 0, 0), ack(0), tail(0)),
		"Y-14: two fragments, v6":              run(synSA(2), inj(fopFrags, 2, 0), ack(2), tail(2)),
		"Y-14: the first fragment alone":       run(synSA(0), inj(fopFirst, 0, 0), ack(0), tail(0)),
		"Y-14: a data offset past the segment": run(synSA(0), inj(fopDoff, 0, 0), ack(0), tail(0)),
		"Y-14: the second fragment alone, v4":  run(synSA(1), inj(fopSecond, 1, 0), ack(1), tail(1)),
		"Y-14: the second fragment alone, v6":  run(synSA(2), inj(fopSecond, 2, 0), ack(2), tail(2)),
		"Y-14: an IPv4 length past the frame":  run(synSA(0), inj(fopLen, 0, 0), ack(0), tail(0)),
		"Y-14: the creating SYN with payload":  run(inj(fopSYNData, 0, 0x14), []fo{{fopSYNACK, 0, sMS, 0}}, ack(0), tail(0)),
		"Y-14: a resent SYN after a free":      run(synSA(0), inj(fopData, 0, 0x50), synSA(0), ack(0), tail(0)),
		"Y-14 kept: payload":                   run(kept(0), inj(fopData, 0, 0x50), tail(0)),
		"Y-14 kept, held SYN: a SYN with data": run(kept(0), held(0), inj(fopSYNData, 0, 0x14), ack(0), tail(0)),
		"Y-14 kept: two fragments":             run(kept(0), inj(fopFrags, 0, 0), tail(0)),
		"Y-14 kept, held SYN: first fragment":  run(kept(0), held(0), inj(fopFirst, 0, 0), ack(0), tail(0)),
		"Y-14 kept: a data offset":             run(kept(0), inj(fopDoff, 0, 0), tail(0)),
		"Y-14 kept, held SYN: second, v6":      run(kept(2), held(2), inj(fopSecond, 2, 0), ack(2), tail(2)),
		"Y-14 kept: an IPv4 length":            run(kept(1), inj(fopLen, 1, 0), tail(1)),
		"Y-24 half-open: first, from device":   run(synSA(0), inj(fopFirst, 0, 1), ack(0), tail(0)),
		"Y-24 half-open: offset, from device":  run(synSA(0), inj(fopDoff, 0, 1), ack(0), tail(0)),
		"Y-24 half-open: second, from device":  run(synSA(0), inj(fopSecond, 0, 1), ack(0), tail(0)),
		"Y-24 kept: first, from device":        run(kept(0), inj(fopFirst, 0, 1), tail(0)),
		"Y-24 kept, held SYN: length, device":  run(kept(0), held(0), inj(fopLen, 0, 1), ack(0), tail(0)),
		"Y-22: a frame read out of time order": run(hs(0), []fo{{fopData, 0, 5, 0x50}, {fopData, 0, 3 | sBack, 0x13},
			{fopOther, 0, sIdle, 0}, {fopOther, 0, 3, 0}}, tail(0)),
		"Y-23: past 2^30, then the line": run(hs(0), []fo{{fopData, 0, sMS, 0x40}, {fopData, 0, sMS, 0x08},
			{fopData, 0, sMS, 0x6b}, {fopData, 0, sMS, 0x40}}, tail(0)),
		"Y-23: round 2^32 with idle cuts": run(hs(0), []fo{{fopData, 0, sMS, 0x08}, {fopOther, 0, sIdle, 0},
			{fopData, 0, sMS, 0x08}, {fopOther, 0, sIdle, 0}, {fopData, 0, sMS, 0x08}, {fopOther, 0, sIdle, 0},
			{fopData, 0, sMS, 0x08}, {fopData, 0, sMS, 0x40}}, tail(0)),
		"Y-27: a replacement, the same ISN": run(kept(0), held(0), ack(0), tail(0)),
		"Y-28: a dial retried with another ISN": run([]fo{{fopSYN, 0, sMS, 0}, {fopSYN, 0, sSec, 0xa0},
			{fopSYNACK, 0, sMS, 0}, {fopACK, 0, sMS, 0}}, tail(0)),
		"Y-29: a replacement, then an idle cut": run(kept(0), []fo{{fopSYN, 0, sSec, 0x90}, {fopSYNACK, 0, sMS, 0}},
			ack(0), []fo{{fopOther, 0, sIdle, 0}, {fopData, 0, sSec, 0x50}}, tail(0)),
		"Y-18: an RST at 29 s, payload at 31 s": run(hs(0), []fo{{fopRSTNode, 0, 13, 0}, {fopData, 0, 4, 0x50},
			{fopData, 0, 4, 0x50}}),
		"Y-21: an idle cut, then past 30 s": run(hs(0), []fo{{fopACK, 0, sIdle, 0}, {fopACK, 0, 6, 0},
			{fopACK, 0, 6, 0}, {fopACK, 0, 5, 0}, {fopData, 0, sSec, 0x50}}),
		"B2: a half-open entry, the relay's payload only": run(synSA(0), inj(fopReply, 0, 5), []fo{{fopOther, 0, sConn, 0}}),
		"two keys between one pair of addresses":          run(hs(0), hs(1), inj(fopSecond, 0, 0), tail(0), tail(1)),
	}
	return s
}

func FuzzOverlapOps(f *testing.F) {
	for _, s := range opsSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in []byte) { runOps(t, in) })
}

// TestOverlapOpsSeeds runs every seed by name, so a failing leg names its
// row.
func TestOverlapOpsSeeds(t *testing.T) {
	for name, s := range opsSeeds() {
		t.Run(name, func(t *testing.T) { runOps(t, s) })
	}
}
