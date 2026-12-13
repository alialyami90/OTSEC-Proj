package agent

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/modules/telemetry/sensor/frames"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// MaxOverlapJoinPending is the most overlap records the join holds read
// and not yet joined (C13 0.3 CH-53; at the bound the oldest is removed,
// 0.5 CH-64).
const MaxOverlapJoinPending = 8192

// MaxJoinPairs bounds the (node address, endpoint) pairs of CH-53's
// lists, so the key bits take at most MaxJoinPairs × 8 KiB, 8 MiB. It is
// a bound in code, not a §12 value (CH-53, "The key bit"; D4-148 item
// 1.1).
const MaxJoinPairs = 1024

// DefaultDelayBound is the engine's delay bound: the larger of
// tcp_close_delay and tcp_reset_delay, 5 s each in Zeek 9.0.1 and
// unchanged by stream.zeek (CH-53, "How a pending record leaves").
const DefaultDelayBound = 5 * time.Second

// ErrPair refuses an overlap record whose pair is not in the lists: a
// field outside its range, which ends the stream (CH-53, "The key bit").
var ErrPair = errors.New("agent: an overlap record's pair is not in the lists")

// PairsError refuses a run whose lists name more than MaxJoinPairs pairs.
// Pairs is the number they name.
type PairsError struct{ Pairs int }

func (e *PairsError) Error() string {
	return fmt.Sprintf("agent: the overlap lists name %d node-and-endpoint pairs, above %d", e.Pairs, MaxJoinPairs)
}

// jkey is a tracked flow's key: the node's end and the endpoint's, the
// addresses unmapped, as the frame stage keys it.
type jkey struct {
	node, ep     netip.Addr
	nport, eport uint16
}

func (k jkey) pair() netip.AddrPort { return netip.AddrPortFrom(k.ep, k.eport) }

type pairKey struct {
	node netip.Addr
	ep   netip.AddrPort
}

// pend is one record held in the buffer.
type pend struct {
	k     jkey
	r     pipe3.Record
	start int64 // the portion's start, Unix µs
	born  int64 // the join's aged clock when read, ns
	gone  bool  // taken or removed; still in the read-order queue
}

// Join is the overlap join of one run. It is not safe for concurrent
// use; the agent drives it from one loop.
type Join struct {
	idleNS, leaveNS int64
	bits            map[pairKey]*[1024]uint64 // one bit per node port, for each pair

	queue []*pend // read order; gone entries are skipped
	head  int
	live  int
	index map[jkey][]*pend

	frame int64 // the last frame time read, ns; 0 before the first
	aged  int64 // the sum of the frame-time steps, each capped at flow_idle_s

	refused, unjoined uint64
}

// NewJoin makes the join of a new run: every bit clear and the buffer
// empty (CH-53, "At each event"). lists is the frame stage's lists file
// as frames.ReadOverlapConfig read it, with the frame stage's flow_idle_s;
// delay is the engine's delay bound. A run whose lists fail the frame
// stage's checks, or name more than MaxJoinPairs pairs, is refused.
func NewJoin(lists frames.OverlapConfig, delay time.Duration) (*Join, error) {
	// The frame stage's own checks, through its exported Validate: the
	// slot and PRP values given here are its defaults, read by nothing
	// below.
	c := frames.Config{Slots: []frames.Slot{{LAN: "unknown"}}, PRPWindowMS: frames.DefaultPRPWindow, PRPEntries: frames.DefaultPRPEntries, Overlap: lists}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if delay < 0 {
		return nil, errors.New("agent: negative delay bound")
	}
	if n := len(lists.Nodes) * len(lists.Endpoints); n > MaxJoinPairs {
		return nil, &PairsError{Pairs: n}
	}
	j := &Join{bits: map[pairKey]*[1024]uint64{}, index: map[jkey][]*pend{}}
	if len(lists.Nodes) > 0 {
		j.idleNS = int64(lists.FlowIdleS) * int64(time.Second)
		j.leaveNS = 2*j.idleNS + int64(delay)
	}
	for _, n := range lists.Nodes {
		for _, e := range lists.Endpoints {
			p := pairKey{n.Unmap(), netip.AddrPortFrom(e.Addr().Unmap(), e.Port())}
			if j.bits[p] == nil {
				j.bits[p] = new([1024]uint64)
			}
		}
	}
	return j, nil
}

// Pairs is the number of pairs the join holds bits for.
func (j *Join) Pairs() int { return len(j.bits) }

// Pending is the number of records held.
func (j *Join) Pending() int { return j.live }

// Refused is overlap_join_refused: records removed at the bound.
func (j *Join) Refused() uint64 { return j.refused }

// Unjoined is overlap_unjoined: records that left without joining.
func (j *Join) Unjoined() uint64 { return j.unjoined }

func addrOf(hi, lo uint64) netip.Addr {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], hi)
	binary.BigEndian.PutUint64(b[8:], lo)
	return netip.AddrFrom16(b).Unmap()
}

func (j *Join) bit(k jkey) (w *uint64, m uint64) {
	b := j.bits[pairKey{k.node, k.pair()}]
	word, shift := k.nport/64, k.nport%64
	return &b[word], 1 << shift
}

// Add holds one overlap record. At the bound it first removes the
// oldest record held, sets its key's bit, and counts it in Refused only.
// A record whose pair is not in the lists is refused with ErrPair.
func (j *Join) Add(r pipe3.Record) error {
	if r.Kind != pipe3.KindOverlap {
		return errors.New("agent: the join holds overlap records only")
	}
	k := jkey{
		node:  addrOf(r.W[pipe3.ONodeHi], r.W[pipe3.ONodeLo]),
		ep:    addrOf(r.W[pipe3.OEndpointHi], r.W[pipe3.OEndpointLo]),
		nport: uint16(r.W[pipe3.OPorts] >> 16),
		eport: uint16(r.W[pipe3.OPorts]),
	}
	if j.bits[pairKey{k.node, k.pair()}] == nil {
		return ErrPair // cover: a record off the lists
	}
	if j.live >= MaxOverlapJoinPending {
		p := j.oldest()
		j.drop(p)
		w, m := j.bit(p.k)
		*w |= m
		j.refused++
	}
	p := &pend{k: k, r: r, start: int64(r.W[pipe3.OStartUS]), born: j.aged}
	j.queue = append(j.queue, p)
	j.index[k] = append(j.index[k], p)
	j.live++
	return nil
}

// oldest is the live record read first.
func (j *Join) oldest() *pend {
	for j.queue[j.head].gone {
		j.head++
	}
	return j.queue[j.head]
}

// drop takes p out of the buffer and the index.
func (j *Join) drop(p *pend) {
	p.gone = true
	j.live--
	l := j.index[p.k]
	for i, q := range l {
		if q == p {
			l = append(l[:i], l[i+1:]...)
			break
		}
	}
	if len(l) == 0 {
		delete(j.index, p.k)
	} else {
		j.index[p.k] = l
	}
	// The queue holds at most twice the live records, so at most 2 ×
	// MaxOverlapJoinPending entries, whatever ends take (CH-64; SL-3): it
	// is compacted, in read order, once its gone entries outnumber the
	// live ones, and released when none is live.
	if j.live == 0 {
		j.queue, j.head = nil, 0
	} else if len(j.queue)-j.live > j.live {
		q := make([]*pend, 0, j.live)
		for _, x := range j.queue[j.head:] {
			if !x.gone {
				q = append(q, x)
			}
		}
		j.queue, j.head = q, 0
	}
}

// Frame reads frame time: a stage record's LastFrameNS. Each forward
// step counts toward a record's wait at most flow_idle_s, and a record
// that has waited longer than 2 × flow_idle_s plus the delay bound leaves
// unjoined, counted in Unjoined, and sets its key's bit (CH-53, "How a
// pending record leaves" and "The key bit").
func (j *Join) Frame(ns uint64) {
	t := int64(ns)
	if j.frame != 0 && t > j.frame {
		j.aged += min(t-j.frame, j.idleNS)
	}
	if t > j.frame {
		j.frame = t
	}
	for j.live > 0 {
		p := j.oldest()
		if j.aged-p.born <= j.leaveNS {
			return
		}
		j.drop(p)
		w, m := j.bit(p.k)
		*w |= m
		j.unjoined++
	}
}

// End is what the join reads of one engine TCP flow end.
type End struct {
	Src, Dst     netip.AddrPort
	StartUS      int64 // first_utc, Unix µs: the engine's double rounded to the nearest microsecond, never truncated
	LastUS       int64 // last_utc, Unix µs
	Close        bool  // the end's cause is fin or rst
	ClientServer bool  // direction client-server
}

// Result is what the join gives one TCP end: the fields the agent writes
// on it.
type Result struct {
	Incomplete    bool
	Overlap       *int64
	PasswordLines *int64

	// C13 0.7's four content fields (CH-72), all set or none.
	Digest    *string
	Content   *string
	Conflicts *int64
	Entry     *int64
}

// Apply writes r's fields on f.
func (r Result) Apply(f *netobs.Flow) {
	if r.Incomplete {
		t := true
		f.Incomplete = &t
	}
	f.ToDeviceOverlapOctets, f.PasswordLines = r.Overlap, r.PasswordLines
	f.ToDeviceDigest, f.ToDeviceContent, f.ToDeviceConflicts, f.StageEntry = r.Digest, r.Content, r.Conflicts, r.Entry
}

// trackedKey is e's key when its two ends are a pair of the lists.
func (j *Join) trackedKey(e End) (jkey, bool) {
	for _, ab := range [2][2]netip.AddrPort{{e.Src, e.Dst}, {e.Dst, e.Src}} {
		n, x := ab[0], ab[1]
		k := jkey{node: n.Addr().Unmap(), nport: n.Port(), ep: x.Addr().Unmap(), eport: x.Port()}
		if j.bits[pairKey{k.node, k.pair()}] != nil {
			return k, true
		}
	}
	return jkey{}, false
}

// End joins one engine TCP end (CH-53). It takes every pending record of
// the end's key that its span or its backward half holds: for a fin or
// rst end every one; for any other end each whose start is at or before
// the end's last time. It joins only a taken record whose start equals
// the end's start and, for an entry's first record, whose end is
// client-server with the node as src. Every other taken record leaves
// unjoined, counted in Unjoined, and the end reads incomplete. Then, if
// the key's bit is set, the end reads incomplete and the bit is cleared.
// An end that no record joined reads incomplete with no count. An end
// that the agent marks incomplete for its own cause carries none of the
// four content fields; a joined record's count stays beside it.
func (j *Join) End(e End) Result {
	k, ok := j.trackedKey(e)
	if !ok {
		return Result{Incomplete: true}
	}
	var joined *pend
	own := false // incomplete for an agent cause
	for _, p := range append([]*pend(nil), j.index[k]...) {
		if !e.Close && p.start > e.LastUS {
			continue
		}
		j.drop(p)
		first := p.r.Flags&pipe3.FlagFirst != 0
		if joined == nil && p.start == e.StartUS && (!first || firstOK(e, k)) {
			joined = p
			continue
		}
		j.unjoined++
		own = true
	}
	if w, m := j.bit(k); *w&m != 0 {
		*w &^= m
		own = true
	}
	if joined == nil {
		return Result{Incomplete: true}
	}
	r := joined.r
	res := Result{Incomplete: own || r.Flags&pipe3.FlagIncomplete != 0}
	res.Overlap = i64(r.W[pipe3.OOverlap])
	if !res.Incomplete && r.Flags&pipe3.FlagPasswordLines != 0 {
		res.PasswordLines = i64(r.W[pipe3.OPasswordLines])
	}
	if own {
		return res
	}
	content := netobs.ContentComplete
	switch {
	case r.Flags&pipe3.FlagContentIncomplete != 0:
		content = netobs.ContentIncomplete
	case r.Flags&pipe3.FlagContentOpen != 0:
		content = netobs.ContentOpen
	}
	res.Content = &content
	if content != netobs.ContentIncomplete {
		var d [32]byte
		for i := range 4 {
			binary.BigEndian.PutUint64(d[8*i:], r.W[pipe3.ODigest+i])
		}
		s := hex.EncodeToString(d[:])
		res.Digest = &s
	}
	res.Conflicts, res.Entry = i64(r.W[pipe3.OConflicts]), i64(r.W[pipe3.OEntry])
	return res
}

// firstOK is the first-record flag's test (CH-53, "The first-record
// flag"; B′): an entry's first record joins only an end the engine began
// at the node's SYN, client-server with the node as src. Both halves are
// tested.
func firstOK(e End, k jkey) bool {
	if !e.ClientServer {
		return false // cover: the flag refuses an end not client-server
	}
	if e.Src.Addr().Unmap() != k.node || e.Src.Port() != k.nport {
		return false // cover: the flag refuses an end whose src is not the node
	}
	return true
}

// i64 is v as a field value. pipe3's decoder bounds every count at
// 2^63 - 1.
func i64(v uint64) *int64 {
	n := int64(v)
	return &n
}
