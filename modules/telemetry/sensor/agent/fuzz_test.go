package agent

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"testing"

	"otsec.local/otsec/modules/telemetry/sensor/frames"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The agent's fuzz condition on pipe 3 (SL-T25 (f); AP-30; C13 0.6 §3.6,
// Z-22; C13 0.7 CH-72 §2.4, X-22): any bytes, read as pipe 3 and taken
// through the Pipe, never panic, never hold more than
// MaxOverlapJoinPending records, and never give an end the four content
// fields beside an agent's own incomplete or a digest beside content
// incomplete. Each record read is decoded strictly first, so a malformed
// record ends the stream before it reaches the join or the mapping. The
// lists are a fixed test lists file, read at the target's start with the
// frame stage's reader. The campaign and its coverage condition (each
// line marked "cover:" in join.go and reader.go, and each ErrFalls of
// pipe3.go, reached by the corpus) run in d4-sensor-holder-replay.yml's
// replay job.

// fuzzLists is testdata/lists.txt, the fixture pair, with flow_idle_s 10.
func fuzzLists(t testing.TB) frames.OverlapConfig {
	t.Helper()
	f, err := os.Open("testdata/lists.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	c, err := frames.ReadOverlapConfig(f)
	if err != nil {
		t.Fatal(err)
	}
	c.FlowIdleS = idleS
	return c
}

// ended is an overlap record whose overlap word chooses the end the
// target gives it (see fuzzOne): bit 0 clear for a fin or rst end, bit 1
// clear for client-server, bit 2 clear for the node as src.
func ended(start int64, nport uint16, flags uint8, w uint64) pipe3.Record {
	r := ovl(start, nport, flags)
	r.W[pipe3.OOverlap] = w
	return r
}

// fuzzSeeds are streams that reach every kind and every overlap flag,
// both halves of the first-record flag's refusal, a pair off the lists,
// and each refusal of the reader and of the stream's run totals.
func fuzzSeeds() [][]byte {
	l2 := l2Record(l2Frame(srcMAC, dstMAC, []uint16{10, 20}), 9, srcMAC, dstMAC, []uint16{10, 20})
	counts := pipe3.Record{Kind: pipe3.KindL2Counts}
	counts.W[pipe3.CEvictions] = 1
	fell := counts
	fell.W[pipe3.CEvictions] = 0
	iface := pipe3.Record{Kind: pipe3.KindInterface, Slot: 1, Flags: pipe3.FlagHolder}
	unflagged := pipe3.Record{Kind: pipe3.KindInterface, Slot: 1}
	lanA, lanB := stage(t0*1000), stage(t0*1000)
	lanA.W[pipe3.SLANsSeen], lanB.W[pipe3.SLANsSeen] = pipe3.LANA, pipe3.LANB
	pw := ovl(t0+1, 50002, pipe3.FlagPasswordLines|pipe3.FlagContentOpen)
	pw.W[pipe3.OPasswordLines] = 1
	off := ovl(t0+9, 50006, 0)
	off.W[pipe3.OEndpointLo]++ // another endpoint address
	short := stream(raw(stage(5)))
	return [][]byte{
		{},
		stream(),
		short[:len(short)-1],
		stream(raw(stage(t0*1000)), raw(iface), raw(ovl(t0, 50001, pipe3.FlagFirst)), raw(l2), raw(counts)),
		stream(raw(pw), raw(ovl(t0+2, 50001, pipe3.FlagIncomplete|pipe3.FlagContentIncomplete)), raw(stage(t0*1000+40*sec))),
		stream(raw(ended(t0+3, 50003, pipe3.FlagFirst, 2)), raw(ended(t0+5, 50004, pipe3.FlagFirst, 4)), raw(ended(t0+7, 50005, pipe3.FlagFirst, 0))),
		stream(raw(off)),
		stream(raw(counts), raw(fell)),
		stream(raw(lanA), raw(lanB)),
		stream(raw(iface), raw(unflagged)),
	}
}

func FuzzPipe3(f *testing.F) {
	lists := fuzzLists(f)
	for _, s := range fuzzSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzOne(t, lists, data)
	})
}

// reach is what one input reached.
type reach struct {
	kinds                 map[pipe3.Kind]int
	pair                  bool // a record off the lists
	refusedCS, refusedSrc int  // a flagged record refused by each half of the test
	joinedFirst           int  // a flagged record joined
}

// fuzzOne takes data through the reader and the Pipe. An overlap record
// whose start is odd is ended at once by an end at its start, whose
// cause, direction and src its overlap word chooses (see ended); the rest
// wait, so the buffer fills.
func fuzzOne(t *testing.T, lists frames.OverlapConfig, data []byte) reach {
	got := reach{kinds: map[pipe3.Kind]int{}}
	j, err := NewJoin(lists, DefaultDelayBound)
	if err != nil {
		t.Fatal(err)
	}
	p := &Pipe{Join: j}
	x := NewReader(bytes.NewReader(data))
	for {
		r, err := x.Next()
		if err != nil {
			return got
		}
		got.kinds[r.Kind]++
		if _, err := p.Take(r); err != nil {
			got.pair = errors.Is(err, ErrPair)
			return got // a pair off the lists ends the stream
		}
		if p.Join.Pending() > MaxOverlapJoinPending {
			t.Fatalf("%d pending", p.Join.Pending())
		}
		if r.Kind == pipe3.KindL2 {
			if o := L2(r, fxRun, fakeRing{}); o.FirstSight || len(o.Citation.Frames) != 1 {
				t.Fatalf("a layer-2 record with no ring bytes: first_sight %v", o.FirstSight)
			}
			continue
		}
		if r.Kind != pipe3.KindOverlap || r.W[pipe3.OStartUS]%2 == 0 {
			continue
		}
		start, w := int64(r.W[pipe3.OStartUS]), r.W[pipe3.OOverlap]
		node := netip.AddrPortFrom(fxNode, uint16(r.W[pipe3.OPorts]>>16))
		e := End{Src: node, Dst: fxEP, StartUS: start, LastUS: start, Close: w&1 == 0, ClientServer: w&2 == 0}
		if w&4 != 0 {
			e.Src, e.Dst = e.Dst, e.Src
		}
		res := p.Join.End(e)
		if r.Flags&pipe3.FlagFirst != 0 {
			switch {
			case res.Overlap != nil:
				got.joinedFirst++
			case !e.ClientServer:
				got.refusedCS++
			default:
				got.refusedSrc++
			}
		}
		four := res.Content != nil
		if four != (res.Entry != nil) || four != (res.Conflicts != nil) {
			t.Fatalf("the four fields not together: %+v", res)
		}
		if four && (*res.Content == "incomplete") == (res.Digest != nil) {
			t.Fatalf("digest %v beside content %s", res.Digest, *res.Content)
		}
		if res.Incomplete && res.PasswordLines != nil {
			t.Fatalf("password_lines beside incomplete: %+v", res)
		}
		if four && res.Incomplete && *res.Content != "incomplete" {
			t.Fatalf("incomplete beside content %s", *res.Content)
		}
	}
}

// The fuzz condition's seeds: they reach every record kind and every
// overlap flag through the reader, a flagged record refused by each half
// of the first-record flag's test and one joined, and a pair off the
// lists. Controls: the target as at b027d66d, whose every end is
// client-server from the node, reaches neither refusal; and no seed off
// the lists.
func TestFuzzSeedsReachEveryKind(t *testing.T) {
	lists := fuzzLists(t)
	all := reach{kinds: map[pipe3.Kind]int{}}
	for _, s := range fuzzSeeds() {
		got := fuzzOne(t, lists, s)
		for k, n := range got.kinds {
			all.kinds[k] += n
		}
		all.pair = all.pair || got.pair
		all.refusedCS += got.refusedCS
		all.refusedSrc += got.refusedSrc
		all.joinedFirst += got.joinedFirst
	}
	for _, k := range []pipe3.Kind{pipe3.KindStage, pipe3.KindInterface, pipe3.KindOverlap, pipe3.KindL2, pipe3.KindL2Counts} {
		if all.kinds[k] == 0 {
			t.Errorf("no seed reaches kind %d", k)
		}
	}
	if !all.pair || all.refusedCS == 0 || all.refusedSrc == 0 || all.joinedFirst == 0 {
		t.Errorf("the seeds reach: off the lists %v, refused not client-server %d, refused src not the node %d, flagged joined %d",
			all.pair, all.refusedCS, all.refusedSrc, all.joinedFirst)
	}
	var flags uint8
	for _, s := range fuzzSeeds() {
		x := NewReader(bytes.NewReader(s))
		for {
			r, err := x.Next()
			if err != nil {
				break
			}
			if r.Kind == pipe3.KindOverlap {
				flags |= r.Flags
			}
		}
	}
	want := pipe3.FlagIncomplete | pipe3.FlagPasswordLines | pipe3.FlagFirst | pipe3.FlagContentOpen | pipe3.FlagContentIncomplete
	if flags != want {
		t.Errorf("the seeds reach overlap flags %#x, want %#x", flags, want)
	}
}
