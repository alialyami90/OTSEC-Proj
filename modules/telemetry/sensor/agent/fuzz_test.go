package agent

import (
	"bytes"
	"net/netip"
	"testing"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// The agent's fuzz condition on pipe 3 (SL-T25 (f); AP-30; C13 0.6 §3.6,
// Z-22; C13 0.7 CH-72 §2.4, X-22): any bytes, read as pipe 3 and taken
// through the Pipe, never panic, never hold more than
// MaxOverlapJoinPending records, and never give an end the four content
// fields beside an agent's own incomplete or a digest beside content
// incomplete. Each record read is decoded strictly first, so a malformed
// record ends the stream before it reaches the join or the mapping.

// fuzzSeeds are streams that reach every kind and every overlap flag.
func fuzzSeeds() [][]byte {
	l2 := l2Record(l2Frame(srcMAC, dstMAC, []uint16{10, 20}), 9, srcMAC, dstMAC, []uint16{10, 20})
	counts := pipe3.Record{Kind: pipe3.KindL2Counts}
	counts.W[pipe3.CEvictions] = 1
	iface := pipe3.Record{Kind: pipe3.KindInterface, Slot: 1, Flags: pipe3.FlagHolder}
	pw := ovl(t0+1, 50002, pipe3.FlagPasswordLines|pipe3.FlagContentOpen)
	pw.W[pipe3.OPasswordLines] = 1
	return [][]byte{
		stream(),
		stream(raw(stage(t0*1000)), raw(iface), raw(ovl(t0, 50001, pipe3.FlagFirst)), raw(l2), raw(counts)),
		stream(raw(pw), raw(ovl(t0+2, 50001, pipe3.FlagIncomplete|pipe3.FlagContentIncomplete)), raw(stage(t0*1000+40*sec))),
	}
}

func FuzzPipe3(f *testing.F) {
	for _, s := range fuzzSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzOne(t, data)
	})
}

// fuzzOne takes data through the reader and the Pipe, ending each overlap
// record's key with an end at its start, and returns the kinds read.
func fuzzOne(t *testing.T, data []byte) map[pipe3.Kind]int {
	kinds := map[pipe3.Kind]int{}
	p := &Pipe{Join: newJoin(t)}
	x := NewReader(bytes.NewReader(data))
	for {
		r, err := x.Next()
		if err != nil {
			return kinds
		}
		kinds[r.Kind]++
		if _, err := p.Take(r); err != nil {
			return kinds // a pair off the lists ends the stream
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
			continue // half the records wait, so the buffer fills
		}
		start := int64(r.W[pipe3.OStartUS])
		src := netip.AddrPortFrom(fxNode, uint16(r.W[pipe3.OPorts]>>16))
		e := End{Src: src, Dst: fxEP, StartUS: start, LastUS: start, Close: r.W[pipe3.OOverlap]%2 == 0, ClientServer: true}
		res := p.Join.End(e)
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

// The fuzz condition's coverage: the seeds reach every record kind and
// every overlap flag through the reader.
func TestFuzzSeedsReachEveryKind(t *testing.T) {
	kinds := map[pipe3.Kind]int{}
	for _, s := range fuzzSeeds() {
		for k, n := range fuzzOne(t, s) {
			kinds[k] += n
		}
	}
	for _, k := range []pipe3.Kind{pipe3.KindStage, pipe3.KindInterface, pipe3.KindOverlap, pipe3.KindL2, pipe3.KindL2Counts} {
		if kinds[k] == 0 {
			t.Errorf("no seed reaches kind %d", k)
		}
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
	all := pipe3.FlagIncomplete | pipe3.FlagPasswordLines | pipe3.FlagFirst | pipe3.FlagContentOpen | pipe3.FlagContentIncomplete
	if flags != all {
		t.Errorf("the seeds reach overlap flags %#x, want %#x", flags, all)
	}
}
