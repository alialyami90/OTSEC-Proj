package agent

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// raw writes r's 128 octets as pipe 3 lays them out, without Encode's
// check, so a test can put on the pipe what a faulty frame stage could.
func raw(r pipe3.Record) []byte {
	b := make([]byte, pipe3.RecordLen)
	b[0], b[1], b[2] = byte(r.Kind), r.Slot, r.Flags
	for i, w := range r.W {
		binary.LittleEndian.PutUint64(b[8+8*i:], w)
	}
	return b
}

// stream is a pipe 3 stream: the start record, then each record.
func stream(recs ...[]byte) []byte {
	var b bytes.Buffer
	s := make([]byte, pipe3.StartLen)
	if _, err := pipe3.EncodeStart(s); err != nil {
		panic(err)
	}
	b.Write(s)
	for _, r := range recs {
		b.Write(r)
	}
	return b.Bytes()
}

// The reader: a clean end between records is io.EOF; no start record, an
// end inside a record and an end inside the start record are refusals;
// an error repeats.
func TestReaderEnds(t *testing.T) {
	x := NewReader(bytes.NewReader(stream(raw(stage(5)), raw(ovl(t0, 1, 0)))))
	for i := range 2 {
		if _, err := x.Next(); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	if _, err := x.Next(); err != io.EOF {
		t.Fatalf("the clean end: %v, want io.EOF", err)
	}
	if _, err := NewReader(bytes.NewReader(nil)).Next(); !errors.Is(err, pipe3.ErrStart) {
		t.Fatalf("no start record: %v", err)
	}
	if _, err := NewReader(bytes.NewReader(stream()[:9])).Next(); !errors.Is(err, pipe3.ErrShort) {
		t.Fatalf("an end inside the start record: %v", err)
	}
	b := stream(raw(stage(5)))
	x = NewReader(bytes.NewReader(b[:len(b)-1]))
	for range 2 {
		if _, err := x.Next(); !errors.Is(err, pipe3.ErrShort) {
			t.Fatalf("an end inside a record: %v, want ErrShort, again", err)
		}
	}
	again := append(stream(), make([]byte, pipe3.RecordLen-pipe3.StartLen)...)
	if _, err := NewReader(bytes.NewReader(stream(again))).Next(); err == nil || err == io.EOF {
		t.Fatalf("a second start record: %v, want a refusal", err)
	}
}

// X-22 (CH-72 §2.4) and Z-22 (C13 0.6 §3.6), through the agent's reader:
// each malformed form of the overlap record's content fields and of the
// KindL2 and KindL2Counts records ends the stream. Control: for each row,
// pipe3's decoder without that check.
func TestReaderRefusesMalformed(t *testing.T) {
	l2 := l2Record(l2Frame(srcMAC, dstMAC, []uint16{10}), 9, srcMAC, dstMAC, []uint16{10})
	counts := pipe3.Record{Kind: pipe3.KindL2Counts}
	counts.W[pipe3.CEvictions], counts.W[pipe3.CDeferred] = 5, 5
	fell := counts
	fell.W[pipe3.CDeferred] = 4
	for _, tc := range []struct {
		name string
		recs []pipe3.Record
		want error
	}{
		{"digest beside content incomplete", []pipe3.Record{func() pipe3.Record {
			r := ovl(t0, 1, pipe3.FlagContentIncomplete)
			r.W[pipe3.ODigest] = 1
			return r
		}()}, pipe3.ErrField},
		{"no digest without content incomplete", []pipe3.Record{func() pipe3.Record {
			r := ovl(t0, 1, 0)
			for i := range 4 {
				r.W[pipe3.ODigest+i] = 0
			}
			return r
		}()}, pipe3.ErrField},
		{"both content flags", []pipe3.Record{ovl(t0, 1, pipe3.FlagContentOpen|pipe3.FlagContentIncomplete)}, pipe3.ErrField},
		{"incomplete without content incomplete", []pipe3.Record{ovl(t0, 1, pipe3.FlagIncomplete)}, pipe3.ErrField},
		{"stage_entry 0", []pipe3.Record{func() pipe3.Record { r := ovl(t0, 1, 0); r.W[pipe3.OEntry] = 0; return r }()}, pipe3.ErrField},
		{"overlap word 14", []pipe3.Record{func() pipe3.Record { r := ovl(t0, 1, 0); r.W[14] = 1; return r }()}, pipe3.ErrReserved},
		{"L2 reserved word", []pipe3.Record{func() pipe3.Record { r := l2; r.W[11] = 1; return r }()}, pipe3.ErrReserved},
		{"L2 flags", []pipe3.Record{func() pipe3.Record { r := l2; r.Flags = 1; return r }()}, pipe3.ErrField},
		{"L2 time 0", []pipe3.Record{func() pipe3.Record { r := l2; r.W[pipe3.LTimeNS] = 0; return r }()}, pipe3.ErrField},
		{"L2 five tags", []pipe3.Record{func() pipe3.Record { r := l2; r.W[pipe3.LTagsDst] |= 5 << 48; return r }()}, pipe3.ErrField},
		{"L2 word 3 bit 51", []pipe3.Record{func() pipe3.Record { r := l2; r.W[pipe3.LTagsDst] |= 1 << 51; return r }()}, pipe3.ErrField},
		{"L2 VID above 0x0fff", []pipe3.Record{func() pipe3.Record { r := l2; r.W[pipe3.LVIDs] |= 0x1000 << 48; return r }()}, pipe3.ErrField},
		{"L2 absent VID not 0xffff", []pipe3.Record{func() pipe3.Record { r := l2; r.W[pipe3.LVIDs] &^= 1; return r }()}, pipe3.ErrField},
		{"L2 LAN 3", []pipe3.Record{func() pipe3.Record { r := l2; r.W[pipe3.LLAN] = 3; return r }()}, pipe3.ErrField},
		{"L2 captured above wire", []pipe3.Record{func() pipe3.Record { r := l2; r.W[pipe3.LLens] = 60<<32 | 61; return r }()}, pipe3.ErrField},
		{"L2 captured above 2048", []pipe3.Record{func() pipe3.Record { r := l2; r.W[pipe3.LLens] = 4000<<32 | 2049; return r }()}, pipe3.ErrField},
		{"L2 decoded type 0x0800", []pipe3.Record{func() pipe3.Record { r := l2; r.W[pipe3.LTypeSrc] = 0x0800<<48 | srcMAC; return r }()}, pipe3.ErrField},
		{"L2 decoded type 0x86dd", []pipe3.Record{func() pipe3.Record { r := l2; r.W[pipe3.LTypeSrc] = 0x86dd<<48 | srcMAC; return r }()}, pipe3.ErrField},
		{"L2 a length 0x0040", []pipe3.Record{func() pipe3.Record { r := l2; r.W[pipe3.LTypeSrc] = 0x0040<<48 | srcMAC; return r }()}, pipe3.ErrField},
		{"L2Counts reserved word", []pipe3.Record{func() pipe3.Record { r := counts; r.W[2] = 1; return r }()}, pipe3.ErrReserved},
		{"L2Counts fall", []pipe3.Record{counts, fell}, pipe3.ErrFalls},
	} {
		var recs [][]byte
		for _, r := range tc.recs {
			recs = append(recs, raw(r))
		}
		x := NewReader(bytes.NewReader(stream(recs...)))
		var err error
		for range tc.recs {
			if _, err = x.Next(); err != nil {
				break
			}
		}
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

// pipeRun takes recs through a new Pipe, and returns it with the layer-2
// records Take handed back.
func pipeRun(t *testing.T, recs []pipe3.Record) (*Pipe, int) {
	t.Helper()
	p := &Pipe{Join: newJoin(t)}
	l2 := 0
	for _, r := range recs {
		got, err := p.Take(r)
		if err != nil {
			t.Fatal(err)
		}
		if got != nil {
			l2++
		}
	}
	return p, l2
}

// Z-20 (C13 0.6 §3.6): layer-2 records interleaved with overlap records at
// MaxOverlapJoinPending leave the join's outcome, its key bits and its
// counts unchanged: each is handed back and never held. Control: an agent
// that holds layer-2 records in the join buffer, which removes an overlap
// record earlier.
func TestPipeL2NeverJoins(t *testing.T) {
	l2 := l2Record(l2Frame(srcMAC, dstMAC, nil), 9, srcMAC, dstMAC, nil)
	var with, without []pipe3.Record
	for i := range MaxOverlapJoinPending {
		r := ovl(t0+int64(i), uint16(1+i), 0)
		with = append(with, r, l2)
		without = append(without, r)
	}
	p1, n := pipeRun(t, with)
	p2, _ := pipeRun(t, without)
	if n != MaxOverlapJoinPending {
		t.Fatalf("%d layer-2 records handed back, want %d", n, MaxOverlapJoinPending)
	}
	for _, p := range []*Pipe{p1, p2} {
		if p.Join.Pending() != MaxOverlapJoinPending || p.Join.Refused() != 0 || p.Join.Unjoined() != 0 {
			t.Fatalf("pending %d refused %d unjoined %d, want %d, 0 and 0", p.Join.Pending(), p.Join.Refused(), p.Join.Unjoined(), MaxOverlapJoinPending)
		}
		res := p.Join.End(end(1, t0, t0, true))
		if res.Incomplete {
			t.Fatalf("the first record's end: %+v, want joined complete", res)
		}
	}
	if *p1.Join.bits[pairKey{fxNode, fxEP}] != *p2.Join.bits[pairKey{fxNode, fxEP}] {
		t.Fatal("the key bits differ")
	}
}

// Z-29 (CH-70 §3.5, CH-71): the agent copies KindL2Counts word 0 into
// agent.first_sight_evictions and word 1 into
// counters.first_sights_deferred, as run totals, across a frame stage
// restart within one run, and table_evictions stays as it was. Controls:
// word 1 or word 0 folded into table_evictions; a value reset at the
// restart, which Follows refuses.
func TestCountsFirstSight(t *testing.T) {
	counts := func(ev, def uint64) pipe3.Record {
		r := pipe3.Record{Kind: pipe3.KindL2Counts}
		r.W[pipe3.CEvictions], r.W[pipe3.CDeferred] = ev, def
		return r
	}
	p, _ := pipeRun(t, []pipe3.Record{counts(5, 7), counts(6, 9)})
	hb := func(seq string) *netobs.Heartbeat {
		h := &netobs.Heartbeat{RunID: fxRun, Seq: seq}
		h.Counters.TableEvictions = 3
		p.Counts.Apply(h)
		return h
	}
	h1 := hb("1")
	if *h1.Agent.FirstSightEvictions != 6 || *h1.Counters.FirstSightsDeferred != 9 || h1.Counters.TableEvictions != 3 {
		t.Fatalf("evictions %d deferred %d table_evictions %d, want 6, 9 and 3", *h1.Agent.FirstSightEvictions, *h1.Counters.FirstSightsDeferred, h1.Counters.TableEvictions)
	}
	p.Counts.Restart()
	if _, err := p.Take(counts(1, 2)); err != nil {
		t.Fatal(err)
	}
	h2 := hb("2")
	if *h2.Agent.FirstSightEvictions != 7 || *h2.Counters.FirstSightsDeferred != 11 {
		t.Fatalf("after the restart: evictions %d deferred %d, want 7 and 11", *h2.Agent.FirstSightEvictions, *h2.Counters.FirstSightsDeferred)
	}
	if err := h2.Follows(h1); err != nil {
		t.Fatalf("Follows: %v", err)
	}
}
