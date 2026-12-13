package frames

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe1"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// Test doubles and builders. Every test here runs on any OS, on a test
// clock; evidence class: desk.

// engineLog is the engine's pipe: the pcap stream written, or a pipe with
// no room while full is set.
type engineLog struct {
	b    []byte
	full bool
}

func (e *engineLog) Write(rec []byte) (bool, error) {
	if e.full {
		return false, nil
	}
	e.b = append(e.b, rec...)
	return true, nil
}

// pcapRec is one record of the engine's stream.
type pcapRec struct {
	ns   uint64 // in microseconds, as written, times 1000
	orig uint32
	data []byte
	read int64 // the rig's engine: the clock, Unix ns, when it read the record
}

func (e *engineLog) records(t *testing.T) []pcapRec {
	t.Helper()
	b := e.b
	if len(b) < pcapHeaderLen || !bytes.Equal(b[:pcapHeaderLen], pcapHeader()) {
		t.Fatalf("no pcap header")
	}
	var out []pcapRec
	le := binary.LittleEndian
	for b = b[pcapHeaderLen:]; len(b) > 0; {
		incl := int(le.Uint32(b[8:]))
		out = append(out, pcapRec{ns: uint64(le.Uint32(b))*1e9 + uint64(le.Uint32(b[4:]))*1e3,
			orig: le.Uint32(b[12:]), data: b[16 : 16+incl]})
		b = b[16+incl:]
	}
	return out
}

// agentLog is the agent's pipe, read back with pipe3's decoder and its
// stream rules, so every test also checks what the stage writes there.
type agentLog struct{ b []byte }

func (a *agentLog) Write(b []byte) error { a.b = append(a.b, b...); return nil }

// last returns the last stage record and each slot's last interface
// record.
func (a *agentLog) last(t *testing.T) (pipe3.Record, map[uint8]pipe3.Record) {
	t.Helper()
	var s pipe3.Stream
	if err := s.Start(a.b); err != nil {
		t.Fatalf("pipe 3: %v", err)
	}
	var st pipe3.Record
	in := map[uint8]pipe3.Record{}
	for b := a.b[pipe3.StartLen:]; len(b) > 0; b = b[pipe3.RecordLen:] {
		r, err := pipe3.Decode(b)
		if err != nil {
			t.Fatalf("pipe 3: %v", err)
		}
		if err := s.Add(r); err != nil {
			t.Fatalf("pipe 3 stream: %v", err)
		}
		switch r.Kind {
		case pipe3.KindStage:
			st = r
		case pipe3.KindInterface:
			in[r.Slot] = r
		}
	}
	return st, in
}

// clock is the test clock.
type clock struct{ t time.Time }

func (c *clock) now() time.Time                { return c.t }
func (c *clock) add(d time.Duration) time.Time { c.t = c.t.Add(d); return c.t }

var t0 = time.Unix(1_762_563_600, 0)

func newTestStage(t *testing.T, cfg Config) (*Stage, *engineLog, *agentLog, *clock) {
	t.Helper()
	if cfg.PRPWindowMS == 0 {
		cfg.PRPWindowMS = DefaultPRPWindow
	}
	if cfg.PRPEntries == 0 {
		cfg.PRPEntries = DefaultPRPEntries
	}
	if cfg.Slots == nil {
		cfg.Slots = []Slot{{1, "a"}}
	}
	e, a, c := &engineLog{}, &agentLog{}, &clock{t0}
	s, err := NewStage(cfg, c.now, e, a)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Begin(); err != nil {
		t.Fatal(err)
	}
	return s, e, a, c
}

// p1 builds pipe 1's octets.
type p1 struct {
	slot uint8
	b    []byte
	recv uint64 // the holder's Received so far
}

func newP1(slot uint8) *p1 {
	p := &p1{slot: slot}
	st := pipe1.Record{Kind: pipe1.KindStart, Version: pipe1.Version, Slot: slot, MaxCap: pipe1.MaxCapLen}
	p.b = make([]byte, pipe1.StartLen)
	st.Encode(p.b)
	return p
}

func (p *p1) rec(r pipe1.Record) []byte {
	buf := make([]byte, pipe1.MaxRecord)
	n, err := r.Encode(buf)
	if err != nil {
		panic(err)
	}
	p.b = append(p.b, buf[:n]...)
	return buf[:n]
}

// frame appends a frame with its time, untagged unless vlan is set.
func (p *p1) frame(ns int64, data []byte, vlan ...uint16) []byte {
	p.recv++
	r := pipe1.Record{Kind: pipe1.KindFrame, Slot: p.slot, OrigLen: uint32(len(data)), CapLen: uint32(len(data)),
		TimeNS: uint64(ns), Data: data[:min(len(data), pipe1.MaxFirstChunk)]}
	if len(vlan) > 0 {
		r.Flags, r.VLANTCI = pipe1.FlagVLAN, vlan[0]
	}
	start := len(p.b)
	p.rec(r)
	for off := pipe1.MaxFirstChunk; off < len(data); off += pipe1.MaxContChunk {
		c := data[off:min(len(data), off+pipe1.MaxContChunk)]
		p.rec(pipe1.Record{Kind: pipe1.KindCont, Offset: uint32(off), Data: c})
	}
	return p.b[start:]
}

func (p *p1) counters() []byte {
	return p.rec(pipe1.Record{Kind: pipe1.KindCounters, Slot: p.slot, Received: p.recv})
}

// take returns the octets built since the last take.
func (p *p1) take() []byte {
	b := p.b
	p.b = nil
	return b
}

func mustRead(t *testing.T, s *Stage, slot uint8, b []byte) {
	t.Helper()
	if err := s.Read(slot, b); err != nil {
		t.Fatalf("Read: %v", err)
	}
}

// ether builds an untagged frame.
func ether(dst, src byte, ethertype uint16, payload []byte) []byte {
	f := []byte{2, 0, 0, 0, 0, dst, 2, 0, 0, 0, 0, src, byte(ethertype >> 8), byte(ethertype)}
	return append(f, payload...)
}

// tagged inserts an 802.1Q tag with this VID and PCP after the MACs.
func tagged(f []byte, vid, pcp uint16) []byte {
	tci := pcp<<13 | vid
	out := append([]byte{}, f[:12]...)
	out = append(out, 0x81, 0x00, byte(tci>>8), byte(tci))
	return append(out, f[12:]...)
}

// withRCT appends an RCT, as GT-PCAP's prp.py writes it.
func withRCT(f []byte, seq uint16, lan uint8) []byte {
	hdr, _, _ := headerLen(f)
	lsdu := len(f) - hdr + rctLen
	return append(bytes.Clone(f), byte(seq>>8), byte(seq), lan<<4|byte(lsdu>>8), byte(lsdu), 0x88, 0xfb)
}

// payload is n octets of an IPv4-looking payload.
func payload(n int, fill byte) []byte { return bytes.Repeat([]byte{fill}, n) }
