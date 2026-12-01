package pipe1

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

// The golden records, written by hand from the layout in the package
// comment, not from Encode. Evidence class: desk; the tests run on any OS.
var golden = []struct {
	name string
	hex  string
	rec  Record
}{
	{"start", "4f5453454350310a" + "0100" + "02" + "00" + "00060000",
		Record{Kind: KindStart, Version: 1, Slot: 2, MaxCap: 0x600}},
	{"frame", "01030302" + "06000000" + "06000000" + "0a20" + "0081" + "0807060504030201" + "0600" + "0000" + "aabbccddeeff",
		Record{Kind: KindFrame, PktType: 3, Flags: FlagVLAN | FlagTPID, Slot: 2, OrigLen: 6, CapLen: 6,
			VLANTCI: 0x200a, VLANTPID: 0x8100, TimeNS: 0x0102030405060708, Data: unhex("aabbccddeeff")}},
	{"frame-untagged", "01000002" + "05000000" + "03000000" + "0000" + "0000" + "0100000000000000" + "0300" + "0000" + "010203",
		Record{Kind: KindFrame, Slot: 2, OrigLen: 5, CapLen: 3, TimeNS: 1, Data: unhex("010203")}},
	{"cont", "02000000" + "e40f0000" + "0200" + "0000" + "0102",
		Record{Kind: KindCont, Offset: 4068, Data: unhex("0102")}},
	{"counters", "0302000000000000" + "0500000000000000" + "0100000000000000" + "0200000000000000" + "0300000000000000" + "0001000000000000",
		Record{Kind: KindCounters, Slot: 2, Received: 5, DropsHolder: 1, FramesOverlong: 2, FramesOutgoing: 3, DropsDriver: 0x100}},
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func eq(a, b Record) bool {
	return a.scalars() == b.scalars() && bytes.Equal(a.Data, b.Data)
}

// TestGolden: each record encodes to its golden octets and decodes back.
// Control: a layout change (a field moved or widened) changes the octets.
// Encode writes into a buffer of 0xFF, as the holder reuses one buffer for
// its start, counters and continuation records, so a reserved octet Encode
// does not clear shows (D6's N1 on #865).
func TestGolden(t *testing.T) {
	for _, g := range golden {
		want := unhex(g.hex)
		buf := bytes.Repeat([]byte{0xff}, MaxRecord)
		r := g.rec
		n, err := r.Encode(buf)
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Errorf("%s: Encode = %x, %v; want %x", g.name, buf[:n], err, want)
		}
		var got Record
		if g.rec.Kind == KindStart {
			got, err = DecodeStart(want)
			n = StartLen
		} else {
			got, n, err = Decode(want)
		}
		if err != nil || n != len(want) || !eq(got, g.rec) {
			t.Errorf("%s: Decode = %+v, %d, %v; want %+v", g.name, got, n, err, g.rec)
		}
	}
}

// TestLargeFrame: a frame longer than one record is a frame record with
// MaxFirstChunk octets and continuations, each record within MaxRecord.
func TestLargeFrame(t *testing.T) {
	frame := bytes.Repeat([]byte{0xa5}, 9018)
	buf := make([]byte, MaxRecord)
	var stream []byte
	first := Record{Kind: KindFrame, OrigLen: 9018, CapLen: 9018, Data: frame[:MaxFirstChunk]}
	n, err := first.Encode(buf)
	if err != nil || n != MaxRecord {
		t.Fatalf("first: %d, %v", n, err)
	}
	stream = append(stream, buf[:n]...)
	for off := MaxFirstChunk; off < len(frame); {
		c := min(len(frame)-off, MaxContChunk)
		r := Record{Kind: KindCont, Offset: uint32(off), Data: frame[off : off+c]}
		n, err := r.Encode(buf)
		if err != nil || n > MaxRecord {
			t.Fatalf("cont at %d: %d, %v", off, n, err)
		}
		stream = append(stream, buf[:n]...)
		off += c
	}
	var got []byte
	for len(stream) > 0 {
		r, n, err := Decode(stream)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, r.Data...)
		stream = stream[n:]
	}
	if !bytes.Equal(got, frame) {
		t.Fatalf("reassembled %d octets, want the frame's %d", len(got), len(frame))
	}
	// Control: the first record of a large frame must carry MaxFirstChunk.
	short := Record{Kind: KindFrame, OrigLen: 9018, CapLen: 9018, Data: frame[:MaxFirstChunk-1]}
	if _, err := short.Encode(buf); !errors.Is(err, ErrField) {
		t.Fatalf("a first chunk one short: %v, want ErrField", err)
	}
}

// TestRefusals: each rule refuses its mutation of a golden record, and
// the golden record itself (the control) is accepted.
// refusal is one refused record and the error that refuses it.
type refusal struct {
	name string
	b    []byte
	want error
}

// goldenSet returns the golden records by name, and a function that
// copies one with octets set at an offset.
func goldenSet() (map[string][]byte, func(string, int, ...byte) []byte) {
	g := map[string][]byte{}
	for _, x := range golden {
		g[x.name] = unhex(x.hex)
	}
	return g, func(name string, at int, v ...byte) []byte {
		b := bytes.Clone(g[name])
		copy(b[at:], v)
		return b
	}
}

// recordRefusals are Decode's refusals; startRefusals DecodeStart's. Both
// are TestRefusals' cases and the fuzz targets' seeds, so each refusal
// site is reached by a seed, not by what a campaign happens to keep
// (D6's R1 on #884).
func recordRefusals() []refusal {
	g, set := goldenSet()
	cases := []refusal{
		{"unknown kind", set("counters", 0, 4), ErrKind},
		{"kind 0", set("counters", 0, 0), ErrKind},
		{"start record mid-stream", g["start"], ErrKind},
		{"frame reserved", set("frame", 26, 1), ErrReserved},
		{"frame caplen 0", set("frame", 8, 0, 0, 0, 0), ErrField},
		{"frame caplen over origlen", set("frame", 4, 5), ErrField},
		{"frame chunk not caplen", set("frame", 8, 7), ErrField},
		{"frame chunk past MaxRecord", set("frame", 24, 0xe5, 0x0f), ErrField}, // 4,069 + 28
		{"frame pkttype 8", set("frame", 1, 8), ErrField},
		{"frame unknown flag", set("frame", 2, 7), ErrField},
		{"frame tpid without vlan", set("frame-untagged", 2, FlagTPID), ErrField},
		{"frame tci without vlan", set("frame-untagged", 12, 1), ErrField},
		{"frame tpid without its flag", set("frame", 2, FlagVLAN), ErrField},
		{"frame caplen over MaxCapLen", maxFrame(MaxCapLen + 1), ErrField},
		{"cont chunk past MaxRecord", set("cont", 8, 0xf5, 0x0f), ErrField}, // 4,085 + 12
		{"cont reserved", set("cont", 1, 1), ErrReserved},
		{"cont offset below first chunk", set("cont", 4, 0xe3), ErrField},
		{"cont empty", set("cont", 8, 0, 0)[:ContHeaderLen], ErrField},
		{"cont past MaxCapLen", set("cont", 4, 0xff, 0xff, 0, 0), ErrField},
		{"cont offset 0xFFFFFFFF, which wraps", set("cont", 4, 0xff, 0xff, 0xff, 0xff), ErrField},
		{"cont offset that wraps with its chunk", set("cont", 4, 0xfe, 0xff, 0xff, 0xff), ErrField},
		{"counters reserved", set("counters", 7, 1), ErrReserved},
		{"short frame header", g["frame"][:FrameHeaderLen-1], ErrShort},
		{"short frame data", g["frame"][:len(g["frame"])-1], ErrShort},
		{"short counters", g["counters"][:CountersLen-1], ErrShort},
		{"empty", nil, ErrShort},
	}
	// Each reserved octet set in turn, one at a time.
	for name, at := range map[string][]int{"frame": {26, 27}, "cont": {1, 2, 3, 10, 11}, "counters": {2, 3, 4, 5, 6, 7}} {
		for _, i := range at {
			cases = append(cases, refusal{fmt.Sprintf("%s reserved octet %d", name, i), set(name, i, 1), ErrReserved})
		}
	}
	return cases
}

func startRefusals() []refusal {
	g, set := goldenSet()
	return []refusal{
		{"magic", set("start", 7, '\r'), ErrMagic},
		{"version 2", set("start", 8, 2), ErrVersion},
		{"reserved", set("start", 11, 1), ErrReserved},
		{"maxcap 0", set("start", 12, 0, 0), ErrField},
		{"maxcap over", set("start", 12, 1, 0, 1, 0), ErrField},
		{"short", g["start"][:StartLen-1], ErrShort},
	}
}

func TestRefusals(t *testing.T) {
	g, _ := goldenSet()
	for _, c := range recordRefusals() {
		if _, _, err := Decode(c.b); err != c.want {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	for _, name := range []string{"frame", "frame-untagged", "cont", "counters"} {
		if _, _, err := Decode(g[name]); err != nil {
			t.Errorf("control %s: %v", name, err)
		}
	}
	for _, c := range startRefusals() {
		if _, err := DecodeStart(c.b); err != c.want {
			t.Errorf("start %s: %v, want %v", c.name, err, c.want)
		}
	}
}

// maxFrame is a frame record with CapLen and OrigLen capLen and a first
// chunk of MaxFirstChunk octets, so only check's MaxCapLen rule can refuse
// it.
func maxFrame(capLen uint32) []byte {
	b := make([]byte, MaxRecord)
	b[0] = byte(KindFrame)
	le.PutUint32(b[4:], capLen)
	le.PutUint32(b[8:], capLen)
	le.PutUint16(b[24:], MaxFirstChunk)
	return b
}

// TestAcceptedEdges: each bound of check accepts its edge (D6's N1 on
// #865); TestRefusals holds one past it.
func TestAcceptedEdges(t *testing.T) {
	g := map[string][]byte{}
	for _, x := range golden {
		g[x.name] = unhex(x.hex)
	}
	set := func(name string, at int, v ...byte) []byte {
		b := bytes.Clone(g[name])
		copy(b[at:], v)
		return b
	}
	for name, b := range map[string][]byte{
		"frame CapLen MaxCapLen":       maxFrame(MaxCapLen),
		"frame PktType 7":              set("frame", 1, 7),
		"cont ending at MaxCapLen":     set("cont", 4, 0xfe, 0xff, 0, 0), // 65,534 + 2
		"cont chunk MaxContChunk":      append(set("cont", 8, 0xf4, 0x0f)[:ContHeaderLen], make([]byte, MaxContChunk)...),
		"counters every value nonzero": g["counters"],
	} {
		r, n, err := Decode(b)
		if err != nil || n != len(b) {
			t.Errorf("%s: %d, %v", name, n, err)
			continue
		}
		out := make([]byte, MaxRecord)
		if m, err := r.Encode(out); err != nil || !bytes.Equal(out[:m], b) {
			t.Errorf("%s: re-encodes as %x, %v", name, out[:m], err)
		}
	}
	if _, err := DecodeStart(set("start", 12, 0, 0, 1, 0)); err != nil {
		t.Errorf("start MaxCap MaxCapLen: %v", err)
	}
}

// TestEncodeRefusesOtherKindsFields: a field of another kind set on a
// record is refused, so no writer can encode what a reader refuses.
func TestEncodeRefusesOtherKindsFields(t *testing.T) {
	buf := make([]byte, MaxRecord)
	for _, r := range []Record{
		{Kind: KindCounters, Slot: 1, TimeNS: 1},
		{Kind: KindStart, Version: 1, MaxCap: 1, Received: 1},
		{Kind: KindCont, Offset: MaxFirstChunk, Data: []byte{1}, Slot: 1},
		{Kind: KindCont, Offset: 0xFFFFFFFF, Data: []byte{1}},
		{Kind: KindCont, Offset: 0xFFFFFFFF - 1, Data: []byte{1, 2, 3}},
		{Kind: KindFrame, CapLen: 1, OrigLen: 1, Data: []byte{1}, MaxCap: 1},
		{Kind: 9},
	} {
		if _, err := r.Encode(buf); err == nil {
			t.Errorf("%+v encoded", r)
		}
	}
	ok := Record{Kind: KindFrame, CapLen: 1, OrigLen: 1, Data: []byte{1}}
	if _, err := ok.Encode(buf); err != nil {
		t.Errorf("control: %v", err)
	}
	if _, err := ok.Encode(buf[:FrameHeaderLen]); err != ErrSpace {
		t.Errorf("small buffer: %v", err)
	}
}

// TestImportsOnlyBinary: the package imports encoding/binary and nothing
// else (D3's answer 3 on #841).
func TestImportsOnlyBinary(t *testing.T) {
	b, err := os.ReadFile("pipe1.go")
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(b), "\r\n", "\n")
	i := strings.Index(src, "\nimport ")
	if i < 0 {
		t.Fatal("no import")
	}
	line := src[i+1 : i+1+strings.Index(src[i+1:], "\n")]
	if line != `import "encoding/binary"` || strings.Count(src, "\nimport") != 1 {
		t.Fatalf("imports: %q", line)
	}
}

// FuzzDecode: Decode never panics, and a record it accepts encodes back to
// exactly the octets it read.
func FuzzDecode(f *testing.F) {
	for _, g := range golden {
		f.Add(unhex(g.hex))
	}
	big := make([]byte, MaxRecord)
	r := Record{Kind: KindFrame, CapLen: 9000, OrigLen: 9000, Data: bytes.Repeat([]byte{1}, MaxFirstChunk)}
	n, _ := r.Encode(big)
	f.Add(big[:n])
	// A continuation whose length passes MaxRecord, which a 30 s run did
	// not reach (the coverage condition on pipe1.go; D3's B2 on #884).
	f.Add([]byte{byte(KindCont), 0, 0, 0, 0xe4, 0x0f, 0, 0, 0xff, 0xff, 0, 0})
	for _, c := range append(recordRefusals(), startRefusals()...) {
		f.Add(c.b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := DecodeStart(b); err == nil {
			out := make([]byte, StartLen)
			if n, err := r.Encode(out); err != nil || !bytes.Equal(out[:n], b[:StartLen]) {
				t.Fatalf("start %x re-encodes as %x, %v", b[:StartLen], out[:n], err)
			}
		}
		r, n, err := Decode(b)
		if err != nil {
			return
		}
		if n > MaxRecord || n > len(b) {
			t.Fatalf("length %d", n)
		}
		out := make([]byte, MaxRecord)
		m, err := r.Encode(out)
		if err != nil || !bytes.Equal(out[:m], b[:n]) {
			t.Fatalf("%x re-encodes as %x, %v", b[:n], out[:m], err)
		}
	})
}

// TestAssembler: D3's N12 on #865. Each bound is tested at its edge and
// one past it, so an off-by-one in either direction fails.
func TestAssembler(t *testing.T) {
	start := Record{Kind: KindStart, Version: Version, Slot: 1, MaxCap: 9022}
	frame := func(capLen int) Record {
		return Record{Kind: KindFrame, Slot: 1, OrigLen: uint32(capLen), CapLen: uint32(capLen),
			Data: bytes.Repeat([]byte{7}, min(capLen, MaxFirstChunk))}
	}
	cont := func(off, n int) Record {
		return Record{Kind: KindCont, Offset: uint32(off), Data: bytes.Repeat([]byte{9}, n)}
	}
	counters := Record{Kind: KindCounters, Slot: 1, Received: 1}

	t.Run("whole frames", func(t *testing.T) {
		a := NewAssembler(start)
		if f, done, err := a.Add(frame(60)); err != nil || !done || len(f.Data) != 60 {
			t.Fatalf("small frame: %d, %v, %v", len(f.Data), done, err)
		}
		if _, done, err := a.Add(frame(9022)); err != nil || done {
			t.Fatalf("large frame's first record: %v, %v", done, err)
		}
		if _, done, err := a.Add(cont(MaxFirstChunk, MaxContChunk)); err != nil || done {
			t.Fatalf("second: %v, %v", done, err)
		}
		f, done, err := a.Add(cont(MaxFirstChunk+MaxContChunk, 9022-MaxFirstChunk-MaxContChunk))
		if err != nil || !done || len(f.Data) != 9022 || f.Data[0] != 7 || f.Data[9021] != 9 {
			t.Fatalf("last: %d, %v, %v", len(f.Data), done, err)
		}
	})
	t.Run("declared above MaxCap", func(t *testing.T) {
		a := NewAssembler(start)
		if _, _, err := a.Add(frame(9023)); err != ErrField {
			t.Fatalf("CapLen MaxCap+1: %v, want ErrField", err)
		}
		if _, _, err := a.Add(frame(9022)); err != nil {
			t.Fatalf("control, CapLen MaxCap: %v", err)
		}
	})
	t.Run("continuation past CapLen", func(t *testing.T) {
		a := NewAssembler(start)
		a.Add(frame(MaxFirstChunk + 2))
		if _, _, err := a.Add(cont(MaxFirstChunk, 3)); err != ErrField {
			t.Fatalf("one octet past: %v, want ErrField", err)
		}
		a = NewAssembler(start)
		a.Add(frame(MaxFirstChunk + 2))
		if f, done, err := a.Add(cont(MaxFirstChunk, 2)); err != nil || !done || len(f.Data) != MaxFirstChunk+2 {
			t.Fatalf("control, exact: %v, %v", done, err)
		}
	})
	t.Run("continuation out of place", func(t *testing.T) {
		a := NewAssembler(start)
		if _, _, err := a.Add(cont(MaxFirstChunk, 2)); err != ErrField {
			t.Fatalf("with no frame: %v", err)
		}
		a.Add(frame(9022))
		if _, _, err := a.Add(cont(MaxFirstChunk+1, 2)); err != ErrField {
			t.Fatalf("at the wrong offset: %v", err)
		}
		a.Add(frame(60))
		if _, _, err := a.Add(cont(MaxFirstChunk, 2)); err != ErrField {
			t.Fatalf("after a complete frame: %v", err)
		}
	})
	t.Run("a record while continuations are owed", func(t *testing.T) {
		a := NewAssembler(start)
		a.Add(frame(9022))
		if f, done, err := a.Add(frame(60)); err != nil || !done || len(f.Data) != 60 || a.Discarded != 1 {
			t.Fatalf("frame: %v, %v, discarded %d", done, err, a.Discarded)
		}
		a.Add(frame(9022))
		if r, done, err := a.Add(counters); err != nil || !done || r.Kind != KindCounters || a.Discarded != 2 {
			t.Fatalf("counters: %v, %v, discarded %d", done, err, a.Discarded)
		}
		if _, _, err := a.Add(cont(MaxFirstChunk, 2)); err != ErrField {
			t.Fatalf("the discarded frame's continuation: %v", err)
		}
		if a.Discarded != 2 {
			t.Fatalf("control: a complete frame discarded (%d)", a.Discarded)
		}
	})
	t.Run("slot", func(t *testing.T) {
		a := NewAssembler(start)
		f := frame(60)
		f.Slot = 2
		if _, _, err := a.Add(f); err != ErrField {
			t.Fatalf("frame of slot 2: %v", err)
		}
		c := counters
		c.Slot = 2
		if _, _, err := a.Add(c); err != ErrField {
			t.Fatalf("counters of slot 2: %v", err)
		}
	})
}

// FuzzStream: a stream read as the frame stage reads it (a start record,
// then Decode and Assembler.Add until an error) never panics, and every
// frame it yields is exactly its declared CapLen, within MaxCap.
func FuzzStream(f *testing.F) {
	var seed []byte
	for _, g := range golden {
		seed = append(seed, unhex(g.hex)...)
	}
	f.Add(seed)
	// The Assembler's refusals, as seeds (D6's R1 on #884): each record
	// refusal after a good start record; a frame and a counters record of
	// another slot; a continuation with no frame, at the wrong offset, and
	// past its frame.
	g, set := goldenSet()
	for _, c := range recordRefusals() {
		f.Add(append(bytes.Clone(g["start"]), c.b...))
	}
	for _, c := range startRefusals() {
		f.Add(c.b)
	}
	st := g["start"]
	f.Add(append(bytes.Clone(st), set("frame", 3, g["start"][10]+1)...))
	f.Add(append(bytes.Clone(st), set("counters", 1, g["start"][10]+1)...))
	f.Add(append(bytes.Clone(st), g["cont"]...))
	f.Fuzz(func(t *testing.T, b []byte) {
		start, err := DecodeStart(b)
		if err != nil {
			return
		}
		a := NewAssembler(start)
		for b = b[StartLen:]; ; {
			r, n, err := Decode(b)
			if err != nil {
				return
			}
			b = b[n:]
			out, done, err := a.Add(r)
			if err != nil {
				return
			}
			if done && out.Kind == KindFrame && (uint32(len(out.Data)) != out.CapLen || out.CapLen > start.MaxCap) {
				t.Fatalf("a frame of %d octets declared %d, MaxCap %d", len(out.Data), out.CapLen, start.MaxCap)
			}
		}
	})
}
