package pipe3

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

// The golden records, written by hand from the layout in the package
// comment, not from Encode. Evidence class: desk; the tests run on any OS.
func word(v uint64) string {
	b := make([]byte, 8)
	le.PutUint64(b, v)
	return hex.EncodeToString(b)
}

func words(vs ...uint64) string {
	s := ""
	for i := range Words {
		v := uint64(0)
		if i < len(vs) {
			v = vs[i]
		}
		s += word(v)
	}
	return s
}

var golden = []struct {
	name string
	hex  string
	rec  Record
}{
	{"stage", "01" + "00" + "00" + "0000000000" + words(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 3, 0x0102030405060708),
		Record{Kind: KindStage, W: [Words]uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 3, 0x0102030405060708}}},
	{"interface", "02" + "07" + "01" + "0000000000" + words(11, 12, 13, 14, 15, 16, 17),
		Record{Kind: KindInterface, Slot: 7, Flags: FlagHolder, W: [Words]uint64{11, 12, 13, 14, 15, 16, 17}}},
	{"interface-no-holder", "02" + "00" + "00" + "0000000000" + words(5, 300),
		Record{Kind: KindInterface, W: [Words]uint64{5, 300}}},
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// TestGolden: each record encodes to its golden octets and decodes back,
// written into a buffer of 0xFF so a reserved octet Encode does not clear
// shows. Control: a layout change (a word moved) changes the octets.
func TestGolden(t *testing.T) {
	start := unhex("4f5453454350330a" + "0100" + "000000000000")
	buf := bytes.Repeat([]byte{0xff}, RecordLen)
	if n, err := EncodeStart(buf); err != nil || !bytes.Equal(buf[:n], start) {
		t.Errorf("EncodeStart = %x, %v; want %x", buf[:n], err, start)
	}
	if err := DecodeStart(start); err != nil {
		t.Errorf("DecodeStart: %v", err)
	}
	for _, g := range golden {
		want := unhex(g.hex)
		if len(want) != RecordLen {
			t.Fatalf("%s: golden of %d octets", g.name, len(want))
		}
		buf := bytes.Repeat([]byte{0xff}, RecordLen)
		r := g.rec
		n, err := r.Encode(buf)
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Errorf("%s: Encode = %x, %v; want %x", g.name, buf[:n], err, want)
		}
		got, err := Decode(want)
		if err != nil || got != g.rec {
			t.Errorf("%s: Decode = %+v, %v; want %+v", g.name, got, err, g.rec)
		}
	}
}

// TestRefusals: every rule, each with an accepted twin one step away.
// refusal is one refused octet string and the error that refuses it.
type refusal struct {
	name string
	b    []byte
	want error
}

func set(b []byte, i int, v byte) []byte { c := bytes.Clone(b); c[i] = v; return c }

var startGood = unhex("4f5453454350330a" + "0100" + "000000000000")

// startRefusals are DecodeStart's refusals and recordRefusals Decode's.
// Both are TestRefusals' cases and FuzzDecode's seeds, so each refusal
// site is reached by a seed (D6's R1 on #884).
func startRefusals() []refusal {
	return []refusal{
		{"start short", startGood[:StartLen-1], ErrShort},
		{"start magic", set(startGood, 6, '1'), ErrMagic},
		{"start version 2", set(startGood, 8, 2), ErrVersion},
		{"start version 0", set(startGood, 8, 0), ErrVersion},
		{"start reserved 10", set(startGood, 10, 1), ErrReserved},
		{"start reserved 15", set(startGood, 15, 1), ErrReserved},
	}
}

func recordRefusals() []refusal {
	good := unhex(golden[0].hex)
	iface := unhex(golden[1].hex)
	noHolder := unhex(golden[2].hex)
	return []refusal{
		{"short", good[:RecordLen-1], ErrShort},
		{"kind 0", set(good, 0, 0), ErrKind},
		{"kind 3", set(good, 0, 3), ErrKind},
		{"kind O (a start record)", set(good, 0, 'O'), ErrKind},
		{"reserved octet 3", set(good, 3, 1), ErrReserved},
		{"reserved octet 7", set(good, 7, 1), ErrReserved},
		{"stage slot", set(good, 1, 1), ErrField},
		{"stage flags", set(good, 2, 1), ErrField},
		{"stage LANsSeen bit 2", set(good, 8+8*SLANsSeen, 4), ErrField},
		{"stage reserved word 13", set(good, 8+8*stageWords, 1), ErrReserved},
		{"stage reserved word 14", set(good, RecordLen-1, 1), ErrReserved},
		{"interface flag 2", set(iface, 2, 3), ErrField},
		{"interface reserved word 7", set(iface, 8+8*interfaceWords, 1), ErrReserved},
		{"interface Received without the flag", set(noHolder, 8+8*IReceived, 1), ErrField},
		{"interface DropsDriver without the flag", set(noHolder, 8+8*IDropsDriver, 1), ErrField},
	}
}

func TestRefusals(t *testing.T) {
	for _, c := range startRefusals() {
		if err := DecodeStart(c.b); err != c.want {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	for _, c := range recordRefusals() {
		if _, err := Decode(c.b); err != c.want {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	good := unhex(golden[0].hex)
	iface := unhex(golden[1].hex)
	noHolder := unhex(golden[2].hex)
	// The accepted twins: the last used word of each kind, and LANsSeen at
	// both bits.
	for name, b := range map[string][]byte{
		"stage LastFrameNS":      set(good, 8+8*SLastFrameNS+7, 9),
		"stage LANsSeen 3":       set(good, 8+8*SLANsSeen, 3),
		"interface DropsDriver":  set(iface, 8+8*IDropsDriver+7, 9),
		"interface packets only": set(noHolder, 8+8*IBytes, 9),
	} {
		if _, err := Decode(b); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestStream: each word is a run total that never falls, by kind and slot;
// LANsSeen keeps its bits, and FlagHolder stays set.
func TestStream(t *testing.T) {
	st := Record{Kind: KindStage, W: [Words]uint64{5, 5, 5, 5, 5, 5, 5, 5, 5, 5, LANA, 5}}
	in := Record{Kind: KindInterface, Slot: 1, Flags: FlagHolder, W: [Words]uint64{5, 5, 5, 5, 5, 5, 5}}
	for i := range SLANsSeen + 2 {
		if i == SLANsSeen {
			continue
		}
		s := started()
		s.Add(st)
		r := st
		r.W[i]--
		if err := s.Add(r); err != ErrFalls {
			t.Errorf("stage word %d fell by one: %v", i, err)
		}
		r.W[i] += 1
		if err := s.Add(r); err != nil {
			t.Errorf("control, stage word %d equal: %v", i, err)
		}
	}
	for i := range interfaceWords {
		s := started()
		s.Add(in)
		r := in
		r.W[i]--
		if err := s.Add(r); err != ErrFalls {
			t.Errorf("interface word %d fell by one: %v", i, err)
		}
		other := r
		other.Slot = 2
		if err := s.Add(other); err != nil {
			t.Errorf("control, another slot is its own run: %v", err)
		}
	}
	s := started()
	s.Add(st)
	r := st
	r.W[SLANsSeen] = LANB
	if err := s.Add(r); err != ErrFalls {
		t.Errorf("LANsSeen lost A: %v", err)
	}
	r.W[SLANsSeen] = LANA | LANB
	if err := s.Add(r); err != nil {
		t.Errorf("control, LANsSeen gains B: %v", err)
	}
	s.Add(in)
	r = in
	r.Flags = 0
	r.W = [Words]uint64{6, 6}
	if err := s.Add(r); err != ErrFalls {
		t.Errorf("FlagHolder lost: %v", err)
	}
}

// started is a Stream after its start record.
func started() *Stream {
	var s Stream
	b := make([]byte, StartLen)
	EncodeStart(b)
	if s.Start(b) != nil {
		panic("start record")
	}
	return &s
}

// TestStreamStart: D3's N6 and D6's N9 on #884. Stream refuses a record
// before its start record with ErrStart, and a start record that
// DecodeStart refuses; control: the same record after Start is taken.
func TestStreamStart(t *testing.T) {
	r := Record{Kind: KindStage}
	var s Stream
	if err := s.Add(r); err != ErrStart {
		t.Errorf("a record before the start record: %v, want ErrStart", err)
	}
	if err := s.Start(make([]byte, StartLen)); err != ErrMagic {
		t.Errorf("a start record of zeros: %v, want ErrMagic", err)
	}
	if err := s.Add(r); err != ErrStart {
		t.Errorf("a record after a refused start record: %v, want ErrStart", err)
	}
	if err := started().Add(r); err != nil {
		t.Errorf("control, the record after Start: %v", err)
	}
}

// TestImportsOnlyBinary: the format package imports encoding/binary only.
func TestImportsOnlyBinary(t *testing.T) {
	b, err := os.ReadFile("pipe3.go")
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(b), "\r\n", "\n")
	if strings.Count(src, "\nimport") != 1 || !strings.Contains(src, "\nimport \"encoding/binary\"\n") {
		t.Fatal("pipe3.go imports more than encoding/binary")
	}
}

// FuzzDecode, the decoder's fuzz target (AP-30; the agent will read this
// pipe with it): Decode and Stream never panic, and a record Decode
// accepts encodes back to exactly the octets it read. Its coverage
// condition (d4-sensor-holder-replay.yml) is that every refusal site of
// pipe3.go is reached.
func FuzzDecode(f *testing.F) {
	start := unhex("4f5453454350330a" + "0100" + "000000000000")
	f.Add(start)
	var all []byte
	for _, g := range golden {
		f.Add(unhex(g.hex))
		all = append(all, unhex(g.hex)...)
	}
	f.Add(append(bytes.Clone(start), all...))
	// Seeds for the three stream rules a mutation seldom reaches: LANsSeen
	// losing a bit while its value rises, FlagHolder lost on a slot whose
	// holder counts are 0, and a count that falls (which run
	// 46653686010's three minutes did not reach).
	enc := func(rs ...Record) []byte {
		b := bytes.Clone(start)
		for _, r := range rs {
			out := make([]byte, RecordLen)
			r.Encode(out)
			b = append(b, out...)
		}
		return b
	}
	f.Add(enc(Record{Kind: KindStage, W: [Words]uint64{SLANsSeen: LANA}}, Record{Kind: KindStage, W: [Words]uint64{SLANsSeen: LANB}}))
	f.Add(enc(Record{Kind: KindInterface, Flags: FlagHolder}, Record{Kind: KindInterface}))
	f.Add(enc(Record{Kind: KindStage, W: [Words]uint64{SPackets: 5}}, Record{Kind: KindStage, W: [Words]uint64{SPackets: 4}}))
	for _, c := range startRefusals() {
		f.Add(c.b)
	}
	for _, c := range recordRefusals() {
		f.Add(append(bytes.Clone(start), c.b...))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var s Stream
		if s.Start(b) == nil {
			b = b[StartLen:]
		}
		for len(b) > 0 {
			r, err := Decode(b)
			if err != nil {
				return
			}
			out := make([]byte, RecordLen)
			if n, err := r.Encode(out); err != nil || !bytes.Equal(out[:n], b[:RecordLen]) {
				t.Fatalf("%x re-encodes as %x, %v", b[:RecordLen], out[:n], err)
			}
			if s.Add(r) != nil {
				return
			}
			b = b[RecordLen:]
		}
	})
}
