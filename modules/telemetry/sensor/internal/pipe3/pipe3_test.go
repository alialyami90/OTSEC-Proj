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
	{"stage", "01" + "00" + "00" + "0000000000" + words(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 3, 0x0102030405060708, 12, 13),
		Record{Kind: KindStage, W: [Words]uint64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 3, 0x0102030405060708, 12, 13}}},
	{"interface", "02" + "07" + "01" + "0000000000" + words(11, 12, 13, 14, 15, 16, 17),
		Record{Kind: KindInterface, Slot: 7, Flags: FlagHolder, W: [Words]uint64{11, 12, 13, 14, 15, 16, 17}}},
	{"interface-no-holder", "02" + "00" + "00" + "0000000000" + words(5, 300),
		Record{Kind: KindInterface, W: [Words]uint64{5, 300}}},
	// An IPv4 flow, 192.0.2.10:49152 to 192.0.2.30:23, IPv4-mapped, with
	// an exact password_lines, B′'s flag and a complete digest; and an
	// IPv6 flow flagged incomplete, its content incomplete with no digest.
	{"overlap-v4", "03" + "00" + "06" + "0000000000" + words(1_764_547_200_000_001, 7, 2, 49152<<16|23,
		0, 0x0000ffffc000020a, 0, 0x0000ffffc000021e, 0xe3b0c44298fc1c14, 0x9afbf4c8996fb924, 0x27ae41e4649b934c, 0xa495991b7852b855, 1, 0),
		Record{Kind: KindOverlap, Flags: FlagPasswordLines | FlagFirst, W: [Words]uint64{1_764_547_200_000_001, 7, 2, 49152<<16 | 23,
			0, 0x0000ffffc000020a, 0, 0x0000ffffc000021e, 0xe3b0c44298fc1c14, 0x9afbf4c8996fb924, 0x27ae41e4649b934c, 0xa495991b7852b855, 1, 0}}},
	{"overlap-v6-incomplete", "03" + "00" + "11" + "0000000000" + words(9, 0, 0, 1<<16|65535,
		0x20010db800000000, 0x10, 0x20010db800000000, 0x30, 0, 0, 0, 0, 2, 3),
		Record{Kind: KindOverlap, Flags: FlagIncomplete | FlagContentIncomplete, W: [Words]uint64{9, 0, 0, 1<<16 | 65535,
			0x20010db800000000, 0x10, 0x20010db800000000, 0x30, 0, 0, 0, 0, 2, 3}}},
	// A GOOSE first sight on slot 1, behind one 802.1Q tag (VID 100), on
	// LAN A; and the table's counts.
	{"l2", "04" + "01" + "00" + "0000000000" + words(1_764_547_200_000_000_001, 7, 0x88b8<<48|0x020000000001,
		1<<48|0x010ccd010001, 0x0064<<48|0xffff<<32|0xffff<<16|0xffff, 64<<32|60, 1, 1, 2, 3, 4),
		Record{Kind: KindL2, Slot: 1, W: [Words]uint64{1_764_547_200_000_000_001, 7, 0x88b8<<48 | 0x020000000001,
			1<<48 | 0x010ccd010001, 0x0064<<48 | 0xffff<<32 | 0xffff<<16 | 0xffff, 64<<32 | 60, 1, 1, 2, 3, 4}}},
	{"l2-counts", "05" + "00" + "00" + "0000000000" + words(3, 9),
		Record{Kind: KindL2Counts, W: [Words]uint64{3, 9}}},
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
	start := unhex("4f5453454350330a" + "0300" + "000000000000")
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

var startGood = unhex("4f5453454350330a" + "0300" + "000000000000")

// startRefusals are DecodeStart's refusals and recordRefusals Decode's.
// Both are TestRefusals' cases and FuzzDecode's seeds, so each refusal
// site is reached by a seed (D6's R1 on #884).
func startRefusals() []refusal {
	return []refusal{
		{"start short", startGood[:StartLen-1], ErrShort},
		{"start magic", set(startGood, 6, '1'), ErrMagic},
		{"start version 1 (S3a's)", set(startGood, 8, 1), ErrVersion},
		{"start version 2 (S3b's)", set(startGood, 8, 2), ErrVersion},
		{"start version 4", set(startGood, 8, 4), ErrVersion},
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
		{"kind 6", set(good, 0, 6), ErrKind},
		{"kind O (a start record)", set(good, 0, 'O'), ErrKind},
		{"reserved octet 3", set(good, 3, 1), ErrReserved},
		{"reserved octet 7", set(good, 7, 1), ErrReserved},
		{"stage slot", set(good, 1, 1), ErrField},
		{"stage flags", set(good, 2, 1), ErrField},
		{"stage LANsSeen bit 2", set(good, 8+8*SLANsSeen, 4), ErrField},
		{"stage reserved word 14, its low octet", set(good, 8+8*stageWords, 1), ErrReserved},
		{"stage reserved word 14, its high octet", set(good, RecordLen-1, 1), ErrReserved},
		{"interface flag 2", set(iface, 2, 3), ErrField},
		{"interface reserved word 7", set(iface, 8+8*interfaceWords, 1), ErrReserved},
		{"interface Received without the flag", set(noHolder, 8+8*IReceived, 1), ErrField},
		{"interface DropsDriver without the flag", set(noHolder, 8+8*IDropsDriver, 1), ErrField},
		{"overlap slot", set(ov4, 1, 1), ErrField},
		{"overlap flag 4", set(ov4, 2, 4), ErrField},
		{"overlap incomplete beside password_lines", set(ov4, 2, 3), ErrField},
		{"overlap password_lines without its flag", set(ov6, 8+8*OPasswordLines, 1), ErrField},
		{"overlap start 0", setWord(ov6, OStartUS, 0), ErrField},
		{"overlap start 2^63", setWord(ov6, OStartUS, 1<<63), ErrField},
		{"overlap count 2^63", setWord(ov6, OOverlap, 1<<63), ErrField},
		{"overlap password_lines 2^63", setWord(ov4, OPasswordLines, 1<<63), ErrField},
		{"overlap ports above 32 bits", setWord(ov4, OPorts, 1<<32|49152<<16|23), ErrField},
		{"overlap node port 0", setWord(ov4, OPorts, 23), ErrField},
		{"overlap endpoint port 0", setWord(ov4, OPorts, 49152<<16), ErrField},
		{"overlap node address 0", setWord(ov4, ONodeLo, 0), ErrField},
		{"overlap endpoint address 0", setWord(ov4, OEndpointLo, 0), ErrField},
		{"overlap node ::ffff:0.0.0.0", setWord(setWord(ov4, ONodeHi, 0), ONodeLo, 0xffff<<32), ErrField},
		{"overlap endpoint ::ffff:0.0.0.0", setWord(setWord(ov4, OEndpointHi, 0), OEndpointLo, 0xffff<<32), ErrField},
		{"overlap reserved word 14", set(ov4, 8+8*overlapWords, 1), ErrReserved},
		// C13 0.7 section 2.4 and B′'s flag (X-22).
		{"overlap flag 32", set(ov4, 2, 0x26), ErrField},
		{"overlap both content flags", set(ov6, 2, 0x19), ErrField},
		{"overlap incomplete without content incomplete", set(ov6, 2, 0x01), ErrField},
		{"overlap digest beside content incomplete", setWord(ov6, ODigest+3, 1), ErrField},
		{"overlap no digest beside complete", setWord(setWord(setWord(setWord(ov4, ODigest, 0), ODigest+1, 0), ODigest+2, 0), ODigest+3, 0), ErrField},
		{"overlap no digest beside open", set(setWord(setWord(setWord(setWord(ov4, ODigest, 0), ODigest+1, 0), ODigest+2, 0), ODigest+3, 0), 2, 0x0a), ErrField},
		{"overlap stage_entry 0", setWord(ov4, OEntry, 0), ErrField},
		{"overlap stage_entry 2^63", setWord(ov4, OEntry, 1<<63), ErrField},
		{"overlap conflicts 2^63", setWord(ov6, OConflicts, 1<<63), ErrField},
		// C13 0.6's Z-22.
		{"l2 flags", set(l2, 2, 1), ErrField},
		{"l2 time 0", setWord(l2, LTimeNS, 0), ErrField},
		{"l2 time 2^63", setWord(l2, LTimeNS, 1<<63), ErrField},
		// Every VID field at most 0x0fff, so that only the tag count refuses.
		{"l2 five tags", setWord(setWord(l2, LTagsDst, 5<<48|0x010ccd010001), LVIDs, 1<<48|2<<32|3<<16|4), ErrField},
		{"l2 word 3 bit 51", setWord(setWord(l2, LTagsDst, 1<<51|1<<48|0x010ccd010001), LVIDs, 1<<48|2<<32|3<<16|4), ErrField},
		{"l2 a VID above 0x0fff below the tag count", setWord(l2, LVIDs, 0x1000<<48|0xffff<<32|0xffff<<16|0xffff), ErrField},
		{"l2 a field above the tag count not 0xffff", setWord(l2, LVIDs, 0x0064<<48|0x0065<<32|0xffff<<16|0xffff), ErrField},
		{"l2 LAN 3", setWord(l2, LLAN, 3), ErrField},
		{"l2 captured_len above wire_len", setWord(l2, LLens, 60<<32|61), ErrField},
		{"l2 captured_len 2049", setWord(l2, LLens, 4000<<32|2049), ErrField},
		{"l2 ethertype 0x0800", setWord(l2, LTypeSrc, 0x0800<<48|0x020000000001), ErrField},
		{"l2 ethertype 0x86dd", setWord(l2, LTypeSrc, 0x86dd<<48|0x020000000001), ErrField},
		{"l2 ethertype 0x0001", setWord(l2, LTypeSrc, 0x0001<<48|0x020000000001), ErrField},
		{"l2 ethertype 0x05dc", setWord(l2, LTypeSrc, 0x05dc<<48|0x020000000001), ErrField},
		{"l2 reserved word 11", set(l2, 8+8*l2Words, 1), ErrReserved},
		{"l2 reserved word 14", set(l2, RecordLen-1, 1), ErrReserved},
		{"l2 counts slot", set(l2c, 1, 1), ErrField},
		{"l2 counts flags", set(l2c, 2, 1), ErrField},
		{"l2 counts reserved word 2", set(l2c, 8+8*l2CountWords, 1), ErrReserved},
	}
}

// setWord sets word i of a record's octets.
func setWord(b []byte, i int, v uint64) []byte {
	c := bytes.Clone(b)
	le.PutUint64(c[8+8*i:], v)
	return c
}

var (
	ov4 = unhex(golden[3].hex)
	ov6 = unhex(golden[4].hex)
	l2  = unhex(golden[5].hex)
	l2c = unhex(golden[6].hex)
)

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
		"stage LastFrameNS":                  set(good, 8+8*SLastFrameNS+7, 9),
		"stage LANsSeen 3":                   set(good, 8+8*SLANsSeen, 3),
		"interface DropsDriver":              set(iface, 8+8*IDropsDriver+7, 9),
		"interface packets only":             set(noHolder, 8+8*IBytes, 9),
		"stage OverlapTableFull":             set(good, 8+8*SOverlapTableFull+7, 9),
		"overlap count 2^63 - 1":             setWord(ov6, OOverlap, MaxCount),
		"overlap password_lines 2^63 - 1":    setWord(ov4, OPasswordLines, MaxCount),
		"overlap password_lines 0 and exact": setWord(ov4, OPasswordLines, 0),
		"overlap neither flag":               setWord(set(ov4, 2, 0), OPasswordLines, 0),
		"overlap ports 1 and 1":              setWord(ov4, OPorts, 1<<16|1),
		"overlap start 1":                    setWord(ov6, OStartUS, 1),
		"overlap start 2^63 - 1":             setWord(ov6, OStartUS, MaxCount),
		"overlap node ::ffff:0.0.0.1":        setWord(setWord(ov4, ONodeHi, 0), ONodeLo, 0xffff<<32|1),
		"overlap node high word only":        setWord(setWord(ov6, ONodeLo, 0), ONodeHi, 1),
		"overlap content open":               set(ov4, 2, 0x0a),
		"overlap without the first flag":     set(ov4, 2, 0x02),
		"overlap stage_entry 2^63 - 1":       setWord(ov4, OEntry, MaxCount),
		"overlap conflicts 2^63 - 1":         setWord(ov6, OConflicts, MaxCount),
		"overlap digest one word set":        setWord(setWord(setWord(ov4, ODigest, 0), ODigest+1, 0), ODigest+2, 0),
		"l2 ethertype 0x0000":                setWord(l2, LTypeSrc, 0x020000000001),
		"l2 ethertype 0x05dd":                setWord(l2, LTypeSrc, 0x05dd<<48|0x020000000001),
		"l2 four tags":                       setWord(setWord(l2, LTagsDst, 4<<48|0x010ccd010001), LVIDs, 0x0fff<<48|1<<32|2<<16|3),
		"l2 no tag":                          setWord(setWord(l2, LTagsDst, 0x010ccd010001), LVIDs, 0xffff<<48|0xffff<<32|0xffff<<16|0xffff),
		"l2 captured_len 2048":               setWord(l2, LLens, 4000<<32|2048),
		"l2 LAN 2":                           setWord(l2, LLAN, 2),
		"l2 counts at 2^64 - 1":              setWord(l2c, CDeferred, 1<<64-1),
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
	// An overlap record is not a run total: one after another with every
	// word lower, and a flag dropped, is taken. Control: a stage record
	// after it is still held to the last stage record.
	s = started()
	ov := golden[3].rec
	s.Add(ov)
	lower := golden[4].rec
	if err := s.Add(lower); err != nil {
		t.Errorf("an overlap record with lower words: %v", err)
	}
	r = st
	r.W[SOverlapTableFull] = 5
	s.Add(r)
	r.W[SOverlapTableFull]--
	if err := s.Add(r); err != ErrFalls {
		t.Errorf("control, OverlapTableFull fell after overlap records: %v", err)
	}
	// Z-22's fall: each KindL2Counts word is a run total; a KindL2 record
	// is not one.
	for i := range l2CountWords {
		s = started()
		c := golden[6].rec
		s.Add(c)
		if err := s.Add(golden[5].rec); err != nil {
			t.Errorf("a first sight between counts: %v", err)
		}
		c.W[i]--
		if err := s.Add(c); err != ErrFalls {
			t.Errorf("l2 counts word %d fell by one: %v", i, err)
		}
		c.W[i]++
		if err := s.Add(c); err != nil {
			t.Errorf("control, l2 counts word %d equal: %v", i, err)
		}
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
	start := unhex("4f5453454350330a" + "0300" + "000000000000")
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
