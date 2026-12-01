package holder

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe1"
)

// These tests run the holder's copy logic on an ordinary pipe, as any
// user, with no packet socket: Open and Run need CAP_NET_RAW, and the rig
// test (rig_linux_test.go) runs them. Evidence class: CI-Linux.

func testHolder(t *testing.T, pipeSize, maxCap int) (*Holder, int) {
	t.Helper()
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(p[0]); unix.Close(p[1]) })
	if _, err := unix.FcntlInt(uintptr(p[1]), unix.F_SETPIPE_SZ, pipeSize); err != nil {
		t.Fatal(err)
	}
	if err := unix.SetNonblock(p[1], true); err != nil {
		t.Fatal(err)
	}
	h := &Holder{slot: 1, pipe: p[1], maxCap: maxCap, rec: make([]byte, pipe1.FrameHeaderLen+maxCap),
		out: make([]byte, pipe1.MaxRecord), oob: make([]byte, 128),
		counts: pipe1.Record{Kind: pipe1.KindCounters, Slot: 1}}
	return h, p[0]
}

// cmsg lays out one control message as linux/amd64's cmsghdr does.
func cmsg(level, typ int32, data []byte) []byte {
	b := make([]byte, (16+len(data)+7)&^7)
	binary.LittleEndian.PutUint64(b, uint64(16+len(data)))
	binary.LittleEndian.PutUint32(b[8:], uint32(level))
	binary.LittleEndian.PutUint32(b[12:], uint32(typ))
	copy(b[16:], data)
	return b
}

func tsMsg(sec, nsec uint64) []byte {
	d := make([]byte, 16)
	binary.LittleEndian.PutUint64(d, sec)
	binary.LittleEndian.PutUint64(d[8:], nsec)
	return cmsg(unix.SOL_SOCKET, unix.SCM_TIMESTAMPNS, d)
}

func auxMsg(status, length uint32, tci, tpid uint16) []byte {
	d := make([]byte, 20)
	binary.LittleEndian.PutUint32(d, status)
	binary.LittleEndian.PutUint32(d[4:], length)
	binary.LittleEndian.PutUint32(d[8:], length)
	binary.LittleEndian.PutUint16(d[16:], tci)
	binary.LittleEndian.PutUint16(d[18:], tpid)
	return cmsg(unix.SOL_PACKET, unix.PACKET_AUXDATA, d)
}

// TestMeta: the timestamp and PACKET_AUXDATA are read from their own
// messages, in either order; a buffer missing either, or with a length
// that runs past it, is refused (the holder then ends with ExitMeta).
func TestMeta(t *testing.T) {
	ts, aux := tsMsg(1700000000, 5), auxMsg(unix.TP_STATUS_VLAN_VALID, 64, 10, 0)
	for _, b := range [][]byte{append(bytes.Clone(ts), aux...), append(bytes.Clone(aux), ts...)} {
		got, a, ok := meta(b)
		if !ok || got != 1700000000*1e9+5 || a.Vlan_tci != 10 || a.Len != 64 || a.Status != unix.TP_STATUS_VLAN_VALID {
			t.Fatalf("meta = %d, %+v, %v", got, a, ok)
		}
	}
	bad := bytes.Clone(append(bytes.Clone(ts), aux...))
	binary.LittleEndian.PutUint64(bad[len(ts):], 200)
	for name, b := range map[string][]byte{"timestamp alone": ts, "auxdata alone": aux, "empty": nil,
		"a length past the buffer": bad, "a length below the header": shortLen()} {
		if _, _, ok := meta(b); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func shortLen() []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint64(b, 8)
	return b
}

// readAll reads what the pipe holds now and decodes it.
func readAll(t *testing.T, fd int) []pipe1.Record {
	t.Helper()
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	var b []byte
	buf := make([]byte, 1<<16)
	for {
		n, err := unix.Read(fd, buf)
		if n <= 0 || err != nil {
			break
		}
		b = append(b, buf[:n]...)
	}
	var out []pipe1.Record
	for len(b) > 0 {
		r, n, err := pipe1.Decode(b)
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		r.Data = bytes.Clone(r.Data)
		out = append(out, r)
		b = b[n:]
	}
	return out
}

// receive puts a frame of n octets in the holder's buffer as recvmsg
// would, with its metadata, and hands it to frame().
func receive(h *Holder, n int, pkttype uint8, ctl []byte) int {
	for i := range n {
		if i < h.maxCap {
			h.rec[pipe1.FrameHeaderLen+i] = byte(i)
		}
	}
	h.sa.Pkttype = pkttype
	copy(h.oob, ctl)
	h.msg.Controllen = uint64(len(ctl))
	return h.frame(n)
}

// TestFrameRecords: a frame becomes one record, a frame longer than
// MaxFirstChunk a record and continuations, the tag and the kernel's time
// go across, and the counts move.
func TestFrameRecords(t *testing.T) {
	h, r := testHolder(t, 1<<16, 9022)
	ctl := append(tsMsg(10, 20), auxMsg(unix.TP_STATUS_VLAN_VALID|unix.TP_STATUS_VLAN_TPID_VALID, 9000, 0x0064, 0x88a8)...)
	if code := receive(h, 9000, unix.PACKET_OTHERHOST, ctl); code != 0 {
		t.Fatalf("exit %d", code)
	}
	ctl = append(tsMsg(11, 0), auxMsg(0, 60, 0, 0)...)
	if code := receive(h, 60, unix.PACKET_OUTGOING, ctl); code != 0 {
		t.Fatalf("exit %d", code)
	}
	recs := readAll(t, r)
	if len(recs) != 4 { // 9,000 octets: 4,068 + 4,084 + 848; then one record
		t.Fatalf("%d records", len(recs))
	}
	a := pipe1.NewAssembler(pipe1.Record{Kind: pipe1.KindStart, Version: 1, Slot: 1, MaxCap: 9022})
	var frames []pipe1.Record
	for _, rec := range recs {
		f, done, err := a.Add(rec)
		if err != nil {
			t.Fatal(err)
		}
		if done {
			f.Data = bytes.Clone(f.Data)
			frames = append(frames, f)
		}
	}
	if len(frames) != 2 || len(frames[0].Data) != 9000 || frames[0].Data[8999] != byte(8999%256) ||
		frames[0].TimeNS != 10e9+20 || frames[0].VLANTCI != 0x64 || frames[0].VLANTPID != 0x88a8 ||
		frames[0].Flags != pipe1.FlagVLAN|pipe1.FlagTPID || frames[0].PktType != unix.PACKET_OTHERHOST {
		t.Fatalf("frames: %+v", frames[0])
	}
	if frames[1].TimeNS != 11e9 || frames[1].Flags != 0 || frames[1].PktType != unix.PACKET_OUTGOING {
		t.Fatalf("second frame: %+v", frames[1])
	}
	if c := h.counts; c.Received != 2 || c.FramesOutgoing != 1 || c.DropsHolder != 0 || c.FramesOverlong != 0 {
		t.Fatalf("counts %+v", c)
	}
}

// TestOverlong: a frame one octet longer than the buffer is counted under
// FramesOverlong and nothing is written; a frame of exactly the buffer's
// length (the control) is passed.
func TestOverlong(t *testing.T) {
	h, r := testHolder(t, 1<<16, 1522)
	ctl := append(tsMsg(1, 0), auxMsg(0, 1523, 0, 0)...)
	if code := receive(h, 1523, unix.PACKET_HOST, ctl); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if recs := readAll(t, r); len(recs) != 0 || h.counts.FramesOverlong != 1 || h.counts.Received != 1 {
		t.Fatalf("overlong: %d records, %+v", len(recs), h.counts)
	}
	ctl = append(tsMsg(1, 0), auxMsg(0, 1522, 0, 0)...)
	receive(h, 1522, unix.PACKET_HOST, ctl)
	if recs := readAll(t, r); len(recs) != 1 || recs[0].CapLen != 1522 || h.counts.FramesOverlong != 1 {
		t.Fatalf("control: %d records, %+v", len(recs), h.counts)
	}
}

// TestMissingMeta: a frame without its timestamp or its auxdata ends the
// holder with ExitMeta, and nothing is written.
func TestMissingMeta(t *testing.T) {
	h, r := testHolder(t, 1<<16, 1522)
	if code := receive(h, 60, unix.PACKET_HOST, auxMsg(0, 60, 0, 0)); code != ExitMeta {
		t.Fatalf("no timestamp: exit %d", code)
	}
	if code := receive(h, 60, unix.PACKET_HOST, tsMsg(1, 0)); code != ExitMeta {
		t.Fatalf("no auxdata: exit %d", code)
	}
	if recs := readAll(t, r); len(recs) != 0 {
		t.Fatalf("%d records", len(recs))
	}
}

// TestFullPipe (W-5's holder half, on a pipe): with no room, the holder
// does not wait; it drops and counts. A large frame whose first record
// fits and whose continuation does not is dropped there and counted once,
// and the reader's Assembler discards it. Every record in the pipe is
// whole.
func TestFullPipe(t *testing.T) {
	h, r := testHolder(t, 4096, 9022) // one page: the smallest pipe
	ctl := func(n uint32) []byte { return append(tsMsg(1, 0), auxMsg(0, n, 0, 0)...) }
	// A 9,000-octet frame: its first record (4,096) fills the pipe, its
	// first continuation finds no room.
	if code := receive(h, 9000, unix.PACKET_HOST, ctl(9000)); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if h.counts.DropsHolder != 1 {
		t.Fatalf("drops %d after the large frame, want 1", h.counts.DropsHolder)
	}
	for range 3 {
		receive(h, 60, unix.PACKET_HOST, ctl(60))
	}
	if c := h.counts; c.DropsHolder != 4 || c.Received != 4 {
		t.Fatalf("counts %+v, want 4 received and 4 dropped", c)
	}
	recs := readAll(t, r)
	if len(recs) != 1 || recs[0].Kind != pipe1.KindFrame || len(recs[0].Data) != pipe1.MaxFirstChunk {
		t.Fatalf("pipe holds %d records", len(recs))
	}
	// With room again, the next frame passes, and the reader discards the
	// frame whose continuations stopped (the control: a drop is visible).
	receive(h, 60, unix.PACKET_HOST, ctl(60))
	a := pipe1.NewAssembler(pipe1.Record{Kind: pipe1.KindStart, Version: 1, Slot: 1, MaxCap: 9022})
	for _, rec := range append(recs, readAll(t, r)...) {
		if _, _, err := a.Add(rec); err != nil {
			t.Fatal(err)
		}
	}
	if a.Discarded != 1 || h.counts.DropsHolder != 4 {
		t.Fatalf("discarded %d, drops %d", a.Discarded, h.counts.DropsHolder)
	}
}

// TestEPIPE (D3's N5 on #865): with SIGPIPE ignored, as main does before
// Confine, a write after the reader has closed returns EPIPE and the
// holder ends with ExitPipe, not by a signal.
func TestEPIPE(t *testing.T) {
	signal.Ignore(syscall.SIGPIPE)
	defer signal.Reset(syscall.SIGPIPE)
	h, r := testHolder(t, 4096, 1522)
	unix.Close(r)
	ctl := append(tsMsg(1, 0), auxMsg(0, 60, 0, 0)...)
	if code := receive(h, 60, unix.PACKET_HOST, ctl); code != ExitPipe {
		t.Fatalf("exit %d, want ExitPipe", code)
	}
}

// TestCheckPipe: the holder's cheap guard on its end (D3's N3 on #865):
// a regular file is refused; a FIFO with a permission bit for other, or not
// owned by root, is refused; a root-owned FIFO with no such bit (the
// control) passes, when the test runs as root.
func TestCheckPipe(t *testing.T) {
	dir := t.TempDir()
	open := func(path string, mode uint32, fifo bool) int {
		t.Helper()
		if fifo {
			if err := unix.Mkfifo(path, mode); err != nil {
				t.Fatal(err)
			}
			if err := unix.Chmod(path, mode); err != nil { // past the umask
				t.Fatal(err)
			}
		} else if err := os.WriteFile(path, nil, os.FileMode(mode)); err != nil {
			t.Fatal(err)
		}
		fd, err := unix.Open(path, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Close(fd) })
		return fd
	}
	if err := checkPipe(open(filepath.Join(dir, "file"), 0o600, false)); err == nil {
		t.Error("a regular file passed")
	}
	if err := checkPipe(open(filepath.Join(dir, "other"), 0o602, true)); err == nil {
		t.Error("a FIFO writable by other passed")
	}
	good := open(filepath.Join(dir, "good"), 0o600, true)
	if os.Geteuid() != 0 {
		if err := checkPipe(good); err == nil {
			t.Error("a FIFO not owned by root passed")
		}
		t.Log("not root: the control (a root-owned FIFO passes) runs in the rig job")
		return
	}
	if err := checkPipe(good); err != nil {
		t.Errorf("control: %v", err)
	}
}
