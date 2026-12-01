package main

// The source's self-tests (D6, P4-4-SB-R1 item 2). The node's end here is
// the judge: a TLS 1.3 client written from C13's text, which reads every
// frame the source sends with the product's decoder (contracts/netobs),
// and keeps CH-10's order, CH-13's prior rule, CH-14's per-record checks
// and CH-15's gaps itself. Each test has a control: the same check on the
// source with the fault off, or with the node's message valid, which must
// not show the fault. So a fault mode that put nothing on the wire, or a
// check that passed anything, would fail here. Loopback only; no sensor,
// node or device. Evidence class: CI-Linux and CI-Windows (ci.yml's go
// jobs) and the rig job of a6-sensor-rig.yml, simulated.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
)

const (
	testSensor = "5d6f0c1a-7b2e-4c3d-9a4f-6e8b0d2c4f61"
	otherUUID  = "00000000-0000-4000-8000-0000000000cc"
	wait       = 5 * time.Second
)

func testRuns(t *testing.T) ([]*run, string) {
	t.Helper()
	runs, digest, err := loadRuns("testdata/runs-0.3.json")
	if err != nil {
		t.Fatal(err)
	}
	return runs, digest
}

// events records what a source did.
type events struct {
	mu  sync.Mutex
	all []Event
}

func (e *events) add(ev map[string]any) {
	e.mu.Lock()
	e.all = append(e.all, ev)
	e.mu.Unlock()
}

func (e *events) list() []Event {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.all)
}

// closes waits for n close events and returns their reasons.
func (e *events) closes(t *testing.T, n int) []string {
	t.Helper()
	end := time.Now().Add(wait)
	for {
		e.mu.Lock()
		var out []string
		for _, ev := range e.all {
			if ev["event"] == "close" {
				out = append(out, ev["reason"].(string))
			}
		}
		e.mu.Unlock()
		if len(out) >= n || time.Now().After(end) {
			return out
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// startPeer runs a source on loopback for the node key of j.
func startPeer(t *testing.T, j *judge, f Faults, mod func(*Config)) (*Peer, string, *events) {
	t.Helper()
	runs, digest := testRuns(t)
	ev := &events{}
	cfg := Config{SensorID: testSensor, Generation: 1, NodePin: j.pin, Runs: runs, Faults: f, Digest: digest,
		PinnedBy: "console", BufferBytes: 1 << 31, Tick: 100 * time.Millisecond, Event: ev.add}
	if mod != nil {
		mod(&cfg)
	}
	p, err := NewPeer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go p.Accept(ctx, ln)
	return p, ln.Addr().String(), ev
}

// judge is the node's end.
type judge struct {
	cert tls.Certificate
	pin  string
}

func newJudge(t *testing.T) *judge {
	t.Helper()
	cert, err := selfSigned(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &judge{cert: cert, pin: pinOf(cert.Leaf)}
}

func (j *judge) dial(addr, peerPin string, timeout time.Duration) (*tls.Conn, error) {
	return j.dialWith(addr, peerPin, timeout, nil)
}

// dialWith is dial with the node's TLS changed by mod: a node that breaks
// CH-1 itself, for the source's own refusals, or one that keeps tickets.
func (j *judge) dialWith(addr, peerPin string, timeout time.Duration, mod func(*tls.Config)) (*tls.Conn, error) {
	raw, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{alpn},
		SessionTicketsDisabled: true, InsecureSkipVerify: true, Certificates: []tls.Certificate{j.cert},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.DidResume || cs.NegotiatedProtocol != alpn || len(cs.PeerCertificates) == 0 {
				return errors.New("judge: not TLS 1.3 with the link's ALPN")
			}
			if pinOf(cs.PeerCertificates[0]) != peerPin {
				return errors.New("judge: the sensor's key is not its pin")
			}
			return nil
		},
	}
	if mod != nil {
		mod(cfg)
	}
	c := tls.Client(raw, cfg)
	_ = c.SetDeadline(time.Now().Add(timeout))
	if err := c.Handshake(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func writeJSON(w io.Writer, m any) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(b)))
	_, err = w.Write(append(n[:], b...))
	return err
}

func nodeHello(taken ...string) map[string]any {
	m := map[string]any{"schema": nodeSchema, "type": "node-hello", "sensor_id": testSensor, "generation": "1"}
	if len(taken) == 3 {
		m["taken"] = map[string]any{"run_counter": taken[0], "run_id": taken[1], "seq": taken[2]}
	}
	return m
}

// seen is what the judge read on one connection.
type seen struct {
	hello      *netobs.SensorHello
	helloRaw   map[string]any
	helloAt    time.Time
	ticks      []*netobs.Tick
	seqs       []uint64
	refused    map[string]int
	gaps       uint64
	undeclared uint64
	taken      uint64
	closed     string // peer, or the judge's own close reason: hello, binding, run, tick, frame-too-large, done, timeout
}

func (s *seen) has(n int) bool { return len(s.seqs) >= n }

// session is one connection from the node's end: node-hello, then every
// frame judged, an ack each time the taken position moves (ack false:
// none), until the source closes, the judge closes for a fault, or stop
// says done.
func (j *judge) session(t *testing.T, addr, peerPin string, hello map[string]any, ack bool, stop func(*seen) bool) *seen {
	t.Helper()
	c, err := j.dial(addr, peerPin, wait)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	if err := writeJSON(c, hello); err != nil {
		t.Fatal(err)
	}
	s := &seen{refused: map[string]int{}}
	var last uint64
	var prev *netobs.Tick
	if tk, ok := hello["taken"].(map[string]any); ok {
		last, _ = strconv.ParseUint(tk["seq"].(string), 10, 64)
	}
	end := time.Now().Add(wait)
	for {
		if stop != nil && stop(s) {
			s.closed = "done"
			return s
		}
		_ = c.SetReadDeadline(end)
		b, err := netobs.ReadFrame(c)
		switch {
		case errors.Is(err, netobs.ErrFrameTooLarge):
			s.closed = "frame-too-large"
			return s
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			s.closed = "peer"
			return s
		case err != nil:
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				s.closed = "timeout"
			} else {
				s.closed = "peer"
			}
			return s
		}
		moved := false
		if s.hello == nil {
			f, err := netobs.DecodeFromSensor(b)
			if err != nil || f.Hello == nil {
				s.closed = "hello"
				return s
			}
			s.hello, s.helloAt = f.Hello, time.Now()
			_ = json.Unmarshal(b, &s.helloRaw)
			tk, resume := hello["taken"].(map[string]any)
			resume = resume && tk["run_counter"] == f.Hello.RunCounter && tk["run_id"] == f.Hello.RunID
			switch {
			case f.Hello.SensorID != hello["sensor_id"] || f.Hello.Generation != hello["generation"]:
				s.closed = "binding"
				return s
			case (f.Hello.Prior != nil) == resume: // CH-13: prior present on a resume, or absent on a new run
				s.closed = "hello"
				return s
			}
			if !resume {
				last = 0
			}
			continue
		}
		f, err := netobs.DecodeFromSensorIn(b, s.hello.Schema)
		switch {
		case f.Type == netobs.TypeSensorHello:
			s.closed = "hello"
			return s
		case f.Type == netobs.TypeTick:
			tk := f.Tick
			if err != nil || tk.SensorID != s.hello.SensorID || tk.RunID != s.hello.RunID || num(tk.SentSeq) > num(tk.NewestSeq) ||
				prev != nil && (num(tk.NewestSeq) < num(prev.NewestSeq) || num(tk.SentSeq) < num(prev.SentSeq) ||
					num(tk.DropsChannel) < num(prev.DropsChannel)) {
				s.closed = "tick"
				return s
			}
			prev = tk
			s.ticks = append(s.ticks, tk)
			if sent := num(tk.SentSeq); sent > last { // never received up to sent_seq: a gap (CH-15)
				s.gaps += sent - last
				last = sent
				moved = true
			}
			if d := num(tk.DropsChannel); s.gaps > d {
				s.undeclared = s.gaps - d
			}
		case err != nil:
			s.refused[string(netobs.Codes(err)[0])]++
		default:
			runID, sensorID, seqStr := "", "", ""
			if f.Heartbeat != nil {
				runID, sensorID, seqStr = f.Heartbeat.RunID, f.Heartbeat.SensorID, f.Heartbeat.Seq
			} else {
				runID, sensorID, seqStr = f.Observation.RunID, f.Observation.SensorID, f.Observation.Seq
			}
			seq := num(seqStr)
			switch {
			case runID != s.hello.RunID:
				s.closed = "run"
				return s
			case sensorID != s.hello.SensorID:
				s.refused["sensor-id"]++
				if seq > last {
					last, moved = seq, true // L moves: no gap (S-1)
				}
			case seq <= last:
				s.refused["duplicate"]++
			default:
				s.gaps += seq - last - 1
				last, moved = seq, true
				s.seqs = append(s.seqs, seq)
			}
		}
		if moved && ack {
			s.taken = last
			a := map[string]any{"schema": nodeSchema, "type": "ack", "run_counter": s.hello.RunCounter,
				"run_id": s.hello.RunID, "seq": strconv.FormatUint(last, 10)}
			if err := writeJSON(c, a); err != nil {
				s.closed = "peer"
				return s
			}
		}
	}
}

func upTo(n uint64) []uint64 {
	out := []uint64{}
	for i := uint64(1); i <= n; i++ {
		out = append(out, i)
	}
	return out
}

// The source's records are C13 0.3 records: the product's decoder reads
// each at 0.3, and each run's heartbeats follow one another. Control: a
// record with one of 0.3's keys taken out is refused.
func TestRunsDecodeAt03(t *testing.T) {
	runs, _ := testRuns(t)
	n := 0
	for _, r := range runs {
		var prev *netobs.Heartbeat
		for i, b := range r.Records {
			f, err := netobs.DecodeFromSensorIn(b, netobs.Identifier03)
			if err != nil {
				t.Fatalf("run %d record %d: %v", r.Counter, i+1, err)
			}
			if f.Heartbeat != nil {
				if prev != nil {
					if err := f.Heartbeat.Follows(prev); err != nil {
						t.Fatalf("run %d heartbeat %d: %v", r.Counter, i+1, err)
					}
				}
				prev = f.Heartbeat
			}
			n++
		}
	}
	t.Logf("MEASURED %d runs, %d records, every one read at 0.3 by contracts/netobs", len(runs), n)
	for _, cut := range []string{"orig_payload", "rexmit_inconsistent"} {
		var end map[string]any
		for _, b := range runs[0].Records {
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			if fl, ok := m["flow"].(map[string]any); ok && fl["phase"] == "end" {
				end = m
			}
		}
		delete(end["flow"].(map[string]any), cut)
		b, _ := json.Marshal(end)
		_, err := netobs.DecodeFromSensorIn(b, netobs.Identifier03)
		t.Logf("CONTROL a TCP end without %s: refused: %v", cut, err)
		if err == nil {
			t.Fatalf("an end without %s was read at 0.3", cut)
		}
	}
}

// Four runs are four connections (C13 0.2 §15, "Changes owed to the
// rig"): each opens with prior, carries its run's records once and in
// order, and the three old runs close with run-complete at their last
// ack; the current run stays open. Control: a node that sends no ack
// gets no run-complete.
func TestFourRunsFourConnections(t *testing.T) {
	j := newJudge(t)
	p, addr, ev := startPeer(t, j, Faults{}, nil)
	runs, _ := testRuns(t)
	hello := nodeHello()
	for i, r := range runs {
		s := j.session(t, addr, p.Pin, hello, true, func(s *seen) bool { return r.Current && s.has(len(r.Records)) && len(s.ticks) >= 2 })
		want := "peer"
		if r.Current {
			want = "done"
		}
		if s.hello == nil || s.hello.RunCounter != strconv.Itoa(i+1) || s.hello.Prior == nil || s.hello.Prior.RunsSkipped != "0" ||
			!slices.Equal(s.seqs, upTo(uint64(len(r.Records)))) || len(s.refused) != 0 || s.gaps != 0 || s.closed != want {
			t.Fatalf("run %d: hello %+v, seqs %v, refused %v, gaps %d, closed %s", i+1, s.hello, s.seqs, s.refused, s.gaps, s.closed)
		}
		hello = nodeHello(s.hello.RunCounter, s.hello.RunID, strconv.FormatUint(s.taken, 10))
	}
	closes, _ := p.Counts()
	got := ev.closes(t, 4)
	// Each ack's event says whether it ended the connection: the last ack
	// of each old run, and no other (D5's N3 on #851).
	var ending []string
	for _, a := range ev.waitFor(t, "ack", 1) {
		if a["run_complete"] == true {
			ending = append(ending, fmt.Sprintf("run %v seq %v", a["run"], a["seq"]))
		}
	}
	t.Logf("MEASURED four runs: closes %v, counted %v; the acks that ended a run: %v", got, closes, ending)
	if closes["run-complete"] != 3 || !slices.Equal(ending, []string{
		fmt.Sprintf("run 1 seq %d", len(runs[0].Records)), fmt.Sprintf("run 2 seq %d", len(runs[1].Records)),
		fmt.Sprintf("run 3 seq %d", len(runs[2].Records))}) {
		t.Fatalf("run-complete closes: %v; ending acks %v", closes, ending)
	}

	j2 := newJudge(t)
	p2, addr2, _ := startPeer(t, j2, Faults{}, nil)
	s := j2.session(t, addr2, p2.Pin, nodeHello(), false, func(s *seen) bool { return s.has(len(runs[0].Records)) && len(s.ticks) >= 3 })
	closes, _ = p2.Counts()
	t.Logf("CONTROL no ack: the judge closed %s after %d records, run-complete closes %d", s.closed, len(s.seqs), closes["run-complete"])
	if s.closed != "done" || closes["run-complete"] != 0 {
		t.Fatalf("run-complete without an ack: %s, %v", s.closed, closes)
	}
}

// A resume (CH-6, CH-16): the run named in taken from taken.seq + 1, with
// no prior. A taken.seq above the run's newest is not applied and is
// counted, and the true hello is sent (H-4). Control: the same run taken
// at a seq it holds is applied.
func TestResumeAndTakenAhead(t *testing.T) {
	j := newJudge(t)
	p, addr, _ := startPeer(t, j, Faults{}, nil)
	runs, _ := testRuns(t)
	s := j.session(t, addr, p.Pin, nodeHello(), true, nil)
	r2 := j.session(t, addr, p.Pin, nodeHello("1", runs[0].RunID, s.hello.NewestSeq), true, func(s *seen) bool { return s.has(3) })
	if r2.hello.RunCounter != "2" || r2.taken != 3 {
		t.Fatalf("second connection: %+v, taken %d", r2.hello, r2.taken)
	}
	r3 := j.session(t, addr, p.Pin, nodeHello("2", runs[1].RunID, "3"), true, func(s *seen) bool { return s.has(len(runs[1].Records) - 3) })
	t.Logf("MEASURED resume: run %s first_seq %s, prior %v, seqs %v", r3.hello.RunCounter, r3.hello.FirstSeq, r3.hello.Prior, r3.seqs)
	if r3.hello.RunCounter != "2" || r3.hello.FirstSeq != "4" || r3.hello.Prior != nil || r3.seqs[0] != 4 {
		t.Fatalf("resume: %+v %v", r3.hello, r3.seqs)
	}

	// The boundary: taken.seq at the run's newest is applied, so the run is
	// done and the next is offered as new; one above it is not applied.
	newest := strconv.Itoa(len(runs[0].Records))
	for _, tc := range []struct {
		seq, run, first string
		prior           bool
		ahead           uint64
	}{{"99", "1", "1", false, 1}, {strconv.Itoa(len(runs[0].Records) + 1), "1", "1", false, 1},
		{newest, "2", "1", true, 0}, {"3", "1", "4", false, 0}} {
		jj := newJudge(t)
		pp, aa, _ := startPeer(t, jj, Faults{}, nil)
		s := jj.session(t, aa, pp.Pin, nodeHello("1", runs[0].RunID, tc.seq), true, func(s *seen) bool { return s.hello != nil })
		_, ahead := pp.Counts()
		t.Logf("taken.seq %s on run 1 of %s records: hello run %s first_seq %s, prior %v, taken_ahead %d", tc.seq, newest,
			s.hello.RunCounter, s.hello.FirstSeq, s.hello.Prior != nil, ahead)
		if s.hello.RunCounter != tc.run || s.hello.FirstSeq != tc.first || ahead != tc.ahead || (s.hello.Prior != nil) != tc.prior {
			t.Fatalf("taken.seq %s: %+v, taken_ahead %d", tc.seq, s.hello, ahead)
		}
	}
}

// Each fault mode puts its fault on the wire, where the node's end sees
// it; control: the same session with the fault off does not show it. The
// source holds its current run alone, so the connection stays open past
// the run's last record (an old run closes at its last ack), except for
// S-5's case, which is about an old run's last entry.
func TestFaultsOnTheWire(t *testing.T) {
	runs, _ := testRuns(t)
	n := uint64(len(runs[len(runs)-1].Records))
	old := uint64(len(runs[0].Records))
	lastSeq := strconv.FormatUint(old, 10)
	badSpan := []any{map[string]any{"from_utc": "2026-12-01T00:00:01Z", "to_utc": "2026-12-01T00:00:00Z"}}
	all := func(s *seen) bool { return s.has(int(n)) && len(s.ticks) >= 2 }
	allBut1 := func(s *seen) bool { return s.has(int(n)-1) && len(s.ticks) >= 2 }
	fieldIs := func(k string, v any) func(*seen) bool {
		return func(s *seen) bool {
			got, ok := s.helloRaw[k]
			return s.hello != nil && ok == (v != nil) && fmt.Sprint(got) == fmt.Sprint(v)
		}
	}
	closed := func(r string) func(*seen) bool { return func(s *seen) bool { return s.closed == r } }
	for _, tc := range []struct {
		name  string
		row   string
		f     Faults
		stop  func(*seen) bool
		found func(*seen) bool
	}{
		{"hello sensor_id", "H-1 binding", Faults{Hello: map[string]any{"sensor_id": otherUUID}}, nil, closed("binding")},
		{"hello generation", "H-1 binding", Faults{Hello: map[string]any{"generation": "2"}}, nil, closed("binding")},
		{"not a hello", "H-1 hello", Faults{HelloRaw: `{"schema":"otsec.netobs/0.3","type":"sensor-hello"}`}, nil, closed("hello")},
		{"a tick before the hello", "CH-10", Faults{BeforeHello: true}, nil, closed("hello")},
		{"a second hello", "CH-10", Faults{SecondHello: true}, nil, closed("hello")},
		{"no prior on a new run", "H-1 hello", Faults{Hello: map[string]any{"prior": nil}}, nil, closed("hello")},
		// A stated field on the wire only. The rows these fields reach need a
		// second start under the same key: TestRestartUnderOneKeyReachesRows.
		{"run_counter stated on the wire", "the field of CH-13 row 3", Faults{Hello: map[string]any{"run_counter": "9"}}, all,
			fieldIs("run_counter", "9")},
		{"run_id stated on the wire", "the field of CH-13 row 4", Faults{Hello: map[string]any{"run_id": otherUUID}}, all,
			fieldIs("run_id", otherUUID)},
		{"pinned_by stated on the wire", "the field of CH-13 row 7", Faults{Hello: map[string]any{"pinned_by": "signature"}}, all,
			fieldIs("pinned_by", "signature")},
		{"a small buffer", "B-6", Faults{Hello: map[string]any{"buffer_bytes": "16777216"}}, all, fieldIs("buffer_bytes", "16777216")},
		{"a record of another run", "S-1 run", Faults{Records: map[string]string{"2": "other-run"}}, all, closed("run")},
		{"a record of another sensor", "S-1 sensor-id", Faults{Records: map[string]string{"2": "other-sensor"}}, allBut1,
			func(s *seen) bool { return s.refused["sensor-id"] == 1 && s.gaps == 0 && s.closed == "done" }},
		{"a duplicate", "S-1 duplicate", Faults{Records: map[string]string{"2": "duplicate"}}, all,
			func(s *seen) bool { return s.refused["duplicate"] == 1 && slices.Equal(s.seqs, upTo(n)) }},
		{"a gap not declared", "S-1, S-2", Faults{Records: map[string]string{"2": "skip"}}, allBut1,
			func(s *seen) bool { return s.gaps == 1 && s.undeclared == 1 }},
		{"a gap declared", "S-2", Faults{Records: map[string]string{"2": "evicted"}}, allBut1,
			func(s *seen) bool { return s.gaps == 1 && s.undeclared == 0 }},
		{"the last entry unreadable", "S-5", Faults{Records: map[string]string{lastSeq: "unreadable"}}, nil,
			func(s *seen) bool { return s.gaps == 1 && s.undeclared == 0 && s.closed == "peer" && s.taken == old }},
		{"bytes that are no record", "S-5 decode", Faults{Records: map[string]string{"2": "decode"}}, allBut1,
			func(s *seen) bool { return s.refused["decode"] == 1 }},
		{"a frame above 64 KiB", "M-2", Faults{Records: map[string]string{"2": "too-large"}}, all, closed("frame-too-large")},
		{"drops_channel falls", "S-2 tick", Faults{Records: map[string]string{"2": "evicted"},
			Ticks: map[string]map[string]any{"3": {"drops_channel": "0"}}},
			func(s *seen) bool { return s.has(int(n)-1) && len(s.ticks) >= 3 }, closed("tick")},
		{"newest_seq falls", "CH-8 tick", Faults{Ticks: map[string]map[string]any{"2": {"newest_seq": "0"}}}, all, closed("tick")},
		{"a span backwards", "S-9 tick", Faults{Ticks: map[string]map[string]any{"2": {"lost": badSpan}}}, all, closed("tick")},
		{"a tick of another sensor", "CH-8", Faults{Ticks: map[string]map[string]any{"2": {"sensor_id": otherUUID}}}, all, closed("tick")},
		{"a clean close after the hello", "§1.9 item 8 (h)", Faults{CloseAfterHello: true}, nil,
			func(s *seen) bool { return s.closed == "peer" && s.hello != nil && len(s.seqs) == 0 }},
		{"the clock 5 s behind", "T-2", Faults{ClockOffset: "-5s"}, all, func(s *seen) bool {
			at, err := time.Parse(time.RFC3339Nano, s.hello.SensorUTC)
			return err == nil && s.helloAt.Sub(at) > 4*time.Second && s.helloAt.Sub(at) < 6*time.Second
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := func(c *Config) {
				if tc.name != "the last entry unreadable" {
					c.Runs = c.Runs[len(c.Runs)-1:]
				}
			}
			stop := tc.stop
			if stop == nil && tc.name != "the last entry unreadable" {
				stop = all // the current run stays open: stop once it has all been read
			}
			j := newJudge(t)
			p, addr, _ := startPeer(t, j, tc.f, current)
			s := j.session(t, addr, p.Pin, nodeHello(), true, stop)
			jc := newJudge(t)
			pc, addrc, _ := startPeer(t, jc, Faults{}, current)
			c := jc.session(t, addrc, pc.Pin, nodeHello(), true, stop)
			t.Logf("MEASURED %s (%s): closed %s, seqs %v, refused %v, gaps %d, undeclared %d", tc.name, tc.row, s.closed, s.seqs,
				s.refused, s.gaps, s.undeclared)
			t.Logf("CONTROL the same without the fault: closed %s, refused %v, gaps %d: found %v", c.closed, c.refused, c.gaps, tc.found(c))
			if !tc.found(s) {
				t.Fatalf("%s: the fault was not seen on the wire", tc.name)
			}
			if tc.found(c) {
				t.Fatalf("%s: the check finds the fault on a source without it", tc.name)
			}
		})
	}
}

// The ticks' spacing as a fault: TickEvery replaces the interval.
// Control: with an interval of an hour, only the tick after the hello.
func TestTickEvery(t *testing.T) {
	for _, tc := range []struct {
		every string
		many  bool
	}{{"50ms", true}, {"", false}} {
		j := newJudge(t)
		p, addr, _ := startPeer(t, j, Faults{TickEvery: tc.every}, func(c *Config) { c.Tick = time.Hour })
		c, err := j.dial(addr, p.Pin, wait)
		if err != nil {
			t.Fatal(err)
		}
		_ = writeJSON(c, nodeHello())
		ticks := 0
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second)) // D5's N5a on #851: 40 ticks due, 4 asked
		for {
			b, err := netobs.ReadFrame(c)
			if err != nil {
				break
			}
			if f, _ := netobs.DecodeFromSensor(b); f != nil && f.Type == netobs.TypeTick {
				ticks++
			}
		}
		_ = c.Close()
		t.Logf("tick_every %q: %d ticks in 2 s", tc.every, ticks)
		if (ticks >= 4) != tc.many {
			t.Fatalf("tick_every %q: %d ticks", tc.every, ticks)
		}
	}
}

// The agent closes for the node's faults with its own reasons (CH-5,
// CH-6, CH-9, CH-10, CH-2; A-1). Control: valid acks, and an ack of
// first_seq - 1 on a resume with nothing to send, close nothing.
func TestAgentClosesForTheNodesFaults(t *testing.T) {
	runs, _ := testRuns(t)
	ack := func(rc, id, seq string) map[string]any {
		return map[string]any{"schema": nodeSchema, "type": "ack", "run_counter": rc, "run_id": id, "seq": seq}
	}
	id1 := runs[0].RunID
	big := map[string]any{"schema": nodeSchema, "type": "ack", "run_counter": "1", "run_id": id1, "seq": "1",
		"pad": string(bytes.Repeat([]byte("x"), maxNodeMessage))}
	withExtra := ack("1", id1, "1")
	withExtra["extra"] = "x"
	for _, tc := range []struct {
		name   string
		first  map[string]any
		after  []map[string]any
		reason string
	}{
		{"node-hello of another sensor", map[string]any{"schema": nodeSchema, "type": "node-hello", "sensor_id": otherUUID,
			"generation": "1"}, nil, "binding"},
		{"node-hello of another generation", map[string]any{"schema": nodeSchema, "type": "node-hello", "sensor_id": testSensor,
			"generation": "2"}, nil, "binding"},
		{"an ack first", ack("1", id1, "0"), nil, "node-hello"},
		{"a second node-hello", nodeHello(), []map[string]any{nodeHello()}, "node-hello"},
		{"an ack for another run", nodeHello(), []map[string]any{ack("2", runs[1].RunID, "1")}, "ack"},
		{"an ack below the last", nodeHello(), []map[string]any{ack("1", id1, "3"), ack("1", id1, "2")}, "ack"},
		{"an ack above what was sent", nodeHello(), []map[string]any{ack("1", id1, "999")}, "ack"},
		{"a type outside the set", nodeHello(), []map[string]any{{"schema": nodeSchema, "type": "alert"}}, "type"},
		{"a field not listed", nodeHello(), []map[string]any{withExtra}, "type"},
		{"a frame above 1 KiB", nodeHello(), []map[string]any{big}, "frame-too-large"},
		{"control: valid acks", nodeHello(), []map[string]any{ack("1", id1, "2"), ack("1", id1, "2"), ack("1", id1, "3")}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := newJudge(t)
			p, addr, ev := startPeer(t, j, Faults{}, nil)
			c, err := j.dial(addr, p.Pin, wait)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = writeJSON(c, tc.first)
			if tc.after != nil {
				readThroughSeq(t, c, 3) // records 1 to 3 have been sent, so an ack of 3 is within sent_seq
				for _, m := range tc.after {
					_ = writeJSON(c, m)
				}
			}
			if tc.reason == "" {
				// D5's N3 on #851: the acks' own events, not a sleep. Each says
				// whether it ended the connection; none may.
				acks := ev.waitFor(t, "ack", len(tc.after))
				closes, _ := p.Counts()
				t.Logf("CONTROL valid acks: ack events %v; closes %v", acks, closes)
				if len(acks) != len(tc.after) || len(closes) != 0 {
					t.Fatalf("valid acks: ack events %v, closes %v", acks, closes)
				}
				for _, a := range acks {
					if a["run_complete"] != false {
						t.Fatalf("a valid ack of the current run ended it: %v", a)
					}
				}
				return
			}
			got := ev.closes(t, 1)
			t.Logf("MEASURED %s: the source closed %v", tc.name, got)
			if !slices.Equal(got, []string{tc.reason}) {
				t.Fatalf("%s: closes %v, want %s", tc.name, got, tc.reason)
			}
		})
	}

	// A-1's last leg: a peer holding only its current run, taken whole: a
	// resume with nothing to send, and an ack of first_seq - 1.
	j := newJudge(t)
	cur := runs[len(runs)-1]
	p, addr, ev := startPeer(t, j, Faults{}, func(c *Config) { c.Runs = c.Runs[len(c.Runs)-1:] })
	newest := strconv.Itoa(len(cur.Records))
	c, err := j.dial(addr, p.Pin, wait)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = writeJSON(c, nodeHello("4", cur.RunID, newest))
	_ = c.SetReadDeadline(time.Now().Add(wait))
	b, _ := netobs.ReadFrame(c)
	_ = writeJSON(c, ack("4", cur.RunID, newest))
	acks := ev.waitFor(t, "ack", 1)
	closes, _ := p.Counts()
	t.Logf("MEASURED an ack of first_seq - 1 on a resume with nothing to send: hello %s; ack events %v; closes %v", b, acks, closes)
	if len(acks) != 1 || fmt.Sprint(acks[0]["seq"]) != newest || acks[0]["run_complete"] != false || len(closes) != 0 {
		t.Fatalf("ack events %v, closes %v", acks, closes)
	}
}

// waitFor waits for n events of one kind and returns them.
func (e *events) waitFor(t *testing.T, kind string, n int) []Event {
	t.Helper()
	end := time.Now().Add(wait)
	for {
		var out []Event
		for _, ev := range e.list() {
			if ev["event"] == kind {
				out = append(out, ev)
			}
		}
		if len(out) >= n || time.Now().After(end) {
			return out
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// readThroughSeq reads the source's frames until a record of seq n or
// above, so that the source has sent records 1 to n.
func readThroughSeq(t *testing.T, c net.Conn, n uint64) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(wait))
	for {
		b, err := netobs.ReadFrame(c)
		if err != nil {
			t.Fatalf("no record %d: %v", n, err)
		}
		var m struct {
			Seq string `json:"seq"`
		}
		if json.Unmarshal(b, &m) == nil && num(m.Seq) >= n {
			return
		}
	}
}

// StopReading: after node-hello the source reads nothing, so the node's
// writes block (D4-136 item 3.4's end that does not read), with its small
// receive buffer and, on Linux, with KeepReadBuffer's. Control: the same
// writes to a source that reads go through.
func TestStopReading(t *testing.T) {
	runs, _ := testRuns(t)
	cases := []Faults{{StopReading: true}, {}}
	if runtime.GOOS == "linux" { // the rig's: R2a's leg runs on Linux only
		cases = append(cases, Faults{StopReading: true, KeepReadBuffer: true})
	}
	for _, f := range cases {
		stop := f.StopReading
		j := newJudge(t)
		p, addr, _ := startPeer(t, j, f, nil)
		c, err := j.dial(addr, p.Pin, wait)
		if err != nil {
			t.Fatal(err)
		}
		_ = writeJSON(c, nodeHello())
		_ = c.SetReadDeadline(time.Now().Add(wait))
		if _, err := netobs.ReadFrame(c); err != nil {
			t.Fatal(err)
		}
		// Equal acks of 0 change nothing (CH-9), and an agent reads them all.
		frame, _ := json.Marshal(map[string]any{"schema": nodeSchema, "type": "ack", "run_counter": "1", "run_id": runs[0].RunID, "seq": "0"})
		var one bytes.Buffer
		_ = binary.Write(&one, binary.BigEndian, uint32(len(frame)))
		one.Write(frame)
		chunk := bytes.Repeat(one.Bytes(), 1000)
		written, blocked := 0, false
		for written < 64<<20 {
			_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if _, err := c.Write(chunk); err != nil {
				blocked = true
				break
			}
			written += len(chunk)
			if !stop && written >= 2<<20 {
				break
			}
		}
		_ = c.Close()
		t.Logf("stop_reading %v, keep_read_buffer %v: the node's writes blocked %v after %d octets", stop, f.KeepReadBuffer, blocked, written)
		if blocked != stop {
			t.Fatalf("stop_reading %v, keep_read_buffer %v: blocked %v after %d octets", stop, f.KeepReadBuffer, blocked, written)
		}
	}
}

// NeverTLS accepts TCP and never speaks: the node's handshake ends at its
// own timeout, after the address accepted (SL-T23 (b)). Control: the
// source's handshake completes in the same time.
func TestNeverTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ev := &events{}
	go NeverTLS(ctx, ln, ev.add)
	j := newJudge(t)
	start := time.Now()
	_, err = j.dial(ln.Addr().String(), "sha256:none", time.Second)
	took := time.Since(start)
	var ne net.Error
	got := ev.list()
	t.Logf("MEASURED never TLS: the handshake ended after %v with %v; events %v", took.Round(time.Millisecond), err, got)
	if !errors.As(err, &ne) || !ne.Timeout() || len(got) == 0 || got[0]["event"] != "accept" {
		t.Fatalf("never TLS: %v, %v", err, got)
	}
	p, addr, _ := startPeer(t, j, Faults{}, nil)
	c, err := j.dial(addr, p.Pin, time.Second)
	t.Logf("CONTROL the source: handshake %v", err)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

// The pins (CH-1): a node whose key is not the source's -node-pin is
// refused at the handshake and counted; a source whose key is not the
// pin the node holds is refused by the node's end. Control: the right
// keys complete.
func TestPins(t *testing.T) {
	j, other := newJudge(t), newJudge(t)
	p, addr, ev := startPeer(t, j, Faults{}, nil)
	c, err := other.dial(addr, p.Pin, wait)
	if err == nil {
		_ = writeJSON(c, nodeHello())
		_ = c.SetReadDeadline(time.Now().Add(wait))
		_, err = netobs.ReadFrame(c)
		_ = c.Close()
	}
	got := ev.closes(t, 1)
	t.Logf("MEASURED another node key: %v; the source closed %v", err, got)
	if err == nil || !slices.Equal(got, []string{"handshake"}) {
		t.Fatalf("another node key: %v, %v", err, got)
	}
	if _, err := j.dial(addr, other.pin, wait); err == nil {
		t.Fatal("the node's end took a source whose key is not its pin")
	}
	c, err = j.dial(addr, p.Pin, wait)
	t.Logf("CONTROL the right keys: %v", err)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}

// The committed runs file is c13_runs.py's output; the Python test pins
// it to the generator. Here: it exists and holds four runs.
func TestRunsFileHoldsFourRuns(t *testing.T) {
	b, err := os.ReadFile("testdata/runs-0.3.json")
	if err != nil {
		t.Fatal(err)
	}
	var runs []*run
	if err := json.Unmarshal(b, &runs); err != nil || len(runs) != 4 || !runs[3].Current || runs[2].Current {
		t.Fatalf("%v, %d runs", err, len(runs))
	}
}

// -key (D4's N1 on #851): two sources on one key file state one pin, and
// the file is made mode 0600. A file that holds no key is refused, not
// replaced. Control: two sources without -key state two pins.
func TestKeyFileKeepsThePin(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sensor.key")
	var with, without []string
	for i := 0; i < 2; i++ {
		p, err := NewPeer(Config{KeyFile: path})
		if err != nil {
			t.Fatal(err)
		}
		with = append(with, p.Pin)
		if p, err = NewPeer(Config{}); err != nil {
			t.Fatal(err)
		}
		without = append(without, p.Pin)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.key")
	if err := os.WriteFile(bad, []byte("no key here"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, badErr := NewPeer(Config{KeyFile: bad})
	t.Logf("MEASURED two starts on one key file: pins %v, file mode %v; a file with no key: %v", with, st.Mode().Perm(), badErr)
	t.Logf("CONTROL two starts without -key: pins %v", without)
	if with[0] != with[1] || badErr == nil {
		t.Fatalf("one key file: pins %v; a file with no key: %v", with, badErr)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("the key file is mode %v, not 0600", st.Mode().Perm())
	}
	if without[0] == without[1] {
		t.Fatalf("two starts without -key stated one pin %s", without[0])
	}
}

// position is the node's saved position for the sensor (CH-18) as the
// judge keeps it from one connection to the next: the run it accepted,
// its taken seq, the generation it was saved under, and the first
// pinned_by of each generation (CH-33).
type position struct {
	counter    uint64
	runID      string
	seq        uint64
	generation uint64
	pinnedBy   map[uint64]string
}

// ch13 is D6's reading of CH-13's rows 3 to 7 at the node: the row that
// decides a hello against pos under the live generation gen, and the
// close reason, "" when the node accepts it. Rows 1 and 2 are the
// decoder's and the binding's, which the hellos judged here pass. Row 5b
// is read as the node carries a position over for a renew with the pin
// unchanged, the one case the judge's dials stand for.
func ch13(pos *position, gen uint64, h *netobs.SensorHello) (string, string) {
	var saved uint64
	if pos != nil {
		saved = pos.counter
	}
	c, row := num(h.RunCounter), "6"
	switch {
	case c < saved:
		return "3", "run-regressed"
	case c == saved && h.RunID != pos.runID:
		return "4", "run-forked"
	case c == saved:
		row = "5"
		if h.Prior != nil {
			return "5", "hello"
		}
		if num(h.NewestSeq) < pos.seq {
			return "5a", "run-regressed"
		}
		if gen > pos.generation {
			row = "5b"
		}
	case h.Prior == nil:
		return "6", "hello"
	}
	if pos != nil {
		if first, ok := pos.pinnedBy[gen]; ok && first != h.PinnedBy {
			return "7", "binding"
		}
	}
	return row, ""
}

// restart starts the source again on the key file, with faults f under
// generation gen, and judges its hello as the node would after a
// restart: it dials with the pin it holds from the first start, sends a
// node-hello of the live generation naming its saved run (CH-6), and
// reads the hello against pos (CH-13).
func restart(t *testing.T, j *judge, key, pin string, pos *position, f Faults, gen uint64) (string, string) {
	t.Helper()
	p, addr, _ := startPeer(t, j, f, func(c *Config) {
		c.KeyFile, c.Generation, c.Runs = key, gen, c.Runs[len(c.Runs)-1:]
	})
	if p.Pin != pin {
		t.Fatalf("a second start on the key file states another pin: %s, not %s", p.Pin, pin)
	}
	c, err := j.dial(addr, pin, wait)
	if err != nil {
		t.Fatalf("the node's end refused the restarted source: %v", err)
	}
	defer c.Close()
	_ = writeJSON(c, map[string]any{"schema": nodeSchema, "type": "node-hello", "sensor_id": testSensor, "generation": dec(gen),
		"taken": map[string]any{"run_counter": dec(pos.counter), "run_id": pos.runID, "seq": dec(pos.seq)}})
	_ = c.SetReadDeadline(time.Now().Add(wait))
	b, err := netobs.ReadFrame(c)
	if err != nil {
		t.Fatalf("no hello: %v", err)
	}
	fr, err := netobs.DecodeFromSensor(b)
	if err != nil || fr.Hello == nil {
		t.Fatalf("not a hello the node decodes: %v: %s", err, b)
	}
	return ch13(pos, gen, fr.Hello)
}

// A restart under one key reaches CH-13's rows 3, 4, 5a, 5b and 7 (D3's B1
// on #851; D1's ruling 7294172736 item 2). The first start serves the
// current run as new, and the node takes 5 of its records. A second start
// on the same key file, with one change set for that process, is the same
// sensor to the node, and its hello reaches the row: a run_counter below
// the saved one (3), another run_id under the same counter (4), a copy
// holding fewer records than the node took (5a), a renew under the next
// generation (5b), and pinned_by changed within a generation (7). Control:
// the same restart without the change reaches row 5, a resume, accepted.
// A start without the key file states another pin, and the node's end
// refuses it before any hello: why the rows needed the file.
func TestRestartUnderOneKeyReachesRows(t *testing.T) {
	for _, tc := range []struct {
		name, row, reason string
		f                 Faults
		gen               uint64
	}{
		{"a run_counter below the saved one", "3", "run-regressed", Faults{Hello: map[string]any{"run_counter": "3"}}, 1},
		{"another run_id under the same counter", "4", "run-forked", Faults{Hello: map[string]any{"run_id": otherUUID}}, 1},
		{"a restored copy holding fewer records", "5a", "run-regressed",
			Faults{Hello: map[string]any{"first_seq": "1", "newest_seq": "2"}}, 1},
		{"a renew with the pin unchanged", "5b", "", Faults{}, 2},
		{"pinned_by changed within the generation", "7", "binding", Faults{Hello: map[string]any{"pinned_by": "signature"}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := filepath.Join(t.TempDir(), "sensor.key")
			j := newJudge(t)
			p, addr, _ := startPeer(t, j, Faults{}, func(c *Config) { c.KeyFile, c.Runs = key, c.Runs[len(c.Runs)-1:] })
			s := j.session(t, addr, p.Pin, nodeHello(), true, func(s *seen) bool { return s.taken >= 5 })
			if s.hello == nil || s.hello.Prior == nil {
				t.Fatalf("the first start: %+v, closed %s", s.hello, s.closed)
			}
			pos := &position{counter: num(s.hello.RunCounter), runID: s.hello.RunID, seq: s.taken, generation: 1,
				pinnedBy: map[uint64]string{1: s.hello.PinnedBy}}
			row, reason := restart(t, j, key, p.Pin, pos, tc.f, tc.gen)
			crow, creason := restart(t, j, key, p.Pin, pos, Faults{}, 1)
			t.Logf("MEASURED %s: the second start on the key file reaches row %s, close %q", tc.name, row, reason)
			t.Logf("CONTROL the same restart without the change: row %s, close %q", crow, creason)
			if row != tc.row || reason != tc.reason {
				t.Fatalf("%s: row %s close %q, want row %s close %q", tc.name, row, reason, tc.row, tc.reason)
			}
			if crow != "5" || creason != "" {
				t.Fatalf("the control reached row %s close %q, not a resume", crow, creason)
			}
		})
	}
	j := newJudge(t)
	key := filepath.Join(t.TempDir(), "sensor.key")
	first, _, _ := startPeer(t, j, Faults{}, func(c *Config) { c.KeyFile = key })
	other, addr, _ := startPeer(t, j, Faults{}, nil)
	_, err := j.dial(addr, first.Pin, wait)
	t.Logf("CONTROL a second start without the key file: pin %s for the node's %s; the node's end: %v", other.Pin, first.Pin, err)
	if err == nil {
		t.Fatal("the node's end took a restarted source with another key")
	}
}

// The link's TLS faults (D3's N2 on #851; M-6, SL-T8): a source that speaks
// TLS 1.2 only, offers no ALPN or another, or issues tickets and accepts a
// resumption. The node's end holds CH-1 and refuses each: the tickets
// source on the second dial, the one that resumes. Control: the same two
// dials to a source without the fault complete, and neither resumes.
func TestTLSFaultsOnTheWire(t *testing.T) {
	none, other := "", "otsec.netobs/0.2"
	for _, tc := range []struct {
		name string
		f    Faults
	}{
		{"TLS 1.2 only", Faults{MaxTLS: "1.2"}},
		{"no ALPN", Faults{ALPN: &none}},
		{"ALPN otsec.netobs/0.2", Faults{ALPN: &other}},
		{"tickets, and a resumption accepted", Faults{Tickets: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := newJudge(t)
			faulty, control := twoDials(t, j, tc.f, 2*boolInt(tc.f.Tickets)), twoDials(t, j, Faults{}, 2)
			t.Logf("MEASURED %s: the node's end on two dials: %v; the source's tls events %v", tc.name, faulty.errs, faulty.tls)
			t.Logf("CONTROL without it: %v; tls events %v", control.errs, control.tls)
			if control.errs != [2]error{} || len(control.tls) != 2 || control.tls[1]["did_resume"] != false {
				t.Fatalf("the control: %v, %v", control.errs, control.tls)
			}
			if faulty.errs[1] == nil {
				t.Fatalf("%s: the node's end took the second connection", tc.name)
			}
			if tc.f.Tickets {
				if faulty.errs[0] != nil || len(faulty.tls) != 2 || faulty.tls[1]["did_resume"] != true {
					t.Fatalf("tickets: the first dial %v, tls events %v", faulty.errs[0], faulty.tls)
				}
			} else if faulty.errs[0] == nil {
				t.Fatalf("%s: the node's end took the first connection", tc.name)
			}
		})
	}
}

type dials struct {
	errs [2]error
	tls  []Event
}

// twoDials dials a source with faults f twice from the node's end, which
// keeps a session cache, as a node that would resume does, and reads the
// sensor-hello on a connection that completes, so that a ticket is taken.
// It waits for n tls events from the source.
func twoDials(t *testing.T, j *judge, f Faults, n int) dials {
	t.Helper()
	p, addr, ev := startPeer(t, j, f, nil)
	cache := tls.NewLRUClientSessionCache(4)
	var d dials
	for i := range d.errs {
		c, err := j.dialWith(addr, p.Pin, wait, func(c *tls.Config) { c.SessionTicketsDisabled, c.ClientSessionCache = false, cache })
		if d.errs[i] = err; err == nil {
			_ = writeJSON(c, nodeHello())
			_ = c.SetReadDeadline(time.Now().Add(wait))
			_, d.errs[i] = netobs.ReadFrame(c)
			_ = c.Close()
		}
	}
	if n > 0 {
		d.tls = ev.waitFor(t, "tls", n)
	} else {
		for _, e := range ev.list() {
			if e["event"] == "tls" {
				d.tls = append(d.tls, e)
			}
		}
	}
	return d
}

// The source's own refusals (CH-1; D3's N2 on #851, whose mutants of them
// survived the earlier tests): a node that speaks TLS 1.2 only, or offers
// no ALPN or another, and checks nothing itself, is served no hello; and
// the source's check refuses a resumed session, as the handshake would
// hand it one. Control: the same careless node with TLS 1.3 and the link's
// ALPN is served its hello, and a session not resumed passes the check.
func TestSourceRefusesWhatCH1Forbids(t *testing.T) {
	j := newJudge(t)
	for _, tc := range []struct {
		name    string
		mod     func(*tls.Config)
		refused bool
	}{
		{"TLS 1.2 only", func(c *tls.Config) { c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12 }, true},
		{"no ALPN", func(c *tls.Config) { c.NextProtos = nil }, true},
		{"ALPN otsec.netobs/0.2", func(c *tls.Config) { c.NextProtos = []string{"otsec.netobs/0.2"} }, true},
		{"control: TLS 1.3 and the link's ALPN", func(*tls.Config) {}, false},
	} {
		p, addr, ev := startPeer(t, j, Faults{}, nil)
		served := false
		c, err := j.dialWith(addr, p.Pin, wait, func(c *tls.Config) { c.VerifyConnection = nil; tc.mod(c) })
		if err == nil {
			_ = writeJSON(c, nodeHello())
			_ = c.SetReadDeadline(time.Now().Add(wait))
			_, rerr := netobs.ReadFrame(c)
			served = rerr == nil
			_ = c.Close()
		}
		var closes []string
		if tc.refused {
			closes = ev.closes(t, 1)
		}
		t.Logf("%s: served a hello %v; the source's closes %v", tc.name, served, closes)
		if served == tc.refused || tc.refused && !slices.Equal(closes, []string{"handshake"}) {
			t.Fatalf("%s: served %v, closes %v", tc.name, served, closes)
		}
	}
	p, _, _ := startPeer(t, j, Faults{}, nil)
	verify := p.tlsConfig().VerifyConnection
	cs := tls.ConnectionState{Version: tls.VersionTLS13, NegotiatedProtocol: alpn, PeerCertificates: []*x509.Certificate{j.cert.Leaf}}
	fresh := verify(cs)
	cs.DidResume = true
	resumed := verify(cs)
	t.Logf("the source's check: a resumed session %v; CONTROL a full handshake %v", resumed, fresh)
	if resumed == nil || fresh != nil {
		t.Fatalf("resumed: %v, full handshake: %v", resumed, fresh)
	}
}

// Under stop_reading the source makes no idle close (D3's N1 on #851): a
// node that never closes still has its connection after five IdleTimeouts,
// and the source's ticks keep coming. Control: a source that reads, with
// the same IdleTimeout and a node that sends nothing after its hello,
// closes as idle.
func TestStopReadingMakesNoIdleClose(t *testing.T) {
	const idle = 300 * time.Millisecond
	for _, stop := range []bool{true, false} {
		j := newJudge(t)
		p, addr, _ := startPeer(t, j, Faults{StopReading: stop}, func(c *Config) { c.Idle = idle })
		c, err := j.dial(addr, p.Pin, wait)
		if err != nil {
			t.Fatal(err)
		}
		_ = writeJSON(c, nodeHello())
		start, late := time.Now(), 0
		_ = c.SetReadDeadline(start.Add(5 * idle))
		var end error
		for end == nil {
			var b []byte
			if b, end = netobs.ReadFrame(c); end == nil {
				var m struct {
					Type string `json:"type"`
				}
				if json.Unmarshal(b, &m) == nil && m.Type == "tick" && time.Since(start) > 2*idle {
					late++
				}
			}
		}
		_ = c.Close()
		var ne net.Error
		open := errors.As(end, &ne) && ne.Timeout()
		closes, _ := p.Counts()
		t.Logf("stop_reading %v: still open after %v: %v (%v); ticks after two idle timeouts: %d; closes %v",
			stop, 5*idle, open, end, late, closes)
		if stop && (!open || late == 0 || closes["idle"] != 0) || !stop && (open || closes["idle"] != 1) {
			t.Fatalf("stop_reading %v: open %v, late ticks %d, closes %v", stop, open, late, closes)
		}
	}
}
