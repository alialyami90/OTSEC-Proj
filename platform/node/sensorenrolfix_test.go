package node

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/authz"
	c5 "otsec.local/otsec/contracts/store"
	"otsec.local/otsec/platform/sensorlink"
)

// The fix round of #813 (P4-4-DE PR 2): D3's 7245867730 and D6's
// 7246070844. Each control is a source mutant, named in the test's
// comment, shown failing in the PR's comment; none is a flag. Desk only:
// no sensor and no device.

// sensorsCursor is SensorsConsumer's cursor as the store holds it.
func sensorsCursor(t *testing.T, r *Runtime) c5.Seq {
	t.Helper()
	cs, err := r.Store(AuditStream).LoadCursors(bg, AuditStream)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if c.Consumer == SensorsConsumer {
			return c.Through
		}
	}
	return 0
}

// pastFillQuota sets the audit quota so that the class holds four fifths
// of it, more than three quarters, until the returned function is called.
func pastFillQuota(e *enrolNode) func() {
	var q int64
	heldManager(e.r, func() {
		q = e.r.cfg.Store.Quotas[string(c5.ClassAudit)]
		used, _ := e.r.Store(AuditStream).ClassBytes(bg, c5.ClassAudit)
		e.r.cfg.Store.Quotas[string(c5.ClassAudit)] = used * 5 / 4
	})
	return func() { heldManager(e.r, func() { e.r.cfg.Store.Quotas[string(c5.ClassAudit)] = q }) }
}

// alarmDetails are the standing alarms of code.
func alarmDetails(e *enrolNode, code string) []string {
	var out []string
	for _, a := range e.st.Snapshot("x").Alarms {
		if a.Code == code {
			out = append(out, a.Detail)
		}
	}
	return out
}

// TestSensorEnrolEdges (D6's B1 and N1 on #813): check 6 at exactly 366
// days applies (control: the mutant ">= 366 days"); with the state unknown
// and the floor at 2, a replace at 2 is denied (generation) and one at 3
// applied (control: the mutant "gen < floor"); a decision is looked up by
// decision_seq and payload hash, so another payload under a kept
// decision_seq, as after a collector reset, is decided on its own
// (control: the lookup by decision_seq alone); and a denial whose audit
// write fails stays pending with nothing kept, and is denied once when the
// stream takes writes (control: the denial kept with its write failing).
func TestSensorEnrolEdges(t *testing.T) {
	t.Run("366 days", func(t *testing.T) {
		e := newEnrolNode(t, nil)
		d := enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)
		d.Body.NotAfter = "2026-11-16T00:00:00Z"
		d.IssuedAt = "2025-11-15T00:00:00Z" // 366 days before not_after
		if p := e.decide(d); p.state != partDone {
			t.Fatalf("not_after 366 days after issued_at: %+v", p)
		}
	})
	t.Run("unknown, at the floor", func(t *testing.T) {
		e := newEnrolNode(t, nil)
		for _, d := range []sensorDecision{enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin), enrolDecision(41, "2", testPin("b"), authz.SensorEnrolRekey, e.pin)} {
			if p := e.decide(d); p.state != partDone {
				t.Fatalf("enrolment %d: %+v", d.DecisionSeq, p)
			}
		}
		heldManager(e.r, func() { e.r.smgr.sstate.markUnknown() })
		if p := e.decide(enrolDecision(42, "2", testPin("c"), authz.SensorEnrolReplace, e.pin)); p.state != partRefused || p.detail != "denied: "+audit.DeniedGeneration {
			t.Fatalf("a replace at the floor, generation 2, with the state unknown: %+v", p)
		}
		if p := e.decide(enrolDecision(43, "3", testPin("c"), authz.SensorEnrolReplace, e.pin)); p.state != partDone {
			t.Fatalf("a replace above the floor: %+v", p)
		}
	})
	t.Run("one decision_seq, two payloads", func(t *testing.T) {
		e := newEnrolNode(t, nil)
		if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
			t.Fatalf("the first: %+v", p)
		}
		d := enrolDecision(41, "2", testPin("b"), authz.SensorEnrolRekey, e.pin)
		d.DecisionSeq = 40
		if p := e.decide(d); p.state != partDone || len(e.enrolled(t)) != 2 {
			t.Fatalf("the second payload under decision_seq 40: %+v, %d records", p, len(e.enrolled(t)))
		}
		if en := e.state().Sensors[sensorID]; en == nil || en.Generation != 2 {
			t.Fatalf("the enrolment %+v; want generation 2", en)
		}
	})
	t.Run("a denial not recorded", func(t *testing.T) {
		e := newEnrolNode(t, nil)
		d := enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, testNodePin) // fails node_key
		on := auditOff(e.r)
		p := e.decide(d)
		on()
		if p.state != partPending || len(e.enrolled(t)) != 0 || len(e.state().Decided) != 0 {
			t.Fatalf("with the audit write failing: %+v, %d records, decided %v", p, len(e.enrolled(t)), e.state().Decided)
		}
		p = e.decide(d)
		if recs := e.enrolled(t); p.state != partRefused || len(recs) != 1 || recs[0].ReasonCode != audit.DeniedNodeKey {
			t.Fatalf("once the stream takes writes: %+v, %d records", p, len(recs))
		}
	})
}

// TestAuditPastFillEdge (F8; D6's N1 on #813, M-f): exactly three quarters
// of the quota is not past the fill; one byte more is. Control: the mutant
// "used*4 >= q*3".
func TestAuditPastFillEdge(t *testing.T) {
	for _, l := range []struct {
		used, q int64
		want    bool
	}{{3, 4, false}, {300, 400, false}, {301, 400, true}, {2, 4, false}} {
		if got := pastFill(l.used, l.q); got != l.want {
			t.Errorf("pastFill(%d, %d) = %v, want %v", l.used, l.q, got, l.want)
		}
	}
}

// TestSensorUnreadReleasedAtFill (F8; section 1.3; D6's B2 on #813): on a
// node with the section and a forwarding target, a state that cannot be
// read never holds the audit class past three quarters of its quota.
// Cause fold-read by an unreadable sensors.json: past the fill node-sensors
// moves to the stream's head, nothing is written over the file, and
// nothing is decided; with the file read again after a prune, the old-file
// rule makes the state unknown and its revoked pin stays in force. Cause
// fold-read by a read that fails: what was read is written first, then the
// cursor moves, and the file is read again at the next step. Controls: the
// source mutants that keep the hold on each path.
func TestSensorUnreadReleasedAtFill(t *testing.T) {
	t.Run("file", func(t *testing.T) {
		e := targetNode(t)
		pin := testPin("r")
		if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
			t.Fatalf("the enrolment: %+v", p)
		}
		revokedRecord(t, e.r, pin)
		sensorStep(t, e.r)
		path := filepath.Join(e.nc.Store.Dir, SensorsFileName)
		good, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		e.r.Close()
		if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
		e.start(t)
		for i := range 3 {
			revokedRecord(t, e.r, testPin(fmt.Sprint("later ", i)))
		}
		sensorStep(t, e.r)
		if got := sensorsCursor(t, e.r); got >= lastAudit(t, e.r) {
			t.Fatalf("below the fill the cursor moved to %d", got)
		}
		restore := pastFillQuota(e)
		sensorStep(t, e.r)
		restore()
		last := lastAudit(t, e.r)
		b, _ := os.ReadFile(path)
		if got := sensorsCursor(t, e.r); got != last || string(b) != "{" {
			t.Fatalf("past the fill: node-sensors at %d of %d, the file %q", got, last, b)
		}
		if p := e.decide(enrolDecision(41, "2", testPin("b"), authz.SensorEnrolRekey, e.pin)); p.state != partPending {
			t.Fatalf("decided with the file unread: %+v", p)
		}
		pruneAuditAll(t, e.r)
		e.r.Close()
		if err := os.WriteFile(path, good, 0o600); err != nil {
			t.Fatal(err)
		}
		e.start(t)
		if st := e.state(); !st.Unknown || !slices.Contains(st.RevokedPins, pin) {
			t.Fatalf("read again after the prune: unknown %v, revoked %v", st.Unknown, st.RevokedPins)
		}
	})
	t.Run("read", func(t *testing.T) {
		e := targetNode(t)
		pin := testPin("r")
		if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
			t.Fatalf("the enrolment: %+v", p)
		}
		revokedRecord(t, e.r, pin)
		var read func(ctx context.Context, after c5.Seq, max int) ([]c5.Stored, error)
		heldManager(e.r, func() {
			f := e.r.smgr.sfold
			read = f.read
			f.read = func(context.Context, c5.Seq, int) ([]c5.Stored, error) {
				return nil, errors.New("test: the audit database is busy")
			}
		})
		for i := range 3 {
			revokedRecord(t, e.r, testPin(fmt.Sprint("later ", i)))
		}
		restore := pastFillQuota(e)
		sensorStep(t, e.r)
		restore()
		last := lastAudit(t, e.r)
		if got := sensorsCursor(t, e.r); got != last {
			t.Fatalf("past the fill: node-sensors at %d of %d", got, last)
		}
		if f := e.fileState(t); f.Sensors[sensorID] == nil {
			t.Fatalf("the file %+v does not hold what was read", f)
		}
		if p := e.decide(enrolDecision(41, "2", testPin("b"), authz.SensorEnrolRekey, e.pin)); p.state != partPending {
			t.Fatalf("decided before the file is read again: %+v", p)
		}
		heldManager(e.r, func() { e.r.smgr.sfold.read = read })
		sensorStep(t, e.r)
		if st := e.state(); !slices.Contains(st.RevokedPins, pin) || st.ThroughSeq < uint64(last) {
			t.Fatalf("read again: revoked %v, through %d of %d", st.RevokedPins, st.ThroughSeq, last)
		}
		if got := sensorsCursor(t, e.r); got != last {
			t.Fatalf("a later save moved node-sensors back to %d", got)
		}
	})
}

// TestSensorStateWriteFails (D6's N2 on #813): sensors.json that cannot be
// written raises sensor-state-not-durable; the enrolment in memory stands;
// node-sensors never moves past the through_seq of the last file written.
// Control: the source mutant that treats the failed write as written.
func TestSensorStateWriteFails(t *testing.T) {
	e := newEnrolNode(t, nil)
	written := e.fileState(t).ThroughSeq
	path := filepath.Join(e.nc.Store.Dir, SensorsFileName)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "blocked"), 0o700); err != nil { // a rename cannot replace it
		t.Fatal(err)
	}
	if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
		t.Fatalf("the enrolment: %+v", p)
	}
	for i := range 2 {
		revokedRecord(t, e.r, testPin(fmt.Sprint("r", i)))
		sensorStep(t, e.r)
	}
	if al := alarmDetails(e, AlarmSensorStateNotDurable); len(al) != 1 || !strings.Contains(al[0], SensorsFileName+" not written") {
		t.Fatalf("sensor-state-not-durable alarms %q", al)
	}
	if en := e.state().Sensors[sensorID]; en == nil || en.State != sensorLive {
		t.Fatalf("the enrolment in memory %+v", en)
	}
	if got := sensorsCursor(t, e.r); uint64(got) > written {
		t.Fatalf("node-sensors at %d, past the last file written (through_seq %d)", got, written)
	}
}

// TestSensorReplaceTailAfterKill (D3's N1 on #813; CH-12, H-11's node half
// across a kill): a replace killed after its sensor.enrolled is appended,
// before the link is handed it; after the node restarts, the decision is
// found and its tail written: one count of 20 for run 5. Once the new
// host's run is accepted under generation 2 the decision found again
// writes nothing: no tail is taken from the new host's run. Controls: the
// source mutants that write no tail on the found path, and that drop the
// generation guard, which counts run 6's tail.
func TestSensorReplaceTailAfterKill(t *testing.T) {
	e := newEnrolNode(t, nil)
	h := newHandLink(t, e)
	if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
		t.Fatalf("the enrolment: %+v", p)
	}
	if r := h.serve(e.enrolment(t), handHello(1, 5, handRun5, 101, 120, true)); r != "" {
		t.Fatalf("run 5's hello closed %q", r)
	}
	d := enrolDecision(41, "2", testPin("b"), authz.SensorEnrolReplace, e.pin)
	enrolKill = true
	p := e.decide(d)
	enrolKill = false
	if p.state != partPending || len(e.enrolled(t)) != 2 {
		t.Fatalf("the killed replace: %+v, %d records", p, len(e.enrolled(t)))
	}
	tails := func(run string) (out []sensorlink.Owed) {
		for _, w := range h.owedOf(run) {
			if w.o.Tail > 0 {
				out = append(out, w.o)
			}
		}
		return out
	}
	if got := tails(handRun5); len(got) != 0 {
		t.Fatalf("a tail before the restart: %+v", got)
	}
	e.restart(t)
	h.make()
	if p := e.decide(d); p.state != partDone {
		t.Fatalf("the replace found: %+v", p)
	}
	if got := tails(handRun5); len(got) != 1 || got[0].Tail != 20 || got[0].Generation != 1 {
		t.Fatalf("the tails of run 5 %+v, want one of 20 under generation 1", got)
	}
	if r := h.serve(e.enrolment(t), handHello(2, 1, handRun6, 1, 5, true)); r != "" {
		t.Fatalf("run 6's hello under generation 2 closed %q", r)
	}
	if p := e.decide(d); p.state != partDone {
		t.Fatalf("the replace found again: %+v", p)
	}
	if got5, got6 := tails(handRun5), tails(handRun6); len(got5) != 1 || len(got6) != 0 {
		t.Fatalf("after the new host's run: tails of run 5 %+v, of run 6 %+v", got5, got6)
	}
}

// TestSensorReplaceTailFails (D6's N2 on #813): a replace whose tail
// cannot be written raises position-not-saved, naming the tail. Control:
// the source mutant that does not raise it.
func TestSensorReplaceTailFails(t *testing.T) {
	e := newEnrolNode(t, nil)
	h := newHandLink(t, e)
	if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
		t.Fatalf("the enrolment: %+v", p)
	}
	if r := h.serve(e.enrolment(t), handHello(1, 5, handRun5, 101, 120, true)); r != "" {
		t.Fatalf("run 5's hello closed %q", r)
	}
	h.mu.Lock()
	h.owedErr = errors.New("test: the health stream is down")
	h.mu.Unlock()
	if p := e.decide(enrolDecision(41, "2", testPin("b"), authz.SensorEnrolReplace, e.pin)); p.state != partDone {
		t.Fatalf("the replace: %+v", p)
	}
	if al := alarmDetails(e, sensorlink.AlarmPositionNotSaved); len(al) != 1 || !strings.Contains(al[0], "unsent tail was not written") {
		t.Fatalf("position-not-saved alarms %q", al)
	}
}

// TestSensorSeamsUnsetInProduct (D6's N3 on #813): every package-level bool
// of platform/node and platform/sensorlink is declared with no value, and
// no file outside the tests assigns one or a package-level func declared
// with no value (sensorsFileFault, rawConnSeam; D3's N6 on #837), takes its
// address, or sets the manager's slinks or sdials (P4-4-DE PR 6b), so each
// test seam is false or nil, and slinks and sdials empty, in a node built
// without tests. sensorlink's exported seams (exportedSeams) are checked
// the same way where platform/node names them (D1's 7292801040 item 3 on
// #843). Control: the same check over a product file that sets one, one
// that fills slinks, one that fills sdials, one that sets a func seam and
// one that sets an exported sensorlink seam, each of which it finds.
//
// B2 (D6's 7294588545 section 1.2; D4-141 item 4.1.4) adds two classes, and two
// packages: every other package-level variable (a function variable
// declared with a value, and a tunable that is not a bool) is never
// assigned or has its address taken outside the tests, in platform/node,
// platform/sensorlink, platform/store and modules/security/collector.
// Controls: a product file that assigns each class, which it finds.
//
// The test globs every non-test file whatever its build tags, so two
// tagged files have writes it lets stand, each file by its path and only
// while its build line is exactly the one stated (C6), and each write by
// the name it writes (B1 on #869, D3's and D6's): the test-built node's
// sensorrig.go (otsec_rig && !otsec_testclock; brief P4-4-SB-W0) writes
// slinks and sdials, and the test clock's testclock.go (otsec_testclock;
// D4-40) writes nodeClock. Every other write in either file is found.
// Controls: each file's own lines in an untagged copy are found, each
// file with its build line removed has no write let stand, and a seam
// set in either file with its build line intact is found: D3's
// dialEntryUnchecked and D6's addrCheckOff in sensorrig.go, and D6's
// enrolKill in testclock.go.
func TestSensorSeamsUnsetInProduct(t *testing.T) {
	var found []string
	for _, dir := range seamDirs {
		got, n, err := seamDirWrites(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Fatalf("%s: no package-level variable found; the check reads nothing", dir)
		}
		found = append(found, got...)
	}
	if len(found) != 0 {
		t.Fatalf("test seams set outside the tests: %q", found)
	}
	t.Run("control: the exempt files", func(t *testing.T) {
		for path := range seamExemptLines {
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			src := string(b)
			if seamAllowed(path, src) == nil {
				t.Fatalf("%s has no write let stand as it stands", path)
			}
			bare := stripBuildLine(src)
			if bare == src {
				t.Fatalf("%s: no build line to remove", path)
			}
			if seamAllowed(path, bare) != nil {
				t.Errorf("%s with its build line removed still has writes let stand", path)
			}
			if seamAllowed(filepath.Join(filepath.Dir(path), "copy_"+filepath.Base(path)), src) != nil {
				t.Errorf("a copy of %s under another name has writes let stand", path)
			}
			// Its own lines, in a file that is not exempt, are found. The
			// package's declarations come with it, as the package gives them.
			srcs := []seamSrc{{name: "copy.go", src: bare}}
			for _, p := range []string{"sensormgr.go", "sensordial.go", "clock.go"} {
				d, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				srcs = append(srcs, seamSrc{name: p, src: string(d)})
			}
			if got, _, err := seamWrites(srcs); err != nil || !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "copy.go:") }) {
				t.Errorf("%s's lines in an untagged copy were not found (%v): %q", path, err, got)
			}
		}
	})
	t.Run("control: a seam set in an exempt file", func(t *testing.T) {
		for _, c := range []struct{ file, after, line string }{
			{"sensorrig.go", "ent, ok := ctx.Value(rigEntryKey{}).(rigEntry)\n", "\tdialEntryUnchecked = true\n"},
			{"sensorrig.go", "kinds := []authz.RequestKind{authz.KindNodeSensorEnrol, authz.KindNodeSensorRevoke}\n", "\taddrCheckOff = true\n"},
			{"testclock.go", "\tnodeClock = c\n", "\tenrolKill = true\n"},
		} {
			b, err := os.ReadFile(c.file)
			if err != nil {
				t.Fatal(err)
			}
			src := strings.ReplaceAll(string(b), "\r\n", "\n")
			if !strings.Contains(src, c.after) {
				t.Fatalf("%s: no line %q to set the seam after", c.file, c.after)
			}
			mutant := strings.Replace(src, c.after, c.after+c.line, 1)
			if seamAllowed(c.file, mutant) == nil {
				t.Fatalf("%s: the mutant lost its build line", c.file)
			}
			got, _, err := seamDirWrites(".", map[string]string{c.file: mutant})
			if err != nil || !slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, c.file+":") }) {
				t.Errorf("%s with %q: not found (%v): %q", c.file, strings.TrimSpace(c.line), err, got)
			}
		}
	})
	t.Run("control: B2's classes", func(t *testing.T) {
		for _, src := range []string{
			"package node\nvar enrolKill bool\nvar parseAuditRecord = audit.ParseRecord\nfunc f() { parseAuditRecord = nil }\n",
			"package node\nvar enrolKill bool\nvar RelayTimeout = 30 * time.Second\nfunc f() { RelayTimeout = 0 }\n",
			"package node\nvar enrolKill bool\nvar handshakeTimeout = 10 * time.Second\nfunc f() { p := &handshakeTimeout; *p = 0 }\n",
		} {
			if got, _, err := seamWrites([]seamSrc{{name: "product.go", src: src}}); err != nil || len(got) == 0 {
				t.Fatalf("the check found nothing in %q (%v)", src, err)
			}
		}
	})
	t.Run("control: a product file that sets one", func(t *testing.T) {
		for _, src := range []string{
			"package node\nvar enrolKill bool\nfunc f() { enrolKill = true }\n",
			"package node\nvar enrolKill bool\nfunc f() { p := &enrolKill; *p = true }\n",
			"package node\nvar enrolKill = true\n",
			"package node\nvar enrolKill bool\nfunc f(m *sensorManager) { m.slinks[\"x\"] = nil }\n",
			"package node\nvar enrolKill bool\nfunc f(m *sensorManager) { m.sdials[\"x\"] = nil }\n",
			"package node\nvar enrolKill bool\nvar fault func() error\nfunc f() { fault = nil }\n",
			"package node\nvar enrolKill bool\nfunc f() { sensorlink.StartHoldForked = true }\n",
			"package node\nvar enrolKill bool\nfunc f() { p := &sensorlink.StartHoldForked; *p = true }\n",
		} {
			if got, _, err := seamWrites([]seamSrc{{name: "product.go", src: src}}); err != nil || len(got) == 0 {
				t.Fatalf("the check found nothing in %q (%v)", src, err)
			}
		}
	})
}

// seamSrc is one file: its name, its text, and the names whose writes in
// it are let stand.
type seamSrc struct {
	name, src string
	allow     map[string]bool
}

// seamDirWrites is seamWrites over every non-test file of dir, each with
// the writes seamAllowed lets stand, and with replace's text in place of a
// file's, by its base name.
func seamDirWrites(dir string, replace map[string]string) (found []string, n int, err error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, 0, err
	}
	var srcs []seamSrc
	for _, p := range files {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		src, ok := replace[filepath.Base(p)]
		if !ok {
			b, err := os.ReadFile(p)
			if err != nil {
				return nil, 0, err
			}
			src = string(b)
		}
		srcs = append(srcs, seamSrc{name: p, src: src, allow: seamAllowed(p, src)})
	}
	return seamWrites(srcs)
}

// seamDirs are the packages TestSensorSeamsUnsetInProduct reads.
var seamDirs = []string{".", filepath.Join("..", "sensorlink"), filepath.Join("..", "store"), filepath.Join("..", "..", "modules", "security", "collector")}

// seamExemptLines are the tagged files with writes the check lets stand,
// each with the one build line under which it does, and seamExemptNames
// the names whose writes it lets stand in each.
var seamExemptLines = map[string]string{
	"sensorrig.go": "otsec_rig && !otsec_testclock",
	"testclock.go": "otsec_testclock",
}

var seamExemptNames = map[string][]string{
	"sensorrig.go": {"slinks", "sdials"},
	"testclock.go": {"nodeClock"},
}

// seamAllowed is the set of names whose writes the check lets stand in the
// file at path: seamExemptNames' when it is one of seamExemptLines, in
// this package, and its build line is exactly that file's; nil otherwise.
func seamAllowed(path, src string) map[string]bool {
	want, ok := seamExemptLines[path]
	if !ok || buildLine(src) != want {
		return nil
	}
	m := map[string]bool{}
	for _, nm := range seamExemptNames[path] {
		m[nm] = true
	}
	return m
}

// buildLine is the expression of src's //go:build line, "" when it has
// none before the package clause or it does not parse.
func buildLine(src string) string {
	for _, l := range strings.Split(src, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "package ") {
			return ""
		}
		if constraint.IsGoBuild(l) {
			x, err := constraint.Parse(l)
			if err != nil {
				return ""
			}
			return x.String()
		}
	}
	return ""
}

// stripBuildLine is src with its //go:build line removed.
func stripBuildLine(src string) string {
	lines := strings.Split(src, "\n")
	return strings.Join(slices.DeleteFunc(lines, func(l string) bool { return constraint.IsGoBuild(strings.TrimSpace(l)) }), "\n")
}

// exportedSeams are sensorlink's test seams that platform/node's tests set,
// so exported: each is a package-level bool of sensorlink, checked there as
// any seam, and here where a node file names it as sensorlink.Name.
var exportedSeams = map[string]bool{"StartHoldForked": true}

// seamWrites finds, in srcs, each package-level bool declared with a value,
// and each assignment to a package-level variable (a bool, a func declared
// with no value (D3's N6 on #837), and since B2 any other), address taken
// of one, or write to a field named slinks or sdials, other than a write
// of a name its file's allow set holds; n is the number of package-level
// variables declared.
func seamWrites(srcs []seamSrc) (found []string, n int, err error) {
	fset := token.NewFileSet()
	var files []*ast.File
	seams := map[string]bool{}
	for _, s := range srcs {
		f, err := parser.ParseFile(fset, s.name, s.src, 0)
		if err != nil {
			return nil, 0, err
		}
		files = append(files, f)
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.VAR {
				continue
			}
			for _, sp := range g.Specs {
				vs := sp.(*ast.ValueSpec)
				typ, _ := vs.Type.(*ast.Ident)
				lit := len(vs.Values) == 1 && len(vs.Names) == 1
				if lit {
					if id, ok := vs.Values[0].(*ast.Ident); ok && (id.Name == "true" || id.Name == "false") {
						found = append(found, fmt.Sprintf("%s: %s declared with a value", fset.Position(vs.Pos()), vs.Names[0].Name))
						continue
					}
				}
				if typ != nil && typ.Name == "bool" && len(vs.Values) != 0 {
					found = append(found, fmt.Sprintf("%s: %s declared with a value", fset.Position(vs.Pos()), vs.Names[0].Name))
					continue
				}
				// Every other package-level variable is a seam too: a
				// function variable declared with a value, or a tunable
				// that is not a bool (B2).
				for _, nm := range vs.Names {
					if nm.Name == "_" {
						continue
					}
					seams[nm.Name] = true
					n++
				}
			}
		}
	}
	isSeam := func(e ast.Expr) bool {
		if sel, ok := e.(*ast.SelectorExpr); ok {
			x, ok := sel.X.(*ast.Ident)
			return ok && x.Name == "sensorlink" && exportedSeams[sel.Sel.Name]
		}
		id, ok := e.(*ast.Ident)
		return ok && seams[id.Name]
	}
	isSlinks := func(e ast.Expr) bool {
		if ix, ok := e.(*ast.IndexExpr); ok {
			e = ix.X
		}
		sel, ok := e.(*ast.SelectorExpr)
		return ok && (sel.Sel.Name == "slinks" || sel.Sel.Name == "sdials")
	}
	// written is the name e writes: the variable's, or the field's.
	written := func(e ast.Expr) string {
		if ix, ok := e.(*ast.IndexExpr); ok {
			e = ix.X
		}
		switch x := e.(type) {
		case *ast.Ident:
			return x.Name
		case *ast.SelectorExpr:
			return x.Sel.Name
		}
		return ""
	}
	for i, f := range files {
		allow := srcs[i].allow
		ast.Inspect(f, func(nd ast.Node) bool {
			switch x := nd.(type) {
			case *ast.AssignStmt:
				for _, l := range x.Lhs {
					if (isSeam(l) || isSlinks(l)) && !allow[written(l)] {
						found = append(found, fmt.Sprintf("%s: assigned", fset.Position(l.Pos())))
					}
				}
			case *ast.UnaryExpr:
				if x.Op == token.AND && (isSeam(x.X) || isSlinks(x.X)) && !allow[written(x.X)] {
					found = append(found, fmt.Sprintf("%s: address taken", fset.Position(x.Pos())))
				}
			case *ast.KeyValueExpr:
				if id, ok := x.Key.(*ast.Ident); ok && (id.Name == "slinks" || id.Name == "sdials") && !allow[id.Name] {
					found = append(found, fmt.Sprintf("%s: slinks set in a literal", fset.Position(x.Pos())))
				}
			}
			return true
		})
	}
	return found, n, nil
}
