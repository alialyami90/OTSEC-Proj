package node

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/contracts/authz"
	c5 "otsec.local/otsec/contracts/store"
)

// TestSensorFoldGapBoundary: the fold reports a gap for a record above its
// position plus one, once for one record missing, and none for contiguous
// records. Controls: the source mutants ">=" for ">" (a gap at every
// record) and "through+2" for "through+1" (one record missing not seen).
func TestSensorFoldGapBoundary(t *testing.T) {
	t.Cleanup(func() { parseAuditRecord = audit.ParseRecord })
	parseAuditRecord = func([]byte) (*audit.Record, error) { return &audit.Record{}, nil }
	for name, c := range map[string]struct {
		seqs []uint64
		gaps int
	}{
		"contiguous":     {[]uint64{1, 2, 3, 4}, 0},
		"one missing":    {[]uint64{1, 2, 3, 5}, 1},
		"the first gone": {[]uint64{2, 3}, 1},
	} {
		gaps := 0
		f := &sensorFold{
			read: func(_ context.Context, after c5.Seq, max int) ([]c5.Stored, error) {
				var out []c5.Stored
				for _, s := range c.seqs {
					if s > after && len(out) < max {
						out = append(out, c5.Stored{Key: c5.Key{Seq: s}})
					}
				}
				return out, nil
			},
			last:  func(context.Context) (c5.Seq, error) { return c.seqs[len(c.seqs)-1], nil },
			raise: func(string, string) {},
			gap:   func() { gaps++ },
		}
		f.fold(bg)
		if f.unread != "" || f.through != c.seqs[len(c.seqs)-1] || gaps != c.gaps {
			t.Errorf("%s: unread %q, through %d, %d gaps, want %d", name, f.unread, f.through, gaps, c.gaps)
		}
	}
}

// TestSensorGapAfterRekey (D3's B1 of 7251815832 on #813): with the state
// unknown, a rekey re-enrols the sensor at generation 2; a sensor.revoked
// of its new pin is then lost to a gap (the fold's read drops its seq, as
// a prune past it would). The gap sets the re-enrolment aside: no link is
// handed it, and the sensor reads as unknown. Control: markUnknown's early
// return once Unknown is set (the source mutant "if f.Unknown { return }"),
// under which the revoked enrolment is handed.
func TestSensorGapAfterRekey(t *testing.T) {
	e := targetNode(t)
	if p := e.decide(enrolDecision(40, "1", testPin("a"), authz.SensorEnrolNew, e.pin)); p.state != partDone {
		t.Fatalf("the enrolment: %+v", p)
	}
	heldManager(e.r, func() { e.r.smgr.sstate.markUnknown() })
	b := testPin("b")
	if p := e.decide(enrolDecision(41, "2", b, authz.SensorEnrolRekey, e.pin)); p.state != partDone {
		t.Fatalf("the rekey with the state unknown: %+v", p)
	}
	var handed bool
	heldManager(e.r, func() { _, handed = e.r.smgr.sstate.linkEnrolment(sensorID) })
	if !handed {
		t.Fatal("the rekey's enrolment is not handed before the gap")
	}
	lost := lastAudit(t, e.r) + 1
	heldManager(e.r, func() {
		f := e.r.smgr.sfold
		read := f.read
		f.read = func(ctx context.Context, after c5.Seq, max int) ([]c5.Stored, error) {
			got, err := read(ctx, after, max)
			return slices.DeleteFunc(got, func(s c5.Stored) bool { return s.Key.Seq == lost }), err
		}
	})
	revokedRecord(t, e.r, b)
	if lastAudit(t, e.r) != lost {
		t.Fatalf("the revocation is not at seq %d", lost)
	}
	revokedRecord(t, e.r, testPin("after the gap"))
	sensorStep(t, e.r)
	var unknown bool
	heldManager(e.r, func() {
		_, handed = e.r.smgr.sstate.linkEnrolment(sensorID)
		unknown = e.r.smgr.sstate.unknownFor(sensorID)
	})
	t.Logf("after the gap: handed %v, unknownFor %v", handed, unknown)
	if handed || !unknown {
		t.Fatalf("after a gap over the rekey's revocation: handed %v, unknownFor %v", handed, unknown)
	}
}

// TestSensorGapAfterFill (D6's B1 of 7251417142 on #813): after F8 moved
// node-sensors to the head, sensors.json reads again at its old
// through_seq, with a sensor.revoked of the enrolled pin at a later seq
// that only the chain holds; the stream is then pruned past it. "after":
// the prune comes after the file loads, while the fold's read fails.
// "empty": the prune comes before the load and leaves the stream empty, so
// the load sees no first record (the node is not restarted, since a start
// appends records the load's old-file rule would see). In both, the next record read is above
// the fold's position, so the state is unknown, the revoked enrolment is
// set aside, and no link is handed it. Control: the source mutant that
// removes the gap check from readThrough (sensorstate.go), the load's
// old-file rule kept; the enrolment is then live and handed. "no-prune"
// is the leg that reads the revocation. Desk only: no sensor and no
// device.
func TestSensorGapAfterFill(t *testing.T) {
	for _, leg := range []string{"after", "empty", "no-prune"} {
		t.Run(leg, func(t *testing.T) {
			e := targetNode(t)
			a := testPin("a")
			if p := e.decide(enrolDecision(40, "1", a, authz.SensorEnrolNew, e.pin)); p.state != partDone {
				t.Fatalf("the enrolment: %+v", p)
			}
			path := filepath.Join(e.nc.Store.Dir, SensorsFileName)
			good, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			goodThrough := e.fileState(t).ThroughSeq
			e.r.Close()
			if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
			e.start(t)
			revokedRecord(t, e.r, a) // in the chain only: the file is unread
			for i := range 3 {
				revokedRecord(t, e.r, testPin(fmt.Sprint("later ", i)))
			}
			restore := pastFillQuota(e)
			sensorStep(t, e.r)
			restore()
			if got, last := sensorsCursor(t, e.r), lastAudit(t, e.r); got != last {
				t.Fatalf("past the fill: node-sensors at %d of %d", got, last)
			}
			switch leg {
			case "after":
				var read func(ctx context.Context, after c5.Seq, max int) ([]c5.Stored, error)
				heldManager(e.r, func() {
					f := e.r.smgr.sfold
					read = f.read
					f.read = func(context.Context, c5.Seq, int) ([]c5.Stored, error) {
						return nil, errors.New("test: the audit database is busy")
					}
				})
				if err := os.WriteFile(path, good, 0o600); err != nil {
					t.Fatal(err)
				}
				sensorStep(t, e.r)
				var through c5.Seq
				var unread string
				heldManager(e.r, func() {
					f := e.r.smgr.sfold
					through, unread = f.through, f.unread
					f.read = read
				})
				if through != c5.Seq(goodThrough) || unread != StateUnreadFoldRead {
					t.Fatalf("after the reload: fold through %d of the file's %d, unread %q", through, goodThrough, unread)
				}
				pruneAuditAll(t, e.r)
			case "empty":
				pruneAuditAll(t, e.r)
				if got, err := e.r.Store(AuditStream).Read(bg, AuditStream, 0, 1); err != nil || len(got) != 0 {
					t.Fatalf("after the prune the stream holds %d records (%v), want none", len(got), err)
				}
				if err := os.WriteFile(path, good, 0o600); err != nil {
					t.Fatal(err)
				}
				sensorStep(t, e.r)
			case "no-prune":
				if err := os.WriteFile(path, good, 0o600); err != nil {
					t.Fatal(err)
				}
				sensorStep(t, e.r)
			}
			revokedRecord(t, e.r, testPin("after the prune"))
			sensorStep(t, e.r)
			var handed bool
			heldManager(e.r, func() { _, handed = e.r.smgr.sstate.linkEnrolment(sensorID) })
			st := e.state()
			en := st.Sensors[sensorID]
			t.Logf("%s: unknown %v, enrolment %+v, pin revoked %v, an enrolment handed %v", leg, st.Unknown, en, slices.Contains(st.RevokedPins, a), handed)
			if handed || en != nil && en.State == sensorLive {
				t.Fatalf("%s: the revoked enrolment is live (unknown %v, %+v), an enrolment handed %v", leg, st.Unknown, en, handed)
			}
			if want := leg != "no-prune"; st.Unknown != want {
				t.Fatalf("%s: unknown %v, want %v", leg, st.Unknown, want)
			}
		})
	}
}
