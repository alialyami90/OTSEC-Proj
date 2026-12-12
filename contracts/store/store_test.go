package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"otsec.local/otsec/contracts/version"
)

func isCode(err error, c Code) bool { return errors.Is(err, &Error{Code: c}) }

func TestIdentifier(t *testing.T) {
	id, err := version.Parse(Identifier)
	if err != nil || id.Name != "store" || id.Major != 0 || id.Minor != 9 {
		t.Fatalf("Identifier %q: %+v %v", Identifier, id, err)
	}
}

func goodLayout() Layout {
	q := func(c StreamClass) Quota { return Quota{Class: c, Bytes: 1 << 30, WarnFraction: 0.8} }
	return Layout{Databases: []Database{
		{ID: "evidence", Writer: "ied", Streams: []StreamSpec{{"relay1/ser", ClassAdapterEvidence}}, Classes: []StreamClass{ClassAdapterEvidence}, Quotas: []Quota{q(ClassAdapterEvidence)}},
		{ID: "syslog", Writer: "telemetry", Streams: []StreamSpec{{"udp514/2488", ClassSyslogDatagram}, {"syslog-unknown/udp514", ClassSyslogUnknown}}, Classes: []StreamClass{ClassSyslogDatagram, ClassSyslogStream, ClassSyslogUnknown}, Quotas: []Quota{q(ClassSyslogDatagram), q(ClassSyslogStream), q(ClassSyslogUnknown)}},
		{ID: "audit", Writer: "security", Streams: []StreamSpec{{"audit", ClassAudit}}, Classes: []StreamClass{ClassAudit}, Quotas: []Quota{q(ClassAudit)}},
		{ID: "config", Writer: "ied", Streams: []StreamSpec{{"config/relay1", ClassConfiguration}}, Classes: []StreamClass{ClassConfiguration},
			Quotas: []Quota{{Class: ClassConfiguration, Bytes: 64 << 20, WarnFraction: 0.8, MaxRecordBytes: 512 << 10}}},
	}}
}

func TestLayout(t *testing.T) {
	if err := goodLayout().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Layout){
		"no writer":          func(l *Layout) { l.Databases[0].Writer = "" },
		"duplicate database": func(l *Layout) { l.Databases[1].ID = "evidence" },
		"stream in two": func(l *Layout) {
			l.Databases[1].Streams = append(l.Databases[1].Streams, StreamSpec{"relay1/ser", ClassSyslogStream})
		},
		"audit mixed": func(l *Layout) {
			l.Databases[2].Classes = append(l.Databases[2].Classes, ClassPlatform)
			l.Databases[2].Quotas = append(l.Databases[2].Quotas, Quota{Class: ClassPlatform, Bytes: 1, WarnFraction: 0.5})
		},
		"class without quota": func(l *Layout) { l.Databases[1].Quotas = l.Databases[1].Quotas[:1] },
		"quota for absent": func(l *Layout) {
			l.Databases[0].Quotas = append(l.Databases[0].Quotas, Quota{Class: ClassAudit, Bytes: 1, WarnFraction: 0.5})
		},
		"bad warn fraction": func(l *Layout) { l.Databases[0].Quotas[0].WarnFraction = 1 },
		"unknown class":     func(l *Layout) { l.Databases[0].Classes[0] = "video" },
		"two audit streams": func(l *Layout) {
			l.Databases[2].Streams = append(l.Databases[2].Streams, StreamSpec{"audit2", ClassAudit})
		},
		"no audit stream": func(l *Layout) { l.Databases = append(l.Databases[:2], l.Databases[3]) },
		// 0.4: configuration sits alone, and its quota carries a record
		// cap of at least MinRecordBytes and at most the quota.
		"configuration mixed": func(l *Layout) {
			l.Databases[3].Classes = append(l.Databases[3].Classes, ClassPlatform)
			l.Databases[3].Quotas = append(l.Databases[3].Quotas, Quota{Class: ClassPlatform, Bytes: 1, WarnFraction: 0.5})
		},
		"configuration without cap": func(l *Layout) { l.Databases[3].Quotas[0].MaxRecordBytes = 0 },
		"cap below minimum":         func(l *Layout) { l.Databases[3].Quotas[0].MaxRecordBytes = MinRecordBytes - 1 },
		"cap above quota":           func(l *Layout) { l.Databases[3].Quotas[0].MaxRecordBytes = 64<<20 + 1 },
		"event cap below minimum":   func(l *Layout) { l.Databases[0].Quotas[0].MaxRecordBytes = 1 },
		"stream class not held": func(l *Layout) {
			l.Databases[0].Streams = append(l.Databases[0].Streams, StreamSpec{"relay2/ser", ClassAudit})
		},
	} {
		l := goodLayout()
		mutate(&l)
		if err := l.Validate(); !isCode(err, CodeInvalid) {
			t.Errorf("%s: Validate = %v, want invalid", name, err)
		}
	}
}

func TestFullActions(t *testing.T) {
	want := map[StreamClass]FullAction{
		ClassAdapterEvidence: StopCollecting,
		ClassSyslogStream:    RefuseNew,
		ClassSyslogDatagram:  DropAndCount,
		ClassAudit:           FailClosed,
		ClassPlatform:        RefuseNew,
		ClassConfiguration:   StopCollecting,
		ClassSyslogUnknown:   DropAndCount,
		// 0.9
		ClassNetworkObservation: DropAndCount,
		ClassNetworkAlert:       DropAndCount,
	}
	for _, c := range Classes {
		got, err := ActionFor(c)
		if err != nil || got != want[c] {
			t.Errorf("ActionFor(%s) = %s, %v; want %s", c, got, err, want[c])
		}
	}
	if _, err := ActionFor("other"); err == nil {
		t.Error("unknown class accepted")
	}
}

func TestGroupOptionsRequireGrouping(t *testing.T) {
	if err := DefaultGroup.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, o := range []GroupOptions{{MaxEvents: 1, MaxWait: time.Millisecond}, {MaxEvents: 0, MaxWait: time.Millisecond}, {MaxEvents: 100}, {MaxEvents: 100, MaxWait: 2 * time.Second}, {MaxEvents: 100, MaxWait: time.Millisecond, MaxCommitBytes: MinRecordBytes - 1}} {
		if err := o.Validate(); err == nil {
			t.Errorf("%+v accepted", o)
		}
	}
}

// testStreams are the streams the tests' Logs write.
var testStreams = map[StreamID]StreamClass{
	"s": ClassAdapterEvidence, "t": ClassAdapterEvidence, "ok": ClassAdapterEvidence,
	"full": ClassSyslogStream, "audit": ClassAudit,
}

func rec(stream StreamID, s string) Record {
	return Record{Stream: stream, Class: ClassAdapterEvidence, Event: []byte(s)}
}

// gatedCommitter blocks inside CommitBatch until released, so a test can look
// at the caller while the commit has not yet returned.
type gatedCommitter struct {
	*fake
	entered chan struct{}
	release chan struct{}
}

func (g gatedCommitter) CommitBatch(ctx context.Context, s StreamID, recs []Record) (Commit, error) {
	g.entered <- struct{}{}
	<-g.release
	return g.fake.CommitBatch(ctx, s, recs)
}

func TestNoReceiptBeforeCommitReturns(t *testing.T) {
	f := newFake()
	g := gatedCommitter{f, make(chan struct{}, 1), make(chan struct{})}
	l, err := NewLog(g, f.node, testStreams, GroupOptions{MaxEvents: 2, MaxWait: time.Millisecond}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan Receipt, 1)
	go func() {
		r, err := l.Append(context.Background(), rec("s", "a"))
		if err != nil {
			t.Error(err)
		}
		got <- r
	}()
	<-g.entered // the commit has started and not returned
	select {
	case <-got:
		t.Fatal("Append returned a receipt while its commit had not returned")
	case <-time.After(50 * time.Millisecond):
	}
	close(g.release)
	r := <-got
	if r == nil || r.Key() != (Key{NodeID: f.node, Stream: "s", Seq: 1}) {
		t.Fatalf("receipt %v", r)
	}
	if len(f.events["s"]) != 1 {
		t.Fatal("receipt released for an event the store does not hold")
	}
}

func TestGroupCommit(t *testing.T) {
	f := newFake()
	l, _ := NewLog(f, f.node, testStreams, GroupOptions{MaxEvents: 10, MaxWait: time.Second}, nil)
	var wg sync.WaitGroup
	keys := make(chan Key, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := l.Append(context.Background(), rec("s", "x"))
			if err != nil {
				t.Error(err)
				return
			}
			keys <- r.Key()
		}()
	}
	wg.Wait()
	close(keys)
	if n := countCalls(f, "CommitBatch"); n != 1 {
		t.Fatalf("10 appends with MaxEvents 10 made %d commits, want 1", n)
	}
	var seqs []Seq
	for k := range keys {
		seqs = append(seqs, k.Seq)
	}
	slices.Sort(seqs)
	if !slices.Equal(seqs, []Seq{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}) {
		t.Fatalf("seqs %v", seqs)
	}

	// MaxWait commits a group that never fills.
	f2 := newFake()
	l2, _ := NewLog(f2, f2.node, testStreams, GroupOptions{MaxEvents: 100, MaxWait: 10 * time.Millisecond}, nil)
	if _, err := l2.Append(context.Background(), rec("s", "y")); err != nil {
		t.Fatal(err)
	}
	if n := countCalls(f2, "CommitBatch"); n != 1 {
		t.Fatalf("timer flush made %d commits", n)
	}
}

func countCalls(f *fake, name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == name {
			n++
		}
	}
	return n
}

// orderCommitter fails the test if a stream's commits ever overlap.
type orderCommitter struct {
	*fake
	busy    sync.Mutex
	first   chan struct{}
	entered chan struct{} // closed when the first commit has begun
	once    sync.Once
	t       *testing.T
}

func (o *orderCommitter) CommitBatch(ctx context.Context, s StreamID, recs []Record) (Commit, error) {
	if !o.busy.TryLock() {
		o.t.Error("two commits of one stream ran at once")
		return Commit{}, errInjected
	}
	defer o.busy.Unlock()
	o.once.Do(func() { close(o.entered); <-o.first }) // hold the first commit until the test lets go
	return o.fake.CommitBatch(ctx, s, recs)
}

// The test waits on observed states, not sleeps (D4-115 item 7): group 1
// is in its commit (entered), and records 2 and 3 are each in a group
// behind it (waitJoined) before group 1 is let go. Control: commitGroup
// with its wait for the previous group removed, under which a later group
// commits while group 1 is held, and the test fails.
func TestGroupsOfAStreamCommitInOrder(t *testing.T) {
	f := newFake()
	o := &orderCommitter{fake: f, first: make(chan struct{}), entered: make(chan struct{}), t: t}
	l, err := NewLog(o, f.node, testStreams, GroupOptions{MaxEvents: 2, MaxWait: 5 * time.Millisecond}, nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	appendRec := func(ev string) func() {
		return func() { l.Append(context.Background(), rec("s", ev)); done <- struct{}{} }
	}
	go appendRec("1")()
	select { // group 1 is flushed and held in its commit
	case <-o.entered:
	case <-time.After(30 * time.Second):
		t.Fatal("group 1's commit did not begin within 30s")
	}
	waitJoined(t, l, "s", appendRec("2"))
	waitJoined(t, l, "s", appendRec("3"))
	close(o.first)
	for i := 0; i < 3; i++ {
		<-done
	}
	var got []string
	for _, e := range f.events["s"] {
		got = append(got, string(e.Event))
	}
	if !slices.Equal(got, []string{"1", "2", "3"}) {
		t.Fatalf("group order not kept: %q", got)
	}
}

// waitJoined starts appendRec and waits until its record is in a group of
// stream: the pending group has one more record, or a new group is opened
// (l.tail changes). Log.Append does either in one critical section, and a
// new group's prev is the newest group then, so the record commits after
// every group before it.
func waitJoined(t *testing.T, l *Log, stream StreamID, appendRec func()) {
	t.Helper()
	l.mu.Lock()
	tail, g := l.tail[stream], l.pending[stream]
	n := 0
	if g != nil {
		n = len(g.recs)
	}
	l.mu.Unlock()
	go appendRec()
	deadline := time.Now().Add(30 * time.Second)
	for {
		l.mu.Lock()
		joined := l.tail[stream] != tail || (g != nil && len(g.recs) > n)
		l.mu.Unlock()
		if joined {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no record of %s queued after 30s", stream)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCommitFailuresStopTheLog(t *testing.T) {
	for name, tc := range map[string]struct {
		setup func(*fake)
		last  map[StreamID]Seq
		want  Code
	}{
		"commit error": {func(f *fake) { f.fail["CommitBatch"] = errInjected }, nil, CodeCommitFailed},
		"NORMAL":       {func(f *fake) { f.sync = SyncNormal }, nil, CodeCommitNotDurable},
		"unknown sync": {func(f *fake) { f.sync = SyncUnknown }, nil, CodeCommitNotDurable},
		"gap":          {func(f *fake) {}, map[StreamID]Seq{"s": 5}, CodeCommitMismatch},
	} {
		f := newFake()
		tc.setup(f)
		l, _ := NewLog(f, f.node, testStreams, GroupOptions{MaxEvents: 2, MaxWait: time.Millisecond}, tc.last)
		r, err := l.Append(context.Background(), rec("s", "a"))
		if r != nil || !isCode(err, tc.want) {
			t.Errorf("%s: Append = %v, %v; want no receipt and %s", name, r, err, tc.want)
		}
		delete(f.fail, "CommitBatch")
		f.sync = SyncFull
		if _, err := l.Append(context.Background(), rec("s", "b")); !isCode(err, CodeLogStopped) {
			t.Errorf("%s: Append after failure = %v, want log-stopped", name, err)
		}
	}
}

func TestAppendCancelledGivesNoReceipt(t *testing.T) {
	f := newFake()
	l, _ := NewLog(f, f.node, testStreams, GroupOptions{MaxEvents: 100, MaxWait: time.Second}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r, err := l.Append(ctx, rec("s", "a")); r != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("Append = %v, %v", r, err)
	}
}

// TestForgedReceiptIsUnusable checks the seal without calling a forged
// receipt's methods: recovering the nil dereference that call makes can
// corrupt the heap on windows/amd64 (golang/go#81238, D4-147 item 3.3,
// D4-148 item 3.5). Receipt has an unexported method, so a type outside
// this package satisfies it only by embedding a Receipt. That is all the
// seal gives: such a type may declare its own Key and yield any key (D3 on
// #905). The check is shown rejecting the seal removed and the seal
// exported, and the forged value below holds a nil Receipt, which the test
// checks without calling it.
func TestForgedReceiptIsUnusable(t *testing.T) {
	sealed := func(it reflect.Type) bool {
		for i := range it.NumMethod() {
			if it.Method(i).Name != "" { // CONTROL: any method counts as a seal
				return true
			}
		}
		return false
	}
	if !sealed(reflect.TypeFor[Receipt]()) {
		t.Fatal("Receipt has no unexported method: a type outside the package can implement it without embedding one")
	}
	if sealed(reflect.TypeFor[interface {
		Key() Key
		CommittedAt() time.Time
	}]()) {
		t.Fatal("the check passed a Receipt with the seal removed")
	}
	if sealed(reflect.TypeFor[interface {
		Key() Key
		CommittedAt() time.Time
		Sealed()
	}]()) {
		t.Fatal("the check passed a Receipt with the seal exported")
	}
	type forged struct{ Receipt }
	var r Receipt = forged{}
	if r.(forged).Receipt != nil {
		t.Fatal("the forged receipt holds a non-nil Receipt")
	}
}

func TestRecordValidate(t *testing.T) {
	for _, r := range []Record{{Class: ClassAudit, Event: []byte("x")}, {Stream: "s", Event: []byte("x")}, {Stream: "s", Class: ClassAudit}} {
		if err := r.Validate(); err == nil {
			t.Errorf("%+v accepted", r)
		}
	}
}

func TestCursors(t *testing.T) {
	f := newFake()
	f.seed("s", 10, f.now)
	ctx := context.Background()
	if err := f.SaveCursor(ctx, Cursor{"up", "s", 6}); err != nil {
		t.Fatal(err)
	}
	if err := f.SaveCursor(ctx, Cursor{"up", "s", 5}); !isCode(err, CodeCursorRegress) {
		t.Errorf("regress: %v", err)
	}
	if err := f.SaveCursor(ctx, Cursor{"up", "s", 11}); !isCode(err, CodeCursorAhead) {
		t.Errorf("ahead: %v", err)
	}
}

func TestComputeBoundary(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	old := f.now.Add(-2 * time.Hour)
	f.seed("s", 4, old)   // seqs 1-4, outside a 1 h window
	f.seed("s", 6, f.now) // seqs 5-10
	req := Consumer{ID: "central", Stream: "s", Delivery: Required}
	be := Consumer{ID: "rfc5425", Stream: "s", Delivery: BestEffort, ReplayWindow: time.Hour}

	b, err := ComputeBoundary(ctx, f, f, []Consumer{req}, "s", ClassAdapterEvidence, f.now)
	if err != nil || b.Through() != 0 {
		t.Fatalf("required consumer with no cursor: %v %v, want 0", b, err)
	}
	f.SaveCursor(ctx, Cursor{"central", "s", 8})
	b, _ = ComputeBoundary(ctx, f, f, []Consumer{req, be}, "s", ClassAdapterEvidence, f.now)
	if b.Through() != 4 {
		t.Fatalf("required at 8, best-effort window ends at 4: got %d", b.Through())
	}
	// A best-effort cursor means "sent", not "delivered": it never makes
	// events inside the replay window prunable (A4 review of C5, change 1).
	f.SaveCursor(ctx, Cursor{"rfc5425", "s", 10})
	b, _ = ComputeBoundary(ctx, f, f, []Consumer{req, be}, "s", ClassAdapterEvidence, f.now)
	if b.Through() != 4 {
		t.Fatalf("best-effort cursor 10 inside its window moved the boundary to %d, want 4", b.Through())
	}
	if _, err := ComputeBoundary(ctx, f, f, nil, "s", ClassAdapterEvidence, f.now); !isCode(err, CodeNoConsumers) {
		t.Fatalf("no consumers: %v", err)
	}
	for _, c := range []Consumer{{ID: "x", Stream: "s", Delivery: Required, ReplayWindow: time.Hour}, {ID: "x", Stream: "s", Delivery: BestEffort}, {ID: "x", Stream: "s", Delivery: "sometimes"}} {
		if _, err := ComputeBoundary(ctx, f, f, []Consumer{c}, "s", ClassAdapterEvidence, f.now); !isCode(err, CodeInvalid) {
			t.Errorf("consumer %+v accepted", c)
		}
	}
}

// The boundary is read from persisted cursors on every call: a cursor the
// forwarder holds in memory but has not saved moves nothing.
func TestBoundaryIgnoresUnpersistedCursor(t *testing.T) {
	ctx := context.Background()
	f := newFake()
	f.seed("s", 10, f.now)
	f.SaveCursor(ctx, Cursor{"central", "s", 3})
	inMemory := Cursor{"central", "s", 9} // sent and confirmed, not yet saved
	_ = inMemory
	b, _ := ComputeBoundary(ctx, f, f, []Consumer{{ID: "central", Stream: "s", Delivery: Required}}, "s", ClassAdapterEvidence, f.now)
	if b.Through() != 3 {
		t.Fatalf("boundary %d, want the persisted 3", b.Through())
	}
	f.PruneStep(ctx, b, 100)
	if got := f.retained("s"); got[0] != 4 {
		t.Fatalf("pruned past the persisted cursor: first retained %d", got[0])
	}
}

// Startup.

func policy() StartupPolicy {
	return StartupPolicy{
		Streams:                []StreamSpec{{"s", ClassAdapterEvidence}},
		Consumers:              []Consumer{{ID: "central", Stream: "s", Delivery: Required}},
		RecoveryReserveBytes:   512 << 10,
		LastResortReserveBytes: 128 << 10,
		OpenHeadroomBytes:      96 << 10,
		PruneStepEvents:        50,
		CompactStepPages:       32,
		PruneTarget:            0.8,
		Now:                    func() time.Time { return time.Date(2026, 10, 24, 12, 0, 0, 0, time.UTC) },
	}
}

// existing returns a fake whose earlier run left a store and both reserves,
// with the disk full.
func existing() *fake {
	f := newFake()
	f.seed("s", 200, f.now)
	f.reserves[ReserveRecovery] = true
	f.reserves[ReserveLastResort] = true
	f.free = 0
	return f
}

func indexOf(calls []string, name string) int { return slices.Index(calls, name) }

func hasAlarm(r Report, c AlarmCode) bool {
	return slices.ContainsFunc(r.Alarms, func(a Alarm) bool { return a.Code == c })
}

func TestStartupOrder(t *testing.T) {
	f := existing()
	r := RunStartup(context.Background(), f, policy())
	if r.Mode != ModeCollecting || r.Err != nil {
		t.Fatalf("mode %s err %v steps %+v", r.Mode, r.Err, r.Steps)
	}
	want := []string{"Lock", "StoreExists", "ReserveExists:recovery", "ReserveExists:last-resort", "ReleaseReserve:recovery", "FreeBytes", "Open", "CheckSettings", "QuickCheck"}
	if got := f.calls[:len(want)]; !slices.Equal(got, want) {
		t.Fatalf("calls %v, want prefix %v", got, want)
	}
	if indexOf(f.calls, "CreateReserve:recovery") < indexOf(f.calls, "Open") {
		t.Fatal("reserve re-created before the store was opened")
	}
	if len(f.violations) > 0 {
		t.Fatal(f.violations)
	}
	if !f.reserves[ReserveRecovery] || !f.reserves[ReserveLastResort] || r.Store == nil || r.Unlock == nil {
		t.Fatalf("after startup: reserves %v store %v", f.reserves, r.Store)
	}
}

func TestStartupNewStore(t *testing.T) {
	f := newFake()
	r := RunStartup(context.Background(), f, policy())
	if r.Mode != ModeCollecting || !f.reserves[ReserveRecovery] || !f.reserves[ReserveLastResort] {
		t.Fatalf("new store: mode %s reserves %v steps %+v", r.Mode, f.reserves, r.Steps)
	}
	if indexOf(f.calls, "ReleaseReserve:recovery") >= 0 {
		t.Fatal("released a reserve that did not exist")
	}
}

// Every step before the open, made to fail, stops startup without opening
// the store. A failed reserve release in particular never continues.
func TestStartupFailsClosedBeforeOpen(t *testing.T) {
	for _, step := range []struct {
		call  string
		step  Step
		alarm AlarmCode
	}{
		{"Lock", StepLock, AlarmLockFailed},
		{"StoreExists", StepInspect, AlarmInspectFailed},
		{"ReserveExists:recovery", StepInspect, AlarmInspectFailed},
		{"ReserveExists:last-resort", StepInspect, AlarmInspectFailed},
		{"ReleaseReserve:recovery", StepReleaseReserve, AlarmReserveReleaseFailed},
		{"FreeBytes", StepHeadroom, AlarmInspectFailed},
	} {
		f := existing()
		f.fail[step.call] = errInjected
		r := RunStartup(context.Background(), f, policy())
		if r.Mode != ModeFailed || !isCode(r.Err, CodeStartupFailed) || !errors.Is(r.Err, errInjected) {
			t.Errorf("%s: mode %s err %v", step.call, r.Mode, r.Err)
		}
		if indexOf(f.calls, "Open") >= 0 || r.Store != nil {
			t.Errorf("%s failed but the store was opened", step.call)
		}
		last := r.Steps[len(r.Steps)-1]
		if last.Step != step.step || last.Err == nil || !hasAlarm(r, step.alarm) {
			t.Errorf("%s: last step %+v alarms %v", step.call, last, r.Alarms)
		}
	}
}

func TestStartupFailsAtOrAfterOpen(t *testing.T) {
	for _, step := range []struct {
		call  string
		step  Step
		alarm AlarmCode
	}{
		{"Open", StepOpen, AlarmOpenFailed},
		{"CheckSettings", StepSettings, AlarmSettingsInvalid},
		{"QuickCheck", StepIntegrity, AlarmIntegrityFailed},
	} {
		f := existing()
		f.fail[step.call] = errInjected
		r := RunStartup(context.Background(), f, policy())
		if r.Mode != ModeFailed || r.Store != nil || !hasAlarm(r, step.alarm) {
			t.Errorf("%s: mode %s store %v alarms %v", step.call, r.Mode, r.Store, r.Alarms)
		}
		if indexOf(f.calls, "PruneStep") >= 0 || indexOf(f.calls, "CreateReserve:recovery") >= 0 {
			t.Errorf("%s failed but startup went on to prune or re-create reserves", step.call)
		}
	}
}

// Failures after the store is open and checked leave it open for draining,
// with collectors not started.
func TestStartupDegradesToDrainOnly(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*fake)
		alarm AlarmCode
	}{
		{"prune", func(f *fake) { f.fail["PruneStep"] = errInjected }, AlarmPruneFailed},
		{"compact", func(f *fake) { f.fail["CompactStep"] = errInjected }, AlarmCompactFailed},
		{"recreate", func(f *fake) { f.fail["CreateReserve:recovery"] = errInjected }, AlarmReserveRecreateFailed},
	} {
		f := existing()
		f.cursors["s"] = map[ConsumerID]Seq{"central": 150}
		f.limit = 200 * f.eventSize // full, so startup prunes
		tc.setup(f)
		r := RunStartup(context.Background(), f, policy())
		if r.Mode != ModeDrainOnly || r.Store == nil || !hasAlarm(r, tc.alarm) || !hasAlarm(r, AlarmDrainOnly) {
			t.Errorf("%s: mode %s store %v alarms %v", tc.name, r.Mode, r.Store, r.Alarms)
		}
	}
}

func TestStartupBlockedWithoutHeadroom(t *testing.T) {
	f := existing()
	f.reserves[ReserveRecovery] = false
	f.reserves[ReserveLastResort] = false // both used up by earlier runs
	f.free = 28672                        // F-013: less than a -shm region
	r := RunStartup(context.Background(), f, policy())
	if r.Mode != ModeBlocked || r.Store != nil || !hasAlarm(r, AlarmOpenBlocked) || !hasAlarm(r, AlarmReserveMissing) {
		t.Fatalf("mode %s alarms %v", r.Mode, r.Alarms)
	}
	if indexOf(f.calls, "Open") >= 0 {
		t.Fatal("store opened below the open headroom")
	}
	if r.Unlock == nil {
		t.Fatal("blocked startup must keep the lock")
	}
}

// F-013's condition: the store exists and the recovery reserve does not.
// Startup releases the last-resort reserve, opens, and recovers.
func TestStartupNoRecoveryReserve(t *testing.T) {
	f := existing()
	f.reserves[ReserveRecovery] = false
	f.cursors["s"] = map[ConsumerID]Seq{"central": 150}
	f.limit = 200 * f.eventSize
	p := policy()
	p.PruneTarget = 0.5
	r := RunStartup(context.Background(), f, p)
	if indexOf(f.calls, "ReleaseReserve:last-resort") > indexOf(f.calls, "Open") || indexOf(f.calls, "ReleaseReserve:last-resort") < 0 {
		t.Fatalf("last-resort reserve not released before open: %v", f.calls)
	}
	if len(f.violations) > 0 {
		t.Fatal(f.violations)
	}
	if r.Mode != ModeCollecting || !hasAlarm(r, AlarmReserveMissing) || !f.reserves[ReserveRecovery] || !f.reserves[ReserveLastResort] {
		t.Fatalf("mode %s reserves %v alarms %v steps %+v", r.Mode, f.reserves, r.Alarms, r.Steps)
	}

	// Nothing confirmed, so nothing can be pruned and the reserve cannot be
	// re-created: the store stays open to drain, collectors stay off.
	f = existing()
	f.reserves[ReserveRecovery] = false
	f.limit = 200 * f.eventSize
	r = RunStartup(context.Background(), f, policy())
	if r.Mode != ModeDrainOnly || r.Store == nil || !hasAlarm(r, AlarmReserveRecreateFailed) {
		t.Fatalf("unconfirmed store: mode %s alarms %v", r.Mode, r.Alarms)
	}
	if got := f.retained("s"); len(got) != 200 {
		t.Fatalf("pruned %d unconfirmed events", 200-len(got))
	}
}

// R-A5-5: a recovery that dies part-way through pruning and is run again
// never prunes past the persisted cursors, because the boundary is
// recomputed from them before every step.
func TestInterruptedPruneNeverPassesCursor(t *testing.T) {
	f := existing()
	f.cursors["s"] = map[ConsumerID]Seq{"central": 120}
	f.limit = 200 * f.eventSize
	f.pruneLimit = 1 // dies after one 50-event step
	p := policy()
	p.PruneTarget = 0.3 // asks for more than the cursor allows
	r := RunStartup(context.Background(), f, p)
	if r.Mode != ModeDrainOnly {
		t.Fatalf("first run: mode %s", r.Mode)
	}
	f.pruneLimit = 0
	RunStartup(context.Background(), f, p) // the restart
	got := f.retained("s")
	if len(got) == 0 || got[0] != 121 || got[len(got)-1] != 200 {
		t.Fatalf("after two runs retained %v..%v, want 121..200", got[0], got[len(got)-1])
	}
}

func TestStartupPolicyValidate(t *testing.T) {
	for name, mutate := range map[string]func(*StartupPolicy){
		"no streams":            func(p *StartupPolicy) { p.Streams = nil },
		"headroom below a -shm": func(p *StartupPolicy) { p.OpenHeadroomBytes = 32 << 10 },
		"last-resort too small": func(p *StartupPolicy) { p.LastResortReserveBytes = p.OpenHeadroomBytes - 1 },
		"no recovery reserve":   func(p *StartupPolicy) { p.RecoveryReserveBytes = 0 },
		"one large prune":       func(p *StartupPolicy) { p.PruneStepEvents = 100000 },
		"prune target 1":        func(p *StartupPolicy) { p.PruneTarget = 1 },
		"bad consumer":          func(p *StartupPolicy) { p.Consumers[0].Delivery = "" },
		"zero compaction step":  func(p *StartupPolicy) { p.CompactStepPages = 0 },
		// 0.4: the reserve covers the largest commit, down to the
		// smallest cap.
		"reserve below the largest commit": func(p *StartupPolicy) {
			p.WALBoundBytes, p.LargestCommitBytes, p.LargestCommitRecords = 512<<10, 512<<10, 1
			p.RecoveryReserveBytes = RecoveryReserveFor(512<<10, 512<<10, 1) - 1
		},
		"reserve below the smallest cap": func(p *StartupPolicy) {
			p.WALBoundBytes, p.LargestCommitBytes, p.LargestCommitRecords = 512<<10, MinRecordBytes, 1
			p.RecoveryReserveBytes = 2 * 512 << 10 // the 0.3 rule alone
		},
		"largest commit without a WAL bound": func(p *StartupPolicy) {
			p.LargestCommitBytes, p.LargestCommitRecords, p.RecoveryReserveBytes = MinRecordBytes, 1, 64<<20
		},
		// 0.5: the record count is part of the rule and set with the rest.
		"largest commit without its records": func(p *StartupPolicy) {
			p.WALBoundBytes, p.LargestCommitBytes, p.RecoveryReserveBytes = 512<<10, MinRecordBytes, 64<<20
		},
		"reserve below the rows": func(p *StartupPolicy) {
			p.WALBoundBytes, p.LargestCommitBytes, p.LargestCommitRecords = 512<<10, 1<<20, 2048
			p.RecoveryReserveBytes = RecoveryReserveFor(512<<10, 1<<20, 2048) - 1
		},
	} {
		p := policy()
		mutate(&p)
		f := existing()
		r := RunStartup(context.Background(), f, p)
		if r.Mode != ModeFailed || len(f.calls) != 0 {
			t.Errorf("%s: mode %s calls %v", name, r.Mode, f.calls)
		}
	}
}

// A reserve at the 0.4 rule is accepted.
func TestStartupPolicyReserveRule(t *testing.T) {
	p := policy()
	p.WALBoundBytes, p.LargestCommitBytes, p.LargestCommitRecords = 512<<10, 512<<10, 1
	p.RecoveryReserveBytes = RecoveryReserveFor(512<<10, 512<<10, 1)
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestErrorText(t *testing.T) {
	err := errf(CodeCursorAhead, errInjected, "stream %s", "s")
	if !strings.Contains(err.Error(), "cursor-ahead") || !errors.Is(err, errInjected) {
		t.Fatal(err)
	}
}

func capture(b string) *Capture {
	sum := sha256.Sum256([]byte(b))
	return &Capture{SHA256: hex.EncodeToString(sum[:]), Bytes: []byte(b)}
}

func TestAppendBatch(t *testing.T) {
	f := newFake()
	l, _ := NewLog(f, f.node, testStreams, GroupOptions{MaxEvents: 100, MaxWait: time.Second}, nil)
	// One record waits in a group; the batch must commit after it.
	first := make(chan Receipt)
	waitQueued(t, l, "s", func() { r, _ := l.Append(context.Background(), rec("s", "single")); first <- r })
	report := capture("SER report bytes")
	recs := []Record{rec("s", "row1"), rec("s", "row2"), rec("s", "row3")}
	for i := range recs {
		recs[i].Capture = report
	}
	recs[2].SourceCursor = []byte("row 3")
	got, err := l.AppendBatch(context.Background(), recs)
	if err != nil {
		t.Fatal(err)
	}
	if r := <-first; r.Key().Seq != 1 {
		t.Fatalf("waiting record got seq %d, want 1", r.Key().Seq)
	}
	for i, r := range got {
		if r.Key().Seq != Seq(i+2) {
			t.Fatalf("batch receipt %d has seq %d", i, r.Key().Seq)
		}
	}
	if n := countCalls(f, "CommitBatch"); n != 2 {
		t.Fatalf("%d commits, want 2 (the waiting group, then the batch)", n)
	}
	ev := f.events["s"]
	if ev[3].EvidenceRef != EvidenceRef(report.SHA256) || string(ev[3].SourceCursor) != "row 3" {
		t.Fatalf("batch stored without its capture or cursor: %+v", ev[3])
	}
	if c, err := f.ReadCapture(context.Background(), ev[1].EvidenceRef); err != nil || string(c.Bytes) != "SER report bytes" {
		t.Fatalf("capture: %v %v", c, err)
	}

	for name, bad := range map[string][]Record{
		"empty":         nil,
		"mixed streams": {rec("s", "a"), rec("t", "b")},
		"bad digest":    {{Stream: "s", Class: ClassAdapterEvidence, Event: []byte("x"), Capture: &Capture{SHA256: "00", Bytes: []byte("x")}}},
		"stream colon":  {rec("s:1", "a")},
	} {
		if _, err := l.AppendBatch(context.Background(), bad); !isCode(err, CodeInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// waitQueued starts appendRec in a goroutine and returns once its record has
// joined a group of l. Append sets l.tail in the same critical section that
// adds the record to its group, so the record is then ahead of any later
// AppendBatch on the stream, whether its group is still pending or MaxWait
// has already flushed it. This holds only for a stream with no earlier group:
// a record that joins a group already open leaves l.tail as it was, so the
// helper refuses a stream that already has one (D3's N1 on #729).
func waitQueued(t *testing.T, l *Log, stream StreamID, appendRec func()) {
	t.Helper()
	l.mu.Lock()
	had := l.tail[stream] != nil
	l.mu.Unlock()
	if had {
		t.Fatalf("waitQueued: stream %s already has a group, so a new record would not show", stream)
	}
	go appendRec()
	deadline := time.Now().Add(30 * time.Second)
	for {
		l.mu.Lock()
		queued := l.tail[stream] != nil
		l.mu.Unlock()
		if queued {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no record of %s queued after 30s", stream)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestNewLogRejectsBadNodeID(t *testing.T) {
	for _, n := range []NodeID{"", "Site-A", "site_a", "-a"} {
		if _, err := NewLog(newFake(), n, testStreams, DefaultGroup, nil); !isCode(err, CodeInvalid) {
			t.Errorf("node %q: %v", n, err)
		}
	}
}

func TestKeyText(t *testing.T) {
	if s := (Key{NodeID: "site-a-node1", Stream: "relay1/ser", Seq: 7}).String(); s != "site-a-node1:relay1/ser:7" {
		t.Fatal(s)
	}
}

func TestReleaseOfLastResortFailingStopsStartup(t *testing.T) {
	f := existing()
	f.reserves[ReserveRecovery] = false
	f.fail["ReleaseReserve:last-resort"] = errInjected
	r := RunStartup(context.Background(), f, policy())
	if r.Mode != ModeFailed || indexOf(f.calls, "Open") >= 0 || !hasAlarm(r, AlarmReserveReleaseFailed) {
		t.Fatalf("mode %s calls %v alarms %v", r.Mode, f.calls, r.Alarms)
	}
}

func TestOnlyCollectingAcceptsEvents(t *testing.T) {
	for m, want := range map[Mode]bool{ModeCollecting: true, ModeDrainOnly: false, ModeBlocked: false, ModeFailed: false} {
		if m.AcceptsEvents() != want {
			t.Errorf("%s.AcceptsEvents() = %v", m, !want)
		}
	}
}

// Leaving blocked: Resume opens the store only once free space reaches the
// headroom, and keeps the lock it already holds.
func TestResumeFromBlocked(t *testing.T) {
	f := existing()
	f.reserves[ReserveRecovery] = false
	f.reserves[ReserveLastResort] = false
	f.free = 28672
	f.cursors["s"] = map[ConsumerID]Seq{"central": 200}
	p := policy()
	r := RunStartup(context.Background(), f, p)
	if r.Mode != ModeBlocked {
		t.Fatalf("mode %s", r.Mode)
	}
	again := Resume(context.Background(), f, p, r) // nothing freed yet
	if again.Mode != ModeBlocked || indexOf(f.calls, "Open") >= 0 {
		t.Fatalf("resumed without headroom: mode %s", again.Mode)
	}
	f.free = 1 << 20 // an operator freed space outside the store
	f.calls = nil
	next := Resume(context.Background(), f, p, again)
	if next.Mode != ModeCollecting || indexOf(f.calls, "Lock") >= 0 || next.Unlock == nil {
		t.Fatalf("mode %s calls %v", next.Mode, f.calls)
	}
	if c, ok := ModeChangeOf(again, next, f.now); !ok || c.From != ModeBlocked || c.To != ModeCollecting {
		t.Fatalf("mode change %+v %v", c, ok)
	}
}

// Leaving drain-only: once forwarding confirms events, Resume prunes them,
// re-creates the reserves and allows collection again.
func TestResumeFromDrainOnly(t *testing.T) {
	f := existing()
	f.reserves[ReserveRecovery] = false
	f.limit = 200 * f.eventSize
	p := policy()
	p.PruneTarget = 0.5                         // pruning to 100 events frees room for the reserve
	r := RunStartup(context.Background(), f, p) // nothing confirmed yet
	if r.Mode != ModeDrainOnly {
		t.Fatalf("mode %s", r.Mode)
	}
	if again := Resume(context.Background(), f, p, r); again.Mode != ModeDrainOnly {
		t.Fatalf("left drain-only with nothing confirmed: %s", again.Mode)
	}
	if err := r.Store.SaveCursor(context.Background(), Cursor{"central", "s", 180}); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	next := Resume(context.Background(), f, p, r)
	if next.Mode != ModeCollecting || !f.reserves[ReserveRecovery] || indexOf(f.calls, "Open") >= 0 {
		t.Fatalf("mode %s reserves %v calls %v", next.Mode, f.reserves, f.calls)
	}
	if got := f.retained("s"); got[0] <= 1 || got[0] > 181 {
		t.Fatalf("first retained %d", got[0])
	}
}

// errBusy is an open that failed only because the database was busy, as
// an implementation reports it (0.2).
var errBusy = fmt.Errorf("open: %w", &Error{Code: CodeOpenBusy, Err: errInjected})

// 0.2: an open that was only busy is retried by Resume, from the headroom
// check, under the lock already held, with no reserve released again; a
// retry that is busy again stays failed and retryable.
func TestResumeRetriesBusyOpen(t *testing.T) {
	f := existing()
	f.fail["Open"] = errBusy
	p := policy()
	r := RunStartup(context.Background(), f, p)
	if r.Mode != ModeFailed || !r.OpenBusy() || r.Unlock == nil || !hasAlarm(r, AlarmOpenFailed) {
		t.Fatalf("mode %s busy %v alarms %v", r.Mode, r.OpenBusy(), r.Alarms)
	}
	// The fake's calls are kept, not reset, so its check that the store is
	// opened only after a reserve was released sees the first run's release.
	n := len(f.calls)
	again := Resume(context.Background(), f, p, r) // still busy
	if again.Mode != ModeFailed || !again.OpenBusy() || again.Unlock == nil {
		t.Fatalf("busy retry: mode %s busy %v", again.Mode, again.OpenBusy())
	}
	if got, want := f.calls[n:], []string{"FreeBytes", "Open"}; !slices.Equal(got, want) {
		t.Fatalf("busy retry calls %v, want %v", got, want)
	}
	delete(f.fail, "Open")
	n = len(f.calls)
	next := Resume(context.Background(), f, p, again)
	if next.Mode != ModeCollecting || next.Store == nil || next.Unlock == nil || next.OpenBusy() {
		t.Fatalf("mode %s calls %v", next.Mode, f.calls[n:])
	}
	if got := f.calls[n:]; got[0] != "FreeBytes" || indexOf(got, "Lock") >= 0 || indexOf(got, "StoreExists") >= 0 ||
		slices.ContainsFunc(got, func(c string) bool { return strings.HasPrefix(c, "ReleaseReserve") }) {
		t.Fatalf("retry repeated a step before the headroom check: %v", got)
	}
	if len(f.violations) > 0 {
		t.Fatal(f.violations)
	}
	if c, ok := ModeChangeOf(again, next, f.now); !ok || c.From != ModeFailed || c.To != ModeCollecting {
		t.Fatalf("mode change %+v %v", c, ok)
	}
}

// A busy retry with too little free space waits in ModeBlocked, as a
// first open would; it never opens below the headroom.
func TestResumeBusyOpenBelowHeadroom(t *testing.T) {
	f := existing()
	f.fail["Open"] = errBusy
	p := policy()
	r := RunStartup(context.Background(), f, p)
	delete(f.fail, "Open")
	f.free = p.OpenHeadroomBytes - 1
	f.calls = nil
	if next := Resume(context.Background(), f, p, r); next.Mode != ModeBlocked || indexOf(f.calls, "Open") >= 0 {
		t.Fatalf("mode %s calls %v", next.Mode, f.calls)
	}
}

// Every other failure stays failed: no call, prev unchanged. That covers
// each step before the open, an open that failed for another reason, and
// a busy error from a step after the open, which is not an open that was
// only busy.
func TestResumeLeavesOtherFailuresAlone(t *testing.T) {
	for _, c := range []struct {
		call string
		err  error
	}{
		{"Lock", errBusy},
		{"StoreExists", errBusy},
		{"ReserveExists:recovery", errBusy},
		{"ReleaseReserve:recovery", errBusy},
		{"FreeBytes", errBusy},
		{"Open", errInjected},
		{"Open", fmt.Errorf("open: %w", &Error{Code: CodeInvalid, Err: errInjected})},
		{"CheckSettings", errBusy},
		{"QuickCheck", errBusy},
	} {
		f := existing()
		f.fail[c.call] = c.err
		r := RunStartup(context.Background(), f, policy())
		if r.Mode != ModeFailed || r.OpenBusy() {
			t.Errorf("%s %v: mode %s busy %v", c.call, c.err, r.Mode, r.OpenBusy())
			continue
		}
		delete(f.fail, c.call)
		f.calls = nil
		if next := Resume(context.Background(), f, policy(), r); next.Mode != ModeFailed || len(f.calls) != 0 {
			t.Errorf("%s %v: resumed to %s with calls %v", c.call, c.err, next.Mode, f.calls)
		}
	}
}

func TestResumeLeavesOtherModesAlone(t *testing.T) {
	for _, m := range []Mode{ModeCollecting, ModeFailed} {
		f := existing()
		if r := Resume(context.Background(), f, policy(), Report{Mode: m}); r.Mode != m || len(f.calls) != 0 {
			t.Errorf("%s: %s %v", m, r.Mode, f.calls)
		}
	}
}

// A6 review of C5, change 1: class belongs to the stream.
func TestLogRefusesClassNotOfItsStream(t *testing.T) {
	f := auditFake()
	l, _ := NewLog(f, f.node, map[StreamID]StreamClass{"sel751-feeder1/ser": ClassAdapterEvidence, "node/audit": ClassAudit}, DefaultGroup, nil)
	ctx := context.Background()
	ran := false
	err := AuditBeforeAct(ctx, l, Record{Stream: "sel751-feeder1/ser", Class: ClassAudit, Event: []byte("op")}, func(Receipt) error { ran = true; return nil })
	if ran || !isCode(err, CodeInvalid) {
		t.Fatalf("audit record on an evidence stream: ran %v err %v", ran, err)
	}
	if _, err := l.Append(ctx, Record{Stream: "node/audit", Class: ClassAdapterEvidence, Event: []byte("e")}); !isCode(err, CodeInvalid) {
		t.Fatalf("evidence record on the audit stream: %v", err)
	}
	if _, err := l.Append(ctx, Record{Stream: "other", Class: ClassAdapterEvidence, Event: []byte("e")}); !isCode(err, CodeInvalid) {
		t.Fatalf("stream the log does not write: %v", err)
	}
	if len(f.events["node/audit"])+len(f.events["sel751-feeder1/ser"]) != 0 {
		t.Fatal("a refused record was committed")
	}
	if _, err := NewLog(f, f.node, map[StreamID]StreamClass{"a1": ClassAudit, "a2": ClassAudit}, DefaultGroup, nil); !isCode(err, CodeInvalid) {
		t.Fatalf("log with two audit streams: %v", err)
	}
	if _, err := NewLog(f, f.node, nil, DefaultGroup, nil); !isCode(err, CodeInvalid) {
		t.Fatalf("log with no streams: %v", err)
	}
}

// A6 review of C5, change 3: when the recovery reserve does not free enough,
// the same run releases the last-resort reserve instead of waiting.
func TestStartupReleasesLastResortWhenRecoveryIsNotEnough(t *testing.T) {
	f := existing()
	f.cursors["s"] = map[ConsumerID]Seq{"central": 200}
	p := policy()
	p.RecoveryReserveBytes = p.OpenHeadroomBytes
	f.reserveBytes = map[Reserve]int64{ReserveRecovery: 64 << 10} // smaller on disk than the policy says
	r := RunStartup(context.Background(), f, p)
	if indexOf(f.calls, "ReleaseReserve:last-resort") < 0 || indexOf(f.calls, "ReleaseReserve:last-resort") > indexOf(f.calls, "Open") {
		t.Fatalf("last-resort not released before open: %v", f.calls)
	}
	if r.Mode == ModeBlocked || r.Mode == ModeFailed {
		t.Fatalf("mode %s alarms %v", r.Mode, r.Alarms)
	}
	p.RecoveryReserveBytes = p.OpenHeadroomBytes - 1
	if err := p.Validate(); !isCode(err, CodeInvalid) {
		t.Fatalf("recovery reserve below headroom accepted: %v", err)
	}
}

// B6 and B1 on #324: startup raises the alarm the runtime raises for the
// class, so one condition is one alarm.
func TestStartupRaisesTheClassesOwnFullAlarm(t *testing.T) {
	for class, want := range map[StreamClass]AlarmCode{
		ClassAdapterEvidence: AlarmQuotaReached,
		ClassPlatform:        AlarmQuotaReached,
		ClassAudit:           AlarmAuditFull,
		ClassSyslogUnknown:   AlarmSyslogUnknownFull,
	} {
		if got := FullAlarm(class); got != want {
			t.Errorf("FullAlarm(%s) = %s, want %s", class, got, want)
		}
		f := existing()
		for i := range f.events["s"] {
			f.events["s"][i].Class = class
		}
		f.limit = 200 * f.eventSize // full
		p := policy()
		p.Streams = []StreamSpec{{"s", class}}
		r := RunStartup(context.Background(), f, p)
		var got []AlarmCode
		for _, a := range r.Alarms {
			if a.Class == class && (a.Code == AlarmQuotaReached || a.Code == AlarmAuditFull || a.Code == AlarmSyslogUnknownFull) {
				got = append(got, a.Code)
			}
		}
		if len(got) != 1 || got[0] != want {
			t.Errorf("class %s full at start: alarms %v, want exactly %s", class, r.Alarms, want)
		}
	}
}

// A6 review of C5, change 4: at quota with nothing prunable, startup says so.
func TestStartupAtQuotaWithNothingPrunable(t *testing.T) {
	f := existing()
	f.limit = 200 * f.eventSize // full
	r := RunStartup(context.Background(), f, policy())
	if !hasAlarm(r, AlarmQuotaReached) || !hasAlarm(r, AlarmRequiredStalled) {
		t.Fatalf("mode %s alarms %v", r.Mode, r.Alarms)
	}
	for _, a := range r.Alarms {
		if a.Code == AlarmRequiredStalled && a.Stream != "s" {
			t.Fatalf("stalled alarm without its stream: %+v", a)
		}
	}
}

// A6 review of C5, change 5: a CompactStep that never finishes cannot hold
// startup past its context.
func TestStartupHonoursContextInCompaction(t *testing.T) {
	f := existing()
	f.freePages = 1 << 62 // always "more"
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	done := make(chan Report)
	go func() { done <- RunStartup(ctx, f, policy()) }()
	select {
	case r := <-done:
		if r.Mode != ModeDrainOnly || !hasAlarm(r, AlarmCompactFailed) {
			t.Fatalf("mode %s alarms %v", r.Mode, r.Alarms)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("startup still running 5 s after its context ended")
	}
}

func TestAlarmHealthTypes(t *testing.T) {
	for a, want := range map[AlarmCode]string{
		AlarmSyslogDropped:     "intake.drop-counted",
		AlarmRequiredStalled:   "forward.unreachable",
		AlarmAuditFull:         "store.audit-full",
		AlarmQuotaReached:      "store.quota-reached",
		AlarmDrainOnly:         "store.drain-only",
		AlarmReserveMissing:    "store.reserve-missing",
		AlarmCollectionStopped: "store.collection-stopped",
	} {
		if got := a.HealthType(); got != want {
			t.Errorf("%s: %s, want %s", a, got, want)
		}
	}
}

// 0.3 (D3-1): CheckDiscard, the argument check every Discarder runs.
func TestCheckDiscard(t *testing.T) {
	const q StreamID = "quarantine/relay1"
	step := make([]Seq, DiscardStepEvents)
	for i := range step {
		step[i] = Seq(i + 1)
	}
	reader := []Consumer{{ID: "central", Stream: q, Delivery: Required}}
	other := []Consumer{{ID: "central", Stream: "relay1/ser", Delivery: Required}}
	for _, c := range []struct {
		name      string
		consumers []Consumer
		stream    StreamID
		seqs      []Seq
		ok        bool
	}{
		{"one seq", nil, q, []Seq{7}, true},
		{"a full step", other, q, step, true},
		{"over a step", nil, q, append(step, Seq(DiscardStepEvents+1)), false},
		{"no seqs", nil, q, nil, false},
		{"seq 0", nil, q, []Seq{1, 0}, false},
		{"repeated seq", nil, q, []Seq{3, 4, 3}, false},
		{"not a quarantine stream", nil, "relay1/ser", []Seq{1}, false},
		{"prefix inside the ID", nil, "relay1/quarantine/x", []Seq{1}, false},
		{"bare prefix", nil, QuarantinePrefix, []Seq{1}, false},
		{"read by a consumer", reader, q, []Seq{1}, false},
	} {
		err := CheckDiscard(c.consumers, c.stream, c.seqs)
		if c.ok != (err == nil) {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil && !errors.Is(err, &Error{Code: CodeInvalid}) {
			t.Errorf("%s: %v is not %s", c.name, err, CodeInvalid)
		}
	}
}
