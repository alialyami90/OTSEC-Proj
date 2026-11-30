package node

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/modules/security/linkkey"
	"otsec.local/otsec/modules/security/nodekey"
	"otsec.local/otsec/platform/node/nodeconfigtest"
	"otsec.local/otsec/platform/sensorlink"
)

// P4-4-DE PR 6c-3: NK-3's legs and NK-4's named control
// (docs/phase4/D3-sensor-link.md section 11.4; docs/phase4/D5-sensor-node.md
// section 1.9 item 11, "Owed"), unwired: the dial is the test's
// (sensordial_test.go), and nothing in the product sets it (F-027's gate).
// Desk only: the keys are lab-files keys in temporary directories, the
// sensor's end is a TLS listener on loopback, and no sensor or device is
// contacted.

// linkKeyHistory is linkRef's link key file in a lab-files directory,
// written as an administrator's tool replaces the key: each new version
// active, every earlier one retired.
type linkKeyHistory struct {
	dir, nodeID string
	entries     []linkkey.Entry
}

// next makes the next version's key, retires the others, writes the file,
// and reads it as the node does, through sensorlink.ReadLinkKey.
func (h *linkKeyHistory) next(t *testing.T) *sensorlink.LinkKey {
	t.Helper()
	v := uint32(len(h.entries) + 1)
	k, err := nodekey.LabFiles{Dir: h.dir}.Create(nodekey.KeyName(linkRef, v))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 30, 10, int(v), 0, 0, time.UTC).Format(time.RFC3339)
	for i := range h.entries {
		h.entries[i].State, h.entries[i].InstalledAt = nodekey.StateRetired, at
	}
	sum := sha256.Sum256(pub)
	h.entries = append(h.entries, linkkey.Entry{Ref: linkRef, Kind: linkkey.KindLinkKey, Version: v, State: nodekey.StateActive,
		Provider: nodekey.ProviderLabFiles, PublicKey: pub, Fingerprint: hex.EncodeToString(sum[:]), InstalledBy: nodeconfigtest.KeyAdmin, InstalledAt: at})
	f := linkkey.File{Format: linkkey.Format, NodeID: h.nodeID, Entries: h.entries}
	b, err := f.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(h.dir, LinkKeyFileName)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	lk := sensorlink.ReadLinkKey(func(p string, _ int64) ([]byte, error) { return os.ReadFile(p) }, path, h.nodeID, linkRef,
		(&keyStore{lab: h.dir}).provider, sensorlink.RegisterView{})
	if err := lk.Err(); err != nil {
		t.Fatal(err)
	}
	return lk
}

// want is the policy.apply detail of each entry's present state, in the
// file's order.
func (h *linkKeyHistory) want() []string {
	var out []string
	for _, e := range h.entries {
		out = append(out, fmt.Sprintf("linkkey %s link-key v%d %s sha256:%s installed by %s at %s", e.Ref, e.Version, e.State, e.Fingerprint, e.InstalledBy, e.InstalledAt))
	}
	return out
}

// linkRecords are the chain's policy.apply records of link key entries, by
// their own reason code, apart from the register's (keyRecords).
func linkRecords(t *testing.T, r *Runtime) []*audit.Record {
	t.Helper()
	var out []*audit.Record
	for _, rec := range auditRecords(t, r) {
		if rec.Action == audit.ActionPolicyApply && rec.ReasonCode == ReasonNodeLinkKey {
			out = append(out, rec)
		}
	}
	return out
}

// linkDetails checks D3's writer checks on each link key record (#809,
// 7264177725) and returns their details: no target, so no
// target.sensor_id (1); not admin_keys (2: its own reason code, which
// linkRecords selects by); info (5); and a detail with no key material in
// any encoding, of any of the file's public keys (4).
func linkDetails(t *testing.T, r *Runtime, h *linkKeyHistory) ([]string, error) {
	t.Helper()
	var out []string
	for _, rec := range linkRecords(t, r) {
		if rec.Target != nil || rec.AdminKeys != nil || rec.Outcome != audit.OutcomeInfo {
			return nil, fmt.Errorf("a link key record has a target %+v, admin_keys %v or outcome %s", rec.Target, rec.AdminKeys != nil, rec.Outcome)
		}
		for _, e := range h.entries {
			for _, enc := range []string{base64.StdEncoding.EncodeToString(e.PublicKey), hex.EncodeToString(e.PublicKey), string(e.PublicKey)} {
				if strings.Contains(rec.Detail, enc) {
					return nil, fmt.Errorf("the record %q holds a public key", rec.Detail)
				}
			}
		}
		out = append(out, rec.Detail)
	}
	return out, nil
}

// TestLinkKeyRecordedPerState (NK-3's record leg): after a start with a
// link key and one sensor, the chain holds one policy.apply for the key's
// one entry; not a second after another step or a restart; every state
// again once the node's list of them is lost, never none; and, the key
// replaced (version 1 retired, version 2 active), one for each new state
// at the start that loads it. The register's records are counted apart
// (keyRecords: none, as this node has no register). NK-4's named control,
// which needs the replaced key, is TestLinkKeyPinSeenAtHandshake's.
// Controls: the states kept in memory only (linkRecordsInMemory), so a
// restart records them again; and an entry named without its state
// (linkRecordStateless), so the retired version is not recorded.
func TestLinkKeyRecordedPerState(t *testing.T) {
	withControlsNode(t, func() error {
		nc, dir := enrolConfig(t, nil)
		h := &linkKeyHistory{dir: t.TempDir(), nodeID: nc.NodeID}
		e := &enrolNode{nc: nc, dir: dir, key: h.next(t)}
		e.pin = e.key.Pin()
		e.start(t)
		defer func() { e.r.Close() }()
		check := func(when string, want []string) error {
			got, err := linkDetails(t, e.r, h)
			if err != nil {
				return fmt.Errorf("%s: %v", when, err)
			}
			if !slices.Equal(got, want) {
				return fmt.Errorf("%s: link key records\n%q\nwant\n%q", when, got, want)
			}
			if n := len(keyRecords(t, e.r)); n != 0 {
				return fmt.Errorf("%s: %d register records", when, n)
			}
			return nil
		}
		first := h.want()
		if err := check("the first start", first); err != nil {
			return err
		}
		sensorStep(t, e.r)
		e.restart(t)
		if err := check("another step and a restart", first); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(nc.Store.Dir, LinkKeysFileName)); err != nil {
			t.Fatal(err)
		}
		e.restart(t)
		if err := check("the list lost", append(slices.Clone(first), first...)); err != nil {
			return err
		}

		e.key = h.next(t)
		e.restart(t)
		return check("the key replaced", append(append(slices.Clone(first), first...), h.want()...))
	}, map[string]*bool{"linkRecordsInMemory": &linkRecordsInMemory, "linkRecordStateless": &linkRecordStateless})
}

// TestLinkKeyRecordUnwritten (NK-3's alarm; D3's writer check 5): a link
// key record that cannot be committed, the audit stream closed to appends,
// raises node-key-not-recorded once over several steps, keeps no state as
// recorded and writes no failed record; once the stream opens, the next
// step records it. Controls: no alarm raised (linkRecordNoAlarm); and the
// unwritten record counted as recorded (linkRecordFailedKept), after which
// it is never written.
func TestLinkKeyRecordUnwritten(t *testing.T) {
	withControlsNode(t, func() error {
		nc, dir := enrolConfig(t, nil)
		h := &linkKeyHistory{dir: t.TempDir(), nodeID: nc.NodeID}
		key := h.next(t)
		e := &enrolNode{nc: nc, dir: dir}
		e.start(t)
		defer func() { e.r.Close() }()
		on := auditOff(e.r)
		heldManager(e.r, func() { e.r.smgr.linkKey = key })
		sensorStep(t, e.r)
		sensorStep(t, e.r)
		var alarms []string
		for _, a := range e.st.Snapshot("x").Alarms {
			if a.Code == AlarmNodeKeyNotRecorded {
				alarms = append(alarms, a.Detail)
			}
		}
		on()
		if len(alarms) != 1 || !strings.Contains(alarms[0], linkRef+" version 1 (active) not recorded") {
			return fmt.Errorf("with the audit stream closed: node-key-not-recorded %q, want one naming %s version 1", alarms, linkRef)
		}
		if _, err := os.Stat(filepath.Join(nc.Store.Dir, LinkKeysFileName)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("a state kept as recorded with no record: %v", err)
		}
		sensorStep(t, e.r)
		got, err := linkDetails(t, e.r, h)
		if err != nil {
			return err
		}
		if !slices.Equal(got, h.want()) {
			return fmt.Errorf("after the audit stream opened: link key records %q, want %q", got, h.want())
		}
		for _, rec := range auditRecords(t, e.r) {
			if rec.Action == audit.ActionPolicyApply && rec.Outcome != audit.OutcomeInfo {
				t.Fatalf("a %s policy.apply record: %q", rec.Outcome, rec.Detail)
			}
		}
		return nil
	}, map[string]*bool{"linkRecordNoAlarm": &linkRecordNoAlarm, "linkRecordFailedKept": &linkRecordFailedKept})
}

// TestLinkKeyRecordsListUnreadable (NK-3; self-check item 3): with
// linkkeys.json unreadable at the first try, node-key-not-recorded names
// it once, every state is recorded again, never skipped, and the list is
// written again, so a restart records nothing more. Control: no alarm
// raised (linkRecordNoAlarm).
func TestLinkKeyRecordsListUnreadable(t *testing.T) {
	withControlsNode(t, func() error {
		nc, dir := enrolConfig(t, nil)
		h := &linkKeyHistory{dir: t.TempDir(), nodeID: nc.NodeID}
		if err := os.WriteFile(filepath.Join(nc.Store.Dir, LinkKeysFileName), []byte(`{"schema":`), 0o600); err != nil {
			t.Fatal(err)
		}
		e := &enrolNode{nc: nc, dir: dir, key: h.next(t)}
		e.start(t)
		defer func() { e.r.Close() }()
		var alarms []string
		for _, a := range e.st.Snapshot("x").Alarms {
			if a.Code == AlarmNodeKeyNotRecorded {
				alarms = append(alarms, a.Detail)
			}
		}
		if len(alarms) != 1 || !strings.Contains(alarms[0], LinkKeysFileName+" unreadable") {
			return fmt.Errorf("node-key-not-recorded %q, want one naming %s unreadable", alarms, LinkKeysFileName)
		}
		e.restart(t)
		got, err := linkDetails(t, e.r, h)
		if err != nil {
			return err
		}
		if !slices.Equal(got, h.want()) {
			return fmt.Errorf("link key records %q after the unreadable list and a restart, want %q", got, h.want())
		}
		return nil
	}, map[string]*bool{"linkRecordNoAlarm": &linkRecordNoAlarm})
}

// linkUnrecordedAlarms are the details of the node-key-not-recorded
// alarms status holds.
func linkUnrecordedAlarms(st *Status) []string {
	var out []string
	for _, a := range st.Snapshot("x").Alarms {
		if a.Code == AlarmNodeKeyNotRecorded {
			out = append(out, a.Detail)
		}
	}
	return out
}

// TestLinkKeyRecordsListNotKept (NK-3; D6's B2 on #839, M1 and M2): with
// linkkeys.json a directory in the store before the start, it can be
// neither read nor written. The node records the entry's one state, and
// raises node-key-not-recorded twice, once naming the list unreadable and
// once naming it not kept: two faults on one disk, each with its alarm.
// Controls: no alarm for a list not kept (linkRecordNoKeepAlarm, M1); and
// one alarm for whichever condition came first (linkRecordOneCond, M2).
func TestLinkKeyRecordsListNotKept(t *testing.T) {
	withControlsNode(t, func() error {
		nc, dir := enrolConfig(t, nil)
		h := &linkKeyHistory{dir: t.TempDir(), nodeID: nc.NodeID}
		if err := os.Mkdir(filepath.Join(nc.Store.Dir, LinkKeysFileName), 0o700); err != nil {
			t.Fatal(err)
		}
		e := &enrolNode{nc: nc, dir: dir, key: h.next(t)}
		e.start(t)
		defer func() { e.r.Close() }()
		alarms := linkUnrecordedAlarms(e.st)
		unreadable := slices.IndexFunc(alarms, func(a string) bool { return strings.Contains(a, LinkKeysFileName+" unreadable") })
		kept := slices.IndexFunc(alarms, func(a string) bool { return strings.Contains(a, "not kept") })
		if len(alarms) != 2 || unreadable < 0 || kept < 0 {
			return fmt.Errorf("node-key-not-recorded %q, want two: the list unreadable, then not kept", alarms)
		}
		got, err := linkDetails(t, e.r, h)
		if err != nil {
			return err
		}
		if !slices.Equal(got, h.want()) {
			return fmt.Errorf("link key records %q, want %q", got, h.want())
		}
		return nil
	}, map[string]*bool{"linkRecordNoKeepAlarm": &linkRecordNoKeepAlarm, "linkRecordOneCond": &linkRecordOneCond})
}

// TestLinkKeyRemadeSameVersion (NK-3; D6's B2 on #839, M11): a start on
// key A at version 1, then a restart on another key, B, also at version 1
// and active, as a file made again for the same version is, which the
// reader accepts. The chain holds two records, A's and B's, so the key
// that changed shows in it. Control: an entry named without its
// fingerprint (linkRecordNoFingerprint), so B's state reads as A's and is
// not recorded.
func TestLinkKeyRemadeSameVersion(t *testing.T) {
	withControlsNode(t, func() error {
		nc, dir := enrolConfig(t, nil)
		a := &linkKeyHistory{dir: t.TempDir(), nodeID: nc.NodeID}
		b := &linkKeyHistory{dir: t.TempDir(), nodeID: nc.NodeID}
		e := &enrolNode{nc: nc, dir: dir, key: a.next(t)}
		e.start(t)
		defer func() { e.r.Close() }()
		e.key = b.next(t)
		if a.entries[0].Version != b.entries[0].Version || a.entries[0].Fingerprint == b.entries[0].Fingerprint {
			t.Fatalf("the two keys: v%d %s and v%d %s, want one version and two keys", a.entries[0].Version, a.entries[0].Fingerprint, b.entries[0].Version, b.entries[0].Fingerprint)
		}
		e.restart(t)
		both := &linkKeyHistory{entries: append(slices.Clone(a.entries), b.entries...)}
		got, err := linkDetails(t, e.r, both)
		if err != nil {
			return err
		}
		if want := both.want(); !slices.Equal(got, want) {
			return fmt.Errorf("link key records %q after key B at the same version, want %q", got, want)
		}
		return nil
	}, map[string]*bool{"linkRecordNoFingerprint": &linkRecordNoFingerprint})
}

// TestLinkKeyCertNotStored (NK-3's store leg): after a start with a link
// key beside a key register, one sensor and a dial, the certificate the
// node offered in the handshake (made in memory, NK-3) is in no file under
// the store directory, nor in the link key file or the register, as DER,
// base64 or hex; the register holds no entry of the link key's reference
// and no key of the link key; and the link key's one policy.apply is
// counted apart from the register's, one for each register entry. The
// files are read once the node has closed. The certificate's signature is
// randomized (ECDSA), so another certificate for the link key, made at
// another start or by another dialer, differs from this one in DER but
// not in its RawTBSCertificate, which holds the key: the check also looks
// for that, raw and hex (D6's N1 on #839).
// Controls, emulated in the test: the certificate put as DER into a file
// under the store directory, as base64 into the link key file and as hex
// into the register; and a second certificate for the link key, its TBS
// signed again with the key, put as DER under the store directory and as
// hex into the register. The check must find each.
func TestLinkKeyCertNotStored(t *testing.T) {
	nc, _, reg, dir := linkKeyConfig(t, true)
	h := &linkKeyHistory{dir: nc.TLSDir, nodeID: nc.NodeID}
	key := h.next(t)
	lockTLS(t, nc)
	e := &enrolNode{nc: nc, dir: dir, pin: key.Pin()}
	e.start(t)
	defer func() { e.r.Close() }()
	resolveKeys(t, e.r)
	if got := linkPin(e.st); got != e.pin {
		t.Fatalf("the link key did not load from the file beside the register: pin %q, alarms %q", got, linkKeyAlarms(e.st))
	}
	s := newDialEnd(t, false)
	d := newDialLink(t, e, s)
	d.enrol()
	sensorStep(t, e.r)
	if err := within("the handshake", func() bool { return s.seenDER.Load() != nil }); err != nil {
		t.Fatal(err)
	}
	der := *s.seenDER.Load()
	if pin := *s.seen.Load(); pin != e.pin {
		t.Fatalf("the handshake offered %q, not the link key's %q", pin, e.pin)
	}

	if got, err := linkDetails(t, e.r, h); err != nil || !slices.Equal(got, h.want()) {
		t.Fatalf("link key records %q (%v), want %q", got, err, h.want())
	}
	if n := len(keyRecords(t, e.r)); n != len(reg.Entries) {
		t.Fatalf("%d register records, want %d", n, len(reg.Entries))
	}
	for _, re := range reg.Entries {
		if re.Ref == linkRef || bytes.Equal(re.PublicKey, h.entries[0].PublicKey) {
			t.Fatalf("the register holds the link key: %s v%d", re.Ref, re.Version)
		}
		for _, c := range re.Certificates {
			if bytes.Equal(c, der) {
				t.Fatalf("the register holds the handshake's certificate under %s", re.Ref)
			}
		}
	}
	files := func() []string {
		out := []string{filepath.Join(nc.TLSDir, LinkKeyFileName), nc.KeyRegister}
		_ = filepath.WalkDir(nc.Store.Dir, func(p string, de fs.DirEntry, err error) error {
			if err == nil && !de.IsDir() {
				out = append(out, p)
			}
			return nil
		})
		return out
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	tbs := cert.RawTBSCertificate
	encs := [][]byte{der, []byte(base64.StdEncoding.EncodeToString(der)), []byte(hex.EncodeToString(der)), tbs, []byte(hex.EncodeToString(tbs))}
	stored := func() error {
		for _, p := range files() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for i, enc := range encs {
				if bytes.Contains(b, enc) {
					return fmt.Errorf("%s holds the handshake's certificate (encoding %d)", p, i)
				}
			}
		}
		return nil
	}
	// Closed, so every file of the store is released and readable, on
	// Windows too; the certificate was only ever in the closed process's
	// memory.
	e.r.Close()
	if err := stored(); err != nil {
		t.Fatal(err)
	}
	if err := nc.UnlockTLS(); err != nil {
		t.Fatal(err)
	}
	other := resignCert(t, h, der)
	for i, plant := range []struct {
		path string
		b    []byte
	}{
		{filepath.Join(nc.Store.Dir, "nk3-control", "cert.der"), encs[0]},
		{filepath.Join(nc.TLSDir, LinkKeyFileName), encs[1]},
		{nc.KeyRegister, encs[2]},
		{filepath.Join(nc.Store.Dir, "nk3-control", "other.der"), other},
		{nc.KeyRegister, []byte(hex.EncodeToString(other))},
	} {
		before, _ := os.ReadFile(plant.path)
		if err := os.MkdirAll(filepath.Dir(plant.path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(plant.path, append(slices.Clone(before), plant.b...), 0o600); err != nil {
			t.Fatal(err)
		}
		err := stored()
		if before == nil {
			_ = os.RemoveAll(filepath.Dir(plant.path))
		} else if werr := os.WriteFile(plant.path, before, 0o600); werr != nil {
			t.Fatal(werr)
		}
		if err == nil {
			t.Fatalf("control %d (%s): the check passed", i, plant.path)
		}
		t.Logf("control %d fails: %v", i, err)
	}
}

// resignCert is a second certificate for the link key of h's version 1:
// der's TBS signed again with the key, as another NewDialer call makes
// one. It checks that the two differ in DER, share the TBS, and that the
// second's signature verifies under the link key.
func resignCert(t *testing.T, h *linkKeyHistory, der []byte) []byte {
	t.Helper()
	type certASN1 struct {
		TBS asn1.RawValue
		Alg asn1.RawValue
		Sig asn1.BitString
	}
	var c certASN1
	if rest, err := asn1.Unmarshal(der, &c); err != nil || len(rest) != 0 {
		t.Fatalf("the handshake's certificate: %v, %d bytes after it", err, len(rest))
	}
	signer, err := nodekey.LabFiles{Dir: h.dir}.Open(nodekey.KeyName(linkRef, 1))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(c.TBS.FullBytes)
	sig, err := signer.Sign(rand.Reader, sum[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	c.Sig = asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}
	other, err := asn1.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	first, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	second, err := x509.ParseCertificate(other)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(other, der) || !bytes.Equal(second.RawTBSCertificate, first.RawTBSCertificate) {
		t.Fatal("the second certificate is the first, or has another TBS")
	}
	if err := second.CheckSignature(second.SignatureAlgorithm, second.RawTBSCertificate, second.Signature); err != nil {
		t.Fatalf("the second certificate's signature under the link key: %v", err)
	}
	return other
}
