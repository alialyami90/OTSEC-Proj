package node

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"otsec.local/otsec/contracts/audit"
	"otsec.local/otsec/platform/sensorlink"
)

// The link key's policy.apply records (docs/phase4/D3-sensor-link.md
// section 11.4, NK-3; docs/phase4/D5-sensor-node.md section 1.9 item 11).
// Once the sensor manager has loaded the link key, it writes one C8
// policy.apply record, info, for each state of each entry of the link key
// file that it has not recorded before, as RecordNodeKeys does for a
// register entry: reference, kind, version, state, the public key's
// fingerprint, and who installed it and when. Never key material, and no
// target.sensor_id: the key is the node's (D3's writer checks on #809,
// 7264177725). The states recorded are kept in the store directory
// (LinkKeysFileName), apart from the register's (NodeKeysFileName), which
// Run's goroutine writes: each file has one writer. A lost or unreadable
// file means the states are recorded again, never that one goes
// unrecorded. A record that cannot be committed raises
// AlarmNodeKeyNotRecorded once for its condition, is never written as a failed
// record, and is tried again at the next step. A replaced key's states are
// recorded at the start that loads it, since the manager keeps the key it
// loaded until a restart. The records hold no dial back.

// ReasonNodeLinkKey is the reason_code of the policy.apply record of a link
// key entry's state.
const ReasonNodeLinkKey = "node_link_key"

// LinkKeysFileName is the store directory file listing the link key entry
// states already recorded as policy.apply.
const LinkKeysFileName = "linkkeys.json"

const linkKeysSchema = "otsec.node-linkkeys/0.1"

// Test seams of NK-3, each false in the node: linkRecordsInMemory keeps
// the states recorded in memory only, so a restart records them again;
// linkRecordStateless names an entry without its state, so a retired
// version is not recorded; linkRecordNoAlarm raises nothing for an
// unwritten record; linkRecordFailedKept counts an unwritten record as
// recorded; linkRecordNoKeepAlarm raises nothing for a list not kept (D6's
// M1 on #839); linkRecordOneCond raises for one condition only, whichever
// came first (M2); linkRecordNoFingerprint names an entry without its
// fingerprint, so a key made again at the same version is not recorded
// (M11).
var linkRecordsInMemory, linkRecordStateless, linkRecordNoAlarm, linkRecordFailedKept bool
var linkRecordNoKeepAlarm, linkRecordOneCond, linkRecordNoFingerprint bool

// linkEntryKey names one link key entry's state in LinkKeysFileName: what
// a policy.apply record is written once for.
func linkEntryKey(e sensorlink.KeyEntry) string {
	switch {
	case linkRecordStateless:
		return fmt.Sprintf("%s %s v%d sha256:%s", e.Ref, e.Kind, e.Version, e.Fingerprint)
	case linkRecordNoFingerprint:
		return fmt.Sprintf("%s %s v%d %s", e.Ref, e.Kind, e.Version, e.State)
	}
	return fmt.Sprintf("%s %s v%d %s sha256:%s", e.Ref, e.Kind, e.Version, e.State, e.Fingerprint)
}

// stepLinkKeyRecords writes the loaded link key's policy.apply records, on
// the manager's goroutine, until every entry state has one. The states
// recorded are read from LinkKeysFileName once, at the first try, and kept
// in memory after it, so a record committed at one step is not written
// again at the next.
func (r *Runtime) stepLinkKeyRecords(ctx context.Context) {
	m := r.smgr
	if m.linkKey == nil || m.linkRecorded {
		return
	}
	path := filepath.Join(r.cfg.Store.Dir, LinkKeysFileName)
	if m.linkDone == nil {
		m.linkDone = map[string]bool{}
		f, err := readNodeKeys(path, linkKeysSchema)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			r.raiseLinkUnrecorded("unreadable", LinkKeysFileName+" unreadable, every link key entry is recorded again: "+err.Error())
		}
		for _, k := range f.Recorded {
			m.linkDone[k] = true
		}
	}
	left, wrote := 0, false
	for _, e := range m.linkKey.Entries() {
		k := linkEntryKey(e)
		if m.linkDone[k] {
			continue
		}
		detail := fmt.Sprintf("linkkey %s %s v%d %s sha256:%s installed by %s at %s", e.Ref, e.Kind, e.Version, e.State, e.Fingerprint, e.InstalledBy, e.InstalledAt)
		if err := r.commitAudit(ctx, audit.ActionPolicyApply, audit.OutcomeInfo, ReasonNodeLinkKey, detail); err != nil {
			r.raiseLinkUnrecorded("commit", fmt.Sprintf("link key %s version %d (%s) not recorded, tried again at the next step: %v", e.Ref, e.Version, e.State, err))
			if !linkRecordFailedKept {
				left++
			}
			continue
		}
		m.linkDone[k], wrote = true, true
	}
	if wrote && !linkRecordsInMemory {
		if err := writeNodeKeys(path, linkKeysSchema, m.linkDone); err != nil && !linkRecordNoKeepAlarm {
			r.raiseLinkUnrecorded("keep", "the recorded link key entries are not kept, so they are recorded again at the next start: "+err.Error())
		}
	}
	m.linkRecorded = left == 0
}

// raiseLinkUnrecorded raises AlarmNodeKeyNotRecorded for the link key
// once for each condition (the list unreadable, a commit failed, the list
// not kept), and again only for another, not at each retry.
func (r *Runtime) raiseLinkUnrecorded(cond, detail string) {
	m := r.smgr
	if m.linkUnrecorded == cond || linkRecordNoAlarm || (linkRecordOneCond && m.linkUnrecorded != "") {
		return
	}
	m.linkUnrecorded = cond
	r.opt.Status.Raise("", AlarmNodeKeyNotRecorded, "sensor "+r.sensorID()+": "+detail)
}
