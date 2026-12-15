package node

import (
	"encoding/json"
	"errors"
	"fmt"

	"otsec.local/otsec/contracts/netobs"
	c5 "otsec.local/otsec/contracts/store"
)

// checkNetCheckpointRecord is ConfigDocuments' case for a document of
// schema otsec.netcheckpoint/0.8: which of the two stored halves it is, by
// its half, and then that half's own decoder (C5 0.10 section 2,
// docs/phase4/D5-c5-0.10.md). The store cannot see the half and trusts the
// pair this returns, so this is the one guard that keeps a table out of
// the detector's series and a detector checkpoint out of the table's.
//
//   - The half is read with encoding/json, which matches a key without
//     regard to case and keeps the last of duplicate keys. What it reads
//     is a hint for choosing a decoder, never a verdict.
//   - A series is returned only after the chosen half's own decoder has
//     accepted the document. Each decoder is strict (a duplicate key and a
//     key of another case are refused), checks its own half, and caps the
//     length before it decodes.
//   - Every other half, absent, empty, learner or unknown, is refused with
//     no decode and no series. There is no default branch.
func checkNetCheckpointRecord(document []byte, capture *c5.Capture) (c5.DocumentInfo, error) {
	var head struct {
		Half string `json:"half"`
	}
	if err := json.Unmarshal(document, &head); err != nil {
		return c5.DocumentInfo{}, fmt.Errorf("configuration document: a network checkpoint: %w", err)
	}
	switch head.Half {
	case netobs.HalfDetector:
		return checkDetectorRecord(document, capture)
	case netobs.HalfFlowHigh:
		return checkFlowHighRecord(document, capture)
	}
	return c5.DocumentInfo{}, fmt.Errorf("configuration document: a network checkpoint of half %q is not stored (the halves stored are %s and %s)",
		head.Half, netobs.HalfDetector, netobs.HalfFlowHigh)
}

// checkFlowHighRecord is the check of the flow-high table: working state in
// its series, with no capture, that C13's DecodeFlowHighCheckpoint accepts.
// The node writes it only after the detector's record was stored and only
// under item 3's ceiling; none of that is in the document, so the store
// sees none of it (C5 0.10 section 4).
func checkFlowHighRecord(document []byte, capture *c5.Capture) (c5.DocumentInfo, error) {
	if capture != nil {
		return c5.DocumentInfo{}, errors.New("configuration document: a flow-high table has no capture")
	}
	if _, err := netobs.DecodeFlowHighCheckpoint(document); err != nil {
		return c5.DocumentInfo{}, err
	}
	return c5.DocumentInfo{Kind: c5.DocumentWorkingState, Series: c5.SeriesNetCheckpointFlowHigh}, nil
}
