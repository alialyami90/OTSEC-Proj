package sensortest

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"otsec.local/otsec/modules/security/linkkey"
	"otsec.local/otsec/modules/security/nodekey"
	"otsec.local/otsec/platform/node"
	"otsec.local/otsec/platform/sensorlink"
	"otsec.local/otsec/platform/sensorlink/sensorlinktest"
)

// serveLinkKey is the link key of every sensor connection a test of this
// package serves: one lab-files key in a directory of its own, made once
// and read as the node reads it, through sensorlink.ReadLinkKey. The
// directory is removed once the key is read, since the signer is then held
// in memory (D6's N5 on #828; TestServeLinkKeyLeavesNoDir).
var serveLinkKey = sync.OnceValues(func() (*sensorlink.LinkKey, error) {
	const ref = "nodekey_link0001"
	dir, err := os.MkdirTemp("", "otsec-sensortest-linkkey-")
	if err != nil {
		return nil, err
	}
	serveLinkKeyDir = dir
	defer os.RemoveAll(dir)
	k, err := nodekey.LabFiles{Dir: dir}.Create(nodekey.KeyName(ref, 1))
	if err != nil {
		return nil, err
	}
	pub, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(pub)
	f := linkkey.File{Format: linkkey.Format, NodeID: "site-a-node1", Entries: []linkkey.Entry{{
		Ref: ref, Kind: linkkey.KindLinkKey, Version: 1, State: nodekey.StateActive, Provider: nodekey.ProviderLabFiles,
		PublicKey: pub, Fingerprint: hex.EncodeToString(h[:]), InstalledBy: "test-admin", InstalledAt: time.Now().UTC().Format(time.RFC3339)}}}
	b, err := f.Marshal()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, node.LinkKeyFileName)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return nil, err
	}
	lk := sensorlink.ReadLinkKey(func(p string, _ int64) ([]byte, error) { return os.ReadFile(p) }, path, "site-a-node1", ref,
		func(nodekey.Provider) (nodekey.Keys, error) { return nodekey.LabFiles{Dir: dir}, nil }, sensorlink.RegisterView{})
	return lk, lk.Err()
})

// serveLinkKeyDir is the directory serveLinkKey made.
var serveLinkKeyDir string

// TestServeLinkKeyLeavesNoDir (D6's N5 on #828): the helper's key is
// loaded, and its temporary directory is gone. Control: the directory not
// removed.
func TestServeLinkKeyLeavesNoDir(t *testing.T) {
	k, err := serveLinkKey()
	if err != nil || k.Pin() == "" {
		t.Fatalf("the key: %v", err)
	}
	if _, err := os.Stat(serveLinkKeyDir); serveLinkKeyDir == "" || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the key's directory %q: %v", serveLinkKeyDir, err)
	}
}

// serveSensor serves rd's bytes as one connection of the sensor sensorID,
// through a real loopback handshake (sensorlinktest; D3's B4 and N-a on
// #809), and returns ServeSensor's result.
func serveSensor(r *node.Runtime, rd io.Reader) error {
	k, err := serveLinkKey()
	if err != nil {
		return err
	}
	c, done, err := sensorlinktest.Dial(context.Background(), k, sensorID, r.ServeSensor)
	if err != nil {
		return err
	}
	go func() {
		_, _ = io.Copy(c, rd)
		_ = c.Close()
	}()
	return <-done
}
