// Command rignode readies the slice's run for R2a's rig legs (D6, brief
// P4-4-SB-R2a; D4-141 item 4.1): the node of slicehelper's layout given a
// network_sensor section and its link key, the collector's administrator key
// allowed the two sensor kinds, and the administrator's signed sensor
// requests left in admin_dir for the node to relay. The node it readies is
// the test-built node (cmd/otsec's TestRigNode, built with go test -c and the
// rig's tag), which alone relays and acts on those kinds; a product node
// refuses them. Every key is a test key made for the run (D2-5), and every
// address is a documentation address or the rig's own.
//
//	rignode setup -layout L -sensor-id ID -node-addr A -obs-quota N -alert-quota N -outage-hours H
//	rignode request -layout L -kind enrol|revoke -name N -sensor-id ID -generation G -sensor-pin P
//	        -sensor-addr A:PORT -node-pin P -node-addr A -reason R
//
// setup prints {"link_pin": ...}: the node's link key pin, which the source
// pins and the enrolment names. request prints {"file": ..., "nonce": ...}.
// Nothing under cmd/, platform/ or modules/ imports this package.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"otsec.local/otsec/contracts/authz"
	"otsec.local/otsec/modules/security/linkkey"
	"otsec.local/otsec/modules/security/nodekey"
	"otsec.local/otsec/platform/node"
)

// LinkKeyRef is the node's link key reference.
const LinkKeyRef = "nodekey_rigr2a01"

// ResolvedAssetID is the asset setup adds, with no schedule, at
// ResolvedAddr, so a flood's records to that address resolve to an asset
// (section 1.9 item 8 (a): resolved and unresolved).
const (
	ResolvedAssetID = "4e1c2b3a-5d6f-4a7b-8c9d-0e1f2a3b4c5d"
	ResolvedAddr    = "192.0.2.20" // TEST-NET-1, GT-PCAP's outstation address
)

// layout is the part of slicehelper's layout.json this command reads.
type layout struct {
	NodeConfig    string `json:"node_config"`
	CollectorData string `json:"collector_data"`
	PublicDir     string `json:"public_dir"`
	AdminDir      string `json:"admin_dir"`
	NodeID        string `json:"node_id"`
	AdminKey      string `json:"admin_key"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: rignode setup|request ...")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	lp := fs.String("layout", "", "slicehelper's layout.json")
	sensorID := fs.String("sensor-id", "", "the sensor's ID")
	nodeAddr := fs.String("node-addr", "", "the node's address on the link")
	obsQuota := fs.Int64("obs-quota", 64<<20, "setup: store.quotas.network-observation")
	alertQuota := fs.Int64("alert-quota", 16<<20, "setup: store.quotas.network-alert")
	outage := fs.Int("outage-hours", 1, "setup: network_sensor.outage_hours")
	kind := fs.String("kind", "enrol", "request: enrol or revoke")
	name := fs.String("name", "", "request: the <name> of admin-request-<name>.json")
	gen := fs.String("generation", "1", "request: the enrolment's generation")
	sensorPin := fs.String("sensor-pin", "", "request: the sensor key's pin")
	sensorAddr := fs.String("sensor-addr", "", "request: enrol: the sensor's address and port")
	nodePin := fs.String("node-pin", "", "request: enrol: the node's link key pin")
	reason := fs.String("reason", "", "request: the enrolment's or revocation's reason")
	fs.Parse(os.Args[2:])
	l, err := readLayout(*lp)
	if err == nil {
		switch os.Args[1] {
		case "setup":
			err = setup(l, *sensorID, *nodeAddr, *obsQuota, *alertQuota, *outage)
		case "request":
			err = request(l, *kind, *name, *sensorID, *gen, *sensorPin, *sensorAddr, *nodePin, *nodeAddr, *reason)
		default:
			err = fmt.Errorf("unknown command %q", os.Args[1])
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "rignode:", err)
		os.Exit(1)
	}
}

func readLayout(path string) (layout, error) {
	var l layout
	b, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(b, &l)
	}
	return l, err
}

// readJSON and writeJSON keep a file as a generic object, so the fields
// this command does not set are written back as slicehelper wrote them.
func readJSON(path string) (map[string]any, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

func writeJSON(path string, m map[string]any) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// setup gives the node its network_sensor section, the network classes'
// quotas and the unscheduled asset at ResolvedAddr; writes the link key and
// its file into tls_dir, locked again as slicehelper left it (files 0400,
// the folder 0500); and lets the collector's administrator key sign the two
// sensor kinds beside the kinds every key has (C7 0.11: a key with no list
// signs neither).
func setup(l layout, sensorID, nodeAddr string, obsQuota, alertQuota int64, outage int) error {
	if sensorID == "" || nodeAddr == "" {
		return errors.New("setup needs -sensor-id and -node-addr")
	}
	cfg, err := readJSON(l.NodeConfig)
	if err != nil {
		return err
	}
	tlsDir, _ := cfg["tls_dir"].(string)
	if tlsDir == "" {
		return errors.New("the node configuration has no tls_dir")
	}
	// No alert_retention_days: the slice has a forward target, which
	// confirms the alert stream (netsensor.go).
	cfg["network_sensor"] = map[string]any{"sensor_id": sensorID, "evidence_class": "simulated", "outage_hours": outage,
		"node_addresses": []any{nodeAddr}, "node_macs": []any{"02:00:5e:00:00:0a"}, "node_vlans": []any{"untagged"},
		"link_key_ref": LinkKeyRef}
	store, _ := cfg["store"].(map[string]any)
	quotas, _ := store["quotas"].(map[string]any)
	if quotas == nil {
		return errors.New("the node configuration has no store.quotas")
	}
	quotas["network-observation"], quotas["network-alert"] = obsQuota, alertQuota
	if _, ok := quotas["configuration"]; !ok {
		quotas["configuration"] = 16 << 20
	}
	assets, _ := cfg["assets"].([]any)
	if len(assets) == 0 {
		return errors.New("the node configuration has no asset to copy")
	}
	resolved, err := copyAsset(assets[0])
	if err != nil {
		return err
	}
	cfg["assets"] = append(assets, resolved)
	if err := writeJSON(l.NodeConfig, cfg); err != nil {
		return err
	}
	pin, err := writeLinkKey(tlsDir, l.NodeID)
	if err != nil {
		return err
	}
	if err := allowSensorKinds(filepath.Join(l.CollectorData, "collector", "collector.json")); err != nil {
		return err
	}
	out, _ := json.Marshal(map[string]string{"link_pin": pin})
	fmt.Println(string(out))
	return nil
}

// copyAsset is the slice asset's record at ResolvedAddr under its own ID
// and serial: declared to the node, and on no schedule, so nothing dials it.
func copyAsset(a any) (map[string]any, error) {
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	m["asset_id"] = ResolvedAssetID
	// Its Telnet endpoint only: the Syslog endpoints' sender address is the
	// slice asset's, and an address two assets share resolves to neither.
	var tel []any
	eps, _ := m["endpoints"].([]any)
	for _, e := range eps {
		if em := e.(map[string]any); em["transport"] == "telnet" {
			em["host"] = ResolvedAddr
			tel = append(tel, em)
		}
	}
	if len(tel) != 1 {
		return nil, fmt.Errorf("the slice asset has %d Telnet endpoints, want 1", len(tel))
	}
	m["endpoints"] = tel
	for _, at := range m["attributes"].([]any) {
		if am := at.(map[string]any); am["name"] == "serial_number" {
			am["value"] = "SIMR2ARESOLVED01"
			for _, o := range am["observations"].([]any) {
				o.(map[string]any)["value"] = am["value"]
			}
		}
	}
	return m, nil
}

// writeLinkKey makes the link key in tls_dir, as an administrator does with
// the lab provider (W0's rigConfig), and its link key file, and locks the
// folder again. It returns the key's pin.
func writeLinkKey(tlsDir, nodeID string) (string, error) {
	if err := os.Chmod(tlsDir, 0o700); err != nil {
		return "", err
	}
	k, err := nodekey.LabFiles{Dir: tlsDir}.Create(nodekey.KeyName(LinkKeyRef, 1))
	if err != nil {
		return "", err
	}
	pub, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(pub)
	fp := hex.EncodeToString(h[:])
	f := linkkey.File{Format: linkkey.Format, NodeID: nodeID, Entries: []linkkey.Entry{{Ref: LinkKeyRef, Kind: linkkey.KindLinkKey,
		Version: 1, State: nodekey.StateActive, Provider: nodekey.ProviderLabFiles, PublicKey: pub, Fingerprint: fp,
		InstalledBy: "admin:rig-r2a", InstalledAt: time.Now().UTC().Format(time.RFC3339)}}}
	b, err := f.Marshal()
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(tlsDir, node.LinkKeyFileName), b, 0o600); err != nil {
		return "", err
	}
	ents, err := os.ReadDir(tlsDir)
	if err != nil {
		return "", err
	}
	for _, e := range ents {
		if e.Type().IsRegular() {
			if err := os.Chmod(filepath.Join(tlsDir, e.Name()), 0o400); err != nil {
				return "", err
			}
		}
	}
	return "sha256:" + fp, os.Chmod(tlsDir, 0o500)
}

// allowSensorKinds gives each administrator key in collector.json the
// default kinds and the two sensor kinds.
func allowSensorKinds(path string) error {
	cfg, err := readJSON(path)
	if err != nil {
		return err
	}
	keys, _ := cfg["admin_keys"].([]any)
	if len(keys) == 0 {
		return errors.New("collector.json has no admin_keys")
	}
	for _, k := range keys {
		km := k.(map[string]any)
		var kinds []any
		if have, ok := km["kinds"].([]any); ok {
			kinds = have
		} else {
			for _, d := range authz.DefaultAdminKinds {
				kinds = append(kinds, string(d))
			}
		}
		for _, s := range []authz.RequestKind{authz.KindNodeSensorEnrol, authz.KindNodeSensorRevoke} {
			if !slices.Contains(kinds, any(string(s))) {
				kinds = append(kinds, string(s))
			}
		}
		km["kinds"] = kinds
	}
	return writeJSON(path, cfg)
}

// request signs one sensor request with the run's administrator key, bound
// to the node and the install key the collector published, ten minutes to
// live, and leaves it in admin_dir as an administrator does on Linux: the
// folder opened for the write and closed again (0550), the file 0440.
func request(l layout, kind, name, sensorID, gen, sensorPin, sensorAddr, nodePin, nodeAddr, reason string) error {
	seedText, err := os.ReadFile(l.AdminKey)
	if err != nil {
		return err
	}
	seed, err := base64.StdEncoding.Strict().DecodeString(string(seedText))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("the admin test key is not a base64 Ed25519 seed")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	var ik struct {
		KeyID string `json:"key_id"`
	}
	b, err := os.ReadFile(filepath.Join(l.PublicDir, "install-key.json"))
	if err == nil {
		err = json.Unmarshal(b, &ik)
	}
	if err != nil {
		return err
	}
	nonce := make([]byte, authz.AdminNonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	now := time.Now().UTC()
	p := authz.AdminRequest{Format: authz.AdminRequestFormat, Principal: authz.Principal{Type: authz.PrincipalHuman, ID: "admin@site-a"},
		AdminKeyID: authz.AdminKeyID(priv.Public().(ed25519.PublicKey)), NodeID: l.NodeID, InstallKeyID: ik.KeyID,
		Nonce: base64.RawURLEncoding.EncodeToString(nonce), IssuedAt: now.Format(time.RFC3339),
		ExpiresAt: now.Add(10 * time.Minute).Format(time.RFC3339)}
	switch kind {
	case "enrol":
		p.Kind = authz.KindNodeSensorEnrol
		p.NodeSensorEnrol = &authz.NodeSensorEnrolBody{SensorID: sensorID, Generation: gen, SensorSPKI: sensorPin,
			SensorAddress: sensorAddr, NodeSPKI: nodePin, NodeAddress: nodeAddr,
			NotAfter: now.Add(30 * 24 * time.Hour).Format(time.RFC3339), Reason: authz.SensorEnrolReason(reason)}
	case "revoke":
		p.Kind = authz.KindNodeSensorRevoke
		p.NodeSensorRevoke = &authz.NodeSensorRevokeBody{SensorID: sensorID, Generation: gen, SensorSPKI: sensorPin,
			Reason: authz.SensorRevokeReason(reason)}
	default:
		return fmt.Errorf("-kind %q: enrol or revoke", kind)
	}
	env, err := authz.SignAdminRequest(priv, p)
	if err != nil {
		return err
	}
	file, err := json.Marshal(map[string]any{"schema": node.AdminRequestFileSchema, "kind": p.Kind, "signed": env})
	if err != nil {
		return err
	}
	fn := "admin-request-" + name + ".json"
	if err := os.Chmod(l.AdminDir, 0o750); err != nil {
		return err
	}
	err = os.WriteFile(filepath.Join(l.AdminDir, fn), file, 0o440)
	if err == nil {
		err = os.Chmod(filepath.Join(l.AdminDir, fn), 0o440)
	}
	if cerr := os.Chmod(l.AdminDir, 0o550); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	out, _ := json.Marshal(map[string]string{"file": fn, "nonce": p.Nonce, "payload_sha256": authz.AdminPayloadSHA256(env)})
	fmt.Println(string(out))
	return nil
}
