package agent

import (
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/modules/telemetry/sensor/frames"
	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// Constructed fixtures, desk only: no sensor wrote any of them and no
// device was contacted. Addresses are from RFC 5737's documentation
// range.
const (
	fxSensor = "5f0c2a7e-3b1d-4c8e-9a2f-6d4e8b1c7a90"
	fxRun    = "0b9e4c6d-1a2f-4e3b-8c7d-5f6a7b8c9d0e"
	fxDigest = "sha256:0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"

	idleS = 10 // flow_idle_s in these tests: the leave age is 25 s
	sec   = int64(time.Second)
)

var (
	fxNode = netip.MustParseAddr("192.0.2.10")
	fxEP   = netip.MustParseAddrPort("192.0.2.20:23")
)

func fxLists() frames.OverlapConfig {
	return frames.OverlapConfig{Nodes: []netip.Addr{fxNode}, Endpoints: []netip.AddrPort{fxEP}, FlowIdleS: idleS}
}

func newJoin(t testing.TB) *Join {
	t.Helper()
	j, err := NewJoin(fxLists(), DefaultDelayBound)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

// ovl is an overlap record of the fixture pair on the node's port nport,
// starting at start µs: overlap 7, entry 3, conflicts 2, a digest of
// octets 1 to 32, complete.
func ovl(start int64, nport uint16, flags uint8) pipe3.Record {
	r := pipe3.Record{Kind: pipe3.KindOverlap, Flags: flags}
	n, e := fxNode.As16(), fxEP.Addr().As16()
	r.W[pipe3.OStartUS], r.W[pipe3.OOverlap] = uint64(start), 7
	r.W[pipe3.OPorts] = uint64(nport)<<16 | uint64(fxEP.Port())
	r.W[pipe3.ONodeHi], r.W[pipe3.ONodeLo] = binary.BigEndian.Uint64(n[:8]), binary.BigEndian.Uint64(n[8:])
	r.W[pipe3.OEndpointHi], r.W[pipe3.OEndpointLo] = binary.BigEndian.Uint64(e[:8]), binary.BigEndian.Uint64(e[8:])
	if flags&pipe3.FlagContentIncomplete == 0 {
		var d [32]byte
		for i := range d {
			d[i] = byte(i + 1)
		}
		for i := range 4 {
			r.W[pipe3.ODigest+i] = binary.BigEndian.Uint64(d[8*i:])
		}
	}
	r.W[pipe3.OEntry], r.W[pipe3.OConflicts] = 3, 2
	return r
}

// fxDigestHex is ovl's digest as to_device_digest writes it.
const fxDigestHex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

// stage is a stage record whose frame time is ns.
func stage(ns int64) pipe3.Record {
	r := pipe3.Record{Kind: pipe3.KindStage}
	r.W[pipe3.SLastFrameNS] = uint64(ns)
	return r
}

// end is the engine's TCP end of the fixture pair on the node's port
// nport: client-server from the node, start and last in µs.
func end(nport uint16, start, last int64, close bool) End {
	return End{Src: netip.AddrPortFrom(fxNode, nport), Dst: fxEP, StartUS: start, LastUS: last, Close: close, ClientServer: true}
}

func mustAdd(t testing.TB, j *Join, r pipe3.Record) {
	t.Helper()
	if err := j.Add(r); err != nil {
		t.Fatal(err)
	}
}

func ptr[T any](v T) *T { return &v }

// envelope gives o a 0.7 channel record's envelope: the agent's part that
// a later pull request writes.
func envelope(o *netobs.Observation) *netobs.Observation {
	o.Schema, o.Type, o.SensorID, o.RunID, o.Seq = netobs.Identifier07, netobs.TypeObservation, fxSensor, fxRun, "1"
	o.MadeUTC = "2026-11-07T10:00:00.200000Z"
	o.Coverage = netobs.Coverage{
		SensorVersion: "0.1.0",
		Engine:        netobs.Engine{Name: "test-engine", Version: "1"},
		Interfaces:    []netobs.Interface{{Name: "eth1", Attachment: "span", LAN: "single"}},
		PRP:           netobs.PRP{LANsSeen: []string{"a"}},
		HSR:           netobs.HSRNotDecoded,
		VLANsSeen:     []int{10},
		UntaggedSeen:  true,
		Decodes:       []string{"dnp3"},
		Degraded:      []string{},
		Settings:      netobs.Settings{SAReplyTimeoutMS: netobs.DefaultSAReplyTimeoutMS, MaxPendingDNP3: netobs.DefaultMaxPendingDNP3, FlowIdleS: netobs.DefaultFlowIdleS, PRPWindowMS: netobs.DefaultPRPWindowMS},
		SinceUTC:      "2026-11-07T08:00:00.000000Z",
		ConfigDigest:  fxDigest,
	}
	return o
}

// accepted is the node's channel decoder's verdict on o, on a 0.7
// connection.
func accepted(t testing.TB, o *netobs.Observation) error {
	t.Helper()
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	_, err = netobs.DecodeFromSensorIn(b, netobs.Identifier07)
	return err
}
