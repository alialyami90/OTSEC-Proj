// Package agentjoin holds D6's legs N-8 (3) and N-19 (3) of C13 0.3's
// table (docs/phase4/D4-c13-0.3-proposal.md, section 12; D4-151 item 5.3;
// brief P4-4-RIG-IDX) on the link agent's overlap join
// (modules/telemetry/sensor/agent), through its exported path: pipe 3's
// octets, written here from the format's text in the package comment of
// modules/telemetry/sensor/internal/pipe3 and not with its code, read by
// agent.NewReader and dispatched by agent.Pipe. Their controls are the
// patches join-step-zero, join-no-cap, end-unmarked and key-addr-only in
// tests/integration/sensor_rig/controls, run in a6-sensor-rig.yml's rig
// job on D4-85's four conditions. Ground truth: GT-HAND, from the
// approved text. Evidence class: CI-Linux and CI-Windows, in ci.yml's go
// jobs.
package agentjoin

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"otsec.local/otsec/contracts/netobs"
	"otsec.local/otsec/modules/telemetry/sensor/agent"
	"otsec.local/otsec/modules/telemetry/sensor/frames"
)

// delay is the delay bound CH-53 names: the larger of the engine's close
// and reset delays, 5 s each.
const delay = 5 * time.Second

// t0 is a frame time in the run, Unix ns.
const t0 = 1_765_000_000_000_000_000

var node = netip.MustParseAddrPort("192.0.2.14:49812")

var relay = netip.MustParseAddrPort("192.0.2.20:23")

// startRecord is pipe 3's start record: 16 octets, "OTSECP3\n", then the
// version, 3, little-endian, then six reserved octets, 0.
func startRecord() []byte {
	b := make([]byte, 16)
	copy(b, "OTSECP3\n")
	binary.LittleEndian.PutUint16(b[8:], 3)
	return b
}

// record is one record of 128 octets: kind, slot 0 and flags, five
// reserved octets, 0, and fifteen little-endian 64-bit words.
func record(kind, flags byte, w [15]uint64) []byte {
	b := make([]byte, 128)
	b[0], b[2] = kind, flags
	for i, v := range w {
		binary.LittleEndian.PutUint64(b[8+8*i:], v)
	}
	return b
}

// stage is a stage record (kind 1) whose words are 0 but word 11,
// LastFrameNS, the frame time the join ages its records by.
func stage(frameNS uint64) []byte {
	var w [15]uint64
	w[11] = frameNS
	return record(1, 0, w)
}

// words is an address's 16 octets, an IPv4 address mapped, as two
// big-endian words.
func words(a netip.Addr) (hi, lo uint64) {
	b := a.As16()
	return binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])
}

// overlap is an overlap record (kind 3) of one portion: its start, no
// overlap and no password lines, the node's port and the endpoint's, the
// two addresses, the content incomplete (flag 1<<4, the digest words 0),
// and entry 1.
func overlap(n, ep netip.AddrPort, startUS uint64) []byte {
	var w [15]uint64
	w[0] = startUS
	w[3] = uint64(n.Port())<<16 | uint64(ep.Port())
	w[4], w[5] = words(n.Addr())
	w[6], w[7] = words(ep.Addr())
	w[12] = 1
	return record(3, 1<<4, w)
}

// newFeed starts one run: a join over CH-53's lists (the node, and the
// relay as the one endpoint) at flow_idle_s idleS, the agent's Pipe over
// it, and its Reader over pipe 3's octets. take writes one record and
// passes it through the Reader into the Pipe.
func newFeed(t *testing.T, idleS int) (p *agent.Pipe, take func([]byte)) {
	t.Helper()
	lists := frames.OverlapConfig{Nodes: []netip.Addr{node.Addr()}, Endpoints: []netip.AddrPort{relay}, FlowIdleS: idleS}
	j, err := agent.NewJoin(lists, delay)
	if err != nil {
		t.Fatal(err)
	}
	p = &agent.Pipe{Join: j}
	in := new(bytes.Buffer)
	in.Write(startRecord())
	rd := agent.NewReader(in)
	return p, func(rec []byte) {
		t.Helper()
		in.Write(rec)
		r, err := rd.Next()
		if err != nil {
			t.Fatalf("the agent's reader refused a record written from pipe 3's text: %v", err)
		}
		if _, err := p.Take(r); err != nil {
			t.Fatalf("the agent's pipe refused it: %v", err)
		}
	}
}

// TestN19LeavesAtTheThirdSpell is N-19 (3), SL-T25 (r) (C13 0.3 CH-53,
// "How a pending record leaves"; D6's N25 on #673): a record that joins
// nothing, then three quiet spells, each longer than the leave age (twice
// flow_idle_s plus the delay bound), with one frame after each. Each step
// of the frame clock counts at most flow_idle_s, so the record is still
// pending after the first and second frames and leaves at the third,
// counted once in overlap_unjoined, at every flow_idle_s from 10: three
// steps pass twice flow_idle_s plus 5 s, and two do not. Controls:
// join-step-zero (a step longer than flow_idle_s counted as 0, so the
// record never leaves) and join-no-cap (a step counted whole, so it leaves
// at the first frame).
func TestN19LeavesAtTheThirdSpell(t *testing.T) {
	for _, idleS := range []int{frames.MinFlowIdleS, 11, frames.DefaultFlowIdleS, frames.MaxFlowIdleS} {
		t.Run(fmt.Sprintf("flow_idle_s=%d", idleS), func(t *testing.T) {
			p, take := newFeed(t, idleS)
			spell := uint64(2*time.Duration(idleS)*time.Second + delay + time.Second)
			at := uint64(t0)
			take(stage(at))
			take(overlap(node, relay, at/1000))
			if n := p.Join.Pending(); n != 1 {
				t.Fatalf("the record read: %d pending, want 1", n)
			}
			for i, want := range [][2]uint64{{1, 0}, {1, 0}, {0, 1}, {0, 1}} {
				at += spell
				take(stage(at))
				if got := [2]uint64{uint64(p.Join.Pending()), p.Join.Unjoined()}; got != want {
					t.Fatalf("spell %d: %d pending, overlap_unjoined %d; want %d pending, %d", i+1, got[0], got[1], want[0], want[1])
				}
			}
		})
	}
}

// TestN8UnjoinedEndOffTheLists is N-8 (3)'s agent half (C13 0.3 CH-53,
// the agent marks every unjoined end; D6's B2 on #673): a TCP end that no
// record joined, between the node and an endpoint not on the lists, reads
// incomplete, with no overlap count, no password_lines and none of C13
// 0.7's four content fields, so the node can read it only as unjudged on
// M5 and M6b (N-8 (1)'s reading). A record pending on the listed pair, the
// node to the relay's port 23, with the end's start, stays pending and
// uncounted: the end neither takes nor counts it (D4's N4 on #926). The
// node's alert waits for the node detector's brief, and the rig form,
// from the engine's conn line, for S4 part 2's PR 3. Controls:
// end-unmarked (an end off the lists left unmarked) and key-addr-only
// (trackedKey matching the endpoint by its address alone, so that the
// relay's address on another port takes the listed record).
func TestN8UnjoinedEndOffTheLists(t *testing.T) {
	other := netip.MustParseAddrPort("192.0.2.21:23")
	port := netip.MustParseAddrPort("192.0.2.20:2323")
	start := int64(t0) / 1000
	last := start + 9_000_000
	for _, c := range []struct {
		name string
		e    agent.End
	}{
		{"another endpoint address", agent.End{Src: node, Dst: other, StartUS: start, LastUS: last, Close: true, ClientServer: true}},
		{"the relay's address on another port", agent.End{Src: node, Dst: port, StartUS: start, LastUS: last, Close: true, ClientServer: true}},
		{"the endpoint as the end's src", agent.End{Src: other, Dst: node, StartUS: start, LastUS: last, Close: true}},
		{"an end the engine cut by idle", agent.End{Src: node, Dst: other, StartUS: start, LastUS: last, ClientServer: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, take := newFeed(t, frames.DefaultFlowIdleS)
			take(overlap(node, relay, uint64(start)))
			if n := p.Join.Pending(); n != 1 {
				t.Fatalf("%s: the listed record read: %d pending, want 1", c.name, n)
			}
			var f netobs.Flow
			p.Join.End(c.e).Apply(&f)
			if n, u := p.Join.Pending(), p.Join.Unjoined(); n != 1 || u != 0 {
				t.Fatalf("%s: the end took or counted the listed record: %d pending and %d unjoined, want 1 and 0", c.name, n, u)
			}
			if f.Incomplete == nil || !*f.Incomplete {
				t.Fatalf("%s: incomplete not set on an end no record joined", c.name)
			}
			if f.ToDeviceOverlapOctets != nil || f.PasswordLines != nil || f.ToDeviceDigest != nil || f.ToDeviceContent != nil || f.ToDeviceConflicts != nil || f.StageEntry != nil {
				t.Fatalf("%s: an end no record joined carries a count or a content field: %+v", c.name, f)
			}
		})
	}
}
