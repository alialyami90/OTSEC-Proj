// Command c13peer is the rig's two-way C13 0.3 test source (D6,
// P4-4-SB-R1 item 2; C13 0.2 §15, "Changes owed to the rig"; v2 §1 R1 on
// #841): the sensor's end of the link, for R2a, R2b and R3 to run the node
// against before a sensor exists.
//
// It is written from the contract's text and shares no code with
// contracts/netobs or platform/sensorlink, so the node's code judges what
// it sends, and it judges the node's messages by its own reading of the
// text. It decodes no packet: its records are GT-PCAP's labels as
// c13_runs.py writes them, four captures as runs 1 to 4, the last
// current. It is not a sensor, and a result that used it is not V-M6
// evidence.
//
// The link (CH-1 to CH-10, CH-16): TLS 1.3 only, no resumption, ALPN
// otsec.netobs/0, a certificate required of the node and its key checked
// against -node-pin; the key of its own is read from -key, or made there
// when the file is absent, or made in memory without -key, and its pin
// printed. -key keeps one pin across starts, so a second start with other
// -faults or -generation is the same sensor to the node: a restart, a
// renew or a restored copy (CH-13 rows 3 to 7). -handshake sets the
// handshake and hello deadline, so a stall leg can put it above its stall.
//
// It reads node-hello and applies its taken, offers one run per
// connection (the oldest with records not acknowledged, else the
// current), sends sensor-hello, a tick and the run's records, a tick
// every -tick, moves its trim cursor by each ack, and closes with
// close_notify when an ack covers the newest record of a run that is not
// its current run (run-complete). It closes for the node's faults with
// the agent's reasons (CH-11). -faults names a JSON file of Faults: what
// it puts on the wire on purpose for rows H, S and A, a mode that stops
// reading, and a clean close after every hello.
//
// With -never-tls it is the address that accepts TCP and never speaks TLS
// (SL-T23 (b); §1.9 item 8 (b)).
//
// The fixed-rate source (R2a; gen.go): -flood-rate makes flow starts on the
// current run at that many a second, or as fast as the link takes them with
// -flood-rate 0 and -flood; -heartbeat-every adds a heartbeat that often,
// with -flat naming the interfaces whose packets never rise; -labelled names
// a JSON list of records made once after a "mark" line on stdin, as the next
// records sent. A "stop" line ends the observations, and a "flat a,b" line sets
// the interfaces whose packets never rise from the next heartbeat on.
//
// Output: one JSON line per event on stdout, the first
// {"event":"ready","addr":...,"pin":...}. It runs until stdin closes.
// Nothing under cmd/, platform/ or modules/ imports it, and it dials
// nothing: it only listens.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "the address to listen on")
	runsFile := flag.String("runs", "", "the runs file (c13_runs.py)")
	faultsFile := flag.String("faults", "", "a JSON file of Faults")
	nodePin := flag.String("node-pin", "", "the node's pin, sha256:<hex>")
	sensorID := flag.String("sensor-id", "5d6f0c1a-7b2e-4c3d-9a4f-6e8b0d2c4f61", "the enrolment's sensor_id")
	generation := flag.Uint64("generation", 1, "the enrolment's generation")
	tick := flag.Duration("tick", 10*time.Second, "SensorTickInterval")
	idle := flag.Duration("idle", 30*time.Second, "IdleTimeout")
	handshake := flag.Duration("handshake", 10*time.Second, "HandshakeTimeout and HelloTimeout: set it above a stall leg's stall")
	keyFile := flag.String("key", "", "the source's key file, read or made there (mode 0600), so that a later start keeps the pin")
	never := flag.Bool("never-tls", false, "accept TCP and never speak TLS")
	floodRate := flag.Float64("flood-rate", 0, "gen.go: flow starts a second on the current run; 0 with -flood: as fast as the link takes them")
	flood := flag.Bool("flood", false, "gen.go: make flow starts (with -flood-rate)")
	hbEvery := flag.Duration("heartbeat-every", 0, "gen.go: a heartbeat on the current run this often; 0: none made")
	flat := flag.String("flat", "", "gen.go: interfaces, comma-separated, whose packets never rise in the made heartbeats")
	labelled := flag.String("labelled", "", "gen.go: a JSON list of records made once, after a mark line on stdin")
	resolvedDst := flag.String("resolved-dst", "", "gen.go: the destination of every other flow start; empty: the run's own")
	frames := flag.Int("flood-frames", 0, "gen.go: full-size frames each made flow start cites, at most 8; 0: the template's")
	flag.Parse()

	var mu sync.Mutex
	out := json.NewEncoder(os.Stdout)
	event := func(e map[string]any) {
		mu.Lock()
		defer mu.Unlock()
		e["at"] = time.Now().UTC().Format(time.RFC3339Nano)
		_ = out.Encode(e)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fail(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var gen *Gen
	if *flood || *floodRate > 0 || *hbEvery > 0 {
		gen = &Gen{Rate: *floodRate, Observations: *flood || *floodRate > 0, HeartbeatEvery: *hbEvery, Flat: map[string]bool{},
			ResolvedDst: *resolvedDst, Frames: *frames}
		for _, f := range strings.Split(*flat, ",") {
			if f != "" {
				gen.Flat[f] = true
			}
		}
		if *labelled != "" {
			b, err := os.ReadFile(*labelled)
			if err == nil {
				err = json.Unmarshal(b, &gen.Labelled)
			}
			if err != nil {
				fail(err)
			}
		}
	}
	// stdin: "mark" and "stop" lines for the source; its end stops it.
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			switch line := strings.TrimSpace(sc.Text()); {
			case gen != nil && line == "mark":
				gen.Mark()
			case gen != nil && line == "stop":
				gen.Stop()
			case gen != nil && strings.HasPrefix(line, "flat"):
				gen.SetFlat(strings.Split(strings.TrimSpace(strings.TrimPrefix(line, "flat")), ","))
			}
		}
		cancel()
	}()
	if *never {
		event(map[string]any{"event": "ready", "addr": ln.Addr().String(), "never_tls": true})
		NeverTLS(ctx, ln, event)
		return
	}
	cfg := Config{SensorID: *sensorID, Generation: *generation, NodePin: *nodePin, KeyFile: *keyFile, Tick: *tick,
		Idle: *idle, Handshake: *handshake, PinnedBy: "console", BufferBytes: 1 << 31, Gen: gen, Event: event}
	if cfg.Runs, cfg.Digest, err = loadRuns(*runsFile); err != nil {
		fail(err)
	}
	if *faultsFile != "" {
		b, err := os.ReadFile(*faultsFile)
		if err == nil {
			err = json.Unmarshal(b, &cfg.Faults)
		}
		if err != nil {
			fail(err)
		}
	}
	p, err := NewPeer(cfg)
	if err != nil {
		fail(err)
	}
	event(map[string]any{"event": "ready", "addr": ln.Addr().String(), "pin": p.Pin})
	p.Accept(ctx, ln)
}

// loadRuns reads the runs file, and the config digest its records state.
func loadRuns(path string) ([]*run, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	var runs []*run
	if err := json.Unmarshal(b, &runs); err != nil {
		return nil, "", err
	}
	if len(runs) == 0 || len(runs[0].Records) == 0 {
		return nil, "", fmt.Errorf("%s: no runs", path)
	}
	var first struct {
		Coverage struct {
			ConfigDigest string `json:"config_digest"`
		} `json:"coverage"`
	}
	if err := json.Unmarshal(runs[0].Records[0], &first); err != nil {
		return nil, "", err
	}
	return runs, first.Coverage.ConfigDigest, nil
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "c13peer:", err)
	os.Exit(1)
}
