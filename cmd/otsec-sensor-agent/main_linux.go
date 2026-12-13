// Command otsec-sensor-agent is the sensor's link agent (SL-3 item 4;
// modules/telemetry/sensor/agent), offline: it reads the frame stage's
// pipe 3 and writes the run's C13 heartbeats, as channel frames, to a
// file it creates. It opens no network; the link to the node is S5's. It
// is not wired: nothing starts it yet.
//
// At its start it reads its configuration under -root, builds the
// manifest M and its digest (C13 0.2 CH-32), checks that the node would
// take the run's coverage statement, and prints M, the digest and the
// start's interface_check (CH-27) on standard output, the console.
// It then writes a heartbeat every SensorTickInterval and one at the end
// of pipe 3. The layer-2 first sights it reads cite a ring frame, which
// S4 part 2's PR 3 builds, so it writes none, and prints their count at
// the end. Exit codes: 0 at a clean end of pipe 3; 1 when the start
// fails; 2 when the run ends otherwise.
package main

import (
	"crypto/rand"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"otsec.local/otsec/modules/telemetry/sensor/agent"
	"otsec.local/otsec/modules/telemetry/sensor/frames"
)

func main() {
	fs := flag.NewFlagSet("otsec-sensor-agent", flag.ExitOnError)
	root := fs.String("root", "", "the sensor's configuration root")
	conf := fs.String("config", "", "the agent's configuration, a path relative to -root")
	p3 := fs.String("pipe3", "", "pipe 3's FIFO, from the frame stage")
	out := fs.String("out", "", "the file the C13 frames are written to; created, never overwritten")
	fs.Parse(os.Args[1:])
	if *root == "" || *conf == "" || *p3 == "" || *out == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "otsec-sensor-agent: -root, -config, -pipe3 and -out are required, and no argument is taken")
		os.Exit(1)
	}
	os.Exit(run(*root, *conf, *p3, *out))
}

// newUUID is a random (version 4) lowercase UUID: the run's run_id.
func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func start(root, conf, outPath string) (*agent.Run, *os.File, error) {
	c, err := agent.ReadConfigAt(root, conf)
	if err != nil {
		return nil, nil, err
	}
	// The running image, even when its file was replaced or unlinked
	// after exec (D3's N1 on #925; SL-T12).
	m, err := agent.Manifest(c, root, conf, "/proc/self/exe")
	if err != nil {
		return nil, nil, err
	}
	digest := agent.Digest(m)
	names := make([]string, len(c.Interfaces))
	for i, in := range c.Interfaces {
		names[i] = in.Name
	}
	os.Stdout.Write(m)
	fmt.Printf("config_digest %s\ninterface_check %s\n", digest, agent.LinuxHost.Check(names))
	lists := frames.OverlapConfig{FlowIdleS: int(c.Settings["flow_idle_s"])}
	if c.Lists != "" {
		l, err := os.Open(filepath.Join(root, filepath.FromSlash(c.Lists)))
		if err != nil {
			return nil, nil, err
		}
		read, err := frames.ReadOverlapConfig(l)
		l.Close()
		if err != nil {
			return nil, nil, err
		}
		lists.Nodes, lists.Endpoints = read.Nodes, read.Endpoints
	}
	j, err := agent.NewJoin(lists, agent.DefaultDelayBound)
	if err != nil {
		return nil, nil, err
	}
	id, err := newUUID()
	if err != nil {
		return nil, nil, err
	}
	since := time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")
	r := agent.NewRun(c.SensorID, id, c.Coverage(since, digest), c.Slots, j)
	if err := r.CheckStart(); err != nil {
		return nil, nil, err
	}
	o, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return r, o, nil
}

func run(root, conf, p3, outPath string) int {
	r, o, err := start(root, conf, outPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "otsec-sensor-agent:", err)
		return 1
	}
	defer o.Close()
	in, err := os.Open(p3)
	if err == nil {
		var st os.FileInfo
		if st, err = in.Stat(); err == nil && st.Mode()&os.ModeNamedPipe == 0 {
			err = fmt.Errorf("%s is not a FIFO", p3)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "otsec-sensor-agent:", err)
		return 1
	}
	t := time.NewTicker(frames.SensorTickInterval)
	err = agent.Loop(r, in, o, t.C, time.Now, agent.LinuxHost)
	t.Stop()
	if cerr := o.Close(); err == nil {
		err = cerr
	}
	fmt.Fprintf(os.Stderr, "otsec-sensor-agent: %d layer-2 first sights read and not written (S4 part 2's PR 3)\n", r.L2Read)
	if err != nil {
		fmt.Fprintln(os.Stderr, "otsec-sensor-agent:", err)
		return 2
	}
	return 0
}
