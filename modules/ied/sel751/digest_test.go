package sel751

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"otsec.local/otsec/contracts/adapter"
)

// C2 0.11 §9 tests 8 and 9 (D4-150; D2-c2-0.11 §2, §3, §6.2):
// session.telnet.sent_digest, checked from outside the adapter. The far end
// is a loopback TCP listener in the test that keeps every octet it
// receives, in arrival order, as one byte string, and plays a scripted
// SEL-751 dialogue cut from a C2 golden. The slot left out of the digest is
// placed from the far end's side by C13 0.7's rule (CH-74), never from the
// adapter's writes. Simulated evidence only: no device is contacted.

// loopFar is what the far end saw: every octet received, and promptAt, the
// length of that string when the far end sent the reply ending in the
// password prompt (-1 when it sent none).
type loopFar struct {
	recv     []byte
	promptAt int
}

// passwordPrompt ends the reply to ACC (S22 p. 7.33; C2's goldens).
var passwordPrompt = []byte("Password: ? ")

// serveLoop accepts one connection on ln and plays steps on it, keeping every
// octet received in far. After the script it reads to the adapter's FIN or
// close; then, when afterFIN is set, it sends afterFIN and closes a little
// later.
func serveLoop(ln net.Listener, steps []step, afterFIN []byte, far *loopFar) <-chan error {
	far.promptAt = -1
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		for i, st := range steps {
			if len(st.expect) > 0 {
				got := make([]byte, len(st.expect))
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, err := io.ReadFull(c, got)
				far.recv = append(far.recv, got[:n]...)
				if err != nil || !bytes.Equal(got, st.expect) {
					done <- fmt.Errorf("turn %d: received %q (%v), want %q", i, got[:n], err, st.expect)
					return
				}
			}
			if len(st.reply) > 0 {
				if far.promptAt < 0 && bytes.HasSuffix(st.reply, passwordPrompt) {
					far.promptAt = len(far.recv)
				}
				_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, err := c.Write(st.reply); err != nil {
					done <- fmt.Errorf("turn %d: %v", i, err)
					return
				}
			}
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		rest, err := io.ReadAll(c)
		far.recv = append(far.recv, rest...)
		if err != nil {
			done <- fmt.Errorf("after the script: %v", err)
			return
		}
		if afterFIN != nil {
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := c.Write(afterFIN); err != nil {
				done <- fmt.Errorf("after the FIN: %v", err)
				return
			}
			// Nothing may arrive after the FIN; give the adapter time to
			// read what was sent before this end closes.
			time.Sleep(200 * time.Millisecond)
		}
		done <- nil
	}()
	return done
}

// placeSlot places the client's credential slot in recv by C13 0.7's CH-74,
// from the far end's side: the first to-device line after the password
// prompt, from its first data octet through its CR LF. A Telnet command
// before the first data octet is outside it (ii). A line that is not
// printable ASCII ending in CR LF is not placed (iii). from is where the
// prompt was sent; from < 0, or no line after it, is a slot that no line
// fills, which covers nothing (iv).
func placeSlot(recv []byte, from int) (start, end int, placed bool) {
	if from < 0 {
		return 0, 0, false
	}
	i := from
	for i+1 < len(recv) && recv[i] == 0xFF && recv[i+1] != 0xFF {
		if recv[i+1] >= 0xFB && recv[i+1] <= 0xFE { // WILL, WONT, DO, DONT and an option
			i += 3
		} else {
			i += 2
		}
	}
	for j := i; j < len(recv); j++ {
		switch {
		case recv[j] == '\r' && j+1 < len(recv) && recv[j+1] == '\n' && j > i:
			return from, j + 2, true
		case recv[j] < 0x20 || recv[j] > 0x7E:
			return 0, 0, false
		}
	}
	return 0, 0, false
}

// without is the SHA-256, in lowercase hex, of b less [start, end).
func without(b []byte, start, end int) string {
	h := sha256.New()
	h.Write(b[:start])
	h.Write(b[end:])
	return hex.EncodeToString(h.Sum(nil))
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// countSeam is a Rexmit seam that answers octets or unknown.
func countSeam(octets int64, unknown string) func(net.Conn) (int64, string) {
	return func(net.Conn) (int64, string) { return octets, unknown }
}

// loopRun is one run against the loopback far end.
type loopRun struct {
	steps     []step
	secret    string
	level0    bool
	rexmit    func(net.Conn) (int64, string)
	halfClose bool
	afterFIN  []byte
}

func runLoop(t *testing.T, c loopRun) (adapter.Result, *loopFar) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	f := load(t)
	if c.level0 {
		level0(t, &f)
	}
	far := &loopFar{}
	done := serveLoop(ln, c.steps, c.afterFIN, far)
	cfg := Config{Asset: f.asset, Profile: f.profile, Register: f.reg, Endpoint: f.inv.EndpointID, Now: clock(),
		hooks: &hooks{quiet: 20 * time.Millisecond, wakeWait: 50 * time.Millisecond},
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, ln.Addr().String())
		},
		Rexmit: c.rexmit}
	if !c.level0 {
		sec := c.secret
		if sec == "" {
			sec = testSecret
		}
		cfg.Secret, cfg.Floor = &secret{b: []byte(sec)}, &floor{}
	}
	if c.halfClose {
		cfg.HalfClose = func(nc net.Conn) error {
			tc, ok := nc.(*net.TCPConn)
			if !ok {
				return errors.New("test: not a TCP connection")
			}
			return tc.CloseWrite()
		}
	}
	res := Run(context.Background(), f.inv, cfg)
	if err := <-done; err != nil {
		t.Errorf("far end: %v", err)
	}
	check(t, f, res)
	return res, far
}

// digestOf returns the result's sent_digest, failing when it has none.
func digestOf(t *testing.T, r adapter.Result) string {
	t.Helper()
	tf := r.Session.Telnet
	if tf == nil || tf.SentDigest == nil {
		t.Fatalf("no sent_digest: session.telnet %+v, error %+v", tf, r.Error)
	}
	return *tf.SentDigest
}

// withSecret is the ok script with the credential line's octets those of
// sec. script() expects testSecret there.
func withSecret(t *testing.T, sec string) []step {
	t.Helper()
	steps := okSteps(t)
	line := []byte(testSecret + "\r\n")
	for i := range steps {
		if bytes.Equal(steps[i].expect, line) {
			steps[i].expect = []byte(sec + "\r\n")
			return steps
		}
	}
	t.Fatal("the ok script has no credential line")
	return nil
}

// withOfferAtPrompt is steps with IAC WILL ECHO sent in the reply that ends
// in the password prompt, before the prompt, and the refusal IAC DONT ECHO
// expected before the credential line.
func withOfferAtPrompt(t *testing.T, steps []step) []step {
	t.Helper()
	for i := range steps {
		if !bytes.HasSuffix(steps[i].reply, passwordPrompt) || i+1 == len(steps) {
			continue
		}
		at := bytes.LastIndex(steps[i].reply, passwordPrompt)
		r := append([]byte(nil), steps[i].reply[:at]...)
		r = append(append(r, 0xFF, 0xFB, 0x01), steps[i].reply[at:]...)
		steps[i].reply = r
		steps[i+1].expect = append([]byte{0xFF, 0xFE, 0x01}, steps[i+1].expect...)
		return steps
	}
	t.Fatal("no reply ends in the password prompt")
	return nil
}

// Test 8: the digest equals SHA-256 of the far end's received octets less
// the slot it places. The run logs in, so a slot is placed, and it is the
// test secret and CR LF exactly.
func TestSentDigestEqualsFarEnd(t *testing.T) {
	res, far := runLoop(t, loopRun{steps: okSteps(t), rexmit: countSeam(0, "")})
	start, end, placed := placeSlot(far.recv, far.promptAt)
	if !placed {
		t.Fatalf("no slot placed in %q from %d", far.recv, far.promptAt)
	}
	if got := string(far.recv[start:end]); got != testSecret+"\r\n" {
		t.Fatalf("the slot holds %q, want the secret and CR LF", got)
	}
	if got, want := digestOf(t, res), without(far.recv, start, end); got != want {
		t.Errorf("sent_digest %s, want %s: the far end's octets less the slot", got, want)
	}
	if got := digestOf(t, res); got == sha(far.recv) {
		t.Error("control: the digest equals the hash with the secret in")
	}
}

// Test 8, an offer at the prompt: the relay sends IAC WILL ECHO in the reply
// that ends in "Password: ?". The refusal reaches the far end before the
// secret, is outside the slot (CH-74 (ii)), and the digests still agree.
// The control is a slot that starts at the prompt, which takes the refusal
// in and must disagree.
func TestSentDigestOfferAtPrompt(t *testing.T) {
	res, far := runLoop(t, loopRun{steps: withOfferAtPrompt(t, okSteps(t)), rexmit: countSeam(0, "")})
	if far.promptAt < 0 || !bytes.HasPrefix(far.recv[far.promptAt:], []byte{0xFF, 0xFE, 0x01}) {
		t.Fatalf("the refusal is not the first octets after the prompt: %q", far.recv[max(far.promptAt, 0):])
	}
	start, end, placed := placeSlot(far.recv, far.promptAt)
	got := digestOf(t, res)
	if want := without(far.recv, start, end); got != want {
		t.Errorf("sent_digest %s, want %s: the refusal hashed, the secret line left out", got, want)
	}
	if !placed || start != far.promptAt+3 || string(far.recv[start:end]) != testSecret+"\r\n" {
		t.Errorf("slot [%d, %d) %v from the prompt at %d, want the secret line after the refusal", start, end, placed, far.promptAt)
	}
	if mutant := without(far.recv, far.promptAt, end); got == mutant {
		t.Error("control: a slot from the prompt, refusal included, gives the same digest")
	}
	if n := *res.Session.Telnet.Refusals; n != 1 {
		t.Errorf("refusals %d, want 1", n)
	}
}

// Test 8, D4's metamorphic leg: two runs that differ only in the password
// give the same digest. The control is the octets with the secret in, whose
// hashes differ between the two runs.
func TestSentDigestIndependentOfSecret(t *testing.T) {
	const other = "Other#pw-7720!x" // a test value, never a real credential; a different length too
	a, farA := runLoop(t, loopRun{steps: withSecret(t, testSecret), rexmit: countSeam(0, "")})
	b, farB := runLoop(t, loopRun{steps: withSecret(t, other), secret: other, rexmit: countSeam(0, "")})
	if da, db := digestOf(t, a), digestOf(t, b); da != db {
		t.Errorf("the digests differ with the password: %s and %s", da, db)
	}
	if sha(farA.recv) == sha(farB.recv) {
		t.Error("control: the octets with the secret in hash the same for two passwords")
	}
}

// Test 8, no login: a Level 0 run sends no credential, so the far end
// places no slot and the digest is every octet it received.
func TestSentDigestNoLogin(t *testing.T) {
	ok := okSteps(t)
	steps := append(ok[:4:4], ok[len(ok)-1]) // wake, QUI probe, ID; then the closing QUI
	res, far := runLoop(t, loopRun{steps: steps, level0: true, rexmit: countSeam(0, "")})
	if res.Session.CredentialSent || far.promptAt >= 0 {
		t.Fatalf("credential_sent %v, prompt at %d", res.Session.CredentialSent, far.promptAt)
	}
	if got, want := digestOf(t, res), sha(far.recv); got != want {
		t.Errorf("sent_digest %s, want SHA-256 of every octet received, %s", got, want)
	}
}

// Test 9: sent_digest only beside a count. With the Rexmit seam answering
// a token, or no seam, the result has none; the control is the seam
// answering a count, which gives one.
func TestSentDigestOnlyBesideCount(t *testing.T) {
	for _, c := range []struct {
		name   string
		rexmit func(net.Conn) (int64, string)
		digest bool
	}{
		{"a count (control)", countSeam(0, ""), true},
		{"in-flight", countSeam(0, adapter.RexmitInFlight), false},
		{"call-failed", countSeam(0, adapter.RexmitCallFailed), false},
		{"unsupported", countSeam(0, adapter.RexmitUnsupported), false},
		{"no seam", nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, _ := runLoop(t, loopRun{steps: okSteps(t), rexmit: c.rexmit})
			tf := res.Session.Telnet
			if tf == nil {
				t.Fatal("no session.telnet")
			}
			if (tf.SentDigest != nil) != c.digest || (tf.RexmitOctets != nil) != c.digest {
				t.Errorf("sent_digest %v, rexmit_octets %v, want both present: %v", tf.SentDigest, tf.RexmitOctets, c.digest)
			}
		})
	}
}

// Test 9, §3 rule 3 through the adapter: the seam answers a count, and a
// write failed. The far end sends a DO after the adapter's half-close, so
// the refusal's write fails on the shut socket (C2 0.10 §8 test 7's case).
// The result carries rexmit_octets and no sent_digest. The control is the
// same run with nothing sent after the FIN, which carries both.
func TestSentDigestNoneAfterRefusalWriteFails(t *testing.T) {
	res, _ := runLoop(t, loopRun{steps: okSteps(t), rexmit: countSeam(0, ""), halfClose: true, afterFIN: []byte{0xFF, 0xFD, 0x01}})
	tf := res.Session.Telnet
	if tf == nil || tf.RexmitOctets == nil || *tf.ReadToEOF || *tf.Refusals != 0 {
		t.Fatalf("session.telnet %+v: want a count, no EOF and no refusal written", tf)
	}
	if tf.SentDigest != nil {
		t.Errorf("sent_digest %s after a refusal that could not be written", *tf.SentDigest)
	}

	res, far := runLoop(t, loopRun{steps: okSteps(t), rexmit: countSeam(0, ""), halfClose: true})
	tf = res.Session.Telnet
	if tf == nil || tf.RexmitOctets == nil || !*tf.ReadToEOF {
		t.Fatalf("control: session.telnet %+v: want a count and EOF", tf)
	}
	start, end, _ := placeSlot(far.recv, far.promptAt)
	if got, want := digestOf(t, res), without(far.recv, start, end); got != want {
		t.Errorf("control: sent_digest %s, want %s", got, want)
	}
}
