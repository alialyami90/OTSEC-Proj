package telnet

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

// C2 0.11 §9 tests 6 and 7 (D4-150; D2-c2-0.11 §1, §2, §3 rule 3, §6.1):
// SentDigest over the octets written, raw, less the secret's write, and none
// after a write error. Simulated evidence only: the peer is a fake socket.

// recConn is a fakeConn that keeps each Write's octets apart, and fails the
// Write numbered fail (from 1; 0 fails none) without recording it.
type recConn struct {
	fakeConn
	each [][]byte
	fail int
}

func (r *recConn) Write(p []byte) (int, error) {
	if r.writes++; r.writes == r.fail {
		return 0, errors.New("test: write failed")
	}
	r.each = append(r.each, append([]byte(nil), p...))
	return len(p), nil
}

const digestSecret = "Lab!pw-0451" // a test value, never a real credential

// digestSession runs the wake, an offer the transport refuses, two lines
// and the secret, in that order, on a recConn that fails write number
// fail. It returns the Conn and the socket. Errors from the steps are the
// test's to read through SentDigest; a failed write ends the session, so
// later steps write nothing.
func digestSession(t *testing.T, fail int) (*Conn, *recConn) {
	t.Helper()
	r := &recConn{fakeConn: fakeConn{chunks: [][]byte{{cmdIAC, cmdWILL, 1, '='}}}, fail: fail}
	c, err := New(r, Config{MaxReceived: 1 << 20, MaxCommands: 64, Egress: allow})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.SendWake()
	buf := make([]byte, 8)
	_, _ = c.Read(buf) // the offer: IAC DONT 1 is written, "=" returned
	_ = c.Send([]byte("ID\r\n"))
	_ = c.Send([]byte("ACC\r\n"))
	_ = c.SendSecret([]byte(digestSecret))
	return c, r
}

func sum(parts ...[]byte) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Test 6: the digest equals SHA-256 of the octets the socket recorded, in
// order, less the secret's write. Each control is a mutant's digest, which
// must differ: the secret hashed, the refusal left out, and the C2
// transcript (the NVT data with the credential as its 12-octet placeholder
// and no refusal) hashed in place of the octets written.
func TestSentDigestOverOctetsWritten(t *testing.T) {
	c, r := digestSession(t, 0)
	wake, refusal, id, acc, secret := []byte("\r\n"), []byte{cmdIAC, cmdDONT, 1}, []byte("ID\r\n"), []byte("ACC\r\n"), []byte(digestSecret+"\r\n")
	if want := [][]byte{wake, refusal, id, acc, secret}; len(r.each) != len(want) || !bytes.Equal(bytes.Join(r.each, nil), bytes.Join(want, nil)) {
		t.Fatalf("written %q, want %q", r.each, want)
	}
	before := r.writes
	got, ok := c.SentDigest()
	if !ok {
		t.Fatal("no digest from a session with no write error")
	}
	if r.writes != before {
		t.Errorf("SentDigest wrote %d times", r.writes-before)
	}
	if want := sum(r.each[0], r.each[1], r.each[2], r.each[3]); got != want {
		t.Errorf("digest %s, want %s: SHA-256 of the octets written less the secret's write", got, want)
	}
	if len(got) != 64 || got != hex.EncodeToString(mustHex(t, got)) {
		t.Errorf("digest %q is not 64 lowercase hexadecimal characters", got)
	}
	for name, mutant := range map[string]string{
		"the secret hashed":    sum(wake, refusal, id, acc, secret),
		"the refusal left out": sum(wake, id, acc),
		"the transcript":       sum(wake, id, acc, []byte("[REDACTED]\r\n")),
	} {
		if got == mutant {
			t.Errorf("control %s: the digest equals the mutant's", name)
		}
	}
	// The digest is the state so far: it moves with a later line, and the
	// earlier value is not changed by reading it.
	if again, _ := c.SentDigest(); again != got {
		t.Errorf("a second read gave %s, want %s", again, got)
	}
	if err := c.Send([]byte("QUI\r\n")); err != nil {
		t.Fatal(err)
	}
	if after, _ := c.SentDigest(); after != sum(wake, refusal, id, acc, []byte("QUI\r\n")) {
		t.Errorf("after QUI the digest is %s, want the earlier octets and QUI's", after)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("%q: %v", s, err)
	}
	return b
}

// Test 7: a write error leaves no digest, whichever write fails: the
// refusal (write 2), a line (write 3) or the secret (write 5). The control
// is the same session with no failure, which returns one. An empty session
// returns the SHA-256 of zero octets.
func TestSentDigestNoneAfterWriteError(t *testing.T) {
	if _, ok := func() (string, bool) { c, _ := digestSession(t, 0); return c.SentDigest() }(); !ok {
		t.Fatal("control: no digest from a session with no write error")
	}
	for _, fail := range []int{2, 3, 5} {
		c, r := digestSession(t, fail)
		if d, ok := c.SentDigest(); ok || d != "" {
			t.Errorf("write %d failed, written %q: digest %q, %v, want none", fail, r.each, d, ok)
		}
	}
	c, _ := session(t, Config{})
	if d, ok := c.SentDigest(); !ok || d != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("no write: digest %q, %v, want SHA-256 of zero octets", d, ok)
	}
}
