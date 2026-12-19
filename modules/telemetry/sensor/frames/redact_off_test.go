//go:build otsec_redaction_off

package frames

import (
	"bytes"
	"testing"
)

// TestRedactOff: in the test build, a slot switched off covers nothing, the
// other slots go on covering (SL-T15's control for the frame half: with
// redaction off for one slot the secret reaches the ring and the link; G-2).
// It runs only with the tag otsec_redaction_off, which no site build has.
func TestRedactOff(t *testing.T) {
	var cfg RedactConfig
	if !cfg.setOff(rsTelnet) {
		t.Fatal("the test build has no switch")
	}
	s := login(t, cfg, prompt)
	out, reds := s.cli([]byte("Test#pw-1\r\n"))
	wantReds(t, "the Telnet slot off", reds)
	if !bytes.Contains(out, []byte("Test#pw-1")) {
		t.Error("the Telnet slot is off and the password was covered")
	}
	_, reds = s.cli([]byte("\xffbad\r\n"))
	wantReds(t, "a line not placed, with the slot off", reds)

	f := newRsess(t, cfg, 21)
	f.handshake()
	f.srv([]byte("220 ready\r\n"))
	_, reds = f.cli([]byte("PASS Test#ftp-1\r\n"))
	wantReds(t, "FTP, still on", reds, cred(po4+5, 10))
}
