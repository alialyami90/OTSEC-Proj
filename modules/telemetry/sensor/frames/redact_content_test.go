package frames

import "testing"

// TestContentSharedPrompt: the digest places the Telnet slot with the
// redactor's rule (slot.go, CH-74: it skips exactly the redacted range), so
// after a prompt other than the SEL's "Password: ?" the password line is
// left out of the hash too, and the verdict reads match. A digest that hashed
// it would put the password in a value that crosses the link, where it can be
// guessed offline. The configured prompts reach the content path as they
// reach the redactor.
func TestContentSharedPrompt(t *testing.T) {
	cfg := Config{Slots: []Slot{{1, "single"}}, PRPWindowMS: DefaultPRPWindow, PRPEntries: DefaultPRPEntries,
		Overlap: ovlConfig(), Redaction: RedactConfig{Prompts: []string{"contrasena"}}}
	for _, p := range []string{"\r\nPassword: ?", "\r\nPasscode: ", "\r\nNew PW: ?", "\r\nENTER PWD>", "\r\nEnter the password: ", "\r\nContrasena: "} {
		k := newConn(nodePort, relay, 1000, 7000)
		o := newOStageWith(t, cfg)
		s := &tsess{o: o, k: k, us: k.handshake(o, 0)}
		s.line([]byte("ACC\r\n"))
		s.dev([]byte(p))
		s.secret([]byte("Test#pw-1\r\n"))
		s.dev([]byte("\r\nLevel 1\r\n=>"))
		s.line([]byte("ID\r\n"))
		if v := s.verdict(s.close()); v != "match" {
			t.Errorf("after the prompt %q: %s, want match", p, v)
		}
	}
	// No prompt, no slot: the line is in the collector's hash and in the
	// stage's, and the collector sent no secret, so they match.
	k := newConn(nodePort, relay, 1000, 7000)
	o := newOStageWith(t, cfg)
	s := &tsess{o: o, k: k, us: k.handshake(o, 0)}
	s.line([]byte("ACC\r\n"))
	s.dev([]byte("\r\n=>"))
	s.line([]byte("ID\r\n"))
	if v := s.verdict(s.close()); v != "match" {
		t.Errorf("after a command prompt: %s, want match", v)
	}
}
