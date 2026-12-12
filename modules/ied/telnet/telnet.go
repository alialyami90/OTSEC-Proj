// Package telnet is the minimal RFC 854 client the SEL-751 adapter talks
// through (ADR-0005, D2-1). It refuses every option, bounds what it reads,
// and puts nothing on the socket that its caller's egress check has not
// passed.
//
// What it does:
//
//   - Reads: Read returns the NVT data stream with every Telnet command
//     removed. IAC IAC is one 0xFF data byte. Everything else is kept
//     verbatim, CR NUL included, because the data is evidence (C2 EP-1).
//     Data beyond Config.MaxReceived fails with ErrTooLarge.
//   - Options: every WILL is answered DONT and every DO is answered WONT, once
//     per option and verb (RFC 854: a request to enter a mode already
//     refused is not answered again). WONT and DONT need no answer, because
//     no option is ever on. Subnegotiation is discarded up to
//     MaxSubnegotiation bytes. An IAC followed by anything but IAC or SE
//     inside a subnegotiation ends it, and the command is handled as if
//     outside, so no option byte reaches the data stream. More than
//     Config.MaxCommands commands in one session fails with ErrNegotiation,
//     so a peer cannot hold the session in negotiation.
//   - Writes: Send writes exactly one line in one Write: printable ASCII
//     followed by one line end (CR LF, CR or LF), and no other CR or LF
//     (ADR-0005, A2 D5). Config.Egress sees the line without its line end,
//     as the C3 egress check (Matcher.Permit) expects. The line is copied
//     before the check, so the bytes checked are the bytes written. Because
//     0xFF can never pass, data needs no IAC escaping.
//   - SendSecret writes the credential once per session: printable ASCII,
//     then CR LF, in one Write. Config.Egress does not see it, since no
//     register line can match a password; the adapter calls it only from its
//     credential slot (HR-3, C-17), and the transport refuses a second call.
//   - SendWake writes one bare CR LF, the line end that wakes a port that
//     printed nothing on connect. It is allowed once, and only before any
//     other line, so it can never follow a prompt it would answer (C2: the
//     wake is first, once, and only into silence).
//   - The refusals are the only other bytes it writes: three bytes each,
//     IAC WONT x or IAC DONT x, written from inside Read.
//
// A read that times out ends nothing: the caller sets short deadlines to
// wait for the quiet interval after a prompt, so a timeout is returned and
// the session goes on. Any other read error ends the session.
//
// What it leaves out: options, subnegotiation, urgent data (the Synch
// signal's data mark is discarded like any other command), and concurrency.
// A Conn is used by one goroutine. Any write error ends the session.
//
// The refusals are not in the C2 transcript, which holds the NVT data
// stream. Stats counts them, and A6's simulator records them on the far side.
//
// Counts gives C2 0.10's session.telnet its two transport counts: the
// refusals written, and the octets read from the socket that the decoder did
// not deliver as data. AtEOF says whether the session ended at the peer's
// end of stream with the decoder in no error (D4-102).
//
// SentDigest gives C2 0.11's session.telnet.sent_digest: the SHA-256 of
// every octet a Write without an error put on the socket, in the order
// written, raw (no Telnet encoding sits between: 0xFF never passes as data),
// with SendSecret's one write, the secret and CR LF, left out. It is none
// once any write has returned an error (D4-150; D2-c2-0.11 §1, §2, §6.1).
package telnet

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"time"
)

// Telnet command bytes (RFC 854).
const (
	cmdSE   = 0xF0
	cmdSB   = 0xFA
	cmdWILL = 0xFB
	cmdWONT = 0xFC
	cmdDO   = 0xFD
	cmdDONT = 0xFE
	cmdIAC  = 0xFF
)

// MaxSubnegotiation bounds the bytes discarded inside one IAC SB ... IAC SE.
const MaxSubnegotiation = 256

var (
	// ErrTooLarge: the peer sent more data than Config.MaxReceived.
	ErrTooLarge = errors.New("telnet: received data over the limit")
	// ErrNegotiation: more commands than Config.MaxCommands, or an
	// oversized subnegotiation.
	ErrNegotiation = errors.New("telnet: negotiation over the limit")
	// ErrEgress: Send or SendSecret refused the bytes; nothing was written.
	ErrEgress = errors.New("telnet: line refused at egress")
)

// Config bounds one session.
type Config struct {
	// MaxReceived is the most data bytes Read returns in the session.
	MaxReceived int64
	// MaxCommands is the most Telnet commands accepted in the session.
	MaxCommands int
	// Egress is the caller's check on every line Send writes, given without
	// its line end. It is required.
	Egress func(line []byte) error
}

// Stats counts what the transport did outside the data stream.
type Stats struct {
	Commands int // Telnet commands received
	Refusals int // IAC WONT and IAC DONT written
}

// Conn is a Telnet session over a connected net.Conn.
type Conn struct {
	nc  net.Conn
	cfg Config

	state      parseState
	verb       byte
	sbLen      int
	received   int64
	wire       int64 // octets read from the socket
	stats      Stats
	refused    map[[2]byte]bool // verb and option already answered
	err        error            // sticky: the session is over
	pending    []byte           // data decoded but not yet returned
	readBuf    []byte
	secretSent bool
	wrote      bool      // a line, the wake or the secret was written
	sent       hash.Hash // every octet written without error, less the secret's write
	writeErr   bool      // a write returned an error
}

type parseState int

const (
	stData   parseState = iota
	stIAC               // after IAC
	stOption            // after IAC WILL/WONT/DO/DONT
	stSB                // inside a subnegotiation
	stSBIAC             // IAC inside a subnegotiation
)

// New starts a session on nc. It does not take ownership of deadlines;
// set them with SetDeadline.
func New(nc net.Conn, cfg Config) (*Conn, error) {
	switch {
	case nc == nil:
		return nil, errors.New("telnet: no connection")
	case cfg.MaxReceived <= 0 || cfg.MaxCommands < 0:
		return nil, errors.New("telnet: limits must be positive")
	case cfg.Egress == nil:
		return nil, errors.New("telnet: an egress check is required")
	}
	return &Conn{nc: nc, cfg: cfg, refused: map[[2]byte]bool{}, readBuf: make([]byte, 4096), sent: sha256.New()}, nil
}

// Read returns NVT data. It reads from the socket until it has at least one
// data byte, answering negotiation as it goes, or until an error.
func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(c.pending) == 0 {
		if c.err != nil {
			return 0, c.err
		}
		n, err := c.nc.Read(c.readBuf)
		if n > 0 {
			c.wire += int64(n)
			if perr := c.decode(c.readBuf[:n]); perr != nil {
				c.err = perr
			}
		}
		if err != nil && c.err == nil {
			if isTimeout(err) {
				if len(c.pending) > 0 {
					break
				}
				return 0, err
			}
			c.err = err
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

// decode runs the command parser over b, appending data to c.pending.
func (c *Conn) decode(b []byte) error {
	for _, x := range b {
		switch c.state {
		case stData:
			if x == cmdIAC {
				c.state = stIAC
				continue
			}
			if err := c.data(x); err != nil {
				return err
			}
		case stIAC:
			c.state = stData
			if x == cmdIAC {
				if err := c.data(x); err != nil {
					return err
				}
				continue
			}
			if err := c.command(x); err != nil {
				return err
			}
		case stOption:
			c.state = stData
			if err := c.answer(c.verb, x); err != nil {
				return err
			}
		case stSB:
			if x == cmdIAC {
				c.state = stSBIAC
				continue
			}
			if c.sbLen++; c.sbLen > MaxSubnegotiation {
				return ErrNegotiation
			}
		case stSBIAC:
			switch x {
			case cmdSE:
				c.state = stData
			case cmdIAC:
				c.state = stSB
				if c.sbLen++; c.sbLen > MaxSubnegotiation {
					return ErrNegotiation
				}
			default:
				// RFC 854 allows no other command inside SB: end it there,
				// and handle the command as if outside.
				c.state = stData
				if err := c.command(x); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (c *Conn) data(x byte) error {
	if c.received >= c.cfg.MaxReceived {
		return ErrTooLarge
	}
	c.received++
	c.pending = append(c.pending, x)
	return nil
}

// command counts the command byte x that followed IAC and moves to the
// state it starts. Any command other than an option verb or SB (NOP, DM,
// GA, ...) is discarded.
func (c *Conn) command(x byte) error {
	if c.stats.Commands++; c.stats.Commands > c.cfg.MaxCommands {
		return ErrNegotiation
	}
	switch x {
	case cmdWILL, cmdWONT, cmdDO, cmdDONT:
		c.verb, c.state = x, stOption
	case cmdSB:
		c.sbLen, c.state = 0, stSB
	}
	return nil
}

// answer refuses an option the peer offers or asks for, once.
func (c *Conn) answer(verb, opt byte) error {
	var reply byte
	switch verb {
	case cmdWILL:
		reply = cmdDONT
	case cmdDO:
		reply = cmdWONT
	default:
		return nil // WONT and DONT: no option is on, nothing to answer
	}
	key := [2]byte{verb, opt}
	if c.refused[key] {
		return nil
	}
	c.refused[key] = true
	b := []byte{cmdIAC, reply, opt}
	if _, err := c.nc.Write(b); err != nil {
		c.writeErr = true
		return fmt.Errorf("telnet: refusing option %d: %w", opt, err)
	}
	c.stats.Refusals++
	return nil
}

// Send writes one line, exactly, in one Write. line is printable ASCII
// followed by one line end (CR LF, CR or LF), with no other CR or LF.
// Config.Egress checks it without the line end. On a refusal nothing is
// written.
func (c *Conn) Send(line []byte) error {
	if c.err != nil {
		return c.err
	}
	b := append([]byte(nil), line...) // what is checked is what is written
	text, ok := cutLineEnd(b)
	if !ok {
		return fmt.Errorf("%w: not one line with one line end", ErrEgress)
	}
	if err := printable(text); err != nil {
		return err
	}
	if err := c.cfg.Egress(append([]byte(nil), text...)); err != nil {
		return fmt.Errorf("%w: %v", ErrEgress, err)
	}
	return c.write(b, true)
}

// SendSecret writes secret and CR LF in one Write, once per session. The
// secret is printable ASCII. The buffer that held the line is zeroed after
// the Write; the caller's copy is the caller's to clear.
func (c *Conn) SendSecret(secret []byte) error {
	if c.err != nil {
		return c.err
	}
	if c.secretSent {
		return fmt.Errorf("%w: the credential was already sent in this session", ErrEgress)
	}
	if len(secret) == 0 || printable(secret) != nil {
		return fmt.Errorf("%w: the credential is empty or not printable ASCII", ErrEgress)
	}
	c.secretSent = true
	b := make([]byte, 0, len(secret)+2)
	b = append(append(b, secret...), '\r', '\n')
	defer clear(b)
	return c.write(b, false)
}

// SendWake writes CR LF, once, before any other line or the secret.
func (c *Conn) SendWake() error {
	if c.err != nil {
		return c.err
	}
	if c.wrote {
		return fmt.Errorf("%w: the wake is sent once, before any other line", ErrEgress)
	}
	return c.write([]byte("\r\n"), true)
}

// write writes b in one Write. When it returns no error, b joins the sent
// digest if hashed is true; SendSecret's write is the only one that is not.
func (c *Conn) write(b []byte, hashed bool) error {
	c.wrote = true
	n, err := c.nc.Write(b)
	if err == nil && n != len(b) {
		err = fmt.Errorf("telnet: short write, %d of %d bytes", n, len(b))
	}
	if err != nil {
		c.err = err
		c.writeErr = true
		return err
	}
	if hashed {
		c.sent.Write(b)
	} else {
		c.sent.Write([]byte("[REDACTED]\r\n"))
	}
	return nil
}

// cutLineEnd returns b without its line end, when b is non-empty text
// followed by exactly one CR LF, CR or LF.
func cutLineEnd(b []byte) ([]byte, bool) {
	for _, eol := range []string{"\r\n", "\r", "\n"} {
		if text, ok := bytes.CutSuffix(b, []byte(eol)); ok {
			return text, len(text) > 0 && !bytes.ContainsAny(text, "\r\n")
		}
	}
	return nil, false
}

// printable refuses any byte outside printable ASCII.
func printable(b []byte) error {
	for i, x := range b {
		if x < 0x20 || x > 0x7e {
			return fmt.Errorf("%w: byte 0x%02x at %d is not printable ASCII", ErrEgress, x, i)
		}
	}
	return nil
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// SetDeadline sets the read and write deadline of the socket.
func (c *Conn) SetDeadline(t time.Time) error { return c.nc.SetDeadline(t) }

// Stats returns the session's command counts.
func (c *Conn) Stats() Stats { return c.stats }

// Received returns the data bytes returned or pending so far.
func (c *Conn) Received() int64 { return c.received }

// Counts are the session's counts outside the data stream (C2 0.10).
type Counts struct {
	Stats
	// Received is the data octets the decoder produced (Received).
	Received int64
	// Wire is the octets read from the socket. Wire - Received is every
	// octet received that is not delivered as data: each command's IAC, verb
	// and option, each subnegotiation whole, the IAC of each escaped 0xFF,
	// and, after ErrTooLarge or ErrNegotiation, the rest of that read.
	Wire int64
}

// Counts returns the session's counts so far.
func (c *Conn) Counts() Counts { return Counts{Stats: c.stats, Received: c.received, Wire: c.wire} }

// AtEOF reports whether the session ended because the socket returned the
// peer's end of stream, with the decoder in no error and no decoded data
// still pending, so every data octet has been returned. Any other error, a
// failed refusal's write included, is sticky and is never EOF.
func (c *Conn) AtEOF() bool { return c.err == io.EOF && len(c.pending) == 0 }

// SentDigest returns the SHA-256, in 64 lowercase hexadecimal characters,
// of the octets written so far without an error, in order, less the
// SendSecret write, and true. It returns "" and false once any write has
// returned an error, a refusal's included: that write may have put part of
// its octets on the wire. It writes nothing (C2 0.11 §3 rule 3, §6.1).
func (c *Conn) SentDigest() (string, bool) {
	if c.writeErr {
		return "", false
	}
	return hex.EncodeToString(c.sent.Sum(nil)), true
}

// Close closes the socket.
func (c *Conn) Close() error { return c.nc.Close() }
