package frames

import "bytes"

// The Telnet slot's two shared rules (C13 0.7, CH-74, and 0.1 section 3.2
// as D1's ruling 7321228210 Q3 on #891 widens it). The redactor and the
// content path's digest both place the slot with them, so the digest
// leaves out exactly the octets the redactor covers (CH-74, "The
// redactor's range is the slot"; D4-150 item 3.13 ruling 2).

// promptWindow is how many of the server's last data octets either path
// keeps to place the prompt in: one constant for the redactor and the
// content path, so that both read the same prompt line (D3's B4 on #974:
// a window of 64 in the digest and 128 in the redactor left a password
// the redactor covered in the hash).
const promptWindow = 128

// The results of scanSlotLine.
const (
	slotMore     = iota // the line is not whole yet
	slotEnded           // the line ended with CR LF; pos is the octet after the LF
	slotBadCR           // a CR not followed by LF; pos is the CR
	slotBadOctet        // an octet outside 0x20 to 0x7E; pos is that octet
)

// scanSlotLine reads the octets of a candidate slot line from scan up to
// ce, the octets above that not yet read. at gives the octet at a stream
// position, and lineAt is the position of the line's first octet. The line
// is the data octets through CR LF (CH-74 (i)). A line that holds an octet
// outside 0x20 to 0x7E before its CR LF, 0xFF included, or a line end
// other than CR LF, reads not placed (CH-74 (iii)). A CR at the line's
// first octet is not a line end: an empty line is not placed.
func scanSlotLine(at func(int64) byte, lineAt, scan, ce int64) (res int, pos int64) {
	for ; scan < ce; scan++ {
		b := at(scan)
		if b == '\r' && scan > lineAt {
			if scan+1 >= ce {
				return slotMore, scan
			}
			if at(scan+1) != '\n' {
				return slotBadCR, scan
			}
			return slotEnded, scan + 2
		}
		if b < 0x20 || b > 0x7E {
			return slotBadOctet, scan
		}
	}
	return slotMore, scan
}

// promptEnds reports whether tail, the device's last data octets with NUL,
// XON and XOFF left out, ends in a password prompt: its last non-empty
// line, with trailing spaces, CR and LF ignored (so "Password:" and a line
// end after it is still the prompt; D3's N1 on #974), contains any of "pass", "pwd" and a "pw" token
// followed by optional spaces and a colon, in any case (D1's 7321228210
// Q3), or any configured prompt in extra, which is lower-case. A line is what
// follows the last CR, LF, STX or ETX. The last line is read, so a prompt
// followed by other text on a later line is not one.
func promptEnds(tail []byte, extra [][]byte) bool {
	t := bytes.TrimRight(tail, " \r\n")
	line := t[bytes.LastIndexAny(t, "\r\n\x02\x03")+1:]
	return promptIn(line, extra)
}

// promptIn is the prompt rule on one line.
func promptIn(line []byte, extra [][]byte) bool {
	var l [promptWindow]byte
	if len(line) > len(l) {
		line = line[len(line)-len(l):]
	}
	n := copy(l[:], line)
	for i := range n {
		if l[i] >= 'A' && l[i] <= 'Z' {
			l[i] += 'a' - 'A'
		}
	}
	s := l[:n]
	if bytes.Contains(s, []byte("pass")) || bytes.Contains(s, []byte("pwd")) {
		return true
	}
	for _, e := range extra {
		if bytes.Contains(s, e) {
			return true
		}
	}
	for i := 0; i+1 < len(s); i++ {
		if s[i] != 'p' || s[i+1] != 'w' || (i > 0 && isAlnum(s[i-1])) {
			continue
		}
		j := i + 2
		for j < len(s) && s[j] == ' ' {
			j++
		}
		if j < len(s) && s[j] == ':' {
			return true
		}
	}
	return false
}

func isAlnum(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= '0' && b <= '9'
}
