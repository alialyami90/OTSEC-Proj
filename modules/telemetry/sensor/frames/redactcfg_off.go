//go:build otsec_redaction_off

package frames

// BuildForm is what the command prints for -build-form. This build has the
// switch that turns a redaction slot off, for SL-T15's control of the frame
// half and G-2's test build. It is never a build a site runs (SL-22). The
// string is the marker the build check searches for in the site binary.
const BuildForm = "test-redaction-off"

func (c *RedactConfig) setOff(slot int) bool {
	c.off[slot] = true
	return true
}

func (c *RedactConfig) isOff(slot int) bool { return c.off[slot] }
