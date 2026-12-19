//go:build !otsec_redaction_off

package frames

// BuildForm is what the command prints for -build-form: "site" for the
// build a site runs. The site build has no switch to turn a redaction slot
// off: the switch is in redactcfg_off.go, which only the tag
// otsec_redaction_off compiles, for the rig's SL-T15 control (SL-22; D1's
// ruling on #624). A build check finds the tag's marker string absent from
// this binary (redact_build_linux_test.go).
const BuildForm = "site"

// setOff refuses: there is no switch.
func (c *RedactConfig) setOff(slot int) bool { return false }

func (c *RedactConfig) isOff(slot int) bool { return false }
