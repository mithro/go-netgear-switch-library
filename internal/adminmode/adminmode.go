// Package adminmode reads whether a port is turned on, by one rule for every
// protocol:
//
//   - A port whose value is missing or not known is unknown
//     ([model.PortStatus].AdminUnknown), with the switch's own word in AdminText.
//     The other ports show that the right thing was read, and an odd word probably
//     means a port in trouble, which must not hide the others.
//   - If no port has a value that is known, that is an error: the switch or the page
//     then differs from those that were measured. NSDP is the exception, since it has
//     no such value.
package adminmode

import (
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Mode is what the switch said about one port. The zero Mode is nothing at all.
type Mode struct {
	// On is whether the port is turned on, or nil if that is not known.
	On *bool
	// Text is the switch's own word, if On does not say it all.
	Text string
}

// Word reads the Admin Mode that a FASTPATH switch shows on its command line and
// web pages.
//
// D-Disable is a port that the switch turned off itself, such as for an unsupported
// transceiver. The port pages of both M4300 have it in their list of values, but no
// captured port has it. That it means this, and that the command line has the same
// word, is assumed: the manual of a LANCOM switch whose "show port" is the same says
// so, and so does a post in Netgear's forum about an M4300. The list of the
// M4300-16X also has NA, of which only the name is known.
func Word(text string) Mode {
	text = strings.TrimSpace(text)
	switch strings.ToLower(text) {
	case "enable":
		return Mode{On: model.Ptr(true)}
	case "disable":
		return Mode{On: model.Ptr(false)}
	case "d-disable":
		return Mode{On: model.Ptr(false), Text: text}
	default:
		return Mode{Text: text}
	}
}

// Number reads an ifAdminStatus. That 3, testing, is off is assumed: RFC 2863 says
// that such a port passes no packets.
func Number(status int64) Mode {
	switch status {
	case 1:
		return Mode{On: model.Ptr(true)}
	case 2:
		return Mode{On: model.Ptr(false)}
	case 3:
		return Mode{On: model.Ptr(false), Text: "testing"}
	default:
		return Mode{Text: fmt.Sprint(status)}
	}
}

// Set stores what the switch said.
func Set(p *model.PortStatus, mode Mode) {
	p.AdminUnknown = mode.On == nil
	p.AdminEnabled = mode.On == nil || *mode.On
	p.AdminText = printable(mode.Text)
}

// maxText is more than any known word has.
const maxText = 40

// printable replaces what could disturb a terminal, and cuts a text that is too long
// for a table.
func printable(text string) string {
	runes := []rune(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, text))
	if len(runes) > maxText {
		return string(runes[:maxText]) + "..."
	}
	return string(runes)
}

// Check returns an error if it is not known of any port whether it is on.
func Check(ports []model.PortStatus) error {
	said := ""
	for _, p := range ports {
		if !p.AdminUnknown {
			return nil
		}
		if said == "" && p.AdminText != "" {
			said = fmt.Sprintf(": port %d has %q", p.Port, p.AdminText)
		}
	}
	if len(ports) == 0 {
		return nil
	}
	return errors.New("no port says in a known word whether it is turned on" + said)
}

// Confirms reports whether p, read after a write, shows that an operator's setting
// is on or off. A port that the switch turned off itself does not show that.
func Confirms(p *model.PortStatus, on bool) bool {
	return p != nil && !p.AdminUnknown && p.AdminText == "" && p.AdminEnabled == on
}

// Said is the end of an error message about p, read after a write that the switch did
// not refuse: the switch's own word, if there is one.
func Said(p *model.PortStatus) string {
	if p == nil || p.AdminText == "" {
		return ""
	}
	return fmt.Sprintf("; the switch says %q, and may have stored the setting all the same", p.AdminText)
}

// Seen is what p shows, for a [model.WriteVerificationError]: true, false, the
// switch's own word, or nil if there is nothing.
func Seen(p *model.PortStatus) any {
	switch {
	case p == nil || p.AdminUnknown && p.AdminText == "":
		return nil
	case p.AdminText != "":
		return p.AdminText
	default:
		return p.AdminEnabled
	}
}
