// Package adminmode reads whether a port is turned on, by one rule for every
// protocol:
//
//   - A value of unknown meaning is an error, and so the whole read fails: what
//     the switch said would be reported wrongly.
//   - A value that is missing for one port makes that port unknown
//     ([model.PortStatus].AdminUnknown). One odd port does not hide the others.
//   - A value that is missing for every port is an error, since the switch or the
//     page then differs from those that were measured. NSDP is the exception: it
//     has no such value.
package adminmode

import (
	"errors"
	"fmt"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Word reads the Admin Mode that a FASTPATH switch shows on its command line and
// web pages. It is nil for an empty text.
//
// D-Disable is a port that the switch turned off itself, such as for an
// unsupported transceiver. No capture has it. It is from the manual of a LANCOM
// switch whose "show port" is the same, and Netgear's forum has it for an M4300.
func Word(text string) (*bool, error) {
	switch strings.ToLower(strings.TrimSpace(text)) {
	case "":
		return nil, nil
	case "enable":
		return model.Ptr(true), nil
	case "disable", "d-disable":
		return model.Ptr(false), nil
	default:
		return nil, fmt.Errorf("the admin mode %q is not known", text)
	}
}

// Set stores what the switch said, or nil if it did not say.
func Set(p *model.PortStatus, on *bool) {
	p.AdminUnknown = on == nil
	p.AdminEnabled = on == nil || *on
}

// Check returns an error if no port has a value.
func Check(ports []model.PortStatus) error {
	for _, p := range ports {
		if !p.AdminUnknown {
			return nil
		}
	}
	if len(ports) == 0 {
		return nil
	}
	return errors.New("no port says whether it is turned on")
}
