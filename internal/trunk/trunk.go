// Package trunk has the errors with which SNMP, NSDP and the web refuse to change the PVID
// of a port without force: the port is tagged in some VLAN, so it may be an uplink. That is
// a guess: in the captures of the GSM7252PS and GS728TPP most ports are tagged somewhere.
package trunk

import (
	"fmt"
	"slices"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Refusal is the error for a port that is tagged in the VLANs tagged. It wraps
// [model.ErrProtectedPort]. more says that there may be others, which were not looked at.
func Refusal(port int, tagged []int, more bool) error {
	names := make([]string, len(tagged))
	for i, vlan := range slices.Sorted(slices.Values(tagged)) {
		names[i] = fmt.Sprint(vlan)
	}
	list := "VLAN " + strings.Join(names, ", ")
	if len(tagged) > 1 {
		list = "VLANs " + strings.Join(names, ", ")
	}
	if more {
		list += " and maybe others"
	}
	return fmt.Errorf("port %d may be a trunk, such as an uplink (tagged in %s). With another PVID its untagged traffic goes to another VLAN, "+
		"which can cut off what is behind it. Nothing was changed; pass force=true to do it anyway: %w", port, list, model.ErrProtectedPort)
}

// Unknown is the error if err leaves open whether the port is tagged somewhere.
func Unknown(port int, err error) error {
	return fmt.Errorf("cannot tell whether port %d is a trunk, so nothing was changed; pass force=true to write anyway: %w", port, err)
}
