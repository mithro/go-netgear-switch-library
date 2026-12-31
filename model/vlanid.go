package model

import "fmt"

// CheckVLANID refuses a VLAN id outside 1-4094, the range 802.1Q allows. Every writer
// calls it before sending anything; kind is that backend's error, and the error wraps
// [ErrConfig] too.
func CheckVLANID(vlanID int, kind error) error {
	if vlanID < 1 || vlanID > 4094 {
		return ArgumentError(fmt.Errorf("VLAN id must be 1-4094, got %d: %w", vlanID, kind))
	}
	return nil
}
