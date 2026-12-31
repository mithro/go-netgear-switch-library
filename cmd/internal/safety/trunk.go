package safety

import (
	"errors"
	"fmt"
	"strings"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
)

// WebPVIDUnchecked reports whether sw sets a PVID over backend, or over its own if that
// is nil, on a page that does not show the VLANs of the port.
func WebPVIDUnchecked(sw *netgearswitch.Switch, backend *model.Backend) bool {
	if backend == nil {
		own, err := sw.ResolveBackend()
		if err != nil {
			return false // the write itself reports err
		}
		backend = &own
	}
	return *backend == model.BackendHTTP && sw.Model().Key == "gsm7252ps"
}

// TrunkNotChecked is what to say after such a change that ended with err, or "" if
// nothing was sent.
func TrunkNotChecked(port, vlan int, err error) string {
	var differs *model.WriteVerificationError
	switch {
	case err == nil:
		return fmt.Sprintf("whether port %d is a trunk was not checked. Its untagged traffic now goes to VLAN %d.", port, vlan)
	case errors.As(err, &differs), errors.Is(err, model.ErrNotReadBack), strings.Contains(err.Error(), "the change was sent"): // the words of package webui
		return fmt.Sprintf("whether port %d is a trunk was not checked. If the change was made, its untagged traffic now goes to VLAN %d.", port, vlan)
	}
	return ""
}
