package capabilities

import (
	"fmt"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// ipv6Changes are the changes of the IPv6 side of the management interface.
var ipv6Changes = map[string]bool{
	"set_ipv6_enabled": true, "set_ipv6_address": true, "delete_ipv6_address": true, "set_ipv6_gateway": true, "delete_ipv6_gateway": true,
}

// ipv6Change derives the verdict for a change of IPv6. Where no backend can make it, each
// gives the reason of the one that comes closest, since a person may have named none.
func ipv6Change(m *model.SwitchModel, backend model.Backend, op Operation) Capability {
	out := Capability{ModelKey: m.Key, Backend: backend, Operation: op, Support: SupportUnverified}
	onCommandLine := backend == model.BackendSSH || backend == model.BackendTelnet || backend == model.BackendConsole
	spec, err := webui.HTTPSpec(m)
	switch {
	case backend == model.BackendNSDP:
		out.Support, out.Reason = SupportUnsupported, "no NSDP tag for IPv6 is known"
	case err != nil:
		out.Support, out.Reason = SupportUnsupported, why(err)
	case m.HasCommandLine():
		out.Reason = fastpath.IPv6WriteRefusal(m)
		switch {
		case out.Reason != "":
		case onCommandLine:
			out.Support, out.Caveat = SupportSupported, fastpath.IPv6WriteCaveat
		default:
			out.Reason = fmt.Sprintf("model %q: this library changes IPv6 on the command line only; nobody has recorded how its web UI or SNMP does it", m.Key)
		}
	case spec.IPv6Path == "":
		out.Support, out.Reason = SupportUnsupported, fmt.Sprintf("model %q: this library knows no web page for %s (%s)", m.Key, op.Name, op.Summary)
	default:
		out.Reason = webui.IPv6WriteRefusal(spec, op.Name)
		switch {
		case out.Reason != "":
		case backend == model.BackendHTTP:
			out.Support, out.Caveat = SupportSupported, webui.IPv6WriteCaveat
		default:
			out.Reason = fmt.Sprintf("model %q: this library changes IPv6 over the web UI only; nobody has recorded how SNMP does it", m.Key)
		}
	}
	return out
}
