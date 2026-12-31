package netgearswitch

import "github.com/mithro/go-netgear-switch-library/nsdp"

// SetNSDPPorts lets a test use a simulated switch that does not have the fixed ports of NSDP.
func (s *Switch) SetNSDPPorts(client, server int) {
	s.nsdpOptions = []nsdp.Option{nsdp.WithClientPort(client), nsdp.WithServerPort(server)}
}
