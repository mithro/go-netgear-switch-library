package main

import (
	"context"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func registerGetIPv6Config(s *mcp.Server, env EnvFunc) {
	registerRead(s, env, "get_ipv6_config",
		"The IPv6 side of the management interface: whether IPv6 is on, its addresses with prefix length and scope, the gateways, and "+
			"whether DHCPv6 and autoconfiguration are on. null means that the switch does not show it; an 'origin' of null does not mean "+
			"that somebody configured the address. SNMP, the default, does not serve it: pass backend ssh or telnet for a GSM7252PS or M4300, "+
			"telnet for an S3300 and http for a GS728TPP. get_mgmt_ip has the IPv4 side. Nothing here can change these settings.",
		func(ctx context.Context, sw *netgearswitch.Switch, opts ...netgearswitch.ReadOption) (netgearswitch.IPv6Config, error) {
			return sw.GetIPv6Config(ctx, opts...)
		})
}
