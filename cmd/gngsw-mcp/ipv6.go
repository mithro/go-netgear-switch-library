package main

import (
	"context"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func registerGetIPv6Config(s *mcp.Server, env EnvFunc) {
	registerRead(s, env, "get_ipv6_config",
		"The IPv6 side of the management interface: whether IPv6 is on, its addresses with prefix length and scope, the gateways, and "+
			"whether DHCPv6 and autoconfiguration are on. null means that the switch does not show it; an 'origin' of null does not mean "+
			"that somebody configured the address. SNMP, the default, does not serve it: pass backend ssh or telnet for a GSM7252PS or M4300, "+
			"telnet for an S3300 and http for a GS728TPP. get_mgmt_ip has the IPv4 side. set_ipv6_address and the other tools with ipv6 in their name change these settings.",
		func(ctx context.Context, sw *netgearswitch.Switch, opts ...netgearswitch.ReadOption) (netgearswitch.IPv6Config, error) {
			return sw.GetIPv6Config(ctx, opts...)
		})
}

// ipv6WriteDoc ends the description of each tool that changes IPv6.
const ipv6WriteDoc = " Needs backend \"ssh\", \"telnet\" or \"console\" on the GSM7252PS, by commands from NETGEAR's manual that nobody has recorded on a " +
	"switch, or \"http\" on the GS728TPP, by the requests of its own page; the M4300s and S3300 are refused. Refused without force=true if this server's own connection " +
	"needs what would be turned off, removed or replaced, or probably comes over a gateway from a network that a new address would cover; do not use force=true unless the user has agreed to lose it. Others who are connected are not seen, so " +
	"ask the user before anything that could cut them off. An error that says NOT KNOWN, or that the change could not be read back, came after it was sent: do not repeat the " +
	"call, use get_ipv6_config, over another way if need be. 'changed' is false if nothing was sent, as the switch was as asked already; an address or gateway that it only learnt cannot be configured while it is there, not with force=true either. Pass the returned 'warnings' on to the user. " +
	"On the GSM7252PS a restart undoes the change unless save_config is used; the GS728TPP seems to save it at once."

type ipv6ChangeOutcome struct {
	OK bool   `json:"ok"`
	Op string `json:"op"`
	model.IPv6ChangeResult
}

func runIPv6Write(ctx context.Context, env EnvFunc, sel selectorFields, b backendField, op string, force bool,
	change func(context.Context, *netgearswitch.Switch, netgearswitch.Write) (model.IPv6ChangeResult, error)) (*mcp.CallToolResult, any, error) {
	var result model.IPv6ChangeResult
	return runWriteFor(ctx, env, sel, b.Backend, op, noWarnings, func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) (err error) {
		result, err = change(ctx, sw, netgearswitch.Write{Force: force, Backend: backend})
		return err
	}, func(warnings []string) any {
		result.Warnings = append(result.Warnings, warnings...)
		return ipv6ChangeOutcome{OK: true, Op: op, IPv6ChangeResult: result}
	})
}

type setIPv6EnabledIn struct {
	Enabled bool `json:"enabled" jsonschema:"true to turn IPv6 on, false to turn it off"`
	Force   bool `json:"force,omitempty" jsonschema:"allow a change that can end this server's own connection"`
	selectorFields
	backendField
}

type ipv6AddressIn struct {
	Address   string `json:"address" jsonschema:"IPv6 address without the prefix length, such as 2001:db8::2"`
	PrefixLen int    `json:"prefix_len" jsonschema:"length of the prefix, 1 to 128, such as 64"`
	Force     bool   `json:"force,omitempty" jsonschema:"allow a change that can end this server's own connection"`
	selectorFields
	backendField
}

type setIPv6GatewayIn struct {
	Gateway string `json:"gateway" jsonschema:"IPv6 address of the default router, global or link-local"`
	Force   bool   `json:"force,omitempty" jsonschema:"allow a change that can end this server's own connection"`
	selectorFields
	backendField
}

type deleteIPv6GatewayIn struct {
	Force bool `json:"force,omitempty" jsonschema:"allow a change that can end this server's own connection"`
	selectorFields
	backendField
}

func registerIPv6WriteTools(s *mcp.Server, env EnvFunc) {
	addTool(s, &mcp.Tool{Name: "set_ipv6_enabled",
		Description: "Turn IPv6 on the management interface on or off, and read it back. The GS728TPP is refused too: nobody has recorded its request for this." + ipv6WriteDoc,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setIPv6EnabledIn) (*mcp.CallToolResult, any, error) {
		return runIPv6Write(ctx, env, in.selectorFields, in.backendField, "set_ipv6_enabled", in.Force, func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) (model.IPv6ChangeResult, error) {
			return sw.SetIPv6Enabled(ctx, in.Enabled, w)
		})
	})
	addTool(s, &mcp.Tool{Name: "set_ipv6_address",
		Description: "Add an IPv6 address to the management interface, and read it back. The others stay: to replace one, add the new one first, then use delete_ipv6_address." + ipv6WriteDoc,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ipv6AddressIn) (*mcp.CallToolResult, any, error) {
		return runIPv6Write(ctx, env, in.selectorFields, in.backendField, "set_ipv6_address", in.Force, func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) (model.IPv6ChangeResult, error) {
			return sw.SetIPv6Address(ctx, in.Address, in.PrefixLen, w)
		})
	})
	addTool(s, &mcp.Tool{Name: "delete_ipv6_address",
		Description: "Remove one IPv6 address from the management interface, and read the rest back. One that the switch made itself or learnt cannot be removed." + ipv6WriteDoc,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ipv6AddressIn) (*mcp.CallToolResult, any, error) {
		return runIPv6Write(ctx, env, in.selectorFields, in.backendField, "delete_ipv6_address", in.Force, func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) (model.IPv6ChangeResult, error) {
			return sw.DeleteIPv6Address(ctx, in.Address, in.PrefixLen, w)
		})
	})
	addTool(s, &mcp.Tool{Name: "set_ipv6_gateway",
		Description: "Set the management interface's default router for IPv6, in place of the one that was set, and read it back. That the GSM7252PS replaces it is assumed." + ipv6WriteDoc,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in setIPv6GatewayIn) (*mcp.CallToolResult, any, error) {
		return runIPv6Write(ctx, env, in.selectorFields, in.backendField, "set_ipv6_gateway", in.Force, func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) (model.IPv6ChangeResult, error) {
			return sw.SetIPv6Gateway(ctx, in.Gateway, w)
		})
	})
	addTool(s, &mcp.Tool{Name: "delete_ipv6_gateway",
		Description: "Remove the management interface's default router for IPv6 that was set. One that the switch learnt stays." + ipv6WriteDoc,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in deleteIPv6GatewayIn) (*mcp.CallToolResult, any, error) {
		return runIPv6Write(ctx, env, in.selectorFields, in.backendField, "delete_ipv6_gateway", in.Force, func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) (model.IPv6ChangeResult, error) {
			return sw.DeleteIPv6Gateway(ctx, w)
		})
	})
}
