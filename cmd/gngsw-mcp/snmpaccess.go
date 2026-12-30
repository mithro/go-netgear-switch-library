package main

import (
	"context"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// There is no tool that shows the names of communities, nor one that adds a community:
// the client's model would see the name, and with it anybody who keeps its records.

const accessDoc = " Works over SNMP on the GSM7252PS, S3300 and M4300s, follows the text of NETGEAR's MIB, and nobody " +
	"has tried it on a real switch."

func registerGetSNMPAccess(s *mcp.Server, env EnvFunc) {
	registerRead(s, env, "get_snmp_access",
		"Who may use SNMP: the communities with their position, access, the addresses that may use them (allow_from; "+
			"\"any\" means no restriction) and their state, and the SNMPv3 users (null if the switch listed none). The name of a "+
			"community is a secret, so only its length is given. this_connection says whether this server reads with "+
			"it. Pass the 'warnings' on to the user."+accessDoc,
		func(ctx context.Context, sw *netgearswitch.Switch, opts ...netgearswitch.ReadOption) (netgearswitch.SNMPAccess, error) {
			return sw.GetSNMPAccess(ctx, opts...)
		})
}

type snmpCommunityOutcome struct {
	OK bool   `json:"ok"`
	Op string `json:"op"`
	model.SNMPCommunityResult
}

func runCommunityWrite(ctx context.Context, env EnvFunc, sel selectorFields, backendName *string, op string,
	change func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) (model.SNMPCommunityResult, error)) (*mcp.CallToolResult, any, error) {
	var result model.SNMPCommunityResult
	var done bool
	res, out, err := runWrite(ctx, env, sel, backendName, op, func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) (err error) {
		result, err = change(ctx, sw, backend)
		done = err == nil
		return err
	})
	if !done {
		return res, out, err
	}
	return jsonResult(snmpCommunityOutcome{OK: true, Op: op, SNMPCommunityResult: result})
}

const communityDoc = " Call get_snmp_access just before, since positions can move, and compare 'before' in the answer with it. " +
	"The change is not saved until save_config, and a restart should undo it until then. Pass the returned 'warnings' " +
	"on to the user. If an error says that something was left behind, or that the outcome is NOT KNOWN, tell the user, and do not repeat the call."

type changeSNMPCommunityIn struct {
	Position  int     `json:"position" jsonschema:"position of the community, from get_snmp_access"`
	Access    *string `json:"access,omitempty" jsonschema:"read-only or read-write; omit to leave it as it is"`
	AllowFrom *string `json:"allow_from,omitempty" jsonschema:"who may use it: any for every address, an IPv4 address, or a network such as 192.0.2.0/24; omit to leave it as it is"`
	Inactive  bool    `json:"inactive,omitempty" jsonschema:"the community is not active, such as one that a failed change left behind; it is turned on"`
	Force     bool    `json:"force,omitempty" jsonschema:"allow a change that could end the access over SNMP"`
	selectorFields
	backendField
}

func registerChangeSNMPCommunity(s *mcp.Server, env EnvFunc) {
	const name = "change_snmp_community"
	addTool(s, &mcp.Tool{
		Name: name,
		Description: "Change what an SNMP community may do, or from which addresses, and read it back. Nobody can use the " +
			"community for a moment. The one that this server writes with is refused, with force=true too. Refused without " +
			"force=true: the one that this server reads with, and taking write access or addresses away from the last " +
			"read-write one; do not use force=true unless the user has agreed to that." + communityDoc + accessDoc,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in changeSNMPCommunityIn) (*mcp.CallToolResult, any, error) {
		return runCommunityWrite(ctx, env, in.selectorFields, in.Backend, name,
			func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) (model.SNMPCommunityResult, error) {
				var settings model.SNMPCommunitySettings
				if in.Access != nil {
					settings.Access = model.SNMPAccessMode(*in.Access)
				}
				if in.AllowFrom != nil {
					settings.AllowFrom = *in.AllowFrom
				}
				return sw.ChangeSNMPCommunity(ctx, model.SNMPCommunityRef{Position: in.Position, Inactive: in.Inactive}, settings,
					netgearswitch.Write{Force: in.Force, Backend: backend})
			})
	})
}

type removeSNMPCommunityIn struct {
	Position int  `json:"position" jsonschema:"position of the community, from get_snmp_access"`
	Inactive bool `json:"inactive,omitempty" jsonschema:"the community is not active, such as one that a failed change left behind"`
	Force    bool `json:"force,omitempty" jsonschema:"allow a removal that could end the access over SNMP"`
	selectorFields
	backendField
}

func registerRemoveSNMPCommunity(s *mcp.Server, env EnvFunc) {
	const name = "remove_snmp_community"
	addTool(s, &mcp.Tool{
		Name: name,
		Description: "Remove an SNMP community and read the list back. Refused without force=true: one that this server itself " +
			"uses, and the last read-write one; do not use force=true unless the user has agreed to that. After the one that " +
			"this server writes with, the outcome is NOT KNOWN, which is an error." + communityDoc + accessDoc,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in removeSNMPCommunityIn) (*mcp.CallToolResult, any, error) {
		return runCommunityWrite(ctx, env, in.selectorFields, in.Backend, name,
			func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) (model.SNMPCommunityResult, error) {
				return sw.RemoveSNMPCommunity(ctx, model.SNMPCommunityRef{Position: in.Position, Inactive: in.Inactive},
					netgearswitch.Write{Force: in.Force, Backend: backend})
			})
	})
}
