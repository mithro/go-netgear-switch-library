package main

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
)

type hostKeyIn struct {
	Type  string `json:"type" jsonschema:"rsa or dsa"`
	Force bool   `json:"force,omitempty" jsonschema:"allow deleting a key, or generating one on a stack of several switches"`
	selectorFields
	backendField
}

type hostKeyOutcome struct {
	OK bool   `json:"ok"`
	Op string `json:"op"`
	model.SSHHostKeyResult
}

// registerHostKeyTools registers generate_ssh_host_key and delete_ssh_host_key.
func registerHostKeyTools(s *mcp.Server, env EnvFunc) {
	const both = "Needs backend \"telnet\", which sends the password unencrypted, or \"console\", and SSH turned off (set_service); until SSH is on again the " +
		"switch cannot be reached over it. GSM7252PS, M4300-24X and M4300-16X only. The command comes from NETGEAR's manuals and nobody has " +
		"recorded it on a switch. Do not use force=true unless the user has agreed to what the refusal says. An error saying that the " +
		"outcome is NOT KNOWN means: do not repeat the call, use get_ssh_host_key_status. Pass the returned 'warnings' on to the user."
	register := func(name, description string, change func(*netgearswitch.Switch, context.Context, netgearswitch.SSHKeyType, netgearswitch.Write) (netgearswitch.SSHHostKeyResult, error)) {
		addTool(s, &mcp.Tool{Name: name, Description: description + both},
			func(ctx context.Context, _ *mcp.CallToolRequest, in hostKeyIn) (*mcp.CallToolResult, any, error) {
				var result model.SSHHostKeyResult
				return runWriteFor(ctx, env, in.selectorFields, in.Backend, name, noWarnings, func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) (err error) {
					result, err = change(sw, ctx, model.SSHKeyType(in.Type), netgearswitch.Write{Force: in.Force, Backend: backend})
					return err
				}, func(warnings []string) any {
					result.Warnings = append(result.Warnings, warnings...)
					return hostKeyOutcome{OK: true, Op: name, SSHHostKeyResult: result}
				})
			})
	}
	register("generate_ssh_host_key", "Make the switch generate an SSH host key, and wait up to 2 minutes until it names it. It does not replace a key "+
		"of that type: delete that first. Refused without force=true if the switch does not say whether it has a key, as one could be replaced, and on a "+
		"stack of several switches: NETGEAR says that before the M4300 firmware "+
		"12.0.19.24 this could make the switch unreachable. The new key is another identity, so known_hosts files and pins stop fitting; the "+
		"switch does not show its fingerprint, and one read over an untrusted network proves nothing. ",
		(*netgearswitch.Switch).GenerateSSHHostKey)
	register("delete_ssh_host_key", "Delete an SSH host key of the switch. Always refused without force=true: the key cannot be brought back, "+
		"known_hosts files and pins of it stop fitting, and without any key nobody can log in over SSH. ",
		(*netgearswitch.Switch).DeleteSSHHostKey)
}
