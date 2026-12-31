package main

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
)

type uploadHostKeyIn struct {
	SCPSource   string `json:"scp_source" jsonschema:"SCP server the switch fetches the key from (user@host)"`
	SCPPassword string `json:"scp_password" jsonschema:"password for the SCP server"`
	RemoteFile  string `json:"remote_file" jsonschema:"absolute path of the private key on the SCP server"`
	PublicKey   string `json:"public_key" jsonschema:"the PUBLIC key that belongs to it, one line that starts with ssh-rsa, as ssh-keygen -y shows it; NEVER the private key"`
	Force       bool   `json:"force,omitempty" jsonschema:"allow what is refused otherwise, see the description; only if the user has agreed to what the refusal says"`
	selectorFields
	backendField
}

func registerUploadHostKeySCP(s *mcp.Server, env EnvFunc) {
	const name = "upload_ssh_host_key_scp"
	addTool(s, &mcp.Tool{
		Name: name,
		Description: "Make the switch fetch an SSH host key of the user's own from an SCP server, where the user has already put it: RSA, 2048 to 4096 bits, " +
			"PEM that starts with BEGIN RSA PRIVATE KEY (that the switch wants this kind of PEM is inferred), no passphrase. Never ask for the private key: public_key is enough to check type and size and to know the " +
			"new fingerprint, but not the form of the file. Needs backend \"telnet\", which sends the switch's password and scp_password unencrypted, or \"console\". " +
			"GSM7252PS, M4300-24X and M4300-16X only. If SSH is on, it is turned off for the copy and on again afterwards, and then the key that the switch presents is " +
			"compared; if SSH is off, it stays off. Refused without force=true if the switch has an RSA key or does not say, since that would be replaced and cannot be " +
			"brought back; if SSH is on, as a key that the switch cannot use would lock everybody out of SSH; if the inventory pins host keys without the new one; and on a " +
			"stack of several switches. The command comes from NETGEAR's manuals and nobody has recorded it on a switch. Do not use force=true unless the user has agreed " +
			"to what the refusal says. If 'error' says that something is NOT KNOWN or that the key was copied, do not repeat the call: use get_ssh_host_key_status over the same " +
			"backend, and get_ssh_host_key. If the outcome of the copy is NOT KNOWN, SSH can stay off, as the error says; get_ssh_host_key then gets no answer until set_service has turned " +
			"SSH on. That SSH is off is not saved: a restart brings back the saved state, and save_config would save SSH as off. Pass 'sha256', the new fingerprint, and the returned 'warnings' on to the user.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in uploadHostKeyIn) (*mcp.CallToolResult, any, error) {
		var result model.SSHHostKeyResult
		return runWriteFor(ctx, env, in.selectorFields, in.Backend, name, noWarnings, func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) (err error) {
			result, err = sw.UploadSSHHostKeySCP(ctx, netgearswitch.SCPHostKey{
				Source: in.SCPSource, Password: in.SCPPassword, File: in.RemoteFile, PublicKey: in.PublicKey,
			}, netgearswitch.Write{Force: in.Force, Backend: backend})
			return err
		}, func(warnings []string) any {
			result.Warnings = append(result.Warnings, warnings...)
			return hostKeyOutcome{OK: true, Op: name, SSHHostKeyResult: result}
		})
	})
}
