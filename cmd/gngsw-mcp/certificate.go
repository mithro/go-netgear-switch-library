package main

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/model"
)

type certificateIn struct {
	Force bool `json:"force,omitempty" jsonschema:"allow what is refused otherwise, see the description; only if the user has agreed to what the refusal says"`
	selectorFields
	backendField
}

type certificateOutcome struct {
	OK bool   `json:"ok"`
	Op string `json:"op"`
	model.HTTPSCertificateResult
}

// registerCertificateTools registers generate_https_certificate and
// delete_https_certificate.
func registerCertificateTools(s *mcp.Server, env EnvFunc) {
	const both = "Needs backend \"ssh\", \"telnet\", which sends the password unencrypted, or \"console\". GSM7252PS, M4300-24X and M4300-16X only. " +
		"The command comes from NETGEAR's manuals and nobody has recorded it on a switch. Do not use force=true unless the user has agreed to what " +
		"the refusal says. An error saying that the outcome is NOT KNOWN means: do not repeat the call, use get_https_certificate_status. " +
		"Pass the returned 'warnings' on to the user."
	register := func(name, description string, change func(*netgearswitch.Switch, context.Context, netgearswitch.Write) (netgearswitch.HTTPSCertificateResult, error)) {
		addTool(s, &mcp.Tool{Name: name, Description: description + both},
			func(ctx context.Context, _ *mcp.CallToolRequest, in certificateIn) (*mcp.CallToolResult, any, error) {
				var result model.HTTPSCertificateResult
				return runWriteFor(ctx, env, in.selectorFields, in.Backend, name, noWarnings, func(ctx context.Context, sw *netgearswitch.Switch, backend *model.Backend) (err error) {
					result, err = change(sw, ctx, netgearswitch.Write{Force: in.Force, Backend: backend})
					return err
				}, func(warnings []string) any {
					result.Warnings = append(result.Warnings, warnings...)
					return certificateOutcome{OK: true, Op: name, HTTPSCertificateResult: result}
				})
			})
	}
	register("generate_https_certificate", "Make the switch generate a certificate for its web server, and wait up to 2 minutes until it says that it has one. "+
		"Uploading one of the user's own is better (upload_certificate_scp): by the manuals the switch's has only 1024 bits and ends after 365 days. "+
		"HTTPS is not turned on; set_service does that, and get_https_certificate then shows the new fingerprint. Refused without force=true if the switch "+
		"has a certificate or does not say, since that would be replaced (delete it first instead; after a replacement only another fingerprint than before proves the new one); if HTTPS is on; if the inventory pins a certificate, as "+
		"the new one will not fit; and on a stack of several switches: NETGEAR says that before the M4300 firmware 12.0.19.24 this could make the switch unreachable. ",
		(*netgearswitch.Switch).GenerateHTTPSCertificate)
	register("delete_https_certificate", "Delete the certificate of the switch's web server, also one that was uploaded. It cannot be brought back, and by "+
		"NETGEAR's manual for the M4300 HTTPS cannot be turned on without one. So it is always refused without force=true. ",
		(*netgearswitch.Switch).DeleteHTTPSCertificate)
}
