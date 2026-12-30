package main

import (
	"context"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/spf13/cobra"
)

func newHTTPSCertificateCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "https-certificate", Short: "show the certificate the switch presents over HTTPS, without logging in", Args: cobra.NoArgs,
		Long: `Shows the certificate the switch presents over HTTPS, without logging in.

"could not be read" does not mean that there is no certificate or that HTTPS is off.
Up to TLS 1.2 it can also mean that the switch stopped directly after it sent the
certificate.`,
		RunE: func(*cobra.Command, []string) error {
			return runPresented(cc, (*netgearswitch.Switch).GetHTTPSCertificate, fmtx.CertificateText)
		},
	}
}

func newSSHHostKeyCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "ssh-host-key", Short: "show the host key the switch presents over SSH, without logging in", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return runPresented(cc, (*netgearswitch.Switch).GetSSHHostKey, fmtx.HostKeyText)
		},
	}
}

// runPresented is runRead for a read that uses no backend and no credential.
func runPresented[T any](cc *cmdContext, get func(*netgearswitch.Switch, context.Context) (T, error), text func(T) string) error {
	if cc.flags.backend != "" {
		return cc.usageError("this command uses none of the backends, so --backend has no meaning for it")
	}
	cc.flags.noCredentials = true
	return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) (T, error) { return get(sw, ctx) }, text)
}
