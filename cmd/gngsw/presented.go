package main

import (
	"context"
	"fmt"
	"regexp"
	"strconv"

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
certificate.

On the M4300-16X it ends with the lines for the inventory that make gngsw expect
this certificate.`,
		RunE: func(*cobra.Command, []string) error {
			return runPresented(cc, (*netgearswitch.Switch).GetHTTPSCertificate, func(sw *netgearswitch.Switch, c netgearswitch.PresentedCertificate) string {
				text := fmtx.CertificateText(c)
				if c.KeyProven && canPin(sw, netgearswitch.WithHTTPSCertificate(c.SHA256)) {
					text += cc.inventoryLines("https", "certificate_sha256", c.SHA256)
				}
				return text
			})
		},
	}
}

func newSSHHostKeyCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "ssh-host-key", Short: "show the host key the switch presents over SSH, without logging in", Args: cobra.NoArgs,
		Long: `Shows the host key the switch presents over SSH, without logging in.

It ends with the lines for the inventory that make gngsw expect this key.`,
		RunE: func(*cobra.Command, []string) error {
			return runPresented(cc, (*netgearswitch.Switch).GetSSHHostKey, func(_ *netgearswitch.Switch, k netgearswitch.PresentedHostKey) string {
				return fmtx.HostKeyText(k) + cc.inventoryLines("ssh", "host_key_sha256", k.SHA256)
			})
		},
	}
}

// runPresented is runRead for a read that uses no backend and no credential.
func runPresented[T any](cc *cmdContext, get func(*netgearswitch.Switch, context.Context) (T, error), text func(*netgearswitch.Switch, T) string) error {
	if cc.flags.backend != "" {
		return cc.usageError("this command uses none of the backends, so --backend has no meaning for it")
	}
	cc.flags.noCredentials = true
	var of *netgearswitch.Switch
	return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) (T, error) {
		of = sw
		return get(sw, ctx)
	}, func(v T) string { return text(of, v) })
}

// canPin reports whether pin, an option, can be used with the model of sw.
func canPin(sw *netgearswitch.Switch, pin netgearswitch.SwitchOption) bool {
	_, err := netgearswitch.New(sw.Model(), sw.Host(), pin)
	return err == nil
}

var bareKey = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// inventoryLines are what to add to the inventory to expect fingerprint from now on. The
// table is written out, so that they can go anywhere in the file.
func (cc *cmdContext) inventoryLines(table, key, fingerprint string) string {
	name := cc.flags.switchName
	if name == "" {
		name = "NAME" // with --host nobody knows it
	}
	if !bareKey.MatchString(name) {
		name = strconv.Quote(name)
	}
	return fmt.Sprintf("\n\n# NOT VERIFIED: compare it with a value from elsewhere before you put this into the inventory\n[switches.%s.%s]\n%s = %q",
		name, table, key, fingerprint)
}
