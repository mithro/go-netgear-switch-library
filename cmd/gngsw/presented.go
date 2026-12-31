package main

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/spf13/cobra"
)

func newHTTPSCertificateCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "https-certificate", Short: "show the certificate the switch presents over HTTPS, without logging in", Args: cobra.NoArgs,
		Long: `Shows the certificate the switch presents over HTTPS, without logging in.

"could not be read" does not mean that there is no certificate or that HTTPS is off:
"--backend ssh https-certificate-status" can tell on the GSM7252PS and M4300.
Up to TLS 1.2 it can also mean that the switch stopped directly after it sent the
certificate.

On the M4300-16X, or with HTTPS asked for, it ends with the lines for the inventory that
make gngsw expect this certificate, unless one is pinned already.`,
		RunE: func(*cobra.Command, []string) error {
			return runPresented(cc, netgearswitch.BackendHTTP, (*netgearswitch.Switch).GetHTTPSCertificate, func(sw *netgearswitch.Switch, c netgearswitch.PresentedCertificate) string {
				text := fmtx.CertificateText(c)
				if c.KeyProven && canPin(sw, netgearswitch.WithHTTPSCertificate(c.SHA256)) {
					text += cc.inventoryLines(sw.PinnedIdentities(netgearswitch.BackendHTTP), "https", "certificate_sha256", c.SHA256, needsUse(sw))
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

It ends with the lines for the inventory that make gngsw expect this key, unless one
is pinned already.`,
		RunE: func(*cobra.Command, []string) error {
			return runPresented(cc, netgearswitch.BackendSSH, (*netgearswitch.Switch).GetSSHHostKey, func(sw *netgearswitch.Switch, k netgearswitch.PresentedHostKey) string {
				return fmtx.HostKeyText(k) + cc.inventoryLines(sw.PinnedIdentities(netgearswitch.BackendSSH), "ssh", "host_key_sha256", k.SHA256, false)
			})
		},
	}
}

// runPresented is runRead for a read that uses no backend and no credential. pins is the
// backend whose pins it compares with.
func runPresented[T any](cc *cmdContext, pins netgearswitch.Backend, get func(*netgearswitch.Switch, context.Context) (T, error), text func(*netgearswitch.Switch, T) string) error {
	if cc.flags.backend != "" {
		return cc.usageError("this command uses none of the backends, so --backend has no meaning for it")
	}
	cc.flags.noCredentials = true
	cc.uses = pins
	var of *netgearswitch.Switch
	return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) (T, error) {
		of = sw
		return get(sw, ctx)
	}, func(v T) string { return text(of, v) })
}

// canPin reports whether pin, an option, can be used with the model of sw, and over HTTPS
// if sw is.
func canPin(sw *netgearswitch.Switch, pin netgearswitch.SwitchOption) bool {
	opts := []netgearswitch.SwitchOption{pin}
	if sw.WebOverHTTPS() {
		opts = append(opts, netgearswitch.WithHTTPS(true))
	}
	_, err := netgearswitch.New(sw.Model(), sw.Host(), opts...)
	return err == nil
}

// needsUse reports whether sw uses HTTPS only because it was asked to, so that the inventory
// has to ask too.
func needsUse(sw *netgearswitch.Switch) bool {
	_, err := netgearswitch.New(sw.Model(), sw.Host(), netgearswitch.WithHTTPS(false))
	return sw.WebOverHTTPS() && err == nil
}

var bareKey = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// inventoryLines are what to add to the inventory to expect fingerprint from now on. The
// table is written out, so that they can go at its end. If something is pinned already, a
// second table would be an error in the inventory. use adds the line that asks for HTTPS.
func (cc *cmdContext) inventoryLines(pinned []string, table, key, fingerprint string, use bool) string {
	switch {
	case slices.Contains(pinned, fingerprint):
		return ""
	case len(pinned) > 0:
		if cc.flags.switchName == "" { // the pin was given as a flag
			return "\n\nThis is NOT what is pinned: find out why before you change the fingerprint in the flag."
		}
		return fmt.Sprintf("\n\nThis is NOT what is pinned: find out why before you change anything. If the switch has a new one,\n"+
			"replace the old value of %s.%s in the inventory, or add this one to the list there.", table, key)
	}
	name := cc.flags.switchName
	if name == "" {
		name = "NAME" // with --host nobody knows it
	}
	if !bareKey.MatchString(name) {
		name = tomlString(name)
	}
	hint, first := "", ""
	if use {
		hint, first = ".\n# If it has this table already, only add the last line to that", "use = true\n"
	}
	return fmt.Sprintf("\n\n# NOT VERIFIED: compare it with a value from elsewhere before you put this at the end of the inventory%s\n[switches.%s.%s]\n%s%s = %q",
		hint, name, table, first, key, fingerprint)
}

// tomlString quotes s for TOML, which does not know all escapes of Go, such as \v.
func tomlString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case unicode.IsPrint(r):
			b.WriteRune(r)
		default:
			fmt.Fprintf(&b, "\\U%08X", r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
