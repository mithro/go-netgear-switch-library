package main

import (
	"context"
	"errors"

	"github.com/spf13/cobra"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/model"
)

// certificateHelp is the part of the help that both commands share.
const certificateHelp = `

It needs --backend ssh, telnet or console, and works on the GSM7252PS, M4300-24X and
M4300-16X. The command comes from NETGEAR's manuals: version 10.0 for the GSM7252PS, and
12.0.6 for the M4300s, which is older than what ours have. Nobody has recorded it on a
switch. The manuals do not say whether the change outlasts a restart without saving the
configuration.`

const generateCertificateHelp = `Make the switch generate a certificate for its web server, and wait, for 2 minutes at
most, until the switch says that it has one.

A certificate of your own is better: upload it with "upload-certificate-scp". By the
manuals the one from the switch has only 1024 bits, ends after 365 days and names the
lowest IP address of the switch. Its dates presumably come from the switch's clock. No
browser trusts it by itself.

HTTPS is not turned on: use "set-service https on" for that. Then "https-certificate"
shows the new certificate. Look over a network you trust before you put its
fingerprint into the inventory.

It refuses without --force (exit code 4)
  - if the switch has a certificate or does not say, since that would be replaced. Delete
    it first instead. With --force it often cannot be seen whether the new one came, which
    is an error saying that the outcome is not known. Without that error too, only another
    fingerprint than before in "https-certificate" proves it, so look at that before;
  - if HTTPS is on, as the manuals do not say what then becomes of the web server;
  - if a certificate is pinned, as the new one will not fit the pin;
  - on a stack of several switches: NETGEAR says that before the M4300 firmware 12.0.19.24
    this could make a stack unstable and the switch unreachable. It counts the units in
    the names of the ports.`

const deleteCertificateHelp = `Delete the certificate of the switch's web server, whether the switch made it or somebody
uploaded it. It cannot be brought back, and by NETGEAR's user manual for the M4300 HTTPS
can be turned on only with a certificate.

So it always needs --force, and refuses without it (exit code 4). If the switch does not
say whether it has a certificate, nothing is sent.`

func newCertificateStatusCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "https-certificate-status", Short: "show whether the switch has an HTTPS certificate, and whether HTTPS is on", Args: cobra.NoArgs,
		Long: "Show whether the switch has a certificate for its web server, whether it is generating one, and\n" +
			"whether HTTPS is on. It works on the GSM7252PS, M4300-24X and M4300-16X, over ssh, telnet and\n" +
			"console. The lines it reads come from NETGEAR's manuals and nobody has recorded them on a switch:\n" +
			"what is missing or not understood is shown as not known. For the certificate itself, see\n" +
			"https-certificate.",
		RunE: func(*cobra.Command, []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) (netgearswitch.HTTPSCertificateStatus, error) {
				return sw.GetHTTPSCertificateStatus(ctx)
			}, fmtx.CertificateStatusText)
		},
	}
}

// newCertificateCmd returns generate-https-certificate or delete-https-certificate.
func newCertificateCmd(cc *cmdContext, generate bool) *cobra.Command {
	verb, help, change := "delete", deleteCertificateHelp, (*netgearswitch.Switch).DeleteHTTPSCertificate
	warning := "WARNING: a deleted certificate cannot be brought back, and by NETGEAR's manual for the M4300 HTTPS cannot be turned on without one."
	if generate {
		verb, help, change = "generate", generateCertificateHelp, (*netgearswitch.Switch).GenerateHTTPSCertificate
		warning = "WARNING: a certificate of your own is better (upload-certificate-scp): by NETGEAR's manuals the switch's has 1024 bits and ends after 365 days. " +
			"On a stack of several M4300 with firmware before 12.0.19.24 this can make the switch unreachable."
	}
	cmd := &cobra.Command{
		Use:   verb + "-https-certificate",
		Short: verb + " the switch's own HTTPS certificate (ssh, telnet or console backend; GSM7252PS and M4300 only; from NETGEAR's manuals, never recorded on a switch)",
		Long:  help + certificateHelp,
		Args:  cobra.NoArgs,
	}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(*cobra.Command, []string) error {
		return changeOnSwitch(cc, wf, verb+" the HTTPS certificate", warning,
			func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) (model.HTTPSCertificateResult, error) {
				return change(sw, ctx, w)
			}, fmtx.CertificateResultText, interruptedCertificate)
	}
	return cmd
}

// interruptedCertificate is interruptedHostKey for the certificate.
func interruptedCertificate(result model.HTTPSCertificateResult) error {
	if !result.Changed {
		return errors.New("interrupted, but there was no certificate; nothing was sent")
	}
	return errors.New("interrupted, but the change had been made and read back already")
}
