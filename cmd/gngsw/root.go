package main

import (
	"bytes"
	"fmt"
	"strings"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/spf13/cobra"
)

// validBackendNames is the set of --backend values gngsw accepts, keyed by
// the LOWERCASE wire value model.Backend itself uses (see
// backendFlag.Set's doc comment for why matching is case-INSENSITIVE at
// the flag layer despite that).
var validBackendNames = map[string]struct{}{
	string(netgearswitch.BackendSNMP):    {},
	string(netgearswitch.BackendNSDP):    {},
	string(netgearswitch.BackendHTTP):    {},
	string(netgearswitch.BackendSSH):     {},
	string(netgearswitch.BackendTelnet):  {},
	string(netgearswitch.BackendConsole): {},
}

// backendFlag is a pflag.Value implementing --backend's validation: cobra
// (unlike argparse's `choices=`) has no built-in "one of these strings"
// flag constraint, so this package supplies one explicitly, as the D1
// brief requires. Matching is case-INSENSITIVE (normalized to lowercase
// before being stored) -- a deliberate CLI-ergonomics improvement over
// main.py's own argparse `choices=[b.name.lower() for b in Backend]`
// (which is exact-case, so even Python's "SNMP" would be rejected): the
// underlying resolve.Params.Backend field itself still requires an exact
// lowercase match (resolve.go's backendNames), which the normalization
// here satisfies. A Set failure surfaces as a cobra flag-parsing error --
// i.e. BEFORE any subcommand's RunE runs -- which app.go's Run maps to
// safety.ExitUsage, a clean exit-2 usage error.
type backendFlag struct{ dest *string }

func (b backendFlag) String() string { return *b.dest }
func (b backendFlag) Type() string   { return "string" }
func (b backendFlag) Set(v string) error {
	lower := strings.ToLower(v)
	if _, ok := validBackendNames[lower]; !ok {
		return fmt.Errorf("invalid --backend %q: must be one of snmp, nsdp, http, ssh, telnet, console", v)
	}
	*b.dest = lower
	return nil
}

// newRootCmd builds gngsw's full command tree bound to cc, mirroring
// main.py's build_parser(): the root command plus every subcommand
// registered below. Every one of the 10 persistent (global) flags is
// registered EXACTLY ONCE, here, on root.PersistentFlags() -- cobra
// inherits a persistent flag into every descendant command automatically,
// flag position (before or after the subcommand name) is unrestricted,
// and cobra's own arg-scanning correctly separates flags from subcommand
// names regardless of order, so none of main.py's _global_parser/child_gp/
// suppress_defaults machinery (which exists purely to route around
// argparse's own subparser default-clobbering quirk) has any Go
// equivalent to port -- this is a case where the target platform's own
// design makes an entire source-side workaround simply not apply.
func newRootCmd(cc *cmdContext) *cobra.Command {
	root := &cobra.Command{
		Use:           "gngsw",
		Short:         "Query and control Netgear switches over the Switch facade.",
		SilenceUsage:  true,
		SilenceErrors: true,
		// A bare `gngsw` (no subcommand) mirrors main.py's own
		// `if args.func is None: parser.print_help(err); return EXIT_USAGE`:
		// print full help to STDERR (never stdout -- unlike an explicit
		// -h/--help, which cobra's own help flag machinery intercepts
		// before RunE ever runs, and which prints to root's configured
		// Out, i.e. stdout, matching argparse's own `-h` convention) and
		// report exit code 2.
		RunE: func(cmd *cobra.Command, _ []string) error {
			var buf bytes.Buffer
			cmd.SetOut(&buf)
			_ = cmd.Help()
			_, _ = fmt.Fprint(cc.app.Stderr, buf.String()) // see cmdContext.fail's own doc comment on discarding this write's error.
			cc.code = safety.ExitUsage
			return nil
		},
	}

	root.SetFlagErrorFunc(flagError)
	root.PersistentPreRun = func(cmd *cobra.Command, _ []string) {
		cc.command = cmd.CommandPath()
		cc.dryRun = isDryRun(cmd)
	}

	pf := root.PersistentFlags()
	pf.StringVar(&cc.flags.config, "config", "", "TOML inventory file")
	pf.StringVar(&cc.flags.switchName, "switch", "", "switch name from the inventory")
	pf.StringVar(&cc.flags.host, "host", "", "switch host (with --model); a port in it, as 192.0.2.10:8161, is for SNMP and the web UI only, and SSH and telnet then need --ssh-port or --telnet-port")
	pf.StringVar(&cc.flags.modelKey, "model", "", "model key (with --host)")
	pf.Var(cc.secretFlag(&cc.flags.community, "--community", "--community-file FILE", notPublic), "community", "SNMP read community override; other users of this computer may be able to see it, see --community-file")
	pf.Var(fileFlag{&cc.flags.communityFile}, "community-file", "file holding the SNMP read community; - is a line of standard input")
	pf.Var(cc.secretFlag(&cc.flags.writeCommunity, "--write-community", "--write-community-file FILE", notEmpty), "write-community", "SNMP write community override; other users of this computer may be able to see it, see --write-community-file")
	pf.Var(fileFlag{&cc.flags.writeCommunityFile}, "write-community-file", "file holding the SNMP write community; - is a line of standard input")
	pf.StringVar(&cc.flags.nsdpInterface, "nsdp-interface", "", "network interface for NSDP (Plus switch) queries, e.g. eth0; overrides the inventory's nsdp.interface when both are set")
	pf.Var(cc.secretFlag(&cc.flags.httpPassword, "--http-password", "--http-password-file FILE", notEmpty), "http-password", "admin password for the web UI, SSH, telnet and NSDP v1 writes (one shared secret); overrides the inventory's http.password when both are set; other users of this computer may be able to see it, see --http-password-file")
	pf.Var(fileFlag{&cc.flags.httpPasswordFile}, "http-password-file", "file holding the admin password; - is a line of standard input")
	for _, flag := range []string{"community", "write-community", "http-password"} {
		root.MarkFlagsMutuallyExclusive(flag, flag+"-file")
	}
	pf.Var(backendFlag{&cc.flags.backend}, "backend", "run the operation over EXACTLY this backend (snmp/nsdp/http/ssh/telnet/console) instead of the model's default; the operation fails if that backend cannot serve it -- it is never re-routed to another protocol")
	pf.StringVar(&cc.flags.console, "console", "", "serial console for --backend console: a device such as /dev/ttyUSB0, or tcp://HOST:PORT for a raw TCP port of a console server, to which the password goes unencrypted; not while the switch starts, since the keys can stop the boot; after a change read the setting back, as the logout may undo it; overrides NGSW_CONSOLE and the inventory's console.device")
	pf.IntVar(&cc.flags.consoleBaud, "console-baud", 0, "speed of the serial console (default 115200; some older switches have 9600); overrides NGSW_CONSOLE_BAUD and the inventory's console.baud")
	pf.BoolVar(&cc.flags.consoleUseOpenSession, "console-use-open-session", false, "use the console also if somebody is logged in there, except in a configuration mode, and log that session out at the end")
	pf.Var(portFlag{&cc.flags.sshPort}, "ssh-port", "TCP port of SSH (default 22); needed if --host has a port, which is for SNMP and the web UI; overrides the inventory's ssh.port")
	pf.Var(portFlag{&cc.flags.telnetPort}, "telnet-port", "TCP port of telnet (default 60000 on the S3300, 23 elsewhere); needed if --host has a port, which is for SNMP and the web UI; overrides the inventory's telnet.port")
	pf.StringArrayVar(&cc.flags.sshHostKeys, "ssh-host-key-sha256", nil, "SHA-256 fingerprint of the SSH host key to expect at --host, as ssh-host-key shows it; can be given more than once; checked only by a command that uses SSH, see --backend, which then sends nothing if the key is another")
	pf.Var(optionalBool{&cc.flags.https}, "https", "use the web UI over HTTPS, or with --https=false over plain HTTP, instead of the model's default; the other one is never tried instead. HTTPS can be asked for on the GSM7252PS, S3300 and M4300-24X, and the M4300-16X always uses it. Without a pinned certificate, see --https-certificate-sha256, whatever answers at the address gets the password; overrides the inventory's https.use")
	pf.Lookup("https").NoOptDefVal = "true"
	pf.StringArrayVar(&cc.flags.httpsCertificates, "https-certificate-sha256", nil, "SHA-256 fingerprint of the certificate to expect at --host, as https-certificate shows it, for the M4300-16X, or with --https; can be given more than once; checked only by a command that uses the web UI, see --backend, which then sends nothing if the certificate is another, and by the certificate uploads")
	pf.BoolVar(&cc.flags.asJSON, "json", false, "emit machine-readable JSON output")
	pf.BoolVarP(&cc.flags.verbose, "verbose", "v", false, "print diagnostics on error")

	root.AddCommand(newModelsCmd(cc))
	root.AddCommand(newSupportCmd(cc))
	for _, newCmd := range readCommands {
		root.AddCommand(newCmd(cc))
	}
	root.AddCommand(newPoeCmd(cc))
	root.AddCommand(newSetPoEConfigCmd(cc))
	root.AddCommand(newPortCmd(cc))
	root.AddCommand(newDescribeCmd(cc))
	root.AddCommand(newSpeedCmd(cc))
	root.AddCommand(newFlowControlCmd(cc))
	root.AddCommand(newSetServiceCmd(cc))
	root.AddCommand(newSNMPCommunityCmd(cc))
	root.AddCommand(newHostKeyCmd(cc, true))
	root.AddCommand(newHostKeyCmd(cc, false))
	root.AddCommand(newCertificateCmd(cc, true))
	root.AddCommand(newCertificateCmd(cc, false))
	root.AddCommand(newSaveConfigCmd(cc))
	root.AddCommand(newCyclePoECmd(cc))
	root.AddCommand(newClearPoEFaultCmd(cc))
	root.AddCommand(newUploadCertificateCmd(cc))
	root.AddCommand(newUploadCertificateSCPCmd(cc))
	root.AddCommand(newUploadHostKeyCmd(cc))
	root.AddCommand(newPVIDCmd(cc))
	root.AddCommand(newVlanCmd(cc))
	root.AddCommand(newIPCmd(cc))
	root.AddCommand(newHostnameCmd(cc))
	root.AddCommand(newSyslogCmd(cc))
	root.AddCommand(newCaptureCmd(cc))
	root.AddCommand(newRecordCmd(cc))

	return root
}

// isDryRun tells whether cmd changes a switch and has --dry-run. That of "record" is another
// thing: it shows a plan.
func isDryRun(cmd *cobra.Command) bool {
	dry := cmd.Flags().Lookup("dry-run")
	return dry != nil && dry.Value.String() == "true" && cmd.CommandPath() != "gngsw record"
}
