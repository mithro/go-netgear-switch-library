package main

import (
	"context"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
)

const uploadHostKeyHelp = `Make the switch fetch an SSH host key of your own from an SCP server.

Put the private key on the SCP server first. It must be an RSA key of 2048 to 4096 bits, in
PEM of the kind that starts with "BEGIN RSA PRIVATE KEY", without a passphrase. NETGEAR's
manual says only "PEM"; that this kind is meant is inferred from the guide of a related switch:

  ssh-keygen -t rsa -b 2048 -m PEM -N '' -f switch.key

--key is a copy of that file here. It is checked before anything is sent, and only its
fingerprint is shown. That is the one to pin afterwards, with --ssh-host-key-sha256 or in the
inventory. Delete the key from the SCP server when all is done.

It needs --backend telnet or console, and works on the GSM7252PS, M4300-24X and M4300-16X.
NETGEAR's user manual for the M4300 says that SSH must be off for this, without open
sessions. If SSH is on, it is turned off for the copy and on again afterwards, and then the
key that the switch presents is compared, for up to 15 s. If SSH is off, it stays off: turn it on
with "set-service ssh on" and compare what "ssh-host-key" shows. Do the same if --host has a port
and there is no --ssh-port, or if only --console is given: where SSH is, is then not known, and
nothing is compared.

The key itself goes over SCP, which is encrypted. But telnet shows the switch's password
AND the SCP password to anybody on the way: use an SCP user that can do nothing else, or a
serial console. The switch accepts any SCP server at that address.

It refuses without --force (exit code 4)
  - if the switch has an RSA key or does not say: it would be replaced, and cannot be
    brought back;
  - if SSH is on: a key that the switch cannot use would lock everybody out of SSH;
  - if host keys are pinned and the new one is not among them;
  - on a stack of several switches: NETGEAR says of generating a key that before the M4300
    firmware 12.0.19.24 it could make the switch unreachable.

An error saying that something is NOT KNOWN means: do not repeat the command. The error says
whether SSH is on. If it is off, look with "ssh-host-key-status" over telnet, turn SSH on, and
look with "ssh-host-key". Turning SSH off and on is not saved: a restart brings back the saved
state, and "save-config" while SSH is off saves it as off.

The command comes from NETGEAR's manuals: version 10.0 for the GSM7252PS, and 12.0.6 for the
M4300s. Nobody has recorded it on a switch.`

func newUploadHostKeyCmd(cc *cmdContext) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "upload-ssh-host-key-scp",
		Short: "copy an SSH host key of your own to the switch over SCP (telnet or console backend; GSM7252PS and M4300 only; from NETGEAR's manuals, never recorded on a switch)",
		Long:  uploadHostKeyHelp,
		Args:  cobra.NoArgs,
	}
	var source, passwordFile, remoteFile, keyPath string
	cmd.Flags().Var(cc.secretFlag(&source, "--scp-source", "USER@HOST and --scp-password-file FILE", hasPassword), "scp-source", "SCP server the switch fetches the key from")
	cmd.Flags().StringVar(&passwordFile, "scp-password-file", "", "file holding the SCP password; - is a line of standard input")
	cmd.Flags().StringVar(&remoteFile, "remote-file", "", "absolute path of the private key on the SCP server")
	cmd.Flags().StringVar(&keyPath, "key", "", "local copy of the private key, to check it; it is not sent")
	for _, name := range []string{"scp-source", "scp-password-file", "remote-file", "key"} {
		_ = cmd.MarkFlagRequired(name)
	}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(*cobra.Command, []string) error {
		// First, so that nobody is asked for the SCP password if this is refused anyway.
		sw, err := cc.getSwitch()
		if err != nil {
			return cc.libraryError(err)
		}
		defer cc.closeSwitch(sw)
		var key netgearswitch.SCPHostKey
		upload := func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) (netgearswitch.SSHHostKeyResult, error) {
			return sw.UploadSSHHostKeySCP(ctx, key, w)
		}
		write := func(ctx context.Context, sw *netgearswitch.Switch) error {
			_, err := upload(ctx, sw, netgearswitch.Write{Force: wf.force})
			return err
		}
		if err := cc.refusedUnread(sw, write); err != nil {
			return cc.libraryError(err)
		}
		pem, err := os.ReadFile(keyPath)
		if err != nil {
			return cc.fail(safety.ExitError, "%s", err)
		}
		key = netgearswitch.SCPHostKey{Source: source, File: remoteFile, KeyPEM: string(pem)}
		fingerprint, err := netgearswitch.CheckSSHHostKey(key)
		if err != nil {
			return cc.libraryError(err)
		}
		if err := refused(sw, write); err != nil { // before anybody is asked for the password
			return cc.libraryError(err)
		}
		if key.Password, err = cc.readSecret("--scp-password-file", passwordFile); err != nil {
			return cc.libraryError(err)
		}
		description := fmt.Sprintf("copy the SSH host key %s to it from scp://%s%s", fingerprint, source, remoteFile)
		warning := "WARNING: this replaces the switch's RSA host key, which cannot be brought back. Every known_hosts file and pin with it stops fitting. " +
			"SSH is off during the copy, and if the switch cannot use the new key, nobody gets in over SSH: keep telnet on."
		if more := sw.HostKeyUploadWarning(); more != "" {
			warning += "\nWARNING: " + more + "."
		}
		return changeOn(cc, sw, wf, description, warning, upload, fmtx.HostKeyResultText, interruptedHostKey)
	}
	return cmd
}
