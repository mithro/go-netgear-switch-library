package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
	"github.com/mithro/go-netgear-switch-library/model"
)

// hostKeyHelp is the part of the help that both commands share.
const hostKeyHelp = `

It needs --backend telnet or console, and works on the GSM7252PS, M4300-24X and M4300-16X. SSH
must be off, which only NETGEAR's user manual for the M4300 says; turn it off with
"set-service ssh off" over the same backend. Telnet sends the password unencrypted, and
until SSH is on again the switch cannot be reached over it.

The command comes from NETGEAR's manuals: version 10.0 for the GSM7252PS, and 12.0.15
and earlier for the M4300s. Nobody has recorded it on a switch. The manuals do not say
whether the change outlasts a restart without saving the configuration.

A new key is another identity: every known_hosts file and every pin of the old
fingerprint stops fitting. To replace a key, delete it and then generate one; in between
the switch has none of that type.`

const generateHostKeyHelp = `Make the switch generate an SSH host key of the type rsa or dsa, and wait, for 2
minutes at most, until the switch names it. A key of that type that is there already is
not replaced.

Users report that an RSA key generated so has 1024 bits. That is the least that this
program and OpenSSH accept. Neither logs in to a switch that has only a DSA key.

It refuses without --force (exit code 4) if the switch does not say whether it has a key,
since a key of the same type would be replaced, and on a stack of several switches: NETGEAR says
that before the M4300 firmware 12.0.19.24 this could make a stack unstable and the
switch unreachable. It counts the units in the names of the ports.

The switch does not show the new fingerprint. Turn SSH on, look with "ssh-host-key" over
a network you trust, and only then put it into known_hosts and the inventory.`

const deleteHostKeyHelp = `Delete the switch's SSH host key of the type rsa or dsa. It always needs --force
(otherwise exit code 4): the key cannot be brought back, and without any key nobody can
log in over SSH. If the switch does not say whether it has a key, nothing is sent.`

func newHostKeyStatusCmd(cc *cmdContext) *cobra.Command {
	return &cobra.Command{
		Use: "ssh-host-key-status", Short: "show which types of SSH host key the switch has, and whether SSH is on", Args: cobra.NoArgs,
		Long: "Show which types of SSH host key the switch has, whether SSH is on, and which key is being\n" +
			"generated. The web pages do not say the last. It works on the GSM7252PS, M4300-24X and\n" +
			"M4300-16X, over http, ssh, telnet and console. The switch does not show the size or fingerprint of\n" +
			"its keys: for those of the one it uses, see ssh-host-key.",
		RunE: func(*cobra.Command, []string) error {
			return runRead(cc, func(ctx context.Context, sw *netgearswitch.Switch) (netgearswitch.SSHHostKeyStatus, error) {
				return sw.GetSSHHostKeyStatus(ctx)
			}, fmtx.HostKeyStatusText)
		},
	}
}

// newHostKeyCmd returns generate-ssh-host-key or delete-ssh-host-key.
func newHostKeyCmd(cc *cmdContext, generate bool) *cobra.Command {
	verb, help, change := "delete", deleteHostKeyHelp, (*netgearswitch.Switch).DeleteSSHHostKey
	warning := "WARNING: a deleted key cannot be brought back. Every known_hosts file and pin with it stops fitting, " +
		"and without any key nobody can log in over SSH."
	if generate {
		verb, help, change = "generate", generateHostKeyHelp, (*netgearswitch.Switch).GenerateSSHHostKey
		warning = "WARNING: on a stack of several M4300 with firmware before 12.0.19.24 this can make the switch unreachable."
	}
	warning += " The switch cannot be reached over SSH until that is turned on again."

	cmd := &cobra.Command{
		Use:   verb + "-ssh-host-key rsa|dsa",
		Short: verb + " an SSH host key of the switch (telnet or console backend; GSM7252PS and M4300 only; from NETGEAR's manuals, never recorded on a switch)",
		Long:  help + hostKeyHelp,
		Args:  cobra.ExactArgs(1),
	}
	wf := addWriteFlags(cmd)
	cmd.RunE = func(_ *cobra.Command, args []string) error {
		t := model.SSHKeyType(args[0])
		if err := t.Check(); err != nil {
			return cc.usageError("%s", err)
		}
		return changeOnSwitch(cc, wf, fmt.Sprintf("%s the SSH host key of type %s", verb, t), warning,
			func(ctx context.Context, sw *netgearswitch.Switch, w netgearswitch.Write) (model.SSHHostKeyResult, error) {
				return change(sw, ctx, t, w)
			}, fmtx.HostKeyResultText, interruptedHostKey)
	}
	return cmd
}

// changeOnSwitch asks, and then has the switch make or delete something itself. text shows
// the result, and interrupted is the error if ctrl-C came too late.
func changeOnSwitch[R any](cc *cmdContext, wf *writeFlags, description, warning string,
	change func(context.Context, *netgearswitch.Switch, netgearswitch.Write) (R, error), text func(R) string, interruptedAfter func(R) error,
) error {
	sw, err := cc.getSwitch()
	if err != nil {
		return cc.libraryError(err)
	}
	defer cc.closeSwitch(sw)
	return changeOn(cc, sw, wf, description, warning, change, text, interruptedAfter)
}

// changeOn is changeOnSwitch for a switch that the caller already has, and closes.
func changeOn[R any](cc *cmdContext, sw *netgearswitch.Switch, wf *writeFlags, description, warning string,
	change func(context.Context, *netgearswitch.Switch, netgearswitch.Write) (R, error), text func(R) string, interruptedAfter func(R) error,
) error {
	var result R
	write := func(ctx context.Context, sw *netgearswitch.Switch) (err error) {
		result, err = change(ctx, sw, netgearswitch.Write{Force: wf.force})
		return err
	}
	if err := refused(sw, write); err != nil {
		return cc.libraryError(err)
	}
	cc.warnOfTelnet(sw)
	approved, code, err := safety.Approve(cc.streams(), safety.WriteRequest{
		DryRun:      wf.dryRun,
		AssumeYes:   wf.yes,
		Host:        sw.Host(),
		Description: description,
		Warning:     warning,
	})
	if err != nil {
		return cc.libraryError(err)
	}
	if !approved {
		cc.code = code
		return nil
	}
	risk := ""
	if operations[cc.command] == "upload_ssh_host_key_scp" {
		risk = ", which can leave SSH off"
	}
	interrupted, err := interruptibleRisk(cc.app.Stderr, risk, func(ctx context.Context) error { return write(ctx, sw) })
	if err != nil {
		if interrupted {
			err = safety.CancelledWrite(err)
		}
		return cc.libraryError(err)
	}
	if err := fmtx.Emit(cc.app.Stdout, result, cc.flags.asJSON, text); err != nil {
		return err
	}
	if interrupted {
		return cc.libraryError(interruptedAfter(result))
	}
	return nil
}

// warnOfTelnet says that telnet does not encrypt the password, unless the warning about
// pins has just said it. No other warning speaks of the SCP password.
func (cc *cmdContext) warnOfTelnet(sw *netgearswitch.Switch) {
	backend, err := sw.ResolveBackend()
	switch {
	case err != nil || backend != model.BackendTelnet:
	case operations[cc.command] == "upload_ssh_host_key_scp":
		say(cc.app.Stderr, "warning: ", "telnet sends the switch's password and the SCP password unencrypted")
	case sw.PinWarning(backend) == "":
		say(cc.app.Stderr, "warning: ", "telnet sends the password unencrypted")
	}
}

// interruptedHostKey is the error of a command that ended well although it was
// interrupted.
func interruptedHostKey(result model.SSHHostKeyResult) error {
	if !result.Changed {
		return errors.New("interrupted, but there was no such host key; nothing was sent")
	}
	return errors.New("interrupted, but the change had been made and read back already")
}
