// cert_scp.go: DeployCertificateSCP -- the FASTPATH SSL-certificate-over-
// SCP deploy, ported from the pinned python-netgear-switch-library @
// b26eb1f, src/netgear_switch/cli_write.py deploy_certificate_scp
// (module-level function, lines 106-141), dossier §4.10 (protocol dossier
// docs/superpowers/plans/2026-08-01-slice-07-dossier-cli-protocol.md). Any
// discrepancy between this file and the pin is a bug in this file, not a
// deliberate deviation, unless called out below.
//
// NOT a Writer method -- a standalone function over a raw Session, mirroring
// the pin's own shape exactly ("This is NOT a CliWriter method -- a
// standalone function taking a raw CliSession", dossier §4.10).
//
// DELIBERATE deviation from the pin's exact parameter list: Python's
// deploy_certificate_scp takes writemem_stuff as a caller-supplied bool --
// the CALLING code is expected to have already resolved
// ScpCertProfile.writemem_stuff for the target model (dossier §1.7/§4.10).
// This Go port instead takes the model directly and resolves ScpProfile(m)
// itself, for two reasons: (1) that IS where this slice's device-limit gate
// for gsm7228ps belongs -- "uses an HTTP multipart upload instead"
// (dossier §5.2, commands.py:365-366) -- a REAL mechanism difference, not a
// missing Go feature, and this package deliberately does not fake an SCP
// path for gsm7228ps; (2) Go has no equivalent upstream glue layer in this
// slice to resolve the profile first the way a future Python caller would.

package fastpath

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/cli"
	"github.com/mithro/go-netgear-switch-library/model"
)

// The file and save steps of the 4-or-5-step deploy_certificate_scp command
// vocabulary, mirroring Python's module-level constants (cli_write.py:106-111)
// EXACTLY.
const (
	scpServerDest     = "nvram:sslpem-server"
	scpRootDest       = "nvram:sslpem-root"
	scpServerSuffix   = "-server.pem"
	scpRootSuffix     = "-root.pem"
	scpWriteMemoryCmd = "write memory"
)

// ScpSourceURL returns "scp://" + scpSource + remoteDir + "/" + filename.
// scpSource is "user@host", and remoteDir must be an absolute path starting
// with "/": no slash is inserted before it.
func ScpSourceURL(scpSource, remoteDir, filename string) string {
	return fmt.Sprintf("scp://%s%s/%s", scpSource, remoteDir, filename)
}

// scpCopyCmd builds one `copy scp://... <dest>` command, mirroring Python
// _copy_cmd (cli_write.py:130-131).
func scpCopyCmd(scpSource, remoteDir, filename, dest string) string {
	return fmt.Sprintf("copy %s %s", ScpSourceURL(scpSource, remoteDir, filename), dest)
}

// DeployCertificateSCP installs an HTTPS server certificate on m by having the
// switch copy it from an SCP server. It works for gsm7252ps, m4300-24x and
// m4300-16x; other models give an error wrapping
// [model.ErrUnsupportedCapability] before anything is sent.
//
// Put the PEM files on the SCP server first. The switch fetches
// <remoteDir>/<base>-server.pem and, if chain is true,
// <remoteDir>/<base>-root.pem. scpSource is "user@host", scpPassword is that
// user's password, and remoteDir is an absolute path. None of them, nor base,
// may contain spaces, quotes or "?". The switch must be able to reach the
// server, whose host key is accepted unseen.
//
// The steps are:
//
//   - "show ip http" shows whether HTTPS is on.
//   - "no ip http secure-server" turns it off, as the switch takes no
//     certificate while it is on.
//   - "copy scp://..." fetches the server certificate, then the chain.
//   - "ip http secure-server" turns HTTPS on, and "show ip http" checks it.
//   - "write memory" saves the whole running configuration, including unrelated
//     unsaved changes.
//
// The switch is not rebooted. After success HTTPS is on, and saved as on, even
// if it was off before.
//
// If the first step fails, or the command of the second could not be sent, the error wraps
// [ErrNothingChanged]. If a later one fails or ctx ends, HTTPS is turned on again if it was on, nothing is saved, and the
// error says which files were copied. Copied files are stored at once, so the
// switch may use them all the same. If HTTPS could not be confirmed to be on
// again, the error is a [*HTTPSOffError]; call [EnableHTTPS] on a new session. Once a file
// was copied or HTTPS turned off, no error wraps [ErrNotSent].
//
// If HTTPS was on, that error is certain when the wait for a copy is given up, because the
// session then takes no more commands. That happens if the switch prints nothing for 20 seconds, if
// the connection breaks, and if ctx ends and the copy needs more than 2 minutes after
// that. The switch may still be copying then. Nobody has tried whether it turns HTTPS on
// meanwhile, nor what becomes of the copy.
//
// If only saving the configuration at the end failed, or is not known to have worked, the
// error is a [*OnlySaveFailedError]. So it is if the switch said something else after
// "Configuration Saved!", or something before it that sounds like a failure.
//
// There is no force parameter, no check of the certificate and none that it is in use.
// Switch.UploadCertificateSCP of the root package has all three.
//
// This sequence has not been run against a real switch. What "show ip http"
// prints was captured on the GSM7252PS and M4300-24X only.
func DeployCertificateSCP(
	ctx context.Context, session Session, m *model.SwitchModel,
	scpSource, scpPassword, remoteDir, base string, chain bool,
) error {
	profile, err := ScpProfile(m)
	if err != nil {
		return err
	}
	// All of these end up in one word of the copy command.
	if err := cmp.Or(checkSCPSource(scpSource), checkSCPDirectory(remoteDir), checkWord("file name", base)); err != nil {
		return err
	}
	if err := checkLogin("SCP password", scpPassword); err != nil {
		return err
	}
	var copied []string
	var copyErr error
	wasOn, _, err := httpsEnabled(ctx, session, m)
	if err != nil {
		return fmt.Errorf("%w, because whether HTTPS is on could not be read: %w", ErrNothingChanged, err)
	}
	if _, err := switchService(ctx, session, model.ServiceHTTPS, false); notSent(err) {
		return fmt.Errorf("%w, because HTTPS could not be turned off for the copy: %w", ErrNothingChanged, err)
	} else if err != nil {
		copyErr = err
	} else {
		copied, copyErr = copyCertificates(ctx, session, scpSource, scpPassword, remoteDir, base, chain)
	}
	if wasOn || len(copied) > 0 { // something was changed
		copyErr = cli.Without(copyErr, ErrNotSent)
	}
	if copyErr != nil && !wasOn {
		return fmt.Errorf("%w; %s; HTTPS was off before this and still is", copyErr, notSaved(copied))
	}
	// ctx may have ended during the copy, whether or not the copy worked.
	if err := EnableHTTPS(ctx, session, m); err != nil {
		cause := errors.New(notSaved(copied))
		if stopped := cmp.Or(copyErr, ctx.Err()); stopped != nil {
			cause = fmt.Errorf("%w; %s", stopped, notSaved(copied))
		}
		return &HTTPSOffError{Cause: cause, Restore: err}
	}
	if copyErr != nil {
		return fmt.Errorf("%w; %s; HTTPS was turned back on", copyErr, notSaved(copied))
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("HTTPS is on; %s: %w", notSaved(copied), err)
	}
	transcript, err := session.RunWriteMemory(ctx, scpWriteMemoryCmd, profile.WritememStuff)
	if err == nil {
		answer := judgeSave(cleanOutput(transcript, scpWriteMemoryCmd))
		if err = answer.problem(); err == nil && answer.more() != "" { // nil would hide that text
			err = &model.WriteVerificationError{Msg: answer.more(), After: "not known"}
		}
	}
	switch {
	case err == nil:
		return nil
	case refused(err), notSent(err):
		return &OnlySaveFailedError{fmt.Errorf("HTTPS is on; %s: %w", notSaved(copied), cli.Without(err, ErrNotSent))}
	}
	return &OnlySaveFailedError{fmt.Errorf("HTTPS is on; %s; whether the running configuration was saved is NOT KNOWN: %w", copiedFiles(copied), err)}
}

// OnlySaveFailedError is returned by [DeployCertificateSCP] if the switch has the files and
// HTTPS is on, but the running configuration was not saved, or whether it was is not
// known. Err says which. There is no need to copy the files again.
type OnlySaveFailedError struct {
	// Err says what happened, and which files were copied.
	Err error
}

// Error is that of Err.
func (e *OnlySaveFailedError) Error() string { return e.Err.Error() }

// Unwrap returns Err.
func (e *OnlySaveFailedError) Unwrap() error { return e.Err }

// ErrNothingChanged is wrapped by the error of [DeployCertificateSCP],
// [Writer.SetService], [Writer.SetPoEConfig], [Writer.GenerateSSHHostKey],
// [Writer.DeleteSSHHostKey], [Writer.UploadSSHHostKeySCP] or an operation on an SNMP community if it stopped before it sent the switch anything that changes
// it. It is [model.ErrNothingChanged].
var ErrNothingChanged = model.ErrNothingChanged

// StoppedPartWayError is the error of a change that takes several commands, of which not
// all worked, if the setting was read once more afterwards. It says what is set now, so
// there is no need to read that again.
type StoppedPartWayError struct {
	// Err says what was sent, what is set now, and why the change stopped.
	Err error
}

// Error is that of Err.
func (e *StoppedPartWayError) Error() string { return e.Err.Error() }

// Unwrap returns Err.
func (e *StoppedPartWayError) Unwrap() error { return e.Err }

// notSaved says what a deployment that stopped before "write memory" leaves on
// the switch.
func notSaved(copied []string) string {
	return copiedFiles(copied) + "; the running configuration was not saved"
}

// copiedFiles names the files the switch has. They go straight to NVRAM, so they
// are there without a "write memory".
func copiedFiles(copied []string) string {
	if len(copied) == 0 {
		return "no certificate file was reported copied"
	}
	return strings.Join(copied, " and ") + " was copied, so the switch may now use it for HTTPS"
}

// checkSCPSource checks the user@host part of the copy command. A "/" ends the host of a URL,
// so with one before the "@" what comes before it would be the host, and get the password.
func checkSCPSource(source string) error {
	if at := strings.LastIndex(source, "@"); strings.Contains(source, "://") || at >= 0 && strings.Contains(source[:at], "/") {
		return errCliArgument(`the SCP source must be user@host, without scp:// and with no "/" before the "@"; nothing was sent`)
	}
	if source != "" {
		source = "scp://" + source // so that a password in it is not shown
	}
	return checkWord("SCP source", source)
}

// checkSCPDirectory checks the directory part, which may be empty. One without the "/" would
// end the name of the host, and that host would get the password.
func checkSCPDirectory(dir string) error {
	if dir == "" {
		return nil
	}
	if dir[0] != '/' {
		return errCliArgument("the SCP directory %q must be an absolute path; nothing was sent", dir)
	}
	return checkWord("SCP directory", dir)
}

// HTTPSOffError is returned by [DeployCertificateSCP] when it could not confirm
// that the switch's HTTPS service is on again. The service may be off, and the
// error text says whether that is known. [EnableHTTPS] turns it on.
type HTTPSOffError struct {
	// Cause is why the deployment stopped, or, if only turning HTTPS on failed,
	// how far it had got.
	Cause error
	// Restore is why HTTPS is not known to be on. It is a
	// [*model.WriteVerificationError] if the switch said that it is off.
	Restore error
}

// Error says how far the deployment got and whether HTTPS is off or unknown.
func (e *HTTPSOffError) Error() string {
	// Only a read that says so shows that it is off.
	var readOff *model.WriteVerificationError
	if errors.As(e.Restore, &readOff) {
		return fmt.Sprintf("%v; the switch's HTTPS service was left OFF: turning it on with %q failed: %v",
			e.Cause, serviceCmd(model.ServiceHTTPS, true), e.Restore)
	}
	return fmt.Sprintf("%v; whether the switch's HTTPS service is on is UNKNOWN: it has to be off for the copy, and turning it on with %q could not be confirmed: %v",
		e.Cause, serviceCmd(model.ServiceHTTPS, true), e.Restore)
}

// Unwrap returns what stands for Cause and Restore, so that errors.Is and errors.As look
// at both. Neither is an [ErrNotSent] there, even if a command could not be sent: at least
// the one that turns HTTPS off was.
func (e *HTTPSOffError) Unwrap() []error {
	return []error{cli.Without(e.Cause, ErrNotSent), cli.Without(e.Restore, ErrNotSent)}
}

// enableHTTPSTimeout limits EnableHTTPS. It is checked between commands, so a
// command that the switch does not answer can take it past the limit.
const enableHTTPSTimeout = 30 * time.Second

// EnableHTTPS turns the HTTPS service of m on and checks that it is. Use it
// after a [*HTTPSOffError]. It goes ahead even if ctx has been cancelled, for
// up to 30 seconds and 20 more for the command in progress. If HTTPS does not read back as
// on, the error is a [*model.WriteVerificationError].
func EnableHTTPS(ctx context.Context, session Session, m *model.SwitchModel) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), enableHTTPSTimeout)
	defer cancel()
	said, err := switchService(ctx, session, model.ServiceHTTPS, true)
	if err != nil {
		return err
	}
	on, shown, err := httpsEnabled(ctx, session, m)
	if err != nil {
		return err
	}
	if !on {
		return &model.WriteVerificationError{
			Msg: fmt.Sprintf("HTTPS did not read back as enabled (the switch answered %q)", said), Before: "Disabled", After: shown,
		}
	}
	return nil
}

// httpsEnabled reads whether m's HTTPS service is on, and the switch's own word
// for it.
func httpsEnabled(ctx context.Context, session Session, m *model.SwitchModel) (on bool, shown string, err error) {
	spec, err := CLISpec(m)
	if err != nil {
		return false, "", err
	}
	text, err := session.Run(ctx, spec.HTTPServiceCmd)
	if err != nil {
		return false, "", err
	}
	return serviceState(text, "HTTP Mode (Secure)")
}

// copyCertificates has the switch fetch the files, for which HTTPS must be off. It
// returns the destinations the switch reported as copied.
func copyCertificates(ctx context.Context, session Session, scpSource, scpPassword, remoteDir, base string, chain bool) (copied []string, err error) {
	serverCmd := scpCopyCmd(scpSource, remoteDir, base+scpServerSuffix, scpServerDest)
	if _, err := session.RunSCPCopy(ctx, serverCmd, scpPassword); err != nil {
		return nil, err
	}
	copied = append(copied, scpServerDest)
	if chain {
		rootCmd := scpCopyCmd(scpSource, remoteDir, base+scpRootSuffix, scpRootDest)
		if _, err := session.RunSCPCopy(ctx, rootCmd, scpPassword); err != nil {
			return copied, err
		}
		copied = append(copied, scpRootDest)
	}
	return copied, nil
}
