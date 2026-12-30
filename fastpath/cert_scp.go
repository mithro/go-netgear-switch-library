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

	"github.com/mithro/go-netgear-switch-library/model"
)

// The 4-or-5-step deploy_certificate_scp command vocabulary, mirroring
// Python's module-level constants (cli_write.py:106-111) EXACTLY.
const (
	scpServerDest     = "nvram:sslpem-server"
	scpRootDest       = "nvram:sslpem-root"
	scpServerSuffix   = "-server.pem"
	scpRootSuffix     = "-root.pem"
	scpWriteMemoryCmd = "write memory"
	scpHTTPSOffCmd    = "no ip http secure-server"
	scpHTTPSOnCmd     = "ip http secure-server"
)

// ScpSourceURL builds the scp:// source URL deploy_certificate_scp's copy
// commands address, mirroring Python scp_source_url (cli_write.py:127-128)
// EXACTLY -- including its central hazard: there is NO separating slash
// between scpSource and remoteDir (remoteDir is expected to already start
// with "/", an "ABSOLUTE staging path" per the pin's own docstring); only
// ONE slash is inserted, between remoteDir and filename. Reproducing this
// exact concatenation -- not "fixing" it with an extra slash -- is
// load-bearing: a Go port that added one would double a leading slash
// whenever a caller's remoteDir already starts with "/", diverging from
// the pin.
func ScpSourceURL(scpSource, remoteDir, filename string) string {
	return fmt.Sprintf("scp://%s%s/%s", scpSource, remoteDir, filename)
}

// scpCopyCmd builds one `copy scp://... <dest>` command, mirroring Python
// _copy_cmd (cli_write.py:130-131).
func scpCopyCmd(scpSource, remoteDir, filename, dest string) string {
	return fmt.Sprintf("copy %s %s", ScpSourceURL(scpSource, remoteDir, filename), dest)
}

// DeployCertificateSCP deploys an SSL server certificate (and optionally
// its CA chain) to m over an interactive `copy scp://...`, mirroring Python
// deploy_certificate_scp (cli_write.py:133-141, dossier §4.10) EXACTLY for
// the command sequence and session-method routing:
//
//  1. `no ip http secure-server` via session.Run. What a switch prints for
//     this command and step 4 has not been captured, so the output is not
//     taken as a rejection; "show ip http" is read instead.
//  2. `copy scp://<scpSource><remoteDir>/<base>-server.pem
//     nvram:sslpem-server` via session.RunSCPCopy(cmd, scpPassword) --
//     interactive (TOFU/password/overwrite-confirm), success/failure
//     detected by ShellDriver's own SCP sentinels (session.go).
//  3. IF chain: the same for `<base>-root.pem` -> `nvram:sslpem-root`.
//  4. `ip http secure-server` (re-enable; loads the new cert, no reboot),
//     then "show ip http" must report HTTPS on.
//  5. `write memory` via session.RunWriteMemory, with prestuff resolved
//     from m's ScpCertProfile.WritememStuff (spec.go) -- see the file doc
//     comment above for why this Go port resolves that itself.
//
// Gated FIRST, before any session I/O, by ScpProfile(m): a model with no
// CLI backend, OR a CLI model with no known copy-scp SSL-certificate
// deploy profile (today, ONLY gsm7228ps) returns an error wrapping
// model.ErrUnsupportedCapability, quoting the mechanism-difference
// justification (spec.go's ScpProfile).
//
// Once the certificate is copied, HTTPS is on and saved as on, even if it was off
// before: step 4 is what loads the certificate, and Python does the same. If the
// copy fails, HTTPS is left as it was: a service that was off stays off, and one
// that was on is turned back on, which Python does not do. If turning it on
// fails, or cannot be confirmed, the error is an *HTTPSOffError.
//
// "show ip http" has been captured on the GSM7252PS and M4300-24X only. If
// another model answers it differently, the first read fails and nothing is
// changed.
//
// NOT gated by force at all (mirrors the pin: "no ProtectedPortError path
// in this function"). NOT independently verified after write -- the pin's
// own module docstring calls this "MOCK-TESTED end-to-end, but NOT
// live-verified"; whether the copy worked is entirely RunSCPCopy's own
// job (dossier §6 point 7).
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
	wasOn, _, err := httpsEnabled(ctx, session, m)
	if err != nil {
		return fmt.Errorf("%w, because whether HTTPS is on could not be read: %w", ErrNothingChanged, err)
	}
	copied, copyErr := copyCertificates(ctx, session, scpSource, scpPassword, remoteDir, base, chain)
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
	_, err = session.RunWriteMemory(ctx, scpWriteMemoryCmd, profile.WritememStuff)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrCliCommandRejected), errors.Is(err, ErrNotSent):
		return fmt.Errorf("HTTPS is on; %s: %w", notSaved(copied), err)
	}
	return fmt.Errorf("HTTPS is on; %s; whether the running configuration was saved is NOT KNOWN: %w", copiedFiles(copied), err)
}

// ErrNothingChanged is in the error of a write that stopped before it sent the
// switch anything that changes it.
var ErrNothingChanged = errors.New("nothing was copied or changed")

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

// checkSCPSource checks the user@host part of the copy command.
func checkSCPSource(source string) error {
	if source != "" {
		source = "scp://" + source // so that a password in it is not shown
	}
	return checkWord("SCP source", source)
}

// checkSCPDirectory checks the directory part, which may be empty.
func checkSCPDirectory(dir string) error {
	if dir == "" {
		return nil
	}
	return checkWord("SCP directory", dir)
}

// HTTPSOffError reports that a certificate deployment left, or may have left,
// the switch's HTTPS service switched off.
type HTTPSOffError struct {
	Cause   error // how far the deployment got
	Restore error // why HTTPS is not known to be on
}

func (e *HTTPSOffError) Error() string {
	// Only a read that says so shows that it is off.
	var readOff *model.WriteVerificationError
	if errors.As(e.Restore, &readOff) {
		return fmt.Sprintf("%v; the switch's HTTPS service was left OFF: turning it on with %q failed: %v",
			e.Cause, scpHTTPSOnCmd, e.Restore)
	}
	return fmt.Sprintf("%v; whether the switch's HTTPS service is on is UNKNOWN: it has to be off for the copy, and turning it on with %q could not be confirmed: %v",
		e.Cause, scpHTTPSOnCmd, e.Restore)
}

func (e *HTTPSOffError) Unwrap() []error { return []error{e.Cause, e.Restore} }

// enableHTTPSTimeout limits EnableHTTPS. It is checked between commands, so a
// command that the switch does not answer can take it past the limit.
const enableHTTPSTimeout = 30 * time.Second

// EnableHTTPS turns m's HTTPS service on and checks that it is. It is what
// repairs an interrupted deployment, so it goes ahead even if ctx is cancelled.
func EnableHTTPS(ctx context.Context, session Session, m *model.SwitchModel) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), enableHTTPSTimeout)
	defer cancel()
	said, err := session.Run(ctx, scpHTTPSOnCmd)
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

// copyCertificates turns HTTPS off and has the switch fetch the files. It
// returns the destinations the switch reported as copied.
func copyCertificates(ctx context.Context, session Session, scpSource, scpPassword, remoteDir, base string, chain bool) (copied []string, err error) {
	if _, err := session.Run(ctx, scpHTTPSOffCmd); err != nil {
		return nil, err
	}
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
