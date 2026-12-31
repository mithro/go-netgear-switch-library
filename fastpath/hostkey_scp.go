package fastpath

// hostkey_scp.go has the switch fetch an SSH host key of the user's own from an SCP server.
// Python has no counterpart.

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/cli"
	"github.com/mithro/go-netgear-switch-library/internal/hostkey"
	"github.com/mithro/go-netgear-switch-library/model"
)

// scpHostKeyDest is where the copy command puts an RSA key for SSH version 2. The manuals
// also have nvram:sshkey-rsa1, for version 1, and nvram:sshkey-dsa, which neither this
// library nor a current OpenSSH uses.
//
// FROM THE MANUALS, no switch's answer was recorded: see CliModelSpec.ServiceWriteSource.
const scpHostKeyDest = "nvram:sshkey-rsa2"

// The most characters that the manual for the M4300 allows in the path and in the name of
// the file. ASSUMED: that the first does not include the second.
const maxSCPPath, maxSCPFileName = 160, 31

const lookAtKey = `"ssh-host-key"`

// UploadSSHHostKeySCP makes the switch fetch the host key that key describes, for SSH
// version 2, from an SCP server. It works on gsm7252ps, m4300-24x and m4300-16x; gsm7228ps
// gives an error wrapping [model.ErrUnsupportedCapability], and so does a session over SSH.
//
// FROM THE MANUALS, never recorded on a switch: the command, "copy scp://...
// nvram:sshkey-rsa2". That SSH must be off, without open sessions, and that the file is PEM
// is in the user manual of the M4300 only, and is applied to all three. That PEM means
// PKCS#1 is inferred, see KEYS-1 in docs/hardware-findings.md.
//
// The copy of the key in key is checked first; it is never sent. If it does not pass, the
// error wraps [model.ErrConfig].
//
// Without force the error wraps [model.ErrLockOut], and nothing is changed,
//
//   - if the switch has an RSA key, or does not say: it would be replaced, and cannot be
//     brought back;
//   - if SSH is on. With force it is turned off for the copy, and on again afterwards;
//   - if the caller accepts only certain host keys and the new one is not among them, see
//     [WithHostKeyCheck];
//   - if the ports belong to more than one unit. NETGEAR warns of generating keys on a
//     stack; whether that goes for copying one is not known.
//
// With force too, the error wraps [ErrNothingChanged] if SSH sessions are open, or a key is
// being generated. The SSH server is then put back as it was.
//
// The command is sent once. If the switch says that the copy failed, SSH is put back as it
// was. So it is if the switch answers in words that are not known, but whether it copied the
// key is NOT KNOWN then. If its prompt does not come back, the outcome is NOT KNOWN too, and
// SSH stays off, since the switch may still be at work on the key.
//
// SSH is turned on over a new connection if the old one breaks. The error wraps
// [ErrNothingChanged] only if SSH was never touched or was seen to be on again. That SSH is
// off is never saved: a restart brings back the saved state.
//
// No error means that the switch reported a completed copy. That it uses the key shows only
// a connection to its SSH server; Switch.UploadSSHHostKeySCP of the root package makes one.
func (w *Writer) UploadSSHHostKeySCP(ctx context.Context, key model.SCPHostKey, force bool) (model.SSHHostKeyResult, error) {
	var none model.SSHHostKeyResult
	fingerprint, fileChecked, err := w.checkHostKeyUpload(key)
	if err != nil {
		return none, err
	}
	var units []int
	if !force {
		if units, err = w.reader.units(ctx); err != nil {
			return none, fmt.Errorf("%w: whether this is a stack could not be read; pass force=true to go on without that: %w", ErrNothingChanged, err)
		}
	}
	before, err := w.reader.hostKeys(ctx)
	if err != nil {
		return none, fmt.Errorf("%w, because the state of the host keys could not be read: %w", ErrNothingChanged, err)
	}
	if !before.SSHEnabled {
		if err := w.quietForHostKeys(before); err != nil {
			return none, err
		}
	}
	if risks := w.hostKeyUploadRisks(fingerprint, before, units); !force && len(risks) > 0 {
		return none, fmt.Errorf("copying a host key was refused: %s. Nothing was changed; pass force=true to do it anyway: %w", strings.Join(risks, "; "), model.ErrLockOut)
	}

	ending, cancel := afterCopy(ctx) // ctx must not leave the user without SSH or an answer
	defer cancel()
	ready := before
	if before.SSHEnabled {
		if _, err := w.SetService(ctx, model.ServiceSSH, false, true); errors.Is(err, ErrNothingChanged) {
			return none, err
		} else if err != nil {
			why := "SSH could not be turned off"
			var unknown unknownServiceError
			if errors.As(err, &unknown) { // putSSHBack finds out, so its text does not belong here
				why, err = "it was not seen that SSH was off", unknown.err
				if unknown.said != "" {
					why = fmt.Sprintf("the switch answered %q when SSH was to be turned off, and %s", unknown.said, why)
				}
			}
			return none, w.putSSHBack(ending, before, true, fmt.Errorf("no key was copied, because %s: %w", why, err))
		}
		if ready, err = w.readyForHostKeys(ctx); err != nil {
			return none, w.putSSHBack(ending, before, true, fmt.Errorf("no key was copied: %w", sinceChanged{err}))
		}
	}

	dir, name := path.Split(key.File)
	command := scpCopyCmd(key.Source, strings.TrimSuffix(dir, "/"), name, scpHostKeyDest)
	_, err = w.session.RunSCPCopy(ctx, command, key.Password)
	var known copyRefusedError
	switch {
	case notSent(err):
		return none, w.putSSHBack(ending, before, true, fmt.Errorf("no key was copied: %w", err))
	case errors.As(err, &known):
		return none, w.putSSHBack(ending, before, false, fmt.Errorf("the switch presumably has the host keys it had, but look before you send the key again: %w; %s", err, lookAfterCopy(fingerprint)))
	case refused(err):
		return none, w.putSSHBack(ending, before, false, fmt.Errorf("the switch answered in words that this library does not know, so whether it copied the key is NOT KNOWN; do not send it again: %w; %s", err, lookAfterCopy(fingerprint)))
	case err != nil:
		return none, fmt.Errorf("the outcome of the copy is NOT KNOWN; do not send it again: %w; %s, and compare what %s shows then with %s. %s", err, whatNow(ready), lookAtKey, fingerprint, sshNotSaved)
	}

	const copied = "the switch reported that it has copied the key, so do not copy it again"
	if before.SSHEnabled {
		if err := w.sshOnAgain(ending); err != nil {
			return none, fmt.Errorf("%s, but SSH was turned off for the copy and could not be seen to be on again: %w; keep telnet on, turn SSH on with %s, and compare what %s shows with %s. %s",
				copied, err, turnSSHOn, lookAtKey, fingerprint, sshNotSaved)
		}
	}
	after, err := w.keysAfterCopy(ending)
	if err != nil {
		// It said that it did, so also after a wrong answer now there is no doubt about that.
		return none, model.NotReadBack("the SSH host key", fmt.Errorf("%s; look with %s, and compare what %s shows with %s: %w", copied, lookAtKeys, lookAtKey, fingerprint, sinceChanged{err}))
	}
	if after.Present != nil && !slices.Contains(after.Present, model.SSHKeyRSA) {
		return none, &model.WriteVerificationError{
			Msg:    fmt.Sprintf("%s, but it names no RSA host key; %s", copied, whatNow(after)),
			Before: keyNames(before.Present), After: keyNames(after.Present),
		}
	}
	return model.SSHHostKeyResult{
		Before: before.SSHHostKeyStatus, After: after.SSHHostKeyStatus, Changed: true, SHA256: fingerprint,
		Warnings: w.uploadedKeyWarnings(fingerprint, fileChecked, ready, after),
	}, nil
}

// checkHostKeyUpload refuses what cannot work, without asking the switch.
func (w *Writer) checkHostKeyUpload(key model.SCPHostKey) (fingerprint string, fileChecked bool, err error) {
	if err := w.checkHostKeyWrite(model.SSHKeyRSA); err != nil {
		return "", false, err
	}
	if fingerprint, fileChecked, err = hostkey.Check(key); err != nil {
		return "", false, err
	}
	if err := checkSCPSource(key.Source); err != nil {
		return "", false, err
	}
	if url := "scp://" + key.Source; HideSCPPassword(url) != url {
		return "", false, errCliArgument("the SCP source must not contain a password; nothing was sent")
	}
	if err := checkWord("SCP file", key.File); err != nil {
		return "", false, err
	}
	dir, name := path.Split(key.File)
	if !strings.HasPrefix(dir, "/") || name == "" {
		return "", false, errCliArgument("the SCP file %q must be the absolute path of a file; nothing was sent", key.File)
	}
	if len(dir) > maxSCPPath || len(name) > maxSCPFileName {
		return "", false, errCliArgument("the SCP file %q is too long: by NETGEAR's manual the path may have %d characters and the name of the file %d; nothing was sent",
			key.File, maxSCPPath, maxSCPFileName)
	}
	return fingerprint, fileChecked, checkLogin("SCP password", key.Password)
}

func (w *Writer) hostKeyUploadRisks(fingerprint string, before hostKeyPage, units []int) (risks []string) {
	if slices.Contains(before.Present, model.SSHKeyRSA) {
		risks = append(risks, "the switch has an RSA host key, which would be REPLACED and cannot be brought back, and every known_hosts file and pin with it stops fitting")
	}
	if before.Present == nil {
		risks = append(risks, "the switch does not say whether it has a host key, and an RSA key would be REPLACED")
	}
	if before.SSHEnabled {
		risks = append(risks, "SSH is on; it would be turned off for the copy and on again afterwards, and if the switch cannot use the new key, nobody gets in over SSH")
	}
	if w.hostKeyCheck != nil {
		if why := w.hostKeyCheck(fingerprint); why != "" {
			risks = append(risks, why)
		}
	}
	if len(units) > 1 {
		risks = append(risks, fmt.Sprintf(stackRisk, len(units))+" (that is said of generating a key; whether it goes for copying one is not known)")
	}
	return risks
}

// sshNotSaved goes with every error after which SSH may be off.
const sshNotSaved = "That SSH is off is not saved: a restart brings back the saved state, and save-config would save SSH as off"

func lookAfterCopy(fingerprint string) string {
	return fmt.Sprintf("look with %s, and with SSH on with %s: %s is the key that was to be copied", lookAtKeys, lookAtKey, fingerprint)
}

// sinceChanged is an error that wraps [ErrNothingChanged], from a step that comes after a
// change. It neither wraps that nor says it, nor does it wrap [ErrNotSent], but all else.
type sinceChanged struct{ err error }

func (e sinceChanged) Error() string {
	text := strings.TrimPrefix(e.err.Error(), ErrNothingChanged.Error())
	return strings.TrimPrefix(strings.TrimPrefix(text, ", because "), ": ")
}

func (e sinceChanged) Is(target error) bool {
	return target != ErrNothingChanged && target != ErrNotSent && errors.Is(e.err, target)
}

func (e sinceChanged) As(target any) bool { return errors.As(e.err, target) }

// hurriedEnd is how long an upload may go on once [cli.Hurry] is closed, when it has to put
// SSH back. A command under way then can take cancelChange more. The MCP server allows 75 s.
var hurriedEnd = 50 * time.Second

// afterCopy returns the context for the end of an upload, which goes on when ctx has ended.
func afterCopy(ctx context.Context) (context.Context, context.CancelFunc) {
	hurry := cli.Hurry(ctx)
	ending, cancel := context.WithCancel(context.WithoutCancel(ctx))
	if hurry == nil {
		return ending, cancel
	}
	go func() {
		select {
		case <-ending.Done():
			return
		case <-hurry:
		}
		select {
		case <-ending.Done():
		case <-time.After(hurriedEnd):
			cancel()
		}
	}()
	return ending, cancel
}

// putSSHBack turns SSH on again if it was on before, and adds to cause how that went.
// nothing is whether the switch then is as it was; the error says so only if that was seen.
//
// ctx, here and in the next two, is that of afterCopy.
func (w *Writer) putSSHBack(ctx context.Context, before hostKeyPage, nothing bool, cause error) error {
	now := "is off"
	if before.SSHEnabled {
		cause = cli.Without(cause, ErrNotSent) // turning SSH off was sent
		if err := w.sshOnAgain(ctx); err != nil {
			return fmt.Errorf("%w; SSH was to be off for the copy and could not be seen to be on again: %w; keep telnet on, and turn SSH on with %s. %s", cause, err, turnSSHOn, sshNotSaved)
		}
		now = "is on"
	}
	if nothing {
		return fmt.Errorf("%w: %w; SSH %s, as it was before", ErrNothingChanged, cause, now)
	}
	return fmt.Errorf("%w; SSH %s, as it was before", cause, now)
}

// sshOnAgain turns SSH on, over a new session if the old one fails. Turning it on twice
// does no harm.
func (w *Writer) sshOnAgain(ctx context.Context) error {
	try := func() error {
		ctx, cancel := context.WithTimeout(ctx, enableHTTPSTimeout)
		defer cancel()
		_, err := w.SetService(ctx, model.ServiceSSH, true, true)
		return err
	}
	err := try()
	if (errors.Is(err, ErrCliTransport) || errors.Is(err, ErrCliWrongAnswer)) && renewSession(w.session, err) {
		err = try()
	}
	if err != nil {
		return sinceChanged{err}
	}
	return nil
}

// keysAfterCopy reads the state, over a new session if the old one fails: everything that
// changes something was answered.
func (w *Writer) keysAfterCopy(ctx context.Context) (hostKeyPage, error) {
	ctx, cancel := context.WithTimeout(ctx, enableHTTPSTimeout)
	defer cancel()
	page, err := w.reader.hostKeys(ctx)
	if errors.Is(err, ErrCliTransport) && renewSession(w.session, err) {
		page, err = w.reader.hostKeys(ctx)
	}
	return page, err
}

func (w *Writer) uploadedKeyWarnings(fingerprint string, fileChecked bool, ready, after hostKeyPage) []string {
	var out []string
	if !after.SSHEnabled {
		out = append(out, fmt.Sprintf("SSH is off, so nothing shows yet whether the switch can use the key; turn SSH on with %s, compare what %s shows with %s, "+
			"and keep telnet on until a login over SSH has worked", turnSSHOn, lookAtKey, fingerprint))
	}
	out = append(out, "the switch is now to be known by "+fingerprint+"; an older RSA key in known_hosts, in --ssh-host-key-sha256 or in the inventory no longer fits")
	if !fileChecked {
		out = append(out, `only the public key was checked: whether the file is PEM ("BEGIN RSA PRIVATE KEY") without a passphrase is not known. That the switch wants this form is inferred from the guide of a related switch`)
	}
	if ready.sessions == nil {
		out = append(out, "the switch does not say whether SSH sessions were open during the copy, and there should have been none; "+w.sshOffRule())
	}
	if after.Present == nil {
		out = append(out, fmt.Sprintf("the switch shows %q without a word, so it does not confirm that it has the key", hostKeysLabel))
	}
	return append(out, "the key went to the switch's NVRAM, so it should outlast a restart without saving the configuration, but nobody has tried that")
}
