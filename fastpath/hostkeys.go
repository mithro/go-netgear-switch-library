package fastpath

// hostkeys.go shows, generates and deletes the switch's own SSH host keys. Python has no
// counterpart.

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

const (
	sshSessionsLabel = "SSH Sessions Currently Active"
	generatingLabel  = "Key Generation In Progress"
)

// How long to wait for a new key, and between two looks. ASSUMED: nobody has recorded
// how long a switch takes.
const (
	hostKeyWait     = 2 * time.Minute
	hostKeyInterval = 2 * time.Second
)

// hostKeyCmd is the command that generates, or deletes, the key of type t. It belongs in
// global configuration mode.
//
// FROM THE MANUAL, no switch's answer was recorded: see CliModelSpec.ServiceWriteSource,
// whose two manuals have these commands as well.
func hostKeyCmd(t model.SSHKeyType, generate bool) string {
	if generate {
		return "crypto key generate " + string(t)
	}
	return "no crypto key generate " + string(t)
}

// CheckHostKeyWrites returns nil if [Writer.GenerateSSHHostKey] and
// [Writer.DeleteSSHHostKey] work on m. Otherwise the error wraps
// [model.ErrUnsupportedCapability] and says why.
func CheckHostKeyWrites(m *model.SwitchModel) error {
	spec, err := CLISpec(m)
	if err != nil {
		return err
	}
	if spec.ServiceWriteSource == "" {
		return fmt.Errorf("model %q: no SSH server is known on this model, and no manual describes its command line: %w",
			m.Key, model.ErrUnsupportedCapability)
	}
	return nil
}

// GetSSHHostKeyStatus returns the types of host key that "show ip ssh" names.
//
// The lines "Keys Present" and "Key Generation In Progress" are FROM THE MANUAL. The web
// pages show the first one with the words that are read here. That it is left blank when
// there is no key was reported from an M4100. Without the first line, or with another
// word, the result is an error wrapping [ErrCliCommandRejected] or [ErrCliWrongAnswer].
func (r *Reader) GetSSHHostKeyStatus(ctx context.Context) (model.SSHHostKeyStatus, error) {
	status, _, err := r.hostKeys(ctx)
	return status, err
}

// hostKeys also returns the number of SSH sessions, or 0 if the switch does not say it.
func (r *Reader) hostKeys(ctx context.Context) (status model.SSHHostKeyStatus, sessions int, err error) {
	var none model.SSHHostKeyStatus
	if err := CheckHostKeyWrites(r.model); err != nil {
		return none, 0, err
	}
	text, err := r.show(ctx, r.spec.SSHServiceCmd, hasLabel("Administrative Mode"))
	if err != nil {
		return none, 0, err
	}
	if status.SSHEnabled, _, err = serviceState(text, "Administrative Mode"); err != nil {
		return none, 0, err
	}
	fields := map[string]string{} // the manuals differ in the case of "in"
	for label, value := range serviceFields(text) {
		fields[strings.ToLower(label)] = value
	}
	types := func(label string) ([]model.SSHKeyType, error) {
		word, said := fields[strings.ToLower(label)]
		if !said {
			return nil, nil
		}
		if word == "" {
			return []model.SSHKeyType{}, nil
		}
		out, ok := model.ParseSSHKeyTypes(word)
		if !ok {
			return nil, errCliCommand("the switch says %q for %q, which this library does not know", truncateWords(word, 200), label)
		}
		return out, nil
	}
	if status.Present, err = types(hostKeysLabel); err != nil {
		return none, 0, err
	}
	if status.Present == nil {
		return none, 0, errCliCommand("the switch does not say whether it has SSH host keys: there is no %q in what %q shows", hostKeysLabel, r.spec.SSHServiceCmd)
	}
	if status.Generating, err = types(generatingLabel); err != nil {
		return none, 0, err
	}
	if said := fields[strings.ToLower(sshSessionsLabel)]; said != "" {
		if sessions, err = strconv.Atoi(said); err != nil {
			return none, 0, errCliCommand("the switch says %q for %q, which is no number", truncateWords(said, 200), sshSessionsLabel)
		}
	}
	return status, sessions, nil
}

// units returns the numbers of the stack's units, from the names of the ports.
func (r *Reader) units(ctx context.Context) ([]int, error) {
	text, err := r.show(ctx, r.spec.PortStatusCmd, isPortTable)
	if err != nil {
		return nil, err
	}
	var out []int
	for _, cells := range iterTableRows(text, "") {
		if len(cells) <= portIntf {
			continue
		}
		unit, _, isPort := strings.Cut(strings.TrimSpace(cells[portIntf]), "/")
		n, err := strconv.Atoi(unit)
		if isPort && err == nil && n > 0 && !slices.Contains(out, n) { // 0 is no unit
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, errCliCommand("%q names no port of a unit", r.spec.PortStatusCmd)
	}
	slices.Sort(out)
	return out, nil
}

// readyForHostKeys reads the state and refuses to go on if SSH is on or in use, or if a
// key is being made.
func (w *Writer) readyForHostKeys(ctx context.Context, t model.SSHKeyType) (model.SSHHostKeyStatus, error) {
	var none model.SSHHostKeyStatus
	if err := t.Check(); err != nil {
		return none, err
	}
	if err := CheckHostKeyWrites(w.model); err != nil {
		return none, err
	}
	if CarriedBy(w.session) == model.BackendSSH {
		return none, fmt.Errorf("model %q: SSH must be off while a host key is generated or deleted, so it cannot be done over SSH; use telnet: %w",
			w.model.Key, model.ErrUnsupportedCapability)
	}
	status, sessions, err := w.reader.hostKeys(ctx)
	switch {
	case err != nil:
		return none, fmt.Errorf("%w, because the state of the host keys could not be read: %w", ErrNothingChanged, err)
	case status.SSHEnabled:
		return none, fmt.Errorf("%w: SSH is on, and NETGEAR's manual for the M4300 says that it must be off; turn it off first (set-service ssh off)", ErrNothingChanged)
	case sessions > 0:
		return none, fmt.Errorf("%w: %d SSH sessions are still open, and NETGEAR's manual for the M4300 says that there may be none", ErrNothingChanged, sessions)
	case len(status.Generating) > 0:
		return none, fmt.Errorf("%w: the switch is already generating a host key (%s)", ErrNothingChanged, keyNames(status.Generating))
	}
	return status, nil
}

// sendHostKeyCmd sends the command once, in configuration mode. sent is false if the
// switch never got it.
func (w *Writer) sendHostKeyCmd(ctx context.Context, command string) (said string, sent bool, err error) {
	if err := run(ctx, w.session, w.spec.ConfigureCmd); err != nil {
		return "", false, err
	}
	defer func() { _, _ = w.session.Run(context.WithoutCancel(ctx), w.spec.ExitCmd) }() // as inMode does
	said, err = w.session.Run(ctx, command)
	return strings.TrimSpace(said), !notSent(err), err
}

// GenerateSSHHostKey makes the switch generate a host key of type t, and waits until
// "show ip ssh" names it, for 2 minutes at most. It works on gsm7252ps, m4300-24x and
// m4300-16x; gsm7228ps gives an error wrapping [model.ErrUnsupportedCapability].
//
// FROM THE MANUAL, never recorded on a switch: the command. That SSH must be off, without
// open sessions, is in the user manual of the M4300 only, and is applied to all three. So
// a session over SSH gives an error wrapping [model.ErrUnsupportedCapability], and SSH
// that is on one wrapping [ErrNothingChanged], with or without force.
//
// A key of that type that is there already is another [ErrNothingChanged]: the switch
// would replace it, but nothing it shows could prove that. Use [Writer.DeleteSSHHostKey]
// first.
//
// Without force, a switch whose ports belong to more than one unit gives an error
// wrapping [model.ErrLockOut]. NETGEAR's notes for the M4300 firmware 12.0.19.24 say that
// before it, generating host keys on a stack could make the switch unreachable.
//
// The command is sent once, and a question from the switch is not answered. If it cannot
// be seen what became of it, the error says that the outcome is NOT KNOWN.
func (w *Writer) GenerateSSHHostKey(ctx context.Context, t model.SSHKeyType, force bool) (model.SSHHostKeyResult, error) {
	var none model.SSHHostKeyResult
	before, err := w.readyForHostKeys(ctx, t)
	if err != nil {
		return none, err
	}
	if slices.Contains(before.Present, t) {
		return none, fmt.Errorf("%w: the switch has a host key of the type %s already; to replace it, delete it first (delete-ssh-host-key %[2]s --force) and then generate one", ErrNothingChanged, t)
	}
	if !force {
		units, err := w.reader.units(ctx)
		if err != nil {
			return none, fmt.Errorf("%w: whether this is a stack could not be read; pass force=true to go on without that: %w", ErrNothingChanged, err)
		}
		if len(units) > 1 {
			return none, fmt.Errorf("generating a host key was refused: this is a stack of %d units, and NETGEAR says that before the M4300 firmware 12.0.19.24 "+
				"this could make a stack unstable and the switch unreachable. Nothing was changed; pass force=true to do it anyway: %w", len(units), model.ErrLockOut)
		}
	}

	command := hostKeyCmd(t, true)
	said, sent, err := w.sendHostKeyCmd(ctx, command)
	if !sent {
		return none, fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	if err != nil {
		return none, unknownHostKey(command, "", err)
	}
	after, err := w.awaitHostKey(ctx, t, said)
	if err != nil {
		return none, err
	}
	return model.SSHHostKeyResult{Before: before, After: after, Changed: true, Warnings: w.generatedWarnings(t)}, nil
}

// awaitHostKey reads the state until a key of type t is there and none is being made. An
// answer to the command is an error in any case: it may be a refusal.
func (w *Writer) awaitHostKey(ctx context.Context, t model.SSHKeyType, said string) (model.SSHHostKeyStatus, error) {
	var none model.SSHHostKeyStatus
	command := hostKeyCmd(t, true)
	for deadline := w.clock().Add(hostKeyWait); ; {
		status, _, err := w.reader.hostKeys(ctx)
		if err != nil {
			return none, unknownHostKey(command, said, err)
		}
		busy, there := len(status.Generating) > 0, slices.Contains(status.Present, t)
		switch {
		case said != "" && !busy:
			return none, errAnswer(said, "%q: %s; the switch now has these host keys: %s", command, said, keyNames(status.Present))
		case there && !busy:
			return status, nil
		case !w.clock().Before(deadline) && busy:
			return none, unknownHostKey(command, said, fmt.Errorf("the switch was still generating a key after %s", hostKeyWait))
		case !w.clock().Before(deadline):
			return none, &model.WriteVerificationError{
				Msg: fmt.Sprintf("%q was sent, but after %s the switch names no host key of that type", command, hostKeyWait), Before: "none", After: keyNames(status.Present),
			}
		}
		if err := w.sleep(ctx, hostKeyInterval); err != nil {
			return none, unknownHostKey(command, said, err)
		}
	}
}

// DeleteSSHHostKey deletes the switch's host key of type t. If there is none, it sends
// nothing. The models, and what is refused with or without force, are those of
// [Writer.GenerateSSHHostKey], except that a stack makes no difference. That SSH must be
// off to delete a key is a rule of this library: no manual says it.
//
// It always needs force, and otherwise gives an error wrapping [model.ErrLockOut]. The key
// cannot be brought back, so everybody who knows the switch by it has to accept a new one,
// and without a key nobody can log in over SSH.
func (w *Writer) DeleteSSHHostKey(ctx context.Context, t model.SSHKeyType, force bool) (model.SSHHostKeyResult, error) {
	var none model.SSHHostKeyResult
	before, err := w.readyForHostKeys(ctx, t)
	if err != nil {
		return none, err
	}
	if !slices.Contains(before.Present, t) {
		return model.SSHHostKeyResult{Before: before, After: before, Warnings: []string{}}, nil
	}
	if !force {
		return none, fmt.Errorf("deleting the host key was refused: it cannot be brought back, every known_hosts file and pin with it stops fitting, "+
			"and without any key nobody can log in over SSH. Nothing was changed; pass force=true to do it anyway: %w", model.ErrLockOut)
	}
	command := hostKeyCmd(t, false)
	said, sent, err := w.sendHostKeyCmd(ctx, command)
	if !sent {
		return none, fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	if err != nil {
		return none, unknownHostKey(command, "", err)
	}
	after, _, err := w.reader.hostKeys(ctx)
	if err != nil {
		return none, unknownHostKey(command, said, err)
	}
	if said != "" {
		return none, errAnswer(said, "%q: %s; the switch now has these host keys: %s", command, said, keyNames(after.Present))
	}
	if slices.Contains(after.Present, t) {
		return none, &model.WriteVerificationError{
			Msg: fmt.Sprintf("%q was sent, but the switch still names a host key of that type", command), Before: keyNames(before.Present), After: keyNames(after.Present),
		}
	}
	left := fmt.Sprintf("the switch still has a host key of the type %s", keyNames(after.Present))
	if len(after.Present) == 0 {
		left = "the switch has no host key now, so nobody can log in over SSH, even when it is turned on; generate one (generate-ssh-host-key rsa)"
	}
	return model.SSHHostKeyResult{Before: before, After: after, Changed: true, Warnings: append([]string{left}, w.hostKeyWarnings()...)}, nil
}

// unknownHostKey is the error of a command that was sent and whose effect was not seen.
func unknownHostKey(command, said string, err error) error {
	answer := ""
	if said != "" {
		answer = fmt.Sprintf(" and answered with %q", said)
	}
	return fmt.Errorf("%q was sent%s, but the outcome is NOT KNOWN; do not send it again, look first (ssh-host-key-status): %w", command, answer, err)
}

func (w *Writer) generatedWarnings(t model.SSHKeyType) []string {
	out := []string{
		"SSH is off, so the switch cannot be reached over it until it is turned on (set-service ssh on)",
		"the switch does not show the new key's fingerprint; with SSH on, ssh-host-key shows it, but nothing there proves that it comes from the switch, " +
			"so look over a network you trust, and only then put it into known_hosts and the inventory",
	}
	if t == model.SSHKeyRSA {
		out = append(out, "users report that such a key has only 1024 bits, the least that this library and OpenSSH accept today")
	} else {
		out = append(out, "neither this library nor a current OpenSSH logs in to a switch that has only a DSA key; it needs an RSA key too")
	}
	return append(out, w.hostKeyWarnings()...)
}

// hostKeyWarnings are those of both changes.
func (w *Writer) hostKeyWarnings() []string {
	var out []string
	if CarriedBy(w.session) == model.BackendTelnet {
		out = append(out, "this session goes over telnet, which sends the password unencrypted")
	}
	return append(out, "whether the change outlasts a restart without saving the configuration is not known: the manuals do not say")
}

func keyNames(types []model.SSHKeyType) string {
	if len(types) == 0 {
		return "none"
	}
	names := make([]string, len(types))
	for i, t := range types {
		names[i] = string(t)
	}
	return strings.Join(names, ", ")
}
