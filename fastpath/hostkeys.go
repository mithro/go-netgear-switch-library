package fastpath

// hostkeys.go shows, generates and deletes the switch's own SSH host keys. Python has no
// counterpart.

import (
	"context"
	"errors"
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

// deletedKeyLooks is how often to look whether a deleted key is gone. ASSUMED as well.
const deletedKeyLooks = 5

// What a person types next. SNMP is the default backend of these models, so it is named.
const (
	lookAtKeys = `"--backend telnet ssh-host-key-status"`
	turnSSHOn  = `"--backend telnet set-service ssh on"`
	makeRSAKey = `"--backend telnet generate-ssh-host-key rsa"`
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
// pages show the first one with the words that are read here. If it is there without a
// word, Present is nil: that this means no key was reported from an M4100 only. Without
// the line, or with another word, the result is an error wrapping
// [ErrCliCommandRejected] or [ErrCliWrongAnswer].
func (r *Reader) GetSSHHostKeyStatus(ctx context.Context) (model.SSHHostKeyStatus, error) {
	page, err := r.hostKeys(ctx)
	return page.SSHHostKeyStatus, err
}

// hostKeyPage is what "show ip ssh" says.
type hostKeyPage struct {
	model.SSHHostKeyStatus
	sessions *int // the open SSH sessions, or nil if the switch does not say
}

func (r *Reader) hostKeys(ctx context.Context) (hostKeyPage, error) {
	var none, page hostKeyPage
	if err := CheckHostKeyWrites(r.model); err != nil {
		return none, err
	}
	text, err := r.show(ctx, r.spec.SSHServiceCmd, hasLabel("Administrative Mode"))
	if err != nil {
		return none, err
	}
	if page.SSHEnabled, _, err = serviceState(text, "Administrative Mode"); err != nil {
		return none, err
	}
	present, said := sshField(text, hostKeysLabel)
	if !said {
		return none, errCliCommand("the switch does not say whether it has SSH host keys: there is no %q in what %q shows", hostKeysLabel, r.spec.SSHServiceCmd)
	}
	if page.Present, err = readKeyTypes(hostKeysLabel, present); err != nil {
		return none, err
	}
	generating, _ := sshField(text, generatingLabel)
	if page.Generating, err = readKeyTypes(generatingLabel, generating); err != nil {
		return none, err
	}
	if open, _ := sshField(text, sshSessionsLabel); open != "" {
		n, err := strconv.Atoi(open)
		if err != nil {
			return none, errCliCommand("the switch says %q for %q, which is no number", truncateWords(open, 200), sshSessionsLabel)
		}
		page.sessions = &n
	}
	return page, nil
}

// sshField returns what "show ip ssh" says after label, and whether it has the label. The
// manuals differ in the case of its letters.
func sshField(text, label string) (value string, said bool) {
	for l, v := range serviceFields(text) {
		if strings.EqualFold(l, label) {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// readKeyTypes returns nil if there is no word.
func readKeyTypes(label, word string) ([]model.SSHKeyType, error) {
	if word == "" {
		return nil, nil
	}
	types, ok := model.ParseSSHKeyTypes(word)
	if !ok {
		return nil, errCliCommand("the switch says %q for %q, which this library does not know", truncateWords(word, 200), label)
	}
	return types, nil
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

// checkHostKeyWrite refuses what cannot work, without asking the switch.
func (w *Writer) checkHostKeyWrite(t model.SSHKeyType) error {
	if err := t.Check(); err != nil {
		return err
	}
	if err := CheckHostKeyWrites(w.model); err != nil {
		return err
	}
	if CarriedBy(w.session) == model.BackendSSH {
		return fmt.Errorf("model %q: SSH must be off while a host key is generated or deleted, so it cannot be done over SSH; use telnet: %w",
			w.model.Key, model.ErrUnsupportedCapability)
	}
	return nil
}

// readyForHostKeys reads the state and refuses to go on if SSH is on or in use, or if a
// key is being made. Nothing may come between it and the command.
func (w *Writer) readyForHostKeys(ctx context.Context) (hostKeyPage, error) {
	page, err := w.reader.hostKeys(ctx)
	switch {
	case err != nil:
		return page, fmt.Errorf("%w, because the state of the host keys could not be read: %w", ErrNothingChanged, err)
	case page.SSHEnabled:
		return page, fmt.Errorf("%w: SSH is on, and it must be off; %s. Turn it off first (\"--backend telnet set-service ssh off\")", ErrNothingChanged, w.sshOffRule())
	case page.sessions != nil && *page.sessions > 0:
		return page, fmt.Errorf("%w: %d SSH sessions are still open, and there may be none; %s", ErrNothingChanged, *page.sessions, w.sshOffRule())
	case len(page.Generating) > 0:
		return page, fmt.Errorf("%w: the switch is already generating a host key (%s)", ErrNothingChanged, keyNames(page.Generating))
	}
	return page, nil
}

// sshOffRule says where the rule comes from that SSH must be off.
func (w *Writer) sshOffRule() string {
	rule := "NETGEAR's manual for the M4300 says so"
	if w.model.Key == "gsm7252ps" {
		rule += ", and it is assumed for this model"
	}
	return rule
}

// sendHostKeyCmd sends the command once, in configuration mode. sent is false if the
// switch never got it.
//
// If no prompt comes after it, the switch may be waiting for the answer to a question.
// [ShellDriver] then sends nothing more, not even the command that leaves the mode.
func (w *Writer) sendHostKeyCmd(ctx context.Context, command string) (said string, sent bool, err error) {
	if err := run(ctx, w.session, w.spec.ConfigureCmd); err != nil {
		return "", false, err
	}
	defer func() {
		// After an answer no question is open, so a new session answers none.
		if left := leaveMode(ctx, w.session, w.spec.ExitCmd, 1); left != nil && err == nil {
			renewSession(w.session, left)
		}
	}()
	said, err = w.session.Run(ctx, command)
	if err != nil && !notSent(err) && CarriedBy(w.session) != model.BackendTelnet {
		err = fmt.Errorf("%w. If the switch asked something, the question is still open on a serial console, where the next Enter could answer it", err)
	}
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
// Without force there is an error wrapping [model.ErrLockOut] in two cases:
//
//   - The switch does not say whether it has a key, so one could be replaced.
//   - The ports belong to more than one unit. NETGEAR's notes for the M4300 firmware
//     12.0.19.24 say that before it, generating host keys on a stack could make the
//     switch unreachable.
//
// The command is sent once, and a question from the switch is not answered. If it cannot
// be seen what became of it, the error says that the outcome is NOT KNOWN.
func (w *Writer) GenerateSSHHostKey(ctx context.Context, t model.SSHKeyType, force bool) (model.SSHHostKeyResult, error) {
	var none model.SSHHostKeyResult
	if err := w.checkHostKeyWrite(t); err != nil {
		return none, err
	}
	var units []int
	if !force {
		var err error
		if units, err = w.reader.units(ctx); err != nil {
			return none, fmt.Errorf("%w: whether this is a stack could not be read; pass force=true to go on without that: %w", ErrNothingChanged, err)
		}
	}
	before, err := w.readyForHostKeys(ctx)
	if err != nil {
		return none, err
	}
	if slices.Contains(before.Present, t) {
		return none, fmt.Errorf("%w: the switch has a host key of the type %s already; to replace it, delete it first (\"--backend telnet delete-ssh-host-key %[2]s --force\") and then generate one", ErrNothingChanged, t)
	}
	var risks []string
	if before.Present == nil {
		risks = append(risks, "the switch does not say whether it has a host key, and a key of the same type would be REPLACED")
	}
	if len(units) > 1 {
		risks = append(risks, fmt.Sprintf("this is a stack of %d units, and NETGEAR says that before the M4300 firmware 12.0.19.24 "+
			"this could make a stack unstable and the switch unreachable", len(units)))
	}
	if !force && len(risks) > 0 {
		return none, fmt.Errorf("generating a host key was refused: %s. Nothing was changed; pass force=true to do it anyway: %w", strings.Join(risks, "; "), model.ErrLockOut)
	}

	command := hostKeyCmd(t, true)
	said, sent, err := w.sendHostKeyCmd(ctx, command)
	if !sent {
		return none, fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	if err != nil {
		return none, unknownHostKey(command, "", before, err)
	}
	after, err := w.awaitHostKey(ctx, t, said, before)
	if err != nil {
		return none, err
	}
	return model.SSHHostKeyResult{
		Before: before.SSHHostKeyStatus, After: after.SSHHostKeyStatus, Changed: true, Warnings: append(w.changedWarnings(said, before, after), generatedWarnings(t, before)...),
	}, nil
}

// refusalLooks is how often to look at the state before an answer that looks like a refusal
// is taken for one: other switches also begin lines about progress with "%".
const refusalLooks = 2

// awaitHostKey reads the state until a key of type t is there and none is being made. Only
// what looks like a refusal ends the wait early, if the state agrees: any other answer may
// say that the work began.
func (w *Writer) awaitHostKey(ctx context.Context, t model.SSHKeyType, said string, before hostKeyPage) (hostKeyPage, error) {
	command, last := hostKeyCmd(t, true), before
	deadline := w.clock().Add(hostKeyWait)
	worked := false // whether a key was being made at any look: then nothing was refused
	for look := 1; ; look++ {
		page, err := w.reader.hostKeys(ctx)
		if err != nil {
			return page, unknownHostKey(command, said, last, err)
		}
		last = page
		busy, there := len(page.Generating) > 0, slices.Contains(page.Present, t)
		worked = worked || busy
		late := !w.clock().Before(deadline)
		switch {
		case there && !busy:
			return page, nil
		case !worked && look >= refusalLooks && rejectionRE.MatchString(said):
			return page, refusedHostKey(command, said, page)
		case late && busy:
			return page, unknownHostKey(command, said, page, fmt.Errorf("the switch was still generating a key after %s", hostKeyWait))
		case late && (said != "" || page.Generating == nil || page.Present == nil):
			return page, unknownHostKey(command, said, page, fmt.Errorf("after %s the switch names no host key of that type", hostKeyWait))
		case late:
			return page, &model.WriteVerificationError{
				Msg:    fmt.Sprintf("%q was sent, but after %s the switch names no host key of that type; %s", command, hostKeyWait, whatNow(page)),
				Before: keyNames(before.Present), After: keyNames(page.Present),
			}
		}
		if err := w.sleep(ctx, hostKeyInterval); err != nil {
			return page, unknownHostKey(command, said, page, err)
		}
	}
}

// DeleteSSHHostKey deletes the switch's host key of type t. If there is none, it sends
// nothing; if the switch does not say whether there is one, the error wraps
// [ErrNothingChanged]. The models, and what is refused with or without force, are those of
// [Writer.GenerateSSHHostKey], except that a stack makes no difference. That SSH must be
// off to delete a key is a rule of this library: no manual says it.
//
// It always needs force, and otherwise gives an error wrapping [model.ErrLockOut]. The key
// cannot be brought back, so everybody who knows the switch by it has to accept a new one,
// and without a key nobody can log in over SSH.
func (w *Writer) DeleteSSHHostKey(ctx context.Context, t model.SSHKeyType, force bool) (model.SSHHostKeyResult, error) {
	var none model.SSHHostKeyResult
	if err := w.checkHostKeyWrite(t); err != nil {
		return none, err
	}
	before, err := w.readyForHostKeys(ctx)
	if err != nil {
		return none, err
	}
	if before.Present == nil {
		return none, fmt.Errorf("%w: whether the switch has a host key is NOT KNOWN, as it shows %q without a word; that may mean that there is none", ErrNothingChanged, hostKeysLabel)
	}
	if !slices.Contains(before.Present, t) {
		return model.SSHHostKeyResult{Before: before.SSHHostKeyStatus, After: before.SSHHostKeyStatus, Warnings: []string{}}, nil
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
		return none, unknownHostKey(command, "", before, err)
	}
	after, err := w.awaitDeletion(ctx, t, said, before)
	if err != nil {
		return none, err
	}
	return model.SSHHostKeyResult{
		Before: before.SSHHostKeyStatus, After: after.SSHHostKeyStatus, Changed: true, Warnings: append(w.changedWarnings(said, before, after), saveWarning),
	}, nil
}

// awaitDeletion reads the state until the switch names its keys and t is not one of them.
// If it names nothing at all, that is no proof.
func (w *Writer) awaitDeletion(ctx context.Context, t model.SSHKeyType, said string, before hostKeyPage) (hostKeyPage, error) {
	command, last := hostKeyCmd(t, false), before
	for look := 1; ; look++ {
		page, err := w.reader.hostKeys(ctx)
		if err != nil {
			return page, unknownHostKey(command, said, last, err)
		}
		last = page
		switch {
		case page.Present != nil && !slices.Contains(page.Present, t):
			return page, nil
		case page.Present != nil && look >= refusalLooks && rejectionRE.MatchString(said):
			return page, refusedHostKey(command, said, page)
		case look < deletedKeyLooks:
		case page.Present == nil:
			return page, unknownHostKey(command, said, page, fmt.Errorf("the switch shows %q without a word, which may mean that it has no key now; "+
				"if that stays so, make one with %s, which needs --force then", hostKeysLabel, makeRSAKey))
		case said != "":
			return page, unknownHostKey(command, said, page, errors.New("the switch still names a host key of that type"))
		default:
			return page, &model.WriteVerificationError{
				Msg:    fmt.Sprintf("%q was sent, but the switch still names a host key of that type; %s", command, whatNow(page)),
				Before: keyNames(before.Present), After: keyNames(page.Present),
			}
		}
		if err := w.sleep(ctx, hostKeyInterval); err != nil {
			return page, unknownHostKey(command, said, page, err)
		}
	}
}

// refusedHostKey is the error of a command that the switch refused.
func refusedHostKey(command, said string, last hostKeyPage) error {
	return errAnswer(said, "%q: %s; that looks like a refusal, but look at the keys before you send it again; %s", command, said, whatNow(last))
}

// unknownHostKey is the error of a command that was sent and whose effect was not seen.
func unknownHostKey(command, said string, last hostKeyPage, err error) error {
	answer := ""
	if said != "" {
		answer = fmt.Sprintf(" and answered with %q", said)
	}
	return fmt.Errorf("%q was sent%s, but the outcome is NOT KNOWN; do not send it again: %w; %s", command, answer, err, whatNow(last))
}

// whatNow says how the switch was when last read, and what to do, after a command that did
// not end well.
func whatNow(last hostKeyPage) string {
	ssh := "SSH is off, so keep telnet on"
	if last.SSHEnabled {
		ssh = "SSH reads as on"
	}
	work := ""
	if len(last.Generating) > 0 {
		work = ", and it was generating: " + keyNames(last.Generating)
	}
	return fmt.Sprintf("%s; the host keys last read: %s%s. Look with %s; once there is an RSA key, turn SSH on with %s", ssh, keyNames(last.Present), work, lookAtKeys, turnSSHOn)
}

// changedWarnings are those of both changes: how SSH is now, and what the switch did not
// say or said in words that nobody has recorded.
func (w *Writer) changedWarnings(said string, before, after hostKeyPage) []string {
	usable := slices.Contains(after.Present, model.SSHKeyRSA)
	ssh := "SSH is off; turn it on with " + turnSSHOn + ", and keep telnet on until a login over SSH has worked"
	if !usable {
		ssh = "SSH is off, so keep telnet on"
	}
	if after.SSHEnabled {
		ssh = "SSH reads as on now, though it was off just before the command"
	}
	out := []string{ssh}
	if !usable {
		out = append(out, fmt.Sprintf("neither this library nor a current OpenSSH can log in, as the switch has no RSA key (it has: %s); make one with %s", keyNames(after.Present), makeRSAKey))
	}
	if said != "" {
		out = append(out, fmt.Sprintf("the switch answered with %q, which nobody has recorded before", said))
	}
	if before.sessions == nil {
		out = append(out, "the switch does not say whether SSH sessions are open, and there should be none; "+w.sshOffRule())
	}
	if after.Generating == nil {
		out = append(out, "the switch does not say whether it is generating a key, so whether it is done is not known")
	}
	return out
}

const saveWarning = "whether the change outlasts a restart without saving the configuration is not known: the manuals do not say"

func generatedWarnings(t model.SSHKeyType, before hostKeyPage) []string {
	out := []string{
		"the switch does not show the new key's fingerprint; with SSH on, ssh-host-key shows it, but nothing there proves that it comes from the switch, " +
			"so look over a network you trust, and only then put it into known_hosts and the inventory",
	}
	if before.Present == nil {
		out = append(out, "the switch did not say before whether it had a host key, so this may have REPLACED one, and known_hosts files and pins with it stop fitting")
	}
	if t == model.SSHKeyRSA {
		out = append(out, "users report that such a key has only 1024 bits, the least that this library and OpenSSH accept today")
	}
	return append(out, saveWarning)
}

func keyNames(types []model.SSHKeyType) string {
	if types == nil {
		return "not known"
	}
	if len(types) == 0 {
		return "none"
	}
	names := make([]string, len(types))
	for i, t := range types {
		names[i] = string(t)
	}
	return strings.Join(names, ", ")
}
