package fastpath

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

const rsaMade, rsaGone = "crypto key generate rsa", "no crypto key generate rsa"

// keySwitch is a command line that shows page, or pages one after the other, for
// "show ip ssh" or "show ip http". The last one stays.
type keySwitch struct {
	scriptedSession
	carrier     model.Backend
	pages       []string
	ports       string
	said        string               // the answer to the command that generates or deletes
	failed      error                // and its error
	broken      error                // what the reads after it give
	brokenAfter int                  // how many reads after it work first
	then        func(command string) // called after each command
	reads       int
}

func (s *keySwitch) CarriedBy() model.Backend { return s.carrier }

func (s *keySwitch) Run(ctx context.Context, command string) (string, error) {
	if err := ctx.Err(); err != nil { // as ShellDriver
		return "", fmt.Errorf("%w: %w", errCancelledFirst, err)
	}
	if s.then != nil {
		defer s.then(command)
	}
	changed := len(s.changes()) > 0
	s.calls = append(s.calls, command)
	switch {
	case command == "show ip ssh", command == "show ip http":
		if changed && s.broken != nil {
			if s.brokenAfter--; s.brokenAfter < 0 {
				return "", s.broken
			}
		}
		s.reads++
		page := s.pages[0]
		if len(s.pages) > 1 {
			s.pages = s.pages[1:]
		}
		return page, nil
	case command == "show port all":
		return s.ports, nil
	case strings.Contains(command, "crypto"):
		return s.said, s.failed
	}
	return "", nil
}

func (s *keySwitch) changes() []string {
	return slices.DeleteFunc(slices.Clone(s.calls), func(c string) bool { return !strings.Contains(c, "crypto") })
}

func sshPage(on, keys, generating string) string {
	return "Administrative Mode: .......................... " + on + "\nSSH Sessions Currently Active: ................ 0\n" +
		"Keys Present: ................................. " + keys + "\nKey Generation In Progress: ................... " + generating
}

func portsOf(interfaces ...string) string {
	out := "                 Admin     Physical   Physical   Link   Link    LACP   Flow    Stack\n" +
		"Intf      Type   Mode      Mode       Status     Status Trap    Mode   Mode    Capable\n" +
		"--------- ------ --------- ---------- ---------- ------ ------- ------ ------- --------\n"
	for _, i := range interfaces {
		out += fmt.Sprintf("%-9s        Enable    Auto                  Down   Enable  Enable Disable Yes\n", i)
	}
	return out
}

// keyWriter is a Writer whose clock moves only when it sleeps.
func keyWriter(t *testing.T, s Session, key string) *Writer {
	t.Helper()
	now := time.Unix(0, 0)
	return mustNewWriter(t, s, mustGetModel(t, key), WithClock(func() time.Time { return now }, func(ctx context.Context, d time.Duration) error {
		now = now.Add(d)
		return ctx.Err()
	}))
}

func TestHostKeyCommandsAreThoseOfTheManual(t *testing.T) {
	for cmd, want := range map[string]string{
		hostKeyCmd(model.SSHKeyRSA, true): rsaMade, hostKeyCmd(model.SSHKeyRSA, false): rsaGone,
		hostKeyCmd(model.SSHKeyDSA, true): "crypto key generate dsa", hostKeyCmd(model.SSHKeyDSA, false): "no crypto key generate dsa",
	} {
		if cmd != want {
			t.Errorf("%q, want %q", cmd, want)
		}
	}
}

func TestHostKeyStatus(t *testing.T) {
	rsa, dsa, none := []model.SSHKeyType{model.SSHKeyRSA}, []model.SSHKeyType{model.SSHKeyDSA}, []model.SSHKeyType{}
	for _, tc := range []struct {
		page string
		want model.SSHHostKeyStatus
	}{
		{sshPage("Enabled", "Both", "None"), model.SSHHostKeyStatus{SSHEnabled: true, Present: []model.SSHKeyType{"rsa", "dsa"}, Generating: none}},
		{sshPage("Disabled", "RSA", "DSA"), model.SSHHostKeyStatus{Present: rsa, Generating: dsa}},
		{sshPage("Disabled", "dsa", ""), model.SSHHostKeyStatus{Present: dsa}},
		{sshPage("Disabled", "", "None"), model.SSHHostKeyStatus{Generating: none}},
		{"Administrative Mode: ... Disabled\nKeys Present: ... None", model.SSHHostKeyStatus{Present: none}},
		{"Administrative Mode: ... Disabled\nKeys Present: ... None\nKey Generation in Progress: ... RSA", model.SSHHostKeyStatus{Present: none, Generating: rsa}},
	} {
		got, err := mustNewReader(t, &keySwitch{pages: []string{tc.page}}, mustGetModel(t, "gsm7252ps")).GetSSHHostKeyStatus(t.Context())
		if err != nil || fmt.Sprintf("%#v", got) != fmt.Sprintf("%#v", tc.want) {
			t.Errorf("%q:\n got %#v, %v\nwant %#v", tc.page, got, err, tc.want)
		}
	}
	for page, says := range map[string]string{
		"Administrative Mode: ... Enabled":                                       "does not say whether it has SSH host keys",
		sshPage("Enabled", "ECDSA", "None"):                                      `"ECDSA"`,
		sshPage("Enabled", "Both", "Perhaps"):                                    `"Perhaps"`,
		"Keys Present: ... Both":                                                 "did not return the expected output",
		strings.Replace(sshPage("Enabled", "Both", "None"), ".. 0", ".. one", 1): "no number",
	} {
		got, err := mustNewReader(t, &keySwitch{pages: []string{page}}, mustGetModel(t, "gsm7252ps")).GetSSHHostKeyStatus(t.Context())
		if err == nil || !strings.Contains(err.Error(), says) || got.Present != nil {
			t.Errorf("%q: %+v, %v, want %q", page, got, err, says)
		}
	}
}

func TestGenerateHostKeyWaitsForIt(t *testing.T) {
	off, busy, done := sshPage("Disabled", "DSA", "None"), sshPage("Disabled", "DSA", "RSA"), sshPage("Disabled", "Both", "None")
	for name, pages := range map[string][]string{
		"at once":             {off, done},
		"after a while":       {off, busy, busy, done},
		"before it starts":    {off, off, busy, done},
		"named while at work": {off, sshPage("Disabled", "Both", "RSA"), done},
	} {
		s := &keySwitch{carrier: model.BackendTelnet, pages: pages, ports: portsOf("1/0/1", "1/0/2", "lag 1", "0/3/1")}
		got, err := keyWriter(t, s, "m4300-24x").GenerateSSHHostKey(t.Context(), model.SSHKeyRSA, false)
		if err != nil || !got.Changed || len(got.Before.Present) != 1 || len(got.After.Present) != 2 || !slices.Equal(s.changes(), []string{rsaMade}) {
			t.Errorf("%s: %+v, %v, sent %q", name, got, err, s.calls)
		}
		if s.reads != len(pages) {
			t.Errorf("%s: read %d times, want %d", name, s.reads, len(pages))
		}
		i := slices.Index(s.calls, rsaMade)
		if i < 2 || s.calls[i-2] != "show ip ssh" || s.calls[i-1] != "configure" || s.calls[i+1] != "exit" {
			t.Errorf("%s: sent %q, want the state read just before, and it in configuration mode", name, s.calls)
		}
		if all := strings.Join(got.Warnings, "\n"); !strings.Contains(all, "SSH is off") || !strings.Contains(all, "fingerprint") || !strings.Contains(all, "1024 bits") ||
			!strings.Contains(all, "--backend telnet set-service ssh on") || !strings.Contains(all, "not known: the manuals") {
			t.Errorf("%s: warnings %q", name, got.Warnings)
		}
	}
	s := &keySwitch{pages: []string{off, busy, busy, done}, said: "% Generating 1024 bit RSA keys"}
	if got, err := keyWriter(t, s, "m4300-24x").GenerateSSHHostKey(t.Context(), model.SSHKeyRSA, true); err != nil || !strings.Contains(strings.Join(got.Warnings, "\n"), s.said) {
		t.Errorf("an answer that looks like a refusal: %+v, %v", got, err)
	}
	s = &keySwitch{pages: []string{off, busy, busy, busy, off, off, done}, said: "% Generating 1024 bit RSA keys"}
	if _, err := keyWriter(t, s, "m4300-24x").GenerateSSHHostKey(t.Context(), model.SSHKeyRSA, true); err != nil {
		t.Errorf("the same, and the key shows some time after the work: %v", err)
	}
	s = &keySwitch{pages: []string{off, off, busy, done}, said: "% Generating 1024 bit RSA keys"}
	if _, err := keyWriter(t, s, "m4300-24x").GenerateSSHHostKey(t.Context(), model.SSHKeyRSA, true); err != nil {
		t.Errorf("the same, and the work starts late: %v", err)
	}
}

func TestWarningsAfterGeneratingAHostKey(t *testing.T) {
	off, on := sshPage("Disabled", "None", "None"), sshPage("Enabled", "RSA", "None")
	bare := "Administrative Mode: ... Disabled\nKeys Present: ... "
	for _, tc := range []struct {
		name     string
		t        model.SSHKeyType
		pages    []string
		said     string
		has, not string
	}{
		{"only DSA", "dsa", []string{off, sshPage("Disabled", "DSA", "None")}, "", "has no RSA key (it has: dsa); make one with", "set-service ssh on"},
		{"both", "dsa", []string{sshPage("Disabled", "RSA", "None"), sshPage("Disabled", "Both", "None")}, "", "SSH is off; turn it on", "1024"},
		{"SSH came on", "rsa", []string{off, on}, "", "SSH reads as on now", "SSH is off"},
		{"an answer", "rsa", []string{off, off, sshPage("Disabled", "RSA", "None")}, "RSA key generation started.", `answered with "RSA key generation started."`, "REPLACED"},
		{"unknown before", "rsa", []string{sshPage("Disabled", "", "None"), sshPage("Disabled", "RSA", "None")}, "", "may have REPLACED one", "SSH sessions"},
		{"no line about sessions", "rsa", []string{bare + "None", bare + "RSA"}, "", "does not say whether SSH sessions are open", "REPLACED"},
		{"no line about the work", "rsa", []string{bare + "None", bare + "RSA"}, "", "does not say whether it is generating", "REPLACED"},
	} {
		s := &keySwitch{carrier: model.BackendConsole, pages: tc.pages, said: tc.said}
		got, err := keyWriter(t, s, "m4300-24x").GenerateSSHHostKey(t.Context(), tc.t, true)
		if all := strings.Join(got.Warnings, "\n"); err != nil || !got.Changed || !strings.Contains(all, tc.has) || strings.Contains(all, tc.not) || strings.Contains(all, "unencrypted") {
			t.Errorf("%s: %q, %v", tc.name, got.Warnings, err)
		}
	}
}

func TestHostKeyWritesThatAreRefused(t *testing.T) {
	const generate, remove = true, false
	none, both := sshPage("Disabled", "None", "None"), sshPage("Disabled", "Both", "None")
	one, stack := portsOf("1/0/1"), portsOf("1/0/1", "2/0/1")
	open := strings.Replace(none, ".. 0", ".. 2", 1)
	for _, tc := range []struct {
		name     string
		generate bool
		carrier  model.Backend
		page     string
		ports    string
		force    bool
		want     error
		says     string
	}{
		{"over SSH", generate, model.BackendSSH, none, one, true, model.ErrUnsupportedCapability, "use telnet"},
		{"delete over SSH", remove, model.BackendSSH, both, one, true, model.ErrUnsupportedCapability, "use telnet"},
		{"key not known", generate, model.BackendTelnet, sshPage("Disabled", "", "None"), one, false, model.ErrLockOut, "would be REPLACED"},
		{"key not known, stack", generate, model.BackendTelnet, sshPage("Disabled", "", "None"), stack, false, model.ErrLockOut, "REPLACED; this is a stack of 2 units"},
		{"delete, key not known", remove, model.BackendTelnet, sshPage("Disabled", "", "None"), one, true, ErrNothingChanged, "NOT KNOWN"},
		{"SSH on", generate, model.BackendTelnet, sshPage("Enabled", "None", "None"), one, true, ErrNothingChanged, "SSH is on"},
		{"delete with SSH on", remove, model.BackendTelnet, sshPage("Enabled", "Both", "None"), one, true, ErrNothingChanged, "SSH is on"},
		{"open sessions", generate, model.BackendTelnet, open, one, true, ErrNothingChanged, "2 SSH sessions"},
		{"at work", generate, model.BackendTelnet, sshPage("Disabled", "None", "DSA"), one, true, ErrNothingChanged, "already generating a host key (dsa)"},
		{"key there", generate, model.BackendTelnet, both, one, true, ErrNothingChanged, "delete it first"},
		{"stack", generate, model.BackendTelnet, none, stack, false, model.ErrLockOut, "stack of 2 units"},
		{"units unknown", generate, model.BackendTelnet, none, portsOf("lag 1"), false, ErrNothingChanged, "pass force=true"},
		{"delete", remove, model.BackendTelnet, both, one, false, model.ErrLockOut, "cannot be brought back"},
		{"unreadable", remove, model.BackendTelnet, "Administrative Mode: ... Disabled", one, true, ErrNothingChanged, "could not be read"},
	} {
		s := &keySwitch{carrier: tc.carrier, pages: []string{tc.page}, ports: tc.ports}
		w := keyWriter(t, s, "m4300-24x")
		change := w.DeleteSSHHostKey
		if tc.generate {
			change = w.GenerateSSHHostKey
		}
		got, err := change(t.Context(), model.SSHKeyRSA, tc.force)
		if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.says) || got.Changed || slices.Contains(s.calls, "configure") {
			t.Errorf("%s: %+v, %v, sent %q", tc.name, got, err, s.calls)
		}
	}
	for key, assumed := range map[string]bool{"gsm7252ps": true, "m4300-24x": false, "m4300-16x": false} {
		for _, page := range []string{open, sshPage("Enabled", "None", "None")} {
			_, err := keyWriter(t, &keySwitch{pages: []string{page}}, key).GenerateSSHHostKey(t.Context(), model.SSHKeyRSA, true)
			if err == nil || strings.Contains(err.Error(), "assumed for this model") != assumed {
				t.Errorf("%s: %v, assumed is %t", key, err, assumed)
			}
		}
	}
	for _, key := range []string{"gsm7228ps", "m4300-24x"} {
		s := &keySwitch{pages: []string{none}, ports: one}
		w, typ, want := keyWriter(t, s, key), model.SSHKeyRSA, model.ErrUnsupportedCapability
		if key == "m4300-24x" {
			typ, want = "ed25519", model.ErrConfig
		}
		_, err1 := w.GenerateSSHHostKey(t.Context(), typ, true)
		_, err2 := w.DeleteSSHHostKey(t.Context(), typ, true)
		if !errors.Is(err1, want) || !errors.Is(err2, want) || len(s.calls) != 0 {
			t.Errorf("%s, %s: %v, %v, sent %q", key, typ, err1, err2, s.calls)
		}
	}
	// With force, a stack is no obstacle, and its size is not even read.
	s := &keySwitch{carrier: model.BackendTelnet, pages: []string{none, sshPage("Disabled", "RSA", "None")}, ports: stack}
	if got, err := keyWriter(t, s, "m4300-24x").GenerateSSHHostKey(t.Context(), model.SSHKeyRSA, true); err != nil || !got.Changed || slices.Contains(s.calls, "show port all") {
		t.Errorf("forced on a stack: %+v, %v, sent %q", got, err, s.calls)
	}
}

func TestDeleteHostKey(t *testing.T) {
	both, dsa, none := sshPage("Disabled", "Both", "None"), sshPage("Disabled", "DSA", "None"), sshPage("Disabled", "None", "None")
	for _, tc := range []struct {
		pages []string
		said  string
		says  string
	}{
		{[]string{both, dsa}, "", "has no RSA key (it has: dsa)"},
		{[]string{sshPage("Disabled", "RSA", "None"), none}, "", "has no RSA key (it has: none); make one with \"--backend telnet generate"},
		{[]string{both, both, sshPage("Disabled", "", "None"), dsa}, "", "keep telnet on"},
		{[]string{both, dsa}, "RSA key deleted.", "RSA key deleted."},
		{[]string{both, both, dsa}, "% Deleting.", "% Deleting."},
	} {
		s := &keySwitch{carrier: model.BackendTelnet, pages: tc.pages, said: tc.said}
		got, err := keyWriter(t, s, "m4300-16x").DeleteSSHHostKey(t.Context(), model.SSHKeyRSA, true)
		if err != nil || !got.Changed || !slices.Equal(s.changes(), []string{rsaGone}) || !strings.Contains(strings.Join(got.Warnings, "\n"), tc.says) || !strings.Contains(got.Warnings[0], "SSH is off, so keep telnet on") {
			t.Errorf("%+v, %v, sent %q", got, err, s.calls)
		}
	}
	s := &keySwitch{pages: []string{dsa}}
	if got, err := keyWriter(t, s, "m4300-16x").DeleteSSHHostKey(t.Context(), model.SSHKeyRSA, false); err != nil || got.Changed || got.Warnings == nil || len(s.changes()) != 0 {
		t.Errorf("no such key: %+v, %v, sent %q", got, err, s.calls)
	}
}

// Whatever goes wrong once the command was sent, it is sent once, and never called done.
func TestHostKeyFailuresAfterTheCommand(t *testing.T) {
	none, rsa := sshPage("Disabled", "None", "None"), sshPage("Disabled", "RSA", "None")
	busy, blank, gone := sshPage("Disabled", "None", "RSA"), sshPage("Disabled", "", "None"), fmt.Errorf("%w: gone", ErrCliTransport)
	var verification *model.WriteVerificationError
	for _, tc := range []struct {
		name     string
		generate bool
		s        keySwitch
		says     string
		unknown  bool
	}{
		{"session dies", true, keySwitch{pages: []string{none}, failed: gone}, "gone", true},
		{"read fails", true, keySwitch{pages: []string{none}, broken: gone}, "gone", true},
		{"never ends", true, keySwitch{pages: []string{none, busy}}, "still generating a key after 2m0s", true},
		{"never starts", true, keySwitch{pages: []string{none}}, "names no host key of that type", false},
		{"no line about the work", true, keySwitch{pages: []string{"Administrative Mode: ... Disabled\nKeys Present: ... None"}}, "names no host key of that type", true},
		{"no word for the keys", true, keySwitch{pages: []string{none, blank}}, "names no host key of that type", true},
		{"refused", true, keySwitch{pages: []string{none}, said: "% No."}, `% No.; that looks like a refusal, but look at the keys before you send it again; SSH is off`, false},
		{"looks like a refusal while it works", true, keySwitch{pages: []string{none, busy}, said: "% Generating 1024 bit RSA keys"}, "still generating a key after 2m0s", true},
		{"the state changes before a read fails", true, keySwitch{pages: []string{none, busy}, brokenAfter: 1, broken: gone}, "it was generating: rsa", true},
		{"SSH turns on", true, keySwitch{pages: []string{none, sshPage("Enabled", "None", "RSA")}}, "SSH reads as on; ", true},
		{"answers and never works", true, keySwitch{pages: []string{none}, said: "Started."}, `answered with "Started."`, true},
		{"answers and dies", true, keySwitch{pages: []string{none}, said: "Sure?", broken: gone}, `answered with "Sure?"`, true},
		{"delete: session dies", false, keySwitch{pages: []string{rsa}, failed: gone}, "gone", true},
		{"delete: read fails", false, keySwitch{pages: []string{rsa}, broken: gone}, "gone", true},
		{"delete: refused", false, keySwitch{pages: []string{rsa}, said: "% No."}, "% No.; that looks like a refusal", false},
		{"delete: answers without effect", false, keySwitch{pages: []string{rsa}, said: "No."}, "still names a host key", true},
		{"delete: looks refused, and no word after it", false, keySwitch{pages: []string{rsa, blank}, said: "% Invalid input"}, "may mean that it has no key now", true},
		{"delete: the state changes before a read fails", false, keySwitch{pages: []string{rsa, sshPage("Disabled", "Both", "None")}, brokenAfter: 1, broken: gone}, "last read: rsa, dsa", true},
		{"delete: no effect", false, keySwitch{pages: []string{rsa}}, "still names a host key", false},
		{"delete: no word after it", false, keySwitch{pages: []string{rsa, blank}}, "make one with " + makeRSAKey + ", which needs --force", true},
	} {
		s := &tc.s
		w := keyWriter(t, s, "m4300-24x")
		change := w.DeleteSSHHostKey
		if tc.generate {
			change = w.GenerateSSHHostKey
		}
		got, err := change(t.Context(), model.SSHKeyRSA, true)
		if err == nil || got.Changed || len(s.changes()) != 1 || errors.Is(err, ErrNothingChanged) {
			t.Errorf("%s: %+v, %v, sent %q", tc.name, got, err, s.changes())
			continue
		}
		if !strings.Contains(err.Error(), tc.says) || strings.Contains(err.Error(), "NOT KNOWN") != tc.unknown {
			t.Errorf("%s: %v", tc.name, err)
		}
		if noEffect := strings.Contains(tc.says, "names") && !tc.unknown; errors.As(err, &verification) != noEffect {
			t.Errorf("%s: %T", tc.name, err)
		}
		off := "SSH is off, so keep telnet on"
		if tc.name == "SSH turns on" {
			off = "SSH reads as on"
		}
		for _, next := range []string{off, "the host keys last read: ", lookAtKeys, turnSSHOn} {
			if !strings.Contains(err.Error(), next) {
				t.Errorf("%s: %v, want %s", tc.name, err, next)
			}
		}
	}
	// A command that never went out changed nothing.
	for _, generate := range []bool{true, false} {
		s := &keySwitch{pages: []string{map[bool]string{true: none, false: rsa}[generate]}, failed: ErrNotSent}
		w := keyWriter(t, s, "m4300-24x")
		change := w.DeleteSSHHostKey
		if generate {
			change = w.GenerateSSHHostKey
		}
		if _, err := change(t.Context(), model.SSHKeyRSA, true); !errors.Is(err, ErrNothingChanged) {
			t.Errorf("not sent: %v", err)
		}
	}
	s := &keySwitch{pages: []string{sshPage("Disabled", "DSA", "None")}}
	if _, err := keyWriter(t, s, "m4300-24x").GenerateSSHHostKey(t.Context(), model.SSHKeyRSA, true); !strings.Contains(err.Error(), "(before=dsa after=dsa)") {
		t.Errorf("%v, want the keys that were there", err)
	}
	// A question can stay open on a console only: telnet ends with the session.
	for carrier, open := range map[model.Backend]bool{model.BackendTelnet: false, model.BackendConsole: true, "": true} {
		s := &keySwitch{carrier: carrier, pages: []string{none}, failed: gone}
		if _, err := keyWriter(t, s, "m4300-24x").GenerateSSHHostKey(t.Context(), model.SSHKeyRSA, true); strings.Contains(err.Error(), "the next Enter could answer it") != open {
			t.Errorf("over %q: %v", carrier, err)
		}
	}
	// Cancelled just before the command, nothing is sent but what leaves the mode.
	func() {
		ctx, cancel := context.WithCancel(t.Context())
		s := &keySwitch{pages: []string{none}, then: func(command string) {
			if command == "configure" {
				cancel()
			}
		}}
		_, err := keyWriter(t, s, "m4300-24x").GenerateSSHHostKey(ctx, model.SSHKeyRSA, true)
		if !errors.Is(err, ErrNothingChanged) || !errors.Is(err, context.Canceled) || len(s.changes()) != 0 || s.calls[len(s.calls)-1] != "exit" {
			t.Errorf("cancelled in configuration mode: %v, sent %q", err, s.calls)
		}
	}()
	// Cancelling ends the wait, and the outcome is not known.
	ctx, cancel := context.WithCancel(t.Context())
	s = &keySwitch{pages: []string{none, busy}}
	w := mustNewWriter(t, s, mustGetModel(t, "m4300-24x"), WithClock(nil, func(ctx context.Context, _ time.Duration) error { cancel(); return ctx.Err() }))
	if _, err := w.GenerateSSHHostKey(ctx, model.SSHKeyRSA, true); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "NOT KNOWN") {
		t.Errorf("cancelled: %v", err)
	}
}

func TestSSHOnWithoutAUsableKeySaysHowToMakeOne(t *testing.T) {
	for word, want := range map[string]bool{"None": true, "": true, "DSA": true, "Both": false, "RSA": false} {
		s := &serviceSwitch{carrier: model.BackendTelnet, on: servicesOn("telnet"), lines: map[string]string{"show ip ssh": "\nKeys Present: ...... " + word}}
		got, err := mustNewWriter(t, s, mustGetModel(t, "m4300-24x")).SetService(t.Context(), model.ServiceSSH, true, false)
		if err != nil || strings.Contains(strings.Join(got.Warnings, "\n"), makeRSAKey) != want {
			t.Errorf("Keys Present %q: %q, %v", word, got.Warnings, err)
		}
	}
}

// Without a key that anybody logs in with, SSH is no way in that telnet could be turned
// off for.
func TestSSHWithoutAUsableKeyIsNoWayIn(t *testing.T) {
	for word, refused := range map[string]bool{"None": true, "": true, "DSA": true, "Both": false, "RSA": false} {
		s := &serviceSwitch{carrier: model.BackendConsole, on: servicesOn("telnet", "ssh"), lines: map[string]string{"show ip ssh": "\nKeys Present: ...... " + word}}
		_, err := mustNewWriter(t, s, mustGetModel(t, "m4300-24x")).SetService(t.Context(), model.ServiceTelnet, false, false)
		if errors.Is(err, model.ErrLockOut) != refused {
			t.Errorf("Keys Present %q: %v, refused should be %t", word, err, refused)
		}
	}
}

func TestSSHStaysOffWhileAKeyIsGenerated(t *testing.T) {
	for word, refused := range map[string]bool{"None": false, "": false, "RSA": true, "both": true, "Yes": false, "No": false, "-": false, "0": false} {
		s := &serviceSwitch{carrier: model.BackendTelnet, on: servicesOn("telnet"), lines: map[string]string{"show ip ssh": "\nKeys Present: ...... None\nKey Generation in Progress: ..... " + word}}
		got, err := mustNewWriter(t, s, mustGetModel(t, "m4300-24x")).SetService(t.Context(), model.ServiceSSH, true, true)
		if errors.Is(err, ErrNothingChanged) != refused || !refused && err != nil {
			t.Errorf("Key Generation In Progress %q: %v, refused should be %t", word, err, refused)
		}
		odd := !refused && word != "" && word != "None"
		if warned := strings.Contains(strings.Join(got.Warnings, "\n"), fmt.Sprintf("said %q for", word)); warned != odd {
			t.Errorf("Key Generation In Progress %q: %q, warned should be %t", word, got.Warnings, odd)
		}
	}
}

// Whatever is sent after a question could answer it.
func TestNothingIsSentAfterAQuestion(t *testing.T) {
	const question = "Host key already exists. Overwrite? (y/n) "
	at := &fakeTransport{responder: func(line string) string {
		command := strings.TrimSpace(line)
		switch command {
		case "show ip ssh":
			return command + "\r\n" + strings.ReplaceAll(sshPage("Disabled", "None", "None"), "\n", "\r\n") + "\r\n(M4300) #"
		case rsaMade:
			return command + "\r\n" + question
		}
		return command + "\r\n(M4300) #"
	}}
	w := keyWriter(t, NewShellDriver(at, ShellDriverConfig{}), "m4300-24x")
	_, err := w.GenerateSSHHostKey(t.Context(), model.SSHKeyRSA, true)
	if err == nil || !strings.Contains(err.Error(), "NOT KNOWN") || !strings.Contains(err.Error(), strings.TrimSpace(question)) || !strings.Contains(err.Error(), "still open") {
		t.Errorf("%v", err)
	}
	if last := strings.TrimSpace(at.writes[len(at.writes)-1]); last != rsaMade {
		t.Errorf("last sent %q, want nothing after %q", last, rsaMade)
	}
}
