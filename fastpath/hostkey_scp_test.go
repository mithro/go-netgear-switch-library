package fastpath

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/mithro/go-netgear-switch-library/internal/cli"
	"github.com/mithro/go-netgear-switch-library/model"
)

// copySwitch is a keySwitch that has SSH and takes a copy.
type copySwitch struct {
	keySwitch
	ssh      bool
	keys     string
	sessions int
	copied   error // what the copy gives
	stuck    bool  // SSH does not go on again
	lost     bool  // the connection ends after the copy
	renewed  int

	breakAt int    // the connection breaks at this command, counted from 1; 0 is never
	breakOn string // count only this one
	breakAs error  // what the commands then give, or nil for ErrCliTransport
	done    bool   // but the switch had carried that out
	final   bool   // and no new session comes
	broken  bool
	n       int
	// refuseOff is the answer to the command that turns SSH off, after which the connection
	// breaks for good.
	refuseOff string
	wordless  bool // the page has neither sessions nor words for the keys
}

// breaks says whether the connection is broken, for a command that carry carries out.
func (s *copySwitch) breaks(carry func()) bool {
	if s.n++; s.n == s.breakAt {
		s.broken = true
		if s.done {
			carry()
		}
	}
	return s.broken
}

func (s *copySwitch) Run(ctx context.Context, command string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%w: %w", errCancelledFirst, err)
	}
	if s.lost && slices.Contains(s.calls, keyCopy) && s.renewed == 0 {
		return "", ErrCliTransport
	}
	if s.breakAt > 0 && (s.broken || s.breakOn == "" || s.breakOn == command) && s.breaks(func() { s.switchSSH(command) }) {
		return "", cmp.Or(s.breakAs, ErrCliTransport)
	}
	s.calls = append(s.calls, command)
	if s.then != nil {
		defer s.then(command)
	}
	switch command {
	case "show ip ssh":
		if s.wordless {
			return "Administrative Mode: ... " + map[bool]string{true: "Enabled", false: "Disabled"}[s.ssh] + "\nKeys Present: ...", nil
		}
		page := sshPage(map[bool]string{true: "Enabled", false: "Disabled"}[s.ssh], s.keys, "None")
		return strings.Replace(page, ".. 0", fmt.Sprintf(".. %d", s.sessions), 1), nil
	case "show ip http":
		return "HTTP Mode (Unsecure): ... Enabled\nHTTP Mode (Secure): ... Disabled", nil
	case "show telnetcon":
		return "Telnet Server Admin Mode.... Enable\nAllow New Telnet Sessions.... Yes", nil
	case "show port all":
		return s.ports, nil
	}
	if command == "no ip ssh server enable" && s.refuseOff != "" {
		s.breakAt, s.final = s.n+1, true
		return s.refuseOff, nil
	}
	s.switchSSH(command)
	return "", nil
}

func (s *copySwitch) switchSSH(command string) {
	switch command {
	case "ip ssh server enable":
		s.ssh = !s.stuck
	case "no ip ssh server enable":
		s.ssh = false
	}
}

func (s *copySwitch) Renew(error) {
	s.renewed++
	s.broken = s.broken && s.final
}

func (s *copySwitch) RunSCPCopy(ctx context.Context, command, _ string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%w: %w", errCancelledFirst, err)
	}
	if s.breakAt > 0 && s.breakOn == "" && s.breaks(func() { s.keys = "RSA" }) {
		return "", ErrCliTransport
	}
	s.calls = append(s.calls, command)
	if s.copied == nil {
		s.keys = "RSA"
	}
	if s.then != nil {
		s.then(command)
	}
	return "done", s.copied
}

const keyCopy = "copy scp://u@192.0.2.5/d/k nvram:sshkey-rsa2"

func (s *copySwitch) sent() []string {
	return slices.DeleteFunc(slices.Clone(s.calls), func(c string) bool { return strings.HasPrefix(c, "show ") })
}

func uploadKey(t *testing.T) model.SCPHostKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return model.SCPHostKey{Source: "u@192.0.2.5", Password: "hunter2", File: "/d/k", PublicKey: string(ssh.MarshalAuthorizedKey(public))}
}

func TestUploadHostKeyRefusals(t *testing.T) {
	key := uploadKey(t)
	one, two := portsOf("1/0/1"), portsOf("1/0/1", "2/0/1")
	for name, tc := range map[string]struct {
		s       copySwitch
		says    string
		always  bool // refused with force too
		is      error
		carrier model.Backend
	}{
		"a key":        {copySwitch{keys: "RSA"}, "has an RSA host key", false, model.ErrLockOut, ""},
		"both":         {copySwitch{keys: "Both"}, "has an RSA host key", false, model.ErrLockOut, ""},
		"not known":    {copySwitch{keys: ""}, "does not say whether it has a host key", false, model.ErrLockOut, ""},
		"SSH on":       {copySwitch{keys: "DSA", ssh: true}, "SSH is on", false, model.ErrLockOut, ""},
		"a stack":      {copySwitch{keys: "None", keySwitch: keySwitch{ports: two}}, "stack of 2 units", false, model.ErrLockOut, ""},
		"sessions":     {copySwitch{keys: "None", sessions: 2}, "2 SSH sessions", true, ErrNothingChanged, ""},
		"over SSH":     {copySwitch{keys: "None"}, "cannot be done over SSH", true, model.ErrUnsupportedCapability, model.BackendSSH},
		"unknown word": {copySwitch{keys: "ECDSA"}, `"ECDSA"`, true, ErrNothingChanged, ""},
	} {
		s := tc.s
		if s.carrier = tc.carrier; s.ports == "" {
			s.ports = one
		}
		w := keyWriter(t, &s, "m4300-24x")
		if _, err := w.UploadSSHHostKeySCP(t.Context(), key, false); !errors.Is(err, tc.is) || !strings.Contains(err.Error(), tc.says) || len(s.sent()) > 0 {
			t.Errorf("%s: %v, sent %q", name, err, s.sent())
		}
		_, err := w.UploadSSHHostKeySCP(t.Context(), key, true)
		if tc.always != (err != nil) || tc.always != (len(s.sent()) == 0) {
			t.Errorf("%s with force: %v, sent %q", name, err, s.sent())
		}
	}
}

func TestUploadHostKeyTurnsSSHOffAndOn(t *testing.T) {
	key := uploadKey(t)
	all := []string{"no ip ssh server enable", keyCopy, "ip ssh server enable"}
	for name, tc := range map[string]struct {
		s    copySwitch
		sent []string
		says string // "" is no error
		on   bool
	}{
		"connection lost after it": {copySwitch{lost: true}, all, "", true},
		"works":                    {copySwitch{}, all, "", true},
		"refused":                  {copySwitch{copied: copyRefusedError{fmt.Errorf("%w: not valid", ErrCliCommandRejected)}}, all, "presumably has the host keys it had", true},
		"other words":              {copySwitch{copied: fmt.Errorf("%w: stored", ErrCliCommandRejected)}, all, "whether it copied the key is NOT KNOWN", true},
		"not sent":                 {copySwitch{copied: fmt.Errorf("%w: busy", ErrNotSent)}, all, "nothing was copied or changed", true},
		"not known":                {copySwitch{copied: ErrCliTransport}, all[:2], "NOT KNOWN; do not send it again", false},
		"out of step":              {copySwitch{copied: fmt.Errorf("%w: what", ErrCliWrongAnswer)}, all[:2], "NOT KNOWN", false},
		"SSH stays off":            {copySwitch{stuck: true}, all, "do not copy it again, but SSH was turned off", false},
		"open session":             {copySwitch{sessions: 1}, []string{all[0], all[2]}, "no key was copied: 1 SSH sessions", true},
	} {
		s := tc.s
		s.ssh, s.keys = true, "RSA"
		_, err := keyWriter(t, &s, "gsm7252ps").UploadSSHHostKeySCP(t.Context(), key, true)
		if (err == nil) != (tc.says == "") || err != nil && !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.says)) {
			t.Errorf("%s: %v", name, err)
		}
		if !slices.Equal(s.sent(), tc.sent) || s.ssh != tc.on {
			t.Errorf("%s: sent %q, SSH %v", name, s.sent(), s.ssh)
		}
		if errors.Is(err, ErrNotSent) {
			t.Errorf("%s: wraps ErrNotSent, but SSH was turned off: %v", name, err)
		}
		if slices.Contains(s.sent(), keyCopy) && errors.Is(err, ErrNothingChanged) != (name == "not sent") {
			t.Errorf("%s: wraps ErrNothingChanged: %v", name, err)
		}
	}
	// An answer to another command calls for a new session as well.
	mixed := copySwitch{ssh: true, keys: "RSA", breakAt: 1, breakAs: ErrCliWrongAnswer, breakOn: "ip ssh server enable"}
	if _, err := keyWriter(t, &mixed, "gsm7252ps").UploadSSHHostKeySCP(t.Context(), key, true); err != nil || !mixed.ssh || mixed.renewed != 1 {
		t.Errorf("a wrong answer: %v, SSH %v, %d new sessions", err, mixed.ssh, mixed.renewed)
	}
	// Ctrl-C during the copy must not leave SSH off.
	ctx, cancel := context.WithCancel(t.Context())
	s := copySwitch{ssh: true, keys: "RSA"}
	s.then = func(command string) {
		if command == keyCopy {
			cancel()
		}
	}
	if _, err := keyWriter(t, &s, "gsm7252ps").UploadSSHHostKeySCP(ctx, key, true); err != nil || !s.ssh {
		t.Errorf("cancelled: %v, SSH %v", err, s.ssh)
	}
}

// The switch reports a copy but names no RSA key.
func TestUploadHostKeyThatIsNotNamed(t *testing.T) {
	s := copySwitch{keys: "None"}
	s.then = func(string) { s.keys = "None" }
	var wrong *model.WriteVerificationError
	if _, err := keyWriter(t, &s, "m4300-16x").UploadSSHHostKeySCP(t.Context(), uploadKey(t), true); !errors.As(err, &wrong) || !strings.Contains(err.Error(), "names no RSA host key") {
		t.Errorf("%v", err)
	}
}

func TestUploadHostKeyChecksTheFile(t *testing.T) {
	good := uploadKey(t)
	for says, change := range map[string]func(*model.SCPHostKey){
		"absolute path":            func(k *model.SCPHostKey) { k.File = "d/k" },
		"must be the absolute":     func(k *model.SCPHostKey) { k.File = "/d/" },
		"is too long":              func(k *model.SCPHostKey) { k.File = "/" + strings.Repeat("k", 32) },
		"the path may have 160":    func(k *model.SCPHostKey) { k.File = strings.Repeat("/abcdefghi", 16) + "/k" },
		"space or a quote":         func(k *model.SCPHostKey) { k.File = "/d/k nvram:script" },
		"must not contain a pass":  func(k *model.SCPHostKey) { k.Source = "u:hunter2@192.0.2.5" },
		"SCP source must not be e": func(k *model.SCPHostKey) { k.Source = "" },
		"control character":        func(k *model.SCPHostKey) { k.Password = "hunter2\nreload" },
	} {
		key := good
		change(&key)
		s := copySwitch{keys: "None"}
		_, err := keyWriter(t, &s, "m4300-24x").UploadSSHHostKeySCP(t.Context(), key, true)
		if err == nil || !strings.Contains(err.Error(), says) || strings.Contains(err.Error(), "hunter2") || len(s.calls) > 0 {
			t.Errorf("%q: %v, sent %q", says, err, s.calls)
		}
	}
}

// Wherever the connection breaks, SSH does not stay off without a word, and "nothing was
// changed" is said only if SSH is on again.
func TestUploadHostKeyWhereverTheConnectionBreaks(t *testing.T) {
	key := uploadKey(t)
	for _, final := range []bool{false, true} {
		for _, done := range []bool{false, true} {
			for i, copied := range []error{nil, fmt.Errorf("%w: busy", ErrNotSent), copyRefusedError{ErrCliCommandRejected}, nil} {
				broke := true
				var breakAs error
				if i == 3 && !done {
					breakAs = fmt.Errorf("%w: busy", ErrNotSent)
				}
				for at := 1; broke; at++ {
					s := copySwitch{ssh: true, keys: "RSA", copied: copied, breakAt: at, breakAs: breakAs, done: done, final: final}
					_, err := keyWriter(t, &s, "m4300-24x").UploadSSHHostKeySCP(t.Context(), key, true)
					broke = s.n >= at
					what := fmt.Sprintf("copy %v, break at %d, done %v, final %v: SSH %v, sent %q, %v", copied, at, done, final, s.ssh, s.sent(), err)
					if err == nil {
						if !s.ssh || copied != nil {
							t.Error(what)
						}
						continue
					}
					if len(s.sent()) > 0 && errors.Is(err, ErrNotSent) {
						t.Error("wraps ErrNotSent: " + what)
					}
					unknown := strings.Contains(err.Error(), "the outcome of the copy is NOT KNOWN")
					if nothing := errors.Is(err, ErrNothingChanged); nothing != strings.Contains(err.Error(), ErrNothingChanged.Error()) || nothing && (!s.ssh || slices.Contains(s.sent(), keyCopy) && !errors.Is(copied, ErrNotSent)) {
						t.Error(what)
					}
					if !final && errors.Is(err, model.ErrNotReadBack) || strings.Contains(err.Error(), "so whether ssh is") && strings.Contains(err.Error(), "as it was before") {
						t.Error(what)
					}
					if !s.ssh && (!final && !unknown || !strings.Contains(err.Error(), turnSSHOn) || !strings.Contains(err.Error(), "a restart brings back the saved state")) {
						t.Error(what)
					}
				}
			}
		}
	}
}

// Ctrl-C at any command leaves SSH on.
func TestUploadHostKeyCancelledAnywhere(t *testing.T) {
	key := uploadKey(t)
	for _, copied := range []error{nil, copyRefusedError{ErrCliCommandRejected}} {
		for at, more := 1, true; more; at++ {
			ctx, cancel := context.WithCancel(t.Context())
			s := copySwitch{ssh: true, keys: "RSA", copied: copied}
			n := 0
			s.then = func(string) {
				if n++; n == at {
					cancel()
				}
			}
			_, err := keyWriter(t, &s, "gsm7252ps").UploadSSHHostKeySCP(ctx, key, true)
			if !s.ssh || errors.Is(err, ErrNothingChanged) && slices.Contains(s.sent(), keyCopy) {
				t.Errorf("copy %v, cancelled at %d: SSH %v, %v", copied, at, s.ssh, err)
			}
			more = n >= at
			cancel()
		}
	}
}

// What the switch does not say is in the warnings.
func TestUploadHostKeyWarnsOfWhatIsNotKnown(t *testing.T) {
	for wordless, want := range map[bool]int{true: 2, false: 0} {
		s := copySwitch{keys: "None", wordless: wordless}
		got, err := keyWriter(t, &s, "m4300-24x").UploadSSHHostKeySCP(t.Context(), uploadKey(t), true)
		all := strings.Join(got.Warnings, "\n")
		if n := strings.Count(all, "does not say whether SSH sessions were open") + strings.Count(all, "without a word, so it does not confirm"); err != nil || n != want {
			t.Errorf("wordless %v: %v, %q", wordless, err, got.Warnings)
		}
	}
}

// Once a server has to stop, the end of an upload is limited, by less than the 75 s that
// gngsw-mcp allows.
func TestEndOfAnUploadInAHurry(t *testing.T) {
	if longest := hurriedEnd + chosenLimits.cancelChange; longest >= 75*time.Second {
		t.Errorf("it can take %s", longest)
	}
	usual := hurriedEnd
	defer func() { hurriedEnd = usual }()
	hurriedEnd = 50 * time.Millisecond
	hurry := make(chan struct{})
	ctx, cancel := context.WithCancel(cli.WithHurry(t.Context(), hurry))
	cancel()
	ending, stop := afterCopy(ctx)
	defer stop()
	select {
	case <-ending.Done():
		t.Error("it ended without a hurry")
	case <-time.After(100 * time.Millisecond):
	}
	close(hurry)
	select {
	case <-ending.Done():
	case <-time.After(5 * time.Second):
		t.Error("it goes on")
	}
}

// What the switch answered to the command that turns SSH off is not lost if the state cannot
// be read after it.
func TestUploadHostKeyQuotesTheRefusalToTurnSSHOff(t *testing.T) {
	const refusal = "% Not while a session is open"
	s := copySwitch{ssh: true, keys: "RSA", refuseOff: refusal}
	_, err := keyWriter(t, &s, "m4300-24x").UploadSSHHostKeySCP(t.Context(), uploadKey(t), true)
	if err == nil || !strings.Contains(err.Error(), refusal) || !strings.Contains(err.Error(), "could not be seen to be on again") || errors.Is(err, model.ErrNotReadBack) || slices.Contains(s.sent(), keyCopy) {
		t.Errorf("%v, sent %q", err, s.sent())
	}
}

// The switch said that it copied the key, so no later answer makes that doubtful.
func TestUploadHostKeyWithAWrongAnswerAtTheEnd(t *testing.T) {
	s := copySwitch{keys: "None"}
	s.then = func(command string) {
		if command == keyCopy {
			s.breakAt, s.breakAs, s.final = 1, ErrCliWrongAnswer, true
		}
	}
	_, err := keyWriter(t, &s, "m4300-24x").UploadSSHHostKeySCP(t.Context(), uploadKey(t), true)
	if !errors.Is(err, model.ErrNotReadBack) || !errors.Is(err, ErrCliWrongAnswer) || strings.Contains(err.Error(), "not known whether the switch accepted") ||
		!strings.Contains(err.Error(), "do not copy it again") {
		t.Errorf("%v, sent %q", err, s.sent())
	}
}
