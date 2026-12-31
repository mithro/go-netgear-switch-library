package fastpath

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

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
}

func (s *copySwitch) Run(ctx context.Context, command string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%w: %w", errCancelledFirst, err)
	}
	if s.lost && slices.Contains(s.calls, keyCopy) && s.renewed == 0 {
		return "", ErrCliTransport
	}
	s.calls = append(s.calls, command)
	switch command {
	case "show ip ssh":
		page := sshPage(map[bool]string{true: "Enabled", false: "Disabled"}[s.ssh], s.keys, "None")
		return strings.Replace(page, ".. 0", fmt.Sprintf(".. %d", s.sessions), 1), nil
	case "show ip http":
		return "HTTP Mode (Unsecure): ... Enabled\nHTTP Mode (Secure): ... Disabled", nil
	case "show telnetcon":
		return "Telnet Server Admin Mode.... Enable\nAllow New Telnet Sessions.... Yes", nil
	case "show port all":
		return s.ports, nil
	case "ip ssh server enable":
		s.ssh = !s.stuck
	case "no ip ssh server enable":
		s.ssh = false
	}
	return "", nil
}

func (s *copySwitch) Renew(error) { s.renewed++ }

func (s *copySwitch) RunSCPCopy(ctx context.Context, command, _ string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("%w: %w", errCancelledFirst, err)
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
		"refused":                  {copySwitch{copied: fmt.Errorf("%w: not valid", ErrCliCommandRejected)}, all, "SSH is on, as it was before", true},
		"not sent":                 {copySwitch{copied: fmt.Errorf("%w: busy", ErrNotSent)}, all, "nothing was copied or changed", true},
		"not known":                {copySwitch{copied: ErrCliTransport}, all[:2], "NOT KNOWN; do not send it again", false},
		"out of step":              {copySwitch{copied: fmt.Errorf("%w: what", ErrCliWrongAnswer)}, all[:2], "NOT KNOWN", false},
		"SSH stays off":            {copySwitch{stuck: true}, all, "do not copy it again, but SSH was turned off", false},
		"open session":             {copySwitch{sessions: 1}, []string{all[0], all[2]}, "no key was copied: ", true},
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
	}
	// Ctrl-C during the copy must not leave SSH off.
	ctx, cancel := context.WithCancel(t.Context())
	s := copySwitch{ssh: true, keys: "RSA"}
	s.then = func(string) { cancel() }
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
