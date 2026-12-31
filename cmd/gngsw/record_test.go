package main

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
)

// runRecordCmd runs gngsw with a terminal at standard input, or without one.
func runRecordCmd(t *testing.T, terminal bool, typed string, factory func(resolve.Params) (*netgearswitch.Switch, error), argv ...string) (code int, out, errOut string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	app := &App{Stdout: &stdout, Stderr: &stderr, Stdin: bufio.NewReader(strings.NewReader(typed)), SwitchFactory: factory, RecordPause: time.Millisecond}
	if terminal {
		device, err := os.Open(os.DevNull) // a character device, like a terminal
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = device.Close() }()
		app.StdinFile = device
	}
	code = Run(argv, app)
	return code, stdout.String(), stderr.String()
}

func TestRecordCommand(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps", netgearswitch.WithBackend(netgearswitch.BackendSNMP))
	factory := snmpSwitchFactory(sw)
	parent := t.TempDir()
	directory := filepath.Join(parent, "recording")
	for name, tt := range map[string]struct {
		terminal bool
		typed    string
		args     []string
		code     int
		out, err string
	}{
		"dry run":             {false, "", []string{"record", directory, "--dry-run"}, safety.ExitOK, "GETNEXT for each row below 1.3.6.1.2.1.1\n", ""},
		"no terminal":         {false, "y\n", []string{"record", directory}, safety.ExitUsage, "", "--yes"},
		"no":                  {true, "n\n", []string{"record", directory}, safety.ExitError, "", "nothing was sent"},
		"no answer":           {true, "", []string{"record", directory}, safety.ExitError, "", "nothing was sent"},
		"JSON":                {true, "y\n", []string{"--json", "record", directory}, safety.ExitUsage, "", "--json"},
		"existing directory":  {true, "y\n", []string{"record", parent}, safety.ExitError, "", "new directory"},
		"no such port":        {true, "y\n", []string{"record", directory, "--port", "99"}, safety.ExitError, "", "no port 99"},
		"what is left out":    {true, "n\n", []string{"record", directory}, safety.ExitError, "", "not over telnet: only snmp was asked for"},
		"number and duration": {true, "n\n", []string{"record", directory}, safety.ExitError, "", "gsm7252ps at 127.0.0.1"},
	} {
		code, out, errOut := runRecordCmd(t, tt.terminal, tt.typed, factory, tt.args...)
		if code != tt.code || !strings.Contains(out, tt.out) || !strings.Contains(errOut, tt.err) || tt.out == "" && out != "" {
			t.Errorf("%s: exit %d\n%s\n%s", name, code, out, errOut)
		}
		if entries, err := os.ReadDir(parent); err != nil || len(entries) != 0 {
			t.Fatalf("%s: something was written, %v", name, err)
		}
	}

	code, out, errOut := runRecordCmd(t, true, "y\n", factory, "record", directory, "--hide-names")
	if code != safety.ExitOK || !strings.HasPrefix(out, "PRIVATE until") || !strings.Contains(errOut, "over snmp") || !strings.Contains(errOut, "[y/N]") {
		t.Errorf("exit %d\n%s\n%s", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(directory, "snmp.jsonl")); err != nil {
		t.Error(err)
	}
	code, _, errOut = runRecordCmd(t, false, "", factory, "record", filepath.Join(parent, "second"), "--yes")
	if code != safety.ExitOK {
		t.Errorf("--yes without a terminal: exit %d\n%s", code, errOut)
	}
}

// A dry run asks for no credential, of any model.
func TestRecordDryRunNeedsNoCredentials(t *testing.T) {
	for _, m := range netgearswitch.Models() {
		var out, errOut bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errOut, Stdin: strings.NewReader(""), Env: func(string) (string, bool) { return "", false }, Prompt: func(string) (string, error) {
			t.Errorf("%s: a community was asked for", m.Key)
			return "", nil
		}}
		if code := Run([]string{"--model", m.Key, "--host", "192.0.2.1", "record", "x", "--dry-run"}, app); code != safety.ExitOK || !strings.Contains(out.String(), "over ") {
			t.Errorf("%s: exit %d\n%s\n%s", m.Key, code, out.String(), errOut.String())
		}
	}
}

// The plan says what the pins do, and what is not protected.
func TestRecordPlanSaysWhatPinsDo(t *testing.T) {
	key, certificate := "SHA256:"+strings.Repeat("A", 43), strings.Repeat("ab", 32)
	for name, tt := range map[string]struct {
		args      []string
		want, not []string
	}{
		"both pinned": {
			[]string{"--model", "m4300-16x", "--ssh-host-key-sha256", key, "--https-certificate-sha256", certificate},
			[]string{"first read the HTTPS certificate, without a login, and send nothing else if", "first read the SSH host key, without a login, and send nothing else if", "requests, one after the other; none of them sets anything\n"},
			[]string{"is not checked", "PASSWORD"},
		},
		"only the key": {
			[]string{"--model", "m4300-16x", "--ssh-host-key-sha256", key, "--backend", "http"},
			[]string{"warning: an SSH host key is pinned for this switch, but the PASSWORD goes over the web UI, where no certificate is pinned"},
			[]string{"is not checked"},
		},
		"a login that saves": {
			[]string{"--model", "gsm7228ps", "--backend", "http"},
			[]string{"warning: every web login makes this switch SAVE its running configuration"},
			[]string{"nothing is changed", "changes nothing", "none of them sets anything"},
		},
		"key and plain HTTP": {
			[]string{"--model", "gsm7252ps", "--ssh-host-key-sha256", key, "--backend", "http"},
			[]string{"but the PASSWORD goes over the web UI, which is not encrypted", "first read the SSH host key, without a login, and send"},
			[]string{"is not checked"},
		},
	} {
		var out, errOut bytes.Buffer
		app := &App{Stdout: &out, Stderr: &errOut, Stdin: strings.NewReader(""), Env: func(string) (string, bool) { return "", false }}
		code := Run(append(tt.args, "--host", "192.0.2.1", "record", "x", "--dry-run"), app)
		text := out.String() + errOut.String()
		if code != safety.ExitOK {
			t.Errorf("%s: exit %d", name, code)
		}
		for _, want := range tt.want {
			if strings.Count(text, want) != 1 {
				t.Errorf("%s: %q is there %d times in\n%s", name, want, strings.Count(text, want), text)
			}
		}
		for _, not := range tt.not {
			if strings.Contains(text, not) {
				t.Errorf("%s: %q is in\n%s", name, not, text)
			}
		}
	}
}

// Trouble gives a failure, and the summary all the same.
func TestRecordCommandAfterTrouble(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps", netgearswitch.WithBackend(netgearswitch.BackendSNMP), netgearswitch.WithSNMPCommunity("not-this-one"))
	code, out, errOut := runRecordCmd(t, false, "", snmpSwitchFactory(sw), "record", filepath.Join(t.TempDir(), "r"), "--yes")
	if code != safety.ExitError || !strings.Contains(out, "NOT COMPLETE") || !strings.Contains(errOut, "error: ") || strings.Contains(out+errOut, "not-this-one") {
		t.Errorf("exit %d\n%s\n%s", code, out, errOut)
	}
}
