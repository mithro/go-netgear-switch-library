package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
)

// A mistake in one flag must not make the program print the value of another.
func TestMistakesDoNotShowSecrets(t *testing.T) {
	for line, want := range map[string]string{
		"--jsn --http-password hunter2 ports":                                 "unknown flag: --jsn",
		"--jsn --community hunter2 ports":                                     "unknown flag: --jsn",
		"--jsn --write-community hunter2 ports":                               "unknown flag: --jsn",
		"--dry-run --scp-source user:hunter2@host upload-certificate-scp":     "--dry-run must come after its command",
		"--jsn --http-password hunter2":                                       "unknown flag: --jsn",
		"--jsn --http-password=hunter2 ports":                                 "unknown flag: --jsn",
		"port --scp-source hunter2 5 up":                                      "unknown flag: --scp-source\n",
		"--http-pasword hunter2 ports":                                        "unknown flag: --http-pasword",
		"--http-pasword=hunter2 ports":                                        "unknown flag: --http-pasword",
		"-http-password hunter2 ports":                                        `unknown shorthand flag: "t"`,
		"-http-password=hunter2 ports":                                        `unknown shorthand flag: "t"`,
		"ports -phunter2":                                                     `unknown shorthand flag: "p"`,
		"ports ---http-password=hunter2":                                      "bad flag syntax: ---http-password",
		"ports --jsn --http-password hunter2":                                 "unknown flag: --jsn",
		"prts --jsn --http-password hunter2":                                  `unknown command "prts" for "gngsw"`,
		"- --jsn --http-password hunter2":                                     `unknown command "-" for "gngsw"`,
		"--http-password-file x --verbose prts":                               `unknown command "prts" for "gngsw"`,
		"--http-password:hunter2 ports":                                       "unknown flag: --http-password with more text",
		"--community-filehunter2 ports":                                       "unknown flag: --community with more text",
		"--http-password-hunter2 ports":                                       "unknown flag: --http-password with more text",
		"--http-passwordhunter2 ports":                                        "unknown flag: --http-password with more text",
		"ports --write-community:hunter2":                                     "unknown flag: --write-community with more text",
		"upload-certificate-scp --scp-sourceuser:hunter2@host":                "unknown flag: --scp-source with more text",
		"ports ---http-passwordhunter2":                                       "bad flag syntax: ---http-password",
		"prts --http-password hunter2 --help":                                 `unknown command "prts" for "gngsw"`,
		"--http-password hunter2 --community-file x --community hunter2 port": "community",
	} {
		code, stdout, stderr := runCLI(strings.Fields(line), "", dummySwitchFactory(t, "gsm7252ps"))
		if code != safety.ExitUsage || stdout != "" || !strings.Contains(stderr, want) || strings.Contains(stderr, "hunter2") {
			t.Errorf("%s: exit %d, %s%s, want %q", line, code, stdout, stderr, want)
		}
		if strings.Contains(line, "--verbose prts") && !strings.Contains(stderr, "Did you mean this?") {
			t.Errorf("%s: %s, want a suggestion", line, stderr)
		}
	}
}

// Without quotes around a value with spaces, the next word is a part of the secret too.
func TestTheRestOfASecretIsNotShown(t *testing.T) {
	const unexpected = "the word after the value of --http-password is not valid there; if it belongs to the value, put quotes around the whole value"
	for line, want := range map[string]string{
		"--http-password my hunter2":                              unexpected,
		"--http-password my hunter2 ports":                        unexpected,
		"--http-password=my hunter2 ports":                        unexpected,
		"ports --http-password my hunter2":                        unexpected,
		"help --http-password my hunter2":                         unexpected,
		"poe --http-password my hunter2 on":                       unexpected,
		"poe 5 --http-password my hunter2":                        unexpected,
		"port --http-password my hunter2 up":                      unexpected,
		"port 5 --http-password my hunter2":                       unexpected,
		"set-service --http-password my hunter2 on":               unexpected,
		"vlan create --http-password my hunter2 x":                unexpected,
		"ports --http-password my --hunter2":                      unexpected,
		"ports --http-password my --hunter2=3":                    unexpected,
		"ports --http-password my ---hunter2":                     unexpected,
		"ports --http-password my -hunter2":                       unexpected,
		"ports --http-password my -- hunter2":                     unexpected,
		"ports --write-community my hunter2":                      "the word after the value of --write-community is not valid there",
		"upload-certificate-scp --scp-source my:x@host hunter2":   "the word after the value of --scp-source is not valid there",
		"ip set --http-password my hunter2 255.0.0.0 x --dry-run": "", // whatever it says
		"port 5 sideways --http-password my":                      `invalid state "sideways"`,
		"help prts --http-password my":                            `unknown help topic "prts"`,
	} {
		code, stdout, stderr := runCLI(strings.Fields(line), "", dummySwitchFactory(t, "gsm7252ps"))
		if want != "" && (code != safety.ExitUsage || stdout != "" || !strings.Contains(stderr, want)) || strings.Contains(stderr, "hunter2") {
			t.Errorf("%s: exit %d, %s%s, want %q", line, code, stdout, stderr, want)
		}
	}
	if code, stdout, _ := runCLI([]string{"help", "vlan", "set"}, "", nil); code != safety.ExitOK || !strings.Contains(stdout, "gngsw vlan set VLAN PORT MODE") {
		t.Errorf("help of a command: exit %d, %s", code, stdout)
	}
	// What became of the switch must not be lost with the word.
	cc := &cmdContext{afterSecrets: []afterSecret{{flag: "--http-password", word: "hunter2"}}}
	for text, want := range map[string]string{
		"`hunter2`": "X", "'hunter2'": "X", "hunter2: unknown": "X: unknown", "hunter22, hunter2": "hunter22, X", "ahunter2 hunter2hunter2 hunter2": "ahunter2 hunter2hunter2 X",
	} {
		if got := cc.errorText(text); got != strings.ReplaceAll(want, "X", "(the word after the value of --http-password)") {
			t.Errorf("%s became %s", text, got)
		}
	}
	if got := cc.errorText(`the name may be "hunter2" now, read it back`); got != "the name may be (the word after the value of --http-password) now, read it back" {
		t.Errorf("error of the library: %s", got)
	}
}

// The usual mistakes must still be named, also next to a secret.
func TestMistakesAreNamed(t *testing.T) {
	const notValid = "the word after the value of --http-password is not valid there"
	for line, want := range map[string][]string{
		"--http-password":                                 {"flag needs an argument: --http-password"},
		"--community":                                     {"flag needs an argument: --community"},
		"ports --http-password-file":                      {"flag needs an argument: --http-password-file"},
		"--http-password x prts":                          {notValid, "Did you mean this?", "ports"},
		"--http-password x --bogus ports":                 {notValid},
		"--http-password x --host h --hostt y ports":      {"unknown flag: --hostt"},
		"--http-password x -v ports -q":                   {`unknown shorthand flag: "q"`},
		"--cert x uplod-certificate-scp":                  {`unknown command "uplod-certificate-scp"`, "upload-certificate-scp"},
		"--port 5 evnts":                                  {`unknown command "evnts"`, "events"},
		"--dry-run prts 5":                                {`unknown command "prts"`, "ports"},
		"--scp-source a@b uplod-certificate-scp":          {"the word after the value of --scp-source is not valid there", "upload-certificate-scp"},
		"--community-files x ports":                       {"unknown flag: --community-files"},
		"--http-password-fil x ports":                     {"unknown flag: --http-password-fil"},
		"-y port 2 up":                                    {"-y must come after its command"},
		"--yes port 2 up":                                 {"--yes must come after its command"},
		"--dry-run prts --http-password x":                {"--dry-run must come after its command"},
		"--config x --yes ports":                          {"--yes must come after its command"},
		"--scp-source u:p@h --jsn upload-certificate-scp": {"--scp-source must come after its command"},
		"ports --dry-run":                                 {"unknown flag: --dry-run"},
		"--dry-run --cert x upload-certificate-scp":       {"--dry-run must come after its command"},
	} {
		code, stdout, stderr := runCLI(strings.Fields(line), "", dummySwitchFactory(t, "gsm7252ps"))
		if code != safety.ExitUsage || stdout != "" || strings.Contains(stderr, "more text") {
			t.Errorf("%s: exit %d, %s%s", line, code, stdout, stderr)
		}
		for _, w := range want {
			if !strings.Contains(stderr, w) {
				t.Errorf("%s: %s, want %q", line, stderr, w)
			}
		}
	}
}

// A flag that takes a value in one command and none in another would make allFlags misread
// the arguments.
func TestFlagsOfAllCommandsAgree(t *testing.T) {
	root := newRootCmd(&cmdContext{app: &App{}, flags: &globalFlags{}})
	all := allFlags(root)
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		c.Flags().VisitAll(func(f *pflag.Flag) {
			if got := all.Lookup(f.Name); got == nil || got.NoOptDefVal != f.NoOptDefVal {
				t.Errorf("--%s of %s takes a value, or not, unlike elsewhere", f.Name, c.CommandPath())
			}
		})
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

// Errors of the library leave out the rest of a secret, but not the program's own words.
func TestLibraryErrorsDoNotShowSecrets(t *testing.T) {
	fails := func(resolve.Params) (*netgearswitch.Switch, error) {
		return nil, fmt.Errorf("outer hunter2: %w", errors.New(`the port "up" and hunter2`))
	}
	for _, line := range []string{
		"describe --http-password my hunter2 x", "capture --http-password my hunter2",
		"describe -v --http-password my hunter2 x", "capture --verbose --http-password my hunter2",
	} {
		_, stdout, stderr := runCLI(strings.Fields(line), "", fails)
		if strings.Contains(stdout+stderr, "hunter2") {
			t.Errorf("%s: %s%s", line, stdout, stderr)
		}
	}
	if _, _, stderr := runCLI(strings.Fields("port 5 --http-password my up"), "", fails); !strings.Contains(stderr, `the port "up"`) {
		t.Errorf("an ordinary word is gone: %s", stderr)
	}
	if _, _, stderr := runCLI(strings.Fields("support --http-password my zebra"), "", nil); strings.Contains(stderr, "zebra") {
		t.Errorf("support: %s", stderr)
	}
	root := newRootCmd(&cmdContext{app: &App{}, flags: &globalFlags{}})
	for word, want := range map[string]bool{"5000": true, "192.0.2.1": true, "fe80::1": true, "up": true, "ports": true, "--json": true, "hunter2": false, "--hunter2": false, "PORT": false} {
		if got := ordinary(root, word); got != want {
			t.Errorf("ordinary(%q) = %v", word, got)
		}
	}
	for line, want := range map[string]int{"--community public out.json": 0, "--community=public out.json": 0, "--community secret out.json": 1, "--community public": 0, "--community": 0} {
		if got := wordsAfterSecrets(root, strings.Fields(line)); len(got) != want {
			t.Errorf("%s: %v", line, got)
		}
	}
	// The action of a write reports its errors elsewhere.
	var errOut strings.Builder
	cc := &cmdContext{app: &App{Stdout: io.Discard, Stderr: &errOut, Stdin: strings.NewReader("")}, flags: &globalFlags{verbose: true},
		afterSecrets: []afterSecret{{flag: "--http-password", word: "hunter2"}}}
	sw, err := dummySwitchFactory(t, "gsm7252ps")(resolve.Params{})
	if err != nil {
		t.Fatal(err)
	}
	if err := cc.runWriteWithSwitch(sw, &writeFlags{yes: true}, "x", "", func(context.Context, *netgearswitch.Switch) error {
		return fmt.Errorf("outer: %w", errors.New(`the name may be "hunter2" now`))
	}); err != nil || strings.Contains(errOut.String(), "hunter2") || strings.Count(errOut.String(), "the name may be (the word") != 3 {
		t.Errorf("write: %v, %s", err, errOut.String())
	}
}

// Two commands with the same operation would mean that one entry is wrong.
func TestOperationsAreDifferent(t *testing.T) {
	seen := map[string]string{}
	for command, op := range operations {
		if other := seen[op]; other != "" {
			t.Errorf("%s and %s are both %s", command, other, op)
		}
		seen[op] = command
	}
}
