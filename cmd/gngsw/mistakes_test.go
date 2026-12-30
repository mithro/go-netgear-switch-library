package main

import (
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
)

// A mistake in one flag must not make the program print the value of another.
func TestMistakesDoNotShowSecrets(t *testing.T) {
	for line, want := range map[string]string{
		"--jsn --http-password hunter2 ports":                                 "unknown flag: --jsn",
		"--jsn --community hunter2 ports":                                     "unknown flag: --jsn",
		"--jsn --write-community hunter2 ports":                               "unknown flag: --jsn",
		"--dry-run --scp-source user:hunter2@host upload-certificate-scp":     "unknown flag: --dry-run",
		"--jsn --http-password hunter2":                                       "unknown flag: --jsn",
		"--jsn --http-password=hunter2 ports":                                 "unknown flag: --jsn",
		"--http-pasword hunter2 ports":                                        "unknown flag: --http-pasword",
		"--http-pasword=hunter2 ports":                                        "unknown flag: --http-pasword",
		"-http-password hunter2 ports":                                        `unknown shorthand flag: "t"`,
		"-http-password=hunter2 ports":                                        `unknown shorthand flag: "t"`,
		"ports -phunter2":                                                     `unknown shorthand flag: "p"`,
		"ports ---http-password=hunter2":                                      "bad flag syntax: ---http-password",
		"ports --jsn --http-password hunter2":                                 "unknown flag: --jsn",
		"prts --jsn --http-password hunter2":                                  `unknown command "prts" for "gngsw"`,
		"- --jsn --http-password hunter2":                                     `unknown command "-" for "gngsw"`,
		"--http-password hunter2 prts":                                        `unknown command "prts" for "gngsw"`,
		"prts --http-password hunter2 --help":                                 `unknown command "prts" for "gngsw"`,
		"--http-password hunter2 --community-file x --community hunter2 port": "community",
	} {
		code, stdout, stderr := runCLI(strings.Fields(line), "", dummySwitchFactory(t, "gsm7252ps"))
		if code != safety.ExitUsage || stdout != "" || !strings.Contains(stderr, want) || strings.Contains(stderr, "hunter2") {
			t.Errorf("%s: exit %d, %s%s, want %q", line, code, stdout, stderr, want)
		}
		if strings.Contains(line, "--http-password hunter2 prts") && !strings.Contains(stderr, "Did you mean this?") {
			t.Errorf("%s: %s, want a suggestion", line, stderr)
		}
	}
}
