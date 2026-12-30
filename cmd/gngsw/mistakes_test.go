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
		"--http-password-file x --verbose prts":                               `unknown command "prts" for "gngsw"`,
		"--http-password:hunter2 ports":                                       "unknown flag: --http-password with more text",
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
	const unexpected = "a word after the value of --http-password was not expected; put quotes around a value with spaces"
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
		"ports --write-community my hunter2":                      "a word after the value of --write-community was not expected",
		"upload-certificate-scp --scp-source my:x@host hunter2":   "a word after the value of --scp-source was not expected",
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
	cc := &cmdContext{afterSecrets: []afterSecret{{"--http-password", "hunter2"}}}
	if got := cc.errorText(`the name may be "hunter2" now, read it back`); got != "the name may be (the word after the value of --http-password) now, read it back" {
		t.Errorf("error of the library: %s", got)
	}
}
