package main

import (
	"bufio"
	"errors"
	"fmt"

	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/fastpath"
)

var errStdinTwice = errors.New("only one secret can be read from standard input")

// fileFlag is the value of a flag that names a file. An empty name, as from a shell
// variable that is not set, must not be the same as no flag.
type fileFlag struct{ dest *string }

func (f fileFlag) String() string { return *f.dest }
func (f fileFlag) Type() string   { return "string" }
func (f fileFlag) Set(v string) error {
	if v == "" {
		return errors.New("the name of the file is empty")
	}
	*f.dest = v
	return nil
}

// readSecrets warns about secrets among the arguments, and reads the files of the
// flags for the others, unless the command needs none.
func (cc *cmdContext) readSecrets() error {
	f := cc.flags
	for _, s := range []struct {
		flag  string
		value *string
		file  string
	}{
		{"--community", &f.community, f.communityFile},
		{"--write-community", &f.writeCommunity, f.writeCommunityFile},
		{"--http-password", &f.httpPassword, f.httpPasswordFile},
	} {
		// Everybody knows the read community "public".
		if *s.value != "" && (s.flag != "--community" || *s.value != "public") {
			cc.warnAboutArgument(s.flag, s.flag+"-file FILE")
		}
		if s.file == "" || f.noCredentials {
			continue
		}
		secret, err := cc.readSecret(s.flag+"-file", s.file)
		if err != nil {
			return err
		}
		*s.value = secret
	}
	return nil
}

func (cc *cmdContext) warnAboutArgument(flag, instead string) {
	_, _ = fmt.Fprintf(cc.app.Stderr, "warning: other users of this computer can see what is given with %s in the list of processes; use %s\n", flag, instead)
}

// readSecret reads the file, or a line of standard input, that flag names.
func (cc *cmdContext) readSecret(flag, path string) (string, error) {
	if path == "-" {
		if cc.stdinFlag != "" {
			return "", fmt.Errorf("%w: %s and %s both have \"-\"", errStdinTwice, cc.stdinFlag, flag)
		}
		cc.stdinFlag = flag
	}
	secret, warning, err := resolve.ReadSecretFile(flag, path, cc.input())
	if warning != "" {
		_, _ = fmt.Fprintln(cc.app.Stderr, "warning: "+warning)
	}
	return secret, err
}

// input is standard input. Everything reads it through the same buffer, so that a
// secret on the first line leaves the next one for a question.
func (cc *cmdContext) input() *bufio.Reader {
	if cc.stdin == nil {
		cc.stdin = bufio.NewReader(cc.app.Stdin)
	}
	return cc.stdin
}

// warnAboutSCPSource warns about "user:password@host".
func (cc *cmdContext) warnAboutSCPSource(source string) {
	if url := "scp://" + source; fastpath.HideSCPPassword(url) != url {
		cc.warnAboutArgument("--scp-source", "USER@HOST and --scp-password-file FILE")
	}
}
