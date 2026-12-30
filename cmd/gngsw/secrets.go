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

// secretFlag is the value of a flag that takes a secret, or can hold one. It warns while
// the arguments are parsed, since others could see them whatever the command does next.
type secretFlag struct {
	dest   *string
	secret func(value string) bool
	warn   func() // called once
}

func (f *secretFlag) String() string { return *f.dest }
func (f *secretFlag) Type() string   { return "string" }
func (f *secretFlag) Set(v string) error {
	if *f.dest = v; f.warn != nil && f.secret(v) {
		f.warn()
		f.warn = nil
	}
	return nil
}

func (cc *cmdContext) secretFlag(dest *string, flag, instead string, secret func(string) bool) *secretFlag {
	return &secretFlag{dest, secret, func() {
		_, _ = fmt.Fprintf(cc.app.Stderr, "warning: other users of this computer may be able to see what is given with %s, in the list of processes; use %s\n", flag, instead)
	}}
}

func notEmpty(value string) bool { return value != "" }

// notPublic leaves out the read community "public", which everybody knows.
func notPublic(value string) bool { return value != "" && value != "public" }

// hasPassword finds "user:password@host".
func hasPassword(source string) bool {
	url := "scp://" + source
	return fastpath.HideSCPPassword(url) != url
}

// readSecrets reads the files that the flags name, unless the command needs none.
func (cc *cmdContext) readSecrets() error {
	f := cc.flags
	for _, s := range []struct {
		flag  string
		value *string
		file  string
	}{
		{"--community-file", &f.community, f.communityFile},
		{"--write-community-file", &f.writeCommunity, f.writeCommunityFile},
		{"--http-password-file", &f.httpPassword, f.httpPasswordFile},
	} {
		if s.file == "" || f.noCredentials {
			continue
		}
		secret, err := cc.readSecret(s.flag, s.file)
		if err != nil {
			return err
		}
		*s.value = secret
	}
	return nil
}

// readSecret reads the file, or a line of standard input, that flag names.
func (cc *cmdContext) readSecret(flag, path string) (string, error) {
	if path == "-" {
		if cc.stdinFlag != "" {
			return "", fmt.Errorf("%w: %s and %s both have \"-\"", errStdinTwice, cc.stdinFlag, flag)
		}
		cc.stdinFlag = flag
	}
	files := resolve.SecretFiles{Stdin: cc.input(), StdinFile: cc.app.StdinFile, Notice: func(text string) {
		_, _ = fmt.Fprintln(cc.app.Stderr, text)
	}}
	secret, warning, err := files.Read(flag, path)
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
