package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

// flagError hides what may be a secret in an error about the flags, as in "-phunter2" and
// "---http-password=hunter2".
func flagError(_ *cobra.Command, err error) error {
	var short interface {
		error
		GetSpecifiedName() string
		GetSpecifiedShortnames() string
	}
	if errors.As(err, &short) && short.GetSpecifiedShortnames() != "" {
		return fmt.Errorf("unknown shorthand flag: %q; the long flags start with two dashes", short.GetSpecifiedName()[:1])
	}
	var syntax interface {
		error
		GetSpecifiedFlag() string
	}
	if errors.As(err, &syntax) {
		flag, _, _ := strings.Cut(syntax.GetSpecifiedFlag(), "=")
		return fmt.Errorf("bad flag syntax: %s", flag)
	}
	return err
}

// unknownCommand returns the error for arguments in which cobra found no command. Cobra
// looks for one before it reads the flags, and takes what follows an unknown flag for its
// value. In "--jsn --http-password hunter2 ports" the command would then be "hunter2".
func unknownCommand(root *cobra.Command, argv []string, err error) error {
	root.InitDefaultHelpFlag()
	parseErr := root.ParseFlags(argv)
	args := root.Flags().Args() // those before the unknown flag, if there is one
	switch {
	case len(args) == 0 && parseErr != nil:
		return flagError(root, parseErr)
	case len(args) > 0 && strings.HasPrefix(err.Error(), fmt.Sprintf("unknown command %q", args[0])):
		return err
	case len(args) > 0:
		return fmt.Errorf("unknown command %q for %q", args[0], root.CommandPath())
	}
	return errors.New("unknown command")
}
