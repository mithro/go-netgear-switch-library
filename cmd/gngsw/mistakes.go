package main

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// flagError hides what may be a secret in an error about the flags, as in "-phunter2",
// "---http-password=hunter2" and "--http-password:hunter2".
func flagError(cmd *cobra.Command, err error) error {
	var unknown interface {
		error
		GetSpecifiedName() string
		GetSpecifiedShortnames() string
	}
	if errors.As(err, &unknown) {
		name := unknown.GetSpecifiedName()
		if unknown.GetSpecifiedShortnames() != "" {
			return fmt.Errorf("unknown shorthand flag: %q; the long flags start with two dashes", name[:1])
		}
		if flag := secretFlagIn(cmd.Root(), name); flag != "" {
			return fmt.Errorf("unknown flag: --%s with more text directly after it; there must be a space or = before the value", flag)
		}
	}
	var syntax interface {
		error
		GetSpecifiedFlag() string
	}
	if errors.As(err, &syntax) {
		flag, _, _ := strings.Cut(syntax.GetSpecifiedFlag(), "=")
		if known := secretFlagIn(cmd.Root(), strings.TrimLeft(flag, "-")); known != "" {
			flag = "---" + known
		}
		return fmt.Errorf("bad flag syntax: %s", flag)
	}
	return err
}

// secretFlags returns the names of all flags that take a secret, the longest first.
func secretFlags(root *cobra.Command) []string {
	var names []string
	add := func(f *pflag.Flag) {
		if _, ok := f.Value.(*secretFlag); ok && !slices.Contains(names, f.Name) {
			names = append(names, f.Name)
		}
	}
	root.PersistentFlags().VisitAll(add)
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		c.Flags().VisitAll(add)
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
	slices.SortFunc(names, func(a, b string) int { return len(b) - len(a) })
	return names
}

// secretFlagIn returns the secret flag that text starts with, or "".
func secretFlagIn(root *cobra.Command, text string) string {
	for _, name := range secretFlags(root) {
		if strings.HasPrefix(text, name) {
			return name
		}
	}
	return ""
}

// afterSecret is a word directly after the value of a secret flag. In
// "--http-password my hunter2" it is the rest of the secret.
type afterSecret struct{ flag, word string }

func wordsAfterSecrets(root *cobra.Command, argv []string) []afterSecret {
	var found []afterSecret
	for _, name := range secretFlags(root) {
		for i, arg := range argv {
			next := i + 2
			if strings.HasPrefix(arg, "--"+name+"=") {
				next = i + 1
			} else if arg != "--"+name {
				continue
			}
			if next < len(argv) && argv[next] == "--" {
				next++
			}
			if next < len(argv) && argv[next] != "" {
				found = append(found, afterSecret{"--" + name, argv[next]})
			}
		}
	}
	return found
}

// quoted returns the ways in which a message can quote a word.
func (a afterSecret) quoted() []string {
	return []string{strconv.Quote(a.word), "`" + a.word + "`", "'" + a.word + "'"}
}

// in reports whether text, an error about the arguments, shows the word.
func (a afterSecret) in(text string) bool {
	for _, q := range a.quoted() {
		if strings.Contains(text, q) {
			return true
		}
	}
	flag, _, _ := strings.Cut(a.word, "=")
	switch {
	case strings.HasPrefix(flag, "--"):
		return strings.HasPrefix(text, "unknown flag: "+flag) || strings.HasPrefix(text, "bad flag syntax: "+flag)
	case strings.HasPrefix(flag, "-"):
		return strings.HasPrefix(text, "unknown shorthand flag: ")
	}
	return false
}

// usageText returns text, an error about the arguments, or another one if text shows a
// word that may be part of a secret.
func (cc *cmdContext) usageText(text string) string {
	for _, after := range cc.afterSecrets {
		if after.in(text) {
			return fmt.Sprintf("a word after the value of %s was not expected; put quotes around a value with spaces", after.flag)
		}
	}
	return text
}

// errorText returns text, an error of the library, without such words. The rest can say
// what happened to the switch, so it stays.
func (cc *cmdContext) errorText(text string) string {
	for _, after := range cc.afterSecrets {
		for _, q := range after.quoted() {
			text = strings.ReplaceAll(text, q, "(the word after the value of "+after.flag+")")
		}
	}
	return text
}

// helpTopic is the check of the arguments of "gngsw help". Cobra would print all of them.
func helpTopic(cmd *cobra.Command, args []string) error {
	if _, _, err := cmd.Root().Find(args); err != nil {
		return fmt.Errorf("unknown help topic %q", args[0])
	}
	return nil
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
