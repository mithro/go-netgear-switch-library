package main

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// flagError hides what may be a secret in an error about the flags, as in "-phunter2",
// "---http-password=hunter2" and "--http-password:hunter2".
func flagError(cmd *cobra.Command, err error) error {
	var unknown *pflag.NotExistError
	if errors.As(err, &unknown) {
		name := unknown.GetSpecifiedName()
		if cmd == cmd.Root() { // it may be right, but in the wrong place
			all := allFlags(cmd)
			if unknown.GetSpecifiedShortnames() != "" && all.ShorthandLookup(name[:1]) != nil {
				return fmt.Errorf("-%s must come after its command", name[:1])
			}
			if unknown.GetSpecifiedShortnames() == "" && all.Lookup(name) != nil {
				return fmt.Errorf("--%s must come after its command", name)
			}
		}
		if unknown.GetSpecifiedShortnames() != "" {
			return fmt.Errorf("unknown shorthand flag: %q; the long flags start with two dashes", name[:1])
		}
		if flag := secretFlagIn(cmd.Root(), name); flag != "" && flag != name && !nearlyAnother(cmd.Root(), flag, name) {
			return fmt.Errorf("unknown flag: --%s with more text directly after it; there must be a space or = before the value", flag)
		}
	}
	var syntax *pflag.InvalidSyntaxError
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
	allFlags(root).VisitAll(func(f *pflag.Flag) {
		if _, ok := f.Value.(*secretFlag); ok {
			names = append(names, f.Name)
		}
	})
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

// nearlyAnother reports whether name, which starts with the secret flag, is rather a
// misspelt longer flag, as in "--http-password-fil" and "--community-files".
func nearlyAnother(root *cobra.Command, secret, name string) bool {
	found := false
	allFlags(root).VisitAll(func(f *pflag.Flag) {
		if strings.HasPrefix(f.Name, secret+"-") {
			cut := strings.HasPrefix(f.Name, name) && len(name) > len(secret)
			longer := strings.HasPrefix(name, f.Name) && len(name) <= len(f.Name)+2
			found = found || cut || longer
		}
	})
	return found
}

// allFlags returns the flags of all commands in one set.
func allFlags(root *cobra.Command) *pflag.FlagSet {
	all := pflag.NewFlagSet(root.Name(), pflag.ContinueOnError)
	add := func(f *pflag.Flag) {
		if all.Lookup(f.Name) != nil {
			return
		}
		same := *f
		if same.Shorthand != "" && all.ShorthandLookup(same.Shorthand) != nil {
			same.Shorthand = ""
		}
		all.AddFlag(&same)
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
	return all
}

// afterSecret is a word directly after the value of a secret flag. In
// "--http-password my hunter2" it is the rest of the secret.
type afterSecret struct {
	flag, word string
	ordinary   bool
}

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
			if name == "community" && next <= len(argv) && strings.TrimPrefix(argv[next-1], "--community=") == "public" {
				continue // everybody knows it, so nothing after it is a secret
			}
			if next < len(argv) && argv[next] == "--" {
				next++
			}
			if next < len(argv) && argv[next] != "" {
				found = append(found, afterSecret{"--" + name, argv[next], ordinary(root, argv[next])})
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
	if strings.HasPrefix(flag, "--") {
		return text == "unknown flag: "+flag || text == "bad flag syntax: "+flag
	}
	letter, ok := strings.CutPrefix(text, "unknown shorthand flag: ")
	return ok && strings.HasPrefix(flag, "-") && strings.Contains(flag[1:], letter[1:2])
}

// usageText returns text, an error about the arguments, or another one if text shows a
// word that may be part of a secret.
func (cc *cmdContext) usageText(text string) string {
	for _, after := range cc.afterSecrets {
		if after.in(text) {
			_, suggestions, found := strings.Cut(text, didYouMean) // names of commands
			if found {
				suggestions = didYouMean + suggestions
			}
			return fmt.Sprintf("the word after the value of %s is not valid there; if it belongs to the value, put quotes around the whole value%s", after.flag, suggestions)
		}
	}
	return text
}

const didYouMean = "\n\nDid you mean this?\n"

// errorText returns text, an error of the library, without such words. The rest can say
// what happened to the switch, so it stays. Without quotes a word counts only if it stands
// alone and has at least four letters, or "a" would be replaced everywhere.
func (cc *cmdContext) errorText(text string) string {
	for _, after := range cc.afterSecrets {
		if after.ordinary {
			continue
		}
		instead := "(the word after the value of " + after.flag + ")"
		for _, q := range after.quoted() {
			text = strings.ReplaceAll(text, q, instead)
		}
		if len(after.word) >= 4 {
			text = replaceWord(text, after.word, instead)
		}
	}
	return text
}

// replaceWord replaces word where no letter or digit is directly before or after it.
func replaceWord(text, word, instead string) string {
	inWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
	var b strings.Builder
	last := rune(' ') // before what is left of text
	for {
		i := strings.Index(text, word)
		if i < 0 {
			return b.String() + text
		}
		if i > 0 {
			last, _ = utf8.DecodeLastRuneInString(text[:i])
		}
		next, _ := utf8.DecodeRuneInString(text[i+len(word):])
		b.WriteString(text[:i])
		if inWord(last) || inWord(next) {
			b.WriteString(word)
		} else {
			b.WriteString(instead)
		}
		last, _ = utf8.DecodeLastRuneInString(word)
		text = text[i+len(word):]
	}
}

// ordinary reports whether word is a number or an address, or a word of the program's own
// language: a flag, a command, or what a command takes, as in "port PORT up|down".
func ordinary(root *cobra.Command, word string) bool {
	if _, err := strconv.Atoi(word); err == nil {
		return true
	}
	if _, err := netip.ParseAddr(word); err == nil {
		return true // an error can say where the switch may be now
	}
	if flag, ok := strings.CutPrefix(word, "--"); ok {
		name, _, _ := strings.Cut(flag, "=")
		return allFlags(root).Lookup(name) != nil
	}
	found := slices.Contains([]string{"http", "https", "ssh", "telnet", "auto"}, word)
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		words := strings.FieldsFunc(c.Use, func(r rune) bool { return strings.ContainsRune(" |[]", r) })
		found = found || slices.Contains(words, word) && word == strings.ToLower(word)
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
	return found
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
// value. In "--jsn --http-password hunter2 ports" the command would then be "hunter2". So
// this reads the flags of all commands.
func unknownCommand(root *cobra.Command, argv []string, err error) error {
	root.InitDefaultHelpFlag()
	rootErr := root.ParseFlags(argv)
	all := allFlags(root)
	parseErr := all.Parse(argv)
	args := all.Args() // those before the unknown flag, if there is one
	if len(args) > 0 {
		var early *pflag.NotExistError
		if cmd, _, err := root.Find(args[:1]); err == nil && cmd != root && errors.As(rootErr, &early) {
			return flagError(root, rootErr)
		}
	}
	switch {
	case len(args) == 0 && parseErr != nil:
		return flagError(root, parseErr)
	case len(args) > 0 && strings.HasPrefix(err.Error(), fmt.Sprintf("unknown command %q", args[0])):
		return err
	case len(args) > 0:
		text := fmt.Sprintf("unknown command %q for %q", args[0], root.CommandPath())
		if names := root.SuggestionsFor(args[0]); len(names) > 0 {
			text += didYouMean + "\t" + strings.Join(names, "\n\t") + "\n"
		}
		return errors.New(text)
	}
	return errors.New("unknown command")
}
