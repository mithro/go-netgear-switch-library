// input.go checks text from the caller before it goes to a switch.
//
// A shell acts on characters, not only on whole commands. A line break ends a
// command, so a name containing one could carry a second command. "?" asks for
// help at once, and a help request has run the unfinished command it was typed
// after: `flowcontrol ?` turned flow control on, on a live GSM7252PS (Python
// protocols/cli/commands.py, port_flow_control_cmd). None of these can be
// escaped in any way that has been measured, so they are refused.

package fastpath

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// promptInTextRE matches text that ShellDriver would take for the prompt, and
// so for the end of a command's output, when the switch echoes it.
var promptInTextRE = regexp.MustCompile(`\)\s*(?:\([^)]*\)\s*)?[#>]`)

// scpPasswordInURLRE matches the password in scp://user:password@host.
var scpPasswordInURLRE = regexp.MustCompile(`(scp://[^:@]*:).*@`)

// HideSCPPassword returns text with the password of an scp:// URL,
// "scp://user:password@host", replaced by "***". The errors of this package
// have passed through it.
func HideSCPPassword(text string) string {
	return scpPasswordInURLRE.ReplaceAllString(text, "${1}***@")
}

// checkText refuses an argument that would not reach the switch as plain characters
// of one command. what names it in the error.
func checkText(what, text string) error {
	if err := checkCommand(what, text); err != nil {
		return model.ArgumentError(err)
	}
	return nil
}

// checkCommand is checkText for a whole command. Part of that can come from the switch, so
// its error does not say that an argument was wrong.
func checkCommand(what, text string) error {
	shown := HideSCPPassword(text)
	for _, c := range text {
		switch {
		case c == '?':
			return errCliCommand("%s %q contains %q, which the switch acts on at once; nothing was sent", what, shown, c)
		case c < ' ' || c > '~':
			return errCliCommand("%s %q contains %q; only printable ASCII can be sent to the command line safely; nothing was sent", what, shown, c)
		}
	}
	if promptInTextRE.MatchString(text) {
		return errCliCommand("%s %q contains text that looks like the switch's prompt; nothing was sent", what, shown)
	}
	return nil
}

// checkWord refuses text that is not exactly one word of a command: a space
// would start another argument, and a quote would open or close a string.
func checkWord(what, text string) error {
	if text == "" {
		return errCliArgument("%s must not be empty; nothing was sent", what)
	}
	if strings.ContainsAny(text, " '\"") {
		return errCliArgument("%s %q must not contain a space or a quote; nothing was sent", what, HideSCPPassword(text))
	}
	return checkText(what, text)
}

// checkLogin refuses a user name or password with a control character: what
// follows a line break in it would be run as a command. The error never shows
// the text.
func checkLogin(what, text string) error {
	for _, c := range text {
		if c < ' ' || c == 0x7f {
			return fmt.Errorf("the %s contains a control character, such as a line break; nothing was sent: %w", what, model.ErrCredential)
		}
	}
	return nil
}
