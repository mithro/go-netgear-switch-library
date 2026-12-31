package virtual

// cli_socket.go holds the byte-framing loop shared by the two REAL loopback
// CLI listeners (sshface.go, telnetface.go, Task 12) -- the part of "FASTPATH
// over a real socket" that has nothing to do with SSH or Telnet specifically:
// write a prompt, read one command line, echo it, dispatch it through a
// per-connection *CliFace (Task 11's in-process dispatcher -- shared
// VirtualSwitchState, independent mode stack), write any non-empty output,
// write the next prompt, repeat until the connection closes.
//
// This is [NEW DESIGN] (transport dossier §7.7): there is no Python fake to
// port from, since the Python virtual CLI face (cli.py) is in-process only
// and never served FASTPATH over a real socket. The one constraint this
// design must satisfy is the WIRE CONTRACT fastpath.ShellDriver (session.go)
// already assumes, since that is the real client this listener is proven
// against (dossier's own methodology: "start the SSH listener, connect with
// the REAL fastpath SSH client ... and round-trip a real read op"):
//
//   - Setup learns the prompt, and an answer ends at that prompt as the whole
//     last line (fastpath/prompt.go). See cliPrompt for its shape.
//   - An answer starts at the echo of its command, if the switch echoes. A
//     real terminal does, so this loop does too, unless ShellSim.NoEcho.
//
// Reused verbatim by both listeners (rather than each hand-rolling its own
// copy) precisely because SSH and Telnet differ only in how their bytes
// reach here (an authenticated ssh.Session channel vs a logged-in raw
// net.Conn) -- dossier §7.7's explicit recommendation: "the SAME in-process
// VirtualCliFace-equivalent Go code wrapped in a byte-framing layer".

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"io"
	"strings"

	"github.com/mithro/go-netgear-switch-library/fastpath"
)

// cliPrompt renders the FASTPATH prompt for face's CURRENT mode, mirroring
// the one live-captured real example -- `(manage-sw-netgear-s3300-1) >`,
// dossier §7.7/registry.py:202-203 -- for EXEC mode, and extending the same
// `(<model>) (<Mode>)#` shape session.go's own comment documents
// (`"(GSM7252PS) (Config)#"`) for every other mode. The exact mode-label
// text is [NEW DESIGN] (no capture exists for any of these), but the SHAPE
// is what fastpath.promptRE requires: a line of its own with the name in
// brackets, perhaps a mode in brackets, and # or >.
func cliPrompt(face *CliFace, modelKey string) string {
	face.state.LockState()
	shell, hostname := face.state.Shell, face.state.Hostname
	mark := shell.PromptMark
	if mark != "" && shell.MarkOnlyUnsaved && !face.state.Unsaved() {
		mark = ""
	}
	face.state.UnlockState()
	name := modelKey
	if shell.PromptName != "" {
		name = shell.PromptName
	}
	if shell.PromptIsHostname {
		name = hostname
	}
	if n := shell.PromptNameLength; n > 0 && len(name) > n {
		name = name[:n]
	}
	return mark + cliPlainPrompt(face, name)
}

// cliPlainPrompt is the prompt without a mark.
func cliPlainPrompt(face *CliFace, name string) string {
	switch face.Mode() {
	case cliModeConfig:
		return "(" + name + ") (Config)#"
	case cliModeVlanDB:
		return "(" + name + ") (Vlan)#"
	case cliModeInterface:
		if iface, ok := face.InterfaceName(); ok {
			return "(" + name + ") (Interface " + iface + ")#"
		}
		return "(" + name + ") (Interface)#"
	default: // "exec"
		return "(" + name + ") >"
	}
}

// ShellSim changes how the fake's command line looks to a client. The zero value echoes
// each command and has the model key in the prompt.
type ShellSim struct {
	// Banner is printed after the login, before the first prompt.
	Banner string
	// NoEcho leaves out the echo. Whether real switches echo over telnet to a client that
	// declines the offer was not captured.
	NoEcho bool
	// PromptName is the name in the prompt instead of the model key.
	PromptName string
	// PromptMark stands before the prompt, such as "*" or "!". Some FASTPATH firmware is
	// said to mark unsaved changes so. Not captured.
	PromptMark string
	// MarkOnlyUnsaved leaves the mark out while there are no unsaved changes.
	MarkOnlyUnsaved bool
	// LogAtLogin is printed after the prompt that follows "enable", as a log line on a
	// console can be. Not captured.
	LogAtLogin string
	// PromptIsHostname makes it the host name, so that "hostname" changes the prompt at
	// once. Not captured.
	PromptIsHostname bool
	// LogoutAsks makes "logout" ask whether to save, if anything is unsaved. The M4300's
	// manual says that "quit" does. Not captured.
	LogoutAsks bool
	// PromptNameLength cuts a longer name. 0 does not. Not captured.
	PromptNameLength int
	// LogoutLosesUnsaved makes "logout" bring back the saved configuration. NETGEAR's help
	// for it says "Any unsaved changes are lost", which may mean only what a restart
	// loses. Not captured.
	LogoutLosesUnsaved bool
}

// cliListenerLoop drives one already-authenticated CLI connection to
// completion: writes the initial EXEC prompt (Setup's first readOn
// expects a banner/prompt before anything is sent), then repeatedly reads
// one command line from r, echoes it to w, dispatches it through face
// (Run -- the same accept/reject convention every write op relies on, since
// FASTPATH write commands are themselves driven through Session.Run, never
// a separate wire verb), writes any non-empty output, and writes the next
// mode-appropriate prompt -- until r hits EOF/an error or ctx is done. w and
// r are deliberately separate (rather than one io.ReadWriter) so a caller
// that already consumed a login handshake off the same underlying
// connection (telnetface.go) can hand in the SAME *bufio.Reader instance
// rather than risk dropping already-buffered bytes by wrapping a fresh one.
func cliListenerLoop(ctx context.Context, w io.Writer, r *bufio.Reader, face *CliFace, modelKey string) {
	cliServe(ctx, w, &cliInput{r: r}, face, modelKey)
}

// cliServe is cliListenerLoop on input whose last line may have ended with a CR. It
// reports whether the session ended so that a console shows the login next: by "logout",
// or by a restart since the last command.
func cliServe(ctx context.Context, w io.Writer, in *cliInput, face *CliFace, modelKey string) (loggedOut bool) {
	write := func(s string) bool {
		_, err := io.WriteString(w, s)
		return err == nil
	}
	face.state.LockState()
	shell := face.state.Shell
	face.state.UnlockState()
	if !write(shell.Banner + cliPrompt(face, modelKey)) {
		return false
	}
	for {
		if ctx.Err() != nil {
			return false
		}
		command, err := in.line()
		if command == "" && err != nil {
			return false // clean close or read error -- nothing more to serve
		}
		if face.ended() {
			return true // since the last command, or while this one was typed
		}
		// Echo the command line back first -- a real terminal echoes typed
		// input, and ShellDriver begins an answer there.
		echo := command
		if shell.NoEcho {
			echo = ""
		}
		if !write(echo + "\r\n") {
			return false
		}
		fault := face.fault(command)
		if !fault.acts() {
			refusal := cmp.Or(fault.Text, cliInvalid)
			if !face.reply(ctx, write, fault, strings.ReplaceAll(refusal, "\n", "\r\n")+"\r\n", cliPrompt(face, modelKey)) {
				return false
			}
			continue
		}
		if command == "logout" && face.Mode() == "exec" {
			return cliLogout(ctx, write, in, face) == nil
		}
		if command == "reload" && face.Mode() == "exec" {
			if down, err := cliReload(ctx, write, in, face); err != nil || down {
				return false
			}
			if !face.reply(ctx, write, fault, "", cliPrompt(face, modelKey)) {
				return false
			}
			continue
		}
		run := func(_ context.Context, command string) (string, error) { return face.answer(command) }
		if cliDialogue(face, command) {
			run = func(ctx context.Context, command string) (string, error) {
				return cliConverse(ctx, write, in, face, command)
			}
		}
		output, runErr := run(ctx, command)
		if runErr != nil {
			return false // ctx cancelled, or face itself became unusable
		}
		if face.ended() {
			return false
		}
		if output != "" {
			output = strings.ReplaceAll(output, "\n", "\r\n") + "\r\n"
		}
		prompt := cliPrompt(face, modelKey)
		if command == "enable" {
			prompt += shell.LogAtLogin
		}
		if !face.reply(ctx, write, fault, output, prompt) {
			return false
		}
		if err != nil {
			// The line that just completed was also the last thing the
			// connection ever sent (a partial final write with no trailing
			// newline, immediately followed by close) -- handled it above,
			// nothing more to read.
			return false
		}
	}
}

// cliLogout ends the session, and first asks whether to save if the fake is set to.
func cliLogout(ctx context.Context, write func(string) bool, in *cliInput, face *CliFace) error {
	if err := face.lock(); err != nil {
		return err
	}
	asks := face.state.Shell.LogoutAsks && face.state.Unsaved()
	face.state.UnlockState()
	if asks {
		if !write("\r\n" + cliSaveQuestion) {
			return io.ErrClosedPipe
		}
		key, err := in.key()
		if err != nil {
			return err
		}
		if key == 'y' {
			if _, err := face.RunWriteMemory(ctx, "write memory", false); err != nil {
				return err
			}
		}
	}
	if err := face.lock(); err != nil {
		return err
	}
	defer face.state.UnlockState()
	if face.state.Shell.LogoutLosesUnsaved {
		face.state.loadSaved()
	}
	return nil
}

// cliInput reads what a client types. A line ends with CR, LF or CR LF.
type cliInput struct {
	r      *bufio.Reader
	skipLF bool // the last line ended with CR, so an LF now belongs to it

	// lfIsEnter makes the LF of a CR LF end another, empty line, as on a console
	// that takes both keys for Enter (see ConsoleFace.LFIsEnter).
	lfIsEnter bool
	// keepsCtrlU makes Ctrl-U a character like any other (see ConsoleFace.KeepsCtrlU).
	keepsCtrlU bool
	typed      string // before anything was read

	serial *bootLine // under r on a console, else nil
}

func (in *cliInput) key() (byte, error) {
	if in.serial != nil && in.serial.restarted() {
		_, _ = in.r.Discard(in.r.Buffered()) // typed before
	}
	b, err := in.r.ReadByte()
	if err == nil && b == '\n' && in.skipLF {
		b, err = in.r.ReadByte()
	}
	in.skipLF = false
	return b, err
}

func (in *cliInput) line() (string, error) {
	line := []byte(in.typed)
	in.typed = ""
	for {
		b, err := in.key()
		if err != nil {
			return string(line), err
		}
		if b == '\r' || b == '\n' {
			in.skipLF = b == '\r' && !in.lfIsEnter
			return string(line), nil
		}
		if b == 0x15 && !in.keepsCtrlU { // "Delete to beginning of line"
			line = line[:0]
			continue
		}
		line = append(line, b)
	}
}

// cliDialogue reports whether command asks questions before it does anything: a save, and
// an SCP copy on the models that take one. That gsm7228ps has "write memory" is
// ASSUMED: no manual describes its command line.
func cliDialogue(face *CliFace, command string) bool {
	if face.Mode() != "exec" {
		return false
	}
	_, copies := fastpath.ScpCertProfiles[face.spec.ModelKey]
	return command == "write memory" || copies && strings.HasPrefix(command, "copy scp://")
}

// cliConverse asks those questions and then runs command.
//
// ASSUMED, no switch's own words have been captured: the wording follows the
// fake shell in Python's tests/transport/test_cli_scp_cert.py, and the patterns
// that the library looks for come from a program used on real switches. That a
// model with ScpCertProfile.WritememStuff takes the answer to "write memory" as
// a line, and the others as one key, follows from what that program sends.
func cliConverse(ctx context.Context, write func(string) bool, in *cliInput, face *CliFace, command string) (string, error) {
	profile := fastpath.ScpCertProfiles[face.spec.ModelKey] // nil on gsm7228ps
	asLine := profile != nil && profile.WritememStuff
	ask := func(question string, answer func() (string, error)) (string, error) {
		if !write(question) {
			return "", io.ErrClosedPipe
		}
		return answer()
	}
	key := func() (string, error) { b, err := in.key(); return string(b), err }
	if command == "write memory" {
		answer := key
		if asLine {
			answer = in.line
		}
		yes, err := ask(cmp.Or(face.saveQuestion(), "This operation may take a few minutes.\r\nAre you sure you want to save? (y/n) "), answer)
		if err != nil || yes != "y" {
			return "", err
		}
		said, err := face.RunWriteMemory(ctx, command, asLine)
		if errors.Is(err, fastpath.ErrCliCommandRejected) {
			said, err = strings.TrimPrefix(err.Error(), fastpath.ErrCliCommandRejected.Error()+": "), nil
		}
		return "\n" + said, err
	}
	hostKey := strings.HasSuffix(command, " "+hostKeyDest)
	switch {
	case hostKey && face.sshOn():
		return cliSSHMustBeOff, nil
	case !hostKey && face.httpsOn():
		return cliHTTPSMustBeOff, nil
	}
	yes, err := ask("The authenticity of host can't be established.\r\nAre you sure you want to continue connecting (yes/no)? ", in.line)
	if err != nil || yes != "yes" {
		return "", err
	}
	password, err := ask("\r\nRemote Password:", in.line)
	if err != nil {
		return "", err
	}
	question := "\r\nThe file exists. Overwrite it? (y/n) "
	if hostKey { // as a user reported it of a copy over TFTP on an M4100
		question = "\r\nData Type...................................... SSH RSA2 key\r\n\r\n" +
			"Management access will be blocked for the duration of the transfer\r\nAre you sure you want to start? (y/n) "
	}
	if yes, err = ask(question, key); err != nil || yes != "y" {
		return "", err
	}
	out, err := face.RunSCPCopy(ctx, command, password)
	if errors.Is(err, fastpath.ErrCliCommandRejected) {
		if hostKey {
			return "\n" + strings.TrimPrefix(err.Error(), fastpath.ErrCliCommandRejected.Error()+": "), nil
		}
		return "\n% Invalid input", nil
	}
	return "\n" + out, err
}
