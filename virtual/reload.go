package virtual

// reload.go is what the fake's command line does with "reload", and the serial
// console, where a reboot looks different because no connection closes.

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
)

// No reload dialogue has been captured. The first question is ASSUMED, both its
// wording and that it is asked, and only while something is unsaved. The second is
// REPORTED for an M4300 (fastpath/reload.go) and assumed for the others.
const (
	cliSaveQuestion   = "The system has unsaved changes.\r\nWould you like to save them now? (y/n) "
	cliReloadQuestion = "Are you sure you want to reload the stack? (y/n) "
)

// ReloadEnd is what a switch does once told to reboot.
type ReloadEnd int

const (
	// ReloadHangsUp closes the connection, as a switch that restarts must. On a
	// serial console there is none, and the fake goes silent.
	ReloadHangsUp ReloadEnd = iota
	// ReloadPrompts gives a new prompt and does not reboot.
	ReloadPrompts
	// ReloadSilent reboots, but says nothing more and leaves the connection open.
	ReloadSilent
)

// ReloadSim is how the fake answers "reload" on its command line. If anything is
// unsaved (see State.Unsaved) it offers to save first; then it asks whether to
// reboot. A "y" is taken as one key, without Enter. No real switch's dialogue was
// captured: see the package's source for what was reported and what is assumed.
type ReloadSim struct {
	// Refusal is printed instead of any question. "" does not refuse.
	Refusal string
	// Question replaces the question whose "y" reboots. "" is the usual one.
	Question string
	// AfterYes is what follows that "y".
	AfterYes ReloadEnd
	// Notice is printed after that "y", before AfterYes.
	Notice string
	// Pause is the time before each character of the dialogue.
	Pause time.Duration
}

// cliReload answers "reload". down is true if the session ends with it.
func cliReload(ctx context.Context, write func(string) bool, in *cliInput, face *CliFace) (down bool, err error) {
	face.state.LockState()
	sim, unsaved := face.state.Reload, face.state.Unsaved()
	face.state.UnlockState()

	say := func(text string) error {
		if sim.Pause <= 0 {
			if !write(text) {
				return io.ErrClosedPipe
			}
			return nil
		}
		for _, c := range text {
			time.Sleep(sim.Pause)
			if !write(string(c)) {
				return io.ErrClosedPipe
			}
		}
		return nil
	}
	ask := func(question string) (string, error) {
		if err := say("\r\n" + question); err != nil {
			return "", err
		}
		b, err := in.key()
		if err != nil {
			return "", err
		}
		return string(b), say(string(b) + "\r\n")
	}
	if sim.Refusal != "" {
		return false, say(sim.Refusal + "\r\n")
	}
	if unsaved {
		key, err := ask(cliSaveQuestion)
		if err != nil {
			return false, err
		}
		if key == "y" {
			if _, err := face.RunWriteMemory(ctx, "write memory", false); err != nil && !errors.Is(err, fastpath.ErrCliCommandRejected) {
				return false, err
			}
		}
	}
	question := cliReloadQuestion
	if sim.Question != "" {
		question = sim.Question
	}
	key, err := ask(question)
	if err != nil || key != "y" {
		return false, err
	}
	if sim.AfterYes != ReloadPrompts { // before the notice, which ends the client's wait
		face.state.LockState()
		face.state.Reboots++
		face.state.UnlockState()
	}
	if sim.Notice != "" {
		if err := say(sim.Notice); err != nil {
			return false, err
		}
	}
	if sim.AfterYes == ReloadPrompts {
		return false, nil
	}
	if sim.AfterYes == ReloadSilent {
		_, _ = io.Copy(io.Discard, in.r) // until the client leaves
	}
	return true, nil
}

// ConsoleFace is the fake's serial console: the same command line as [SSHFace]
// and [TelnetFace], on whatever stands in for the serial line, such as a
// pseudo-terminal. It shows nothing until a key is pressed.
//
// ASSUMED: no console was captured. That it asks for the login as telnet does, and
// asks again after a wrong password, are guesses.
type ConsoleFace struct {
	state    *State
	spec     *fastpath.CliModelSpec
	username string
	password string

	// Screen is what the first Enter shows instead of a login prompt or a command
	// prompt: the question of a command that somebody left there. The console then
	// says nothing more.
	Screen string
	// LoggedIn starts at a command prompt, where somebody left it.
	LoggedIn bool
	// Before are commands that were run before that, such as "configure terminal".
	Before []string
	// LFIsEnter makes an LF after a CR a second Enter.
	LFIsEnter bool
}

// NewConsoleFace returns a console with nobody logged in.
func NewConsoleFace(state *State, spec *fastpath.CliModelSpec, username, password string) *ConsoleFace {
	return &ConsoleFace{state: state, spec: spec, username: username, password: password}
}

// Serve answers what comes over line until reading or writing it fails, or the
// switch has been rebooted. Its error is that of the first login or of Before.
func (f *ConsoleFace) Serve(ctx context.Context, line io.ReadWriter) error {
	in := &cliInput{r: bufio.NewReader(line), lfIsEnter: f.LFIsEnter}
	write := func(text string) bool {
		_, err := io.WriteString(line, text)
		return err == nil
	}
	if _, err := in.line(); err != nil {
		return err
	}
	if f.Screen != "" {
		write(f.Screen)
		_, _ = io.Copy(io.Discard, in.r)
		return nil
	}
	for loggedIn := f.LoggedIn; !loggedIn; {
		write("\r\nUser:")
		user, err := in.line()
		if err != nil {
			return err
		}
		write(user + "\r\nPassword:")
		password, err := in.line()
		if err != nil {
			return err
		}
		write(strings.Repeat("*", len(password)) + "\r\n")
		loggedIn = user == f.username && password == f.password
	}
	face := NewCliFace(f.state, f.spec)
	for _, command := range f.Before {
		if _, err := face.Run(ctx, command); err != nil {
			return err
		}
	}
	write("\r\n")
	f.state.LockState()
	modelKey := f.state.ModelKey
	f.state.UnlockState()
	cliServe(ctx, line, in, face, modelKey)
	return nil
}
