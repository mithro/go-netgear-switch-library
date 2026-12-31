package virtual

// reload.go is what the fake's command line does with "reload", and the serial
// console, where a reboot looks different because no connection closes.

import (
	"context"
	"errors"
	"io"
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
	// ReloadSilent reboots, but says nothing more and leaves the connection open. If the
	// fake restarts (see RestartSim), all connections close when it is up again.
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
	if err := face.lock(); err != nil {
		return false, err
	}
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
		if err := face.lock(); err != nil {
			return false, err
		}
		hangUp, back := face.state.reboot(), face.state.Restart.Down
		face.state.UnlockState()
		if sim.AfterYes == ReloadSilent {
			defer time.AfterFunc(back, hangUp).Stop()
		}
		defer hangUp()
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
		_, _ = io.Copy(io.Discard, in.r) // until the client leaves, or uses a console after a restart
	}
	return true, nil
}
