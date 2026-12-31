// Package safety asks for confirmation before a command changes a switch, and
// defines the exit codes of gngsw.
//
// Descriptions passed to this package are printed. They must never contain a
// password or community.
package safety

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
)

// Exit codes of gngsw.
const (
	// ExitOK means success, including a dry run that refuses nothing.
	ExitOK = 0
	// ExitError means any failure without a code of its own, and also that the
	// user declined. A change that wraps model.ErrNotReadBack is one: nothing was read,
	// so nothing read back differently.
	ExitError = 1
	// ExitUsage means the command line was wrong. [ExitCodeFor] never returns
	// it.
	ExitUsage = 2
	// ExitVerify means the switch did not read back as requested after a write.
	ExitVerify = 3
	// ExitProtected means a write was refused to protect a port, or access to the
	// switch, and needs --force.
	ExitProtected = 4
)

// ExitCodeFor returns the exit code for err: [ExitOK] for nil, [ExitVerify] for
// a model.WriteVerificationError, [ExitProtected] for model.ErrProtectedPort,
// and [ExitError] for anything else.
func ExitCodeFor(err error) int {
	if err == nil {
		return ExitOK
	}
	var verifyErr *model.WriteVerificationError
	if errors.As(err, &verifyErr) {
		return ExitVerify
	}
	if errors.Is(err, model.ErrProtectedPort) {
		return ExitProtected
	}
	return ExitError
}

// CancelledWrite adds to err, the error of a write whose context was cancelled,
// that the change may have been made, or only the advice to read it back if err says that the
// switch accepted it. It adds nothing if err says so already, or says that
// nothing was changed or what is set now.
func CancelledWrite(err error) error {
	var stopped *fastpath.StoppedPartWayError
	if errors.As(err, &stopped) || errors.Is(err, fastpath.ErrNothingChanged) || strings.Contains(err.Error(), "read the setting back") {
		return err
	}
	if errors.Is(err, model.ErrNotReadBack) {
		return fmt.Errorf("the write was interrupted; read the setting back: %w", err)
	}
	return fmt.Errorf("the write was interrupted, but the change may have been made in part or in full; read the setting back: %w", err)
}

// Streams holds the streams used to talk to the user.
type Streams struct {
	// Out receives results.
	Out io.Writer
	// Err receives prompts and messages.
	Err io.Writer
	// In supplies the user's answers.
	In *bufio.Reader
}

// Confirm prints prompt and returns whether the answer was "y" or "yes",
// ignoring case. Any other answer, or none, is false. If assumeYes is set it
// returns true without asking.
func Confirm(streams Streams, prompt string, assumeYes bool) (bool, error) {
	if assumeYes {
		return true, nil
	}
	if _, err := fmt.Fprintf(streams.Err, "%s [y/N]: ", prompt); err != nil {
		return false, err
	}
	line, err := streams.In.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	reply := strings.ToLower(strings.TrimSpace(line))
	return reply == "y" || reply == "yes", nil
}

// WriteRequest describes one change for [DoWrite].
type WriteRequest struct {
	// DryRun prints what would be done and does nothing.
	DryRun bool
	// AssumeYes skips the confirmation.
	AssumeYes bool
	// Host is the switch's address, for the messages.
	Host string
	// Description says what will be done, such as "set port 12 speed to 1000M
	// full-duplex". It is printed, so it must not contain a secret.
	Description string
	// Warning, if not empty, is printed on Err before the prompt, and also if nothing is
	// asked: with AssumeYes and in a dry run.
	Warning string
	// Action makes the change.
	Action func() error
}

// DoWrite asks for confirmation, runs the change and prints the result. It
// returns the exit code and the error of the change, if any. A dry run returns
// [ExitOK]; a declined change returns [ExitError] and a nil error.
func DoWrite(streams Streams, req WriteRequest) (int, error) {
	approved, code, err := Approve(streams, req)
	if err != nil || !approved {
		return code, err
	}

	if err := req.Action(); err != nil {
		return ExitCodeFor(err), err
	}

	if _, err := fmt.Fprintf(streams.Out, "ok: %s\n", req.Description); err != nil {
		return ExitError, err
	}
	return ExitOK, nil
}

// NotAsked follows the line of a dry run, on Err.
const NotAsked = "note: the switch was not asked, so the change may still fail, for example for a port or VLAN that the switch lacks or a missing password"

// Approve is DoWrite without the action and its "ok: ..." line, for a command
// that reports its own outcome. approved is true only if the write should go
// ahead. If it is false, code is the exit code: ExitOK for a dry run, ExitError
// for a declined prompt. req.Action is not used.
func Approve(streams Streams, req WriteRequest) (approved bool, code int, err error) {
	if req.Warning != "" {
		if _, err := fmt.Fprintln(streams.Err, req.Warning); err != nil {
			return false, ExitError, err
		}
	}
	if req.DryRun {
		if _, err := fmt.Fprintf(streams.Out, "DRY-RUN: would %s on %s (nothing sent)\n", req.Description, req.Host); err != nil {
			return false, ExitError, err
		}
		if _, err := fmt.Fprintln(streams.Err, NotAsked); err != nil {
			return false, ExitError, err
		}
		return false, ExitOK, nil
	}

	prompt := fmt.Sprintf("About to %s on %s.", req.Description, req.Host)
	ok, err := Confirm(streams, prompt, req.AssumeYes)
	if err != nil {
		return false, ExitError, err
	}
	if !ok {
		if _, err := fmt.Fprintln(streams.Err, "aborted: no changes made"); err != nil {
			return false, ExitError, err
		}
		return false, ExitError, nil
	}
	return true, ExitOK, nil
}
