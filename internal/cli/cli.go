// Package cli is what the packages of this module tell each other about command-line
// sessions, and users of the library need not know.
package cli

import (
	"context"
	"errors"
)

// ErrCutOff is wrapped by the error of a wait for the switch that package fastpath ended
// itself, because of a limit or because the context had ended.
var ErrCutOff = errors.New("stopped waiting for the switch")

// Newline ends a line sent over transport, a fastpath.Transport. On a serial console it is
// a CR alone: a switch that took the LF for a second Enter would give two prompts for each
// command, and the second would pass for the answer to the next one. Package fastpath sets
// it.
var Newline func(transport any) string

// Dial is NewSSHTransport, NewTelnetTransport or NewSerialTransport of fastpath, by the type of config,
// which ends with ctx: the connection is closed then, and no password sent any more. The
// transport is a fastpath.Transport. Package fastpath sets it.
var Dial func(ctx context.Context, config any) (transport any, err error)

type hurryKey struct{}

// WithHurry returns a context for writes that must end soon once hurry is closed. A file
// copy that goes on although its context has ended then gets less time.
func WithHurry(ctx context.Context, hurry <-chan struct{}) context.Context {
	return context.WithValue(ctx, hurryKey{}, hurry)
}

// Hurry returns the channel given to WithHurry, or nil.
func Hurry(ctx context.Context) <-chan struct{} {
	hurry, _ := ctx.Value(hurryKey{}).(<-chan struct{})
	return hurry
}
