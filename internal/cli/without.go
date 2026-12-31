package cli

import "errors"

// Without returns err as an error that errors.Is does not take for target. Its text, and
// everything else that it wraps, stay.
func Without(err, target error) error {
	if err == nil {
		return nil
	}
	return without{err, target}
}

type without struct{ err, target error }

func (w without) Error() string        { return w.err.Error() }
func (w without) Is(target error) bool { return target != w.target && errors.Is(w.err, target) }
func (w without) As(target any) bool   { return errors.As(w.err, target) }
