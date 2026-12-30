package recording

import (
	"errors"
	"strings"
	"syscall"

	"github.com/mithro/go-netgear-switch-library/model"
)

// ErrTrouble is wrapped by every error that ends a recording early.
var ErrTrouble = errors.New("the recording was stopped early")

// ErrLoginRefused is wrapped by the error for a login that the switch refused.
var ErrLoginRefused = errors.New("the switch refused the login")

// wsaRefused is the code that Windows has for a refused connection.
const wsaRefused = syscall.Errno(10061)

// Harmless says whether the switch answered err at once and clearly: it refused the
// connection or the login. Only then may another interface be tried.
func Harmless(err error) bool {
	if errors.Is(err, model.ErrIdentityMismatch) {
		return false
	}
	return errors.Is(err, ErrLoginRefused) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, wsaRefused) ||
		strings.Contains(err.Error(), "ssh: unable to authenticate") // x/crypto/ssh has no error value for it
}
