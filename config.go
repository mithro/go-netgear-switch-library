package netgearswitch

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/google/shlex"
	"github.com/mithro/go-netgear-switch-library/model"
)

// secretCommandTimeout bounds how long a `!command` secret spec's process
// may run before it is killed, mirroring Python's _SECRET_COMMAND_TIMEOUT.
const secretCommandTimeout = 10 * time.Second

// SecretRunner runs the command of a "!command" secret and returns its standard
// output. A non-nil error means the command could not be run, timed out or
// failed. A nil SecretRunner stands for the default one, which runs the program
// directly, without a shell, and stops it after 10 s.
type SecretRunner func(name string, args []string) (stdout string, exitErr error)

// defaultRunner is the default SecretRunner: it runs name/args via os/exec
// under a secretCommandTimeout deadline, capturing stdout and stderr
// separately. On failure -- including a timeout, since a killed process
// also surfaces as a non-nil cmd.Run() error -- the returned error's
// message includes the exit code (when there is one) and the trimmed
// stderr text, matching the information Python's CredentialError carries.
func defaultRunner(name string, args []string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), secretCommandTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return "", fmt.Errorf("timed out after %s", secretCommandTimeout)
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return "", fmt.Errorf("exit %d: %s", exitErr.ExitCode(), strings.TrimSpace(stderr.String()))
		}
		return "", err
	}
	return stdout.String(), nil
}

// ResolveSecret returns the value a secret specification stands for:
//
//   - "${NAME}" is the environment variable NAME, looked up with env
//   - "!command args" is the standard output of a command, without surrounding
//     white space. The text is split into words like a shell would, but no
//     shell runs it.
//   - anything else is the secret itself
//
// A nil spec returns nil: no secret is configured. An unset variable or a
// failing command returns an error wrapping [ErrCredential]. Pass os.LookupEnv
// as env and nil as runner for normal use.
func ResolveSecret(spec *string, env func(string) (string, bool), runner SecretRunner) (*string, error) {
	if spec == nil {
		return nil, nil
	}
	s := *spec
	if runner == nil {
		runner = defaultRunner
	}

	switch {
	case strings.HasPrefix(s, "${") && strings.HasSuffix(s, "}"):
		name := s[2 : len(s)-1]
		val, ok := env(name)
		if !ok {
			return nil, fmt.Errorf("environment variable %q is not set: %w", name, model.ErrCredential)
		}
		return &val, nil

	case strings.HasPrefix(s, "!"):
		args, err := shlex.Split(s[1:])
		if err != nil {
			return nil, fmt.Errorf("secret command %q could not be parsed: %w: %w", s, err, model.ErrCredential)
		}
		if len(args) == 0 {
			return nil, fmt.Errorf("empty command in secret spec: %w", model.ErrCredential)
		}
		out, runErr := runner(args[0], args[1:])
		if runErr != nil {
			return nil, fmt.Errorf("secret command %v could not be run: %w: %w", args, runErr, model.ErrCredential)
		}
		trimmed := strings.TrimSpace(out)
		return &trimmed, nil

	default:
		return &s, nil
	}
}

// EnsureSecureFile returns an error wrapping [ErrConfig] if anyone but the
// owner has any permission on the file. [LoadInventory] applies it to a file
// that contains a literal secret; the fix is chmod 600.
//
// On Windows it checks only that the file is there: Go does not show who may read a
// file, and gives the mode 0666 or 0444 for each. Keep the file where only you have
// access, or write no secret into it.
func EnsureSecureFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return checkSecretMode(runtime.GOOS, path, info.Mode().Perm())
}

// checkSecretMode is EnsureSecureFile for a file with the mode on the system goos.
func checkSecretMode(goos, path string, mode fs.FileMode) error {
	if goos != "windows" && mode&0o077 != 0 {
		return fmt.Errorf("%s has insecure permissions %#o; chmod 600 it (contains a literal secret): %w", path, mode, model.ErrConfig)
	}
	return nil
}
