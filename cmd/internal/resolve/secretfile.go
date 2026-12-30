package resolve

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// maxSecret is more than any password or community needs. It keeps a wrong path,
// such as a device that never ends, from being read whole.
const maxSecret = 4096

// ReadSecretFile returns the password or community in the file that flag names:
// its only line, without the line break. Spaces are part of it. The path "-" stands
// for the next line of stdin, and leaves the lines after it there.
//
// The warning, if there is one, is for a person: that other users have access to
// the file, or that the secret starts or ends with a space. An error wraps
// [model.ErrConfig]. Neither contains the secret, nor the path, since people type
// the secret itself there by mistake.
func ReadSecretFile(flag, path string, stdin *bufio.Reader) (secret, warning string, err error) {
	refuse := func(format string, args ...any) (string, string, error) {
		return "", "", fmt.Errorf("%s %w: %w", flag, fmt.Errorf(format, args...), model.ErrConfig)
	}
	var text string
	if path == "-" {
		if text, err = readLine(stdin); err != nil {
			return refuse("names standard input, which cannot be read: %w", err)
		}
	} else {
		var open bool
		if text, open, err = readSmallFile(path); err != nil {
			return refuse("names a file that cannot be read: %w", withoutPath(err))
		}
		if open {
			warning = "other users of this computer have access to the file given with " + flag + "; chmod 600 it"
		}
	}
	text = strings.TrimRight(text, "\r\n")
	switch {
	case len(text) > maxSecret:
		return refuse("is longer than %d bytes, so it is not a password", maxSecret)
	case strings.TrimSpace(text) == "":
		return refuse("is empty")
	case strings.HasPrefix(text, "\ufeff"), strings.ContainsRune(text, 0):
		return refuse("is not plain text; save it as UTF-8 without a byte order mark")
	case strings.ContainsAny(text, "\r\n"):
		return refuse("has more than one line")
	}
	if strings.TrimSpace(text) != text {
		if warning != "" {
			warning += ". Also, "
		}
		warning += "what " + flag + " gives starts or ends with a space, which is taken as part of it"
	}
	return text, warning, nil
}

// readLine reads one line, or what there is before the end.
func readLine(in *bufio.Reader) (string, error) {
	var line []byte
	for len(line) <= maxSecret+2 {
		c, err := in.ReadByte()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		if line = append(line, c); c == '\n' {
			break
		}
	}
	return string(line), nil
}

// readSmallFile returns the start of a file, and whether other users can read or
// change it. That is not looked at on Windows, whose permissions Go does not show,
// nor for a pipe.
func readSmallFile(path string) (text string, open bool, err error) {
	f, err := os.Open(path) //nolint:gosec // the user names the file
	if err != nil {
		return "", false, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSecret+3))
	return string(raw), runtime.GOOS != "windows" && info.Mode().IsRegular() && info.Mode().Perm()&0o066 != 0, err
}

func withoutPath(err error) error {
	var path *fs.PathError
	if errors.As(err, &path) {
		return path.Err
	}
	return err
}
