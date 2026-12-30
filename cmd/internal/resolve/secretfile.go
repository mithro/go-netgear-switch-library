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
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// maxSecret is more than any password or community needs. It keeps a wrong path,
// such as a device that never ends, from being read whole.
const maxSecret = 4096

// SecretFiles reads passwords and communities from files and standard input.
type SecretFiles struct {
	// Stdin is what the path "-" stands for.
	Stdin *bufio.Reader
	// StdinFile is the file under Stdin, or nil if there is none.
	StdinFile *os.File
	// Notice is told what is being waited for.
	Notice func(text string)
}

// quietWait is how long a read may take before Notice is told.
const quietWait = time.Second

// Read returns the password or community in the file that flag names: its only line,
// without the line break. Spaces are part of it. The path "-" stands for the next line
// of standard input, and leaves the lines after it there.
//
// The warning, if there is one, is for a person: that other users may have access to
// the file, or that the secret starts or ends with white space. An error wraps
// [model.ErrConfig]. None of these, nor what Notice gets, contains the secret, nor the
// path, since people type the secret itself there by mistake.
func (s SecretFiles) Read(flag, path string) (secret, warning string, err error) {
	refuse := func(format string, args ...any) (string, string, error) {
		return "", "", fmt.Errorf("%s %w: %w", flag, fmt.Errorf(format, args...), model.ErrConfig)
	}
	var text, from string
	var open bool
	if path == "-" {
		from = "the file that standard input comes from"
		notice, wait := "waiting for a line of standard input, for "+flag, quietWait
		if s.StdinFile != nil {
			if info, err := s.StdinFile.Stat(); err == nil {
				open = othersMayUse(info)
				if info.Mode()&fs.ModeCharDevice != 0 { // a terminal
					notice, wait = "type the line for "+flag+" and press Enter; it is SHOWN as you type", 0
				}
			}
		}
		s.noticeAfter(wait, notice, func() { text, err = readLine(s.Stdin) })
		if err != nil {
			return refuse("names standard input, which cannot be read: %w", err)
		}
	} else {
		from = "the file given with " + flag
		// Opening a named pipe waits until another program writes to it.
		s.noticeAfter(quietWait, "waiting for "+from, func() { text, open, err = readSmallFile(path) })
		if err != nil {
			return refuse("names a file that cannot be read: %w", withoutPath(err))
		}
	}
	if open {
		warning = "other users of this computer may be able to read or change " + from + "; make it readable by you alone"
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
		warning += "what " + flag + " gives starts or ends with white space, such as a space or a tab, which is taken as part of it"
	}
	return text, warning, nil
}

// noticeAfter runs read, and tells s.Notice if it takes longer than wait.
func (s SecretFiles) noticeAfter(wait time.Duration, text string, read func()) {
	done := make(chan struct{})
	if wait == 0 {
		s.Notice(text)
	}
	go func() {
		defer close(done)
		read()
	}()
	if wait > 0 {
		select {
		case <-done:
		case <-time.After(wait):
			s.Notice(text)
		}
	}
	<-done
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

// othersMayUse reports whether the permissions let other users read or change a file.
// That is not looked at on Windows, whose permissions Go does not show, nor for a pipe.
func othersMayUse(info fs.FileInfo) bool {
	return runtime.GOOS != "windows" && info.Mode().IsRegular() && info.Mode().Perm()&0o066 != 0
}

// readSmallFile returns the start of a file, and whether other users may use it.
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
	return string(raw), othersMayUse(info), err
}

func withoutPath(err error) error {
	var path *fs.PathError
	if errors.As(err, &path) {
		return path.Err
	}
	return err
}
