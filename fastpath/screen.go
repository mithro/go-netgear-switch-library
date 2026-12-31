package fastpath

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
)

// hasSecrets reports whether command, or the answer to it, has the names of communities.
func hasSecrets(command string) bool {
	return command == snmpCommunityCmd || command == logBufferCmd || strings.HasPrefix(strings.TrimPrefix(command, "no "), "snmp-server community ")
}

// withoutScreen replaces an error of the driver that may quote the switch.
func withoutScreen(err error) error {
	text := "the answer was not a known one"
	switch {
	case errors.Is(err, errCutOff):
		text = "the time ran out, or this was cancelled"
	case errors.Is(err, ErrCliTransport):
		text = "the connection failed, or nothing more came"
	}
	return &hiddenError{text + "; what the switch sent is not shown, since it can contain the name of an SNMP community", err}
}

// screen is the part of a [Transport] that knows whether errors may quote what the switch
// sends. They may not from a command with secrets until the prompt after it was seen.
type screen struct {
	line string
	hide atomic.Bool
}

// brokenScreens are the lines on which that prompt never came. The rest of the answer can
// come in the next session, surely on a console, also in one of another caller in this
// program. So they stay hidden until a login works and its prompt is known.
var brokenScreens sync.Map

// of names the line, before anything is read.
func (s *screen) of(line string) {
	_, hide := brokenScreens.Load(line)
	s.line = line
	s.hide.Store(hide)
}

func (s *screen) hidden() bool { return s.hide.Load() }

func (s *screen) setHidden(hide bool) {
	s.hide.Store(hide)
	switch {
	case s.line == "":
	case hide:
		brokenScreens.Store(s.line, true)
	default:
		brokenScreens.Delete(s.line)
	}
}

// hideScreen says whether errors may quote what the switch sends, here and in the transport.
func (d *ShellDriver) hideScreen(hide bool) {
	d.hidden = hide
	if t, ok := d.transport.(interface{ setHidden(hide bool) }); ok {
		t.setHidden(hide)
	}
}
