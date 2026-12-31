package fastpath

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// saver is a switch that answers "write memory" and shows its log.
type saver struct {
	scriptedSession
	answer   string
	err      error
	prestuff bool
}

func (s *saver) RunWriteMemory(_ context.Context, command string, prestuff bool) (string, error) {
	s.calls, s.prestuff = append(s.calls, command), prestuff
	return s.answer, s.err
}

const savedLine = "<14> Aug  3 02:21:02 sw UNITMGR[emWeb]: unitmgr.c(6932) %d %%%% Configuration propagation successful for config type 0\n"

// logs returns a runFn that shows each log in turn, the last one again and again.
func logs(pages ...any) func(context.Context, string) (string, error) {
	return func(context.Context, string) (string, error) {
		page := pages[0]
		if len(pages) > 1 {
			pages = pages[1:]
		}
		if err, failed := page.(error); failed {
			return "", err
		}
		return page.(string), nil
	}
}

func save(t *testing.T, key string, s *saver) (model.SaveConfigResult, error) {
	t.Helper()
	noWait := WithClock(nil, func(ctx context.Context, _ time.Duration) error { return ctx.Err() })
	w, err := NewWriter(s, mustGetModel(t, key), noWait)
	if err != nil {
		t.Fatal(err)
	}
	return w.SaveConfig(t.Context(), false)
}

const savedAnswer = "write memory\r\nThis operation may take a few minutes.\r\nAre you sure you want to save? (y/n) y\r\n\r\nConfiguration Saved!\r\n\r\n(SW) #"

func TestSaveConfigByWriteMemory(t *testing.T) {
	old, second := fmt.Sprintf(savedLine, 1), fmt.Sprintf(savedLine, 2)
	refused := "% Invalid input detected at '^' marker."
	for name, tt := range map[string]struct {
		run       func(context.Context, string) (string, error)
		answer    string
		confirmed bool
		looks     int // after the save
	}{
		"a new line":                  {logs(old, old+second), savedAnswer, true, 1},
		"the first line":              {logs("", old), savedAnswer, true, 1},
		"a late line":                 {logs(old, old, old, old+second), savedAnswer, true, 3},
		"an old line":                 {logs(old), savedAnswer, false, 3},
		"the old line has gone":       {logs(old, ""), savedAnswer, false, 3},
		"another type":                {logs("", strings.Replace(old, "type 0", "type 1", 1)), savedAnswer, false, 3},
		"no log":                      {logs(refused, old), savedAnswer, false, 0},
		"the log fails afterwards":    {logs(old, ErrCliTransport), savedAnswer, false, 1},
		"no answer, but the log says": {logs(old, old+second), "write memory\r\n(SW) #", true, 1},
	} {
		s := &saver{answer: tt.answer}
		s.runFn = tt.run
		got, err := save(t, "m4300-24x", s)
		said := map[bool]string{true: "Configuration Saved!"}[tt.answer == savedAnswer]
		if err != nil || got.Confirmed != tt.confirmed || got.Said != said || got.WriteVerified || got.ModelKey != "m4300-24x" {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		want := append([]string{logBufferCmd, "write memory"}, slices.Repeat([]string{logBufferCmd}, tt.looks)...)
		if !slices.Equal(s.calls, want) {
			t.Errorf("%s: sent %q, want %q", name, s.calls, want)
		}
	}
}

func TestSaveConfigAnswersAsTheModelNeeds(t *testing.T) {
	for key, want := range map[string]bool{"gsm7252ps": true, "gsm7228ps": false, "m4300-24x": false, "m4300-16x": false} {
		s := &saver{answer: savedAnswer}
		if _, err := save(t, key, s); err != nil || s.prestuff != want {
			t.Errorf("%s: answer sent with the command: %v, %v", key, s.prestuff, err)
		}
	}
}

func TestSaveConfigByWriteMemoryFailures(t *testing.T) {
	const not, unknown, nothing = "was NOT saved", "NOT KNOWN", "nothing was "
	rejected := func(text string) error { return fmt.Errorf("%w: \"write memory\": %s", ErrCliCommandRejected, text) }
	var verify *model.WriteVerificationError
	for name, tt := range map[string]struct {
		log    any
		answer string
		err    error
		want   string
		is     error
		verify bool
	}{
		"the log cannot be read":        {ErrCliTransport, savedAnswer, nil, "nothing was copied or changed", ErrNothingChanged, false},
		"the log is of another command": {ErrCliWrongAnswer, savedAnswer, nil, "nothing was copied or changed", ErrNothingChanged, false},
		"never sent":                    {"", "", fmt.Errorf("%w: old", ErrNotSent), nothing + "sent", ErrNotSent, false},
		"refused":                       {"", "", rejected("Command not found"), not, ErrCliCommandRejected, false},
		"not saved":                     {"", "", rejected("Configuration Not Saved!"), not, ErrCliCommandRejected, true},
		"cut off":                       {"", "", ErrCliTransport, unknown, ErrCliTransport, false},
		"out of step":                   {"", "", ErrCliWrongAnswer, unknown, ErrCliWrongAnswer, false},
		"an unknown answer":             {"", "write memory\r\n(y/n) y\r\nBusy, try later\r\n(SW) #", nil, "Busy, try later", nil, true},
		// REPORTED: it comes before "Configuration Not Saved!" too.
		"only the file": {"", "write memory\r\n(y/n) y\r\nConfig file 'startup-config' created successfully\r\n(SW) #", nil, unknown, nil, true},
		"no answer":     {"", "", nil, unknown, nil, true},
	} {
		s := &saver{answer: tt.answer, err: tt.err}
		s.runFn = logs(tt.log)
		got, err := save(t, "m4300-24x", s)
		if err == nil || !strings.Contains(err.Error(), tt.want) || tt.is != nil && !errors.Is(err, tt.is) || errors.As(err, &verify) != tt.verify || got.Said != "" {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if sent := strings.Count(strings.Join(s.calls, "|"), "write memory"); sent != 1 && !errors.Is(tt.is, ErrNothingChanged) || sent > 1 {
			t.Errorf("%s: saved %d times", name, sent)
		}
	}
}

// The certificate deployment uses the same command, so it too must notice this.
func TestWriteMemoryNoticesAFailedSave(t *testing.T) {
	d := NewShellDriver(&pieces{"write memory\r\nConfig file 'startup-config' created successfully.\r\n\r\nConfiguration Not Saved!\r\n(SW) #"}, ShellDriverConfig{})
	if _, err := d.RunWriteMemory(t.Context(), "write memory", true); !errors.Is(err, ErrCliCommandRejected) || !strings.Contains(err.Error(), "Configuration Not Saved!") {
		t.Errorf("%v", err)
	}
}

// pieces gives its text and then nothing.
type pieces struct{ text string }

func (p *pieces) Read(b []byte) (int, error) {
	n := copy(b, p.text)
	p.text = p.text[n:]
	return n, nil
}
func (p *pieces) Write(b []byte) (int, error) { return len(b), nil }
func (p *pieces) Close() error                { return nil }
