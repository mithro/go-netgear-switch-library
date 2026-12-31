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
		"the old number again":        {logs(old, strings.Replace(old, "02:21:02", "12:21:02", 1)), savedAnswer, false, 3},
		"a line without a number":     {logs("", "Configuration propagation successful for config type 0"), savedAnswer, true, 1},
		"the log fails afterwards":    {logs(old, ErrCliTransport), savedAnswer, false, 1},
		"dots before the answer":      {logs("", old), strings.Replace(savedAnswer, "Configuration S", ".....Configuration S", 1), true, 1},
		"more after the answer":       {logs("", old), strings.Replace(savedAnswer, "Saved!", "Saved!\r\nFlash write failed on unit 2", 1), false, 0},
		"dots after the answer":       {logs("", old), strings.Replace(savedAnswer, "Saved!", "Saved!\r\n.....", 1), true, 1},
		"trouble before the answer":   {logs("", old), strings.Replace(savedAnswer, "Configuration S", "Flash write failed on unit 2\r\nConfiguration S", 1), false, 0},
		"no space before the answer":  {logs("", old), strings.Replace(savedAnswer, "Configuration S", "Not enough space on unit 2\r\nConfiguration S", 1), false, 0},
		"the file before the answer":  {logs("", old), strings.Replace(savedAnswer, "Configuration S", "Config file 'startup-config' created successfully\r\nConfiguration S", 1), true, 1},
		"no answer, but the log says": {logs(old, old+second), "write memory\r\n(SW) #", true, 1},
	} {
		s := &saver{answer: tt.answer}
		s.runFn = tt.run
		got, err := save(t, "m4300-24x", s)
		said := map[string]string{"dots before the answer": ".....Configuration Saved!", "no answer, but the log says": "",
			"more after the answer":      "Configuration Saved! Flash write failed on unit 2",
			"dots after the answer":      "Configuration Saved! .....",
			"trouble before the answer":  "Flash write failed on unit 2 Configuration Saved!",
			"no space before the answer": "Not enough space on unit 2 Configuration Saved!",
			"the file before the answer": "Config file 'startup-config' created successfully Configuration Saved!"}
		want, other := said[name]
		if !other {
			want = "Configuration Saved!"
		}
		if err != nil || got.Confirmed != tt.confirmed || (got.Unconfirmed == "") != got.Confirmed || got.Said != want || got.WriteVerified || got.ModelKey != "m4300-24x" {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
		if (name == "more after the answer" || name == "trouble before the answer") && !strings.Contains(got.Unconfirmed, "Flash write failed on unit 2") {
			t.Errorf("%s: %q", name, got.Unconfirmed)
		}
		if doubt := name == "more after the answer" || name == "trouble before the answer"; (got.AlsoSaid == "Flash write failed on unit 2") != doubt || name != "no space before the answer" && (got.AlsoSaid == "") == doubt {
			t.Errorf("%s: also said %q", name, got.AlsoSaid)
		}
		sent := append([]string{logBufferCmd, "write memory"}, slices.Repeat([]string{logBufferCmd}, tt.looks)...)
		if !slices.Equal(s.calls, sent) {
			t.Errorf("%s: sent %q, want %q", name, s.calls, sent)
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

// Only a line with "Configuration Saved" and nothing else but dots is taken for a saved one, whatever the
// log says. The certificate deployment judges the answer in the same way.
func TestAnswersToWriteMemory(t *testing.T) {
	const yes, no, unknown = "saved", "was NOT saved", "NOT KNOWN"
	long := strings.Repeat("line of text\r\n", 60)
	for answer, want := range map[string]string{
		"Configuration Saved!":                               yes,
		"CONFIGURATION  SAVED":                               yes,
		"Configuration saved successfully.":                  yes,
		"\a Configuration Saved!":                            yes,
		long + "Configuration Saved!":                        yes,
		"Configuration Not Saved!":                           no,
		"configuration not saved":                            no,
		"Configuration Not  Saved!":                          no,
		long + "Configuration Not Saved!":                    no,
		"% Invalid input":                                    no,
		"Error: flash is full":                               no,
		"Configuration could not be saved":                   unknown,
		"No configuration saved":                             unknown,
		". . Configuration Saved!":                           yes,
		"x.Configuration Saved!":                             unknown,
		"Configuration saved: none":                          unknown,
		"Could not write the file":                           unknown,
		"Error: clock not set\r\nConfiguration Saved!":       unknown,
		"% Warning\r\nConfiguration Saved!":                  unknown,
		"Configuration Saved!\r\nBackup not saved":           unknown,
		"Config file 'startup-config' created successfully.": unknown,
		"Config file 'startup-config' created successfully.\r\nConfiguration Not Saved!": no,
	} {
		for _, asked := range []string{"", "Are you sure you want to save? (y/n) y\r\n", "Are you sure you want to save? (y/n) y", "Not saved yet.\r\nSave? (Y/N) "} {
			text := "write memory\r\n" + asked + answer + "\r\n(SW) #"
			d, _ := readyDriver(t, false, text)
			s := &saver{}
			s.runFn = logs("", fmt.Sprintf(savedLine, 1))
			s.answer, s.err = d.RunWriteMemory(t.Context(), "write memory", true)
			got, err := save(t, "m4300-24x", s)
			if (err == nil) != (want == yes) || got.Confirmed != (want == yes) || err != nil && !strings.Contains(err.Error(), want) {
				t.Errorf("%q: %+v, %v, want %s", text, got, err, want)
			}
			if n := len([]rune(got.Said)); n > 303 {
				t.Errorf("Said has %d characters", n)
			}

			sess := newHTTPSSession()
			sess.runWriteMemFn = func(string, bool) (string, error) { return s.answer, s.err }
			err = DeployCertificateSCP(t.Context(), sess, mustGetModel(t, "m4300-16x"), "user@host", "pw", "/staging", "cert", false)
			certificate := map[string]string{no: "the running configuration was not saved", unknown: unknown}[want]
			if (err == nil) != (want == yes) || err != nil && !strings.Contains(err.Error(), certificate) {
				t.Errorf("%q: certificate: %v, want %s", text, err, want)
			}
		}
	}
}

// What the switch says after "saved" is no error of a save, which can tell by its result,
// but one of the certificate deployment, which cannot.
func TestCertificateWithMoreAfterSaved(t *testing.T) {
	sess := newHTTPSSession()
	sess.runWriteMemFn = func(string, bool) (string, error) {
		return "write memory\r\nConfiguration Saved!\r\nFlash write failed on unit 2\r\n(SW) #", nil
	}
	err := DeployCertificateSCP(t.Context(), sess, mustGetModel(t, "m4300-16x"), "user@host", "pw", "/staging", "cert", false)
	var onlySave *OnlySaveFailedError
	if !errors.As(err, &onlySave) || !strings.Contains(err.Error(), "NOT KNOWN") || !strings.Contains(err.Error(), "Flash write failed on unit 2") {
		t.Errorf("%v, want the switch's words", err)
	}
}

// A long answer is cut, but the lines that counted are shown.
func TestLongAnswersShowWhatCounted(t *testing.T) {
	long := strings.Repeat("line of text\n", 60)
	for answer, want := range map[string][]string{
		long + "Configuration Saved!":                              {"line of text", "Configuration Saved!"},
		long + "Error: no space\n" + long + "Configuration Saved!": {"Error: no space", "Configuration Saved!"},
		"Configuration Saved!\n" + long + "Error: no space":        {"Configuration Saved!", "Error: no space"},
		"Configuration Saved!\n" + long:                            {"Configuration Saved! line of text"},
		long:                                                       {"line of text"},
	} {
		got := judgeSave(answer).shown()
		for _, part := range want {
			if !strings.Contains(got, part) {
				t.Errorf("%q lacks %q", got, part)
			}
		}
		if len([]rune(got)) > 303 || !strings.Contains(got, "...") {
			t.Errorf("%d characters: %q", len([]rune(got)), got)
		}
	}
}

// A short answer is shown once and whole, however long its lines are.
func TestShortAnswersAreShownWhole(t *testing.T) {
	const answer = "The configuration of this switch and of all the units in its stack was for some reason not saved"
	if got := judgeSave(answer + "\nbye").shown(); got != answer+" bye" {
		t.Errorf("%q", got)
	}
}

// An error before the question, which got its "y", leaves open what happened.
func TestErrorBeforeTheQuestion(t *testing.T) {
	const asked = "% Flash is nearly full\r\nAre you sure you want to save? (y/n) y\r\n"
	if a := judgeSave(asked + "Configuration Saved!"); a.problem() == nil || a.refusal() != nil {
		t.Errorf("then saved: %v, want that nobody knows", a.problem())
	}
	s := &saver{answer: "write memory\r\n" + asked + "(SW) #"}
	s.runFn = logs("", fmt.Sprintf(savedLine, 1))
	if got, err := save(t, "m4300-24x", s); err == nil || !strings.Contains(err.Error(), "NOT KNOWN") {
		t.Errorf("then nothing, but a line in the log: %+v, %v", got, err)
	}
	if a := judgeSave(asked); a.problem() == nil || a.refusal() != nil {
		t.Errorf("then nothing: %v, want that nobody knows", a.problem())
	}
}

// One question is answered, and only one about saving.
func TestQuestionsOfWriteMemory(t *testing.T) {
	const sure = "Are you sure you want to save? (y/n) "
	for _, c := range []struct {
		asked string // after the command, and after the "y"
		then  string
		left  string // the question that is left open, or empty
	}{
		{"This may take a while.\r\n" + sure, "y\r\nConfiguration Saved!\r\n(SW) #", ""},
		{"The system has unsaved changes. Would you like to save them now? (Y/N)", "\r\nConfiguration Saved!\r\n(SW) #", ""},
		{"Save the running configuration to flash? (y/n)", "\r\nConfiguration Saved!\r\n(SW) #", ""},
		{"Erase the backup configuration? (y/n) ", "", "Erase the backup configuration? (y/n)"},
		{"Save and erase the backup? (y/n) ", "", "Save and erase the backup? (y/n)"},
		{"Erase the saved configuration? (y/n) ", "", "Erase the saved configuration? (y/n)"},
		{"(y/n) ", "", "(y/n)"},
		{"This will erase the backup. Save now? (y/n) ", "", "This will erase the backup. Save now? (y/n)"},
		{"All other files will be DELETED.\r\n" + sure, "", "Are you sure you want to save? (y/n)"},
		{"This will overwrite the old one. Save? (y/n)", "", "This will overwrite the old one. Save? (y/n)"},
		{"The switch reboots afterwards. Save? (y/n)", "", "The switch reboots afterwards. Save? (y/n)"},
		{sure, "y\r\nErase the backup configuration? (y/n) ", "Erase the backup configuration? (y/n)"},
		{sure, "y\r\n" + sure, "Are you sure you want to save? (y/n)"},
	} {
		for _, prestuff := range []bool{false, true} {
			for _, bytewise := range []bool{false, true} {
				replies := []string{"write memory\r\n" + c.asked, c.then}
				if prestuff {
					replies = []string{replies[0] + c.then}
				}
				d, transport := readyDriver(t, bytewise, replies...)
				before := len(transport.writesSnapshot())
				_, err := d.RunWriteMemory(t.Context(), "write memory", prestuff)
				typed := transport.writesSnapshot()[before:]
				want := []string{"write memory\r\n"}
				if prestuff {
					want = []string{"write memory\ry\r"}
				} else if c.then != "" {
					want = append(want, "y")
				}
				if !slices.Equal(typed, want) {
					t.Errorf("%q, prestuff %v: typed %q, want %q", c.asked, prestuff, typed, want)
				}
				if c.left == "" {
					if err != nil {
						t.Errorf("%q, prestuff %v: %v", c.asked, prestuff, err)
					}
					continue
				}
				if !errors.Is(err, ErrCliWrongAnswer) || refused(err) || !strings.Contains(err.Error(), fmt.Sprintf("%q", c.left)) {
					t.Errorf("%q, prestuff %v: %v, want the question", c.asked, prestuff, err)
				}
				if c.then == "" && strings.Contains(err.Error(), "may have taken the") != prestuff {
					t.Errorf("%q, prestuff %v: %v", c.asked, prestuff, err)
				}
				if _, err := d.Run(t.Context(), "show version"); !errors.Is(err, ErrNotSent) {
					t.Errorf("%q: the next command: %v", c.asked, err)
				}
				// Nor may Resync type into the open question.
				sent := len(transport.writesSnapshot())
				if _, err := d.Resync(t.Context()); !errors.Is(err, ErrNotSent) || len(transport.writesSnapshot()) != sent {
					t.Errorf("%q: brought back in step: %v, typed %q", c.asked, err, transport.writesSnapshot()[sent:])
				}
				if _, err := d.Run(t.Context(), "show version"); !errors.Is(err, ErrNotSent) {
					t.Errorf("%q: the next command after that: %v", c.asked, err)
				}
			}
		}
	}
}

// resyncer is a saver whose session can be brought back in step.
type resyncer struct {
	saver
	late string
	fail error
}

func (r *resyncer) Resync(context.Context) (string, error) {
	r.calls = append(r.calls, "resync")
	return r.late, r.fail
}

// A log that cannot be read does not stop the save, unless the session is lost.
func TestSaveConfigWithoutTheLog(t *testing.T) {
	for name, tt := range map[string]struct {
		first any
		late  string
		fail  error
		why   string // in Unconfirmed, or in the error if nothing was sent
		sent  bool
	}{
		"no new line":          {"", "", nil, "no new line", true},
		"refused":              {"% Invalid input detected at '^' marker.", "", nil, "could not be read", true},
		"holds the prompt":     {ErrCliWrongAnswer, "", nil, "could not be told", true},
		"goes on":              {"", fmt.Sprintf(savedLine, 1), nil, "went on", true},
		"the session is lost":  {ErrCliWrongAnswer, "", ErrCliTransport, "nothing was copied or changed", false},
		"the connection broke": {ErrCliTransport, "", nil, "nothing was copied or changed", false},
	} {
		s := &resyncer{late: tt.late, fail: tt.fail}
		s.answer, s.runFn = savedAnswer, logs(tt.first, "")
		if tt.first != "" || tt.late != "" { // then a line that would count, if it were looked at
			s.runFn = logs(tt.first, fmt.Sprintf(savedLine, 1))
		}
		w, err := NewWriter(s, mustGetModel(t, "gsm7228ps"), WithClock(nil, func(context.Context, time.Duration) error { return nil }))
		if err != nil {
			t.Fatal(err)
		}
		got, err := w.SaveConfig(t.Context(), false)
		if slices.Contains(s.calls, "write memory") != tt.sent || got.Confirmed || (err == nil) != tt.sent ||
			!strings.Contains(got.Unconfirmed+fmt.Sprint(err), tt.why) || errors.Is(err, ErrNothingChanged) == tt.sent {
			t.Errorf("%s: %+v, %v, sent %q", name, got, err, s.calls)
		}
	}
	// A session that cannot be brought back in step is not used any more.
	s := &saver{answer: savedAnswer}
	s.runFn = logs(ErrCliWrongAnswer)
	if _, err := save(t, "gsm7228ps", s); !errors.Is(err, ErrNothingChanged) || len(s.calls) != 1 {
		t.Errorf("%v, sent %q", err, s.calls)
	}
}

// What follows a copy of the prompt is dropped, and the next command gets its own answer.
func TestResync(t *testing.T) {
	const part = "\r\nold\r\n(SW) #"
	const rest = "\r\nmore of the log\r\n(SW) #"
	for _, c := range []struct {
		late  bool // the rest comes later
		noisy bool // the switch goes on after the last prompt
	}{{false, false}, {true, false}, {false, true}} {
		var l *logging
		l = newLogging(func(command string) string {
			switch {
			case command == logBufferCmd && c.late:
				time.AfterFunc(20*time.Millisecond, func() { l.text <- rest })
				return command + part
			case command == logBufferCmd:
				return command + part + rest
			case command == "terminal length 0" && c.noisy:
				time.AfterFunc(20*time.Millisecond, func() { l.text <- "more" })
			}
			return command + "\r\n(SW) #"
		})
		l.every = 0
		d := logIn(l)
		if _, err := d.Run(t.Context(), logBufferCmd); errors.Is(err, ErrCliWrongAnswer) == c.late {
			t.Errorf("%+v: the log: %v", c, err)
		}
		late, err := d.Resync(t.Context())
		if (err != nil) != c.noisy || strings.Contains(late, "more of the log") != c.late {
			t.Errorf("%+v: %q, %v", c, late, err)
		}
		if _, err := d.Run(t.Context(), "show version"); (err != nil) != c.noisy {
			t.Errorf("%+v: the next command: %v", c, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := d.Resync(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("%+v: after the end: %v", c, err)
		}
		_ = d.Close()
	}
}
