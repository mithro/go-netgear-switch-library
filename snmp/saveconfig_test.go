package snmp

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The OIDs are typed out in full and not taken from the code under test. Their
// neighbours erase the configuration, so a test that computed the OID the way
// the code does would pass with a wrong one.
var saveModels = map[string]struct{ save, status string }{
	"gsm7252ps": {"1.3.6.1.4.1.4526.10.1.3.1.0", "1.3.6.1.4.1.4526.10.1.3.11.0"},
	"gsm7228ps": {"1.3.6.1.4.1.4526.11.1.3.1.0", "1.3.6.1.4.1.4526.11.1.3.11.0"},
}

const (
	stN = model.SaveNotInitiated
	stS = model.SaveInProcess
	stC = model.SaveComplete
	stF = model.SaveFailed
)

// scriptTimeouts suit saveScript's clock, which moves 0.5 s per reading.
var scriptTimeouts = SaveConfigTimeouts{
	Timeout: 5 * time.Second, PollInterval: 100 * time.Millisecond,
	FastInterval: 50 * time.Millisecond, FastWindow: 10 * time.Second, Settle: 2 * time.Second,
}

// saveScript is a switch that answers successive status reads from a list; the
// last answer repeats. An answer is a status, an int, a Row or an error.
type saveScript struct {
	t         *testing.T
	answers   []any
	setErr    error
	sets      []SetVarbind
	gets      [][]string
	afterSet  int
	now       time.Time
	sleepErr  error
	sleepLogs []time.Duration
}

func (s *saveScript) Get(_ context.Context, oids []string) ([]Row, error) {
	s.gets = append(s.gets, oids)
	if len(s.sets) > 0 {
		s.afterSet++
	}
	a := s.answers[0]
	if len(s.answers) > 1 {
		s.answers = s.answers[1:]
	}
	switch a := a.(type) {
	case error:
		return nil, a
	case Row:
		return []Row{a}, nil
	case model.SaveConfigStatus:
		return []Row{NewIntRow(oids[0], int64(a))}, nil
	case int:
		return []Row{NewIntRow(oids[0], int64(a))}, nil
	}
	return nil, fmt.Errorf("bad answer %v", a)
}

func (s *saveScript) Walk(_ context.Context, base string) ([]Row, error) {
	s.t.Errorf("save_config must not walk anything: %s", base)
	return nil, nil
}

func (s *saveScript) Set(_ context.Context, vb SetVarbind) error {
	s.sets = append(s.sets, vb)
	return s.setErr
}

func (s *saveScript) SetMany(_ context.Context, vbs []SetVarbind) error {
	s.sets = append(s.sets, vbs...)
	return s.setErr
}

func (s *saveScript) run(modelKey string, timeouts SaveConfigTimeouts) (model.SaveConfigResult, error) {
	s.t.Helper()
	w := saveWriter(s.t, s, modelKey,
		func() time.Time { s.now = s.now.Add(500 * time.Millisecond); return s.now },
		func(_ context.Context, d time.Duration) error {
			s.sleepLogs = append(s.sleepLogs, d)
			return s.sleepErr
		})
	return w.SaveConfig(context.Background(), timeouts, false)
}

func saveWriter(t *testing.T, c WriteClient, modelKey string, now func() time.Time, sleep func(context.Context, time.Duration) error) *Writer {
	t.Helper()
	m, err := model.GetModel(modelKey)
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewWriter(c, m, WithClock(now, sleep))
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func script(t *testing.T, answers ...any) *saveScript {
	return &saveScript{t: t, answers: answers, now: time.Unix(1000, 0)}
}

func TestSaveConfigOidsAreTheFullLiterals(t *testing.T) {
	if len(saveConfigOids) != len(saveModels) {
		t.Errorf("%d models have save OIDs, want %d", len(saveConfigOids), len(saveModels))
	}
	for key, want := range saveModels {
		m, err := model.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		got, err := GetSaveConfigOids(m)
		if err != nil {
			t.Fatal(err)
		}
		// WriteVerified may become true only with a recorded live run that also
		// compares the saved configuration.
		if got != (SaveConfigOids{Save: want.save, Status: want.status}) {
			t.Errorf("%s: %+v, want %+v and not verified", key, got, want)
		}
		base := strings.TrimSuffix(got.Save, ".1.0")
		if !strings.HasSuffix(base, ".3") || got.Status != base+".11.0" {
			t.Errorf("%s: %+v is not objects 1 and 11 of agentSystemGroup", key, got)
		}
		for _, n := range []int{2, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14} {
			if bad := fmt.Sprintf("%s.%d.0", base, n); got.Save == bad || got.Status == bad {
				t.Errorf("%s uses the destructive neighbour %s", key, bad)
			}
		}
	}
	alias, err := model.GetModel("s3300")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := GetSaveConfigOids(alias); err != nil || got.Save != saveModels["gsm7228ps"].save {
		t.Errorf("s3300: %+v, %v", got, err)
	}
}

func TestSaveConfigSendsExactlyOneSet(t *testing.T) {
	for key, oids := range saveModels {
		s := script(t, stC, stS, stC)
		result, err := s.run(key, scriptTimeouts)
		if err != nil {
			t.Fatal(err)
		}
		if want := []SetVarbind{{OID: oids.save, Value: 1, TypeLetter: "i"}}; !reflect.DeepEqual(s.sets, want) {
			t.Errorf("%s sent %v, want %v", key, s.sets, want)
		}
		for _, get := range s.gets {
			if !slices.Equal(get, []string{oids.status}) {
				t.Errorf("%s read %v, want only %s", key, get, oids.status)
			}
		}
		if result.ModelKey != key {
			t.Errorf("ModelKey = %q, want %q", result.ModelKey, key)
		}
	}
}

func TestSaveConfigOutcomes(t *testing.T) {
	for _, tt := range []struct {
		name      string
		answers   []any
		after     []model.SaveConfigStatus
		confirmed bool
	}{
		{"in process then complete", []any{stC, stS, stS, stC}, []model.SaveConfigStatus{stS, stC}, true},
		{"was not initiated", []any{stN, stC}, []model.SaveConfigStatus{stC}, true},
		{"had failed before", []any{stF, stC}, []model.SaveConfigStatus{stC}, true},
		{"left complete for not initiated", []any{stC, stN, stC}, []model.SaveConfigStatus{stN, stC}, true},
		{"late in process inside the settle window", []any{stC, stC, stC, stS, stC}, []model.SaveConfigStatus{stC, stS, stC}, true},
		// An idle switch reads the same, so this is neither an error nor proof.
		{"complete throughout", []any{stC}, []model.SaveConfigStatus{stC}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := script(t, tt.answers...)
			got, err := s.run("gsm7252ps", scriptTimeouts)
			if err != nil {
				t.Fatal(err)
			}
			want := model.SaveConfigResult{
				ModelKey: "gsm7252ps", StatusBefore: tt.answers[0].(model.SaveConfigStatus),
				StatusesAfter: tt.after, Confirmed: tt.confirmed,
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got %+v, want %+v", got, want)
			}
			if got.StatusAfter() != stC || got.InProcessSeen() != slices.Contains(tt.after, stS) {
				t.Errorf("StatusAfter %v, InProcessSeen %v", got.StatusAfter(), got.InProcessSeen())
			}
			if !tt.confirmed && s.afterSet < 2 {
				t.Error("trusted the first complete instead of watching for the settle window")
			}
		})
	}
}

func TestSaveConfigWithoutSettleIsStillUnconfirmed(t *testing.T) {
	timeouts := DefaultSaveConfigTimeouts()
	timeouts.Settle = 0
	s := script(t, stC)
	got, err := s.run("gsm7252ps", timeouts)
	if err != nil || got.Confirmed || s.afterSet != 1 {
		t.Errorf("%+v, %v after %d reads; want unconfirmed after 1", got, err, s.afterSet)
	}
}

func TestSaveConfigVerificationFailures(t *testing.T) {
	for _, tt := range []struct {
		name     string
		answers  []any
		after    []model.SaveConfigStatus
		reads    int // after the SET; 0 = not checked
		want     []string
		unwanted []string
	}{
		// savingFailed is raised by the read that shows it, not by the timeout.
		{"failed", []any{stC, stF}, []model.SaveConfigStatus{stF}, 1,
			[]string{"reports the save FAILED", "NOT known to be saved"}, []string{"did not reach", "earlier failure"}},
		{"failed after in process", []any{stC, stS, stF}, []model.SaveConfigStatus{stS, stF}, 2,
			[]string{"reports the save FAILED"}, []string{"did not reach"}},
		{"failed before and after", []any{stF, stF}, []model.SaveConfigStatus{stF}, 1,
			[]string{"may be the earlier failure"}, nil},
		{"failed again", []any{stF, stS, stF}, []model.SaveConfigStatus{stS, stF}, 2,
			[]string{"reports the save FAILED"}, []string{"earlier failure"}},
		{"stuck in process", []any{stC, stS}, []model.SaveConfigStatus{stS}, 0,
			[]string{"did not reach savingComplete within 5s", "NOT known to be saved"}, nil},
		{"stuck not initiated", []any{stC, stN}, []model.SaveConfigStatus{stN}, 0,
			[]string{"did not reach savingComplete within 5s", "NOT known to be saved"}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := script(t, tt.answers...)
			_, err := s.run("gsm7228ps", scriptTimeouts)
			var verr *model.WriteVerificationError
			if !errors.As(err, &verr) {
				t.Fatalf("error = %v, want a WriteVerificationError", err)
			}
			if verr.Before != tt.answers[0] || !reflect.DeepEqual(verr.After, tt.after) {
				t.Errorf("Before %v, After %v; want %v, %v", verr.Before, verr.After, tt.answers[0], tt.after)
			}
			checkText(t, err, tt.want, tt.unwanted)
			if tt.reads != 0 && s.afterSet != tt.reads {
				t.Errorf("%d reads after the SET, want %d", s.afterSet, tt.reads)
			}
		})
	}
}

func checkText(t *testing.T, err error, want, unwanted []string) {
	t.Helper()
	for _, text := range want {
		if !strings.Contains(err.Error(), text) {
			t.Errorf("error %q does not say %q", err, text)
		}
	}
	for _, text := range unwanted {
		if strings.Contains(err.Error(), text) {
			t.Errorf("error %q says %q", err, text)
		}
	}
}

func TestSaveConfigSetError(t *testing.T) {
	for _, text := range []string{"commitFailed", "request timeout"} {
		s := script(t, stC)
		s.setErr = fmt.Errorf("%s: %w", text, model.ErrSNMP)
		_, err := s.run("gsm7252ps", scriptTimeouts)
		if !errors.Is(err, s.setErr) || !errors.Is(err, model.ErrSNMP) {
			t.Fatalf("error = %v, want it to wrap %v", err, s.setErr)
		}
		// Only the answer may have been lost, so this must not say "refused".
		checkText(t, err, []string{saveModels["gsm7252ps"].save, "gsm7252ps", text, "NOT known to be saved", "may have been carried out"},
			[]string{"was refused"})
		if len(s.gets) != 1 || s.afterSet != 0 {
			t.Errorf("%d reads, %d after the SET; want 1 and 0", len(s.gets), s.afterSet)
		}
	}
}

func TestSaveConfigDoesNotStartOverARunningSave(t *testing.T) {
	s := script(t, stS)
	_, err := s.run("gsm7252ps", scriptTimeouts)
	var verr *model.WriteVerificationError
	if !errors.As(err, &verr) {
		t.Fatalf("error = %v, want a WriteVerificationError", err)
	}
	checkText(t, err, []string{"already in process", "Nothing was sent"}, nil)
	if len(s.sets) != 0 {
		t.Errorf("sent %v", s.sets)
	}
}

func TestSaveConfigUnreadableStatus(t *testing.T) {
	status := saveModels["gsm7252ps"].status
	for name, bad := range map[string]any{
		"no answer":       fmt.Errorf("request timeout: %w", model.ErrSNMP),
		"seven":           7,
		"zero":            0,
		"text":            NewStrRow(status, "three"),
		"absent":          Row{OID: status, Value: int64(3), SnmpType: "NOSUCHOBJECT"},
		"another OID":     NewIntRow(saveModels["gsm7252ps"].save, 3),
		"another model's": NewIntRow(saveModels["gsm7228ps"].status, 3),
	} {
		t.Run(name, func(t *testing.T) {
			s := script(t, bad)
			if _, err := s.run("gsm7252ps", scriptTimeouts); !errors.Is(err, model.ErrSNMP) {
				t.Errorf("before the request: error = %v, want ErrSNMP", err)
			}
			if len(s.sets) != 0 {
				t.Errorf("sent %v with an unreadable status", s.sets)
			}

			s = script(t, stC, bad)
			_, err := s.run("gsm7252ps", scriptTimeouts)
			if !errors.Is(err, model.ErrSNMP) {
				t.Fatalf("after the request: error = %v, want ErrSNMP", err)
			}
			checkText(t, err, []string{"WAS sent", "unknown"}, nil)
		})
	}
}

func TestSaveConfigCancelledWhileWaitingSaysTheRequestWasSent(t *testing.T) {
	s := script(t, stC, stS)
	s.sleepErr = context.Canceled
	_, err := s.run("gsm7252ps", scriptTimeouts)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	checkText(t, err, []string{"WAS sent", "unknown"}, nil)
}

func TestSaveConfigRefusesOtherModelsBeforeAnyIO(t *testing.T) {
	var refused []string
	for _, m := range model.Models() {
		if _, ok := saveModels[m.Key]; ok || !m.HasBackend(model.BackendSNMP) {
			continue
		}
		refused = append(refused, m.Key)
		s := script(t, stC)
		_, err := s.run(m.Key, scriptTimeouts)
		if !errors.Is(err, model.ErrUnsupportedCapability) {
			t.Errorf("%s: error = %v, want ErrUnsupportedCapability", m.Key, err)
			continue
		}
		checkText(t, err, []string{m.Key, "gsm7228ps, gsm7252ps"}, nil)
		if len(s.gets) != 0 || len(s.sets) != 0 {
			t.Errorf("%s: %d reads and %d SETs, want none", m.Key, len(s.gets), len(s.sets))
		}
	}
	for _, key := range []string{"m4300-24x", "m4300-16x", "gs728tpp", "m7300", "xs748t"} {
		if !slices.Contains(refused, key) {
			t.Errorf("%s was not checked", key)
		}
	}
}

func TestParseSaveConfigStatus(t *testing.T) {
	oid := saveModels["gsm7252ps"].status
	for v, want := range map[int64]model.SaveConfigStatus{1: stN, 2: stS, 3: stC, 4: stF} {
		if got, err := ParseSaveConfigStatus([]Row{NewIntRow(oid, v)}, oid); err != nil || got != want {
			t.Errorf("%d: %v, %v; want %v", v, got, err, want)
		}
	}
	row := NewIntRow(oid, 3)
	for _, rows := range [][]Row{nil, {row, row}} {
		if _, err := ParseSaveConfigStatus(rows, oid); !errors.Is(err, model.ErrSNMP) {
			t.Errorf("%d rows: error = %v, want ErrSNMP", len(rows), err)
		}
	}
}

// saveTrace replays a real switch's status on a fake clock that moves only when
// something costs time: a read, a SET or a sleep. A read sees the status at its
// middle.
//
// The windows are the savingInProcess seen on 2026-12-12, in time since the SET
// returned. The S3300 showed it in three reads, the first at 0.142 s and the
// last at 0.572 s, so it is modelled at its shortest.
type saveTrace struct {
	from, to time.Duration
	readCost time.Duration
	now      time.Time
	setAt    time.Time
	reads    int
}

func (s *saveTrace) Get(_ context.Context, oids []string) ([]Row, error) {
	s.reads++
	status := stC
	if !s.setAt.IsZero() {
		if at := s.now.Add(s.readCost / 2).Sub(s.setAt); at >= s.from && at < s.to {
			status = stS
		}
	}
	s.now = s.now.Add(s.readCost)
	return []Row{NewIntRow(oids[0], int64(status))}, nil
}

func (s *saveTrace) Walk(context.Context, string) ([]Row, error) {
	return nil, errors.New("save_config must not walk")
}

func (s *saveTrace) Set(context.Context, SetVarbind) error {
	s.now = s.now.Add(10 * time.Millisecond)
	s.setAt = s.now
	return nil
}

func (s *saveTrace) SetMany(context.Context, []SetVarbind) error { return errors.New("not used") }

func (s *saveTrace) run(t *testing.T, modelKey string, timeouts SaveConfigTimeouts) (model.SaveConfigResult, error) {
	t.Helper()
	s.now = time.Unix(1000, 0)
	w := saveWriter(t, s, modelKey, func() time.Time { return s.now },
		func(_ context.Context, d time.Duration) error { s.now = s.now.Add(d); return nil })
	return w.SaveConfig(context.Background(), timeouts, false)
}

// netSnmpRead is what one read cost while the sequences were recorded, as one
// net-snmp process. This library's own client is much faster; both are tried.
const netSnmpRead = 210 * time.Millisecond

func realTrace(modelKey string, readCost time.Duration) *saveTrace {
	if modelKey == "gsm7252ps" {
		return &saveTrace{from: 130 * time.Millisecond, to: 5800 * time.Millisecond, readCost: readCost}
	}
	return &saveTrace{from: 142 * time.Millisecond, to: 580 * time.Millisecond, readCost: readCost}
}

func TestSaveConfigConfirmsTheRealSequences(t *testing.T) {
	for key := range saveModels {
		for _, cost := range []time.Duration{netSnmpRead, 5 * time.Millisecond} {
			got, err := realTrace(key, cost).run(t, key, DefaultSaveConfigTimeouts())
			if err != nil {
				t.Fatal(err)
			}
			if !got.Confirmed || !slices.Equal(got.StatusesAfter, []model.SaveConfigStatus{stC, stS, stC}) {
				t.Errorf("%s with %s reads: %+v, want confirmed after 3, 2, 3", key, cost, got)
			}
		}
	}
}

func TestSaveConfigNeedsTheFastPhaseForTheS3300(t *testing.T) {
	slow := DefaultSaveConfigTimeouts()
	slow.FastInterval = time.Second
	for key, want := range map[string]bool{"gsm7228ps": false, "gsm7252ps": true} {
		got, err := realTrace(key, netSnmpRead).run(t, key, slow)
		if err != nil || got.Confirmed != want {
			t.Errorf("%s read once a second: confirmed %v, %v; want %v", key, got.Confirmed, err, want)
		}
	}
}

func TestSaveConfigPollsFastThenSlowly(t *testing.T) {
	timeouts := DefaultSaveConfigTimeouts()
	want := SaveConfigTimeouts{Timeout: time.Minute, PollInterval: time.Second,
		FastInterval: 50 * time.Millisecond, FastWindow: 10 * time.Second, Settle: 3 * time.Second}
	if timeouts != want {
		t.Errorf("defaults %+v, want Python's %+v", timeouts, want)
	}
	for elapsed, want := range map[time.Duration]time.Duration{
		0: timeouts.FastInterval, timeouts.FastWindow - 1: timeouts.FastInterval, timeouts.FastWindow: timeouts.PollInterval,
	} {
		if got := timeouts.intervalAfter(elapsed); got != want {
			t.Errorf("pause after %s = %s, want %s", elapsed, got, want)
		}
	}

	// A save that never ends is read a bounded number of times.
	timeouts.Timeout = 30 * time.Second
	s := &saveTrace{to: time.Hour, readCost: netSnmpRead}
	if _, err := s.run(t, "gsm7252ps", timeouts); err == nil {
		t.Fatal("a save that never ends was not an error")
	}
	limit := timeouts.FastWindow/(netSnmpRead+timeouts.FastInterval) +
		(timeouts.Timeout-timeouts.FastWindow)/(netSnmpRead+timeouts.PollInterval) + 4
	if s.reads > int(limit) {
		t.Errorf("%d reads, want at most %d", s.reads, limit)
	}
}
