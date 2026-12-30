package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
)

// fixedNow is runCapture's injectable clock (mirrors cli/capture.py's own
// `now: Callable[[], datetime] | None` test seam), pinned so
// captured_at is deterministic across test runs.
func fixedNow() time.Time { return time.Date(2026, 8, 18, 12, 0, 0, 0, time.UTC) }

// TestPyIsoformatUTC pins pyIsoformatUTC against real
// `datetime.now(UTC).isoformat()` output for both branches (exact-second,
// and a sub-second reading) -- every want value below was verified against
// a live `python3 -c 'from datetime import datetime, UTC; print(datetime(
// ...).isoformat())'` run, not guessed.
func TestPyIsoformatUTC(t *testing.T) {
	cases := []struct {
		name string
		in   time.Time
		want string
	}{
		{"exact_second_no_fraction", time.Date(2026, 8, 18, 12, 0, 0, 0, time.UTC), "2026-08-18T12:00:00+00:00"},
		{"full_microseconds", time.Date(2026, 8, 18, 12, 0, 0, 123456000, time.UTC), "2026-08-18T12:00:00.123456+00:00"},
		{"single_microsecond_zero_padded", time.Date(2026, 8, 18, 12, 0, 0, 7000, time.UTC), "2026-08-18T12:00:00.000007+00:00"},
		{"non_utc_input_converted_first", time.Date(2026, 8, 18, 8, 0, 0, 0, time.FixedZone("EST", -4*3600)), "2026-08-18T12:00:00+00:00"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := pyIsoformatUTC(tc.in); got != tc.want {
				t.Errorf("pyIsoformatUTC(%v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestRunCapture_SnapshotOnly(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps")
	outPath := filepath.Join(t.TempDir(), "capture.json")

	ctx, cancel := context.WithTimeout(context.Background(), cliTestTimeout)
	defer cancel()
	record, err := runCapture(ctx, sw, outPath, true, nil, fixedNow)
	if err != nil {
		t.Fatalf("runCapture() error = %v", err)
	}
	if record.Model != "gsm7252ps" {
		t.Errorf("record.Model = %q, want \"gsm7252ps\"", record.Model)
	}
	if len(record.Notes) != 1 || record.Notes[0] != "snapshot-only: no raw protocol exchange recorded" {
		t.Errorf("record.Notes = %v, want exactly the snapshot-only note", record.Notes)
	}
	if len(record.RawExchanges) != 0 {
		t.Errorf("record.RawExchanges = %v, want empty on --snapshot-only", record.RawExchanges)
	}
	if len(record.Snapshot.Ports) == 0 {
		t.Error("record.Snapshot.Ports is empty, want the real virtual switch's port table")
	}
	if len(record.Snapshot.Sensors) == 0 {
		t.Fatal("record.Snapshot.Sensors is empty, want the real virtual switch's sensor readings (needed for the float-parity assertion below)")
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("ReadFile(%q) error = %v", outPath, err)
	}
	if strings.HasSuffix(string(raw), "\n") {
		t.Error("capture output file ends with a trailing newline, want none (matches Python's write_text with no appended newline)")
	}
	if info, err := os.Stat(outPath); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v, want 0600", info.Mode(), err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("capture output is not valid JSON: %v\n%s", err, raw)
	}
	if decoded["model"] != "gsm7252ps" {
		t.Errorf("decoded[model] = %v, want \"gsm7252ps\"", decoded["model"])
	}
	if decoded["captured_at"] != "2026-08-18T12:00:00+00:00" {
		t.Errorf("decoded[captured_at] = %v, want Python isoformat()'s \"+00:00\" rendering (verified against a live python3)", decoded["captured_at"])
	}

	// Float parity: at least one sensor's Value is a whole number (e.g. a
	// healthy fan/PSU status reading of 1); proves runCapture went through
	// fmtx.ToJSON's pyFloatRepr mirroring (a bare "1" here -- Go's default
	// float64 encoding -- would mean the fmtx.ToJSON switch silently
	// regressed back to encoding/json's own float formatting).
	foundWholeNumber := false
	for _, s := range record.Snapshot.Sensors {
		if s.Value == float64(int64(s.Value)) {
			foundWholeNumber = true
			want := fmt.Sprintf("%d.0", int64(s.Value))
			if !strings.Contains(string(raw), want) {
				t.Errorf("capture output does not contain %q for sensor %q's whole-number value %v -- want pyFloatRepr's trailing \".0\", not Go's default bare-integer float encoding", want, s.Name, s.Value)
			}
		}
	}
	if !foundWholeNumber {
		t.Skip("no whole-number sensor value in this seed to assert the \".0\" rendering against")
	}
}

func TestRunCapture_NoRawWalkGiven(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps")
	outPath := filepath.Join(t.TempDir(), "capture.json")

	ctx, cancel := context.WithTimeout(context.Background(), cliTestTimeout)
	defer cancel()
	record, err := runCapture(ctx, sw, outPath, false, nil, fixedNow)
	if err != nil {
		t.Fatalf("runCapture() error = %v", err)
	}
	if len(record.Notes) != 1 || !strings.Contains(record.Notes[0], "no raw-capture backend available") {
		t.Errorf("record.Notes = %v, want the \"no raw-capture backend available\" note", record.Notes)
	}
}

func TestRunCapture_RawWalkSuccess(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps")
	outPath := filepath.Join(t.TempDir(), "capture.json")

	fakeWalk := func(_ context.Context, host, base string) ([]string, error) {
		return []string{"." + base + ".1.1.0 = STRING: \"" + host, "line2"}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), cliTestTimeout)
	defer cancel()
	record, err := runCapture(ctx, sw, outPath, false, fakeWalk, fixedNow)
	if err != nil {
		t.Fatalf("runCapture() error = %v", err)
	}
	if len(record.RawExchanges) != 1 {
		t.Fatalf("record.RawExchanges = %v, want exactly 1 entry", record.RawExchanges)
	}
	exch := record.RawExchanges[0]
	if exch["protocol"] != "snmp" {
		t.Errorf("exchange[protocol] = %v, want \"snmp\"", exch["protocol"])
	}
	resp, ok := exch["response"].([]string)
	if !ok || len(resp) != 2 || resp[1] != "line2" {
		t.Errorf("exchange[response] = %v, want [\"...\", \"line2\"]", exch["response"])
	}
	if len(record.Notes) != 0 {
		t.Errorf("record.Notes = %v, want empty on a successful walk", record.Notes)
	}
}

func TestRunCapture_RawWalkFailure_RecordsHonestFailure(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps")
	outPath := filepath.Join(t.TempDir(), "capture.json")

	walkErr := errors.New("snmpbulkwalk exited 1: timeout")
	fakeWalk := func(context.Context, string, string) ([]string, error) { return nil, walkErr }

	ctx, cancel := context.WithTimeout(context.Background(), cliTestTimeout)
	defer cancel()
	record, err := runCapture(ctx, sw, outPath, false, fakeWalk, fixedNow)
	if err != nil {
		t.Fatalf("runCapture() error = %v, want the walk failure recorded (not propagated)", err)
	}
	if len(record.RawExchanges) != 1 {
		t.Fatalf("record.RawExchanges = %v, want exactly 1 entry", record.RawExchanges)
	}
	if !strings.Contains(record.RawExchanges[0]["error"].(string), "timeout") {
		t.Errorf("exchange[error] = %v, want it to mention the walk failure", record.RawExchanges[0]["error"])
	}
	if len(record.Notes) != 1 || !strings.Contains(record.Notes[0], "raw protocol walk failed") {
		t.Errorf("record.Notes = %v, want a \"raw protocol walk failed\" note", record.Notes)
	}
}

func TestRunCapture_SwitchNotFound_ErrorsCleanly(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps")

	// A directory that doesn't exist -- opening the file fails, and the error
	// wraps model.ErrConfig, mirroring cli/capture.py's own ConfigError.
	badPath := filepath.Join(t.TempDir(), "no", "such", "dir", "capture.json")
	ctx, cancel := context.WithTimeout(context.Background(), cliTestTimeout)
	defer cancel()
	_, err := runCapture(ctx, sw, badPath, true, nil, fixedNow)
	if err == nil {
		t.Fatal("runCapture() with an unwritable path returned nil error, want one")
	}
}

// --- capture subcommand, end to end through the cobra command tree -------

func TestCaptureCmd_SnapshotOnly_EndToEnd(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	sw := snmpSwitch(t, vsw, "gsm7252ps")
	outPath := filepath.Join(t.TempDir(), "capture.json")

	code, out, errOut := runCLI([]string{"capture", outPath, "--snapshot-only"}, "", snmpSwitchFactory(sw))
	if code != safety.ExitOK {
		t.Fatalf("exit code = %d, want %d (stderr=%q)", code, safety.ExitOK, errOut)
	}
	if !strings.Contains(out, "wrote capture for gsm7252ps to "+outPath) {
		t.Errorf("stdout = %q, want the \"wrote capture for ...\" line", out)
	}
	if !strings.Contains(errOut, "note: snapshot-only") {
		t.Errorf("stderr = %q, want a \"note: snapshot-only ...\" line", errOut)
	}
	if _, err := os.Stat(outPath); err != nil {
		t.Errorf("capture output file was not written: %v", err)
	}
	const warning = "can hold SNMP communities and other secrets"
	if strings.Contains(errOut, warning) {
		t.Errorf("stderr = %q, but a snapshot has none", errOut)
	}

	t.Setenv("PATH", "") // so there is no snmpbulkwalk
	code, _, errOut = runCLI([]string{"capture", outPath}, "", snmpSwitchFactory(snmpSwitch(t, vsw, "gsm7252ps")))
	if code != safety.ExitOK || !strings.Contains(errOut, outPath+" "+warning) || !strings.Contains(errOut, "raw protocol walk failed") {
		t.Errorf("exit %d, stderr = %q, want a warning about secrets", code, errOut)
	}
}

func TestCaptureCmd_SwitchResolutionFails_ExitsError(t *testing.T) {
	wantErr := errors.New("boom: no such switch")
	failFactory := func(resolve.Params) (*netgearswitch.Switch, error) { return nil, wantErr }
	outPath := filepath.Join(t.TempDir(), "capture.json")

	code, out, errOut := runCLI([]string{"capture", outPath}, "", failFactory)
	if code != safety.ExitError {
		t.Fatalf("exit code = %d, want %d", code, safety.ExitError)
	}
	if out != "" {
		t.Errorf("stdout = %q, want empty", out)
	}
	if !strings.Contains(errOut, "boom: no such switch") {
		t.Errorf("stderr = %q, want it to contain the resolution error", errOut)
	}
}

// The note about a failed walk quotes the program that failed.
func TestCaptureNotesAreSafeToPrint(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\nprintf 'bad\\033[2J\\nok: done' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "snmpbulkwalk"), []byte(script), 0o700); err != nil { //nolint:gosec // the test runs it
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	vsw := startVirtualSwitch(t, "gsm7252ps")
	code, _, stderr := runCLI([]string{"capture", filepath.Join(dir, "capture.json")}, "", snmpSwitchFactory(snmpSwitch(t, vsw, "gsm7252ps")))
	if code != safety.ExitOK || !strings.Contains(stderr, "note: ") || !strings.Contains(stderr, "bad?[2J\n  ok: done") {
		t.Errorf("exit %d, %q", code, stderr)
	}
}

func TestCaptureLeavesOutSecrets(t *testing.T) {
	const base = "1.3.6.1.4.1.4526.10"
	lines := []string{
		"." + base + ".1.2.5.1.0 = INTEGER: 1",
		"." + base + ".1.2.6.2.1.2.1 = STRING: \"hunter2",
		"second line of hunter2",
		".1.hunter2\"",
		"." + base + ".1.2.6.4.1.2.1 = STRING: \"hunter3\"",
		"." + base + ".1.2.60.1.0 = STRING: \"two",
		"lines\"",
	}
	want := []string{lines[0], lines[5], lines[6]}
	kept, notes, err := withoutSecrets(lines, base)
	if !slices.Equal(kept, want) || len(notes) != 1 || !strings.HasSuffix(notes[0], "keys: 2") || err != nil {
		t.Errorf("kept %q, notes %q, %v, want %q and 2 left out", kept, notes, err, want)
	}
	_, notes, err = withoutSecrets([]string{"." + base + ".8.1.0 = 1", "." + base + ".8.2.0 = 1", "." + base + ".18.1.0 = 1", "." + base + ".1.1.0 = 1"}, base)
	if len(notes) != 1 || !strings.HasSuffix(notes[0], "hold keys: 8, 18") || err != nil {
		t.Errorf("notes %q, %v, want the groups 8 and 18", notes, err)
	}
	for oid, leftOut := range map[string]bool{
		base + ".1.2.9.1.12.0": true, base + ".1.2.9.2.12.0": true, base + ".1.2.9.3.1.0": false,
		base + ".1.2.1.7.2.1.3.1": true, base + ".1.2.1.3.2.1.2.1": false, base + ".1.2.28.8.1.2.1": true,
		base + ".8.1.0": true, base + ".14.1.4.1.0": false, base + ".14.1.6.9.1.6.1.4.10.0.0.1": true, base + ".14.1.6.2.0": false, base + "0.8.1.0": false, base + ".15.1.1.1.2.1.1": false, base + ".43.1.8.1.5.0": false,
		"1.3.6.1.2.1.16.9.1.1.4.1": true, "1.3.6.1.2.1.16.19.13.1.2.1": true, "1.3.6.1.2.1.16.9.1.1.2.1": false,
	} {
		for _, vendorBase := range []string{base, ""} {
			want := leftOut && (vendorBase != "" || strings.HasPrefix(oid, "1.3.6.1.2.1."))
			if kept, _, err := withoutSecrets([]string{"." + oid + " = x"}, vendorBase); err != nil || (len(kept) == 0) != want {
				t.Errorf("%s below %q: kept %q, %v, want it left out: %v", oid, vendorBase, kept, err, want)
			}
		}
	}
	if kept, _, err := withoutSecrets(nil, base); kept == nil || err != nil {
		t.Errorf("an empty walk: %v, %v", kept, err)
	}
	if kept, _, err := withoutSecrets([]string{"iso.3.6.1.4.1.4526.10.1.2.6.2.1.2.1 = hunter2"}, base); kept != nil || err == nil {
		t.Errorf("a walk without numbers: %v, %v, want an error", kept, err)
	}

	vsw := startVirtualSwitch(t, "gsm7252ps")
	outPath := filepath.Join(t.TempDir(), "capture.json")
	if err := os.WriteFile(outPath, []byte(strings.Repeat("old", 1_000_000)), 0o644); err != nil {
		t.Fatal(err)
	}
	walk := func(context.Context, string, string) ([]string, error) { return lines, nil }
	record, err := runCapture(t.Context(), snmpSwitch(t, vsw, "gsm7252ps"), outPath, false, walk, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(record.Notes) != 1 || !strings.Contains(record.Notes[0], "passwords or keys: 2") {
		t.Errorf("notes %q", record.Notes)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil || !json.Valid(raw) || strings.Contains(string(raw), "hunter") {
		t.Errorf("error %v, or no JSON, or a community in it: %.200s", err, raw)
	}
	if info, err := os.Stat(outPath); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v, want 0600 for a file that was there", info.Mode(), err)
	}
}

// Without -On the names of the OIDs depend on the computer's MIB files.
func TestDefaultRawWalkAsksForNumbers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\ncase \" $* \" in *' -On '*) echo '.1.3.6.1.4 = 1' ;; *) echo 'iso.3.6.1.4 = 1' ;; esac\n"
	if err := os.WriteFile(filepath.Join(dir, "snmpbulkwalk"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	lines, err := defaultRawWalk(t.Context(), "192.0.2.1", "1.3.6.1.4")
	if err != nil || !slices.Equal(lines, []string{".1.3.6.1.4 = 1"}) {
		t.Errorf("%q, %v", lines, err)
	}
	if err := writePrivately(os.DevNull, "x"); err != nil {
		t.Errorf("%s: %v, but it is no file to protect", os.DevNull, err)
	}
}
