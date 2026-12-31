package fmtx

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The expected text and JSON are what Python PR #35 prints for the same results,
// except for the last sentence of NOT CONFIRMED.
func TestSaveConfigReport(t *testing.T) {
	const note = "\nnote: the SET was accepted on this model's hardware on 2026-12-12 (status 3, 2, 3), but this write " +
		"is not verified: no one compared the startup configuration or restarted a switch"
	for _, tt := range []struct {
		name       string
		result     model.SaveConfigResult
		text, json string
	}{
		{"confirmed", model.SaveConfigResult{ModelKey: "gsm7252ps", StatusBefore: model.SaveComplete,
			StatusesAfter: []model.SaveConfigStatus{model.SaveInProcess, model.SaveComplete}, Confirmed: true},
			`model gsm7252ps
status before the request:  SAVING_COMPLETE
statuses after the request: SAVING_IN_PROCESS -> SAVING_COMPLETE
CONFIRMED: the status changed around this request and ended complete` + note,
			`{
  "model": "gsm7252ps",
  "status_before": "SAVING_COMPLETE",
  "statuses_after": [
    "SAVING_IN_PROCESS",
    "SAVING_COMPLETE"
  ],
  "in_process_seen": true,
  "confirmed": true,
  "write_verified": false
}`},
		{"unconfirmed and verified", model.SaveConfigResult{ModelKey: "gsm7228ps", StatusBefore: model.SaveComplete,
			StatusesAfter: []model.SaveConfigStatus{model.SaveComplete}, WriteVerified: true},
			`model gsm7228ps
status before the request:  SAVING_COMPLETE
statuses after the request: SAVING_COMPLETE
NOT CONFIRMED: the status read savingComplete before the request and at every poll after it, which is also what an idle switch reads. The save may have run between two polls, or while the answer to one was late or lost; nothing observed shows it.`,
			`{
  "model": "gsm7228ps",
  "status_before": "SAVING_COMPLETE",
  "statuses_after": [
    "SAVING_COMPLETE"
  ],
  "in_process_seen": false,
  "confirmed": false,
  "write_verified": true
}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report := NewSaveConfigReport(tt.result)
			if got := SaveConfigText(report); got != tt.text {
				t.Errorf("text:\n%s\nwant:\n%s", got, tt.text)
			}
			if got, err := ToJSON(report); err != nil || got != tt.json {
				t.Errorf("JSON (%v):\n%s\nwant:\n%s", err, got, tt.json)
			}
		})
	}
}

func TestSaveConfigReportOverTheCommandLine(t *testing.T) {
	const why = "the switch's log has no new line about a stored configuration"
	for _, key := range []string{"m4300-24x", "gsm7252ps", "gsm7228ps"} {
		r := NewSaveConfigReport(model.SaveConfigResult{ModelKey: key, Said: "Configuration Saved!", Unconfirmed: why})
		got, start := SaveConfigText(r), "model "+key+"\nthe switch answered: \"Configuration Saved!\"\nNOT CONFIRMED: "
		if !strings.HasPrefix(got, start) || !strings.Contains(got, why) || !strings.Contains(got, "\nnote: ") || strings.Contains(got, "SET") {
			t.Errorf("%s", got)
		}
		if normal := strings.Contains(got, "the normal end on this model") && strings.Contains(got, "Saving again shows nothing more"); normal != (key != "gsm7228ps") {
			t.Errorf("%s: says that this is normal: %v", key, normal)
		}
		if also := strings.Contains(got, "This is not a failure") && strings.Contains(got, "saving again may show nothing more"); also != (key == "gsm7228ps") {
			t.Errorf("%s: %s", key, got)
		}
		want := `{"model":"` + key + `","said":"Configuration Saved!","in_process_seen":false,"confirmed":false,"unconfirmed":"` + why + `","write_verified":false}`
		if got, err := json.Marshal(r); err != nil || strings.ReplaceAll(string(got), `\u0027`, "'") != want {
			t.Errorf("%s, %v", got, err)
		}
		doubt := r
		doubt.AlsoSaid, doubt.Unconfirmed = "Flash write failed on unit 2", `the switch also said "Flash write failed on unit 2"`
		if got := SaveConfigText(doubt); !strings.Contains(got, "NOT CONFIRMED: "+doubt.Unconfirmed) || !strings.Contains(got, "may have FAILED") ||
			strings.Contains(got, "not a failure") || strings.Contains(got, "normal end") || strings.Contains(got, "nothing more") {
			t.Errorf("in doubt: %s", got)
		}
		r.Confirmed, r.WriteVerified = true, true
		if got := SaveConfigText(r); !strings.Contains(got, "\nCONFIRMED: the switch's log") || strings.Contains(got, "note:") || strings.Contains(got, "normal") {
			t.Errorf("%s", got)
		}
	}
}
