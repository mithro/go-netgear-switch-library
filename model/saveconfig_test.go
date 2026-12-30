package model

import "testing"

func TestSaveConfigResultStatus(t *testing.T) {
	var zero SaveConfigResult
	if zero.StatusAfter() != 0 || zero.InProcessSeen() {
		t.Errorf("zero value: StatusAfter %v, InProcessSeen %v", zero.StatusAfter(), zero.InProcessSeen())
	}
	r := SaveConfigResult{StatusesAfter: []SaveConfigStatus{SaveInProcess, SaveComplete}}
	if r.StatusAfter() != SaveComplete || !r.InProcessSeen() {
		t.Errorf("%+v: StatusAfter %v, InProcessSeen %v", r, r.StatusAfter(), r.InProcessSeen())
	}
}

func TestSaveConfigStatusString(t *testing.T) {
	for s, want := range map[SaveConfigStatus]string{
		SaveNotInitiated: "NOT_INITIATED", SaveInProcess: "SAVING_IN_PROCESS",
		SaveComplete: "SAVING_COMPLETE", SaveFailed: "SAVING_FAILED", 0: "SaveConfigStatus(0)",
	} {
		if got := s.String(); got != want {
			t.Errorf("%d = %q, want %q", int(s), got, want)
		}
	}
}
