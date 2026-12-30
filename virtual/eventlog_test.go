package virtual

import (
	"errors"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The switch writes event number n to row n % 256, overwriting the oldest.
func TestLogEventOverwritesTheOldestRow(t *testing.T) {
	vsw, err := NewVirtualSwitch("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.LogEvent("Jan  1 00:00:00 1970", "x"); !errors.Is(err, model.ErrUnsupportedCapability) {
		t.Errorf("before Start: error = %v", err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	total := vsw.State.EventLog.Total
	next := vsw.State.EventLog.Rows[(total+1)%eventLogCapacity]
	if err := vsw.LogEvent("Jan  2 03:04:05 1970", "hello"); err != nil {
		t.Fatal(err)
	}
	log := vsw.State.EventLog
	if log.Total != total+1 || len(log.Rows) != eventLogCapacity {
		t.Errorf("total %d with %d rows, want %d with %d", log.Total, len(log.Rows), total+1, eventLogCapacity)
	}
	if got := log.Rows[total%eventLogCapacity]; got != (EventRowSim{"Jan  2 03:04:05 1970", "hello"}) {
		t.Errorf("the new event's row holds %+v", got)
	}
	if got := log.Rows[(total+1)%eventLogCapacity]; got != next {
		t.Error("a second row changed")
	}

	other, err := NewVirtualSwitch("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Stop() })
	if err := other.LogEvent("Jan  1 00:00:00 1970", "x"); !errors.Is(err, model.ErrUnsupportedCapability) {
		t.Errorf("a model with no event log: error = %v", err)
	}
}

func TestEventLogSimFillsBeforeItWraps(t *testing.T) {
	var log EventLogSim
	for range eventLogCapacity + 1 {
		log.append("t", "m")
	}
	if len(log.Rows) != eventLogCapacity || log.Total != eventLogCapacity+1 {
		t.Errorf("%d rows, total %d", len(log.Rows), log.Total)
	}
}
