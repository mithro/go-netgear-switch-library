package model

import (
	"errors"
	"testing"
)

func TestEventLogForPort(t *testing.T) {
	log := EventLog{Total: 9, Events: []Event{
		{Message: "Link Down: 1/0/12"}, {Message: "Link Up: 1/0/1"},
		{Message: "1/0/1 is transitioned"}, {Message: "Link Up: 21/0/1"},
		{Message: "1/0/12 then 1/0/1."}, {Message: "x/1/0/1"}, {Message: "1/0/1é"},
	}}
	got := log.ForPort("1/0/1")
	want := []string{"Link Up: 1/0/1", "1/0/1 is transitioned", "1/0/12 then 1/0/1."}
	if got.Total != 9 || len(got.Events) != len(want) {
		t.Fatalf("ForPort = %+v, want total 9 and %q", got, want)
	}
	for i, w := range want {
		if got.Events[i].Message != w {
			t.Errorf("event %d = %q, want %q", i, got.Events[i].Message, w)
		}
	}
	if n := len(log.ForPort("").Events); n != 0 {
		t.Errorf("an empty name matched %d events, want 0", n)
	}
}

func TestEventLogNewest(t *testing.T) {
	log := EventLog{Total: 3, Events: []Event{{Message: "a"}, {Message: "b"}}}
	for limit, want := range map[int]int{1: 1, 2: 2, 50: 2} {
		got, err := log.Newest(limit)
		if err != nil || len(got.Events) != want || got.Events[0].Message != "a" || got.Total != 3 {
			t.Errorf("Newest(%d) = %+v, %v; want %d events", limit, got, err, want)
		}
	}
	if _, err := log.Newest(0); !errors.Is(err, ErrConfig) {
		t.Errorf("Newest(0) error = %v, want ErrConfig", err)
	}
}
