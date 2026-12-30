package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

func eventsArgs(t *testing.T, modelKey string, extra ...string) []string {
	t.Helper()
	vsw, err := virtual.NewVirtualSwitch(modelKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	return append([]string{"events", "--host", fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort),
		"--model", modelKey, "--community", "public"}, extra...)
}

func TestEventsCommand(t *testing.T) {
	code, out, errOut := runCLI(eventsArgs(t, "gsm7252ps", "--port", "12", "--limit", "3", "--json"), "", nil)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var log netgearswitch.EventLog
	if err := json.Unmarshal([]byte(out), &log); err != nil {
		t.Fatal(err)
	}
	if log.Total != 12137 || len(log.Events) != 3 {
		t.Fatalf("total %d with %d events, want 12137 with 3", log.Total, len(log.Events))
	}
	for _, e := range log.Events {
		if !strings.Contains(e.Message, "1/0/12") {
			t.Errorf("event %q does not name port 12", e.Message)
		}
	}

	code, out, _ = runCLI(eventsArgs(t, "gsm7228ps", "--limit", "1"), "", nil)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != 0 || len(lines) != 3 || lines[0] != "events logged since the switch started: 3773" ||
		!strings.HasPrefix(lines[2], "- ") {
		t.Errorf("text output (exit %d):\n%s", code, out)
	}
}

func TestEventsCommandRefusals(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"zero limit", eventsArgs(t, "gsm7252ps", "--limit", "0"), 2, "not at least 1"},
		{"no such port", eventsArgs(t, "gsm7252ps", "--port", "99"), 1, "port 99 is not a port"},
		{"unproven model", eventsArgs(t, "m4300-24x"), 1, "UNVERIFIED-pending-capture"},
		{"other backend", eventsArgs(t, "gsm7252ps", "--backend", "http", "--port", "1"), 1, "cannot serve get_event_log"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errOut := runCLI(tt.args, "", nil)
			if code != tt.code || out != "" || !strings.Contains(errOut, tt.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit %d and %q", code, out, errOut, tt.code, tt.want)
			}
		})
	}
}
