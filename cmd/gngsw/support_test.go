package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
)

func TestSupportCommand(t *testing.T) {
	code, out, errOut := runCLI([]string{"support", "gs305ep"}, "", nil)
	if code != 0 || !strings.HasPrefix(out, "operation  ") || !strings.Contains(out, "use the HTTP backend for PoE") {
		t.Errorf("exit %d, %q %q", code, out, errOut)
	}
	code, out, _ = runCLI([]string{"support", "gs305ep", "--backend", "HTTP", "--json"}, "", nil)
	var rows []fmtx.SupportRow
	if err := json.Unmarshal([]byte(out), &rows); err != nil || code != 0 || len(rows) == 0 {
		t.Fatalf("exit %d, %v: %q", code, err, out)
	}
	for _, row := range rows {
		if row.Backend != "http" {
			t.Errorf("--backend http shows %+v", row)
		}
	}
	for _, tc := range []struct {
		args string
		code int
		want string
	}{
		{"support", safety.ExitUsage, "arg"},
		{"support none", safety.ExitError, "none"},
		{"support gs305ep --backend snmp", safety.ExitError, "no snmp backend"},
	} {
		code, out, errOut := runCLI(strings.Fields(tc.args), "", nil)
		if code != tc.code || out != "" || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: exit %d, %q %q", tc.args, code, out, errOut)
		}
	}
}
