package fmtx_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/fmtx"
	"github.com/mithro/go-netgear-switch-library/model"
)

// The rows are the capability table: nothing is left out or changed.
func TestSupportRowsAreTheMatrix(t *testing.T) {
	text := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	for _, m := range model.Models() {
		rows, err := fmtx.SupportRows(m.Key, nil)
		if err != nil {
			t.Fatal(err)
		}
		matrix, err := capabilities.Matrix([]string{m.Key}, nil)
		if err != nil || len(rows) != len(matrix) {
			t.Fatalf("%s: %d rows, want %d, %v", m.Key, len(rows), len(matrix), err)
		}
		if rows[0].Backend != string(capabilities.BackendsFor(m)[0]) {
			t.Errorf("%s: the first column is %s, not the default backend", m.Key, rows[0].Backend)
		}
		for _, row := range rows {
			c, err := capabilities.ForKey(m.Key, model.Backend(row.Backend), row.Operation)
			if err != nil {
				t.Fatal(err)
			}
			if row.Support != string(c.Support) || row.Kind != string(c.Operation.Kind) || text(row.Reason) != c.Reason || text(row.Caveat) != c.Caveat {
				t.Errorf("%+v is not %+v", row, c)
			}
		}
	}
}

func TestSupportRowsOfOneBackend(t *testing.T) {
	http, console := model.BackendHTTP, model.BackendConsole
	rows, err := fmtx.SupportRows("gs305ep", &http)
	if err != nil || len(rows) != len(capabilities.Operations) || rows[0].Backend != "http" {
		t.Errorf("%d rows, %v", len(rows), err)
	}
	if _, err := fmtx.SupportRows("gs305ep", &console); !errors.Is(err, model.ErrUnsupportedCapability) || !strings.Contains(err.Error(), "SSH/TELNET") {
		t.Errorf("a backend that the model lacks: %v", err)
	}
	if _, err := fmtx.SupportRows("none", nil); !errors.Is(err, model.ErrUnknownModel) {
		t.Errorf("an unknown model: %v", err)
	}
}

func TestSupportText(t *testing.T) {
	why, note := "the reason", "a caveat"
	got := fmtx.SupportText([]fmtx.SupportRow{
		{Operation: "get_a", Backend: "snmp", Support: "supported"},
		{Operation: "get_a", Backend: "http", Support: "supported", Caveat: &note},
		{Operation: "set_b", Backend: "snmp", Support: "unsupported", Reason: &why},
		{Operation: "set_b", Backend: "http", Support: "unverified", Reason: &why},
	})
	want := "operation  snmp    http          \n" +
		"get_a      yes     yes [1]       \n" +
		"set_b      no [2]  unverified [2]\n" +
		"\n[1] a caveat\n[2] the reason"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}
