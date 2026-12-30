package recording

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Everything in every plan passes the guards, and is of a kind that only reads.
func TestPlansOnlyRead(t *testing.T) {
	for _, m := range model.Models() {
		for _, backend := range []model.Backend{model.BackendSNMP, model.BackendNSDP, model.BackendHTTP, model.BackendSSH, model.BackendTelnet} {
			plan, err := For(m, backend, []int{1, 2})
			if !m.HasBackend(backend) {
				if !errors.Is(err, model.ErrUnsupportedCapability) {
					t.Errorf("%s %s: %v", m.Key, backend, err)
				}
				continue
			}
			if err != nil || plan.Requests() == 0 || len(plan.Lines()) != plan.Requests() {
				t.Errorf("%s %s: %d requests, %d lines, %v", m.Key, backend, plan.Requests(), len(plan.Lines()), err)
			}
			for _, oid := range slices.Concat(plan.Tables, plan.Values) {
				if !allowedOID(oid) {
					t.Errorf("%s: the guard refuses %s", m.Key, oid)
				}
			}
			for _, tag := range plan.Tags {
				if !slices.Contains(tags, tag) {
					t.Errorf("%s: the guard refuses %04x", m.Key, uint16(tag))
				}
			}
			for _, page := range plan.Pages {
				if !allowedPage(page.Path) || strings.Contains(page.Path, "//") {
					t.Errorf("%s: the guard refuses %s", m.Key, page.Path)
				}
			}
			long := false
			for _, command := range plan.Commands {
				if !slices.Contains([]string{"enable", "terminal length 0", "exit"}, command) && !strings.HasPrefix(command, "show ") ||
					strings.ContainsAny(command, "?;|\r\n\t") || !allowedCommand(command) {
					t.Errorf("%s: %q", m.Key, command)
				}
				long = long || len(command) > 80
			}
			if len(plan.Commands) > 0 && !long {
				t.Errorf("%s: no command is longer than a line", m.Key)
			}
		}
		if _, err := For(m, model.BackendSNMP, []int{m.PortCount + 1}); m.HasBackend(model.BackendSNMP) && !errors.Is(err, model.ErrConfig) {
			t.Errorf("%s: a port too many: %v", m.Key, err)
		}
	}
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := For(m, model.BackendConsole, nil); err == nil {
		t.Error("the console has a plan")
	}
}
