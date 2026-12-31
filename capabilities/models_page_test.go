package capabilities_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// protocolNames are the backends as the pages call them.
var protocolNames = map[model.Backend]string{
	model.BackendSNMP: "SNMP", model.BackendNSDP: "NSDP", model.BackendHTTP: "web UI",
	model.BackendSSH: "SSH", model.BackendTelnet: "telnet",
}

// modelsPageOf returns docs/models.md with the generated parts brought up to date.
func modelsPageOf(t *testing.T, page string) string {
	t.Helper()
	var contents strings.Builder
	for _, m := range model.Models() {
		fmt.Fprintf(&contents, "- [%s](#%s): %s\n", m.Key, m.Key, m.DisplayName)
		page = replaceBetween(t, page, m.Key, modelSection(t, m))
	}
	return replaceBetween(t, page, "contents", contents.String())
}

// modelSection returns the heading of m, what the code knows of it, and its operations.
func modelSection(t *testing.T, m *model.SwitchModel) string {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "## %s\n\n| %s | |\n|---|---|\n", m.Key, m.DisplayName)
	row := func(name, value string) { fmt.Fprintf(&b, "| %s | %s |\n", name, value) }
	row("Product line", map[model.SwitchClass]string{
		model.ClassFullyManaged: "Fully Managed", model.ClassSmartManagedPro: "Smart Managed Pro", model.ClassPlus: "Plus",
	}[m.Class])
	ports := fmt.Sprintf("%d, none supplies power", m.PortCount)
	if m.PoEPortCount > 0 {
		ports = fmt.Sprintf("%d, %d of them with PoE", m.PortCount, m.PoEPortCount)
	}
	row("Ports", ports)
	for _, backend := range capabilities.BackendsFor(m) {
		row(protocolNames[backend], howToReach(t, m, backend))
	}

	b.WriteString("\n| Works over | Operations |\n|---|---|\n")
	for _, r := range operationRows(m) {
		row(r.over, strings.Join(r.operations, ", "))
	}
	return b.String()
}

// howToReach says what a client has to know about backend on m.
func howToReach(t *testing.T, m *model.SwitchModel, backend model.Backend) string {
	t.Helper()
	switch backend {
	case model.BackendSNMP:
		return "version 2c, UDP port 161"
	case model.BackendNSDP:
		return "UDP port 63322, from port 63321"
	case model.BackendSSH:
		return "port 22"
	case model.BackendTelnet:
		spec, err := fastpath.CLISpec(m)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("port %d", spec.TelnetPort)
	case model.BackendHTTP:
		spec, err := webui.HTTPSpec(m)
		if err != nil {
			t.Fatal(err)
		}
		scheme, port := "HTTP", 80
		if spec.Secure {
			scheme, port = "HTTPS", 443
		}
		if spec.WebPort != nil {
			port = *spec.WebPort
		}
		return fmt.Sprintf("%s, port %d; login scheme `%s`", scheme, port, spec.Scheme)
	}
	t.Fatalf("%s: nothing to say about backend %q", m.Key, backend)
	return ""
}

type operationRow struct {
	over       string
	operations []string
}

// operationRows groups the operations by the backends that serve them. Those that are
// refused only because nobody has checked them have rows of their own, at the end.
func operationRows(m *model.SwitchModel) []operationRow {
	var served, unverified []operationRow
	add := func(rows []operationRow, over, operation string) []operationRow {
		i := slices.IndexFunc(rows, func(r operationRow) bool { return r.over == over })
		if i < 0 {
			return append(rows, operationRow{over, []string{operation}})
		}
		rows[i].operations = append(rows[i].operations, operation)
		return rows
	}
	var none []string
	for _, op := range capabilities.Operations {
		var over, unchecked []string
		for _, backend := range capabilities.BackendsFor(m) {
			c := capabilities.For(m, backend, op)
			name := protocolNames[backend]
			if c.Caveat != "" {
				name += "\\*"
			}
			switch c.Support {
			case capabilities.SupportSupported:
				over = append(over, name)
			case capabilities.SupportUnverified:
				unchecked = append(unchecked, name)
			}
		}
		if len(over) > 0 {
			served = add(served, strings.Join(over, ", "), "`"+op.Name+"`")
		}
		if len(unchecked) > 0 {
			unverified = add(unverified, "refused, not checked: "+strings.Join(unchecked, ", "), "`"+op.Name+"`")
		}
		if len(over)+len(unchecked) == 0 {
			none = append(none, "`"+op.Name+"`")
		}
	}
	return append(append(served, unverified...), operationRow{"nothing", none})
}
