package netgearswitch_test

import (
	"flag"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/model"
)

var updateTables = flag.Bool("update", false, "rewrite the generated table of what new fakes answer")

const newFakeTable = "virtual/answers.go"

// noSeedYet says why a new fake has no answer to a read that its model supports, by
// "model backend operation". The test fails for one that is missing or not needed.
var noSeedYet = func() map[string]string {
	out := map[string]string{
		"gs305ep nsdp get_hostname": "all of its seed is invented, and has no name",
		"gs305ep nsdp get_mgmt_ip":  "all of its seed is invented, and has no address",
	}
	for _, key := range []string{"m7300", "xs748t"} {
		for _, op := range strings.Fields("get_ports get_stats get_vlans get_pvids get_lldp get_macs get_sensors get_mgmt_ip get_hostname get_syslog") {
			out[key+" snmp "+op] = "there is no seed, since no recording of this switch is known"
		}
	}
	return out
}()

// TestNewFakesAnswer reads everything that the capability table lists from new fakes,
// without the preparations of TestOneStateBehindAllProtocols, which makes each supported
// write. It keeps virtual/answers.go up to date.
func TestNewFakesAnswer(t *testing.T) {
	var mu sync.Mutex
	marks := map[string]string{} // by model, backend and operation
	gaps := map[string]bool{}
	t.Run("models", func(t *testing.T) {
		for _, m := range model.Models() {
			t.Run(m.Key, func(t *testing.T) {
				t.Parallel()
				vsw := startVirtualSwitch(t, m.Key)
				seeded := len(vsw.State.Ports) > 0
				clients := newOSClients(t, vsw, m)
				for _, op := range capabilities.ReadOperations {
					for _, b := range capabilities.BackendsFor(m) {
						if !capabilities.For(m, b, op).Supported() {
							continue
						}
						mark, why := newFakeAnswer(t, clients[b], b, op)
						if mark == "" && !seeded { // a default, such as remote logging off
							mark, why = "0", "an answer without a seed"
						}
						mu.Lock()
						key := m.Key + " " + string(b) + " " + op.Name
						marks[key] = mark
						if mark != "" {
							gaps[key] = true
							if noSeedYet[key] == "" {
								t.Errorf("%s: %s; seed it, or give the reason in noSeedYet", key, why)
							}
						}
						mu.Unlock()
					}
				}
			})
		}
	})
	if strings.Contains(flag.Lookup("test.run").Value.String(), "/") {
		return // only some of the models were read
	}
	for key := range noSeedYet {
		if !gaps[key] {
			t.Errorf("%s is answered: remove it from noSeedYet", key)
		}
	}
	want := newFakeSource(marks)
	if *updateTables {
		if err := os.WriteFile(newFakeTable, []byte(want), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if got, err := os.ReadFile(newFakeTable); err != nil || string(got) != want {
		t.Errorf("%s is out of date (%v); run go generate ./virtual", newFakeTable, err)
	}
}

// newFakeAnswer returns "" if there is an answer with something in it, "0" if there is
// nothing in it, and "!" for an error.
func newFakeAnswer(t *testing.T, sw *netgearswitch.Switch, b model.Backend, op capabilities.Operation) (mark, why string) {
	t.Helper()
	args := []reflect.Value{reflect.ValueOf(t.Context())}
	if takesBackend(sw, op) {
		args = append(args, reflect.ValueOf(netgearswitch.WithReadBackend(b)))
	}
	out := reflect.ValueOf(sw).MethodByName(operationFacadeMethod[op.Name]).Call(args)
	if err, _ := out[len(out)-1].Interface().(error); err != nil {
		return "!", err.Error()
	}
	empty := false
	switch v := reflect.Indirect(out[0]).Interface().(type) {
	case []netgearswitch.ServiceStatus:
		empty = !slices.ContainsFunc(v, func(s netgearswitch.ServiceStatus) bool { return s.Enabled })
	case netgearswitch.MgmtIPConfig:
		empty = v.Address == nil || *v.Address == "0.0.0.0"
	case netgearswitch.SNMPAccess:
		empty = len(v.Communities) == 0
	case []netgearswitch.PortStats: // error counters alone are no traffic
		empty = !slices.ContainsFunc(v, func(s netgearswitch.PortStats) bool { return s.RxBytes != nil || s.RxPackets != nil })
	default:
		r := reflect.Indirect(out[0])
		empty = r.IsZero() || r.Kind() == reflect.Slice && r.Len() == 0
	}
	if empty {
		return "0", "an empty answer"
	}
	return "", ""
}

const newFakeIntro = `# What a new fake answers

This table has the reads that each model supports, against a fake as its seed makes it.
Each cell has one letter for each backend of the model, as in the support tables of
package capabilities: S for SNMP, N for NSDP, H for the web UI, C for SSH and T for telnet.
A dash is an operation that the backend does not support. Behind a letter,

  - 0 means that the answer is empty: no rows, no name, no address, no traffic
    counters, or all services off; or that the model has no seed and this is a default
  - an exclamation mark means that there is an error instead

A default of a model with a seed, such as remote logging off, counts as an answer. The
serial console is not covered; it has the same commands as SSH and telnet.

The table has nothing on whether the values are measured; see the comment of each Seed
function. The fakes carry out every write that the capability table lists, except those
of the models without a seed.
`

// newFakeSource returns the source of the file with the table.
func newFakeSource(marks map[string]string) string {
	letters := map[model.Backend]string{
		model.BackendSNMP: "S", model.BackendNSDP: "N", model.BackendHTTP: "H", model.BackendSSH: "C", model.BackendTelnet: "T",
	}
	doc := newFakeIntro
	width := 0
	for _, op := range capabilities.ReadOperations {
		width = max(width, len(op.Name)+2)
	}
	table := func(title string, models []*model.SwitchModel) {
		doc += "\n" + title + ":\n\n"
		row := func(name string, cell func(*model.SwitchModel) string) {
			line := fmt.Sprintf("\t%-*s", width, name)
			for _, m := range models {
				line += fmt.Sprintf("%-11s", cell(m))
			}
			doc += strings.TrimRight(line, " ") + "\n"
		}
		row("", func(m *model.SwitchModel) string { return m.Key })
		for _, op := range capabilities.ReadOperations {
			row(op.Name, func(m *model.SwitchModel) string {
				cell := ""
				for _, b := range capabilities.BackendsFor(m) {
					if mark, ok := marks[m.Key+" "+string(b)+" "+op.Name]; ok {
						cell += letters[b] + mark
					} else {
						cell += "-"
					}
				}
				return cell
			})
		}
	}
	var cli, other []*model.SwitchModel
	for _, m := range model.Models() {
		if m.HasBackend(model.BackendTelnet) {
			cli = append(cli, m)
		} else {
			other = append(other, m)
		}
	}
	table("Models with a command line", cli)
	table("Other models", other)
	if len(noSeedYet) > 0 {
		doc += "\nWhy there are gaps:\n\n"
		ops := map[string][]string{} // by model, backend and reason
		for _, key := range slices.Sorted(maps.Keys(noSeedYet)) {
			i := strings.LastIndex(key, " ")
			where := strings.Replace(key[:i], " ", " over ", 1) + "\n" + noSeedYet[key]
			ops[where] = append(ops[where], key[i+1:])
		}
		for _, key := range slices.Sorted(maps.Keys(ops)) {
			m, reason, _ := strings.Cut(key, "\n")
			doc += "  - " + m + ": " + reason + " (" + strings.Join(ops[key], ", ") + ")\n"
		}
	}

	var b strings.Builder
	b.WriteString("// Code generated by go generate ./virtual; DO NOT EDIT.\n\n")
	for _, line := range strings.Split(strings.TrimSuffix(doc, "\n"), "\n") {
		if line != "" && !strings.HasPrefix(line, "\t") {
			line = " " + line
		}
		b.WriteString("//" + line + "\n")
	}
	b.WriteString("package virtual\n")
	return b.String()
}
