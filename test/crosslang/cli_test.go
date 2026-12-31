//go:build crosslang

package crosslang

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Both command lines must print the same bytes and leave with the same exit
// code. Of stderr only whether there is any is compared: errors are worded by
// each library (docs/cross-language-divergences.md, slice 02 entry 5).

type cliResult struct {
	Exit   int    `json:"exit"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
}

// cliEnv is a whole environment, so that nobody's own settings get in.
func cliEnv() map[string]string {
	return map[string]string{"PATH": os.Getenv("PATH"), "HOME": "/nonexistent"}
}

func runProgram(t *testing.T, program, stdin string, argv []string) cliResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*suiteTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, argv...)
	for k, v := range cliEnv() {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	cmd.Stdin = strings.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	var exit *exec.ExitError
	if err := cmd.Run(); err != nil && (!errors.As(err, &exit) || exit.ExitCode() < 0) {
		t.Fatalf("%s %q: %v\n%s", program, argv, err, stderr.String())
	}
	return cliResult{cmd.ProcessState.ExitCode(), stdout.String(), argumentWarning.ReplaceAllString(stderr.String(), "")}
}

// argumentWarning is what gngsw says about a secret among its arguments, as every
// case here has. Python says nothing; the case "secret-in-file" has none.
var argumentWarning = regexp.MustCompile(`(?m)^warning: other users of this computer may be able to see what is given with .*\n`)

// runPythonCLI calls ngsw's main() in the worker, which saves starting Python
// each time; TestCLIPrograms runs the installed program.
func runPythonCLI(t *testing.T, w *worker, stdin string, argv []string) cliResult {
	t.Helper()
	var out cliResult
	w.must(t, "cli", map[string]any{"argv": argv, "stdin": stdin, "env": cliEnv()}, &out)
	return out
}

// cliDescribes is how compareCLI shows two different outcomes of a library.
func cliDescribes(goOutcome, pyOutcome string) parts {
	exit := func(outcome string) int {
		switch outcome {
		case ok:
			return 0
		case unverified:
			return 3
		case protected:
			return 4
		}
		return 1
	}
	g, p := exit(goOutcome), exit(pyOutcome)
	out := parts{}
	if g != p {
		out["exit"] = fmt.Sprintf("%d | %d", g, p)
	}
	switch {
	case g == 0 && p != 0:
		out["stdout"], out["stderr"] = "text | nothing", "nothing | text"
	case g != 0 && p == 0:
		out["stdout"], out["stderr"] = "nothing | text", "text | nothing"
	}
	return out
}

// compareCLI adds to found how two results differ.
func compareCLI(found findings, a, b cliResult) findings {
	a.Stdout, b.Stdout = jsonLineOnlyInGo.ReplaceAllString(a.Stdout, ""), jsonLineOnlyInGo.ReplaceAllString(b.Stdout, "")
	if a.Exit != b.Exit {
		found["exit"] = finding{fmt.Sprintf("%d | %d", a.Exit, b.Exit),
			fmt.Sprintf("  first  %d: %s\n  second %d: %s", a.Exit, tail(a.Stderr), b.Exit, tail(b.Stderr))}
	}
	amount := func(s string) string {
		if s == "" {
			return "nothing"
		}
		return "text"
	}
	if how := amount(a.Stderr) + " | " + amount(b.Stderr); amount(a.Stderr) != amount(b.Stderr) {
		found["stderr"] = finding{how, fmt.Sprintf("  first  %q\n  second %q", a.Stderr, b.Stderr)}
	}
	if a.Stdout != b.Stdout {
		found["stdout"] = finding{amount(a.Stdout) + " | " + amount(b.Stdout),
			"  " + firstDifference(fmt.Sprintf("%q", a.Stdout), fmt.Sprintf("%q", b.Stdout))}
	}
	return found
}

func tail(s string) string { return strings.TrimSpace(s[max(0, len(s)-300):]) }

// cliReads are the subcommands for the read operations.
var cliReads = map[string]string{
	"get_ports":      "ports",
	"get_stats":      "stats",
	"get_vlans":      "vlans",
	"get_pvids":      "pvids",
	"get_lldp":       "lldp",
	"get_macs":       "macs",
	"get_poe":        "poe",
	"get_poe_budget": "poe-budget",
	"get_sensors":    "sensors",
	"get_mgmt_ip":    "ip",
	"get_hostname":   "hostname",
	"get_users":      "users",
	"get_services":   "services",
	"get_syslog":     "syslog",
	"get_event_log":  "events",
	"nsdp_device":    "nsdp-device",
}

// cliWrite is the command line for a write case, or nil for an operation this
// does not know.
func cliWrite(t *testing.T, op string, args arguments) []string {
	t.Helper()
	str := func(k string) string { return fmt.Sprint(args[k]) }
	pick := func(k, yes, no string) string {
		if args[k] == true {
			return yes
		}
		return no
	}
	file := func(content string) string {
		path := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var argv []string
	switch op {
	case "set_port_enabled":
		argv = []string{"port", str("port"), pick("enabled", "up", "down")}
	case "set_poe":
		argv = []string{"poe", str("port"), pick("on", "on", "off")}
	case "cycle_poe":
		argv = []string{"cycle-poe", str("port")}
	case "clear_poe_fault":
		argv = []string{"clear-poe-fault", str("port")}
	case "set_port_description":
		argv = []string{"describe", str("port"), str("description")}
	case "set_port_speed":
		rate, duplex := rateText(args)
		argv = []string{"speed", str("port"), rate, "--duplex", duplex}
	case "set_flow_control":
		argv = []string{"flow-control", str("port"), pick("enabled", "on", "off")}
	case "set_pvid":
		argv = []string{"pvid", str("port"), str("vlan")}
	case "set_vlan_membership":
		argv = []string{"vlan", "set", str("vlan"), str("port"), str("mode")}
	case "create_vlan":
		argv = []string{"vlan", "create", str("vlan"), str("name")}
	case "delete_vlan":
		argv = []string{"vlan", "delete", str("vlan")}
	case "set_mgmt_ip":
		argv = []string{"ip", "set", str("address"), str("netmask"), str("gateway")}
	case "set_hostname":
		argv = []string{"hostname", "set", str("name")}
	case "set_syslog_enabled":
		argv = []string{"syslog", "set", pick("enabled", "on", "off")}
	case "add_syslog_collector":
		argv = []string{"syslog", "add", str("host"), "--port", str("port"), "--severity", str("severity")}
	case "remove_syslog_collector":
		argv = []string{"syslog", "remove", str("host")}
	case "upload_certificate":
		argv = []string{"upload-certificate", "--cert", file(str("cert_pem")), "--key", file(str("key_pem"))}
	case "upload_certificate_scp":
		argv = []string{"upload-certificate-scp", "--scp-source", str("scp_source"),
			"--scp-password-file", file(str("scp_password")), "--remote-dir", str("remote_dir")}
		if args["chain"] == true {
			argv = append(argv, "--chain")
		}
	default:
		t.Fatalf("no command line for %s", op)
	}
	if args["force"] == true || op == "upload_certificate_scp" { // which only Go refuses without
		argv = append(argv, "--force")
	}
	return argv
}

func cliSelector(f *fake) []string {
	return []string{
		"--host", f.host, "--model", f.model.Key, "--backend", string(f.backend),
		"--community", fakeCommunity, "--write-community", fakeCommunity, "--http-password", f.password(),
	}
}

// cliSelectorFor is cliSelector, by way of an inventory if ports are protected:
// no option says that.
func cliSelectorFor(t *testing.T, f *fake, protected []int) []string {
	t.Helper()
	sel := cliSelector(f)
	if protected == nil {
		return sel
	}
	return append([]string{"--config", protectingInventory(t, f, protected), "--switch", "protected"}, sel[4:]...)
}

// protectingInventory names f "protected", and says which ports are.
func protectingInventory(t *testing.T, f *fake, protected []int) string {
	t.Helper()
	ports, err := json.Marshal(protected)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "protected.toml")
	text := fmt.Sprintf("[switches.protected]\nmodel = %q\nhost = %q\nprotected_ports = %s\n", f.model.Key, f.host, ports)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestCLI runs the subcommand for every operation on every model and backend,
// supported or not, reads both as text and as JSON, with each CLI against a Go
// fake; writes must leave it in the same state. What the capability table says
// is supported must work.
func TestCLI(t *testing.T) {
	eachModelBackend(t, func(t *testing.T, m *model.SwitchModel, b model.Backend) {
		t.Parallel()
		w := workers.borrow(t)
		f := startGoFake(t, m, b)
		defer func() { f.close() }()
		other := f
		if pythonDialsSSH(m, b) {
			other = startGoFake(t, m, model.BackendSSH)
			defer other.close()
		}
		compare := func(name string, mustWork bool, protected []int, argv ...string) {
			t.Run(name, func(t *testing.T) {
				if m.HasBackend(model.BackendNSDP) {
					nsdpTurn.Lock()
					defer nsdpTurn.Unlock()
				}
				gngsw := func(name string, f *fake) contender[cliResult] {
					return contender[cliResult]{name, f, func() cliResult {
						res := runProgram(t, goProgram("gngsw"), "", append(argv[:len(argv):len(argv)], cliSelectorFor(t, f, protected)...))
						res.Stdout = f.withoutOnlyGo(f.anonymous(res.Stdout), false)
						res.Stderr = withoutGoWarning(res.Stderr)
						return res
					}}
				}
				second := contender[cliResult]{"Python", f, func() cliResult {
					res := runPythonCLI(t, w, "", append(argv[:len(argv):len(argv)], cliSelectorFor(t, f, protected)...))
					res.Stdout = f.withoutOnlyGo(f.anonymous(res.Stdout), true)
					return res
				}}
				if other != f {
					second = gngsw("Go over SSH", other)
				}
				goRes, pyRes, found := runBoth(t, gngsw("Go", f), second)
				compareCLI(found, goRes, pyRes)
				if mustWork && goRes.Exit != 0 {
					found[success] = finding{goRes.Stderr, "  supported, but Go says " + tail(goRes.Stderr)}
				}
				name := strings.Join([]string{m.Key, string(b), name}, "/")
				var inherited parts
				if other == f {
					inherited = asLibraries(t, name, cliDescribes)
				}
				cliDifferences.check(t, name, found, inherited)
			})
		}
		for _, op := range sharedReads() {
			if onlyGoHas(m, b, op.Name) {
				continue
			}
			command, ok := cliReads[op.Name]
			if !ok {
				t.Errorf("cliReads has no command for %s", op.Name)
				continue
			}
			supported := supports(m, b, op.Name)
			compare(command, supported, nil, command)
			if supported {
				compare(command+" --json", supported, nil, command, "--json")
			}
		}
		compare("show", true, nil, "show")
		compare("show --json", true, nil, "show", "--json")
		for _, op := range sharedWrites() {
			if noBackendArgument[op.Name] && pythonDialsSSH(m, b) || onlyGoHas(m, b, op.Name) {
				continue
			}
			usual := writeOps[op.Name].usual(factsFor(m)).name
			for _, c := range programCases(m, b, op.Name) {
				compare(op.Name+"/"+c.name, supports(m, b, op.Name) && c.name == usual, c.protected,
					append(cliWrite(t, op.Name, c.args), "--yes")...)
			}
		}
	})
	t.Cleanup(func() {
		if wholeRun() {
			cliDifferences.checkAllUsed(t)
		}
	})
}

// goWarning is the line that gngsw prints above a write, with --yes too, if this
// switch and backend make the write do more than its name says. Python's CLI has none, or
// for the last three only with the question.
var goWarning = regexp.MustCompile(`\AWARNING: (over (ssh|telnet) this puts the port in switchport mode general, [^\n]*|unless the port is on already, this also sets its speed to auto\.|the link of port \d+ (drops,|may drop) [^\n]*|over http on the GSM7252PS it is not checked whether the port is a trunk, [^\n]*|a wrong management-IP change can strand the switch\.( Over the web UI it also turns DHCP off\.| What the switch does with DHCP then is not known\.)?|uploading a certificate replaces [^\n]*|this replaces the switch's running HTTPS certificate [^\n]*)\n`)

// trunkNote is what gngsw says after a change of a PVID over http on the GSM7252PS.
var trunkNote = regexp.MustCompile(`(?m)^NOTE: whether port \d+ is a trunk was not checked\. [^\n]*\n`)

// loginWarning is what gngsw prints before it logs in to a web UI where that saves the
// configuration. Python says it only in its documentation.
var loginWarning = regexp.MustCompile(`\Awarning: every login to this switch's web UI, [^\n]*\n`)

// notAsked ends what a dry run of gngsw says.
var notAsked = regexp.MustCompile(`(?m)^note: the switch was not asked, [^\n]*\n\z`)

func withoutGoWarning(stderr string) string {
	return trunkNote.ReplaceAllString(notAsked.ReplaceAllString(goWarning.ReplaceAllString(loginWarning.ReplaceAllString(stderr, ""), ""), ""), "")
}

func TestWithoutGoWarning(t *testing.T) {
	const general = "WARNING: over ssh this puts the port in switchport mode general, which can take it out of its other VLANs.\n"
	const login = "warning: every login to this switch's web UI, also one only to read, does something.\n"
	for in, want := range map[string]string{
		general:                                 "",
		"note: the switch was not asked, so.\n": "",
		"note: the switch was not asked, so.\nerror: no\n": "note: the switch was not asked, so.\nerror: no\n",
		login + "error: no\n":                              "error: no\n",
		login + general:                                    "",
		login + login:                                      login,
		"warning: another\n":                               "warning: another\n",
		general + "error: no\n":                            "error: no\n",
		general + general:                                  general,
		"error: no\n" + general:                            "error: no\n" + general,
		"WARNING: something new\n":                         "WARNING: something new\n",
		"WARNING: a wrong management-IP change can strand the switch. Over the web UI it also turns DHCP off.\nerror: no\n":                                         "error: no\n",
		"WARNING: a wrong management-IP change can strand the switch. What the switch does with DHCP then is not known.\n":                                          "",
		"WARNING: a wrong management-IP change can strand the switch. Something new.\n":                                                                             "WARNING: a wrong management-IP change can strand the switch. Something new.\n",
		"WARNING: a wrong management-IP change can strand the switch.\nerror: no\n":                                                                                 "error: no\n",
		"WARNING: over http on the GSM7252PS it is not checked whether the port is a trunk, so.\nNOTE: whether port 2 is a trunk was not checked. So.\nerror: no\n": "error: no\n",
		"WARNING: the link of port 2 may drop for a moment.\nerror: no\n":                                                                                           "error: no\n",
		"WARNING: the link of port 2 may drop for a moment. The request also sends the priority 0.\nerror: no\n":                                                    "error: no\n",
	} {
		if got := withoutGoWarning(in); got != want {
			t.Errorf("%q becomes %q, want %q", in, got, want)
		}
	}
}

// TestPythonTakesTelnetForSSH holds the reason given by pythonDialsSSH: asked
// for telnet, on a fake that has nothing else, Python fails to connect over SSH.
func TestPythonTakesTelnetForSSH(t *testing.T) {
	server := startMCPServers(t, false).pythonServer
	for _, m := range model.Models() {
		if !m.HasBackend(model.BackendTelnet) || !pythonDialsSSH(m, model.BackendTelnet) {
			continue
		}
		t.Run(m.Key, func(t *testing.T) {
			w := workers.borrow(t)
			f := startGoFake(t, m, model.BackendTelnet)
			defer f.close()
			const why = "SSH connect/auth failed"
			res := runPythonCLI(t, w, "", append([]string{"hostname"}, cliSelector(f)...))
			if res.Exit == 0 || !strings.Contains(res.Stderr, why) {
				t.Errorf("the Python CLI no longer dials SSH: change pythonDialsSSH. Exit %d: %s", res.Exit, res.Stderr)
			}
			got := callMCP(t, server, "get_hostname", map[string]any{
				"host": f.host, "model": m.Key, "http_password": f.password(), "backend": "telnet",
			})
			if !strings.Contains(strings.Join(got.texts, ""), why) {
				t.Errorf("the Python MCP server no longer dials SSH: change pythonDialsSSH. It says %s", shorten(got.texts))
			}
		})
	}
}

// TestCLIArguments compares the ways to run a write (dry run, confirmed,
// refused, forced) and to get a command line wrong.
func TestCLIArguments(t *testing.T) {
	w := workers.borrow(t)
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	f := startGoFake(t, m, model.BackendSNMP)
	defer func() { f.close() }()
	inventory := writeInventory(t, f)

	// What must work, with something to say. The others are refusals, or may be.
	mustWork := map[string]bool{
		"models": true, "models-json": true, "json-before-command": true, "identify": true, "identify-json": true,
		"backend-upper-case": true, "secret-in-file": true, "community-asked-for": true, "inventory": true, "inventory-with-a-pin": true,
		"events-one-port": true, "events-one-port-json": true,
		"answer-yes": true, "protected-forced": true, "protected-forced-dry-run": true, "poe-off": true,
		"help": true, "help-command": true,
	}
	pinned := filepath.Join(filepath.Dir(inventory), "pinned.toml")
	pins := filepath.Join(filepath.Dir(inventory), "useless-pin.toml")
	text, err := os.ReadFile(inventory)
	if err != nil {
		t.Fatal(err)
	}
	for path, lines := range map[string]string{
		// f is a GSM7252PS, whose web UI is not used over HTTPS.
		pinned: "ssh.host_key_sha256 = [\"SHA256:" + strings.Repeat("A", 43) + "\"]",
		pins:   "https.certificate_sha256 = \"" + strings.Repeat("0", 64) + "\"",
	} {
		with := strings.Replace(string(text), "[switches.b-first]\n", "[switches.b-first]\n"+lines+"\n", 1)
		if err := os.WriteFile(path, []byte(with), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	compare := func(t *testing.T, name, stdin string, argv []string) {
		t.Helper()
		goRes, pyRes, found := runBoth(t,
			contender[cliResult]{"Go", f, func() cliResult {
				res := runProgram(t, goProgram("gngsw"), stdin, argv)
				res.Stderr = withoutGoWarning(res.Stderr)
				return res
			}},
			contender[cliResult]{"Python", f, func() cliResult { return runPythonCLI(t, w, stdin, argv) }})
		cliArgumentDifferences.check(t, name, compareCLI(found, goRes, pyRes), nil)
		if mustWork[name] && (goRes.Exit != 0 || goRes.Stdout == "") {
			t.Errorf("%s: gngsw must do this. Exit %d, stdout %q: %s", name, goRes.Exit, goRes.Stdout, goRes.Stderr)
		}
		delete(mustWork, name)
	}

	// A dry run says what it would do and sends nothing, so every case of every
	// operation can have one, whatever the model.
	seed := factsFor(m)
	for _, op := range sharedWrites() {
		for _, c := range writeOps[op.Name].cases(seed) {
			t.Run("dry-run/"+op.Name+"/"+c.name, func(t *testing.T) {
				argv := append(cliWrite(t, op.Name, c.args), "--dry-run")
				compare(t, "dry-run/"+op.Name+"/"+c.name, "", append(argv, cliSelector(f)...))
			})
		}
	}

	sel := cliSelector(f)
	byName := []string{"--config", inventory, "--switch", "b-first"}
	for _, c := range []struct {
		name, stdin string
		argv        []string
	}{
		{"nothing", "", nil},
		{"models", "", []string{"models"}},
		{"models-json", "", []string{"models", "--json"}},
		{"json-before-command", "", append([]string{"--json", "hostname"}, sel...)},
		{"identify", "", append([]string{"identify"}, sel...)},
		{"identify-json", "", append([]string{"identify", "--json"}, sel...)},
		{"unknown-command", "", []string{"colours"}},
		{"unknown-option", "", append([]string{"ports", "--colour"}, sel...)},
		{"extra-argument", "", append([]string{"ports", "7"}, sel...)},
		{"no-switch", "", []string{"ports"}},
		{"host-without-model", "", []string{"ports", "--host", f.host}},
		{"no-such-model", "", []string{"ports", "--host", f.host, "--model", "none"}},
		{"backend-unknown", "", append([]string{"ports", "--host", f.host, "--model", m.Key}, "--backend", "smoke")},
		{"backend-upper-case", "", []string{"hostname", "--host", f.host, "--model", m.Key, "--community", fakeCommunity, "--backend", "SNMP"}},
		{"secret-in-file", fakeCommunity + "\n", []string{"hostname", "--host", f.host, "--model", m.Key, "--community-file", "-"}},
		{"backend-not-on-model", "", []string{"hostname", "--host", f.host, "--model", m.Key, "--community", fakeCommunity, "--backend", "nsdp"}},
		{"community-asked-for", fakeCommunity + "\n", []string{"hostname", "--host", f.host, "--model", m.Key}},
		{"community-blank", "\n", []string{"hostname", "--host", f.host, "--model", m.Key}},
		{"community-not-given", "", []string{"hostname", "--host", f.host, "--model", m.Key}},
		{"nobody-there", "", []string{"hostname", "--host", "127.99.0.1", "--model", m.Key, "--backend", "http", "--http-password", fakePassword}},
		{"inventory", "", append([]string{"hostname"}, byName...)},
		{"inventory-with-a-pin", "", []string{"hostname", "--config", pinned, "--switch", "b-first"}},
		{"inventory-with-a-useless-pin", "", []string{"hostname", "--config", pins, "--switch", "b-first"}},
		{"inventory-no-such-switch", "", []string{"hostname", "--config", inventory, "--switch", "none"}},
		{"inventory-missing", "", []string{"hostname", "--config", inventory + ".none", "--switch", "b-first"}},
		{"inventory-not-given", "", []string{"hostname", "--switch", "b-first"}},
		{"events-one-port", "", append([]string{"events", "--port", "2", "--limit", "3"}, sel...)},
		{"events-one-port-json", "", append([]string{"events", "--port", "2", "--limit", "3", "--json"}, sel...)},
		{"events-no-such-port", "", append([]string{"events", "--port", "999"}, sel...)},
		{"events-limit-0", "", append([]string{"events", "--limit", "0"}, sel...)},
		{"events-limit-word", "", append([]string{"events", "--limit", "few"}, sel...)},
		{"answer-yes", "y\n", append([]string{"port", "2", "down"}, sel...)},
		{"answer-no", "n\n", append([]string{"port", "2", "down"}, sel...)},
		{"answer-nothing", "", append([]string{"port", "2", "down"}, sel...)},
		{"protected", "", append([]string{"port", "2", "down", "-y"}, byName...)},
		{"protected-forced", "", append([]string{"port", "2", "down", "-y", "--force"}, byName...)},
		{"protected-dry-run", "", append([]string{"port", "2", "down", "--dry-run"}, byName...)},
		{"protected-forced-dry-run", "", append([]string{"port", "2", "down", "--dry-run", "--force"}, byName...)},
		{"port-word", "", append([]string{"port", "two", "down", "-y"}, sel...)},
		{"port-negative", "", append([]string{"port", "-2", "down", "-y"}, sel...)},
		{"port-spaces", "", append([]string{"port", " 2", "down", "-y"}, sel...)},
		{"port-999", "", append([]string{"port", "999", "down", "-y"}, sel...)},
		{"port-state-unknown", "", append([]string{"port", "2", "sideways", "-y"}, sel...)},
		{"port-state-missing", "", append([]string{"port", "2"}, sel...)},
		{"poe-action-missing", "", append([]string{"poe", "2"}, sel...)},
		{"poe-action-unknown", "", append([]string{"poe", "2", "sideways"}, sel...)},
		{"poe-off", "", append([]string{"poe", "2", "off", "-y"}, sel...)},
		{"speed-word", "", append([]string{"speed", "2", "fast", "-y"}, sel...)},
		{"speed-duplex-unknown", "", append([]string{"speed", "2", "100", "--duplex", "most", "-y"}, sel...)},
		{"flow-control-unknown", "", append([]string{"flow-control", "2", "maybe", "-y"}, sel...)},
		{"vlan-alone", "", append([]string{"vlan"}, sel...)},
		{"vlan-unknown", "", append([]string{"vlan", "rename", "5"}, sel...)},
		{"vlan-mode-unknown", "", append([]string{"vlan", "set", "1", "2", "sideways", "-y"}, sel...)},
		{"vlan-name-missing", "", append([]string{"vlan", "create", "777", "-y"}, sel...)},
		{"ip-unknown", "", append([]string{"ip", "get"}, sel...)},
		{"ip-not-forced", "", append([]string{"ip", "set", "192.0.2.10", "255.255.255.0", "192.0.2.1", "-y"}, sel...)},
		{"hostname-unknown", "", append([]string{"hostname", "get"}, sel...)},
		{"syslog-severity-9", "", append([]string{"syslog", "add", "192.0.2.77", "--severity", "9", "-y"}, sel...)},
		{"certificate-options-missing", "", append([]string{"upload-certificate", "-y"}, sel...)},
		{"certificate-file-missing", "", append([]string{"upload-certificate", "--cert", inventory + ".no", "--key", inventory + ".no", "-y"}, sel...)},
		{"scp-password-file-missing", "", append([]string{"upload-certificate-scp", "--scp-source", "u@h", "--scp-password-file", inventory + ".no", "-y"}, sel...)},
		{"abbreviated-option", "", append([]string{"port", "2", "down", "--dry"}, sel...)},
		{"help", "", []string{"--help"}},
		{"help-command", "", []string{"ports", "--help"}},
	} {
		t.Run(c.name, func(t *testing.T) { compare(t, c.name, c.stdin, c.argv) })
	}
	cliArgumentDifferences.checkAllUsed(t)
	if len(mustWork) > 0 && wholeRun() {
		t.Errorf("no such cases: %v", slices.Sorted(maps.Keys(mustWork)))
	}
}

// TestCLIPrograms runs ngsw itself rather than its main(), once each for a
// text, a JSON, a failing and a refused command.
func TestCLIPrograms(t *testing.T) {
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	f := startGoFake(t, m, model.BackendSNMP)
	defer f.close()
	for i, argv := range [][]string{
		{"ports"}, {"ports", "--json"}, {"services"}, {"port", "2"},
	} {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			argv = append(argv, cliSelector(f)...)
			g, p := runProgram(t, goProgram("gngsw"), "", argv), runProgram(t, needPython(t, "ngsw"), "", argv)
			g.Stdout, p.Stdout = f.withoutOnlyGo(g.Stdout, false), f.withoutOnlyGo(p.Stdout, true)
			for part, detail := range compareCLI(findings{}, g, p) {
				t.Errorf("%q: %s differs:\n%s", argv, part, detail.detail)
			}
		})
	}
}

// TestComparisonsSeeDifferences guards the comparisons themselves.
func TestComparisonsSeeDifferences(t *testing.T) {
	base := cliResult{Stdout: "1 up\n"}
	for part, other := range map[string]cliResult{"stdout": {Stdout: "1 up \n"}, "exit": {Exit: 1, Stdout: "1 up\n"}} {
		if found := compareCLI(findings{}, base, other); len(found) != 1 || found[part].how == "" {
			t.Errorf("compareCLI with a different %s = %v", part, found)
		}
	}
	if found := compareCLI(findings{}, base, base); len(found) != 0 {
		t.Errorf("compareCLI of a result with itself = %v", found)
	}
	a, b := mcpResult{"result", []string{`{"a": 1}`}, false}, mcpResult{"result", []string{`{"a": 2}`}, true}
	if compareMCP(findings{}, a, b)["result"].how == "" || len(compareMCP(findings{}, a, a)) != 0 {
		t.Error("compareMCP does not tell two results apart")
	}
	c, d := mcpResult{"result", []string{`[{"a": 1}, {"a": 2}]`}, false}, mcpResult{"result", []string{`{"a": 2}`, `{"a": 1}`}, true}
	if found := compareMCP(findings{}, c, d); len(found) != 1 || found["order"].how == "" {
		t.Errorf("compareMCP of a list and its reverse = %v", found)
	}
	x, y := canonicalGo(struct {
		N []float64 `json:"n"`
	}{[]float64{2, 1}}), "{n: [1, 2]}"
	if p, err := canonicalJSON([]byte(`{"n": [1, 2.0]}`)); x != y || p != y || err != nil {
		t.Errorf("canonical forms = %s and %s (%v), want %s", x, p, err, y)
	}
}
