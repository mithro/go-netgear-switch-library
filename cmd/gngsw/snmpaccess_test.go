package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// accessCLI runs commands against a switch with the communities public, which gngsw
// uses itself, and test-ro. Whatever it prints must not contain a name.
func accessCLI(t *testing.T) (*virtual.VirtualSwitch, func(stdin string, args ...string) (int, string, string)) {
	t.Helper()
	vsw := startVirtualSwitch(t, "gsm7228ps")
	vsw.State.LockState()
	vsw.State.SNMPCommunities = append(vsw.State.SNMPCommunities,
		virtual.SNMPCommunitySim{Index: 2, Name: "test-ro", Address: "192.0.2.0", Mask: "255.255.255.0", Access: 1, Status: 1})
	vsw.State.UnlockState()
	return vsw, func(stdin string, args ...string) (int, string, string) {
		code, out, errOut := runCLI(append([]string{"--verbose"}, args...), stdin, func(resolve.Params) (*netgearswitch.Switch, error) {
			return snmpSwitch(t, vsw, "gsm7228ps"), nil
		})
		if all := out + errOut; !slices.Contains(args, "--show-names") && (strings.Contains(all, "test-ro") || strings.Contains(all, "test-new") || strings.Contains(all, "public")) {
			t.Errorf("%q shows a name: %s", args, all)
		}
		return code, out, errOut
	}
}

func TestSNMPAccessCommand(t *testing.T) {
	_, run := accessCLI(t)
	code, out, _ := run("", "snmp-access")
	for _, want := range []string{"any address", "192.0.2.0/24", "read-only", "test-v3", "HMAC-MD5-96", "authNoPriv", "warning: the community at position 1 is read-write and open"} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("exit %d, no %q in\n%s", code, want, out)
		}
	}
	code, out, _ = run("", "snmp-access", "--json")
	var got struct {
		Communities []map[string]any `json:"communities"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 || len(got.Communities) != 2 || got.Communities[1]["name_length"] != 7.0 || got.Communities[0]["this_connection"] != true {
		t.Errorf("exit %d, %v, %s", code, err, out)
	}
	for _, c := range got.Communities {
		if _, ok := c["name"]; ok {
			t.Errorf("JSON has a name: %v", c)
		}
	}
	if code, out, _ = run("", "snmp-access", "--show-names"); code != 0 || !strings.Contains(out, `"test-ro"`) || !strings.Contains(out, `"public"`) {
		t.Errorf("--show-names: exit %d, %s", code, out)
	}
	if code, out, _ = run("", "snmp-access", "--show-names", "--json"); code != 0 || !strings.Contains(out, `"name": "test-ro"`) {
		t.Errorf("--show-names --json: exit %d, %s", code, out)
	}
}

func TestSNMPCommunityCommands(t *testing.T) {
	vsw, run := accessCLI(t)
	count := func() int {
		vsw.State.LockState()
		defer vsw.State.UnlockState()
		return len(vsw.State.SNMPCommunities)
	}
	file := filepath.Join(t.TempDir(), "name")
	if err := os.WriteFile(file, []byte("test-new\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	add := []string{"snmp-community", "add", "--access", "rw", "--allow-from", "any"}
	code, out, _ := run("", append(add, "--name-file", file, "--dry-run")...)
	if code != 0 || !strings.HasPrefix(out, "DRY-RUN: would add an SNMP community (read-write, from any address) on ") || count() != 2 {
		t.Errorf("dry run: exit %d, %s", code, out)
	}
	// The name is the first line of standard input, and the answer the second.
	code, _, errOut := run("test-new\nn\n", append(add, "--name-file", "-")...)
	if code != 1 || !strings.Contains(errOut, "WARNING: it will be read-write and open to every address") || count() != 2 {
		t.Errorf("declined: exit %d, %s", code, errOut)
	}
	code, out, errOut = run("test-new\ny\n", append(add, "--name-file", "-")...)
	if code != 0 || !strings.HasPrefix(out, "ok: added the community at position 3 (read-write, from any, active, name of 8 characters)\nwarning: ") || !strings.Contains(out, "\"gngsw save-config\" saves it") ||
		!strings.Contains(out, "the next login to its web UI, by anybody, saves it too") || count() != 3 {
		t.Errorf("add: exit %d, %s%s", code, out, errOut)
	}
	code, out, errOut = run("", "snmp-community", "change", "3", "--access", "ro", "--allow-from", "192.0.2.7", "--yes")
	if code != 0 || !strings.Contains(out, "now it is the community at position 3 (read-only, from 192.0.2.7, active") {
		t.Errorf("change: exit %d, %s%s", code, out, errOut)
	}
	if code, out, _ = run("", "snmp-community", "change", "3", "--access", "read-only", "--yes"); code != 0 || !strings.HasSuffix(out, "was so already; nothing was sent\n") {
		t.Errorf("change again: exit %d, %s", code, out)
	}
	code, out, errOut = run("", "snmp-community", "remove", "--name-file", file, "--yes", "--json")
	var got netgearswitch.SNMPCommunityResult
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != 0 || got.Before == nil || got.Before.Position != 3 || got.After != nil || count() != 2 {
		t.Errorf("remove: exit %d, %v, %s%s", code, err, out, errOut)
	}
	if code, out, errOut = run("", "snmp-community", "remove", "2", "--yes"); code != 0 || !strings.HasPrefix(out, "ok: removed the community at position 2") {
		t.Errorf("remove by position: exit %d, %s%s", code, out, errOut)
	}
	for _, tc := range []struct {
		args []string
		code int
		says string
	}{
		{[]string{"remove", "1", "--yes"}, 4, "this connection itself uses it, and this program reads with it, and it is the last one with write access. Nothing was sent; pass --force"},
		{[]string{"change", "1", "--access", "ro", "--yes", "--force"}, 4, "force does not help"},
		{[]string{"remove", "7", "--yes"}, 1, "no SNMP community at position 7"},
		{[]string{"remove", "test-ro", "--yes"}, 2, "its name goes in a file"},
		{[]string{"remove", "--yes"}, 2, "either the position"},
		{[]string{"remove", "1", "--name-file", file, "--yes"}, 2, "either the position"},
		{[]string{"change", "1", "--yes"}, 2, "--access, --allow-from or both"},
		{[]string{"change", "1", "--access", "test-new"}, 2, "unknown SNMP access"},
		{[]string{"change", "1", "--allow-from", "test-new"}, 2, "IPv4 address"},
		{[]string{"add", "test-new"}, 2, "add takes no arguments; the name of a community goes in a file, see --name-file"},
		{[]string{"test-new"}, 2, "needs add, change or remove; the name"},
		{[]string{"change", "1", "test-new"}, 2, "only the position of the community; the name"},
		{[]string{"remove", "1", "test-new"}, 2, "only the position of the community; the name"},
		{[]string{"remove", "-1"}, 2, "shorthand"},
		{[]string{"remove", "--", "-1"}, 2, "must be a number from snmp-access"},
		{[]string{"remove", "0", "--yes"}, 1, "no SNMP community at position 0"},
		{[]string{"remove", "1", "--yes", "--dry-run"}, 0, ""},
		{[]string{"change", "1", "--allow-from", "192.0.2.1/24"}, 2, "outside its mask"},
		{[]string{"add", "--name-file", file, "--access", "", "--allow-from", "any"}, 2, "must not be empty"},
		{[]string{"add", "--name-file", file, "--access", "ro"}, 2, "allow-from"},
		{[]string{"add", "--name-file", file, "--allow-from", "192.0.2.7", "--dry-run"}, 0, ""},
		{nil, 2, "needs add, change or remove"},
	} {
		if code, _, errOut := run("", append([]string{"snmp-community"}, tc.args...)...); code != tc.code || !strings.Contains(errOut, tc.says) {
			t.Errorf("%q: exit %d, %s", tc.args, code, errOut)
		}
	}
	if code, _, errOut := run("", "snmp-access", "test-new"); code != 2 || !strings.Contains(errOut, "snmp-access takes no arguments") {
		t.Errorf("a name for snmp-access: exit %d, %s", code, errOut)
	}
	// Giving access away is said before the question.
	for args, says := range map[string]string{
		"--access rw --allow-from any":          "it will be read-write and open to every address, so anybody",
		"--access rw":                           "it will be read-write. Anybody at the addresses that it allows, which can be every one",
		"--allow-from any":                      "it will be open to every address. If it is read-write",
		"--inactive":                            "it will be turned on as it is. If it is read-write, anybody at the addresses that it allows",
		"--allow-from 128.0.0.0/1":              "if it is read-write (see snmp-access), anybody at 128.0.0.0/1 who",
		"--access rw --allow-from 192.0.2.0/24": "it will be read-write from 192.0.2.0/24, so anybody there",
	} {
		code, _, errOut := run("n\n", append([]string{"snmp-community", "change", "1"}, strings.Fields(args)...)...)
		if code != 1 || !strings.Contains(errOut, "nobody can use the community for a moment") || !strings.Contains(errOut, says) {
			t.Errorf("change %s: exit %d, %s", args, code, errOut)
		}
	}
	for access, says := range map[string]bool{"rw": true, "ro": false} {
		code, _, errOut := run("test-new\nn\n", "snmp-community", "add", "--name-file", "-", "--access", access, "--allow-from", "128.0.0.0/1")
		if code != 1 || strings.Contains(errOut, "it will be read-write from 128.0.0.0/1, so anybody there who") != says {
			t.Errorf("add %s: exit %d, %s", access, code, errOut)
		}
	}
	if _, _, errOut := run("n\n", "snmp-community", "change", "1", "--access", "ro"); strings.Contains(errOut, "anybody") {
		t.Errorf("change to read-only warns: %s", errOut)
	}
	if code, _, errOut := run("test-new-0123456789\n", append(add, "--name-file", "-", "--yes")...); code != 1 || !strings.Contains(errOut, "this one has 19") {
		t.Errorf("a long name: exit %d, %s", code, errOut)
	}
}

// failingWrites refuses one SET, by its number.
type failingWrites struct {
	*snmp.GoSNMPClient
	fails, sets int
}

func (c *failingWrites) SetMany(ctx context.Context, vbs []snmp.SetVarbind) error {
	if c.sets++; c.sets == c.fails {
		return errors.New("refused")
	}
	return c.GoSNMPClient.SetMany(ctx, vbs)
}

// interruptedWrites sends this process an interrupt during the first SET.
type interruptedWrites struct {
	*snmp.GoSNMPClient
	t    *testing.T
	sets int
}

func (c *interruptedWrites) SetMany(ctx context.Context, vbs []snmp.SetVarbind) error {
	if c.sets++; c.sets == 1 {
		self, err := os.FindProcess(os.Getpid())
		if err == nil {
			err = self.Signal(os.Interrupt)
		}
		if err != nil {
			c.t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond) // for the message
	}
	return c.GoSNMPClient.SetMany(ctx, vbs)
}

func TestInterruptedSNMPCommunityChange(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a process cannot interrupt itself there")
	}
	vsw, _ := accessCLI(t)
	client := &interruptedWrites{GoSNMPClient: snmp.NewGoSNMPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "public"), t: t}
	code, out, errOut := runCLI([]string{"snmp-community", "change", "2", "--allow-from", "192.0.2.7", "--yes"}, "",
		snmpSwitchFactory(snmpSwitch(t, vsw, "gsm7228ps", netgearswitch.WithSNMPWriteClient(client))))
	if code != 1 || !strings.Contains(out, "now it is the community at position 2 (read-only, from 192.0.2.7, active") ||
		!strings.Contains(errOut, "interrupt again to stop at once, which can leave the community out of service") ||
		!strings.Contains(errOut, "had ended already") {
		t.Errorf("exit %d, %s%s", code, out, errOut)
	}
}

// The errors and warnings of the library name the commands of gngsw.
func TestSNMPCommunityTextsNameCommands(t *testing.T) {
	const model = "m4300-16x"
	vsw := startVirtualSwitch(t, model)
	run := func(fails int, args ...string) (int, string) {
		client := &failingWrites{GoSNMPClient: snmp.NewGoSNMPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "public"), fails: fails}
		code, out, errOut := runCLI(append([]string{"--verbose", "snmp-community"}, args...), "test-new\n",
			snmpSwitchFactory(snmpSwitch(t, vsw, model, netgearswitch.WithSNMPWriteClient(client))))
		for _, word := range []string{"_snmp_", "save_config", "force=true", "test-new"} {
			if strings.Contains(out+errOut, word) {
				t.Errorf("%q says %q: %s%s", args, word, out, errOut)
			}
		}
		return code, out + errOut
	}
	for _, tc := range []struct {
		fails int
		args  string
		code  int
		says  string
	}{
		{2, "add --name-file - --access rw --allow-from 192.0.2.0/24 --yes", 1, `"gngsw snmp-community change 2 --inactive --access read-write --allow-from 192.0.2.0/24"; to remove it, use "gngsw snmp-community remove 2 --inactive"`},
		{0, "change 2 --access ro --yes", 1, "say so with --inactive"},
		{0, "change 2 --inactive --access rw --allow-from 192.0.2.0/24 --yes", 0, `"gngsw save-config" saves it, with the backend ssh, telnet or console`},
		{3, "change 2 --access ro --yes", 1, `use "gngsw snmp-community change 2 --inactive --access read-only"`},
		{0, "remove 1 --force --yes", 1, `Look with "gngsw snmp-access"`},
	} {
		if code, all := run(tc.fails, strings.Fields(tc.args)...); code != tc.code || !strings.Contains(all, tc.says) {
			t.Errorf("%s: exit %d, no %q in %s", tc.args, code, tc.says, all)
		}
	}
	for text, want := range map[string]string{
		"use change_snmp_community with position POSITION, inactive": `use "gngsw snmp-community change POSITION --inactive"`,
		"save_config saves it": `"gngsw save-config" saves it`,
	} {
		if got := communityWords(text); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// A capture is saved and shared, so the parts of the walk with secrets are left out.
func TestCaptureLeavesOutCommunities(t *testing.T) {
	const base = "1.3.6.1.4.1.4526.11"
	walk := func(_ context.Context, _, _ string) ([]string, error) {
		return []string{
			"." + base + ".1.1.1.0 = STRING: \"kept",
			"on two lines\"",
			"." + base + ".1.2.1.3.2.1.3.1 = STRING: \"test-password\"",
			"." + base + ".1.2.6.2.1.2.1 = STRING: \"test-ro",
			"test-second-line\"",
			"." + base + ".1.2.6.4.1.2.1 = STRING: \"test-trap\"",
			"." + base + ".1.2.9.1.12.0 = \"test-password\"",
			"." + base + ".1.2.60.1.0 = INTEGER: 5",
		}, nil
	}
	sw := snmpSwitch(t, startVirtualSwitch(t, "gsm7228ps"), "gsm7228ps")
	path := filepath.Join(t.TempDir(), "capture.json")
	record, err := runCapture(context.Background(), sw, path, false, walk, fixedNow)
	if err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"test-password", "test-ro", "test-second", "test-trap"} {
		if strings.Contains(string(text), secret) {
			t.Errorf("the file has %q", secret)
		}
	}
	lines := record.RawExchanges[0]["response"].([]string)
	if len(lines) != 3 || lines[1] != "on two lines\"" || !strings.HasSuffix(lines[2], "INTEGER: 5") {
		t.Errorf("lines = %q", lines)
	}
	if len(record.Notes) != 1 || !strings.Contains(record.Notes[0], "passwords or keys: 4") {
		t.Errorf("notes = %q", record.Notes)
	}
}

// Over SSH and telnet: the same commands, with what is different there.
func TestSNMPAccessOverTheCommandLine(t *testing.T) {
	const key = "gsm7252ps"
	vsw := startVirtualSwitch(t, key)
	add := func(name string, access, status int) {
		vsw.State.LockState()
		defer vsw.State.UnlockState()
		vsw.State.SNMPCommunities = append(vsw.State.SNMPCommunities,
			virtual.SNMPCommunitySim{Index: len(vsw.State.SNMPCommunities) + 1, Name: name, Address: "0.0.0.0", Mask: "0.0.0.0", Access: access, Status: status})
	}
	add("test-ro", 1, 1)
	m, err := netgearswitch.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	run := func(backend netgearswitch.Backend, stdin string, args ...string) (int, string, string) {
		code, out, errOut := runCLI(append([]string{"--verbose"}, args...), stdin, func(resolve.Params) (*netgearswitch.Switch, error) {
			return netgearswitch.New(m, vsw.Host, netgearswitch.WithCLIPassword("password"), netgearswitch.WithSNMPCommunity("public"),
				netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithTelnetPort(vsw.TelnetPort), netgearswitch.WithBackend(backend))
		})
		if all := out + errOut; !slices.Contains(args, "--show-names") && (strings.Contains(all, "test-") || strings.Contains(all, "public")) {
			t.Errorf("%q shows a name: %s", args, all)
		}
		return code, out, errOut
	}
	const logs, open = "the switch may log the command", "WARNING: telnet sends the names"
	for backend, telnet := range map[netgearswitch.Backend]bool{netgearswitch.BackendSSH: false, netgearswitch.BackendTelnet: true} {
		code, out, _ := run(backend, "", "snmp-access")
		if code != 0 || !strings.Contains(out, "SNMPv3 users: not known") || !strings.Contains(out, "change a community with the backend that listed it") {
			t.Errorf("exit %d, %s", code, out)
		}
		code, out, _ = run(backend, "", "snmp-access", "--show-names", "--json")
		if code != 0 || !strings.Contains(out, `"name": "test-ro"`) || !strings.Contains(out, `"users_not_read": true`) {
			t.Errorf("exit %d, %s", code, out)
		}
		code, _, errOut := run(backend, "test-new\nn\n", "snmp-community", "add", "--name-file", "-", "--allow-from", "192.0.2.7")
		if code != 1 || !strings.Contains(errOut, logs) || strings.Contains(errOut, open) != telnet || !strings.Contains(errOut, "read-only, from 192.0.2.7") {
			t.Errorf("declined: exit %d, %s", code, errOut)
		}
		code, out, errOut = run(backend, "test-new\ny\n", "snmp-community", "add", "--name-file", "-", "--allow-from", "192.0.2.7")
		if code != 0 || !strings.HasPrefix(out, "ok: added the community at position 3 (read-only, from 192.0.2.7, active, name of 8 characters)") ||
			!strings.Contains(out, `"gngsw save-config" saves it, with the backend ssh, telnet or console`) {
			t.Errorf("add: exit %d, %s%s", code, out, errOut)
		}
		if code, out, errOut = run(backend, "", "snmp-community", "remove", "3", "--yes"); code != 0 {
			t.Errorf("remove: exit %d, %s%s", code, out, errOut)
		}
		// Telnet's warning comes once, before the list is read: here a wrong position ends it then.
		for _, args := range [][]string{{"9"}, {"2"}, {"9", "--yes"}, {"2", "--dry-run"}} {
			code, _, errOut = run(backend, "n\n", append([]string{"snmp-community", "remove"}, args...)...)
			if (code == 0) != (len(args) == 2 && args[1] == "--dry-run") || strings.Count(errOut, open) != map[bool]int{true: 1}[telnet] {
				t.Errorf("%v %q: exit %d, %s", backend, args, code, errOut)
			}
		}
		// The one that this program reads with only needs --force here.
		if code, _, errOut = run(backend, "", "snmp-community", "change", "1", "--access", "ro", "--yes"); code != 4 || !strings.Contains(errOut, "this program itself uses it over SNMP") {
			t.Errorf("change its own: exit %d, %s", code, errOut)
		}
		if code, _, errOut = run(backend, "test new\n", "snmp-community", "add", "--name-file", "-", "--allow-from", "any", "--yes"); code != 1 || !strings.Contains(errOut, "a character other than letters") {
			t.Errorf("a space: exit %d, %s", code, errOut)
		}
	}
	if code, out, errOut := run(netgearswitch.BackendSSH, "", "snmp-community", "change", "1", "--access", "ro", "--yes", "--force"); code != 0 {
		t.Errorf("--force: exit %d, %s%s", code, out, errOut)
	}
	// The next command names the backend, since the position is that of the command line.
	const next = `use change_snmp_community with position 3, inactive, access "read-only", backend "telnet"`
	if got, want := communityWords(next), `use "gngsw --backend telnet snmp-community change 3 --inactive --access read-only"`; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

// answerLater is standard input whose answer comes after something else happened.
type answerLater struct {
	first  func()
	answer io.Reader
}

func (a *answerLater) Read(p []byte) (int, error) {
	if a.first != nil {
		a.first()
		a.first = nil
	}
	return a.answer.Read(p)
}

// The question shows what is at the position. If the list is another one by the time of the
// answer, nothing is sent, over SNMP and on the command line.
func TestSNMPCommunityQuestionShowsTheRow(t *testing.T) {
	const key = "gsm7252ps"
	m, err := netgearswitch.GetModel(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, backend := range []netgearswitch.Backend{netgearswitch.BackendSSH, netgearswitch.BackendSNMP} {
		for name, tc := range map[string]struct {
			args    []string
			changes bool
			code    int
			says    []string
		}{
			"remove":                 {[]string{"remove", "2"}, false, 0, []string{"remove the community at position 2 (read-only, from 192.0.2.0/24, active, name of 7 characters) on "}},
			"change":                 {[]string{"change", "2", "--allow-from", "192.0.2.7"}, false, 0, []string{"change the community at position 2 (read-only, from 192.0.2.0/24, active, name of 7 characters) (from 192.0.2.7) on "}},
			"remove another by then": {[]string{"remove", "2"}, true, 1, []string{"remove the community at position 2 (read-only", "is not the one from which this community was chosen", `look again with "gngsw snmp-access"`}},
			"change another by then": {[]string{"change", "2", "--allow-from", "192.0.2.7"}, true, 1, []string{"is not the one from which this community was chosen"}},
			"nothing there":          {[]string{"remove", "7"}, false, 1, []string{"no SNMP community at position 7"}},
		} {
			t.Run(string(backend)+"/"+name, func(t *testing.T) {
				vsw := startVirtualSwitch(t, key)
				vsw.State.LockState()
				for i, access := range []int{1, 1} {
					vsw.State.SNMPCommunities = append(vsw.State.SNMPCommunities,
						virtual.SNMPCommunitySim{Index: i + 2, Name: fmt.Sprintf("test-r%d", i), Address: "192.0.2.0", Mask: "255.255.255.0", Access: access, Status: 1})
				}
				vsw.State.UnlockState()
				sw, err := netgearswitch.New(m, fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), netgearswitch.WithCLIPassword("password"), netgearswitch.WithSNMPCommunity("public"),
					netgearswitch.WithSNMPWriteCommunityResolver(func() (*string, error) { return model.Ptr("public"), nil }), netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithBackend(backend))
				if backend == netgearswitch.BackendSSH {
					sw, err = netgearswitch.New(m, vsw.Host, netgearswitch.WithCLIPassword("password"), netgearswitch.WithSNMPCommunity("public"),
						netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithBackend(backend))
				}
				if err != nil {
					t.Fatal(err)
				}
				// Somebody else removes the community, and on the command line the next one of the
				// same access and address moves up to its place.
				input := &answerLater{answer: strings.NewReader("y\n"), first: func() {
					if tc.changes {
						vsw.State.LockState()
						defer vsw.State.UnlockState()
						vsw.State.SNMPCommunities = slices.Delete(vsw.State.SNMPCommunities, 1, 2)
						vsw.State.SNMPCommunities[1].Index = 2
					}
				}}
				var stdout, stderr bytes.Buffer
				code := Run(append([]string{"snmp-community"}, tc.args...), &App{Stdout: &stdout, Stderr: &stderr, Stdin: input, SwitchFactory: snmpSwitchFactory(sw)})
				all := stdout.String() + stderr.String()
				if code != tc.code || strings.Contains(all, "test-r") {
					t.Errorf("exit %d: %s", code, all)
				}
				for _, says := range tc.says {
					if !strings.Contains(all, says) {
						t.Errorf("no %q in %s", says, all)
					}
				}
				if moved := strings.Contains(all, "have moved up by one"); moved != (name == "remove" && backend == netgearswitch.BackendSSH) {
					t.Errorf("moved up: %v, %s", moved, all)
				}
				vsw.State.LockState()
				defer vsw.State.UnlockState()
				if n := len(vsw.State.SNMPCommunities); n != 3 && name != "remove" && !tc.changes || tc.changes && n != 2 {
					t.Errorf("%d communities", n)
				}
			})
		}
	}
}
