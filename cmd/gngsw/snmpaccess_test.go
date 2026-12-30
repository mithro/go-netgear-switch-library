package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/cmd/internal/resolve"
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
	if code != 0 || !strings.HasPrefix(out, "ok: added the community at position 3 (read-write, from any, active, name of 8 characters)\nwarning: ") || !strings.Contains(out, "not saved") || count() != 3 {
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
		{[]string{"remove", "1", "--yes"}, 4, "this connection itself uses it"},
		{[]string{"change", "1", "--access", "ro", "--yes", "--force"}, 4, "force does not help"},
		{[]string{"remove", "7", "--yes"}, 1, "no SNMP community at position 7"},
		{[]string{"remove", "test-ro", "--yes"}, 2, "its name goes in a file"},
		{[]string{"remove", "--yes"}, 2, "either the position"},
		{[]string{"remove", "1", "--name-file", file, "--yes"}, 2, "either the position"},
		{[]string{"change", "1", "--yes"}, 2, "--access, --allow-from or both"},
		{[]string{"change", "1", "--access", "all"}, 2, "unknown SNMP access"},
		{[]string{"change", "1", "--allow-from", "192.0.2.1/24"}, 2, "outside its mask"},
		{[]string{"add", "--name-file", file, "--access", "", "--allow-from", "any"}, 2, "must not be empty"},
		{[]string{"add", "--name-file", file, "--access", "ro"}, 2, "allow-from"},
		{nil, 2, "needs add, change or remove"},
	} {
		if code, _, errOut := run("", append([]string{"snmp-community"}, tc.args...)...); code != tc.code || !strings.Contains(errOut, tc.says) {
			t.Errorf("%q: exit %d, %s", tc.args, code, errOut)
		}
	}
	if code, _, errOut := run("test-new-0123456789\n", append(add, "--name-file", "-", "--yes")...); code != 1 || !strings.Contains(errOut, "this one has 19") {
		t.Errorf("a long name: exit %d, %s", code, errOut)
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
	if len(lines) != 7 || lines[1] != "on two lines\"" || !strings.HasSuffix(lines[3], ".1.2.6.2.1.2.1 = (left out)") || !strings.HasSuffix(lines[6], "INTEGER: 5") {
		t.Errorf("lines = %q", lines)
	}
	if len(record.Notes) != 1 || !strings.Contains(record.Notes[0], "left out 4 values") {
		t.Errorf("notes = %q", record.Notes)
	}
}
