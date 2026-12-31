package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/virtual"
)

func TestSNMPAccessTools(t *testing.T) {
	vsw := startVirtualSwitch(t, "m4300-16x")
	vsw.State.LockState()
	vsw.State.SNMPCommunities = append(vsw.State.SNMPCommunities,
		virtual.SNMPCommunitySim{Index: 2, Name: "test-ro", Address: "0.0.0.0", Mask: "0.0.0.0", Access: 1, Status: 1})
	vsw.State.UnlockState()
	session := newTestSession(t, BuildServer(writeEnabledEnv(map[string]string{"NGSW_COMMUNITY": "public"})))
	call := func(tool string, args map[string]any) map[string]any {
		args["host"], args["model"] = fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "m4300-16x"
		res := callTool(t, session, tool, args)
		if text := textOf(t, res); strings.Contains(text, "test-ro") || strings.Contains(text, "public") {
			t.Errorf("%s shows a name: %s", tool, text)
		}
		return jsonObjectOf(t, res)
	}
	got := call("get_snmp_access", map[string]any{})
	list, _ := got["communities"].([]any)
	if len(list) != 2 || list[1].(map[string]any)["allow_from"] != "any" || len(got["warnings"].([]any)) != 1 {
		t.Fatalf("get_snmp_access = %v", got)
	}
	// Giving access away needs force.
	for says, args := range map[string]map[string]any{
		"would make it read-write": {"position": 2, "access": "read-write"},
		"unknown SNMP access":      {"position": 2, "access": "test-ro"},
		"IPv4 address":             {"position": 2, "allow_from": "test-ro"},
		"must be a number":         {"position": "test-ro"},
	} {
		args["host"], args["model"] = fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "m4300-16x"
		text := textOf(t, callTool(t, session, "change_snmp_community", args))
		if !strings.Contains(text, says) || strings.Contains(text, "test-ro") {
			t.Errorf("%v: %s, want %q", args, text, says)
		}
	}
	got = call("change_snmp_community", map[string]any{"position": 2, "allow_from": "192.0.2.0/24", "access": "read-write", "force": true})
	after, _ := got["after"].(map[string]any)
	if got["ok"] != true || got["op"] != "change_snmp_community" || after["access"] != "read-write" || after["allow_from"] != "192.0.2.0/24" {
		t.Errorf("change = %v", got)
	}
	// What the list had for it is checked, and no value of the client is repeated.
	for says, args := range map[string]map[string]any{
		"say what is at the position": {},
		"not what was expected":       {"expect_access": "read-only"},
		"Nothing was sent":            {"expect_access": "read-write", "expect_allow_from": "test-ro"},
		"look again with":             {"expect_access": "read-write", "expect_name_length": 8},
		`read-write or "not known"`:   {"expect_access": "rw"},
		"SNMP access to expect":       {"expect_access": "test-ro"},
		"cannot be empty":             {"expect_access": "", "expect_name_length": 7},
		"leave out":                   {"expect_allow_from": "", "expect_name_length": 7},
	} {
		args["position"] = 2
		if got = call("remove_snmp_community", args); got["ok"] != nil || !strings.Contains(fmt.Sprint(got["error"]), says) {
			t.Errorf("%v: %v, want %q", args, got, says)
		}
		if says == "say what is at the position" {
			continue // a change needs no expectation
		}
		args["access"] = "read-only"
		if got = call("change_snmp_community", args); got["ok"] != nil || !strings.Contains(fmt.Sprint(got["error"]), says) {
			t.Errorf("change %v: %v, want %q", args, got, says)
		}
	}
	if got = call("change_snmp_community", map[string]any{"position": 2, "access": "read-only", "expect_allow_from": "any"}); got["ok"] != nil || !strings.Contains(fmt.Sprint(got["error"]), "not what was expected") {
		t.Errorf("change = %v", got)
	}
	if got = call("remove_snmp_community", map[string]any{"position": 1, "expect_access": "read-write"}); got["ok"] != nil || !strings.Contains(fmt.Sprint(got["error"]), "this connection itself uses it") {
		t.Errorf("remove the own = %v", got)
	}
	if got = call("remove_snmp_community", map[string]any{"position": 2, "expect_access": "read-write", "expect_allow_from": "192.0.2.0/24", "expect_name_length": 7}); got["ok"] != true || got["after"] != nil || got["changed"] != true {
		t.Errorf("remove = %v", got)
	}
	if got = call("remove_snmp_community", map[string]any{"position": 1, "expect_access": "read-only", "backend": "http"}); got["unsupported"] != true {
		t.Errorf("over http = %v", got)
	}
}
