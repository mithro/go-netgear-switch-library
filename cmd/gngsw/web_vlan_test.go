package main

import (
	"strconv"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/cmd/internal/safety"
)

func TestWrite_VlanOverTheWebUI(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	run := func(args ...string) (int, string) {
		argv := append([]string{"--host", vsw.Host + ":" + strconv.Itoa(vsw.HTTPPort), "--model", "gsm7252ps",
			"--backend", "http", "--http-password", "password", "vlan"}, args...)
		code, out, errOut := runCLI(append(argv, "-y"), "", nil)
		return code, out + errOut
	}
	if code, out := run("create", "4007", "web made"); code != safety.ExitOK || vsw.State.Vlans[4007] == nil || vsw.State.Vlans[4007].Name != "web made" {
		t.Errorf("create: exit code %d, %s", code, out)
	}
	if code, out := run("create", "4007", "again"); code == safety.ExitOK || !strings.Contains(out, "already exists") {
		t.Errorf("create twice: exit code %d, %s", code, out)
	}
	if code, out := run("delete", "4007"); code != safety.ExitOK || vsw.State.Vlans[4007] != nil {
		t.Errorf("delete: exit code %d, %s", code, out)
	}
}
