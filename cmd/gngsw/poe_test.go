package main

import (
	"strings"
	"testing"
)

func TestPoeBudgetCommand(t *testing.T) {
	for key, want := range map[string]string{
		"gsm7228ps": "1      on      -            128200        95          \n",
		"gs728tpp":  "1      on      384000       10000         95          \nUNCONFIRMED UNIT: ",
	} {
		sw := snmpSwitch(t, startVirtualSwitch(t, key), key)
		code, out, errOut := runCLI([]string{"poe-budget"}, "", snmpSwitchFactory(sw))
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("%s: exit %d, stdout %q, stderr %q; want %q", key, code, out, errOut, want)
		}
	}
	code, _, errOut := runCLI([]string{"--host", "192.0.2.1", "--model", "gs110emx", "poe-budget"}, "", nil)
	if code == 0 || !strings.Contains(errOut, "has no PoE") {
		t.Errorf("a model without PoE: exit %d, stderr %q", code, errOut)
	}
}
