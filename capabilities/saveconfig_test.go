package capabilities

import (
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestSaveConfigIsSupportedOverSNMPOnTwoModelsOnly(t *testing.T) {
	op, err := OperationByName("save_config")
	if err != nil {
		t.Fatal(err)
	}
	caps, err := Matrix(nil, []Operation{op})
	if err != nil {
		t.Fatal(err)
	}
	supported := map[string]bool{}
	for _, c := range caps {
		if c.Supported() {
			supported[c.ModelKey+"/"+string(c.Backend)] = true
		} else if c.Reason == "" {
			t.Errorf("%s/%s refuses without a reason", c.ModelKey, c.Backend)
		}
	}
	if len(supported) != 2 || !supported["gsm7252ps/snmp"] || !supported["gsm7228ps/snmp"] {
		t.Errorf("supported on %v, want gsm7252ps/snmp and gsm7228ps/snmp", supported)
	}

	c, err := ForKey("gsm7252ps", model.BackendSSH, "save_config")
	if err != nil {
		t.Fatal(err)
	}
	if c.Supported() || !strings.Contains(c.Reason, "only over snmp") {
		t.Errorf("gsm7252ps over ssh: %s %q", c.Support, c.Reason)
	}
}
