package capabilities

import (
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestWhatCanSaveTheConfiguration(t *testing.T) {
	op, err := OperationByName("save_config")
	if err != nil {
		t.Fatal(err)
	}
	caps, err := Matrix(nil, []Operation{op})
	if err != nil {
		t.Fatal(err)
	}
	var supported []string
	for _, c := range caps {
		if c.Supported() {
			supported = append(supported, c.ModelKey+"/"+string(c.Backend))
			if byLog := strings.Contains(c.Caveat, "the switch's log shows it"); byLog != (c.Backend != model.BackendSNMP) {
				t.Errorf("%s/%s: %q", c.ModelKey, c.Backend, c.Caveat)
			}
		} else if c.Reason == "" {
			t.Errorf("%s/%s refuses without a reason", c.ModelKey, c.Backend)
		}
	}
	slices.Sort(supported)
	want := []string{"gsm7228ps/snmp", "gsm7228ps/telnet", "gsm7252ps/snmp", "gsm7252ps/ssh", "gsm7252ps/telnet",
		"m4300-16x/ssh", "m4300-16x/telnet", "m4300-24x/ssh", "m4300-24x/telnet"}
	if !slices.Equal(supported, want) {
		t.Errorf("supported on %v, want %v", supported, want)
	}
}
