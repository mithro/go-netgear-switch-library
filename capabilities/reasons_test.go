package capabilities

import (
	"regexp"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

var (
	// pointer is the part of a reason that sends the reader to something else.
	pointer = regexp.MustCompile(`(?i)\b(?:use|create a VLAN over) ([^;.]*)`)
	target  = regexp.MustCompile(`SNMP|NSDP|HTTP|CLI|upload_certificate_scp`)
)

// A reason names another backend or operation only if that one works on the model.
func TestReasonsPointToWhatWorks(t *testing.T) {
	caps, err := Matrix(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	works := func(m *model.SwitchModel, name string, op Operation) bool {
		backends := map[string][]model.Backend{
			"SNMP": {model.BackendSNMP}, "NSDP": {model.BackendNSDP}, "HTTP": {model.BackendHTTP},
		}[name]
		if name == "upload_certificate_scp" {
			op = byName[name]
		}
		if backends == nil {
			backends = []model.Backend{model.BackendSSH, model.BackendTelnet}
		}
		for _, b := range backends {
			if For(m, b, op).Supported() {
				return true
			}
		}
		return false
	}
	checked := 0
	for _, c := range caps {
		m, err := model.GetModel(c.ModelKey)
		if err != nil {
			t.Fatal(err)
		}
		for _, to := range pointer.FindAllStringSubmatch(c.Reason, -1) {
			names := target.FindAllString(to[1], -1)
			if len(names) == 0 {
				t.Errorf("%s/%s/%s: this test does not know what %q points to", c.ModelKey, c.Backend, c.Operation.Name, to[0])
			}
			for _, name := range names {
				checked++
				if !works(m, name, c.Operation) {
					t.Errorf("%s/%s/%s points to %s, which does not do it: %s", c.ModelKey, c.Backend, c.Operation.Name, name, c.Reason)
				}
			}
		}
	}
	if checked < 10 {
		t.Errorf("only %d pointers found", checked)
	}
}

// Every PoE operation says of a model without PoE that it has none, over each backend.
func TestNoPoEIsTheReason(t *testing.T) {
	for _, m := range model.Models() {
		if m.PoEPortCount > 0 {
			continue
		}
		for name := range poeOps {
			for _, b := range m.Backends {
				if c := For(m, b, byName[name]); c.Supported() || !strings.Contains(c.Reason, "no PoE") {
					t.Errorf("%s/%s/%s: %s %q", m.Key, b, name, c.Support, c.Reason)
				}
			}
		}
	}
}

func TestReasonsDoNotRepeatTheVerdict(t *testing.T) {
	caps, err := Matrix(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range caps {
		if strings.Contains(c.Reason, model.ErrUnsupportedCapability.Error()) {
			t.Errorf("%s/%s/%s: %s", c.ModelKey, c.Backend, c.Operation.Name, c.Reason)
		}
	}
}

// Everything that a model registered from data sheets is said to do has a caveat,
// and so has saving the configuration.
func TestUntriedModelsAndSaveHaveACaveat(t *testing.T) {
	caps, err := Matrix(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range caps {
		m, err := model.GetModel(c.ModelKey)
		if err != nil {
			t.Fatal(err)
		}
		if c.Supported() && (!m.Verified || c.Operation.Name == "save_config") && c.Caveat == "" {
			t.Errorf("%s/%s/%s has no caveat", c.ModelKey, c.Backend, c.Operation.Name)
		}
	}
}

// No change of a port's speed, flow control or description over the web was tried on a
// real switch, but for Python's of the GS728TPP's description.
func TestPortSettingsOverTheWebAreUntried(t *testing.T) {
	seen := 0
	for _, m := range model.Models() {
		for _, name := range []string{"set_port_speed", "set_flow_control", "set_port_description"} {
			c := For(m, model.BackendHTTP, byName[name])
			if !c.Supported() || m.Key == "gs728tpp" && name == "set_port_description" {
				continue
			}
			seen++
			if !strings.Contains(c.Caveat, "never tried on a real switch") {
				t.Errorf("%s/%s: %q", m.Key, name, c.Caveat)
			}
			if says := strings.Contains(c.Caveat, "a port whose PoE priority is not low is refused"); says != (m.Key == "gs305ep") {
				t.Errorf("%s/%s says of the priority: %v", m.Key, name, says)
			}
		}
	}
	if seen < 15 {
		t.Errorf("only %d found", seen)
	}
}

// Nor was one over SNMP, where the table itself was never seen.
func TestPortSettingsOverSNMPAreUntried(t *testing.T) {
	for key, want := range map[string]Support{
		"gsm7252ps": SupportSupported, "gsm7228ps": SupportSupported, "m4300-24x": SupportSupported, "m4300-16x": SupportSupported,
		"gs728tpp": SupportUnsupported, "m7300": SupportUnverified, "xs748t": SupportUnverified,
	} {
		m, err := model.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"set_port_speed", "set_flow_control"} {
			c := For(m, model.BackendSNMP, byName[name])
			if c.Support != want || c.Supported() != strings.Contains(c.Caveat, snmp.PortSettingsCaveat) || c.Supported() == (c.Reason != "") {
				t.Errorf("%s/%s: %+v, want %s", key, name, c, want)
			}
		}
	}
}

// The reasons for the services say why NSDP is none of them, on the models that have it.
func TestServiceReasonsNameTheSettingForNSDP(t *testing.T) {
	for _, m := range model.Models() {
		for _, b := range m.Backends {
			for _, name := range []string{"get_services", "set_service"} {
				c := For(m, b, byName[name])
				if want := m.HasBackend(model.BackendNSDP); strings.Contains(c.Reason, "whether NSDP is on") != want {
					t.Errorf("%s/%s/%s: %q", m.Key, b, name, c.Reason)
				}
			}
		}
	}
}
