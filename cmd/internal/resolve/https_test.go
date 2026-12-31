package resolve

import (
	"errors"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
)

// The flag wins over the environment, and that over the inventory.
func TestHTTPSIsResolved(t *testing.T) {
	on, off := true, false
	asks := writeInventory(t, "[switches.a]\nmodel = \"gsm7252ps\"\nhost = \"192.0.2.1\"\nhttps.use = true\n")
	silent := writeInventory(t, "[switches.a]\nmodel = \"gsm7252ps\"\nhost = \"192.0.2.1\"\n")
	for _, tt := range []struct {
		name   string
		config string // empty for --host
		flag   *bool
		env    string
		want   bool
	}{
		{"nothing", "", nil, "", false},
		{"flag", "", &on, "", true},
		{"environment", "", nil, "Yes", true},
		{"flag over environment", "", &off, "true", false},
		{"inventory", asks, nil, "", true},
		{"environment over inventory", asks, nil, "0", false},
		{"flag over inventory", asks, &off, "", false},
		{"silent inventory", silent, nil, "", false},
		{"flag, silent inventory", silent, &on, "off", true},
	} {
		p := Params{Host: "192.0.2.1", Model: "gsm7252ps", HTTPS: tt.flag}
		if tt.config != "" {
			p = Params{Config: tt.config, Switch: "a", HTTPS: tt.flag}
		}
		sw, err := Resolve(p, WithEnv(mapEnv(map[string]string{"NGSW_HTTPS": tt.env})))
		if err != nil || sw.WebOverHTTPS() != tt.want {
			t.Errorf("%s: %v, want HTTPS %v", tt.name, err, tt.want)
		}
	}
	for _, p := range []Params{{Host: "192.0.2.1", Model: "gsm7252ps"}, {Config: asks, Switch: "a"}} {
		if _, err := Resolve(p, WithEnv(mapEnv(map[string]string{"NGSW_HTTPS": "ture"}))); !errors.Is(err, netgearswitch.ErrConfig) || !strings.Contains(err.Error(), "NGSW_HTTPS") {
			t.Errorf("a value that cannot be read: %v", err)
		}
	}
}
