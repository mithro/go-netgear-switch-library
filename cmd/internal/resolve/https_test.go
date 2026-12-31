package resolve

import (
	"errors"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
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

// The variable is for all switches. If one cannot do what it says, only its web UI is
// refused, before anything is sent, and the error names the variable.
func TestHTTPSVariableRefusesOnlyTheWebUI(t *testing.T) {
	const pin = "https.certificate_sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n"
	overWeb := netgearswitch.WithReadBackend(netgearswitch.BackendHTTP)
	for _, tt := range []struct{ key, value, lines string }{
		{"gs110emx", "true", ""}, {"gs728tpp", "true", ""}, {"m4300-16x", "false", ""}, {"m4300-16x", "false", pin},
		{"gsm7252ps", "false", "https.use = true\n" + pin},
	} {
		vsw := startfake.Start(t, tt.key)
		path := writeInventory(t, "[switches.a]\nmodel = \""+tt.key+"\"\nhost = \"127.0.0.1\"\nhttp.password = \"password\"\nsnmp.community = \"public\"\n"+tt.lines)
		env := WithEnv(mapEnv(map[string]string{"NGSW_HTTPS": tt.value}))
		all := []Params{{Config: path, Switch: "a"}}
		if tt.lines == "" {
			all = append(all, Params{Host: vsw.Host, Model: tt.key, HTTPPassword: "password", Community: "public"})
		}
		for _, p := range all {
			sw, err := Resolve(p, env)
			if err != nil {
				t.Errorf("%s: %v", tt.key, err)
				continue
			}
			if _, err := sw.GetPorts(t.Context(), overWeb); !errors.Is(err, netgearswitch.ErrConfig) || !strings.Contains(err.Error(), "NGSW_HTTPS is "+tt.value) {
				t.Errorf("%s: the web UI: %v", tt.key, err)
			}
			if got := vsw.Received(); got.WebRequests != 0 {
				t.Errorf("%s: %+v", tt.key, got)
			}
		}
		p := Params{Host: vsw.Host, Model: tt.key, HTTPSCertificateSHA256: []string{"00"}}
		if _, err := Resolve(p, env); err == nil || !strings.Contains(err.Error(), "NGSW_HTTPS is "+tt.value) {
			t.Errorf("%s: with a pin as a flag: %v", tt.key, err)
		}
	}
	// The flag is for this one switch, so it is refused at once.
	on := true
	if _, err := Resolve(Params{Host: "192.0.2.1", Model: "gs110emx", HTTPS: &on}); !errors.Is(err, netgearswitch.ErrConfig) || strings.Contains(err.Error(), "NGSW_HTTPS") {
		t.Errorf("the flag: %v", err)
	}
}

// SSH takes its password from the web UI's unless told otherwise, and still works.
func TestRefusedWebUILeavesSSH(t *testing.T) {
	vsw := startfake.Start(t, "m4300-16x")
	m, err := netgearswitch.GetModel("m4300-16x")
	if err != nil {
		t.Fatal(err)
	}
	why := errors.New("the reason")
	opts := refuseWeb(why, httpPasswordResolver("password", nil))
	sw, err := netgearswitch.New(m, vsw.Host, append(opts, netgearswitch.WithSSHPort(vsw.SSHPort))...)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sw.Close() }()
	if _, err := sw.GetPorts(t.Context(), netgearswitch.WithReadBackend(netgearswitch.BackendSSH)); err != nil {
		t.Errorf("SSH: %v", err)
	}
	if _, err := sw.GetPorts(t.Context(), netgearswitch.WithReadBackend(netgearswitch.BackendHTTP)); !errors.Is(err, why) {
		t.Errorf("the web UI: %v", err)
	}
}
