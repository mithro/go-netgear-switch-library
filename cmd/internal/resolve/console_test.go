package resolve

import (
	"errors"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestConsoleSpeed(t *testing.T) {
	const flag, env, inventory = "/dev/flag", "/dev/env", "/dev/inventory"
	for name, tt := range map[string]struct {
		p            Params
		env, envBaud string
		device       string
		baud         int
		wantDevice   string
		wantBaud     int
		wantErr      bool
	}{
		"nothing":                 {},
		"flag":                    {p: Params{Console: flag, ConsoleBaud: 9600}, wantDevice: flag, wantBaud: 9600},
		"flag, not that speed":    {p: Params{Console: flag}, device: inventory, baud: 9600, wantDevice: flag},
		"flag, environment speed": {p: Params{Console: flag}, envBaud: "9600", wantDevice: flag, wantBaud: 9600},
		"environment":             {env: env, envBaud: "9600", wantDevice: env, wantBaud: 9600},
		"inventory":               {device: inventory, baud: 9600, wantDevice: inventory, wantBaud: 9600},
		"speed of the flag":       {p: Params{ConsoleBaud: 19200}, device: inventory, baud: 9600, wantDevice: inventory, wantBaud: 19200},
		"stray speed":             {envBaud: "19200", device: inventory, baud: 9600, wantDevice: inventory, wantBaud: 9600},
		"no speed":                {env: env, envBaud: "fast", wantErr: true},
		"negative speed":          {env: env, envBaud: "-1", wantErr: true},
		"two places":              {env: env, device: inventory, wantErr: true},
		"two places and a flag":   {p: Params{Console: flag}, env: env, device: inventory, wantDevice: flag},
	} {
		lookup := func(key string) (string, bool) {
			value := map[string]string{"NGSW_CONSOLE": tt.env, "NGSW_CONSOLE_BAUD": tt.envBaud}[key]
			return value, value != ""
		}
		device, baud, err := console(tt.p, lookup, tt.device, tt.baud)
		if errors.Is(err, model.ErrConfig) != tt.wantErr || device != tt.wantDevice || baud != tt.wantBaud {
			t.Errorf("%s: %q at %d, %v", name, device, baud, err)
		}
	}
}
