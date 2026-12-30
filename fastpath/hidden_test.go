package fastpath

import (
	"fmt"
	"strings"
	"testing"
)

func TestConfigsHideThePassword(t *testing.T) {
	const secret = "do-not-show"
	shell := ShellDriverConfig{EnablePassword: secret}
	for _, value := range []any{
		SSHConfig{Host: "h", Password: secret}, TelnetConfig{Host: "h", Password: secret}, SerialConfig{Device: "d", Password: secret},
		&SSHConfig{Password: secret}, shell, NewShellDriver(nil, shell),
	} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			if got := fmt.Sprintf(format, value); strings.Contains(got, secret) || got == "" {
				t.Errorf("%T with %s: %s", value, format, got)
			}
		}
	}
	if got := fmt.Sprint(SSHConfig{Host: "h", Password: secret}); !strings.Contains(got, "Host:h") || !strings.Contains(got, "(hidden)") {
		t.Errorf("%s, want the rest shown", got)
	}
}
