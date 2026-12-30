package fastpath

import (
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestTransportsRefuseAHostWithAPassword(t *testing.T) {
	const host = "admin:hunter2@192.0.2.1"
	_, sshErr := NewSSHTransport(SSHConfig{Host: host})
	_, telnetErr := NewTelnetTransport(TelnetConfig{Host: host})
	for name, err := range map[string]error{"SSH": sshErr, "telnet": telnetErr} {
		if !errors.Is(err, model.ErrConfig) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: err = %v, want ErrConfig without the password", name, err)
		}
	}
}
