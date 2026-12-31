package netgearswitch

import (
	"fmt"
	"strconv"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/internal/hostport"
	"github.com/mithro/go-netgear-switch-library/model"
)

// WithSSHPort sets the TCP port for SSH. The default, also for 0, is 22. If the host given
// to [New] has another port, SSH is refused without this option: that port is for SNMP and
// the web UI, and behind a port forwarding port 22 can be another machine, which would get
// the password.
func WithSSHPort(port int) SwitchOption {
	return func(sw *Switch) { sw.sshPort = port }
}

// WithTelnetPort is [WithSSHPort] for telnet. The default depends on the model: 60000 on the
// S3300, 23 elsewhere.
func WithTelnetPort(port int) SwitchOption {
	return func(sw *Switch) { sw.telnetPort = port }
}

// checkCLIPorts refuses ports given for SSH and telnet that are none. 0 is the default.
func checkCLIPorts(ssh, telnet int) error {
	for _, given := range []struct {
		what string
		port int
	}{{"SSH", ssh}, {"telnet", telnet}} {
		if given.port == 0 {
			continue
		}
		if err := hostport.CheckPort(strconv.Itoa(given.port)); err != nil {
			return fmt.Errorf("the port for %s: %w", given.what, err)
		}
	}
	return nil
}

// cliPort is the TCP port for SSH or telnet, or the error that says why it is not known.
func (s *Switch) cliPort(backend model.Backend) (int, error) {
	given, usual, name, inventory, option := s.sshPort, 22, "SSH", "ssh", "WithSSHPort"
	if backend == model.BackendTelnet {
		spec, err := fastpath.CLISpec(s.model)
		if err != nil {
			return 0, err
		}
		given, usual, name, inventory, option = s.telnetPort, spec.TelnetPort, "telnet", "telnet", "WithTelnetPort"
	}
	if given != 0 {
		return given, nil
	}
	if _, port := splitHost(s.host); port != "" && port != strconv.Itoa(usual) {
		return 0, fmt.Errorf("the port %s in the host %q is for SNMP and the web UI, and port %d there, the usual one for %s, may be another machine, so nothing was sent. "+
			"Say which port %s has, with --%s-port, %s.port in the inventory or %s, or leave the port out of the host: %w",
			port, s.host, usual, name, name, inventory, inventory, option, model.ErrConfig)
	}
	return usual, nil
}

// resolve is resolveBackend for this Switch. It also refuses SSH and telnet if their port is
// not known, before anything is asked or sent.
func (s *Switch) resolve(requested *model.Backend) (model.Backend, error) {
	chosen, err := resolveBackend(s.model, requested, backendPreference)
	if err != nil || s.cliClient != nil || chosen != model.BackendSSH && chosen != model.BackendTelnet {
		return chosen, err
	}
	if _, port := splitHost(s.host); port == "" {
		return chosen, nil
	}
	if _, err := s.cliPort(chosen); err != nil {
		return "", err
	}
	return chosen, nil
}
