package netgearswitch

import (
	"context"
	"time"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
)

// WaitForCLI makes sw wait only so long for an answer on the command line.
func WaitForCLI(sw *Switch, wait time.Duration) {
	sw.openCLISession = func(ctx context.Context, sw *Switch, kind cliTransportKind) (fastpath.Session, error) {
		password, err := sw.cliPassword.resolve()
		if err != nil {
			return nil, err
		}
		var config any
		switch backend := kind.backend(); backend {
		case model.BackendConsole:
			c := sw.consoleConfig(*password)
			c.Timeout = wait
			config = c
		case model.BackendTelnet:
			config = fastpath.TelnetConfig{Host: sw.host, Port: sw.telnetPort, Username: sw.cliUsername, Password: *password, Timeout: wait}
		default:
			config = fastpath.SSHConfig{Host: sw.host, Port: sw.sshPort, Username: sw.cliUsername, Password: *password, Timeout: wait}
		}
		transport, err := dialTransport(ctx, config)
		if err != nil {
			return nil, err
		}
		spec, err := fastpath.CLISpec(sw.model)
		if err != nil {
			return nil, err
		}
		driver := fastpath.NewShellDriver(transport, fastpath.ShellDriverConfig{EnableCmd: spec.EnableCmd, PagingOffCmd: spec.PagingOffCmd, EnablePassword: *password})
		if err := driver.Setup(ctx); err != nil {
			_ = transport.Close()
			return nil, err
		}
		return driver, nil
	}
}
