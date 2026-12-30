package netgearswitch

// backend_cli_session_test.go: where the CLI login comes from, and what the
// shared CLI session does when it dies or is used from several goroutines.

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

// startEnablePasswordTelnet serves telnet logins whose "enable" asks for a
// password, and reports each password it was given: login, then enable.
func startEnablePasswordTelnet(t *testing.T) (port int, passwords <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	got := make(chan string, 2)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		r := bufio.NewReader(conn)
		ask := func(prompt string) string {
			_, _ = io.WriteString(conn, prompt)
			line, _ := r.ReadString('\n')
			return strings.TrimRight(line, "\r\n")
		}
		ask("User:")
		got <- ask("Password:")
		ask("\r\n(SW) >")
		got <- ask("Password:")
		ask("\r\n(SW) #")
		ask("\r\n(SW) #")
	}()
	return ln.Addr().(*net.TCPAddr).Port, got
}

func TestCLIPassword_DefaultsToHTTPPasswordForLoginAndEnable(t *testing.T) {
	m, err := model.GetModel("gsm7228ps")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NGSW_TEST_CLI_PASSWORD", "web-secret")
	spec := "${NGSW_TEST_CLI_PASSWORD}"
	for name, build := range map[string]func(...SwitchOption) (*Switch, error){
		"New": func(opts ...SwitchOption) (*Switch, error) {
			return New(m, "127.0.0.1", append(opts, WithHTTPPassword("web-secret"))...)
		},
		"FromConfig": func(opts ...SwitchOption) (*Switch, error) {
			return FromConfig(SwitchConfig{Model: m, Host: "127.0.0.1", HTTPPasswordSpec: &spec}, opts...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			port, passwords := startEnablePasswordTelnet(t)
			sw, err := build(WithTelnetPort(port))
			if err != nil {
				t.Fatal(err)
			}
			session, err := buildDefaultCLISession(context.Background(), sw, cliTransportTelnet)
			if err != nil {
				t.Fatalf("buildDefaultCLISession: %v", err)
			}
			defer func() { _ = session.Close() }()
			for _, step := range []string{"login", "enable"} {
				if got := <-passwords; got != "web-secret" {
					t.Errorf("%s password = %q, want the HTTP password", step, got)
				}
			}
		})
	}
}

func TestCLIPassword_ExplicitOptionWinsAndNoneIsACredentialError(t *testing.T) {
	sw := newCLISwitch(t, "gsm7252ps", WithCLIPassword("cli"), WithHTTPPassword("web"))
	if got, err := sw.cliPassword.resolve(); err != nil || got == nil || *got != "cli" {
		t.Errorf("CLI password with both set = %v, %v; want the CLI one", got, err)
	}
	_, err := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH)).GetPorts(context.Background())
	if !errors.Is(err, model.ErrCredential) {
		t.Errorf("GetPorts with no password: %v, want ErrCredential", err)
	}
}
