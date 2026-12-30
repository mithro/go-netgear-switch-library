package netgearswitch

// backend_cli_session_test.go: where the CLI login comes from, and what the
// shared CLI session does when it dies or is used from several goroutines.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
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

// modeTrackingSession fails the test if two operations overlap, which it sees
// as a command arriving in the wrong mode or while another is running.
type modeTrackingSession struct {
	*virtual.CliFace
	t    *testing.T
	busy atomic.Int32
}

func (m *modeTrackingSession) Run(ctx context.Context, command string) (string, error) {
	if m.busy.Add(1) != 1 {
		m.t.Errorf("%q sent while another command was running", command)
	}
	defer m.busy.Add(-1)
	if strings.HasPrefix(command, "show ") && m.Mode() != "exec" {
		m.t.Errorf("%q sent in %s mode, inside another operation", command, m.Mode())
	}
	runtime.Gosched()
	return m.CliFace.Run(ctx, command)
}

func TestCLIOperations_AreQueued(t *testing.T) {
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	face, err := vsw.CliSession()
	if err != nil {
		t.Fatal(err)
	}
	sw := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH),
		WithCLIClient(&modeTrackingSession{CliFace: face.(*virtual.CliFace), t: t}))
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := sw.CreateVlan(ctx, 3000+i, fmt.Sprintf("queue%d", i), Write{}); err != nil {
				t.Errorf("CreateVlan: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if ports, err := sw.GetPorts(ctx); err != nil || len(ports) == 0 {
				t.Errorf("GetPorts = %d ports, %v", len(ports), err)
			}
		}()
	}
	wg.Wait()
}

func TestCLIOperations_WaitingEndsWithTheContext(t *testing.T) {
	sw := newCLISwitch(t, "gsm7252ps", WithBackend(model.BackendSSH), WithCLIClient(&recordingCLISession{}))
	sw.cliTurn <- struct{}{} // another operation is running
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := sw.GetPorts(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("GetPorts while waiting = %v, want DeadlineExceeded", err)
	}
}
