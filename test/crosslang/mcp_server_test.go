//go:build crosslang

package crosslang

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// mcpServer is a running MCP server of either language, for one call at a time.
type mcpServer struct {
	*mcp.ClientSession
	cmd *exec.Cmd
	// stderr is the file that gets it. It can be shown: the server knows no
	// secrets but the fakes'.
	stderr string
	// start starts the server, for the first time or after stuck has ended it.
	start func(t *testing.T)
}

// startMCPServer starts program with env as its whole environment. It runs until
// t ends.
func startMCPServer(t *testing.T, program string, env []string) *mcpServer {
	t.Helper()
	s := &mcpServer{stderr: filepath.Join(t.TempDir(), "stderr")}
	s.start = func(now *testing.T) {
		now.Helper()
		// Python ends with a core dump after SIGABRT. The server inherits this limit.
		if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
			now.Fatal(err)
		}
		stderr, err := os.Create(s.stderr)
		if err != nil {
			now.Fatal(err)
		}
		defer func() { _ = stderr.Close() }() // the server has its own copy
		s.cmd = exec.Command(program)
		// With these, SIGABRT makes both languages write what every thread is doing.
		s.cmd.Env = append(env[:len(env):len(env)], "GOTRACEBACK=all", "PYTHONFAULTHANDLER=1")
		s.cmd.Stderr = stderr
		client := mcp.NewClient(&mcp.Implementation{Name: "crosslang", Version: "0"}, nil)
		ctx, cancel := context.WithTimeout(context.Background(), suiteTimeout)
		defer cancel()
		session, err := client.Connect(ctx, &mcp.CommandTransport{Command: s.cmd}, nil)
		if err != nil {
			now.Fatalf("starting %s: %v", program, err)
		}
		t.Cleanup(func() { _ = session.Close() })
		s.ClientSession = session
	}
	s.start(t)
	return s
}

// call calls a tool. If there is no answer within limit, the error wraps
// context.DeadlineExceeded, stacks says what the server was doing, and the server
// is a new one for the calls that follow.
func (s *mcpServer) call(t *testing.T, limit time.Duration, tool string, args map[string]any) (res *mcp.CallToolResult, stacks string, err error) {
	t.Helper()
	// A context with a deadline would not do: the end of it also cancels the call
	// in the server, before anyone can see what that was stuck in.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		res, err = s.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
	}()
	select {
	case <-done:
		return res, "", err
	case <-time.After(limit):
	}
	stacks = s.stuck(t, done)
	cancel()
	<-done
	s.start(t)
	return nil, stacks, fmt.Errorf("no answer within %v: %w", limit, context.DeadlineExceeded)
}

// stuck ends the server and returns what it then writes about its threads. done
// is closed when the call that is running ends, as it does when the server has.
func (s *mcpServer) stuck(t *testing.T, done <-chan struct{}) string {
	t.Helper()
	before, err := os.Stat(s.stderr)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.cmd.Process.Signal(syscall.SIGABRT); err != nil {
		return "not known: " + err.Error()
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = s.cmd.Process.Kill()
	}
	raw, err := os.ReadFile(s.stderr)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(raw)) == before.Size() {
		return "not known: it wrote nothing"
	}
	return shortened(string(raw[before.Size():]))
}

// lastWords is the end of what a server that died has written.
func (s *mcpServer) lastWords(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(s.stderr)
	if err != nil {
		t.Fatal(err)
	}
	return shortened(string(raw))
}

// shortened leaves out the middle of a long text. The call can be anywhere among Go's
// goroutines, but is most likely at an end.
func shortened(text string) string {
	const each = 32 << 10
	cut := len(text) - 2*each
	if cut <= 0 {
		return text
	}
	return fmt.Sprintf("%s\n... (%d bytes not shown) ...\n%s", text[:each], cut, text[each+cut:])
}

func TestShortened(t *testing.T) {
	half := strings.Repeat("x", 32<<10)
	if got := shortened(half + half); got != half+half {
		t.Error("64 KiB are cut")
	}
	if got := shortened("first" + half + half + "last"); !strings.HasPrefix(got, "first") || !strings.HasSuffix(got, "last") || !strings.Contains(got, "(9 bytes not shown)") {
		t.Errorf("%d bytes, not both ends and the number", len(got))
	}
}

// TestMCPStall has each server wait for a switch that never answers, for longer
// than the test does.
func TestMCPStall(t *testing.T) {
	servers := startMCPServers(t, false)
	for name, server := range map[string]*mcpServer{"Go": servers.goServer, "Python": servers.pythonServer} {
		t.Run(name, func(t *testing.T) {
			nsdpTurn.Lock()
			defer nsdpTurn.Unlock()
			host, _ := nextHost()
			_, stacks, err := server.call(t, time.Second, "get_ports", map[string]any{
				"host": host, "model": "gs105pe", "backend": "nsdp", "http_password": fakePassword, "community": fakeCommunity,
			})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("got %v, want a missed deadline", err)
			}
			if !strings.Contains(stacks, map[string]string{"Go": "UDPClient", "Python": "nsdp_udp.py"}[name]) {
				t.Errorf("no NSDP request in what the server was doing:\n%s", stacks)
			}
			for _, secret := range []string{fakePassword, fakeCommunity} {
				if strings.Contains(stacks, secret) {
					t.Errorf("it shows %q", secret)
				}
			}
			if len(listTools(t, server)) == 0 {
				t.Error("the new server has no tools")
			}
		})
	}
}
