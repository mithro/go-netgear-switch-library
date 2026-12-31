//go:build unix

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const serverProcessEnv = "NGSW_TEST_MCP_SERVER"

// TestServerProcess is the real gngsw-mcp process, on stdio, that the tests
// below talk to.
func TestServerProcess(t *testing.T) {
	if os.Getenv(serverProcessEnv) == "" {
		t.Skip("run by the other tests in this file")
	}
	os.Args = []string{"gngsw-mcp"}
	main()
	os.Exit(0)
}

type serverProcess struct {
	*exec.Cmd
	stdin          io.WriteCloser
	stdout, stderr io.ReadCloser
}

// startServerProcess starts it and calls one tool.
func startServerProcess(t *testing.T, tool string, args map[string]any) serverProcess {
	t.Helper()
	p := serverProcess{Cmd: exec.Command(os.Args[0], "-test.run=^TestServerProcess$")}
	p.Env = append(os.Environ(), serverProcessEnv+"=1", writeEnvVar+"=1", "NGSW_WRITE_COMMUNITY=public")
	var err error
	if p.stdin, err = p.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if p.stdout, err = p.StdoutPipe(); err != nil {
		t.Fatal(err)
	}
	if p.stderr, err = p.StderrPipe(); err != nil {
		t.Fatal(err)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Process.Kill() })
	params, err := json.Marshal(map[string]any{"name": tool, "arguments": args})
	if err != nil {
		t.Fatal(err)
	}
	_, err = fmt.Fprintf(p.stdin, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":%s}
`, params)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestStdinInPiecesAndLarge(t *testing.T) {
	p := startServerProcess(t, "get_support", map[string]any{"model": "gsm7252ps"})
	lines := bufio.NewReader(p.stdout)
	answer := func(id int) {
		t.Helper()
		line, err := lines.ReadString('\n')
		if err != nil || !strings.Contains(line, fmt.Sprintf(`"id":%d,"result"`, id)) {
			t.Fatalf("answer %d is %.200s (%v)", id, line, err)
		}
	}
	send := func(text string) {
		t.Helper()
		if _, err := io.WriteString(p.stdin, text); err != nil {
			t.Fatal(err)
		}
	}
	answer(1)
	answer(2)

	send(`{"jsonrpc":"2.0","id":3,`)
	time.Sleep(300 * time.Millisecond)
	send(`"method":"ping"}` + "\n")
	answer(3)

	// Many times what a pipe holds.
	send(`{"jsonrpc":"2.0","id":4,"method":"ping","params":{"_meta":{"x":"` + strings.Repeat("x", 4<<20) + `"}}}` + "\n")
	answer(4)

	_ = p.stdin.Close()
	if rest, err := io.ReadAll(lines); err != nil || len(rest) > 0 {
		t.Errorf("after the end of the input came %.200s (%v)", rest, err)
	}
	if err := p.Wait(); err != nil {
		t.Errorf("at the end of the input the server ended with %v", err)
	}
}

func TestSignalDuringAWriteLetsItAnswer(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7228ps")
	host, seen, open := gatedSwitch(t, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)), false)
	p := startServerProcess(t, "set_hostname", map[string]any{"host": host, "model": "gsm7228ps", "community": "public", "name": "late"})
	waitFor(t, "the write to start", seen)
	if err := p.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	for lines := bufio.NewScanner(p.stderr); lines.Scan(); {
		if strings.Contains(lines.Text(), "a second signal stops at once") {
			break
		}
	}
	close(open)
	out, err := io.ReadAll(p.stdout)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"id":2`) || !strings.Contains(string(out), `\"ok\": true`) {
		t.Errorf("stdout = %s, want the result of the write", out)
	}
	if err := p.Wait(); err != nil {
		t.Errorf("the server ended with %v", err)
	}
}

// A client closes the server's stdin first, and then reads until the end.
func TestStdioClientHangsUpBeforeTheAnswer(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7228ps")
	host, seen, open := gatedSwitch(t, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)), false)
	p := startServerProcess(t, "set_hostname", map[string]any{"host": host, "model": "gsm7228ps", "community": "public", "name": "late"})
	_ = p.stdin.Close() // at once, perhaps before the call has begun
	waitFor(t, "the write to start", seen)
	time.Sleep(100 * time.Millisecond)
	close(open)
	out, err := io.ReadAll(p.stdout)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), `"id":2`) || !strings.Contains(string(out), `\"ok\": true`) {
		t.Errorf("stdout = %s, want the result of the call", out)
	}
	if err := p.Wait(); err != nil {
		t.Errorf("the server ended with %v", err)
	}
}

func TestSecondSignalKillsTheServer(t *testing.T) {
	host, seen := silentWebSwitch(t)
	params := silentWrite(host)
	p := startServerProcess(t, params.Name, params.Arguments.(map[string]any))
	waitFor(t, "the write to start", seen)
	start := time.Now()
	if err := p.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	for lines := bufio.NewScanner(p.stderr); lines.Scan(); {
		if strings.Contains(lines.Text(), "a second signal stops at once") {
			if err := p.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = p.Wait()
	status := p.ProcessState.Sys().(syscall.WaitStatus)
	if !status.Signaled() || status.Signal() != syscall.SIGTERM || time.Since(start) > 4*time.Second {
		t.Errorf("%v after %s, want SIGTERM to kill it at once", p.ProcessState, time.Since(start))
	}
}

// The client dies during a PoE cycle, which breaks stdout and stderr too, and
// the service manager then stops the server.
func TestServerRestoresPoEWithItsClientGone(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7228ps")
	host, off, open := gatedSwitch(t, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)), true)
	p := startServerProcess(t, "cycle_poe", map[string]any{"host": host, "model": "gsm7228ps", "community": "public", "port": 1})
	waitFor(t, "PoE to go off", off)
	_, _, _ = p.stdin.Close(), p.stdout.Close(), p.stderr.Close()
	if err := p.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // for the message that must not kill it
	if poeIsOn(t, vsw) {
		t.Fatal("PoE is already on, so this would test nothing")
	}
	close(open)
	_ = p.Wait()
	if !poeIsOn(t, vsw) {
		t.Errorf("the port was left without power (%v)", p.ProcessState)
	}
}
