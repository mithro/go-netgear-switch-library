package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestParseOptions(t *testing.T) {
	env := map[string]string{transportEnvVar: transportHTTP, hostEnvVar: "::1", portEnvVar: "9000"}
	tests := []struct {
		name string
		args []string
		env  map[string]string
		want options
		bad  bool
	}{
		{name: "defaults", want: options{transportStdio, "127.0.0.1", 8000}},
		{name: "environment", env: env, want: options{transportHTTP, "::1", 9000}},
		{name: "flags win", args: []string{"--transport", "stdio", "--port", "1"}, env: env, want: options{transportStdio, "::1", 1}},
		{name: "bad transport", env: map[string]string{transportEnvVar: "sse"}, bad: true},
		{name: "bad port", env: map[string]string{portEnvVar: "http"}, bad: true},
		{name: "port out of range", args: []string{"--port", "65536"}, bad: true},
		{name: "stray argument", args: []string{"serve"}, bad: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseOptions(tt.args, mapEnv(tt.env), io.Discard)
			if (err != nil) != tt.bad || got != tt.want {
				t.Errorf("parseOptions = %+v, %v; want %+v, bad %v", got, err, tt.want, tt.bad)
			}
		})
	}
}

func TestServeHTTP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveHTTP(ctx, BuildServer(mapEnv(nil)), ln, time.Minute) }()

	// Two clients at once is the point of this transport.
	for i := range 2 {
		client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
		session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: "http://" + ln.Addr().String() + httpPath}, nil)
		if err != nil {
			t.Fatalf("client %d: %v", i, err)
		}
		t.Cleanup(func() { _ = session.Close() })
		tools, err := session.ListTools(ctx, nil)
		if err != nil || len(tools.Tools) != 26 {
			t.Fatalf("client %d: %d tools, %v; want 26", i, len(tools.Tools), err)
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("serveHTTP = %v after cancel, want nil", err)
	}
}

func TestGetEventLogTool(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7252ps")
	session := newTestSession(t, BuildServer(mapEnv(nil)))
	args := func(extra map[string]any) map[string]any {
		a := map[string]any{"host": fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "model": "gsm7252ps", "community": "public"}
		for k, v := range extra {
			a[k] = v
		}
		return a
	}
	for _, tt := range []struct {
		extra map[string]any
		want  int
	}{{nil, 50}, {map[string]any{"limit": 7}, 7}, {map[string]any{"port": 12, "limit": 2}, 2}} {
		got := jsonObjectOf(t, callTool(t, session, "get_event_log", args(tt.extra)))
		if events, _ := got["events"].([]any); len(events) != tt.want || got["total"] != float64(12137) {
			t.Errorf("%v: %d events, total %v; want %d and 12137", tt.extra, len(events), got["total"], tt.want)
		}
	}
	if got := jsonObjectOf(t, callTool(t, session, "get_event_log", args(map[string]any{"limit": 0}))); got["error"] == nil {
		t.Errorf("limit 0 = %v, want an error", got)
	}
	if got := jsonObjectOf(t, callTool(t, session, "get_event_log", args(map[string]any{"backend": "http"}))); got["unsupported"] != true {
		t.Errorf("backend http = %v, want unsupported", got)
	}
}

func TestServeHTTPRefusesForeignOrigin(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveHTTP(ctx, BuildServer(mapEnv(nil)), ln, time.Minute) }()
	t.Cleanup(func() { cancel(); <-done })

	const initialize = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`
	for _, tt := range []struct {
		header, value string
		want          int
	}{
		{"", "", http.StatusOK},
		{"Origin", "http://" + ln.Addr().String(), http.StatusOK},
		{"Origin", "http://evil.example", http.StatusForbidden},
		{"Sec-Fetch-Site", "cross-site", http.StatusForbidden},
		{"Host", "evil.example", http.StatusForbidden},
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ln.Addr().String()+httpPath, strings.NewReader(initialize))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if tt.header == "Host" {
			req.Host = tt.value
		} else if tt.header != "" {
			req.Header.Set(tt.header, tt.value)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tt.want {
			t.Errorf("%s: %s gave %d, want %d", tt.header, tt.value, resp.StatusCode, tt.want)
		}
	}
}

func TestExposure(t *testing.T) {
	if _, err := parseOptions([]string{"--transport", "streamable-http"}, mapEnv(map[string]string{hostEnvVar: ""}), io.Discard); err == nil {
		t.Error("an empty bind address was accepted")
	}
	for ip, exposed := range map[string]bool{"127.0.0.1": false, "::1": false, "0.0.0.0": true, "::": true, "192.0.2.1": true} {
		addr := &net.TCPAddr{IP: net.ParseIP(ip), Port: 8000}
		if got := exposureWarning(addr, false); (got != "") != exposed || strings.Contains(got, "CHANGE") {
			t.Errorf("%s: warning %q", ip, got)
		}
		if got := exposureWarning(addr, true); strings.Contains(got, "AND CHANGE") != exposed {
			t.Errorf("%s with writes: warning %q", ip, got)
		}
	}
}

// TestRun starts the server as main does, on a free port, and stops it.
func TestRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	stderr, w := io.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, options{transport: transportHTTP, host: "127.0.0.1"}, mapEnv(nil), w)
		_ = w.Close()
	}()
	line, err := bufio.NewReader(stderr).ReadString('\n')
	if err != nil || !strings.Contains(line, "serving on http://127.0.0.1:") {
		t.Errorf("startup line %q, %v", line, err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("run = %v", err)
	}

	// A server other machines can reach says so. It is stopped before it serves.
	stopped, stop := context.WithCancel(context.Background())
	stop()
	var out strings.Builder
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := serveOn(stopped, ln, newWriteTracker(), mapEnv(nil), &out); err != nil || !strings.Contains(out.String(), "WARNING") {
		t.Errorf("serving on every interface: %v, output %q", err, out.String())
	}
	if err := run(context.Background(), options{transport: transportHTTP, host: "not an address"}, mapEnv(nil), io.Discard); err == nil {
		t.Error("a bad bind address was accepted")
	}
}

func TestServeHTTPEndsIdleSessions(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveHTTP(ctx, BuildServer(mapEnv(nil)), ln, 50*time.Millisecond) }()
	t.Cleanup(func() { cancel(); <-done })

	post := func(session, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ln.Addr().String()+httpPath, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp
	}
	id := post("", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}`).Header.Get("Mcp-Session-Id")
	if id == "" {
		t.Fatal("no session was opened")
	}
	time.Sleep(500 * time.Millisecond)
	if got := post(id, `{"jsonrpc":"2.0","id":2,"method":"ping"}`).StatusCode; got != http.StatusNotFound {
		t.Errorf("an idle session answered %d, want 404", got)
	}
}
