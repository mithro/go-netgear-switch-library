package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"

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
	go func() { done <- serveHTTP(ctx, BuildServer(mapEnv(nil)), ln) }()

	// Two clients at once is the point of this transport.
	for i := range 2 {
		client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
		session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: "http://" + ln.Addr().String() + httpPath}, nil)
		if err != nil {
			t.Fatalf("client %d: %v", i, err)
		}
		t.Cleanup(func() { _ = session.Close() })
		tools, err := session.ListTools(ctx, nil)
		if err != nil || len(tools.Tools) != 18 {
			t.Fatalf("client %d: %d tools, %v; want 18", i, len(tools.Tools), err)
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
