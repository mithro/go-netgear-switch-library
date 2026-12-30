package main

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// gatedSwitch relays SNMP to a virtual switch, but holds requests until open is
// closed. seen gets a value when the first one arrives.
func gatedSwitch(t *testing.T, target string) (addr string, seen <-chan struct{}, open chan struct{}) {
	t.Helper()
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	back, err := net.Dial("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	t.Cleanup(func() { close(stopped); _ = front.Close(); _ = back.Close() })
	first := make(chan struct{}, 1)
	open = make(chan struct{})
	go func() {
		buf := make([]byte, 65536)
		for {
			n, client, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			select {
			case first <- struct{}{}:
			default:
			}
			select {
			case <-open:
			case <-stopped:
				return
			}
			if _, err := back.Write(buf[:n]); err != nil {
				return
			}
			if n, err = back.Read(buf); err != nil {
				return
			}
			_, _ = front.WriteTo(buf[:n], client)
		}
	}()
	return front.LocalAddr().String(), first, open
}

// silentWebSwitch accepts a connection and never answers.
func silentWebSwitch(t *testing.T) (addr string, seen <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan struct{}, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		accepted <- struct{}{}
		_, _ = io.Copy(io.Discard, conn)
		_ = conn.Close()
	}()
	return ln.Addr().String(), accepted
}

// startServer runs the server over one transport until the returned function
// is called; done then gets what it returned.
func startServer(t *testing.T, transport string, writes *writeTracker) (client *mcp.ClientSession, stop func(), done <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ended := make(chan error, 1)
	env := writeEnabledEnv(nil)
	var end mcp.Transport
	if transport == transportStdio {
		serverEnd, clientEnd := mcp.NewInMemoryTransports()
		end = clientEnd
		go func() { ended <- serveStdio(ctx, serverEnd, writes, env, io.Discard) }()
	} else {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		end = &mcp.StreamableClientTransport{Endpoint: "http://" + ln.Addr().String() + httpPath}
		go func() { ended <- serveOn(ctx, ln, writes, env, io.Discard) }()
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(context.Background(), end, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session, cancel, ended
}

func waitFor[T any](t *testing.T, what string, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(20 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

func TestShutdownLetsAWriteEnd(t *testing.T) {
	for _, transport := range []string{transportStdio, transportHTTP} {
		for _, finishes := range []bool{true, false} {
			t.Run(transport+map[bool]string{true: "/finishes", false: "/is cancelled"}[finishes], func(t *testing.T) {
				vsw := startVirtualSwitch(t, "gsm7228ps")
				host, seen, open := gatedSwitch(t, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)))
				writes := newWriteTracker()
				tool, args := "set_hostname", map[string]any{"host": host, "model": "gsm7228ps", "community": "public", "name": "late"}
				if !finishes {
					writes.finish = 50 * time.Millisecond
					host, seen = silentWebSwitch(t)
					tool, args = "set_pvid", map[string]any{"host": host, "model": "gs110emx", "http_password": "x", "backend": "http", "port": 1, "vlan": 1}
				}
				session, stop, done := startServer(t, transport, writes)
				result := make(chan *mcp.CallToolResult, 1)
				go func() {
					res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
					if err != nil {
						t.Errorf("the write's result was lost: %v", err)
					}
					result <- res
				}()
				waitFor(t, "the write to start", seen)
				stop()
				if finishes {
					select {
					case err := <-done:
						t.Fatalf("the server stopped (%v) during a write", err)
					case <-time.After(100 * time.Millisecond):
					}
					if res := callTool(t, session, "set_hostname", args); !res.IsError || !strings.Contains(textOf(t, res), "shutting down") {
						t.Errorf("a write during shutdown gave %q, want a refusal", textOf(t, res))
					}
					close(open)
				}
				res := waitFor(t, "the write", result)
				if res == nil {
					return
				}
				if got := jsonObjectOf(t, res); (got["ok"] == true) != finishes {
					t.Errorf("result = %v, want ok %v", got, finishes)
				}
				if err := waitFor(t, "the server", done); err != nil && !errors.Is(err, context.Canceled) {
					t.Errorf("the server ended with %v", err)
				}
			})
		}
	}
}

func TestShutdownIsQuickWithNoWriteRunning(t *testing.T) {
	for _, transport := range []string{transportStdio, transportHTTP} {
		session, stop, done := startServer(t, transport, newWriteTracker())
		callTool(t, session, "list_switches", map[string]any{})
		start := time.Now()
		stop()
		_ = waitFor(t, "the server", done)
		if took := time.Since(start); took > 4*time.Second {
			t.Errorf("%s: stopping took %s", transport, took)
		}
	}
}

func TestShutdownGivesUpOnAStuckWrite(t *testing.T) {
	writes := newWriteTracker()
	writes.finish, writes.restore = time.Millisecond, time.Millisecond
	ctx, end, err := beginWrite(context.WithValue(context.Background(), trackerKey{}, writes))
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	var stderr strings.Builder
	if err := writes.drain(&stderr); err == nil || !strings.Contains(err.Error(), "check the switch") {
		t.Errorf("drain = %v, want an error", err)
	}
	if ctx.Err() == nil || !strings.Contains(stderr.String(), "finishing 1 write") {
		t.Errorf("cancelled: %v, stderr %q", ctx.Err(), stderr.String())
	}
}
