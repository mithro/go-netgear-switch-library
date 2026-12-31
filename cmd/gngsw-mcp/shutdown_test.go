package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/internal/cli"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// gatedSwitch relays SNMP to a virtual switch, but holds requests until open is
// closed. seen gets a value when the first one arrives. With afterSet it first
// relays everything up to a SET and its answer, and seen reports that.
func gatedSwitch(t *testing.T, target string, afterSet bool) (addr string, seen <-chan struct{}, open chan struct{}) {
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
		held := !afterSet
		for {
			n, client, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			if held {
				select {
				case first <- struct{}{}:
				default:
				}
				select {
				case <-open:
				case <-stopped:
					return
				}
			}
			isSet := bytes.Contains(buf[:n], []byte("public\xa3")) // 0xa3 is the SetRequest PDU
			if _, err := back.Write(buf[:n]); err != nil {
				return
			}
			if n, err = back.Read(buf); err != nil {
				return
			}
			_, _ = front.WriteTo(buf[:n], client)
			if isSet && !held {
				held = true
				first <- struct{}{}
			}
		}
	}()
	return front.LocalAddr().String(), first, open
}

// gatedWebSwitch is gatedSwitch with afterSet for a web UI: it holds what follows
// the first POST, which on a GS728TPP is the first write.
func gatedWebSwitch(t *testing.T, target string) (addr string, posted <-chan struct{}, open chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan struct{})
	t.Cleanup(func() { close(stopped); _ = ln.Close() })
	done := make(chan struct{}, 1)
	open = make(chan struct{})
	go func() {
		// The client sends one request per connection, one after the other.
		for held, told := false, false; ; {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			if held && !told {
				told = true
				done <- struct{}{}
			}
			buf := make([]byte, 65536)
			n, _ := client.Read(buf)
			wait := held
			held = held || bytes.HasPrefix(buf[:n], []byte("POST "))
			go func() {
				defer func() { _ = client.Close() }()
				if wait {
					select {
					case <-open:
					case <-stopped:
						return
					}
				}
				back, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer func() { _ = back.Close() }()
				go func() {
					_, _ = back.Write(buf[:n])
					_, _ = io.Copy(back, client)
					_ = back.Close() // the client has gone, and the switch must not wait for it
				}()
				_, _ = io.Copy(client, back)
			}()
		}
	}()
	return ln.Addr().String(), done, open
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
				host, seen, open := gatedSwitch(t, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)), false)
				writes := newWriteTracker()
				tool, args := "set_hostname", map[string]any{"host": host, "model": "gsm7228ps", "community": "public", "name": "late"}
				if !finishes {
					writes.brief, writes.finish = 0, 50*time.Millisecond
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

// stoppedContext is that of a server that got a signal.
func stoppedContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// lateSignal is a signal that comes just as the time after a hang-up runs out: the
// context is done, but a select has not seen it yet. With a real one it would be
// chance which of the two a select takes.
type lateSignal struct{ context.Context }

func (lateSignal) Done() <-chan struct{} { return nil }

// A write that puts something back is cancelled while there is time for that. Any
// other goes on until nearly the end, and longer still if only its client is gone.
func TestTimeLeftForAWrite(t *testing.T) {
	limits := newWriteTracker()
	for what, longest := range map[string]time.Duration{
		"PoE":   limits.brief + limits.restore + limits.calls + answerTime,
		"other": limits.finish + limits.calls + answerTime,
	} {
		if longest >= 90*time.Second {
			t.Errorf("%s: the server can take %v to stop, and systemd waits 90 s", what, longest)
		}
	}
	if limits.finish < 60*time.Second || limits.hungUp < limits.finish {
		t.Errorf("a write gets %v, and %v without its client; one web page request alone may take 60 s", limits.finish, limits.hungUp)
	}

	const short, long = 50 * time.Millisecond, time.Hour
	for _, c := range []struct {
		op                    string
		signal                bool
		hungUp, brief, finish time.Duration
		cancelled             bool
		gone                  time.Duration // since the client hung up
	}{
		{"cycle_poe", true, long, short, long, true, 2 * long},
		{"clear_poe_fault", true, long, short, long, true, 0},
		{"upload_certificate_scp", true, long, short, long, true, 0},
		{"upload_ssh_host_key_scp", true, long, short, long, true, 0},
		{"create_vlan", true, long, short, long, false, 2 * long},
		{"create_vlan", true, long, 0, short, true, 0},
		{"cycle_poe", false, long, short, short, false, 0},
		{"create_vlan", false, long, short, short, false, 0},
		{"create_vlan", false, short, long, long, true, 0},
		{"create_vlan", false, long, long, long, true, 2 * long},
	} {
		writes := newWriteTracker()
		writes.hungUp, writes.brief, writes.finish = c.hungUp, c.brief, c.finish
		clientCtx, gone := context.WithCancel(context.WithValue(context.Background(), trackerKey{}, trackedCall{writes: writes}))
		writeCtx, end, err := beginWrite(clientCtx, c.op)
		if err != nil {
			t.Fatal(err)
		}
		gone()
		ctx := context.Background()
		if c.signal {
			ctx = stoppedContext()
			if c.gone > c.hungUp {
				ctx = lateSignal{ctx}
			}
		}
		drained := make(chan error, 1)
		go func() { drained <- writes.drain(ctx, io.Discard, time.Now().Add(-c.gone)) }()
		select {
		case <-writeCtx.Done():
			if !c.cancelled {
				t.Errorf("%+v: the write was cancelled", c)
			}
		case <-time.After(6 * short):
			if c.cancelled {
				t.Errorf("%+v: the write goes on", c)
			}
		}
		end()
		if err := waitFor(t, "drain", drained); err != nil {
			t.Error(err)
		}
	}
}

// A client on stdio closes its end while a write is running. The write goes on. It
// is cancelled once the time for that has passed, whatever else would be left to a
// server that got a signal, or soon after a signal.
func TestWriteAfterAHangUpOnStdio(t *testing.T) {
	for _, signalled := range []bool{true, false} {
		writes := newWriteTracker()
		writes.reads = 0
		if signalled {
			writes.brief, writes.finish = 0, 0
		} else {
			writes.hungUp = 500 * time.Millisecond
		}
		host, seen := silentWebSwitch(t)
		in, client := io.Pipe()
		out, answers := io.Pipe()
		go func() { _, _ = io.Copy(io.Discard, out) }()
		var stderr syncBuffer
		ctx, signal := context.WithCancel(context.Background())
		defer signal()
		done := make(chan error, 1)
		go func() {
			done <- serveStdio(ctx, &mcp.IOTransport{Reader: in, Writer: answers}, writes, writeEnabledEnv(nil), &stderr)
		}()
		if _, err := fmt.Fprintf(client, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"set_pvid","arguments":{"host":%q,"model":"gs110emx","http_password":"x","backend":"http","port":1,"vlan":1}}}
`, host); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the write to start", seen)
		_ = client.Close()
		time.Sleep(200 * time.Millisecond)
		if writes.runningNow() != 1 {
			t.Error("the write ended when the client hung up")
		}
		if !strings.Contains(stderr.String(), "finishing 1 write") {
			t.Errorf("the server did not notice the hang-up: stderr %q", stderr.String())
		}
		if signalled {
			signal()
		}
		waitForNoWrite(t, writes)
		_ = waitFor(t, "the server", done)
	}
}

// A signal also counts while the server waits for reads after a hang-up. Here serve
// goes on, as it does for a call that does not end.
func TestSignalWhileWaitingForReads(t *testing.T) {
	writes := newWriteTracker()
	writes.reads, writes.hungUp, writes.brief, writes.finish = time.Hour, time.Hour, 0, 0
	ctx, signal := context.WithCancel(context.Background())
	hungUp := make(chan struct{})
	close(hungUp)
	started, done := make(chan struct{}), make(chan error, 1)
	go func() {
		done <- writes.serve(ctx, io.Discard, hungUp, func(ctx context.Context) error {
			writeCtx, end, err := beginWrite(context.WithValue(ctx, trackerKey{}, trackedCall{writes: writes}), "set_pvid")
			if err != nil {
				return err
			}
			close(started)
			<-writeCtx.Done()
			end()
			<-ctx.Done()
			return nil
		})
	}()
	waitFor(t, "the write to start", started)
	time.Sleep(50 * time.Millisecond) // for serve to wait for reads
	signal()
	if err := waitFor(t, "the server", done); err != nil {
		t.Error(err)
	}
}

func TestShutdownGivesUpOnAStuckWrite(t *testing.T) {
	writes := newWriteTracker()
	writes.finish, writes.brief, writes.restore = time.Millisecond, time.Millisecond, time.Millisecond
	ctx, end, err := beginWrite(context.WithValue(context.Background(), trackerKey{}, trackedCall{writes: writes}), "set_pvid")
	if err != nil {
		t.Fatal(err)
	}
	defer end()
	var stderr strings.Builder
	if err := writes.drain(stoppedContext(), &stderr, time.Now()); err == nil || !strings.Contains(err.Error(), "check the switch") {
		t.Errorf("drain = %v, want an error", err)
	}
	waitFor(t, "the write to be cancelled", ctx.Done())
	waitFor(t, "a certificate copy to be told to hurry", cli.Hurry(ctx))
	if !strings.Contains(stderr.String(), "finishing 1 write") {
		t.Errorf("stderr %q", stderr.String())
	}
}

// silentWrite is a write that ends only when it is cancelled.
func silentWrite(host string) *mcp.CallToolParams {
	return &mcp.CallToolParams{Name: "set_pvid", Arguments: map[string]any{
		"host": host, "model": "gs110emx", "http_password": "x", "backend": "http", "port": 1, "vlan": 1}}
}

func (w *writeTracker) runningNow() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.running
}

// waitForNoWrite fails the test if a write still runs after a while.
func waitForNoWrite(t *testing.T, writes *writeTracker) {
	t.Helper()
	for range 500 {
		if writes.runningNow() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the write was not cancelled")
}

// A PoE cycle is cut short while the port is off: the port must get its power
// back, and the client the answer that says so.
func TestShutdownRestoresAnInterruptedPoECycle(t *testing.T) {
	for _, tt := range []struct {
		transport string
		web       bool
	}{{transportStdio, false}, {transportHTTP, false}, {transportStdio, true}, {transportHTTP, true}} {
		transport := fmt.Sprintf("%s, web UI %v", tt.transport, tt.web)
		var vsw *virtual.VirtualSwitch
		var off <-chan struct{}
		var open chan struct{}
		args := map[string]any{"port": 1}
		if tt.web {
			vsw = startVirtualSwitch(t, "gs728tpp")
			args["model"], args["http_password"], args["backend"] = "gs728tpp", "password", "http"
			args["host"], off, open = gatedWebSwitch(t, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.HTTPPort)))
		} else {
			vsw = startVirtualSwitch(t, "gsm7228ps")
			args["model"], args["community"] = "gsm7228ps", "public"
			args["host"], off, open = gatedSwitch(t, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)), true)
		}
		if !poeIsOn(t, vsw) {
			t.Fatal("PoE is off before the cycle")
		}
		writes := newWriteTracker()
		writes.brief = 10 * time.Millisecond
		session, stop, done := startServer(t, tt.transport, writes)
		result := make(chan string, 1)
		go func() {
			res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "cycle_poe", Arguments: args})
			if err != nil {
				result <- err.Error()
				return
			}
			result <- textOf(t, res)
		}()
		waitFor(t, "PoE to go off", off)
		if poeIsOn(t, vsw) {
			t.Fatal("PoE is still on, so this would test nothing")
		}
		stop()
		waitFor(t, "the write to be cancelled", writes.cancel)
		close(open)
		got := waitFor(t, "the result", result)
		for _, want := range []string{"PoE on port 1 is on, as before this call", "read the setting back"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: the result %q does not say %q", transport, got, want)
			}
		}
		_ = waitFor(t, "the server", done)
		if !poeIsOn(t, vsw) {
			t.Errorf("%s: the port was left without power", transport)
		}
	}
}

// directSwitch reaches vsw without a relay between.
func directSwitch(t *testing.T, vsw *virtual.VirtualSwitch) *netgearswitch.Switch {
	t.Helper()
	m, err := netgearswitch.GetModel("gsm7228ps")
	if err != nil {
		t.Fatal(err)
	}
	sw, err := netgearswitch.New(m, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)), netgearswitch.WithSNMPCommunity("public"))
	if err != nil {
		t.Fatal(err)
	}
	return sw
}

func poeIsOn(t *testing.T, vsw *virtual.VirtualSwitch) bool {
	t.Helper()
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	return vsw.State.Poe[1].Admin
}

func TestClientCancellationReachesAWriteAtOnce(t *testing.T) {
	for _, transport := range []string{transportStdio, transportHTTP} {
		host, seen := silentWebSwitch(t)
		writes := newWriteTracker()
		writes.hungUp = time.Hour
		session, _, _ := startServer(t, transport, writes)
		ctx, cancel := context.WithCancel(context.Background())
		ended := make(chan struct{})
		go func() { _, _ = session.CallTool(ctx, silentWrite(host)); close(ended) }()
		waitFor(t, "the write to start", seen)
		cancel()
		waitForNoWrite(t, writes)
		waitFor(t, "the call", ended)
	}
}

// Over HTTP a client ends its session with a DELETE. The SDK lets the requests
// that are running end first.
func TestWriteOutlivesItsHTTPSession(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7228ps")
	host, seen, open := gatedSwitch(t, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)), false)
	writes := newWriteTracker()
	session, _, _ := startServer(t, transportHTTP, writes)
	go func() { _, _ = session.CallTool(context.Background(), setHostnameLate(host)) }()
	waitFor(t, "the write to start", seen)
	go func() { _ = session.Close() }()
	time.Sleep(200 * time.Millisecond) // for the DELETE to arrive
	close(open)
	waitForNoWrite(t, writes)
	if got := hostnameOf(t, vsw); got != "late" {
		t.Errorf("hostname = %q; the end of the session cut the write short", got)
	}
}

func setHostnameLate(host string) *mcp.CallToolParams {
	return &mcp.CallToolParams{Name: "set_hostname",
		Arguments: map[string]any{"host": host, "model": "gsm7228ps", "community": "public", "name": "late"}}
}

func hostnameOf(t *testing.T, vsw *virtual.VirtualSwitch) string {
	t.Helper()
	sw := directSwitch(t, vsw)
	defer closeSwitch(sw)
	name, err := sw.GetHostname(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return name
}

// brokenOutput is a transport whose answers fail once broken is set, as those to
// a client that has died do.
type brokenOutput struct {
	mcp.Transport
	mcp.Connection
	broken *atomic.Bool
}

func (b brokenOutput) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := b.Transport.Connect(ctx)
	return brokenOutput{Connection: conn, broken: b.broken}, err
}

func (b brokenOutput) Write(ctx context.Context, msg jsonrpc.Message) error {
	if b.broken.Load() {
		return io.ErrClosedPipe
	}
	return b.Connection.Write(ctx, msg)
}

// When an answer cannot be sent, the SDK cancels every other call.
func TestWriteOutlivesABrokenConnection(t *testing.T) {
	for _, finishes := range []bool{true, false} {
		vsw := startVirtualSwitch(t, "gsm7228ps")
		writes := newWriteTracker()
		host, seen, open := gatedSwitch(t, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)), false)
		call := setHostnameLate(host)
		if !finishes {
			writes.hungUp = 10 * time.Millisecond
			host, seen = silentWebSwitch(t)
			call = silentWrite(host)
		}
		serverEnd, clientEnd := mcp.NewInMemoryTransports()
		var broken atomic.Bool
		done := make(chan error, 1)
		go func() {
			done <- serveStdio(context.Background(), brokenOutput{Transport: serverEnd, broken: &broken}, writes, writeEnabledEnv(nil), io.Discard)
		}()
		session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(context.Background(), clientEnd, nil)
		if err != nil {
			t.Fatal(err)
		}
		go func() { _, _ = session.CallTool(context.Background(), call) }()
		waitFor(t, "the write to start", seen)
		broken.Store(true)
		go func() { _, _ = session.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_switches"}) }()
		if finishes {
			time.Sleep(200 * time.Millisecond) // for that answer to fail
			close(open)
		}
		waitForNoWrite(t, writes)
		if got := hostnameOf(t, vsw); (got == "late") != finishes {
			t.Errorf("finishes %v: hostname = %q", finishes, got)
		}
		_ = waitFor(t, "the server", done)
	}
}

func TestDrainLeavesTimeForTheAnswer(t *testing.T) {
	writes := newWriteTracker()
	_, end, err := beginWrite(context.WithValue(context.Background(), trackerKey{}, trackedCall{writes: writes}), "set_pvid")
	if err != nil {
		t.Fatal(err)
	}
	var ended time.Time
	time.AfterFunc(20*time.Millisecond, func() { ended = time.Now(); end() })
	if err := writes.drain(stoppedContext(), io.Discard, time.Now()); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(ended); took < answerTime {
		t.Errorf("drain returned %s after the write, want at least %s", took, answerTime)
	}
}

func TestServeWaitsForWritesWhenTheTransportEnds(t *testing.T) {
	writes := newWriteTracker()
	broken := errors.New("listener closed")
	err := writes.serve(context.Background(), io.Discard, nil, func(ctx context.Context) error {
		_, end, err := beginWrite(context.WithValue(ctx, trackerKey{}, trackedCall{writes: writes}), "set_pvid")
		if err != nil {
			t.Error(err)
		}
		time.AfterFunc(50*time.Millisecond, end)
		return broken
	})
	if !errors.Is(err, broken) || writes.runningNow() != 0 {
		t.Errorf("serve = %v with %d writes running", err, writes.runningNow())
	}
}

func TestBeginWriteRefusesACancelledCall(t *testing.T) {
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), trackerKey{}, trackedCall{writes: newWriteTracker()}))
	cancel()
	if _, _, err := beginWrite(ctx, "set_pvid"); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "nothing was sent") {
		t.Errorf("beginWrite = %v", err)
	}
}

// Every write tool must go through beginWrite, or a shutdown would cut it off.
func TestEveryWriteToolIsTracked(t *testing.T) {
	ctx := context.Background()
	names := func(env EnvFunc) map[string]*mcp.Tool {
		clientEnd, serverEnd := mcp.NewInMemoryTransports()
		if _, err := BuildServer(env).Connect(ctx, serverEnd, nil); err != nil {
			t.Fatal(err)
		}
		session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, clientEnd, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = session.Close() }()
		list, err := session.ListTools(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		tools := map[string]*mcp.Tool{}
		for _, tool := range list.Tools {
			tools[tool.Name] = tool
		}
		return tools
	}
	reads, all := names(mapEnv(nil)), names(writeEnabledEnv(nil))
	if len(all) <= len(reads) {
		t.Fatal("no write tools found")
	}

	for name := range putsBack {
		if all[name] == nil || reads[name] != nil {
			t.Errorf("%s is not a write tool", name)
		}
	}

	writes := newWriteTracker()
	client, _, _ := startServer(t, transportStdio, writes)
	writes.mu.Lock()
	writes.stopping = true
	writes.mu.Unlock()
	for name, tool := range all {
		if reads[name] != nil {
			continue
		}
		var schema struct {
			Required   []string `json:"required"`
			Properties map[string]struct {
				Type any `json:"type"`
			} `json:"properties"`
		}
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		args := map[string]any{}
		for _, field := range schema.Required {
			switch schema.Properties[field].Type {
			case "integer", "number":
				args[field] = 1
			case "boolean":
				args[field] = true
			default:
				args[field] = "x"
			}
		}
		args["host"], args["model"] = "192.0.2.1", "gsm7252ps"
		for field, valid := range map[string]string{"rate": "auto", "speed": "auto", "mode": "tagged"} {
			if args[field] != nil {
				args[field] = valid
			}
		}
		res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		answer, err := json.Marshal(res.Content)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(answer), "shutting down") {
			t.Errorf("%s ran during a shutdown: %s", name, answer)
		}
	}
}

// syncBuffer is a log that is written and read at the same time.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// The switch never answers a read, and the client has hung up. The server must
// not wait for the read's own time limit.
func TestServerEndsWhenACallIsStuckAfterAHangUp(t *testing.T) {
	host, seen := silentWebSwitch(t)
	writes := newWriteTracker()
	writes.reads = 10 * time.Millisecond
	in, client := io.Pipe()
	out, answers := io.Pipe()
	go func() { _, _ = io.Copy(io.Discard, out) }()
	var stderr syncBuffer
	done := make(chan error, 1)
	go func() {
		done <- serveStdio(context.Background(), &mcp.IOTransport{Reader: in, Writer: answers}, writes, writeEnabledEnv(nil), &stderr)
	}()
	if _, err := fmt.Fprintf(client, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_pvids","arguments":{"host":%q,"model":"gs110emx","http_password":"x","backend":"http"}}}
`, host); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the read to start", seen)
	start := time.Now()
	_ = client.Close()
	_ = waitFor(t, "the server", done)
	if took := time.Since(start); took > 4*time.Second {
		t.Errorf("the server took %s to end", took)
	}
	if !strings.Contains(stderr.String(), "1 call(s) went unanswered") {
		t.Errorf("stderr = %q, want the number of dropped calls", stderr.String())
	}
}

func TestInterruptedSaveConfigSaysItWasRequested(t *testing.T) {
	vsw := startVirtualSwitch(t, "gsm7228ps")
	host, requested, open := gatedSwitch(t, net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.SnmpPort)), true)
	writes := newWriteTracker()
	writes.brief, writes.finish = 0, 10*time.Millisecond
	session, stop, done := startServer(t, transportStdio, writes)
	result := make(chan string, 1)
	go func() {
		res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "save_config",
			Arguments: map[string]any{"host": host, "model": "gsm7228ps", "community": "public"}})
		if err != nil {
			result <- err.Error()
			return
		}
		result <- textOf(t, res)
	}()
	waitFor(t, "the save to be requested", requested)
	stop()
	waitFor(t, "the write to be cancelled", writes.cancelIt)
	close(open)
	got := waitFor(t, "the result", result)
	if !strings.Contains(got, "the switch accepted the change, but it could not be read back: the status of the save") || strings.Contains(got, "setting back") {
		t.Errorf("result = %q, want SaveConfig's own words", got)
	}
	_ = waitFor(t, "the server", done)
}

// A cancellation of some other request long before the connection ends is not a
// reason to cancel the write at once.
func TestOldCancellationDoesNotShortenAWrite(t *testing.T) {
	for _, old := range []bool{true, false} {
		writes := newWriteTracker()
		writes.hungUp = time.Hour
		if old {
			writes.match = time.Millisecond
		}
		ctx, hangUp := context.WithCancel(context.WithValue(context.Background(), trackerKey{}, trackedCall{writes: writes}))
		writeCtx, end, err := beginWrite(ctx, "set_pvid")
		if err != nil {
			t.Fatal(err)
		}
		writes.clientCancelled(nil)
		time.Sleep(50 * time.Millisecond)
		hangUp()
		select {
		case <-writeCtx.Done():
			if old {
				t.Error("an old cancellation cancelled the write")
			}
		case <-time.After(200 * time.Millisecond):
			if !old {
				t.Error("a new cancellation did not cancel the write")
			}
		}
		end()
	}
}

// scriptedInput is a connection that reads the calls given and then ends.
type scriptedInput struct {
	mcp.Connection
	calls []jsonrpc.Message
}

func (s *scriptedInput) Read(context.Context) (jsonrpc.Message, error) {
	if len(s.calls) == 0 {
		return nil, io.EOF
	}
	msg := s.calls[0]
	s.calls = s.calls[1:]
	return msg, nil
}

func (s *scriptedInput) Write(context.Context, jsonrpc.Message) error { return nil }

func (s *scriptedInput) Connect(context.Context) (mcp.Connection, error) { return s, nil }

// An answer that could not be written leaves its call unanswered.
func TestUnansweredCallsIncludeAnswersThatCouldNotBeWritten(t *testing.T) {
	ctx := context.Background()
	input := &scriptedInput{}
	var ids []jsonrpc.ID
	for n := range 3 {
		id, err := jsonrpc.MakeID(float64(n))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		input.calls = append(input.calls, &jsonrpc.Request{ID: id, Method: "tools/call"})
	}
	var broken atomic.Bool
	var stderr strings.Builder
	conn, err := (&patientTransport{Transport: brokenOutput{Transport: input, broken: &broken}, stderr: &stderr, ctx: ctx, hungUp: make(chan struct{})}).Connect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for range ids {
		if _, err := conn.Read(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for n, id := range ids {
		broken.Store(n > 0)
		if err := conn.Write(ctx, &jsonrpc.Response{ID: id}); (err != nil) != (n > 0) {
			t.Fatalf("answer %d: %v", n, err)
		}
	}
	if _, err := conn.Read(ctx); !errors.Is(err, io.EOF) {
		t.Errorf("Read = %v, want the end of the input", err)
	}
	if !strings.Contains(stderr.String(), "2 call(s) went unanswered") {
		t.Errorf("stderr = %q, want 2 unanswered calls", stderr.String())
	}
}
