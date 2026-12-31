package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The environment tier of the transport options exists for service managers: a
// systemd unit sets NGSW_MCP_TRANSPORT once and its ExecStart stays bare.
const (
	transportEnvVar = "NGSW_MCP_TRANSPORT"
	hostEnvVar      = "NGSW_MCP_HOST"
	portEnvVar      = "NGSW_MCP_PORT"

	transportStdio = "stdio"
	transportHTTP  = "streamable-http"
	// httpPath is where the Python SDK serves streamable HTTP too.
	httpPath = "/mcp"
	// sessionIdle ends the session of a client that has sent nothing for this
	// long, whether it went away or is only quiet. A quiet one must start again.
	sessionIdle = time.Hour
)

type options struct {
	transport string
	host      string
	port      int
}

// parseOptions resolves each option as flag, then $NGSW_MCP_*, then default,
// mirroring server.py's _parse_args. A bad environment value is refused here,
// not when the port is bound.
func parseOptions(args []string, env EnvFunc, stderr io.Writer) (options, error) {
	get := func(name, fallback string) string {
		if v, ok := env(name); ok {
			return v
		}
		return fallback
	}
	fs := flag.NewFlagSet("gngsw-mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	transport := fs.String("transport", get(transportEnvVar, transportStdio),
		"MCP transport, stdio or streamable-http (default $"+transportEnvVar+", else stdio)")
	host := fs.String("host", get(hostEnvVar, "127.0.0.1"),
		"bind address for streamable-http (default $"+hostEnvVar+", else 127.0.0.1)")
	port := fs.String("port", get(portEnvVar, "8000"),
		"TCP port for streamable-http (default $"+portEnvVar+", else 8000)")
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() > 0 {
		return options{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if *transport != transportStdio && *transport != transportHTTP {
		return options{}, fmt.Errorf("invalid transport %q (choose from %s, %s)", *transport, transportStdio, transportHTTP)
	}
	n, err := strconv.ParseUint(*port, 10, 16)
	if err != nil {
		return options{}, fmt.Errorf("invalid port %q", *port)
	}
	if *transport == transportHTTP && *host == "" {
		// An empty address would mean every interface.
		return options{}, errors.New("the bind address is empty; name one, such as 127.0.0.1")
	}
	return options{transport: *transport, host: *host, port: int(n)}, nil
}

// serveHTTP serves server over streamable HTTP on ln until ctx is done, ending
// sessions that have been silent for idle.
func serveHTTP(ctx context.Context, server *mcp.Server, ln net.Listener, idle time.Duration) error {
	mux := http.NewServeMux()
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{SessionTimeout: idle})
	// This refuses a foreign Origin. On loopback the SDK refuses a foreign Host
	// too, and together they keep web pages out. On any other address a page can
	// still get in by DNS rebinding.
	mux.Handle(httpPath, http.NewCrossOriginProtection().Handler(handler))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	// Clients hold event streams open, so a graceful shutdown can only wait so
	// long before the remaining connections are closed.
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		return srv.Close()
	}
	return nil
}

// exposureWarning says what anyone who can reach addr can do, or "" if only
// this machine can. The server has no authentication.
func exposureWarning(addr net.Addr, writes bool) string {
	if tcp, ok := addr.(*net.TCPAddr); ok && tcp.IP.IsLoopback() {
		return ""
	}
	can := "read your switches, and have the server's own credentials sent to any address they name"
	if writes {
		can = "read AND CHANGE your switches, and have the server's own credentials sent to any address they name"
	}
	return fmt.Sprintf("WARNING: %s is not a loopback address and there is no authentication; anyone who can reach it can %s", addr, can)
}

func run(ctx context.Context, opts options, env EnvFunc, stderr io.Writer) error {
	if opts.transport == transportStdio {
		return serveStdio(ctx, &mcp.StdioTransport{}, newWriteTracker(), env, stderr)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(opts.host, strconv.Itoa(opts.port)))
	if err != nil {
		return err
	}
	return serveOn(ctx, ln, newWriteTracker(), env, stderr)
}

// serveStdio serves the one client of transport.
func serveStdio(ctx context.Context, transport mcp.Transport, writes *writeTracker, env EnvFunc, stderr io.Writer) error {
	server := writes.trackedServer(env)
	hungUp := make(chan struct{})
	return writes.serve(ctx, stderr, hungUp, func(ctx context.Context) error {
		return server.Run(ctx, &patientTransport{Transport: transport, stderr: stderr, ctx: ctx, hungUp: hungUp})
	})
}

// serveOn announces ln, warns if other machines can reach it, and serves.
func serveOn(ctx context.Context, ln net.Listener, writes *writeTracker, env EnvFunc, stderr io.Writer) error {
	_, _ = fmt.Fprintf(stderr, "gngsw-mcp: serving on http://%s%s\n", ln.Addr(), httpPath)
	if warning := exposureWarning(ln.Addr(), writesEnabled(env)); warning != "" {
		_, _ = fmt.Fprintf(stderr, "gngsw-mcp: %s\n", warning)
	}
	server := writes.trackedServer(env)
	return writes.serve(ctx, stderr, nil, func(ctx context.Context) error { return serveHTTP(ctx, server, ln, sessionIdle) })
}

// main runs the server over stdio by default, or over streamable HTTP for a
// shared, long-lived server.
func main() {
	opts, err := parseOptions(os.Args[1:], os.LookupEnv, os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "gngsw-mcp: %s\n", err)
		os.Exit(2)
	}
	// Go 1.26 and 1.27 can stand still for a minute or two if a goroutine enters a system
	// call and stays there, as the one that reads standard input does, just as the garbage
	// collector stops the program: https://go.dev/issue/81759. The runtime looks again
	// when the next timer is due, so this limits it to about a tenth of a second.
	// REMOVE THIS once go.mod asks for a Go with the fix: 1.28, or 1.26.13 or 1.27.6 if
	// the fix is in them as planned. Then also the same in cmd/gngsw-virtual/main.go, and
	// what cmd/gngsw-mcp/doc.go and fastpath/serial.go say about issue 81759.
	go func() {
		for {
			time.Sleep(100 * time.Millisecond)
		}
	}()
	ctx, stop := context.WithCancel(context.Background())
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-signals
		signal.Stop(signals) // before anything else, so that a second signal kills at once
		stop()
	}()
	// A client that has gone away breaks stdout and stderr. A message to them
	// must not kill the server during a write.
	signal.Ignore(syscall.SIGPIPE)
	err = run(ctx, opts, os.LookupEnv, os.Stderr)
	stop()
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "gngsw-mcp: %s\n", err)
		os.Exit(1)
	}
}
