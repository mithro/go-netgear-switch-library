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
	return options{transport: *transport, host: *host, port: int(n)}, nil
}

// serveHTTP serves server over streamable HTTP on ln until ctx is done.
func serveHTTP(ctx context.Context, server *mcp.Server, ln net.Listener) error {
	mux := http.NewServeMux()
	mux.Handle(httpPath, mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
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

func run(ctx context.Context, opts options, env EnvFunc, stderr io.Writer) error {
	server := BuildServer(env)
	if opts.transport == transportStdio {
		return server.Run(ctx, &mcp.StdioTransport{})
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(opts.host, strconv.Itoa(opts.port)))
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stderr, "gngsw-mcp: serving on http://%s%s\n", ln.Addr(), httpPath)
	return serveHTTP(ctx, server, ln)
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
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err = run(ctx, opts, os.LookupEnv, os.Stderr)
	stop()
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, "gngsw-mcp: %s\n", err)
		os.Exit(1)
	}
}
