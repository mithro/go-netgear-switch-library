package main

import (
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	// Limits an error in Go (https://go.dev/issue/81759) to about a tenth of a second; see
	// main in cmd/gngsw-mcp.
	go func() {
		for {
			time.Sleep(100 * time.Millisecond)
		}
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stop)
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, stop))
}
