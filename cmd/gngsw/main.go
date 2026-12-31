package main

import (
	"os"
	"time"
)

func main() {
	// Limits an error in Go (https://go.dev/issue/81759) to about a tenth of a second; see
	// main in cmd/gngsw-mcp. Reading a serial console can meet it.
	go func() {
		for {
			time.Sleep(100 * time.Millisecond)
		}
	}()
	os.Exit(Run(os.Args[1:], defaultApp()))
}
