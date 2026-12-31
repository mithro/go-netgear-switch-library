package startfake

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// HangUp passes on connections to a fake's command line. The first time that a client sent
// word, it passes on so many more bytes of the switch, and hangs up, or if silent, passes on
// nothing more on that connection. cut reports whether it came to that.
func HangUp(t testing.TB, to, word string, after int, silent bool) (addr string, cut func() bool) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var done atomic.Bool
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", to) //nolint:noctx // it ends with the client
			if err != nil {
				_ = client.Close()
				continue
			}
			end := func() { _, _ = client.Close(), server.Close() }
			var mu sync.Mutex
			counting, left := false, after
			go func() {
				defer end()
				var typed strings.Builder
				buf := make([]byte, 256)
				for {
					n, err := client.Read(buf)
					if err != nil {
						return
					}
					typed.Write(buf[:n])
					mu.Lock()
					counting = counting || !done.Load() && strings.Contains(typed.String(), word)
					mu.Unlock()
					if _, err := server.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
			go func() {
				defer end()
				buf := make([]byte, 256)
				for {
					n, err := server.Read(buf)
					if err != nil {
						return
					}
					mu.Lock()
					last := counting && n > left
					if last {
						n = left
						done.Store(true)
					} else if counting {
						left -= n
					}
					mu.Unlock()
					if _, err := client.Write(buf[:n]); err != nil || last && !silent {
						return
					}
					for last {
						if _, err := server.Read(buf); err != nil {
							return
						}
					}
				}
			}()
		}
	}()
	return listener.Addr().String(), done.Load
}
