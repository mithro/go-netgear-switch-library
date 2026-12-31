package virtual

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/mithro/go-netgear-switch-library/webui"
)

// HTTP clients open connections in reserve and send nothing on them.
func TestStopDoesNotWaitForASilentConnection(t *testing.T) {
	pages := NewHTTPFace(NewState("m4300-24x"), webui.HTTPSpecs["m4300-24x"], "password", "127.0.0.1")
	face, err := NewHTTPSFace(pages, "m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]interface {
		Start() (int, error)
		Stop() error
	}{"http": pages, "https": face} {
		port, err := f.Start()
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.DialTCP("tcp", nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond) // for the server to accept it
		start := time.Now()
		if err := f.Stop(); err != nil || time.Since(start) > 3*time.Second {
			t.Errorf("%s: Stop took %s: %v", name, time.Since(start), err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s: the connection is still open: %v", name, err)
		}
		_ = conn.Close()
	}
}

// A request in progress is waited for, but not without end.
func TestStopAndARequestInProgress(t *testing.T) {
	for _, stuck := range []bool{false, true} {
		began, end := make(chan struct{}), make(chan struct{})
		silent := &silentConns{}
		srv := &http.Server{ConnState: silent.watch, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(began)
			select {
			case <-end:
			case <-r.Context().Done():
			}
			_, _ = io.WriteString(w, "done")
		})}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = srv.Serve(ln) }()
		answer := make(chan string, 1)
		go func() {
			resp, err := http.Get("http://" + ln.Addr().String())
			if err != nil {
				answer <- "error"
				return
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			answer <- string(body)
		}()
		<-began
		want, limit := "done", 10*time.Second
		if stuck {
			want, limit = "error", 100*time.Millisecond
		} else {
			time.AfterFunc(100*time.Millisecond, func() { close(end) })
		}
		if err := silent.stop(srv, limit); errors.Is(err, context.DeadlineExceeded) != stuck {
			t.Errorf("stuck %v: %v", stuck, err)
		}
		select {
		case got := <-answer:
			if got != want {
				t.Errorf("stuck %v: the client got %q, want %q", stuck, got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("stuck %v: the client is still connected", stuck)
		}
	}
}
