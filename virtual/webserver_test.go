package virtual

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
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

func TestStopAndAConnectionThatComesLate(t *testing.T) {
	silent := &silentConns{}
	if err := silent.stop(&http.Server{}, time.Second); err != nil {
		t.Fatal(err)
	}
	ours, theirs := net.Pipe()
	silent.watch(ours, http.StateNew)
	_ = theirs.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := theirs.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("the connection is still open: %v", err)
	}
}

// A face can be started again, and a request that never ends makes Stop return an error.
func TestStopStartAndAHalfSentRequest(t *testing.T) {
	pages := NewHTTPFace(NewState("m4300-24x"), webui.HTTPSpecs["m4300-24x"], "password", "127.0.0.1")
	secure, err := NewHTTPSFace(pages, "m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		face interface {
			Start() (int, error)
			Stop() error
		}
		dial func(address string) (net.Conn, error)
	}{
		"http": {pages, func(address string) (net.Conn, error) { return net.Dial("tcp", address) }},
		"https": {secure, func(address string) (net.Conn, error) {
			return tls.Dial("tcp", address, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, CipherSuites: allCiphers()})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := tt.face.Start(); err != nil {
				t.Fatal(err)
			}
			if err := tt.face.Stop(); err != nil {
				t.Fatal(err)
			}
			port, err := tt.face.Start()
			if err != nil {
				t.Fatal(err)
			}
			conn, err := tt.dial(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if err != nil {
				t.Fatalf("after a second Start: %v", err)
			}
			defer func() { _ = conn.Close() }()
			// The answer to the first request shows that the connection is in use.
			_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Read(make([]byte, 1)); err != nil {
				t.Fatalf("no answer after a second Start: %v", err)
			}
			_, _ = io.WriteString(conn, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\nhalf")
			time.Sleep(100 * time.Millisecond)
			if err := tt.face.Stop(); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("Stop with half a request: %v", err)
			}
		})
	}
}

func allCiphers() []uint16 {
	var ids []uint16
	for _, suite := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		ids = append(ids, suite.ID)
	}
	return ids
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
