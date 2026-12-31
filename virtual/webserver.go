package virtual

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

// silentConns closes, when a web server stops, the connections that have not sent the
// whole header of a first request. [http.Server.Shutdown] waits 5 seconds for it, and HTTP
// clients open connections in reserve.
type silentConns struct {
	mu       sync.Mutex
	stopping bool
	conns    map[net.Conn]struct{}
}

// untilStopped returns the context of every request of a server, which ends when the server
// is about to stop, so that no answer that is being held back delays that.
func untilStopped() (base func(net.Listener) context.Context, stop context.CancelFunc) {
	ctx, stop := context.WithCancel(context.Background())
	return func(net.Listener) context.Context { return ctx }, stop
}

// watch is for [http.Server.ConnState].
func (s *silentConns) watch(conn net.Conn, state http.ConnState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if state != http.StateNew {
		delete(s.conns, conn)
		return
	}
	if s.stopping {
		_ = conn.Close()
		return
	}
	if s.conns == nil {
		s.conns = map[net.Conn]struct{}{}
	}
	s.conns[conn] = struct{}{}
}

// stop shuts srv down. It waits up to limit for requests in progress, and then closes
// their connections and returns [context.DeadlineExceeded].
func (s *silentConns) stop(srv *http.Server, limit time.Duration) error {
	s.mu.Lock()
	s.stopping = true
	for conn := range s.conns {
		_ = conn.Close()
	}
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	err := srv.Shutdown(ctx)
	if errors.Is(err, context.DeadlineExceeded) {
		_ = srv.Close()
	}
	return err
}
