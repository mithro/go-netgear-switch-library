package virtual

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"
)

// silentConns closes connections that have sent nothing yet when a web server stops.
// [http.Server.Shutdown] waits 5 seconds for a first request on them, and HTTP clients
// open such connections in reserve.
type silentConns struct {
	mu       sync.Mutex
	stopping bool
	conns    map[net.Conn]struct{}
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
