package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// writeTracker lets the writes in progress end before the server stops. A write
// cut off half way can leave a port without power, or HTTPS off.
type writeTracker struct {
	finish  time.Duration // how long a write may take to finish by itself
	restore time.Duration // how long a cancelled one may take to put things back
	calls   time.Duration // how long the server may then take to stop

	mu       sync.Mutex
	stopping bool
	running  int
	wg       sync.WaitGroup
	cancel   chan struct{} // closed to cancel the running writes
}

// newWriteTracker uses limits that add up to less than the 90 s systemd waits.
// Turning a port's PoE back on is the longest repair, at up to 60 s.
func newWriteTracker() *writeTracker {
	return &writeTracker{finish: 5 * time.Second, restore: 75 * time.Second, calls: 3 * time.Second, cancel: make(chan struct{})}
}

type trackerKey struct{}

// trackedServer is BuildServer with its writes tracked.
func (w *writeTracker) trackedServer(env EnvFunc) *mcp.Server {
	server := BuildServer(env)
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			return next(context.WithValue(ctx, trackerKey{}, w), method, req)
		}
	})
	return server
}

// beginWrite must be called before a write, and end after it. The write must
// use the context returned.
func beginWrite(ctx context.Context) (writeCtx context.Context, end func(), err error) {
	w, ok := ctx.Value(trackerKey{}).(*writeTracker)
	if !ok {
		return ctx, func() {}, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopping {
		return nil, nil, errors.New("the server is shutting down; nothing was sent to the switch")
	}
	w.running++
	w.wg.Add(1)
	writeCtx, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-w.cancel:
			cancel()
		case <-writeCtx.Done():
		}
	}()
	return writeCtx, func() {
		cancel()
		w.mu.Lock()
		w.running--
		w.mu.Unlock()
		w.wg.Done()
	}, nil
}

// answerTime is for sending the results of the last writes. A closing MCP session
// drops results not yet sent, and the SDK does not say when one has been.
const answerTime = 500 * time.Millisecond

// drain refuses new writes and waits for the running ones to end, cancelling
// them after w.finish. It returns at once if there are none.
func (w *writeTracker) drain(stderr io.Writer) error {
	w.mu.Lock()
	w.stopping = true
	running := w.running
	w.mu.Unlock()
	if running == 0 {
		return nil
	}
	_, _ = fmt.Fprintf(stderr, "gngsw-mcp: finishing %d write(s) before stopping; a second signal stops at once\n", running)
	ended := make(chan struct{})
	go func() {
		w.wg.Wait()
		time.Sleep(answerTime)
		close(ended)
	}()
	select {
	case <-ended:
		return nil
	case <-time.After(w.finish):
	}
	close(w.cancel)
	select {
	case <-ended:
		return nil
	case <-time.After(w.restore):
	}
	return fmt.Errorf("stopped with a write still running after %s; check the switch", w.finish+w.restore)
}

// serve runs serve until it ends or ctx does. In the second case the writes in
// progress end first.
func (w *writeTracker) serve(ctx context.Context, stderr io.Writer, serve func(context.Context) error) error {
	serveCtx, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	done := make(chan error, 1)
	go func() { done <- serve(serveCtx) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	if err := w.drain(stderr); err != nil {
		return err
	}
	stop()
	select {
	case err := <-done:
		return err
	case <-time.After(w.calls): // a read that is still running does not matter
		return nil
	}
}
