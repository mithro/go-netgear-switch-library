package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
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
	// told holds, for each running write, its session and a channel that gets a
	// value when the client of that session cancels a request.
	told map[*toldCancel]struct{}
	// match is how far apart that and the end of the write's own context may be
	// for the one to be the reason for the other.
	match time.Duration
}

type toldCancel struct {
	session mcp.Session
	c       chan struct{}
}

// newWriteTracker uses limits that add up to less than the 90 s systemd waits.
// Putting a port's PoE back, over SNMP or a GS728TPP's web UI, is the longest
// repair, at up to 60 s.
func newWriteTracker() *writeTracker {
	return &writeTracker{finish: 5 * time.Second, restore: 75 * time.Second, calls: 3 * time.Second,
		cancel: make(chan struct{}), told: map[*toldCancel]struct{}{}, match: time.Second}
}

type trackerKey struct{}

// trackedCall is what a tool call's context carries for beginWrite.
type trackedCall struct {
	writes  *writeTracker
	session mcp.Session
}

// trackedServer is BuildServer with its writes tracked.
func (w *writeTracker) trackedServer(env EnvFunc) *mcp.Server {
	server := BuildServer(env)
	server.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "notifications/cancelled" {
				w.clientCancelled(req.GetSession())
			}
			return next(context.WithValue(ctx, trackerKey{}, trackedCall{w, req.GetSession()}), method, req)
		}
	})
	return server
}

// clientCancelled notes that the client of session cancelled one of its
// requests. The SDK does not say which; it cancels that request's context at
// about the same time, which is how beginWrite tells.
func (w *writeTracker) clientCancelled(session mcp.Session) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for t := range w.told {
		if t.session == session {
			select {
			case t.c <- struct{}{}:
			default:
			}
		}
	}
}

// beginWrite must be called before a write, and end after it. The write must
// use the context returned.
//
// The SDK cancels a request's context both when the client cancels the request
// and when the connection ends. Only the first cancels the write at once. After
// the second it has w.finish to end by itself.
func beginWrite(ctx context.Context) (writeCtx context.Context, end func(), err error) {
	call, ok := ctx.Value(trackerKey{}).(trackedCall)
	if !ok {
		return ctx, func() {}, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("nothing was sent to the switch: %w", err)
	}
	w := call.writes
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stopping {
		return nil, nil, errors.New("the server is shutting down; nothing was sent to the switch")
	}
	w.running++
	w.wg.Add(1)
	told := &toldCancel{session: call.session, c: make(chan struct{}, 1)}
	w.told[told] = struct{}{}
	writeCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	go func() {
		defer cancel()
		var last time.Time // when the client last cancelled something
		for ctx.Err() == nil {
			select {
			case <-writeCtx.Done():
				return
			case <-w.cancel:
				return
			case <-told.c:
				last = time.Now()
			case <-ctx.Done():
			}
		}
		if time.Since(last) < w.match {
			return
		}
		select {
		case <-writeCtx.Done():
		case <-w.cancel:
		case <-told.c:
		case <-time.After(w.finish):
		}
	}()
	return writeCtx, func() {
		cancel()
		w.mu.Lock()
		w.running--
		delete(w.told, told)
		w.mu.Unlock()
		w.wg.Done()
	}, nil
}

// answerTime is for sending the results of the last writes. A closing MCP session
// drops results not yet sent, and the SDK does not say when one has been.
const answerTime = 500 * time.Millisecond

// drain refuses new writes and waits for the running ones to end, cancelling
// them after finish. It returns at once if there are none.
func (w *writeTracker) drain(stderr io.Writer, finish time.Duration) error {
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
	case <-time.After(finish):
	}
	close(w.cancel)
	select {
	case <-ended:
		return nil
	case <-time.After(w.restore):
	}
	return fmt.Errorf("stopped with a write still running after %s; check the switch", w.finish+w.restore)
}

// serve runs serve until it ends, ctx does, or the client hangs up, and lets the
// writes in progress end first. hungUp may be nil.
func (w *writeTracker) serve(ctx context.Context, stderr io.Writer, hungUp <-chan struct{}, serve func(context.Context) error) error {
	serveCtx, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	done := make(chan error, 1)
	go func() { done <- serve(serveCtx) }()
	finish := w.finish
	select {
	case err := <-done:
		return errors.Join(err, w.drain(stderr, finish))
	case <-ctx.Done():
	case <-hungUp:
		// serve ends by itself once every call has been answered.
		select {
		case err := <-done:
			return errors.Join(err, w.drain(stderr, finish))
		case <-ctx.Done():
		case <-time.After(finish):
			finish = 0
		}
	}
	if err := w.drain(stderr, finish); err != nil {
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

// patientTransport is a transport whose connections report the end of their
// input only when every call read from it has been answered, or ctx is done. A
// client on stdio closes the server's stdin first and then reads what is left,
// but the SDK drops all calls and their results as soon as its input ends.
//
// The SDK refuses JSON-RPC batches from protocol version 2025-06-18 on, but only
// on a connection of its own type. Behind this one it accepts and answers them.
type patientTransport struct {
	mcp.Transport
	stderr io.Writer
	ctx    context.Context
	hungUp chan struct{} // closed when the input has ended
}

func (t *patientTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := t.Transport.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &patientConn{Connection: conn, t: t, calls: map[jsonrpc.ID]struct{}{}, idle: make(chan struct{}), closed: make(chan struct{})}, nil
}

type patientConn struct {
	mcp.Connection
	t *patientTransport

	closeOnce sync.Once
	closed    chan struct{}

	mu     sync.Mutex
	ended  bool
	calls  map[jsonrpc.ID]struct{} // read and not yet answered
	unsent int                     // answers that could not be written
	idle   chan struct{}           // closed once ended and no calls are left
}

func (c *patientConn) Read(ctx context.Context) (jsonrpc.Message, error) {
	msg, err := c.Connection.Read(ctx)
	c.mu.Lock()
	if req, ok := msg.(*jsonrpc.Request); ok && err == nil && req.IsCall() {
		c.calls[req.ID] = struct{}{}
	}
	if err != nil && !c.ended {
		c.ended = true
		close(c.t.hungUp)
		c.closeIfIdle()
	}
	c.mu.Unlock()
	if err == nil || c.t.ctx.Err() != nil { // or the server itself is stopping
		return msg, err
	}
	select {
	case <-c.idle:
	case <-c.closed:
	case <-c.t.ctx.Done():
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if n := len(c.calls) + c.unsent; n > 0 {
		_, _ = fmt.Fprintf(c.t.stderr, "gngsw-mcp: the input ended or could not be read; %d call(s) went unanswered\n", n)
	}
	return msg, err
}

func (c *patientConn) Write(ctx context.Context, msg jsonrpc.Message) error {
	err := c.Connection.Write(ctx, msg)
	if resp, ok := msg.(*jsonrpc.Response); ok {
		c.mu.Lock()
		defer c.mu.Unlock()
		if _, ok := c.calls[resp.ID]; ok {
			delete(c.calls, resp.ID)
			if err != nil {
				c.unsent++
			}
			c.closeIfIdle()
		}
	}
	return err
}

func (c *patientConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Connection.Close()
}

// closeIfIdle must be called with c.mu held.
func (c *patientConn) closeIfIdle() {
	if c.ended && len(c.calls) == 0 {
		select {
		case <-c.idle:
		default:
			close(c.idle)
		}
	}
}
