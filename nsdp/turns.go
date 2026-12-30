package nsdp

// One exchange at a time where two would spoil each other. Every client of the
// process takes turns at two things, first come first served:
//
//   - The client port. A switch answers to the port the request came from, so
//     only one socket can sensibly own it. A port the system chooses needs no
//     turns.
//   - A v2 write to one switch. Each read of the salt replaces it, so another
//     write's salt read between this write's two exchanges gets this one refused.
//
// A v2 write takes the switch before the port, and nothing else takes both, so no
// two can wait for each other. Every turn ends: what is done in one has a time
// limit.
//
// Other processes are kept off the port by binding it without SO_REUSEADDR: the
// second bind fails, and is tried again for portWait. They are not kept from a v2
// write.

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

const (
	// portWait is how long to wait for another program to let go of the port.
	portWait  = 10 * time.Second
	bindRetry = 20 * time.Millisecond
)

// The keys of turns.
type (
	portTurn    int            // a client port
	v2WriteTurn netip.AddrPort // a switch
)

// turns has a chan struct{} for each key, which holds one item while somebody has
// the turn. Those waiting to send are served in order.
var turns sync.Map

// takeTurn waits for the turn at key and returns the function that ends it. If
// ctx ends first, it returns an error that says what was not sent.
func takeTurn(ctx context.Context, key any, what string) (end func(), err error) {
	v, _ := turns.LoadOrStore(key, make(chan struct{}, 1))
	turn := v.(chan struct{})
	select {
	case turn <- struct{}{}:
		return func() { <-turn }, nil
	case <-ctx.Done():
		return nil, errNSDPCause(ctx.Err(), "nothing was sent for %s: gave up waiting for other NSDP requests of this process", what)
	}
}

// listen opens the socket for one exchange. If another program has the port it
// waits for it, at most c.portWait.
func (c *UDPClient) listen(ctx context.Context, what string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: controlFunc(c.Interface)}
	deadline := time.Now().Add(c.portWait)
	for {
		conn, err := lc.ListenPacket(ctx, "udp4", ":"+strconv.Itoa(c.ClientPort))
		if err == nil {
			return conn.(*net.UDPConn), nil
		}
		if c.ClientPort == 0 || !portInUse(err) {
			return nil, err
		}
		if time.Now().After(deadline) {
			return nil, errNSDPCause(err, "nothing was sent for %s: UDP port %d is in use by another program, "+
				"and still was after %v. A switch answers to that port, and the answer could go to the other program",
				what, c.ClientPort, c.portWait)
		}
		select {
		case <-time.After(bindRetry):
		case <-ctx.Done():
			return nil, errNSDPCause(ctx.Err(), "nothing was sent for %s: gave up waiting for UDP port %d, "+
				"which another program is using", what, c.ClientPort)
		}
	}
}
