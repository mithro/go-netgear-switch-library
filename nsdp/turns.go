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
// write. A process with many requests leaves the port alone for portGap now and
// then, or another one would hardly ever find it free.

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
	// After portStretch of requests with no pause between them, the next one
	// leaves the port free for portGap, in which another program looks at it twice.
	// That makes a long series at most a twelfth slower and a single request not
	// at all.
	portStretch = 500 * time.Millisecond
	portGap     = 2 * bindRetry
)

// A turn holds one item while somebody has it. Those waiting to send are served in
// order.
type turn chan struct{}

// port is a client port. Whoever has the turn may use the other fields.
type port struct {
	turn   turn
	joined time.Time // when the request that has the turn got in line
	busy   time.Time // since when there was no pause of portGap
	closed time.Time // when this process last let go of the port
}

var (
	ports    sync.Map // of *port, by number
	v2Writes sync.Map // of turn, by the switch's netip.AddrPort
)

// take waits for the turn. If ctx ends first, it returns an error that says what
// was not sent.
func (t turn) take(ctx context.Context, what string) error {
	select {
	case t <- struct{}{}:
		return nil
	case <-ctx.Done():
		return errNSDPCause(ctx.Err(), "nothing was sent for %s: gave up waiting for other NSDP requests of this process", what)
	}
}

func (t turn) end() { <-t }

// v2WriteTurn returns the turn for v2 writes to the switch at address.
func v2WriteTurn(address netip.AddrPort) turn {
	v, _ := v2Writes.LoadOrStore(address, make(turn, 1))
	return v.(turn)
}

// takePort waits for this client's turn at its port. joined is when the request
// got in line. The caller ends the turn.
func (c *UDPClient) takePort(ctx context.Context, joined time.Time, what string) (*port, error) {
	p := &port{turn: make(turn, 1)}
	if c.ClientPort != 0 {
		v, _ := ports.LoadOrStore(c.ClientPort, p)
		p = v.(*port)
	}
	if err := p.turn.take(ctx, what); err != nil {
		return nil, err
	}
	free := time.Since(p.closed)
	if free < portGap && time.Since(p.busy) >= portStretch {
		select {
		case <-time.After(portGap - free):
			free = portGap
		case <-ctx.Done():
			p.turn.end()
			return nil, errNSDPCause(ctx.Err(), "nothing was sent for %s: gave up while leaving UDP port %d to other programs for a moment",
				what, c.ClientPort)
		}
	}
	if free >= portGap {
		p.busy = time.Now()
	}
	p.joined = joined
	return p, nil
}

// listen opens the socket for one exchange. If another program has the port it
// waits for it, at most c.portWait. That time runs from when the request got in
// line, so that those behind it do not each wait anew, but not while this process
// had the port itself.
func (c *UDPClient) listen(ctx context.Context, p *port, what string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: controlFunc(c.Interface)}
	since := p.joined
	if p.closed.After(since) {
		since = p.closed
	}
	deadline := since.Add(c.portWait)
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
