// Package events selects from a switch's own event log for the CLI and the MCP
// server, which both take a port number and a limit.
package events

import (
	"context"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/capabilities"
)

// Read reads the event log over backend, or the switch's default backend if it
// is nil, and keeps the newest limit events. If port is not nil it first keeps
// only events whose message names that port.
func Read(ctx context.Context, sw *netgearswitch.Switch, backend *netgearswitch.Backend, port *int, limit int) (netgearswitch.EventLog, error) {
	var none, empty netgearswitch.EventLog
	// Checks limit before any I/O.
	if _, err := empty.Newest(limit); err != nil {
		return none, err
	}
	var requested []netgearswitch.Backend
	var opts []netgearswitch.ReadOption
	if backend != nil {
		requested = append(requested, *backend)
		opts = append(opts, netgearswitch.WithReadBackend(*backend))
	}
	chosen, err := sw.ResolveBackend(requested...)
	if err != nil {
		return none, err
	}
	// Refused before the port is looked up, which would ask the backend for a
	// credential.
	if err := capabilities.RequireSupported(sw.Model(), chosen, "get_event_log"); err != nil {
		return none, err
	}
	// The port is named first, so one the switch lacks fails before the slow
	// table walk.
	var name string
	if port != nil {
		if name, err = sw.EventLogPortName(ctx, *port, opts...); err != nil {
			return none, err
		}
	}
	log, err := sw.GetEventLog(ctx, opts...)
	if err != nil {
		return none, err
	}
	if port != nil {
		log = log.ForPort(name)
	}
	return log.Newest(limit)
}
