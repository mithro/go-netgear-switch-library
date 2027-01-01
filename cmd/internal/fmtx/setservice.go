package fmtx

import (
	"fmt"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// SetServiceText returns r as text for people: the state, then the warnings.
func SetServiceText(r model.SetServiceResult) string {
	state, port := "off", ""
	if r.After.Enabled {
		state = "on"
		if r.After.Port != nil {
			port = fmt.Sprintf(" (port %d)", *r.After.Port)
		}
	}
	lines := []string{fmt.Sprintf("ok: %s is now %s%s", r.After.Name, state, port)}
	if !r.Changed {
		lines[0] = fmt.Sprintf("ok: %s was %s already%s; nothing was sent", r.After.Name, state, port)
	}
	for _, w := range r.Warnings {
		lines = append(lines, "warning: "+w)
	}
	return strings.Join(lines, "\n")
}

// IPv6ChangeText returns r, which came of the change with that description, as text for
// people: what the switch has now, then the warnings.
func IPv6ChangeText(description string, r model.IPv6ChangeResult) string {
	first := "ok: " + description
	if !r.Changed {
		first += ": the switch was as asked already; nothing was sent"
	}
	lines := []string{first, IPv6Text(r.After)}
	for _, w := range r.Warnings {
		lines = append(lines, "warning: "+w)
	}
	return strings.Join(lines, "\n")
}
