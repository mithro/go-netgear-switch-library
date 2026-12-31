package fastpath

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/ipv6"
	"github.com/mithro/go-netgear-switch-library/model"
)

// noIPv6InterfaceRE is the only line about IPv6 on an M4300 without a management
// interface for it (measured on an M4300-24X, 12.0.13.8).
var noIPv6InterfaceRE = regexp.MustCompile(`(?i)^\s*IPv6 Management Interface is not Configured\.?\s*$`)

var ipv6PrefixRE = regexp.MustCompile(`^([^\s/]+)/(\d+)(?:\s+\[([^\]\s][^\]]*)\])?$`)

// GetIPv6Config returns the IPv6 side of the management interface, with the command that
// shows the IPv4 one too. All four models with a command line show it, and all were
// captured.
//
// On the M4300 models the management interface for IPv6 is one of its own, which does not
// exist by default. Without it, Enabled is false and the rest is empty. INFERRED: that no
// other address of the switch is IPv6 then is not said; a service port or a routing
// interface may have one, which this command does not show.
//
// Origin is known only for an address that an M4300 marks [DHCP]. A line about IPv6 that is
// not understood is an error that quotes it, also one with a label that nobody has seen.
func (r *Reader) GetIPv6Config(ctx context.Context) (model.IPv6Config, error) {
	text, err := r.show(ctx, r.spec.NetworkCmd, func(text string) bool {
		return slices.ContainsFunc(splitLines(text), noIPv6InterfaceRE.MatchString) || hasIPv6Label(text)
	})
	if err != nil {
		return model.IPv6Config{}, err
	}
	return parseIPv6Config(text)
}

// hasIPv6Label reports whether text says whether IPv6 is on.
func hasIPv6Label(text string) bool {
	for label := range labelledValues(text) {
		switch strings.ToLower(label) {
		case "ipv6 administrative mode", "ipv6 enable mode":
			return true
		}
	}
	return false
}

// parseIPv6Config parses "show network" and "show ip management". The labels are compared
// in lower case, because the manuals write some of them in another way than the switches.
func parseIPv6Config(text string) (model.IPv6Config, error) {
	p := ipv6Parser{out: model.IPv6Config{Addresses: []model.IPv6Address{}, Gateways: []string{}}}
	for _, line := range splitLines(text) {
		if err := p.line(line); err != nil {
			return model.IPv6Config{}, errAnswer(text, "a line about IPv6 is not understood: %q (%s)", strings.TrimSpace(line), err)
		}
	}
	if p.none && p.some {
		return model.IPv6Config{}, errAnswer(text, "the switch says that it has no management interface for IPv6, and shows one all the same")
	}
	return p.out, nil
}

type ipv6Parser struct {
	out  model.IPv6Config
	last string // the label that a line without one belongs to
	none bool   // the switch says that it has no interface
	some bool   // it shows something of one
}

func (p *ipv6Parser) line(line string) (err error) {
	value := strings.TrimSpace(line)
	if noIPv6InterfaceRE.MatchString(line) {
		p.none, p.last, p.out.Enabled = true, "", model.Ptr(false)
		return nil
	}
	m := labelRE.FindStringSubmatch(line)
	switch {
	case m != nil:
		p.last, value = strings.ToLower(strings.TrimSpace(m[1])), m[2]
	case value == "":
		p.last = ""
		return nil
	}
	some := true
	switch p.last { // an M4300 has one label for all its addresses; INFERRED: for its gateways too
	case "ipv6 prefix is", "ipv6 address/length is", "ipv6 address/length": // the first is measured, the others are the manuals'
		err = p.address(value)
	case "ipv6 default router", "ipv6 default router is", "ipv6 default gateway": // the second is the manual's
		var gateway string
		var ok bool
		if gateway, ok, err = ipv6.Gateway(value); ok {
			p.out.Gateways = append(p.out.Gateways, gateway)
		}
	case "ipv6 administrative mode", "ipv6 enable mode":
		p.out.Enabled, err = ipv6OnOff(value, "enabled", "disabled")
	case "ipv6 management interface":
		if value != "" {
			p.out.Interface = &value
		}
	case "configured ipv6 protocol":
		p.out.DHCP, err = ipv6OnOff(value, "dhcp", "none") // none is the MIB's word
	case "address dhcp mode":
		p.out.DHCP, err = ipv6OnOff(value, "enabled", "disabled")
	case "ipv6 autoconfig mode", "address autoconfigure mode": // the second is the manual's
		p.out.Autoconfig, err = ipv6OnOff(value, "enabled", "disabled")
	default:
		some = false
		err = ipv6Skipped(m != nil, p.last, value)
	}
	p.some = p.some || some
	return err
}

// ipv6Skipped returns an error for a line that says something about IPv6 which the
// library does not know. label is that of the line, or of one above if own is false.
func ipv6Skipped(own bool, label, value string) error {
	if own {
		switch label {
		case "ipv6 interface status/operational mode", "ipv6 next hop interface", "ipv6 routing mode", "dhcpv6 client duid":
			return nil // captured, and of no use here
		}
		if strings.Contains(label, "ipv6") || strings.Contains(label, "dhcpv6") {
			return errors.New("unknown label")
		}
		address, _, _ := strings.Cut(value, "/")
		if _, err := ipv6.Parse(address); err == nil {
			return errors.New("an address with another label")
		}
		return nil
	}
	first, _, _ := strings.Cut(value, " ")
	if strings.Contains(strings.ToLower(value), "ipv6") || strings.Count(first, ":") > 1 {
		return errors.New("no label that it belongs to")
	}
	return nil
}

func (p *ipv6Parser) address(value string) error {
	m := ipv6PrefixRE.FindStringSubmatch(value)
	if m == nil {
		return errUnknownWord(value)
	}
	a, err := ipv6.Address(m[1], m[2])
	if err != nil {
		return err
	}
	if m[3] != "" {
		a.OriginText = model.Ptr(m[3])
		if m[3] == "DHCP" {
			a.Origin = model.Ptr(model.IPv6FromDHCP)
		}
	}
	p.out.Addresses = append(p.out.Addresses, a)
	return nil
}

// ipv6OnOff returns nil for no value, and an error for a word that is neither.
func ipv6OnOff(value, on, off string) (*bool, error) {
	switch strings.ToLower(value) {
	case "":
		return nil, nil //nolint:nilnil // not shown
	case on:
		return model.Ptr(true), nil
	case off:
		return model.Ptr(false), nil
	}
	return nil, errUnknownWord(value)
}

type errUnknownWord string

func (e errUnknownWord) Error() string { return "unknown: " + string(e) }
