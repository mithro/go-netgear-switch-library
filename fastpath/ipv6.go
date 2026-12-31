package fastpath

import (
	"context"
	"regexp"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/ipv6"
	"github.com/mithro/go-netgear-switch-library/model"
)

// noIPv6Interface is the only line about IPv6 on an M4300 without a management
// interface for it (measured on an M4300-24X, 12.0.13.8).
const noIPv6Interface = "IPv6 Management Interface is not Configured"

var ipv6PrefixRE = regexp.MustCompile(`^([^\s/]+)/(\d+)(?:\s+\[([^\]]*)\])?$`)

// GetIPv6Config returns the IPv6 side of the management interface, with the command that
// shows the IPv4 one too. All four models with a command line show it, and all were
// captured.
//
// On the M4300 models the management interface for IPv6 is one of its own, which does not
// exist by default. Without it, Enabled is false and the rest is empty. INFERRED: that no
// other address of the switch is IPv6 then is not said; a service port or a routing
// interface may have one, which this command does not show.
//
// Origin is known only for an address that an M4300 marks [DHCP]. A line that is not
// understood is an error that quotes it.
func (r *Reader) GetIPv6Config(ctx context.Context) (model.IPv6Config, error) {
	text, err := r.show(ctx, r.spec.NetworkCmd, func(text string) bool {
		return strings.Contains(text, noIPv6Interface) || hasIPv6Label(text)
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
	out := model.IPv6Config{Addresses: []model.IPv6Address{}, Gateways: []string{}}
	last := ""
	for _, line := range splitLines(text) {
		if strings.TrimSpace(line) == noIPv6Interface+"." {
			out.Enabled = model.Ptr(false)
			continue
		}
		label, value := "", strings.TrimSpace(line)
		if m := labelRE.FindStringSubmatch(line); m != nil {
			label, value = strings.ToLower(strings.TrimSpace(m[1])), m[2]
			last = label
		} else if value == "" {
			last = ""
		} else {
			label = last // an M4300 has one label for all its addresses; INFERRED: for its gateways too
		}
		var err error
		switch label {
		case "ipv6 prefix is", "ipv6 address/length is", "ipv6 address/length": // the first is measured, the others are the manuals'
			if value != "" {
				err = addPrefix(&out, value)
			}
		case "ipv6 default router", "ipv6 default router is", "ipv6 default gateway": // the second is the manual's
			var gateway string
			var ok bool
			if gateway, ok, err = ipv6.Gateway(value); ok {
				out.Gateways = append(out.Gateways, gateway)
			}
		case "ipv6 administrative mode", "ipv6 enable mode":
			out.Enabled, err = ipv6OnOff(value, "enabled", "disabled")
		case "ipv6 management interface":
			if value != "" {
				out.Interface = &value
			}
		case "configured ipv6 protocol":
			out.DHCP, err = ipv6OnOff(value, "dhcp", "none") // none is the MIB's word
		case "address dhcp mode":
			out.DHCP, err = ipv6OnOff(value, "enabled", "disabled")
		case "ipv6 autoconfig mode", "address autoconfigure mode": // the second is the manual's
			out.Autoconfig, err = ipv6OnOff(value, "enabled", "disabled")
		}
		if err != nil {
			return model.IPv6Config{}, errAnswer(text, "a line about IPv6 is not understood: %q (%s)", strings.TrimSpace(line), err)
		}
	}
	return out, nil
}

func addPrefix(out *model.IPv6Config, value string) error {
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
	out.Addresses = append(out.Addresses, a)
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
