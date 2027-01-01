package ipv6

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// Kind is what a [Change] does.
type Kind int

// The kinds of change.
const (
	TurnOn Kind = iota
	TurnOff
	AddAddress
	DeleteAddress
	SetGateway
	DeleteGateway
)

// Change is one change of the IPv6 side of the management interface, the same for every
// way to the switch.
type Change struct {
	// Kind is what the change does.
	Kind Kind
	// Address is for the two kinds with an address, and the gateway of SetGateway.
	Address string
	// PrefixLen is for the two kinds with an address.
	PrefixLen int
}

// Enable returns the change that turns IPv6 on or off.
func Enable(on bool) Change {
	if on {
		return Change{Kind: TurnOn}
	}
	return Change{Kind: TurnOff}
}

// Check returns c with its address in the form of RFC 5952, or an error wrapping
// [model.ErrConfig] if a switch cannot have it.
func (c Change) Check() (Change, error) {
	wrong := func(err error) (Change, error) { return c, fmt.Errorf("%w: %w", err, model.ErrConfig) }
	switch c.Kind {
	case AddAddress, DeleteAddress:
		a, err := Address(c.Address, fmt.Sprint(c.PrefixLen))
		switch {
		case err != nil:
			return wrong(err)
		case c.PrefixLen == 0:
			return wrong(fmt.Errorf("%s/%d is not an address for a switch", a.Address, c.PrefixLen))
		}
		c.Address = a.Address
	case SetGateway:
		gateway, ok, err := Gateway(c.Address)
		switch {
		case err != nil:
			return wrong(err)
		case !ok:
			return wrong(fmt.Errorf("%q is not the address of a router", c.Address))
		}
		c.Address = gateway
	}
	return c, nil
}

func (c Change) prefix() string { return fmt.Sprintf("%s/%d", c.Address, c.PrefixLen) }

// String names the change, as in "to add 2001:db8::2/64".
func (c Change) String() string {
	switch c.Kind {
	case TurnOn:
		return "to turn IPv6 on"
	case TurnOff:
		return "to turn IPv6 off"
	case AddAddress:
		return "to add " + c.prefix()
	case DeleteAddress:
		return "to remove " + c.prefix()
	case SetGateway:
		return "to set the IPv6 gateway " + c.Address
	}
	return "to remove the IPv6 gateway"
}

// Plan says what c is to a switch that shows before.
type Plan struct {
	// Done is true if there is nothing to send.
	Done bool
	// Cuts is true if the connection may end by the change. It then needs force.
	Cuts bool
	// Warnings are sentences for a person, never nil.
	Warnings []string
}

// Plan refuses, or says what is to do. An error that wraps [model.ErrLockOut] is only for
// lack of force; the others wrap [model.ErrNothingChanged].
func (c Change) Plan(before model.IPv6Config, conn Connection, force bool) (Plan, error) {
	refuse := func(format string, a ...any) (Plan, error) {
		return Plan{}, fmt.Errorf("%w: "+format, append([]any{model.ErrNothingChanged}, a...)...)
	}
	off := before.Enabled != nil && !*before.Enabled
	switch c.Kind {
	case TurnOn, TurnOff:
		if before.Enabled == nil {
			return refuse("the switch does not show whether IPv6 is on")
		}
		if *before.Enabled == (c.Kind == TurnOn) {
			return Plan{Done: true, Warnings: []string{}}, nil
		}
	default:
		if off {
			return refuse("IPv6 is off, and nobody has recorded what the switch shows of its addresses and gateway then; turn it on first, on the GS728TPP in its web UI")
		}
	}

	p := Plan{Warnings: []string{}}
	uses := conn.uses(before)
	var cuts string
	switch c.Kind {
	case TurnOff:
		if uses.ipv6 {
			cuts = fmt.Sprintf("this connection goes to %s, over IPv6", conn.Remote)
		}
	case AddAddress, DeleteAddress:
		has := slices.IndexFunc(before.Addresses, func(a model.IPv6Address) bool { return a.Address == c.Address })
		if has >= 0 && before.Addresses[has].PrefixLen != c.PrefixLen {
			return refuse("the switch has %s with the prefix length %d, not %d", c.Address, before.Addresses[has].PrefixLen, c.PrefixLen)
		}
		if c.Kind == AddAddress {
			if has >= 0 {
				p.Done = true
				p.Warnings = append(p.Warnings, learnt("this address", before.Addresses[has].Origin))
				return p, nil
			}
			if uses.gateway && conn.in(model.IPv6Address{Address: c.Address, PrefixLen: c.PrefixLen}) {
				cuts = fmt.Sprintf("this connection comes from %s, probably over a gateway, and with %s the switch would look for it on its own network", conn.Local, c.prefix())
			}
			break
		}
		if has < 0 {
			p.Done = true
			return p, nil
		}
		if origin := before.Addresses[has].Origin; origin != nil {
			return refuse("the switch made or got %s by itself (%s), so it cannot be removed", c.prefix(), *origin)
		}
		if uses.address != nil && uses.address.Address == c.Address {
			cuts = "this connection goes to that address"
		} else if uses.link && !slices.ContainsFunc(slices.Delete(slices.Clone(before.Addresses), has, has+1), conn.in) {
			cuts = fmt.Sprintf("this connection comes from %s, which the switch only reaches without a gateway by the prefix of that address", conn.Local)
		}
	case SetGateway:
		if slices.Contains(before.Gateways, c.Address) {
			p.Done = true
			p.Warnings = append(p.Warnings, learnt("this gateway", nil))
			return p, nil
		}
		if uses.gateway && len(before.Gateways) > 0 {
			cuts = fmt.Sprintf("this connection goes to %s, and its answers probably come over the present gateway", conn.Remote)
		}
	case DeleteGateway:
		if len(before.Gateways) == 0 {
			p.Done = true
			return p, nil
		}
		if uses.gateway {
			cuts = fmt.Sprintf("this connection goes to %s, and its answers probably come over the gateway", conn.Remote)
		}
	}
	switch {
	case uses.unknown == "" || cuts != "" || c.Kind == TurnOn || c.Kind == SetGateway && len(before.Gateways) == 0:
	case c.Kind == AddAddress:
		p.Warnings = append(p.Warnings, fmt.Sprintf("%s; whoever came over a gateway from a network that %s covers is cut off", uses.unknown, c.prefix()))
	default:
		p.Warnings = append(p.Warnings, uses.unknown+"; whoever needed what was changed is cut off")
	}
	if cuts != "" {
		p.Cuts = true
		if !force {
			return Plan{}, fmt.Errorf("%s was refused: %s, and may end. Nothing was changed; pass force=true to do it anyway: %w", c, cuts, model.ErrLockOut)
		}
		p.Warnings = append(p.Warnings, cuts)
	}
	return p, nil
}

func learnt(what string, origin *string) string {
	if origin != nil {
		return fmt.Sprintf("the switch has %s already (%s), so nothing was sent; it was not configured, and can go. It cannot be configured while it is there", what, *origin)
	}
	return "the switch has " + what + " already, so nothing was sent; it does not show whether that was configured, or learnt and can go. It cannot be configured while it is there"
}

// Verify returns what a person should know of what the switch showed after the change, or
// an error that wraps a [model.WriteVerificationError], and seen.Stopped if there is one.
func (c Change) Verify(before model.IPv6Config, seen Seen) ([]string, error) {
	after := seen.After
	wrong := func(format string, a ...any) ([]string, error) {
		err := &model.WriteVerificationError{Msg: fmt.Sprintf(format, a...), Before: before, After: after}
		if seen.Stopped != nil {
			return nil, fmt.Errorf("%w; the wait for the change to show was stopped: %w", err, seen.Stopped)
		}
		return nil, err
	}
	learnt := func(text string) string { // only likely if there was time for the change to show
		if seen.Looks < Looks {
			return ""
		}
		return text
	}
	listed := slices.ContainsFunc(after.Addresses, func(a model.IPv6Address) bool {
		return a.Address == c.Address && a.PrefixLen == c.PrefixLen
	})
	switch c.Kind {
	case TurnOn, TurnOff:
		if after.Enabled == nil || *after.Enabled != (c.Kind == TurnOn) {
			return wrong("IPv6 did not read back as %s", map[bool]string{true: "on", false: "off"}[c.Kind == TurnOn])
		}
	case AddAddress:
		if !listed {
			often := "once"
			if seen.Looks > 1 {
				often = fmt.Sprintf("%d times, a second apart", seen.Looks)
			}
			return wrong("the switch does not list %s, which was looked for %s; how long it needs to show an address was never measured, so look again later", c.prefix(), often)
		}
	case DeleteAddress:
		if listed {
			return wrong("the switch still lists %s%s", c.prefix(), learnt(", as it may if it got that address from a router or DHCPv6"))
		}
	case SetGateway:
		if !slices.Contains(after.Gateways, c.Address) {
			return wrong("the switch does not list the IPv6 gateway %s", c.Address)
		}
		if len(after.Gateways) > 1 {
			return []string{fmt.Sprintf("the switch lists several gateways: %v; the others may be learnt from routers, or still be configured", after.Gateways)}, nil
		}
	case DeleteGateway:
		for _, g := range before.Gateways {
			if !slices.Contains(after.Gateways, g) {
				if len(after.Gateways) == 0 {
					return nil, nil
				}
				return []string{fmt.Sprintf("the switch still lists %v, which it may have learnt from routers, or which may still be configured", after.Gateways)}, nil
			}
		}
		return wrong("the switch still lists the gateway %v%s", after.Gateways, learnt(", as it may if it learnt that from a router"))
	}
	return nil, nil
}

// Looks is how often to read after a change that the switch accepted, with a second between
// two. A switch first checks whether another device has a new address, usually for about a
// second (RFC 4862).
const Looks = 5

// Seen is what [Change.Await] saw.
type Seen struct {
	// After is the configuration at the last look.
	After model.IPv6Config
	// Doubt is what the switch then said against the address of the change, or "".
	Doubt string
	// Looks is how many there were.
	Looks int
	// Stopped is why there were no more before the change showed, or nil.
	Stopped error
}

// Await reads the configuration after c was made, until it shows what was asked, at most
// looks times. read also returns what the switch says against the address of c, or "".
// If sleep fails, what was read is still true, and the error is in Stopped.
func (c Change) Await(ctx context.Context, before model.IPv6Config, looks int, sleep func(context.Context, time.Duration) error,
	read func(context.Context) (model.IPv6Config, string, error)) (Seen, error) {
	for seen := (Seen{Looks: 1}); ; seen.Looks++ {
		var err error
		if seen.After, seen.Doubt, err = read(ctx); err != nil {
			return seen, err
		}
		if c.Kind != AddAddress {
			seen.Doubt = ""
		}
		if _, wrong := c.Verify(before, seen); wrong == nil && seen.Doubt == "" || seen.Looks == looks {
			return seen, nil
		}
		if seen.Stopped = sleep(ctx, time.Second); seen.Stopped != nil {
			return seen, nil
		}
	}
}

// Find returns the address of c in cfg, or nil.
func (c Change) Find(cfg model.IPv6Config) *model.IPv6Address {
	for i, a := range cfg.Addresses {
		if a.Address == c.Address {
			return &cfg.Addresses[i]
		}
	}
	return nil
}
