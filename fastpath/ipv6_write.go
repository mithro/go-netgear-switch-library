package fastpath

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/internal/cli"
	"github.com/mithro/go-netgear-switch-library/internal/ipv6"
	"github.com/mithro/go-netgear-switch-library/model"
)

// IPv6WriteCaveat is what the changes of the IPv6 configuration rest on.
const IPv6WriteCaveat = "the commands come from a manual and were never recorded on a switch, nor was what it shows afterwards"

// IPv6WriteRefusal returns why the command line of m cannot change its IPv6 configuration,
// or "" if it can. Only a recording is missing.
func IPv6WriteRefusal(m *model.SwitchModel) string {
	switch {
	case m.Key == "gsm7252ps":
		return ""
	case strings.HasPrefix(m.Key, "m4300-"):
		return fmt.Sprintf("model %q: NETGEAR's manual for the M4300 (202-11997-09) has commands for it, but nobody has recorded them. "+
			"The first of them, \"ipv6 management vlan N\" or \"ipv6 management port U/S/P\", names the management interface for IPv6 and "+
			"deletes the one that was there, so a guess could cut off the switch. To add this, record \"show ip management\" and \"show running-config\" before and "+
			"after each of \"ipv6 management ...\", \"ipv6 address ...\" and \"ipv6 route ::/0 ...\", on a switch that can also be reached another way "+
			"(UNVERIFIED-pending-capture)", m.Key)
	}
	return fmt.Sprintf("model %q: no manual describes the command line of its S3300 firmware, and nobody has recorded how it changes "+
		"IPv6. To add this, record the help for \"network ipv6 ?\" over telnet, and \"show network\" after each command "+
		"(UNVERIFIED-pending-capture)", m.Key)
}

// SetIPv6Enabled turns IPv6 on the management interface on or off and reads it back.
//
// This and the four methods for addresses and the gateway work on the gsm7252ps. On the other
// models the error wraps [model.ErrUnsupportedCapability]. FROM THE MANUAL (202-11054-02),
// never recorded on a switch: the commands, "network ipv6 ...", all in privileged mode.
//
// Each reads the configuration, sends one command once, and reads the configuration again.
// If the switch is as asked already, nothing is sent. Without force, the error wraps
// [model.ErrLockOut] if the session itself needs what is turned off, removed or replaced; see
// [ConnectedTo]. If that is not known, a warning says so. If the state cannot be read back,
// the error says that the outcome is NOT KNOWN, or wraps [model.ErrNotReadBack] if the
// switch accepted the command. An error wrapping [ErrNothingChanged] came before the
// command. The change is not saved: [Writer.SaveConfig] does that.
func (w *Writer) SetIPv6Enabled(ctx context.Context, on, force bool) (model.IPv6ChangeResult, error) {
	return w.changeIPv6(ctx, ipv6.Enable(on), force)
}

// SetIPv6Address adds an IPv6 address to those of the management interface. The others
// stay. The manual asks for a global address, so a link-local one gives an error
// wrapping [model.ErrConfig]. "show network" does not tell a configured address from one that
// the switch learnt, so for one that is there already nothing is sent, with force too, and a
// warning says that: an address that is there only because it was learnt cannot be made to
// stay. A new address is looked for during some seconds, since the switch may
// first check whether another device has it. See [Writer.SetIPv6Enabled] for the rest.
func (w *Writer) SetIPv6Address(ctx context.Context, address string, prefixLen int, force bool) (model.IPv6ChangeResult, error) {
	return w.changeIPv6(ctx, ipv6.Change{Kind: ipv6.AddAddress, Address: address, PrefixLen: prefixLen}, force)
}

// DeleteIPv6Address removes one IPv6 address from the management interface. A link-local
// address cannot be configured, so it is the switch's own and is refused. One that the
// switch learnt stays, which is a [model.WriteVerificationError]. See [Writer.SetIPv6Enabled]
// for the rest.
func (w *Writer) DeleteIPv6Address(ctx context.Context, address string, prefixLen int, force bool) (model.IPv6ChangeResult, error) {
	return w.changeIPv6(ctx, ipv6.Change{Kind: ipv6.DeleteAddress, Address: address, PrefixLen: prefixLen}, force)
}

// SetIPv6Gateway sets the default router for IPv6, a global or link-local address. ASSUMED:
// that it replaces one that was set. The manual speaks of "gateways", so that one may stay, as
// those do that the switch learnt; a warning names what is listed then. See [Writer.SetIPv6Enabled] for the rest.
func (w *Writer) SetIPv6Gateway(ctx context.Context, gateway string, force bool) (model.IPv6ChangeResult, error) {
	return w.changeIPv6(ctx, ipv6.Change{Kind: ipv6.SetGateway, Address: gateway}, force)
}

// DeleteIPv6Gateway removes the default router for IPv6. One that the switch learnt stays,
// which is a [model.WriteVerificationError] if nothing else went. See
// [Writer.SetIPv6Enabled] for the rest.
func (w *Writer) DeleteIPv6Gateway(ctx context.Context, force bool) (model.IPv6ChangeResult, error) {
	return w.changeIPv6(ctx, ipv6.Change{Kind: ipv6.DeleteGateway}, force)
}

// errNoWait ends the looks at a change that the switch did not simply accept.
var errNoWait = errors.New("no need to wait")

// ipv6Cmd is the command for c. ASSUMED: that "no network ipv6 address" without an address
// would remove all of them, so it is never sent.
func ipv6Cmd(c ipv6.Change) string {
	switch c.Kind {
	case ipv6.TurnOn:
		return "network ipv6 enable"
	case ipv6.TurnOff:
		return "no network ipv6 enable"
	case ipv6.AddAddress:
		return fmt.Sprintf("network ipv6 address %s/%d", c.Address, c.PrefixLen)
	case ipv6.DeleteAddress:
		return fmt.Sprintf("no network ipv6 address %s/%d", c.Address, c.PrefixLen)
	case ipv6.SetGateway:
		return "network ipv6 gateway " + c.Address
	}
	return "no network ipv6 gateway"
}

func (w *Writer) changeIPv6(ctx context.Context, c ipv6.Change, force bool) (model.IPv6ChangeResult, error) {
	var none model.IPv6ChangeResult
	if reason := IPv6WriteRefusal(w.model); reason != "" {
		return none, fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	c, err := c.Check()
	if err != nil {
		return none, err
	}
	if a, err := ipv6.Parse(c.Address); err == nil && a.IsLinkLocalUnicast() && c.Kind != ipv6.SetGateway {
		return none, errCliArgument("%s is a link-local address, which this switch makes itself: it can be neither added nor removed", c.Address)
	}
	before, err := w.reader.GetIPv6Config(ctx)
	if err != nil {
		return none, fmt.Errorf("%w, because the IPv6 configuration could not be read: %w", ErrNothingChanged, err)
	}
	conn := ipv6.Connection{Console: CarriedBy(w.session) == model.BackendConsole}
	conn.Local, conn.Remote = ConnectedTo(w.session)
	plan, err := c.Plan(before, conn, force)
	if err != nil {
		return none, err
	}
	if plan.Done {
		return model.IPv6ChangeResult{Before: before, After: before, Warnings: plan.Warnings}, nil
	}
	if err := ctx.Err(); err != nil {
		return none, fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}

	command := ipv6Cmd(c)
	said, err := w.session.Run(ctx, command)
	if notSent(err) {
		return none, fmt.Errorf("%w: %w", ErrNothingChanged, err)
	}
	unknown := func(answer string, err error) error {
		return cli.Without(fmt.Errorf("%q was sent%s, but the IPv6 configuration could not be read back, so whether it worked is NOT KNOWN; look another way, and do not send it again before that: %w",
			command, answer, err), ErrNotSent)
	}
	if err != nil {
		return none, unknown("", err)
	}
	said = strings.TrimSpace(said)
	sleep := w.sleep
	if said != "" { // then there is nothing to wait for
		sleep = func(context.Context, time.Duration) error { return errNoWait }
	}
	renewed := false
	after, doubt, err := c.Await(ctx, before, sleep, func(ctx context.Context) (model.IPv6Config, string, error) {
		now, err := w.reader.GetIPv6Config(ctx)
		// If the connection failed only then, another one can tell, unless the change cut it.
		if errors.Is(err, ErrCliTransport) && !plan.Cuts && !renewed && renewSession(w.session, err) {
			renewed = true
			now, err = w.reader.GetIPv6Config(ctx)
		}
		if a := c.Find(now); a != nil && a.Origin == nil && a.OriginText != nil {
			return now, *a.OriginText, err
		}
		return now, "", err
	})
	switch {
	case err != nil && said == "":
		return none, errNotReadBack(fmt.Sprintf("%q", command), err)
	case err != nil:
		return none, unknown(fmt.Sprintf(" and answered with %q", said), err)
	}
	warnings, err := c.Verify(before, after)
	if said != "" {
		now := "the change shows all the same"
		if err != nil {
			now = err.Error()
		}
		return none, errAnswer(said, "%q: %s; %s", command, said, now)
	}
	if err != nil {
		return none, err
	}
	if doubt != "" {
		warnings = append(warnings, fmt.Sprintf("the switch lists %s with the word [%s], which this library does not know: the switch may still be checking "+
			"whether another device has this address, or have found one, and then does not use it; look again", c.Address, doubt))
	}
	return model.IPv6ChangeResult{Before: before, After: after, Changed: true, Warnings: append(append(plan.Warnings, warnings...),
		"the change is not saved, so a restart of the switch brings the old state back; save_config saves all that is running")}, nil
}
