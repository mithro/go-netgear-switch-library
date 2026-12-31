package webui

import (
	"context"
	"errors"
	"fmt"

	"github.com/mithro/go-netgear-switch-library/internal/mgmtip"
	"github.com/mithro/go-netgear-switch-library/model"
)

// setGS110EMXMgmtIP sets the management address on the system information page. It is the
// request with which [Writer.SetHostname] was run on a real switch, with other values in
// it: MGMT-1 in docs/hardware-findings.md.
func (w *Writer) setGS110EMXMgmtIP(ctx context.Context, address, netmask, gateway string, force bool) error {
	path, err := requirePath(w.model.Key, w.spec.SysinfoPath, "the system-information page")
	if err != nil {
		return err
	}
	if !force {
		return fmt.Errorf("set_mgmt_ip moves the address this session is using and can leave the switch unreachable; pass force=true: %w", model.ErrProtectedPort)
	}
	if err := mgmtip.Check(address, netmask, gateway); err != nil {
		return err
	}
	page, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	before, err := ParseSysInfo(page)
	if err != nil {
		return err
	}
	name, err := before.hostname() // it is sent back
	if err != nil {
		return fmt.Errorf("nothing was sent: %w", err)
	}
	want := before
	want.IPMode, want.IPAddress, want.SubnetMask, want.GatewayAddress = model.IPModeStatic, address, netmask, gateway
	if before == want {
		return nil
	}

	what := fmt.Sprintf("management IP -> %s/%s via %s", address, netmask, gateway)
	whereTo := func(err error) error {
		if address == before.IPAddress {
			return err
		}
		return fmt.Errorf("the switch may have moved from %s to %s, so look for it there first: %w", before.IPAddress, address, err)
	}
	unknown := func(err error) error { return errSentUnverified(what, whereTo(err)) }
	reply, err := w.session.PostForm(ctx, path, GS110EMXSwitchInfoForm(name, emxDHCPOff, address, netmask, gateway))
	var notSent *notSentError
	var bounced *postBouncedError
	switch {
	case errors.As(err, &notSent) || errors.As(err, &bounced): // the switch did not act on it
		return fmt.Errorf("%s: %w", what, err)
	case err != nil: // as a switch that has moved may well do
		return unknown(err)
	case isLoginPage(w.spec, reply):
		return whereTo(errLoginReply(what))
	}
	if msg := w.gs110emxRefusal(reply); msg != "" {
		return errHTTP("switch refused %s; it said: %s", what, msg)
	}
	if page, err = w.session.GetPage(ctx, path); err != nil {
		return unknown(err)
	}
	after, err := ParseSysInfo(page)
	if err != nil {
		return unknown(err)
	}
	if after.MacAddress != before.MacAddress {
		return unknown(errHTTP("another switch, %s, answers at the old address now", after.MacAddress))
	}
	if after != want {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("the system information page did not read back with the address %s/%s via %s and the rest as before", address, netmask, gateway),
			Before: before,
			After:  after,
		}
	}
	return nil
}
