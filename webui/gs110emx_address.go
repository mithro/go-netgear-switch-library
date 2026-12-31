package webui

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/mithro/go-netgear-switch-library/model"
)

// checkMgmtIP returns an error unless the three can be a switch's static address. The page
// of the gs110emx checks characters alone. Whether the gateway is in the switch's network
// is left to the caller: a wrong one does not stop access from the same network.
func checkMgmtIP(address, netmask, gateway string) error {
	parsed := map[string]netip.Addr{}
	for _, v := range []struct{ what, text string }{{"address", address}, {"netmask", netmask}, {"gateway", gateway}} {
		ip, err := netip.ParseAddr(v.text)
		if err != nil || !ip.Is4() {
			return fmt.Errorf("the %s %q is not an IPv4 address in dotted form: %w", v.what, v.text, model.ErrConfig)
		}
		parsed[v.what] = ip
	}
	bits := func(what string) uint32 { b := parsed[what].As4(); return binary.BigEndian.Uint32(b[:]) }
	mask, host := bits("netmask"), ^bits("netmask")
	if mask == 0 || host&(host+1) != 0 {
		return fmt.Errorf("%s is not a netmask: %w", netmask, model.ErrConfig)
	}
	ip := parsed["address"]
	// A mask of 31 or 32 bits leaves no address for the network itself.
	reserved := host > 1 && (bits("address")&host == 0 || bits("address")&host == host)
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.As4()[0] == 0 || ip.As4()[0] >= 240 || reserved {
		return fmt.Errorf("a switch cannot have the address %s with the netmask %s: %w", address, netmask, model.ErrConfig)
	}
	return nil
}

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
	if err := checkMgmtIP(address, netmask, gateway); err != nil {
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
	want := before
	want.IPMode, want.IPAddress, want.SubnetMask, want.GatewayAddress = model.IPModeStatic, address, netmask, gateway
	if before == want {
		return nil
	}

	what := fmt.Sprintf("management IP -> %s/%s via %s", address, netmask, gateway)
	unknown := func(err error) error {
		if address != before.IPAddress {
			err = fmt.Errorf("the switch may have moved from %s to %s, so look for it there first: %w", before.IPAddress, address, err)
		}
		return errSentUnverified(what, err)
	}
	reply, err := w.session.PostForm(ctx, path, GS110EMXSwitchInfoForm(before.SwitchName, emxDHCPOff, address, netmask, gateway))
	var notSent *notSentError
	switch {
	case errors.As(err, &notSent) || errors.Is(err, model.ErrHTTPAuth): // which says what became of the request
		return fmt.Errorf("%s: %w", what, err)
	case err != nil: // as a switch that has moved may well do
		return unknown(err)
	case isLoginPage(w.spec, reply):
		return errLoginReply(what)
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
