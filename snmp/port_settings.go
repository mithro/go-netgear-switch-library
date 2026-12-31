package snmp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The set speed and flow control of a port, in agentPortConfigTable of NETGEAR's MIBs:
// NETGEAR-SWITCHING-MIB for the GSM7252PS and the M4300s, NETGEAR-SMART-SWITCHING-MIB
// for the S3300. No recording of a switch has the table. What rests on what is in PORT-2
// in docs/hardware-findings.md.

// PortSettingsCaveat is what setting the speed and flow control of a port rests on.
const PortSettingsCaveat = "follows the text of NETGEAR's MIB; nobody has read or changed this table on a real switch"

// portSettingsByName are the models on which a change of the speed or flow control of a
// port goes over SNMP only if the caller names SNMP, since nobody has tried it on one.
// To lift that for a model after a trial (PORT-2), take it out of this line.
var portSettingsByName = []string{"gsm7252ps", "gsm7228ps", "m4300-24x", "m4300-16x"}

// PortSettingsNeedName reports whether SNMP has to be named to change the speed or flow
// control of a port of model m. It is so where nobody has tried such a change.
func PortSettingsNeedName(m *model.SwitchModel) bool {
	return slices.Contains(portSettingsByName, m.Key)
}

// PortSettingsRefusal returns why the speed and flow control of model m's ports cannot be
// set over SNMP, or "" if they can. unverified is true if only a recording is missing.
func PortSettingsRefusal(m *model.SwitchModel) (reason string, unverified bool) {
	if !HasVendorOids(m) {
		return fmt.Sprintf("model %q registers no Netgear vendor OID subtree, and the settings for the speed and flow control of a port "+
			"that this library can write live under it", m.Key), false
	}
	switch m.Key {
	case "gsm7252ps", "gsm7228ps", "m4300-24x", "m4300-16x":
		return "", false
	}
	return fmt.Sprintf("model %q: nobody has recorded anything of this model's vendor subtree, "+
		"so it is not known whether NETGEAR's port table is there (UNVERIFIED-pending-capture)", m.Key), true
}

// The values of agentPortAutoNegAdminStatus and agentPortDot3FlowControlMode. The two MIBs
// have different lists for the second: the S3300's is enable(1), disable(2).
const (
	autoNegOn  = 1
	autoNegOff = 2

	flowSymmetric  = 1
	flowAsymmetric = 2
	flowOffManaged = 3
	flowOffSmart   = 2
)

const (
	mauTypes         = "1.3.6.1.2.1.26.4." // dot3MauType, IANA-MAU-MIB
	netgearPortTypes = ".1.2.8.30."        // agentPortTypeGroup, below the vendor root
)

// mauType is a type of port with one speed and duplex. copper is whether it is one of a
// twisted-pair port.
type mauType struct {
	name   string
	mbps   int
	full   bool
	copper bool
}

// mauTypeOf has the types of dot3MauType by their last number, without those that leave
// the duplex open.
var mauTypeOf = func() map[int]mauType {
	out := map[int]mauType{
		10: {"10BASE-T half duplex", 10, false, true}, 11: {"10BASE-T full duplex", 10, true, true},
		15: {"100BASE-TX half duplex", 100, false, true}, 16: {"100BASE-TX full duplex", 100, true, true},
		17: {"100BASE-FX half duplex", 100, false, false}, 18: {"100BASE-FX full duplex", 100, true, false},
		29: {"1000BASE-T half duplex", 1000, false, true}, 30: {"1000BASE-T full duplex", 1000, true, true},
		54:  {"10GBASE-T", 10000, true, true},
		56:  {"1000BASE-KX", 1000, true, false},
		103: {"2.5GBASE-T", 2500, true, true}, 104: {"5GBASE-T", 5000, true, true},
	}
	for number, name := range map[int]string{21: "1000BASE-X", 23: "1000BASE-LX", 25: "1000BASE-SX", 27: "1000BASE-CX"} {
		out[number] = mauType{name + " half duplex", 1000, false, false}
		out[number+1] = mauType{name + " full duplex", 1000, true, false}
	}
	for number, name := range map[int]string{31: "X", 32: "LX4", 33: "R", 34: "ER", 35: "LR", 36: "SR", 41: "CX4", 55: "LRM", 57: "KX4", 58: "KR"} {
		out[number] = mauType{"10GBASE-" + name, 10000, true, false}
	}
	return out
}()

// netgearTypeOf has the types that NETGEAR's MIB adds, by their last number.
var netgearTypeOf = map[int]mauType{
	1: {"40GBASE-X", 40000, true, false}, 2: {"20GBASE-X", 20000, true, false},
	3: {"25GBASE-X", 25000, true, false}, 4: {"2.5GBASE-X", 2500, true, false},
}

func portType(m *model.SwitchModel, oid string) (mauType, bool) {
	for root, types := range map[string]map[int]mauType{mauTypes: mauTypeOf, m.SNMPVendorBase + netgearPortTypes: netgearTypeOf} {
		if tail, ok := strings.CutPrefix(oid, root); ok {
			number, err := strconv.Atoi(tail)
			t, known := types[number]
			return t, err == nil && known
		}
	}
	return mauType{}, false
}

// portSettings are the cells of one port. One that the switch does not show is 0 or "".
type portSettings struct {
	autoNeg int64
	// fixedType is agentPortDefaultType: the type that the port has without
	// auto-negotiation. With it, the type is only kept.
	fixedType string
	flow      int64
	// ifIndex is the interface that the row says it is for.
	ifIndex int64
}

// speed is the setting as every backend gives it, or nil if it is not understood.
func (p portSettings) speed(m *model.SwitchModel) *model.PortSpeed {
	switch p.autoNeg {
	case autoNegOn:
		return model.Ptr(model.AutoPortSpeed())
	case autoNegOff:
		if t, ok := portType(m, p.fixedType); ok {
			return model.Ptr(model.ForcedPortSpeed(t.mbps, t.full))
		}
	}
	return nil
}

// flowOff is the code for flow control turned off.
func flowOff(m *model.SwitchModel) int64 {
	if m.Key == "gsm7228ps" {
		return flowOffSmart
	}
	return flowOffManaged
}

// flowControl is whether flow control is set, or nil if that is not understood. The
// command line of the GSM7252PS knows only on and off, so its firmware may use the list of
// the S3300, and then 2 is off and not asymmetric.
func (p portSettings) flowControl(m *model.SwitchModel) *bool {
	switch {
	case p.flow == flowSymmetric:
		return model.Ptr(true)
	case p.flow == flowOff(m):
		return model.Ptr(false)
	case p.flow == flowAsymmetric && m.Key != "gsm7252ps":
		return model.Ptr(true)
	}
	return nil
}

// describe names every setting, for an error that says how a port was left.
func (p portSettings) describe(m *model.SwitchModel) string {
	kind := "a type that is not known (" + p.fixedType + ")"
	if t, ok := portType(m, p.fixedType); ok {
		kind = t.name
	} else if p.fixedType == "" {
		kind = "no type"
	}
	var speed string
	switch p.autoNeg {
	case autoNegOn:
		speed = "auto-negotiation on, and " + kind + " kept for when it is turned off"
	case autoNegOff:
		speed = "auto-negotiation off, fixed at " + kind
	default:
		speed = fmt.Sprintf("auto-negotiation not known (%d), with %s", p.autoNeg, kind)
	}
	flow := fmt.Sprintf("not known (%d)", p.flow)
	if on := p.flowControl(m); on != nil {
		flow = map[bool]string{true: "on", false: "off"}[*on]
	}
	return speed + "; flow control " + flow
}

// readPortSettings walks the columns. The key is the table's index, which the MIB says is
// the bridge port and not the interface; ifIndex tells whether they are the same. A
// switch without the table gives no ports.
func (r *Reader) readPortSettings(ctx context.Context) (map[int]portSettings, error) {
	vendor, err := GetVendorOids(r.model)
	if err != nil {
		return nil, err
	}
	cols, err := walkAll(ctx, r.client, vendor.PortDefaultType, vendor.PortAutoNeg, vendor.PortFlowControl, vendor.PortIfIndex)
	if err != nil {
		return nil, err
	}
	types, err := IndexStrColumn(cols[0], vendor.PortDefaultType)
	if err != nil {
		return nil, misfitError{err.Error()}
	}
	autoNeg, err := IndexIntColumn(cols[1], vendor.PortAutoNeg)
	if err != nil {
		return nil, misfitError{err.Error()}
	}
	flow, err := IndexIntColumn(cols[2], vendor.PortFlowControl)
	if err != nil {
		return nil, misfitError{err.Error()}
	}
	ifIndex, err := IndexIntColumn(cols[3], vendor.PortIfIndex)
	if err != nil {
		return nil, misfitError{err.Error()}
	}
	out := map[int]portSettings{}
	for port, v := range types {
		out[port] = portSettings{fixedType: v}
	}
	for port, v := range autoNeg {
		p := out[port]
		p.autoNeg = v
		out[port] = p
	}
	for port, v := range flow {
		p := out[port]
		p.flow = v
		out[port] = p
	}
	for port, v := range ifIndex {
		p := out[port]
		p.ifIndex = v
		out[port] = p
	}
	return out, nil
}

// addPortSettings fills in the settings from NETGEAR's table, on the models that may have
// it. If the switch shows none for a port, or says that the row is another interface's, its
// fields stay as they are. A row that does not say whose it is counts as the port's.
func (r *Reader) addPortSettings(ctx context.Context, ports []model.PortStatus) error {
	if reason, _ := PortSettingsRefusal(r.model); reason != "" {
		return nil
	}
	settings, err := r.readPortSettings(ctx)
	if err != nil {
		return err
	}
	for i := range ports {
		p := settings[ports[i].Port]
		if p.ifIndex != 0 && p.ifIndex != int64(ports[i].Port) {
			continue
		}
		ports[i].SpeedConfig = p.speed(r.model)
		if p.flow != 0 {
			ports[i].FlowControl = p.flowControl(r.model)
		}
	}
	return nil
}

type speedDuplex struct {
	mbps int
	full bool
}

// fixedTypes are the types that this library sets.
var fixedTypes = map[speedDuplex]int{
	{10, false}: 10, {10, true}: 11, {100, false}: 15, {100, true}: 16,
}

// fixedTypeFor returns the type for a fixed speed, or why it cannot be set on model m.
func fixedTypeFor(m *model.SwitchModel, speed model.PortSpeed) (oid, refusal string) {
	if speed.SpeedMbps == nil || speed.FullDuplex == nil {
		return "", "a fixed speed needs a rate and a duplex"
	}
	mbps := *speed.SpeedMbps
	prefix := fmt.Sprintf("model %q: over SNMP this library cannot set %s: ", m.Key, speed)
	switch {
	case mbps == 10 && strings.HasPrefix(m.Key, "m4300-"):
		return "", prefix + "the ports of an M4300 were seen to offer 100 and 10G, and no 10"
	case mbps == 1000:
		return "", prefix + "1000BASE-T needs auto-negotiation. Use auto instead"
	case slices.Contains([]int{2500, 5000, 10000, 20000, 25000, 40000, 100000}, mbps):
		return "", prefix + "NETGEAR's MIB lists no type for it on a copper port, and does not say which ports take the types of other ports. " +
			"The command line may offer it"
	}
	number, ok := fixedTypes[speedDuplex{mbps, *speed.FullDuplex}]
	if !ok {
		return "", prefix + "NETGEAR's MIB has no type for it"
	}
	return mauTypes + strconv.Itoa(number), ""
}

// portToSet reads the settings of a port that is about to be changed. It refuses a member
// of a LAG without force, since the ports of a LAG must be alike.
func (w *Writer) portToSet(ctx context.Context, port int, force bool) (portSettings, error) {
	var none portSettings
	settings, err := w.reader.readPortSettings(ctx)
	if err != nil {
		return none, fmt.Errorf("nothing was sent: %w", err)
	}
	if len(settings) == 0 {
		return none, fmt.Errorf("model %q: the switch answers nothing for NETGEAR's port table (agentPortConfigTable), so its firmware does not "+
			"have it or does not show it to this community. Nothing was sent; use the command line or the web UI: %w", w.model.Key, model.ErrUnsupportedCapability)
	}
	now, ok := settings[port]
	if !ok {
		return none, errSNMP("NETGEAR's port table on the switch has no port %d. Nothing was sent", port)
	}
	if now.ifIndex != int64(port) {
		return none, errSNMP("row %d of NETGEAR's port table is not known to be port %d: the switch gives the interface %d for it (agentPortIfIndex; 0 is no answer). "+
			"Nothing was sent; use the command line or the web UI", port, port, now.ifIndex)
	}
	if force {
		return now, nil
	}
	vendor, _ := GetVendorOids(w.model) // the settings were read, so there is one
	lags, err := walkAll(ctx, w.client, vendor.LagIndex, vendor.LagMember)
	if err != nil {
		return none, fmt.Errorf("whether port %d is in a LAG cannot be read; nothing was sent: %w", port, err)
	}
	if len(lags[1]) == 0 {
		shown := "does not show its LAGs"
		if len(lags[0]) != 0 {
			shown = "shows LAGs but no member of any"
		}
		return none, fmt.Errorf("the switch "+shown+" over SNMP, so it is not known whether port %d is a member of one, which the change may take it out of. "+
			"Nothing was changed; pass force=true to do it anyway: %w", port, model.ErrProtectedPort)
	}
	for _, row := range lags[1] {
		// The index is the LAG and the port.
		if strings.HasSuffix(row.OID, "."+strconv.Itoa(port)) {
			return none, fmt.Errorf("port %d is a member of a LAG, and the change may take it out of it. "+
				"Nothing was changed; pass force=true to do it anyway: %w", port, model.ErrProtectedPort)
		}
	}
	return now, nil
}

// portSettle is how long a port is read again if it does not show a change at once. That a
// switch may take a moment is assumed.
const portSettle = 5 * time.Second

// onceSetter is an optional extension of [WriteClient] that never sends a request twice.
type onceSetter interface {
	SetOnce(ctx context.Context, vb SetVarbind) error
}

// cellSteps makes a change of cells of type T one request at a time, and reads the port
// back after each.
type cellSteps[T comparable] struct {
	w        *Writer
	what     string                               // the change, for the errors
	read     func(ctx context.Context) (T, error) // reads the port
	describe func(T) string                       // names every setting, to say how a port was left
	before   T                                    // what the port had before the change
}

// step writes one cell of a port and reads the port back. It is done when done says so
// of what is read: a request that failed can have been carried out all the same, and is
// not sent again. If it is not done, the port is read again for [portSettle], unless the
// switch refused, and then the error says how the port was left. last is what the port had
// before this step.
func (s cellSteps[T]) step(ctx context.Context, last T, vb SetVarbind, done func(T) bool) (T, error) {
	w, before := s.w, s.before
	set := w.client.Set
	if once, ok := w.client.(onceSetter); ok {
		set = once.SetOnce
	}
	sent := set(ctx, vb)
	now, err := s.readAgain(ctx)
	var waited time.Duration
	var seen *T // what was read before a read that failed
	for err == nil && !done(now) && waited < portSettle && !errors.Is(sent, errRefused) && w.sleep(ctx, w.accessPause) == nil {
		waited += w.accessPause
		seen = model.Ptr(now)
		now, err = s.readAgain(ctx)
	}
	if err != nil {
		had := "The port had " + s.describe(before)
		if last != before {
			had = fmt.Sprintf("The request before it was carried out and left the port with %s. Before that it had %s", s.describe(last), s.describe(before))
		}
		if seen != nil {
			had += ". When last read, after the request, it had " + s.describe(*seen)
		}
		if sent == nil {
			return now, model.NotReadBack("a request for "+s.what, fmt.Errorf("what the switch has now is NOT KNOWN. %s. Read it before you try again: %w", had, err))
		}
		return now, fmt.Errorf("%s: a request failed, but may have been carried out, and the settings cannot be read back, so the outcome is NOT KNOWN. %s. "+
			"Read it before you try again: %w; the request itself: %w", s.what, had, err, sent)
	}
	if done(now) {
		return now, nil
	}
	left := "The port is as it was: " + s.describe(now)
	if now != before {
		left = fmt.Sprintf("The port now has %s. It had %s", s.describe(now), s.describe(before))
	}
	shown := "the switch does not show the change"
	if waited > 0 {
		shown = fmt.Sprintf("the switch did not show the change within %s", formatSeconds(waited))
	}
	if sent != nil {
		return now, fmt.Errorf("%s: a request failed, and %s. %s: %w", s.what, shown, left, sent)
	}
	return now, s.mismatch(fmt.Sprintf("a request was accepted, but %s. %s", shown, left), now)
}

func (s cellSteps[T]) mismatch(problem string, now T) error {
	return &model.WriteVerificationError{Msg: s.what + ": " + problem, Before: s.describe(s.before), After: s.describe(now)}
}

// readAgain reads a port after a request. The link that drops may be the one to
// the switch, so a read without an answer, or without the port, is tried again while there
// is time.
func (s cellSteps[T]) readAgain(ctx context.Context) (T, error) {
	for {
		now, err := s.read(ctx)
		if err == nil || errors.As(err, new(misfitError)) || s.w.sleep(ctx, s.w.accessPause) != nil {
			return now, err
		}
	}
}

// portSteps is the change what of the speed or flow control of port, which had before.
func (w *Writer) portSteps(port int, what string, before portSettings) cellSteps[portSettings] {
	return cellSteps[portSettings]{w, what, func(ctx context.Context) (portSettings, error) {
		settings, err := w.reader.readPortSettings(ctx)
		if err != nil {
			return portSettings{}, err
		}
		now, ok := settings[port]
		if !ok {
			return now, errSNMP("the port table has no port %d any more", port)
		}
		return now, nil
	}, func(p portSettings) string { return p.describe(w.model) }, before}
}

func portCell(column string, port int, value any, letter string) SetVarbind {
	return SetVarbind{OID: fmt.Sprintf("%s.%d", column, port), Value: value, TypeLetter: letter}
}

// SetPortSpeed fixes the speed and duplex of port, or returns it to auto-negotiation, in
// NETGEAR's port table. That is from the text of the MIB and was never tried on a switch;
// [PortSettingsRefusal] says which models it is for, and a switch without the table gives an error
// wrapping [model.ErrUnsupportedCapability]. The link goes down briefly, or for good if
// the other end does not match.
//
// Only 10 and 100 Mbit/s can be fixed, on an M4300 only 100, and only on a port that the
// switch describes as a copper one. Any other speed or port is refused with an error
// wrapping [model.ErrUnsupportedCapability]. A protected port needs force, and so does a
// member of a LAG, and any port if the switch does not show the members of its LAGs, which
// is so too if no LAG has one; the error wraps [model.ErrProtectedPort]. The table counts
// bridge ports, so a port is refused if the switch does not say that its row is this port.
//
// The speed and auto-negotiation are two settings. The speed is written first, which
// changes nothing while the port negotiates, and auto-negotiation is turned off only when
// the speed reads back, for which the switch has a few seconds. After
// [model.AutoPortSpeed] the port keeps the last fixed speed for when auto-negotiation is
// turned off. If a step fails, SetPortSpeed stops, and the error says what the port has
// now. No request is sent twice, unless w has a client of your own that does so. Once the
// change has begun, it goes on for up to a minute even if ctx ends.
//
// A fixed speed that the port plainly has already is not sent again. [model.AutoPortSpeed]
// is always sent, since a port limited to some speeds may look the same; nothing shows
// afterwards whether such a limit is gone.
func (w *Writer) SetPortSpeed(ctx context.Context, port int, speed model.PortSpeed, force bool) error {
	if reason, _ := PortSettingsRefusal(w.model); reason != "" {
		return fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	if err := w.checkPort(port); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	var fixedType string
	if !speed.Autonegotiate {
		var refusal string
		if fixedType, refusal = fixedTypeFor(w.model, speed); refusal != "" {
			err := fmt.Errorf("%s: %w", refusal, model.ErrUnsupportedCapability)
			if speed.Check() != nil {
				err = model.ArgumentError(err)
			}
			return err
		}
	}
	before, err := w.portToSet(ctx, port, force)
	if err != nil {
		return err
	}
	if before.autoNeg != autoNegOn && before.autoNeg != autoNegOff {
		return errSNMP("the switch does not say whether port %d negotiates (agentPortAutoNegAdminStatus is %d; 0 is no answer). Nothing was sent", port, before.autoNeg)
	}
	if fixedType != "" {
		if t, known := portType(w.model, before.fixedType); !known || !t.copper {
			return fmt.Errorf("model %q: over SNMP a speed is fixed only on a port that the switch describes as a copper one, and port %d has %s. "+
				"Nothing was sent; the command line or the web UI may do it: %w", w.model.Key, port, before.describe(w.model), model.ErrUnsupportedCapability)
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("nothing was sent: %w", err)
	}
	ctx, cancel := w.finishAccess(ctx)
	defer cancel()

	vendor, _ := GetVendorOids(w.model)
	what := fmt.Sprintf("port %d speed -> %s", port, speed)
	steps := w.portSteps(port, what, before)
	now := before
	// Neither step is made if the port plainly has the fixed speed.
	if fixedType != "" && now.fixedType != fixedType {
		now, err = steps.step(ctx, now, portCell(vendor.PortDefaultType, port, fixedType, "o"),
			func(p portSettings) bool { return p.fixedType == fixedType })
		if err != nil {
			return err
		}
	}
	if want := map[bool]int64{true: autoNegOn, false: autoNegOff}[speed.Autonegotiate]; speed.Autonegotiate || now.autoNeg != want {
		now, err = steps.step(ctx, now, portCell(vendor.PortAutoNeg, port, want, "i"),
			func(p portSettings) bool {
				return p.autoNeg == want && (speed.Autonegotiate || p.fixedType == fixedType)
			})
		if err != nil {
			return err
		}
	}
	if now.flow != before.flow {
		return steps.mismatch("it was made, but the port's flow control changed too", now)
	}
	return nil
}

// SetFlowControl turns IEEE 802.3x flow control on port on or off, in the same table as
// [Writer.SetPortSpeed] and with the same refusals of a port. The link may drop for a
// moment.
//
// If the port plainly has this setting already, nothing is sent. On means symmetric. A
// port of an M4300 that is set to asymmetric counts as on and is left alone. Whether a
// GSM7252PS has three values, as in its MIB, or only on and off, as on its command line, is
// not known: there this value reads as nil, and the switch may refuse to turn flow control off.
// An S3300 has two values in its MIB, where 2 is off. If its firmware has the three all the
// same, turning flow control off sets asymmetric, and that reads as off.
func (w *Writer) SetFlowControl(ctx context.Context, port int, enabled bool, force bool) error {
	if reason, _ := PortSettingsRefusal(w.model); reason != "" {
		return fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability)
	}
	if err := w.checkPort(port); err != nil {
		return err
	}
	if err := w.guard(port, force); err != nil {
		return err
	}
	before, err := w.portToSet(ctx, port, force)
	if err != nil {
		return err
	}
	if before.flow == 0 {
		return fmt.Errorf("model %q: the switch shows no flow control for port %d in NETGEAR's port table. Nothing was sent; "+
			"use the command line or the web UI: %w", w.model.Key, port, model.ErrUnsupportedCapability)
	}
	if on := before.flowControl(w.model); on != nil && *on == enabled {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("nothing was sent: %w", err)
	}
	ctx, cancel := w.finishAccess(ctx)
	defer cancel()

	vendor, _ := GetVendorOids(w.model)
	want := flowOff(w.model)
	if enabled {
		want = flowSymmetric
	}
	what := fmt.Sprintf("port %d flow control -> %v", port, enabled)
	steps := w.portSteps(port, what, before)
	now, err := steps.step(ctx, before, portCell(vendor.PortFlowControl, port, want, "i"),
		func(p portSettings) bool { return p.flow == want })
	if err != nil {
		return err
	}
	if now.autoNeg != before.autoNeg || now.fixedType != before.fixedType {
		return steps.mismatch("it was made, but the port's speed setting changed too", now)
	}
	return nil
}
