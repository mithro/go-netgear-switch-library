// switch_write.go: the public Switch write methods, mirroring Python's
// SyncSwitch write methods (sync_api.py) -- every method below is a thin
// writeVia wrapper. writeVia (write_dispatch.go) resolves exactly ONE
// backend per call -- o.Backend if set, else this Switch's pinned model
// default -- builds/reuses that single BackendWriter, and runs the op over
// it; there is NO fallback to a second backend under any circumstance, and
// an op that backend can't serve raises naming it (wrapping
// model.ErrUnsupportedCapability), exactly paralleling switch.go's read
// methods and readVia. Ported from the pinned Python source (that repo is
// read-only from here); any discrepancy between this file and the pinned
// Python source is a bug in this file. See
// docs/superpowers/plans/2026-07-30-slice-04-dossier-snmp-write.md (D-WR)
// §3 for the full semantics this file implements.

package netgearswitch

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/capabilities"
	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/snmp"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// Write holds the options of one write. The zero value respects protected ports
// and uses the default backend.
type Write struct {
	// Force allows a write that would otherwise be refused with [ErrProtectedPort]: one
	// that disturbs a protected port, one that takes a trunk port out of trunk mode (see
	// [Switch.SetVlanMembership]), one that changes the speed or flow control of a member
	// of a LAG (see [Switch.SetPortSpeed]), one that could cut the power of a device (see
	// [Switch.SetPoEConfig]), one that could cut off access to the switch (see
	// [Switch.SetService] and [Switch.RemoveSNMPCommunity]) or replace its host key or
	// certificate (see [Switch.GenerateSSHHostKey], [Switch.UploadSSHHostKeySCP] and
	// [Switch.GenerateHTTPSCertificate]),
	// or one of the few that always need it: [Switch.SetMgmtIP],
	// [Switch.UploadCertificate], [Switch.DeleteSSHHostKey], [Switch.DeleteHTTPSCertificate]
	// and, over NSDP, [Switch.DeleteVlan]. [Switch.UploadCertificateSCP] needs it too, and has an argument
	// for it. Over SNMP, a change of the community that the Switch writes with is refused
	// with Force too.
	Force bool
	// Backend names the backend for this write; nil means the default. If it
	// cannot serve the write, the error wraps [ErrUnsupportedCapability]; no
	// other backend is tried.
	Backend *model.Backend
}

// CycleOption configures one [Switch.CyclePoE] or [Switch.ClearPoEFault] call.
type CycleOption func(*snmp.PoeCycleTimeouts)

// WithCycleTimeouts sets how long to wait for the port. The default is
// [DefaultPoeCycleTimeouts]. The web UI backend ignores it.
func WithCycleTimeouts(t snmp.PoeCycleTimeouts) CycleOption {
	return func(pt *snmp.PoeCycleTimeouts) { *pt = t }
}

// cycleTimeoutsFromOptions applies opts (in order) to
// snmp.DefaultPoeCycleTimeouts(), mirroring Python's default-then-override
// keyword-argument shape.
func cycleTimeoutsFromOptions(opts []CycleOption) snmp.PoeCycleTimeouts {
	timeouts := snmp.DefaultPoeCycleTimeouts()
	for _, opt := range opts {
		opt(&timeouts)
	}
	return timeouts
}

// SetPoE turns Power over Ethernet on a port on or off. Turning it off on a
// protected port needs Force, and over the web UI turning it on does too. It is
// supported on models with PoE, over every backend except NSDP, which is the
// default on the GS305EP. On that model it was never tried on a real switch, and
// the request carries the port's other PoE settings, see [webui.Writer.SetPoE].
func (s *Switch) SetPoE(ctx context.Context, port int, on bool, o Write) error {
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.SetPoE(ctx, port, on, o.Force)
	})
}

// SetPoEConfig changes the PoE configuration of a port: its priority, power mode,
// limit type, power limit and detection type. Only the settings that c names
// change. The words and the unit are those of [Switch.GetPoE], so what that read
// can be written back.
//
// The web UI of the GSM7252PS, S3300, M4300-16X and GS305EP changes all of them,
// and that of the GS728TPP the priority. The command line of the GSM7252PS and
// M4300-16X changes all of them too, except to the priority medium. Its commands are
// known only from manuals, and it needs one for each setting, so a change can stop half
// way; the error then says how the port is now. SNMP, the default backend of the managed
// models, changes the priority of the first three. There it also changes the limit type,
// power limit and detection type, one request each, but only if SNMP is named, in o or with
// [WithBackend]: that follows the text of NETGEAR's MIB, and nobody has read those columns
// on a switch. [Switch.GetPoE] over SNMP does not show these three either: read them over
// HTTP. For the power mode, for the other models and for a value that the switch does
// not offer, such as the priority medium on a GSM7252PS, the error wraps
// [ErrUnsupportedCapability], and names the backend to use, if there is one; no other
// backend is tried. [Switch.CheckPoEConfig] tells beforehand.
//
// A power limit counts only with the limit type [PoELimitTypeUser]. It must be at
// least 3000 mW, no more than the port can deliver, and a number that the switch
// can store: in steps of 10 mW over the web UI of the M4300-16X, and of 100 mW on the
// GS305EP. A limit that no port can have, and a word that no switch has, give an error
// wrapping [ErrConfig] before anything is read.
//
// No such change was ever sent to a real switch by this library;
// docs/hardware-findings.md says what each rests on. A change can cost a device
// its power. That is plain for a lower limit, or for a mode or detection type that
// the device does not suit. A port with a higher priority also goes before the
// others when power runs short, and a protected port may then lose its power. Whether
// a switch takes the power off the port for a moment, to apply a change, is not
// known. So look at [Switch.GetPoE] some seconds later.
//
// A protected port needs Force for every change. Any port does for a new limit below what
// it delivers now, and for a change to the mode 802.3af ("Disable" on the GSM7252PS) if
// it delivers more than 15.4 W. The error then wraps [ErrProtectedPort]. On the GS305EP
// this is not checked, since its page with the settings does not show the power.
func (s *Switch) SetPoEConfig(ctx context.Context, port int, c PoEConfig, o Write) error {
	var requested []model.Backend
	if o.Backend != nil {
		requested = append(requested, *o.Backend)
	}
	// Refuse before a password is asked for.
	if err := s.CheckPoEConfig(c, requested...); err != nil {
		return err
	}
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.SetPoEConfig(ctx, port, c, o.Force)
	})
}

// SetPortEnabled turns a port on or off. Turning a protected port off needs
// Force, and over the web UI turning it on does too. The managed models support
// it over every backend they have, and the GS110EMX over the web UI. Its page has one
// setting for on or off and for the speed, so turning on a port that is off sets its
// speed to auto. If the port is plainly on already, nothing is sent, and a fixed speed
// stays.
//
// The change is confirmed only if the switch then says plainly that the port is on or
// off. For a port that it turned off itself ([PortStatus].AdminText "D-Disable") or one
// with a word that is not known, the error is a [WriteVerificationError] with that word,
// although the switch may have stored the setting. If the switch gives this port a link
// status that is not known, SNMP and the web UI of the FASTPATH models make the change
// all the same. The others refuse it before anything is sent, except the GS110EMX for a
// port that is off.
func (s *Switch) SetPortEnabled(ctx context.Context, port int, enabled bool, o Write) error {
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.SetPortEnabled(ctx, port, enabled, o.Force)
	})
}

// SetPortDescription sets the text label of a port; "" clears it. A protected
// port needs Force. SNMP, NSDP and the command line serve it, and so do the web UIs of
// the GS728TPP, S3300, GS110EMX and GS305EP. The last three take printable ASCII without
// & < > " ' \ and %, and up to 64, 20 and 16 characters. Their request carries the port's
// other settings too, so a GS110EMX port with a fixed speed is refused, and a GS305EP port
// whose PoE priority is not low. That was never tried on a real switch: see
// webui.Writer.SetPortDescription.
func (s *Switch) SetPortDescription(ctx context.Context, port int, description string, o Write) error {
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.SetPortDescription(ctx, port, description, o.Force)
	})
}

// SetPortSpeed fixes the speed and duplex of a port with [ForcedPortSpeed], or lets it
// negotiate with [AutoPortSpeed]. Other values of speed are not valid. The link drops for
// a moment. A protected port needs Force, and so does a member of a link aggregation
// group (LAG), over SNMP, the command line and the web UI of the managed models. Over
// SNMP every port does if the switch does not show the members of its LAGs, which is so
// too if no LAG has one. The command line and the web UIs serve it, and SNMP on the
// GSM7252PS, S3300 and M4300. On these models name the backend, in o or with
// [WithBackend]: SNMP is their default, but a change over it was never tried on a real
// switch, so without a name it is refused. Which speeds can be fixed depends on the model
// and the backend, and another one is refused before anything is sent, or by the switch:
// see fastpath.Writer.SetPortSpeed, webui.Writer.SetPortSpeed and
// snmp.Writer.SetPortSpeed.
//
// A fixed speed that the port has already is not sent again. AutoPortSpeed is always
// sent, since a port limited to some speeds looks the same.
func (s *Switch) SetPortSpeed(ctx context.Context, port int, speed PortSpeed, o Write) error {
	return s.writeNamedVia(ctx, "set_port_speed", o.Backend, func(w BackendWriter) error {
		return w.SetPortSpeed(ctx, port, speed, o.Force)
	})
}

// SetFlowControl turns IEEE 802.3x flow control on a port on or off. A protected port
// needs Force, and so does a member of a LAG, as for [Switch.SetPortSpeed]. The command
// line serves it, the web UI of most models, and SNMP on the GSM7252PS, S3300 and M4300.
// On these models name the backend, as for [Switch.SetPortSpeed].
func (s *Switch) SetFlowControl(ctx context.Context, port int, enabled bool, o Write) error {
	return s.writeNamedVia(ctx, "set_flow_control", o.Backend, func(w BackendWriter) error {
		return w.SetFlowControl(ctx, port, enabled, o.Force)
	})
}

// SetPVID sets the default VLAN of a port. A protected port needs Force. Every
// backend serves it, except the web UI of the M4300s and S3300: that of the S3300 and
// M4300-24X was never tried on a real switch, and is refused before the login. The web
// UI of the GSM7252PS refuses a port in a link aggregation group, also with Force. The
// port need not be in the VLAN there: untagged traffic then goes to the new VLAN at once.
//
// Over SSH and telnet on the M4300s and S3300 it also changes the port's switchport
// mode, and a trunk port needs Force; see [Switch.SetVlanMembership]. Otherwise nothing
// checks whether the port is a trunk, so list uplinks with [WithProtectedPorts]. What a PVID
// set over SNMP does to a trunk port of an M4300 is not known. On the web UI of the
// GS305EP the port must be in the VLAN already.
func (s *Switch) SetPVID(ctx context.Context, port, vlan int, o Write) error {
	if err := s.refuseUnverifiedWrite(o.Backend, webui.PVIDWriteUnverified); err != nil {
		return err
	}
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.SetPVID(ctx, port, vlan, o.Force)
	})
}

// SetVlanMembership makes a port a tagged or untagged member of a VLAN, or
// removes it with [VlanExcluded]. A protected port needs Force. Every backend
// serves it.
//
// The port stays in its other VLANs, so to move a port, also remove it from the
// old one. The M4300s over SNMP are the exception: there a port has one untagged
// VLAN, and making it untagged in another replaces it; see
// [snmp.PlanSwitchportMembership].
//
// Over SSH and telnet on the M4300s and S3300, the port is put into switchport
// mode general and left in it, which can also change its other VLANs. That could
// cut off what is behind an uplink, so a trunk port is refused with
// [ErrProtectedPort] unless Force is set. On the S3300, where a trunk cannot be
// told apart, so is every port that is tagged in a VLAN. A trunk that carries only
// its native VLAN, and a member of a link aggregation group, are not recognised and
// not refused. [fastpath.Writer.SetVLANMembership] has the details. SNMP, the
// default, does not have this effect and does not refuse a trunk.
//
// Over NSDP, a VLAN that does not exist is created. The web UI of the GS305EP does
// not remove a port from the VLAN that is its PVID.
func (s *Switch) SetVlanMembership(ctx context.Context, vlanID, port int, mode VlanMode, o Write) error {
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.SetVlanMembership(ctx, vlanID, port, mode, o.Force)
	})
}

// CreateVlan creates a VLAN without ports. It never needs Force. NSDP and the web
// UI of the GS105PE have no VLAN names and ignore name; the web UI of the GS305EP
// needs one of 1 to 14 characters.
//
// SNMP, NSDP and the command line serve it, and so does the web UI of the
// GS728TPP, GS305EP, GS105PE and GSM7252PS. On the GS728TPP the default backend, SNMP,
// cannot create a VLAN; use [BackendHTTP].
//
// The web UI of the GS110EMX and S3300 is refused before anything is sent: the library
// can write their page, but that was never tried on a real switch. Use the default, NSDP
// on the GS110EMX and SNMP on the S3300.
func (s *Switch) CreateVlan(ctx context.Context, vlanID int, name string, o Write) error {
	if err := s.refuseUnverifiedVLANWrite("create_vlan", o.Backend); err != nil {
		return err
	}
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.CreateVlan(ctx, vlanID, name)
	})
}

// DeleteVlan deletes a VLAN. It needs Force if a protected port is a member of the
// VLAN or has it as its PVID; with protected ports it first reads both over the
// same backend. Over NSDP it always needs Force. The backends are those of
// [Switch.CreateVlan], and on the GS728TPP both SNMP and the web UI.
//
// What a switch does with ports that still have the VLAN as their PVID is not
// known, on any model or backend: no capture shows such a delete.
// The simulated switches of package virtual give these ports PVID 1, which is an
// assumption. The delete is not refused and the PVIDs are not looked at afterwards,
// so move such ports with [Switch.SetPVID] first, or check [Switch.GetPVIDs]. Only
// the web UI of the GS305EP refuses it, with [ErrConfig], even with Force.
//
// On the web UI of the GSM7252PS a delete takes some 8 to 18 s.
func (s *Switch) DeleteVlan(ctx context.Context, vlanID int, o Write) error {
	if err := s.refuseUnverifiedVLANWrite("delete_vlan", o.Backend); err != nil {
		return err
	}
	if err := s.guardVLANDeleteMembers(ctx, vlanID, o.Force, o.Backend); err != nil {
		return err
	}
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.DeleteVlan(ctx, vlanID, o.Force)
	})
}

// readOptsForBackend converts a write-side *model.Backend override
// (Write.Backend, possibly nil) into the ReadOption slice
// guardVLANDeleteMembers's reads need to run over the
// SAME backend the delete itself will use (D-REC A.7/A.10.7): nil yields no
// options, so GetVLANs falls through to its own default resolution --
// identical to what the delete's own writeVia call uses for backend=nil.
func readOptsForBackend(b *model.Backend) []ReadOption {
	if b == nil {
		return nil
	}
	return []ReadOption{WithReadBackend(*b)}
}

// vlanReader is a backend whose GetVLANs needs a request for each VLAN and that
// can read just one instead. It returns nil if there is no such VLAN.
type vlanReader interface {
	GetVLAN(ctx context.Context, vlan int) (*model.VLANInfo, error)
}

// refuseUnverifiedVLANWrite refuses op, "create_vlan" or "delete_vlan", over a web UI
// on which it was never run; see [webui.VLANWriteUnverified].
func (s *Switch) refuseUnverifiedVLANWrite(op string, backend *model.Backend) error {
	return s.refuseUnverifiedWrite(backend, func(spec *webui.HTTPModelSpec) string { return webui.VLANWriteUnverified(spec, op) })
}

// refuseUnverifiedWrite refuses a write over the web UI, before the login, if unverified
// has a reason to.
func (s *Switch) refuseUnverifiedWrite(backend *model.Backend, unverified func(*webui.HTTPModelSpec) string) error {
	if backend == nil {
		backend = s.backend
	}
	chosen, err := s.resolve(backend)
	if err != nil || chosen != model.BackendHTTP {
		return err
	}
	spec, err := webui.HTTPSpec(s.model)
	if err != nil {
		return err
	}
	if reason := unverified(spec); reason != "" {
		return s.cannotServe(chosen, backend, fmt.Errorf("%s: %w", reason, model.ErrUnsupportedCapability))
	}
	return nil
}

// getVLAN returns one VLAN, or nil if the switch does not have it.
func (s *Switch) getVLAN(ctx context.Context, vlan int, backend *model.Backend) (*model.VLANInfo, error) {
	var out *model.VLANInfo
	err := s.readVia(ctx, backend, func(r BackendReader) error {
		if one, ok := r.(vlanReader); ok {
			var err error
			if out, err = one.GetVLAN(ctx, vlan); err == nil && out != nil && out.VlanID != vlan {
				return fmt.Errorf("asked for VLAN %d, but got VLAN %d", vlan, out.VlanID)
			}
			return err
		}
		vlans, err := r.GetVLANs(ctx)
		if i := slices.IndexFunc(vlans, func(v model.VLANInfo) bool { return v.VlanID == vlan }); i >= 0 {
			out = &vlans[i]
		}
		return err
	})
	return out, err
}

// guardVLANDeleteMembers refuses to delete a VLAN that a protected port is in or
// has as its PVID, unless force is set. It reads over the backend that the delete
// will use. What that backend cannot read is not checked; any other error stops
// the delete. Python's _guard_vlan_delete_members looks at the members only, and
// the text for them is the same in both.
func (s *Switch) guardVLANDeleteMembers(ctx context.Context, vlanID int, force bool, backend *model.Backend) error {
	if force || len(s.protectedPorts) == 0 || model.CheckVLANID(vlanID, model.ErrConfig) != nil { // the writer refuses such an id
		return nil
	}
	vlan, err := s.getVLAN(ctx, vlanID, backend)
	if errors.Is(err, model.ErrUnsupportedCapability) || (err == nil && vlan == nil) {
		return nil
	}
	if err != nil {
		// No advice to use force: most writers read the VLAN too, whatever force says.
		return fmt.Errorf("cannot tell whether a protected port is in VLAN %d, so nothing was changed: %w", vlanID, err)
	}
	var clash []int
	for _, p := range vlan.MemberPorts {
		if s.isProtected(p) {
			clash = append(clash, p)
		}
	}
	if len(clash) > 0 {
		return fmt.Errorf(
			"VLAN %d includes protected port(s) %s; pass force=true to delete it anyway: %w",
			vlanID, formatIntList(clash), model.ErrProtectedPort,
		)
	}
	pvids, err := s.GetPVIDs(ctx, readOptsForBackend(backend)...)
	if err != nil {
		if errors.Is(err, model.ErrUnsupportedCapability) {
			return nil
		}
		return fmt.Errorf("cannot tell whether a protected port has VLAN %d as its PVID, so nothing was changed; pass force=true to delete it anyway: %w", vlanID, err)
	}
	for _, p := range pvids {
		if p.Vlan == vlanID && s.isProtected(p.Port) {
			clash = append(clash, p.Port)
		}
	}
	if len(clash) > 0 {
		return fmt.Errorf(
			"VLAN %d is the PVID of protected port(s) %s; pass force=true to delete it anyway: %w",
			vlanID, formatIntList(clash), model.ErrProtectedPort,
		)
	}
	return nil
}

// isProtected reports whether port is one of s.protectedPorts.
func (s *Switch) isProtected(port int) bool {
	for _, p := range s.protectedPorts {
		if p == port {
			return true
		}
	}
	return false
}

// formatIntList renders ports as a Python-`sorted(...)`-style bracketed,
// comma-separated list (e.g. "[1, 2, 10]") -- a deliberate byte-identical
// duplicate of snmp/writer_vlan.go's private formatIntList (D-WR §3.3/trap
// #10: the facade-level and writer-level DeleteVlan guards must render the
// SAME message text). ports is expected already sorted ascending (this
// codebase's canonical VLANInfo.MemberPorts convention), so no extra sort
// call is needed here.
func formatIntList(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// SetHostname sets the switch's host name. It never needs Force. SNMP, NSDP and
// the command line serve it, and so does the web UI of the GS110EMX and
// GS728TPP.
func (s *Switch) SetHostname(ctx context.Context, name string, o Write) error {
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.SetHostname(ctx, name, o.Force)
	})
}

// SetService turns HTTP, HTTPS, SSH or telnet access to the switch on or off, and
// reads the state back. If the service is as asked already, nothing is sent. Read
// the Warnings of the result: they say what else the service needs, such as a
// certificate, and what is not known.
//
// Only the command line serves it, on the GSM7252PS, M4300-24X and M4300-16X, so name
// SSH, telnet or the console in Backend. [ServiceSNMP], and the S3300, return an error
// wrapping [ErrUnsupportedCapability]. So does [ServiceNSDP]; its error says where the web UI
// of the model has the setting, if that is known.
//
// The commands come from NETGEAR's manuals and nobody has recorded them on a
// switch. The one for the M4300s is for firmware 12.0.15 and earlier, and our
// M4300-16X has a newer one. See [fastpath.Writer.SetService].
//
// Without Force, two things are refused with an error wrapping [ErrLockOut], which
// says what would be lost: turning off the service that the call itself goes over,
// and turning off the last one that lets anybody in, as far as the switch says. If
// [WithHTTPS] was given, so is turning off what it chose, HTTP or HTTPS. With
// [WithCLIClient] the call goes over what [fastpath.CarriedBy] says of that session;
// if that is nothing, turning off SSH or telnet needs Force. With Force the switch
// may end the session, and then the error says that the outcome is NOT KNOWN. The
// command is never sent twice.
//
// The check and the command are two steps: two callers that turn off each other's
// service at the same time can close every way in without Force.
//
// The change is not saved: a restart brings the old state back. [Switch.SaveConfig]
// saves it.
func (s *Switch) SetService(ctx context.Context, service Service, on bool, o Write) (SetServiceResult, error) {
	if service == ServiceNSDP {
		return SetServiceResult{}, nsdp.CheckSetting(s.model)
	}
	if err := service.CheckSwitchable(); err != nil {
		return SetServiceResult{}, err
	}
	var result SetServiceResult
	err := s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		var err error
		result, err = w.SetService(ctx, service, on, o.Force)
		return err
	})
	if errors.Is(err, ErrUnsupportedCapability) || errors.Is(err, ErrCredential) {
		// The general hint names every other backend of the model, and a missing
		// password or community is not worth asking for if it would not help.
		if why := fastpath.CheckServiceWrites(s.model); why != nil {
			return result, why
		}
		if o.Backend == nil && s.backend == nil {
			return result, fmt.Errorf("model %q: only the command line turns services on and off; request backend ssh or telnet: %w",
				s.model.Key, ErrUnsupportedCapability)
		}
	}
	return result, err
}

// GenerateSSHHostKey makes the switch generate an SSH host key of type t, "rsa" or "dsa",
// and waits, for 2 minutes at most, until the switch names it. Read the Warnings of the
// result: they say what to do next and what is not known.
//
// Only telnet and the console serve it, on the GSM7252PS, M4300-24X and M4300-16X, so
// name one of them in Backend. SSH must be off, see [Switch.SetService], which is why SSH
// cannot serve it. Telnet sends the password unencrypted, and until SSH is on again the
// switch cannot be reached over it.
//
// The command comes from NETGEAR's manuals and nobody has recorded it on a switch. That
// SSH must be off is from the user manual of the M4300 alone.
//
// It does not replace a key: with one of that type the error wraps
// [fastpath.ErrNothingChanged]. Call [Switch.DeleteSSHHostKey] first; between the two the
// switch has no such key. It needs Force only if the switch does not say whether it has a
// key, since one could be replaced, if it is a stack of several units, or if that cannot be
// read, see [fastpath.Writer.GenerateSSHHostKey].
//
// The new key is another identity: everybody's known_hosts and the fingerprints of
// [WithSSHHostKey] no longer fit. Nothing the switch says shows the new fingerprint, so
// compare what [Switch.GetSSHHostKey] shows over a network you trust.
func (s *Switch) GenerateSSHHostKey(ctx context.Context, t SSHKeyType, o Write) (SSHHostKeyResult, error) {
	return s.changeHostKey(ctx, t, o, BackendWriter.GenerateSSHHostKey)
}

// DeleteSSHHostKey deletes the switch's SSH host key of type t. If there is none, nothing
// is sent. If the switch does not say whether there is one, nothing is sent either, and
// the error wraps [fastpath.ErrNothingChanged]. To delete a key always needs Force:
// it cannot be brought back, and without any key nobody can log in over SSH. The error
// without Force wraps [ErrLockOut], but comes last: what is refused in any case, such as
// SSH being on, is refused first with an error of its own. The rest of what
// [Switch.GenerateSSHHostKey] says about backends, SSH and the source of the command holds
// here too.
func (s *Switch) DeleteSSHHostKey(ctx context.Context, t SSHKeyType, o Write) (SSHHostKeyResult, error) {
	return s.changeHostKey(ctx, t, o, BackendWriter.DeleteSSHHostKey)
}

// UploadSSHHostKeySCP makes the switch fetch an SSH host key of your own from an SCP server,
// over telnet or a serial console, so name one of them in Backend. It works on the
// GSM7252PS, M4300-24X and M4300-16X. The command comes from NETGEAR's manuals and nobody
// has recorded it on a switch.
//
// The private key must be on the server already, as an RSA key of 2048 to 4096 bits in PEM
// of the kind PKCS#1 ("BEGIN RSA PRIVATE KEY"), without a passphrase; "ssh-keygen -t rsa -b
// 2048 -m PEM -N ”" makes one. key also holds a copy of it or its public key, which is
// checked before anything is sent; [CheckSSHHostKey] does only that. The switch fetches the
// key over SCP, which encrypts it. But telnet shows the SCP password, like that of the
// switch, to anybody on the way.
//
// By the manual for the M4300, SSH must be off for this, without open sessions. If it is
// on, it is turned off for the copy, and on again afterwards. If it is off, it stays off.
//
// Without Force the error wraps [ErrLockOut] if the switch has an RSA key or does not say,
// if SSH is on, if [WithSSHHostKey] pins host keys and the new one is not among them, and on
// a stack of several units.
//
// If SSH is on again, it then looks for up to 15 s at the host key that the switch presents. A
// [*WriteVerificationError] means that this is another one, and an error wrapping
// [ErrCouldNotRead] that nothing more is known; in both the key was copied. An error that
// says NOT KNOWN means that it may have been. It does not look, and a warning in the result
// says so, if the host has a port and [WithSSHPort] gives none for SSH, or if only a console
// is given; see [Switch.HostKeyUploadWarning]. After NOT KNOWN do not send the key again.
// If the error says that SSH may be off, turn it on over telnet once the switch is done; until
// then only a restart, or somebody with telnet or the console, brings SSH back. That it is
// off is not saved, so [Switch.SaveConfig] would save it as off. Look with
// [Switch.GetSSHHostKeyStatus] and [Switch.GetSSHHostKey]. The result has the new
// fingerprint, for [WithSSHHostKey]. See [fastpath.Writer.UploadSSHHostKeySCP].
func (s *Switch) UploadSSHHostKeySCP(ctx context.Context, key SCPHostKey, o Write) (SSHHostKeyResult, error) {
	result, err := s.changeHostKey(ctx, SSHKeyRSA, o, func(w BackendWriter, ctx context.Context, _ SSHKeyType, force bool) (SSHHostKeyResult, error) {
		return w.UploadSSHHostKeySCP(ctx, key, force)
	})
	if err != nil || !result.After.SSHEnabled {
		return result, err
	}
	if why := s.noSSHAddress(); why != "" { // telnet or the console did the work
		result.Warnings = append(result.Warnings, fmt.Sprintf("SSH is on again, but whether the switch uses the new key is NOT KNOWN: %s. "+
			"Keep telnet on, and look with \"ssh-host-key\", --host and --ssh-port for %s", why, result.SHA256))
		return result, nil
	}
	if err := s.confirmHostKey(ctx, result.SHA256); err != nil {
		return SSHHostKeyResult{}, fmt.Errorf("%w. Besides: %s", err, strings.Join(result.Warnings, "; "))
	}
	return result, nil
}

// HostKeyUploadWarning says, in words for people, why [Switch.UploadSSHHostKeySCP] would not
// look whether the switch uses the new key if SSH is on: this Switch does not know where the
// switch's SSH server is. It is "" if it does. It contacts no switch. The result of the
// upload has such a warning as well; this one is for asking the user before.
func (s *Switch) HostKeyUploadWarning() string {
	why := s.noSSHAddress()
	if why == "" {
		return ""
	}
	return "if SSH is on, the key that the switch presents after the copy will not be compared with the new one: " + why
}

// noSSHAddress says why it is not known where the switch's SSH server is, or "".
func (s *Switch) noSSHAddress() string {
	if s.console != nil && s.host == s.console.device || strings.ContainsAny(s.host, "/\\") {
		return "only the switch's console is known, not its address"
	}
	if _, err := s.cliPort(BackendSSH); err != nil {
		return "the host has a port, and that of SSH was not given"
	}
	return ""
}

func (s *Switch) changeHostKey(ctx context.Context, t SSHKeyType, o Write,
	change func(BackendWriter, context.Context, SSHKeyType, bool) (SSHHostKeyResult, error),
) (SSHHostKeyResult, error) {
	if err := t.Check(); err != nil {
		return SSHHostKeyResult{}, err
	}
	var result SSHHostKeyResult
	err := s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		var err error
		result, err = change(w, ctx, t, o.Force)
		return err
	})
	if errors.Is(err, ErrUnsupportedCapability) || errors.Is(err, ErrCredential) { // as in SetService
		if why := fastpath.CheckHostKeyWrites(s.model); why != nil {
			return result, why
		}
		if o.Backend == nil && s.backend == nil {
			return result, fmt.Errorf("model %q: only telnet serves SSH host keys, since SSH must be off; request backend telnet: %w",
				s.model.Key, ErrUnsupportedCapability)
		}
	}
	return result, err
}

// GenerateHTTPSCertificate makes the switch generate a certificate for its web server, and
// waits, for 2 minutes at most, until the switch says that it has one. Read the Warnings of
// the result: they say what to do next and what is not known. HTTPS stays off until
// [Switch.SetService] turns it on.
//
// A certificate of your own is better, see [Switch.UploadCertificateSCP]: by the manuals the
// switch's has only 1024 bits and ends after 365 days.
//
// Only SSH, telnet and a serial console serve it, on the GSM7252PS, M4300-24X and M4300-16X,
// so name one in Backend. The command comes from NETGEAR's manuals and nobody has recorded
// it on a switch.
//
// The error wraps [ErrLockOut] without Force if there is a certificate or the switch does
// not say, as it would be replaced; if HTTPS is on; if [WithHTTPSCertificate] pins a
// certificate, as the new one will be another; and on a stack of several units. With Force
// a certificate that is there is replaced, but often nothing shows whether the new one
// came, and then the error says that the outcome is NOT KNOWN. Without an error too, only
// another fingerprint than before proves it, see [Switch.GetHTTPSCertificate]. So call
// [Switch.DeleteHTTPSCertificate] first. See [fastpath.Writer.GenerateHTTPSCertificate].
func (s *Switch) GenerateHTTPSCertificate(ctx context.Context, o Write) (HTTPSCertificateResult, error) {
	return s.changeCertificate(ctx, o, BackendWriter.GenerateHTTPSCertificate)
}

// DeleteHTTPSCertificate deletes the certificate of the switch's web server, also one that
// was uploaded. If there is none, nothing is sent. If the switch does not say whether there
// is one, nothing is sent either, and the error wraps [fastpath.ErrNothingChanged].
//
// To delete one always needs Force, and the error without it wraps [ErrLockOut]: it cannot
// be brought back, and by NETGEAR's user manual for the M4300 HTTPS can be turned on only
// with a certificate. The backends, models and source are those of
// [Switch.GenerateHTTPSCertificate].
func (s *Switch) DeleteHTTPSCertificate(ctx context.Context, o Write) (HTTPSCertificateResult, error) {
	return s.changeCertificate(ctx, o, BackendWriter.DeleteHTTPSCertificate)
}

func (s *Switch) changeCertificate(ctx context.Context, o Write,
	change func(BackendWriter, context.Context, bool) (HTTPSCertificateResult, error),
) (HTTPSCertificateResult, error) {
	var result HTTPSCertificateResult
	err := s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		var err error
		result, err = change(w, ctx, o.Force)
		return err
	})
	if errors.Is(err, ErrUnsupportedCapability) || errors.Is(err, ErrCredential) { // as in SetService
		if why := fastpath.CheckCertificateWrites(s.model); why != nil {
			return result, why
		}
		if o.Backend == nil && s.backend == nil {
			return result, fmt.Errorf("model %q: only the command line generates and deletes the certificate; request backend ssh or telnet: %w",
				s.model.Key, ErrUnsupportedCapability)
		}
	}
	return result, err
}

// SaveConfigOption configures one [Switch.SaveConfig] call.
type SaveConfigOption func(*snmp.SaveConfigTimeouts)

// WithSaveConfigTimeouts sets how long to wait for the save over SNMP. The default is
// [DefaultSaveConfigTimeouts]. It has no effect over the command line.
func WithSaveConfigTimeouts(t SaveConfigTimeouts) SaveConfigOption {
	return func(st *snmp.SaveConfigTimeouts) { *st = t }
}

// SaveConfig saves the running configuration to the switch's non-volatile
// memory, so that it survives a restart. It saves all of it, including changes
// made by others, so call it once your own changes have read back as you want
// them. It never needs Force.
//
// SNMP serves it on the GSM7252PS and S3300, where it is the default. SSH, telnet and the
// console serve it on these, the M4300-24X and the M4300-16X; the S3300 has no SSH here.
// On the M4300s o.Backend or [WithBackend] has to name one of the three, and the error
// without it says so. Everything else returns an error wrapping
// [ErrUnsupportedCapability]. That is as far as this library goes, not a limit of the
// switches.
//
// Check Confirmed in the result. If it is false the save may have run, but nothing showed
// it. Over SNMP an idle switch also reports that saving is complete. Over the command
// line the switch has said that the configuration was saved, see Said. That does not
// count, since nobody has recorded a real switch's answer, and the words looked for are
// assumed. Only a new line in the switch's log counts, which was seen on an S3300 alone;
// Unconfirmed says what is missing. If the switch said something else after "saved", or
// something before it that sounds like a failure, that is in AlsoSaid: read it, since the
// save may have failed, and the log does not count either. Otherwise on the M4300s, and
// on the GSM7252PS over the command line, false is the normal end, and saving again shows
// nothing more. On the S3300 the line was seen for web logins only, so there too saving
// again may show nothing more. A refused request, a failed save, an unknown answer and a
// timeout are errors; see [snmp.Writer.SaveConfig] and [fastpath.Writer.SaveConfig].
// After an error that says NOT KNOWN nothing is sent again.
//
// That the S3300 has the command, "write memory", is assumed too.
//
// This method has not been run on a real switch. The GSM7252PS and S3300 accepted the same
// SNMP request from another program on 12 December 2026 and reported a save starting
// and completing. Nobody has restarted a switch to see whether the
// configuration was kept.
func (s *Switch) SaveConfig(ctx context.Context, o Write, opts ...SaveConfigOption) (SaveConfigResult, error) {
	timeouts := snmp.DefaultSaveConfigTimeouts()
	for _, opt := range opts {
		opt(&timeouts)
	}
	var result SaveConfigResult
	var refusal error // the backend's own, without the names of others
	err := s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		var err error
		if result, err = w.SaveConfig(ctx, timeouts, o.Force); errors.Is(err, ErrUnsupportedCapability) {
			refusal = err
		}
		return err
	})
	requested := cmp.Or(o.Backend, s.backend)
	chosen, resolveErr := s.resolve(requested)
	if resolveErr != nil {
		return result, err
	}
	// A missing community does not matter to a model that cannot save over SNMP anyway.
	if _, noSNMP := snmp.GetSaveConfigOids(s.model); refusal == nil && chosen == BackendSNMP && errors.Is(err, ErrCredential) {
		refusal = noSNMP
	}
	if refusal != nil {
		var others []string // that can save
		for _, b := range s.model.Backends {
			if b != chosen && capabilities.RequireSupported(s.model, b, "save_config") == nil {
				others = append(others, string(b))
			}
		}
		err = s.cannotServeBut(chosen, requested, refusal, others)
	}
	return result, err
}

// SetSyslogEnabled turns sending the log to remote collectors on or off. It
// never needs Force. SNMP and the command line serve it; the GS728TPP and the
// Plus models do not support it.
func (s *Switch) SetSyslogEnabled(ctx context.Context, enabled bool, o Write) error {
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.SetSyslogEnabled(ctx, enabled, o.Force)
	})
}

// AddSyslogCollector adds a remote log collector. port is its UDP port,
// normally [model.DefaultSyslogPort], and severity the least important level to
// send, from 0 (emergency) to 7 (debug), normally
// [model.DefaultSyslogSeverity]. It never needs Force.
//
// It refuses, without changing anything, if host is already configured, since the switch
// would then send every message twice; the error then wraps
// [fastpath.ErrCliCommandRejected]. Only the command line serves it, so name
// [BackendSSH], [BackendTelnet] or [BackendConsole].
func (s *Switch) AddSyslogCollector(ctx context.Context, host string, port, severity int, o Write) error {
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.AddSyslogCollector(ctx, host, port, severity, o.Force)
	})
}

// RemoveSyslogCollector removes the collector for host, and returns an error if
// there is none. It never needs Force. SNMP and the command line serve it, and
// so does the web UI of the M4300s.
func (s *Switch) RemoveSyslogCollector(ctx context.Context, host string, o Write) error {
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.RemoveSyslogCollector(ctx, host, o.Force)
	})
}

// SetMgmtIP sets the switch's own address, netmask and gateway, each in dotted
// form. It always needs Force, since a mistake can put the switch out of reach;
// otherwise the error wraps [ErrProtectedPort].
// What can never be a switch's address, netmask or gateway is refused with an error
// wrapping [ErrConfig], and nothing is sent; the gateway 0.0.0.0, for none, is not.
// It then reads the address back over the same connection, so a successful move
// to another address can also end in an error.
//
// The web UI turns DHCP off with the same request. NSDP leaves DHCP as it is.
// It is not known what a switch does with DHCP over the command line or SNMP.
//
// NSDP and the command line serve it, and so does the web UI of the M4300s,
// GSM7252PS, S3300 and GS110EMX, which was never tried on a real switch. SNMP serves
// it only on the M4300-24X; the other models do not report all three values over SNMP,
// or are not known to, so it could not be checked. The GS728TPP does not support it
// at all.
//
// Over SNMP the objects it writes have not been verified on a switch.
func (s *Switch) SetMgmtIP(ctx context.Context, address, netmask, gateway string, o Write) error {
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.SetMgmtIP(ctx, address, netmask, gateway, o.Force)
	})
}

// CyclePoE turns a port's power off and on again, to restart the attached
// device, and waits for the port to come back. This can take over a minute, so
// give ctx at least two. A protected port needs Force. The backends are those
// of [Switch.SetPoE].
//
// A port that was supplying power must supply it again, and any other port only
// has to be searching for a device. If that does not happen in time it returns
// a [WriteVerificationError]. The web UIs other than the GS728TPP's are not
// checked afterwards.
//
// Over SNMP and the web UI of the GS728TPP, a port whose PoE was off has it on
// afterwards. Over the command line the simulated switch does the same, but that
// has not been checked on a real one.
//
// Over SNMP, and the web UI of the GS728TPP, PoE is turned off and on in
// separate requests. If the call fails or ctx ends in between, it puts PoE back
// as it was before returning, which can take up to another minute. The error
// says how PoE was left. If it says that PoE was or may have been left off,
// turn it on with [Switch.SetPoE].
func (s *Switch) CyclePoE(ctx context.Context, port int, o Write, opts ...CycleOption) error {
	timeouts := cycleTimeoutsFromOptions(opts)
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.CyclePoE(ctx, port, timeouts, o.Force)
	})
}

// ClearPoEFault restarts PoE on a port in the fault state, and waits for it to
// leave that state, whether or not it then supplies power. A protected port
// needs Force. The backends are those of [Switch.SetPoE]. What is said at
// [Switch.CyclePoE] about the web UI, about ctx, and about PoE after a failure
// applies here too.
func (s *Switch) ClearPoEFault(ctx context.Context, port int, o Write, opts ...CycleOption) error {
	timeouts := cycleTimeoutsFromOptions(opts)
	return s.writeVia(ctx, o.Backend, func(w BackendWriter) error {
		return w.ClearPoEFault(ctx, port, timeouts, o.Force)
	})
}
