// Package netgearswitch reads and configures NETGEAR managed, Smart Managed Pro
// and Plus switches over SNMP, NSDP, the web UI and the FASTPATH command line,
// all through one type, [Switch].
//
// It is the Go counterpart of
// https://github.com/mithro/python-netgear-switch-library. Both libraries and
// their documentation were written by an AI under human direction. What was
// checked, and how, is under Verification below. If a statement here matters to
// you, check it against the code or your own switch.
//
// # Getting started
//
// Look up the model, create a [Switch], and call its methods:
//
//	m, err := netgearswitch.GetModel("gsm7252ps")
//	if err != nil {
//		return err
//	}
//	sw, err := netgearswitch.New(m, "192.0.2.10", netgearswitch.WithSNMPCommunity("public"))
//	if err != nil {
//		return err
//	}
//	defer sw.Close()
//
//	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
//	defer cancel()
//	ports, err := sw.GetPorts(ctx)
//	if err != nil {
//		return err
//	}
//	for _, p := range ports {
//		fmt.Println(p.Port, p.LinkUp)
//	}
//
// log.Fatal and os.Exit skip deferred calls. A program that ends that way leaves its SSH,
// telnet or web session open on the switch, which allows only a few, or the serial
// console logged in. The examples use log.Fatal to stay short.
//
// [New] does no network I/O, so a wrong address or community shows up on the
// first read. If you do not know the model, [DetectModel] asks a switch that
// has SNMP. The examples below run against a simulated switch.
//
// # Models
//
// [Models] lists the supported models and [GetModel] finds one by key:
//
//   - m4300-24x: M4300-24X. SNMP, web UI, SSH, telnet. No PoE.
//   - m4300-16x: M4300-16X. SNMP, web UI (HTTPS on port 49152), SSH, telnet.
//   - gsm7252ps: GSM7252PS. SNMP, web UI, SSH, telnet.
//   - gsm7228ps, or s3300: S3300-52X-PoE+. SNMP, web UI, telnet (port 60000).
//   - gs728tpp: GS728TPP. SNMP, web UI.
//   - gs110emx: GS110EMX. NSDP, web UI. No PoE.
//   - gs305ep: GS305EP. NSDP, web UI. PoE over the web UI only.
//   - gs105pe: GS105PE. NSDP, web UI. It passes PoE through, which this library
//     can neither read nor control.
//   - m7300: M7300-24XF. SNMP. Registered from a data sheet; not tested on a
//     switch.
//   - xs748t: XS748T. SNMP. Registered from a data sheet; not tested on a
//     switch.
//
// The package documentation of capabilities has a table of what each model
// supports over each protocol. The file docs/models.md in the repository has a section
// for each model, with what was measured and what to look out for:
// https://github.com/mithro/go-netgear-switch-library/blob/main/docs/models.md
//
// # Backends
//
// A protocol is called a backend. Each call uses exactly one, and never falls
// back to another. It is the first of these that is set:
//
//   - the one named in the call, with [WithReadBackend] or Write.Backend
//   - the one given to [WithBackend] when the Switch was created
//   - the model's default: SNMP on the models that have it, NSDP on the Plus
//     models
//
// If that backend cannot do the operation, the error wraps
// [ErrUnsupportedCapability], even if another one could. This happens with
// default backends too: [Switch.GetUsers] on an M4300 needs [BackendHTTP],
// [BackendSSH] or [BackendTelnet], as SNMP does not serve it. A few changes are
// refused over the default backend because nobody has tried them on a switch, and go
// over it if it is named: see [Switch.RequireNamedBackend]. [For] and
// [Matrix] answer such questions without contacting a switch, and
// [Switch.ResolveBackend] says which backend a call would use.
//
// On the S3300 (gsm7228ps) every login to the web UI makes the switch save its running
// configuration, also a login only to read. Unsaved changes then become permanent,
// whoever made them, and a restart no longer undoes them. SNMP reads, the default there,
// and telnet logins do not do that. Only [BackendHTTP] and [Switch.UploadCertificate] use
// the web UI. Whether SNMP writes save, and what other models do, is not known.
// [Switch.LoginWarning] has this as a text to show.
//
// What each backend needs:
//
//   - SNMP: [WithSNMPCommunity] to read, and [WithSNMPWriteCommunityResolver]
//     to write.
//   - NSDP: nothing to read; [WithNSDPPassword] to write. [WithNSDPInterface]
//     may be needed on a host with several networks.
//   - Web UI: [WithHTTPPassword], to read as well.
//   - SSH and telnet: the web UI password, to read as well, or [WithCLIPassword]
//     if theirs is different. [WithCLIUsername] if the login is not "admin".
//
// Web UI certificates and SSH host keys are not checked unless you say which ones to
// expect, with [WithHTTPSCertificate], for a web UI over HTTPS, and [WithSSHHostKey]. Any
// other then gives an error wrapping [ErrIdentityMismatch] before a user name or
// password is sent. Read the present ones with [Switch.GetHTTPSCertificate] and
// [Switch.GetSSHHostKey]; neither logs in. SNMPv2c, NSDP, HTTP and telnet are not
// encrypted, and nothing can be pinned there. Use this library on a management network
// you trust.
//
// The web UI is used over plain HTTP, except on the M4300-16X. [WithHTTPS] asks for HTTPS
// on the GSM7252PS, S3300 and M4300-24X, where nobody has tried it on a real switch.
//
// [BackendConsole] is the command line on the switch's serial port. Say where that is
// with [WithConsole], and name the backend; it is never a default, and no model lists it.
// It has the operations of SSH and telnet, and what is said of those two holds for it
// too. Call [Switch.Close] at the end, which logs out, and look at its error. What the
// logout may do to unsaved changes is in [Switch.LogoutWarning]. No switch's console was
// ever captured, so that it behaves as telnet does is assumed.
//
// # Reading
//
// The methods that begin with Get each read one kind of data. [Switch.Snapshot]
// reads the common ones together. [Switch.NSDPDevice] returns everything a Plus
// switch reports over NSDP, and [Switch.Identify] asks a switch for its model.
//
// A nil field means that the backend did not report the value. It never means
// zero or off. The units are in the documentation of each type: speeds are in
// Mbit/s, PoE power is in milliwatts, and each [Sensor] carries its own unit.
//
// [Switch.GetPoE] returns the state, power and configuration of each PoE port, and
// [Switch.GetPoEBudget] the power that the whole switch can supply and is supplying. How
// much of the configuration is reported depends on the model and the backend: see
// [PoEStatus]. [Switch.SetPoEConfig] changes it, over the web UI or the command line.
// SNMP has all but the power mode. Of all that, only the priority's code for low was seen
// on a switch.
//
// # Writing
//
// Each write takes a [Write], whose zero value is the safe choice:
//
//	err := sw.SetPVID(ctx, 12, 90, netgearswitch.Write{})
//
// Most writes read the setting back and return a [WriteVerificationError] if it
// is not what was asked for. The certificate uploads compare the certificate that the
// switch presents, and return an error wrapping [ErrCertificateNotInUse] if it is not
// the new one. PoE cycling is not checked over the web UI of models other than the
// GS728TPP.
//
// If the switch accepted a change and only reading it back failed, the error wraps
// [ErrNotReadBack]. The change has probably been made. Any other error after a write was sent, such as a lost connection or a
// cancelled context, can mean that the change was made all the same. Read the
// setting back before trying again. Over SNMP and the web UI of the GS728TPP, an
// interrupted [Switch.CyclePoE] first tries to put PoE back as it was.
//
// Name the ports that must stay up, such as the uplink, with
// [WithProtectedPorts]. A write that would disturb one returns an error
// wrapping [ErrProtectedPort] unless Force is set in the [Write]:
//
//   - Turning a port or its PoE off is refused. Turning it on is refused only
//     over the web UI.
//   - Changing a port's PVID, VLAN membership, description, speed, flow control
//     or PoE configuration, or cycling its PoE, is refused.
//   - Deleting a VLAN is refused if one of its members is protected.
//
// These need Force also without protected ports. The error wraps [ErrProtectedPort]:
//
//   - Always: [Switch.SetMgmtIP], [Switch.UploadCertificate],
//     [Switch.UploadCertificateSCP], [Switch.DeleteSSHHostKey], and [Switch.DeleteVlan]
//     over NSDP.
//   - [Switch.SetPVID] and [Switch.SetVlanMembership] of a trunk port over the command
//     line of the M4300s and S3300, since that takes the port out of trunk mode and can take
//     it out of its other VLANs. [Switch.SetVlanMembership] says which trunks are
//     recognised.
//   - [Switch.SetPVID] of a port with tagged VLANs over the web UI of the GSM7252PS.
//   - [Switch.SetPortSpeed] and [Switch.SetFlowControl] of a member of a link aggregation
//     group (LAG), over SNMP, the command line and the web UI of the managed models. Over
//     SNMP they need it for any port if the switch does not show the members of its LAGs,
//     which is so too if no LAG has one.
//   - [Switch.SetPoEConfig] for a new limit below what the port delivers now, and for the
//     mode 802.3af if it delivers more than 15.4 W, where the switch shows the power.
//   - [Switch.GenerateSSHHostKey] if the switch does not say whether it has a key, or if it
//     is a stack of several switches. If that cannot be read it needs Force too, but the
//     error wraps [ErrNothingChanged] alone.
//   - [Switch.UploadSSHHostKeySCP] if the switch has an RSA key or does not say, if SSH is on,
//     if host keys are pinned and the new one is not among them, and on a stack.
//   - [Switch.GenerateHTTPSCertificate] if there is a certificate or that is not known, if
//     HTTPS is on, if one is pinned, and on a stack, as for the host key.
//   - [Switch.DeleteHTTPSCertificate] always, since the certificate cannot be brought back.
//   - The calls below, if they could end the access to the switch.
//
// [Switch.SetService] needs Force to turn off the service it uses itself, or the last one
// that lets anybody in, as far as the switch says. With [WithHTTPS] it also does to turn
// off what that chose, HTTP or HTTPS. The error wraps [ErrLockOut], which also matches
// [ErrProtectedPort].
//
// [Switch.ChangeSNMPCommunity] and [Switch.RemoveSNMPCommunity] need Force, with the same
// error, for the community that the Switch reads with and for the last read-write one.
// Over SNMP, the community that it writes with can only be removed: a change of it is
// refused with Force too. If it is not known which one that is, as on a switch that hides
// the names, so is every change. On the command line it needs Force like the others. If
// [SNMPCommunitySettings].RefuseMore is set, a change that gives more access needs Force
// too, and the error wraps [ErrMoreAccess]. Positions in the list can move, so
// [SNMPCommunityRef] can also say what the community must be.
//
// [Switch.SetIPv6Enabled], [Switch.DeleteIPv6Address], [Switch.SetIPv6Gateway] and
// [Switch.DeleteIPv6Gateway] need Force, with the same error, to take away what their own
// connection to the switch needs. If that is not known, a warning in the result says so.
//
// Writes change the running configuration. On a FASTPATH switch an unsaved change is lost
// when the switch restarts. On the S3300 that holds only until the next login to its web
// UI, by anybody. A write over the web UI logs in first and is then made, so its own
// login does not save it, but the next one does (inferred from what logins were seen to
// do; whether the change itself saves is not known). [Switch.SaveConfig] saves all that
// is running, over SNMP on the GSM7252PS and S3300, and over the command line on these
// and the M4300s, where the backend has to be named:
//
//	ssh := netgearswitch.BackendSSH
//	saved, err := sw.SaveConfig(ctx, netgearswitch.Write{Backend: &ssh})
//	if err == nil && !saved.Confirmed {
//		// the save may have run, but nothing showed it
//	}
//
// [Switch.UploadCertificateSCP] also saves, as part of its work. On the other
// models use the switch's own web UI.
//
// A [Switch] cannot restart the switch. The Writer types of the fastpath and
// webui packages have a Reboot method. Over SSH and telnet it returns nil once the
// switch has gone down. Over a serial console or the web page nothing shows that,
// so there it always returns an error, which says that the outcome is not known.
//
// # Inventory files
//
// [LoadInventory] reads switches from a TOML file and [FromConfig] makes a
// [Switch] from one of them. The commands use the same file:
//
//	[switches.rack1]
//	model = "gsm7252ps"
//	host = "192.0.2.10"
//	protected_ports = [49, 50]
//	snmp.community = "public"
//	snmp.write_community = "${SWITCH_WRITE_COMMUNITY}"
//	http.password = "!pass show switches/rack1"
//	ssh.host_key_sha256 = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
//	https.use = true
//
//	[switches.desk]
//	model = "gs110emx"
//	host = "192.0.2.20"
//	nsdp.interface = "eth0"
//	http.password = "${DESK_PASSWORD}"
//
// Only model and host are required. A port in host is for SNMP and the web UI, see [New].
// SSH and telnet are then refused unless ssh.port or telnet.port says which they have.
// The write community and the password can
// name an environment variable, as "${NAME}", or a command, as "!command args";
// [ResolveSecret] has the rules. They are looked up on first use. A file with
// either written out literally must be readable by its owner only, which cannot be
// checked on Windows. snmp.community is always taken as written.
//
// https.use = true asks for the web UI over HTTPS, see [WithHTTPS].
//
// ssh.host_key_sha256 is the host key to expect, see [WithSSHHostKey], and
// https.certificate_sha256 the certificate, see [WithHTTPSCertificate]. Each is one
// fingerprint or a list. One that can never be checked, such as a certificate for a
// model whose web UI is not used over HTTPS, is an error when the file is loaded, and so
// is any other key in the tables ssh and https, and anything elsewhere in the file that
// looks like a pin by its name or value, or is a table called ssh or https. Write the
// lines as above, before any header such as [switches.rack1.http]: a dotted key
// after that would belong to the http table.
//
// console.device is the serial console, such as "/dev/ttyUSB0" or "tcp://HOST:PORT", and
// console.baud its speed, if that is not 115200. See [WithConsole]. It is used only if
// [BackendConsole] is asked for.
//
// The web UI password is also used for NSDP writes, SSH and telnet. If SSH and
// telnet have their own, pass [WithCLIPassword] to [FromConfig].
//
// # Errors
//
// Test errors with errors.Is against the variables listed under
// [ErrUnsupportedCapability], and use errors.As for [WriteVerificationError]:
//
//	var mismatch *netgearswitch.WriteVerificationError
//	switch {
//	case errors.Is(err, netgearswitch.ErrUnsupportedCapability):
//		// this backend cannot do it; the message says why
//	case errors.Is(err, netgearswitch.ErrLockOut):
//		// refused, since it could cut off access to the switch; the text says whether
//		// Force helps. It matches the next too
//	case errors.Is(err, netgearswitch.ErrProtectedPort):
//		// refused; set Write.Force to do it anyway
//	case errors.Is(err, netgearswitch.ErrCredential):
//		// a community or password is missing
//	case errors.Is(err, netgearswitch.ErrIdentityMismatch):
//		// not the pinned host key or certificate; do not just try again
//	case errors.As(err, &mismatch):
//		// sent, but reads back differently
//	case errors.Is(err, netgearswitch.ErrNotReadBack):
//		// accepted, but nothing could be read afterwards; read it before you try again
//	}
//
// Every method that talks to a switch can return an error that wraps
// [ErrUnsupportedCapability], [ErrCredential], or that of the protocol: [ErrSNMP],
// [ErrNSDP], [ErrHTTP], or for SSH and telnet those of package fastpath. The comments
// of the methods name the others.
//
// After a write, any error but a refusal can mean that the switch has changed. Where the
// library cannot tell, the text of many of them says NOT KNOWN. Look at the switch before
// you try again. An error that wraps [ErrNothingChanged] says that nothing was changed.
//
// # Timeouts
//
// Give the context a deadline. Cancelling a context does not always interrupt a
// request that is waiting for the switch. Without a deadline an SNMP request
// waits 10 s and is retried once, an NSDP request waits 2 s, a web UI request
// 15 s and a command 20 s. One read can take many requests.
//
// Those 20 s are for a switch that says nothing. One that keeps sending gets up to half
// an hour for a command, since a long table can take that on a slow console. A command
// that is waiting when the context ends may go on for up to 2 s if it reads and 20 s if
// it writes, so that the write can clean up. Leaving a configuration mode may take 20 s
// more. A certificate copy may go on for 2 minutes, and turning HTTPS on again after it
// for up to 100 s. Connecting and logging in end with the context.
//
// NSDP requests of one program wait for each other, also those to different
// switches, so silent switches add up: ten of them hold up a request
// behind them for 20 s. A deadline that is right for one switch can then be too
// short when many are read in parallel. See package nsdp.
//
// Two operations go on for a while after their context has ended, so as not to
// leave the switch in between: PoE cycling, to put PoE back, and
// [Switch.UploadCertificateSCP], to turn HTTPS back on.
//
// A request to the page that creates and deletes a GSM7252PS's VLANs may take 60 s.
//
// If the switch has closed an SSH or telnet session, the next call opens a new
// one. A read that was cut off is repeated once; a write never is.
//
// # Testing without a switch
//
// Package virtual simulates every registered model on local sockets. The
// examples of this package use it, and the gngsw-virtual command serves the
// same simulation to other programs.
//
// # Verification
//
// Tests run each operation against the simulated switches. The capability table
// is tested against the Python library's; package capabilities lists where they
// differ. In CI each library also runs against the other's simulated switches. The
// known differences are listed in docs/cross-language-divergences.md and in the tests.
//
// On real switches this library has only read, on three models, over SNMP, NSDP and
// one web UI. No write has been recorded, nor SSH or telnet. That includes
// [Switch.SaveConfig] and what the library does when a write is interrupted. The
// README has the list under Status, with dates. The device behaviour described here
// with a date was mostly measured by the Python project. docs/hardware-findings.md
// has the details.
//
// # Other packages
//
//   - model: the data types, errors and list of models
//   - capabilities: what each model supports over each backend
//   - snmp, nsdp, webui, fastpath: the protocols, usable on their own
//   - virtual: simulated switches for tests
//   - cmd/gngsw: command-line tool
//   - cmd/gngsw-mcp: MCP server for AI assistants
//   - cmd/gngsw-virtual: serves simulated switches
package netgearswitch
