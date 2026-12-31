// Package fastpath reads and configures NETGEAR switches through their FASTPATH
// command line, over SSH, telnet or a serial console. Reads run "show" commands
// and parse the output; writes run configuration-mode commands and read the
// result back.
//
// Most callers do not need this package directly: a netgearswitch.Switch from
// the module's root package uses it when told to use the SSH or telnet backend.
// Use it directly for a serial console, to keep control of the connection, or
// to send commands the library does not cover.
//
// # Getting started
//
// Dial a transport, wrap it in a [ShellDriver], call [ShellDriver.Setup] once,
// and give the result to [NewReader] or [NewWriter]:
//
//	m, err := model.GetModel("gsm7252ps")
//	if err != nil {
//		return err
//	}
//	spec, err := fastpath.CLISpec(m)
//	if err != nil {
//		return err
//	}
//	transport, err := fastpath.NewTelnetTransport(fastpath.TelnetConfig{
//		Host:     host,
//		Port:     spec.TelnetPort,
//		Username: "admin",
//		Password: password,
//	})
//	if err != nil {
//		return err
//	}
//	session := fastpath.NewShellDriver(transport, fastpath.ShellDriverConfig{
//		EnableCmd:      spec.EnableCmd,
//		PagingOffCmd:   spec.PagingOffCmd,
//		EnablePassword: password,
//	})
//	defer session.Close()
//	if err := session.Setup(ctx); err != nil {
//		return err
//	}
//	reader, err := fastpath.NewReader(session, m)
//	if err != nil {
//		return err
//	}
//	vlans, err := reader.GetVLANs(ctx)
//
// # Models and transports
//
// Four registered models have a command line. The keys are those of
// [model.GetModel]:
//
//   - gsm7252ps: SSH, and telnet on port 23
//   - m4300-24x: SSH, and telnet on port 23
//   - m4300-16x: SSH, and telnet on port 23
//   - gsm7228ps (alias s3300): telnet only, on port 60000
//
// The S3300 runs no SSH listener on any port (measured 2026-07-30). [TelnetConfig] knows
// nothing about models, so pass [CliModelSpec.TelnetPort] as its Port; the zero value
// means 23.
//
// [NewSerialTransport] offers the same command line over a serial line, by
// default at 115200 baud, 8N1, or over a raw TCP port of a console server. It needs a
// device instead of a host, so it is never chosen automatically and no model lists
// [model.BackendConsole]; a Switch uses it with netgearswitch.WithConsole. It takes the
// port for itself, types the user name and password only where the console asks for them,
// gives up if the line is waiting for something else, and logs out at the end. The tests
// use a pseudo-terminal, never a real serial device.
//
// For any other model [CLISpec], [NewReader] and [NewWriter] return an error
// wrapping [model.ErrUnsupportedCapability].
//
// # SSH algorithms and host keys
//
// Unless [SSHConfig].HostKeySHA256 names the host keys to expect, [NewSSHTransport]
// accepts whatever key the server presents, and then sends the password, so a machine in
// the middle can capture it. With it, another key gives an error wrapping
// [model.ErrIdentityMismatch] before the login. There is no known_hosts lookup and no
// trust on first use. Telnet sends the password in clear text. Use either only on a
// management network you trust. The root package's Switch.GetSSHHostKey shows the
// key without logging in.
//
// Older FASTPATH firmware offers only the diffie-hellman-group14-sha1 key
// exchange and an ssh-rsa (SHA-1) host key. NewSSHTransport therefore offers
// those two first, followed by the algorithms golang.org/x/crypto/ssh considers
// secure. As the client's order decides in SSH, a switch that supports both old
// and new algorithms ends up with the SHA-1 ones. A DSA host key is not accepted.
//
// Authentication is by password only. No supported switch is known to let a user log in
// with a key, so keys and agents are not supported: see KEYS-1 in
// docs/hardware-findings.md, also for how to see which login methods a switch offers.
//
// [Writer.GenerateSSHHostKey] and [Writer.DeleteSSHHostKey] change the switch's own host
// keys, over telnet or a console, and [Reader.GetSSHHostKeyStatus] says which there are.
// [Writer.UploadSSHHostKeySCP] copies one of the user's own there from an SCP server.
// [Writer.GenerateHTTPSCertificate], [Writer.DeleteHTTPSCertificate] and
// [Reader.GetHTTPSCertificateStatus] do so for the certificate, also over SSH.
//
// # Enable password
//
// Setup sends "enable", and if the switch then asks for a password, sends
// [ShellDriverConfig].EnablePassword. That field does not default to the login
// password: left empty, an empty line is sent. Setup does not check that
// privileged mode was reached. If the switch refuses the password and returns
// to its ">" prompt, Setup still succeeds and later configuration commands are
// rejected.
//
// # Lifetime, timeouts and concurrency
//
// The transport constructors dial and log in before they return. A Switch from
// the root package is lazy instead: it opens its session at the first command,
// so an operation refused beforehand (PoE on a switch without PoE, for example)
// needs neither a connection nor a password. A Switch closes the sessions it
// opened when the Switch is closed, but never one passed in with WithCLIClient.
//
// Close a session when finished with it. After an error that wraps
// [ErrCliTransport] it cannot be used again: close it and dial a new one. A
// Switch does that by itself.
//
// A context is checked before each command is sent and between PoE polls. It
// does not interrupt a read in progress; the transport's Timeout (20 seconds by
// default) bounds each read. An idle session is kept open, but the switch may
// close it after a while.
//
// A session is one interactive shell and is not safe for concurrent use. This
// includes a Reader and a Writer that share a session: serialise calls to them.
//
// # Reading
//
// [Reader.GetStats] costs one command per port, plus one to list the ports,
// because FASTPATH reports counters for one interface at a time: 53 commands on
// a 52-port switch. Prefer SNMP for counters. [Reader.GetVLANs] costs one
// command per VLAN plus one, and every VLAN or PVID write calls it at least
// once.
//
// Rows for link aggregation groups are skipped, except in the MAC address
// table. A field the switch leaves blank is nil, not zero.
//
// If the switch refuses a "show" command, or answers with something the command
// is not known to print, the error wraps [ErrCliCommandRejected] and quotes the
// switch. The MAC address, LLDP and syslog collector tables may be missing when
// they are empty, so there only a known error message is an error.
//
// Each byte that a switch sends is read as one Latin-1 character, so every name is
// valid text. No capture shows a byte that is not ASCII, so the encoding is
// assumed. A name that somebody stored as UTF-8 reads wrong: "ü" becomes "Ã¼".
// Writes refuse such names, see below.
//
// # Writing
//
// An accepted configuration command prints nothing, so any output is treated as
// a rejection and returned in an error wrapping [ErrCliCommandRejected]. Text that
// is not a known refusal also wraps [ErrCliWrongAnswer]: it may be the late answer to
// an earlier command. Even a refusal can be late, so after a command that changes
// something the error says to read the setting back.
// Configuration modes are left again even when a command fails. After the
// change, the value is read back; a mismatch is a
// [*model.WriteVerificationError]. [DeployCertificateSCP] checks that HTTPS is
// on, but not the certificate.
//
// A VLAN ID outside 1 to 4094, or a port outside 1 to the model's PortCount,
// changes nothing and gives an error that also wraps [ErrCliCommandRejected],
// although the switch was not asked.
//
// If the session fails or the context ends after a command was sent, the change
// may have been made. Read the setting back on a new session.
//
// Changes apply to the running configuration only and are lost at the next
// reboot. [Writer.Reboot] never saves them. [Writer.SaveConfig] keeps them,
// and everything else that is running. DeployCertificateSCP saves by
// itself. On gsm7228ps every login to the web UI, by anybody, saves them as well; a telnet
// login does not.
//
// Ports named in [WithProtectedPorts] are refused with [model.ErrProtectedPort]
// unless force is true. Each method's comment says when the check applies.
// [Writer.SetVLANMembership] and [Writer.SetPVID] refuse a trunk port in the same
// way, except on gsm7252ps, because they take it out of trunk mode. On gsm7228ps
// they refuse every port that is tagged in a VLAN.
//
// A port has a configured speed and a negotiated one. [Writer.SetPortSpeed]
// changes and verifies the configured speed ([model.PortStatus].SpeedConfig),
// which can be read while the link is down. SpeedMbps and FullDuplex describe
// the negotiated link and are nil on a down port. If the port has the
// forced speed already, nothing is sent; auto-negotiation is always sent. Forcing
// 1000 Mbit/s is refused, because this command line offers that rate only through
// auto-negotiation.
//
// Text from the caller is checked before anything is sent, since this command
// line has no known way to escape it. VLAN names, host names, syslog collectors
// and the parts of an SCP source must be one word of printable ASCII, without
// quotes or "?". The name of an SNMP community can have only letters, digits, ".", "-" and
// "_". A port description may also contain spaces and double quotes. The
// methods of [CliModelSpec] only build commands and check nothing, but
// [ShellDriver] refuses a command with a line break or "?" in it.
//
// # SNMP communities
//
// [Reader.GetSNMPAccess] lists the communities, and AddSNMPCommunity, ChangeSNMPCommunity and
// RemoveSNMPCommunity of [Writer] change them, on gsm7252ps, m4300-24x and m4300-16x. The
// names are secrets. No error of these four contains one, and they say when they leave out an
// answer for that. From a command with names until its prompt was seen, no error quotes the
// switch at all, nor does that of Close or of the next login on the same line in this program.
// But the names cross the network, unencrypted over telnet, and by the
// manuals the switch logs every command by default. The commands and the table are from
// manuals, and nobody has tried them on a switch.
//
// A word of the table that is not known makes the access or the state of a community "not
// known". It can then be removed but not changed. If that happens during a change, the error
// has the commands to repair it by hand.
//
// # Rebooting
//
// [Writer.Reboot] succeeds only if the switch asked whether to reboot, yes was
// sent and the switch closed the connection. It answers no if the switch offers to save
// unsaved changes, and nothing to a question it does not know. An error wrapping
// [ErrCliCommandRejected] means that the switch did not reboot; one wrapping
// [ErrCliTransport] but not [ErrNotSent], that it may be rebooting. Once yes was
// sent, that is so whatever the switch says next. Over a serial
// console no connection closes, so there a reboot always ends in such an error.
//
// None of this was run on a real switch. The question of the M4300s, "Are you sure
// you want to reload the stack? (y/n)", was reported by a user; the other wording
// it accepts, and that of the offer to save, are assumed.
//
// # Certificates
//
// [DeployCertificateSCP] makes the switch fetch an HTTPS certificate with "copy
// scp://". The files must already be on the SCP server. It works for gsm7252ps,
// m4300-24x and m4300-16x; gsm7228ps takes certificates through its web
// interface instead (package webui). HTTPS is turned off for the copy and on again
// afterwards, also when the copy fails. The sequence is tested against scripted
// sessions and the simulated switch, and has not been run against a real one.
//
// # Verification gates
//
// [CliModelSpec].ReadsVerified and WritesVerified record whether the Python
// project checked a model's commands against hardware. The root package refuses
// to use the CLI for reads without the first, and for writes without both, since
// every write is confirmed by a read. NewReader and NewWriter do not check them.
// Both are true for all four models today.
//
// # Errors
//
//   - [ErrCliTransport]: the connection, the login or the session failed. A command that
//     was sent may have been carried out, unless the error also wraps [ErrNotSent].
//   - [ErrCliCommandRejected]: the switch refused a command, or this package did before
//     sending it. With [ErrCliWrongAnswer] the answer was not a known one.
//   - [ErrNothingChanged]: an operation on a certificate, host key, service, PoE
//     configuration or SNMP community stopped before it sent anything that changes the switch.
//   - [StoppedPartWayError], by [errors.As]: a change of several commands did not get
//     through all of them, and the error says what is set now.
//   - [model.WriteVerificationError], by [errors.As]: the change does not read back.
//   - [model.ErrNotReadBack]: the switch took the change without a word, but reading it back
//     failed. It is not wrapped beside [ErrCliWrongAnswer], as then it is not known what the
//     silence belonged to.
//   - [model.ErrProtectedPort], [model.ErrLockOut]: refused without force.
//   - [model.ErrUnsupportedCapability]: this model or command line does not have it.
//   - [model.ErrIdentityMismatch]: not the pinned host key.
//
// # Not supported
//
//   - The switch's own event log: [Reader.GetEventLog] always returns an error.
//   - PoE operations on m4300-24x, which has no PoE ports.
//   - SetPoEConfig and the operations on SNMP communities on gsm7228ps, for which no manual
//     was found.
//   - Clearing the host name ("no hostname").
package fastpath
