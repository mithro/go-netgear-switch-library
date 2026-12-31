// Package virtual is a fake NETGEAR switch for tests. It holds the state of one switch in
// memory and serves it over real sockets on the loopback address, speaking the same SNMP,
// NSDP, HTTP, HTTPS, SSH and telnet as the hardware does, and on request a serial
// console, see [WithConsole], so the clients in this module can be tested without a
// switch.
//
// # Starting and stopping
//
// NewVirtualSwitch takes a model key and builds a switch filled with that
// model's seed data. Start opens the sockets and Stop closes them:
//
//	vsw, err := virtual.NewVirtualSwitch("gsm7252ps")
//	if err != nil {
//		t.Fatal(err)
//	}
//	if err := vsw.Start(); err != nil {
//		t.Fatal(err)
//	}
//	t.Cleanup(func() { _ = vsw.Stop() })
//
//	client := snmp.NewGoSNMPClient(fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), "public")
//
// Nothing listens until Start. Stop waits for the serving goroutines to finish
// and may be called more than once. After Stop, Start works again with the
// State as it was left, on new ports unless they were pinned. Start refuses a
// switch that is already running.
//
// # Sockets and ports
//
// Each protocol the model speaks gets its own socket, on a free port chosen by
// the operating system. The port numbers are in fields of VirtualSwitch once
// Start has returned, and are 0 for a protocol the model does not have:
//
//   - m4300-24x, m4300-16x, gsm7252ps: SnmpPort, HTTPPort, HTTPSPort, SSHPort,
//     TelnetPort
//   - gsm7228ps: SnmpPort, HTTPPort, HTTPSPort, TelnetPort
//   - gs728tpp: SnmpPort, HTTPPort, HTTPSPort
//   - gs110emx, gs305ep, gs105pe: NsdpPort, HTTPPort
//   - m7300, xs748t: SnmpPort
//
// [WithConsole] adds a serial console, in ConsolePath and ConsolePort, to the models with a
// command line.
//
// SnmpPort and NsdpPort are UDP and the others are TCP. WithPort pins the UDP
// port and WithHTTPPort the HTTP port. The HTTPS, SSH and Telnet ports cannot be
// pinned.
//
// [VirtualSwitch.CliSession] returns a command-line session on the same State
// with no socket and no Start.
//
// # Connecting a client
//
// The host given to the root package's New may carry a port, which serves for
// one of SNMP or HTTP. To use several protocols of one fake, build the clients
// and pass them in, for example with WithSNMPClient, WithSNMPWriteClient and
// WithNSDPClient, or set the port with WithSSHPort or WithTelnetPort. An NSDP
// client needs both ports set: nsdp.WithServerPort(vsw.NsdpPort) and
// nsdp.WithClientPort(0).
//
// HTTPPort serves plain HTTP on every model, and HTTPSPort the same pages over
// HTTPS. The real m4300-16x has its web UI on HTTPS only and the library follows
// that, so give New this model's HTTPSPort.
//
// # HTTPS
//
// The certificate is self-signed and made when a client first connects.
// WithHTTPSCertificate replaces it. An uploaded certificate is presented at once,
// also one copied over SCP, see State.ScpFiles. One that does not fit its key is
// accepted and then not used. Both are assumed. NETGEAR's manuals say that the
// gsm7228ps and gs728tpp take a certificate only while HTTPS is off; the fakes take
// it always, as a real gsm7228ps said that it had with HTTPS on. The versions of TLS are
// those of the model as far as known; see WithTLSVersions. SSL 3, which gsm7252ps also
// has, is missing.
//
// # SSH host key
//
// Each start makes a new key, unless WithSSHHostKey gave one. A key that "copy scp://...
// nvram:sshkey-rsa2" fetched from State.ScpFiles takes its place, once SSH is on again.
//
// # Credentials
//
//   - SNMP: v2c with community "public" for reads and writes; WithCommunity
//     changes it. Any other community or SNMP version gets no answer, so the
//     client times out.
//   - HTTP: password "password"; WithHTTPPassword changes it.
//   - SSH and Telnet: user "admin", password "password"; WithCLIUsername and
//     WithCLIPassword change them.
//   - NSDP writes: State.NsdpPassword, which is "password" in every seed. It is
//     read at each write, so it can be changed while running. NSDP reads need
//     no password.
//
// Only gs110emx and gs728tpp check on later requests that the client has logged
// in. The other models check the password at login but serve pages, and accept
// forms, without one, because nobody has recorded what the switch answers then.
// [Received] counts such requests, so that a test can show that a client makes none. Each
// login gets a cookie of its own, and one from another fake counts as none. The fake
// is not a security boundary; keep it on the loopback address.
//
// # Turning services off
//
// While http, https, ssh or telnet is off in State.Services, the fake hangs up on new
// clients. A switch would refuse the connection. Open telnet sessions end, as NETGEAR's
// manuals say, and what is open over the others goes on, which is assumed. Any of them but
// https that is off when the fake starts is served until it has been on, since the seed
// of the gsm7252ps has telnet off.
//
// # Reading and changing state
//
// [VirtualSwitch.State] is the whole device: ports, VLANs, PoE, sensors,
// addresses and identity. Edit it to set up a test, and read it to see what a
// write did. Before Start this needs no lock. While the switch is running, hold
// the lock around every direct access:
//
//	vsw.State.LockState()
//	vsw.State.Ports[3].Link = false
//	vsw.State.UnlockState()
//
// The lock is not reentrant. A client call to the same switch made while
// holding it waits for a reply that cannot be sent.
//
// There is one State behind every protocol, as in a real switch. A change made
// over one protocol, or directly while holding the lock, is in the next answer
// over all the others. An edit made without the lock while the switch is running
// is a data race, and SNMP may not show it.
//
// [State.Unsaved] says whether the configuration has changed, over any
// protocol, since it was last saved. Each login to the web UI of a gsm7228ps saves it, as
// on the real switch.
//
// # Restarting
//
// By default a reboot, by "reload" on the command line or on the web page of a gs305ep or
// gs105pe, is only counted in State.Reboots. With [WithRestart], or State.Restart, the
// switch restarts: it loses what was not saved, ends every session and connection, and
// answers nothing for the time given.
//
//   - From NETGEAR's manuals for the GSM7252PS and M4300: "write memory" stores the running
//     configuration as the one to start with. That a change which was not saved is gone
//     after a restart was reported by owners of an M4100.
//   - Measured, but not with a restart: what saves, and how long a save over SNMP takes.
//   - Assumed: that a save still in process is lost; that the counters, the uptime and the
//     event log start at 0; that every session and the lock after wrong NSDP passwords end;
//     that certificates stay, whether saved or not; that SSH host keys which were not saved
//     are gone, also one that was copied to the switch, although its command names
//     "nvram:", and the one before is back; that one of either that was being made is not made (deleting the certificate
//     ends the making of one too); that the status of the
//     last save over SNMP stays; and what the console shows.
//   - Assumed too, and to be changed with SaveConfigSim.SavesAtOnce: that a gs105pe,
//     gs110emx, gs305ep and gs728tpp keep every change, and that all others lose it. Only the
//     gs728tpp was seen to write its startup configuration at once, by its page for IPv6. The manual of
//     the S3300 (gsm7228ps) says that it saves changes by itself.
//
// No restart of a switch was ever recorded, so a test against it shows that the library
// does what it says, not that a switch does.
//
// # Provoking refusals and failures
//
// State.Fault is a function that is asked about every request, over any interface, and says
// what goes wrong with it: the request or the answer is lost, the answer comes late or is
// cut off, the connection is dropped before or after the switch has acted, or the switch
// refuses. The example of [State] named Fault loses the answer to the second change.
// Nothing is random, and without the function nothing changes.
//
// What is known of real switches, and what is invented:
//
//   - Losing, delaying and cutting off answers, and dropping connections, are invented:
//     they are what a network can do to any switch. When a real switch does so itself is
//     not known. A delay over SNMP or NSDP holds up the requests after it, as if the switch
//     served one at a time, which is assumed.
//   - Refuse answers in a form that real switches use: an SNMP error status, a web page with
//     an HTTP status, result 0x0300 (error 3, read-only) of NSDP as measured on a gs110emx,
//     and "% Invalid input detected at '^' marker." of the command line. That a real switch
//     would refuse this request, or with this number or text, is not said.
//   - On a serial console no connection can be dropped. The login stays, as on the
//     hardware; the fake hangs up the caller's TCP connection to the console, and over a
//     pseudo-terminal it only stays silent.
//   - The logins of SSH, telnet and the console are not requests; those of the web are, but
//     do not count as a change. Of "logout" and "reload" only DropBefore and Refuse are
//     put into practice: for the rest of a reload see State.Reload.
//
// These things make a request fail too:
//
//   - A wrong community, password or user name.
//   - An NSDP write with a wrong password. Models with the older scheme answer
//     with a bad-password result each time. With NsdpAuthV2 (gs110emx) three
//     failures answer error 13, three more answer error 14, and after that all
//     writes go unanswered, correct ones too, until the switch is stopped and
//     started.
//   - State.HTTPMaxSessions set to 0 on gs110emx, which refuses every login as
//     a switch with no free session does.
//   - An M4300 port in access or trunk mode, whose membership the VLAN
//     membership page refuses to change. See State.SwitchportMode, also for
//     what is assumed about trunk mode.
//   - An SNMP SET the real model refuses, such as creating a VLAN on gs728tpp,
//     writing an M4300 egress port list while a port is in access mode, or
//     adding a syslog collector.
//   - State.SaveConfig.Refuse, which makes the switch refuse to save its
//     configuration, and State.SaveConfig.StatusOnSave, which can make the save
//     fail or never finish. Both also work on "write memory", and
//     State.SaveConfig.Answer and Question make it answer and ask something else.
//   - [HTTPFace.SimulateSessionExpiry] and
//     [HTTPFace.SimulateGoAheadSessionExpiry], for a gs110emx or gs728tpp web
//     session that ends between requests. They need an HTTPFace the test built
//     itself with NewHTTPFace.
//   - Stop, after which nothing answers.
//
// A VLAN command for a port in access mode is accepted and ignored by the
// command line, as on the hardware. See State.SwitchportMode.
//
// # Where the seed data comes from
//
//   - gsm7252ps, gsm7228ps, m4300-24x, m4300-16x: SNMP captures of real
//     switches, in testdata/captures. A few values are filled in where the
//     capture had none. Assumed are the users of the gsm7228ps and m4300-16x, and
//     the services of the m4300-16x except for HTTPS on port 49152.
//   - gs728tpp: values read from a real switch; the capture itself is not in
//     the repository. The counters are invented.
//   - gs105pe: values read from a real switch; no capture file.
//   - gs110emx: values from saved pages of a real switch. VLAN 90's members and
//     the QoS, mirroring, IGMP, broadcast and loop values are invented.
//   - gs305ep: invented values, except for the PoE configuration. They say nothing
//     about a real gs305ep. Its web pages have the shape of captured ones.
//   - m7300, xs748t: no seed, since no recording of either is known. The fake answers
//     every SNMP request with genErr until a test has filled State.Ports.
//
// Each Seed function's comment says which of its values were not measured. "What a new
// fake answers" below lists the reads for which a seed has nothing.
// Seeds are snapshots: the switches they came from have changed since.
//
// # Limits
//
// The fake is the management interface only. It forwards no traffic, learns no
// addresses, and its counters stand still. It serves the pages, commands and
// OIDs this library uses; other paths answer 404 and other commands are
// rejected. A reboot asked for over NSDP does nothing. No switch's words for a reboot
// were captured: see ReloadSim, which can also make the fake refuse, ask something else,
// stay up or answer slowly. ConsoleFace is
// the command line on a serial console. An SCP copy command for a certificate is refused
// while HTTPS is on, and otherwise recorded in State.ScpCertDeploy. Nothing is fetched. A
// configuration save over SNMP takes about as long as on the real switch. The idle timeout
// of web sessions is not modelled.
//
// # Concurrency
//
// Each face runs on its own goroutines and holds the State lock for a whole
// request or command, so several clients may use one switch at once. Separate
// VirtualSwitch values share nothing and suit parallel tests.
package virtual

//go:generate go test -run ^TestNewFakesAnswer$ .. -update
