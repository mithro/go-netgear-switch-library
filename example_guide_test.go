package netgearswitch_test

// These examples cover each main group of operations, against simulated
// switches from package virtual.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/nsdp"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// startVirtual starts a simulated switch.
func startVirtual(key string) (*virtual.VirtualSwitch, *netgearswitch.SwitchModel) {
	vsw, err := virtual.NewVirtualSwitch(key)
	if err != nil {
		log.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		log.Fatal(err)
	}
	m, err := netgearswitch.GetModel(key)
	if err != nil {
		log.Fatal(err)
	}
	return vsw, m
}

// newSNMPSwitch returns a Switch that reads and writes vsw over SNMP.
func newSNMPSwitch(vsw *virtual.VirtualSwitch, m *netgearswitch.SwitchModel, opts ...netgearswitch.SwitchOption) *netgearswitch.Switch {
	opts = append([]netgearswitch.SwitchOption{
		netgearswitch.WithSNMPCommunity("public"),
		netgearswitch.WithSNMPWriteCommunityResolver(func() (*string, error) {
			community := "public"
			return &community, nil
		}),
	}, opts...)
	sw, err := netgearswitch.New(m, fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort), opts...)
	if err != nil {
		log.Fatal(err)
	}
	return sw
}

// An inventory file describes switches by name. Secrets in it can refer to
// environment variables or commands.
func ExampleLoadInventory() {
	vsw, _ := startVirtual("gsm7252ps")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it

	dir, err := os.MkdirTemp("", "inventory")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir) //nolint:errcheck // temporary directory
	path := filepath.Join(dir, "switches.toml")
	text := fmt.Sprintf(`
[switches.rack1]
model = "gsm7252ps"
host = "%s:%d"
protected_ports = [49, 50]
snmp.community = "public"
snmp.write_community = "${SWITCH_WRITE_COMMUNITY}"
`, vsw.Host, vsw.SnmpPort)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		log.Fatal(err)
	}

	inventory, err := netgearswitch.LoadInventory(path)
	if err != nil {
		log.Fatal(err)
	}
	sw, err := netgearswitch.FromConfig(inventory["rack1"])
	if err != nil {
		log.Fatal(err)
	}
	defer sw.Close() //nolint:errcheck // SNMP has nothing to close

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	ports, err := sw.GetPorts(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(sw.Model().DisplayName, "has", len(ports), "ports")
	fmt.Println("protected:", inventory["rack1"].ProtectedPorts)
	// Output:
	// GSM7252PS has 52 ports
	// protected: [49 50]
}

func ExampleResolveSecret() {
	env := func(name string) (string, bool) {
		if name == "SWITCH_PASSWORD" {
			return "from the environment", true
		}
		return "", false
	}
	for _, spec := range []string{"${SWITCH_PASSWORD}", "!echo from a command", "a literal"} {
		secret, err := netgearswitch.ResolveSecret(&spec, env, nil)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(*secret)
	}
	spec := "${NOT_SET}"
	_, err := netgearswitch.ResolveSecret(&spec, env, nil)
	fmt.Println(errors.Is(err, netgearswitch.ErrCredential))
	// Output:
	// from the environment
	// from a command
	// a literal
	// true
}

// DetectModel finds out what a switch is, so that a Switch can be made for it.
func ExampleDetectModel() {
	vsw, _ := startVirtual("m4300-24x")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	host := fmt.Sprintf("%s:%d", vsw.Host, vsw.SnmpPort)

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	detected, err := netgearswitch.DetectModel(ctx, host, netgearswitch.WithDetectCommunity("public"))
	if err != nil {
		log.Fatal(err)
	}
	if !detected.Matched() {
		log.Fatal("not a known model")
	}
	m, err := netgearswitch.GetModel(*detected.Key)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(m.DisplayName)
	// Output:
	// M4300-24X (XSM4324CS)
}

func ExampleSwitch_GetStats() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop()            //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m) // New with the communities
	defer sw.Close()            //nolint:errcheck // SNMP has nothing to close

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	stats, err := sw.GetStats(ctx)
	if err != nil {
		log.Fatal(err)
	}
	// A counter the backend does not have is nil.
	if s := stats[0]; s.RxBytes != nil && s.RxErrors != nil {
		fmt.Printf("port %d: received data %t, errors %d\n", s.Port, *s.RxBytes > 0, *s.RxErrors)
	}
	// Output:
	// port 1: received data true, errors 0
}

func ExampleSwitch_GetSensors() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop()            //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m) // New with the communities
	defer sw.Close()            //nolint:errcheck // SNMP has nothing to close

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	sensors, err := sw.GetSensors(ctx)
	if err != nil {
		log.Fatal(err)
	}
	units := map[string]string{}
	for _, s := range sensors {
		units[s.Kind] = s.Unit
	}
	fmt.Println(units)
	// Output:
	// map[fan:RPM power:W]
}

// The event log is served over SNMP on two models only.
func ExampleSwitch_GetEventLog() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	if err := vsw.LogEvent("Dec 30 12:00:00 2026", "Link Up: 1/0/7"); err != nil {
		log.Fatal(err)
	}
	sw := newSNMPSwitch(vsw, m) // New with the communities
	defer sw.Close()            //nolint:errcheck // SNMP has nothing to close

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	events, err := sw.GetEventLog(ctx)
	if err != nil {
		log.Fatal(err)
	}
	name, err := sw.EventLogPortName(ctx, 7)
	if err != nil {
		log.Fatal(err)
	}
	latest, err := events.ForPort(name).Newest(1)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(latest.Events[0].Message)
	// Output:
	// Link Up: 1/0/7
}

// The PoE power of the whole switch. A value the switch does not report is nil.
func ExampleSwitch_GetPoEBudget() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop()            //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m) // New with the communities
	defer sw.Close()            //nolint:errcheck // SNMP has nothing to close

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	budget, err := sw.GetPoEBudget(ctx)
	if err != nil {
		log.Fatal(err)
	}
	for _, b := range budget {
		if b.NominalMw != nil && b.ConsumedMw != nil {
			fmt.Printf("%.1f of %d W in use\n", float64(*b.ConsumedMw)/1000, *b.NominalMw/1000)
		}
	}
	// Output:
	// 37.7 of 384 W in use
}

// Snapshot reads the common data over one backend. What that backend cannot
// read is left empty.
func ExampleSwitch_Snapshot() {
	vsw, m := startVirtual("m4300-24x")
	defer vsw.Stop()            //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m) // New with the communities
	defer sw.Close()            //nolint:errcheck // SNMP has nothing to close

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	data, err := sw.Snapshot(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("ports:", len(data.Ports))
	fmt.Println("any VLANs:", len(data.Vlans) > 0)
	fmt.Println("PoE ports:", len(data.PoE)) // this model has no PoE
	// Output:
	// ports: 24
	// any VLANs: true
	// PoE ports: 0
}

// A Plus switch reports everything it has in one NSDP exchange.
func ExampleSwitch_NSDPDevice() {
	vsw, m := startVirtual("gs110emx")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it

	// The simulated switch is not on the standard NSDP ports. For a real one,
	// leave out WithNSDPClient.
	client, err := nsdp.NewUDPClient(vsw.Host, nsdp.WithServerPort(vsw.NsdpPort), nsdp.WithClientPort(0))
	if err != nil {
		log.Fatal(err)
	}
	sw, err := netgearswitch.New(m, vsw.Host, netgearswitch.WithNSDPClient(client))
	if err != nil {
		log.Fatal(err)
	}
	defer sw.Close() //nolint:errcheck // NSDP has nothing to close

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	device, err := sw.NSDPDevice(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(device.Model, "with", *device.PortCount, "ports")
	// Output:
	// GS110EMX with 10 ports
}

// What is plugged in where, from the announcements of the neighbours.
func ExampleSwitch_GetLLDP() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop()            //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m) // New with the communities
	defer sw.Close()            //nolint:errcheck // SNMP has nothing to close

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	neighbours, err := sw.GetLLDP(ctx)
	if err != nil {
		log.Fatal(err)
	}
	for _, n := range neighbours {
		if n.RemoteSysName != nil && n.RemotePortID != nil { // nil is not announced, or not reported
			fmt.Println("port", n.LocalPort, "goes to", *n.RemoteSysName, "port", *n.RemotePortID)
		}
	}
	// Output:
	// port 49 goes to sw-cisco-shed port 1/xg51
}

// Reading the switch's host key once, over a network that you trust, and accepting no
// other from then on. In an inventory file it is ssh.host_key_sha256.
func ExampleWithSSHHostKey() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	// connect returns a Switch that uses SSH.
	connect := func(opts ...netgearswitch.SwitchOption) *netgearswitch.Switch {
		opts = append(opts, netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithCLIPassword("password"),
			netgearswitch.WithBackend(netgearswitch.BackendSSH))
		sw, err := netgearswitch.New(m, vsw.Host, opts...)
		if err != nil {
			log.Fatal(err)
		}
		return sw
	}

	first := connect()
	defer first.Close()                  //nolint:errcheck // it has not logged in
	key, err := first.GetSSHHostKey(ctx) // without logging in
	if err != nil {
		log.Fatal(err)
	}

	pinned := connect(netgearswitch.WithSSHHostKey(key.SHA256))
	defer pinned.Close() //nolint:errcheck // nothing to do about it
	_, err = pinned.GetHostname(ctx)
	fmt.Println("the pinned key:", err)

	other := connect(netgearswitch.WithSSHHostKey("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"))
	defer other.Close() //nolint:errcheck // it has not logged in
	_, err = other.GetHostname(ctx)
	fmt.Println("another key, no password sent:", errors.Is(err, netgearswitch.ErrIdentityMismatch))
	// Output:
	// the pinned key: <nil>
	// another key, no password sent: true
}

// Giving a switch its first certificate, made by the switch itself, and turning HTTPS on.
// One of your own is better: see Switch.UploadCertificateSCP.
func ExampleSwitch_GenerateHTTPSCertificate() {
	vsw, m := startVirtual("m4300-24x")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	vsw.State.LockState()
	vsw.State.Services["https"] = virtual.ServiceSim{Present: "No"}
	vsw.State.UnlockState()
	sw, err := netgearswitch.New(m, vsw.Host, netgearswitch.WithCLIPassword("password"),
		netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithHTTPSPort(vsw.HTTPSPort),
		netgearswitch.WithBackend(netgearswitch.BackendSSH))
	if err != nil {
		log.Fatal(err)
	}
	defer func() {
		if err := sw.Close(); err != nil {
			log.Print(err)
		}
	}()

	// The switch may take 2 minutes for the certificate alone.
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	made, err := sw.GenerateHTTPSCertificate(ctx, netgearswitch.Write{})
	if errors.Is(err, netgearswitch.ErrLockOut) {
		log.Print("not without somebody's consent: ", err)
		return
	} else if err != nil {
		log.Print(err) // if it says that the outcome is NOT KNOWN, do not just try again
		return
	}
	turned, err := sw.SetService(ctx, netgearswitch.ServiceHTTPS, true, netgearswitch.Write{})
	if err != nil {
		log.Print(err)
		return
	}
	for _, w := range slices.Concat(made.Warnings, turned.Warnings) {
		log.Print(w) // such as that it is not saved
	}

	// Over a network that you trust: this is what to pin.
	certificate, err := sw.GetHTTPSCertificate(ctx)
	if err != nil {
		log.Print(err)
		return
	}
	fmt.Println("HTTPS is on:", turned.After.Enabled)
	fmt.Println("a fingerprint to pin:", certificate.SHA256 != "")
	// Output:
	// HTTPS is on: true
	// a fingerprint to pin: true
}

// Moving a port to a new VLAN: create the VLAN, make the port an untagged member,
// set the port's default VLAN, and take the port out of its other VLANs.
func ExampleSwitch_SetVlanMembership() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop()                                                      //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m, netgearswitch.WithProtectedPorts(49, 50)) // New with the communities
	defer sw.Close()                                                      //nolint:errcheck // SNMP has nothing to close

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	const vlan, port = 200, 12
	if err := sw.CreateVlan(ctx, vlan, "cameras", netgearswitch.Write{}); err != nil {
		log.Fatal(err)
	}
	if err := sw.SetVlanMembership(ctx, vlan, port, netgearswitch.VlanUntagged, netgearswitch.Write{}); err != nil {
		log.Fatal(err)
	}
	if err := sw.SetPVID(ctx, port, vlan, netgearswitch.Write{}); err != nil {
		log.Fatal(err)
	}
	vlans, err := sw.GetVLANs(ctx)
	if err != nil {
		log.Fatal(err)
	}
	for _, v := range vlans {
		if v.VlanID != vlan && slices.Contains(v.MemberPorts, port) {
			if err := sw.SetVlanMembership(ctx, v.VlanID, port, netgearswitch.VlanExcluded, netgearswitch.Write{}); err != nil {
				log.Fatal(err)
			}
		}
	}

	// Show every VLAN the port is in now.
	vlans, err = sw.GetVLANs(ctx)
	if err != nil {
		log.Fatal(err)
	}
	for _, v := range vlans {
		if slices.Contains(v.MemberPorts, port) {
			fmt.Println(v.VlanID, *v.Name, "untagged:", slices.Contains(v.UntaggedPorts, port))
		}
	}
	// Output:
	// 200 cameras untagged: true
}

// Turning a protected port off is refused unless Force is set.
func ExampleSwitch_SetPortEnabled() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop()                                                  //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m, netgearswitch.WithProtectedPorts(49)) // New with the communities
	defer sw.Close()                                                  //nolint:errcheck // SNMP has nothing to close

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	err := sw.SetPortEnabled(ctx, 49, false, netgearswitch.Write{})
	fmt.Println("protected port refused:", errors.Is(err, netgearswitch.ErrProtectedPort))
	err = sw.SetPortEnabled(ctx, 12, false, netgearswitch.Write{})
	fmt.Println("other port:", err)
	// Output:
	// protected port refused: true
	// other port: <nil>
}

// The PoE writes work over the web UI too, here on the GS305EP, whose default
// backend, NSDP, has no PoE.
func ExampleSwitch_SetPoE() {
	vsw, m := startVirtual("gs305ep")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	sw, err := netgearswitch.New(m, fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort),
		netgearswitch.WithHTTPPassword("password"),
		netgearswitch.WithBackend(netgearswitch.BackendHTTP))
	if err != nil {
		log.Fatal(err)
	}
	defer sw.Close() //nolint:errcheck // the simulated switch goes away

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	if err := sw.SetPoE(ctx, 1, false, netgearswitch.Write{}); err != nil {
		log.Fatal(err)
	}
	poe, err := sw.GetPoE(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("port %d enabled: %t\n", poe[0].Port, poe[0].AdminEnabled)
	// Output:
	// port 1 enabled: false
}

// Limiting the power of a port, over the web UI, which reads the limit back too. The
// settings that are not named stay.
func ExampleSwitch_SetPoEConfig() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	sw, err := netgearswitch.New(m, fmt.Sprintf("%s:%d", vsw.Host, vsw.HTTPPort),
		netgearswitch.WithHTTPPassword("password"),
		netgearswitch.WithBackend(netgearswitch.BackendHTTP))
	if err != nil {
		log.Fatal(err)
	}
	defer sw.Close() //nolint:errcheck // the simulated switch goes away

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	limitType, limit := netgearswitch.PoELimitTypeUser, 7000
	change := netgearswitch.PoEConfig{LimitType: &limitType, PowerLimitMw: &limit}
	if err := sw.SetPoEConfig(ctx, 3, change, netgearswitch.Write{}); err != nil {
		log.Fatal(err)
	}
	poe, err := sw.GetPoE(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("port %d: limit %d mW, priority %s\n", poe[2].Port, *poe[2].PowerLimitMw, *poe[2].Priority)
	// Output:
	// port 3: limit 7000 mW, priority low
}

// Port speed is set over the command line, so the backend has to be named.
func ExampleSwitch_SetPortSpeed() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	sw, err := netgearswitch.New(m, vsw.Host,
		netgearswitch.WithCLIPassword("password"),
		netgearswitch.WithSSHPort(vsw.SSHPort),
		netgearswitch.WithBackend(netgearswitch.BackendSSH))
	if err != nil {
		log.Fatal(err)
	}
	defer sw.Close() //nolint:errcheck // the simulated switch goes away

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	if err := sw.SetPortSpeed(ctx, 12, netgearswitch.ForcedPortSpeed(100, true), netgearswitch.Write{}); err != nil {
		log.Fatal(err)
	}
	ports, err := sw.GetPorts(ctx)
	if err != nil {
		log.Fatal(err)
	}
	for _, p := range ports {
		if p.Port == 12 {
			fmt.Println(p.SpeedConfig)
		}
	}
	// Output:
	// 100M full-duplex
}

func ExampleSwitch_SetHostname() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop()            //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m) // New with the communities
	defer sw.Close()            //nolint:errcheck // SNMP has nothing to close

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	if err := sw.SetHostname(ctx, "rack1", netgearswitch.Write{}); err != nil {
		log.Fatal(err)
	}
	name, err := sw.GetHostname(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(name)
	// Output:
	// rack1
}

// Save the configuration, so that it survives a restart. The GSM7252PS and
// S3300 do this over SNMP; for an M4300 name BackendSSH, BackendTelnet or BackendConsole.
func ExampleSwitch_SaveConfig() {
	m, err := netgearswitch.GetModel("gsm7228ps")
	if err != nil {
		log.Fatal(err)
	}
	vsw, err := virtual.NewVirtualSwitch(m.Key)
	if err != nil {
		log.Fatal(err)
	}
	vsw.State.SaveConfig.InProcess = 2 * time.Second // longer than the real switch
	if err := vsw.Start(); err != nil {
		log.Fatal(err)
	}
	defer vsw.Stop()            //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m) // New with the communities
	defer sw.Close()            //nolint:errcheck // SNMP has nothing to close

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	saved, err := sw.SaveConfig(ctx, netgearswitch.Write{})
	if err != nil {
		log.Fatal(err)
	}
	if !saved.Confirmed {
		fmt.Println("the save may have run, but nothing showed it")
		return
	}
	fmt.Println(saved.StatusAfter())
	// Output:
	// SAVING_COMPLETE
}

func ExampleSwitch_AddSyslogCollector() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	sw, err := netgearswitch.New(m, vsw.Host,
		netgearswitch.WithCLIPassword("password"),
		netgearswitch.WithTelnetPort(vsw.TelnetPort),
		netgearswitch.WithBackend(netgearswitch.BackendTelnet))
	if err != nil {
		log.Fatal(err)
	}
	defer sw.Close() //nolint:errcheck // the simulated switch goes away

	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()
	if err := sw.AddSyslogCollector(ctx, "192.0.2.50", 514, 6, netgearswitch.Write{}); err != nil {
		log.Fatal(err)
	}
	config, err := sw.GetSyslog(ctx)
	if err != nil {
		log.Fatal(err)
	}
	for _, s := range config.Servers {
		if s.Host == "192.0.2.50" {
			fmt.Println(s.Host, s.Port, s.Severity)
		}
	}
	// Output:
	// 192.0.2.50 514 6
}

// Ask whether an operation is supported before trying it. No switch is
// contacted.
func ExampleForKey() {
	for _, backend := range []netgearswitch.Backend{netgearswitch.BackendSNMP, netgearswitch.BackendSSH} {
		c, err := netgearswitch.ForKey("m4300-16x", backend, "get_users")
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println(backend, c.Support)
	}
	// Output:
	// snmp unsupported
	// ssh supported
}

// Turning a port's power off and on again, to restart the device on it. A real device
// takes a while, so the defaults wait up to 90 seconds.
func ExampleSwitch_CyclePoE() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop()                                                      //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m, netgearswitch.WithProtectedPorts(49, 50)) // New with the communities
	defer sw.Close()                                                      //nolint:errcheck // SNMP has nothing to close
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	err := sw.CyclePoE(ctx, 3, netgearswitch.Write{}, netgearswitch.WithCycleTimeouts(netgearswitch.PoeCycleTimeouts{
		// Shorter here, for the simulated switch. Leave this option out for a real one.
		Off:  2 * time.Second,
		On:   5 * time.Second,
		Poll: 100 * time.Millisecond,
	}))
	fmt.Println("the port has power again:", err == nil)
	// Output:
	// the port has power again: true
}

// The VLAN of the frames that come in to a port without a tag. It must exist.
func ExampleSwitch_SetPVID() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop()            //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m) // New with the communities
	defer sw.Close()            //nolint:errcheck // SNMP has nothing to close
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	if err := sw.SetPVID(ctx, 12, 90, netgearswitch.Write{}); err != nil {
		log.Fatal(err)
	}
	pvids, err := sw.GetPVIDs(ctx)
	if err != nil {
		log.Fatal(err)
	}
	for _, p := range pvids {
		if p.Port == 12 {
			fmt.Println("port 12 is in VLAN", p.Vlan)
		}
	}
	// Output:
	// port 12 is in VLAN 90
}

// Creating a VLAN and adding an access port and a trunk port. SetVlanMembership has an
// example that moves a port from one VLAN to another.
//
// On an M4300 over SNMP a port has one untagged VLAN, so port 15 also leaves the one it was
// in. On other models it stays in that too, and what comes in without a tag still goes
// there until SetPVID changes it.
func ExampleSwitch_CreateVlan() {
	vsw, m := startVirtual("m4300-24x")
	defer vsw.Stop()            //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m) // New with the communities
	defer sw.Close()            //nolint:errcheck // SNMP has nothing to close
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	const vlan = 300
	if err := sw.CreateVlan(ctx, vlan, "printers", netgearswitch.Write{}); err != nil {
		log.Fatal(err)
	}
	if err := sw.SetVlanMembership(ctx, vlan, 15, netgearswitch.VlanUntagged, netgearswitch.Write{}); err != nil {
		log.Fatal(err)
	}
	if err := sw.SetVlanMembership(ctx, vlan, 24, netgearswitch.VlanTagged, netgearswitch.Write{}); err != nil {
		log.Fatal(err)
	}
	vlans, err := sw.GetVLANs(ctx)
	if err != nil {
		log.Fatal(err)
	}
	for _, v := range vlans {
		if v.VlanID == vlan {
			// On this simulated switch, ports 1 and 2 are trunks that carry every VLAN.
			fmt.Println(*v.Name, "untagged:", v.UntaggedPorts, "tagged:", v.TaggedPorts)
		}
	}
	// Output:
	// printers untagged: [15] tagged: [1 2 24]
}

// The management address can only be changed with Force, as a wrong one takes the switch
// off the network. This shows the refusal only. With Force the address is read back over the
// old one, so on a real switch a change that worked can end in an error too: look for the
// switch at the new address. Over SNMP nobody has tried it on a switch.
func ExampleSwitch_SetMgmtIP() {
	vsw, m := startVirtual("m4300-24x")
	defer vsw.Stop()            //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m) // New with the communities
	defer sw.Close()            //nolint:errcheck // SNMP has nothing to close
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	err := sw.SetMgmtIP(ctx, "192.0.2.10", "255.255.255.0", "192.0.2.1", netgearswitch.Write{})
	fmt.Println("refused without Force:", errors.Is(err, netgearswitch.ErrProtectedPort))
	// Output:
	// refused without Force: true
}

// Over the command line, "Configuration Saved!" does not prove that the save ran.
// Confirmed is true only if the switch's log shows it, and what an M4300 logs is not known.
func ExampleSwitch_SaveConfig_notConfirmed() {
	vsw, m := startVirtual("m4300-24x")
	defer vsw.Stop()                                     //nolint:errcheck // nothing to do about it
	sw := newCLISwitch(vsw, m, netgearswitch.BackendSSH) // New with WithCLIPassword and WithBackend
	defer sw.Close()                                     //nolint:errcheck // nothing to do about it
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	saved, err := sw.SaveConfig(ctx, netgearswitch.Write{})
	if err != nil {
		log.Fatal(err) // it failed, or the outcome is not known
	}
	fmt.Println("the switch said:", saved.Said)
	if !saved.Confirmed {
		fmt.Println("not confirmed:", saved.Unconfirmed)
	}
	// Output:
	// the switch said: Configuration Saved!
	// not confirmed: the switch's log has no new line about a stored configuration
}

// What to do after an error depends on its kind.
func Example_errors() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop()                                                  //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m, netgearswitch.WithProtectedPorts(49)) // New with the communities
	defer sw.Close()                                                  //nolint:errcheck // SNMP has nothing to close
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	explain := func(err error) string {
		var notApplied *netgearswitch.WriteVerificationError
		switch {
		case err == nil:
			return "done, and read back"
		case errors.Is(err, netgearswitch.ErrLockOut): // first, as it matches ErrProtectedPort too
			return "refused, nothing sent; it could lock you out, and the text says whether Force helps"
		case errors.Is(err, netgearswitch.ErrProtectedPort):
			return "refused, nothing sent; Force allows it"
		case errors.Is(err, netgearswitch.ErrUnsupportedCapability):
			return "not possible on this model over this backend"
		case errors.Is(err, netgearswitch.ErrConfig):
			return "wrong argument or setting, nothing sent"
		case errors.As(err, &notApplied):
			return "sent, but the switch reads back something else"
		default:
			// The change may have been made, as when a connection breaks off. Where that
			// is all there is to say, the text has NOT KNOWN in it.
			return "look at the switch before you try again: " + err.Error()
		}
	}
	fmt.Println(explain(sw.SetPortEnabled(ctx, 12, false, netgearswitch.Write{})))
	fmt.Println(explain(sw.SetPortEnabled(ctx, 49, false, netgearswitch.Write{})))
	own := netgearswitch.SNMPCommunityRef{Name: netgearswitch.NewSNMPCommunityName("public")}
	_, err := sw.ChangeSNMPCommunity(ctx, own, netgearswitch.SNMPCommunitySettings{AllowFrom: "192.0.2.0/24"}, netgearswitch.Write{Force: true})
	fmt.Println(explain(err))
	_, err = sw.SetService(ctx, "ftp", true, netgearswitch.Write{})
	fmt.Println(explain(err))
	_, err = sw.NSDPDevice(ctx)
	fmt.Println(explain(err))
	// Output:
	// done, and read back
	// refused, nothing sent; Force allows it
	// refused, nothing sent; it could lock you out, and the text says whether Force helps
	// wrong argument or setting, nothing sent
	// not possible on this model over this backend
}
