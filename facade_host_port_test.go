package netgearswitch_test

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/internal/startfake"
	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// unusedPort is a TCP and UDP port on address on which nothing listens.
const unusedPort = "1"

// A port in the host is that of SNMP or of the web UI, whichever a call goes over. The other
// backends leave it out, and take the address with or without it.
func TestPortInTheHost(t *testing.T) {
	t.Parallel()
	addresses := []string{"127.0.0.1"}
	if l, err := net.Listen("tcp", "[::1]:0"); err == nil {
		_ = l.Close()
		addresses = append(addresses, "::1")
	} else {
		t.Logf("no IPv6 here: %v", err)
	}
	for _, address := range addresses {
		vsw := startfake.Start(t, "gsm7252ps", virtual.WithHost(address), virtual.WithConsole())
		// at is the ways to write the address without a port, or the one way with it.
		at := func(port string) []string {
			if port != "" {
				return []string{net.JoinHostPort(address, port)}
			}
			if address == "::1" {
				return []string{address, "[::1]"}
			}
			return []string{address}
		}
		for backend, used := range map[model.Backend]int{
			model.BackendSNMP: vsw.SnmpPort, model.BackendHTTP: vsw.HTTPPort,
			model.BackendSSH: 0, model.BackendTelnet: 0, model.BackendConsole: 0,
		} {
			if backend == model.BackendSNMP && address == "::1" {
				continue // the fake's communities are for IPv4 clients only
			}
			hosts := append(at(""), at(unusedPort)...)
			if used != 0 {
				hosts = at(strconv.Itoa(used))
			}
			for _, host := range hosts {
				sw := newSwitchAt(t, "gsm7252ps", host,
					netgearswitch.WithSNMPCommunity("public"), netgearswitch.WithHTTPPassword("password"),
					netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithTelnetPort(vsw.TelnetPort),
					netgearswitch.WithConsole("tcp://"+net.JoinHostPort(address, strconv.Itoa(vsw.ConsolePort)), 0), netgearswitch.WithBackend(backend))
				if ports, err := sw.GetPorts(t.Context()); err != nil || len(ports) == 0 {
					t.Errorf("%s over %s: %d ports, %v", host, backend, len(ports), err)
				}
				if used == 0 {
					if err := sw.SetPVID(t.Context(), 3, 1, netgearswitch.Write{}); err != nil {
						t.Errorf("%s over %s: a write: %v", host, backend, err)
					}
				}
				_ = sw.Close()
			}
		}
	}
}

// The same for NSDP, which has IPv4 only.
func TestPortInTheHostOverNSDP(t *testing.T) {
	vsw := startfake.Start(t, "gs110emx")
	for _, host := range []string{"127.0.0.1", "127.0.0.1:" + unusedPort, "127.0.0.1:" + strconv.Itoa(vsw.HTTPPort)} {
		sw := newSwitchAt(t, "gs110emx", host, netgearswitch.WithHTTPPassword("password"))
		sw.SetNSDPPorts(0, vsw.NsdpPort)
		if device, err := sw.NSDPDevice(t.Context()); err != nil {
			t.Errorf("%s: %+v, %v", host, device, err)
		}
	}
}

// A recording over SSH, and the names of the files that the switch is told to copy.
func TestPortInTheHostElsewhere(t *testing.T) {
	vsw := startfake.Start(t, "gsm7252ps", virtual.WithCLIPassword(recordPassword))
	sw := newSwitchAt(t, "gsm7252ps", "127.0.0.1:"+unusedPort, netgearswitch.WithHTTPPassword(recordPassword),
		netgearswitch.WithSSHPort(vsw.SSHPort), netgearswitch.WithHTTPSPort(vsw.HTTPSPort), netgearswitch.WithBackend(model.BackendSSH))
	if summary, err := sw.Record(t.Context(), filepath.Join(t.TempDir(), "recording"), quickRecording); err != nil {
		t.Errorf("Record: %v\n%s", err, summary)
	}
	source := netgearswitch.SCPCertificate{Source: "user@192.0.2.9", Password: "pw", RemoteDir: "/staging"}
	_ = sw.UploadCertificateSCP(t.Context(), source, true) // only the command counts here
	vsw.State.LockState()
	defer vsw.State.UnlockState()
	if vsw.State.ScpCertDeploy == nil || !strings.Contains(strings.Join(vsw.State.ScpCertDeploy.Commands, "\n"), "/127-0-0-1") || strings.Contains(strings.Join(vsw.State.ScpCertDeploy.Commands, "\n"), ":"+unusedPort) {
		t.Errorf("copied %+v", vsw.State.ScpCertDeploy)
	}
}

// The port in the host is not that of SSH or telnet, and their usual one can be another
// machine behind a port forwarding. So nothing goes there until somebody says the port.
func TestPortInTheHostIsNotForTheCommandLine(t *testing.T) {
	const host = "192.0.2.1:2222"
	ssh, telnet := model.BackendSSH, model.BackendTelnet
	community := netgearswitch.WithSNMPCommunity("public")
	refused := func(what, says string, err error) {
		t.Helper()
		if !errors.Is(err, netgearswitch.ErrConfig) || !strings.Contains(err.Error(), "the port 2222 in the host") || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// newSwitchAt fails the test if a password is asked for.
	for backend, says := range map[model.Backend]string{ssh: "port 22 there, the usual one for SSH", telnet: "port 23 there, the usual one for telnet"} {
		named := newSwitchAt(t, "gsm7252ps", host, community, netgearswitch.WithBackend(backend))
		_, err := named.GetPorts(t.Context())
		refused("a read over the Switch's "+string(backend), says, err)
		_, err = named.PlanRecording(quickRecording)
		refused("a recording over "+string(backend), says, err)

		sw := newSwitchAt(t, "gsm7252ps", host, community)
		_, err = sw.GetPorts(t.Context(), netgearswitch.WithReadBackend(backend))
		refused("a read over "+string(backend), says, err)
		refused("a write over "+string(backend), says, sw.SetPVID(t.Context(), 3, 1, netgearswitch.Write{Backend: &backend}))
		_, err = sw.SaveConfig(t.Context(), netgearswitch.Write{Backend: &backend})
		refused("a save over "+string(backend), says, err)
		_, err = sw.ResolveBackend(backend)
		refused("ResolveBackend "+string(backend), says, err)
	}
	s3300 := newSwitchAt(t, "gsm7228ps", host, community, netgearswitch.WithBackend(telnet))
	_, err := s3300.GetPorts(t.Context())
	refused("an S3300", "port 60000 there", err)

	// These use SSH without a backend that is named.
	sw := newSwitchAt(t, "gsm7252ps", host, community)
	_, err = sw.GetSSHHostKey(t.Context())
	refused("the host key", "SSH", err)
	source := netgearswitch.SCPCertificate{Source: "user@192.0.2.9", Password: "pw", RemoteDir: "/staging"}
	refused("a certificate over SCP", "SSH", sw.UploadCertificateSCP(t.Context(), source, true))
	key := netgearswitch.SCPHostKey{Source: "user@192.0.2.9", File: "/k", PublicKey: publicKey()}
	_, err = sw.UploadSSHHostKeySCP(t.Context(), key, netgearswitch.Write{Backend: &telnet, Force: true})
	refused("an SSH host key over SCP", "telnet", err)
	plan, err := sw.PlanRecording(quickRecording)
	if err != nil {
		t.Fatal(err)
	}
	for _, use := range plan.Interfaces {
		if use.Backend == ssh {
			t.Error("a recording goes over SSH")
		}
	}
	if left := strings.Join(plan.LeftOut, "\n"); !strings.Contains(left, "ssh: the port 2222 in the host") || strings.Contains(strings.Join(plan.Identities, "\n"), "SSH") {
		t.Errorf("left out %q, identities %q", left, plan.Identities)
	}

	// With their own port there is nothing to refuse.
	for host, backend := range map[string]model.Backend{"192.0.2.1:22": ssh, "192.0.2.1:23": telnet, "192.0.2.1:": ssh, "[2001:db8::1]": telnet} {
		if _, err := newSwitchAt(t, "gsm7252ps", host).ResolveBackend(backend); err != nil {
			t.Errorf("%s over %s: %v", host, backend, err)
		}
	}
	// The usual port of one is not that of the other, nor that of another model.
	for _, tc := range []struct {
		model, host string
		backend     model.Backend
	}{{"gsm7252ps", "192.0.2.1:23", ssh}, {"gsm7252ps", "192.0.2.1:22", telnet}, {"gsm7228ps", "192.0.2.1:23", telnet}} {
		if _, err := newSwitchAt(t, tc.model, tc.host).ResolveBackend(tc.backend); !errors.Is(err, netgearswitch.ErrConfig) {
			t.Errorf("%s at %s over %s: %v", tc.model, tc.host, tc.backend, err)
		}
	}
	if _, err := newSwitchAt(t, "gsm7228ps", "192.0.2.1:60000").ResolveBackend(telnet); err != nil {
		t.Errorf("an S3300 with its own port: %v", err)
	}
}

// A recording checks a pinned SSH host key before it sends a password over any backend. If
// the port of SSH is not known it cannot, so it sends nothing.
func TestRecordNeedsThePortOfAPinnedSSHHostKey(t *testing.T) {
	vsw := startForRecording(t, "gsm7252ps")
	snmp, datagrams := snmpRelay(t, vsw.SnmpPort)
	web := net.JoinHostPort(vsw.Host, strconv.Itoa(vsw.HTTPPort))
	before := vsw.Received()
	pinned := netgearswitch.WithSSHHostKey("SHA256:" + strings.Repeat("A", 43))
	for name, tc := range map[string]struct {
		host    string
		options []netgearswitch.SwitchOption
	}{
		"no backend named": {snmp, nil},
		"http":             {web, []netgearswitch.SwitchOption{netgearswitch.WithBackend(model.BackendHTTP)}},
		"snmp":             {snmp, []netgearswitch.SwitchOption{netgearswitch.WithBackend(model.BackendSNMP)}},
		"telnet":           {web, []netgearswitch.SwitchOption{netgearswitch.WithBackend(model.BackendTelnet)}},
	} {
		sw := newSwitchAt(t, "gsm7252ps", tc.host, append(tc.options, pinned,
			netgearswitch.WithTelnetPort(vsw.TelnetPort), netgearswitch.WithSNMPCommunity(recordCommunity))...)
		_, planErr := sw.PlanRecording(quickRecording)
		directory := filepath.Join(t.TempDir(), "recording")
		_, err := sw.Record(t.Context(), directory, quickRecording)
		for _, err := range []error{planErr, err} {
			if !errors.Is(err, netgearswitch.ErrConfig) || !strings.Contains(err.Error(), "an SSH host key is pinned") || !strings.Contains(err.Error(), "--ssh-port") {
				t.Errorf("%s: %v", name, err)
			}
		}
		if _, err := os.Stat(directory); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a directory was made: %v", name, err)
		}
	}
	if after := vsw.Received(); after != before || len(datagrams()) != 0 {
		t.Errorf("the switch got %+v and SNMP %v, before %+v", after, datagrams(), before)
	}

	// A console is not reached over the network, and the key says nothing about it.
	console := newSwitchAt(t, "gsm7252ps", net.JoinHostPort(vsw.Host, unusedPort), pinned, netgearswitch.WithBackend(model.BackendConsole),
		netgearswitch.WithConsole("tcp://192.0.2.7:4001", 0))
	if plan, err := console.PlanRecording(quickRecording); err != nil || len(plan.Identities) != 0 {
		t.Errorf("over the console: %q, %v", plan.Identities, err)
	}
}

// A port that is none is the same error whatever the backend.
func TestPortThatIsNone(t *testing.T) {
	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"192.0.2.1:99999", "192.0.2.1:snmp", "192.0.2.1:0", "[2001:db8::1]:x"} {
		texts := map[string]bool{}
		for _, backend := range m.Backends {
			_, err := netgearswitch.New(m, host, netgearswitch.WithBackend(backend))
			if !errors.Is(err, netgearswitch.ErrConfig) {
				t.Fatalf("%s over %s: %v", host, backend, err)
			}
			texts[err.Error()] = true
		}
		if len(texts) != 1 {
			t.Errorf("%s: %v", host, texts)
		}
	}
	for _, opt := range []netgearswitch.SwitchOption{netgearswitch.WithSSHPort(-1), netgearswitch.WithTelnetPort(65536)} {
		if _, err := netgearswitch.New(m, "192.0.2.1", opt); !errors.Is(err, netgearswitch.ErrConfig) {
			t.Errorf("a port for the command line that is none: %v", err)
		}
	}
}

func TestNSDPOverIPv6(t *testing.T) {
	sw := newSwitchAt(t, "gs110emx", "[::1]", netgearswitch.WithBackend(model.BackendNSDP))
	if _, err := sw.GetPorts(t.Context()); err == nil || !strings.Contains(err.Error(), "::1 is an IPv6 address, and NSDP works over IPv4 only") {
		t.Errorf("%v", err)
	}
}

func TestPortsInTheInventory(t *testing.T) {
	load := func(model, lines string) (netgearswitch.SwitchConfig, error) {
		path := filepath.Join(t.TempDir(), "switches.toml")
		if err := os.WriteFile(path, []byte("[switches.a]\nhost = \"192.0.2.1:8161\"\nmodel = \""+model+"\"\n"+lines), 0o600); err != nil {
			t.Fatal(err)
		}
		inventory, err := netgearswitch.LoadInventory(path)
		return inventory["a"], err
	}
	cfg, err := load("gsm7252ps", "ssh.port = 2222\ntelnet.port = 2323\n")
	if err != nil || cfg.SSHPort != 2222 || cfg.TelnetPort != 2323 {
		t.Fatalf("%+v, %v", cfg, err)
	}
	sw, err := netgearswitch.FromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, backend := range []model.Backend{model.BackendSSH, model.BackendTelnet} {
		if _, err := sw.ResolveBackend(backend); err != nil {
			t.Error(err)
		}
	}
	for _, lines := range []string{"ssh.port = 0", "ssh.port = 65536", "ssh.port = \"22\"", "telnet.port = true", "telnet.prot = 23", "telnet = 23", "ssh.prot = 22"} {
		if _, err := load("gsm7252ps", lines); !errors.Is(err, netgearswitch.ErrConfig) {
			t.Errorf("%s: %v", lines, err)
		}
	}
	if _, err := load("gsm7228ps", "ssh.port = 22"); !errors.Is(err, netgearswitch.ErrConfig) {
		t.Errorf("SSH on an S3300: %v", err)
	}
}
