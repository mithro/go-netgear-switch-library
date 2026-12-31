package netgearswitch_test

import (
	"net"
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
