package virtual

import (
	"context"
	"fmt"
	"net"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/snmp"
)

func TestStartTwiceKeepsTheFirst(t *testing.T) {
	for _, key := range []string{"gsm7252ps", "gs110emx"} {
		vsw, err := NewVirtualSwitch(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := vsw.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = vsw.Stop() })
		ports := func() [5]int {
			return [5]int{vsw.SnmpPort, vsw.NsdpPort, vsw.HTTPPort, vsw.SSHPort, vsw.TelnetPort}
		}
		before := ports()
		if err := vsw.Start(); err == nil {
			t.Errorf("%s: a second Start succeeded", key)
		}
		if after := ports(); after != before || vsw.HTTPPort == 0 {
			t.Errorf("%s: ports %v became %v", key, before, after)
		}
		if err := vsw.Stop(); err != nil {
			t.Fatal(err)
		}
		if err := vsw.Start(); err != nil {
			t.Errorf("%s: Start after Stop: %v", key, err)
		}
	}
}

// A host name must not make the UDP faces listen on every interface.
func TestHostNameListensOnThatHostOnly(t *testing.T) {
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	snmpFace := NewSnmpFace(NewMibView(BuildState(m.Key)), "public", "localhost")
	nsdpFace := NewNsdpFace(BuildState("gs110emx"), "localhost")
	for name, face := range map[string]interface {
		Start() (int, error)
		Stop() error
	}{"snmp": snmpFace, "nsdp": nsdpFace} {
		if _, err := face.Start(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Cleanup(func() { _ = face.Stop() })
	}
	for name, conn := range map[string]*net.UDPConn{"snmp": snmpFace.conn, "nsdp": nsdpFace.conn} {
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); !ok || !addr.IP.IsLoopback() {
			t.Errorf("%s listens on %v", name, conn.LocalAddr())
		}
	}

	bad := NewSnmpFace(NewMibView(BuildState(m.Key)), "public", "no such host")
	if _, err := bad.Start(); err == nil {
		_ = bad.Stop()
		t.Error("a host name that does not resolve was accepted")
	}
}

// "localhost" can be both 127.0.0.1 and ::1. The switch must report the one it
// listens on, or a client may try the other.
func TestHostNameIsReportedAsTheAddressInUse(t *testing.T) {
	vsw, err := NewVirtualSwitch("gsm7252ps", WithHost("localhost"))
	if err != nil {
		t.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vsw.Stop() })
	if ip := net.ParseIP(vsw.Host); ip == nil || !ip.IsLoopback() {
		t.Fatalf("Host = %q, want a loopback address", vsw.Host)
	}
	client := snmp.NewGoSNMPClient(net.JoinHostPort(vsw.Host, fmt.Sprint(vsw.SnmpPort)), "public")
	if _, err := client.Get(context.Background(), []string{"1.3.6.1.2.1.1.1.0"}); err != nil {
		t.Errorf("SNMP to the reported host: %v", err)
	}

	unknown, err := NewVirtualSwitch("gsm7252ps", WithHost("no such host"))
	if err != nil {
		t.Fatal(err)
	}
	if err := unknown.Start(); err == nil {
		_ = unknown.Stop()
		t.Error("a host name that does not resolve was accepted")
	}
}
