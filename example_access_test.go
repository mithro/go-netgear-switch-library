package netgearswitch_test

// These examples change who gets in to a switch, and how. A mistake there can lock you
// out, so each shows what the library checks first.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"math/big"
	"slices"
	"strings"
	"time"

	netgearswitch "github.com/mithro/go-netgear-switch-library"
	"github.com/mithro/go-netgear-switch-library/virtual"
)

// newCLISwitch returns a Switch that uses the command line of vsw, over SSH or telnet. A
// program gets the password from its inventory file or from ResolveSecret.
func newCLISwitch(vsw *virtual.VirtualSwitch, m *netgearswitch.SwitchModel, over netgearswitch.Backend, opts ...netgearswitch.SwitchOption) *netgearswitch.Switch {
	opts = append([]netgearswitch.SwitchOption{
		netgearswitch.WithCLIPassword("password"),
		netgearswitch.WithSSHPort(vsw.SSHPort),
		netgearswitch.WithTelnetPort(vsw.TelnetPort),
		netgearswitch.WithHTTPSPort(vsw.HTTPSPort),
		netgearswitch.WithBackend(over),
	}, opts...)
	sw, err := netgearswitch.New(m, vsw.Host, opts...)
	if err != nil {
		log.Fatal(err)
	}
	return sw
}

// Which services are on.
func ExampleSwitch_GetServices() {
	vsw, m := startVirtual("m4300-24x")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	sw := newCLISwitch(vsw, m, netgearswitch.BackendSSH)
	defer sw.Close() //nolint:errcheck // nothing was changed
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	services, err := sw.GetServices(ctx)
	if err != nil {
		log.Fatal(err)
	}
	for _, s := range services {
		fmt.Println(s.Name, s.Enabled)
	}
	// Output:
	// http true
	// https true
	// telnet true
	// ssh true
}

// Turning telnet off. The service that carries the change is only turned off with Force.
func ExampleSwitch_SetService() {
	vsw, m := startVirtual("m4300-24x")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	sw := newCLISwitch(vsw, m, netgearswitch.BackendSSH)
	defer func() {
		if err := sw.Close(); err != nil { // the switch may still count the login
			log.Print(err)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	result, err := sw.SetService(ctx, netgearswitch.ServiceTelnet, false, netgearswitch.Write{})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("changed:", result.Changed, "telnet is on:", result.After.Enabled)
	fmt.Println("still on:", result.StillOn)
	fmt.Println("read the warnings:", len(result.Warnings) > 0) // such as that it is not saved

	_, err = sw.SetService(ctx, netgearswitch.ServiceSSH, false, netgearswitch.Write{})
	fmt.Println("SSH, over SSH:", errors.Is(err, netgearswitch.ErrLockOut))
	// Output:
	// changed: true telnet is on: false
	// still on: [http https ssh]
	// read the warnings: true
	// SSH, over SSH: true
}

// Who may use SNMP. The names of the communities are passwords and stay hidden.
func ExampleSwitch_GetSNMPAccess() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m)
	defer sw.Close() //nolint:errcheck // SNMP has nothing to close
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	access, err := sw.GetSNMPAccess(ctx)
	if err != nil {
		log.Fatal(err)
	}
	for _, c := range access.Communities {
		fmt.Println(c.Position, c.Name, c.Access, "from", c.AllowFrom)
		if c.Open() {
			fmt.Println("anybody who guesses the name can change the switch")
		}
	}
	// Output:
	// 1 (hidden) read-write from any
	// anybody who guesses the name can change the switch
}

// A community for a monitoring station: read-only, and only from its network. Later it is
// limited to one address, and then removed.
func ExampleSwitch_AddSNMPCommunity() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m)
	defer sw.Close() //nolint:errcheck // SNMP has nothing to close
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	name := netgearswitch.NewSNMPCommunityName(rand.Text()[:16]) // keep it where you keep passwords
	added, err := sw.AddSNMPCommunity(ctx, name, netgearswitch.SNMPCommunitySettings{
		Access:    netgearswitch.SNMPReadOnly,
		AllowFrom: "192.0.2.0/24",
	}, netgearswitch.Write{})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(added.After.Name, added.After.Access, "from", added.After.AllowFrom)

	community := netgearswitch.SNMPCommunityRef{Name: name}
	changed, err := sw.ChangeSNMPCommunity(ctx, community, netgearswitch.SNMPCommunitySettings{AllowFrom: "192.0.2.7"}, netgearswitch.Write{})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("from", changed.Before.AllowFrom, "to", changed.After.AllowFrom)

	removed, err := sw.RemoveSNMPCommunity(ctx, community, netgearswitch.Write{})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("removed:", removed.Changed && removed.After == nil)
	// Output:
	// (hidden) read-only from 192.0.2.0/24
	// from 192.0.2.0/24 to 192.0.2.7
	// removed: true
}

// The community that this program itself uses is only removed with Force.
func ExampleSwitch_RemoveSNMPCommunity() {
	vsw, m := startVirtual("m4300-24x")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	sw := newSNMPSwitch(vsw, m)
	defer sw.Close() //nolint:errcheck // SNMP has nothing to close
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	access, err := sw.GetSNMPAccess(ctx)
	if err != nil {
		log.Fatal(err)
	}
	first := netgearswitch.SNMPCommunityRef{Position: &access.Communities[0].Position}
	_, err = sw.RemoveSNMPCommunity(ctx, first, netgearswitch.Write{})
	fmt.Println("refused:", errors.Is(err, netgearswitch.ErrLockOut))
	// Output:
	// refused: true
}

// Replacing the SSH host key, over telnet because SSH must be off meanwhile. Telnet sends
// the password in clear text, so do this on a network that you trust.
func ExampleSwitch_GenerateSSHHostKey() {
	vsw, m := startVirtual("m4300-24x")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	sw := newCLISwitch(vsw, m, netgearswitch.BackendTelnet)
	defer sw.Close() //nolint:errcheck // nothing to do about it
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	if _, err := sw.SetService(ctx, netgearswitch.ServiceSSH, false, netgearswitch.Write{}); err != nil {
		log.Fatal(err)
	}
	_, err := sw.DeleteSSHHostKey(ctx, netgearswitch.SSHKeyRSA, netgearswitch.Write{})
	fmt.Println("deleting needs Force:", errors.Is(err, netgearswitch.ErrLockOut))
	deleted, err := sw.DeleteSSHHostKey(ctx, netgearswitch.SSHKeyRSA, netgearswitch.Write{Force: true})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("RSA key left:", slices.Contains(deleted.After.Present, netgearswitch.SSHKeyRSA))
	made, err := sw.GenerateSSHHostKey(ctx, netgearswitch.SSHKeyRSA, netgearswitch.Write{})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("RSA key made:", slices.Contains(made.After.Present, netgearswitch.SSHKeyRSA))
	if _, err := sw.SetService(ctx, netgearswitch.ServiceSSH, true, netgearswitch.Write{}); err != nil {
		log.Fatal(err)
	}
	// Read the new fingerprint with GetSSHHostKey now, for WithSSHHostKey.

	// Output:
	// deleting needs Force: true
	// RSA key left: false
	// RSA key made: true
}

// Which types of host key the switch has. GetSSHHostKey gives the fingerprint.
func ExampleSwitch_GetSSHHostKeyStatus() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	sw := newCLISwitch(vsw, m, netgearswitch.BackendSSH)
	defer sw.Close() //nolint:errcheck // nothing was changed
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	status, err := sw.GetSSHHostKeyStatus(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("SSH is on:", status.SSHEnabled, "keys:", status.Present)

	key, err := sw.GetSSHHostKey(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("the one it offers:", key.Type, strings.HasPrefix(key.SHA256, "SHA256:"))
	// Output:
	// SSH is on: true keys: [rsa dsa]
	// the one it offers: ssh-rsa true
}

// The certificate that the switch presents, read without a login.
func ExampleSwitch_GetHTTPSCertificate() {
	vsw, m := startVirtual("m4300-24x")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	sw, err := netgearswitch.New(m, vsw.Host, netgearswitch.WithHTTPSPort(vsw.HTTPSPort))
	if err != nil {
		log.Fatal(err)
	}
	defer sw.Close() //nolint:errcheck // it has not logged in
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	c, err := sw.GetHTTPSCertificate(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("self-signed:", c.SelfSigned, "key:", c.KeyType)
	fmt.Println("expires within 30 days:", time.Until(c.NotAfter) < 30*24*time.Hour)
	// Output:
	// self-signed: true key: RSA
	// expires within 30 days: false
}

// The web UI over HTTPS, accepting only the switch's own certificate. In an inventory
// file these are https.use and https.certificate_sha256.
func ExampleWithHTTPS() {
	vsw, m := startVirtual("gsm7252ps")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	// Once, over a network that you trust:
	first, err := netgearswitch.New(m, vsw.Host, netgearswitch.WithHTTPSPort(vsw.HTTPSPort))
	if err != nil {
		log.Fatal(err)
	}
	defer first.Close() //nolint:errcheck // it has not logged in
	certificate, err := first.GetHTTPSCertificate(ctx)
	if err != nil {
		log.Fatal(err)
	}

	// From then on:
	sw, err := netgearswitch.New(m, vsw.Host,
		netgearswitch.WithHTTPS(true),
		netgearswitch.WithHTTPSPort(vsw.HTTPSPort),
		netgearswitch.WithHTTPSCertificate(certificate.SHA256),
		netgearswitch.WithHTTPPassword("password"),
		netgearswitch.WithBackend(netgearswitch.BackendHTTP))
	if err != nil {
		log.Fatal(err)
	}
	defer sw.Close() //nolint:errcheck // nothing was changed
	ports, err := sw.GetPorts(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(ports), "ports, read over HTTPS")
	// Output:
	// 52 ports, read over HTTPS
}

// serverPEM makes a certificate for host with its key. Yours comes from your own CA.
func serverPEM(host string) (certPEM, keyPEM string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		log.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		log.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

// The switch fetches its new certificate from an SCP server. The file there is named after
// the switch's address, here 127-0-0-1-server.pem, and has the certificate and its key.
func ExampleSwitch_UploadCertificateSCP() {
	vsw, m := startVirtual("m4300-24x")
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	certPEM, keyPEM := serverPEM("switch.example.com")
	vsw.State.LockState()
	vsw.State.ScpFiles = map[string]string{"scp://deploy@192.0.2.5/staging/127-0-0-1-server.pem": certPEM + keyPEM}
	vsw.State.UnlockState()

	sw := newCLISwitch(vsw, m, netgearswitch.BackendSSH)
	defer sw.Close() //nolint:errcheck // nothing to do about it
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	password := "example" // the SCP server's; get it with ResolveSecret
	err := sw.UploadCertificateSCP(ctx, netgearswitch.SCPCertificate{
		Source:    "deploy@192.0.2.5",
		Password:  password,
		RemoteDir: "/staging",
		CertPEM:   certPEM, // lets the library check that the switch presents this one
	}, true) // force: it turns HTTPS off for the copy, and saves the whole configuration
	if err != nil {
		log.Fatal(err)
	}
	now, err := sw.GetHTTPSCertificate(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(now.Names)
	// Output:
	// [switch.example.com]
}

// The serial console, for a switch without a network. A device such as /dev/ttyUSB0 works
// like the console server here.
func ExampleWithConsole() {
	vsw, err := virtual.NewVirtualSwitch("gsm7252ps", virtual.WithConsole())
	if err != nil {
		log.Fatal(err)
	}
	if err := vsw.Start(); err != nil {
		log.Fatal(err)
	}
	defer vsw.Stop() //nolint:errcheck // nothing to do about it
	m, err := netgearswitch.GetModel("gsm7252ps")
	if err != nil {
		log.Fatal(err)
	}
	sw, err := netgearswitch.New(m, "192.0.2.10",
		netgearswitch.WithConsole(fmt.Sprintf("tcp://127.0.0.1:%d", vsw.ConsolePort), 0), // 0 is the usual speed
		netgearswitch.WithCLIPassword("password"),
		netgearswitch.WithBackend(netgearswitch.BackendConsole))
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), exampleTimeout)
	defer cancel()

	ports, err := sw.GetPorts(ctx)
	if err != nil {
		log.Print(err) // and close it all the same
	}
	fmt.Println(len(ports), "ports")

	// Close logs out. If that fails, whoever plugs in next is logged in.
	fmt.Println("closed:", sw.Close())
	fmt.Printf("still logged in: %q\n", sw.LogoutWarning())
	// Output:
	// 52 ports
	// closed: <nil>
	// still logged in: ""
}
