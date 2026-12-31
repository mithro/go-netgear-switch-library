package virtual

import (
	"bufio"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/fastpath"
)

// The fake itself refuses a copy of a host key while SSH is on.
func TestCopyOfAHostKeyNeedsSSHOff(t *testing.T) {
	vsw, err := NewVirtualSwitch("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	state := vsw.State
	face, _ := newTestCliFace(t, "m4300-24x", state)
	const source = "scp://a@192.0.2.5/k"
	state.ScpFiles = map[string]string{source: "no key"}
	for _, on := range []bool{true, false} {
		state.Services["ssh"] = ServiceSim{Enabled: on, Present: "None"}
		_, err := face.RunSCPCopy(t.Context(), "copy "+source+" "+hostKeyDest, "p")
		if want := map[bool]string{true: cliSSHMustBeOff, false: cliKeyNotValid}[on]; !errors.Is(err, fastpath.ErrCliCommandRejected) || !strings.Contains(err.Error(), want) {
			t.Errorf("SSH on %v: %v, want %q", on, err, want)
		}
	}
}

// A copied host key is gone after a restart if it was not saved, and the one before is back.
// A copy that is under way when the switch restarts ends with it.
func TestARestartAndACopiedHostKey(t *testing.T) {
	older, newer := newTestRSAKey(t), newTestRSAKey(t)
	const source = "scp://a@192.0.2.5/k"
	command := "copy " + source + " " + hostKeyDest
	start := func() (*State, *CliFace) {
		st := SeedM4300_24X()
		st.Restart.Restarts = true
		st.Services["ssh"] = ServiceSim{Present: "RSA"}
		st.sshHostKey = older
		st.ScpFiles = map[string]string{source: string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(newer)}))}
		st.saveNow()
		face := NewCliFace(st, fastpath.CLISpecs["m4300-24x"])
		face.boot = st.bootNow()
		return st, face
	}
	for saves, want := range map[bool]crypto.Signer{true: newer, false: older} {
		st, face := start()
		if _, err := face.RunSCPCopy(t.Context(), command, "p"); err != nil || st.sshHostKey == crypto.Signer(older) || !st.Unsaved() {
			t.Fatalf("copied: %v, unsaved %v", err, st.Unsaved())
		}
		if saves {
			st.saveNow()
		}
		for range 2 {
			st.reboot()()
			if !sameKey(st.sshHostKey, want) || st.Unsaved() {
				t.Errorf("saved %v: another key, or unsaved %v", saves, st.Unsaved())
			}
		}
	}

	st, face := start()
	write := func(text string) bool {
		if strings.Contains(text, "Are you sure you want to start?") {
			st.reboot()()
		}
		return true
	}
	in := &cliInput{r: bufio.NewReader(strings.NewReader("yes\rp\ry"))}
	if _, err := cliConverse(t.Context(), write, in, face, command); !errors.Is(err, errSessionEnded) || st.Reboots != 1 || !sameKey(st.sshHostKey, older) {
		t.Errorf("under way: %v, %d reboots", err, st.Reboots)
	}
}

// Generating or deleting an RSA key replaces a copied one, a DSA key does not.
func TestAGeneratedKeyReplacesACopiedOne(t *testing.T) {
	for command, stays := range map[string]bool{
		"crypto key generate rsa": false, "no crypto key generate rsa": false, "crypto key generate dsa": true, "no crypto key generate dsa": true,
	} {
		st := SeedM4300_24X()
		st.Services["ssh"] = ServiceSim{Present: "Both"}
		st.sshHostKey = newTestRSAKey(t)
		face := NewCliFace(st, fastpath.CLISpecs["m4300-24x"])
		face.run("configure")
		if out := face.run(command); out != "" || (st.sshHostKey != nil) != stays {
			t.Errorf("%s: %q, the copied key stays: %v", command, out, st.sshHostKey != nil)
		}
	}
}

func sameKey(got, want crypto.Signer) bool {
	return got != nil && want.Public().(*rsa.PublicKey).Equal(got.Public())
}

func newTestRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}
