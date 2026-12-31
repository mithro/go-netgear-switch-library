package model

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/hidden"
)

// SSHKeyType names a type of host key that a switch can have.
type SSHKeyType string

// The types of host key. NETGEAR's manuals for the M4300 and GSM7252PS have no others.
const (
	SSHKeyRSA SSHKeyType = "rsa"
	SSHKeyDSA SSHKeyType = "dsa"
)

// Check returns an error wrapping [ErrConfig] if t is neither of the two types.
func (t SSHKeyType) Check() error {
	if t == SSHKeyRSA || t == SSHKeyDSA {
		return nil
	}
	return fmt.Errorf("unknown type of host key %q: it must be rsa or dsa: %w", string(t), ErrConfig)
}

// ParseSSHKeyTypes reads the word with which a switch names its host keys: "RSA",
// "DSA", "Both" or "None". Case does not matter. ok is false for any other word. The
// result is empty, not nil, if there are none.
func ParseSSHKeyTypes(word string) (types []SSHKeyType, ok bool) {
	switch strings.ToLower(strings.TrimSpace(word)) {
	case "both":
		return []SSHKeyType{SSHKeyRSA, SSHKeyDSA}, true
	case "rsa":
		return []SSHKeyType{SSHKeyRSA}, true
	case "dsa":
		return []SSHKeyType{SSHKeyDSA}, true
	case "none":
		return []SSHKeyType{}, true
	}
	return nil, false
}

// SSHHostKeyStatus is what a switch says about its SSH host keys. No switch is known to
// say their size or fingerprint: those are seen only by connecting to it.
type SSHHostKeyStatus struct {
	// SSHEnabled is whether the SSH server is on.
	SSHEnabled bool `json:"ssh_enabled"`
	// Present are the types of which the switch has a key. It is empty if the switch says
	// that there is none, and nil if it shows the line without a word.
	Present []SSHKeyType `json:"present"`
	// Generating are the types of which it is making a key right now, or nil if it does
	// not say, as on the web page and on a line without a word.
	Generating []SSHKeyType `json:"generating"`
}

// SSHHostKeyResult is what generating, deleting or copying a host key did.
type SSHHostKeyResult struct {
	// Before is the state just before.
	Before SSHHostKeyStatus `json:"before"`
	// After is the state read back. If Changed is false it is Before.
	After SSHHostKeyStatus `json:"after"`
	// Changed is false if there was no key to delete, so that nothing was sent.
	Changed bool `json:"changed"`
	// Warnings are sentences for a person: what to do next, and what is not known. It is
	// empty only if nothing was sent.
	Warnings []string `json:"warnings"`
	// SHA256 is the fingerprint of a key that was copied, as "ssh-keygen -l" shows it. It is
	// that of the given copy of the key. It is empty after generating and deleting, since the
	// switch shows no fingerprint.
	SHA256 string `json:"sha256,omitempty"`
}

// SCPHostKey says where a switch fetches its SSH host key, and what key that is.
type SCPHostKey struct {
	// Source is the SCP server as seen from the switch, as "user@host".
	Source string
	// Password is the password of that user.
	Password string
	// File is the absolute path of the private key on the server. By NETGEAR's manual for
	// the M4300 it may have 160 characters, and the name of the file 31.
	File string
	// KeyPEM is a copy of the private key in File. It is only checked and never sent. It must
	// be an RSA key of 2048 to 4096 bits in PEM of the kind PKCS#1, "BEGIN RSA PRIVATE KEY",
	// without a passphrase.
	KeyPEM string
	// PublicKey is the public key that belongs to File, as "ssh-keygen -y" shows it. Give it
	// in place of KeyPEM if the private key is not at hand. The form of the file is then not
	// checked.
	PublicKey string
}

// String hides the password and the private key from fmt, which does not call it for a
// value in an unexported field of another struct.
func (k SCPHostKey) String() string { return fmt.Sprintf("%+v", k.shown()) }

// GoString hides the password and the private key from fmt.
func (k SCPHostKey) GoString() string { return fmt.Sprintf("%#v", k.shown()) }

var passwordInSource = regexp.MustCompile(`:.*@`)

func (k SCPHostKey) shown() any {
	type plain SCPHostKey
	p := plain(k)
	p.Source = passwordInSource.ReplaceAllString(p.Source, ":***@")
	p.Password, p.KeyPEM = hidden.Text(p.Password), hidden.Text(p.KeyPEM)
	if strings.Contains(p.PublicKey, "PRIVATE KEY") { // given by mistake
		p.PublicKey = hidden.Text(p.PublicKey)
	}
	return p
}
