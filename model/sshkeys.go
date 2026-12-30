package model

import (
	"fmt"
	"strings"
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

// SSHHostKeyResult is what generating or deleting a host key did.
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
}
