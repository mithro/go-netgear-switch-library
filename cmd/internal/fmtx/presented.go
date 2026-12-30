package fmtx

import (
	"fmt"
	"strings"
	"time"

	"github.com/mithro/go-netgear-switch-library/model"
)

// CertificateText returns c as text for people: the fields, then the warnings.
func CertificateText(c model.PresentedCertificate) string {
	names, proven, issuer := strings.Join(c.Names, ", "), "yes", c.Issuer
	if names == "" {
		names = "-"
	}
	if !c.KeyProven {
		proven = "no"
	}
	if c.SelfSigned {
		issuer += " (self-signed)"
	}
	lines := []string{
		"address:     " + c.Address + " (" + c.TLSVersion + ")",
		"subject:     " + c.Subject,
		"issuer:      " + issuer,
		"names:       " + names,
		"valid:       " + c.NotBefore.Format(time.RFC3339) + " to " + c.NotAfter.Format(time.RFC3339),
		fmt.Sprintf("key:         %s, %d bits", c.KeyType, c.KeyBits),
		"signature:   " + c.SignatureAlgorithm,
		"sha256:      " + c.SHA256,
		"key proven:  " + proven,
	}
	for _, further := range c.ChainSHA256 {
		lines = append(lines, "sent also:   "+further)
	}
	return withWarnings(lines, c.Warnings)
}

// HostKeyText returns k as text for people: the fields, then the warnings.
func HostKeyText(k model.PresentedHostKey) string {
	return withWarnings([]string{
		"address:  " + k.Address,
		fmt.Sprintf("key:      %s, %d bits", k.Type, k.Bits),
		"sha256:   " + k.SHA256,
		"public:   " + k.PublicKey,
	}, k.Warnings)
}

func withWarnings(lines, warnings []string) string {
	for _, w := range warnings {
		lines = append(lines, "warning: "+w)
	}
	return strings.Join(lines, "\n")
}
