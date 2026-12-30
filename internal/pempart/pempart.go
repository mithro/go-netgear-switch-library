// Package pempart takes a PEM file with a certificate and its private key apart.
package pempart

import (
	"encoding/pem"
	"errors"
	"strings"
)

// IsPrivateKey reports whether kind is the type of a PEM block with a private key.
func IsPrivateKey(kind string) bool {
	return kind == "PRIVATE KEY" || strings.HasSuffix(kind, " PRIVATE KEY")
}

// WithoutKey returns certPEM without the private keys in it. It is an error if something
// that looks like one is left, because its PEM block is damaged and cannot be found: the
// key would be sent as part of the certificate.
func WithoutKey(certPEM string) (string, error) {
	text := only(certPEM, func(kind string) bool { return !IsPrivateKey(kind) })
	if strings.Contains(text, "PRIVATE KEY") {
		return "", errors.New(`the certificate's file has a line with "PRIVATE KEY" that does not belong to a complete PEM block, so a key in it could be sent as part of the certificate; repair or remove it`)
	}
	return text, nil
}

// WithoutCertificates returns keyPEM without the certificates in it.
func WithoutCertificates(keyPEM string) string {
	return only(keyPEM, func(kind string) bool { return kind != "CERTIFICATE" })
}

// MissingCertificates counts the certificates in keyPEM that certPEM does not have.
func MissingCertificates(certPEM, keyPEM string) int {
	has := map[string]bool{}
	for _, block := range blocks(certPEM) {
		has[string(block.Bytes)] = true
	}
	missing := 0
	for _, block := range blocks(keyPEM) {
		if block.Type == "CERTIFICATE" && !has[string(block.Bytes)] {
			missing++
		}
	}
	return missing
}

func blocks(text string) (all []*pem.Block) {
	for rest := []byte(text); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return all
		}
		all = append(all, block)
	}
}

// only returns the PEM blocks of text whose type keep accepts, or text as it is if that
// is all of them.
func only(text string, keep func(kind string) bool) string {
	var kept strings.Builder
	all := true
	for _, block := range blocks(text) {
		if keep(block.Type) {
			kept.Write(pem.EncodeToMemory(block))
		} else {
			all = false
		}
	}
	if all {
		return text
	}
	return kept.String()
}
