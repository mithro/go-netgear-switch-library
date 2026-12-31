// Package hostkey checks an SSH host key before a switch fetches it from an SCP server.
package hostkey

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The sizes of RSA keys that are taken. The lower one is a rule of this library. A user
// reports that an M4100, a relative of the supported switches, took 4096 bits; nobody is
// known to have tried more.
const (
	minBits = 2048
	maxBits = 4096
)

// Check reads the key that k describes and returns its SHA-256 fingerprint, as
// "ssh-keygen -l" shows it. fileChecked is whether the form of the file was checked too,
// which takes the private key. Every error wraps [model.ErrConfig], and none shows any of
// the key.
func Check(k model.SCPHostKey) (sha256 string, fileChecked bool, err error) {
	var key ssh.PublicKey
	switch {
	case k.KeyPEM != "" && k.PublicKey != "":
		err = errors.New("both the private and the public key are given; give one")
	case k.KeyPEM != "":
		key, err = private(k.KeyPEM)
	case strings.TrimSpace(k.PublicKey) != "":
		key, err = public(k.PublicKey)
	default:
		err = errors.New("there is no copy of it to check")
	}
	if err != nil {
		return "", false, fmt.Errorf("the host key was not copied, because %w: %w", err, model.ErrConfig)
	}
	return ssh.FingerprintSHA256(key), k.KeyPEM != "", nil
}

const passphrase = "it has a passphrase, which nobody could give to the switch"

func private(text string) (ssh.PublicKey, error) {
	block, rest := pem.Decode([]byte(text))
	if block == nil {
		return nil, errors.New("there is no PEM private key in the file")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
	case "OPENSSH PRIVATE KEY":
		return nil, errors.New(`it is in OpenSSH's own format, and NETGEAR's manual wants PEM; on a copy of the file, "ssh-keygen -p -m PEM -N '' -f FILE" converts it`)
	case "PRIVATE KEY":
		return nil, errors.New(`it is PEM of the kind PKCS#8 ("BEGIN PRIVATE KEY"), and only PKCS#1 ("BEGIN RSA PRIVATE KEY") is copied: that the switch wants it is inferred from the guide of a related switch; for an RSA key, "openssl rsa -traditional -in FILE -out NEWFILE" converts it`)
	case "ENCRYPTED PRIVATE KEY":
		return nil, errors.New(passphrase)
	case "EC PRIVATE KEY", "DSA PRIVATE KEY":
		return nil, fmt.Errorf("it is of the kind %q, and only RSA keys are copied", block.Type)
	default:
		return nil, errors.New("the PEM in the file is not an RSA private key")
	}
	if len(block.Headers) > 0 { // Proc-Type and DEK-Info
		return nil, errors.New(passphrase)
	}
	if !strings.HasPrefix(text, "-----BEGIN ") || len(strings.TrimSpace(string(rest))) > 0 {
		return nil, errors.New("the file has something besides the key, and nobody knows what the switch makes of that")
	}
	if strings.Contains(text, "\r") {
		return nil, errors.New("the file has the line ends of Windows (CR LF), and nobody knows whether the switch takes them")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("it is damaged: it cannot be read as an RSA key")
	}
	return checked(&key.PublicKey)
}

func public(text string) (ssh.PublicKey, error) {
	if strings.Contains(text, "PRIVATE KEY") {
		return nil, errors.New(`what is given as the public key is a private one; "ssh-keygen -y -f FILE" shows the public key`)
	}
	key, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil {
		return nil, errors.New(`the public key cannot be read; it is one line that starts with "ssh-rsa AAAA"`)
	}
	if strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("there is more than one line where the public key belongs")
	}
	if held, ok := key.(ssh.CryptoPublicKey); ok {
		if key, ok := held.CryptoPublicKey().(*rsa.PublicKey); ok {
			return checked(key)
		}
	}
	return nil, fmt.Errorf("it is of the type %s, and only RSA keys are copied", key.Type())
}

func checked(key *rsa.PublicKey) (ssh.PublicKey, error) {
	if bits := key.N.BitLen(); bits < minBits || bits > maxBits {
		return nil, fmt.Errorf("it has %d bits, and this library copies only keys of %d to %d bits", bits, minBits, maxBits)
	}
	return ssh.NewPublicKey(key)
}
