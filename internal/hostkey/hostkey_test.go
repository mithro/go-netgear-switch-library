package hostkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/mithro/go-netgear-switch-library/model"
)

func text(kind string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func TestCheck(t *testing.T) {
	newKey := func(bits int) *rsa.PrivateKey { return must[*rsa.PrivateKey](t)(rsa.GenerateKey(rand.Reader, bits)) }
	key, curve := newKey(2048), must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	line := func(k any) string {
		return string(ssh.MarshalAuthorizedKey(must[ssh.PublicKey](t)(ssh.NewPublicKey(k))))
	}
	good, public := text("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)), line(&key.PublicKey)
	want := ssh.FingerprintSHA256(must[ssh.PublicKey](t)(ssh.NewPublicKey(&key.PublicKey)))

	for _, k := range []model.SCPHostKey{{KeyPEM: good}, {PublicKey: public}} {
		if got, checked, err := Check(k); err != nil || got != want || checked != (k.KeyPEM != "") {
			t.Errorf("%s, %v, %v", got, checked, err)
		}
	}

	openSSH := must[*pem.Block](t)(ssh.MarshalPrivateKey(key, ""))
	locked := must[*pem.Block](t)(x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key), []byte("x"), x509.PEMCipherAES128)) //nolint:staticcheck // what ssh-keygen -m PEM writes
	pkcs8 := text("PRIVATE KEY", must[[]byte](t)(x509.MarshalPKCS8PrivateKey(key)))
	for says, k := range map[string]model.SCPHostKey{
		"no copy":               {},
		"give one":              {KeyPEM: good, PublicKey: public},
		"no PEM private key":    {KeyPEM: public},
		"OpenSSH's own format":  {KeyPEM: string(pem.EncodeToMemory(openSSH))},
		"PKCS#8":                {KeyPEM: pkcs8},
		"passphrase":            {KeyPEM: string(pem.EncodeToMemory(locked))},
		"has a passphrase":      {KeyPEM: text("ENCRYPTED PRIVATE KEY", []byte("x"))},
		"only RSA keys":         {KeyPEM: text("EC PRIVATE KEY", must[[]byte](t)(x509.MarshalECPrivateKey(curve)))},
		"not an RSA private":    {KeyPEM: text("CERTIFICATE", []byte("x"))},
		"something besides":     {KeyPEM: good + good},
		"has something":         {KeyPEM: "note\n" + good},
		"Windows":               {KeyPEM: strings.ReplaceAll(good, "\n", "\r\n")},
		"damaged":               {KeyPEM: text("RSA PRIVATE KEY", []byte("x"))},
		"it has 1024 bits":      {KeyPEM: text("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(newKey(1024)))},
		"it has 4104 bits":      {PublicKey: line(&newKey(4104).PublicKey)},
		"is a private one":      {PublicKey: good},
		"cannot be read":        {PublicKey: "ssh-rsa what"},
		"more than one line":    {PublicKey: public + public},
		"ecdsa-sha2-nistp256, ": {PublicKey: line(&curve.PublicKey)},
	} {
		_, _, err := Check(k)
		if !errors.Is(err, model.ErrConfig) || !strings.Contains(err.Error(), says) {
			t.Errorf("%v, want %q", err, says)
		}
		if err != nil && strings.Contains(err.Error(), "MII") {
			t.Errorf("the key is in %v", err)
		}
	}
}
