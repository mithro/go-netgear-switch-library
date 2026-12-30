package pin

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestForms(t *testing.T) {
	sum := sha256.Sum256([]byte("raw"))
	b64 := base64.RawStdEncoding.EncodeToString(sum[:])
	plain := hex.EncodeToString(sum[:])
	colons := ShowCertificate(sum)
	const empty, md5, sha1, notCert, notKey, form = "is empty", "an MD5 fingerprint", "a SHA-1 fingerprint", "looks like that of an SSH host key", "looks like that of a certificate", "want "
	last := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", b64[42])
	unusedBits := b64[:42] + string("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[last|1])
	for _, tt := range []struct{ text, key, cert string }{ // what the error says, "" if it is accepted
		{"SHA256:" + b64, "", notCert},
		{"sha256:" + b64 + "=", "", notCert},
		{b64, "", notCert},
		{colons, notKey, ""},
		{strings.ToLower(colons), notKey, ""},
		{plain, notKey, ""},
		{strings.ToUpper(plain), notKey, ""},
		{"", empty, empty},
		{"SHA256:", form, form},
		{"SHA256:" + b64[:42], form, form},
		{"SHA256:" + b64 + "A", form, form},
		{"SHA256:" + b64 + "==", form, form},
		{"SHA256:" + unusedBits, form, form},
		{"SHA256:" + b64[:20] + "\n" + b64[20:], form, form},
		{" SHA256:" + b64 + "\n", "", notCert},
		{"\t" + colons + " ", notKey, ""},
		{"sha256 Fingerprint=" + colons, "whole line from openssl", "whole line from openssl"},
		{"SHA256:" + plain, "before hexadecimal digits", "before hexadecimal digits"},
		{"sha256:" + colons, "before hexadecimal digits", "before hexadecimal digits"},
		{"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "whole PEM file", "whole PEM file"},
		{"3072 SHA256:" + b64 + " me@host (RSA)", "whole line from ssh-keygen", "whole line from ssh-keygen"},
		{"ssh-rsa AAAAB3NzaC1yc2E= me@host", "the public key itself", "the public key itself"},
		{plain[:62], form, form},
		{plain + "00", form, form},
		{colons[:2] + colons[3:], form, form},
		{"MD5:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff", md5, md5},
		{"00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff", md5, md5},
		{strings.Repeat("0", 32), md5, md5},
		{strings.Repeat("0", 40), sha1, sha1},
		{strings.Repeat("00:", 19) + "00", sha1, sha1},
	} {
		for kind, side := range map[string]struct {
			read func([]string) (*List, error)
			says string
		}{"host key": {HostKeys, tt.key}, "certificate": {Certificates, tt.cert}} {
			list, err := side.read([]string{tt.text})
			switch {
			case side.says == "" && (err != nil || !list.Fits([]byte("raw")) || list.Fits([]byte("other"))):
				t.Errorf("%s %q: %v", kind, tt.text, err)
			case side.says != "" && (!errors.Is(err, model.ErrConfig) || !strings.Contains(err.Error(), side.says)):
				t.Errorf("%s %q: %v, want %q", kind, tt.text, err, side.says)
			}
		}
	}

	// One bit more or less is another fingerprint, wherever it is.
	for i := range sum {
		near := sum
		near[i] ^= 1
		keys, err1 := HostKeys([]string{showHostKey(near)})
		certificates, err2 := Certificates([]string{ShowCertificate(near)})
		if err1 != nil || err2 != nil || keys.Fits([]byte("raw")) || certificates.Fits([]byte("raw")) {
			t.Errorf("byte %d changed: accepted, or %v, %v", i, err1, err2)
		}
	}
	const secret = "-----BEGIN PRIVATE KEY-----\ndo-not-show\n-----END PRIVATE KEY-----\n" //nolint:gosec // none
	if _, err := HostKeys([]string{secret}); err == nil || strings.Contains(err.Error(), "do-not-show") {
		t.Errorf("a private key: %v", err)
	}

	for _, none := range [][]string{nil, {}} {
		if _, err := HostKeys(none); !errors.Is(err, model.ErrConfig) {
			t.Errorf("an empty list: %v", err)
		}
	}
	list, err := HostKeys([]string{"SHA256:" + strings.Repeat("A", 43), b64})
	if err != nil || !list.Fits([]byte("raw")) || list.String() != "SHA256:"+strings.Repeat("A", 43)+" or SHA256:"+b64 {
		t.Errorf("a list of two: %v, %v", list, err)
	}
	if _, err := HostKeys([]string{b64, ""}); !errors.Is(err, model.ErrConfig) {
		t.Errorf("one bad of two: %v", err)
	}
}

func TestMismatchIsAnErrorOfItsOwn(t *testing.T) {
	list, err := HostKeys([]string{"SHA256:" + strings.Repeat("A", 43)})
	if err != nil {
		t.Fatal(err)
	}
	err = list.Mismatch("the server", "host key", []byte("raw"), "nothing was sent")
	sum := sha256.Sum256([]byte("raw"))
	for _, want := range []string{"does not have the pinned identity", base64.RawStdEncoding.EncodeToString(sum[:]), strings.Repeat("A", 43), "nothing was sent"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q in it", err, want)
		}
	}
	if !errors.Is(err, model.ErrIdentityMismatch) || errors.Is(err, model.ErrHTTP) || errors.Is(err, model.ErrCredential) || errors.Is(err, model.ErrCouldNotRead) {
		t.Errorf("%v is of the wrong kind", err)
	}
}
