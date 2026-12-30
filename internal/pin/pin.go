// Package pin compares what a server presents with the SHA-256 fingerprints that
// the user expects.
package pin

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// List is one or more SHA-256 fingerprints, of which one has to fit.
type List struct {
	sums [][sha256.Size]byte
	show func([sha256.Size]byte) string
}

// HostKeys reads fingerprints of SSH host keys, such as "SHA256:" and 43 characters of
// base64. The prefix and the padding at the end are optional. Every error wraps
// [model.ErrConfig].
func HostKeys(texts []string) (*List, error) {
	return parse("SSH host key", texts, hostKeySum, showHostKey)
}

// Certificates reads fingerprints of certificates: 64 hexadecimal digits, with a colon
// after each byte or without any. Every error wraps [model.ErrConfig].
func Certificates(texts []string) (*List, error) {
	return parse("HTTPS certificate", texts, certificateSum, ShowCertificate)
}

func parse(what string, texts []string, read func(string) ([]byte, error), show func([sha256.Size]byte) string) (*List, error) {
	if len(texts) == 0 {
		return nil, fmt.Errorf("the list of pinned %s fingerprints is empty; leave it out if there is nothing to check: %w", what, model.ErrConfig)
	}
	list := &List{show: show}
	for _, text := range texts {
		text = strings.TrimSpace(text)
		err := wrongForm(text)
		var sum []byte
		if err == nil {
			sum, err = read(text)
		}
		if err != nil {
			if strings.Contains(text, "-----") || len(text) > 200 {
				text = "what is pinned" // it could be a private key
			}
			return nil, fmt.Errorf("%q is not the SHA-256 fingerprint of an %s: %w: %w", text, what, err, model.ErrConfig)
		}
		list.sums = append(list.sums, [sha256.Size]byte(sum))
	}
	return list, nil
}

var (
	hexSum  = regexp.MustCompile(`^(?i:[0-9a-f]{64}|[0-9a-f]{2}(:[0-9a-f]{2}){31})$`)
	md5Sum  = regexp.MustCompile(`^(?i:md5:.*|[0-9a-f]{32}|[0-9a-f]{2}(:[0-9a-f]{2}){15})$`)
	sha1Sum = regexp.MustCompile(`^(?i:sha1:.*|[0-9a-f]{40}|[0-9a-f]{2}(:[0-9a-f]{2}){19})$`)
)

var (
	keygenLine    = regexp.MustCompile(`^\d+ (SHA256|MD5):\S+ `)
	publicKeyLine = regexp.MustCompile(`^(ssh-|ecdsa-|sk-)\S+ AAAA`)
	hexWithPrefix = regexp.MustCompile(`^(?i:sha256:)(?i:[0-9a-f]{64}|[0-9a-f]{2}(:[0-9a-f]{2}){31})$`)
)

var (
	prefixedSum = regexp.MustCompile(`^(?i:sha256(:|//))[A-Za-z0-9+/]{43}=?$`)
	bytesSum    = regexp.MustCompile(`^(?i:(md5:)?[0-9a-f]{2}(:[0-9a-f]{2}){15}|(sha1:)?[0-9a-f]{2}(:[0-9a-f]{2}){19}|[0-9a-f]{2}([: -][0-9a-f]{2}){31})$`)
)

// Looks reports whether text can hardly be anything but the fingerprint of a key or
// certificate, right or not: SHA-256 in the usual forms, or a shorter one in pairs of
// digits with colons (with spaces, 16 pairs can be a list of numbers). The 43 characters
// of an SSH host key alone, without "SHA256:", could be anything.
func Looks(text string) bool {
	text = strings.TrimSpace(text)
	return prefixedSum.MatchString(text) || hexSum.MatchString(text) || hexWithPrefix.MatchString(text) ||
		bytesSum.MatchString(text) || keygenLine.MatchString(text) || strings.Contains(strings.ToLower(text), "fingerprint=")
}

// wrongForm names what people copy in place of a fingerprint.
func wrongForm(text string) error {
	switch {
	case strings.Contains(text, "-----BEGIN"):
		return errors.New("it is a whole PEM file; give the fingerprint of what is in it")
	case strings.Contains(strings.ToLower(text), "fingerprint="):
		return errors.New(`it is a whole line from openssl; give only what is after "Fingerprint="`)
	case keygenLine.MatchString(text):
		return errors.New(`it is a whole line from ssh-keygen; give only the part from "SHA256:" to the next space`)
	case publicKeyLine.MatchString(text):
		return errors.New(`it is the public key itself; "ssh-keygen -l" shows its fingerprint`)
	case hexWithPrefix.MatchString(text):
		return errors.New(`it has "SHA256:" before hexadecimal digits; for a certificate leave "SHA256:" out, and an SSH host key has 43 characters of base64 there`)
	}
	return nil
}

// tooWeak refuses the shorter fingerprints that other programs show.
func tooWeak(text string) error {
	switch {
	case md5Sum.MatchString(text):
		return errors.New("it is an MD5 fingerprint, and another key can be made to fit one; take the SHA-256 one")
	case sha1Sum.MatchString(text):
		return errors.New("it is a SHA-1 fingerprint, which is not accepted; take the SHA-256 one")
	}
	return nil
}

func hostKeySum(text string) ([]byte, error) {
	if text == "" {
		return nil, errors.New("it is empty")
	}
	if err := tooWeak(text); err != nil {
		return nil, err
	}
	if hexSum.MatchString(text) {
		return nil, errors.New(`it looks like that of a certificate; an SSH host key has "SHA256:" and 43 characters`)
	}
	const prefix = "SHA256:"
	if len(text) > len(prefix) && strings.EqualFold(text[:len(prefix)], prefix) {
		text = text[len(prefix):]
	}
	// Strict, since the last character has two bits that no fingerprint uses.
	sum, err := base64.RawStdEncoding.Strict().DecodeString(strings.TrimSuffix(text, "="))
	if err != nil || len(sum) != sha256.Size || strings.ContainsAny(text, "\r\n") {
		return nil, errors.New(`want "SHA256:" and 43 characters, as "gngsw ssh-host-key" and "ssh-keygen -l" show it`)
	}
	return sum, nil
}

func certificateSum(text string) ([]byte, error) {
	if text == "" {
		return nil, errors.New("it is empty")
	}
	if err := tooWeak(text); err != nil {
		return nil, err
	}
	if !hexSum.MatchString(text) {
		if _, err := hostKeySum(text); err == nil {
			return nil, errors.New("it looks like that of an SSH host key; a certificate has 64 hexadecimal digits")
		}
		return nil, errors.New(`want 64 hexadecimal digits, with or without colons, as "gngsw https-certificate" shows them`)
	}
	return hex.DecodeString(strings.ReplaceAll(text, ":", ""))
}

func showHostKey(sum [sha256.Size]byte) string {
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// ShowCertificate writes sum in upper case, with a colon after each byte.
func ShowCertificate(sum [sha256.Size]byte) string {
	return strings.ReplaceAll(fmt.Sprintf("% X", sum), " ", ":")
}

// Fits reports whether raw, a certificate or a host key as sent, is in the list.
func (l *List) Fits(raw []byte) bool {
	sum := sha256.Sum256(raw)
	for _, want := range l.sums {
		if sum == want {
			return true
		}
	}
	return false
}

// Fingerprints returns the list as text that can be read again.
func (l *List) Fingerprints() []string {
	out := make([]string, 0, len(l.sums))
	for _, sum := range l.sums {
		out = append(out, l.show(sum))
	}
	return out
}

// String is the list as shown to people.
func (l *List) String() string { return strings.Join(l.Fingerprints(), " or ") }

// MismatchError says that a server is not the pinned one. It wraps
// [model.ErrIdentityMismatch] and nothing else, so that no caller takes it for a wrong
// password or a broken connection.
type MismatchError struct{ text string }

// Error names the server and both fingerprints.
func (e *MismatchError) Error() string { return e.text }

// Unwrap returns [model.ErrIdentityMismatch].
func (e *MismatchError) Unwrap() error { return model.ErrIdentityMismatch }

// Mismatch is the error for raw, which the server presented as its what. kept says
// what was not sent to it.
func (l *List) Mismatch(server, what string, raw []byte, kept string) error {
	return &MismatchError{fmt.Sprintf("%s %v: its %s is %s, and pinned is %s; %s. "+
		"Either the switch has a new one or this is not the switch: find out which before you change the pin",
		server, model.ErrIdentityMismatch, what, l.show(sha256.Sum256(raw)), l, kept)}
}
