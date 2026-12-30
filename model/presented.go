package model

import "time"

// PresentedCertificate is the certificate that a switch's HTTPS server shows to
// whoever connects. Nothing in it is trusted: anyone who can answer for the switch
// can show any certificate. Compare SHA256 with a value from elsewhere.
type PresentedCertificate struct {
	// Address is the host and port that answered.
	Address string `json:"address"`
	// TLSVersion is the version agreed on, such as "TLS 1.2".
	TLSVersion string `json:"tls_version"`
	// Subject is the name the certificate was made for. Characters that cannot be
	// printed are replaced by "?", here and in Issuer and Names.
	Subject string `json:"subject"`
	// Issuer is the name of who signed it.
	Issuer string `json:"issuer"`
	// SelfSigned is true if Issuer and Subject are the same. The signature is not
	// checked.
	SelfSigned bool `json:"self_signed"`
	// Names are the host names and IP addresses it is valid for, 20 at most. A
	// warning says how many more there are.
	Names []string `json:"names"`
	// NotBefore is when it starts being valid, in UTC.
	NotBefore time.Time `json:"not_before"`
	// NotAfter is when it ends being valid, in UTC.
	NotAfter time.Time `json:"not_after"`
	// KeyType is "RSA", "ECDSA" or "Ed25519".
	KeyType string `json:"key_type"`
	// KeyBits is the size of the key.
	KeyBits int `json:"key_bits"`
	// SignatureAlgorithm is how it was signed, such as "SHA256-RSA".
	SignatureAlgorithm string `json:"signature_algorithm"`
	// SHA256 is the fingerprint, as "openssl x509 -fingerprint -sha256" prints it.
	SHA256 string `json:"sha256"`
	// ChainSHA256 are the fingerprints of the further certificates sent with it, 10 at
	// most. A warning says how many more there are.
	ChainSHA256 []string `json:"chain_sha256"`
	// KeyProven is true if the switch also proved that it has the certificate's
	// private key. If it is false, the first of Warnings says why. It is also false
	// if the connection ended too early, if the key is too small to be checked, or
	// with TLS 1.2 or older if the server insists on a certificate from the client.
	KeyProven bool `json:"key_proven"`
	// Warnings are sentences for a person about what is weak or wrong.
	Warnings []string `json:"warnings"`
}

// PresentedHostKey is the host key that a switch's SSH server shows to whoever
// connects. The server has proved that it holds the private key, but not that it is
// the switch. Compare SHA256 with a value from elsewhere.
type PresentedHostKey struct {
	// Address is the host and port that answered.
	Address string `json:"address"`
	// Type is the SSH name of the key type, such as "ssh-rsa".
	Type string `json:"type"`
	// Bits is the size of the key.
	Bits int `json:"bits"`
	// SHA256 is the fingerprint as OpenSSH prints it, starting with "SHA256:".
	SHA256 string `json:"sha256"`
	// PublicKey is the key as in a known_hosts file, without the host name.
	PublicKey string `json:"public_key"`
	// Warnings are sentences for a person about what is weak.
	Warnings []string `json:"warnings"`
}
