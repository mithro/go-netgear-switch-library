package fmtx

import (
	"fmt"

	"github.com/mithro/go-netgear-switch-library/model"
)

// CertificateStatusText returns s as text for people.
func CertificateStatusText(s model.HTTPSCertificateStatus) string {
	https := "off"
	if s.HTTPSEnabled {
		https = "on"
	}
	return withWarnings([]string{fmt.Sprintf("HTTPS: %s\ncertificate: %s\nbeing generated: %s", https, yesNo(s.Present), yesNo(s.Generating))}, s.Warnings)
}

func yesNo(b *bool) string {
	switch {
	case b == nil:
		return "not known"
	case *b:
		return "yes"
	}
	return "no"
}

// CertificateResultText returns r as text for people: the state, then the warnings.
func CertificateResultText(r model.HTTPSCertificateResult) string {
	text := "ok: the switch now has a certificate: " + yesNo(r.After.Present)
	if !r.Changed {
		text = "ok: the switch has no certificate; nothing was sent"
	}
	return withWarnings([]string{text}, r.Warnings)
}
