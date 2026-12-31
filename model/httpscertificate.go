package model

// HTTPSCertificateStatus is what a switch says about the certificate of its web server. No
// switch is known to say more, such as the name or the last day of a certificate: that is
// seen only by connecting to it.
type HTTPSCertificateStatus struct {
	// HTTPSEnabled is whether the web server answers over HTTPS.
	HTTPSEnabled bool `json:"https_enabled"`
	// Present is whether the switch has a certificate. It is nil if the switch does not
	// say, or says it in a word that is not known; Warnings then has the word.
	Present *bool `json:"present"`
	// Generating is whether the switch is making a certificate right now. It is nil in
	// the same cases as Present.
	Generating *bool `json:"generating"`
	// Warnings say why something is not known. It is empty if all is.
	Warnings []string `json:"warnings"`
}

// HTTPSCertificateResult is what generating or deleting the certificate did.
type HTTPSCertificateResult struct {
	// Before is the state just before.
	Before HTTPSCertificateStatus `json:"before"`
	// After is the state read back. If Changed is false it is Before.
	After HTTPSCertificateStatus `json:"after"`
	// Changed is false if there was no certificate to delete, so that nothing was sent.
	Changed bool `json:"changed"`
	// Warnings are sentences for a person: what to do next, and what is not known. It is
	// empty only if nothing was sent.
	Warnings []string `json:"warnings"`
}
