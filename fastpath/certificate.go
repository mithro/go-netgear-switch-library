package fastpath

// certificate.go shows, generates and deletes the HTTPS certificate that the switch makes
// itself. cert_scp.go uploads one. Python has no counterpart.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

const makingCertificateLabel = "Certificate Generation in Progress"

// certificateCmd is the command that generates, or deletes, the certificate. It belongs in
// global configuration mode.
//
// FROM THE MANUAL, no switch's answer was recorded: see [CertificateWriteSource].
func certificateCmd(generate bool) string {
	if generate {
		return "crypto certificate generate"
	}
	return "no crypto certificate generate"
}

// The words for a certificate that is there, or being made, or not. ASSUMED: the manuals
// have the two labels but no words, and no switch's were recorded. Any other word is not
// known, and never a no.
var (
	certificateYes = []string{"yes", "true", "present"}
	certificateNo  = []string{"no", "false", "not present", "none"}
)

// CertificateWriteSource names the NETGEAR manual that has the commands for the
// certificate, with the firmware it is for and that of the switch whose output was
// captured. It is "" for a model without them.
func CertificateWriteSource(m *model.SwitchModel) string { return certificateSources[m.Key] }

const m4300CertificateSource = "NETGEAR 202-11814-02 (June 2018) for version 12.0.6; the switch we know is NEWER and has "

var certificateSources = map[string]string{
	"gsm7252ps": "NETGEAR 202-11054-02 (November 2012) for version 10.0; the switch we know has 10.0.0.53",
	"m4300-24x": m4300CertificateSource + "12.0.13.8",
	"m4300-16x": m4300CertificateSource + "12.0.19.15",
}

// CheckCertificateWrites returns nil if [Writer.GenerateHTTPSCertificate] and
// [Writer.DeleteHTTPSCertificate] work on m. Otherwise the error wraps
// [model.ErrUnsupportedCapability] and says why.
func CheckCertificateWrites(m *model.SwitchModel) error {
	if _, err := CLISpec(m); err != nil {
		return err
	}
	if CertificateWriteSource(m) == "" {
		return fmt.Errorf("model %q: no manual describes the command line of its S3300 firmware, and nobody has recorded "+
			"what it does with certificates: %w", m.Key, model.ErrUnsupportedCapability)
	}
	return nil
}

// GetHTTPSCertificateStatus returns what "show ip http" says about the certificate, and
// whether HTTPS is on. It works on gsm7252ps, m4300-24x and m4300-16x; gsm7228ps gives an
// error wrapping [model.ErrUnsupportedCapability].
//
// The lines "Certificate Present" and "Certificate Generation in Progress" are FROM THE
// MANUAL, which gives no words for them. If a line is missing or has a word that is not
// known, the field is nil and a warning says so.
func (r *Reader) GetHTTPSCertificateStatus(ctx context.Context) (model.HTTPSCertificateStatus, error) {
	status := model.HTTPSCertificateStatus{Warnings: []string{}}
	if err := CheckCertificateWrites(r.model); err != nil {
		return model.HTTPSCertificateStatus{}, err
	}
	text, err := r.show(ctx, r.spec.HTTPServiceCmd, hasLabel("HTTP Mode (Secure)"))
	if err != nil {
		return model.HTTPSCertificateStatus{}, err
	}
	if status.HTTPSEnabled, _, err = serviceState(text, "HTTP Mode (Secure)"); err != nil {
		return model.HTTPSCertificateStatus{}, err
	}
	for _, line := range []struct {
		label, what string
		into        **bool
	}{
		{certificateLabel, "it has a certificate", &status.Present},
		{makingCertificateLabel, "it is generating one", &status.Generating},
	} {
		value, there := serviceField(text, line.label)
		*line.into = certificateWord(value)
		switch {
		case *line.into != nil:
		case !there:
			status.Warnings = append(status.Warnings, fmt.Sprintf("whether %s is not known: there is no %q in what %q shows", line.what, line.label, r.spec.HTTPServiceCmd))
		default:
			status.Warnings = append(status.Warnings, fmt.Sprintf("whether %s is not known: the switch says %q for %q, which this library does not know", line.what, truncateWords(value, 200), line.label))
		}
	}
	return status, nil
}

// certificateWord reads what the switch says after certificateLabel or makingCertificateLabel,
// in any case. It returns nil for a word that is not known.
func certificateWord(said string) *bool {
	switch word := strings.ToLower(strings.TrimSpace(said)); {
	case slices.Contains(certificateYes, word):
		return model.Ptr(true)
	case slices.Contains(certificateNo, word):
		return model.Ptr(false)
	}
	return nil
}

// next is what a person types next, over the backend that this session uses. SNMP is the
// default backend of these models, so one is always named.
func (w *Writer) next(command string) string {
	backend := CarriedBy(w.session)
	if backend == "" {
		backend = model.BackendSSH
	}
	return fmt.Sprintf("%q", "--backend "+string(backend)+" "+command)
}

// certificateChange is the command that generates, or deletes, the certificate.
func (w *Writer) certificateChange(generate bool, before model.HTTPSCertificateStatus) onSwitch[model.HTTPSCertificateStatus] {
	return onSwitch[model.HTTPSCertificateStatus]{
		w: w, command: certificateCmd(generate), read: w.reader.GetHTTPSCertificateStatus,
		replaces: isTrue(before.Present), maybeReplaces: !isFalse(before.Present),
		there:  func(s model.HTTPSCertificateStatus) *bool { return s.Present },
		making: func(s model.HTTPSCertificateStatus) *bool { return s.Generating },
		name:   certificateState, whatNow: w.certificateNow,
		it: "a certificate", all: "its state", names: "says that it has a certificate", missing: "does not say that it has a certificate",
		noWord: fmt.Errorf("the switch does not say whether it still has a certificate"),
	}
}

func certificateState(s model.HTTPSCertificateStatus) string {
	switch {
	case s.Present == nil:
		return "not known"
	case *s.Present:
		return "there"
	}
	return "none"
}

// certificateNow says how the switch was when last read, and what to do, after a command
// that did not end well.
func (w *Writer) certificateNow(last model.HTTPSCertificateStatus) string {
	work := ""
	if isTrue(last.Generating) {
		work = ", and it was generating one"
	}
	return fmt.Sprintf("HTTPS is %s; the certificate, when last read: %s%s. Look with %s; which one the switch presents, \"https-certificate\" shows once HTTPS is on",
		onOff(last.HTTPSEnabled), certificateState(last), work, w.next("https-certificate-status"))
}

// readyForCertificate reads the state and refuses to go on if a certificate is being made.
// Nothing may come between it and the command.
func (w *Writer) readyForCertificate(ctx context.Context) (model.HTTPSCertificateStatus, error) {
	status, err := w.reader.GetHTTPSCertificateStatus(ctx)
	switch {
	case err != nil:
		return status, fmt.Errorf("%w, because the state of the certificate could not be read: %w", ErrNothingChanged, err)
	case isTrue(status.Generating):
		return status, fmt.Errorf("%w: the switch is already generating a certificate", ErrNothingChanged)
	}
	return status, nil
}

// GenerateHTTPSCertificate makes the switch generate a certificate for its web server, and
// waits until "show ip http" says that it has one, for 2 minutes at most. It works on
// gsm7252ps, m4300-24x and m4300-16x; gsm7228ps gives an error wrapping
// [model.ErrUnsupportedCapability].
//
// FROM THE MANUAL, never recorded on a switch: the command, and that the certificate has an
// RSA key of 1024 bits, is good for 365 days and names the lowest IP address of the switch.
// [DeployCertificateSCP] uploads a better one.
//
// Without force there is an error wrapping [model.ErrLockOut] in these cases:
//
//   - There is a certificate, or the switch does not say whether there is. It would be
//     replaced, which is ASSUMED: the manuals do not say. With one there before, the result
//     is an error saying that the outcome is NOT KNOWN unless the switch was seen at work,
//     and also then if its answer looks like a refusal. Even without an error only another
//     fingerprint, seen over HTTPS, proves that the new one came. So delete the old one first.
//   - HTTPS is on. NETGEAR's user manual for the M4300 wants it off for uploading a
//     certificate and says nothing about generating one.
//   - The caller accepts only certain certificates, see [WithPinnedCertificate].
//   - The ports belong to more than one unit. NETGEAR's notes for the M4300 firmware
//     12.0.19.24 say that before it, generating certificates on a stack could make the
//     switch unreachable.
//
// The command is sent once, and a question from the switch is not answered. If it cannot
// be seen what became of it, the error says that the outcome is NOT KNOWN. HTTPS is not
// turned on: see [Writer.SetService].
func (w *Writer) GenerateHTTPSCertificate(ctx context.Context, force bool) (model.HTTPSCertificateResult, error) {
	var none model.HTTPSCertificateResult
	if err := CheckCertificateWrites(w.model); err != nil {
		return none, err
	}
	var units []int
	if !force {
		var err error
		if units, err = w.reader.units(ctx); err != nil {
			return none, fmt.Errorf("%w: whether this is a stack could not be read; pass force=true to go on without that: %w", ErrNothingChanged, err)
		}
	}
	before, err := w.readyForCertificate(ctx)
	if err != nil {
		return none, err
	}
	if risks := w.certificateRisks(before, len(units)); !force && len(risks) > 0 {
		return none, fmt.Errorf("generating a certificate was refused: %s. Nothing was changed; pass force=true to do it anyway: %w", strings.Join(risks, "; "), model.ErrLockOut)
	}

	change := w.certificateChange(true, before)
	said, err := change.send(ctx, before)
	if err != nil {
		return none, err
	}
	after, err := change.awaitMade(ctx, said, before)
	if err != nil {
		return none, err
	}
	return model.HTTPSCertificateResult{Before: before, After: after, Changed: true, Warnings: w.generatedCertificateWarnings(said, before, after)}, nil
}

// certificateRisks are the reasons not to generate a certificate without force.
func (w *Writer) certificateRisks(before model.HTTPSCertificateStatus, units int) []string {
	var risks []string
	switch {
	case before.Present == nil:
		risks = append(risks, "the switch does not say whether it has a certificate, and one that it has would be REPLACED ("+strings.Join(before.Warnings, "; ")+")")
	case *before.Present:
		risks = append(risks, "the switch has a certificate, which would be REPLACED and cannot be brought back; delete it first instead ("+
			w.next("delete-https-certificate --force")+", with HTTPS off), as only then can it be seen that a new one came")
	}
	if before.HTTPSEnabled {
		risks = append(risks, "HTTPS is on, and the manuals do not say what then becomes of the web server; turn it off first ("+w.turnHTTPSOff()+")")
	}
	if use := w.inUse(model.ServiceHTTPS); use != "" && len(risks) > 0 { // else there is nothing to lose
		risks = append(risks, use)
	}
	if w.pinnedCertificate != "" {
		risks = append(risks, w.pinnedCertificate+", which will not fit the new one; \"https-certificate\" shows that once HTTPS is on")
	}
	if units > 1 {
		risks = append(risks, fmt.Sprintf(stackRisk, units))
	}
	return risks
}

// turnHTTPSOff is the command for that. It needs --force itself if the caller uses HTTPS.
func (w *Writer) turnHTTPSOff() string {
	if w.inUse(model.ServiceHTTPS) != "" {
		return w.next("set-service https off --force") + ", which needs --force as the web UI is used over HTTPS here"
	}
	return w.next("set-service https off")
}

// DeleteHTTPSCertificate deletes the certificate of the web server, whether the switch made
// it or somebody uploaded it. If there is none, it sends nothing; if the switch does not
// say whether there is one, the error wraps [ErrNothingChanged]. The models are those of
// [Writer.GenerateHTTPSCertificate], and the command too is FROM THE MANUAL and was never
// recorded.
//
// It always needs force, and otherwise gives an error wrapping [model.ErrLockOut]: the
// certificate cannot be brought back, and by NETGEAR's user manual for the M4300 HTTPS can be
// turned on only with one. What the web server does if HTTPS is on then, no manual says.
func (w *Writer) DeleteHTTPSCertificate(ctx context.Context, force bool) (model.HTTPSCertificateResult, error) {
	var none model.HTTPSCertificateResult
	if err := CheckCertificateWrites(w.model); err != nil {
		return none, err
	}
	before, err := w.readyForCertificate(ctx)
	if err != nil {
		return none, err
	}
	if before.Present == nil {
		return none, fmt.Errorf("%w: whether the switch has a certificate is NOT KNOWN: %s", ErrNothingChanged, strings.Join(before.Warnings, "; "))
	}
	if !*before.Present {
		return model.HTTPSCertificateResult{Before: before, After: before, Warnings: []string{}}, nil
	}
	if !force {
		why := "it cannot be brought back, and " + needsCertificate
		if before.HTTPSEnabled {
			why += "; HTTPS is on, and the manuals do not say what the web server does without its certificate; turn it off first (" + w.turnHTTPSOff() + ")"
		}
		if use := w.inUse(model.ServiceHTTPS); use != "" {
			why += "; " + use
		}
		return none, fmt.Errorf("deleting the certificate was refused: %s. Nothing was changed; pass force=true to do it anyway: %w", why, model.ErrLockOut)
	}
	change := w.certificateChange(false, before)
	said, err := change.send(ctx, before)
	if err != nil {
		return none, err
	}
	after, err := change.awaitDeleted(ctx, said, before)
	if err != nil {
		return none, err
	}
	return model.HTTPSCertificateResult{Before: before, After: after, Changed: true, Warnings: w.deletedCertificateWarnings(said, before, after)}, nil
}

func (w *Writer) generatedCertificateWarnings(said string, before, after model.HTTPSCertificateStatus) []string {
	https := "HTTPS is off; turn it on with " + w.next("set-service https on")
	if after.HTTPSEnabled {
		https = "HTTPS is on; whether the web server presents the new certificate at once is not known"
	}
	out := append([]string{https}, certificateChangeWarnings(said, before, after)...)
	if before.Present == nil {
		out = append(out, "the switch did not say before whether it had a certificate, so this may have REPLACED one")
	}
	if !isFalse(before.Present) {
		out = append(out, "that this is a new certificate is NOT PROVEN: the switch does not say so, and only another fingerprint than before, which \"https-certificate\" shows with HTTPS on, does")
	}
	return append(out,
		"by NETGEAR's manuals the certificate has only 1024 bits, ends after 365 days and names the lowest IP address of the switch, and nothing trusts it by itself; "+
			"one of your own is better, see \"upload-certificate-scp\"",
		"its dates presumably come from the switch's clock, so check them if that was not set",
		"pins of an older certificate do not fit it; with HTTPS on, \"https-certificate\" shows its fingerprint and dates, but nothing there proves that it comes from the switch, "+
			"so look over a network you trust, and only then put it into the inventory",
		saveWarning)
}

// needsCertificate is FROM THE MANUAL, the user manual of the M4300 alone.
const needsCertificate = "by NETGEAR's user manual for the M4300, HTTPS can be turned on only with a certificate"

func (w *Writer) deletedCertificateWarnings(said string, before, after model.HTTPSCertificateStatus) []string {
	https := "HTTPS is off, and " + needsCertificate
	if after.HTTPSEnabled {
		https = "HTTPS is on without a certificate, and the manuals do not say what the web server does then"
	}
	out := []string{https + "; upload one (\"upload-certificate-scp\") or generate one (" + w.next("generate-https-certificate") + ")"}
	out = append(out, certificateChangeWarnings(said, before, after)...)
	if use := w.inUse(model.ServiceHTTPS); use != "" {
		out = append(out, use)
	}
	if w.pinnedCertificate != "" {
		out = append(out, w.pinnedCertificate+", which will not fit another one")
	}
	return append(out, saveWarning)
}

// certificateChangeWarnings say what the switch did not say, or what nobody expected.
func certificateChangeWarnings(said string, before, after model.HTTPSCertificateStatus) []string {
	var out []string
	if before.HTTPSEnabled != after.HTTPSEnabled {
		out = append(out, fmt.Sprintf("HTTPS also changed, from %s to %s", onOff(before.HTTPSEnabled), onOff(after.HTTPSEnabled)))
	}
	if said != "" {
		out = append(out, fmt.Sprintf("the switch answered with %q, which nobody has recorded before", said))
	}
	return append(out, after.Warnings...)
}
