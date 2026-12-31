package fastpath

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

const certMade, certGone = "crypto certificate generate", "no crypto certificate generate"

func httpPage(on, present, generating string) string {
	return "HTTP Mode (Unsecure).......................... Enabled\nHTTP Port..................................... 80\n" +
		"HTTP Mode (Secure)............................ " + on + "\nSecure Port................................... 443\n" +
		"Certificate Present........................... " + present + "\nCertificate Generation in Progress............ " + generating
}

func TestCertificateStatus(t *testing.T) {
	yes, no := model.Ptr(true), model.Ptr(false)
	bare := "HTTP Mode (Unsecure)... Enabled\nHTTP Mode (Secure)... Disabled"
	for _, tc := range []struct {
		page string
		want model.HTTPSCertificateStatus
		says []string
	}{
		{httpPage("Enabled", "Yes", "No"), model.HTTPSCertificateStatus{HTTPSEnabled: true, Present: yes, Generating: no}, nil},
		{httpPage("Disabled", "FALSE", "true"), model.HTTPSCertificateStatus{Present: no, Generating: yes}, nil},
		{httpPage("Disabled", "Not Present", "None"), model.HTTPSCertificateStatus{Present: no, Generating: no}, nil},
		{strings.Replace(httpPage("Disabled", "Yes", "Yes"), "in Progress", "In Progress", 1), model.HTTPSCertificateStatus{Present: yes, Generating: yes}, nil},
		{httpPage("Disabled", "Absent", "Idle"), model.HTTPSCertificateStatus{}, []string{`"Absent" for "Certificate Present"`, `"Idle" for "Certificate Generation in Progress"`}},
		{httpPage("Disabled", "RSA", "No"), model.HTTPSCertificateStatus{Generating: no}, []string{`"RSA"`}},
		{httpPage("Disabled", "", "No"), model.HTTPSCertificateStatus{Generating: no}, []string{`"" for "Certificate Present"`}},
		{bare, model.HTTPSCertificateStatus{}, []string{`there is no "Certificate Present"`, `there is no "Certificate Generation in Progress"`}},
	} {
		got, err := mustNewReader(t, &keySwitch{pages: []string{tc.page}}, mustGetModel(t, "gsm7252ps")).GetHTTPSCertificateStatus(t.Context())
		if err != nil || got.HTTPSEnabled != tc.want.HTTPSEnabled || fmtBool(got.Present) != fmtBool(tc.want.Present) || fmtBool(got.Generating) != fmtBool(tc.want.Generating) ||
			got.Warnings == nil || len(got.Warnings) != len(tc.says) {
			t.Errorf("%q: %+v, %v", tc.page, got, err)
			continue
		}
		for i, says := range tc.says {
			if !strings.Contains(got.Warnings[i], says) || !strings.Contains(got.Warnings[i], "not known") {
				t.Errorf("%q: %q, want %q", tc.page, got.Warnings[i], says)
			}
		}
	}
	for page, key := range map[string]string{httpPage("Perhaps", "Yes", "No"): "gsm7252ps", "HTTP Mode (Unsecure)... Enabled": "gsm7252ps", httpPage("Enabled", "Yes", "No"): "gsm7228ps"} {
		got, err := mustNewReader(t, &keySwitch{pages: []string{page}}, mustGetModel(t, key)).GetHTTPSCertificateStatus(t.Context())
		if err == nil || got.Present != nil || errors.Is(err, model.ErrUnsupportedCapability) != (key == "gsm7228ps") {
			t.Errorf("%s: %q: %+v, %v", key, page, got, err)
		}
	}
}

func fmtBool(b *bool) string {
	if b == nil {
		return "nil"
	}
	return fmt.Sprint(*b)
}

func TestGenerateCertificate(t *testing.T) {
	off, busy, done := httpPage("Disabled", "No", "No"), httpPage("Disabled", "No", "Yes"), httpPage("Disabled", "Yes", "No")
	old, again := done, httpPage("Disabled", "Yes", "Yes")
	bare := "HTTP Mode (Secure)... Disabled\nCertificate Present... "
	for name, tc := range map[string]struct {
		pages []string
		force bool
		said  string
		says  string
	}{
		"at once":                 {[]string{off, done}, false, "", "HTTPS is off; turn it on with \"--backend telnet set-service https on\""},
		"after a while":           {[]string{off, busy, busy, done}, false, "", "1024 bits, ends after 365 days"},
		"before it starts":        {[]string{off, off, busy, done}, false, "", "upload-certificate-scp"},
		"named while at work":     {[]string{off, again, done}, false, "", "clock"},
		"an answer":               {[]string{off, off, done}, false, "Working.", `answered with "Working."`},
		"like a refusal":          {[]string{off, busy, busy, done}, false, "% Generating", `answered with "% Generating"`},
		"replaced, seen":          {[]string{old, old, old, again, done}, true, "", "NOT PROVEN"},
		"unknown before":          {[]string{httpPage("Disabled", "?", "No"), done}, true, "", "may have REPLACED one"},
		"no line about the work":  {[]string{bare + "No", bare + "Yes"}, false, "", "whether it is generating one is not known"},
		"HTTPS on":                {[]string{httpPage("Enabled", "No", "No"), httpPage("Enabled", "Yes", "No")}, true, "", "presents the new certificate at once is not known"},
		"HTTPS came on by itself": {[]string{off, httpPage("Enabled", "Yes", "No")}, false, "", "HTTPS also changed, from off to on"},
	} {
		s := &keySwitch{carrier: model.BackendTelnet, pages: tc.pages, said: tc.said, ports: portsOf("1/0/1", "1/0/2", "lag 1", "0/3/1")}
		want := len(tc.pages)
		got, err := keyWriter(t, s, "m4300-24x").GenerateHTTPSCertificate(t.Context(), tc.force)
		if err != nil || !got.Changed || !isTrue(got.After.Present) || !slices.Equal(s.changes(), []string{certMade}) || s.reads != want {
			t.Errorf("%s: %+v, %v, sent %q, read %d times", name, got, err, s.calls, s.reads)
			continue
		}
		all := strings.Join(got.Warnings, "\n")
		if !strings.Contains(all, tc.says) || !strings.Contains(all, saveWarning) || !strings.Contains(all, "network you trust") {
			t.Errorf("%s: %q, want %q", name, got.Warnings, tc.says)
		}
		i := slices.Index(s.calls, certMade)
		if i < 2 || s.calls[i-2] != "show ip http" || s.calls[i-1] != "configure" || s.calls[i+1] != "exit" {
			t.Errorf("%s: sent %q, want the state read just before, and it in configuration mode", name, s.calls)
		}
	}
}

func TestCertificateWritesThatAreRefused(t *testing.T) {
	const generate, remove = true, false
	none, has := httpPage("Disabled", "No", "No"), httpPage("Disabled", "Yes", "No")
	one, stack := portsOf("1/0/1"), portsOf("1/0/1", "2/0/1")
	inUse := WithServiceUse(func(s model.Service) string {
		return map[model.Service]string{model.ServiceHTTPS: "the web UI is used"}[s]
	})
	pinned := WithPinnedCertificate("a certificate is pinned")
	for _, tc := range []struct {
		name     string
		generate bool
		page     string
		ports    string
		force    bool
		option   WriterOption
		want     error
		says     []string
	}{
		{"there", generate, has, one, false, inUse, model.ErrLockOut, []string{"would be REPLACED", "delete it first", "delete-https-certificate", "the web UI is used"}},
		{"not known", generate, httpPage("Disabled", "?", "No"), one, false, nil, model.ErrLockOut, []string{"does not say", `"?"`, "REPLACED"}},
		{"HTTPS on", generate, httpPage("Enabled", "No", "No"), one, false, inUse, model.ErrLockOut, []string{"HTTPS is on", "set-service https off", "the web UI is used"}},
		{"pinned", generate, none, one, false, pinned, model.ErrLockOut, []string{"a certificate is pinned", `"https-certificate" shows`}},
		{"stack", generate, none, stack, false, nil, model.ErrLockOut, []string{"stack of 2 units"}},
		{"all", generate, httpPage("Enabled", "Yes", "No"), stack, false, pinned, model.ErrLockOut, []string{"REPLACED", "HTTPS is on", "pinned", "stack of 2 units"}},
		{"units unknown", generate, none, portsOf("lag 1"), false, nil, ErrNothingChanged, []string{"pass force=true"}},
		{"at work", generate, httpPage("Disabled", "No", "Yes"), one, true, nil, ErrNothingChanged, []string{"already generating"}},
		{"unreadable", generate, "nonsense", one, true, nil, ErrNothingChanged, []string{"could not be read"}},
		{"replacing, HTTPS in use", generate, httpPage("Enabled", "Yes", "No"), one, false, inUse, model.ErrLockOut, []string{"delete-https-certificate --force\"", "set-service https off --force\", which needs --force"}},
		{"delete", remove, has, one, false, nil, model.ErrLockOut, []string{"cannot be brought back", "user manual for the M4300"}},
		{"delete, HTTPS on", remove, httpPage("Enabled", "Yes", "No"), one, false, inUse, model.ErrLockOut, []string{"HTTPS is on", "cannot be brought back", "the web UI is used"}},
		{"delete, not known", remove, httpPage("Disabled", "?", "No"), one, true, nil, ErrNothingChanged, []string{"NOT KNOWN", `"?"`}},
		{"delete, at work", remove, httpPage("Disabled", "Yes", "Yes"), one, true, nil, ErrNothingChanged, []string{"already generating"}},
	} {
		s := &keySwitch{carrier: model.BackendSSH, pages: []string{tc.page}, ports: tc.ports}
		w := keyWriter(t, s, "m4300-24x")
		if tc.option != nil {
			tc.option(w)
		}
		change := w.DeleteHTTPSCertificate
		if tc.generate {
			change = w.GenerateHTTPSCertificate
		}
		got, err := change(t.Context(), tc.force)
		if !errors.Is(err, tc.want) || got.Changed || slices.Contains(s.calls, "configure") {
			t.Errorf("%s: %+v, %v, sent %q", tc.name, got, err, s.calls)
			continue
		}
		for _, says := range tc.says {
			if !strings.Contains(err.Error(), says) {
				t.Errorf("%s: %v, want %q", tc.name, err, says)
			}
		}
	}
	s := &keySwitch{pages: []string{none}, ports: one}
	w := keyWriter(t, s, "gsm7228ps")
	_, err1 := w.GenerateHTTPSCertificate(t.Context(), true)
	_, err2 := w.DeleteHTTPSCertificate(t.Context(), true)
	if !errors.Is(err1, model.ErrUnsupportedCapability) || !errors.Is(err2, model.ErrUnsupportedCapability) || len(s.calls) != 0 {
		t.Errorf("gsm7228ps: %v, %v, sent %q", err1, err2, s.calls)
	}
	// The first certificate takes nothing away from a web UI that is not on.
	s = &keySwitch{pages: []string{none, has}, ports: one}
	w = keyWriter(t, s, "m4300-24x")
	inUse(w)
	if got, err := w.GenerateHTTPSCertificate(t.Context(), false); err != nil || !got.Changed {
		t.Errorf("the first certificate: %+v, %v", got, err)
	}
	// With force, the size of the stack is not even read.
	s = &keySwitch{pages: []string{none, has}, ports: stack}
	if got, err := keyWriter(t, s, "m4300-24x").GenerateHTTPSCertificate(t.Context(), true); err != nil || !got.Changed || slices.Contains(s.calls, "show port all") {
		t.Errorf("forced on a stack: %+v, %v, sent %q", got, err, s.calls)
	}
}

func TestDeleteCertificate(t *testing.T) {
	none, has := httpPage("Disabled", "No", "No"), httpPage("Disabled", "Yes", "No")
	for _, tc := range []struct {
		pages []string
		says  string
	}{
		{[]string{has, none}, "HTTPS is off, and by NETGEAR's user manual"},
		{[]string{has, has, httpPage("Disabled", "?", "No"), none}, "generate-https-certificate"},
		{[]string{httpPage("Enabled", "Yes", "No"), httpPage("Enabled", "No", "No")}, "HTTPS is on without a certificate"},
	} {
		s := &keySwitch{pages: tc.pages}
		w := keyWriter(t, s, "m4300-16x")
		WithServiceUse(func(model.Service) string { return "the web UI is used" })(w)
		got, err := w.DeleteHTTPSCertificate(t.Context(), true)
		if err != nil || !got.Changed || !isFalse(got.After.Present) || !slices.Equal(s.changes(), []string{certGone}) || !strings.Contains(got.Warnings[0], tc.says) || !slices.Contains(got.Warnings, "the web UI is used") || got.Warnings[len(got.Warnings)-1] != saveWarning {
			t.Errorf("%+v, %v, sent %q", got, err, s.calls)
		}
	}
	s := &keySwitch{pages: []string{none}}
	if got, err := keyWriter(t, s, "m4300-16x").DeleteHTTPSCertificate(t.Context(), false); err != nil || got.Changed || got.Warnings == nil || len(s.changes()) != 0 {
		t.Errorf("no certificate: %+v, %v, sent %q", got, err, s.calls)
	}
}

// Whatever goes wrong once the command was sent, it is sent once, and never called done.
func TestCertificateFailuresAfterTheCommand(t *testing.T) {
	none, has, busy := httpPage("Disabled", "No", "No"), httpPage("Disabled", "Yes", "No"), httpPage("Disabled", "No", "Yes")
	blank, gone := httpPage("Disabled", "?", "No"), fmt.Errorf("%w: gone", ErrCliTransport)
	var verification *model.WriteVerificationError
	for _, tc := range []struct {
		name     string
		generate bool
		s        keySwitch
		says     string
		unknown  bool
	}{
		{"session dies", true, keySwitch{pages: []string{none}, failed: gone}, "gone", true},
		{"read fails", true, keySwitch{pages: []string{none}, broken: gone}, "gone", true},
		{"never ends", true, keySwitch{pages: []string{none, busy}}, "still generating a certificate after 2m0s", true},
		{"never starts", true, keySwitch{pages: []string{none}}, "does not say that it has a certificate", false},
		{"no word", true, keySwitch{pages: []string{none, blank}}, "does not say that it has a certificate", true},
		{"refused", true, keySwitch{pages: []string{none}, said: "% No."}, "% No.; that looks like a refusal", false},
		{"replaced, not seen", true, keySwitch{pages: []string{has}}, "whether this is a new one cannot be told", true},
		{"replacing never ends", true, keySwitch{pages: []string{has, httpPage("Disabled", "Yes", "Yes")}}, "still generating a certificate after", true},
		{"replacing, seen, then fails", true, keySwitch{pages: []string{has, httpPage("Disabled", "Yes", "Yes"), has}, said: "% Generation failed"}, "may be the old one", true},
		{"perhaps replacing, then fails", true, keySwitch{pages: []string{blank, busy, has}, said: "% Generation failed"}, "may be the old one", true},
		{"replacing refused", true, keySwitch{pages: []string{has}, said: "% No."}, "looks like a refusal", false},
		{"delete: session dies", false, keySwitch{pages: []string{has}, failed: gone}, "gone", true},
		{"delete: read fails", false, keySwitch{pages: []string{has}, broken: gone}, "gone", true},
		{"delete: refused", false, keySwitch{pages: []string{has}, said: "% No."}, "looks like a refusal", false},
		{"delete: answers without effect", false, keySwitch{pages: []string{has}, said: "No."}, "still says that it has a certificate", true},
		{"delete: no effect", false, keySwitch{pages: []string{has}}, "still says that it has a certificate", false},
		{"delete: no word after it", false, keySwitch{pages: []string{has, blank}}, "does not say whether it still has a certificate", true},
	} {
		s := &tc.s
		w := keyWriter(t, s, "m4300-24x")
		change, command := w.DeleteHTTPSCertificate, certGone
		if tc.generate {
			change, command = w.GenerateHTTPSCertificate, certMade
		}
		got, err := change(t.Context(), true)
		if err == nil || got.Changed || !slices.Equal(s.changes(), []string{command}) || errors.Is(err, ErrNothingChanged) {
			t.Errorf("%s: %+v, %v, sent %q", tc.name, got, err, s.changes())
			continue
		}
		if !strings.Contains(err.Error(), tc.says) || strings.Contains(err.Error(), "NOT KNOWN") != tc.unknown {
			t.Errorf("%s: %v", tc.name, err)
		}
		if noEffect := !tc.unknown && tc.s.said == ""; errors.As(err, &verification) != noEffect {
			t.Errorf("%s: %T", tc.name, err)
		}
		for _, next := range []string{"HTTPS is off", "when last read: ", "--backend ssh https-certificate-status"} {
			if !strings.Contains(err.Error(), next) {
				t.Errorf("%s: %v, want %s", tc.name, err, next)
			}
		}
	}
	for _, generate := range []bool{true, false} {
		s := &keySwitch{pages: []string{map[bool]string{true: none, false: has}[generate]}, failed: ErrNotSent}
		w := keyWriter(t, s, "m4300-24x")
		change := w.DeleteHTTPSCertificate
		if generate {
			change = w.GenerateHTTPSCertificate
		}
		if _, err := change(t.Context(), true); !errors.Is(err, ErrNothingChanged) {
			t.Errorf("not sent: %v", err)
		}
	}
	// A question can stay open on a console only: SSH and telnet end with the session.
	for carrier, open := range map[model.Backend]bool{model.BackendSSH: false, model.BackendTelnet: false, model.BackendConsole: true} {
		s := &keySwitch{carrier: carrier, pages: []string{none}, failed: gone}
		if _, err := keyWriter(t, s, "m4300-24x").GenerateHTTPSCertificate(t.Context(), true); strings.Contains(err.Error(), "the next Enter could answer it") != open {
			t.Errorf("over %q: %v", carrier, err)
		}
	}
	// It looks every 2 seconds, for 2 minutes at most, or 5 times for a deletion.
	for _, tc := range []struct {
		generate bool
		pages    []string
		reads    int
	}{{true, []string{none, busy}, 1 + 61}, {true, []string{has}, 1 + 5}, {false, []string{has}, 1 + 5}} {
		s := &keySwitch{pages: tc.pages}
		w := keyWriter(t, s, "m4300-24x")
		change := w.DeleteHTTPSCertificate
		if tc.generate {
			change = w.GenerateHTTPSCertificate
		}
		if _, err := change(t.Context(), true); err == nil || s.reads != tc.reads {
			t.Errorf("generate %v: %v, read %d times, want %d", tc.generate, err, s.reads, tc.reads)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &keySwitch{pages: []string{none}, then: func(command string) {
		if command == "configure" {
			cancel()
		}
	}}
	if _, err := keyWriter(t, s, "m4300-24x").GenerateHTTPSCertificate(ctx, true); !errors.Is(err, ErrNothingChanged) || len(s.changes()) != 0 {
		t.Errorf("cancelled in configuration mode: %v, sent %q", err, s.calls)
	}
}

func TestHTTPSOnWithoutACertificateSaysHowToGetOne(t *testing.T) {
	for word, want := range map[string]bool{"No": true, "Yes": false, "Perhaps": false} {
		s := &serviceSwitch{carrier: model.BackendSSH, on: servicesOn("ssh"), lines: map[string]string{"show ip http": "\nCertificate Present...... " + word}}
		got, err := mustNewWriter(t, s, mustGetModel(t, "m4300-24x")).SetService(t.Context(), model.ServiceHTTPS, true, false)
		if err != nil || strings.Contains(strings.Join(got.Warnings, "\n"), "generate-https-certificate") != want {
			t.Errorf("Certificate Present %q: %q, %v", word, got.Warnings, err)
		}
	}
}

// If HTTPS does not come on, the same is said.
func TestHTTPSThatStaysOffSaysThatACertificateIsMissing(t *testing.T) {
	for _, answer := range []string{"", "% No certificate."} {
		for word, want := range map[string]bool{"NO": true, "Yes": false, "Perhaps": false, "DSA": false} {
			s := &serviceSwitch{carrier: model.BackendSSH, on: servicesOn("ssh"), inert: true, lines: map[string]string{"show ip http": "\nCertificate present...... " + word}}
			if answer != "" {
				s.after = func(*serviceSwitch) (string, error) { return answer, nil }
			}
			_, err := mustNewWriter(t, s, mustGetModel(t, "m4300-24x")).SetService(t.Context(), model.ServiceHTTPS, true, false)
			if err == nil || strings.Contains(err.Error(), "generate-https-certificate") != want || !strings.Contains(err.Error(), answer) {
				t.Errorf("Certificate Present %q, answer %q: %v", word, answer, err)
			}
		}
	}
}

func TestHTTPSStaysOffWhileACertificateIsGenerated(t *testing.T) {
	for word, says := range map[string]string{"Yes": "generating an HTTPS certificate", "Perhaps": `"Perhaps" for "Certificate Generation in Progress"`, "No": ""} {
		s := &serviceSwitch{carrier: model.BackendSSH, on: servicesOn("ssh"), lines: map[string]string{"show ip http": "\nCertificate Generation in Progress...... " + word}}
		got, err := mustNewWriter(t, s, mustGetModel(t, "m4300-24x")).SetService(t.Context(), model.ServiceHTTPS, true, true)
		if refused := word == "Yes"; errors.Is(err, ErrNothingChanged) != refused || slices.Contains(s.calls, "ip http secure-server") == refused || refused && !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v, sent %q", word, err, s.calls)
		} else if warned := strings.Contains(strings.Join(got.Warnings, "\n"), "Certificate Generation in Progress"); warned != (word == "Perhaps") {
			t.Errorf("%s: %q", word, got.Warnings)
		}
	}
}

// Configuration mode comes first. If the switch does not enter it, nothing was changed.
func TestNothingIsGeneratedOutsideConfigurationMode(t *testing.T) {
	for name, tc := range map[string]struct {
		page   string
		change func(*Writer) error
	}{
		"certificate": {httpPage("Disabled", "No", "No"), func(w *Writer) error {
			_, err := w.GenerateHTTPSCertificate(t.Context(), true)
			return err
		}},
		"delete certificate": {httpPage("Disabled", "Yes", "No"), func(w *Writer) error {
			_, err := w.DeleteHTTPSCertificate(t.Context(), true)
			return err
		}},
		"host key": {sshPage("Disabled", "None", "None"), func(w *Writer) error {
			_, err := w.GenerateSSHHostKey(t.Context(), model.SSHKeyRSA, true)
			return err
		}},
	} {
		s := &refusesConfigure{keySwitch{carrier: model.BackendTelnet, pages: []string{tc.page}}}
		if err := tc.change(keyWriter(t, s, "m4300-24x")); !errors.Is(err, ErrNothingChanged) || !strings.Contains(err.Error(), "nothing was copied or changed") || len(s.changes()) != 0 {
			t.Errorf("%s: %v, sent %q", name, err, s.calls)
		}
	}
}

type refusesConfigure struct{ keySwitch }

func (s *refusesConfigure) Run(ctx context.Context, command string) (string, error) {
	if command == "configure" {
		return "% Not now.", nil
	}
	return s.keySwitch.Run(ctx, command)
}
