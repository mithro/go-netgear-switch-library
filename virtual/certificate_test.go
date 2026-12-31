package virtual

import (
	"crypto/tls"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/fastpath"
	"github.com/mithro/go-netgear-switch-library/model"
)

// The certificate takes some looks to be made, and the HTTPS server follows.
func TestCertificateCommands(t *testing.T) {
	vsw, err := NewVirtualSwitch("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	state := vsw.State
	m, err := model.GetModel("m4300-24x")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := fastpath.CLISpec(m)
	if err != nil {
		t.Fatal(err)
	}
	face := NewCliFace(state, spec)
	server := newHTTPSFace(&HTTPFace{state: state, host: "192.0.2.1"}, tlsRange{}, nil)
	first, err := server.certificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if out := face.run("crypto certificate generate"); !strings.Contains(out, "%") {
		t.Errorf("outside of configuration mode: %q", out)
	}
	face.run("configure")
	face.run("no crypto certificate generate")
	if _, err := server.certificate(nil); err == nil {
		t.Error("a certificate is presented after it was deleted")
	}
	https := state.Services["https"]
	https.GeneratingShows = 1
	state.Services["https"] = https
	if out := face.run("crypto certificate generate"); out != cliAccepted {
		t.Errorf("generate: %q", out)
	}
	for _, want := range [][2]string{{"No", "Yes"}, {"Yes", "No"}, {"Yes", "No"}} {
		out := face.run("show ip http")
		for i, label := range []string{"Certificate Present", "Certificate Generation in Progress"} {
			line := out[strings.Index(out, label):]
			line, _, _ = strings.Cut(line, "\n")
			if !strings.HasSuffix(line, " "+want[i]) {
				t.Errorf("%q, want %q", line, want[i])
			}
		}
	}
	second, err := server.certificate(nil)
	if err != nil || second == first {
		t.Errorf("presents %p after %p, %v", second, first, err)
	}
	face.run("no crypto certificate generate")
	if _, err := server.certificate(nil); err == nil {
		t.Error("a certificate that was generated is presented after it was deleted")
	}
}

// A certificate is a file of its own: a restart neither brings back a deleted one nor takes
// away a new one, and what the command line says fits what the server presents. One that is
// being made is not made, nor is a host key, also if the configuration was saved meanwhile.
// Deleting also ends the making of one, and an uploaded one stays until the new one is made,
// though "show ip http" had no word for it.
func TestTheCertificateShownIsTheOnePresented(t *testing.T) {
	show := "show ip http"
	for name, tc := range map[string]struct {
		commands []string
		present  string
	}{
		"at work":            {[]string{"crypto certificate generate"}, hasCertificate},
		"at work, deleted":   {[]string{"crypto certificate generate", "no crypto certificate generate", show, show, show}, noCertificate},
		"at work, restarted": {[]string{"crypto certificate generate", "restart"}, hasCertificate},
		"made":               {[]string{"crypto certificate generate", show, show, show}, hasCertificate},
		"deleted, at work":   {[]string{"no crypto certificate generate", "crypto certificate generate"}, noCertificate},
		"deleted, restarted": {[]string{"no crypto certificate generate", "restart"}, noCertificate},
	} {
		st := SeedM4300_24X()
		st.Restart.Restarts = true
		st.webCertificate = &tls.Certificate{}
		face := NewCliFace(st, fastpath.CLISpecs["m4300-24x"])
		face.run("configure")
		for _, c := range tc.commands {
			if c == "restart" {
				st.reboot()()
			} else if out := face.run(c); strings.Contains(out, "%") {
				t.Fatalf("%s: %s: %q", name, c, out)
			}
		}
		_, err := newHTTPSFace(&HTTPFace{state: st, host: "192.0.2.1"}, tlsRange{}, nil).certificate(nil)
		if https := st.Services["https"]; https.Present != tc.present || (err == nil) != (tc.present == hasCertificate) {
			t.Errorf("%s: %+v, but presented: %v", name, https, err)
		}
	}
}

func TestARestartAndTheCertificate(t *testing.T) {
	for name, tc := range map[string]struct {
		commands []string
		present  string
	}{
		"deleted":   {[]string{"no crypto certificate generate"}, noCertificate},
		"generated": {[]string{"no crypto certificate generate", "crypto certificate generate", "show ip http"}, hasCertificate},
		"at work":   {[]string{"no crypto certificate generate", "no crypto key generate rsa", "crypto certificate generate", "crypto key generate rsa"}, noCertificate},
	} {
		for _, saves := range []bool{false, true} {
			st := SeedM4300_24X()
			st.Restart.Restarts = true
			st.Services["https"], st.Services["ssh"] = ServiceSim{Present: hasCertificate}, ServiceSim{Present: "None"}
			st.saveNow()
			face := NewCliFace(st, fastpath.CLISpecs["m4300-24x"])
			face.run("configure")
			for _, c := range tc.commands {
				if out := face.run(c); strings.Contains(out, "%") {
					t.Fatalf("%s: %q", c, out)
				}
			}
			if st.Unsaved() {
				t.Errorf("%s: a certificate or a key at work is unsaved configuration", name)
			}
			if saves {
				st.saveNow()
			}
			server := newHTTPSFace(&HTTPFace{state: st, host: "192.0.2.1"}, tlsRange{}, nil)
			before, _ := server.certificate(nil)
			st.reboot()()
			page := face.run("show ip http") + face.run("show ip ssh")
			after, err := server.certificate(nil)
			if after != before || (err == nil) != (tc.present == hasCertificate) || st.Services["https"].Present != tc.present || st.Services["ssh"].Present != "None" || st.Unsaved() {
				t.Errorf("%s, saved %v: presents %p after %p (%v), unsaved %v, and shows\n%s", name, saves, after, before, err, st.Unsaved(), page)
			}
		}
	}
}
