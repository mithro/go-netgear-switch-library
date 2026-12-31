package recording

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestNotEvenShown(t *testing.T) {
	for command, allowed := range map[string]bool{
		"show running-config interface 1/0/1": true, "show running-config": false, "show running-config all": false,
		"show running-config backup": false, "show running-config interface": false, "show running-config interface 1/0/1 x": false,
		"show run": false, "show r interface 1/0/1": false, "show tech-support": false, "show tech": false, "show t": false,
		"show telnetcon": true, "show version": true,
	} {
		if allowedCommand(command) != allowed {
			t.Errorf("%q: allowed %v", command, !allowed)
		}
	}
	for _, page := range []string{"/applyConfig.html", "/logoff.html", "/base/poweroff.cgi", "/poeCycle.html", "/start_test.html", "/copy.html", "/LOGOFF.cgi"} {
		if allowedPage(page) {
			t.Errorf("%s is allowed", page)
		}
	}
}

// Everything in every plan passes the guards, and is of a kind that only reads.
func TestPlansOnlyRead(t *testing.T) {
	for _, m := range model.Models() {
		for _, backend := range []model.Backend{model.BackendSNMP, model.BackendNSDP, model.BackendHTTP, model.BackendSSH, model.BackendTelnet} {
			plan, err := For(m, backend, []int{1, 2})
			if !m.HasBackend(backend) {
				if !errors.Is(err, model.ErrUnsupportedCapability) {
					t.Errorf("%s %s: %v", m.Key, backend, err)
				}
				continue
			}
			if err != nil || plan.Requests() == 0 || len(plan.Lines()) != plan.Requests() {
				t.Errorf("%s %s: %d requests, %d lines, %v", m.Key, backend, plan.Requests(), len(plan.Lines()), err)
			}
			for _, oid := range slices.Concat(plan.Tables, plan.Values) {
				if !allowedOID(oid) {
					t.Errorf("%s: the guard refuses %s", m.Key, oid)
				}
			}
			for _, tag := range plan.Tags {
				if !slices.Contains(tags, tag) {
					t.Errorf("%s: the guard refuses %04x", m.Key, uint16(tag))
				}
			}
			for _, page := range plan.Pages {
				if !allowedPage(page.Path) || strings.Contains(page.Path, "//") {
					t.Errorf("%s: the guard refuses %s", m.Key, page.Path)
				}
			}
			long := false
			for _, command := range plan.Commands {
				if !slices.Contains([]string{"enable", "terminal length 0", "exit"}, command) && !strings.HasPrefix(command, "show ") ||
					strings.ContainsAny(command, "?;|\r\n\t") || !allowedCommand(command) {
					t.Errorf("%s: %q", m.Key, command)
				}
				long = long || len(command) > 80
			}
			if len(plan.Commands) > 0 && !long {
				t.Errorf("%s: no command is longer than a line", m.Key)
			}
		}
		if _, err := For(m, model.BackendSNMP, []int{m.PortCount + 1}); m.HasBackend(model.BackendSNMP) && !errors.Is(err, model.ErrConfig) {
			t.Errorf("%s: a port too many: %v", m.Key, err)
		}
	}
	m, err := model.GetModel("gsm7252ps")
	if err != nil {
		t.Fatal(err)
	}
	console, err := For(m, model.BackendConsole, nil)
	if err != nil {
		t.Fatal(err)
	}
	if ssh, err := For(m, model.BackendSSH, nil); err != nil || !slices.Equal(console.Commands, ssh.Commands) {
		t.Errorf("the console records %q, %v", console.Commands, err)
	}
}

// The S3300's page for VLANs was captured, so its address is no guess, and it is read
// before those that are.
func TestS3300VLANPageIsNoGuess(t *testing.T) {
	m, err := model.GetModel("gsm7228ps")
	if err != nil {
		t.Fatal(err)
	}
	pages, err := pagesFor(m)
	if err != nil {
		t.Fatal(err)
	}
	at := slices.Index(pages, Page{Path: "/vlanConfiguration.html"})
	guess := slices.IndexFunc(pages, func(p Page) bool { return p.Guessed })
	if at < 0 || guess < at {
		t.Errorf("the page is number %d, the first guess %d: %v", at, guess, pages)
	}
}

// Every script that a captured page about a service, a VLAN or a port loads is in the plan,
// and not as a guess.
func TestThePlanHasTheScriptsOfThePages(t *testing.T) {
	scriptRE := regexp.MustCompile(`(?i)<script[^>]* src=["'](/[^"'?]+\.js)(["'?])`)
	for key, prefix := range map[string]string{"gsm7252ps": "gsm7252ps", "gsm7228ps": "gsm7228ps", "m4300-24x": "m4300_24x", "m4300-16x": "m4300_16x"} {
		m, err := model.GetModel(key)
		if err != nil {
			t.Fatal(err)
		}
		pages, err := pagesFor(m)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, name := range []string{"http_configuration", "https_configuration", "ssh_configuration", "telnet", "portsConfiguration", "portPvidConfiguration", "vlan_configuration_live"} {
			html, err := os.ReadFile("../../webui/testdata/http/" + prefix + "_" + name + ".html")
			if err != nil {
				continue // not all were captured
			}
			for _, script := range scriptRE.FindAllStringSubmatch(string(html), -1) {
				found++
				if script[2] != "?" && !slices.Contains(pages, Page{Path: script[1]}) {
					t.Errorf("%s: %s loads %s, which is not in the plan", key, name, script[1])
				}
			}
		}
		if found == 0 {
			t.Errorf("%s: no captured page names a script", key)
		}
	}
}

// The whole list, in its order, since it decides what one login brings. "?" is before a
// guess. A strange answer ends the recording, so no guess comes before what is known.
func TestWebPlans(t *testing.T) {
	list, err := os.ReadFile("testdata/web_plans.txt")
	if err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	for _, m := range model.Models() {
		if !m.HasBackend(model.BackendHTTP) {
			continue
		}
		pages, err := pagesFor(m)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&got, "%s\n", m.Key)
		guess, guessedScript := false, false
		for _, page := range pages {
			mark, script := " ", strings.HasSuffix(page.Path, ".js")
			if page.Guessed {
				mark = "?"
			}
			fmt.Fprintf(&got, "%s %s\n", mark, page.Path)
			if guess && !page.Guessed || guessedScript && !script {
				t.Errorf("%s: %s comes too late", m.Key, page.Path)
			}
			guess, guessedScript = page.Guessed, page.Guessed && script
		}
	}
	if got.String() != string(list) {
		t.Errorf("the plans changed. If that is meant, change testdata/web_plans.txt too:\n%s", got.String())
	}
}

// Without these two nobody can tell which addresses a switch has over SNMP (IPV6-1).
func TestPlansHaveTheIPv6Tables(t *testing.T) {
	for _, m := range model.Models() {
		if !m.HasBackend(model.BackendSNMP) {
			continue
		}
		plan, err := For(m, model.BackendSNMP, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"1.3.6.1.2.1.4.34.1"}
		if m.SNMPVendorBase != "" {
			want = append(want, m.SNMPVendorBase+".1.2.3")
		}
		for _, oid := range want {
			if !slices.Contains(plan.Tables, oid) {
				t.Errorf("%s: the plan lacks %s", m.Key, oid)
			}
		}
	}
}
