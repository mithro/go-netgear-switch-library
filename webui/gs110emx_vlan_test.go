package webui

import (
	"strings"
	"testing"
)

func TestParseGS110EMXErrMsgBoundsDeviceText(t *testing.T) {
	page := func(v string) string {
		return `<input type="hidden" name="errMsg" id="errMsg" value="` + v + `" disabled>`
	}
	for in, want := range map[string]string{
		"":                                      "",
		"Port 3 is not a member of VLAN 4001!":  "Port 3 is not a member of VLAN 4001!",
		"can&#39;t &lt;b&gt;do&lt;/b&gt; `x`\n": "can't b do /b x",
		strings.Repeat("a", 300):                strings.Repeat("a", 197) + "...",
	} {
		if got := ParseGS110EMXErrMsg(page(in)); got != want {
			t.Errorf("ParseGS110EMXErrMsg(%q) = %q, want %q", in, got, want)
		}
	}
	if got := ParseGS110EMXErrMsg("<html>"); got != "" {
		t.Errorf("a page with no errMsg gave %q", got)
	}
}

// A late reply about an old session must not discard the one that replaced it.
func TestSessionLostIgnoresAnOldSession(t *testing.T) {
	c := NewHTTPClient("switch.invalid", "", HTTPSpecs["gs110emx"])
	c.setLoggedIn("old", "")
	old := c.sessionGeneration()
	c.setLoggedIn("new", "")
	c.sessionLost(old)
	if !c.isLoggedIn() {
		t.Error("the newer session was discarded")
	}
	c.sessionLost(c.sessionGeneration())
	if c.isLoggedIn() {
		t.Error("the lost session was kept")
	}
}
