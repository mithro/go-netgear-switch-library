package webui

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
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
	_ = c.requestDone(context.Background(), old, sessionLost)
	if !c.isLoggedIn() {
		t.Error("the newer session was discarded")
	}
	_ = c.requestDone(context.Background(), c.sessionGeneration(), sessionLost)
	if c.isLoggedIn() {
		t.Error("the lost session was kept")
	}
}

// Close must not wait for ever for a login that hangs.
func TestCloseGivesUpOnAStuckLogin(t *testing.T) {
	c := NewHTTPClient("switch.invalid", "", HTTPSpecs["gs110emx"])
	c.closeTimeout = 20 * time.Millisecond
	release, err := c.lockLogin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	done := make(chan error, 1)
	go func() { done <- c.Close() }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "left open") {
			t.Errorf("Close() = %v, want the deadline", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("Close is still waiting")
	}
}
