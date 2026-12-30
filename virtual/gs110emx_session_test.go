package virtual

// A GS110EMX holds only a few web sessions and refuses new logins when they
// are taken. Measured on 14 October 2026 on firmware 1.0.2.8.

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

const (
	emxSysinfo = "/iss/specific/sysInfo.html"
	emxPVID    = "/iss/specific/vlan_pvidsetting.html"
)

func emxSessions(t *testing.T, slots int) (*HTTPFace, func() *webui.HTTPClient) {
	t.Helper()
	st := SeedGS110EMX()
	st.HTTPMaxSessions = slots
	addr, face := startHTTPFace(t, st, webui.HTTPSpecs["gs110emx"], "password")
	return face, func() *webui.HTTPClient {
		return webui.NewHTTPClient(addr, "password", webui.HTTPSpecs["gs110emx"])
	}
}

func (f *HTTPFace) heldSessions() int {
	f.state.LockState()
	defer f.state.UnlockState()
	return len(f.sessions)
}

func TestGS110EMXSessionPagesMatchCaptures(t *testing.T) {
	if got := RenderGS110EMXSessionLost(); got != emxCapture(t, "session_lost") {
		t.Error("session-lost page differs from the capture")
	}
	want := emxCapture(t, "login_sessions_full")
	rand := regexp.MustCompile(`id='rand' value="(\d+)"`).FindStringSubmatch(want)
	if rand == nil {
		t.Fatal("the capture has no rand")
	}
	if got := RenderGS110EMXLogin(rand[1], GS110EMXSessionsFull); got != want {
		t.Error("sessions-full page differs from the capture")
	}
}

func TestGS110EMXFullSessionTableRefusesLogin(t *testing.T) {
	_, client := emxSessions(t, 1)
	ctx := context.Background()
	first, second := client(), client()
	if err := first.Login(ctx); err != nil {
		t.Fatal(err)
	}
	err := second.Login(ctx)
	if !errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), GS110EMXSessionsFull) || strings.Contains(err.Error(), "check password") {
		t.Errorf("error = %v, want the switch's own words", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	if err := second.Login(ctx); err != nil {
		t.Errorf("login after a slot was freed: %v", err)
	}
}

func TestGS110EMXCloseFreesTheSlot(t *testing.T) {
	face, client := emxSessions(t, 1)
	for range 4 {
		c := client()
		if _, err := c.GetPage(context.Background(), emxSysinfo); err != nil {
			t.Fatal(err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if n := face.heldSessions(); n != 0 {
		t.Errorf("%d sessions still held", n)
	}
	// Closing a client that never logged in asks the switch nothing.
	if err := client().Close(); err != nil {
		t.Error(err)
	}
}

func TestGS110EMXDeadSessionIsReported(t *testing.T) {
	face, client := emxSessions(t, 2)
	ctx := context.Background()
	c := client()
	drop := func() {
		t.Helper()
		if err := c.Login(ctx); err != nil {
			t.Fatal(err)
		}
		face.state.LockState()
		face.sessions = nil // as an idle-out does
		face.state.UnlockState()
	}
	drop()
	if _, err := c.GetPage(ctx, emxSysinfo); !errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), "session lost") {
		t.Errorf("read error = %v, want a lost session", err)
	}
	if _, err := c.GetPage(ctx, emxSysinfo); err != nil {
		t.Errorf("the next read should log in again: %v", err)
	}
	drop()
	pvids := face.state.Snapshot().Pvids
	_, err := c.PostForm(ctx, emxPVID, map[string]string{"PORT_NO": "2;", "PORT_PVID": "90", "ACTION": "Apply"})
	if !errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), "NOT applied and NOT re-sent") {
		t.Errorf("write error = %v, want a lost session", err)
	}
	if got := face.state.Snapshot().Pvids[2]; got != pvids[2] {
		t.Errorf("port 2 PVID = %d, want it unchanged at %d", got, pvids[2])
	}
}
