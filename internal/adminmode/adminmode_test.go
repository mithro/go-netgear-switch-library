package adminmode

import (
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestModes(t *testing.T) {
	for _, tt := range []struct {
		mode        Mode
		on, unknown bool
		text        string
		seen        any
	}{
		{Word(" Enable "), true, false, "", true},
		{Word("Disable"), false, false, "", false},
		{Word("D-Disable"), false, false, "D-Disable", "D-Disable"},
		{Word("NA"), true, true, "NA", "NA"},
		{Word(" "), true, true, "", nil},
		{Number(1), true, false, "", true},
		{Number(2), false, false, "", false},
		{Number(3), false, false, "testing", "testing"},
		{Number(0), true, true, "0", "0"},
	} {
		var p model.PortStatus
		Set(&p, tt.mode)
		if p.AdminEnabled != tt.on || p.AdminUnknown != tt.unknown || p.AdminText != tt.text || Seen(&p) != tt.seen {
			t.Errorf("%+v gives %+v and %v, want %+v", tt.mode, p, Seen(&p), tt)
		}
		// Only the plain words confirm a write.
		for _, on := range []bool{true, false} {
			if got, want := Confirms(&p, on), tt.seen == on; got != want {
				t.Errorf("%+v confirms %v: %v, want %v", p, on, got, want)
			}
		}
		if said := Said(&p); (said == "") != (tt.text == "") || !strings.Contains(said, tt.text) {
			t.Errorf("%+v is said as %q", p, said)
		}
	}
	if Confirms(nil, false) || Seen(nil) != nil || Said(nil) != "" {
		t.Error("no port confirms or shows something")
	}
}

// The word comes from the switch, or from whoever answers in its place.
func TestTextIsHarmless(t *testing.T) {
	var p model.PortStatus
	Set(&p, Word("\x1b[31mN\nA\u202e\u00e9"))
	if p.AdminText != "?[31mN?A?\u00e9" {
		t.Errorf("AdminText = %q", p.AdminText)
	}
	Set(&p, Word(strings.Repeat("\u00e9", 3000)))
	if p.AdminText != strings.Repeat("\u00e9", 40)+"..." {
		t.Errorf("a long word gives %q", p.AdminText)
	}
}

func TestCheck(t *testing.T) {
	ports := make([]model.PortStatus, 3)
	for i := range ports {
		ports[i].Port = i + 1
	}
	Set(&ports[0], Mode{})
	Set(&ports[1], Word("NA"))
	Set(&ports[2], Word("Maybe"))
	if err := Check(ports); err == nil || !strings.Contains(err.Error(), `port 2 has "NA"`) {
		t.Errorf("Check without a known word = %v, want the first odd one", err)
	}
	Set(&ports[2], Word("D-Disable"))
	if err := Check(ports); err != nil {
		t.Errorf("Check with a known word: %v", err)
	}
	if err := Check(nil); err != nil {
		t.Errorf("Check of no port: %v", err)
	}
}
