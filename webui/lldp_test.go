package webui_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// Every captured neighbour has a MAC address as its chassis ID, and on the managed
// models' pages every one but a small PoE switch has a management address.
func TestLLDPOfCaptures(t *testing.T) {
	for _, c := range []struct {
		fixture          string
		parse            func(string) ([]model.LLDPNeighbor, error)
		rows, addresses  int
		portKinds, texts int
	}{
		{"gsm7252ps_lldpRemoteInventory.html", webui.ParseXELLDP, 31, 30, 0, 0},
		{"gsm7228ps_lldpRemoteInventory.html", webui.ParseXELLDP, 2, 2, 0, 0},
		{"m4300_lldpRemoteInventory.html", webui.ParseXELLDP, 11, 11, 0, 0},
		{"m4300_16x_lldpRemoteInventory.html", webui.ParseXELLDP, 4, 4, 0, 0},
		{"gs728tpp_lldp.xml", webui.ParseGoAheadLLDP, 4, 0, 4, 4},
	} {
		got, err := c.parse(readFixture(t, c.fixture))
		if err != nil {
			t.Fatal(err)
		}
		addresses, portKinds, texts := 0, 0, 0
		for _, n := range got {
			if n.RemoteChassisIDKind == nil || *n.RemoteChassisIDKind != "mac-address" {
				t.Errorf("%s: port %d has a chassis ID of kind %v", c.fixture, n.LocalPort, n.RemoteChassisIDKind)
			}
			addresses += len(n.RemoteMgmtAddresses)
			if n.RemotePortIDKind != nil {
				portKinds++
			}
			if n.RemoteSysDesc != nil && n.RemoteCapabilities != nil && n.RemoteCapabilitiesEnabled != nil {
				texts++
			}
		}
		if len(got) != c.rows || addresses != c.addresses || portKinds != c.portKinds || texts != c.texts {
			t.Errorf("%s: %d neighbours, %d addresses, %d kinds of port ID, %d descriptions", c.fixture, len(got), addresses, portKinds, texts)
		}
	}
	got, _ := webui.ParseGoAheadLLDP(readFixture(t, "gs728tpp_lldp.xml"))
	n := got[0]
	if !strings.HasPrefix(*n.RemoteSysDesc, "Debian GNU/Linux 13") || *n.RemotePortIDKind != "mac-address" ||
		!slices.Equal(n.RemoteCapabilities, []string{"bridge", "wlan-access-point", "router", "station-only"}) ||
		!slices.Equal(n.RemoteCapabilitiesEnabled, []string{"wlan-access-point"}) {
		t.Errorf("got %+v", n)
	}
}

// TestLLDPOtherKinds changes the first neighbour of a capture.
func TestLLDPOtherKinds(t *testing.T) {
	const chassis = "<deviceIDSubtype>4</deviceIDSubtype>\n<deviceID>2c:cf:67:bb:49:a1<"
	for _, c := range []struct {
		fixture, old, change string
		parse                func(string) ([]model.LLDPNeighbor, error)
		kind, id             string // "" is an error
	}{
		{"gs728tpp_lldp.xml", chassis, "<deviceIDSubtype>7</deviceIDSubtype>\n<deviceID>ab:cd<", webui.ParseGoAheadLLDP, "local", "ab:cd"},
		{"gs728tpp_lldp.xml", chassis, "<deviceIDSubtype>9</deviceIDSubtype>\n<deviceID>ab<", webui.ParseGoAheadLLDP, "unknown (9)", "ab"},
		{"gs728tpp_lldp.xml", chassis, "<deviceIDSubtype>x</deviceIDSubtype>\n<deviceID>ab<", webui.ParseGoAheadLLDP, "", ""},
		{"gs728tpp_lldp.xml", "<advertisedPortIDSubtype>3</", "<advertisedPortIDSubtype>x</", webui.ParseGoAheadLLDP, "", ""},
		{"gs728tpp_lldp.xml", "Supported>0011", "Supported>0012", webui.ParseGoAheadLLDP, "", ""},
		{"gs728tpp_lldp.xml", "Enabled>0001", "Enabled>yes1", webui.ParseGoAheadLLDP, "", ""},
		{"gsm7228ps_lldpRemoteInventory.html", `v_1_1_6 VALUE="MAC Address"`, `v_1_1_6 VALUE="Interface Name" x="`, webui.ParseXELLDP, "interface-name", "E0:91:F5:0C:D6:DB"},
		{"gsm7228ps_lldpRemoteInventory.html", `v_1_1_7 VALUE="E0:91`, `v_1_1_7 VALUE="e0:91`, webui.ParseXELLDP, "mac-address", "E0:91:F5:0C:D6:DB"},
	} {
		page := readFixture(t, c.fixture)
		if !strings.Contains(page, c.old) {
			t.Fatalf("%s has no %q", c.fixture, c.old)
		}
		got, err := c.parse(strings.Replace(page, c.old, c.change, 1))
		switch {
		case c.kind == "":
			if !errors.Is(err, model.ErrHTTPUnexpectedPage) {
				t.Errorf("%q: %v, want an unexpected page", c.change, err)
			}
		case err != nil:
			t.Errorf("%q: %v", c.change, err)
		case *got[0].RemoteChassisIDKind != c.kind || *got[0].RemoteChassisID != c.id:
			t.Errorf("%q: %s %s, want %s %s", c.change, *got[0].RemoteChassisIDKind, *got[0].RemoteChassisID, c.kind, c.id)
		}
	}
	// Letters in an ID that is not a MAC address keep their case.
	page := strings.NewReplacer(`v_1_1_6 VALUE="MAC Address"`, `v_1_1_6 VALUE="Local"`, "E0:91:F5:0C:D6:DB", "Room-a").
		Replace(readFixture(t, "gsm7228ps_lldpRemoteInventory.html"))
	got, err := webui.ParseXELLDP(page)
	if err != nil || *got[0].RemoteChassisID != "Room-a" {
		t.Errorf("got %v, %v, want Room-a", got, err)
	}
}

// On the GSM7252PS a quote in a name may add cells. Each of these made a neighbour
// vanish, changed one or added one.
func TestLLDPForgedCells(t *testing.T) {
	page := readFixture(t, "gsm7252ps_lldpRemoteInventory.html")
	last := strings.LastIndex(page, "NAME=1.30.31.v_1_1_8 VALUE=\"")
	if last < 0 {
		t.Fatal("no last name in the capture")
	}
	for name, cells := range map[string]string{
		"hidden and renamed": `NAME=1.0.31.v_1_1_1 VALUE="lag 1" NAME=1.1.31.v_1_1_8 VALUE="FAKE"`,
		"same text":          `NAME=1.0.31.v_1_1_1 VALUE="1/0/1"`,
		"one more row":       `NAME=1.31.31.v_1_1_1 VALUE="1/0/9"`,
		"other total":        `NAME=1.31.32.v_1_1_1 VALUE="1/0/9"`,
		"existing row":       `NAME=1.5.32.v_1_1_1 VALUE="1/0/9"`,
		"other unit":         `NAME=2.0.31.v_1_1_1 VALUE="1/0/9"`,
		"longer name":        `NAME=1.0.0.31.v_1_1_1 VALUE="1/0/9"`,
	} {
		forged := page[:last] + strings.Replace(page[last:], `VALUE="`, `VALUE="x" `+cells+` y="`, 1)
		if got, err := webui.ParseXELLDP(forged); !errors.Is(err, model.ErrHTTPUnexpectedPage) {
			t.Errorf("%s: %d neighbours and %v, want an unexpected page", name, len(got), err)
		}
	}
	missing := strings.ReplaceAll(page, "NAME=1.4.31.v_", "NAME=1.4.31.w_")
	if _, err := webui.ParseXELLDP(missing); !errors.Is(err, model.ErrHTTPUnexpectedPage) {
		t.Errorf("a row is missing: %v, want an unexpected page", err)
	}
	if _, err := webui.ParseXELLDP(strings.Replace(page, "NAME=1.4.31.v_1_1_1 ", "NAME=x ", 1)); !errors.Is(err, model.ErrHTTPUnexpectedPage) {
		t.Errorf("a row has no port: %v, want an unexpected page", err)
	}
}

// The other pages with cells of that kind that show texts are checked the same way.
func TestForgedCellsOnOtherPages(t *testing.T) {
	for fixture, parse := range map[string]func(string) error{
		"gsm7228ps_portsConfiguration.html":   func(s string) error { _, err := webui.ParseXEPortStatus(s); return err },
		"gsm7252ps_vlanStatus.html":           func(s string) error { _, err := webui.ParseXEVlans(s); return err },
		"gsm7228ps_vlanStatus.html":           func(s string) error { _, err := webui.ParseS3300Vlans(s); return err },
		"gsm7252ps_user_management.html":      func(s string) error { _, err := webui.ParseXUIUsers(s); return err },
		"gsm7252ps_syslog_configuration.html": func(s string) error { _, err := webui.ParseXUISyslog(s); return err },
	} {
		page := readFixture(t, fixture)
		if err := parse(page); err != nil {
			t.Errorf("%s: %v", fixture, err)
		}
		first := strings.Index(page, "NAME=1.0.")
		cell := page[first : first+strings.Index(page[first:], " ")]
		if err := parse(page + cell + ` VALUE="1"`); !errors.Is(err, model.ErrHTTPUnexpectedPage) {
			t.Errorf("%s with %s twice: %v, want an unexpected page", fixture, cell, err)
		}
	}
}
