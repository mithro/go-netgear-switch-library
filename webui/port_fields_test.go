package webui_test

import (
	"fmt"
	"maps"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// portFields is what a port page says beside link and name, on one line.
func portFields(p model.PortStatus) string {
	word := func(v *bool, yes, no string) string {
		if v == nil {
			return "-"
		}
		if *v {
			return yes
		}
		return no
	}
	speed, set := "-", "-"
	if p.SpeedMbps != nil {
		speed = fmt.Sprint(*p.SpeedMbps)
	}
	if p.SpeedConfig != nil {
		set = p.SpeedConfig.String()
	}
	return fmt.Sprintf("%s %s, set %s, flow %s, now %s", speed, word(p.FullDuplex, "full", "half"), set,
		word(p.FlowControl, "on", "off"), word(p.FlowControlActive, "on", "off"))
}

// TestPortFieldsOfCaptures counts the ports of every captured page by what it says.
func TestPortFieldsOfCaptures(t *testing.T) {
	for _, tt := range []struct {
		fixture string
		parse   func(string) ([]model.PortStatus, error)
		want    map[string]int
	}{
		{"gsm7252ps_portsConfiguration.html", webui.ParseXEPortStatus, map[string]int{
			"- -, set auto, flow -, now -": 18, "- -, set 10000M full-duplex, flow -, now -": 1,
			"100 full, set auto, flow -, now -": 4, "1000 -, set auto, flow -, now -": 26,
			"10000 full, set 10000M full-duplex, flow -, now -": 3}},
		{"gsm7228ps_portsConfiguration.html", webui.ParseXEPortStatus, map[string]int{
			"- -, set 10000M full-duplex, flow off, now -":        1,
			"- -, set auto, flow off, now -":                      49,
			"1000 -, set auto, flow off, now -":                   1,
			"10000 full, set 10000M full-duplex, flow off, now -": 1}},
		{"m4300_ports.html", webui.ParseM4300PortStatus, map[string]int{
			"- -, set auto, flow off, now -":                      11,
			"100 full, set auto, flow off, now -":                 1,
			"1000 -, set auto, flow off, now -":                   4,
			"10000 full, set 10000M full-duplex, flow off, now -": 4,
			"10000 full, set auto, flow off, now -":               4}},
		{"m4300_16x_portsConfiguration.html", webui.ParseM4300PortStatus, map[string]int{
			"- -, set auto, flow off, now -":        12,
			"1000 -, set auto, flow off, now -":     1,
			"10000 full, set auto, flow off, now -": 3}},
		{"gs728tpp_ports.xml", webui.ParseGoAheadPorts, map[string]int{
			"- -, set 1000M full-duplex, flow off, now -":         2,
			"- -, set auto, flow off, now -":                      19,
			"100 full, set auto, flow off, now off":               3,
			"1000 full, set 1000M full-duplex, flow off, now off": 2,
			"1000 full, set auto, flow off, now off":              2}},
		{"gs110emx_port_settings.html", webui.ParseGS110EMXPortStatus, map[string]int{
			"- -, set auto, flow on, now -":        6,
			"100 full, set auto, flow on, now -":   1,
			"1000 full, set auto, flow on, now -":  1,
			"10000 full, set auto, flow on, now -": 2}},
		{"gs105pe_status.html", webui.ParseGS105PEPortStatus, map[string]int{
			"- -, set auto, flow off, now -":    3,
			"100 -, set auto, flow off, now -":  1,
			"1000 -, set auto, flow off, now -": 1}},
		{"py-netgear-plus/gs105pe_status.html", webui.ParseGS105PEPortStatus, map[string]int{
			"- -, set auto, flow off, now -":    1,
			"100 -, set auto, flow off, now -":  1,
			"1000 -, set auto, flow off, now -": 3}},
		{"py-netgear-plus/gs308ep_dashboard.html", webui.ParsePortStatus, map[string]int{
			"- -, set auto, flow off, now -":       3,
			"1000 full, set auto, flow off, now -": 5}},
		{"py-netgear-plus/gs308epp_dashboard.html", webui.ParsePortStatus, map[string]int{
			"- -, set auto, flow off, now -":       2,
			"100 full, set auto, flow off, now -":  4,
			"1000 full, set auto, flow off, now -": 2}},
	} {
		ports, err := tt.parse(readFixture(t, tt.fixture))
		if err != nil {
			t.Errorf("%s: %v", tt.fixture, err)
			continue
		}
		got := map[string]int{}
		for _, p := range ports {
			got[portFields(p)]++
		}
		if !maps.Equal(got, tt.want) {
			t.Errorf("%s:\n got %#v\nwant %#v", tt.fixture, got, tt.want)
		}
	}
}

// TestPortFieldsOfOtherWords changes the first port of a captured page to what no
// capture has.
func TestPortFieldsOfOtherWords(t *testing.T) {
	for _, tt := range []struct {
		fixture string
		parse   func(string) ([]model.PortStatus, error)
		// change is pairs of an old and a new text; only the first place changes.
		change []string
		want   string
	}{
		{"gsm7252ps_portsConfiguration.html", webui.ParseXEPortStatus,
			[]string{`v_1_2_8 VALUE="Auto"`, `v_1_2_8 VALUE="100 Mbps Half Duplex"`}, "1000 -, set 100M half-duplex, flow -, now -"},
		{"gsm7252ps_portsConfiguration.html", webui.ParseXEPortStatus,
			[]string{`v_1_2_8 VALUE="Auto"`, `v_1_2_8 VALUE="Fast"`}, "1000 -, set -, flow -, now -"},
		{"gsm7228ps_portsConfiguration.html", webui.ParseXEPortStatus,
			[]string{`v_1_2_7 VALUE="Enable"`, `v_1_2_7 VALUE="Disable"`,
				`v_1_2_17 VALUE="Auto"`, `v_1_2_17 VALUE="100M"`, `v_1_2_18 VALUE="Auto"`, `v_1_2_18 VALUE="Half"`,
				`v_1_2_20 VALUE="Disable"`, `v_1_2_20 VALUE="Enable"`}, "- -, set 100M half-duplex, flow on, now -"},
		{"gsm7228ps_portsConfiguration.html", webui.ParseXEPortStatus,
			[]string{`v_1_2_18 VALUE="Auto"`, `v_1_2_18 VALUE="Full"`, `v_1_2_20 VALUE="Disable"`, `v_1_2_20 VALUE="Maybe"`},
			"- -, set -, flow -, now -"},
		// One Auto beside an empty cell, or without the other cell, says nothing.
		{"gsm7228ps_portsConfiguration.html", webui.ParseXEPortStatus,
			[]string{`v_1_2_17 VALUE="Auto"`, `v_1_2_17 VALUE=""`}, "- -, set -, flow off, now -"},
		{"gsm7228ps_portsConfiguration.html", webui.ParseXEPortStatus,
			[]string{`v_1_2_18 VALUE="Auto"`, `v_1_2_18 VALUE=""`}, "- -, set -, flow off, now -"},
		{"gsm7228ps_portsConfiguration.html", webui.ParseXEPortStatus,
			[]string{`v_1_2_17 VALUE="Auto"`, `v_1_2_99 VALUE="Auto"`}, "- -, set -, flow off, now -"},
		{"gsm7228ps_portsConfiguration.html", webui.ParseXEPortStatus,
			[]string{`v_1_2_18 VALUE="Auto"`, `v_1_2_99 VALUE="Auto"`}, "- -, set -, flow off, now -"},
		{"m4300_ports.html", webui.ParseM4300PortStatus,
			[]string{`v_1_2_14 VALUE="Auto"`, `v_1_2_14 VALUE=""`}, "10000 full, set -, flow off, now -"},
		{"m4300_ports.html", webui.ParseM4300PortStatus,
			[]string{`v_1_2_15 VALUE="Auto"`, `v_1_2_15 VALUE=""`}, "10000 full, set -, flow off, now -"},
		{"m4300_ports.html", webui.ParseM4300PortStatus,
			[]string{`VALUE="Auto">Auto</TD><!-- baseport_PortSpeed -->`, `VALUE="Auto">Auto</TD>`}, "10000 full, set -, flow off, now -"},
		{"m4300_ports.html", webui.ParseM4300PortStatus,
			[]string{`VALUE="Auto"></TD><!-- baseport_PortDuplex -->`, `VALUE="Auto"></TD>`}, "10000 full, set -, flow off, now -"},
		// A speed without a duplex, and no text at all.
		{"gsm7252ps_portsConfiguration.html", webui.ParseXEPortStatus,
			[]string{`v_1_2_8 VALUE="Auto"`, `v_1_2_8 VALUE="1000 Mbps"`}, "1000 -, set -, flow -, now -"},
		{"gsm7252ps_portsConfiguration.html", webui.ParseXEPortStatus,
			[]string{`v_1_2_8 VALUE="Auto"`, `v_1_2_8 VALUE=""`}, "1000 -, set -, flow -, now -"},
		// A speed is only fixed without auto-negotiation, and Auto only with it.
		{"m4300_ports.html", webui.ParseM4300PortStatus,
			[]string{`v_1_2_14 VALUE="Auto"`, `v_1_2_14 VALUE="100"`, `v_1_2_15 VALUE="Auto"`, `v_1_2_15 VALUE="Full"`}, "10000 full, set -, flow off, now -"},
		{"m4300_ports.html", webui.ParseM4300PortStatus,
			[]string{`v_1_2_8 VALUE="Enable"`, `v_1_2_8 VALUE="Disable"`}, "10000 full, set -, flow off, now -"},
		{"m4300_ports.html", webui.ParseM4300PortStatus,
			[]string{`v_1_2_8 VALUE="Enable"`, `v_1_2_8 VALUE="Perhaps"`}, "10000 full, set -, flow off, now -"},
		{"gsm7228ps_portsConfiguration.html", webui.ParseXEPortStatus,
			[]string{`v_1_2_17 VALUE="Auto"`, `v_1_2_17 VALUE="100"`, `v_1_2_18 VALUE="Auto"`, `v_1_2_18 VALUE="Full"`}, "- -, set -, flow off, now -"},
		// The two words that the page offers beside Disable.
		{"m4300_ports.html", webui.ParseM4300PortStatus,
			[]string{`v_1_2_20 VALUE="Disable"`, `v_1_2_20 VALUE="Symmetric"`}, "10000 full, set auto, flow on, now -"},
		{"m4300_ports.html", webui.ParseM4300PortStatus,
			[]string{`v_1_2_20 VALUE="Disable"`, `v_1_2_20 VALUE="Asymmetric"`}, "10000 full, set auto, flow on, now -"},
		// On in the setting, off on the link, and the other way round.
		{"gs728tpp_ports.xml", webui.ParseGoAheadPorts,
			[]string{"<flowControlAdminType>2<", "<flowControlAdminType>1<", "<linkState>2<", "<linkState>1<"}, "1000 -, set auto, flow on, now off"},
		{"gs728tpp_ports.xml", webui.ParseGoAheadPorts,
			[]string{"<flowControlOperType>2<", "<flowControlOperType>1<", "<linkState>2<", "<linkState>1<"}, "1000 -, set auto, flow off, now on"},
		// Without a link nothing is in use.
		{"gs728tpp_ports.xml", webui.ParseGoAheadPorts,
			[]string{"<flowControlOperType>2<", "<flowControlOperType>1<"}, "- -, set auto, flow off, now -"},
		{"gs110emx_port_settings.html", webui.ParseGS110EMXPortStatus,
			[]string{`id="an" sel="select">Auto`, `id="an" sel="select">10M Half`, `id="fc" sel="select">Enable`, `id="fc" sel="select">Disable`},
			"- -, set 10M half-duplex, flow off, now -"},
		{"gs110emx_port_settings.html", webui.ParseGS110EMXPortStatus,
			[]string{`id="an" sel="select">Auto`, `id="an" sel="select">Disable`}, "- -, set -, flow on, now -"},
		{"py-netgear-plus/gs308ep_dashboard.html", webui.ParsePortStatus,
			[]string{`value="1000M full"`, `value="100M half"`, "<span>1000M full", "<span>100M half", "<span>Auto</span>", "<span>100M half</span>",
				"ml322</span></div>\n<div>\n<span>OFF<", "ml322</span></div>\n<div>\n<span>ON<"}, "100 half, set 100M half-duplex, flow on, now -"},
		{"py-netgear-plus/gs308ep_dashboard.html", webui.ParsePortStatus,
			[]string{"ml322</span></div>\n<div>\n<span>OFF<", "ml322</span></div>\n<div>\n<span>MAYBE<"}, "1000 full, set auto, flow -, now -"},
	} {
		page := readFixture(t, tt.fixture)
		for i := 0; i < len(tt.change); i += 2 {
			if !strings.Contains(page, tt.change[i]) {
				t.Fatalf("%s: the capture has no %q", tt.fixture, tt.change[i])
			}
			page = strings.Replace(page, tt.change[i], tt.change[i+1], 1)
		}
		ports, err := tt.parse(page)
		if err != nil {
			t.Errorf("%s with %q: %v", tt.fixture, tt.change, err)
			continue
		}
		if got := portFields(ports[0]); got != tt.want {
			t.Errorf("%s with %q:\n got %s\nwant %s", tt.fixture, tt.change, got, tt.want)
		}
	}
}
