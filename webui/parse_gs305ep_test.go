package webui_test

import (
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/webui"
)

// The values are those that py-netgear-plus records for the same pages.
func TestParsePortStatus(t *testing.T) {
	for file, want := range map[string]string{
		"gs308ep_dashboard.html": "1 a name on up 1000|2 a name on up 1000|3 a name on up 1000|4 a name on up 1000|" +
			"5 - on down -|6 - on down -|7 - on down -|8 a name on up 1000",
		"gs308epp_dashboard.html": "1 a name on down -|2 a name on up 100|3 a name on down -|4 a name on up 100|" +
			"5 a name on up 100|6 a name on up 100|7 a name on up 1000|8 a name on up 1000",
	} {
		ports, err := webui.ParsePortStatus(readFixture(t, "py-netgear-plus/"+file))
		if err != nil {
			t.Errorf("%s: %v", file, err)
		} else if got := portLines(ports); got != want {
			t.Errorf("%s:\ngot  %s\nwant %s", file, got, want)
		}
	}
}

func TestParsePortStatusOfOtherPorts(t *testing.T) {
	page := readFixture(t, "py-netgear-plus/gs308ep_dashboard.html")
	replace := func(pairs ...string) string {
		out := page
		for i := 0; i < len(pairs); i += 2 {
			if !strings.Contains(out, pairs[i]) {
				t.Fatalf("the page has no %q", pairs[i])
			}
			out = strings.Replace(out, pairs[i], pairs[i+1], 1)
		}
		return out
	}
	const (
		up       = `<span class="text-success-1">UP</span>`
		speed    = `class="LinkedSpeed" value="1000M full"`
		noSpeed  = `class="LinkedSpeed" value="No Speed"`
		disabled = "<span>Disable</span>"
	)
	for name, c := range map[string]struct{ page, want string }{
		"disabled":           {replace("<span>Auto</span>", disabled, up, "<span>AVAILABLE</span>", speed, noSpeed), "1 a name off down -"},
		"disabled, own word": {replace("<span>Auto</span>", disabled, up, "<span>DISABLED</span>", speed, noSpeed), "1 a name off down -"},
		"name with entity":   {replace(`class="portName" value="a name"`, `class="portName" value="Tim&#39;s"`), "1 Tim's on up 1000"},
		"forced":             {replace("<span>Auto</span>", "<span>100M half</span>", speed, `class="LinkedSpeed" value="100M half"`), "1 a name on up 100"},
	} {
		ports, err := webui.ParsePortStatus(c.page)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		} else if got := portLines(ports[:1]); got != c.want {
			t.Errorf("%s: got %s, want %s", name, got, c.want)
		}
	}
	for name, changed := range map[string]string{
		"another page":        malformedPage,
		"unknown setting":     replace("<span>Auto</span>", "<span>Sometimes</span>"),
		"unknown state":       replace(up, "<span>MAYBE</span>"),
		"unknown state, down": replace(up, "<span>MAYBE</span>", speed, noSpeed),
		"up without speed":    replace(speed, noSpeed),
		"unknown speed":       replace(speed, `class="LinkedSpeed" value="fast"`),
		"available but fast":  replace(up, "<span>AVAILABLE</span>"),
		"no name":             replace(`class="portName"`, `class="other"`),
		"no speed":            replace(`class="LinkedSpeed"`, `class="other"`),
		"no setting":          replace("ml510", "ml999"),
		"no port":             replace(`class="port" value="1"`, `class="port" value="x"`),
		"port twice":          replace(`class="port" value="2"`, `class="port" value="1"`),
	} {
		_, err := webui.ParsePortStatus(changed)
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		wantErrUnexpectedPage(t, err)
	}
}

func TestParsePortStats(t *testing.T) {
	page := readFixture(t, "py-netgear-plus/gs308ep_portStatistics.html")
	stats, err := webui.ParsePortStats(page)
	if err != nil || len(stats) != 8 {
		t.Fatalf("%d ports, %v", len(stats), err)
	}
	// 540220.07 and 249143.18 million bytes in py-netgear-plus's record.
	if p := stats[0]; p.Port != 1 || *p.RxBytes != 125<<32|3349161166 || *p.TxBytes != 58<<32|35078204 || *p.RxErrors != 0 {
		t.Errorf("port 1 = %d %d %d %d", p.Port, *p.RxBytes, *p.TxBytes, *p.RxErrors)
	}
	if p := stats[0]; p.RxPackets != nil || p.TxPackets != nil || p.TxErrors != nil {
		t.Errorf("port 1 has counters that the page does not have: %+v", p)
	}
	if p := stats[7]; p.Port != 8 || *p.RxBytes != 147<<32|2274983312 {
		t.Errorf("port 8 = %d %d", p.Port, *p.RxBytes)
	}
	errors := strings.Replace(page, `<input type="hidden" value="0">`+"\n"+`<input type="hidden" value="0">`, `<input type="hidden" value="1">`+"\n"+`<input type="hidden" value="2">`, 1)
	if stats, err = webui.ParsePortStats(errors); err != nil || *stats[0].RxErrors != 1<<32|2 {
		t.Errorf("errors of port 1 = %d, %v", *stats[0].RxErrors, err)
	}
	for name, changed := range map[string]string{
		"another page":     malformedPage,
		"half missing":     strings.Replace(page, `<input type="hidden" value="125">`, "", 1),
		"half too many":    strings.Replace(page, `<input type="hidden" value="125">`, `<input type="hidden" value="1"><input type="hidden" value="1">`, 1),
		"more than a half": strings.Replace(page, `value="125"`, `value="4294967296"`, 1),
		"port twice":       strings.Replace(page, "<li><span>2</span>", "<li><span>1</span>", 1),
	} {
		_, err := webui.ParsePortStats(changed)
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		wantErrUnexpectedPage(t, err)
	}
}

func TestParsePortStatusTakesABlankForNoName(t *testing.T) {
	page := strings.ReplaceAll(readFixture(t, "py-netgear-plus/gs308ep_dashboard.html"), "a name", "&nbsp;")
	ports, err := webui.ParsePortStatus(page)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ports {
		if p.Description != nil {
			t.Errorf("port %d has the description %q", p.Port, *p.Description)
		}
	}
}
