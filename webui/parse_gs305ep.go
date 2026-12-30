package webui

import (
	"fmt"
	htmlpkg "html"
	"regexp"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/adminmode"
	"github.com/mithro/go-netgear-switch-library/model"
)

// The port status and counter pages of the gs305ep, dashboard.cgi and
// portStatistics.cgi.
//
// Nobody has published these pages of a GS305EP. They are read as its sisters
// GS308EP and GS308EPP send them, whose saved pages are in
// testdata/http/py-netgear-plus. Both projects that support all three models read
// them with the same code.

const (
	gs305epDashboardItem = "list_item"
	// gs305epSpeedLabel stands beside the speed setting.
	gs305epSpeedLabel = "ml510"
	// gs305epFlowLabel stands beside the flow control.
	gs305epFlowLabel = "ml322"
)

var (
	gs305epLinkSpeedRE = regexp.MustCompile(`^(\d+)M (?:full|half)$`)
	gs305epStatsItemRE = regexp.MustCompile(`<li><span>(\d{1,3})</span>`)
)

// ParsePortStatus parses the gs305ep port status page (dashboard.cgi).
// SpeedMbps is nil on a port that is down. The name that an operator gave the port
// is its Description, as over NSDP, and Name is nil. SpeedConfig is nil for a
// disabled port.
//
// A port is disabled by its speed setting. No capture has a disabled port; the
// word Disable is from the list that the page offers.
func ParsePortStatus(html string) ([]model.PortStatus, error) {
	items, err := gs305epItems("dashboard.cgi", html, gs305epDashboardItem)
	if err != nil {
		return nil, err
	}
	out := make([]model.PortStatus, 0, len(items))
	for _, item := range items {
		if err := item.needs("header", "portName", gs305epSpeedLabel, "LinkedSpeed"); err != nil {
			return nil, err
		}
		v := item.values
		// The page calls it a name, but an operator types it in.
		s := model.PortStatus{Port: item.port, Description: plusDescription(htmlpkg.UnescapeString(v["portName"]))}
		s.SpeedConfig = textSpeedSetting(v[gs305epSpeedLabel])
		// OFF is from the captures, ON from the page's LED setting.
		if word := v[gs305epFlowLabel]; word == "ON" || word == "OFF" {
			s.FlowControl = model.Ptr(word == "ON")
		}
		adminmode.Set(&s, plusMode(v[gs305epSpeedLabel]))
		speed := gs305epLinkSpeedRE.FindStringSubmatch(v["LinkedSpeed"])
		switch {
		case v["header"] == "UP" && speed != nil:
			s.LinkUp = true
			mbps, err := strconv.Atoi(speed[1])
			if err != nil {
				return nil, errUnexpectedPage("dashboard.cgi: port %d: %v", item.port, err)
			}
			s.SpeedMbps = &mbps
			s.FullDuplex = textDuplex(speed[0])
		case v["LinkedSpeed"] == "No Speed" && (v["header"] == "AVAILABLE" || !s.AdminEnabled):
			// The word of a disabled port is not known. It has no link either way.
		default:
			return nil, errUnexpectedPage("dashboard.cgi: port %d is %q with speed %q, which is not known", item.port, v["header"], v["LinkedSpeed"])
		}
		out = append(out, s)
	}
	if err := adminmode.Check(out); err != nil {
		return nil, errUnexpectedPage("dashboard.cgi: %v", err)
	}
	return out, nil
}

// ParsePortStats parses the gs305ep counter page (portStatistics.cgi). It fills
// RxBytes, TxBytes and RxErrors (CRC errors); the page has no packet counts or
// transmit errors, so those are nil. As on the gs105pe, the counters are in
// hidden inputs.
func ParsePortStats(html string) ([]model.PortStats, error) {
	starts := gs305epStatsItemRE.FindAllStringSubmatchIndex(html, -1)
	if len(starts) == 0 {
		return nil, errUnexpectedPage("portStatistics.cgi: no port")
	}
	out := make([]model.PortStats, 0, len(starts))
	seen := map[string]bool{}
	for i, m := range starts {
		end := len(html)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		number := html[m[2]:m[3]]
		port, err := strconv.Atoi(number)
		if err != nil || seen[number] {
			return nil, errUnexpectedPage("portStatistics.cgi: port %s occurs more than once, or is no number", number)
		}
		seen[number] = true
		stats, err := hiddenCounters(port, html[m[1]:end])
		if err != nil {
			return nil, err
		}
		out = append(out, stats)
	}
	return out, nil
}

// gs305epItem is one port on a page that is a list of them.
type gs305epItem struct {
	page   string
	port   int
	values map[string]string // what the page carries or shows, by name
	twice  map[string]bool   // shown with two different texts, as layout classes are
}

var gs305epLabelRE = regexp.MustCompile(`^ml\d+$`)

// gs305epItems splits a page into its ports. kind is the class of their list
// items.
func gs305epItems(page, html, kind string) ([]gs305epItem, error) {
	var parts [][]htmlTag
	for _, tag := range htmlTags(html) {
		switch {
		case tag.name == "li" && tag.hasClass(kind):
			parts = append(parts, nil)
		case len(parts) > 0:
			parts[len(parts)-1] = append(parts[len(parts)-1], tag)
		}
	}
	if len(parts) == 0 {
		return nil, errUnexpectedPage("%s: no port (list item of class %s)", page, kind)
	}
	out := make([]gs305epItem, 0, len(parts))
	seen := map[int]bool{}
	for _, part := range parts {
		values, twice, err := gs305epValues(part)
		if err != nil {
			return nil, errUnexpectedPage("%s: a port %v", page, err)
		}
		port, err := strconv.Atoi(values["port"])
		if err != nil {
			return nil, errUnexpectedPage("%s: a port with the number %q", page, values["port"])
		}
		if seen[port] {
			return nil, errUnexpectedPage("%s: port %d occurs more than once", page, port)
		}
		seen[port] = true
		out = append(out, gs305epItem{page: page, port: port, values: values, twice: twice})
	}
	return out, nil
}

// gs305epValues returns what the tags of one port carry or show. The name of a
// value is a class of its tag, the ml number shown before it, or "header" for the
// word beside the port: the link, the PoE state or the PoE mode.
//
// The page keeps a setting in one hidden input. An input that disagrees with
// another tag of its name is an error.
func gs305epValues(tags []htmlTag) (map[string]string, map[string]bool, error) {
	values, twice, hidden := map[string]string{}, map[string]bool{}, map[string]bool{}
	put := func(name, value string, input bool) error {
		old, seen := values[name]
		hidden[name] = hidden[name] || input
		if seen && old != value {
			if hidden[name] {
				return fmt.Errorf("has two values of %s, %q and %q", name, old, value)
			}
			twice[name] = true
		}
		values[name] = value
		return nil
	}
	for i, tag := range tags {
		input := tag.name == "input"
		value, ok := tag.attrs["value"]
		if tag.name == "span" && tag.plain {
			value, ok = tag.text, true
		} else if !input {
			ok = false
		}
		if !ok {
			continue
		}
		names := tag.classes()
		if i > 0 && !input && (tags[i-1].hasClass("poe-power-mode") || tags[i-1].hasClass("padding_r_18")) {
			names = append(names, "header")
		}
		for _, name := range names {
			if err := put(name, strings.TrimSpace(value), input); err != nil {
				return nil, nil, err
			}
		}
		if gs305epLabelRE.MatchString(tag.text) && i+2 < len(tags) && tags[i+1].name == "div" && tags[i+2].name == "span" && tags[i+2].plain {
			if err := put(tag.text, tags[i+2].text, false); err != nil {
				return nil, nil, err
			}
		}
	}
	return values, twice, nil
}

func (i gs305epItem) needs(names ...string) error {
	for _, name := range names {
		if _, ok := i.values[name]; !ok {
			return errUnexpectedPage("%s: port %d has no %s", i.page, i.port, name)
		}
		if i.twice[name] {
			return errUnexpectedPage("%s: port %d shows two different values of %s", i.page, i.port, name)
		}
	}
	return nil
}
