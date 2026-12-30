package webui

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/internal/poe"
	"github.com/mithro/go-netgear-switch-library/model"
)

// The two PoE pages of the gs305ep, getPoePortStatus.cgi and PoEPortConfig.cgi.
//
// Nobody has captured them for this library. What is known comes from the ntgrrc
// project, whose saved pages are in testdata/http/ntgrrc: pages of a real GS305EP
// and GS308EPP, of unknown firmware. The labels, the answers and the codes of a
// change are those that ntgrrc and the py-netgear-plus project both use, but for
// DISCONNECT_TYP: see settings.

const (
	gs305epStatusItem = "poePortStatusListItem"
	gs305epConfigItem = "poePortSettingListItem"
	// gs305epPowerLabel stands beside the output power, in watts. The page's
	// script turns the ml numbers into words.
	gs305epPowerLabel = "ml574"
	// gs305epPoEDone is the whole answer to a change that was made.
	gs305epPoEDone = "SUCCESS"
)

var (
	gs305epLabelRE = regexp.MustCompile(`^ml\d+$`)
	gs305epClassRE = regexp.MustCompile(`^ml003@(\d)@$`)
)

// gs305epPoEItem is one port of either page.
type gs305epPoEItem struct {
	page   string
	port   int
	values map[string]string // what the page carries or shows, by name
}

// gs305epPoEItems splits a page into its ports. kind is the class of their list
// items.
func gs305epPoEItems(page, html, kind string) ([]gs305epPoEItem, error) {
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
		return nil, errUnexpectedPage("%s: no PoE port (list item of class %s)", page, kind)
	}
	out := make([]gs305epPoEItem, 0, len(parts))
	seen := map[int]bool{}
	for _, part := range parts {
		values, err := gs305epValues(part)
		if err != nil {
			return nil, errUnexpectedPage("%s: a PoE port %v", page, err)
		}
		port, err := strconv.Atoi(values["port"])
		if err != nil {
			return nil, errUnexpectedPage("%s: a PoE port with the number %q", page, values["port"])
		}
		if seen[port] {
			return nil, errUnexpectedPage("%s: PoE port %d occurs more than once", page, port)
		}
		seen[port] = true
		out = append(out, gs305epPoEItem{page: page, port: port, values: values})
	}
	return out, nil
}

// gs305epValues returns what the tags of one port carry or show. The name of a
// value is a class of its tag, the ml number shown before it, or "header" for the
// word beside the port: the state on one page, the power mode on the other.
func gs305epValues(tags []htmlTag) (map[string]string, error) {
	values := map[string]string{}
	for i, tag := range tags {
		value, ok := tag.attrs["value"]
		switch {
		case tag.name == "input" && ok:
		case tag.name == "span" && tag.plain:
			value = tag.text
		default:
			continue
		}
		plainSpan := func(at int) bool { return at < len(tags) && tags[at].name == "span" && tags[at].plain }
		if i > 0 && tags[i-1].hasClass("poe-power-mode") && plainSpan(i) {
			values["header"] = value
		}
		if gs305epLabelRE.MatchString(tag.text) && plainSpan(i+2) && tags[i+1].name == "div" {
			values[tag.text] = tags[i+2].text
		}
		for _, class := range tag.classes() {
			if old, ok := values[class]; ok && tag.name == "input" && old != value {
				return nil, fmt.Errorf("has two values of %s, %q and %q", class, old, value)
			}
			values[class] = strings.TrimSpace(value)
		}
	}
	return values, nil
}

func (i gs305epPoEItem) needs(names ...string) error {
	for _, name := range names {
		if _, ok := i.values[name]; !ok {
			return errUnexpectedPage("%s: PoE port %d has no %s", i.page, i.port, name)
		}
	}
	return nil
}

func (i gs305epPoEItem) power(name string, on bool) (*int, error) {
	mw, err := poe.PortPower(on, i.values[name], "W")
	if err != nil {
		return nil, errUnexpectedPage("%s: PoE port %d, %s: %v", i.page, i.port, name, err)
	}
	return mw, nil
}

// ParsePoEStatus parses the gs305ep PoE status page (getPoePortStatus.cgi). It
// gives the state, the power in milliwatts and the class; the configuration is on
// another page, see [Reader.GetPoE]. A state text that is not known becomes
// [model.PoEDetectUnknown]. AdminEnabled is false only when the state is disabled.
func ParsePoEStatus(html string) ([]model.PoEStatus, error) {
	items, err := gs305epPoEItems("getPoePortStatus.cgi", html, gs305epStatusItem)
	if err != nil {
		return nil, err
	}
	out := make([]model.PoEStatus, 0, len(items))
	for _, item := range items {
		if err := item.needs("header", "powClassShow", gs305epPowerLabel); err != nil {
			return nil, err
		}
		s := model.PoEStatus{Port: item.port, Detect: poeDetect(item.values["header"])}
		s.AdminEnabled = s.Detect != model.PoEDetectDisabled
		if s.PowerMw, err = item.power(gs305epPowerLabel, s.AdminEnabled); err != nil {
			return nil, err
		}
		// The page's script makes "Class 4" of "ml003@4@".
		s.PdClass = poe.Class(gs305epClassRE.ReplaceAllString(item.values["powClassShow"], "$1"))
		out = append(out, s)
	}
	return out, nil
}

// gs305epPoEConfig is the configuration of one port, as PoEPortConfig.cgi has it.
type gs305epPoEConfig struct {
	item gs305epPoEItem
	on   bool
}

// unread reports whether the switch could not read the port's settings itself. It
// then shows zeros, which stand for real settings too, so nothing on the page can
// be believed. Seen on port 7 of a GS308EP, which was off: the word for the
// detection type was empty and that of longerDetect "Get Value Fault". Neither zero
// stands for anything else.
func (c gs305epPoEConfig) unread() bool {
	v := c.item.values
	return v["detecType"] == "0" || v["detecTypeShow"] == "" || v[gs305epLongerDetect] == "0"
}

// gs305epPoEFields are the settings that a change must carry, besides PoE being
// on or off, by the name each has on the page. A request has all of them, and the
// switch takes them all.
var gs305epPoEFields = map[string]string{
	"portPrio":     "PORT_PRIO",
	"pwrMode":      "POW_MOD",
	"pwrLimitType": "POW_LIMT_TYP",
	"pwrLimit":     "POW_LIMT",
	"detecType":    "DETEC_TYP",
}

// gs305epLongerDetect is a sixth setting. The page of a GS308EPP has it and the
// captured page of a GS305EP does not.
const gs305epLongerDetect = "longerDetect"

// gs305epLimitByClass is the limit type Class.
const gs305epLimitByClass = "1"

func parseGS305EPPoEConfig(html string) ([]gs305epPoEConfig, error) {
	items, err := gs305epPoEItems("PoEPortConfig.cgi", html, gs305epConfigItem)
	if err != nil {
		return nil, err
	}
	out := make([]gs305epPoEConfig, 0, len(items))
	for _, item := range items {
		admin := item.values["hidPortPwr"]
		if admin != "0" && admin != "1" {
			return nil, errUnexpectedPage("PoEPortConfig.cgi: PoE port %d: hidPortPwr is %q, want 0 or 1", item.port, admin)
		}
		out = append(out, gs305epPoEConfig{item: item, on: admin == "1"})
	}
	return out, nil
}

// findGS305EPPoEConfig returns the configuration of port from the page html.
func findGS305EPPoEConfig(html string, port int) (gs305epPoEConfig, error) {
	configs, err := parseGS305EPPoEConfig(html)
	if err != nil {
		return gs305epPoEConfig{}, err
	}
	ports := make([]int, 0, len(configs))
	for _, c := range configs {
		if c.item.port == port {
			return c, nil
		}
		ports = append(ports, c.item.port)
	}
	return gs305epPoEConfig{}, errNoPort("PoE", port, ports)
}

// gs305epDetection has the page's words for a detection type, as Netgear's manual
// explains them.
var gs305epDetection = map[string]model.PoEDetectionType{
	"ieee 802":             model.PoEDetectionTypeDot3AF4Point,
	"legacy":               model.PoEDetectionTypeLegacyOnly,
	"4pt 802.3af + legacy": model.PoEDetectionTypeDot3AF4PointLegacy,
}

// addTo puts the configuration into s. It reads the words that the page shows,
// because the number of only one value of each setting has been seen on a GS305EP.
// If the switch could not read them, s stays as the status page has it, without a
// configuration.
func (c gs305epPoEConfig) addTo(s *model.PoEStatus) error {
	if err := c.item.needs("header", "portPrioShow", "pwrLimTypeShow", "pwrLimitShow", "detecTypeShow"); err != nil {
		return err
	}
	if c.unread() {
		return nil
	}
	v := c.item.values
	s.AdminEnabled = c.on
	s.PowerMode = poe.PowerMode(v["header"])
	s.Priority = poe.Priority(v["portPrioShow"])
	s.LimitType = poe.LimitType(v["pwrLimTypeShow"])
	s.DetectionType = poe.DetectionType(v["detecTypeShow"])
	if known, ok := gs305epDetection[strings.ToLower(v["detecTypeShow"])]; ok {
		s.DetectionType = &known
	}
	var err error
	s.PowerLimitMw, err = c.item.power("pwrLimitShow", c.on)
	return err
}

// settings returns what a change of the port must send back, by the name of each
// field in the request. A setting that the page does not have, or that the switch
// could not read, is an error, since the change might reset it.
func (c gs305epPoEConfig) settings() (map[string]string, error) {
	if c.unread() {
		return nil, errUnexpectedPage("PoEPortConfig.cgi: the switch could not read the settings of PoE port %d itself, and a change of the port must send them back", c.item.port)
	}
	out := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(gs305epPoEFields)) {
		if c.item.values[name] == "" {
			return nil, errUnexpectedPage("PoEPortConfig.cgi: PoE port %d has no %s, and a change of the port must send it back", c.item.port, name)
		}
		out[gs305epPoEFields[name]] = c.item.values[name]
	}
	// Where the page does not have it, ntgrrc sends the field empty. A GS305EP took
	// that, but if it keeps such a setting without showing it, this may change it,
	// and nobody would see. py-netgear-plus sends 2, and does not send POW_LIMT.
	out["DISCONNECT_TYP"] = c.item.values[gs305epLongerDetect]
	return out, nil
}

// PoeApplyForm returns the gs305ep request that switches PoE on or off for port,
// counted from 1. The request also carries the priority, power mode, power limit
// and detection settings of the port. They are taken from configPage, the text of
// PoEPortConfig.cgi, so that they stay as they are; so is the page's hash.
func PoeApplyForm(port int, on bool, configPage string) (map[string]string, error) {
	config, err := findGS305EPPoEConfig(configPage, port)
	if err != nil {
		return nil, err
	}
	form, err := config.settings()
	if err != nil {
		return nil, err
	}
	hash, ok := ParseCSRFHash(configPage)
	if !ok {
		return nil, errUnexpectedPage("PoEPortConfig.cgi: no hash, which a change must send back")
	}
	form["ACTION"] = "Apply"
	form["portID"] = strconv.Itoa(port - 1)
	form["ADMIN_MODE"] = "0"
	if on {
		form["ADMIN_MODE"] = "1"
	}
	form["hash"] = hash
	return form, nil
}

// getGS305EPPoE adds the configuration, from its own page, to statusPage.
func (r *Reader) getGS305EPPoE(ctx context.Context, statusPage string) ([]model.PoEStatus, error) {
	statuses, err := ParsePoEStatus(statusPage)
	if err != nil {
		return nil, err
	}
	path, err := requirePath(r.model.Key, r.spec.PoEConfigPath, "web PoE config")
	if err != nil {
		return nil, err
	}
	html, err := r.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	configs, err := parseGS305EPPoEConfig(html)
	if err != nil {
		return nil, err
	}
	byPort := map[int]gs305epPoEConfig{}
	for _, c := range configs {
		byPort[c.item.port] = c
	}
	for i := range statuses {
		c, ok := byPort[statuses[i].Port]
		if !ok {
			return nil, errUnexpectedPage("PoEPortConfig.cgi: no PoE port %d, which getPoePortStatus.cgi has", statuses[i].Port)
		}
		if err := c.addTo(&statuses[i]); err != nil {
			return nil, err
		}
	}
	return statuses, nil
}

// setGS305EPPoE switches PoE on or off for port. path is PoEPortConfig.cgi.
func (w *Writer) setGS305EPPoE(ctx context.Context, path string, port int, on bool) error {
	page, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	if _, err := requireCSRF(w.spec, page); err != nil { // which knows the login page
		return err
	}
	before, err := findGS305EPPoEConfig(page, port)
	if err != nil {
		return err
	}
	form, err := PoeApplyForm(port, on, page)
	if err != nil {
		return err
	}
	what := fmt.Sprintf("PoE port %d", port)
	err = w.applyGS305EPPoE(ctx, path, form, fmt.Sprintf("%s admin -> %v", what, on))
	if errors.Is(err, model.ErrHTTPUnexpectedPage) {
		return fmt.Errorf("%w; %s", err, w.gs305epPoENow(ctx, path, port))
	}
	if err != nil {
		return err
	}
	if page, err = w.session.GetPage(ctx, path); err != nil {
		return errUnverified(what, err)
	}
	after, err := findGS305EPPoEConfig(page, port)
	if err != nil {
		return errUnverified(what, err)
	}
	kept, err := after.settings()
	if err != nil {
		return errUnverified(what, err)
	}
	if after.on != on {
		return &model.WriteVerificationError{Msg: fmt.Sprintf("%s did not read back as on=%v", what, on), Before: before.on, After: after.on}
	}
	// The request set the others too.
	if kept["POW_LIMT_TYP"] == gs305epLimitByClass {
		// The switch may then show a limit that follows the device, which PoE off or
		// on can change. That it does has not been seen.
		delete(kept, "POW_LIMT")
	}
	for _, name := range slices.Sorted(maps.Keys(kept)) {
		if kept[name] != form[name] {
			return &model.WriteVerificationError{
				Msg:    fmt.Sprintf("%s reads back as on=%v, but %s changed as well", what, on, name),
				Before: form[name], After: kept[name],
			}
		}
	}
	return nil
}

// gs305epPoENow says whether PoE is on for port, for an error message.
func (w *Writer) gs305epPoENow(ctx context.Context, path string, port int) string {
	page, err := w.session.GetPage(ctx, path)
	if err != nil {
		return fmt.Sprintf("the page could not be read again: %v", err)
	}
	now, err := findGS305EPPoEConfig(page, port)
	if err != nil {
		return fmt.Sprintf("the page could not be read again: %v", err)
	}
	if now.unread() {
		return "the switch could not read the port's settings afterwards"
	}
	return fmt.Sprintf("the page now has PoE on=%v for port %d", now.on, port)
}

// resetGS305EPPoE presses the button for a power cycle. path is
// PoEPortConfig.cgi.
func (w *Writer) resetGS305EPPoE(ctx context.Context, path string, port int) error {
	page, err := w.session.GetPage(ctx, path)
	if err != nil {
		return err
	}
	hash, err := requireCSRF(w.spec, page)
	if err != nil {
		return err
	}
	if _, err := findGS305EPPoEConfig(page, port); err != nil { // only to see that the port has PoE
		return err
	}
	return w.applyGS305EPPoE(ctx, path, PoeResetForm(port, hash), fmt.Sprintf("PoE reset of port %d", port))
}

// applyGS305EPPoE is [Writer.apply] for PoEPortConfig.cgi, the one page of a Plus
// switch whose good answer is known.
func (w *Writer) applyGS305EPPoE(ctx context.Context, path string, form map[string]string, what string) error {
	reply, err := w.session.PostForm(ctx, path, form)
	if err != nil {
		return err
	}
	if isLoginPage(w.spec, reply) {
		return errLoginReply(what)
	}
	if strings.TrimSpace(reply) != gs305epPoEDone {
		return fmt.Errorf("%w; it answered %s", errUnknownReply(what), quoteReply(reply))
	}
	return nil
}

var (
	// Scripts and tags say little to a reader.
	replyMarkupRE = regexp.MustCompile(`(?is)<(script|style)\b.*?</(script|style)>|<[^>]*>`)
	// A long word may be the hash or the session, in a form not foreseen.
	replyTokenRE = regexp.MustCompile(`\w{16,}`)
)

// quoteReply returns the start of the text in reply, in quotes, for an error
// message.
func quoteReply(reply string) string {
	const most = 100
	text := replyTokenRE.ReplaceAllString(replyMarkupRE.ReplaceAllString(reply, " "), "...")
	runes := []rune(strings.Join(strings.Fields(text), " "))
	if len(runes) > most {
		return fmt.Sprintf("%q (shortened)", string(runes[:most]))
	}
	return fmt.Sprintf("%q", string(runes))
}
