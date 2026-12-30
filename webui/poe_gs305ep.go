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

var gs305epClassRE = regexp.MustCompile(`^ml003@(\d)@$`)

func (i gs305epItem) power(name string, on bool) (*int, error) {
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
	items, err := gs305epItems("getPoePortStatus.cgi", html, gs305epStatusItem)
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
	item gs305epItem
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

// gs305epLimitByUser is the limit type User.
const gs305epLimitByUser = "2"

func parseGS305EPPoEConfig(html string) ([]gs305epPoEConfig, error) {
	items, err := gs305epItems("PoEPortConfig.cgi", html, gs305epConfigItem)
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
	if err := c.item.needs("detecTypeShow"); err != nil {
		return nil, err
	}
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
	_, has := c.item.values[gs305epLongerDetect]
	_, shows := c.item.values[gs305epLongerDetect+"Show"]
	if (has || shows) && c.item.values[gs305epLongerDetect] == "" {
		return nil, errUnexpectedPage("PoEPortConfig.cgi: PoE port %d has a longer detection setting without a value, and a change of the port must send it back", c.item.port)
	}
	// Where the page does not have it at all, ntgrrc sends the field empty. A GS305EP took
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

// The codes of the settings. Only 0, 3, 2 and 2 have been seen on a GS305EP, beside
// their words. The others are those that ntgrrc sends.
var (
	gs305epPriorityCodes = map[string]model.PoEPriority{
		"0": model.PoEPriorityLow, "2": model.PoEPriorityHigh, "3": model.PoEPriorityCritical,
	}
	gs305epModeCodes = map[string]model.PoEPowerMode{
		"0": model.PoEPowerModeDot3AF, "1": model.PoEPowerModeLegacy, "2": model.PoEPowerModePreDot3AT, "3": model.PoEPowerModeDot3AT,
	}
	gs305epLimitTypeCodes = map[string]model.PoELimitType{
		"0": model.PoELimitTypeNone, "1": model.PoELimitTypeClass, gs305epLimitByUser: model.PoELimitTypeUser,
	}
	gs305epDetectionCodes = map[string]model.PoEDetectionType{
		"1": model.PoEDetectionTypeLegacyOnly, "2": model.PoEDetectionTypeDot3AF4Point, "3": model.PoEDetectionTypeDot3AF4PointLegacy,
	}
)

// gs305epMaxLimitMw is the highest limit that this library sends. The page does not
// say how much a port can deliver. ntgrrc takes the limit that the first port shows
// for the maximum, which is 30.0 W on its saved page.
const gs305epMaxLimitMw = 30000

// changes puts the settings of c into form, the request that would leave them all
// as they are.
func (c gs305epPoEConfig) changes(form map[string]string, config model.PoEConfig) error {
	before, err := c.status()
	if err != nil {
		return err
	}
	before.MaxPowerMw = model.Ptr(gs305epMaxLimitMw)
	if err := poe.CheckLimit(config, before, 100); err != nil {
		return err
	}
	if config.PowerLimitMw != nil {
		form["POW_LIMT"] = fmt.Sprintf("%d.%d", *config.PowerLimitMw/1000, *config.PowerLimitMw%1000/100)
	}
	return errors.Join(
		putCode(form, "PORT_PRIO", "priority", config.Priority, gs305epPriorityCodes),
		putCode(form, "POW_MOD", "power mode", config.PowerMode, gs305epModeCodes),
		putCode(form, "POW_LIMT_TYP", "limit type", config.LimitType, gs305epLimitTypeCodes),
		putCode(form, "DETEC_TYP", "detection type", config.DetectionType, gs305epDetectionCodes),
	)
}

// putCode puts the code of want into form, unless want is nil.
func putCode[T ~string](form map[string]string, field, setting string, want *T, codes map[string]T) error {
	if want == nil {
		return nil
	}
	code, err := poe.Code(setting, *want, codes)
	if err != nil {
		return err
	}
	form[field] = code
	return nil
}

// status is what the configuration page alone says of the port.
func (c gs305epPoEConfig) status() (model.PoEStatus, error) {
	s := model.PoEStatus{Port: c.item.port, AdminEnabled: c.on}
	err := c.addTo(&s)
	return s, err
}

// changeGS305EPPoE changes the settings of port in config, and switches PoE on or
// off unless on is nil. path is PoEPortConfig.cgi.
func (w *Writer) changeGS305EPPoE(ctx context.Context, path string, port int, on *bool, config model.PoEConfig) error {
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
	change, wantOn := "configuration", before.on
	if on != nil {
		change, wantOn = fmt.Sprintf("admin -> %v", *on), *on
	}
	form, err := PoeApplyForm(port, wantOn, page)
	if err != nil {
		return err
	}
	configured := config != (model.PoEConfig{})
	if configured {
		if err := before.changes(form, config); err != nil {
			return err
		}
	}
	what := fmt.Sprintf("PoE port %d", port)
	err = w.applyGS305EPPoE(ctx, path, form, what+" "+change)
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
	if after.on != wantOn {
		return &model.WriteVerificationError{Msg: fmt.Sprintf("%s did not read back as on=%v", what, wantOn), Before: before.on, After: after.on}
	}
	if configured {
		// The words, since most codes were never seen beside theirs.
		if err := verifyGS305EPPoE(config, before, after); err != nil {
			return err
		}
	}
	// The request set the others too.
	if kept["POW_LIMT_TYP"] != gs305epLimitByUser {
		// The switch may then show a limit that follows the device, which PoE off or
		// on can change. That it does has not been seen.
		delete(kept, "POW_LIMT")
	}
	for _, name := range slices.Sorted(maps.Keys(kept)) {
		if kept[name] != form[name] {
			return &model.WriteVerificationError{
				Msg:    fmt.Sprintf("%s reads back as on=%v, but %s changed as well", what, wantOn, name),
				Before: form[name], After: kept[name],
			}
		}
	}
	return nil
}

func verifyGS305EPPoE(config model.PoEConfig, before, after gs305epPoEConfig) error {
	was, err := before.status()
	if err != nil {
		return err
	}
	is, err := after.status()
	if err != nil {
		return errUnverified(fmt.Sprintf("PoE port %d", was.Port), err)
	}
	return poe.Verify(config, was, is)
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
		return errWrite(what, err)
	}
	if isLoginPage(w.spec, reply) {
		return errLoginReply(what)
	}
	if strings.TrimSpace(reply) != gs305epPoEDone {
		return fmt.Errorf("%w; it answered %s", errUnknownReply(what), w.quoteReply(reply, form))
	}
	return nil
}
