package webui

// gs110emx_vlan.go: VLAN membership and PVIDs on the GS110EMX, ported from
// Python's http_read.py and http_write.py (Python PRs #17 and #19). What the
// switch does was measured on 14 October 2026 on three units, all firmware
// 1.0.2.8.

import (
	"context"
	"errors"
	"fmt"
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

var (
	vlanIDSelRE = regexp.MustCompile(`name="vlanIdSel"[^>]*value="(\d+)"`)
	loginErrRE  = regexp.MustCompile(`id="login_err_msg"[^>]*>([^<]*)<`)
	errMsgRE    = regexp.MustCompile(`name="errMsg"[^>]*value="([^"]*)"`)
	// notSentenceTextRE matches what an ordinary sentence does not contain. The
	// brackets are for hiddenSecret.
	notSentenceTextRE = regexp.MustCompile(`[^A-Za-z0-9 .,:;!?'"()\[\]/_%+-]`)
)

// deviceTextLimit is the longest device message quoted in an error.
const deviceTextLimit = 200

// membershipPageName is the page name errors should carry: the membership form
// has a different name on different models.
func membershipPageName(path string) string {
	return path[strings.LastIndex(path, "/")+1:]
}

// ParseGS110EMXShownVlan returns the VLAN a vlanMembership.html page shows. The
// page marks no selected option, so its hidden vlanIdSel input is the only
// statement of which VLAN the hiddenMem belongs to.
func ParseGS110EMXShownVlan(page string) (int, error) {
	m := vlanIDSelRE.FindStringSubmatch(page)
	if m == nil {
		return 0, errUnexpectedPage("vlanMembership.html: expected a vlanIdSel input naming the VLAN the page shows, found none")
	}
	vid, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, errUnexpectedPage("vlanMembership.html: vlanIdSel %q is not a VLAN ID", m[1])
	}
	return vid, nil
}

// ParseGS110EMXErrMsg returns a GS110EMX page's errMsg, or "" if the request
// was accepted. A refused apply answers HTTP 200 with the page unchanged and
// the reason in this hidden input.
func ParseGS110EMXErrMsg(page string) string {
	m := errMsgRE.FindStringSubmatch(page)
	if m == nil {
		return ""
	}
	return deviceText(m[1])
}

// ParseLoginErrMsg returns the GS110EMX login page's own reason for refusing a
// login, or "" if it gives none.
func ParseLoginErrMsg(page string) string {
	m := loginErrRE.FindStringSubmatch(page)
	if m == nil {
		return ""
	}
	return deviceText(m[1])
}

// deviceText makes a message from the device fit to quote in an error. The
// wording is worth reporting but it is input, and errors reach logs and MCP
// clients, so only the characters of an ordinary sentence are kept and the
// length is capped.
func deviceText(raw string) string {
	text := notSentenceTextRE.ReplaceAllString(html.UnescapeString(raw), " ")
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > deviceTextLimit {
		return text[:deviceTextLimit-3] + "..."
	}
	return text
}

// gs110emxSelectForm is what the browser posts when the VLAN dropdown changes:
// VLAN_ID is the VLAN wanted and vlanIdSel the one on screen. The two must
// differ. If they are equal the request is the page's Apply, and with nothing
// to apply the firmware answers an empty body.
func gs110emxSelectForm(vid, shown int) (map[string]string, error) {
	if vid == shown {
		return nil, errUnexpectedPage("vlanMembership.html: VLAN %d is already shown, so selecting it would be an apply", vid)
	}
	return map[string]string{"VLAN_ID": itoa(vid), "vlanIdSel": itoa(shown)}, nil
}

// gs110emxMembershipApplyForm is what the page's Apply button submits. ACTION
// goes out empty; vlanIdSel == VLAN_ID is what makes it an apply.
func gs110emxMembershipApplyForm(vlan int, hiddenMem string) map[string]string {
	return map[string]string{
		"VLAN_ID":   itoa(vlan),
		"vlanIdSel": itoa(vlan),
		"hiddenMem": hiddenMem,
		"ACTION":    "",
	}
}

// gs110emxPvidForm is vlan_pvidsetting.html's Apply, as its submitPortPVID()
// builds it. The page carries no CSRF hash.
func gs110emxPvidForm(port, vlan int) map[string]string {
	return map[string]string{"PORT_NO": itoa(port) + ";", "PORT_PVID": itoa(vlan), "ACTION": "Apply"}
}

// readGS110EMXMembership returns the membership page of vlan, checked to be
// that VLAN's. first is the page a GET answers and shown the VLAN it shows.
func readGS110EMXMembership(ctx context.Context, session Session, path, first string, shown, vlan int) (string, error) {
	if vlan == shown {
		return first, nil
	}
	form, err := gs110emxSelectForm(vlan, shown)
	if err != nil {
		return "", err
	}
	page, err := session.PostForm(ctx, path, form)
	var bounced *postBouncedError
	if errors.As(err, &bounced) {
		// This POST only selects a page, so "not applied" would mislead.
		return "", errHTTPAuth("%s: the session was lost while reading VLAN %d", membershipPageName(path), vlan)
	}
	if err != nil {
		return "", errSelect(vlan, err)
	}
	// An empty reply is named by the parser.
	if _, err := parseHiddenMem(page, membershipPageName(path)); err != nil {
		return "", err
	}
	got, err := ParseGS110EMXShownVlan(page)
	if err != nil {
		return "", err
	}
	if got != vlan {
		return "", errUnexpectedPage(
			"vlanMembership.html: asked for VLAN %d but the page shows VLAN %d -- refusing to report the wrong VLAN's membership", vlan, got)
	}
	return page, nil
}

// getGS110EMXVLANs reads each VLAN's membership page. The GET shows the first
// VLAN and every other one is selected from it.
func (r *Reader) getGS110EMXVLANs(ctx context.Context, path string, vlanIDs []int) ([]model.VLANInfo, error) {
	first, err := r.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	shown, err := ParseGS110EMXShownVlan(first)
	if err != nil {
		return nil, err
	}
	out := make([]model.VLANInfo, 0, len(vlanIDs))
	for _, vid := range vlanIDs {
		page, err := readGS110EMXMembership(ctx, r.session, path, first, shown, vid)
		if err != nil {
			return nil, err
		}
		info, err := vlanInfoFromMembership(vid, page, r.model.PortCount, membershipPageName(path))
		if err != nil {
			return nil, err
		}
		out = append(out, info)
	}
	return out, nil
}

func (w *Writer) gs110emxMembership(ctx context.Context, path string, vlan int) (string, error) {
	first, err := w.session.GetPage(ctx, path)
	if err != nil {
		return "", err
	}
	shown, err := ParseGS110EMXShownVlan(first)
	if err != nil {
		return "", err
	}
	return readGS110EMXMembership(ctx, w.session, path, first, shown, vlan)
}

// errUnverified is a failure to read back a change the switch accepted. what
// names the page or the setting.
func errUnverified(what string, err error) error {
	return fmt.Errorf("%s: the switch accepted the change, but it could not be verified: %w", what, err)
}

// checkGS110EMXPageReply returns an error unless reply is a page that could say
// it refused what. Measured 14 October 2026: the VLAN and PVID pages answer an
// apply with themselves, and every capture of them has the errMsg input.
func checkGS110EMXPageReply(spec *HTTPModelSpec, reply, what string) error {
	if isLoginPage(spec, reply) {
		return errLoginReply(what)
	}
	if !errMsgRE.MatchString(reply) {
		return errUnknownReply(what)
	}
	return nil
}

// setGS110EMXMembership sets one port's participation in vlan. It posts the
// device's own hiddenMem with only this port's code changed, reports a refusal
// in the switch's words, then reads the VLAN back.
//
// A VLAN the switch does not list is refused first, because its page renders
// one as all excluded and so cannot say so itself.
func (w *Writer) setGS110EMXMembership(ctx context.Context, path string, vlan, port int, mode model.VlanMode) error {
	name := membershipPageName(path)
	if port < 1 || port > w.model.PortCount {
		return fmt.Errorf("%s: port %d is not one of this switch's %d ports: %w", name, port, w.model.PortCount, model.ErrConfig)
	}
	if err := w.requireVlanExists(ctx, vlan); err != nil {
		return err
	}
	page, err := w.gs110emxMembership(ctx, path, vlan)
	if err != nil {
		return err
	}
	before, err := parseMembership(page, w.model.PortCount, name)
	if err != nil {
		return err
	}
	hidden, err := parseHiddenMem(page, name)
	if err != nil {
		return err
	}
	code := MembershipHiddenMem(map[int]model.VlanMode{1: mode}, 1)
	reply, err := w.session.PostForm(ctx, path, gs110emxMembershipApplyForm(vlan, hidden[:port-1]+code+hidden[port:]))
	if err != nil {
		return err
	}
	if strings.TrimSpace(reply) == "" {
		return errHTTP("%s: the switch answered the VLAN %d port %d -> %s apply with an empty body; it applied nothing", name, vlan, port, mode)
	}
	if err := checkGS110EMXPageReply(w.spec, reply, fmt.Sprintf("VLAN %d port %d -> %s", vlan, port, mode)); err != nil {
		return err
	}
	if msg := w.gs110emxRefusal(reply); msg != "" {
		return errHTTP("%s: switch refused VLAN %d port %d -> %s; it said: %s", name, vlan, port, mode, msg)
	}
	page, err = w.gs110emxMembership(ctx, path, vlan)
	if err != nil {
		return errUnverified(name, err)
	}
	after, err := parseMembership(page, w.model.PortCount, name)
	if err != nil {
		return errUnverified(name, err)
	}
	if after[port] != mode {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("VLAN %d port %d did not read back as %s on %s", vlan, port, mode, name),
			Before: before[port],
			After:  after[port],
		}
	}
	return nil
}

func (w *Writer) gs110emxPVIDs(ctx context.Context, path string) (map[int]int, error) {
	page, err := w.session.GetPage(ctx, path)
	if err != nil {
		return nil, err
	}
	pairs, err := ParseGS110EMXPVIDs(page)
	if err != nil {
		return nil, err
	}
	return pvidLookupMap(pairs), nil
}

// setGS110EMXPVID sets one port's PVID, reports a refusal in the switch's
// words, then reads it back. The switch refuses a PVID naming a VLAN the port
// is not in; that is the caller's to put right, not worked around here.
func (w *Writer) setGS110EMXPVID(ctx context.Context, path string, port, vlan int) error {
	name := membershipPageName(path)
	before, err := w.gs110emxPVIDs(ctx, path)
	if err != nil {
		return err
	}
	if _, ok := before[port]; !ok {
		ports := make([]int, 0, len(before))
		for p := range before {
			ports = append(ports, p)
		}
		slices.Sort(ports)
		return fmt.Errorf("%s: port %d is not one of this switch's ports %v: %w", name, port, ports, model.ErrConfig)
	}
	reply, err := w.session.PostForm(ctx, path, gs110emxPvidForm(port, vlan))
	if err != nil {
		return err
	}
	if strings.TrimSpace(reply) == "" {
		return errHTTP("%s: the switch answered the port %d PVID %d apply with an empty body; it is not known whether the change was made", name, port, vlan)
	}
	if err := checkGS110EMXPageReply(w.spec, reply, fmt.Sprintf("PVID for port %d -> %d", port, vlan)); err != nil {
		return err
	}
	if msg := w.gs110emxRefusal(reply); msg != "" {
		return errHTTP("%s: switch refused PVID for port %d -> %d; it said: %s", name, port, vlan, msg)
	}
	after, err := w.gs110emxPVIDs(ctx, path)
	if err != nil {
		return errUnverified(name, err)
	}
	if got, ok := after[port]; !ok || got != vlan {
		var gotAny any
		if ok {
			gotAny = got
		}
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("PVID for port %d did not read back as %d on %s", port, vlan, name),
			Before: before[port],
			After:  gotAny,
		}
	}
	return nil
}
