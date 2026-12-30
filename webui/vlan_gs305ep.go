package webui

import (
	"context"
	"fmt"
	htmlpkg "html"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mithro/go-netgear-switch-library/model"
)

// The gs305ep has its VLANs on one page, vlan.cgi: their names, their ports and
// the PVIDs. Changes are sent to 8021qAdvanced.cgi and portPVID.cgi.
//
// Nobody has published this page of a GS305EP. It is read as its sister GS308EP
// sends it (testdata/http/py-netgear-plus). The requests are those that
// py-netgear-plus sends to both models. What the switch answers was never saved,
// and that project saw it answer a change that it had dropped like any other, so
// every change is checked by reading the page again.

// gs305epMaxVLANName is the longest name that the page's input takes.
const gs305epMaxVLANName = 14

// gs305epVLANModes are the switch's VLAN modes, by their number on the page. A
// page in another mode than the last has never been captured.
var gs305epVLANModes = []string{"no VLANs", "basic port-based", "advanced port-based", "basic 802.1Q", "advanced 802.1Q"}

// gs305epMemberCodes are the numbers of vlan.cgi, which its own buttons explain.
// Tagged and untagged are the other way round on the gs105pe (plusVlanWireCode).
var gs305epMemberCodes = map[model.VlanMode]byte{model.VlanTagged: '1', model.VlanUntagged: '2', model.VlanExcluded: '3'}

var (
	gs305epVLANStartRE = regexp.MustCompile(`(?i)<span\s+vid-4\b`)
	// The number, the name, the ports as a list and their codes.
	gs305epVLANRowRE = regexp.MustCompile(`(?is)^<span\s+vid-4\b[^>]*>(?:\s*<i\b[^>]*>[^<]*</i>)?\s*(\d+)\s*</span>\s*` +
		`<span\s+vnm-4\b[^>]*>([^<]*)</span>\s*<span[^>]*>([\d\s]*)<.*?<input\s+hidden-mem\b[^>]*\bvalue=["'](\d*)["']`)
	// The whole answer to a PVID that the switch refuses, "@port@(vlan)".
	gs305epPVIDRefusedRE = regexp.MustCompile(`^[^@<]*@\d+@\(\d+\)$`)
)

type gs305epVLAN struct {
	name  string
	modes map[int]model.VlanMode // of every port
}

type gs305epVLANPage struct {
	vlans map[int]gs305epVLAN
	pvids map[int]int // 0 if the page marks none, see requirePVIDs
	voice string      // the voice VLAN, or "0"
	cos   string      // the priority of the voice VLAN
	hash  string
}

func parseGS305EPVLANPage(html string) (gs305epVLANPage, error) {
	page := gs305epVLANPage{vlans: map[int]gs305epVLAN{}, pvids: map[int]int{}}
	byID := map[string]string{"vlanMod": "", "vlanNum": "", "voVid": "", "cos": "", "hash": ""}
	lists := map[int][]int{} // the VLANs of each port, as its own row has them
	port := 0
	for _, tag := range htmlTags(html) {
		id := tag.attrs["id"]
		if old, wanted := byID[id]; wanted {
			value := tag.attrs["value"]
			if tag.name != "input" {
				value = tag.text
			}
			if old != "" && old != value {
				return page, errUnexpectedPage("vlan.cgi: two values of %s, %q and %q", id, old, value)
			}
			byID[id] = value
		}
		if tag.hasClass("pot-num") {
			port, _ = strconv.Atoi(tag.text)
		}
		if _, ok := tag.attrs["pvid-str"]; ok {
			if _, again := page.pvids[port]; again || port < 1 {
				return page, errUnexpectedPage("vlan.cgi: a PVID without a port of its own")
			}
			vlans, pvid, err := gs305epPortVLANs(port, tag.text)
			if err != nil {
				return page, err
			}
			lists[port], page.pvids[port] = vlans, pvid
		}
	}
	mode, err := strconv.Atoi(byID["vlanMod"])
	switch last := len(gs305epVLANModes) - 1; {
	case err != nil || mode < 0 || mode > last:
		return page, errUnexpectedPage("vlan.cgi: VLAN mode %q is not known", byID["vlanMod"])
	case mode != last:
		return page, fmt.Errorf("vlan.cgi: the switch is in the VLAN mode %q, and its page was only ever captured in the mode %q: %w",
			gs305epVLANModes[mode], gs305epVLANModes[last], model.ErrUnsupportedCapability)
	}
	page.voice, page.cos, page.hash = byID["voVid"], byID["cos"], byID["hash"]
	if len(page.pvids) == 0 {
		return page, errUnexpectedPage("vlan.cgi: no PVIDs")
	}

	starts := gs305epVLANStartRE.FindAllStringIndex(html, -1)
	if len(starts) == 0 {
		return page, errUnexpectedPage("vlan.cgi: no VLANs")
	}
	for i, start := range starts {
		end := len(html)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		if err := page.addVLAN(html[start[0]:end]); err != nil {
			return page, err
		}
	}
	// A page that has lost a VLAN would let a create add one that exists.
	if n, err := strconv.Atoi(byID["vlanNum"]); err != nil || n != len(page.vlans) {
		return page, errUnexpectedPage("vlan.cgi: %d VLANs, but vlanNum is %q", len(page.vlans), byID["vlanNum"])
	}
	for _, port := range slices.Sorted(maps.Keys(lists)) {
		var memberships []int
		for id, v := range page.vlans {
			if v.modes[port] != model.VlanExcluded {
				memberships = append(memberships, id)
			}
		}
		slices.Sort(memberships)
		slices.Sort(lists[port])
		if !slices.Equal(lists[port], memberships) {
			return page, errUnexpectedPage("vlan.cgi: port %d lists the VLANs %v, but is in %v", port, lists[port], memberships)
		}
	}
	return page, nil
}

// addVLAN reads the row of one VLAN. The page has its ports twice, as codes and as
// a list of numbers, which must agree.
func (p gs305epVLANPage) addVLAN(row string) error {
	m := gs305epVLANRowRE.FindStringSubmatch(row)
	if m == nil {
		return errUnexpectedPage("vlan.cgi: a VLAN's number, name and ports were not understood")
	}
	id, err := strconv.Atoi(m[1])
	if _, ok := p.vlans[id]; ok || err != nil {
		return errUnexpectedPage("vlan.cgi: VLAN %s occurs more than once, or is no number", m[1])
	}
	v := gs305epVLAN{name: htmlpkg.UnescapeString(m[2]), modes: map[int]model.VlanMode{}}
	var members []string
	for i := range len(m[4]) {
		for mode, code := range gs305epMemberCodes {
			if code == m[4][i] {
				v.modes[i+1] = mode
			}
		}
		if v.modes[i+1] != model.VlanExcluded {
			members = append(members, strconv.Itoa(i+1))
		}
	}
	if !maps.EqualFunc(v.modes, p.pvids, func(model.VlanMode, int) bool { return true }) || !slices.Equal(members, strings.Fields(m[3])) {
		return errUnexpectedPage("vlan.cgi: the ports of VLAN %d were not understood: %q and %q", id, m[4], strings.TrimSpace(m[3]))
	}
	p.vlans[id] = v
	return nil
}

// requirePVIDs refuses a page that marks no PVID for a port. That may be how the page
// shows a port whose PVID is a VLAN that it is not in, which was never captured.
func (p gs305epVLANPage) requirePVIDs() error {
	for _, port := range slices.Sorted(maps.Keys(p.pvids)) {
		if p.pvids[port] == 0 {
			return errUnexpectedPage("vlan.cgi: no PVID is marked for port %d", port)
		}
	}
	return nil
}

// gs305epPortVLANs reads the VLANs of a port, such as "1, 100*,". The star is at the
// PVID, which is 0 if there is none.
func gs305epPortVLANs(port int, text string) (vlans []int, pvid int, err error) {
	for _, vlan := range strings.Split(text, ",") {
		number, starred := strings.CutSuffix(strings.TrimSpace(vlan), "*")
		if number == "" && !starred {
			continue
		}
		id, err := strconv.Atoi(number)
		if err != nil || starred && pvid != 0 {
			return nil, 0, errUnexpectedPage("vlan.cgi: the VLANs %q of port %d were not understood", text, port)
		}
		if starred {
			pvid = id
		}
		vlans = append(vlans, id)
	}
	return vlans, pvid, nil
}

// String shows the page in an error, with a letter for each port of a VLAN.
func (p gs305epVLANPage) String() string {
	var b strings.Builder
	for _, id := range slices.Sorted(maps.Keys(p.vlans)) {
		fmt.Fprintf(&b, "VLAN %d %q ", id, p.vlans[id].name)
		for _, port := range slices.Sorted(maps.Keys(p.vlans[id].modes)) {
			b.WriteByte(string(p.vlans[id].modes[port])[0])
		}
		b.WriteString(", ")
	}
	b.WriteString("PVIDs")
	for _, port := range slices.Sorted(maps.Keys(p.pvids)) {
		fmt.Fprintf(&b, " %d", p.pvids[port])
	}
	fmt.Fprintf(&b, ", voice VLAN %s with priority %s", p.voice, p.cos)
	return b.String()
}

// ParseVLANs parses the VLANs on the gs305ep VLAN page (vlan.cgi). If the switch
// is not in the VLAN mode "advanced 802.1Q", the error wraps
// [model.ErrUnsupportedCapability].
func ParseVLANs(html string) ([]model.VLANInfo, error) {
	page, err := parseGS305EPVLANPage(html)
	if err != nil {
		return nil, err
	}
	out := make([]model.VLANInfo, 0, len(page.vlans))
	for _, id := range slices.Sorted(maps.Keys(page.vlans)) {
		info := vlanInfo(id, page.vlans[id].modes)
		info.Name = model.Ptr(page.vlans[id].name)
		out = append(out, info)
	}
	return out, nil
}

// ParsePVIDs parses the PVIDs on the same page as [ParseVLANs].
func ParsePVIDs(html string) ([]model.Pvid, error) {
	page, err := parseGS305EPVLANPage(html)
	if err != nil {
		return nil, err
	}
	if err := page.requirePVIDs(); err != nil {
		return nil, err
	}
	out := make([]model.Pvid, 0, len(page.pvids))
	for _, port := range slices.Sorted(maps.Keys(page.pvids)) {
		out = append(out, model.Pvid{Port: port, Vlan: page.pvids[port]})
	}
	return out, nil
}

// gs305epVLANPage reads the page for a write, which needs to know the voice VLAN and
// every PVID, to compare them afterwards.
func (w *Writer) gs305epVLANPage(ctx context.Context) (gs305epVLANPage, error) {
	path, err := requirePath(w.model.Key, w.spec.VlanConfigPath, "VLAN configuration")
	if err != nil {
		return gs305epVLANPage{}, err
	}
	html, err := w.session.GetPage(ctx, path)
	if err != nil {
		return gs305epVLANPage{}, err
	}
	page, err := parseGS305EPVLANPage(html)
	if err != nil {
		return page, err
	}
	if _, err := strconv.Atoi(page.voice); err != nil || page.cos == "" {
		return page, errUnexpectedPage("vlan.cgi: the voice VLAN %q or its priority %q was not understood, and a change could lose it", page.voice, page.cos)
	}
	return page, page.requirePVIDs()
}

// vlan returns a VLAN to change, with modes that are safe to edit.
func (p gs305epVLANPage) vlan(id int) (gs305epVLAN, error) {
	v, ok := p.vlans[id]
	if !ok {
		return v, &vlanError{errUnexpectedPage("VLAN %d does not exist (known: %v)", id, slices.Sorted(maps.Keys(p.vlans)))}
	}
	v.modes = maps.Clone(v.modes)
	return v, nil
}

// with returns the page as it should be once VLAN id is v.
func (p gs305epVLANPage) with(id int, v gs305epVLAN) gs305epVLANPage {
	p.vlans = maps.Clone(p.vlans)
	p.vlans[id] = v
	return p
}

// sendGS305EPVLANs sends one change, then reads the page back. All VLANs, the PVIDs
// and the voice VLAN must then be as in want, so a side effect is an error too.
func (w *Writer) sendGS305EPVLANs(ctx context.Context, path string, form map[string]string, before, want gs305epVLANPage, what string) error {
	path, err := requirePath(w.model.Key, path, "VLAN changes")
	if err != nil {
		return err
	}
	if before.hash == "" {
		return errUnexpectedPage("vlan.cgi: no hash, which a change must send back")
	}
	form["hash"] = before.hash
	reply, err := w.session.PostForm(ctx, path, form)
	if err != nil {
		return errWrite(what, err)
	}
	if isLoginPage(w.spec, reply) {
		return errLoginReply(what)
	}
	if gs305epPVIDRefusedRE.MatchString(strings.TrimSpace(reply)) {
		return errHTTP("switch refused %s, as it does if the port is not in the VLAN; it answered %s", what, w.quoteReply(reply, form))
	}
	after, err := w.gs305epVLANPage(ctx)
	if err != nil {
		return errSentUnverified(what, err)
	}
	same := func(a, b gs305epVLAN) bool { return a.name == b.name && maps.Equal(a.modes, b.modes) }
	if !maps.EqualFunc(after.vlans, want.vlans, same) || !maps.Equal(after.pvids, want.pvids) ||
		after.voice != want.voice || after.cos != want.cos {
		return &model.WriteVerificationError{
			Msg:    fmt.Sprintf("%s: the page did not read back as wanted (%s)", what, want),
			Before: before.String(),
			After:  after.String(),
		}
	}
	return nil
}

// form is the request that adds or changes a VLAN. The switch takes all of it, so
// it has the VLAN's name and every port.
//
// It also says whether this is the voice VLAN, of which there is one. How the page
// shows one was never captured, so a switch with a voice VLAN is refused rather
// than perhaps losing it. The page has the number of VLANs in vlanNum, but
// py-netgear-plus found that 99 does.
func (p gs305epVLANPage) form(action string, id int, v gs305epVLAN) (map[string]string, error) {
	if p.voice != "0" {
		return nil, fmt.Errorf("vlan.cgi: VLAN %s is the voice VLAN, and how to change a VLAN and keep that is not known: %w",
			p.voice, model.ErrUnsupportedCapability)
	}
	if err := checkGS305EPVLANName(id, v.name); err != nil {
		return nil, err
	}
	var members []byte
	for _, port := range slices.Sorted(maps.Keys(v.modes)) {
		code, ok := gs305epMemberCodes[v.modes[port]]
		if !ok {
			return nil, fmt.Errorf("unknown VLAN mode %q: %w", v.modes[port], model.ErrConfig)
		}
		members = append(members, code)
	}
	return map[string]string{
		"ACTION": action, "VLAN_ID": strconv.Itoa(id), "vlanNum": "99", "VLAN_NAME": v.name,
		"hiddenMem": string(members), "voiceVLANID": "0", "voiceVlanCos": p.cos,
	}, nil
}

// checkGS305EPVLANName refuses a name that this library may not be able to send back
// or read. Whether the switch escapes a name on its page is not known. If it does not,
// one with a "<" makes the page unreadable, and then the VLAN cannot be deleted here.
func checkGS305EPVLANName(id int, name string) error {
	switch odd := strings.IndexFunc(name, func(r rune) bool { return r < ' ' || r > '~' || strings.ContainsRune("<>&\"'`", r) }); {
	case name == "":
		return fmt.Errorf("VLAN %d has no name, and on this web page a new or changed VLAN needs one: %w", id, model.ErrConfig)
	case odd >= 0 || strings.TrimSpace(name) != name:
		return fmt.Errorf("VLAN %d: the name %q may break the switch's web page; it takes ASCII letters, digits, signs other than < > & and quotes, "+
			"and spaces between them: %w", id, name, model.ErrConfig)
	case len(name) > gs305epMaxVLANName:
		return fmt.Errorf("VLAN %d: the name %q is longer than the %d characters that the web page takes: %w", id, name, gs305epMaxVLANName, model.ErrConfig)
	}
	return nil
}

func (w *Writer) setGS305EPMembership(ctx context.Context, id, port int, mode model.VlanMode) error {
	page, err := w.gs305epVLANPage(ctx)
	if err != nil {
		return err
	}
	v, err := page.vlan(id)
	if err != nil {
		return err
	}
	if _, ok := v.modes[port]; !ok {
		return errNoPort("vlan.cgi", port, slices.Sorted(maps.Keys(v.modes)))
	}
	if mode == model.VlanExcluded && page.pvids[port] == id {
		// py-netgear-plus: the switch says nothing, and drops the change.
		return fmt.Errorf("VLAN %d is the PVID of port %d, and the switch does not take a port out of that; set another PVID first: %w", id, port, model.ErrConfig)
	}
	v.modes[port] = mode
	form, err := page.form("Apply", id, v)
	if err != nil {
		return err
	}
	return w.sendGS305EPVLANs(ctx, w.spec.VlanMembershipPath, form, page, page.with(id, v), fmt.Sprintf("VLAN %d port %d -> %s", id, port, mode))
}

func (w *Writer) createGS305EPVLAN(ctx context.Context, id int, name string) error {
	page, err := w.gs305epVLANPage(ctx)
	if err != nil {
		return err
	}
	if _, ok := page.vlans[id]; ok {
		return &vlanError{fmt.Errorf("VLAN %d exists already, and adding it again could take its ports away: %w", id, model.ErrConfig)}
	}
	v := gs305epVLAN{name: name, modes: map[int]model.VlanMode{}}
	for port := range page.pvids {
		v.modes[port] = model.VlanExcluded
	}
	form, err := page.form("Add", id, v)
	if err != nil {
		return err
	}
	return w.sendGS305EPVLANs(ctx, w.spec.VlanMembershipPath, form, page, page.with(id, v), fmt.Sprintf("create VLAN %d", id))
}

func (w *Writer) deleteGS305EPVLAN(ctx context.Context, id int) error {
	page, err := w.gs305epVLANPage(ctx)
	if err != nil {
		return err
	}
	if _, err := page.vlan(id); err != nil {
		return err
	}
	switch strconv.Itoa(id) {
	case "1":
		return fmt.Errorf("VLAN 1 is the switch's default VLAN, which is not deleted: %w", model.ErrConfig)
	case page.voice:
		return fmt.Errorf("VLAN %d is the voice VLAN, which is not deleted: %w", id, model.ErrConfig)
	}
	for _, port := range slices.Sorted(maps.Keys(page.pvids)) {
		if page.pvids[port] == id {
			return fmt.Errorf("VLAN %d is the PVID of port %d, which deleting it would change; set another PVID first: %w", id, port, model.ErrConfig)
		}
	}
	want := page
	want.vlans = maps.Clone(page.vlans)
	delete(want.vlans, id)
	form := map[string]string{"ACTION": "Delete", "VLAN_ID": strconv.Itoa(id)}
	return w.sendGS305EPVLANs(ctx, w.spec.VlanMembershipPath, form, page, want, fmt.Sprintf("delete VLAN %d", id))
}

func (w *Writer) setGS305EPPVID(ctx context.Context, port, id int) error {
	page, err := w.gs305epVLANPage(ctx)
	if err != nil {
		return err
	}
	v, err := page.vlan(id)
	if err != nil {
		return err
	}
	switch mode, ok := v.modes[port]; {
	case !ok:
		return errNoPort("vlan.cgi", port, slices.Sorted(maps.Keys(v.modes)))
	case mode == model.VlanExcluded:
		return fmt.Errorf("port %d is not in VLAN %d, and the switch refuses such a PVID; put the port in the VLAN first: %w", port, id, model.ErrConfig)
	}
	want := page
	want.pvids = maps.Clone(page.pvids)
	want.pvids[port] = id
	form := map[string]string{"PORT": strconv.Itoa(port), "PVID": strconv.Itoa(id)}
	return w.sendGS305EPVLANs(ctx, w.spec.PvidPath, form, page, want, fmt.Sprintf("PVID for port %d -> %d", port, id))
}
