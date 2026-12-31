package webui_test

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

const gs308epVLANs = "py-netgear-plus/gs308ep_vlan.html"

func TestParseGS308EPVLANs(t *testing.T) {
	page := readFixture(t, gs308epVLANs)
	r := mustNewReader(t, newFakeSession(map[string]any{"/vlan.cgi": page}), "gs305ep")
	vlans, err := r.GetVLANs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	all := []int{1, 2, 3, 4, 5, 6, 7, 8}
	want := []model.VLANInfo{
		{VlanID: 1, Name: model.Ptr("Default"), MemberPorts: all, TaggedPorts: []int{}, UntaggedPorts: all},
		{VlanID: 100, Name: model.Ptr("a name"), MemberPorts: all[1:], TaggedPorts: []int{2}, UntaggedPorts: all[2:]},
	}
	if !reflect.DeepEqual(vlans, want) {
		t.Errorf("VLANs = %+v, want %+v", vlans, want)
	}
	if one, err := r.GetVLAN(context.Background(), 100); err != nil || one == nil || !reflect.DeepEqual(*one, want[1]) {
		t.Errorf("VLAN 100 = %+v, %v", one, err)
	}
	if none, err := r.GetVLAN(context.Background(), 5); err != nil || none != nil {
		t.Errorf("VLAN 5 = %+v, %v, want none", none, err)
	}
	pvids, err := r.GetPVIDs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range pvids {
		if p != (model.Pvid{Port: i + 1, Vlan: 1}) {
			t.Errorf("PVID %d = %+v", i, p)
		}
	}
	if len(pvids) != 8 {
		t.Errorf("%d PVIDs, want 8", len(pvids))
	}
}

// change is a replacement of the first place where a text occurs in the capture.
type change struct{ old, new string }

func changedVLANPage(t *testing.T, changes ...change) string {
	t.Helper()
	page := readFixture(t, gs308epVLANs)
	for _, c := range changes {
		if !strings.Contains(page, c.old) {
			t.Fatalf("the capture has no %s", c.old)
		}
		page = strings.Replace(page, c.old, c.new, 1)
	}
	return page
}

var (
	vlanNum2   = `id='vlanNum' value='2'`
	mode4      = `id='vlanMod' value="4"`
	port1Out   = change{`value='31222222'`, `value='21222222'`}
	port1List  = change{`<span>2 3 4 5 6 7 8 <i`, `<span>1 2 3 4 5 6 7 8 <i`}
	port1PVIDs = change{`>1*, <`, `>1*, 100, <`}
	port1Tag   = change{`value='31222222'`, `value='11222222'`}
)

func TestParseVLANsTagsAndNames(t *testing.T) {
	// The first "1*, 100, " is that of port 2.
	page := changedVLANPage(t, port1Tag, port1List, change{">a name<", ">a &lt;b&gt; &amp; c<"}, change{`>1*, 100, <`, `>1, 100*, <`}, port1PVIDs)
	for name, page := range map[string]string{
		"as captured":  page,
		"other quotes": strings.NewReplacer(`"`, `'`, `'`, `"`).Replace(page),
		"upper case":   regexp.MustCompile(`</?(span|input)\b`).ReplaceAllStringFunc(page, strings.ToUpper),
	} {
		vlans, err := webui.ParseVLANs(page)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if v := vlans[1]; !slices.Equal(v.TaggedPorts, []int{1, 2}) || len(v.UntaggedPorts) != 6 || *v.Name != "a <b> & c" {
			t.Errorf("%s: VLAN 100 = %+v, named %q", name, v, *v.Name)
		}
		pvids, err := webui.ParsePVIDs(page)
		if err != nil || pvids[1].Vlan != 100 || pvids[2].Vlan != 1 {
			t.Errorf("%s: PVIDs = %v, %v", name, pvids, err)
		}
	}
}

func TestParseVLANsRefusesOtherPages(t *testing.T) {
	for name, tc := range map[string]struct {
		change change
		want   error
	}{
		"no VLANs in use":      {change{mode4, `id='vlanMod' value="0"`}, model.ErrUnsupportedCapability},
		"basic 802.1Q":         {change{mode4, `id='vlanMod' value="3"`}, model.ErrUnsupportedCapability},
		"unknown mode":         {change{mode4, `id='vlanMod' value="5"`}, model.ErrHTTPUnexpectedPage},
		"negative mode":        {change{mode4, `id='vlanMod' value="-1"`}, model.ErrHTTPUnexpectedPage},
		"no mode":              {change{mode4, ``}, model.ErrHTTPUnexpectedPage},
		"two modes":            {change{mode4, mode4 + `><input id='vlanMod' value="3"`}, model.ErrHTTPUnexpectedPage},
		"unknown member code":  {change{`'31222222'`, `'31222224'`}, model.ErrHTTPUnexpectedPage},
		"too few member codes": {change{`'31222222'`, `'3122222'`}, model.ErrHTTPUnexpectedPage},
		"too many":             {change{`'31222222'`, `'312222223'`}, model.ErrHTTPUnexpectedPage},
		"list disagrees":       {change{`'31222222'`, `'13222222'`}, model.ErrHTTPUnexpectedPage},
		"no member codes":      {change{`<input hidden-mem`, `<input other`}, model.ErrHTTPUnexpectedPage},
		"a VLAN twice":         {change{`</i>100</span>`, `</i>1</span>`}, model.ErrHTTPUnexpectedPage},
		"a VLAN of no number":  {change{`</i>100</span>`, `</i>all</span>`}, model.ErrHTTPUnexpectedPage},
		"a port twice":         {change{`<span class="pot-num">2<`, `<span class="pot-num">1<`}, model.ErrHTTPUnexpectedPage},
		"a port once more":     {change{`<span class="pot-num">2<`, `<span class="pot-num">1</span><span pvid-str>1*</span><span class="pot-num">2<`}, model.ErrHTTPUnexpectedPage},
		"two PVIDs of a port":  {change{`>1*, 100, <`, `>1*, 100*, <`}, model.ErrHTTPUnexpectedPage},
		"a PVID of no number":  {change{`>1*, 100, <`, `>1*, x, <`}, model.ErrHTTPUnexpectedPage},
		"PVID of no VLAN":      {change{`>1*, 100, <`, `>1, 100, 5*, <`}, model.ErrHTTPUnexpectedPage},
		"a VLAN not in a port": {change{`>1*, 100, <`, `>1*, <`}, model.ErrHTTPUnexpectedPage},
		"a VLAN only in one":   {change{`>1*, <`, `>1*, 100, <`}, model.ErrHTTPUnexpectedPage},
		"a VLAN more":          {change{vlanNum2, `id='vlanNum' value='3'`}, model.ErrHTTPUnexpectedPage},
		"no number of VLANs":   {change{vlanNum2, ``}, model.ErrHTTPUnexpectedPage},
	} {
		page := changedVLANPage(t, tc.change)
		if _, err := webui.ParseVLANs(page); !errors.Is(err, tc.want) {
			t.Errorf("%s: ParseVLANs: %v, want %v", name, err, tc.want)
		}
		if _, err := webui.ParsePVIDs(page); !errors.Is(err, tc.want) {
			t.Errorf("%s: ParsePVIDs: %v, want %v", name, err, tc.want)
		}
	}
	for name, page := range map[string]string{
		"empty":    "",
		"no VLANs": strings.ReplaceAll(readFixture(t, gs308epVLANs), "vid-4", "vid-5"),
		"no PVIDs": strings.ReplaceAll(readFixture(t, gs308epVLANs), "pvid-str", "pvid"),
	} {
		if _, err := webui.ParseVLANs(page); !errors.Is(err, model.ErrHTTPUnexpectedPage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The VLANs are still known when a port has no PVID.
	page := changedVLANPage(t, change{`>1*, 100, <`, `>1, 100, <`})
	if _, err := webui.ParsePVIDs(page); !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), "port 2") {
		t.Errorf("no PVID marked: %v", err)
	}
	if vlans, err := webui.ParseVLANs(page); err != nil || len(vlans) != 2 {
		t.Errorf("no PVID marked: ParseVLANs: %v, %v", vlans, err)
	}
}

type vlanWrite func(*webui.Writer) error

func setMode(vlan, port int, mode model.VlanMode) vlanWrite {
	return func(w *webui.Writer) error {
		return w.SetVlanMembership(context.Background(), vlan, port, mode, false)
	}
}

func setPVID(port, vlan int) vlanWrite {
	return func(w *webui.Writer) error { return w.SetPVID(context.Background(), port, vlan, false) }
}

func createVLAN(vlan int, name string) vlanWrite {
	return func(w *webui.Writer) error { return w.CreateVlan(context.Background(), vlan, name) }
}

func deleteVLAN(vlan int) vlanWrite {
	return func(w *webui.Writer) error { return w.DeleteVlan(context.Background(), vlan, false) }
}

var (
	hash0 = strings.Repeat("0", 32)
	// VLAN 100 as it is, and VLAN 200, which is new.
	row100  = regexp.MustCompile(`(?s)<li class="tab-pad">\s*<div li-header class="li-header cols-3 child-v-top">\s*<span vid-4><i class="phone-wrap"></i>100<.*?</li>`)
	gone100 = strings.NewReplacer("1*, 100, ", "1*, ", vlanNum2, `id='vlanNum' value='1'`)
)

// Each change sends the one request that py-netgear-plus sends, with everything
// that is not to change as the page had it.
func TestGS305EPVLANWrites(t *testing.T) {
	t.Parallel()
	before := changedVLANPage(t)
	row := row100.FindString(before)
	excluded5 := changedVLANPage(t, change{`'31222222'`, `'31223222'`}, change{`<span>2 3 4 5 6 7 8 <i`, `<span>2 3 4 6 7 8 <i`})
	if lists := strings.SplitAfterN(excluded5, "1*, 100, ", 5); len(lists) == 5 { // the fourth is that of port 5
		lists[3] = strings.Replace(lists[3], "1*, 100, ", "1*, ", 1)
		excluded5 = strings.Join(lists, "")
	}
	row200 := strings.NewReplacer("</i>100<", "</i>200<", "a name", "new", "31222222", "33333333", "2 3 4 5 6 7 8 ", "").Replace(row)
	for name, tc := range map[string]struct {
		write vlanWrite
		after string
		want  map[string]string
	}{
		"add a tagged port": {setMode(100, 1, model.VlanTagged), changedVLANPage(t, port1Tag, port1List, port1PVIDs), map[string]string{
			"ACTION": "Apply", "VLAN_ID": "100", "VLAN_NAME": "a name", "hiddenMem": "11222222"}},
		"exclude a port": {setMode(100, 5, model.VlanExcluded), excluded5, map[string]string{
			"ACTION": "Apply", "VLAN_ID": "100", "VLAN_NAME": "a name", "hiddenMem": "31223222"}},
		"create": {createVLAN(200, "new"), strings.NewReplacer(row, row+row200, vlanNum2, `id='vlanNum' value='3'`).Replace(before), map[string]string{
			"ACTION": "Add", "VLAN_ID": "200", "VLAN_NAME": "new", "hiddenMem": "33333333"}},
		"delete": {deleteVLAN(100), gone100.Replace(strings.Replace(before, row, "", 1)), map[string]string{
			"ACTION": "Delete", "VLAN_ID": "100"}},
		"PVID": {setPVID(2, 100), changedVLANPage(t, change{`>1*, 100, <`, `>1, 100*, <`}), map[string]string{
			"PORT": "2", "PVID": "100"}},
	} {
		want := maps.Clone(tc.want)
		want["hash"] = hash0
		if want["VLAN_NAME"] != "" {
			maps.Copy(want, map[string]string{"vlanNum": "99", "voiceVLANID": "0", "voiceVlanCos": "6"})
		}
		sess := &gs305epPoESession{pages: []string{before, tc.after}, reply: before}
		if err := tc.write(mustNewWriter(t, sess, "gs305ep")); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if len(sess.posts) != 1 || !maps.Equal(sess.posts[0], want) {
			t.Errorf("%s: sent %v, want once %v", name, sess.posts, want)
		}

		// The switch did nothing, or more than was asked.
		for how, after := range map[string]string{
			"dropped":      before,
			"another VLAN": strings.Replace(tc.after, ">Default<", ">default<", 1),
			"another port": strings.NewReplacer("22222222", "22222221").Replace(tc.after),
			"voice VLAN":   strings.Replace(tc.after, `id='voVid' type='hidden' value='0'`, `id='voVid' type='hidden' value='1'`, 1),
			"priority":     strings.Replace(tc.after, `<span id='cos' class="selectItem">6<`, `<span id='cos' class="selectItem">5<`, 1),
			"another PVID": strings.Replace(tc.after, `<span class="pot-num">1<`, `<span class="pot-num">9<`, 1),
		} {
			sess := &gs305epPoESession{pages: []string{before, after}, reply: before}
			err := tc.write(mustNewWriter(t, sess, "gs305ep"))
			var failed *model.WriteVerificationError
			if how == "another PVID" {
				if err == nil {
					t.Errorf("%s, %s: no error", name, how)
				}
			} else if !errors.As(err, &failed) {
				t.Errorf("%s, %s: err = %v, want a WriteVerificationError", name, how, err)
			}
			if how == "dropped" && failed != nil && failed.Before != failed.After {
				t.Errorf("%s, %s: before %v, after %v, though nothing changed", name, how, failed.Before, failed.After)
			}
			if len(sess.posts) != 1 {
				t.Errorf("%s, %s: %d requests", name, how, len(sess.posts))
			}
		}
	}
}

// The priority of the voice VLAN is sent back as the page has it.
func TestGS305EPVLANWriteKeepsThePriority(t *testing.T) {
	cos5 := change{`<span id='cos' class="selectItem">6<`, `<span id='cos' class="selectItem">5<`}
	sess := &gs305epPoESession{pages: []string{changedVLANPage(t, cos5), changedVLANPage(t, cos5, port1Tag, port1List, port1PVIDs)}}
	if err := setMode(100, 1, model.VlanTagged)(mustNewWriter(t, sess, "gs305ep")); err != nil || sess.posts[0]["voiceVlanCos"] != "5" {
		t.Errorf("err = %v, sent %v", err, sess.posts)
	}
}

// A name that could make the page unreadable is not sent, whether it is new or the
// switch has it already.
func TestGS305EPVLANNames(t *testing.T) {
	before := changedVLANPage(t)
	for name, ok := range map[string]bool{
		"a": true, "Guests #2": true, "fourteen chars": true, "~!@$%^*()=;,?|": true,
		"a<b": false, "a>b": false, "a&b": false, `a"b`: false, "a'b": false, "a`b": false, "a\tb": false, "a\x7fb": false, "a\x00": false,
		" a": false, "a ": false, " ": false, "Büro": false, "\xff": false, "fifteen letters": false,
	} {
		sess := &gs305epPoESession{pages: []string{before}}
		err := createVLAN(200, name)(mustNewWriter(t, sess, "gs305ep"))
		if sent := len(sess.posts) == 1; sent != ok || !ok && !errors.Is(err, model.ErrConfig) {
			t.Errorf("create %q: sent = %t, %v", name, sent, err)
		}
	}
	err := createVLAN(200, "Büro")(mustNewWriter(t, &gs305epPoESession{pages: []string{before}}, "gs305ep"))
	if err == nil || !strings.Contains(err.Error(), "ASCII") {
		t.Errorf("a name that is not ASCII: %v", err)
	}
	sess := &gs305epPoESession{pages: []string{changedVLANPage(t, change{">a name<", ">a &amp; b<"})}}
	if err := setMode(100, 1, model.VlanTagged)(mustNewWriter(t, sess, "gs305ep")); !errors.Is(err, model.ErrConfig) || len(sess.posts) != 0 {
		t.Errorf("changing the VLAN \"a & b\": %v", err)
	}
}

// A PVID that moves by itself when a port joins a VLAN is reported.
func TestGS305EPVLANWriteReportsAMovedPVID(t *testing.T) {
	after := changedVLANPage(t, port1Out, port1List, change{`>1*, <`, `>1, 100*, <`})
	sess := &gs305epPoESession{pages: []string{changedVLANPage(t), after}}
	err := setMode(100, 1, model.VlanUntagged)(mustNewWriter(t, sess, "gs305ep"))
	var failed *model.WriteVerificationError
	if !errors.As(err, &failed) || !strings.Contains(failed.After.(string), "PVIDs 100 1 1") {
		t.Errorf("err = %v, want the PVIDs", err)
	}
}

func TestGS305EPVLANWritesThatAreRefused(t *testing.T) {
	noNumber := change{`id='voVid' type='hidden' value='0'`, `id='voVid' type='hidden' value='none'`}
	noPVID := change{`>1*, 100, <`, `>1, 100, <`} // of port 2
	pvid100 := change{`>1*, 100, <`, `>1, 100*, <`}
	voice := change{`id='voVid' type='hidden' value='0'`, `id='voVid' type='hidden' value='100'`}
	for name, tc := range map[string]struct {
		change change
		write  vlanWrite
		want   error
	}{
		"out of the PVID's VLAN":      {change{}, setMode(1, 1, model.VlanExcluded), model.ErrConfig},
		"unknown mode":                {change{}, setMode(100, 1, "sideways"), model.ErrConfig},
		"no such port":                {change{}, setMode(100, 9, model.VlanTagged), model.ErrConfig},
		"no such VLAN":                {change{}, setMode(5, 1, model.VlanTagged), model.ErrHTTPUnexpectedPage},
		"voice VLAN":                  {voice, setMode(100, 1, model.VlanTagged), model.ErrUnsupportedCapability},
		"voice VLAN, create":          {voice, createVLAN(200, "new"), model.ErrUnsupportedCapability},
		"no voice VLAN field":         {change{`id='voVid'`, `id='x'`}, createVLAN(200, "new"), model.ErrHTTPUnexpectedPage},
		"voice VLAN of no number":     {noNumber, deleteVLAN(100), model.ErrHTTPUnexpectedPage},
		"no priority":                 {change{`id='cos'`, `id='x'`}, setMode(100, 1, model.VlanTagged), model.ErrHTTPUnexpectedPage},
		"delete the voice VLAN":       {voice, deleteVLAN(100), model.ErrConfig},
		"no PVID, membership":         {noPVID, setMode(100, 1, model.VlanTagged), model.ErrHTTPUnexpectedPage},
		"no PVID, create":             {noPVID, createVLAN(200, "new"), model.ErrHTTPUnexpectedPage},
		"no PVID, delete":             {noPVID, deleteVLAN(100), model.ErrHTTPUnexpectedPage},
		"no PVID, PVID":               {noPVID, setPVID(2, 100), model.ErrHTTPUnexpectedPage},
		"no name in the page":         {change{">a name<", "><"}, setMode(100, 1, model.VlanTagged), model.ErrConfig},
		"create, exists":              {change{}, createVLAN(100, "new"), model.ErrConfig},
		"create, no name":             {change{}, createVLAN(200, ""), model.ErrConfig},
		"create, long name":           {change{}, createVLAN(200, "fifteen letters"), model.ErrConfig},
		"delete, no such VLAN":        {change{}, deleteVLAN(5), model.ErrHTTPUnexpectedPage},
		"delete a PVID's VLAN":        {pvid100, deleteVLAN(100), model.ErrConfig},
		"PVID, port is not in it":     {change{}, setPVID(1, 100), model.ErrConfig},
		"PVID, no such VLAN":          {change{}, setPVID(1, 5), model.ErrHTTPUnexpectedPage},
		"PVID, no such port":          {change{}, setPVID(9, 100), model.ErrConfig},
		"no hash":                     {change{`id='hash'`, `id='x'`}, setPVID(2, 100), model.ErrHTTPUnexpectedPage},
		"other VLAN mode":             {change{mode4, `id='vlanMod' value="2"`}, deleteVLAN(100), model.ErrUnsupportedCapability},
		"port-based, create the same": {change{mode4, `id='vlanMod' value="1"`}, createVLAN(200, "new"), model.ErrUnsupportedCapability},
	} {
		sess := &gs305epPoESession{pages: []string{changedVLANPage(t, tc.change)}}
		if err := tc.write(mustNewWriter(t, sess, "gs305ep")); !errors.Is(err, tc.want) || len(sess.posts) != 0 {
			t.Errorf("%s: err = %v after %d requests, want %v and none", name, err, len(sess.posts), tc.want)
		}
	}
}

// VLAN 1 stays even if it is no port's PVID.
func TestGS305EPDeleteVLAN1(t *testing.T) {
	page := changedVLANPage(t, port1Out, port1List, change{`>1*, <`, `>1*, 100, <`})
	page = strings.ReplaceAll(page, ">1*, 100, <", ">1, 100*, <")
	sess := &gs305epPoESession{pages: []string{page}}
	if err := deleteVLAN(1)(mustNewWriter(t, sess, "gs305ep")); !errors.Is(err, model.ErrConfig) || !strings.Contains(err.Error(), "default VLAN") || len(sess.posts) != 0 {
		t.Errorf("err = %v after %d requests", err, len(sess.posts))
	}
}

func TestGS305EPVLANAnswers(t *testing.T) {
	before := changedVLANPage(t)
	for name, tc := range map[string]struct {
		reply, after string
		want         error
		text         string
	}{
		"PVID refused": {"@2@(100)", before, model.ErrHTTP, "switch refused"},
		"login page":   {gs305epLoginPage, before, model.ErrHTTPAuth, "it is not known whether"},
		"lost after":   {before, "<html></html>", model.ErrHTTPUnexpectedPage, "it is not known whether it was applied"},
	} {
		sess := &gs305epPoESession{pages: []string{before, tc.after}, reply: tc.reply}
		err := setPVID(2, 100)(mustNewWriter(t, sess, "gs305ep"))
		if !errors.Is(err, tc.want) || !strings.Contains(err.Error(), tc.text) || len(sess.posts) != 1 {
			t.Errorf("%s: err = %v after %d requests", name, err, len(sess.posts))
		}
	}
}
