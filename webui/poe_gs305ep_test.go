package webui_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

const (
	gs305epStatus = "ntgrrc/gs305ep_getPoePortStatus.html"
	gs305epConfig = "ntgrrc/gs305ep_PoEPortConfig.html"
)

var gs305epPowerRE = regexp.MustCompile(`(id="hidPortPwr" value=")[01]`)

// gs305epConfigPage is the captured page with the hash "h" and PoE as on says.
func gs305epConfigPage(on map[int]bool) string {
	data, err := os.ReadFile("testdata/http/" + gs305epConfig)
	if err != nil {
		panic(err)
	}
	port := 0
	html := gs305epPowerRE.ReplaceAllStringFunc(string(data), func(old string) string {
		port++
		if on[port] {
			return old[:len(old)-1] + "1"
		}
		return old[:len(old)-1] + "0"
	})
	return strings.Replace(html, strings.Repeat("0", 32), "h", 1)
}

// oneLine is a PoE port as text, with the nil fields as "-".
func oneLine(p model.PoEStatus) string {
	return fmt.Sprintf("%d %v %v %s mode=%s prio=%s type=%s limit=%s max=%s detect=%s class=%s", p.Port, p.AdminEnabled, p.Detect,
		orDash(p.PowerMw), orDash(p.PowerMode), orDash(p.Priority), orDash(p.LimitType), orDash(p.PowerLimitMw),
		orDash(p.MaxPowerMw), orDash(p.DetectionType), orDash(p.PdClass))
}

func orDash[T any](v *T) string {
	if v == nil {
		return "-"
	}
	return fmt.Sprint(*v)
}

func gs305epGetPoE(t *testing.T, status, config string) ([]model.PoEStatus, error) {
	t.Helper()
	r := mustNewReader(t, newFakeSession(map[string]any{"/getPoePortStatus.cgi": status, "/PoEPortConfig.cgi": config}), "gs305ep")
	return r.GetPoE(context.Background())
}

// The two pages of the capture are from different moments: port 1 delivers power
// on one and is disabled on the other.
func TestGS305EPGetPoE(t *testing.T) {
	got, err := gs305epGetPoE(t, readFixture(t, gs305epStatus), readFixture(t, gs305epConfig))
	if err != nil {
		t.Fatal(err)
	}
	const config = " mode=802.3at prio=low type=user limit=30000 max=- detect=802.3af 4point only class="
	want := []string{
		fmt.Sprint("1 false ", model.PoEDetectDelivering, " 4400", config, "0"),
		fmt.Sprint("2 true ", model.PoEDetectSearching, " 0", config, "unknown"),
		fmt.Sprint("3 true ", model.PoEDetectSearching, " 0", config, "unknown"),
		fmt.Sprint("4 true ", model.PoEDetectSearching, " 0", config, "unknown"),
	}
	for i := range want {
		if i >= len(got) || oneLine(got[i]) != want[i] {
			t.Errorf("port %d of %d = %s, want %s", i+1, len(got), oneLine(got[min(i, len(got)-1)]), want[i])
		}
	}
}

// A GS308EPP has the same page, with a state that the GS305EP's does not show.
func TestParsePoEStatusOfAGS308EPP(t *testing.T) {
	got, err := webui.ParsePoEStatus(readFixture(t, "ntgrrc/gs308epp_getPoePortStatus.html"))
	if err != nil || len(got) != 8 {
		t.Fatalf("%d ports, %v, want 8", len(got), err)
	}
	if p := got[2]; p.Detect != model.PoEDetectDelivering || *p.PowerMw != 1700 || *p.PdClass != model.PoEClass3 || !p.AdminEnabled {
		t.Errorf("port 3 = %s", oneLine(p))
	}
	if p := got[7]; p.Detect != model.PoEDetectDisabled || p.AdminEnabled {
		t.Errorf("port 8 = %s, want it disabled", oneLine(p))
	}
}

func TestGS305EPPoEWords(t *testing.T) {
	status, config := readFixture(t, gs305epStatus), readFixture(t, gs305epConfig)
	for _, tc := range []struct{ old, new, want string }{
		{"<span>802.3at</span>", "<span>Legacy</span>", "mode=legacy"},
		{"<span>802.3at</span>", "<span>802.3af</span>", "mode=802.3af"},
		{">Low<", ">Critical<", "prio=critical"},
		{">User<", ">None<", "type=none"},
		{">User<", ">Class<", "type=class"},
		{`Show">30.0<`, `Show">16.2<`, "limit=16200"},
		{">IEEE 802<", ">Legacy<", "detect=legacy only"},
		{">IEEE 802<", ">4pt 802.3af + Legacy<", "detect=802.3af 4point and legacy"},
		{">IEEE 802<", ">Something New<", "detect=Something New"},
	} {
		got, err := gs305epGetPoE(t, status, strings.Replace(config, tc.old, tc.new, 1))
		if err != nil || !strings.Contains(oneLine(got[0])+" ", tc.want+" ") {
			t.Errorf("%s: port 1 = %v, %v, want %s", tc.new, got, err, tc.want)
		}
	}
	got, err := gs305epGetPoE(t, strings.Replace(status, "Delivering Power", "Thinking", 1), config)
	if err != nil || got[0].Detect != model.PoEDetectUnknown {
		t.Errorf("unknown state: %v, %v", got, err)
	}
}

func TestGS305EPPoERefusesAnotherPage(t *testing.T) {
	status, config := readFixture(t, gs305epStatus), readFixture(t, gs305epConfig)
	// What an earlier version of this library took for the page.
	const invented = `<table><tr class="portID"><td>1</td><td>Delivering</td><td>12800</td></tr></table>`
	for name, tc := range map[string]struct{ status, config string }{
		"invented status page": {invented, config},
		"other config page":    {status, "<html></html>"},
		"no state":             {strings.Replace(status, "poe-power-mode", "x", 1), config},
		"no class":             {strings.Replace(status, "powClassShow", "x", 1), config},
		"no power":             {strings.Replace(status, "ml574", "x", 1), config},
		"power not a number":   {strings.Replace(status, "<span>4.4</span>", "<span>much</span>", 1), config},
		"port not numbered":    {strings.Replace(status, `class="port" value="1"`, `class="port" value=""`, 1), config},
		"port twice":           {strings.Replace(status, `class="port" value="2"`, `class="port" value="1"`, 1), config},
		"port only in status":  {status, strings.Replace(config, `class="port" value="3"`, `class="port" value="9"`, 1)},
		"PoE neither on nor off": {status, strings.Replace(config,
			`id="hidPortPwr" value="1"`, `id="hidPortPwr" value="2"`, 1)},
		"no priority":       {status, strings.Replace(config, "portPrioShow", "x", 1)},
		"no detection type": {status, strings.Replace(config, "detecTypeShow", "x", 1)},
		"two modes": {status, strings.Replace(config, `class="pwrMode"`,
			`class="pwrMode" value="1"><input class="pwrMode"`, 1)},
		"limit not a number": {status, strings.Replace(strings.Replace(config, `Show">30.0<`, `Show">much<`, 2), `value="0"`, `value="1"`, 1)},
	} {
		if got, err := gs305epGetPoE(t, tc.status, tc.config); err == nil {
			t.Errorf("%s: no error, got %v", name, got)
		} else if !errors.Is(err, model.ErrHTTPUnexpectedPage) {
			t.Errorf("%s: err = %v, want ErrHTTPUnexpectedPage", name, err)
		}
	}
}

// Each setting has a value of its own, so that none can stand for another.
var gs305epOtherSettings = strings.NewReplacer(
	`id="hidPwrMode" value="3"`, `id="hidPwrMode" value="1"`,
	`id="hidPortPrio" value="0"`, `id="hidPortPrio" value="3"`,
	`id="hidLimitType" value="2"`, `id="hidLimitType" value="0"`,
	`class="pwrLimit" value="30.0"`, `class="pwrLimit" value="16.2"`,
	`id="hidDetecType" value="2"`, `id="hidDetecType" value="4"`,
	`class="longerDetect" value="2"`, `class="longerDetect" value="5"`)

func TestPoeApplyFormNeedsTheHash(t *testing.T) {
	page := strings.Replace(readFixture(t, gs305epConfig), `name='hash' id='hash'`, `name='x'`, 1)
	if form, err := webui.PoeApplyForm(1, true, page); !errors.Is(err, model.ErrHTTPUnexpectedPage) {
		t.Errorf("%v, %v, want ErrHTTPUnexpectedPage", form, err)
	}
}

func TestPoeApplyFormKeepsTheSettings(t *testing.T) {
	want := map[string]string{
		"ACTION": "Apply", "portID": "2", "ADMIN_MODE": "1", "PORT_PRIO": "3", "POW_MOD": "1", "POW_LIMT_TYP": "0",
		"POW_LIMT": "16.2", "DETEC_TYP": "4", "DISCONNECT_TYP": "", "hash": strings.Repeat("0", 32),
	}
	page := gs305epOtherSettings.Replace(readFixture(t, gs305epConfig))
	if got, err := webui.PoeApplyForm(3, true, page); err != nil || !maps.Equal(got, want) {
		t.Errorf("GS305EP: %v, %v, want %v", got, err, want)
	}
	want["ADMIN_MODE"], want["DISCONNECT_TYP"] = "0", "5"
	page = gs305epOtherSettings.Replace(readFixture(t, "ntgrrc/gs308epp_PoEPortConfig.html"))
	if got, err := webui.PoeApplyForm(3, false, page); err != nil || !maps.Equal(got, want) {
		t.Errorf("GS308EPP: %v, %v, want %v", got, err, want)
	}
}

const gs305epLoginPage = `<input type="password" id="password" name="password"><input id="rand" name="rand" value="1">`

// gs305epPoESession answers each GET of the page with the next of pages, and each
// POST with reply.
type gs305epPoESession struct {
	webui.Session
	pages []string
	reply string
	posts []map[string]string
}

func (s *gs305epPoESession) GetPage(context.Context, string) (string, error) {
	page := s.pages[0]
	if len(s.pages) > 1 {
		s.pages = s.pages[1:]
	}
	return page, nil
}

func (s *gs305epPoESession) PostForm(_ context.Context, _ string, form map[string]string) (string, error) {
	s.posts = append(s.posts, form)
	return s.reply, nil
}

func TestGS305EPPoEWritesNothingItCannotSendBack(t *testing.T) {
	page := readFixture(t, gs305epConfig)
	set := func(w *webui.Writer) error { return w.SetPoE(context.Background(), 1, true, false) }
	cycle := func(w *webui.Writer) error { return w.CyclePoE(context.Background(), 1, false) }
	for name, tc := range map[string]struct {
		page  string
		write func(*webui.Writer) error
		want  error
	}{
		"no priority":                      {strings.Replace(page, `class="portPrio"`, `class="x"`, 1), set, model.ErrHTTPUnexpectedPage},
		"no mode":                          {strings.Replace(page, `class="pwrMode"`, `class="x"`, 1), set, model.ErrHTTPUnexpectedPage},
		"no limit type":                    {strings.Replace(page, `class="pwrLimitType"`, `class="x"`, 1), set, model.ErrHTTPUnexpectedPage},
		"empty limit":                      {strings.Replace(page, `value="30.0"`, `value=""`, 1), set, model.ErrHTTPUnexpectedPage},
		"no detection type":                {strings.Replace(page, `class="detecType"`, `class="x"`, 1), set, model.ErrHTTPUnexpectedPage},
		"longer detection shown, not sent": {strings.Replace(page, `<span class="detecTypeShow"`, `<span class="longerDetectShow">Enable</span><span class="detecTypeShow"`, 1), set, model.ErrHTTPUnexpectedPage},
		"longer detection empty":           {strings.Replace(page, `<span class="detecTypeShow"`, `<input class="longerDetect" value=""><span class="detecTypeShow"`, 1), set, model.ErrHTTPUnexpectedPage},
		"mode twice, span last":            {strings.Replace(page, `<span class="detecTypeShow"`, `<span class="pwrMode">9</span><span class="detecTypeShow"`, 1), set, model.ErrHTTPUnexpectedPage},
		"mode twice, span first":           {strings.Replace(page, `<input type="hidden" class="pwrMode"`, `<span class="pwrMode">9</span><input type="hidden" class="pwrMode"`, 1), set, model.ErrHTTPUnexpectedPage},
		"detection word twice":             {strings.Replace(page, `<span class="detecTypeShow"`, `<span class="detecTypeShow"></span><span class="detecTypeShow"`, 1), set, model.ErrHTTPUnexpectedPage},
		"no hash":                          {strings.Replace(page, `name='hash' id='hash'`, `name='x'`, 1), set, model.ErrHTTPUnexpectedPage},
		"no list":                          {`<input name='hash' value="h">`, set, model.ErrHTTPUnexpectedPage},
		"another port twice":               {strings.Replace(page, `class="port" value="3"`, `class="port" value="2"`, 1), set, model.ErrHTTPUnexpectedPage},
		"login page":                       {gs305epLoginPage, set, model.ErrHTTPAuth},
		"cycle, no hash":                   {strings.Replace(page, `name='hash' id='hash'`, `name='x'`, 1), cycle, model.ErrHTTPUnexpectedPage},
		"cycle, no list":                   {`<input name='hash' value="h">`, cycle, model.ErrHTTPUnexpectedPage},
		"cycle, login page":                {gs305epLoginPage, cycle, model.ErrHTTPAuth},
	} {
		sess := &gs305epPoESession{pages: []string{tc.page}, reply: "SUCCESS"}
		if err := tc.write(mustNewWriter(t, sess, "gs305ep")); !errors.Is(err, tc.want) || len(sess.posts) != 0 {
			t.Errorf("%s: err = %v after %d requests, want %v and none", name, err, len(sess.posts), tc.want)
		}
	}
}

func TestGS305EPSetPoEReadsAllBack(t *testing.T) {
	page := readFixture(t, gs305epConfig)
	on := strings.Replace(page, `id="hidPortPwr" value="0"`, `id="hidPortPwr" value="1"`, 1)
	for name, tc := range map[string]struct {
		after, reply, want string
	}{
		"done":                              {on, "SUCCESS\n", ""},
		"still off":                         {page, "SUCCESS", "did not read back"},
		"priority changed too":              {strings.Replace(on, `id="hidPortPrio" value="0"`, `id="hidPortPrio" value="2"`, 1), "SUCCESS", "PORT_PRIO changed as well"},
		"limit changed too":                 {strings.Replace(on, `class="pwrLimit" value="30.0"`, `class="pwrLimit" value="15.4"`, 1), "SUCCESS", "POW_LIMT changed as well"},
		"another page after":                {"<html></html>", "SUCCESS", "could not be read back"},
		"another answer":                    {on, "some <b>error</b>", `it answered "some error"; the page now has PoE on=true for port 1`},
		"another answer, off":               {page, "some error", "the page now has PoE on=false for port 1"},
		"another answer, then another page": {"<html></html>", "some error", "the page could not be read again"},
		"unread after":                      {strings.Replace(on, ">IEEE 802<", "><", 1), "SUCCESS", "could not be read back"},
	} {
		sess := &gs305epPoESession{pages: []string{page, tc.after}, reply: tc.reply}
		err := mustNewWriter(t, sess, "gs305ep").SetPoE(context.Background(), 1, true, false)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestGS305EPPoECycleNeedsTheAnswer(t *testing.T) {
	for _, reply := range []string{"", "some error", "<html>SUCCESS</html>"} {
		sess := &gs305epPoESession{pages: []string{readFixture(t, gs305epConfig)}, reply: reply}
		w := mustNewWriter(t, sess, "gs305ep")
		for _, err := range []error{w.CyclePoE(context.Background(), 2, false), w.ClearPoEFault(context.Background(), 2, false)} {
			if !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), "not known whether") {
				t.Errorf("answer %q: err = %v", reply, err)
			}
		}
	}
}

// The error shows what the switch answered, but nothing long or secret of it.
func TestGS305EPPoEQuotesTheAnswer(t *testing.T) {
	page := readFixture(t, gs305epConfig)
	sess := &gs305epPoESession{pages: []string{page}, reply: "<html><script>var a = 1;</script>\n<b>Busy</b> 0123456789abcdef0123 " + strings.Repeat("word ", 99)}
	err := mustNewWriter(t, sess, "gs305ep").CyclePoE(context.Background(), 2, false)
	if err == nil || !strings.Contains(err.Error(), `it answered "Busy [hidden] word`) || !strings.Contains(err.Error(), "(shortened)") ||
		strings.Contains(err.Error(), "0123") || strings.Contains(err.Error(), "var a") || len(err.Error()) > 500 {
		t.Errorf("err = %v", err)
	}
}

// lastFourPorts makes a page of the GS308EP, with eight ports, into one of a switch
// with four: 5 to 8 become 1 to 4.
func lastFourPorts(page string) string {
	const item = `<li class="poe_port_list_item`
	parts := strings.Split(page, item)
	page = strings.Join(append(parts[:1], parts[5:]...), item)
	return regexp.MustCompile(`class="port" value="\d"`).ReplaceAllStringFunc(page, func(old string) string {
		return old[:len(old)-2] + string(old[len(old)-2]-4) + `"`
	})
}

// Port 7 of this GS308EP has only zeros, because the switch could not read its
// settings. Port 8 is off too, with settings.
func TestGS305EPPortThatTheSwitchCouldNotRead(t *testing.T) {
	status, config := readFixture(t, "py-netgear-plus/gs308ep_getPoePortStatus.html"), readFixture(t, "py-netgear-plus/gs308ep_PoEPortConfig.html")
	got, err := gs305epGetPoE(t, lastFourPorts(status), lastFourPorts(config))
	if err != nil || len(got) != 4 {
		t.Fatalf("%d ports, %v, want 4", len(got), err)
	}
	for port, want := range map[int]string{
		3: fmt.Sprint("3 false ", model.PoEDetectDisabled, " 0 mode=- prio=- type=- limit=- max=- detect=- class=unknown"),
		4: fmt.Sprint("4 false ", model.PoEDetectDisabled, " 0 mode=802.3at prio=low type=user limit=30000 max=- detect=802.3af 4point only class=unknown"),
	} {
		if line := oneLine(got[port-1]); line != want {
			t.Errorf("got  %s\nwant %s", line, want)
		}
	}
	for port := range 8 {
		_, err := webui.PoeApplyForm(port+1, true, config)
		if port+1 == 7 && !errors.Is(err, model.ErrHTTPUnexpectedPage) || port+1 != 7 && err != nil {
			t.Errorf("a change of port %d: %v", port+1, err)
		}
	}

	// Each sign is enough. Whether PoE is on cannot be believed then either.
	config = readFixture(t, gs305epConfig)
	for name, old := range map[string][2]string{
		"detection code": {`id="hidDetecType" value="2"`, `id="hidDetecType" value="0"`},
		"detection word": {">IEEE 802<", "><"},
		"longer detect":  {`<input type="hidden" class="detecType"`, `<input type="hidden" class="longerDetect" value="0"><input type="hidden" class="detecType"`},
	} {
		page := strings.Replace(config, old[0], old[1], 1)
		if page == config {
			t.Fatalf("%s: not in the page", name)
		}
		sess := &gs305epPoESession{pages: []string{page}, reply: "SUCCESS"}
		err := mustNewWriter(t, sess, "gs305ep").SetPoE(context.Background(), 1, true, false)
		if !errors.Is(err, model.ErrHTTPUnexpectedPage) || len(sess.posts) != 0 {
			t.Errorf("%s: err = %v after %d requests, want ErrHTTPUnexpectedPage and none", name, err, len(sess.posts))
		}
		got, err := gs305epGetPoE(t, readFixture(t, gs305epStatus), page)
		if err != nil || got[0].Priority != nil || !got[0].AdminEnabled {
			t.Errorf("%s: port 1 = %v, %v, want no configuration, and PoE on as the status page has it", name, got, err)
		}
	}
}

// With the limit type Class the limit may follow the device.
func TestGS305EPSetPoELimitByClass(t *testing.T) {
	page := strings.Replace(readFixture(t, gs305epConfig), `id="hidLimitType" value="2"`, `id="hidLimitType" value="1"`, 1)
	after := strings.Replace(page, `id="hidPortPwr" value="0"`, `id="hidPortPwr" value="1"`, 1)
	after = strings.Replace(after, `class="pwrLimit" value="30.0"`, `class="pwrLimit" value="7.0"`, 1)
	sess := &gs305epPoESession{pages: []string{page, after}, reply: "SUCCESS"}
	if err := mustNewWriter(t, sess, "gs305ep").SetPoE(context.Background(), 1, true, false); err != nil {
		t.Error(err)
	}
}

// The same pages written in another way are read alike.
func TestGS305EPPoEMarkup(t *testing.T) {
	status, config := readFixture(t, gs305epStatus), readFixture(t, gs305epConfig)
	want, err := gs305epGetPoE(t, status, config)
	if err != nil {
		t.Fatal(err)
	}
	wantForm, err := webui.PoeApplyForm(2, true, config)
	if err != nil {
		t.Fatal(err)
	}
	input := regexp.MustCompile(`<input type="hidden" (class="\w+")(| id="\w+") (value="[^"]*")>`)
	for name, change := range map[string]func(string) string{
		"single quotes": func(s string) string {
			return input.ReplaceAllStringFunc(s, func(t string) string { return strings.ReplaceAll(t, `"`, "'") })
		},
		"slash at the end": func(s string) string { return input.ReplaceAllString(s, `<input type="hidden" $1$2 $3 />`) },
		"other order":      func(s string) string { return input.ReplaceAllString(s, `<input $3$2 $1 type="hidden">`) },
		"more attributes": func(s string) string {
			return input.ReplaceAllString(s, `<input data-a="1>0" type="hidden" $1 disabled$2 $3>`)
		},
		"more classes": func(s string) string {
			return strings.NewReplacer(`<li class="`, `<li id="a" class="b `, `<span class="`, `<span class="b `, `poe-power-mode"`, `poe-power-mode b"`).Replace(s)
		},
	} {
		if change(config) == config {
			t.Fatalf("%s: nothing was changed", name)
		}
		got, err := gs305epGetPoE(t, change(status), change(config))
		if err != nil || fmt.Sprint(lines(got)) != fmt.Sprint(lines(want)) {
			t.Errorf("%s: %v, %v, want %v", name, lines(got), err, lines(want))
		}
		if form, err := webui.PoeApplyForm(2, true, change(config)); err != nil || !maps.Equal(form, wantForm) {
			t.Errorf("%s: %v, %v, want %v", name, form, err, wantForm)
		}
	}
}

func lines(ports []model.PoEStatus) []string {
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		out = append(out, oneLine(p))
	}
	return out
}

// An answer with the login page is an authentication error, so that the next call
// logs in again.
func TestGS305EPPoEAnsweredByTheLoginPage(t *testing.T) {
	sess := &gs305epPoESession{pages: []string{readFixture(t, gs305epConfig)}, reply: gs305epLoginPage}
	w := mustNewWriter(t, sess, "gs305ep")
	for _, err := range []error{w.SetPoE(context.Background(), 2, false, false), w.CyclePoE(context.Background(), 2, false)} {
		if !errors.Is(err, model.ErrHTTPAuth) || !strings.Contains(err.Error(), "the change was sent") {
			t.Errorf("err = %v, want ErrHTTPAuth", err)
		}
	}
}
