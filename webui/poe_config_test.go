package webui_test

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/virtual"
	"github.com/mithro/go-netgear-switch-library/webui"
)

// changeSession answers with page, and with the pages in after once a change was
// sent. It keeps the changes.
type changeSession struct {
	webui.Session
	page, after, reply string
	poe, poeAfter      string // the GS305EP's PoE page
	forms              []map[string]string
	bodies             []string
}

func (s *changeSession) GetPage(_ context.Context, path string) (string, error) {
	page, after := s.page, s.after
	if s.poe != "" && path == "/PoEPortConfig.cgi" {
		page, after = s.poe, s.poeAfter
	}
	if len(s.forms)+len(s.bodies) > 0 {
		return after, nil
	}
	return page, nil
}

func (s *changeSession) PostForm(_ context.Context, _ string, form map[string]string) (string, error) {
	s.forms = append(s.forms, form)
	return s.reply, nil
}

func (s *changeSession) PostXML(_ context.Context, _, body string) (string, error) {
	s.bodies = append(s.bodies, body)
	return s.reply, nil
}

// poeConfigOf makes a change of words, with "" for a setting that stays.
func poeConfigOf(priority, mode, limitType string, limit int, detection string) model.PoEConfig {
	var c model.PoEConfig
	if priority != "" {
		c.Priority = model.Ptr(model.PoEPriority(priority))
	}
	if mode != "" {
		c.PowerMode = model.Ptr(model.PoEPowerMode(mode))
	}
	if limitType != "" {
		c.LimitType = model.Ptr(model.PoELimitType(limitType))
	}
	if limit != 0 {
		c.PowerLimitMw = &limit
	}
	if detection != "" {
		c.DetectionType = model.Ptr(model.PoEDetectionType(detection))
	}
	return c
}

// On the captured page of each model, a change of the configuration is the request
// that would switch PoE to what it is, but for the fields that are to change.
func TestSetPoEConfigSendsBackTheRest(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, key, page string
		config          model.PoEConfig
		want            map[string]string // by the end of the field's name
	}{
		{"gsm7252ps", "gsm7252ps", "gsm7252ps_poeInterfaceConfiguration.html", poeConfigOf("high", "802.3at", "", 7000, "legacy only"),
			map[string]string{"v_1_2_5": "High", "v_1_2_6": "802.3at", "v_1_2_8": "7000", "v_1_2_9": "Legacy Only"}},
		{"gsm7252ps, by class", "gsm7252ps", "gsm7252ps_poeInterfaceConfiguration.html", poeConfigOf("", "Disable", "class", 0, ""),
			map[string]string{"v_1_2_7": "Dot3AF"}},
		{"gsm7228ps", "gsm7228ps", "gsm7228ps_poeInterfaceConfiguration.html", poeConfigOf("Medium", "802.3af", "", 0, "802.3af 4point and legacy"),
			map[string]string{"v_1_2_5": "Medium", "v_1_2_6": "Disable", "v_1_2_9": "802.3af 4point and Legacy"}},
		{"m4300-16x", "m4300-16x", "m4300_16x_poeInterfaceConfiguration.html", poeConfigOf("critical", "", "user", 7050, ""),
			map[string]string{"v_1_2_5": "Critical", "v_1_2_7": "User", "v_1_2_8": "7.05"}},
		{"gs305ep", "gs305ep", gs305epConfig, poeConfigOf("critical", "802.3af", "", 7100, "802.3af 4point and legacy"),
			map[string]string{"PORT_PRIO": "3", "POW_MOD": "0", "POW_LIMT": "7.1", "DETEC_TYP": "3"}},
		{"gs305ep, by class", "gs305ep", gs305epConfig, poeConfigOf("high", "legacy", "class", 0, "legacy only"),
			map[string]string{"PORT_PRIO": "2", "POW_MOD": "1", "POW_LIMT_TYP": "1", "DETEC_TYP": "1"}},
	} {
		page := readFixture(t, tc.page)
		reply := page
		if tc.key == "gs305ep" {
			reply = "SUCCESS"
		}
		on := !strings.Contains(page, `id="hidPortPwr" value="0"`)
		plain := &changeSession{page: page, after: page, reply: reply}
		if err := mustNewWriter(t, plain, tc.key).SetPoE(ctx, 1, on, false); err != nil {
			t.Fatalf("%s: SetPoE: %v", tc.name, err)
		}
		changed := &changeSession{page: page, after: page, reply: reply}
		// The canned page stays as it is, so the change cannot be verified.
		wantVerificationError(t, mustNewWriter(t, changed, tc.key).SetPoEConfig(ctx, 1, tc.config, false), tc.name)
		if len(changed.forms) != 1 {
			t.Fatalf("%s: %d requests, want 1", tc.name, len(changed.forms))
		}
		got := map[string]string{}
		for field, value := range changed.forms[0] {
			if old, ok := plain.forms[0][field]; !ok || old != value {
				got[field[strings.LastIndex(field, ".")+1:]] = value
			}
		}
		if !maps.Equal(got, tc.want) || len(changed.forms[0]) != len(plain.forms[0]) {
			t.Errorf("%s: changes %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSetPoEConfigOfTheGS728TPP(t *testing.T) {
	page := readFixture(t, "gs728tpp_poe.xml")
	const ok = "<ResponseData><statusCode>0</statusCode></ResponseData>"
	for name, tc := range map[string]struct {
		after, reply, want string
	}{
		"done":         {strings.Replace(page, "<powerPriority>3<", "<powerPriority>1<", 1), ok, ""},
		"no change":    {page, ok, "the priority is low, not high"},
		"PoE off too":  {strings.Replace(strings.Replace(page, "<powerPriority>3<", "<powerPriority>1<", 1), "<adminEnable>1<", "<adminEnable>2<", 1), ok, "changed too, from true to false"},
		"refused":      {page, "<ResponseData><statusCode>3</statusCode></ResponseData>", "3"},
		"another page": {"<html></html>", ok, "could not be verified"},
	} {
		sess := &changeSession{page: page, after: tc.after, reply: tc.reply}
		err := mustNewWriter(t, sess, "gs728tpp").SetPoEConfig(context.Background(), 1, poeConfigOf("high", "", "", 0, ""), false)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
		if len(sess.bodies) != 1 || !strings.Contains(sess.bodies[0], "<interfaceName>g1</interfaceName><interfaceType>1</interfaceType><powerPriority>1</powerPriority></Interface>") {
			t.Errorf("%s: sent %q", name, sess.bodies)
		}
	}
}

// Every value that a page offers goes into the simulated switch and can be read
// back, one after the other, and no other port changes.
func TestSetPoEConfigEveryValue(t *testing.T) {
	const port = 2
	modes := []string{"legacy", "pre-802.3at", "802.3at"}
	detection := []string{"legacy only", "802.3af 4point and legacy", "802.3af 4point only"}
	fastpath := func(firstMode string, priorities ...string) (out []model.PoEConfig) {
		for _, w := range priorities {
			out = append(out, poeConfigOf(w, "", "", 0, ""))
		}
		for _, w := range append([]string{firstMode}, modes...) {
			out = append(out, poeConfigOf("", w, "", 0, ""))
		}
		for _, w := range detection {
			out = append(out, poeConfigOf("", "", "", 0, w))
		}
		return append(out,
			poeConfigOf("", "", "none", 0, ""), poeConfigOf("", "", "class", 0, ""),
			poeConfigOf("", "", "user", 3000, ""), poeConfigOf("", "", "", 30000, ""),
			poeConfigOf("high", "legacy", "user", 12300, "legacy only"))
	}
	for key, changes := range map[string][]model.PoEConfig{
		"gsm7252ps": fastpath("Disable", "critical", "high", "low"),
		"gsm7228ps": fastpath("802.3af", "critical", "high", "medium", "low"),
		"m4300-16x": fastpath("802.3af", "critical", "high", "medium", "low"),
		"gs305ep":   fastpath("802.3af", "critical", "high", "low"),
		"gs728tpp":  {poeConfigOf("high", "", "", 0, ""), poeConfigOf("medium", "", "", 0, ""), poeConfigOf("low", "", "", 0, "")},
	} {
		t.Run(key, func(t *testing.T) {
			t.Parallel()
			vsw, err := virtual.NewVirtualSwitch(key)
			if err != nil {
				t.Fatal(err)
			}
			vsw.State.Poe[3].Admin, vsw.State.Poe[3].Detect = false, 1
			_, addr := startFace(t, key, vsw.State)
			spec := *webui.HTTPSpecs[key]
			spec.Secure = false
			client := webui.NewHTTPClient(addr, "password", &spec)
			r, w := mustNewReader(t, client, key), mustNewWriter(t, client, key)
			for _, c := range changes {
				before, err := r.GetPoE(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				config := maps.Clone(vsw.State.PoeConfig)
				if err := w.SetPoEConfig(context.Background(), port, c, false); err != nil {
					t.Fatalf("%s: %v", poeConfigWords(c), err)
				}
				after, err := r.GetPoE(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				want := &before[port-1]
				for _, set := range []struct{ to, from any }{
					{&want.Priority, c.Priority}, {&want.PowerMode, c.PowerMode}, {&want.LimitType, c.LimitType},
					{&want.PowerLimitMw, c.PowerLimitMw}, {&want.DetectionType, c.DetectionType},
				} {
					if from := reflect.ValueOf(set.from); !from.IsNil() {
						reflect.ValueOf(set.to).Elem().Set(from)
					}
				}
				if !reflect.DeepEqual(after, before) {
					t.Errorf("%s: %s, want %s", poeConfigWords(c), oneLine(after[port-1]), oneLine(*want))
				}
				config[port] = vsw.State.PoeConfig[port]
				if !maps.Equal(config, vsw.State.PoeConfig) {
					t.Errorf("%s: another port changed", poeConfigWords(c))
				}
			}
		})
	}
}

func poeConfigWords(c model.PoEConfig) string {
	return strings.Join([]string{orDash(c.Priority), orDash(c.PowerMode), orDash(c.LimitType), orDash(c.PowerLimitMw), orDash(c.DetectionType)}, "|")
}

// Nothing is sent for a change that cannot be made as it is meant.
func TestSetPoEConfigRefusesBeforeItSends(t *testing.T) {
	pages := map[string]string{
		"gsm7252ps": "gsm7252ps_poeInterfaceConfiguration.html", "gsm7228ps": "gsm7228ps_poeInterfaceConfiguration.html",
		"m4300-16x": "m4300_16x_poeInterfaceConfiguration.html", "gs305ep": gs305epConfig, "gs728tpp": "gs728tpp_poe.xml",
	}
	for _, tc := range []struct {
		key    string
		port   int
		config model.PoEConfig
		kind   error
		want   string
	}{
		{"gsm7252ps", 1, model.PoEConfig{}, model.ErrConfig, "names no setting"},
		{"gsm7252ps", 1, poeConfigOf("medium", "", "", 0, ""), model.ErrUnsupportedCapability, `"critical", "high", "low"`},
		{"gsm7252ps", 1, poeConfigOf("", "802.3af", "", 0, ""), model.ErrUnsupportedCapability, `"Disable"`},
		{"gsm7228ps", 1, poeConfigOf("", "upoe", "", 0, ""), model.ErrUnsupportedCapability, `"802.3af"`},
		{"gsm7228ps", 1, poeConfigOf("", "", "", 0, "802.3af 2point only"), model.ErrUnsupportedCapability, "detection type"},
		{"gsm7228ps", 1, poeConfigOf("", "", "device", 0, ""), model.ErrUnsupportedCapability, "limit type"},
		{"gsm7228ps", 1, poeConfigOf("", "", "", 2999, ""), model.ErrConfig, "outside 3000-30000"},
		{"gsm7228ps", 1, poeConfigOf("", "", "", 30001, ""), model.ErrConfig, "outside 3000-30000"},
		{"gsm7252ps", 10, poeConfigOf("", "", "", 18001, ""), model.ErrConfig, "outside 3000-18000"},
		{"gsm7228ps", 1, poeConfigOf("", "", "class", 5000, ""), model.ErrConfig, `names the limit type "class"`},
		{"m4300-16x", 1, poeConfigOf("", "", "", 5000, ""), model.ErrConfig, "would have class"},
		{"m4300-16x", 1, poeConfigOf("", "", "user", 5005, ""), model.ErrConfig, "steps of 10 mW"},
		{"m4300-16x", 99, poeConfigOf("low", "", "", 0, ""), model.ErrConfig, "port 99"},
		{"gs305ep", 1, poeConfigOf("medium", "", "", 0, ""), model.ErrUnsupportedCapability, `"low", "high", "critical"`},
		{"gs305ep", 1, poeConfigOf("", "", "", 5050, ""), model.ErrConfig, "steps of 100 mW"},
		{"gs305ep", 1, poeConfigOf("", "", "", 30100, ""), model.ErrConfig, "outside 3000-30000"},
		{"gs305ep", 1, poeConfigOf("", "", "none", 5000, ""), model.ErrConfig, `names the limit type "none"`},
		{"gs305ep", 9, poeConfigOf("low", "", "", 0, ""), model.ErrConfig, "port 9"},
		{"gs728tpp", 1, poeConfigOf("critical", "", "", 0, ""), model.ErrUnsupportedCapability, `"high", "medium", "low"`},
		{"gs728tpp", 1, poeConfigOf("high", "802.3at", "", 0, ""), model.ErrUnsupportedCapability, "only the PoE priority"},
		{"gs728tpp", 1, poeConfigOf("", "", "", 5000, ""), model.ErrUnsupportedCapability, "0 to 30000 without a unit"},
		{"gs728tpp", 99, poeConfigOf("low", "", "", 0, ""), model.ErrConfig, "port 99"},
	} {
		what := fmt.Sprintf("%s, port %d, %s", tc.key, tc.port, poeConfigWords(tc.config))
		sess := &changeSession{page: readFixture(t, pages[tc.key])}
		err := mustNewWriter(t, sess, tc.key).SetPoEConfig(context.Background(), tc.port, tc.config, false)
		if !errors.Is(err, tc.kind) || !strings.Contains(err.Error(), tc.want) || len(sess.forms)+len(sess.bodies) != 0 {
			t.Errorf("%s: %v after %d requests, want %q and none", what, err, len(sess.forms)+len(sess.bodies), tc.want)
		}
		if (strings.Contains(tc.want, "outside 3000") || strings.Contains(tc.want, "names the limit type")) && !errors.Is(err, model.ErrNothingChanged) {
			t.Errorf("%s: %v does not say that nothing was changed", what, err)
		}
	}
	// A device that draws more than the port would still allow could lose its power. The
	// first port of the page delivers 3500 mW.
	drawing := strings.Replace(readFixture(t, pages["gsm7252ps"]), `NAME=1.0.48.v_1_2_15 VALUE="3500"`, `NAME=1.0.48.v_1_2_15 VALUE="15500"`, 1)
	highPower := strings.Replace(drawing, `NAME=1.0.48.v_1_2_6 VALUE="Disable"`, `NAME=1.0.48.v_1_2_6 VALUE="802.3at"`, 1)
	// The mode and the limit that it has already take nothing away.
	for _, same := range []model.PoEConfig{poeConfigOf("high", "Disable", "", 0, ""), poeConfigOf("high", "", "", 15400, "")} {
		sess := &changeSession{page: drawing}
		if err := mustNewWriter(t, sess, "gsm7252ps").SetPoEConfig(context.Background(), 1, same, false); errors.Is(err, model.ErrProtectedPort) || len(sess.forms) != 1 {
			t.Errorf("%s, as it is: %v after %d requests, want 1", poeConfigWords(same), err, len(sess.forms))
		}
	}
	for want, tc := range map[string]struct {
		page   string
		config model.PoEConfig
	}{
		"delivers 3500 mW now, and the limit would be 3000 mW":                      {readFixture(t, pages["gsm7252ps"]), poeConfigOf("", "", "", 3000, "")},
		"delivers 15500 mW now, and the power mode Disable allows at most 15400 mW": {highPower, poeConfigOf("", "Disable", "", 0, "")},
	} {
		sess := &changeSession{page: tc.page}
		err := mustNewWriter(t, sess, "gsm7252ps").SetPoEConfig(context.Background(), 1, tc.config, false)
		if !errors.Is(err, model.ErrProtectedPort) || !strings.Contains(err.Error(), want) || len(sess.forms) != 0 {
			t.Errorf("%v after %d requests, want %q and none", err, len(sess.forms), want)
		}
		_ = mustNewWriter(t, sess, "gsm7252ps").SetPoEConfig(context.Background(), 1, tc.config, true)
		if len(sess.forms) != 1 {
			t.Errorf("%s, with force: %d requests, want 1", want, len(sess.forms))
		}
	}
	// A setting that cannot be read cannot be sent back or compared.
	unreadable := &changeSession{page: strings.Replace(readFixture(t, pages["gsm7228ps"]), `NAME=1.0.48.v_1_2_8 VALUE="30000"`, `NAME=1.0.48.v_1_2_8 VALUE="lots"`, 1)}
	if err := mustNewWriter(t, unreadable, "gsm7228ps").SetPoEConfig(context.Background(), 1, poeConfigOf("high", "", "", 0, ""), false); err == nil || !strings.Contains(err.Error(), "lots") || len(unreadable.forms) != 0 {
		t.Errorf("an unreadable limit: %v after %d requests", err, len(unreadable.forms))
	}
	// The stored limit would count from now on, and it is no limit to have.
	for key, replace := range map[string][]string{
		"gsm7252ps": {`NAME=1.0.48.v_1_2_7 VALUE="User"`, `NAME=1.0.48.v_1_2_7 VALUE="Dot3AF"`, `NAME=1.0.48.v_1_2_8 VALUE="15400"`, `NAME=1.0.48.v_1_2_8 VALUE="0"`},
		"gsm7228ps": {`NAME=1.0.48.v_1_2_7 VALUE="User"`, `NAME=1.0.48.v_1_2_7 VALUE="Dot3AF"`, `NAME=1.0.48.v_1_2_8 VALUE="30000"`, `NAME=1.0.48.v_1_2_8 VALUE="0"`},
		"gs305ep":   {">User<", ">Class<", `id="hidLimitType" value="2"`, `id="hidLimitType" value="1"`, ">30.0<", ">0.0<", `class="pwrLimit" value="30.0"`, `class="pwrLimit" value="0.0"`},
	} {
		page := readFixture(t, pages[key])
		for i := 0; i < len(replace); i += 2 {
			if !strings.Contains(page, replace[i]) {
				t.Fatalf("%s: the capture has no %q", key, replace[i])
			}
			page = strings.Replace(page, replace[i], replace[i+1], 1)
		}
		sess := &changeSession{page: page}
		err := mustNewWriter(t, sess, key).SetPoEConfig(context.Background(), 1, poeConfigOf("", "", "user", 0, ""), false)
		if !errors.Is(err, model.ErrConfig) || !strings.Contains(err.Error(), "name a limit too") || len(sess.forms) != 0 {
			t.Errorf("%s, stored limit 0: %v after %d requests", key, err, len(sess.forms))
		}
		_ = mustNewWriter(t, sess, key).SetPoEConfig(context.Background(), 1, poeConfigOf("", "", "user", 7000, ""), false)
		if len(sess.forms) != 1 {
			t.Errorf("%s, with a limit: %d requests, want 1", key, len(sess.forms))
		}
	}
	for key, page := range pages {
		sess := &changeSession{page: readFixture(t, page)}
		w := mustNewWriter(t, sess, key, webui.WithProtectedPorts(1))
		err := w.SetPoEConfig(context.Background(), 1, poeConfigOf("high", "", "", 0, ""), false)
		if !errors.Is(err, model.ErrProtectedPort) || len(sess.forms)+len(sess.bodies) != 0 {
			t.Errorf("%s, protected: %v", key, err)
		}
		// With force it is sent; the canned page then shows no change.
		_ = w.SetPoEConfig(context.Background(), 1, poeConfigOf("high", "", "", 0, ""), true)
		if len(sess.forms)+len(sess.bodies) != 1 {
			t.Errorf("%s, protected and forced: %d requests, want 1", key, len(sess.forms)+len(sess.bodies))
		}
	}
	for _, key := range []string{"m4300-24x", "gs110emx", "gs105pe"} {
		if err := mustNewWriter(t, &changeSession{}, key).SetPoEConfig(context.Background(), 1, poeConfigOf("high", "", "", 0, ""), false); !errors.Is(err, model.ErrUnsupportedCapability) {
			t.Errorf("%s: %v", key, err)
		}
	}
}

// What the switch does not do as asked, or does besides, is an error.
func TestSetPoEConfigReadsAllBack(t *testing.T) {
	config := readFixture(t, gs305epConfig)
	managed := readFixture(t, "gsm7228ps_poeInterfaceConfiguration.html")
	const row = "NAME=1.0.48.v_1_2_"
	high := func(page string) string {
		page = strings.Replace(page, `>Low<`, `>High<`, 1)
		page = strings.Replace(page, `id="hidPortPrio" value="0"`, `id="hidPortPrio" value="2"`, 1)
		return strings.Replace(page, row+`5 VALUE="Low"`, row+`5 VALUE="High"`, 1)
	}
	for _, tc := range []struct {
		name, key, page, after, reply, want string
	}{
		{"done", "gs305ep", config, high(config), "SUCCESS", ""},
		{"code without the word", "gs305ep", config, strings.Replace(config, `id="hidPortPrio" value="0"`, `id="hidPortPrio" value="2"`, 1), "SUCCESS", "the priority is low, not high"},
		{"word without the code", "gs305ep", config, strings.Replace(config, ">Low<", ">High<", 1), "SUCCESS", "PORT_PRIO"},
		{"mode too", "gs305ep", config, strings.Replace(high(config), `id="hidPwrMode" value="3"`, `id="hidPwrMode" value="1"`, 1), "SUCCESS", "POW_MOD changed as well"},
		{"another answer", "gs305ep", config, high(config), "no", "PoE on="},
		{"no limit after", "gs305ep", config, strings.Replace(high(config), ">30.0<", "><", 1), "SUCCESS", "from 30000 to not reported"},
		{"done", "gsm7228ps", managed, high(managed), managed, ""},
		{"no change", "gsm7228ps", managed, managed, managed, "the priority is low, not high"},
		{"mode too", "gsm7228ps", managed, strings.Replace(high(managed), row+`6 VALUE="802.3at"`, row+`6 VALUE="Legacy"`, 1), managed, "the power mode changed too, from 802.3at to legacy"},
		{"limit too", "gsm7228ps", managed, strings.Replace(high(managed), row+`8 VALUE="30000"`, row+`8 VALUE="15400"`, 1), managed, "the power limit in mW changed too"},
		{"another page after", "gsm7228ps", managed, "<html></html>", managed, "could not be verified"},
	} {
		sess := &changeSession{page: tc.page, after: tc.after, reply: tc.reply}
		err := mustNewWriter(t, sess, tc.key).SetPoEConfig(context.Background(), 1, poeConfigOf("high", "", "", 0, ""), false)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s, %s: err = %v, want %q", tc.key, tc.name, err, tc.want)
		}
		if len(sess.forms) != 1 {
			t.Errorf("%s, %s: %d requests, want 1", tc.key, tc.name, len(sess.forms))
		}
	}
}

// With another limit type than user the limit that the page shows may change by itself.
func TestSetPoEConfigIgnoresALimitThatDoesNotCount(t *testing.T) {
	page := readFixture(t, gs305epConfig)
	for word, code := range map[string]string{"None": "0", "Class": "1"} {
		after := strings.NewReplacer(">User<", ">"+word+"<", `id="hidLimitType" value="2"`, `id="hidLimitType" value="`+code+`"`,
			">30.0<", ">16.2<", `class="pwrLimit" value="30.0"`, `class="pwrLimit" value="16.2"`).Replace(page)
		sess := &changeSession{page: page, after: after, reply: "SUCCESS"}
		if err := mustNewWriter(t, sess, "gs305ep").SetPoEConfig(context.Background(), 1, poeConfigOf("", "", strings.ToLower(word), 0, ""), false); err != nil {
			t.Errorf("%s: %v", word, err)
		}
	}
}

// An HTTP error to the change says which change it was, and that it may have been made.
func TestSetPoEConfigAnsweredByAnHTTPError(t *testing.T) {
	for _, key := range []string{"gsm7252ps", "gsm7228ps", "m4300-16x", "gs305ep", "gs728tpp"} {
		vsw, err := virtual.NewVirtualSwitch(key)
		if err != nil {
			t.Fatal(err)
		}
		_, addr := startFace(t, key, vsw.State)
		spec := *webui.HTTPSpecs[key]
		spec.Secure = false
		changes, posts := false, 0
		c := webui.NewHTTPClient(addr, "password", &spec, webui.WithTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if changes && r.Method == http.MethodPost {
				posts++
				return &http.Response{StatusCode: http.StatusInternalServerError, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
			}
			return http.DefaultTransport.RoundTrip(r)
		})))
		if err := c.Login(context.Background()); err != nil {
			t.Fatal(err)
		}
		changes = true
		err = mustNewWriter(t, c, key).SetPoEConfig(context.Background(), 2, poeConfigOf("high", "", "", 0, ""), false)
		if !errors.Is(err, model.ErrHTTP) || posts != 1 {
			t.Errorf("%s: %v after %d requests", key, err, posts)
			continue
		}
		for _, want := range []string{"port 2", "it is not known whether the change was applied", "HTTP 500"} {
			if strings.Count(err.Error(), want) != 1 {
				t.Errorf("%s: %v, want %q once", key, err, want)
			}
		}
	}
}
