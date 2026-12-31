package webui

import (
	"errors"
	"maps"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
)

func TestCheckXUIVlanResetRow(t *testing.T) {
	const reset = `<INPUT TYPE=hidden NAME=v_1_1_1 VALUE="Disable">`
	for html, want := range map[string]string{
		"<TR id=1_1 class=deftestme><TD>" + reset + "</TD></TR>":                     "",
		"<TR id=1_1><TD>" + reset + "</TD></TR>":                                     "outside the row",
		"<TR class=deftestme></TR>" + reset:                                          "outside the row",
		"<TR class=deftestme>" + reset + "</TR>" + reset:                             "2 times",
		"<TR class=deftestme>" + reset + "<input type=checkbox checked></TR>":        "more or something else",
		"<TR class=deftestme><input type=checkbox checked NAME='v_1_1_1'></TR>":      "more or something else",
		"<TR class=deftestme><select NAME=\"v_1_1_1\"><option>Disable</select></TR>": "more or something else",
		"": "0 times",
	} {
		err := checkXUIVlanResetRow("/x", html)
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", html, err, want)
		}
	}
}

// checkXUIVlanForm is the last look at a form, whatever built it.
func TestCheckXUIVlanForm(t *testing.T) {
	page, layout := XuiListPage{Action: "/x/a1"}, xuiVlanLayouts["gsm7228ps"]
	good := map[string]string{
		"v_1_1_1": "Disable", "v_g_2_1_6": "Disable", "v_g_2_1_1": "4007", "v_6_1_1": "ADD", "v_6_1_4": "APPLY",
		"submit_flag": "8", "submit_target": "x", "err_flag": "0", "err_msg": "", "clazz_information": "c",
	}
	want := []string{"v_g_2_1_1", "v_6_1_1"}
	if body, err := checkXUIVlanForm(page, layout, good, layout.addOff, want...); err != nil || !maps.Equal(body, good) {
		t.Fatalf("%v, %v", body, err)
	}
	for _, c := range []struct {
		name, field, value string // no value: without the field
		off                []string
		want               []string
		says               string
	}{
		{"the reset on", "v_1_1_1", "Enable", layout.addOff, want, `v_1_1_1="Enable"`},
		{"the reset in another spelling", "v_1_1_1", "disable", layout.addOff, want, `v_1_1_1="disable"`},
		{"Make Static on", "v_g_2_1_6", "Enable", layout.addOff, want, `v_g_2_1_6="Enable"`},
		// Even for a caller that asks for them.
		{"the APPLY of the reset", "v_6_1_5", "APPLY", layout.addOff, append([]string{"v_6_1_5"}, want...), "v_6_1_5"},
		{"the reset where none belongs", "v_1_1_1", "Disable", []string{"v_g_2_1_6"}, append([]string{"v_1_1_1"}, want...), "v_1_1_1"},
		{"another field", "v_2_1_1", "1", layout.addOff, want, "v_2_1_1"},
		{"no button", "v_6_1_1", "", layout.addOff, want, "v_6_1_1"},
	} {
		body := maps.Clone(good)
		body[c.field] = c.value
		if c.value == "" {
			delete(body, c.field)
		}
		if got, err := checkXUIVlanForm(page, layout, body, c.off, c.want...); got != nil || !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, %v", c.name, got, err)
		}
	}
}
