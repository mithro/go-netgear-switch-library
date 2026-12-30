package webui

import (
	"os"
	"regexp"
	"slices"
	"testing"
)

// The choices are those of the script that belongs to the captured page, or on the
// M4300-16X of the page itself.
func TestXEPoEOffersAreTheListsOfThePage(t *testing.T) {
	for key, file := range map[string]string{
		"gsm7252ps": "gsm7252ps_xe_poeInterfaceConfiguration.js",
		"gsm7228ps": "gsm7228ps_xe_poeInterfaceConfiguration.js",
		"m4300-16x": "m4300_16x_poeInterfaceConfiguration.html",
	} {
		page, err := os.ReadFile("testdata/http/" + file)
		if err != nil {
			t.Fatal(err)
		}
		for column, offers := range xePoEPages[key].offers {
			list := regexp.MustCompile(`allWebEnums\[[^\n]*[^g]_` + column + `"\] = \[([^\]]*)\]`).FindSubmatch(page)
			value := regexp.MustCompile(`"([^"]*)"`)
			if list == nil {
				// The rules of the column, a line for each value.
				list = regexp.MustCompile(`(?s)xeData\.xa_` + column + ` = \[(.*?)\];`).FindSubmatch(page)
				value = regexp.MustCompile(`(?m)^"([^"]*)","","both"`)
			}
			if list == nil {
				t.Errorf("%s: no list for column %s", key, column)
				continue
			}
			var want []string
			for _, m := range value.FindAllSubmatch(list[1], -1) {
				want = append(want, string(m[1]))
			}
			got := slices.Sorted(slices.Values(offers))
			if slices.Sort(want); !slices.Equal(got, want) {
				t.Errorf("%s, column %s: offers %q, the page %q", key, column, got, want)
			}
		}
	}
}
