package webui

import (
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/mithro/go-netgear-switch-library/internal/poe"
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

// What a page offers is no unknown word, so a value that was read can be written back.
func TestPagesOfferKnownPoEWords(t *testing.T) {
	check := func(key string, words ...interface{ Check() error }) {
		for _, word := range words {
			if err := word.Check(); err != nil {
				t.Errorf("%s: %v", key, err)
			}
		}
	}
	for key, file := range map[string]string{
		"gsm7252ps": "gsm7252ps_poeInterfaceConfiguration.html", "gsm7228ps": "gsm7228ps_poeInterfaceConfiguration.html",
		"m4300-16x": "m4300_16x_poeInterfaceConfiguration.html",
	} {
		page := xePoEPages[key]
		html, err := os.ReadFile("testdata/http/" + file)
		if err != nil {
			t.Fatal(err)
		}
		labels := page.allLabels(string(html))
		for _, word := range offered(page, xePoePriority, labels, poe.Priority) {
			check(key, word)
		}
		for _, word := range offered(page, xePoeMode, labels, poe.PowerMode) {
			check(key, word)
		}
		for _, word := range offered(page, xePoeLimitType, labels, poe.LimitType) {
			check(key, word)
		}
		for _, word := range offered(page, xePoeDetection, nil, poe.DetectionType) {
			check(key, word)
		}
	}
}
