package webui_test

// The names of the fields in a table say how many rows it has.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/mithro/go-netgear-switch-library/model"
	"github.com/mithro/go-netgear-switch-library/webui"
)

var xuiRowTagRE = regexp.MustCompile(`<TR p="[\d.]+" id=\d+_\d+>`)

// xuiTablePages are the captured pages of the managed models that have table rows.
func xuiTablePages(t *testing.T) map[string]string {
	t.Helper()
	files, err := os.ReadDir("testdata/http")
	if err != nil {
		t.Fatal(err)
	}
	pages := map[string]string{}
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".html") {
			continue
		}
		if page := readFixture(t, f.Name()); xuiRowTagRE.MatchString(page) {
			pages[f.Name()] = page
		}
	}
	return pages
}

func TestXUIRowCountOfEveryCapture(t *testing.T) {
	t.Parallel()
	pages := xuiTablePages(t)
	if len(pages) != 32 {
		t.Errorf("%d captured pages with table rows, want 32", len(pages))
	}
	for name, html := range pages {
		tags := xuiRowTagRE.FindAllString(html, -1)
		page, err := webui.ParseXUIListPage(html, name)
		if err != nil || len(page.Rows) != len(tags) {
			t.Errorf("%s: %d rows and %v, want %d", name, len(page.Rows), err, len(tags))
			continue
		}
		if len(tags) > 40 && !strings.Contains(name, "vlan_configuration") {
			continue // the rest is slow, and the same for a long table
		}
		// The last row, as another firmware might write it, or cut off.
		last := strings.LastIndex(html, tags[len(tags)-1])
		tag := tags[len(tags)-1]
		attrs := strings.Fields(strings.Trim(tag, "<>"))
		for what, damaged := range map[string]string{
			"order":       html[:last] + "<TR " + attrs[2] + " " + attrs[1] + ">" + html[last+len(tag):],
			"quotes":      html[:last] + strings.ReplaceAll(tag, `"`, `'`) + html[last+len(tag):],
			"no quotes":   html[:last] + strings.ReplaceAll(tag, `"`, "") + html[last+len(tag):],
			"no end":      html[:last] + html[last:last+len(tag)] + strings.Replace(html[last+len(tag):], "</TR>", "", 1),
			"row missing": html[:last] + html[last+strings.Index(html[last:], "</TR>"):],
			"row twice":   html[:last] + html[last:last+strings.Index(html[last:], "</TR>")] + "</TR>" + html[last:],
		} {
			if len(tags) == 1 && what == "row missing" {
				continue // an empty table
			}
			page, err := webui.ParseXUIListPage(damaged, name)
			if what == "no end" && err == nil && len(page.Rows) == len(tags) {
				continue // it ends with the next row that has no fields
			}
			if !errors.Is(err, model.ErrHTTPUnexpectedPage) {
				t.Errorf("%s with %s in the last row: %d of %d rows and %v", name, what, len(page.Rows), len(tags), err)
			}
		}
	}
}

// A field of another row, or with another count than the rest, does not fit either.
func TestXUIRowsThatDoNotBelongTogether(t *testing.T) {
	html := readFixture(t, "gsm7252ps_vlan_configuration_live.html")
	twice := strings.ReplaceAll(html, "1.6.14.", "1.5.14.") // so 14 rows, and none is 1.6.14
	if _, err := webui.ParseXUIListPage(twice, ""); !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), "two rows") {
		t.Errorf("a row twice: %v", err)
	}
	end := strings.LastIndex(html, "</FORM>")
	for _, field := range []string{
		"<INPUT TYPE=hidden NAME=1.14.14.v_2_1_1 VALUE=7>",
		"<SELECT NAME=1.14.14.v_2_1_1><OPTION VALUE=7 SELECTED>7</SELECT>",
	} {
		stray := html[:end] + field + html[end:]
		if _, err := webui.ParseXUIListPage(stray, ""); !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), "could not be read") {
			t.Errorf("%s in no row: %v", field, err)
		}
	}
	for old, damaged := range map[string]string{
		"NAME=1.6.14.v_2_1_2":  "NAME=1.5.14.v_2_1_2",
		"NAME=1.6.14.v_2_1_3":  "NAME=1.6.15.v_2_1_3",
		"NAME=1.13.14.v_2_1_1": "NAME=1.14.14.v_2_1_1",
	} {
		if strings.Count(html, old) != 1 {
			t.Fatalf("%q is on the page %d times", old, strings.Count(html, old))
		}
		if _, err := webui.ParseXUIListPage(strings.Replace(html, old, damaged, 1), ""); !errors.Is(err, model.ErrHTTPUnexpectedPage) || !strings.Contains(err.Error(), "of another") {
			t.Errorf("%s: %v", damaged, err)
		}
	}
}

// A VLAN whose row is not recognised exists all the same, so none is created over it and
// none is deleted, on either model.
func TestXUIVlanRowNotRecognised(t *testing.T) {
	ctx := context.Background()
	tag := regexp.MustCompile(`<TR p="([\d.]+)" id=(\d+_\d+)>`)
	for key, writer := range map[string]func() (map[int]string, *webui.Writer, *xeVlanWire, func() map[int]string){
		"gsm7252ps": func() (map[int]string, *webui.Writer, *xeVlanWire, func() map[int]string) {
			st, w, wire := xeVlanWriter(t)
			return xeNames(st), w, wire, func() map[int]string { return xeNames(st) }
		},
		"gsm7228ps": func() (map[int]string, *webui.Writer, *xeVlanWire, func() map[int]string) {
			st, w, wire := s3300VlanWriter(t)
			return xeNames(st), w, wire, func() map[int]string { return xeNames(st) }
		},
	} {
		for what, damage := range map[string]func(string) string{
			"other order of 121": func(html string) string {
				at := strings.Index(html, `v_2_1_1 VALUE="121"`)
				row := strings.LastIndex(html[:max(at, 0)], "<TR p=")
				if at < 0 || row < 0 {
					t.Fatalf("%s: no VLAN 121", key)
				}
				return html[:row] + tag.ReplaceAllString(html[row:at], `<TR id=$2 p="$1">`) + html[at:]
			},
			"other order of all": func(html string) string { return tag.ReplaceAllString(html, `<TR id=$2 p="$1">`) },
			"no rows":            func(html string) string { return regexp.MustCompile(`(?s)<TR p=.*?</TR>`).ReplaceAllString(html, "") },
			"names without count": func(html string) string {
				return regexp.MustCompile(`NAME=1\.(\d+)\.\d+\.`).ReplaceAllString(html, "NAME=")
			},
		} {
			for op, do := range map[string]func(*webui.Writer) error{
				"create": func(w *webui.Writer) error { return w.CreateVlan(ctx, 121, "x") },
				"delete": func(w *webui.Writer) error { return w.DeleteVlan(ctx, 141, false) },
			} {
				before, w, wire, after := writer()
				wire.edit = func(_, html string) string { return damage(html) }
				err := do(w)
				if !errors.Is(err, model.ErrHTTPUnexpectedPage) || strings.Contains(fmt.Sprint(err), "not present") {
					t.Errorf("%s, %s, %s: %v", key, what, op, err)
				}
				if !slices.Equal(wire.log, []string{"GET"}) || !maps.Equal(before, after()) {
					t.Errorf("%s, %s, %s: sent %v", key, what, op, wire.log)
				}
			}
		}
	}
}
