package netgearswitch_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	pageLink    = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	pageHeading = regexp.MustCompile(`(?m)^#+ (.+)$`)
	notInAnchor = regexp.MustCompile(`[^\p{L}\p{N}_ -]`)
)

// TestLinksBetweenPages follows the links within the repository: the file must be there,
// and the heading in it.
func TestLinksBetweenPages(t *testing.T) {
	read := func(path string) string {
		page, err := os.ReadFile(path)
		if err != nil {
			t.Error(err)
		}
		return string(page)
	}
	links := 0
	for _, page := range []string{"README.md", "docs/models.md", "docs/development.md", "docs/recording.md"} {
		for _, link := range pageLink.FindAllStringSubmatch(read(page), -1) {
			if strings.Contains(link[1], "://") {
				continue
			}
			links++
			file, anchor, _ := strings.Cut(link[1], "#")
			target := page
			if file != "" {
				target = filepath.Join(filepath.Dir(page), file)
			}
			text := read(target)
			if anchor != "" && !hasHeading(text, anchor) {
				t.Errorf("%s links to %s, and %s has no such heading", page, link[1], target)
			}
		}
	}
	if links < 10 {
		t.Errorf("found only %d links", links)
	}
}

// hasHeading reports whether page has a heading to which GitHub gives this anchor.
func hasHeading(page, anchor string) bool {
	for _, heading := range pageHeading.FindAllStringSubmatch(page, -1) {
		plain := notInAnchor.ReplaceAllString(strings.ToLower(heading[1]), "")
		if strings.ReplaceAll(plain, " ", "-") == anchor {
			return true
		}
	}
	return false
}
