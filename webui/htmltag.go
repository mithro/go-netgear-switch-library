package webui

import (
	"regexp"
	"slices"
	"strings"
)

// htmlTag is an opening tag of a page. The quotes, the order of the attributes
// and a slash at the end do not matter.
type htmlTag struct {
	name  string
	attrs map[string]string
	text  string // up to the next tag, without the space around it
	plain bool   // the element holds the text and nothing else
}

var (
	// A > within quotes does not end a tag.
	htmlTagRE  = regexp.MustCompile(`(?i)<([a-z][a-z0-9]*)((?:\s+[\w-]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'>]+))?)*)\s*/?>`)
	htmlAttrRE = regexp.MustCompile(`([\w-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?`)
)

func htmlTags(html string) []htmlTag {
	var out []htmlTag
	for _, m := range htmlTagRE.FindAllStringSubmatchIndex(html, -1) {
		tag := htmlTag{name: strings.ToLower(html[m[2]:m[3]]), attrs: map[string]string{}}
		for _, a := range htmlAttrRE.FindAllStringSubmatch(html[m[4]:m[5]], -1) {
			tag.attrs[strings.ToLower(a[1])] = a[2] + a[3] + a[4]
		}
		text, next, _ := strings.Cut(html[m[1]:], "<")
		tag.text = strings.TrimSpace(text)
		tag.plain = strings.HasPrefix(next, "/"+html[m[2]:m[3]]+">")
		out = append(out, tag)
	}
	return out
}

func (t htmlTag) classes() []string { return strings.Fields(t.attrs["class"]) }

func (t htmlTag) hasClass(name string) bool { return slices.Contains(t.classes(), name) }
